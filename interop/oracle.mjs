// SPDX-License-Identifier: AGPL-3.0-only

import { once } from 'node:events';
import { createInterface } from 'node:readline';
import * as signal from '@signalapp/libsignal-client';

const encode = (bytes) => Buffer.from(bytes).toString('base64');

function decode(value) {
  if (typeof value !== 'string') {
    throw new TypeError('Expected a base64 string');
  }
  const bytes = Buffer.from(value, 'base64');
  if (encode(bytes) !== value) {
    throw new TypeError('Expected canonical base64');
  }
  return bytes;
}

const publicKey = (value) => signal.PublicKey.deserialize(decode(value));
const address = ({ name, deviceId }) => signal.ProtocolAddress.new(name, deviceId);
const addressKey = (value) => JSON.stringify([value.name(), value.deviceId()]);
const senderKey = (sender, distributionId) => JSON.stringify([addressKey(sender), distributionId]);

function requireRecord(records, key, kind) {
  if (!records.has(key)) {
    throw new Error(`No ${kind} for ${key}`);
  }
  return records.get(key);
}

class SessionStore extends signal.SessionStore {
  #records = new Map();

  async saveSession(remote, record) {
    this.#records.set(addressKey(remote), record.serialize());
  }

  async getSession(remote) {
    const bytes = this.#records.get(addressKey(remote));
    return bytes ? signal.SessionRecord.deserialize(bytes) : null;
  }

  async getExistingSessions(remotes) {
    return remotes.map((remote) =>
      signal.SessionRecord.deserialize(requireRecord(this.#records, addressKey(remote), 'session')));
  }
}

class IdentityStore extends signal.IdentityKeyStore {
  #keys = new Map();

  constructor(pair, registrationId) {
    super();
    this.pair = pair;
    this.registrationId = registrationId;
  }

  async getIdentityKey() {
    return this.pair.privateKey;
  }

  async getLocalRegistrationId() {
    return this.registrationId;
  }

  async saveIdentity(remote, key) {
    const previous = await this.getIdentity(remote);
    this.#keys.set(addressKey(remote), key.serialize());
    return previous && !previous.equals(key)
      ? signal.IdentityChange.ReplacedExisting
      : signal.IdentityChange.NewOrUnchanged;
  }

  async isTrustedIdentity(remote, key) {
    const previous = await this.getIdentity(remote);
    return previous === null || previous.equals(key);
  }

  async getIdentity(remote) {
    const bytes = this.#keys.get(addressKey(remote));
    return bytes ? signal.PublicKey.deserialize(bytes) : null;
  }
}

class PreKeyStore extends signal.PreKeyStore {
  #records = new Map();

  async savePreKey(id, record) {
    this.#records.set(id, record.serialize());
  }

  async getPreKey(id) {
    return signal.PreKeyRecord.deserialize(requireRecord(this.#records, id, 'prekey'));
  }

  async removePreKey(id) {
    this.#records.delete(id);
  }
}

class SignedPreKeyStore extends signal.SignedPreKeyStore {
  #records = new Map();

  async saveSignedPreKey(id, record) {
    this.#records.set(id, record.serialize());
  }

  async getSignedPreKey(id) {
    return signal.SignedPreKeyRecord.deserialize(requireRecord(this.#records, id, 'signed prekey'));
  }
}

class KyberPreKeyStore extends signal.KyberPreKeyStore {
  #records = new Map();

  async saveKyberPreKey(id, record) {
    this.#records.set(id, record.serialize());
  }

  async getKyberPreKey(id) {
    return signal.KyberPreKeyRecord.deserialize(requireRecord(this.#records, id, 'Kyber prekey'));
  }

  async markKyberPreKeyUsed(id) {
    // The oracle publishes one-time Kyber prekeys.
    this.#records.delete(id);
  }
}

class SenderKeyStore extends signal.SenderKeyStore {
  #records = new Map();

  async saveSenderKey(sender, distributionId, record) {
    this.#records.set(senderKey(sender, distributionId), record.serialize());
  }

  async getSenderKey(sender, distributionId) {
    const bytes = this.#records.get(senderKey(sender, distributionId));
    return bytes ? signal.SenderKeyRecord.deserialize(bytes) : null;
  }
}

const parties = new Map();
const party = (name) => requireRecord(parties, name, 'party');

function serializeCiphertext(message) {
  return { type: message.type(), ciphertext: encode(message.serialize()) };
}

function fingerprint({ localName, localKey, remoteKey, iterations, version, localId, remoteId }) {
  const local = localName === undefined ? publicKey(localKey) : party(localName).identity.pair.publicKey;
  return signal.Fingerprint.new(iterations, version, decode(localId), local, decode(remoteId), publicKey(remoteKey));
}

function versionFields(bytes) {
  if (bytes.length === 0) {
    throw new RangeError('The message has no version byte');
  }
  const versionByte = bytes[0];
  return { versionByte, messageVersion: versionByte >> 4, lowVersion: versionByte & 0x0f };
}

const parsers = new Map([
  ['preKey', (bytes) => {
    const message = signal.PreKeySignalMessage.deserialize(bytes);
    return { preKeyId: message.preKeyId(), signedPreKeyId: message.signedPreKeyId(),
      registrationId: message.registrationId(), messageVersion: message.version(), serialized: encode(message.serialize()) };
  }],
  ['signal', (bytes) => {
    const message = signal.SignalMessage.deserialize(bytes);
    return { counter: message.counter(), messageVersion: message.messageVersion(),
      pqRatchetLength: message.pqRatchet().length, serialized: encode(message.serialize()) };
  }],
  ['senderKeyDistribution', (bytes) => senderKeyFields(signal.SenderKeyDistributionMessage.deserialize(bytes))],
  ['senderKey', (bytes) => senderKeyFields(signal.SenderKeyMessage.deserialize(bytes))],
  ['plaintext', (bytes) => ({ serialized: encode(signal.PlaintextContent.deserialize(bytes).serialize()) })],
  ['decryptionError', (bytes) => ({ serialized: encode(signal.DecryptionErrorMessage.deserialize(bytes).serialize()) })],
]);

function senderKeyFields(message) {
  return { distributionId: message.distributionId(), chainId: message.chainId(), iteration: message.iteration(),
    serialized: encode(message.serialize()) };
}

const operations = {
  ping() {
    return {};
  },

  createParty({ name, registrationId, deviceId }) {
    if (parties.has(name)) {
      throw new Error(`Party already exists: ${name}`);
    }

    const localAddress = address({ name, deviceId });
    const pair = signal.IdentityKeyPair.generate();
    parties.set(name, {
      address: localAddress,
      identity: new IdentityStore(pair, registrationId),
      session: new SessionStore(),
      preKey: new PreKeyStore(),
      signedPreKey: new SignedPreKeyStore(),
      kyberPreKey: new KyberPreKeyStore(),
      senderKey: new SenderKeyStore(),
    });
    return { identityKey: encode(pair.publicKey.serialize()) };
  },

  getIdentityKeyPair({ name }) {
    const { publicKey, privateKey } = party(name).identity.pair;
    return { publicKey: encode(publicKey.serialize()), privateKey: encode(privateKey.serialize()) };
  },

  async createPreKeyBundle({ name, preKeyId, signedPreKeyId, kyberPreKeyId }) {
    const local = party(name);
    const identity = local.identity.pair;
    const preKey = signal.PrivateKey.generate();
    const signedPreKey = signal.PrivateKey.generate();
    const kyberPreKey = signal.KEMKeyPair.generate();
    const preKeyPublic = preKey.getPublicKey();
    const signedPreKeyPublic = signedPreKey.getPublicKey();
    const kyberPreKeyPublic = kyberPreKey.getPublicKey();
    const signedPreKeySignature = identity.privateKey.sign(signedPreKeyPublic.serialize());
    const kyberPreKeySignature = identity.privateKey.sign(kyberPreKeyPublic.serialize());
    const timestamp = Date.now();

    const preKeyRecord = signal.PreKeyRecord.new(preKeyId, preKeyPublic, preKey);
    const signedRecord = signal.SignedPreKeyRecord.new(
      signedPreKeyId, timestamp, signedPreKeyPublic, signedPreKey, signedPreKeySignature);
    const kyberRecord = signal.KyberPreKeyRecord.new(kyberPreKeyId, timestamp, kyberPreKey, kyberPreKeySignature);

    await local.preKey.savePreKey(preKeyId, preKeyRecord);
    await local.signedPreKey.saveSignedPreKey(signedPreKeyId, signedRecord);
    await local.kyberPreKey.saveKyberPreKey(kyberPreKeyId, kyberRecord);
    return {
      identityKey: encode(identity.publicKey.serialize()),
      registrationId: local.identity.registrationId,
      deviceId: local.address.deviceId(),
      preKeyId,
      preKey: encode(preKeyPublic.serialize()),
      signedPreKeyId,
      signedPreKey: encode(signedPreKeyPublic.serialize()),
      signedPreKeySignature: encode(signedPreKeySignature),
      kyberPreKeyId,
      kyberPreKey: encode(kyberPreKeyPublic.serialize()),
      kyberPreKeySignature: encode(kyberPreKeySignature),
    };
  },

  async processPreKeyBundle({ name, remoteAddress, bundle }) {
    const local = party(name);
    const remote = address(remoteAddress);
    if (remote.deviceId() !== bundle.deviceId) {
      throw new Error('Remote address device id does not match the prekey bundle');
    }
    const nativeBundle = signal.PreKeyBundle.new(
      bundle.registrationId, bundle.deviceId, bundle.preKeyId ?? null,
      bundle.preKey == null ? null : publicKey(bundle.preKey),
      bundle.signedPreKeyId, publicKey(bundle.signedPreKey), decode(bundle.signedPreKeySignature),
      publicKey(bundle.identityKey), bundle.kyberPreKeyId,
      signal.KEMPublicKey.deserialize(decode(bundle.kyberPreKey)), decode(bundle.kyberPreKeySignature));
    await signal.processPreKeyBundle(nativeBundle, remote, local.address, local.session, local.identity);
  },

  async encrypt({ name, remoteAddress, plaintext }) {
    const local = party(name);
    return serializeCiphertext(await signal.signalEncrypt(
      decode(plaintext), address(remoteAddress), local.address, local.session, local.identity));
  },

  async decrypt({ name, remoteAddress, type, ciphertext }) {
    const local = party(name);
    const remote = address(remoteAddress);
    const bytes = decode(ciphertext);
    switch (type) {
      case signal.CiphertextMessageType.PreKey: {
        const message = signal.PreKeySignalMessage.deserialize(bytes);
        const plaintext = await signal.signalDecryptPreKey(
          message, remote, local.address, local.session, local.identity,
          local.preKey, local.signedPreKey, local.kyberPreKey);
        return { plaintext: encode(plaintext) };
      }
      case signal.CiphertextMessageType.Whisper: {
        const message = signal.SignalMessage.deserialize(bytes);
        const plaintext = await signal.signalDecrypt(message, remote, local.address, local.session, local.identity);
        return { plaintext: encode(plaintext) };
      }
      default:
        throw new Error(`Unsupported ciphertext type: ${type}`);
    }
  },

  deserializePublicKey({ key }) {
    return { key: encode(publicKey(key).serialize()) };
  },

  verifySignature({ publicKey: key, message, signature }) {
    return { valid: publicKey(key).verify(decode(message), decode(signature)) };
  },

  sign({ name, message }) {
    return { signature: encode(party(name).identity.pair.privateKey.sign(decode(message))) };
  },

  fingerprint(args) {
    const result = fingerprint(args);
    return {
      displayable: result.displayableFingerprint().toString(),
      scannable: encode(result.scannableFingerprint().toBuffer()),
    };
  },

  compareScannable({ scannable, other }) {
    const first = signal.ScannableFingerprint._fromBuffer(decode(scannable));
    return { matches: first.compare(signal.ScannableFingerprint._fromBuffer(decode(other))) };
  },

  async senderKeyDistribution({ name, distributionId }) {
    const local = party(name);
    const message = await signal.SenderKeyDistributionMessage.create(local.address, distributionId, local.senderKey);
    return { message: encode(message.serialize()) };
  },

  async processSenderKeyDistribution({ name, senderAddress, message }) {
    await signal.processSenderKeyDistributionMessage(
      address(senderAddress), signal.SenderKeyDistributionMessage.deserialize(decode(message)), party(name).senderKey);
  },

  async groupEncrypt({ name, distributionId, plaintext }) {
    const local = party(name);
    return serializeCiphertext(await signal.groupEncrypt(
      local.address, distributionId, local.senderKey, decode(plaintext)));
  },

  async groupDecrypt({ name, senderAddress, ciphertext }) {
    return { plaintext: encode(await signal.groupDecrypt(
      address(senderAddress), party(name).senderKey, decode(ciphertext))) };
  },

  messageVersion({ message }) {
    return versionFields(decode(message));
  },

  parseMessage({ kind, message }) {
    const bytes = decode(message);
    const parse = requireRecord(parsers, kind, 'message parser');
    if (kind === 'decryptionError') {
      return parse(bytes);
    }
    return { ...versionFields(bytes), ...parse(bytes) };
  },

  createDecryptionError({ original, type, timestamp, deviceId }) {
    const error = signal.DecryptionErrorMessage.forOriginal(decode(original), type, timestamp, deviceId);
    return { error: encode(error.serialize()), plaintext: encode(signal.PlaintextContent.from(error).serialize()) };
  },
};

async function handle(line) {
  try {
    const { op, args = {} } = JSON.parse(line);
    if (!Object.hasOwn(operations, op)) {
      throw new Error(`Unknown operation: ${op}`);
    }
    return { ok: true, result: (await operations[op](args)) ?? {} };
  } catch (error) {
    return { ok: false, error: error?.message ?? String(error), errorType: error?.name ?? 'Error' };
  }
}

// Finish each request before the next one can change any party's state.
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of input) {
  const response = await handle(line);
  if (!process.stdout.write(JSON.stringify(response) + '\n')) {
    await once(process.stdout, 'drain');
  }
}
