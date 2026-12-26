// SPDX-License-Identifier: AGPL-3.0-only

import { once } from 'node:events';
import { createInterface } from 'node:readline';
import * as signal from '@signalapp/libsignal-client';
import * as zkgroup from '@signalapp/libsignal-client/zkgroup.js';
import * as native from '@signalapp/libsignal-client/dist/Native.js';
import * as provisioning from '@signalapp/libsignal-client/dist/Provisioning.js';
import { BackupForwardSecrecyToken, BackupKey } from '@signalapp/libsignal-client/dist/AccountKeys.js';
import { InputStream } from '@signalapp/libsignal-client/dist/io.js';
import * as messageBackup from '@signalapp/libsignal-client/dist/MessageBackup.js';
import { Environment, Net, Svr2BackupSession, Svr2MigrationSession } from '@signalapp/libsignal-client/dist/net.js';
import SealedSenderMultiRecipientMessage from '@signalapp/libsignal-client/dist/SealedSenderMultiRecipientMessage.js';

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

function usmcFields(content) {
  const groupId = content.groupId();
  return {
    serialized: encode(content.serialize()),
    ciphertext: encode(content.contents()),
    certificate: encode(content.senderCertificate().serialize()),
    type: content.msgType(),
    contentHint: content.contentHint(),
    groupId: groupId === null ? null : encode(groupId),
  };
}

let provisioningRecipient;
let hsmClient;

class BackupInput extends InputStream {
  constructor(bytes) {
    super();
    this.bytes = bytes;
    this.position = 0;
  }

  async read(amount) {
    const bytes = this.bytes.subarray(this.position, this.position + amount);
    this.position += bytes.length;
    return bytes;
  }

  async skip(amount) {
    if (amount > this.bytes.length - this.position) {
      throw new RangeError('Unexpected end of backup input');
    }
    this.position += amount;
  }
}

function messageBackupKey({ entropy, aci, backupKey, backupId, token }) {
  const forwardSecrecyToken = token == null ? undefined : new BackupForwardSecrecyToken(decode(token));
  return new messageBackup.MessageBackupKey(entropy === undefined
    ? { backupKey: decode(backupKey), backupId: decode(backupId), forwardSecrecyToken }
    : { accountEntropy: entropy, aci: signal.Aci.parseFromServiceIdString(aci), forwardSecrecyToken });
}

const operations = {
  messageBackupKey(args) {
    const key = messageBackupKey(args);
    return { hmacKey: encode(key.hmacKey), aesKey: encode(key.aesKey) };
  },

  async validateMessageBackup({ key, backup, purpose }) {
    const bytes = decode(backup);
    const result = await messageBackup.validate(messageBackupKey(key), purpose,
      () => new BackupInput(bytes), BigInt(bytes.length));
    return { valid: result.ok, errorMessage: result.errorMessage, unknownFields: result.unknownFieldMessages };
  },

  async comparableMessageBackup({ backup, purpose }) {
    if (typeof native.ComparableBackup_ReadUnencrypted !== 'function') {
      return { available: false };
    }
    const bytes = decode(backup);
    const result = await messageBackup.ComparableBackup.fromUnencrypted(purpose,
      new BackupInput(bytes), BigInt(bytes.length));
    return { available: true, json: result.comparableString(), unknownFields: result.unknownFields };
  },

  messageBackupFlushInterval({ position, estimate }) {
    return messageBackup.flushInterval(BigInt(position), BigInt(estimate)).toString();
  },

  svr2SessionRoundTrip({ backup, migration }) {
    const restored = Svr2MigrationSession.deserialize(decode(migration));
    return {
      backup: encode(Svr2BackupSession.deserialize(decode(backup)).serialize()),
      migration: encode(restored.serialize()),
      completed: restored.isComplete(),
    };
  },
  svrbPrepare({ key }) {
    const net = new Net({ env: Environment.Production, userAgent: 'interop' });
    const secretData = net.svrB({ username: '', password: '' }).createNewBackupChain(new BackupKey(decode(key)));
    return { secretData: encode(secretData) };
  },
  sgxAttest({ service, measurement, attestation, timestamp }) {
    const clientType = service === 'cdsi' ? signal.Cds2Client : signal.Svr2Client;
    const client = clientType.new(decode(measurement), decode(attestation), new Date(timestamp * 1000));
    return { requestLength: client.initialRequest().length };
  },
  hpkeSeal({ key, plaintext, info, associatedData }) {
    return { ciphertext: encode(native.PublicKey_HpkeSeal(publicKey(key), decode(plaintext),
      decode(info), decode(associatedData))) };
  },
  hpkeOpen({ key, ciphertext, info, associatedData }) {
    const recipient = signal.PrivateKey.deserialize(decode(key));
    return { plaintext: encode(native.PrivateKey_HpkeOpen(recipient, decode(ciphertext),
      decode(info), decode(associatedData))) };
  },
  hsmOpen({ key, codeHash }) {
    hsmClient = signal.HsmEnclaveClient.new(decode(key), [decode(codeHash)]);
    return { request: encode(hsmClient.initialRequest()) };
  },
  hsmExchange({ response, packet }) {
    hsmClient.completeHandshake(decode(response));
    const message = hsmClient.establishedRecv(decode(packet));
    return { message: encode(message), packet: encode(hsmClient.establishedSend(message)) };
  },
  provisioningV1Encrypt({ key, message }) {
    return { envelope: encode(provisioning.encryptProvisionMessage(
      provisioning.ProvisioningPublicKey.deserialize(decode(key)), decode(message))) };
  },
  provisioningV1Generate() {
    provisioningRecipient = provisioning.RecvProvisionCiphertextState.generate();
    return { key: encode(provisioningRecipient.publicKey.serialize()) };
  },
  provisioningV1Decrypt({ envelope }) {
    return { message: encode(provisioningRecipient.decryptEnvelope(decode(envelope))) };
  },
  zkAvatarRequest({ aci, keyRandomness, rotationId, randomness }) {
    const key = zkgroup.ZkCredentialKeyPair.generateWithRandom(decode(keyRandomness));
    const context = zkgroup.AvatarUploadCredentialRequestContext.createWithRandom(signal.Aci.parseFromServiceIdString(aci),
      key, BigInt(rotationId), decode(randomness));
    return { key: encode(key.serialize()), publicKey: encode(key.getPublicKey().serialize()),
      context: encode(context.serialize()), request: encode(context.getRequest().serialize()) };
  },
  zkAvatarIssue({ secret, aci, publicKey, rotationId, redemptionTime, request, randomness }) {
    const issued = new zkgroup.AvatarUploadCredentialRequest(decode(request)).issueCredentialWithRandom(
      signal.Aci.parseFromServiceIdString(aci), new zkgroup.ZkCredentialPublicKey(decode(publicKey)), BigInt(rotationId),
      new Date(redemptionTime * 1000), new zkgroup.GenericServerSecretParams(decode(secret)), decode(randomness));
    return { response: encode(issued.serialize()) };
  },
  zkAvatarPresent({ publicParams, context, response, now, randomness }) {
    const params = new zkgroup.GenericServerPublicParams(decode(publicParams));
    const credential = new zkgroup.AvatarUploadCredentialRequestContext(decode(context))
      .receiveResponse(new zkgroup.AvatarUploadCredentialResponse(decode(response)), params, new Date(now * 1000));
    return { credential: encode(credential.serialize()), presentation: encode(credential.presentWithRandom(params, decode(randomness)).serialize()) };
  },
  zkAvatarVerify({ secret, presentation, now }) {
    const proof = new zkgroup.AvatarUploadCredentialPresentation(decode(presentation));
    proof.verify(new zkgroup.GenericServerSecretParams(decode(secret)), new Date(now * 1000));
    return { commitment: encode(proof.getCommitment()) };
  },
  zkDonationRequest({ count, randomness }) {
    const context = new zkgroup.DonationPermitRequestContext(native.DonationPermitRequestContext_NewDeterministic(count, decode(randomness)));
    return { context: encode(context.serialize()), request: encode(context.request().serialize()) };
  },
  zkDonationIssue({ secret, request, expiration, randomness }) {
    const key = zkgroup.DonationPermitDerivedKeyPair.forExpiration(new Date(expiration * 1000), new zkgroup.ServerSecretParams(decode(secret)));
    const response = native.DonationPermitResponse_IssueDeterministic(decode(request), key.serialize(), decode(randomness));
    return { key: encode(key.serialize()), response: encode(response) };
  },
  zkDonationReceive({ publicParams, context, response, now }) {
    const permits = new zkgroup.DonationPermitRequestContext(decode(context))
      .receive(new zkgroup.DonationPermitResponse(decode(response)), new zkgroup.ServerPublicParams(decode(publicParams)), new Date(now * 1000));
    return { permits: permits.map(permit => encode(permit.serialize())) };
  },
  zkDonationVerify({ key, permit, now }) {
    const parsed = new zkgroup.DonationPermit(decode(permit));
    parsed.verify(new zkgroup.DonationPermitDerivedKeyPair(decode(key)), new Date(now * 1000));
    return { spendId: encode(parsed.spendId) };
  },
  usernameProof({ username, randomness, proof, hash }) {
    if (proof) {
      signal.usernames.verifyProof(decode(proof), decode(hash));
    }
    return { hash: encode(signal.usernames.hash(username)),
      proof: encode(signal.usernames.generateProofWithRandom(username, decode(randomness))) };
  },
  usernameLink({ username, entropy, encrypted }) {
    const previousEntropy = decode(entropy);
    const decoded = encrypted ? signal.usernames.decryptUsernameLink({ entropy: previousEntropy, encryptedUsername: decode(encrypted) }) : null;
    const link = signal.usernames.createUsernameLink(username, previousEntropy);
    return { decoded, entropy: encode(link.entropy), encrypted: encode(link.encryptedUsername) };
  },
  zkEndorsementsIssue({ secret, members, expiration, randomness }) {
    const server = new zkgroup.ServerSecretParams(decode(secret));
    const key = zkgroup.GroupSendDerivedKeyPair.forExpiration(new Date(expiration * 1000), server);
    const response = zkgroup.GroupSendEndorsementsResponse.issueWithRandom(members.map(value => new zkgroup.UuidCiphertext(decode(value))), key, decode(randomness));
    return { key: encode(key.serialize()), response: encode(response.serialize()) };
  },
  zkEndorsementsReceive({ publicParams, group, members, ciphertexts, localUser, response, now }) {
    const server = new zkgroup.ServerPublicParams(decode(publicParams));
    const params = new zkgroup.GroupSecretParams(decode(group));
    const issued = new zkgroup.GroupSendEndorsementsResponse(decode(response));
    const ids = members.map(value => signal.ServiceId.parseFromServiceIdString(value));
    const account = signal.Aci.parseFromServiceIdString(localUser);
    const time = new Date(now * 1000);
    const byId = issued.receiveWithServiceIds(ids, account, params, server, time);
    const byCiphertext = issued.receiveWithCiphertexts(ciphertexts.map(value => new zkgroup.UuidCiphertext(decode(value))),
      new zkgroup.ClientZkGroupCipher(params).encryptServiceId(account), server, time);
    return { endorsements: byId.endorsements.map(value => encode(value.serialize())),
      ciphertextEndorsements: byCiphertext.endorsements.map(value => encode(value.serialize())),
      combined: encode(byId.combinedEndorsement.serialize()),
      token: encode(byId.combinedEndorsement.toFullToken(params, issued.getExpiration()).serialize()) };
  },
  zkEndorsementsVerify({ key, token, recipients, now }) {
    new zkgroup.GroupSendFullToken(decode(token)).verify(recipients.map(value => signal.ServiceId.parseFromServiceIdString(value)),
      new zkgroup.GroupSendDerivedKeyPair(decode(key)), new Date(now * 1000));
    return { valid: true };
  },
  zkCallLinkParams({ root, aci }) {
    const secret = zkgroup.CallLinkSecretParams.deriveFromRootKey(decode(root));
    return { secret: encode(secret.serialize()), publicParams: encode(secret.getPublicParams().serialize()),
      ciphertext: encode(secret.encryptUserId(signal.Aci.parseFromServiceIdString(aci)).serialize()) };
  },
  zkCallLinkRequest({ room, randomness }) {
    const context = zkgroup.CreateCallLinkCredentialRequestContext.forRoomIdWithRandom(decode(room), decode(randomness));
    return { context: encode(context.serialize()), request: encode(context.getRequest().serialize()) };
  },
  zkCallLinkIssue({ secret, aci, timestamp, request, randomness }) {
    const server = new zkgroup.GenericServerSecretParams(decode(secret));
    const user = signal.Aci.parseFromServiceIdString(aci);
    const random = decode(randomness);
    const response = request ? new zkgroup.CreateCallLinkCredentialRequest(decode(request)).issueCredentialWithRandom(user, timestamp, server, random)
      : zkgroup.CallLinkAuthCredentialResponse.issueCredentialWithRandom(user, timestamp, server, random);
    return { response: encode(response.serialize()) };
  },
  zkCallLinkPresent({ publicParams, link, aci, room, context, response, timestamp, randomness }) {
    const params = new zkgroup.GenericServerPublicParams(decode(publicParams));
    const secret = new zkgroup.CallLinkSecretParams(decode(link));
    const user = signal.Aci.parseFromServiceIdString(aci);
    const random = decode(randomness);
    if (context) {
      const credential = new zkgroup.CreateCallLinkCredentialRequestContext(decode(context))
        .receive(new zkgroup.CreateCallLinkCredentialResponse(decode(response)), user, params, new Date(timestamp * 1000));
      return { credential: encode(credential.serialize()), presentation: encode(credential.presentWithRandom(decode(room), user, params, secret, random).serialize()) };
    }
    const credential = new zkgroup.CallLinkAuthCredentialResponse(decode(response)).receive(user, timestamp, params);
    return { credential: encode(credential.serialize()), presentation: encode(credential.presentWithRandom(user, timestamp, params, secret, random).serialize()) };
  },
  zkCallLinkVerify({ secret, link, room, presentation, now }) {
    const server = new zkgroup.GenericServerSecretParams(decode(secret));
    const publicLink = new zkgroup.CallLinkPublicParams(decode(link));
    const time = new Date(now * 1000);
    if (room) {
      new zkgroup.CreateCallLinkCredentialPresentation(decode(presentation)).verify(decode(room), server, publicLink, time);
    } else {
      new zkgroup.CallLinkAuthCredentialPresentation(decode(presentation)).verify(server, publicLink, time);
    }
    return { valid: true };
  },
  zkBackupRequest({ key, aci }) {
    const context = zkgroup.BackupAuthCredentialRequestContext.create(decode(key), aci);
    return { context: encode(context.serialize()), request: encode(context.getRequest().serialize()) };
  },
  zkBackupIssue({ secret, request, redemptionTime, level, type, randomness }) {
    const params = new zkgroup.GenericServerSecretParams(decode(secret));
    const response = new zkgroup.BackupAuthCredentialRequest(decode(request))
      .issueCredentialWithRandom(redemptionTime, level, type, params, decode(randomness));
    return { response: encode(response.serialize()) };
  },
  zkBackupPresent({ publicParams, context, response, redemptionTime, type, randomness }) {
    const params = new zkgroup.GenericServerPublicParams(decode(publicParams));
    const credential = new zkgroup.BackupAuthCredentialRequestContext(decode(context))
      .receive(new zkgroup.BackupAuthCredentialResponse(decode(response)), redemptionTime, type, params);
    return { credential: encode(credential.serialize()), presentation: encode(credential.presentWithRandom(params, decode(randomness)).serialize()) };
  },
  zkBackupVerify({ secret, presentation, now }) {
    new zkgroup.BackupAuthCredentialPresentation(decode(presentation))
      .verify(new zkgroup.GenericServerSecretParams(decode(secret)), new Date(now * 1000));
    return { valid: true };
  },
  zkProfileRequest({ publicParams, aci, key, randomness }) {
    const client = new zkgroup.ClientZkProfileOperations(new zkgroup.ServerPublicParams(decode(publicParams)));
    const context = client.createProfileKeyCredentialRequestContextWithRandom(decode(randomness),
      signal.Aci.parseFromServiceIdString(aci), new zkgroup.ProfileKey(decode(key)));
    return { context: encode(context.serialize()), request: encode(context.getRequest().serialize()) };
  },
  zkProfileIssue({ secret, request, aci, commitment, expiration, randomness }) {
    const server = new zkgroup.ServerZkProfileOperations(new zkgroup.ServerSecretParams(decode(secret)));
    const response = server.issueExpiringProfileKeyCredentialWithRandom(decode(randomness),
      new zkgroup.ProfileKeyCredentialRequest(decode(request)), signal.Aci.parseFromServiceIdString(aci),
      new zkgroup.ProfileKeyCommitment(decode(commitment)), expiration);
    return { response: encode(response.serialize()) };
  },
  zkProfilePresent({ publicParams, group, context, response, now, randomness }) {
    const client = new zkgroup.ClientZkProfileOperations(new zkgroup.ServerPublicParams(decode(publicParams)));
    const credential = client.receiveExpiringProfileKeyCredential(new zkgroup.ProfileKeyCredentialRequestContext(decode(context)),
      new zkgroup.ExpiringProfileKeyCredentialResponse(decode(response)), new Date(now * 1000));
    const presentation = client.createExpiringProfileKeyCredentialPresentationWithRandom(decode(randomness),
      new zkgroup.GroupSecretParams(decode(group)), credential);
    return { credential: encode(credential.serialize()), presentation: encode(presentation.serialize()) };
  },
  zkProfileVerify({ secret, group, presentation, now }) {
    const server = new zkgroup.ServerZkProfileOperations(new zkgroup.ServerSecretParams(decode(secret)));
    server.verifyProfileKeyCredentialPresentation(new zkgroup.GroupPublicParams(decode(group)),
      new zkgroup.ProfileKeyCredentialPresentation(decode(presentation)), new Date(now * 1000));
    return { valid: true };
  },
  zkReceiptRequest({ publicParams, serial, randomness }) {
    const client = new zkgroup.ClientZkReceiptOperations(new zkgroup.ServerPublicParams(decode(publicParams)));
    const context = client.createReceiptCredentialRequestContextWithRandom(decode(randomness), new zkgroup.ReceiptSerial(decode(serial)));
    return { context: encode(context.serialize()), request: encode(context.getRequest().serialize()) };
  },
  zkReceiptIssue({ secret, request, expiration, level, randomness }) {
    const server = new zkgroup.ServerZkReceiptOperations(new zkgroup.ServerSecretParams(decode(secret)));
    const response = server.issueReceiptCredentialWithRandom(decode(randomness), new zkgroup.ReceiptCredentialRequest(decode(request)), expiration, BigInt(level));
    return { response: encode(response.serialize()) };
  },
  zkReceiptPresent({ publicParams, context, response, randomness }) {
    const client = new zkgroup.ClientZkReceiptOperations(new zkgroup.ServerPublicParams(decode(publicParams)));
    const credential = client.receiveReceiptCredential(new zkgroup.ReceiptCredentialRequestContext(decode(context)),
      new zkgroup.ReceiptCredentialResponse(decode(response)));
    const presentation = client.createReceiptCredentialPresentationWithRandom(decode(randomness), credential);
    return { credential: encode(credential.serialize()), presentation: encode(presentation.serialize()) };
  },
  zkReceiptVerify({ secret, presentation }) {
    const server = new zkgroup.ServerZkReceiptOperations(new zkgroup.ServerSecretParams(decode(secret)));
    server.verifyReceiptCredentialPresentation(new zkgroup.ReceiptCredentialPresentation(decode(presentation)));
    return { valid: true };
  },
  zkServerParams({ randomness, secret, publicParams, signature, message }) {
    const server = secret ? new zkgroup.ServerSecretParams(decode(secret)) : zkgroup.ServerSecretParams.generateWithRandom(decode(randomness));
    if (signature) {
      new zkgroup.ServerPublicParams(decode(publicParams)).verifySignature(decode(message), new zkgroup.NotarySignature(decode(signature)));
    }
    return { secret: encode(server.serialize()), publicParams: encode(server.getPublicParams().serialize()),
      signature: encode(server.signWithRandom(decode(randomness), decode(message)).serialize()) };
  },
  zkGenericServerParams({ randomness, secret }) {
    const server = secret ? new zkgroup.GenericServerSecretParams(decode(secret)) : zkgroup.GenericServerSecretParams.generateWithRandom(decode(randomness));
    return { secret: encode(server.serialize()), publicParams: encode(server.getPublicParams().serialize()) };
  },
  zkAuthIssue({ secret, aci, pni, salt, redemptionTime, randomness }) {
    const server = new zkgroup.ServerZkAuthOperations(new zkgroup.ServerSecretParams(decode(secret)));
    const account = signal.Aci.parseFromServiceIdString(aci);
    const random = decode(randomness);
    const response = pni ? server.issueAuthCredentialWithPniZkcWithRandom(random, account, signal.Pni.parseFromServiceIdString(pni), redemptionTime)
      : server.issueAuthCredentialZkcWithoutPniWithRandom(random, account, decode(salt), redemptionTime);
    return { response: encode(response.serialize()) };
  },
  zkAuthPresent({ publicParams, group, aci, pni, salt, redemptionTime, response, randomness }) {
    const client = new zkgroup.ClientZkAuthOperations(new zkgroup.ServerPublicParams(decode(publicParams)));
    const account = signal.Aci.parseFromServiceIdString(aci);
    const issued = new zkgroup.AuthCredentialWithPniResponse(decode(response));
    const credential = pni ? client.receiveAuthCredentialWithPniAsServiceId(account, signal.Pni.parseFromServiceIdString(pni), redemptionTime, issued)
      : client.receiveAuthCredentialWithoutPni(account, decode(salt), redemptionTime, issued);
    const presentation = client.createAuthCredentialWithPniPresentationWithRandom(decode(randomness), new zkgroup.GroupSecretParams(decode(group)), credential);
    return { credential: encode(credential.serialize()), presentation: encode(presentation.serialize()) };
  },
  zkAuthVerify({ secret, group, presentation, now }) {
    const server = new zkgroup.ServerZkAuthOperations(new zkgroup.ServerSecretParams(decode(secret)));
    server.verifyAuthCredentialPresentation(new zkgroup.GroupPublicParams(decode(group)),
      new zkgroup.AuthCredentialPresentation(decode(presentation)), new Date(now * 1000));
    return { valid: true };
  },
  zkGroupDerive({ masterKey }) {
    const secret = zkgroup.GroupSecretParams.deriveFromMasterKey(new zkgroup.GroupMasterKey(decode(masterKey)));
    const publicParams = secret.getPublicParams();
    return { secret: encode(secret.serialize()), publicParams: encode(publicParams.serialize()),
      groupId: encode(publicParams.getGroupIdentifier().serialize()) };
  },
  zkGroupEncrypt({ secret, serviceId, aci, profileKey, blob, randomness }) {
    const cipher = new zkgroup.ClientZkGroupCipher(new zkgroup.GroupSecretParams(decode(secret)));
    const account = signal.Aci.parseFromServiceIdString(aci);
    const key = new zkgroup.ProfileKey(decode(profileKey));
    return { uid: encode(cipher.encryptServiceId(signal.ServiceId.parseFromServiceIdString(serviceId)).serialize()),
      profile: encode(cipher.encryptProfileKey(key, account).serialize()),
      commitment: encode(key.getCommitment(account).serialize()),
      version: encode(key.getProfileKeyVersion(account).getContents()), accessKey: encode(key.deriveAccessKey()),
      blob: encode(cipher.encryptBlobWithRandom(decode(randomness), decode(blob))) };
  },
  zkGroupDecrypt({ secret, uid, aci, profile, blob }) {
    const cipher = new zkgroup.ClientZkGroupCipher(new zkgroup.GroupSecretParams(decode(secret)));
    const account = signal.Aci.parseFromServiceIdString(aci);
    return { serviceId: cipher.decryptServiceId(new zkgroup.UuidCiphertext(decode(uid))).getServiceIdString(),
      profileKey: encode(cipher.decryptProfileKey(new zkgroup.ProfileKeyCiphertext(decode(profile)), account).serialize()),
      blob: encode(cipher.decryptBlob(decode(blob))) };
  },
  ping() {
    return {};
  },

  createParty({ name, registrationId, deviceId, serviceName = name, identityFrom }) {
    if (parties.has(name)) {
      throw new Error(`Party already exists: ${name}`);
    }

    const localAddress = address({ name: serviceName, deviceId });
    const pair = identityFrom == null ? signal.IdentityKeyPair.generate() : party(identityFrom).identity.pair;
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

  curveOperations({ secret, peer, message, signature }) {
    const privateKey = signal.PrivateKey.deserialize(decode(secret));
    const ownPublicKey = privateKey.getPublicKey();
    const data = decode(message);
    return {
      secret: encode(privateKey.serialize()),
      publicKey: encode(ownPublicKey.serialize()),
      agreement: encode(privateKey.agree(publicKey(peer))),
      signature: encode(privateKey.sign(data)),
      valid: ownPublicKey.verify(data, decode(signature)),
    };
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

  createSealedSenderCertificates({ senderUuid, senderE164, deviceId, identityKey, expires, keyId }) {
    const trustRoot = signal.PrivateKey.generate();
    const serverKey = signal.PrivateKey.generate();
    const server = signal.ServerCertificate.new(keyId, serverKey.getPublicKey(), trustRoot);
    const sender = signal.SenderCertificate.new(senderUuid, senderE164, deviceId, publicKey(identityKey),
      expires, server, serverKey);
    return {
      trustRoot: encode(trustRoot.getPublicKey().serialize()),
      server: encode(server.serialize()),
      sender: encode(sender.serialize()),
    };
  },

  validateSealedSenderCertificates({ trustRoot, server, sender, timestamp }) {
    const root = publicKey(trustRoot);
    const serverCert = signal.ServerCertificate.deserialize(decode(server));
    const senderCert = signal.SenderCertificate.deserialize(decode(sender));
    return {
      serverSignature: root.verify(serverCert.certificateData(), serverCert.signature()),
      embeddedServer: encode(senderCert.serverCertificate().serialize()),
      senderValid: senderCert.validate(root, timestamp),
      senderUuid: senderCert.senderUuid(),
      senderE164: senderCert.senderE164(),
      deviceId: senderCert.senderDeviceId(),
      expires: senderCert.expiration(),
      keyId: serverCert.keyId(),
    };
  },

  async sealedSenderEncryptMessage({ name, remoteAddress, plaintext, certificate }) {
    const local = party(name);
    const sender = signal.SenderCertificate.deserialize(decode(certificate));
    return { ciphertext: encode(await signal.sealedSenderEncryptMessage(decode(plaintext), address(remoteAddress),
      sender, local.session, local.identity)) };
  },

  async sealedSenderDecryptMessage({ name, ciphertext, trustRoot, timestamp, localE164 }) {
    const local = party(name);
    const result = await signal.sealedSenderDecryptMessage(decode(ciphertext), publicKey(trustRoot), timestamp,
      localE164, local.address.name(), local.address.deviceId(), local.session, local.identity, local.preKey,
      local.signedPreKey, local.kyberPreKey);
    return {
      plaintext: encode(result.message()),
      senderUuid: result.senderUuid(),
      senderAci: result.senderAci()?.getServiceIdString() ?? null,
      senderE164: result.senderE164(),
      deviceId: result.deviceId(),
    };
  },

  async sealedSenderDecryptToUsmc({ name, ciphertext }) {
    return usmcFields(await signal.sealedSenderDecryptToUsmc(decode(ciphertext), party(name).identity));
  },

  createUsmc({ ciphertext, certificate, contentHint, groupId }) {
    const inner = signal.PlaintextContent.deserialize(decode(ciphertext)).asCiphertextMessage();
    const sender = signal.SenderCertificate.deserialize(decode(certificate));
    return usmcFields(signal.UnidentifiedSenderMessageContent.new(inner, sender, contentHint,
      groupId == null ? null : decode(groupId)));
  },

  async groupEncryptUsmc({ name, distributionId, plaintext, certificate, contentHint, groupId }) {
    const local = party(name);
    const sender = signal.SenderCertificate.deserialize(decode(certificate));
    const inner = await signal.groupEncrypt(local.address, distributionId, local.senderKey, decode(plaintext));
    return usmcFields(signal.UnidentifiedSenderMessageContent.new(inner, sender, contentHint, decode(groupId)));
  },

  parseUsmc({ serialized }) {
    return usmcFields(signal.UnidentifiedSenderMessageContent.deserialize(decode(serialized)));
  },

  async sealedSenderEncryptMultiRecipient({ name, recipients, excludedRecipients, serialized }) {
    const local = party(name);
    const ciphertext = await signal.sealedSenderMultiRecipientEncrypt({
      content: signal.UnidentifiedSenderMessageContent.deserialize(decode(serialized)),
      recipients: recipients.map(address),
      excludedRecipients: excludedRecipients.map(id => signal.ServiceId.parseFromServiceIdString(id)),
      sessionStore: local.session,
      identityStore: local.identity,
    });
    return { ciphertext: encode(ciphertext) };
  },

  fanOutSealedSender({ ciphertext }) {
    const message = new SealedSenderMultiRecipientMessage(decode(ciphertext));
    return {
      recipients: Object.entries(message.recipientsByServiceIdString()).map(([serviceId, recipient]) => ({
        serviceId,
        deviceIds: recipient.deviceIds,
        registrationIds: recipient.registrationIds,
        ciphertext: encode(message.messageForRecipient(recipient)),
      })),
      excluded: message.excludedRecipientServiceIdStrings(),
    };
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
