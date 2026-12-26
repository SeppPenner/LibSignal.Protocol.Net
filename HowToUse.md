# Use the Signal protocol API

Use `LibSignal.Core` for addresses and Curve25519 keys, and `LibSignal.Protocol` for sessions, sender keys, sealed sender and safety numbers. The protocol API takes asynchronous stores. `InMemoryProtocolStore` implements the store interfaces for local use and testing.

## Building a client

Run `dotnet run --project examples/SignalConsoleClient` to see registration,
desktop linking, bidirectional messaging, a sent transcript, attachment
verification and a group send over local HTTPS and WebSocket. The example uses
the public library API with in-memory stores and starts a fresh mock on each run.

### Transport and features

| Workflow | Library entry points |
|---|---|
| Verify a phone number and create an account | `ServiceRegistrationSession`, `RegistrationApiV2`, `PreparedPhoneRegistration` |
| Connect to chat and its service endpoints | `SignalNetwork`, `SignalWebSocket`, `PushServiceSocket`, `SignalGrpcClient` |
| Maintain protocol keys | `KeysApi`, `PreKeyRefreshService` |
| Link and manage a device | `ProvisioningSocket`, `PreparedDeviceLink`, `LinkDeviceApi` |
| Send, decrypt and acknowledge deliveries | `SignalServiceMessageSender`, `SignalServiceMessageReceiver`, `ChatIncomingMessage` |
| Send attachments or sync contacts | `AttachmentUploader`, `CdnUploads`, `DeviceContactsWriter`, `DeviceContactsReader` |
| Read and change groups | `GroupsV2Service`, `GroupsV2Operations`, `DecryptedGroupUtil` |
| Manage profiles, usernames, contact discovery and PIN recovery | `SignalServiceAccountManager`, `ProfileService`, `UsernameApi`, `CdsiV2Service`, `SecureValueRecoveryV2` |
| Sync settings and records | `StorageService`, `SignalStorageManifest`, `SignalStorageRecord` |
| Validate transparency proofs and backups | `ChatKeyTransparency`, `MessageBackup`, `BackupContainer`, `BackupJsonExporter` |
| Exchange Signal base-mode HPKE ciphertexts | `PublicKey.HpkeSeal`, `PrivateKey.HpkeOpen` |

Use the staging or production `SignalEnvironment` for the corresponding service
authorities and trust policies. For a private fixture, pass the mock root through
`SignalTlsPolicy.FromRoots` and configure each client with the loopback authority.
The mock binds only to loopback. Its enclave responder keys are pinned separately
from the TLS root. Its replayed key transparency response uses the captured
verification time and the corresponding Signal verification keys.

### Persistence and threading

Implement `ISignalServiceDataStore` to provide a per-identity
`ISignalServiceAccountDataStore` for the ACI and optional PNI. Persist the
identity keys, registration IDs, remote identity decisions, one-time and
repeated-use prekeys, sessions, sender keys and sender-key distribution state.
Implement `IPreKeyRefreshStateStore` for the counters and rotation metadata.
Store the device credentials, account entropy and profile key separately from
conversation data. Use protected storage for secrets and retain the original
outgoing content and timestamp for `ResendForRetryAsync`.

Share one account store instance between the sender and receiver, or give them
the same `ISignalSessionLock` when you supply separate store adapters. Run one
delivery reader per authenticated connection. Commit the decrypted message or
sync update to the application database before calling its acknowledgement.
Persist CDSI tokens in the supplied callback before acknowledgement. Persist
the SVR2 exposure session in the PIN backup callback so it can be resumed
after a restart.

The application owns the durable inbox and outbox, attachment cache, storage
conflict resolution, group state, identity approval, notification policy and
the UI. Route network and crypto work off the UI thread, marshal application
state updates to the UI dispatcher, and cancel background readers during
shutdown. Use the same stores across reconnects and handle prekey rotation,
device changes, message retry and disappearing-message expiry as background work.

## Read Signal service protobufs

Use the service protobufs to encode and decode messages using the Signal-Android v8.40.2 schema. Google.Protobuf retains unknown fields when a parsed message is serialized again.

```csharp
using Google.Protobuf;
using LibSignal.Service.Proto;

var content = Content.Parser.ParseFrom(decryptedMessageBytes);
if (content.DataMessage is { HasBody: true } message)
    Console.WriteLine(message.Body);

byte[] serialized = content.ToByteArray();
```

When working with a data message, use `SignalServiceDataMessage.FromProto(content.DataMessage)` to read its attachments, mentions, quote and other payloads. Call `ToProto()` to serialize a model. Supply a resolver for local attachment streams to map them to uploaded pointers.

Use `SignalServiceCipher` with the local account and device's protocol store to encrypt or open service envelopes. It returns `ChatDeviceMessage` for `LibSignal.Net` and supplies decrypted envelope metadata for receive processing. Pass the configured sender certificate trust roots when receiving sealed envelopes and check the returned content with `EnvelopeContentValidator.Validate` before using it.

## Encrypt a legacy profile

```csharp
using LibSignal.Service.Crypto;

var cipher = new ProfileCipher(profileKey);
byte[] encryptedName = cipher.EncryptName(givenName + "\0" + familyName);
string decodedName = cipher.DecryptString(encryptedName);
byte[] encryptedAbout = cipher.EncryptAbout(about);
```

Use `ProfileCipherOutputStream` to encrypt an avatar and finalize its authentication tag on disposal. `ProfileCipherInputStream` authenticates and buffers the complete avatar before exposing its plaintext.

## Encrypt and open an attachment

```csharp
using System.Security.Cryptography;
using LibSignal.Service.Crypto;

byte[] key = RandomNumberGenerator.GetBytes(64);
long length = plaintext.Length;
using var padded = new PaddingInputStream(plaintext, length, leaveOpen: true);
using var encrypted = new MemoryStream();
var output = new AttachmentCipherOutputStream(encrypted, key, leaveOpen: true);
using (output)
    padded.CopyTo(output);

var integrity = new AttachmentCipherInputStream.IntegrityCheck(output.TransmittedDigest!.Value.Span);
encrypted.Position = 0;
using var decoded = AttachmentCipherInputStream.CreateForAttachment(encrypted, encrypted.Length, length, key, integrity);
decoded.CopyTo(destination);
```

Supply a separate digest stream and a chunk size on encryption to generate incremental MACs. On decryption, pass the concatenated incremental MACs and the same chunk size. Read to the end to validate the final authentication data and any supplied plaintext hash. Use the archive and sticker entry points for their respective ciphertext formats.

## Send authenticated service requests

Use separate chat sockets for device-authenticated requests and sealed sender requests. For Android-compatible usernames, `CredentialsProvider` omits the device suffix for the primary device.

```csharp
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Keys;
using LibSignal.Service.WebSocket;

var network = new SignalNetwork(environment);
var chatOptions = new ChatConnectionOptions
{
    Credentials = deviceCredentials,
    ReceiveStories = true
};
await using var identified = SignalWebSocket.Create(network, chatOptions);
await using var unidentified = SignalWebSocket.Create(network);
using var authenticatedGrpc = network.CreateGrpcClient(chatOptions);

var account = new AccountApi(identified, authenticatedGrpc);
var who = await account.WhoAmIAsync(cancellationToken);
var keys = new KeysApi(identified, unidentified);
PreKeyCounts counts = await keys.GetPreKeyCountsAsync(ServiceIdKind.Aci, cancellationToken);
```

Call `ConnectAsync` before reading deliveries. Use `ReadDeliveriesAsync` to stream raw events or `ReadMessageBatchAsync` to decode batches of envelopes from the existing connection. Acknowledge each `ChatIncomingMessage` through its `AcknowledgeAsync` callback. If its delivering connection closes, the acknowledgement fails with `IOException`, even after a new connection opens. The stream reports `ChatQueueEmpty`, and the batching method returns false at that point. When you configure an idle timeout, use a named keepalive token to hold the connection open while the application needs it.

`MessageApi` sends the ciphertexts from `SignalServiceCipher`. Provide sealed sender authorization on individual anonymous sends. Pass separately prepared identified ciphertexts as `authenticatedFallback` to retry an anonymous HTTP 401 on the identified socket. Use a group-send token or story authorization for multi-recipient envelopes.

### Map service failures

Service methods return `Task` or `Task<T>`. Capture the outcome as a value when the caller needs to branch on failure.

```csharp
var result = await NetworkResult<WhoAmIResponse>.CaptureAsync(account.WhoAmIAsync, cancellationToken);
if (result is NetworkResult<WhoAmIResponse>.StatusCodeError { Error.StatusCode: 429 } rateLimited)
    Console.WriteLine(rateLimited.Error.RetryAfterSeconds);
```

| Android result | C# outcome |
|---|---|
| `Success` | Returned value or completed task |
| `StatusCodeError` | `ServiceStatusException` with the status, case-insensitive headers, and body |
| `NetworkError` | Transport or timeout exception |
| `ApplicationError` | `MalformedServiceResponseException` or a parser exception |

Use the status and the endpoint together. A message send's HTTP 409 carries `MismatchedDevices`, and a storage write's HTTP 409 reports a manifest conflict. Read applicable JSON error payloads with `ReadJson<T>()`. `RegistrationStatusException` and `GroupStatusException` also report endpoint-specific reasons. The gRPC and enclave APIs retain their typed `LibSignal.Net` exceptions. Cancellation propagates through the task. Use `Map` and `ThenAsync` for success-only transformations and C# pattern matching for failure handling.

Use `FromFetchAsync` when a caller-supplied fetch can also throw application exceptions that should become result values. Register `RunOnStatusCodeError` and `RunOnApplicationError` before a transformation to observe matching failures in the resulting chain. Use `RunIfSuccessful` to observe the successful value at the current step.

When a verification-session creation response supplies a phone number correction, catch `PhoneNumberNormalizationException` to read `OriginalNumber` and `NormalizedNumber`. The exception also carries the original status, headers and body.

## Send and process service messages

```csharp
using LibSignal.Service;
using LibSignal.Service.Messages;

var account = new InMemorySignalServiceAccountDataStore(identityKeyPair, registrationId);
var stores = new InMemorySignalServiceDataStore(localAci, account);
var sender = new SignalServiceMessageSender(stores, deviceId, messageApi, keysApi, attachmentUploader);
var receiver = new SignalServiceMessageReceiver(stores, deviceId, trustedSenderCertificateRoots);

var sendResult = await sender.SendDataAsync(recipient, new SignalServiceDataMessage
{
    Timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
    Body = "Hello"
}, cancellationToken: cancellationToken);

if (EnvelopeResponse.FromDelivery(incoming) is EnvelopeResponse.Parsed parsed)
{
    var received = await receiver.ReceiveAsync(parsed, cancellationToken);
    // Persist the processing result before acknowledging through the original delivery.
}
```

Implement `ISignalServiceAccountDataStore` and `ISignalServiceDataStore` to persist
protocol state across restarts. Supply a separate store for the PNI when the account
has one. Use the same stores and session lock for sending and receiving on a device.

## Access storage, groups, and CDNs

Use the storage client with a storage root key derived from the account's `SvrKey`.
It fetches authorization through the existing storage API and uses the manifest's
record key material to decrypt its records.

```csharp
using LibSignal.Service.Storage;

var storage = new StorageService(storageApi, StorageKey.FromSvrKey(accountMasterKey));
var manifest = await storage.GetManifestAsync(cancellationToken);
if (manifest is not null)
{
    var records = await storage.ReadRecordsAsync(manifest.StorageIds, manifest.RecordIkm, cancellationToken);
    foreach (var record in records)
    {
        if (record.GetTypedRecord() is SignalContactRecord contact)
            Console.WriteLine(contact.Proto.GetAci());
    }
}
```

Keep opaque identifiers when writing a new manifest. Use `SignalContactRecord.NewBuilder`
with bytes from `SerializeUnknownFields` when rebuilding a contact from app data.

Build separate reusable HTTPS clients for the Signal REST authority, storage service, and each CDN. `SignalNetwork.CreateHttpClient` applies your environment's TLS trust and routing policies. The caller owns the clients passed to `PushServiceSocket`.

The default `ProxyRouteOrder.ProxyOnly` sends service connections through the configured proxy. Set `ProxyRouteOrder.DirectThenProxy` or `ProxyRouteOrder.ProxyThenDirect` to offer direct connections as well. Each mode offers a complete set of routes in the requested order.

`CdnUploads` sends the signed upload location's path and query through the configured CDN client. Upload forms may supply an absolute HTTP or HTTPS location or a relative path.

```csharp
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Messages;
using LibSignal.Service.Storage;

var endpoints = ServiceEndpoints.Production;
using var rest = network.CreateHttpClient(endpoints.Service);
using var storageHttp = network.CreateHttpClient(endpoints.Storage);
using var cdn0 = network.CreateHttpClient(endpoints.Cdns[0]);
using var cdn2 = network.CreateHttpClient(endpoints.Cdns[2]);
using var cdn3 = network.CreateHttpClient(endpoints.Cdns[3]);
var push = new PushServiceSocket(rest, storageHttp,
    new Dictionary<uint, HttpClient> { [0] = cdn0, [2] = cdn2, [3] = cdn3 },
    credentialsProvider.GetRestCredentials);

var storage = new StorageServiceApi(identified, push);
string storageAuthorization = await storage.GetAuthAsync(cancellationToken);
var latest = await storage.GetManifestAsync(storageAuthorization, cancellationToken);

var groups = new GroupsV2Api(identified, push);
var groupAuthorization = GroupsV2AuthorizationString.Create(group, publicParams, credential);
var groupResponse = await groups.GetGroupAsync(groupAuthorization, cancellationToken);

var uploads = new AttachmentUploader(identified, new CdnUploads(push));
var uploaded = await uploads.UploadAsync(localAttachment, attachmentKey, incremental: true,
    cancellationToken: cancellationToken);
```

The storage API works with encrypted manifest and record protobufs. The groups API works with encrypted group states and changes. Build group Basic authorization from a verified group credential. Use `ContentRange` and `NextRevision` to advance a paginated group history.

The attachment uploader prepares one authenticated ciphertext and computes its digest before sending it. Persist the resume metadata through `saveResumeState` to continue a transfer later. Resume with the same original attachment and the saved key and IV. CDN 2 reports offsets with an inclusive byte range, and CDN 3 reports them with `Upload-Offset`. Downloads with an existing prefix validate the response range before writing to the destination.

Use `RegistrationApi` for the Android HTTPS verification and registration paths. `LinkDeviceApi` exposes device management and archive transfer coordination. `ProvisioningSocket` supports the Android provisional WebSocket, and its post-quantum entry point uses the gRPC provisioning stream. Use `ArchiveApi` to obtain and verify backup credentials and operate on their archives.

## Create or refresh a donation subscriber

Construct `DonationsApi` with an authenticated service WebSocket for permit issuance and redemption and an anonymous WebSocket for payment requests. Supply a `DonationPermitProvider` that obtains a fresh permit and returns a `NetworkResult<string>`.

```csharp
using LibSignal.Service.Payments;

var payments = new DonationsApi(authenticatedSocket, anonymousSocket);
var donations = new DonationsService(payments, permitProvider);
SubscriberId subscriber = SubscriberId.Generate();
await donations.CreateSubscriberAsync(subscriber, cancellationToken);

ActiveSubscription subscription = await payments.GetSubscriptionAsync(subscriber, cancellationToken);
await payments.PutSubscriptionAsync(subscriber, cancellationToken);
```

Persist the subscriber identifier after creation with `subscriber.Serialize()` and recover it with `SubscriberId.Parse`. For a subscription level change, call `IdempotencyKey.Generate()` once per user action and reuse the serialized key on retries.

Use `MobileCoin.ParseAmount` and `ToAmountString` for plain decimal amounts in backup payment records. Use `Serialize` and `Parse` with the stored `MOB:` picomob representation. `ToUInt64` checks that the amount fits the unsigned transaction field.

## Sanitize an MP4 attachment

```csharp
using LibSignal.Media;

using var video = File.OpenRead(videoPath);
SanitizedMp4 result = Mp4Sanitizer.Sanitize(video);
```

When `result.Metadata` contains replacement bytes, write them first and append exactly `result.Data.Length` bytes from `result.Data.Offset` in the original file. When the metadata is null, use the full original file.

For WebP, call `WebpSanitizer.Sanitize(stream)` and reuse the original bytes after validation succeeds. Rewind a seekable input before encrypting it.

To prepare a local attachment for upload, pass it to `AttachmentPreparation.EncryptForUpload`. It sanitizes MP4 and WebP before applying attachment padding and encryption. Use the returned plaintext size and digest when creating the attachment pointer.

Use `DeviceContactsWriter` to write the linked-device contact payload and `DeviceContactsReader` to parse it. Read a contact's avatar before advancing to the next contact. The reader skips unread avatar bytes as it advances.

## Validate and inspect a message backup

```csharp
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.MessageBackup;

var entropy = AccountEntropyPool.Parse(recoverySecret);
var aci = new Aci(accountUuid);
var key = MessageBackupKey.Derive(entropy, aci, forwardSecrecyToken);
using var container = File.OpenRead(backupPath);

var result = MessageBackup.Validate(container, key, BackupPurpose.RemoteBackup);
if (result.Error is { } error)
    throw error;

foreach (var field in result.UnknownFields)
    Console.WriteLine(field);

container.Position = 0;
using var frames = BackupContainer.Open(container, key);
string comparableJson = ComparableBackup.Read(frames, BackupPurpose.RemoteBackup).Json;
```

Omit the forward secrecy token for legacy backups. The overload accepting a `BackupKey` and backup ID supports local backups created with a different ACI. Choose `DeviceTransfer`, `RemoteBackup`, or `TakeoutExport` to match how the backup was created.

The stream overloads read from the current position through EOF and leave the input open. They authenticate a temporary file containing the encrypted bytes before opening the first gzip member. Disposing the frame stream deletes that file.

Use `BackupFrames.Write` to write a header and frames, then pass the length-delimited stream to `BackupContainer.Encrypt`. Include one account frame and a Self recipient for a complete backup. Supply the forward secrecy metadata for the modern container format. `LibSignal.MessageBackup.Json.BackupJsonExporter` sanitizes keys and disappearing content from a takeout export. Comparable JSON contains private backup data. Its `backup_level` field uses the validated numeric tier when present.

## Handle messaging follow-up

When a send throws `LinkedDeviceSyncException`, use `RecipientResults` to record
the delivery outcomes and `SyncFailure` to inspect the failed linked-device
request. Call `RetrySyncAsync` on the exception to retry that request independently.

When `ReceiveAsync` returns `Undecryptable`, a populated `RetryReceipt` can be
sent to the source device. Schedule the account maintenance indicated by
`FollowUp`. `RotatePniPreKeys` requests a forced PNI rotation, and
`ResetLinkedDeviceSession` identifies the linked device through `Metadata`.

Set `SignalServiceAttachmentStream.IsFastStart` for fast-start attachments to
include an incremental MAC in the sent pointer. Call
`AttachmentUploader.CreateResumableUploadSpecAsync` to allocate and persist an
upload before sending any ciphertext.

`GroupMessageService.SendAsync` routes V2 group and story payloads using the
endorsements and sender-key rotation supplied by `IGroupMessageSendState`.
Pass the returned results to `SentTranscripts.ForMessage` to build a V2 sync
transcript. For a story recipient update, use `SentTranscripts.ForStory`.

## Manage profile and archive state

Use `ProfileRepository.FetchProfilesAsync` for batches of legacy profile
lookups. It returns successful profiles, unregistered accounts and work that
can be retried. `ProfileServiceV2` coordinates profile reads and writes over
gRPC, avatar actions and conditional badge retrieval.

Implement `IArchiveCacheStore` to persist backup initialization, credential
batches and CDN read credentials for an account. Use
`ArchiveService.RefreshServiceCredentialsIfNecessaryAsync` from your
background schedule and `GetMessageBackupFileLocationAsync` to resolve the
message archive and its CDN credentials.

## Provision a secondary device

After obtaining and displaying the provisioning QR code, use
`PreparedDeviceLink.ReceiveAsync` to wait for the provision message and generate the
secondary's own registration IDs and prekeys. Persist the prepared device material
before calling `RegisterAsync`. In-memory clients can call `CreateStoresAsync`
after the service assigns the device ID.

On the primary, call the `SignalServiceAccountManager.AddDeviceAsync` overload
that takes the account store. After the provisioning request succeeds, it marks
the account as multi-device. For hybrid provisioning, persist
`PreparedDeviceLink.LinkingSecretsBlob` on the secondary. On the primary, call
`AppendLinkingSecrets` on the returned `PendingLinkedDevice.EncryptedMessage`
with the existing blob and persist the result.

For primary phone registration, call `ServiceRegistrationSession.StartAsync`, submit
any requested challenge, then call `RequestCodeAsync` and `VerifyCodeAsync`.
Save the output of `PreparedPhoneRegistration.Generate` before calling
`RegisterAsync`. A successful response supplies the service-assigned ACI and PNI.
Use `StartOrResumeAsync` when you have a saved verification session.
`PreparedPhoneRegistration.RegisterWithRecoveryAsync` uses a recovery password
and accepts an optional SVR key for registration lock.

For a number change, call the primary device's
`SignalServiceAccountManager.ChangeNumberAsync` with a verification session ID or
registration recovery password and an `INumberChangeStore`. Save the pending
private identity and prekeys before sending the request. In `CommitAsync`, install
the replacement PNI store and registered prekeys, save the number, and clear the
pending attempt in the same transaction. On restart, call
`ReconcileNumberChangeAsync` to verify any saved attempt with the service.

On linked devices, pass authenticated receive results to `LinkedNumberChange.Read`
with the most recent applied sync server timestamp. Persist the returned timestamp
with the new PNI and request PNI rotation through `RefreshPreKeysAsync`.

For link and sync, generate a key with `LinkedDeviceTransfer.GenerateArchiveKey`
and put its serialized bytes in `ProvisioningAccount.EphemeralBackupKey`. After
the secondary registers, call `PublishArchiveAsync` with that key and a stream of
length-delimited backup frames. Publication retries transient network failures after upload. The secondary uses `WaitForArchiveAsync` and
`OpenArchiveAsync` to validate and open the frame stream before importing it.
The downloaded archive is held in an encrypted temporary file until the frame
stream is disposed.

Use `AccountUsernameLink.ToUrl` to share a confirmed username link. To open one,
parse it with `UsernameLinkComponents.Parse` and call `ResolveUsernameLinkAsync`
with an anonymous `UsernameApi` configured on the account manager.

The secondary uploads its v2 public key and puts the key hash and preshared key in its QR code. The primary checks the downloaded public key against that QR code hash before encrypting its serialized provisioning message.

```csharp
using LibSignal.Provisioning;

using var secondary = ProvisioningCipherV2.Generate(ProvisioningType.Link);
byte[] uploadedKey = secondary.GetPublicKey();
byte[] qrHash = secondary.GetPublicKeyHash();
byte[] qrPsk = secondary.GetPresharedKey();

if (!ProvisioningCipherV2.PublicKeyHashMatches(uploadedKey, qrHash))
    throw new System.Security.Cryptography.CryptographicException("Provisioning public key mismatch.");

byte[] serializedMessage = GetSerializedProvisionMessage();
var encrypted = ProvisioningCipherV2.Encrypt(uploadedKey, qrPsk, serializedMessage, ProvisioningType.Link);
var received = secondary.Decrypt(encrypted.Envelope);
```

The sender and receiver derive the same `ProvisionTimeSecret` and `SecondaryUid`. The receive state is consumed after one decryption attempt. Use `ProvisioningType.Rereg` for re-registration or `ProvisioningCipherV1` for the legacy envelope. For device transfer, call `DeviceTransferCertificates.CreateRsaPrivateKey(4096)` and pass the result to `DeviceTransferCertificates.CreateSelfSignedCertificate` with the device name and validity in days.

## Connect to a Signal service

Select the environment before opening a connection. Pass your device's ACI, device ID and password for authenticated chat. Omit the credentials to use anonymous endpoints.

```csharp
using LibSignal.Core;
using LibSignal.Net;

var network = new SignalNetwork(SignalEnvironment.Production);
await using var chat = await network.ConnectChatAsync(new ChatConnectionOptions
{
    Credentials = SignalCredentials.ForDevice(aci, new DeviceId(1), devicePassword),
    ReceiveStories = true,
});

await foreach (ChatEvent item in chat.ReadEventsAsync(cancellationToken))
{
    if (item is ChatIncomingMessage delivery)
    {
        await StoreEnvelopeAsync(delivery.Envelope, cancellationToken);
        await delivery.AcknowledgeAsync(200, cancellationToken);
    }
}
```

`SendMessageAsync` accepts per-device ciphertexts. Double Ratchet and prekey messages can share a batch. Send plaintext decryption error envelopes in their own batch. Use an unauthenticated connection with `SendSealedMessageAsync` or `SendMultiRecipientMessageAsync` for sealed sender. A `ChatDeviceMismatchException` reports missing, extra and stale devices whose sessions need attention. Observe `Completion` for disconnects and call `ReconnectAsync` to open a new connection.

Typed chat operations throw `InvalidOperationException` on a connection with the wrong authentication mode. Open an anonymous connection for account existence, username lookup and backup upload forms. Use an authenticated connection for identified messages, sent sync and attachment upload forms.

Low-level readers can handle additional server requests through `ChatServerRequest`. Inspect the method, path and payload, then call `RespondAsync` once with the status for that request.

Keep the event reader active. If its buffer fills, the WebSocket waits for the reader to drain events. Socket termination during a request reports `ChatDisconnectedException`, which preserves a transport cause when available.

Use `RegistrationService` to create or resume a phone verification session, respond to challenges, request or submit a code, and install identity keys through `RegisterAccountAsync`. If a request returns `RegistrationException`, its `Session` property carries the recovered state when the service includes it.

Use `AccountRegistrationMethod.RedeemReceipt` to register without a phone number and `RecoverAccount` to recover by ACI. Both methods require a recovery password. Recovery by ACI generates the temporary signed PNI material when the caller omits it. Registration allows 30 seconds for an in-flight request after connection establishment and closes an idle connection after 90 seconds.

Registration reconnects and resends after ordinary socket loss. A request deadline surfaces as `TimeoutException`.

Use `ChatDiagnostics` to mask chat identifiers in application logs. Reserve `FormatPublicBytes` for explicitly public data.

`ChatResponse.GetHeaderValues` reads a header case-insensitively and preserves repeated values in wire order. On a failed upgrade, `SignalUpgradeException` exposes the HTTP status, response receipt time and any confirmed retry delay. A route that disconnects during the upgrade gives the remaining routes a chance to connect.

Set `SignalNetworkOptions.WebSocketIdle` when you need separate deadlines for client inactivity, peer inactivity and disconnecting a silent peer. These deadlines use the configured `TimeProvider`. A message from the peer resets its idle deadline. Sending a message only resets the local idle deadline.

For legacy profile requests, `ProfileAndCredential.CredentialRequested` records the requested mode even when the response has no usable credential. An invalid proof in a decoded credential returns an error. On a send with HTTP 428, use `ProofRequiredResponse.RecognizedOptions` to choose among the supported proof challenges.

`SignalServiceMessageSender.SendSyncAsync` uses urgent delivery for reads, contacts and keys requests, and attachment backfill requests by default. Pass `urgent` explicitly when you need to override the payload's priority.

`GroupsV2Service.GetCredentialMapsAsync` returns the decoded group and call-link credential responses indexed by redemption day. Verify the selected credential before using it. `SecureValueRecoveryV2.ResumeLegacyPinChangeAsync` accepts the Android JSON for a pending PIN change and resumes exposure when the saved PIN and key match an uploaded backup. The legacy JSON contains private PIN and key material.

Use `ChatKeyTransparency` with an unauthenticated connection and the same environment's `KeyTransparency` verifier. Call `CheckAsync` with the account identifiers and expected identity key. Persist the returned account and distinguished tree head for the next check. WebSocket and gRPC permission denials surface as `ChatResponseException` with `Kind` set to `Unexpected`. Direct `MonitorAsync` can read older records with empty search keys and fills in the verified identifiers.

Use `CreateGrpcClient` for the HTTP/2 APIs. The generated protobuf service descriptors work with `CallAsync` and `CallServerStreamingAsync`.

A server-streaming call can yield successful replies before throwing for a final gRPC status. Handle `SignalGrpcException` around the enumeration and use `RetryAfterSeconds` when the service includes a retry delay. A constraint failure may list the affected protobuf fields in the exception message.

Use `SignalNetwork.SetIpv6Enabled` to change IPv6 use for new route lookups. A DNS request already in flight keeps the policy it started with.

Forward platform network changes to `SignalNetwork.NotifyNetworkChanged` or use `ChatConnection.NotifyNetworkChangedAsync` to probe idle chat. Notifications within one second of startup or the last accepted change are coalesced.

## Look up contacts over an enclave connection

The selected environment supplies the SGX measurements and Raft policies. The live transport verifies the first server message and completes the hybrid Noise handshake. Pass the credentials issued for the enclave service.

```csharp
using LibSignal.Core;
using LibSignal.Net;

var network = new SignalNetwork(SignalEnvironment.Production);
await using var cdsi = await network.ConnectCdsiAsync(new EnclaveAuth(username, password));
byte[] updatedToken = await cdsi.SendRequestAsync(
    new CdsiLookupRequest([E164.Parse("+12025550123")], [], []));
SaveLookupToken(updatedToken);
CdsiLookupResponse contacts = await cdsi.CollectAsync();
```

Use `SecureValueRecoveryV2` with a `SignalNetwork` for account PIN backup, restore, and deletion across the configured SVR2 rotation. Persist the bytes from `Svr2BackupSession.Serialize()` and call `ResumeAsync` to finish a pending exposure. For individual enclave operations, use `ConnectSvr2Async` and resume a pending session with `FinishAsync`.

`CreateSvrbClient` returns the current SVRB backends in environment order. Pass the first backend to `SvrbBackupChain.CreateNew` and pass the list to chain store, restore, and removal. Store the recovery metadata with the backup file and persist the returned private chain state locally after the upload succeeds. Custom enclave connections can implement `IEnclaveTransport`.

## Publish a prekey bundle and start a session

A device keeps its identity key pair, registration ID, and private prekey records in its local store. A remote party receives the public `PreKeyBundle`. The two signatures in the bundle authenticate the serialized Curve25519 and KEM public keys with the publishing device's identity key.

```csharp
using System;
using System.Text;
using LibSignal.Core;
using LibSignal.Protocol;

var alice = new Aci(Guid.NewGuid()).ToServiceId().ToProtocolAddress(new DeviceId(1));
var bob = new Aci(Guid.NewGuid()).ToServiceId().ToProtocolAddress(new DeviceId(1));
var aliceIdentity = IdentityKeyPair.Generate();
var bobIdentity = IdentityKeyPair.Generate();
const uint bobRegistrationId = 2002;
var aliceStore = new InMemoryProtocolStore(aliceIdentity, 1001);
var bobStore = new InMemoryProtocolStore(bobIdentity, bobRegistrationId);

var now = DateTimeOffset.UtcNow;
var timestamp = Timestamp.FromDateTimeOffset(now);
var oneTime = new PreKeyRecord(11, KeyPair.Generate());
var signedPair = KeyPair.Generate();
var signed = new SignedPreKeyRecord(21, timestamp, signedPair,
    bobIdentity.PrivateKey.CalculateSignature(signedPair.PublicKey.Serialize()));
var kyber = KyberPreKeyRecord.Generate(KemKeyType.Kyber1024, 31, bobIdentity.PrivateKey);

await bobStore.SavePreKeyAsync(oneTime.Id, oneTime);
await bobStore.SaveSignedPreKeyAsync(signed.Id, signed);
await bobStore.SaveKyberPreKeyAsync(kyber.Id, kyber);

var bundle = new PreKeyBundle(bobRegistrationId, bob.DeviceId, (oneTime.Id, oneTime.PublicKey),
    signed.Id, signed.PublicKey, signed.Signature.Span,
    kyber.Id, kyber.PublicKey, kyber.Signature.Span, bobIdentity.IdentityKey);

await SessionCipher.InitiateSessionAsync(bob, alice, aliceStore, bundle, now);
```

## Exchange session messages

Send the `MessageType` value along with the serialized payload. The receiver supplies the known sender and local addresses. The first message carries a prekey envelope. The first valid reply acknowledges the session, and the sender then emits regular Signal messages.

```csharp
CiphertextMessage outgoing = await SessionCipher.EncryptAsync(
    Encoding.UTF8.GetBytes("Hello, Bob"), bob, alice, aliceStore, DateTimeOffset.UtcNow);

byte[] wireBytes = outgoing.Serialize();
CiphertextMessage incoming = CiphertextMessage.Deserialize(outgoing.MessageType, wireBytes);
byte[] recovered = await SessionCipher.DecryptAsync(incoming, alice, bob, bobStore);
Console.WriteLine(Encoding.UTF8.GetString(recovered));
```

A client with durable storage can implement `IProtocolStore` or pass separate session, identity and prekey stores. Persist `SessionRecord.Serialize()` and load a detached record with `SessionRecord.Deserialize()`. Persist identity and prekey records using their corresponding serialization methods. The identity store controls trust for sending and receiving. The in-memory implementation trusts a key on first use and requires the stored key for subsequent messages.

When a new inbound session succeeds, the protocol calls `MarkKyberPreKeyUsedAsync` before saving the session. A one-time KEM prekey can be deleted at that point. A last-resort prekey needs a persistent replay check keyed by the KEM prekey ID, signed Curve25519 prekey ID, and initiator base key. The in-memory KEM store treats its keys as last-resort keys. The protocol removes the consumed one-time Curve25519 prekey after authentication.

## Exchange group messages

Distribute the sender key message to the recipients through authenticated individual sessions. Each group message carries the distribution UUID and chain ID needed by the receiver.

```csharp
Guid distributionId = Guid.NewGuid();
var distribution = await GroupCipher.CreateDistributionAsync(alice, distributionId, aliceStore);
var receivedDistribution = SenderKeyDistributionMessage.Deserialize(distribution.Serialize());
await GroupCipher.ProcessDistributionAsync(alice, receivedDistribution, bobStore);

var groupMessage = await GroupCipher.EncryptAsync(
    aliceStore, alice, distributionId, Encoding.UTF8.GetBytes("Hello, group"));
byte[] groupPlaintext = await GroupCipher.DecryptAsync(groupMessage.Serialize(), bobStore, alice);
```

## Seal session and group messages

Use the sender certificate issued for the local identity and device. The recipient validates the chain against a trust root configured by the client. This example continues the session above, using `senderCertificateBytes` from the issuer and the client's `trustedRootPublicKeyBytes`.

```csharp
var senderCertificate = SenderCertificate.Deserialize(senderCertificateBytes);
var trustRoot = PublicKey.Deserialize(trustedRootPublicKeyBytes);

byte[] sealedMessage = await SealedSender.EncryptAsync(bob, senderCertificate,
    Encoding.UTF8.GetBytes("Hello, Bob"), aliceStore, DateTimeOffset.UtcNow);

var receivedAt = Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow);
var result = await SealedSender.DecryptAsync(sealedMessage, trustRoot, receivedAt, null, bob, bobStore);
Console.WriteLine(Encoding.UTF8.GetString(result.Message));
```

For v2 group sends, pair each destination address with its active session record and keep devices of the same account adjacent in the list. Pass the application-provided `groupId` and any excluded service IDs when building the SentMessage. The server fans out the message, supplying the same ReceivedMessage to every targeted device of an account.

```csharp
var nextGroupMessage = await GroupCipher.EncryptAsync(
    aliceStore, alice, distributionId, Encoding.UTF8.GetBytes("Hello again, group"));
var content = UnidentifiedSenderMessageContent.Create(
    nextGroupMessage, senderCertificate, ContentHint.Implicit, groupId);
ProtocolAddress[] destinations = [bob];
byte[] sent = await SealedSender.EncryptMultiRecipientAsync(destinations,
    aliceStore.SessionStore.LoadExistingSessions(destinations), [], content, aliceStore);

var parsed = SealedSenderV2SentMessage.Parse(sent);
var recipient = parsed.Recipients[ServiceId.Parse(bob.Name)!.Value];
byte[] delivered = parsed.GetReceivedMessage(recipient);

var opened = await SealedSender.DecryptToUsmcAsync(delivered, bobStore);
if (!opened.SenderCertificate.Validate(trustRoot, Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow)))
    throw new InvalidOperationException("The sender certificate is invalid.");

var verifiedSender = new ProtocolAddress(opened.SenderCertificate.SenderUuid, opened.SenderCertificate.SenderDeviceId);
byte[] openedGroupMessage = await GroupCipher.DecryptAsync(opened.GetContents(), bobStore, verifiedSender);
```

## Compare safety numbers

Use the stable identifier bytes associated with each identity. For ACI-based v2 safety numbers, use the big-endian ACI UUID bytes.

```csharp
var aliceId = Aci.Parse(alice.Name)!.Value.ToBinary();
var bobId = Aci.Parse(bob.Name)!.Value.ToBinary();
var fingerprint = Fingerprint.Create(2, 5200, aliceId, aliceIdentity.IdentityKey,
    bobId, bobIdentity.IdentityKey);
Console.WriteLine(fingerprint.Display);
byte[] qrPayload = fingerprint.Scannable.Serialize();
```

Use `fingerprint.Scannable.Compare(peerQrPayload)` to compare a scanned fingerprint with the local and remote roles reversed.

## Encrypt group attributes

The service-level `GroupsV2Operations.ForGroup` builds and decrypts group changes
using the group's secret parameters. Use `GroupsV2Service` to obtain group
authorization, fetch snapshots and history, and submit changes through
`GroupsV2Api`. Apply a verified change to a local snapshot with
`DecryptedGroupUtil.Apply`, which checks revision continuity.

Group members derive the same parameters from their shared master key. The server receives the public parameters and ciphertexts. Keep the master key and secret parameters in client storage.

```csharp
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.ZkGroup;

var group = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(groupMasterKeyBytes));
var member = new Aci(memberUuid);
var profileKey = new ProfileKey(memberProfileKeyBytes);

byte[] groupPublicBytes = group.GetPublicParams().Serialize();
byte[] encryptedMember = group.EncryptServiceId(member.ToServiceId()).Serialize();
byte[] encryptedProfileKey = group.EncryptProfileKey(profileKey, member).Serialize();

var recoveredMember = group.DecryptServiceId(UuidCiphertext.Deserialize(encryptedMember));
var recoveredProfileKey = group.DecryptProfileKey(ProfileKeyCiphertext.Deserialize(encryptedProfileKey), member);
```

## Present a group authentication credential

Use the redemption day issued by the server, in Unix epoch seconds. Supply 32 fresh random bytes when creating each presentation. The server verifies against the group's public parameters and its current time.

```csharp
var publicParams = ServerPublicParams.Deserialize(serverPublicBytes);
var response = AuthCredentialWithPniResponse.Deserialize(responseBytes);
var credential = response.Receive(publicParams, accountAci, accountPni, redemptionDay);
byte[] presentation = credential.Present(publicParams, group, RandomNumberGenerator.GetBytes(32)).Serialize();

// On the verifying server
bool verified = AuthCredentialPresentation.Deserialize(presentation).Verify(
    serverSecretParams, GroupPublicParams.Deserialize(groupPublicBytes), nowInUnixSeconds);
```

## Derive account keys and create a username link

```csharp
using LibSignal.AccountKeys;
using LibSignal.Usernames;

var accountSecrets = AccountEntropyPool.Parse(recoverySecret);
var backupKey = accountSecrets.DeriveBackupKey();
byte[] backupId = backupKey.DeriveBackupId(accountAci);

var username = Username.Parse("Signal_User.42");
byte[] hash = username.Hash();
byte[] proof = username.GenerateProof();
var link = UsernameLink.Create(username.ToString());
byte[] encryptedUsername = link.GetEncryptedUsername();
byte[] linkEntropy = link.GetEntropy();
```
