# LibSignal.Protocol.Net

LibSignal.Protocol.Net is an unofficial C# port of [Signal's Rust libsignal](https://github.com/signalapp/libsignal/tree/v0.110.0). It implements PQXDH, the Double Ratchet with SPQR, sender keys, safety numbers, and sealed sender v1 and v2. It also implements zkgroup credentials and endorsements, account and backup key derivation, and username hashes, proofs, and links. It targets .NET 10 and .NET 11.

The library includes v1 and post-quantum v2 device provisioning, base-mode Signal HPKE, device transfer certificates, SGX DCAP and AWS Nitro attestation, and Noise enclave channels. `LibSignal.Net` provides Signal chat WebSocket and HTTP/2 gRPC clients, registration, and live CDSI, SVR2, and SVRB connections. Account PIN recovery handles configured SVR2 enclave rotation, and message backup recovery can use any available SVRB backend. `LibSignal.KeyTrans` verifies key transparency searches and monitoring proofs.

`LibSignal.MessageBackup` derives message backup keys, reads and writes authenticated backup containers, validates backup frames and completed recipient sets, and produces comparable JSON and sanitized JSON Lines exports. Encrypted backups can be read from streams with bounded memory. The local backup suite reconciles every upstream test function and documents runtime-specific cases in the [test ledger](PortingTests.md).

The same package includes the Signal-Android v8.40.2 service schemas under `LibSignal.Service.Proto`. This namespace keeps the Android service types separate from the Rust libsignal types in the assembly.

`LibSignal.Service.Crypto` handles Signal service envelopes, legacy profile fields and avatars, message padding, and standard and archived attachment formats. `LibSignal.Service.Messages` models data, story, call, and linked-device messages and converts them to and from the service protobufs.

`LibSignal.Service` also provides service requests for accounts, keys, messages, profiles, registration, linked devices, storage, Groups v2, and backups. It uses `LibSignal.Net` for WebSocket, gRPC, TLS, and enclave connections. The CDN APIs support CDN 0 avatar forms, CDN 2 resumable uploads, CDN 3 TUS uploads, and ranged downloads.

`LibSignal.Service.Storage` encrypts manifests and records, supports legacy and current record key derivation, and preserves opaque manifest IDs and fields introduced by newer clients.

`LibSignal.Service.Payments` provides payment, donation and subscription requests. `DonationsService` obtains single-use permits for subscriber creation and Stripe setup and caches localized payment configuration. `MobileCoin` represents exact picomob amounts and formats them for display or backup serialization.

`SignalServiceMessageSender` and `SignalServiceMessageReceiver` connect the service transport to replaceable account stores. They support individual and sender-key fan-out, sealed sender, linked-device sent transcripts, and retry receipts. `LinkedDeviceSyncException` retains recipient outcomes and retries only the linked-device sync. `GroupMessageService` chooses between sender-key delivery and individual fan-out for the V2 send workflow. The receiver reports when an account needs to rotate PNI prekeys or reset a linked-device session.

`LibSignal.Service.GroupsV2` builds encrypted group requests, verifies signed changes and endorsements, decrypts group snapshots and history, and applies or reconciles group changes locally.

`SignalServiceAccountManager` combines prekey refresh, linking, verified number changes, username links, versioned profiles, contact discovery, and PIN recovery with the service APIs. `ServiceRegistrationSession` handles verification challenges and code submission before phone registration. `LinkedDeviceTransfer` exchanges encrypted message backup archives during linking.

`LibSignal.Net.RegistrationService` also supports registration by receipt and numberless recovery by ACI and recovery password.

`LibSignal.Media` validates MP4 layout and can move presentation metadata ahead of media data for streaming. It also checks WebP chunk layout and lossless prefix codes. `AttachmentPreparation` runs these sanitizers before encrypting supported media for upload.

[![GitHub issues](https://img.shields.io/github/issues/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/issues)
[![GitHub forks](https://img.shields.io/github/forks/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/network)
[![GitHub stars](https://img.shields.io/github/stars/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/stargazers)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

## Install

```bash
dotnet add package LibSignal.Protocol.Net
```

[HowToUse.md](HowToUse.md) shows how to connect to chat, acknowledge deliveries, register an account, and open an attested enclave connection. It also covers protocol sessions, provisioning, groups, credentials and username links. The [upstream test ledger](PortingTests.md) records the C# evidence for each upstream test.

## Run a local client

```powershell
dotnet run --project examples/SignalConsoleClient
```

The console example starts the loopback mock, registers Alice and Bob, links a
desktop device, exchanges encrypted messages, transfers an attachment, and sends
a Groups v2 sender-key message. It uses an ephemeral TLS certificate scoped to
that server instance. See [Building a client](HowToUse.md#building-a-client)
for the transport, persistence and message processing boundaries.

The loopback tests also link a device over hybrid HTTP/2 provisioning and
verify that it decrypts a sent transcript.

The chat transport records which route connected and preserves timestamps and confirmed retry delays on upgrade failures. TCP routes can race while TLS handshakes and WebSocket upgrades proceed one at a time.

Typed chat operations enforce the connection's authentication mode. Registration reconnects and replays requests interrupted by socket loss.

The local parity audit covers all 382 production files and 727 test functions in the pinned Signal-Android service checkout, plus 997 Rust test functions across networking, attestation, key transparency and message backup. The audit records cases that require live services separately. The results are in [PortingTests.md](PortingTests.md).

## Build and test

Use Node.js 24.18.1 or later and the .NET 11 SDK.

```powershell
npm ci --prefix interop
dotnet build src/LibSignal.Protocol.Net.sln
dotnet build src/LibSignal.Protocol.Net.sln -c Release
dotnet test src/LibSignal.Protocol.Net.sln
```

The interop suite uses official `@signalapp/libsignal-client` 0.110.0. The unit suite also checks the managed Curve25519 and Ristretto255 implementations against libsodium. Both run locally without a Signal account or connections to Signal services.

## Known limits

- The library has not been tested against live Signal services. Ten upstream tests need staging enclaves, staging key transparency or public DNS and are excluded from the local suite. Acceptance of CDN 0 multipart forms by the deployed service is also untested.
- The operating system's TLS provider controls the offered signature schemes and key exchange groups. On Windows, Schannel controls the cipher offer, and the library checks the negotiated cipher before sending data.
- SGX and Nitro evidence uses .NET X.509 validation with pinned roots, which can accept different certificate paths than BoringSSL. Libsignal v0.110.0 ships no Nitro PCR values, so callers supply them.
- The provisioning v1 sender rejects non-contributory recipient keys. The Rust sender derives keys from the all-zero secret.
- The app supplies persistent stores, database updates, job scheduling and the user interface.

## License and credits

The port follows Signal Messenger's Rust libsignal and Signal-Android service sources under AGPL-3.0-only. See [License.txt](License.txt) for the license text. X25519, XEdDSA and Ristretto255 share managed curve arithmetic ported from curve25519-dalek. The BSD-3-Clause notice for curve25519-dalek and the MIT notice for mp4san and webpsan are included in [ThirdPartyNotices.txt](ThirdPartyNotices.txt).

See [Changelog.md](Changelog.md) for the release history.
