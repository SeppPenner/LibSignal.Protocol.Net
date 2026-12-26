# Port of the official libsignal (Rust, v0.110.0) to C#

Goal: LibSignal.Protocol.Net becomes a complete C# library with which a full Signal client can be
built (library only, a UI can come later). License AGPL-3.0-only (decided by the owner on
2026-12-23), the port follows the official Rust sources closely.

Reference sources (read only):

- libsignal v0.110.0: https://github.com/signalapp/libsignal (check out the tag next to this repository to read along)
- [Signal-Android v8.40.2](https://github.com/signalapp/Signal-Android/tree/v8.40.2/lib/libsignal-service) for the service layer
- SparsePostQuantumRatchet v1.7.1: https://github.com/signalapp/SparsePostQuantumRatchet 
- [libcrux-ml-kem 0.0.13](https://github.com/cryspen/libcrux/tree/libcrux-ml-kem-v0.0.13/libcrux-ml-kem) (Apache-2.0)
- [curve25519-dalek 5.1.0](https://crates.io/crates/curve25519-dalek/5.1.0) with the `lizard` feature (BSD-3-Clause)

The test oracle uses npm `@signalapp/libsignal-client` 0.110.0 and its native binary. Testing is
local and requires neither Signal servers nor an account.

Rules for every stage: build with zero warnings (TreatWarningsAsErrors), all unit tests green,
interop tests against the official library green, then commit and push to master. Small commits.

## Stages

| # | Stage | Rust source | Verification | State |
|---|---|---|---|---|
| 0 | Zero warnings, TreatWarningsAsErrors | - | build, 41 tests | done |
| 1 | Relicense to AGPL-3.0-only | - | build | done |
| 2 | Interop test infrastructure (MSTest + Node.js oracle) | - | Keys, signed prekey signatures, and fingerprints pass | done |
| 3a | ML-KEM-512/768/1024, Kyber1024 round 3, incremental ML-KEM-768 | libcrux-ml-kem 0.0.13 | known answers, .NET ML-KEM interop, SPQR incremental encodings | done |
| 3b | Standalone Sparse Post Quantum Ratchet in `LibSignal.Spqr` | spqr v1.7.1 | MSTest port of the upstream suite, byte-identical Rust transcripts and issue 1275 states | done |
| 3c | Rust protocol stack through PQXDH, the SPQR triple ratchet, Tahini, and current sender keys | rust/core, rust/crypto, rust/protocol | Core and protocol tests, bidirectional sessions and groups, out-of-order SPQR, wire round trips, safety numbers | done |
| 4 | Sealed sender v1 and v2, certificates, and multi-recipient SentMessage parsing | rust/protocol/src/sealed_sender.rs, rust/protocol/src/crypto.rs, rust/bridge/shared/src/crypto.rs | Rust fixtures and tests, bidirectional certificates and envelopes, native multi-device fan-out | done |
| 5 | Ristretto255, Lizard, Poksho, zkcredential, account keys, zkgroup and usernames | curve25519-dalek, rust/poksho, rust/zkcredential, rust/account-keys, rust/zkgroup, rust/usernames | Rust vectors, libsodium comparisons, bidirectional credential and username interop | done |
| 6 | Device provisioning, device transfer, attestation, and enclave clients | rust/provisioning, rust/device-transfer, rust/attest, rust/svrb, rust/net (CDSI, SVR2, SVRB) | Rust fixtures, fake transports, and offline Node interop | ported |
| 7 | Service networking, chat, registration, and key transparency | rust/net/infra, rust/net/chat, rust/net, rust/keytrans | Loopback TLS, fake proxies, recorded key transparency proofs, and offline Node interop | done |
| 8 | Message backup | rust/message-backup | Upstream fixtures, case-by-case reconciliation and official Node interop | done |
| 7b | Close the stage 6 to 8 gaps: censorship circumvention routes, SOCKS4, route scheduling, DNS caching, bidirectional gRPC, error parity, TLS strictness, remaining Rust test permutations | rust/net, rust/attest, rust/keytrans, rust/message-backup | virtual-clock tests, loopback TLS and HTTP/2, seeded property tests | done |
| 7c | Complete locally verifiable networking and backup coverage | rust/net, rust/attest, rust/message-backup | virtual-clock tests, loopback TLS, fake services and upstream backup cases | done |
| 7d | Finish the Stage 7b and 7c follow-up | rust/net, rust/attest, rust/keytrans, rust/message-backup | loopback HTTPS, virtual-clock tests, fake services and upstream unit cases | done |
| 9a | Service protobufs, cryptography, message models, and attachment sanitization | Signal-Android lib/libsignal-service, rust/media, mp4san 0.5.4 and webpsan 0.5.4 | Managed ports of Android and Rust test scenarios | done |
| 9b | Service APIs on `LibSignal.Net` for account, prekeys, messages, CDNs and resumable uploads, profiles, groups v2, storage, devices, registration, linking, CDSI, SVR and archives | Signal-Android lib/libsignal-service and lib/network | Endpoint fixtures generated from public API methods, local TLS and gRPC services, and ported lifecycle and chunking scenarios | done |
| 9c | Sender and receiver pipelines, retries, receipts, sync orchestration, groups v2 operations, storage records, account management, prekey refresh, contact discovery and PIN backup | Signal-Android lib/libsignal-service | 2,649 unit cases and 84 interop cases per configuration against local fakes and the native oracle | done |
| 9d | Remaining Android service tests and interoperability gaps | Signal-Android lib/libsignal-service | Production body review, function-level test reconciliation and the full local suite | done |
| 10 | Verify complete client workflows against a local Signal service and run the console client | Signal-Android service contracts and libsignal wire formats | Public API scenarios over loopback HTTPS, HTTP/2 and WebSocket | done |
| 11 | Review each area against the official sources, check that the tests prove what they claim, and fix all confirmed findings | all | Eleven area reviews, regression tests for the findings and the full local suite | done |

## Stage 11 service review

The message pipeline checks the envelope destination and identified sender before using
the protocol store. Sealed envelopes use the authenticated source and device in validation
and in the processed envelope. A sealed certificate must name an ACI. Sender-key distributions
update the ACI store after content validation, including distributions received at the PNI.
Retry receipts are offered only for eligible decryption errors from another account to the
ACI. PNI prekey failures and failures from another own device carry explicit maintenance actions.

The legacy sender retains recipient outcomes when linked-device sync fails and exposes a
sync-only retry through `LinkedDeviceSyncException`. Group sends and individual fan-out sync
completed data, edit and story sends on multi-device accounts, including sends with no successful
recipient. Recipient status entries in legacy transcripts use the Android flag value. Notes
to self include an entry for the account. Blocked-list sync writes both field sets, and
attachment uploads derive the incremental MAC when fast start is requested.

Linked-device polling retries network failures and statuses through its deadline, honors
`Retry-After` on HTTP 429 and returns early on HTTP 400. Publishing an already uploaded
archive retries network errors on the same form. Store-aware provisioning records the
linked-device flag on the primary after submission succeeds. Legacy profile responses
retain the profile when a credential fails proof verification. The repeated-use
prekey check follows `KeysApiV2` and `requestResult`. A returned HTTP 429 reaches
the endpoint's unknown-status mapping, while 5xx stays a retryable network failure. The
provisioning deadline closes the provisional socket and completes pending reads.

`ServiceMessagingPipelineTests`, `GroupsV2OperationsTests`, `SignalStorageTests`,
`NumberChangeWorkflowTests`, `LinkedDeviceTransferTests` and `CdnEndpointTests` include
targeted regressions for the checks exercised by the review mutations.

## Stage 11 verification

Eleven reviews covered every library area and reported 68 findings, three of them high. The
confirmed behavior differences and coverage gaps are fixed. An invalid sealed sender
certificate route from the service review was already rejected during certificate parsing.

X25519 and XEdDSA use the managed curve25519-dalek port in place of `curve25519-dotnet`.
Before removal, 20,000 seeded cases per operation matched the package. The RFC 7748
vectors pass, including one manual run of the million-iteration vector.

Twelve full unit runs in groups of four exposed a timing failure in
`Http2UpgradeSurvivesGracefulShutdown`. The library now publishes HTTP/2 shutdown after the
handler has processed GOAWAY. The original code fails the test with an added delay and the
corrected code passes it.

Debug and Release each build with zero warnings and pass 4,634 unit and loopback cases and
90 interop cases with zero skips. The console example and the upstream audit pass.

The reviews did not fully compare the SOCKS5 greeting with `tokio-socks`, some gRPC call
bodies, or the Android app's `RegistrationRepository.kt` and `IncomingMessageObserver.kt`.
Acceptance of CDN 0 multipart forms by the deployed service is untested.

## Android network production inventory

These are the production files under `lib/network` at Signal-Android v8.40.2,
including the module build file. The gRPC endpoint mappings refer to the managed
libsignal-net members that already implement those calls. Database updates, job
scheduling and UI integration are supplied by the app.

| Pinned source | Managed implementation |
|---|---|
| `lib/network/build.gradle.kts` | Android Gradle and dependency configuration. The managed package builds through `LibSignal.Protocol.Net.csproj`. |
| `lib/network/src/main/java/org/signal/network/api/AccountApiV2.kt` | `AccountApi` handles account attributes, lock and recovery, number change and username operations. `SignalGrpcClient.GenerateTotpKeyAsync`, `ConfirmTotpKeyAsync`, `StartWebAuthnRegistrationAsync`, `FinishWebAuthnRegistrationAsync`, `ListMfaKeysAsync`, `SetMfaKeyMetadataAsync`, `RemoveMfaKeyAsync`, `StartMfaVerificationAsync` and `FinishMfaVerificationAsync` handle MFA. |
| `lib/network/src/main/java/org/signal/network/api/ArchiveApiV2.kt` | `ArchiveApi` handles reservation, credentials, media pages and limits. `SignalGrpcClient.GetMessageBackupInfoAsync`, `GetMediaBackupInfoAsync`, `GetBackupUploadFormAsync`, `GetBackupCdnCredentialsAsync`, `SetBackupPublicKeyAsync`, `RefreshBackupAsync`, `DeleteBackupAsync`, `CopyBackupMediaAsync`, `DeleteBackupMediaAsync` and `GetBackupSvrbCredentialsAsync` supply typed archive calls. |
| `lib/network/src/main/java/org/signal/network/api/AttachmentApi.kt` | `AttachmentUploader.GetUploadFormAsync` obtains an attachment v4 form. |
| `lib/network/src/main/java/org/signal/network/api/AttachmentUploadResult.kt` | `SignalServiceMessageSender.UploadAttachmentAsync` builds `SignalServiceAttachmentPointer` from the form and ciphertext `AttachmentDigest`. |
| `lib/network/src/main/java/org/signal/network/api/CallingApi.kt` | `CallingApi` handles TURN, quality surveys, call-link credentials and calling HTTP requests. `SignalGrpcClient.GetCallingRelaysAsync` also provides typed TURN access. |
| `lib/network/src/main/java/org/signal/network/api/CdnApi.kt` | `CdnUploads.CreateAsync`, `CreateWithDataAsync`, `GetOffsetAsync`, `WriteAsync` and `UploadAvatarAsync` cover resumable uploads and S3 multipart forms. `PushServiceSocket` streams bounded downloads. |
| `lib/network/src/main/java/org/signal/network/api/CdsApi.kt` | `CdsiV2Service.GetAuthorizationAsync` and `GetRegisteredUsersAsync` use `SignalNetwork.ConnectCdsiAsync`. |
| `lib/network/src/main/java/org/signal/network/api/CertificateApi.kt` | `CertificateApi.GetSenderCertificateAsync` handles both certificate privacy choices. `SignalGrpcClient.GetSenderCertificatesAsync` obtains typed certificates. |
| `lib/network/src/main/java/org/signal/network/api/KeysApiV2.kt` | `KeysApi.CheckRepeatedUseKeysConsistencyAsync` supplies the repeated-use check. `SignalGrpcClient.FetchPreKeysAsync`, `FetchAnonymousPreKeysAsync`, `GetPreKeyCountAsync`, `SetOneTimeEcPreKeysAsync`, `SetOneTimeKemPreKeysAsync`, `SetSignedEcPreKeyAsync` and `SetLastResortKemPreKeyAsync` supply typed key endpoints. |
| `lib/network/src/main/java/org/signal/network/api/LinkDeviceApi.kt` | `LinkDeviceApi` exposes legacy and hybrid provisioning and link-transfer endpoints. `SignalGrpcClient.GetDevicesAsync`, `RemoveDeviceAsync` and `SetDeviceNameAsync` provide device management. |
| `lib/network/src/main/java/org/signal/network/api/MessageApiV2.kt` | `ChatConnection.SendMessageAsync`, `SendSealedMessageAsync`, `SendSyncMessageAsync` and `SendMultiRecipientMessageAsync` use the typed gRPC message methods when configured. `MessageApi.ReportSpamAsync` supplies reporting. |
| `lib/network/src/main/java/org/signal/network/api/PaymentsApi.kt` | `PaymentsApi.GetAuthorizationAsync` and `GetConversionsAsync` use the app endpoints. `SignalGrpcClient.GetCurrencyConversionsAsync` supplies typed rates. |
| `lib/network/src/main/java/org/signal/network/api/ProfileApi.kt` | `ProfileService.GetProfileAsync`, `SetProfileAsync`, `UploadAvatarAsync` and `AccountExistsAsync` handle legacy profiles and optional credentials. |
| `lib/network/src/main/java/org/signal/network/api/ProfileApiV2.kt` | `SignalGrpcClient.GetProfileAsync`, `GetAnonymousProfileAsync`, `GetProfileKeyCredentialAsync`, `CheckAccountExistenceAsync`, `GetAnonymousAccountCapabilitiesAsync`, `GetLegacyAvatarUploadFormAsync`, `SetProfileAsync` and `GetBadgesAsync` handle typed profiles. `ProfileService.CheckIdentitiesAsync` handles the identity batch check. |
| `lib/network/src/main/java/org/signal/network/api/ProfileRepository.kt` | `ProfileRepository.FetchProfilesAsync` bounds concurrent fetches, retains completed outcomes and exposes the retry delay for a rate-limited batch. |
| `lib/network/src/main/java/org/signal/network/api/ProvisioningApi.kt` | `ProvisioningApi.SendReregistrationMessageAsync` and `WaitForRestoreMethodAsync` handle the WebSocket operations. `SignalGrpcClient.SendProvisioningMessageAsync` covers the hybrid envelope. |
| `lib/network/src/main/java/org/signal/network/api/RateLimitChallengeApi.kt` | `RateLimitChallengeApi.RequestPushChallengeAsync`, `SubmitPushChallengeAsync` and `SubmitCaptchaChallengeAsync` handle challenge exchange. |
| `lib/network/src/main/java/org/signal/network/api/RegistrationApiV2.kt` | `RegistrationApiV2` supplies REST verification, registration, recovery configuration, restore selection and secondary registration. `RegistrationService` supplies the libsignal-net registration flow. |
| `lib/network/src/main/java/org/signal/network/api/RemoteConfigApi.kt` | `RemoteConfigApi.GetRemoteConfigAsync` reads response time and ETag and distinguishes a match from an update. `SignalGrpcClient.GetRemoteConfigurationAsync` supplies typed configuration. |
| `lib/network/src/main/java/org/signal/network/api/SignalWebSocketExtensions.kt` | `SignalWebSocket.RequestAsync`, `RequestJsonAsync`, `SendJsonAsync` and `PollJsonAsync` implement the request patterns. `NetworkResult<T>` supplies the optional result-based interface. |
| `lib/network/src/main/java/org/signal/network/api/SvrBApi.kt` | `SignalNetwork.CreateSvrbClient` opens per-enclave backends. `SvrbBackupChain.CreateNew`, `StoreAsync` and `RestoreAsync` implement backup chain operations. |
| `lib/network/src/main/java/org/signal/network/api/UsernameApi.kt` | `UsernameApi.GetAciByUsernameAsync` and `GetDecryptedUsernameFromLinkAsync` handle anonymous lookup. `SignalGrpcClient.LookupUsernameHashAsync` and `LookupUsernameLinkAsync` expose the typed endpoints. |
| `lib/network/src/main/java/org/signal/network/api/WebsocketResponseExtensions.kt` | `ServiceResponseMapper` decodes JSON and protobuf responses. `ServiceStatusException` and `LegacyServiceStatusException` retain response headers and body. |
| `lib/network/src/main/java/org/signal/network/pin/PinValidityChecker.kt` | `PinValidityChecker.IsValid` checks decimal digits across scripts and rejects sequential and repeated-digit candidates. |
| `lib/network/src/main/java/org/signal/network/rest/DownloadResult.kt` | `PushServiceSocket.DownloadAttachmentAsync` and other bounded download methods stream to the caller's destination and report progress. The successful result is the written stream. |
| `lib/network/src/main/java/org/signal/network/rest/ErrorMapper.kt` | Endpoint status factories such as `ArchiveStatusException.EnsureSuccess` and `MessageStatusException.Create` map service error bodies and preserve the original response. |
| `lib/network/src/main/java/org/signal/network/rest/RequestSpec.kt` | `HttpRequestMessage` carries method, path, headers and body. `SignalNetwork.CreateHttpClient` selects the configured authority and routes. |
| `lib/network/src/main/java/org/signal/network/rest/RestResponse.kt` | `HttpResponseMessage` carries status, headers and streamed content. `PushServiceSocket.SnapshotAsync` preserves those fields for typed errors. |
| `lib/network/src/main/java/org/signal/network/rest/SignalRestClient.kt` | `SignalNetwork.CreateHttpClient` supplies the TLS and route layer. `PushServiceSocket` applies service-specific credentials, downloads and cancellation. |
| `lib/network/src/main/java/org/signal/network/rest/StreamingRequestBody.kt` | `CdnUploads.UploadChunk` supplies a one-shot HTTP body backed by `DigestingUploadStream` during single-pass uploads. |
| `lib/network/src/main/java/org/signal/network/service/ArchiveCacheStore.kt` | `IArchiveCacheStore`, `ArchiveCacheState` and `ArchiveCredentialCache` define the persisted per-account cache. Callers implement their own database integration. |
| `lib/network/src/main/java/org/signal/network/service/ArchiveService.kt` | `ArchiveService` initializes backup IDs, prefetches credentials and accesses message and media archives with scoped cache repair. `RunArchiveRequestAsync` composes the remaining typed upload, media, delete and SVRB operations from `ArchiveApi` and `SignalGrpcClient`. |
| `lib/network/src/main/java/org/signal/network/service/CdnService.kt` | `AttachmentUploader.UploadSinglePassAsync`, `ResumeSinglePassAsync`, `UploadPreparedArchiveAsync` and `CreateResumableUploadSpecAsync` supply transfer orchestration. `GroupsV2Service.UploadAvatarAsync` and `ProfileService.UploadAvatarAsync` encrypt and upload avatars. |
| `lib/network/src/main/java/org/signal/network/service/GroupMessageService.kt` | `GroupMessageService.SendAsync` uses verified endorsements, sender-key age and recipient eligibility to choose a group send and individual fallback. `SignalServiceMessageSender` handles encryption, session reconciliation and distribution. |
| `lib/network/src/main/java/org/signal/network/service/IndividualMessageService.kt` | `SignalServiceMessageSender.SendContentAsync`, `SendIndividualFanOutAsync` and `SendSyncAsync` handle individual encryption, prefetch, device mismatch repair and local sync. |
| `lib/network/src/main/java/org/signal/network/service/MessageSendDependencies.kt` | `IGroupMessageSendState` supplies persistent endorsements and sender-key rotation. `GroupMessageTarget` carries per-target authorization and the result callback allows app send-log integration. |
| `lib/network/src/main/java/org/signal/network/service/MessageService.kt` | `SignalServiceMessageSender.SendContentAsync` and `SendSyncAsync` handle single and self sends. `GroupMessageService.SendAsync` supplies group payload delivery and per-recipient outcomes. |
| `lib/network/src/main/java/org/signal/network/service/ProfileServiceV2.kt` | `ProfileServiceV2.GetProfileAsync`, `SetProfileAsync` and `GetBadgesAsync` coordinate anonymous fallback, avatar and version-guarded writes, and badge revalidation. |
| `lib/network/src/main/java/org/signal/network/service/SendRequest.kt` | `Content`, `EnvelopeContent`, `ServiceSendOptions` and the sender's timestamp parameter represent the request. |
| `lib/network/src/main/java/org/signal/network/service/SentTranscripts.kt` | `SentTranscripts.ForMessage` emits V2 delivery statuses and `ForStory` carries a de-duplicated manifest and the local ACI. |
| `lib/network/src/main/java/org/signal/network/service/StorageServiceService.kt` | `StorageService.GetManifestVersionAsync`, `GetManifestAsync`, `GetManifestIfDifferentAsync`, `ReadRecordsAsync` and `WriteRecordsAsync` provide authenticated storage operations including reset and manifest-only writes. |
| `lib/network/src/main/java/org/signal/network/service/TwoFactorMethodService.kt` | `SignalGrpcClient.ListMfaKeysAsync`, `SetMfaKeyMetadataAsync` and `RemoveMfaKeyAsync` carry the key kind and optional metadata. Construct `MfaMetadata` with the original creation time to rename a method. |
| `lib/network/src/main/java/org/signal/network/service/UsernameService.kt` | `SignalServiceAccountManager.ReserveUsernameAsync`, `ReserveExactUsernameAsync` and `ConfirmUsernameAsync` supply candidate selection and confirmed encrypted links. |

## Stage 10 verification

The shared loopback server and public client test cover phone verification, account
creation, ACI and PNI prekey uploads and counts, device bundles, delivery certificates,
queued message delivery, and acknowledgements over pinned HTTPS and WebSocket.
The direct-message test fetches a PNI bundle and verifies that it consumes one EC
and one PQ prekey from the PNI pool while the ACI pool retains its previous counts.
The direct-message scenario checks decrypted identified and sealed messages, read
and delivery receipts, typing, reaction, edit, remote delete, and disappearing timer update. The
server also parses multi-recipient sealed sender requests for fan-out.

The linked-device scenario covers the provisioning WebSocket and the hybrid
HTTP/2 provisioning stream, including key lookup, envelope dispatch and the
append-only primary linking secrets blob. Both workflows exercise one-use device
codes, HTTP/2 device listing and removal, and encrypted sent transcripts, read
sync and contacts. The attachment scenario checks the CDN ciphertext digest,
recovers the original plaintext and rejects altered digest and MAC values.

The profile scenario issues a versioned profile credential through zkgroup and
verifies the decrypted name, settings and avatar. A linked device reads and updates
the encrypted storage manifest and record, and a conflicting write preserves the
stored version.

Three registered accounts verify group creation, invitation acceptance, a direct
join through an invite link, administrator promotion, signed changes and history.
Both remote members decrypt the same sender-key message after the mock validates
the group send token and fans out the sealed sender payload.

Service pipeline tests check queueable sender-key distribution with a current
timestamp, primary-session recovery before the first group request, and
queueable multi-recipient story delivery.

The identity scenarios reserve and confirm a username, resolve and rotate its
encrypted link, detect a changed safety number after re-registration, and
recover a lost session by resending in response to a retry receipt.

The enclave scenarios use pinned Noise responders on local WebSockets. CDSI
returns account matches after token acknowledgement, accepts an issued token on
resume and rejects an unknown token before the save callback. SVR2 persists exposure
state, enforces PIN attempts and restores the same key on a linked device. The
key transparency endpoint replays a recorded signed search at its recorded
verification time. A received message is exported as encrypted backup frames
and readable JSON, and a modified container fails validation.

Run `dotnet run --project examples/SignalConsoleClient` to register two accounts,
link a desktop, exchange messages, transfer an attachment and send a group
message using the same mock. See [Building a client](HowToUse.md#building-a-client).

The fixture uses the verification code, CDN 3 attachment forms, CDN 0 avatar
forms, a subset of group changes and a recorded transparency search needed for
these workflows. Production SMS, push delivery, enclave attestation and
transparency log operations are covered separately by service contract and
recorded fixture tests where available. Application persistence, rendering,
notification delivery and scheduling belong to the client application.

## Stage 3c verification

The solution builds with zero warnings in Debug and Release. The test run includes 215 unit
cases and 12 interop cases, all passing with no skips. Interop covers both directions of PQXDH
initiation, out-of-order delivery during 24 bidirectional ratchet rounds, sender keys with
distribution UUIDs, both safety number versions, and all six protocol message encodings.

The MSTest suite uses the original Rust fingerprint and KEM vectors and exercises wire
validation, store callbacks, identity changes, group key limits, and Tahini placement and replay
handling. The session and sender-key tests pin acceptance at a 25,000-message jump, rejection at
25,001 for ordinary sessions, and retention of 2,000 skipped keys. The session storage test
checks the canonical sender-chain encoding after authentication. Plaintext report tests
distinguish absent reports from malformed protobufs and padding. Incremental MAC sizing checks
include non-divisible SHA-256 and SHA-512 inputs. The following upstream coverage remains outside
the test port.

- Kyber768 KEM tests are feature-gated in upstream libsignal. The protocol port uses the default
  Kyber1024 path and the ML-KEM-1024 encoding.
- The Rust `proptest_session_resets` harness still needs a C# counterpart for its participant
  event runner. Stage 7c ports the Tahini random conversation scenarios with seeded send,
  delivery and archive schedules and checks that messaging works after convergence. The Rust
  property-test generator and shrinking remain part of the upstream harness.
- Some Rust scenarios share parameterized C# fixtures. The isolated `test_signedprekey_not_saved`
  sequence is represented by the regression that verifies an unauthenticated candidate cannot
  replace an active session. The matching-identifier, mismatching-identifier and mismatching-key
  fingerprint cases share the fixed-vector and comparison fixtures.
- The Rust bridge, fuzz, and cross-version harnesses require additional native builds or app
  bindings. The C# suite uses the pinned official library as its wire oracle.

The C# port uses one-shot platform AES-GCM. `AesTests.GcmWycheproof` checks all 48 upstream
vectors with 256-bit keys, 96-bit nonces and 128-bit tags, including associated data.
`HpkeInteropTests.BaseModeInBothDirections` exchanges base-mode X25519 HPKE ciphertexts with
the native library using nonempty context and associated data. Protocol failures use exceptions
with error codes. The port omits Rust's tracing infrastructure. Generated Google.Protobuf storage classes
retain unknown fields on reserialization. Core X25519 and XEdDSA use managed curve25519-dalek
arithmetic shared with Ristretto255. Verification covers RFC 7748 and RFC 8032 vectors,
upstream XEdDSA fixtures, libsodium comparisons and bidirectional official libsignal interop.

## Stage 4 verification

Debug and Release build with zero warnings. The solution passes 240 unit cases and 22 interop
cases with zero skips. The ported tests cover revoked and referenced server certificates,
certificate expiration and tampering, both sealed sender key schedules, v1 and v2 session
decryption, and the three upstream sealed sender group scenarios. They also cover invalid
registration IDs, archived sessions, redundant exclusions, and legacy UUID SentMessage parsing.

The official npm oracle verifies certificates in both directions. It exchanges v1 prekey and
regular session messages and checks the result plaintext, sender UUID, phone number and device
ID. The official v2 parser and C# parser produce identical ReceivedMessages for two accounts and
three devices per direction. Each device opens the envelope and decrypts the inner sender-key
message. The oracle also checks byte-identical USMC encodings, including an unknown content
hint, absent and present group IDs, and v2 excluded ACI and PNI recipients.

The C# port uses Bouncy Castle for AES-256-GCM-SIV and computes the v2 recipient keys
sequentially. Protocol failures use the library's existing exception and error-code model.

## Stage 5 verification

Debug and Release build with zero warnings. The solution passes 354 unit cases and 41 interop cases
with zero skips. The unit suite includes curve25519-dalek generator, scalar, and Lizard fixtures,
libsodium Ristretto255 comparisons, Poksho transcripts, account key and PIN vectors, and upstream
zkgroup presentation, signature, blob and ciphertext fixtures. The credential tests exercise
canonical encodings, expiration boundaries, and rejection of mismatched inputs.
Local PIN fixtures check the Rust Argon2 defaults when a PHC version or cost parameter is
absent. The username candidate test checks each of the eight upstream ranges in output order.

The official Node oracle derives the same group parameters and exchanges ACI, PNI, profile key and
blob ciphertexts with C#. It issues credentials for C# clients, receives credentials from C# issuers,
and verifies C# presentations. The reverse verification also passes. The cases include expiring
profile key, authentication with a real or derived PNI, receipt, backup, call link creation and
authentication, avatar upload, donation permits and group send endorsements. Tests compare the
serialized deterministic outputs and cover notary signatures, username hashes and proofs, and
username link encryption and decryption in both directions.

The C# port uses SHA-256 for Lizard, as libsignal does. It uses sequential point operations for
endorsement batches and platform randomness for candidate generation. The Rust property and
performance harnesses remain upstream. The managed field, scalar and point routines use fixed
iteration counts and mask selection for secret arithmetic. Machine-code timing remains unverified
across .NET JITs and platforms.

## Stage 6 verification

Debug and Release build with zero warnings. The solution passes 523 unit cases and 48 interop
cases with zero skips.

Provisioning v1 and v2 match all five Signal Android v1 vectors embedded in Rust and all sixteen
vectors in `rust/provisioning/src/v2_test_vectors.jsonl`. The latter cover both provisioning
types, key derivation, encapsulation, exact envelope bytes, decryption, and exported secrets.
The npm oracle exchanges v1 envelopes in both directions. The npm v2 API requires a chat
session to obtain a public key or receive a message. The published binary omits its fake chat
entry points, so the v2 Rust vectors provide the offline reference. Device transfer verification
checks the three upstream distinguished-name attributes, validity and self-signature with both PKCS#8 and PKCS#1.

Noise NK matches snow 0.10.3's SHA-256 and BLAKE2b transcripts. The official HSM initiator
completes NK with the C# responder and exchanges multi-packet transport messages. Hybrids use
ML-KEM-1024 with the upstream `NKhfs` protocol name. `NoiseTests.HybridKnownAnswer` checks the
two handshake packets, handshake hash and transport packets against a transcript generated with
snow 0.10.3 and the pinned Rust resolver. The official CDSI and SVR2 clients accept
the recorded SGX evidence at the same timestamps and produce the same initial packet lengths.
Managed tests complete NK and NKhfs with the recorded CDS2 test key. DCAP tests exercise quote
and claims parsing, TCB v2 and v3, issuer roles, revocations, expiry, measurements, and advisory
policy. Nitro uses both recorded AWS documents and the canonical COSE signature input fixture.

The SVRB tests cover scalar and byte sharing at the upstream sizes, the encryption key vector,
and two-round restore with per-server channel binding. The offline client tests cover CDSI
encoding, tokens, close codes and packet splitting, SVR2 restore errors and resumable migration,
and SVRB interrupted uploads, fallback and partial failures. Three attested fake servers handle a
complete SVRB create, query, restore, and remove sequence. The npm oracle round-trips pending and
completed SVR2 backup and migration state. It checks the wire encodings of the native SVRB
creation requests and rederives their authorization commitment and encryption key in C#.
The CDSI wire request checks use fake transports and the Rust format.

The C# provisioning v1 sender rejects non-contributory recipient keys. The Rust sender derives
keys from the all-zero shared secret in this case. Both receivers reject non-contributory sender
keys. Device transfer uses .NET RSA and DER encoding, with the upstream certificate shape and
validity rule tested by structure and signature.

SGX and Nitro use `X509Chain` with a pinned trust root, explicit verification time, and
certificate downloads disabled. SGX also verifies and applies the supplied CRLs offline.
The platform and BoringSSL `X509_STRICT` can accept different X.509 paths. The C# verifier requires
the presented SGX path to match the verified path, enforces declared quote signature-section
lengths, and rejects scoped or delta CRLs.
Nitro requires matching trusted values for PCRs 0, 1, and 2. Libsignal v0.110.0 ships an empty
deployed Nitro PCR map, so callers supply the trusted values.

Stage 7 adds local TLS socket and HTTP upgrade coverage for the enclave clients. Stage 7b runs
the SVRB restore and migration schedule with fixed seeds, advances the 50 ms backup delays on a
virtual clock, and compares each restored token with the latest published backup. The suite also
  checks the backup error priority order in both argument orders. Stage 7c adds SGX signature
  and report-data rejection cases, and checks Nitro failures at the specific validation step.

## Stage 7 verification

Debug and Release build with zero warnings. The solution passes 590 unit cases and 48 interop
cases with zero skips. The unit and interop assemblies report 47 seconds and 12 seconds
respectively. All tests use local servers, fakes, recordings, or the offline Node oracle.

`LibSignal.Net` wires the production and staging chat, CDSI, SVR2, SVRB, and backup transfer
authorities and their static fallback addresses. It uses the upstream CDSI measurements and
the current and previous SVR2 and current SVRB Raft policies. The account SVR2 workflow writes
the previous enclave first, restores with fallback on missing data or HTTP 404, and attempts
deletion on both. Each configured SVRB enclave is an independent backend with participant ID 1.
The production backends each accept and restore an official one-request plan. Custom Nitro endpoints still
require explicit policy because v0.110.0 defines neither a deployed Nitro endpoint nor trusted
Nitro PCR values.

The local test port covers the certificate retirement matrix and distrust hashes from `certs.rs`,
DNS wire parsing and connection fallback order, and TCP, CONNECT, SOCKS and nested TLS
transports. It uses loopback certificates for the HTTP upgrade acceptance and rejection cases.
Chat tests cover authentication headers, concurrent responses, invalid response isolation,
server alerts and delivery timestamps, envelope acknowledgements, queue empty, single and
multi-recipient sealed sends, group tokens, keep alive timeout and reconnect. The CDSI and
SVR2 tests complete hybrid Noise over real WebSockets and exchange service protobufs. They
use a fixture verifier for the local enclave key. The Stage 6 tests cover recorded attestation
evidence. Registration tests cover URL-safe session IDs, session creation, recovered state on
rate limiting, code submission, and account registration.

`LibSignal.KeyTrans` verifies ECVRF proofs, commitments, prefix and log proofs, service and
auditor signatures, timestamps, and consistency against stored heads. The test port includes
the RFC VRF and Rust commitment and log vectors, monitoring path and storage bounds,
the staged ACI, phone and username capture at its recorded time, tampered proofs and monitoring
roots, and optional search response fields. The chat tests validate the exact outgoing search
identifiers and keys before replaying the capture over an anonymous WebSocket. The direct monitor
tests restore omitted search keys only after authenticating the response. Both transports report
permission denials through the same request failure category.
gRPC tests cover unary framing and status trailers, plus server streaming through a fake HTTP handler.

## Stage 7b verification

The solution builds with zero warnings in Debug and Release. The solution passes 907 unit cases
and 84 interop cases with zero skips. The tests use loopback servers, fakes, recorded inputs and
the local Node oracle.

- Chat and the enclave WebSockets offer the upstream Fastly and Google domain fronting
  configurations for production and staging. `SignalNetworkOptions.DomainFronting` selects one
  SNI per provider or every SNI. `EnableCensorshipCircumvention` offers the environment's
  `/tls-tunnel` or `/tls-tunnel-staging` reflector routes. Explicit proxies take precedence over
  the reflectors. SOCKS4, SOCKS4a, SOCKS and SOCKS5 use upstream local or remote resolution rules.
  The `org.signal.tls` plaintext development URL requires an explicit testing option.
- Route races cover TCP, TLS and the WebSocket upgrade. Tests advance `TimeProvider` through the
  300 ms address spacing, the 500 ms multiplier per outstanding connection, the five-second DNS
  ordering window and the network-interface grace period. Network change notifications reset
  route cooldowns at most once per second. Chat checks the preferred route while a request is outstanding.
- DNS joins concurrent lookups for the same name. The resolver tries system DNS, Cloudflare DoH
  over HTTP/2 POST, and the static map with per-resolver shuffled address families. DoH races
  IPv6 and IPv4 transports and allows another candidate to connect after an interface change.
  It gives the second family a 100 ms grace period and caches once both families have answered.
  Cache lifetime uses the minimum record TTL capped at five minutes. A network change clears the cache and discards
  cache writes from earlier lookups. DNS64 detection uses the upstream well-known prefix.
- The generic gRPC client offers unary, server-streaming and bidirectional calls using the
  bundled descriptors. HTTP/2 loopback tests interleave messages in both directions for
  `GetMessages` and `CheckIdentityKeys`. The typed identity key API verifies the response count,
  order and key encoding. Connection options accept the versioned gRPC method override keys.
  Tests cover canonical gRPC status, HTTP fallback, Signal `ErrorInfo` and `RetryInfo`, chat
  upgrade rejection, and the registration session and account error matrices.
- Signal TLS uses only its selected pinned roots with TLS 1.3 by default. Routes with upstream
  default TLS settings allow TLS 1.2 and 1.3. The implementation separates SNI from the HTTP
  authority, requires HTTP/2 ALPN for HTTP/2 routes, and checks the negotiated cipher suite.
  The seeded key-transparency tests cover tree root, frontier, monitoring paths, next-monitor
  bounds and VRF encoding termination.

### Platform limits

- The TLS provider controls signature-scheme and key-exchange-group advertisement, ordering and
  availability. Ed25519, ML-DSA, and X25519MLKEM768 support depends on that provider. Linux and
  macOS configure the supported cipher allowlist before negotiation. Windows uses Schannel's
  cipher offer and validates the negotiated cipher before sending application data.
  [Microsoft CipherSuitesPolicy documentation](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.ciphersuitespolicy.-ctor?view=net-10.0)
- The native-trust callback checks the validated .NET path against the eMudhra denylist. The
  .NET path can differ from the raw peer chain that BoringSSL sees. Signal-pinned TLS verifies
  the final DER trust root explicitly. SGX and Nitro still use platform X.509 validation with
  offline evidence and pinned roots. BoringSSL error queue assertions stay upstream.
- The default WebSocket keepalive uses the .NET stack. `SignalNetworkOptions.WebSocketIdle` adds
  independent client and peer inactivity deadlines. Chat can observe a GOAWAY frame on the
  shared HTTP/2 connection and close the chat session while the generic HTTP/2 streams drain.
- Typed chat operations enforce the connection's authentication mode. A slow event consumer
  applies backpressure to the WebSocket reader. Registration retries after an abrupt socket
  disconnect and keeps the separate request deadline. HTTP 440 delivery failures default
  omitted reason and permanence fields.

### Stage 7b follow-up

- Stage 7d completes domain-fronted generic HTTPS routing. See Stage 7c for the connect-state
  port and typed gRPC surface, and the function ledger for the final service and attestation dispositions.
- The existing provisioning v1 sender rejects non-contributory public keys. Stage 7b retains
  that validation. Live-service and fixture collection runs are outside the local test suite.

## Stage 7c verification

The solution builds with zero warnings in Debug and Release. The full local test run passes
1,488 unit cases and 84 interop cases with zero skips.

`SignalNetwork.PreconnectChatAsync` races the chat routes through TLS and saves the winning
connection for 1.5 seconds. Authenticated chat can consume that connection once when its
resolved route and ALPN match. The loopback test upgrades on the same socket. Route races
discard partial outcomes after an overall deadline, apply long-term penalties to failed proxy
routes when only direct routes succeed, and preserve service backoff across network changes.
The virtual-clock tests cover interface monitoring by network event and polling, transport
success and failure before and during the grace period, and proxy versus direct outcome
classification. An untrusted self-issued certificate supplies the error after route exhaustion
unless a later route connects or returns a fatal error. Its detection uses the .NET chain
and certificate status. Tests cover loopback certificate rejection and confirmed upgrade
statuses, including how Retry-After controls service backoff. Additional Rust connect-state
cases are covered in Stage 7d.

`SignalGrpcClient` exposes typed requests and responses for all 115 RPCs in the bundled
service schemas. Local fakes verify every unary route and protobuf type. The transport follows
the service descriptors' anonymous authentication policy when creating gRPC requests. The receipt,
donation, credential, configuration, currency, relay and sticker APIs expose converted
application results, as do the device, username mutation and prekey APIs. The provisioning
wrapper verifies the secondary public key against the QR-code hash, maps peer expiration and
envelope failures, and decrypts one envelope in its single-use receive session. Local fakes
exercise both provisioning modes and the stream's event ordering and closure details. The
application-level accounts and MFA, backup media, and profiles and avatars conversions and
service fake coverage are described in Stage 7d.

SGX tests check the separate report, signature and report-data rejection paths using recorded
quotes. Nitro tests assert document, COSE, certificate and signature failures at their respective
validation steps. Stage 7d extends the offline SGX collateral and chat-service matrices.

Stage 7c adds 302 message backup cases covering account settings and avatar URLs, group snapshots and
membership records, distribution-list privacy and deletion, chat updates and pin expiry,
MobileCoin payments, poll records, call records, and standard, voice, view-once and story-reply
payloads. Stage 7d extends the unit coverage beyond those cases and the resource fixtures.

## Stage 7d verification

Debug and Release build with zero warnings. The local solution test run passes 1,885 unit
cases and 84 interop cases with zero skips.

- Generic HTTPS applies the winning route's HTTP authority and path prefix after TLS route
  selection. It preserves the escaped request path and query and uses the selected TLS name,
  roots and ALPN through direct, explicit-proxy and CDN reflector transports. Loopback tests
  cover reused HTTP/1.1 connections, HTTP/2 streaming on a configured HTTP/2 front, and generic
  chat HTTPS fallback to the deployed HTTP/1.1 fronting configuration. The deployed gRPC
  client requires an HTTP/2 route.
- The connect-state tests use a virtual clock for route scheduling and deadlines. The
  scheduler adds address spacing after taking the greater of the per-route cooldown and
  the remaining service cooldown. A local interface abort stops the shared route race.

| Upstream test in `rust/net/src/connect_state.rs` | C# counterpart |
|---|---|
| `connect_ws_successful` | `SignalRouteTests.WebSocketUpgradeFallsBack` |
| `connect_ws_timeout` | `SignalRouteTests.WebSocketUpgradeDeadline` and `OverallTimeoutDoesNotApplyPartialOutcomes` |
| `service_wide_error_is_recorded` | `SignalRouteTests.ServiceCooldownSurvivesInterfaceReset` |
| `ws_rejected_status_controls_service_wide_backoff` | `SignalRouteTests.ConfirmedUpgradeRejectionRecordsServiceCooldown` (five statuses) |
| `client_abort_transport_error_is_fatal`, `client_abort_transport_error_is_fatal_for_h2` | `SignalRouteTests.ClientAbortStopsSharedRace` and `InterfaceChangeAbortsConnection` |
| `self_signed_cert_is_reported_as_dedicated_error` | `SignalRouteTests.UntrustedCertificateAsFallback` |
| `cooldowns_reset_on_network_change_even_during_connect` | `SignalRouteTests.NetworkChangeReschedulesQueuedRoutes` |
| `service_level_cooldowns_are_applied_too`, `service_level_cooldowns_do_not_stack_with_route_cooldowns` | `SignalRouteTests.ServiceAndRouteCooldowns` |
| `connect_h2_successful` | `SignalRouteTests.Http2HandshakeFallsBack` and `SignalGrpcTests.BidirectionalStreaming` |
| `outcome_processing::outcome_processing_long_term_vs_short_term` | `SignalRouteTests.ClassifiesDirectAndProxiedOutcomes` (six permutations) |
| `preconnect_records_outcomes` | `SignalRouteTests.PreconnectionRecordsOutcomes` and `TlsPreconnectTests.AuthenticatedChatConsumesSavedTlsSocket` |

- Account wrappers decode identity, report, entitlement and capability responses. MFA wrappers
  validate TOTP and WebAuthn parameters, classify service rejections, encrypt metadata for
  updates and keep per-key metadata errors when listing keys. Local fakes check account and
  MFA response variants with and without optional fields.
- Backup wrappers sign anonymous credential presentations, convert upload forms, CDN and
  SVRB credentials, metadata and media pages, and stream copy and delete operations in batches
  of up to 1,000. Local fakes check presentation validation, cursor presence, key order,
  per-object results and stream-abort behavior.
- Profile wrappers read both encrypted profile formats, verify v2 entity tags, and write
  both formats in one request. They expose profile write conflicts and anonymous avatar
  credential, upload, lifetime extension and deletion operations. Local fakes check profile
  and avatar requests and responses. The upstream v2 ciphertext and entity-tag vectors
  provide independent wire checks.
- SGX collateral tests cover the upstream quoting-enclave mask and security-version cases,
  recorded endorsements headers, short trust paths, extra certificates outside the verified
  path, and the TCB and QE signing-key checks. These use recorded collateral or local test roots.
- Chat message tests exercise authenticated sends, sync sends, sealed sender, stories and
  multi-recipient sends over WebSocket and gRPC. Cases cover malformed device lists,
  unregistered destinations, unauthorized sends and rate-limit challenges. A gRPC sync
  response reporting a missing destination is treated as an invalid response.
- Backup tests cover chat styles, quotes and private replies, link previews, reaction and
  range ordering, sticker packs and favorites, contact attachments, and gift badge states.
  Utility cases cover chat folders, notification profiles, timestamp diagnostics, canonical
  ordering, short reads, container authentication and AES block and padding boundaries.

### Upstream test module inventory

Paths in each table are relative to its Rust crate. The C# column identifies where the
corresponding behavior is exercised. A row can cover several Rust modules when they use
the same managed entry point. The tables track coverage at module granularity. The
connect-state table above tracks individual cases.

#### `rust/message-backup`

| Upstream module | C# coverage |
|---|---|
| `src/args.rs` | `BackupWireTests.HexArgumentErrors` and `HexArgumentValue` |
| `src/backup.rs` | `BackupChatPermutationTests`, `BackupRecipientPermutationTests`, `BackupUpdatePayloadTests`, `MessageBackupInteropTests` |
| `src/backup/account_data.rs` | `BackupAccountPermutationTests`, `BackupParityTests.AvatarUrlPath` |
| `src/backup/call.rs` | `BackupPollPaymentCallTests` |
| `src/backup/chat.rs` | `BackupChatPermutationTests` |
| `src/backup/chat/admin_deleted.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/chat_style.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/contact_message.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/gift_badge.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/group.rs` | `BackupUpdatePayloadTests`, `BackupGroupDistributionTests`, `BackupParityTests.GroupUpdateProjection` |
| `src/backup/chat/link.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/payment.rs`, `src/backup/chat/poll.rs` | `BackupPollPaymentCallTests` |
| `src/backup/chat/pinned.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/quote.rs`, `src/backup/chat/reactions.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/standard_message.rs`, `src/backup/chat/sticker_message.rs`, `src/backup/chat/story_reply.rs`, `src/backup/chat/text.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat/update_message.rs`, `src/backup/chat/view_once_message.rs`, `src/backup/chat/voice_message.rs` | `BackupUpdatePayloadTests` |
| `src/backup/chat_folder.rs`, `src/backup/notification_profile.rs` | `BackupUpdatePayloadTests` |
| `src/backup/favorite_sticker.rs`, `src/backup/sticker.rs` | `BackupUpdatePayloadTests`, `MessageBackupInteropTests` |
| `src/backup/file.rs` | `BackupValidationTests` |
| `src/backup/recipient.rs` | `BackupRecipientPermutationTests`, `BackupGroupDistributionTests` |
| `src/backup/recipient/group.rs`, `src/backup/recipient/group/members.rs` | `BackupGroupDistributionTests` |
| `src/backup/serialize.rs` | `BackupUpdatePayloadTests.ComparableBackupOrder`, `BackupWireTests`, `MessageBackupInteropTests` |
| `src/backup/time.rs` | `BackupUpdatePayloadTests.TimestampUnits` and `TimestampWarningSuppression` |
| `src/frame.rs` | `BackupFrameTests` exercises the gzip member boundary and bounded file reads. `BackupWireTests` and `MessageBackupInteropTests` exercise the container fixtures. |
| `src/frame/aes_read.rs`, `src/frame/block_stream.rs`, `src/frame/cbc.rs`, `src/frame/mac_read.rs`, `src/frame/unpad.rs` | `BackupFrameTests` covers container-level CBC, authentication and padding behavior. Rust-specific asynchronous reader states have no direct C# fixture. |
| `src/frame/forward_secrecy.rs` | `BackupValidationTests`, `BackupWireTests`, `MessageBackupInteropTests` |
| `src/json/exporter.rs` | `BackupExporterTests`, `BackupWireTests.TakeoutCanonical`, `MessageBackupInteropTests` |
| `src/key.rs` | `BackupWireTests.KeyVectors`, `MessageBackupInteropTests` |
| `src/padding.rs` | `BackupSizingProperties`, `BackupWireTests`, `MessageBackupInteropTests` |
| `src/parse.rs` | `BackupFrameTests`, `BackupWireTests.DelimitedRecords` and `LargeDelimitedRecords` |
| `src/scramble.rs`, `src/scramble/randomize.rs` | `BackupWireTests.ScrambleUrl`, `BackupWireTests.ScrambledCanonical`, `BackupParityTests.ScrambledPayment` |
| `src/unknown.rs` | `BackupWireTests.UnknownFields`, `MessageBackupInteropTests` |
| `src/bin/validator/main.rs` | `BackupWireTests` and `MessageBackupInteropTests` exercise the library paths. The port provides no validator command-line executable. |
| `macros/src/lib.rs` | `BackupWireTests.UnknownFields` exercises traversal with generated .NET descriptors. The Rust procedural macro has no C# counterpart. |
| `tests/test_cases.rs` | `BackupWireTests`, `MessageBackupInteropTests` |

#### `rust/net`

| Upstream module | C# coverage |
|---|---|
| `src/cdsi.rs`, `src/svr2.rs`, `src/svr2/types.rs` | `EnclaveClientTests`, `LiveSignalTests`, `Svr2ClientTests`, `SvrInteropTests` |
| `src/svrb.rs`, `src/svrb/ppss_ops.rs` | `SvrbTests`, `SvrbBackupChainTests`, `EnclaveClientTests`, `SvrInteropTests` |
| `src/certs.rs` | `SignalInfrastructureTests.SignalRoots` |
| `src/env.rs` | `SignalRouteTests.EnvironmentRoutes` |
| `src/connect_state.rs` | `SignalRouteTests`, `SignalGrpcTests`, `TlsPreconnectTests` (case mapping above) |
| `src/chat.rs`, `src/chat/server_requests.rs`, `src/chat/ws.rs`, `src/ws.rs` | `LiveSignalTests`, `ChatFailureTests`, `TlsPreconnectTests` |
| `infra/src/certs.rs`, `infra/src/tcp_ssl.rs` | `SignalInfrastructureTests`, `LiveSignalTests`. BoringSSL error-queue and provider-specific negotiation assertions cannot run on the .NET TLS provider. |
| `infra/src/dns.rs`, `infra/src/dns/custom_resolver.rs`, `infra/src/dns/dns_message.rs`, `infra/src/dns/lookup_result.rs` | `SignalDnsTests`, `SignalInfrastructureTests` |
| `infra/src/errors.rs` | `ServiceTrustTests.OriginalConsistentCertificateHashes` checks the original reproducible certificate fingerprints over local TLS. BoringSSL error stack entries are provider-specific. |
| `infra/src/http_client.rs` | `SignalRouteTests.HttpsRoutePathAndAuthority`, `SignalGrpcTests` |
| `infra/src/lib.rs` | `SignalRouteProviderReferenceTests.OriginalConnectionInfoDescription` checks the same address, resolver and route descriptions exposed by `SignalConnectionInfo`. |
| `infra/src/route.rs`, `infra/src/route/connect.rs`, `infra/src/route/http.rs`, `infra/src/route/schedule.rs`, `infra/src/route/resolve.rs` | `SignalRouteTests`, `SignalDnsTests` |
| `infra/src/route/connect/interface_monitor.rs` | `SignalRouteTests.InterfaceChangeAbortsConnection` and `InterfaceMonitorPreservesCompletedResult` |
| `infra/src/route/connect/preconnect.rs` | `TlsPreconnectTests`, `SignalRouteTests.PreconnectionRecordsOutcomes` |
| `infra/src/route/connect/static_tcp_timeout.rs`, `infra/src/route/connect/variable_timeout.rs` | `SignalInfrastructureTests.AllowedCiphersAndTlsTimeout`, `SignalRouteTests` |
| `infra/src/route/connect/logging.rs` | `SignalRouteProviderReferenceTests.OriginalConnectionLoggingThreshold` checks the original fast and slow timing cases against the route warning callback. |
| `infra/src/route/proxy.rs`, `infra/src/tcp_ssl/proxy.rs`, `infra/src/tcp_ssl/proxy/https.rs`, `infra/src/tcp_ssl/proxy/reflector.rs`, `infra/src/tcp_ssl/proxy/socks.rs` | `SignalInfrastructureTests`, `SignalRouteTests` |
| `infra/src/stream.rs`, `infra/src/ws.rs`, `infra/src/ws/attested.rs`, `infra/src/ws/connection.rs` | `LiveSignalTests`, `SignalRouteTests`, `EnclaveClientTests` |
| `infra/src/utils.rs`, `infra/src/utils/binary_heap.rs`, `infra/src/utils/oneshot_broadcast.rs` | `SignalRouteTests`, `SignalDnsTests` cover scheduling and joined lookup behavior through .NET collection and task primitives. |
| `chat/src/api.rs`, `chat/src/api/messages.rs`, `chat/src/ws.rs` | `ChatFailureTests`, `LiveSignalTests`, `SignalGrpcServiceTests` |
| `chat/src/api/backups.rs` | `SignalGrpcServiceTests.BackupMediaPageResponse` and `CopyBackupMediaBatches` verify the presentation and its signature against a local issuer. |
| `chat/src/api/keytrans.rs`, `chat/src/api/keytrans/monitor_and_search.rs`, `chat/src/api/keytrans/integration_tests.rs`, `chat/src/grpc/keytrans.rs`, `chat/src/ws/keytrans.rs` | `ChatKeyTransparencyTests`, `KeyTransparencyTests`, `SignalGrpcTests` |
| `chat/src/api/registration.rs`, `chat/src/api/registration/session_id.rs`, `chat/src/registration.rs`, `chat/src/registration/service.rs`, `chat/src/ws/registration/request.rs`, `chat/src/ws/registration/error.rs` | `RegistrationServiceTests`, `ChatFailureTests` |
| `chat/src/grpc.rs`, `chat/src/stream_util.rs` | `SignalGrpcTests`, `ChatFailureTests`, `SignalProvisioningSessionTests`, `SignalGrpcServiceTests` |
| `chat/src/grpc/accounts.rs`, `chat/src/grpc/backups.rs`, `chat/src/grpc/profiles.rs`, `chat/src/grpc/profiles/profile_utils.rs` | `SignalGrpcServiceTests` with account, backup and profile-specific reply fakes and upstream profile vectors |
| `chat/src/grpc/call_quality.rs` | `SignalGrpcServiceTests.SubmitCallQualitySurvey` sends both upstream survey cases anonymously over loopback HTTP/2. It checks all populated fields and absence of optional values in the empty case. |
| `chat/src/grpc/credentials.rs`, `chat/src/grpc/devices.rs`, `chat/src/grpc/donations.rs` | `SignalGrpcServiceTests` |
| `chat/src/grpc/keys.rs` | `SignalGrpcTests`, `SignalGrpcServiceTests` |
| `chat/src/grpc/login_purchase.rs`, `chat/src/grpc/one_time_donations.rs`, `chat/src/grpc/payments.rs`, `chat/src/grpc/subscriptions.rs` | `SignalGrpcServiceTests` |
| `chat/src/grpc/messages.rs`, `chat/src/ws/messages.rs` | `SignalGrpcServiceTests`, `LiveSignalTests` |
| `chat/src/grpc/provisioning.rs` | `SignalProvisioningSessionTests`, `SignalGrpcServiceTests` |
| `chat/src/grpc/remote_configuration.rs`, `chat/src/grpc/stickers.rs`, `chat/src/grpc/usernames.rs` | `SignalGrpcServiceTests` |
| `chat/src/ws/backups.rs` | `LiveSignalTests.LegacyBackupUploadForm` covers both paths, padded header encoding, decoded form fields and 401, 403, 413 and 500. The form fixture uses HTTPS to satisfy managed upload location validation. |
| `chat/src/ws/profiles.rs` | `LiveSignalTests.LegacyAccountExistence` covers the four ACI and PNI found and missing combinations using anonymous HEAD requests. |
| `chat/src/ws/usernames.rs` | `LiveSignalTests.LegacyUsernameHash` covers success, malformed ACI, missing and server errors with a 32-byte URL-safe hash. `LegacyUsernameLink` covers success, malformed base64, missing, server errors, a mismatched entropy value and an authenticated invalid username. `SignalGrpcServiceTests.UsernameHashTransportSelection` checks the HTTP/2 upgrade, anonymous gRPC not-found reply and remote configuration selection of the legacy frame instead. |
| `chat/src/logging.rs` | Rust redaction and tracing output cases stay with the upstream tracing implementation. |
| `tests/cdsi_connect.rs`, `tests/svr2_connect.rs`, `tests/chat_connect_timing.rs`, `tests/dns_lookup.rs` | `LiveSignalTests`, `EnclaveClientTests`, `SignalRouteTests`, `SignalDnsTests` use loopback or recorded inputs. Live DNS and service timing need access to the corresponding endpoints. |

#### `rust/attest`

| Upstream module | C# coverage |
|---|---|
| `src/cds2.rs`, `src/svr2.rs` | `SgxAttestationTests`, `NoiseInteropTests` |
| `src/cert_chain.rs` | `SgxCollateralTests`. The platform X.509 chain engine provides the verified path. |
| `src/dcap.rs` | `SgxCollateralTests`, `SgxAttestationTests` |
| `src/dcap/endorsements.rs`, `src/dcap/evidence.rs`, `src/dcap/sgx_quote.rs`, `src/dcap/sgx_x509.rs` | `SgxAttestationTests`, `SgxCollateralTests` |
| `src/error.rs` | Managed attestation exceptions are checked in `SgxAttestationTests` and `NitroAttestationTests`. Rust error trait propagation has no direct .NET test. |
| `src/nitro.rs` | `NitroAttestationTests` |
| `src/sgx_session.rs` | The four `test_clock_skew` inputs run in `RecordedSessionClockSkew` with the recorded PCK CRL. `RecordedSession` verifies the 48-byte NK response and both 19-byte transport messages from `test_happy_path`, and also runs the hybrid handshake. `RecordedSessionRejectsWrongPrivateKey` checks the clamped and unclamped inputs from `test_mismatched_keys` and `test_invalid_private_key` for authentication failure. |
| `src/util.rs` | `SgxAttestationTests` and `SgxCollateralTests` exercise byte layouts through the managed parsers. |
| `tests/hsm_enclave.rs` | `NoiseTests`, `NoiseInteropTests` |

#### Attestation cases

| Rust case | Managed coverage or reason |
|---|---|
| `src/cds2.rs::attest_cds2` and `src/svr2.rs::attest_svr2` | `SgxAttestationTests.RecordedCds2` and `RecordedSvr2` use the recorded measurements, evidence and timestamps to start the post-quantum handshakes. |
| `src/svr2.rs::attest_svr2_bad_config` and `raft_config_matches` | `RecordedSvr2` rejects a changed group ID with a valid quote. `RaftConfigFields` checks the successful value and each of the seven upstream single-field differences against the managed attestation comparison. |
| `src/dcap.rs::test_verify_remote_attestation` and `test_verify_remote_attestation_accepted_sw_advisories_not_present` | `RecordedCds2` checks the recorded public key with the exact accepted advisory list and with the additional advisory. |
| `src/dcap.rs::test_verify_remote_attestation_expired_attestation` and `test_attestation_metrics` | `RecordedCds2` rejects verification two years after the recorded timestamp. `Metrics` checks the three recorded Unix second values. |
| `src/dcap.rs::debug_flag`, `tcb_fmspc_mismatch`, `tcb_pceid_mismatch`, `bad_vendor_id` and `bad_mrsigner` | Individually signed local report or collateral variations run in `SgxCollateralTests.AttestationPolicy`. |
| `src/dcap.rs::check_attributes` and `check_miscselct` | The 11 attribute and eight distinct miscellaneous mask permutations run in `QuotingEnclaveAttributeMask` and `QuotingEnclaveMiscMask`. The latter combines the identical accepted assertion appearing twice in Rust. |
| `src/dcap.rs::qe_id_valid_tcb_level`, `qe_id_unknown`, `qe_id_outdated_tcb_level` and `qe_id_revoked_tcb_level` | `QuotingEnclaveTcbLevel` and `AttestationPolicy` check a matching current version, no eligible level, and matches at outdated and revoked levels. |
| `src/dcap.rs::revoked_pck`, `revoked_other_pck`, `revoked_other_root`, `revoked_tcb_signer` and `revoked_qe_id_signer` | Each matching or unrelated certificate revocation is injected in `CertificateRolesAndRevocation` and checked against the locally issued chain. |
| `src/dcap.rs::v2_tcb_level`, `tcb_level_too_low_tcb_info`, `tcb_level_too_low_enclave_identity`, `unsupported_tcb_level` and `sw_hardening_needed` | `AttestationPolicy` verifies the v2 TCB layout, both evaluation minima, unsupported TCB requirements and acceptance or rejection of the declared advisory. The public verifier applies the advisory allowlist at verification time. |
| `src/dcap.rs::tcb_signed_with_pck_should_fail`, `qe_id_signed_with_pck_should_fail`, `pck_crl_signed_with_nonsgx_cert_should_fail` and `pck_signed_with_nonsgx_cert_should_fail` | The local collateral matrix checks incorrect signer names and rejects JSON signed with the PCK key. The PCK and CRL issuer cases validate the separate platform roles. |
| `src/dcap.rs::tcb_signed_with_pck_extra_certs_before_root_should_fail`, `tcb_signed_with_pck_extra_certs_after_root_should_fail` and `qe_id_signed_with_pck_extra_certs_after_root_should_fail` | `SgxCollateralTests.CollateralSignerPathMustMatchVerifiedPath` uses a local CA chain to exercise all three signer and path combinations. |
| `src/dcap/evidence.rs::from_bytes`, `custom_claims`, `null_terminated_claims`, `underflow_claims` and `empty_claims` | `RecordedQuoteSignatures` checks the encoded measurement and recorded claims key. `CustomClaims` checks terminated and unterminated UTF-8 names, truncated claims and an empty collection. |
| `src/dcap/endorsements.rs::verify_signature_chain_integrity` | The Rust test loads the bytes and leaves its parser call commented. There is no assertion to port. |
| `src/dcap/endorsements.rs::make_endorsements`, `make_endorsements_header`, `parse_tcb_info_v2` and `parse_tcb_info_v3` | `RecordedEndorsementsHeader` and `ParseTcbInfo` check the recorded header and both TCB layouts, including the matching FMSPC, status, component versions and advisory presence. |
| `src/dcap/sgx_x509.rs::test_deserialization` | `ParsePckExtension` checks the recorded PCE ID, PCE SVN and first component. |
| `src/dcap/sgx_quote.rs::valid_quote_from_disk` | `RecordedQuoteSignatures` parses the recorded quote and verifies its signatures. |
| `src/dcap/sgx_quote.rs::isv_sig_bad_body`, `isv_sig_bad_mrenclave`, `isv_sig_bad_sig`, `qe_sig_bad_report`, `qe_sig_bad_sig`, `qe_sig_bad_signer`, `qe_report_bad_attest_key`, `qe_report_bad_report` and `qe_report_bad_auth_data` | `QuoteVerificationLayers` checks each mutated layer and distinguishes signature rejection from report data binding rejection. |
| `src/dcap/sgx_quote.rs::deserialize_bad_version`, `deserialize_underflow` and `deserialize_unsupported_key_type` | `BadQuoteEncoding` checks bad quote version, truncation and the unsupported signing key or certification type. |
| `src/cert_chain.rs::sort_reversed`, `sort_ordered`, `sort_unordered`, `sort_small`, `sort_singleton` and `new_chain_from_unsorted_certs` | `SortCertificateChain`, `ShortCertificateChains` and `SortsLongCertificateChain` check the ordering of all the supplied certificates, including the five-certificate permutation. |
| `src/cert_chain.rs::validate_valid_chain`, `validate_invalid_chain`, `validate_checks_chains_match` and `validate_checks_chain_lengths_match` | The chain fixtures check a complete trusted path, missing intermediates, unrelated certificates and redundant trusted roots. The platform engine verifies the path and the managed parser can reject malformed paths earlier. |
| `src/cert_chain.rs::validate_revoked_from_root`, `validate_revoked_from_intermediate`, `validate_other_revoked` and `validate_no_revoked` | `CertificateRolesAndRevocation` checks root revocation of the platform CA, platform revocation of the PCK leaf, unrelated serials and empty revocation lists at the managed DCAP boundary. |
| `src/nitro.rs::test_extract_attestation_doc`, `test_attestation` and `test_canonical_serialization` | `NitroAttestationTests.RecordedEvidence` verifies both COSE signatures at their recorded timestamps and checks PCR values for the second document. `CanonicalStructure` matches the upstream signature input bytes. |
| `src/nitro.rs::test_expired_cert`, `test_not_yet_valid_cert` and `test_invalid_signature` | `InvalidCertificateTime` checks past and future certificate failures. `InvalidCose` changes the first signature byte and verifies rejection at the signature validation step. |
| `src/nitro.rs::test_invalid_cose_sign1_signature_len`, `test_invalid_cose_sign1_empty_payload`, `test_invalid_cose_sign1_payload_too_large` and `test_invalid_cose_sign1_invalid_header` | Separate `InvalidCose` rows check malformed envelope fields with the original verifier. |
| `src/nitro.rs::test_non_string_keys`, `test_empty_module_id`, `test_invalid_digest`, `test_zero_timestamp`, `test_empty_pcrs`, `test_too_many_pcrs`, `test_invalid_pcr_index`, `test_invalid_pcr_length`, `test_empty_certificate`, `test_certificate_too_long`, `test_public_key_too_long`, `test_user_data_too_long` and `test_nonce_too_long` | Each has a document mutation and expected validation error in `InvalidDocument`. |
| `src/error.rs::test_basic`, `test_propagation`, `test_propagation_across_domains` and `test_propagate_std_error` | These assert Rust's contextual error formatting and trait conversion. Managed exceptions use .NET message and inner exception semantics through the specific validators. |
| `src/util.rs::test_strip_trailing_null_byte`, `test_read_from_bytes` and `test_read_bytes` | Rust has independent slice mutation and zerocopy endian helpers. The managed validators use spans and `BinaryPrimitives`; `CustomClaims` and `RecordedEndorsementsHeader` exercise the decoded wire values. |
| `tests/hsm_enclave.rs::test_hsm_enclave_happy_path` and `test_hsm_enclave_codehash_mismatch` | `NoiseTests.HsmMeasurement` checks the original code hash, 80-byte handshake response, rejection of the untrusted hash and both 19-byte transport messages. |

#### Key transparency cases

| Rust case | Managed coverage |
|---|---|
| `rust/keytrans/src/lib.rs::monitoring_data_try_from` | `KeyTransparencyTests.StoredMonitoringBoundaries` checks all ten input combinations. It round-trips the valid representations and rejects invalid index lengths, out-of-range positions and missing or out-of-range pointers. |
| `rust/keytrans/src/lib.rs::account_data_accepts_well_formed_store` and `account_data_rejects_malformed_stored_root` | `KeyTransparencyTests.StoredAccountRootLength` restores the well-formed 32-byte root and rejects the empty, short and long roots. |
| `rust/keytrans/src/guide.rs::test_version_proof_guide` and `test_most_recent_proof_guide` | `TreeProofTests.GuidesProofSearch` checks all six boundaries, every requested entry's range, the returned step index and the resolved leaf. |
| `rust/keytrans/src/implicit.rs::direct_path_values` | `TreeProofTests.BoundedMonitoringPath` checks all nine input triples through the managed monitoring path. That path exposes only ancestors greater than the monitored entry, so the lower ancestors in the Rust direct path do not appear in the managed results. |
| `rust/keytrans/src/implicit.rs::root_prop`, `frontier_prop`, `full_monitoring_path_prop`, `full_monitoring_path_rejects_entry_outside_range` and `next_monitor_prop` | `TreeProofTests.ImplicitTreeProperties` checks the same root coverage, ordered frontier bounds, path length and invalid range assertions over deterministic inputs that include small and maximum-size trees. |
| `rust/keytrans/src/implicit.rs::monitoring_path_rejects_node_outside_range` and `next_monitor_returns_none_for_some_large_entries` | `TreeProofTests.MonitoringRejectsOutOfRangeNodes` and `NextMonitorLargeEntries` check the full small-tree sweep and the six empty and large-position outcomes. |
| `rust/keytrans/src/log.rs::test_evaluate_batch_proof` and `test_verify_consistency_proof` | `TreeProofTests.BatchInclusion` checks the same ordered six leaves, seven proof hashes and expected root. `VerifyConsistency` checks acceptance for the original roots and rejection when either supplies the wrong root. |
| `rust/keytrans/src/commitments.rs::test_commit` | `KeyTransparencyTests.Commitment` checks the four upstream key and value permutations against their recorded digests. |
| Remaining log, VRF and proof verification cases | `TreeProofTests`, `KeyTransparencyTests` and `VerificationTests` cover the log topology, proof and point vectors, signature selection, baseline permutations, timestamp limits and monitoring transitions. [PortingTests.md](PortingTests.md) gives the function-level mapping. |

#### CDSI cases

| Rust case in `rust/net/src/cdsi.rs` | Managed coverage |
|---|---|
| `parse_lookup_response_entries` and `serialize_acis_and_access_keys` | `EnclaveClientTests.ParseLookupEntries` and `SerializeLookup` check presence and order of IDs, malformed triples, zero-number entries, permits and big-endian ACI and E164 encodings. |
| `lookup_success` | `EnclaveClientTests.LookupSuccess` checks the token before acknowledgement, multiple response packets, normal close and permit counter. |
| `large_request_split` | `EnclaveClientTests.LargeLookupUsesOneMessagePerProtobuf` checks both 20,000-number fields, the 20,000 ACI/access-key pairs and the token against independent expectations after Noise reassembly. The oversized response contains 20,000 verified record numbers. |
| `websocket_close_with_rate_limit_exceeded_after_initial_request`, `websocket_close_with_rate_limit_exceeded_after_token_ack` and `websocket_invalid_token_close` | `EnclaveClientTests.LookupClose` checks close code and retry-delay propagation in both rate-limit phases and rejection of an invalid token. |

#### Backup reader cases

| Rust case | Managed coverage or reason |
|---|---|
| `aes_read::aes_reader_round_trip` | `BackupFrameTests.ContainerPayloadRoundTrip` covers the four output sizes through authenticated AES-CBC and gzip. |
| `aes_read::aes_reader_inner_returns_pending` | Rust feeds 15, 1, 17 and 15 ciphertext bytes and asserts which plaintext blocks become available before EOF. The managed entry point takes a complete container and authenticates it before returning a stream. `ContainerSnapshotReadBoundaries` checks the same 34-byte plaintext, application read sizes and EOF after the caller releases the input. |
| `aes_read::aes_reader_too_short` | `AuthenticatedContainerRejectsBadBlocks` checks the 10-byte short block with a valid container MAC. |
| `aes_read::into_inner` | The managed reader takes a span and returns a decompressed stream. There is no inner ciphertext reader to recover or inspect. |
| `block_stream::empty`, `block_stream::multiple_blocks` and `block_stream::exact_block_stream_valid` | The managed container does not expose a stream of individual ciphertext blocks. Empty application output and multi-block round trips run in `ContainerPayloadRoundTrip`. An authenticated empty ciphertext is rejected by `AuthenticatedContainerRejectsBadBlocks`. |
| `block_stream::reader_returns_pending` | Rust retains one byte from `abc` across a pending poll, completes the second block with `d` and emits `e` at EOF. The managed ciphertext input is a span and has no incomplete reads or observable ciphertext block boundaries. `ContainerSnapshotReadBoundaries` checks the equivalent end-of-output behavior. |
| `block_stream::reader_returns_error` and `block_stream::exact_block_stream_converts_error` | There is no fallible ciphertext stream or generic error conversion. Managed stream-based frame reads propagate source errors in `FrameShortReadsAndIoError`. |
| `block_stream::exact_block_stream_ragged_block` | `AuthenticatedContainerRejectsBadBlocks` checks a ragged final block after complete blocks as well as a truncated first block. The managed container rejects the total ciphertext length before decryption. |
| `cbc::stream_empty`, `cbc::stream_decrypts` and `cbc::stream_passes_errors` | .NET AES-CBC supplies the block transform in one operation. Managed container fixtures cover empty and multiple payload blocks and ciphertext truncation. No upstream block stream errors enter that transform. |
| `mac_read::mac_read` | `ContainerHmacMismatch` reads an independently assembled container and rejects a modified tag. The managed HMAC consumes a snapshot of the IV and ciphertext as a single input. |
| `unpad::empty`, `unpad::single`, `unpad::multiple`, `unpad::last_is_all_padding` and `unpad::empty_without_padding` | PKCS#7 removal belongs to the .NET AES provider and the library exposes only the decompressed bytes. Container fixtures check empty and nonempty output and invalid padding. Rust's individual unpadded block emissions have no managed counterpart. |
| `parse::read_length_delimited_empty` and `read_length_delimited_truncated` | `BackupWireTests.DelimitedRecords` checks end of input and a truncated payload after the length field. |
| `parse::read_length_delimited_huge_length_truncated` and `read_length_delimited_larger_than_preallocation` | `BackupWireTests.LargeDelimitedRecords` checks a length of `uint.MaxValue` with no body and a valid frame over three preallocation blocks. |
| `parse::read_length_delimited_exceeds_max_len`, `read_length_delimited_multiple_messages` and `varint_read_with_empty_target_slice` | `BackupFrameTests.ReadRecordMaximumLength` checks the same maximum before copying any payload. `ReadsConsecutiveUpstreamRecords` checks all three record sizes on a source that forbids zero-length reads, including the multibyte length and EOF. |
| `backup/chat/view_once_message.rs::valid_view_once_message` and `view_once_message` | `BackupUpdatePayloadTests.ViewOnceMessageFields` accepts a valid attachment with reactions, no reactions and an already viewed message. It rejects the empty reaction and attachment without a pointer. |
| `backup/chat/voice_message.rs::valid_voice_message` and `voice_message` | `BackupUpdatePayloadTests.VoiceMessageFields` accepts one voice attachment, an absent quote and absent reactions. It rejects an empty reaction and zero or multiple attachments. |

#### DNS message cases

| Rust case in `rust/net/infra/src/dns/dns_message.rs` | Managed coverage or reason |
|---|---|
| `valid_requests_identical` and `request_allows_dot_at_the_end` | `SignalDnsTests.QueryNameEncoding` checks the same complete query and the single optional trailing DNS root marker. |
| `invalid_name_too_long`, `invalid_name_label_too_long` and `invalid_name_empty_label` | `QueryNameLengthLimits` and `EmptyQueryLabel` check the longest encoded name and label and the original invalid inputs. |
| `valid_response_parsed_correctly` | `SignalDnsTests.ReadsMinimumAddressTtl` reads both addresses and the minimum TTL from the original response values. `CachedResultExpires` checks cache expiration with a virtual clock. |
| `invalid_message_error_parsing_data`, `error_response_code_handled_correctly` and `response_with_no_answers_handled_correctly` | `ReadsOnlyMatchingAddressRecords` checks the corresponding empty lookup results. The managed resolver applies fallback on these results. |
| `unexpected_resource_record_is_skipped` and `record_with_invalid_data_is_skipped` | `ReadsOnlyMatchingAddressRecords` skips the unrelated RR type and an incorrect address data width before the valid A record. The managed reader has no caller-supplied record decoder. |
| `compressed_name_format_handled_correctly`, `compressed_name_format_handles_errors` and `compressed_name_pointer_depth_limit` | `SignalDnsTests.CompressedDnsOwnerName`, `InvalidCompressedDnsOwnerName` and `DnsCompressionDepth` check valid compression, invalid targets, and the 127-pointer boundary in complete address replies. |

#### Live upstream cases excluded from local verification

| Rust case | External dependency |
|---|---|
| `rust/net/tests/cdsi_connect.rs::can_connect_to_cdsi_staging` | Contacts the staging CDSI enclave with staging credentials and requires current attestation collateral. |
| `rust/net/tests/svr2_connect.rs::connecting_to_missing_enclave_is_enclave_not_found` | Contacts the staging SVR2 host and checks its handling of a nonexistent measurement. |
| `rust/net/tests/dns_lookup.rs::dns_over_https_lookup` | Makes live Cloudflare DoH lookups for signal.org and requires both IPv4 and IPv6 records. |
| `rust/net/src/env.rs::live_resolve_eq_static_resolution` | Makes live Cloudflare DoH requests and compares the static fallback records against deployed production and staging chat and CDSI hostnames. |
| `rust/net/chat/src/api/keytrans/integration_tests.rs::search_permutations_integration_test` | Eight staging WebSocket and gRPC combinations query the deployed log for an ACI with optional E164 and username hash. |
| `rust/net/chat/src/api/keytrans/integration_tests.rs::search_with_version_integration_test` | Both transports query staging for an earlier stored key version. |
| `rust/net/chat/src/api/keytrans/integration_tests.rs::distinguished_integration_test` | Four staging cases fetch a current distinguished head with or without a previous one. |
| `rust/net/chat/src/api/keytrans/integration_tests.rs::monitor_permutations_integration_test` | Eight staging cases request proofs for the monitored ACI with optional E164 and username hash. |
| `rust/net/chat/src/api/keytrans/integration_tests.rs::search_with_wrong_identity_key_integration` and `search_for_account_that_isnt` | Both transports check deployed staging permission errors for an incorrect identity key and an absent account. |

### Coverage still open

- Live staging key transparency requires `search_permutations_integration_test`,
  `search_with_version_integration_test`, `distinguished_integration_test`,
  `monitor_permutations_integration_test`, `search_with_wrong_identity_key_integration`
  and `search_for_account_that_isnt`.
- Live enclave tests are `can_connect_to_cdsi_staging` and
  `connecting_to_missing_enclave_is_enclave_not_found`.
- Public DNS tests are `live_resolve_eq_static_resolution` and `dns_over_https_lookup`.
  The [function ledger](PortingTests.md) records the current service dependency for each case.

## Stage 8 verification

Debug and Release build with zero warnings. The solution passes 703 unit cases and 84 interop
cases with zero skips. Stage 8 adds 113 unit cases and 36 interop cases.

The test port includes all 46 resources from `rust/message-backup/tests/res`. The 18 valid
JSON cases are validated and encrypted in both container formats. The 10 invalid JSON cases
produce the upstream error text, and the two encrypted upstream cases decrypt to their
expected protobuf data. The canonical, scrambled, and takeout JSON outputs match the three
upstream expected files byte for byte after normalizing checkout line endings.

The official Node oracle checks both backup key constructors, validates C# output in both
container formats, and agrees on HMAC failure, semantic errors, nested unknown fields, and
compression interval sizing. The published Windows npm native binary omits the
`ComparableBackup_ReadUnencrypted` testing entry point. The comparable-string check uses the
upstream Rust fixture on that binary and also exercises the live comparison when the native
entry point is available.

The managed validator processes frames sequentially and retains recipient and chat metadata.
The encrypted container API snapshots the authenticated body in memory and uses .NET AES and
gzip. The reader requires a complete first member and ignores the trailing bytes.
The stream overloads authenticate an encrypted temporary snapshot and stream
its decrypted frames. Low-level protobuf and compression errors can use .NET diagnostic text. The randomized
padding sampler uses the operating system CSPRNG. The encryption helper follows upstream's
bucketed export path. The compression interval and randomized padding APIs can be used by a
writer that controls DEFLATE block boundaries.

The port includes upstream unit vectors for keys, framing, sizing, unknown fields, scrambling,
forward secrecy metadata, and attachment locators and pointers, plus the complete resource-based
integration matrix. Stage 7b adds seeded samples for the positive padding, minimum size,
distribution and spread properties. It adds chat frame, chat item, expiration and contact
validation permutations. Stage 7c adds the record and payload permutations described above.
The upstream CLI harness stays upstream. The library tests exercise its comparable,
scramble and takeout output paths against the upstream artifacts. The method-level
ledger reconciles all 239 backup test functions. The standalone comparable serializer
matches `expected_serialized_backup.json`, including the numeric backup tier. The
container reader and public comparable API validate the completed recipient set.

## Stage 9a verification

Debug and Release build with zero warnings. The solution passes 2,170 unit cases and
84 interop cases with zero skips. Stage 9a adds 285 managed unit cases.

`LibSignal.Service` and `LibSignal.Media` ship in the existing assembly and NuGet package.
All fourteen schemas come from Signal-Android v8.40.2. Google.Protobuf.Tools 3.37.1
generated the C# types in service-specific namespaces without changing protobuf packages
or field definitions. The wire tests check imports, proto2 defaults, proto3 optional
presence, oneof selection, and unknown-field reserialization.

The service cipher uses the existing managed session, sender-key, certificate, sealed
sender, and provisioning implementations. The attachment tests independently verify its
CBC, full HMAC, SHA-256, and cumulative HMAC encodings. Tests also cover double-layer
archived media, archived thumbnails, sticker pack keys, padding, digest streams, legacy
profile fields, avatar authentication, and typed provisioning. The message tests cover
data, quote, mention, attachment, contact, story, edit, call, receipt, typing, and linked-device
wire models. The envelope validator tests cover the Android range, timestamp, poll,
plaintext, attachment, and sync cases. A local attachment resolver and in-memory protocol
stores provide the test dependencies.

The MP4 and WebP port uses mp4san 0.5.4 and webpsan 0.5.4. Both crate archives were
checked against the SHA-256 digests in libsignal's Cargo.lock. The managed tests cover
MP4 box layout and offset relocation, and WebP chunk order, animation, and lossless
bitstreams, including the upstream largest-image vector. Attachment preparation runs the
sanitizer before writing ciphertext.

### Test port differences

- The Android crypto and message tests run as MSTest scenarios. The avatar reader
  authenticates a complete snapshot before returning plaintext, so the Java assertions
  about the encrypted source cursor during incremental reads are specific to Android.
  The managed tests check all three upstream application read sizes and tag rejection.
- The MP4 managed API uses .NET stream lengths and signed 64-bit offsets. Rust's
  synthetic cases near `u64::MAX`, the FFmpeg and GPAC cross-checks, and the media corpus
  invoked by the crates' separate `test-data.rs` harnesses are outside the managed test run.
  The published crate archives include those harnesses without the corpus files.
- JVM provider setup, Kotlin optional utility tests, and Android transport mocks have no
  direct managed equivalents in Stage 9a. The remaining service transport and pipeline
  tests belong to 9b through 9d.

## Stage 9b verification

Debug and Release build with zero warnings. Each configuration passes 2,419 unit
cases and 84 interop cases, with zero skips. Stage 9b adds 249 managed unit cases.

The service WebSocket wraps the managed chat connection. The adapter exposes connection
state transitions, health callbacks, keepalive leases, delivery batches and acknowledgement callbacks.
`PushServiceSocket` accepts separate HTTPS clients for service, storage and CDN authorities.
`ServiceEndpoints` provides the Android production and staging direct authorities and
the production circumvention catalogs for the service, storage and CDNs 0, 2 and 3.
It preserves the endpoint status, headers, and body for application-level error handling.
The attachment uploader supports a seekable ciphertext snapshot and a bounded single-pass
stream. The single-pass resume path digests the acknowledged prefix before sending the
remaining bytes. A resumed download validates the returned range before appending bytes.

`AccountApi`, `KeysApi`, `MessageApi`, `ProfileService`, `RegistrationApi`, `LinkDeviceApi`,
`StorageServiceApi`, `GroupsV2Api`, `CdsiV2Service`, `SecureValueRecoveryV2` and `ArchiveApi`
use the existing `LibSignal.Net` and service primitives. The provisional WebSocket accepts
the Android v1 provisioning messages. The post-quantum path uses the Stage 7 gRPC
provisioning stream and Stage 6 hybrid cipher. Payment, one-time donation, subscription,
login purchase and delivery certificate methods expose typed request and response data.
The registration APIs cover the original phone-number flow and V2 anonymous sessions,
device claiming, account recovery and registration with a Signal Login receipt.

`DonationsApiTests.Endpoint` generates its cases from the public methods on
`DonationsApi`. Each case checks the WebSocket request, its authentication mode and
the result against a local TLS server.

| API methods | Request paths and error fixtures |
|---|---|
| `GetDonationsConfigurationAsync`, `GetBankMandateAsync` | `GET /v1/subscription/configuration` and `GET /v1/subscription/bank_mandate/{type}` send the locale and decode the localized response. |
| `GetSubscriptionAsync`, `PutSubscriptionAsync`, `CreateSubscriberAsync`, `DeleteSubscriptionAsync` | `/v1/subscription/{subscriberId}` preserves the padded identifier, the empty PUT body and the create-only permit. All four cover 403 and 404. |
| `UpdateSubscriptionLevelAsync` | `PUT /v1/subscription/{subscriberId}/level/{level}/{currency}/{idempotencyKey}` covers escaped parameters, HTTP 440 and its malformed-payload fallback. |
| `CreateStripeOneTimePaymentIntentAsync`, `CreateStripeSubscriptionPaymentMethodAsync` | `POST /v1/subscription/boost/create` and `POST /v1/subscription/{subscriberId}/create_payment_method?type={type}` check the permit, intent payload or JSON string, and client secret. |
| `CreatePayPalOneTimePaymentIntentAsync`, `ConfirmPayPalOneTimePaymentIntentAsync`, `CreatePayPalPaymentMethodAsync` | The boost create and confirm paths cover HTTP 400 and 409. Confirm also covers HTTP 440. The subscriber payment method path covers HTTP 403 and 404. |
| `SubmitReceiptCredentialsAsync`, `SubmitBoostReceiptCredentialsAsync` | Both `receipt_credentials` paths check serialized zkgroup bytes, HTTP 204 pending issuance, and HTTP 402 with valid and malformed error payloads. |
| `SetDefaultStripeSubscriptionPaymentMethodAsync`, `SetDefaultIdealSubscriptionPaymentMethodAsync`, `SetDefaultPayPalSubscriptionPaymentMethodAsync`, `LinkPlayBillingPurchaseTokenAsync` | Subscriber POSTs check escaped identifiers and their JSON string body. |
| `RedeemReceiptAsync`, `RedeemArchivesReceiptAsync`, `CreatePermitsAsync` | The authenticated donation and archive requests serialize receipts and permits in padded base64. Permit creation covers HTTP 429. |

| API surface | Reflection-generated local fixtures |
|---|---|
| `RegistrationApi` | `RegistrationEndpointTests.Endpoint` checks verification session creation, lookup and updates, code request and submission, account and secondary-device registration, restore selection and both SVR credential checks. The status fixtures cover conflicting session state, challenges, expired codes, lock details, provider failures and device limits. |
| `PushServiceSocket` | `PushEndpointTests.Endpoint` checks raw service requests, CDN attachments, stickers, avatars, backups, forward-secrecy metadata, last modification time, typed SVR2 and SVR3 credential matches, and calling requests. The calling fixture also covers valid and missing HTTP 307 redirect locations. |
| `CdnUploads` | `CdnEndpointTests.Endpoint` selects applicable CDN numbers from the upload methods and checks headers, exact body bytes, offsets, signed forms and upload errors. |
| `MessageApi` | `MessageEndpointTests.Endpoint` checks single- and multi-recipient sends and spam reports, including typed device mismatch, unregistered recipients, proof challenges and rate limits. |
| `GroupsV2Api`, `StorageServiceApi` | `StorageEndpointTests.Endpoint` checks service credentials, manifests, record operations, group state, avatar form, changes and history, member revision, join info and external credentials. Fixtures cover distinct group conflicts, timestamp requirements and binary storage errors. |
| `AccountApi`, `LinkDeviceApi`, `KeysApi`, `ProfileService`, `PaymentsApi`, `CertificateApi` | `ChatServiceEndpointTests.Endpoint` checks the WebSocket paths, long-poll responses, profile avatar transport, and typed account, profile and key errors. `SignalGrpcServiceTests.AndroidAccountAndDeviceEndpoint` checks device and account operations and both steps of v2 provisioning. |
| `ArchiveApi` | `ArchiveEndpointTests.Endpoint` checks signed anonymous media listing, backup credential issuance, ID reservation and rotation, and the CDN download. `SignalGrpcServiceTests.AndroidArchiveGrpcEndpoint` checks the other archive requests, including signed presentations, anonymous authorization, media stream failures, and oversized upload forms. |
| `AttachmentUploader`, `CdsiV2Service`, `SecureValueRecoveryV2`, `SecureValueRecoveryV3`, `ProvisioningSocket` | `AttachmentEndpointTests.Endpoint` exercises upload form and resume failures for every upload overload. `EnclaveAuthorizationEndpointTests.Endpoint` checks the three chat credential paths. `EnclaveClientTests` and `ServiceApiTests` exercise CDSI token persistence, SVR2 resume and deletion, and link and re-registration provisioning. |
| `CallingApi`, `ProvisioningApi`, `RateLimitChallengeApi`, `RemoteConfigApi`, `UsernameApi` | `NetworkEndpointTests.Endpoint` checks the endpoints moved into Android's network module. Cases check survey protobuf presence and timestamps, calling and provisioning requests, challenge payloads, entity-tag cache hits, and anonymous username lookups. |
| `LoginPurchaseApi` | `LoginPurchaseEndpointTests.Endpoint` checks unauthenticated configuration and receipt issuance, including pending purchases and processor errors. |
| `RegistrationApiV2` | `RegistrationV2EndpointTests.Endpoint` checks unauthenticated session and backup-credential requests, restore selection, linked-device registration, and registration with a verified phone session, Signal Login receipt or ACI recovery credential. Cases check null field rules, Basic authorization, MFA details and operation-specific errors. |

The Android APIs that delegate directly to libsignal share the managed gRPC and enclave
implementations. `SignalGrpcServiceTests.UnaryMethodUsesDescriptor` enumerates the corresponding
account, MFA, device, profiles, keys, remote configuration, attachment, messaging, user lookup
and anonymous archive descriptors. An in-process TLS server checks each unary call over HTTP/2,
including the authorization header, protobuf frame and gRPC status trailers. The Android account,
provisioning and archive fixtures use the same server for populated requests and endpoint errors,
as do the account, MFA, profile and messaging conversion cases. `SignalGrpcBackupTests.cs`
also exercises batched media calls. The legacy profile fixtures check the versioned paths,
anonymous authorization and issuance of the requested credential.

`ServiceApiTests` checks signed archive headers against a local credential issuer,
preserves registration session details on error, and exercises SVR2 PIN backup and restore
through an injected enclave exchange. The CDSI wrapper reuses the recorded and local
enclave tests in `EnclaveClientTests`.

| Android tests | Managed coverage |
|---|---|
| `ContentRange_parse_Test`, `ContentRange_parse_withInvalidStrings_Test`, `GroupMismatchedDevicesTest`, `GroupStaleDevicesTest` | `ServiceTransportTests` checks both valid ranges, the six invalid inputs, and the UUIDs and device lists in both group error payloads. |
| `CredentialsProviderTest` | The managed tests cover primary and linked usernames and the absence of an ACI. `Username` is nullable in C#. The REST helper falls back to the phone number for registration. |
| `NetworkResultTest` | NetworkResultTests checks all 21 Kotlin cases, including deferred status and application observers and exactly-once callback delivery through successful transformations. |
| `SignalWebSocketTest`, `LibSignalChatConnectionTest` | `ServiceTransportTests` and `ServiceWebSocketLifecycleTests` cover state listener order, precondition and timeout for reads, cancellation and late connection results, shared connection success and failure with queued sends, reverse-order replies, upgrade errors, health callbacks, leases, idle deferral during delivery, and acknowledgements after interruption and replacement. RxJava subscription and JVM logger stack-trace assertions exercise Android runtime behavior. |
| `DigestingRequestBodyTest`, `DigestingUploadStreamTest` | `ServiceApiTests` compares the original and resumed snapshot. `DigestingUploadStreamTests` compares ordered streams to the snapshot for CDN 2 and across the CDN 3 chunk boundary, including the complete SHA-256 and incremental MAC. Cases exercise progress, cancellation during a request, block boundaries, empty reads, backward offsets and resumes including a fully uploaded object. The managed router uses a bounded stream and the HTTP body consumes each chunk once. |
| `BlacklistingTrustManagerTest` | `ServiceTrustTests` uses the 16 Android certificates to verify the configured denylist and checks that platform trust failures propagate. JVM trust-manager cache assertions are specific to its delegate. |
| `SecondaryProvisioningCipherTest` | `ServiceProvisioningTests` exercises the typed link and registration ciphers. `ServiceApiTests` exercises the legacy provisional socket, and `SignalProvisioningSessionTests` covers the hybrid gRPC flow. |
| `SignalServiceNetworkAccess.kt` | `ServiceFrontTests` checks all nine country profiles and the combined catalog, routes both front providers through local HTTPS for each of the five authorities, and checks the bundled trust stores. TLS cipher suite selection follows platform support for `CipherSuitesPolicy`. |

`GroupsV2Api` exposes encrypted group state, history, join info and changes. Decryption,
change application and message pipelines belong to Stage 9c. The pinned app exposes legacy
SVR3 credentials and disables legacy SVR3 backup, restore and delete. The managed SVRB
workflow uses the `LibSignal.Net` clients.

### JVM-specific test differences

- RxJava subscription and Kotlin callback assertions are specific to Android's observable
  and result implementations. The managed tests check the transition sequences and result
  propagation through asynchronous streams and tasks.
- Android logger assertions check JVM stack-trace formatting and log capture. The managed
  tests check the resulting connection and request errors.
- JVM trust-manager caching belongs to the Java delegate. The managed tests check the
  Android root catalogs and certificate rejection through the operating system trust engine.

## Stage 9c coverage

The storage change builds with zero warnings in Debug and Release. Each
configuration passes 2,429 unit cases and 84 interop cases, with zero skips.
The messaging and store change raises the count to 2,439 unit cases in each
configuration, with the same 84 interop cases and zero warnings or skips.
The Groups v2 change passes 2,504 unit cases and 84 interop cases in each
configuration, with zero warnings or skips.
The account workflow change passes 2,517 unit cases and 84 interop cases in
each configuration, with zero warnings or skips.
The messaging follow-up passes 2,521 unit cases and 84 interop cases in
each configuration, with zero warnings or skips.
The group state and storage follow-up passes 2,589 unit cases and 84 interop
cases in each configuration, with zero warnings or skips.
The forced prekey rotation follow-up passes 2,598 unit cases and 84 interop
cases in each configuration, with zero warnings or skips.
The number-change verification, including the group parity fixtures in progress,
passes 2,621 unit cases and 84 interop cases in each configuration, with zero
warnings or skips.
The Groups v2 parity and messaging progress verification passes 2,629 unit
cases and 84 interop cases in each configuration, with zero warnings or skips.
The registration, linking and username workflow verification passes 2,640 unit
cases and 84 interop cases in each configuration, with zero warnings or skips.
The completed Stage 9c passes 2,649 unit cases and 84 interop cases in both
Debug and Release, with zero warnings or skips. The message exchange, upload,
registration and recovery tests use in-process fakes or loopback fixtures.

The table uses filenames relative to the upstream service sources unless a moved
source is named explicitly. Google.Protobuf represents unrecognized enum numbers
directly and preserves unknown payload fields through normal parsing and serialization.
MSTest data rows and shared fixtures exercise multiple Java and Kotlin scenarios.
Android UI, database integration, job scheduling and RxJava adapters are app concerns.

| Android file | Status | Managed coverage |
|---|---|---|
| `api/storage/AccountRecordExtensions.kt` | ported | Validates payment entropy and subscriber fields. The pinned contact's phone number stays on its protobuf. |
| `api/storage/ContactRecordExtensions.kt` | ported | Prefers typed binary ACI and PNI data and supports the legacy text forms. |
| `api/storage/IAPSubscriptionId.kt` | ported | Decodes the Google Play and Apple subscription variants. |
| `api/storage/ManifestRecordIdentifierExtensions.kt` | ported | Round-trips unknown enum values with Google.Protobuf. |
| `api/storage/RecordIkm.kt` | ported | Generates record IKM and derives item keys with HKDF. |
| `api/storage/SignalAccountRecord.kt` | ported | Typed account record and protobuf recovery. |
| `api/storage/SignalCallLinkRecord.kt` | ported | Typed call link record and protobuf recovery. |
| `api/storage/SignalChatFolderRecord.kt` | ported | Typed chat folder record and protobuf recovery. |
| `api/storage/SignalContactRecord.kt` | ported | Typed contact record, protobuf recovery and value equality. |
| `api/storage/SignalFavoriteStickerRecord.kt` | ported | Typed favorite sticker record and protobuf recovery. |
| `api/storage/SignalGroupV1Record.kt` | ported | Typed legacy record. Manifest reads carry its ID forward as opaque, matching Android. |
| `api/storage/SignalGroupV2Record.kt` | ported | Typed Groups v2 record and protobuf recovery. |
| `api/storage/SignalHiddenStickerPackRecord.kt` | ported | Typed hidden sticker pack record and protobuf recovery. |
| `api/storage/SignalInstalledStickerPackRecord.kt` | ported | Typed installed sticker pack record and protobuf recovery. |
| `api/storage/SignalNotificationProfileRecord.kt` | ported | Typed notification profile record and protobuf recovery. |
| `api/storage/SignalRecord.kt` | ported | Typed record contract, saved unknown fields and field-level differences. |
| `api/storage/SignalStorageCipher.kt` | ported | AES-GCM wire encoding and authenticated decryption. |
| `api/storage/SignalStorageManifest.kt` | ported | Local manifest serialization and encrypted service manifests. |
| `api/storage/SignalStorageRecord.kt` | ported | Typed record selection, opaque placeholders and item encryption. |
| `api/storage/SignalStoryDistributionListRecord.kt` | ported | Typed story distribution list record and protobuf recovery. |
| `api/storage/StorageAuthResponse.kt` | ported | `StorageServiceApi.GetAuthAsync` reads `username` and `password` from `/v1/storage/auth`, rejects a missing field and returns Basic authorization for the storage host. |
| `api/storage/StorageId.java` | ported | Value equality, replacement IDs, known and opaque types. |
| `api/storage/StorageRecordConverters.kt` | ported | Converts all eleven record types to and from their wire variants. |
| `api/storage/StorageRecordProtoUtil.kt` | intentionally replaced | `ManifestRecord.Identifier.TypeFieldNumber` supplies field number 2. A new `AccountRecord` supplies the default fields, with separate instances for the mutable managed protobuf type. |
| `api/storage/StorageServiceApi.kt` | ported | `StorageServiceApi` fetches authorization over chat, reads current or versioned manifests and encrypted records from the storage host and writes the next manifest with `sendRemoteManifestOnConflict=false`. It preserves 404 for absent manifests, 204 for unchanged versions and the original write failure response. |
| `api/storage/StoryDistributionListRecordExtensions.kt` | ported | Resolves binary or legacy textual recipients. |
| `lib/network/.../StorageServiceService.kt` | ported | Queries manifest versions, reads and writes authenticated manifests and record batches, and reports failures as managed exceptions. A loopback test checks the batch boundary and opaque identifiers. |
| `api/storage/SignalStorageCipherTest.java` | ported | Checks cipher symmetry and wrong-key rejection. |
| `api/storage/SignalContactRecordTest.java` | ported | Checks contact equality and hash behavior using distinct key buffers. |
| `api/kbs/MasterKeyTest.java` | ported | Uses the existing `SvrKey` type. The span constructor rejects both missing and incorrectly sized input with `ArgumentException`. |
| `api/SignalServiceMessageSender.java` | ported | Individual and sender-key fan-out, direct and group data, edits, stories, receipts, typing and calls, attachment uploads, retries, transcripts and linked-device sync. Reports the outcome of each recipient request and exposes a sync-only retry after recipient sends complete. Uses .NET tasks, callbacks and cancellation in place of RxJava. |
| `api/SignalServiceMessageReceiver.java` | ported | Downloads attachments, archived media, profiles, group avatars, stickers, backups, and link and sync data. The C# receiver also applies the pinned app’s destination and source checks, validates authenticated content, and returns decryption follow-up actions. |
| `api/crypto/SignalServiceCipher.java` | ported | Stage 9a cipher extended with shared session locking and sender metadata for retry receipts. |
| `api/crypto/SignalServiceCipherResult.kt` | ported | Returns decrypted content and authenticated metadata. |
| `api/crypto/EnvelopeContent.java` | ported | Stage 9a encrypted and exceptional plaintext content. |
| `api/crypto/EnvelopeMetadata.kt` | ported | Stage 9a local processing fields and protobuf conversion. |
| `api/crypto/ContentHint.java` | ported | Stage 9a hint mapping, reused by encrypted sends and retry receipts. |
| `api/crypto/SignalSessionBuilder.java` | ported | Asynchronous adapter builds sessions from validated bundles. |
| `api/crypto/SignalSessionCipher.java` | ported | Session adapter exposes encryption, decryption and peer registration and session version. |
| `api/crypto/SignalGroupSessionBuilder.java` | ported | Adapter creates and applies sender key distributions. |
| `api/crypto/SignalGroupCipher.java` | ported | Adapter encrypts and decrypts with a sender key store. |
| `api/crypto/SignalSealedSessionCipher.java` | ported | Stage 9a adapter uses managed sealed sender and the receiver validates certificate and inner sender. |
| `api/crypto/UntrustedIdentityException.java` | ported | The protocol exception carries the untrusted identity and the sender preserves it in its failure result. |
| `api/crypto/AttachmentCipherInputStream.kt` | ported | Stage 9a authenticated attachment, sticker and archive reads used by the receiver. |
| `api/crypto/AttachmentCipherOutputStream.kt` | ported | Stage 9a ciphertext and incremental digest pipeline used by the uploader. |
| `api/crypto/AttachmentCipherStreamUtil.kt` | ported | Calculates padded ciphertext sizing and integrity metadata for attachments. |
| `api/crypto/BetterCipherInputStream.kt` | ported | Managed read streams surface truncation and authentication failures while delivering verified bytes. |
| `api/crypto/Crypto.kt` | ported | Reuses the managed HKDF and content hint conversion in the service. |
| `api/crypto/DigestingOutputStream.java` | ported | Streams ciphertext digests as the uploader writes. |
| `api/crypto/DigestValidatingInputStream.kt` | ported | Verifies the stream digest against the expected bytes. |
| `api/crypto/IncrementalMacAdditionalValidationsInputStream.kt` | ported | Uses incremental MAC validation with the declared MAC, encrypted digest and plaintext hash. |
| `api/crypto/MacValidatingInputStream.kt` | ported | Validates received stream authentication. |
| `api/crypto/NoCipherOutputStream.java` | ported | Passes bytes through the digesting upload stream. |
| `api/crypto/ProfileCipher.java` | ported | Encrypts and authenticates versioned profile fields. |
| `api/crypto/ProfileCipherInputStream.java` | ported | Authenticates avatars before exposing plaintext. |
| `api/crypto/ProfileCipherOutputStream.java` | ported | Writes encrypted avatars and their upload digest. |
| `api/crypto/SkippingOutputStream.java` | ported | Consumes a leading prefix when continuing a known transfer. |
| `api/crypto/AttachmentCipherStreamUtilTest.kt` | ported | `AttachmentCipherTests` checks ciphertext lengths and digest coverage across padding boundaries. |
| `api/crypto/AttachmentCipherTest.kt` | ported | `AttachmentCipherTests` exercises regular and incremental attachment modes, archived media, thumbnails and stickers, including failure paths. |
| `api/crypto/AttachmentCipherTestHelper.kt` | not applicable | Managed tests construct the typed key material directly. |
| `api/crypto/DigestValidatingInputStreamTest.kt` | ported | `ValidatingStreamTests` checks successful and failed digests across read sizes. |
| `api/crypto/MacValidatingInputStreamTest.kt` | ported | `ValidatingStreamTests` verifies authentication with different read sizes and rejects modified MACs. |
| `api/crypto/ProfileCipherTest.java` | ported | `ProfileCipherTests` checks profile length buckets and stream authentication. |
| `api/crypto/SkippingOutputStreamTest.java` | ported | `ValidatingStreamTests` checks skip boundaries for direct writes and buffer slices. |
| `internal/crypto/PaddingInputStreamTest.kt` | ported | `ServicePaddingTests` checks padding over a size sweep and large-size arithmetic. |
| `internal/push/PushTransportDetails.java` | ported | Pads to the Android message length buckets and removes the sentinel before parsing. |
| `api/push/PushTransportDetailsTest.kt` | ported | `ServicePaddingTests` checks all lengths in the first three buckets and verifies the round trip. |
| `api/push/DistributionId.java` | ported | The service sender and sender key store use `Guid` for distribution IDs. |
| `api/push/ServiceIdType.java` | ported | `ServiceIdKind` distinguishes ACI from PNI. `KeysApi` writes `identity=aci` or `identity=pni` for the legacy per-identity endpoints and selects the corresponding gRPC key identity. |
| `api/push/ServiceIds.java` | ported | The service receiver and store compare typed ACI and PNI values from `ServiceIdentifiers`. |
| `api/push/SignalServiceAddress.java` | ported | `ServiceId` and `ProtocolAddress` provide typed addressing, with E.164 retained in message metadata. |
| `api/SignalServiceAccountDataStore.java` | ported | Asynchronous protocol stores and linked-device state. |
| `api/SignalServiceDataStore.java` | ported | Resolves separate ACI and PNI stores. |
| `api/SignalServicePreKeyStore.kt` | ported | Tracks superseded one-time Curve25519 prekeys and prunes them by age. |
| `api/SignalServiceKyberPreKeyStore.kt` | ported | Handles last-resort prekeys, one-time consumption, and stale key pruning. |
| `api/SignalServiceSenderKeyStore.java` | ported | Stores sender keys and per-device distribution history. |
| `api/SignalServiceSessionStore.java` | ported | Finds active sessions and archives superseded sessions. |
| `api/SignalSessionLock.java` | ported | Asynchronous lock with a disposable lease. |
| `api/messages/AttachmentUploader.kt` | ported | Reuses the Stage 9b encrypted and resumable upload path and transfers already encrypted link archives. |
| `api/messages/EnvelopeResponse.kt` | ported | Retains the delivery callback and timestamp even when parsing fails. |
| `api/messages/EnvelopeContentValidator.kt` | ported | Checks Android plaintext, envelope, data, story, edit, receipt, typing, call and linked-device sync rules before processing the message. |
| `api/messages/SendMessageResult.java` | ported | Typed delivery results with device IDs, unidentified state, sync eligibility and failures. |
| `api/messages/SignalServiceAttachment.kt` | ported | Shared attachment contract for local sources and remote pointers. |
| `api/messages/SignalServiceAttachmentPointer.kt` | ported | Converts attachment pointers, integrity metadata and CDN references. |
| `api/messages/SignalServiceAttachmentRemoteId.kt` | ported | Models numeric v2 IDs and v4 object keys. |
| `api/messages/SignalServiceAttachmentStream.kt` | ported | Holds upload source, size, progress, metadata and cancellation. |
| `api/messages/SignalServiceDataMessage.kt` | ported | Stage 9a conversion reused for delivery and transcript data. |
| `api/messages/SignalServiceEditMessage.kt` | ported | Carries the target timestamp and modified data message. |
| `api/messages/SignalServiceGroupV2.java` | ported | Uses the group master key, revision and optional signed change in the message context. |
| `api/messages/SignalServiceMessageLimits.kt` | ported | Checks message size and inline body limits. |
| `api/messages/SignalServiceMetadata.java` | ported | Converts authenticated service IDs, device, timing and delivery metadata. |
| `api/messages/SignalServicePreview.java` | ported | Linked preview metadata and its optional attachment. |
| `api/messages/SignalServiceReceiptMessage.java` | ported | Distinguishes delivery, read and viewed receipts and preserves message timestamps. |
| `api/messages/SignalServiceStickerManifest.java` | ported | Typed sticker manifest and CDN retrieval. |
| `api/messages/SignalServiceStoryMessage.java` | ported | Builds stories with media, text, group context and reply permissions. |
| `api/messages/SignalServiceStoryMessageRecipient.java` | ported | Preserves distribution membership and reply permissions when syncing stories. |
| `api/messages/SignalServiceTextAttachment.java` | ported | Converts story text, style, gradients, colors and previews. |
| `api/messages/SignalServiceTypingMessage.java` | ported | Sends and validates online-only typing updates. |
| `api/messages/calls/AnswerMessage.java` | ported | `AnswerMessage.ToProto` and `FromProto` carry the call ID and opaque answer bytes. The managed model preserves field presence for decoded messages. |
| `api/messages/calls/BusyMessage.java` | ported | `BusyMessage.ToProto` and `FromProto` preserve the call identifier and its presence. |
| `api/messages/calls/CallingResponse.java` | ported | `PushServiceSocket.MakeCallingRequestAsync` retains the request ID and returns the status and bytes of any final HTTP reply. It follows at most 20 requests for HTTP 307, keeps the verb and body, and reports missing redirect locations, I/O errors and timeouts as `CallingResponse.Error`. |
| `api/messages/calls/HangupMessage.java` | ported | `HangupMessage` preserves call ID, reason and device ID. Its code helpers match all five legacy strings, including `need_permission`, and reject unknown codes. |
| `api/messages/calls/IceUpdateMessage.java` | ported | `IceUpdateMessage` preserves each call ID and opaque candidate bytes. `SignalServiceCallMessage` retains the candidate order in the repeated wire field. |
| `api/messages/calls/OfferMessage.java` | ported | `OfferMessage` preserves call ID, type and opaque offer bytes. Its code helpers support the exact `audio_call` and `video_call` strings. |
| `api/messages/calls/OpaqueMessage.java` | ported | `OpaqueMessage` preserves data and optional urgency. `SignalServiceCallMessage.IsUrgent` recognizes `HandleImmediately` alongside offers and hangups. |
| `api/messages/calls/SignalServiceCallMessage.java` | ported | `SignalServiceCallMessage` selects offer, answer, ICE, hangup, busy or opaque content in the pinned receive order, preserving the destination device. Group sends use the stored group ID and timestamp, with the original high-priority cases. |
| `api/messages/calls/TurnServerInfo.kt` | ported | `TurnServerInfo` preserves username, password, hostname, URLs, URLs with IPs and TTL. The gRPC calling client also returns typed TURN relay entries. |
| `api/messages/shared/SharedContact.java` | ported | Converts shared contact details and avatar pointers in data messages. |
| `api/messages/multidevice/BlockedListMessage.kt` | ported | `BlockedListMessage` represents optional ACI or E.164 and block timestamps separately from groups. It combines legacy identifier lists and current timestamped entries, preferring the current value for each identifier. |
| `api/messages/multidevice/ConfigurationMessage.java` | ported | `ConfigurationMessage` preserves presence for all four linked-device settings, including an explicit false value. |
| `api/messages/multidevice/ContactsMessage.java` | ported | `ContactsMessage` converts the signed attachment pointer and completion flag. The sender uploads a contact stream before publishing the pointer. |
| `api/messages/multidevice/DeviceContact.kt` | ported | DeviceContact preserves the optional E164 and ACI, name, timer and timer version, inbox position and avatar. A contact needs at least one address. |
| `api/messages/multidevice/DeviceContactAvatar.kt` | ported | DeviceContactAvatar exposes the declared length, content type and bounded payload stream. The reader can advance after disposal or a partial read. |
| `api/messages/multidevice/DeviceContactsReader.kt` | ported | DeviceContactsReader parses sized ContactDetails records, prefers binary ACI to legacy text, keeps explicit inbox position zero, counts addressless skips and drains unread inline avatars. |
| `api/messages/multidevice/DeviceContactsWriter.kt` | ported | DeviceContactsWriter emits delimited ContactDetails and appends exactly the avatar bytes read. It owns the input avatar stream and omits the avatar entry when the stream is empty. |
| `api/messages/multidevice/DeviceInfo.kt` | ported | Typed device data and authenticated name and creation-time decoding. |
| `api/messages/multidevice/KeysMessage.kt` | ported | `KeysMessage` preserves the account entropy pool and media root backup key independently. The upstream sender only writes those fields. Field 1 for the obsolete storage key is reserved in the pinned schema. |
| `api/messages/multidevice/MessageRequestResponseMessage.java` | ported | `MessageRequestResponseMessage` preserves the individual ACI or group ID and the wire decision, including combined block and delete and block and spam. The pinned validator requires an ACI for individual requests. |
| `api/messages/multidevice/OutgoingPaymentMessage.java` | ported | `OutgoingPaymentMessage` preserves the recipient and note. Its MobileCoin protobuf retains the amount, fee, recipient address, receipt, block timestamp and index, public keys and key images. |
| `api/messages/multidevice/ReadMessage.java` | ported | `SyncedMessageReference.ToRead` writes the binary sender ACI and original timestamp. Read syncs are urgent. |
| `api/messages/multidevice/RegisterAsSecondaryDeviceResponse.kt` | ported | `RegisterAsSecondaryDeviceResponse` carries the ACI and PNI plus the assigned device ID. `RegistrationApi.RegisterLinkedDeviceAsync` uses the pinned response shape and the provisioning workflow validates the resulting identifiers. |
| `api/messages/multidevice/RequestMessage.java` | ported | `RequestMessage` preserves the contacts, blocked, configuration and keys requests. `SendSyncAsync` uses urgent delivery for contacts and keys by default and exposes an explicit priority override. |
| `api/messages/multidevice/SentTranscriptMessage.java` | ported | Converts and sends direct, group, edit and story transcripts. |
| `api/messages/multidevice/SignalServiceSyncMessage.java` | ported | `SignalServiceSyncMessage` has typed projections for contacts, read and view references, preferences, requests, keys, blocks, verification, payments and transcripts. The full protobuf retains the remaining call, sticker, attachment-backfill and device variants. The sender preserves per-variant urgency. |
| `api/messages/multidevice/StickerPackOperationMessage.java` | ported | Converts sticker pack sync operations. |
| `api/messages/multidevice/VerifiedMessage.java` | ported | Sends the cover message and syncs verification state. |
| `api/messages/multidevice/ViewedMessage.java` | ported | `SyncedMessageReference.ToViewed` writes the sender ACI and original timestamp. The pinned receiver requires an ACI. Viewed syncs use normal priority. |
| `api/messages/multidevice/ViewOnceOpenMessage.java` | ported | `SyncedMessageReference.ToViewOnceOpen` writes the sender ACI and timestamp. The pinned receiver requires an ACI. View-once-open syncs use normal priority. |
| `api/messages/multidevice/DeviceContactsReaderTest.kt` | ported | `DeviceContactsTests` combines the upstream round-trip, framing, timer, avatar and malformed-record cases. |
| `api/messages/EnvelopeContentValidatorTest.kt` | ported | Stage 9a `EnvelopeContentValidatorTests` combines the Android cases into table-driven fixtures. |
| `src/main/protowire/MessageProcessing.proto` | ported | Stage 9a generated schema used by the receive pipeline to persist complete messages. |
| `api/groupsv2/ChangeSetModifier.java` | ported | Shared change reconciliation operates on the corresponding encrypted and decrypted actions. |
| `api/groupsv2/ClientZkOperations.java` | ported | Creates auth, profile, and receipt presentations with existing zkgroup APIs. |
| `api/groupsv2/CredentialResponse.kt` | ported | `CredentialResponse` carries group and call-link credential lists independently and defaults omitted lists to empty. `StorageEndpointTests.Endpoint` checks the issued bytes, redemption day and omitted lists. |
| `api/groupsv2/DecryptChangeVerificationMode.kt` | ported | Verifies the server signature and group identifier or accepts actions from authenticated history. |
| `api/groupsv2/DecryptedGroupChangeActionsBuilderChangeSetModifier.kt` | ported | Decrypted protobuf changes are cloned and reconciled with current state. |
| `api/groupsv2/DecryptedGroupChangeLog.kt` | ported | Validates each logged snapshot and change's revision. |
| `api/groupsv2/DecryptedGroupExtensions.kt` | ported | Queries members, reports named action fields, classifies silent changes and builds tombstones. |
| `api/groupsv2/DecryptedGroupResponse.kt` | ported | Pairs decrypted state with the endorsement response. |
| `api/groupsv2/DecryptedGroupUtil.java` | ported | Applies membership and attribute changes to a clone, queries pending and requesting members, extracts identifier lists and removes a departed member from local state. |
| `api/groupsv2/GroupAvatarUploader.kt` | ported | Encrypts avatars as group attribute blobs and uses the CDN 0 upload form. |
| `api/groupsv2/GroupCandidate.java` | ported | `GroupCandidate` compares and hashes by service ID, supports removing or replacing a credential and checks its strict expiration boundary. Group operations validate credential ownership before choosing a direct add or invitation. |
| `api/groupsv2/GroupChangeActionsBuilderChangeSetModifier.kt` | ported | The matching encrypted actions are removed or rewritten in order. |
| `api/groupsv2/GroupChangeReconstruct.java` | ported | GroupChangeReconstruct takes the new revision, compares attributes and access policies, and derives membership changes by ACI. It distinguishes a direct add from invitation acceptance and request approval, and reconstructs edits to labels, credentials and bans. |
| `api/groupsv2/GroupChangeUtil.java` | ported | Both ResolveConflict overloads compare against decrypted group state, keep encrypted and decrypted actions aligned, convert existing invitations into promotions, and remove redundant member, access, label and termination changes. |
| `api/groupsv2/GroupHistoryPage.kt` | ported | Decrypted entries and endorsement response with the next revision from the transport range. |
| `api/groupsv2/GroupLinkNotActiveException.java` | ported | `GroupStatusException.IsBanned` recognizes `banned` case-insensitively on HTTP 403 responses to group join attempts. The optional raw reason and the original response are retained. |
| `api/groupsv2/GroupSendEndorsements.kt` | ported | Builds individual and combined group send tokens. |
| `api/groupsv2/GroupsV2Api.java` | ported | Stage 9b transport and Stage 9c encrypted workflows, including verified patch results with signed bytes and renewed endorsements. |
| `api/groupsv2/GroupsV2ApiHelper.kt` | ported | `GroupsV2Api.GetCredentialsAsync` requests `v101=true` from `/v1/certificate/auth/group`, starting at the supplied Unix second and ending seven days later. |
| `api/groupsv2/GroupsV2AuthorizationString.java` | ported | Encodes scoped Basic authorization using a verified temporal credential. |
| `api/groupsv2/GroupsV2Operations.java` | ported | Creates and decrypts group snapshots and changes through epoch 7 and handles endorsements. |
| `api/groupsv2/InvalidGroupStateException.java` | ported | Managed exceptions cover malformed identifiers, payloads and revision mismatches. |
| `api/groupsv2/NoCredentialForRedemptionTimeException.java` | ported | Returns an explicit missing-credential error when the requested day is absent. |
| `api/groupsv2/NotAbleToApplyGroupV2ChangeException.java` | ported | `GroupChangeApplicationException` reports invalid application or revision. |
| `api/groupsv2/ReceivedGroupSendEndorsements.kt` | ported | Binds verified endorsements to member ACIs in service order. |
| `api/groupsv2/TemporalCredential.kt` | ported | `TemporalCredential` carries the decoded credential bytes and Unix redemption-day seconds. The group and call-link lists share the wire shape. |
| `api/groupsv2/GroupsV2Operations_ban_Test.kt` | ported | Covers all four capacity and oldest-ban cases. |
| `api/groupsv2/GroupsV2Operations_decrypt_group_Test.java` | ported | Checks the schema inventory, decoded attributes and ordered collections with distinct credentials, roles, inviter IDs and times. |
| `api/groupsv2/GroupsV2Operations_decrypt_change_Test.java` | ported | Checks the action inventory, signature, group binding, epoch limits, attributes, credential and ciphertext variants, corrupted member labels and invite-link editor handling. |
| `api/groupsv2/GroupsV2Operations_decrypt_groupJoinInfo_Test.java` | ported | Both access policies and approval states, decrypted text, remaining fields and invalid blob handling. |
| `api/groupsv2/DecryptedGroupUtilTest.kt` | ported | Checks editor extraction, valid and malformed pending entries and removal list filtering. |
| `api/groupsv2/DecryptedGroupUtil_apply_Test.java` | ported | Tests revision handling, attribute and membership actions, compound access and role changes, redundant actions, invalid roles and input isolation. |
| `api/groupsv2/DecryptedGroupUtil_empty_Test.java` | ported | Checks the schema inventory, exercises each action field and checks combinations of silent and visible changes. |
| `api/groupsv2/GroupChangeUtil_changeIsEmpty_Test.java` | ported | Enumerates all wire action fields and checks metadata-only changes. |
| `api/groupsv2/GroupChangeUtil_resolveConflict_Test.java` | ported | Checks both addition rewrites, field-by-field retention and removal, and the alignment of encrypted actions in mixed batches. |
| `api/groupsv2/GroupChangeUtil_resolveConflict_decryptedOnly_Test.java` | ported | Checks the matching decrypted reconciliation, including missing members, stale delete-data instructions and termination flags. |
| `api/groupsv2/GroupChangeReconstructTest.java` | ported | Checks empty and revision-only changes and reconstructs attribute, role, key, label and membership changes, individually and in combination. |
| `api/groupsv2/TestZkGroupServer.java` | ported | Uses local server parameters to issue and verify profile credentials, signatures and endorsements. |
| `api/groupsv2/ProtoTestUtils.java` | not applicable | Google.Protobuf descriptors provide the field metadata directly. |
| `api/groupsv2/ProtobufTestUtils.java` | not applicable | Managed tests use schema descriptors and native protobuf equality. |
| `api/SignalServiceAccountManager.java` | ported | Builds on the existing account, Groups v2, registration and SVR APIs. The facade supplies account setup, identity consistency, network checks and cancellation of active REST requests. |
| `api/push/ServiceIdTests.kt` | ported | All seven text and binary test methods run against Android-compatible service identifier parsing. |
| `api/account/AccountApi.kt` | ported | `AccountApi` uses WebSocket for attributes, capabilities, identity, report, number change, account deletion and username confirmation. Push tokens, discoverability, registration lock and other username mutations use `SignalGrpcClient`. `SignalServiceAccountManager` pairs returned link handles with the local entropy. |
| `api/account/AccountAttributes.kt` | ported | `AccountAttributes` retains separate ACI and PNI registration IDs, the optional signaling key, name, lock, recovery password and access key, plus the original voice and video defaults. The capability dictionary carries the eight deployed wire flags. |
| `api/account/ChangePhoneNumberRequest.kt` | ported | `ChangePhoneNumberRequest.ToWire` writes `reglock`, the unpadded PNI identity and both per-device prekey maps, including `devicePniPqLastResortPrekeys`. `NumberChangeWorkflow` prepares the private keys and encrypted device messages. |
| `api/account/DeviceAttributes.kt` | ported | `DeviceAttributes` supplies the polling flag, both registration IDs, name and capabilities in `RegistrationApi.RegisterLinkedDeviceAsync` under `accountAttributes`. |
| `api/account/PreKeyCollection.kt` | ported | `PreparedDeviceIdentity` retains the signed EC and last-resort KEM private records. `ToRegistrationKeys` copies their public entries and the identity key, and `InstallAsync` checks the destination identity before saving private material. |
| `api/account/PreKeyUpload.kt` | ported | `PreKeyUpload` preserves the target ACI or PNI and the four nullable key families. `KeysApi.SetPreKeysAsync` writes only supplied families to either the legacy key state endpoint or the corresponding gRPC upload. |
| `api/push/SignedPreKeyEntity.kt` | ported | `KeysApi` sends the key ID, serialized EC public key and signature in the original JSON fields, with the key and signature encoded as unpadded base64. |
| `api/push/UsernameLinkComponents.kt` | ported | Preserves the binary order of entropy and handle in public username links. |
| `api/cds/CdsiV2Service.java` | ported | `SignalServiceAccountManager.DiscoverContactsAsync` obtains enclave authorization and supplies the prior numbers, new numbers, profile-key pairs and prior token to `CdsiClient`. The token callback runs before continuation. Typed results preserve the PNI, optional ACI, quota and invalid-argument, invalid-token and retry outcomes. |
| `api/svr/SecureValueRecoveryV2.kt` | ported | Stage 9b PIN backup and restore, with exposure state persisted before finishing through the account manager. |
| `api/svr/SecureValueRecoveryV3.kt` | ported | Stage 9b credential fetch matches the pinned app's legacy SVR3 surface. |
| `api/services/ProfileService.java` | ported | `ProfileService.GetProfileAsync` chooses the unversioned, versioned or expiring-credential GET path, accepts the locale header and retries an anonymous HTTP 401 on identified chat. The batch identity request sends a four-byte SHA-256 prefix and decodes replacement keys. |
| `api/profiles/AvatarUploadParams.java` | ported | The profile write accepts two independent flags for the current or replacement avatar. `ProfileService.SetProfileAsync` requests a CDN form only when the caller provides a new avatar. `UploadAvatarAsync` accepts the replacement stream. |
| `api/profiles/ProfileAndCredential.java` | ported | `ProfileAndCredential` retains the encrypted profile, the original credential request flag and an optional verified expiring credential. |
| `api/profiles/SignalServiceProfile.kt` | ported | `SignalServiceProfile` preserves the encrypted fields, `uuid`, raw badge objects and capability flags including `ssre2`. `ProfileService` treats invalid serialized credential bytes as absent and reports a valid structure whose signature proof fails. |
| `api/profiles/SignalServiceProfileWrite.kt` | ported | Applies authenticated encryption and field padding before writing a profile. |
| `internal/crypto/PrimaryProvisioningCipher.kt` | ported | Stage 9a typed legacy envelope encryption, reused when adding a linked device. |
| `internal/crypto/SecondaryProvisioningCipher.kt` | ported | Stage 9a authenticated envelope parsing, reused before generating the new device's keys. |
| `api/provisioning/ProvisioningMessage.kt` | ported | Builds and reads the provision message, including optional backup material. |
| `api/provisioning/ProvisioningSocket.kt` | ported | Receives and acknowledges the provisioning address and the encrypted message. |
| `api/provisioning/RestoreMethod.kt` | ported | Stage 9b exposes the primary device restore selection request with its opaque token. |
| `core/util-jvm/.../crypto/DeviceNameCipher.kt` | ported | Device-name AES-CTR with HMAC-derived synthetic IV and key, using the original protobuf schema. |
| `core/util-jvm/.../crypto/DeviceNameCipherTest.kt` | ported | UTF-8 round trip, rejecting modified ciphertext, wrong key and invalid protobuf. |
| `lib/network/.../api/RegistrationApiV2.kt` | ported | Stage 9b endpoints reused for verification and account or linked-device creation. |
| `lib/network/.../api/LinkDeviceApi.kt` | ported | Stage 9b endpoints reused to provision legacy and post-quantum devices and wait for confirmation. |
| `api/link/LinkedDeviceVerificationCodeResponse.kt` | ported | Returns the provisioning code and confirmation token. |
| `api/link/SetLinkedDeviceTransferArchiveRequest.kt` | ported | Publishes an archive or a transfer decision for a specific linked registration. |
| `api/link/TransferArchiveError.kt` | ported | Sends and reads relink and continue-without-upload decisions. |
| `api/link/TransferArchiveResponse.kt` | ported | Uses the returned CDN location for authenticated archive download. |
| `api/link/WaitForLinkedDeviceResponse.kt` | ported | Preserves the registration identifier and decrypts device metadata after confirmation. |
| `app/.../registration/data/RegistrationRepository.kt` | ported | Starts and resumes verification, registers with a code or recovery proof, installs device keys and exposes restore selection. Apps supply UI and Android push integration and persist their registration and backup state. |
| `app/.../linkdevice/LinkDeviceRepository.kt` | ported | Provisions and confirms a link, records its acceptance on the primary and exchanges validated link archives. `LinkedDeviceTransferTests.PublishesAndOpensArchive` checks frame recovery, bounded download allocation and a publish retry after one upload. Apps import authenticated backup frames into their database and schedule device maintenance. |
| `app/.../linkdevice/LinkDeviceRepositoryTest.kt` | ported | Checks replacement forms for expired locations, continued uploads after transient failures and immediate return of rejected uploads. |
| `app/.../jobs/AccountConsistencyWorkerJob.kt` | ported | Checks the registered ACI and optional PNI against their profile identities. Apps schedule checks and decide how to persist a re-registration requirement. |
| `app/.../components/settings/app/changenumber/ChangeNumberRepository.kt` | ported | Prepares distinct per-device registrations, persists the attempt before sending, repairs linked sessions and installs the confirmed number and PNI through a replaceable store. Apps own database updates and scheduling after commit. |
| `app/.../migrations/FixChangeNumberErrorMigrationJob.kt` | ported | Reconciles a saved attempt against the account number and the reported PNI public identity. Apps decide when to run reconciliation. |
| `app/.../messages/SyncMessageProcessor.kt` (PNI change) | ported | Accepts a fresh authenticated update from the primary, validates the serializations and signatures, and installs the new PNI without replacing ACI sessions. Tests use actual ciphertext exchanged between two in-process devices. |
| `app/.../profiles/manage/UsernameRepository.kt` | ported | Supports exact and candidate reservations, reclaim, current link updates, decoding, anonymous resolution and the consecutive-mismatch policy. Apps persist username and link state and schedule consistency checks and sync. |
| `app/.../profiles/manage/UsernameRepositoryTest.kt` | ported | Rejects a one-character link payload and checks eligibility for primary and linked devices with and without storage sync. |
| `api/keys/KeysApi.kt` | ported | Stage 9b prekey operations supply the sender and refresh workflows. |
| `api/keys/PreKeyRepository.kt` | ported | Fetches missing bundles in bounded parallel batches, establishes sessions under the account lock, and reports new sessions after releasing the lock. The Android database batch wrapper is app-specific. |
| `app/.../crypto/PreKeyUtil.java` | ported | Generates batches with distinct IDs, persists private records, retains historical keys and prunes stale records. |
| `app/.../crypto/storage/PreKeyMetadataStore.kt` | ported | Replaceable refresh metadata with an in-memory implementation. |
| `app/.../jobs/PreKeysSyncJob.kt` | ported | Replenishes one-time keys, rotates repeated-use keys and checks consistency for forced refresh. Stores the PNI override across failures and exposes the refresh-due predicate. Apps provide scheduling and job persistence. |
| `app/.../jobs/PreKeysSyncJobTest.kt` | ported | Covers all eight upstream forced-refresh cases with a virtual clock and in-process fake, plus count and age boundaries. The fixture injects upload results directly in place of Android's jobs and application dependency graph. |

## Stage 9d coverage

The supplied Signal-Android v8.40.2 checkout has 382 tracked files under `src/main`
(158 Java, 210 Kotlin and 14 protobuf schemas), compared with the task's count of 425.
Its `src/test` has 56 Java and Kotlin files and four resources. Moved files and
app workflows outside those trees are tracked in the earlier stage tables.

Debug and Release each build with zero warnings and pass 4,398 unit and 84 interop
cases with zero skips. The production inventory lists 231 ported files, 149 intentional replacements
and two inapplicable files. The test inventory lists 52 ported
files, two intentional replacements and six inapplicable files. The production audit
compares the upstream bodies with their managed counterparts. The Android test audit
checks the inputs and assertions of all 727 upstream functions. The file inventory and
the [function ledger](PortingTests.md#android-srctest) record their dispositions.

`python tools/audit_upstream_tests.py <reference directory> --check` checks that the
production and test file tables match the pinned Android checkout and that the Rust
and Android function totals match the ledger.

File paths are relative to the indicated upstream tree. The common prefix
`java/org/whispersystems/signalservice/` is omitted.

### `src/main`

| Upstream file | Status | Managed counterpart or reason |
|---|---|---|
| `java/com/squareup/wire/internal/CountNonDefault.kt` | intentionally replaced | Google.Protobuf generates its own field and oneof serialization. The Wire runtime shim has no C# call site. |
| `api/account/AccountApi.kt` | ported | `AccountApi` uses WebSocket for attributes, capabilities, identity, report, number change, account deletion and username confirmation. Push tokens, discoverability, registration lock and other username mutations use `SignalGrpcClient`. `SignalServiceAccountManager` pairs returned link handles with the local entropy. |
| `api/account/AccountAttributes.kt` | ported | `AccountAttributes` retains separate ACI and PNI registration IDs, the optional signaling key, name, lock, recovery password and access key, plus the original voice and video defaults. The capability dictionary carries the eight deployed wire flags. |
| `api/account/ChangePhoneNumberRequest.kt` | ported | `ChangePhoneNumberRequest.ToWire` writes `reglock`, the unpadded PNI identity and both per-device prekey maps, including `devicePniPqLastResortPrekeys`. `NumberChangeWorkflow` prepares the private keys and encrypted device messages. |
| `api/account/DeviceAttributes.kt` | ported | `DeviceAttributes` supplies the polling flag, both registration IDs, name and capabilities in `RegistrationApi.RegisterLinkedDeviceAsync` under `accountAttributes`. |
| `api/account/PreKeyCollection.kt` | ported | `PreparedDeviceIdentity` retains the signed EC and last-resort KEM private records. `ToRegistrationKeys` copies their public entries and the identity key, and `InstallAsync` checks the destination identity before saving private material. |
| `api/account/PreKeyUpload.kt` | ported | `PreKeyUpload` preserves the target ACI or PNI and the four nullable key families. `KeysApi.SetPreKeysAsync` writes only supplied families to either the legacy key state endpoint or the corresponding gRPC upload. |
| `api/archive/ArchiveCredentialPresentation.kt` | ported | `BackupAuthentication` signs the serialized presentation. The legacy archive methods send padded base64 in `X-Signal-ZK-Auth` and `X-Signal-ZK-Auth-Signature`. |
| `api/archive/ArchiveServiceAccess.kt` | ported | `ArchiveServiceAccess.Authenticate` binds an issued response and its redemption time to the chosen key and archive type, verifies it against the server parameters and derives the signing key. |
| `api/archive/ArchiveServiceAccessPair.kt` | intentionally replaced | `ArchiveCredentials` keeps the message and media credentials in separate lists. Each `ArchiveServiceAccess` binds one credential to its backup key. |
| `api/archive/ArchiveServiceCredential.kt` | ported | `ArchiveServiceCredential` retains the serialized credential bytes and its Unix redemption time. `ArchiveApi.GetCredentialsAsync` decodes the base64 response for messages and media separately. |
| `api/archive/GetArchiveCdnCredentialsResponse.kt` | ported | `ArchiveApi.GetCdnCredentialsAsync` returns the complete header map for the requested CDN. The gRPC reply exposes the temporary credentials as header entries. |
| `api/cds/CdsiV2Service.java` | ported | `SignalServiceAccountManager.DiscoverContactsAsync` obtains enclave authorization and supplies the prior numbers, new numbers, profile-key pairs and prior token to `CdsiClient`. The token callback runs before continuation. Typed results preserve the PNI, optional ACI, quota and invalid-argument, invalid-token and retry outcomes. |
| `api/ContentTooLargeException.java` | intentionally replaced | `SignalServiceMessageSender` keeps `InvalidDataException` for envelope limits and includes encoded byte counts and the protobuf size tree. Inline text is measured as UTF-8 before attachment uploads. |
| `api/crypto/AttachmentCipherInputStream.kt` | ported | `AttachmentCipherInputStream` verifies HMAC and optional ciphertext SHA-256, applies incremental MACs to authenticated chunks, trims bucket padding and checks the optional plaintext hash. It handles regular attachments, both backup media layers, thumbnails and sticker key derivation. |
| `api/crypto/AttachmentCipherOutputStream.kt` | ported | `AttachmentCipherOutputStream` uses the 32-byte AES and MAC halves, writes the 16-byte IV, AES-CBC with PKCS padding and a 32-byte HMAC. `AttachmentDigest` captures the complete ciphertext SHA-256 and optional chunk MAC. |
| `api/crypto/AttachmentCipherStreamUtil.kt` | ported | Calculates padded ciphertext sizing and integrity metadata for attachments. |
| `api/crypto/BetterCipherInputStream.kt` | ported | Managed read streams surface truncation and authentication failures while delivering verified bytes. |
| `api/crypto/ContentHint.java` | ported | `ServiceCrypto.GetContentHint` maps the wire values for resendable and implicit and falls back to default for unknown values. `EnvelopeContent` includes the hint when sealing. |
| `api/crypto/Crypto.kt` | ported | `ServiceCrypto.Hkdf` derives SHA-256 HKDF output using the original input key, info, optional salt and requested output length. `ServiceApiTests.EmptyHkdfOutput` checks zero bytes with omitted or explicit salt. |
| `api/crypto/DigestingOutputStream.java` | ported | `DigestingOutputStream` forwards writes and accumulates their exact bytes in the SHA-256 digester. The attachment subclasses feed it the IV, ciphertext and authentication trailer. |
| `api/crypto/DigestValidatingInputStream.kt` | ported | `DigestValidatingInputStream` accumulates SHA-256 and validates the expected wire digest at EOF. The managed tests check short, exact and invalid inputs. |
| `api/crypto/EnvelopeContent.java` | ported | `EnvelopeContent` chooses protocol-padded service protobufs or exceptional preframed plaintext, preserves hint and group metadata and exposes the correct serialized length. `SignalServiceCipher.EncryptAsync` selects sealed or unsealed delivery for each device. |
| `api/crypto/EnvelopeMetadata.kt` | ported | `EnvelopeMetadata` converts source and destination binary service IDs, device, sealed-sender bit, optional E.164 and group fields and ciphertext type to and from the local metadata protobuf. |
| `api/crypto/IncrementalMacAdditionalValidationsInputStream.kt` | ported | Uses incremental MAC validation with the declared MAC, encrypted digest and plaintext hash. |
| `api/crypto/MacValidatingInputStream.kt` | ported | `MacValidatingInputStream` accumulates HMAC over the covered ciphertext, buffers the authentication trailer and distinguishes a truncated trailer from an incorrect MAC. |
| `api/crypto/NoCipherOutputStream.java` | ported | `NoCipherOutputStream` writes unmodified bytes through `DigestingOutputStream`; the reported SHA-256 covers the complete transmitted input. |
| `api/crypto/ProfileCipher.java` | ported | `ProfileCipher` applies the 53/257 UTF-8 name buckets, 128/254/512 about buckets and fixed emoji padding. It preserves AES-GCM nonce and tag layout, little-endian payment length, optional booleans and constant-time unidentified-access verification. |
| `api/crypto/ProfileCipherInputStream.java` | intentionally replaced | `ProfileAvatarCiphertextReader` reads the 12-byte nonce and preserves the 16-byte rolling authentication tag. It reads one source byte per ciphertext byte delivered to the decryptor. The public `ProfileCipherInputStream` waits for authentication before serving its plaintext snapshot. |
| `api/crypto/ProfileCipherOutputStream.java` | ported | `ProfileCipherOutputStream` writes the 12-byte nonce immediately, encrypts writes and appends the remaining ciphertext and 16-byte tag on disposal. The digest covers all transmitted bytes, and the length helper adds exactly 28 bytes. |
| `api/crypto/SignalGroupCipher.java` | ported | `SignalGroupCipher` invokes `GroupCipher` with the sender key store, distribution ID and transport-padded content, and returns authenticated plaintext on decrypt. |
| `api/crypto/SignalGroupSessionBuilder.java` | ported | `SignalGroupSessionBuilder` creates sender key distribution messages and installs verified incoming distributions under the sender's protocol address. |
| `api/crypto/SignalSealedSessionCipher.java` | ported | `SignalSealedSessionCipher` wraps single-recipient and multi-recipient ciphertext using the identity store and session records. `SignalServiceCipher` owns the session lock, validates the outer sender certificate and checks the authenticated inner sender before decrypting. |
| `api/crypto/SignalServiceCipher.java` | ported | `SignalServiceCipher` uses the destination identity's protocol store, locks operations that update sessions, dispatches normal, prekey, sender key and sealed envelopes and retains authenticated sender metadata. It reverses transport padding before protobuf parsing. |
| `api/crypto/SignalServiceCipherResult.kt` | ported | `SignalServiceCipherResult` returns the decoded service `Content` and authenticated `EnvelopeMetadata`, preserving the underlying ciphertext type for retry handling. |
| `api/crypto/SignalSessionBuilder.java` | ported | `SignalSessionBuilder.ProcessAsync` initiates or refreshes the session using the supplied bundle and time. The prekey repository acquires the service session lock around store updates. |
| `api/crypto/SignalSessionCipher.java` | ported | Session adapter exposes encryption, decryption and peer registration and session version. |
| `api/crypto/SkippingOutputStream.java` | ported | `SkippingOutputStream` consumes the requested prefix across arbitrary write boundaries, then forwards the remaining bytes unchanged. |
| `api/crypto/UntrustedIdentityException.java` | ported | The protocol exception carries the untrusted identity and the sender preserves it in its failure result. |
| `api/donations/BoostReceiptCredentialRequestJson.kt` | intentionally replaced | `DonationsApi.ReadReceiptAsync` and its request methods serialize padded base64 credentials at the endpoint boundary and validate the issued response. |
| `api/donations/DonationPermitProvider.kt` | ported | `DonationsService` obtains permits and caches localized configuration. `DonationsApi` supplies the anonymous payment and subscriber calls and authenticated issuance and redemption. |
| `api/donations/DonationsApi.kt` | ported | `DonationsService` obtains permits and caches localized configuration. `DonationsApi` supplies the anonymous payment and subscriber calls and authenticated issuance and redemption. |
| `api/donations/PayPalConfirmOneTimePaymentIntentPayload.kt` | intentionally replaced | `DonationsApi` serializes the payload inline at each payment endpoint. `DonationsApiTests` asserts the body and permit or locale headers. |
| `api/donations/PayPalCreateOneTimePaymentIntentPayload.kt` | intentionally replaced | `DonationsApi` serializes the payload inline at each payment endpoint. `DonationsApiTests` asserts the body and permit or locale headers. |
| `api/donations/PayPalCreatePaymentMethodPayload.kt` | intentionally replaced | `DonationsApi` serializes the payload inline at each payment endpoint. `DonationsApiTests` asserts the body and permit or locale headers. |
| `api/donations/ReceiptCredentialRequestJson.kt` | intentionally replaced | `DonationsApi.ReadReceiptAsync` and its request methods serialize padded base64 credentials at the endpoint boundary and validate the issued response. |
| `api/donations/ReceiptCredentialResponseJson.kt` | intentionally replaced | `DonationsApi.ReadReceiptAsync` and its request methods serialize padded base64 credentials at the endpoint boundary and validate the issued response. |
| `api/donations/RedeemArchivesReceiptRequest.kt` | intentionally replaced | `DonationsApi` encodes the receipt presentation and the endpoint-specific badge options inline. |
| `api/donations/RedeemDonationReceiptRequest.kt` | intentionally replaced | `DonationsApi` encodes the receipt presentation and the endpoint-specific badge options inline. |
| `api/donations/StripeOneTimePaymentIntentPayload.kt` | intentionally replaced | `DonationsApi` serializes the payload inline at each payment endpoint. `DonationsApiTests` asserts the body and permit or locale headers. |
| `api/groupsv2/ChangeSetModifier.java` | ported | Shared change reconciliation operates on the corresponding encrypted and decrypted actions. |
| `api/groupsv2/ClientZkOperations.java` | ported | Creates auth, profile, and receipt presentations with existing zkgroup APIs. |
| `api/groupsv2/CredentialResponse.kt` | ported | `CredentialResponse` carries group and call-link credential lists independently and defaults omitted lists to empty. `StorageEndpointTests.Endpoint` checks the issued bytes, redemption day and omitted lists. |
| `api/groupsv2/DecryptChangeVerificationMode.kt` | ported | Verifies the server signature and group identifier or accepts actions from authenticated history. |
| `api/groupsv2/DecryptedGroupChangeActionsBuilderChangeSetModifier.kt` | ported | Decrypted protobuf changes are cloned and reconciled with current state. |
| `api/groupsv2/DecryptedGroupChangeLog.kt` | ported | `DecryptedGroupChangeLog` accepts a snapshot, an action change or both at the same revision. Missing and conflicting revision data produce a local data error. |
| `api/groupsv2/DecryptedGroupExtensions.kt` | ported | Queries members, reports named action fields, classifies silent changes and builds tombstones. |
| `api/groupsv2/DecryptedGroupResponse.kt` | ported | `DecryptedGroupResponse` carries the decrypted snapshot and the optional server-issued endorsement response. Group operations decode the endorsement bytes for the snapshot membership. |
| `api/groupsv2/DecryptedGroupUtil.java` | ported | Applies membership and attribute changes to a clone, queries pending and requesting members, extracts identifier lists and removes a departed member from local state. |
| `api/groupsv2/GroupAvatarUploader.kt` | ported | Encrypts avatars as group attribute blobs and uses the CDN 0 upload form. |
| `api/groupsv2/GroupCandidate.java` | ported | `GroupCandidate` compares and hashes by service ID, supports removing or replacing a credential and checks its strict expiration boundary. Group operations validate credential ownership before choosing a direct add or invitation. |
| `api/groupsv2/GroupChangeActionsBuilderChangeSetModifier.kt` | ported | The matching encrypted actions are removed or rewritten in order. |
| `api/groupsv2/GroupChangeReconstruct.java` | ported | GroupChangeReconstruct takes the new revision, compares attributes and access policies, and derives membership changes by ACI. It distinguishes a direct add from invitation acceptance and request approval, and reconstructs edits to labels, credentials and bans. |
| `api/groupsv2/GroupChangeUtil.java` | ported | Both ResolveConflict overloads compare against decrypted group state, keep encrypted and decrypted actions aligned, convert existing invitations into promotions, and remove redundant member, access, label and termination changes. |
| `api/groupsv2/GroupHistoryPage.kt` | ported | Decrypted entries and endorsement response with the next revision from the transport range. |
| `api/groupsv2/GroupLinkNotActiveException.java` | ported | `GroupStatusException.IsBanned` recognizes `banned` case-insensitively on HTTP 403 responses to group join attempts. The optional raw reason and the original response are retained. |
| `api/groupsv2/GroupSendEndorsements.kt` | ported | `GroupSendEndorsements` combines the verified tokens for the exact send targets, rejects a missing group recipient and provides per-recipient tokens for sender-key distribution. |
| `api/groupsv2/GroupsV2Api.java` | ported | `GroupsV2Api` supplies credential and storage operations. `GroupsV2Service` decodes both credential maps by redemption day, authorizes group requests, decrypts snapshots and history, uploads avatars and retains signed patch bytes and renewed endorsements. |
| `api/groupsv2/GroupsV2ApiHelper.kt` | ported | `GroupsV2Api.GetCredentialsAsync` requests `v101=true` from `/v1/certificate/auth/group`, starting at the supplied Unix second and ending seven days later. |
| `api/groupsv2/GroupsV2AuthorizationString.java` | ported | Encodes scoped Basic authorization using a verified temporal credential. |
| `api/groupsv2/GroupsV2Operations.java` | ported | Creates and decrypts group snapshots and changes through epoch 7 and handles endorsements. |
| `api/groupsv2/InvalidGroupStateException.java` | ported | Managed exceptions cover malformed identifiers, payloads and revision mismatches. |
| `api/groupsv2/NoCredentialForRedemptionTimeException.java` | ported | Returns an explicit missing-credential error when the requested day is absent. |
| `api/groupsv2/NotAbleToApplyGroupV2ChangeException.java` | ported | `GroupChangeApplicationException` reports invalid application or revision. |
| `api/groupsv2/ReceivedGroupSendEndorsements.kt` | ported | `GroupsV2Operations.ReceiveEndorsements` pairs each verified endorsement with the corresponding member ACI and retains the shared expiration for token derivation. |
| `api/groupsv2/TemporalCredential.kt` | ported | `TemporalCredential` carries the decoded credential bytes and Unix redemption-day seconds. The group and call-link lists share the wire shape. |
| `api/InvalidMessageStructureException.java` | intentionally replaced | Managed service protobuf conversion reports malformed input through its data and protocol exceptions. |
| `api/InvalidPreKeyException.kt` | intentionally replaced | `KeysApi` handles invalid key lengths and encodings through `MalformedServiceResponseException`. |
| `api/keys/KeysApi.kt` | ported | `KeysApi` writes key families per identity, sends the wildcard fetch for primary devices and exact fetches for linked devices, supports anonymous access and converts valid ordered device entries to typed bundles. It retains the prekey HTTP status for absent recipients. |
| `api/keys/PreKeyRepository.kt` | ported | Fetches missing bundles in bounded parallel batches, establishes sessions under the account lock, and reports new sessions after releasing the lock. The Android database batch wrapper is app-specific. |
| `api/link/LinkedDeviceVerificationCodeResponse.kt` | ported | `LinkDeviceApi.GetVerificationCodeAsync` reads `verificationCode` and `tokenIdentifier` for provisioning and polling device registration. |
| `api/link/SetLinkedDeviceTransferArchiveRequest.kt` | ported | Publishes an archive or a transfer decision for a specific linked registration. |
| `api/link/TransferArchiveError.kt` | ported | `LinkDeviceApi.SetTransferArchiveErrorAsync` writes exactly `RELINK_REQUESTED` or `CONTINUE_WITHOUT_UPLOAD` with the device ID and registration ID. |
| `api/link/TransferArchiveResponse.kt` | ported | `TransferArchiveResponse.HasArchive` checks presence of both CDN and key. The response retains both known error codes and missing fields. `LinkedDeviceTransfer` validates and decrypts the archive at the returned location. |
| `api/link/WaitForLinkedDeviceResponse.kt` | ported | Preserves the registration identifier and decrypts device metadata after confirmation. |
| `api/message/MessageApi.kt` | ported | `Service.Message.MessageApi` sends individual and multi-recipient messages and reports spam. |
| `api/message/SpamTokenMessage.kt` | intentionally replaced | `MessageApi` serializes the optional spam token in the request body. |
| `api/messages/AttachmentUploader.kt` | ported | `AttachmentUploader` prepares and encrypts the attachment, obtains the upload form, persists resumable metadata and sends the remaining chunks. `UploadPreparedArchiveAsync` applies the same resume protocol to an already encrypted link archive. |
| `api/messages/calls/AnswerMessage.java` | ported | `AnswerMessage.ToProto` and `FromProto` carry the call ID and opaque answer bytes. The managed model preserves field presence for decoded messages. |
| `api/messages/calls/BusyMessage.java` | ported | `BusyMessage.ToProto` and `FromProto` preserve the call identifier and its presence. |
| `api/messages/calls/CallingResponse.java` | ported | `PushServiceSocket.MakeCallingRequestAsync` retains the request ID and returns the status and bytes of any final HTTP reply. It follows at most 20 requests for HTTP 307, keeps the verb and body, and reports missing redirect locations, I/O errors and timeouts as `CallingResponse.Error`. |
| `api/messages/calls/HangupMessage.java` | ported | `HangupMessage` preserves call ID, reason and device ID. Its code helpers match all five legacy strings, including `need_permission`, and reject unknown codes. |
| `api/messages/calls/IceUpdateMessage.java` | ported | `IceUpdateMessage` preserves each call ID and opaque candidate bytes. `SignalServiceCallMessage` retains the candidate order in the repeated wire field. |
| `api/messages/calls/OfferMessage.java` | ported | `OfferMessage` preserves call ID, type and opaque offer bytes. Its code helpers support the exact `audio_call` and `video_call` strings. |
| `api/messages/calls/OpaqueMessage.java` | ported | `OpaqueMessage` preserves data and optional urgency. `SignalServiceCallMessage.IsUrgent` recognizes `HandleImmediately` alongside offers and hangups. |
| `api/messages/calls/SignalServiceCallMessage.java` | ported | `SignalServiceCallMessage` selects offer, answer, ICE, hangup, busy or opaque content in the pinned receive order, preserving the destination device. Group sends use the stored group ID and timestamp, with the original high-priority cases. |
| `api/messages/calls/TurnServerInfo.kt` | ported | `TurnServerInfo` preserves username, password, hostname, URLs, URLs with IPs and TTL. The gRPC calling client also returns typed TURN relay entries. |
| `api/messages/EnvelopeContentValidator.kt` | ported | `EnvelopeContentValidator.Validate` gates plaintext on a decryption error and rejects unrelated story payloads. Its data and edit validators enforce matching timestamps, UTF-8 limits, valid ranges, attachment limits and group fields. Its sync validator checks the local source, sent destinations and story manifests, read and blocked-list identifiers, payment fields and call metadata. |
| `api/messages/EnvelopeResponse.kt` | ported | Retains the delivery callback and timestamp even when parsing fails. |
| `api/messages/multidevice/BlockedListMessage.kt` | ported | `BlockedListMessage` represents optional ACI or E.164 and block timestamps separately from groups. It combines legacy identifier lists and current timestamped entries, preferring the current value for each identifier. |
| `api/messages/multidevice/ConfigurationMessage.java` | ported | `ConfigurationMessage` preserves presence for all four linked-device settings, including an explicit false value. |
| `api/messages/multidevice/ContactsMessage.java` | ported | `ContactsMessage` converts the signed attachment pointer and completion flag. The sender uploads a contact stream before publishing the pointer. |
| `api/messages/multidevice/DeviceContact.kt` | ported | DeviceContact preserves the optional E164 and ACI, name, timer and timer version, inbox position and avatar. A contact needs at least one address. |
| `api/messages/multidevice/DeviceContactAvatar.kt` | ported | DeviceContactAvatar exposes the declared length, content type and bounded payload stream. The reader can advance after disposal or a partial read. |
| `api/messages/multidevice/DeviceContactsReader.kt` | ported | DeviceContactsReader parses sized ContactDetails records, prefers binary ACI to legacy text, keeps explicit inbox position zero, counts addressless skips and drains unread inline avatars. |
| `api/messages/multidevice/DeviceContactsWriter.kt` | ported | DeviceContactsWriter emits delimited ContactDetails and appends exactly the avatar bytes read. It owns the input avatar stream and omits the avatar entry when the stream is empty. |
| `api/messages/multidevice/DeviceInfo.kt` | ported | Typed device data and authenticated name and creation-time decoding. |
| `api/messages/multidevice/KeysMessage.kt` | ported | `KeysMessage` preserves the account entropy pool and media root backup key independently. The upstream sender only writes those fields. Field 1 for the obsolete storage key is reserved in the pinned schema. |
| `api/messages/multidevice/MessageRequestResponseMessage.java` | ported | `MessageRequestResponseMessage` preserves the individual ACI or group ID and the wire decision, including combined block and delete and block and spam. The pinned validator requires an ACI for individual requests. |
| `api/messages/multidevice/OutgoingPaymentMessage.java` | ported | `OutgoingPaymentMessage` preserves the recipient and note. Its MobileCoin protobuf retains the amount, fee, recipient address, receipt, block timestamp and index, public keys and key images. |
| `api/messages/multidevice/ReadMessage.java` | ported | `SyncedMessageReference.ToRead` writes the binary sender ACI and original timestamp. Read syncs are urgent. |
| `api/messages/multidevice/RegisterAsSecondaryDeviceResponse.kt` | ported | `RegisterAsSecondaryDeviceResponse` carries the ACI and PNI plus the assigned device ID. `RegistrationApi.RegisterLinkedDeviceAsync` uses the pinned response shape and the provisioning workflow validates the resulting identifiers. |
| `api/messages/multidevice/RequestMessage.java` | ported | `RequestMessage` preserves the contacts, blocked, configuration and keys requests. `SendSyncAsync` uses urgent delivery for contacts and keys by default and exposes an explicit priority override. |
| `api/messages/multidevice/SentTranscriptMessage.java` | ported | Converts and sends direct, group, edit and story transcripts. |
| `api/messages/multidevice/SignalServiceSyncMessage.java` | ported | `SignalServiceSyncMessage` has typed projections for contacts, read and view references, preferences, requests, keys, blocks, verification, payments and transcripts. The full protobuf retains the remaining call, sticker, attachment-backfill and device variants. The sender preserves per-variant urgency. |
| `api/messages/multidevice/StickerPackOperationMessage.java` | ported | Converts sticker pack sync operations. |
| `api/messages/multidevice/VerifiedMessage.java` | ported | Sends the cover message and syncs verification state. |
| `api/messages/multidevice/ViewedMessage.java` | ported | `SyncedMessageReference.ToViewed` writes the sender ACI and original timestamp. The pinned receiver requires an ACI. Viewed syncs use normal priority. |
| `api/messages/multidevice/ViewOnceOpenMessage.java` | ported | `SyncedMessageReference.ToViewOnceOpen` writes the sender ACI and timestamp. The pinned receiver requires an ACI. View-once-open syncs use normal priority. |
| `api/messages/SendMessageResult.java` | ported | Typed delivery results with device IDs, unidentified state, sync eligibility and failures. |
| `api/messages/shared/SharedContact.java` | ported | Converts shared contact details and avatar pointers in data messages. |
| `api/messages/SignalServiceAttachment.kt` | ported | Shared attachment contract for local sources and remote pointers. |
| `api/messages/SignalServiceAttachmentPointer.kt` | ported | Converts attachment pointers, integrity metadata and CDN references. |
| `api/messages/SignalServiceAttachmentRemoteId.kt` | ported | Models numeric v2 IDs and v4 object keys. |
| `api/messages/SignalServiceAttachmentStream.kt` | ported | Holds upload source, size, progress, metadata and cancellation. |
| `api/messages/SignalServiceDataMessage.kt` | ported | `SignalServiceDataMessage` converts attachment and rich-payload fields, preserves the timer revision and required protocol version, derives the group ID and classifies signed-group updates and empty group messages using the original renderable fields. |
| `api/messages/SignalServiceEditMessage.kt` | ported | Carries the target timestamp and modified data message. |
| `api/messages/SignalServiceGroupV2.java` | ported | Uses the group master key, revision and optional signed change in the message context. |
| `api/messages/SignalServiceMessageLimits.kt` | ported | Checks message size and inline body limits. |
| `api/messages/SignalServiceMetadata.java` | ported | Converts authenticated service IDs, device, timing and delivery metadata. |
| `api/messages/SignalServicePreview.java` | ported | Linked preview metadata and its optional attachment. |
| `api/messages/SignalServiceReceiptMessage.java` | ported | Distinguishes delivery, read and viewed receipts and preserves message timestamps. |
| `api/messages/SignalServiceStickerManifest.java` | ported | Typed sticker manifest and CDN retrieval. |
| `api/messages/SignalServiceStoryMessage.java` | ported | Builds stories with media, text, group context and reply permissions. |
| `api/messages/SignalServiceStoryMessageRecipient.java` | ported | Preserves distribution membership and reply permissions when syncing stories. |
| `api/messages/SignalServiceTextAttachment.java` | ported | Converts story text, style, gradients, colors and previews. |
| `api/messages/SignalServiceTypingMessage.java` | ported | Sends and validates online-only typing updates. |
| `api/NetworkResultExtensions.kt` | intentionally replaced | `NetworkResult<T>` captures, maps and chains managed API results and keeps the response status and body. WebSocket conversion uses `ServiceResponseMapper`. |
| `api/NetworkResultUtil.kt` | intentionally replaced | `NetworkResult<T>` captures, maps and chains managed API results and keeps the response status and body. WebSocket conversion uses `ServiceResponseMapper`. |
| `api/payments/Currency.java` | intentionally replaced | `MobileCoin` exposes the currency code and precision. Fiat formatting uses the currency culture's own symbol and minor-unit precision. |
| `api/payments/CurrencyConversion.kt` | ported | `CurrencyConversion` and `CurrencyConversionResponse` carry the base, rates and timestamp. |
| `api/payments/CurrencyConversions.kt` | ported | `CurrencyConversion` and `CurrencyConversionResponse` carry the base, rates and timestamp. |
| `api/payments/Formatter.java` | ported | `CurrencyFormatting.FormatFiat` sets the currency symbol and precision from the currency culture. `MobileCoin.Format` groups amounts and applies the optional sign, space and code after half-even rounding. Both apply the absolute-value and fractional-digit options. |
| `api/payments/FormatterOptions.java` | ported | `CurrencyFormatOptions` carries locale, sign, spacing, unit and fractional-digit settings with the original defaults. Formatting clamps the requested precision to the currency range. |
| `api/payments/Money.java` | ported | `MobileCoin` stores signed picomob values as `BigInteger`, preserves the `MOB:` storage encoding and plain backup decimals, and checks the unsigned transaction range. Its value-type operators, comparisons and parser cover the MobileCoin variant, including canonical zero by value. |
| `api/payments/PaymentsConstants.java` | ported | `PaymentsConstants` defines the entropy length, recovery word count and compact display precision. Storage validation uses the same entropy length. |
| `api/payments/UnsupportedCurrencyException.java` | intentionally replaced | `CurrencyFormatting` takes a currency `CultureInfo` and uses standard locale validation. The upstream parameterless marker has no construction site or payload. |
| `api/profiles/AvatarUploadParams.java` | ported | The profile write accepts two independent flags for the current or replacement avatar. `ProfileService.SetProfileAsync` requests a CDN form only when the caller provides a new avatar. `UploadAvatarAsync` accepts the replacement stream. |
| `api/profiles/ProfileAndCredential.java` | ported | `ProfileAndCredential` retains the encrypted profile, the original credential request flag and an optional verified expiring credential. |
| `api/profiles/SignalServiceProfile.kt` | ported | `SignalServiceProfile` preserves the encrypted fields, `uuid`, raw badge objects and capability flags including `ssre2`. `ProfileService` treats invalid serialized credential bytes as absent and reports a valid structure whose signature proof fails. |
| `api/profiles/SignalServiceProfileWrite.kt` | ported | Applies authenticated encryption and field padding before writing a profile. |
| `api/provisioning/ProvisioningMessage.kt` | ported | Builds and reads the provision message, including optional backup material. |
| `api/provisioning/ProvisioningSocket.kt` | ported | `ProvisioningSocket` sends keep-alives, acknowledges address and message requests, enforces address and session deadlines, exposes the allocated address in the QR URI, and decrypts the message with the same secondary key. The shared legacy decoder checks verb, path and address protobuf. |
| `api/provisioning/RestoreMethod.kt` | ported | `RestoreMethod` serializes `REMOTE_BACKUP`, `LOCAL_BACKUP`, `DEVICE_TRANSFER` or `DECLINE` with the opaque token at the primary-device restore-selection endpoint. |
| `api/push/DistributionId.java` | ported | The service sender and sender key store use `Guid` for distribution IDs. |
| `api/push/exceptions/AlreadyVerifiedException.kt` | intentionally replaced | `RegistrationStatusException` distinguishes this condition through `RegistrationFailure` and retains any session metadata. |
| `api/push/exceptions/AuthorizationFailedException.java` | intentionally replaced | `LegacyServiceStatusException.Map` classifies HTTP 401 and 403 as unauthorized and retains the original status, headers and body. Endpoint-specific classifiers can narrow the reason. |
| `api/push/exceptions/CdsiInvalidArgumentException.java` | intentionally replaced | The managed API validates request arguments locally and retains a server rejection as CDSI close code 4003. |
| `api/push/exceptions/CdsiInvalidTokenException.java` | intentionally replaced | `CdsiException.CloseCode` retains the 4101 invalid-token outcome. `EnclaveClientTests.LookupClose` checks it before token acknowledgement. |
| `api/push/exceptions/CdsiResourceExhaustedException.java` | intentionally replaced | `CdsiException` carries the 4008 close code and retry delay from the response. `LookupClose` checks the delay at both protocol stages. |
| `api/push/exceptions/ChallengeRequiredException.kt` | intentionally replaced | `RegistrationStatusException` distinguishes this condition through `RegistrationFailure` and retains any session metadata. |
| `api/push/exceptions/ConflictException.java` | intentionally replaced | `StorageStatusException` retains HTTP 409 with or without a manifest body through its typed conflict outcome. |
| `api/push/exceptions/ContactManifestMismatchException.java` | intentionally replaced | `StorageStatusException.ManifestConflict` preserves the original encrypted manifest from the 409 response. |
| `api/push/exceptions/DeprecatedVersionException.java` | intentionally replaced | `LegacyServiceStatusException.Map` classifies HTTP 499 as `ClientExpired` and retains the response. `MessageStatusException` does the same for REST message sends. |
| `api/push/exceptions/ExpectationFailedException.java` | intentionally replaced | `LegacyServiceStatusException.Map` and REST `MessageStatusException` classify HTTP 417 as `ExpectationFailed` and retain the response. |
| `api/push/exceptions/ExternalServiceFailureException.kt` | intentionally replaced | `RegistrationStatusException.DeliveryFailure` decodes the verification delivery provider result. |
| `api/push/exceptions/HttpConflictException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` classifies a valid 409 session without a challenge or verified outcome as `SessionConflict` and retains its details. |
| `api/push/exceptions/ImpossiblePhoneNumberException.java` | intentionally replaced | The pinned class carries only HTTP 400 and the service and moved registration APIs have no construction site. The managed registration paths preserve the status and any original server body. |
| `api/push/exceptions/IncorrectCodeException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` preserves the HTTP 403 status and body on code submission. The pinned exception has no construction site and adds no payload fields. |
| `api/push/exceptions/IncorrectRegistrationRecoveryPasswordException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` classifies HTTP 403 on requests for which recovery authentication applies as `IncorrectRecoveryPassword`. |
| `api/push/exceptions/InvalidRegistrationSessionIdException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` classifies HTTP 400 as `InvalidSessionId` for session operations outside challenge updates and the two verification-code endpoints. |
| `api/push/exceptions/InvalidTransportModeException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` classifies HTTP 400 on code submission and 418 on code request as `InvalidTransport`. |
| `api/push/exceptions/LocalRateLimitException.java` | intentionally replaced | `RouteHistory.Delay` reports client-side cooldowns and `RouteConnector` delays the next eligible attempt. The upstream parameterless marker has no construction site or payload fields. |
| `api/push/exceptions/MissingConfigurationException.java` | intentionally replaced | `PushServiceSocket` rejects an unconfigured CDN with the requested CDN number before starting a request. |
| `api/push/exceptions/MustRequestNewCodeException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` returns `MustRequestNewCode` on submission HTTP 409 when the session is unverified and has no next verification attempt. |
| `api/push/exceptions/NoContentException.java` | intentionally replaced | Typed storage, polling and pending receipt paths preserve HTTP 204 or return the corresponding empty result. |
| `api/push/exceptions/NonNormalizedPhoneNumberException.kt` | ported | `PhoneNumberNormalizationException` carries both numbers on a rejected verification-session creation and retains the original response. Local HTTPS tests cover both API versions and incomplete corrections. |
| `api/push/exceptions/NonSuccessfulResumableUploadResponseCodeException.java` | intentionally replaced | `CdnUploadException`, `CdnRangeException` and resumable upload code preserve the endpoint's failure and retry information. |
| `api/push/exceptions/NoSuchSessionException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` classifies HTTP 404 as `SessionNotFound` and retains the response. |
| `api/push/exceptions/NotFoundException.java` | intentionally replaced | `LegacyServiceStatusException.Map` classifies HTTP 404 as `NotFound`. Typed endpoints may translate the same response into an absent result or a specific failure. |
| `api/push/exceptions/ProofRequiredException.java` | intentionally replaced | `MessageStatusException` retains the HTTP 428 challenge token and Retry-After. `ProofRequiredResponse.RecognizedOptions` recognizes `captcha` and `pushChallenge`, collapses duplicates and omits unknown names. |
| `api/push/exceptions/RangeException.java` | intentionally replaced | `CdnRangeException.Offset` carries the requested offset on HTTP 416. The original response is retained by `ServiceStatusException`. |
| `api/push/exceptions/RateLimitException.java` | intentionally replaced | `LegacyServiceStatusException.Map` classifies HTTP 413 and 429 as `RateLimited`. `ServiceStatusException.RetryAfterSeconds` reads the optional delay, with the original header retained. |
| `api/push/exceptions/RemoteAttestationResponseExpiredException.java` | intentionally replaced | `SgxHandshake` and `DcapAttestation` verify validity against the supplied clock and return attestation errors. The obsolete HTTP 409 wrapper has no construction site in the pinned service. |
| `api/push/exceptions/RequestVerificationCodeRateLimitException.kt` | intentionally replaced | `RegistrationStatusException` carries the 429 response, Retry-After and decoded session state for code request and submission. |
| `api/push/exceptions/ResumeLocationInvalidException.java` | intentionally replaced | `CdnUploadException`, `CdnRangeException` and resumable upload code preserve the endpoint's failure and retry information. |
| `api/push/exceptions/RetryNetworkException.kt` | intentionally replaced | Managed WebSocket and gRPC errors retain their own retry delay and failure classification. `SignalGrpcStatus` rounds the server RetryInfo up before creating a retryable exception, and `ChatResponseException` reads the WebSocket Retry-After header. |
| `api/push/exceptions/ServerRejectedException.java` | intentionally replaced | `LegacyServiceStatusException.Map` and `MessageStatusException` classify HTTP 508 as `ServerRejected`. |
| `api/push/exceptions/SubmitVerificationCodeRateLimitException.kt` | intentionally replaced | `RegistrationStatusException` carries the 429 response, Retry-After and decoded session state for code request and submission. |
| `api/push/exceptions/TokenNotAcceptedException.kt` | intentionally replaced | `RegistrationStatusException.ForSession` classifies an HTTP 403 challenge update as `TokenRejected`. |
| `api/push/exceptions/UnknownGroupSendException.kt` | intentionally replaced | `MessageStatusException` and the managed delivery result model carry server failures without discarding the status or recipient. |
| `api/push/exceptions/UnregisteredUserException.java` | intentionally replaced | `MessageStatusException` and the managed delivery result model carry server failures without discarding the status or recipient. |
| `api/push/exceptions/UsernameIsNotAssociatedWithAnAccountException.java` | intentionally replaced | `UsernameApi.GetAciByUsernameAsync` translates an absent hash lookup into a null ACI. The legacy HTTP parser and gRPC lookup share that result. |
| `api/push/exceptions/UsernameIsNotReservedException.java` | intentionally replaced | `AccountStatusException.ForUsernameConfirmation` classifies HTTP 409 as `UsernameNotReserved` and retains the response. |
| `api/push/exceptions/UsernameMalformedException.java` | intentionally replaced | `UsernameFormatException` exposes malformed username input during local parsing. Legacy HTTP requests also preserve a returned status and body through `ServiceStatusException`. |
| `api/push/exceptions/UsernameTakenException.java` | intentionally replaced | `SignalGrpcClient.ReserveUsernameHashAsync` reports the service's no-available-candidate outcome with `UsernameMutationException`. The pinned legacy HTTP 409 marker has no independent payload. |
| `api/push/ServiceIds.java` | ported | The service receiver and store compare typed ACI and PNI values from `ServiceIdentifiers`. |
| `api/push/ServiceIdType.java` | ported | `ServiceIdKind` distinguishes ACI from PNI. `KeysApi` writes `identity=aci` or `identity=pni` for the legacy per-identity endpoints and selects the corresponding gRPC key identity. |
| `api/push/SignalServiceAddress.java` | ported | `ServiceId` and `ProtocolAddress` provide typed addressing, with E.164 retained in message metadata. |
| `api/push/SignedPreKeyEntity.kt` | ported | `KeysApi` sends the key ID, serialized EC public key and signature in the original JSON fields, with the key and signature encoded as unpadded base64. |
| `api/push/UsernameLinkComponents.kt` | ported | Preserves the binary order of entropy and handle in public username links. |
| `api/registration/RegistrationApi.kt` | ported | `Service.Registration.RegistrationApi` implements the legacy session, code and account operations. |
| `api/registration/RestoreMethodBody.kt` | intentionally replaced | The registration clients serialize restore type and selection token in the request method. |
| `api/RequestResultExtensions.kt` | intentionally replaced | `NetworkResult<T>` captures, maps and chains managed API results and keeps the response status and body. WebSocket conversion uses `ServiceResponseMapper`. |
| `api/services/DonationsService.java` | ported | `DonationsService` obtains permits and caches localized configuration. `DonationsApi` supplies the anonymous payment and subscriber calls and authenticated issuance and redemption. |
| `api/services/ProfileService.java` | ported | `ProfileService.GetProfileAsync` chooses the unversioned, versioned or expiring-credential GET path, accepts the locale header and retries an anonymous HTTP 401 on identified chat. The batch identity request sends a four-byte SHA-256 prefix and decodes replacement keys. |
| `api/SignalServiceAccountDataStore.java` | ported | Asynchronous protocol stores and linked-device state. |
| `api/SignalServiceAccountManager.java` | ported | Builds on the existing account, Groups v2, registration and SVR APIs. The facade supplies account setup, identity consistency, network checks and cancellation of active REST requests. |
| `api/SignalServiceDataStore.java` | ported | Resolves separate ACI and PNI stores. |
| `api/SignalServiceKyberPreKeyStore.kt` | ported | Handles last-resort prekeys, one-time consumption, and stale key pruning. |
| `api/SignalServiceMessageReceiver.java` | ported | Downloads attachments, archived media, profiles, group avatars, stickers, backups, and link and sync data. The C# receiver also applies the pinned app’s destination and source checks, validates authenticated content, and returns decryption follow-up actions. |
| `api/SignalServiceMessageSender.java` | ported | Individual and sender-key fan-out, direct and group data, edits, stories, receipts, typing and calls, attachment uploads, retries, transcripts and linked-device sync. Reports the outcome of each recipient request and exposes a sync-only retry after recipient sends complete. Uses .NET tasks, callbacks and cancellation in place of RxJava. |
| `api/SignalServicePreKeyStore.kt` | ported | Tracks superseded one-time Curve25519 prekeys and prunes them by age. |
| `api/SignalServiceSenderKeyStore.java` | ported | Stores sender keys and per-device distribution history. |
| `api/SignalServiceSessionStore.java` | ported | Finds active sessions and archives superseded sessions. |
| `api/SignalSessionLock.java` | ported | Asynchronous lock with a disposable lease. |
| `api/SignalUrlExtensions.kt` | intentionally replaced | `SignalSockets`, `ServiceEndpoints`, `AndroidServiceFronts` and configured `HttpClient` instances route traffic through .NET TLS and the selected frontend. |
| `api/storage/AccountRecordExtensions.kt` | ported | Validates payment entropy and subscriber fields. The pinned contact's phone number stays on its protobuf. |
| `api/storage/ContactRecordExtensions.kt` | ported | Prefers typed binary ACI and PNI data and supports the legacy text forms. |
| `api/storage/IAPSubscriptionId.kt` | ported | Decodes the Google Play and Apple subscription variants. |
| `api/storage/ManifestRecordIdentifierExtensions.kt` | ported | Round-trips unknown enum values with Google.Protobuf. |
| `api/storage/RecordIkm.kt` | ported | Generates record IKM and derives item keys with HKDF. |
| `api/storage/SignalAccountRecord.kt` | ported | Typed account record and protobuf recovery. |
| `api/storage/SignalCallLinkRecord.kt` | ported | Typed call link record and protobuf recovery. |
| `api/storage/SignalChatFolderRecord.kt` | ported | Typed chat folder record and protobuf recovery. |
| `api/storage/SignalContactRecord.kt` | ported | Typed contact record, protobuf recovery and value equality. |
| `api/storage/SignalFavoriteStickerRecord.kt` | ported | Typed favorite sticker record and protobuf recovery. |
| `api/storage/SignalGroupV1Record.kt` | ported | Typed legacy record. Manifest reads carry its ID forward as opaque, matching Android. |
| `api/storage/SignalGroupV2Record.kt` | ported | Typed Groups v2 record and protobuf recovery. |
| `api/storage/SignalHiddenStickerPackRecord.kt` | ported | Typed hidden sticker pack record and protobuf recovery. |
| `api/storage/SignalInstalledStickerPackRecord.kt` | ported | Typed installed sticker pack record and protobuf recovery. |
| `api/storage/SignalNotificationProfileRecord.kt` | ported | Typed notification profile record and protobuf recovery. |
| `api/storage/SignalRecord.kt` | ported | Typed record contract, saved unknown fields and field-level differences. |
| `api/storage/SignalStorageCipher.kt` | ported | AES-GCM wire encoding and authenticated decryption. |
| `api/storage/SignalStorageManifest.kt` | ported | Local manifest serialization and encrypted service manifests. |
| `api/storage/SignalStorageRecord.kt` | ported | Typed record selection, opaque placeholders and item encryption. |
| `api/storage/SignalStoryDistributionListRecord.kt` | ported | Typed story distribution list record and protobuf recovery. |
| `api/storage/StorageAuthResponse.kt` | ported | `StorageServiceApi.GetAuthAsync` reads `username` and `password` from `/v1/storage/auth`, rejects a missing field and returns Basic authorization for the storage host. |
| `api/storage/StorageId.java` | ported | Value equality, replacement IDs, known and opaque types. |
| `api/storage/StorageRecordConverters.kt` | ported | Converts all eleven record types to and from their wire variants. |
| `api/storage/StorageRecordProtoUtil.kt` | intentionally replaced | `ManifestRecord.Types.Identifier.TypeFieldNumber` supplies field number 2. A new `AccountRecord` supplies the default fields, with separate instances for the mutable managed protobuf type. |
| `api/storage/StorageServiceApi.kt` | ported | `StorageServiceApi` fetches authorization over chat, reads current or versioned manifests and encrypted records from the storage host and writes the next manifest with `sendRemoteManifestOnConflict=false`. It preserves 404 for absent manifests, 204 for unchanged versions and the original write failure response. |
| `api/storage/StoryDistributionListRecordExtensions.kt` | ported | Resolves binary or legacy textual recipients. |
| `api/subscriptions/ActiveSubscription.kt` | ported | The subscription model preserves the original codes, supplies fallback accessors and interprets active, pending and failed states. |
| `api/subscriptions/IdempotencyKey.java` | ported | The managed value generates, serializes and restores the 16-byte retry key. |
| `api/subscriptions/PayPalConfirmPaymentIntentResponse.kt` | ported | `SubscriptionModels.cs` exposes the payment response fields and derives the Stripe identifier. |
| `api/subscriptions/PayPalCreatePaymentIntentResponse.kt` | ported | `SubscriptionModels.cs` exposes the payment response fields and derives the Stripe identifier. |
| `api/subscriptions/PayPalCreatePaymentMethodResponse.kt` | ported | `SubscriptionModels.cs` exposes the payment response fields and derives the Stripe identifier. |
| `api/subscriptions/StripeClientSecret.kt` | ported | `SubscriptionModels.cs` exposes the payment response fields and derives the Stripe identifier. |
| `api/subscriptions/SubscriberId.java` | ported | `SubscriberId` generates, encodes and restores the 32-byte token, compares equivalent values and exports an independent copy for storage. |
| `api/svr/SecureValueRecovery.kt` | intentionally replaced | The managed SVR2 API exposes backup, expose, restore and delete with cancellation and typed results. SVRB has a separate managed client. |
| `api/svr/SecureValueRecoveryV2.kt` | ported | `SecureValueRecoveryV2` normalizes numeric PINs, derives the group-specific hash, preserves pending exposure state and restores or deletes through the selected enclave. `ResumeLegacyPinChangeAsync` accepts the Android JSON and exposes a previously uploaded backup without resetting its remaining attempts when the PIN and key match. |
| `api/svr/SecureValueRecoveryV3.kt` | ported | `SecureValueRecoveryV3` fetches `/v3/backup/auth` and decodes the optional share set. `Svr3PinChangeSession` retains the saved share set only when the PIN and master key match. The legacy enclave operations in the pinned app are disabled. `SvrbBackupChain` supplies the current multi-enclave workflow. |
| `api/svr/SetShareSetRequest.kt` | intentionally replaced | `Svr3PinChangeSession.Serialize` retains the `shareSet` field in unpadded base64, and `Svr3Authorization` reads it from the credential endpoint. The pinned app's upload is behind an unconditional disabled-operation error. |
| `api/svr/Svr2Socket.kt` | intentionally replaced | The SVR2 exchange uses `LibSignal.Net` attestation and injectable enclave transport. |
| `api/svr/Svr3Credentials.kt` | intentionally replaced | `Svr3LockCredentials` and `SecureValueRecoveryV3` carry legacy credential data. |
| `api/SvrNoDataException.java` | intentionally replaced | SVR2/SVRB response values expose a missing secret through the managed client. |
| `api/util/AttachmentPointerUtil.java` | intentionally replaced | `SignalServiceAttachmentPointer` handles conversion at the protobuf boundary, including the numeric and string CDN ID cases. |
| `api/util/CredentialsProvider.java` | ported | `CredentialsProvider` exposes nullable ACI, PNI, E.164 and password fields, validates authenticated credentials, and formats the primary login without a suffix and linked-device logins with the device number. Registration explicitly selects the E.164 fallback. |
| `api/util/InvalidNumberException.java` | intentionally replaced | `E164.Parse` and managed registration validation supply the invalid-number path. |
| `api/util/OptionalUtil.kt` | not applicable | The helpers adapt Java `Optional` and nullable values. C# nullable references and nullable value types represent absence at the caller. |
| `api/util/StreamDetails.java` | intentionally replaced | Managed attachment and profile upload methods take a stream with typed content metadata and use .NET stream disposal. |
| `api/util/UsernameExtensions.kt` | intentionally replaced | `Username` parses and exposes the nickname and discriminator and handles the dot delimiter. |
| `api/util/Usernames.kt` | intentionally replaced | `Username` parses and exposes the nickname and discriminator and handles the dot delimiter. |
| `api/websocket/HealthMonitor.kt` | ported | The service adapter observes transport closure, maps health callbacks, preserves queue-empty ordering, and binds acknowledgements to the connection that received each message. SignalWebSocket shares an in-flight connection attempt across queued senders. |
| `api/websocket/SignalWebSocket.kt` | ported | The service adapter observes transport closure, maps health callbacks, preserves queue-empty ordering, and binds acknowledgements to the connection that received each message. SignalWebSocket shares an in-flight connection attempt across queued senders. |
| `api/websocket/WebSocketConnectionState.java` | ported | The service adapter observes transport closure, maps health callbacks, preserves queue-empty ordering, and binds acknowledgements to the connection that received each message. SignalWebSocket shares an in-flight connection attempt across queued senders. |
| `api/websocket/WebSocketFactory.java` | intentionally replaced | The managed service socket accepts an injected asynchronous connection factory returning a `ChatConnection`. |
| `api/websocket/WebSocketUnavailableException.java` | intentionally replaced | Managed transport disconnects and upgrade failures report connection status through the chat and service exceptions. |
| `internal/crypto/AttachmentDigest.kt` | ported | The attachment encryptor and uploader expose the exact transmitted SHA-256 digest and optional incremental MAC. |
| `internal/crypto/PaddingInputStream.java` | ported | `PaddingInputStream` implements length-bucket zero padding for attachment streams. |
| `internal/crypto/PrimaryProvisioningCipher.kt` | ported | `PrimaryProvisioningCipher` serializes either `ProvisionMessage` or `RegistrationProvisionMessage` and encrypts it with the secondary device's legacy provisioning public key. |
| `internal/crypto/SecondaryProvisioningCipher.kt` | ported | `SecondaryProvisioningCipher` generates the receiving key, authenticates the envelope before parsing and returns the selected linking or registration protobuf. Failed validation is surfaced as a managed exception. |
| `internal/EmptyResponse.java` | intentionally replaced | Non-result operations return `Task` and check the response status. |
| `internal/push/AttachmentUploadForm.kt` | intentionally replaced | `ChatUploadForm` carries CDN, object key, headers and the signed upload URI. |
| `internal/push/AuthCredentials.kt` | intentionally replaced | `EnclaveAuth` preserves the username and password. Scoped callers construct Basic authorization at their endpoint boundary. |
| `internal/push/BackupAuthCheckRequest.kt` | intentionally replaced | `PushServiceSocket` and registration clients serialize authorization candidates and decode typed SVR2 or SVR3 outcomes. |
| `internal/push/BackupV2AuthCheckResponse.kt` | intentionally replaced | `PushServiceSocket` and registration clients serialize authorization candidates and decode typed SVR2 or SVR3 outcomes. |
| `internal/push/BackupV3AuthCheckResponse.kt` | intentionally replaced | `PushServiceSocket` and registration clients serialize authorization candidates and decode typed SVR2 or SVR3 outcomes. |
| `internal/push/BankMandate.kt` | ported | `BankMandate` decodes localized terms. `DonationsService` keys the cache by locale and transfer type. |
| `internal/push/ByteArrayDeserializerBase64.kt` | intentionally replaced | `ServiceResponseMapper` decodes padded and unpadded base64, and the key APIs trim padding at the required boundaries. |
| `internal/push/ByteArraySerializerBase64NoPadding.kt` | intentionally replaced | `ServiceResponseMapper` decodes padded and unpadded base64, and the key APIs trim padding at the required boundaries. |
| `internal/push/CdsiAuthResponse.kt` | intentionally replaced | `CdsiV2Service` obtains the enclave username and password as `EnclaveAuth`. |
| `internal/push/ConfirmUsernameRequest.kt` | intentionally replaced | `AccountApi` serializes reserved hash, proof and encrypted link and returns the link handle. |
| `internal/push/ConfirmUsernameResponse.kt` | intentionally replaced | `AccountApi` serializes reserved hash, proof and encrypted link and returns the link handle. |
| `internal/push/ContentRange.java` | ported | `ContentRange.Parse` reads the three decimal components of a `versions` header. The managed method returns null for overflow and malformed input. `GroupsV2Api` calls it when a history response is partial. |
| `internal/push/CreateCallLinkAuthRequest.kt` | ported | `LegacyPushModels.cs` wraps the primitive credential request and deserializes the response. `PushServiceSocket` sends the JSON endpoint. |
| `internal/push/CreateCallLinkAuthResponse.kt` | ported | `LegacyPushModels.cs` wraps the primitive credential request and deserializes the response. `PushServiceSocket` sends the JSON endpoint. |
| `internal/push/DeviceInfoList.kt` | ported | `DeviceInfoList.Devices` decodes the legacy device entries and defaults to an empty list when the field is omitted. Each entry keeps the encrypted display name and creation time, last-seen time and registration ID. |
| `internal/push/DeviceLimit.kt` | ported | `DeviceLimit` preserves the current and maximum device counts in registration failures. |
| `internal/push/DeviceLimitExceededException.java` | intentionally replaced | `RegistrationStatusException` retains the typed limit or lock details together with the original response. |
| `internal/push/DonationIntentResult.kt` | ported | `DonationIntentResult` decodes the processor's identifier and the exact `client_secret` JSON field without including the secret in its string representation. |
| `internal/push/DonationProcessor.java` | ported | `DonationProcessor` serializes Stripe and Braintree codes in the boost credential request. |
| `internal/push/exceptions/CaptchaRejectedException.kt` | intentionally replaced | The pinned class has no active construction site. `RateLimitChallengeApi` retains HTTP 428 from challenge submission in the service status. |
| `internal/push/exceptions/ForbiddenException.java` | intentionally replaced | `GroupStatusException` on HTTP 403 for a join request reads the optional forbidden reason header and preserves the response. |
| `internal/push/exceptions/GroupExistsException.java` | intentionally replaced | `GroupStatusException` classifies HTTP 409 from group creation PUT as `GroupExists`. |
| `internal/push/exceptions/GroupMismatchedDevicesException.java` | intentionally replaced | The message endpoint converts group device lists and retains mismatch and stale-device responses. |
| `internal/push/exceptions/GroupNotFoundException.java` | intentionally replaced | `GroupStatusException` classifies HTTP 404 from a non-join group GET as `GroupNotFound`. |
| `internal/push/exceptions/GroupPatchNotAcceptedException.java` | intentionally replaced | `GroupStatusException` classifies HTTP 400 from group PATCH as `PatchRejected` and extracts the server detail from the body. |
| `internal/push/exceptions/GroupStaleDevicesException.java` | intentionally replaced | The message endpoint converts group device lists and retains mismatch and stale-device responses. |
| `internal/push/exceptions/GroupTerminatedException.java` | intentionally replaced | `GroupStatusException` classifies HTTP 423 from group patch and join requests as `Terminated`. |
| `internal/push/exceptions/InAppPaymentProcessorError.kt` | ported | `DonationsApi` maps valid 440 and 402 payloads to their typed failures and retains status, headers and body. |
| `internal/push/exceptions/InAppPaymentReceiptCredentialError.kt` | ported | `DonationsApi` maps valid 440 and 402 payloads to their typed failures and retains status, headers and body. |
| `internal/push/exceptions/InvalidUnidentifiedAccessHeaderException.java` | intentionally replaced | The managed multi-recipient API reports HTTP 401 as a service-specific `ChatResponseException` and carries the original service response. |
| `internal/push/exceptions/MismatchedDevicesException.java` | intentionally replaced | Legacy and typed send and account errors expose the corresponding device lists from 409 and 410. |
| `internal/push/exceptions/NotInGroupException.java` | intentionally replaced | `GroupStatusException` classifies HTTP 403 from a non-join group GET as `NotInGroup`. |
| `internal/push/exceptions/PaymentsRegionException.java` | intentionally replaced | `ProfileStatusException` records the payment-region outcome from a rejected profile update. |
| `internal/push/exceptions/StaleDevicesException.java` | intentionally replaced | Legacy and typed send and account errors expose the corresponding device lists from 409 and 410. |
| `internal/push/GcmRegistrationId.kt` | intentionally replaced | The registration and account APIs carry push tokens as strings with wire field names at the relevant endpoints. |
| `internal/push/GetCallingRelaysResponse.kt` | ported | `GetCallingRelaysResponse.Relays` decodes the nullable `relays` list. Typed TURN entries retain the URLs and their credentials. |
| `internal/push/GetUsernameFromLinkResponseBody.kt` | ported | `GetUsernameFromLinkResponseBody` retains the `usernameLinkEncryptedValue` field. The active username-link decoder validates its base64 bytes and decrypts with the locally provided entropy. |
| `internal/push/GroupMismatchedDevices.kt` | intentionally replaced | The group 409 decoder reads each `uuid` and its nested device mismatch lists and exposes the affected accounts and device IDs. |
| `internal/push/GroupPatchResponse.kt` | intentionally replaced | `GroupsV2Api` and encrypted group workflow return the service actions and endorsements. |
| `internal/push/GroupStaleDevices.kt` | intentionally replaced | The group 410 decoder reads each `uuid` and its nested stale device IDs and exposes those accounts and stale sessions on `ChatDeviceMismatchException`. |
| `internal/push/http/AcceptLanguagesUtil.java` | intentionally replaced | `DonationsApi.LanguageHeaders` encodes the language and region in localized requests. |
| `internal/push/http/AttachmentCipherOutputStreamFactory.kt` | intentionally replaced | The managed CDN uploader accepts stream content, while attachment and profile cipher streams retain ownership and finalization behavior at their direct entry points. |
| `internal/push/http/CancelationSignal.java` | intentionally replaced | Stream and transport operations use `CancellationToken` and retain scoped cancellation. |
| `internal/push/http/DigestingRequestBody.kt` | intentionally replaced | The attachment preparation pipeline digests the complete encrypted stream, including a resumed prefix. CdnUploads sends each declared-length chunk through one-shot HTTP content. |
| `internal/push/http/DigestingUploadStream.kt` | ported | `DigestingUploadStream` bounds the ciphertext buffer and advances the read offset. AttachmentUploader re-encrypts the original input on resume and finalizes the full SHA-256 and incremental MAC. CdnUploads refuses out-of-order bodies for that forward-only stream. |
| `internal/push/http/NoCipherOutputStreamFactory.java` | intentionally replaced | The managed CDN uploader accepts stream content, while attachment and profile cipher streams retain ownership and finalization behavior at their direct entry points. |
| `internal/push/http/OutputStreamFactory.java` | intentionally replaced | The managed CDN uploader accepts stream content, while attachment and profile cipher streams retain ownership and finalization behavior at their direct entry points. |
| `internal/push/http/PartialSendBatchCompleteListener.java` | intentionally replaced | Managed upload and message callbacks report the completed batch and per-message progress. |
| `internal/push/http/PartialSendCompleteListener.java` | intentionally replaced | Managed upload and message callbacks report the completed batch and per-message progress. |
| `internal/push/http/ProfileCipherOutputStreamFactory.java` | intentionally replaced | `ProfileService` directly constructs `ProfileCipherOutputStream` with the profile key and upload buffer, disposes it to append the tag and uploads the complete encrypted stream. |
| `internal/push/http/ResumableUploadSpec.kt` | ported | The resumable upload model preserves CDN, location and object metadata, including progress and resume paths. |
| `internal/push/IdentityCheckRequest.kt` | intentionally replaced | `ProfileService` builds the JSON `elements` request and decodes each service ID and identity key. |
| `internal/push/IdentityCheckResponse.kt` | intentionally replaced | `ProfileService` builds the JSON `elements` request and decodes each service ID and identity key. |
| `internal/push/KyberPreKeyEntity.kt` | intentionally replaced | `KeysApi` encodes the KEM key ID, serialized public key and signature without base64 padding. The response parser decodes both values and validates the KEM key encoding. |
| `internal/push/LockedException.java` | intentionally replaced | `RegistrationStatusException` retains the typed limit or lock details together with the original response. |
| `internal/push/MismatchedDevices.kt` | intentionally replaced | `MismatchedDevices` preserves the `missingDevices` and `extraDevices` arrays, with each omitted field defaulting to empty. The REST, WebSocket and group error decoders expose the affected devices. |
| `internal/push/OutgoingPushMessage.kt` | intentionally replaced | `MessageApi.BuildBody` writes `type`, `destinationDeviceId`, `destinationRegistrationId` and padded base64 ciphertext for each addressed device. |
| `internal/push/OutgoingPushMessageList.kt` | intentionally replaced | `MessageApi.BuildBody` writes destination, timestamp, urgency, online delivery and the device ciphertext list. The service sender enumerates that same list for delivery tracking. |
| `internal/push/PreKeyEntity.kt` | intentionally replaced | `KeysApi` encodes `keyId` and the unpadded serialized Curve25519 `publicKey`. The response parser validates the decoded EC key before constructing a prekey bundle. |
| `internal/push/PreKeyResponse.kt` | intentionally replaced | `KeysApi` extracts the shared decoded identity key and enumerates the list of device entries in server order. |
| `internal/push/PreKeyResponseItem.kt` | intentionally replaced | `KeysApi` reads the device ID, registration ID, signed EC key and `pqPreKey`. An omitted one-time `preKey` stays absent in the typed bundle. |
| `internal/push/PreKeyState.kt` | intentionally replaced | `KeysApi.SetPreKeysAsync` preserves `signedPreKey`, `preKeys`, `pqLastResortPreKey` and `pqPreKeys`, omitting families the caller leaves unset. |
| `internal/push/ProfileAvatarData.java` | intentionally replaced | Profile upload helpers and the CDN uploader carry stream lengths, content types, form fields and attachment encryption metadata. |
| `internal/push/ProfileAvatarUploadAttributes.kt` | intentionally replaced | Profile upload helpers and the CDN uploader carry stream lengths, content types, form fields and attachment encryption metadata. |
| `internal/push/ProofRequiredResponse.kt` | intentionally replaced | The send-codec model preserves token and option fields from the response. |
| `internal/push/PushAttachmentData.kt` | intentionally replaced | Profile upload helpers and the CDN uploader carry stream lengths, content types, form fields and attachment encryption metadata. |
| `internal/push/PushServiceSocket.java` | ported | Managed `PushServiceSocket` sends service, storage and CDN requests through separately configured authorities and preserves status data. |
| `internal/push/PushTransportDetails.java` | ported | Pads to the Android message length buckets and removes the sentinel before parsing. |
| `internal/push/RegisterAsSecondaryDeviceRequest.kt` | intentionally replaced | Registration and link workflows serialize the typed identity, device, and key fields at the endpoint boundary. |
| `internal/push/RegistrationLockFailure.kt` | ported | `RegistrationLockDetails` decodes lock timing and SVR1, SVR2 and SVR3 credential fields. The legacy SVR1 credential is retained as metadata. |
| `internal/push/RegistrationSessionMetadataResponse.kt` | ported | The response model preserves session state, receipt time and retry delay. |
| `internal/push/RegistrationSessionRequestBody.kt` | intentionally replaced | Registration clients construct the pinned JSON body with explicit challenge, credential and optional fields. |
| `internal/push/RequestVerificationCodeResponse.java` | ported | `RequestVerificationCodeResponse.FcmToken` keeps the optional FCM token as a nullable string and omits it from its string representation. |
| `internal/push/SendMessageResponse.kt` | intentionally replaced | `SendMessageResponse` reads `needsSync`, defaulting to false. `MessageApi` fills `SentUnidentified` from the transport that accepted the send and ignores a server-supplied value. |
| `internal/push/StaleDevices.kt` | intentionally replaced | `StaleDeviceList` preserves the `staleDevices` array, with an omitted field defaulting to empty. The managed sender uses the stale IDs to refresh its sessions. |
| `internal/push/SubscriptionsConfiguration.kt` | ported | `SubscriptionsConfiguration` decodes pricing, badge levels and backup retention. |
| `internal/push/UpdateVerificationSessionRequestBody.kt` | intentionally replaced | Registration clients construct the pinned JSON body with explicit challenge, credential and optional fields. |
| `internal/push/VerificationCodeFailureResponseBody.kt` | intentionally replaced | The registration status model retains verification delivery reasons. |
| `internal/push/VerificationSessionMetadataRequestBody.kt` | intentionally replaced | Registration clients construct the pinned JSON body with explicit challenge, credential and optional fields. |
| `internal/push/VerifyAccountResponse.kt` | intentionally replaced | Registration and account clients return typed ACI, PNI, number and account attributes. |
| `internal/push/WhoAmIResponse.kt` | intentionally replaced | Registration and account clients return typed ACI, PNI, number and account attributes. |
| `internal/ServiceResponse.java` | intentionally replaced | `ServiceStatusException` retains the status, headers and response body. Callers choose a typed value or a `NetworkResult` that preserves failure information, and `ValueOrThrow` propagates the original typed exception. |
| `internal/ServiceResponseProcessor.java` | intentionally replaced | `LegacyServiceStatusException.Map` and the registration and profile endpoints select typed replies or exceptions from the status and payload. `NetworkResult.CaptureAsync` distinguishes status, application and transport errors without a JVM execution wrapper. |
| `internal/util/BlacklistingTrustManager.java` | intentionally replaced | `SignalTlsPolicy` rejects a leaf issued by Open Whisper Systems with serial 4098 and rejects any leaf or intermediate with a denylisted SPKI SHA-256 digest. `ServiceTrustTests` checks both rules with local certificates and verifies that unrelated paths retain normal trust validation. |
| `internal/util/CompletableFutureExtensions.kt` | not applicable | The two Java Future and Kotlin coroutine adapters bridge JVM fulfillment and cancellation. The managed entry points await `Task` directly and use `WaitAsync` for per-caller cancellation of a shared connection attempt. |
| `internal/util/StaticCredentialsProvider.java` | intentionally replaced | `CredentialsProvider` stores the ACI, PNI, E.164, device ID and password and derives the primary or linked-device Basic authorization login. |
| `internal/util/Util.java` | intentionally replaced | Managed callers use `Span`, `string.Join` and copied read-only collections. `SignalServiceMessageSender` generates sync and delivery padding within the original ranges, `LinkedDeviceTransfer` checks sizes and `DeviceContactsWriter` preserves stream ownership. Invariant integer parsing and cancellable task delays replace Java helpers. |
| `internal/websocket/DefaultErrorMapper.java` | intentionally replaced | `LegacyServiceStatusException.Map` maps authorization, missing, device conflicts, device limits, retry delays, registration locks, proof challenges, outdated clients and rejection. It preserves the response and parses endpoint-specific error bodies. |
| `internal/websocket/DefaultResponseMapper.java` | intentionally replaced | `ProfileService.GetProfileAndCredentialAsync` checks status and selects the endpoint body parser. `ServiceResponseMapper` decodes JSON and `NetworkResult.FromFetchAsync` captures the resulting status or application error. |
| `internal/websocket/ErrorMapper.java` | intentionally replaced | `LegacyServiceStatusException.Map`, registration status mapping, `ProfileService` and `RemoteConfigApi` perform the endpoint-specific status checks and expose typed failure data. |
| `internal/websocket/LibSignalChatConnection.kt` | ported | The service adapter observes transport closure, maps health callbacks, preserves queue-empty ordering, and binds acknowledgements to the connection that received each message. SignalWebSocket shares an in-flight connection attempt across queued senders. |
| `internal/websocket/LibSignalResponseExtension.kt` | intentionally replaced | `ChatResponse` retains status, headers and original payload bytes. `SignalWebSocket.IsIdentified` records the socket identity mode and endpoint parsers decode the payload when consumed. |
| `internal/websocket/ResponseMapper.java` | intentionally replaced | `NetworkResult<T>` and `CaptureAsync` provide typed values, status errors, application errors and network errors after endpoint-specific decoding. |
| `internal/websocket/WebSocketConnection.kt` | intentionally replaced | `SignalWebSocket` exposes state changes, keepalive, direct-route information, cancellable send deadlines, connection callbacks, disconnect and idempotent disposal. Its typed and raw delivery readers preserve ordering and bind each acknowledgement to the receiving connection. The JVM object identity used for the Kotlin debug name has no managed counterpart. |
| `protowire/CallQualitySurvey.proto` | ported | The declarations match `Service/Proto/CallQualitySurvey.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/CDSI.proto` | ported | The declarations match `Service/Proto/CDSI.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/DecryptedGroups.proto` | ported | The declarations match `Service/Proto/DecryptedGroups.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/Groups.proto` | ported | The declarations match `Service/Proto/Groups.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/InternalSerialization.proto` | ported | The declarations match `Service/Proto/InternalSerialization.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/MessageProcessing.proto` | ported | The declarations match `Service/Proto/MessageProcessing.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/Provisioning.proto` | ported | The declarations match `Service/Proto/Provisioning.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/RegistrationProvisioning.proto` | ported | The declarations match `Service/Proto/RegistrationProvisioning.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/ResumableUploads.proto` | ported | The declarations match `Service/Proto/ResumableUploads.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/SignalService.proto` | ported | The declarations match `Service/Proto/SignalService.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/SignalServiceLegacy.proto` | ported | The declarations match `Service/Proto/SignalServiceLegacy.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/StickerResources.proto` | ported | The declarations match `Service/Proto/StickerResources.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/StorageService.proto` | ported | The declarations match `Service/Proto/StorageService.proto` after removing comments and language options. Google.Protobuf generates the managed types. |
| `protowire/SVR2.proto` | ported | The declarations match `Service/Proto/SVR2.proto` after removing comments and language options. Google.Protobuf generates the managed types. |

### `src/test`

| Upstream file | Status | Managed counterpart or reason |
|---|---|---|
| `java/org/signal/core/util/BuildSizeTreeTest.kt` | ported | `ProtobufSizeTreeTests` checks empty and absent fields, raw and UTF-8 byte lengths, repeated fields and counts, nested size and indentation, multiple top-level fields, and a custom root name. |
| `api/crypto/AttachmentCipherStreamUtilTest.kt` | ported | `AttachmentCipherTests.CiphertextLengthSweep` checks emitted sizes at every input length from 0 to 1024. `CiphertextAndDigests` also compares independent ciphertext and digests. |
| `api/crypto/AttachmentCipherTest.kt` | ported | `AttachmentCipherTests` checks both regular integrity paths, malformed transports, archive layers, thumbnails and sticker cases. `LargeMediaBoundaries` runs 100 deterministic lengths per regular, discard, archive and thumbnail scenario, including the two upstream ignored incremental cases. `OutputWriteSchedules` checks all five write and flush patterns. |
| `api/crypto/AttachmentCipherTestHelper.kt` | intentionally replaced | `AttachmentCipherTests` assembles an independent .NET ciphertext reference and uses memory streams in place of temporary Java files. |
| `api/crypto/DigestValidatingInputStreamTest.kt` | ported | `ValidatingStreamTests.Digest` checks single-byte, offset and array reads, empty input, an alternate digest, failure and repeated EOF. |
| `api/crypto/MacValidatingInputStreamTest.kt` | ported | `ValidatingStreamTests` checks rolling trailer handling, the 1 through 100 sweep, empty and exact trailer-length payloads, repeated EOF, bad MAC and short trailers. |
| `api/crypto/ProfileCipherTest.java` | ported | `ProfileCipherTests` checks encrypted name buckets and encoded lengths, the three avatar read sizes and authentication failure. `AvatarCiphertextCursor` checks the original 28-byte lookahead and every source cursor transition in the production ciphertext reader. |
| `api/crypto/SkippingOutputStreamTest.java` | ported | `ValidatingStreamTests.SkippingWrites` covers all nine single-byte, array, range and repeated prefix cases. |
| `api/donations/DonationsApiTest.kt` | ported | `DonationsApiTests.Endpoint` checks the three create-only permit headers and no permit on refresh over the anonymous WebSocket. |
| `api/groupsv2/DecryptedGroupUtil_apply_Test.java` | ported | Tests revision handling, attribute and membership actions, compound access and role changes, redundant actions, invalid roles and input isolation. |
| `api/groupsv2/DecryptedGroupUtil_empty_Test.java` | ported | Checks the schema inventory, exercises each action field and checks combinations of silent and visible changes. |
| `api/groupsv2/DecryptedGroupUtilTest.kt` | ported | Checks editor extraction, valid and malformed pending entries and removal list filtering. |
| `api/groupsv2/GroupChangeReconstructTest.java` | ported | Checks empty and revision-only changes and reconstructs attribute, role, key, label and membership changes, individually and in combination. |
| `api/groupsv2/GroupChangeUtil_changeIsEmpty_Test.java` | ported | Enumerates all wire action fields and checks metadata-only changes. |
| `api/groupsv2/GroupChangeUtil_resolveConflict_decryptedOnly_Test.java` | ported | Checks the matching decrypted reconciliation, including missing members, stale delete-data instructions and termination flags. |
| `api/groupsv2/GroupChangeUtil_resolveConflict_Test.java` | ported | Checks both addition rewrites, field-by-field retention and removal, and the alignment of encrypted actions in mixed batches. |
| `api/groupsv2/GroupsV2Operations_ban_Test.kt` | ported | Covers all four capacity and oldest-ban cases. |
| `api/groupsv2/GroupsV2Operations_decrypt_change_Test.java` | ported | Checks the action inventory, signature, group binding, epoch limits, attributes, credential and ciphertext variants, corrupted member labels and invite-link editor handling. |
| `api/groupsv2/GroupsV2Operations_decrypt_group_Test.java` | ported | Checks the schema inventory, decoded attributes and ordered collections with distinct credentials, roles, inviter IDs and times. |
| `api/groupsv2/GroupsV2Operations_decrypt_groupJoinInfo_Test.java` | ported | Both access policies and approval states, decrypted text, remaining fields and invalid blob handling. |
| `api/groupsv2/ProtobufTestUtils.java` | not applicable | Managed tests use schema descriptors and native protobuf equality. |
| `api/groupsv2/ProtoTestUtils.java` | not applicable | Google.Protobuf descriptors provide the field metadata directly. |
| `api/groupsv2/TestZkGroupServer.java` | ported | Uses local server parameters to issue and verify profile credentials, signatures and endorsements. |
| `api/json/ConvertedModelJsonTest.kt` | ported | `ConvertedModelJsonTests` checks populated prekeys, number change, profile fields, subscription configuration, donation intent, registration lock credentials, and single-argument payment models. `ChatServiceEndpointTests.Endpoint` checks the identity fingerprint request and key response. Malformed issued receipt credentials are surfaced as malformed responses. |
| `api/kbs/MasterKeyTest.java` | ported | `SignalStorageTests.MasterKeyValueSemantics` checks the exact lengths, null, equality and inequality through `SvrKey`. |
| `api/messages/EnvelopeContentValidatorTest.kt` | ported | Stage 9a `EnvelopeContentValidatorTests` combines the Android cases into table-driven fixtures. |
| `api/messages/multidevice/DeviceContactsReaderTest.kt` | ported | `DeviceContactsTests` combines the upstream round-trip, framing, timer, avatar and malformed-record cases. |
| `api/NetworkResultTest.kt` | ported | `NetworkResultTests` checks the four classifications, error propagation, success callbacks and exactly-once status or application observation through result chains. |
| `api/payments/FiatFormatterTest.java` | ported | `MobileCoinTests.FormatsFiat` covers the four USD formatting fixtures. |
| `api/payments/MobileCoinFormatterTest.java` | ported | `MobileCoinTests.FormatsMobileCoin` checks the upstream grouping, sign, unit, spacing and fractional rounding. The two Java formatting entry points share one managed entry point. |
| `api/payments/MoneyTest_MobileCoin_add.java` | ported | `MobileCoinTests.AddsAndSubtracts` checks each of the six addition operands and results. |
| `api/payments/MoneyTest_MobileCoin_comparators.java` | ported | `MobileCoinTests.SortsAndCompares` checks both sort directions using the original 1 and 2 values. |
| `api/payments/MoneyTest_MobileCoin_subtract.java` | ported | `MobileCoinTests.AddsAndSubtracts` checks each of the six subtraction operands and results. |
| `api/payments/MoneyTest_MobileCoin_sum.java` | ported | `MobileCoinTests.Sums` checks empty, single, positive and mixed-sign sums by value. |
| `api/payments/MoneyTest_MobileCoin.java` | ported | `MobileCoinTests` checks both exact encodings, round trips, signed limits, equality and parser outcomes. The function ledger identifies each method and the two JVM reference identity cases with no managed counterpart. |
| `api/push/PushTransportDetailsTest.kt` | ported | `ServicePaddingTests.MessagePadding` checks each upstream boundary through 239 bytes and unpadding. |
| `api/push/ServiceIdTests.kt` | ported | All seven text and binary test methods run against Android-compatible service identifier parsing. |
| `api/services/DonationsServiceTest.kt` | ported | `DonationsServiceTests` checks the three permit forwards and the failed provider. Managed `DonationsApiTests` covers subscription success, HTTP 403 and the permit-free refresh via direct tasks. |
| `api/storage/SignalContactRecordTest.java` | ported | `SignalStorageTests` checks both identity-equality cases, storage cipher symmetry and wrong-key authentication rejection. |
| `api/storage/SignalStorageCipherTest.java` | ported | `SignalStorageTests` checks both identity-equality cases, storage cipher symmetry and wrong-key authentication rejection. |
| `api/subscriptions/ActiveSubscriptionTest.kt` | ported | `DonationsServiceTests.ReadsSubscriptionState` sends the active subscription with integral decimal timestamps, absent processor and payment method, and an absent subscription. |
| `api/util/CredentialsProviderTest.kt` | ported | `ServiceTransportTests` checks primary and linked websocket usernames and null ACI. The managed REST helper uses the phone-number fallback during registration. |
| `api/util/OptionalUtilTest.java` | not applicable | Java Optional equality, hash and fallback helpers have no corresponding abstraction. C# uses nullable values and span equality at the consuming API. |
| `api/websocket/SignalWebSocketTest.kt` | ported | `ServiceTransportTests` and `ServiceWebSocketLifecycleTests` check state and request ordering, failure and cancellation, shared attempts, lease and idle behavior, and original-connection acknowledgements. RxJava subscription and JVM log assertions apply to the Android adapter. |
| `internal/crypto/PaddingInputStreamTest.kt` | ported | `ServicePaddingTests` sweeps 0 through 2048 and exercises the large positive length and budget cases. |
| `internal/crypto/SecondaryProvisioningCipherTest.kt` | ported | `ServiceProvisioningTests` verifies link and registration envelopes and key validation. `ServiceApiTests` covers the legacy provisional socket. |
| `internal/push/ContentRange_parse_Test.kt` | ported | `ServiceTransportTests.ParseVersionRange` checks all three components from both original headers. |
| `internal/push/ContentRange_parse_withInvalidStrings_Test.kt` | ported | `ServiceTransportTests.InvalidVersionRange` checks all six original invalid strings. |
| `internal/push/exceptions/InAppPaymentProcessorErrorTest.kt` | ported | `DonationsServiceTests.ReadsProcessorFailure` checks the synthetic Stripe failure over the socket and preserves the 440 response. |
| `internal/push/GroupMismatchedDevicesTest.kt` | ported | `ServiceTransportTests` parses the group mismatch and stale device reports with the original ID lists. |
| `internal/push/GroupStaleDevicesTest.kt` | ported | `ServiceTransportTests` parses the group mismatch and stale device reports with the original ID lists. |
| `internal/push/http/DigestingRequestBodyTest.kt` | ported | `ServiceApiTests` compares the original and resumed ciphertext snapshot. |
| `internal/push/http/DigestingUploadStreamTest.kt` | ported | `DigestingUploadStreamTests` covers digest equality and byte order through CDN 2 and CDN 3, offsets, progress, cancellation and full resumes. The one-shot body check uses managed HTTP content. |
| `internal/util/BlacklistingTrustManagerTest.kt` | ported | `ServiceTrustTests` uses the full intermediate denylist and checks rejection and propagation. Java delegate cache assertions are JVM-specific. |
| `internal/websocket/LibSignalChatConnectionTest.kt` | ported | `ServiceTransportTests` and `ServiceWebSocketLifecycleTests` check state and request ordering, failure and cancellation, shared attempts, lease and idle behavior, and original-connection acknowledgements. RxJava subscription and JVM log assertions apply to the Android adapter. |
| `testutil/LibSignalLibraryUtil.java` | intentionally replaced | MSTest uses the managed implementation on the supported .NET runtime. The JVM helper gates native library loading by platform. |
| `resources/emudhra-impacted-intermediates.json` | ported | `Service/Resources` reuses the upstream denylist as input to `ServiceTrustTests`. |
| `resources/ias.cert` | not applicable | The Java trust-manager fixture uses this file in a JVM keystore setup. Managed fixtures use the platform trust engine and a local test root. |
| `resources/ias.jks` | not applicable | The Java trust-manager fixture uses this file in a JVM keystore setup. Managed fixtures use the platform trust engine and a local test root. |
| `resources/ias.store` | not applicable | The Java trust-manager fixture uses this file in a JVM keystore setup. Managed fixtures use the platform trust engine and a local test root. |

## Upstream function reconciliation

The [function ledger](PortingTests.md) is generated from the pinned source trees.
Totals count test declarations. Parameter rows and property samples are
reconciled under their declaring function.

<!-- upstream-test-totals -->
| Upstream tree | Functions | Ported | Covered by named test | Not applicable | Open |
|---|---:|---:|---:|---:|---:|
| `rust/net` | 599 | 500 | 71 | 28 | 0 |
| `rust/attest` | 110 | 5 | 98 | 7 | 0 |
| `rust/keytrans` | 49 | 30 | 18 | 1 | 0 |
| `rust/message-backup` | 239 | 154 | 63 | 22 | 0 |
| `Android src/test` | 727 | 490 | 220 | 17 | 0 |
<!-- /upstream-test-totals -->
