# Port of the official libsignal (Rust, v0.110.0) to C#

Goal: LibSignal.Protocol.Net becomes a complete C# library with which a full Signal client can be
built (library only, a UI can come later). License AGPL-3.0-only (decided by the owner on
2026-12-23), the port follows the official Rust sources closely.

Reference sources (read only):

- libsignal v0.110.0: https://github.com/signalapp/libsignal (check out the tag next to this repository to read along)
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
| 7 | Service networking, chat, registration, and key transparency | rust/net/infra, rust/net/chat, rust/net, rust/keytrans | Loopback TLS, fake proxies, recorded key transparency proofs, and offline Node interop | ported with gaps below |
| 8 | Message backup | rust/message-backup | Upstream fixtures and official Node interop | ported with gaps below |
| 7b | Close the stage 6 to 8 gaps: censorship circumvention routes, SOCKS4, route scheduling, DNS caching, bidirectional gRPC, error parity, TLS strictness, remaining Rust test permutations | rust/net, rust/attest, rust/message-backup | ported Rust tests with a virtual clock, local fakes | open |
| 9a | Service layer part 1: all libsignal-service protobufs, attachment and profile crypto, padding, message models | Signal-Android lib/libsignal-service | ported Java/Kotlin tests | open |
| 9b | Service layer part 2: REST and websocket service APIs on top of `LibSignal.Net` (keys, messages, attachments and CDNs, profiles, groups v2, storage service, devices, registration, linking) | Signal-Android lib/libsignal-service | ported tests, local fake server | open |
| 9c | Service layer part 3: message sender and receiver pipelines, sync messages, receipts, retries, groups v2 operations, storage service records, account manager, prekey refresh, contact discovery, PIN backup | Signal-Android lib/libsignal-service | ported tests, local fake server | open |
| 9d | Service layer part 4: remaining libsignal-service tests and gaps | Signal-Android lib/libsignal-service | all ported tests green | open |
| 10 | Local mock Signal server, end-to-end scenarios (register, link a second device, 1:1 and group messages, attachments, profiles, sync, storage service, contact discovery) and an example console client | - | end-to-end tests against the mock server, no real Signal servers | open |
| 11 | Review phase: about ten parallel Codex reviewers, one per area, compare against the official sources and check that tests prove what they claim; all confirmed findings fixed, verified and pushed | all | review reports, fixes with tests | open |

## Stage 3c verification

The solution builds with zero warnings in Debug and Release. The test run includes 215 unit
cases and 12 interop cases, all passing with no skips. Interop covers both directions of PQXDH
initiation, out-of-order delivery during 24 bidirectional ratchet rounds, sender keys with
distribution UUIDs, both safety number versions, and all six protocol message encodings.

The MSTest suite uses the original Rust fingerprint and KEM vectors and exercises wire
validation, store callbacks, identity changes, group key limits, and Tahini placement and replay
handling. The following upstream coverage remains outside the test port.

- Kyber768 KEM tests are feature-gated in upstream libsignal. The protocol port uses the default
  Kyber1024 path and the ML-KEM-1024 encoding.
- The Rust `proptest_session_resets` and Tahini random conversation suites use Rust property-test
  generators and shrinking. The C# tests cover deterministic reset, replay, loss, reordering and
  simultaneous initiation scenarios. The original randomized schedules remain upstream.
- Some Rust scenarios share parameterized C# fixtures. The isolated `test_signedprekey_not_saved`
  sequence is represented by the regression that verifies an unauthenticated candidate cannot
  replace an active session. The matching-identifier, mismatching-identifier and mismatching-key
  fingerprint cases share the fixed-vector and comparison fixtures.
- The Rust bridge, fuzz, and cross-version harnesses require additional native builds or app
  bindings. The C# suite uses the pinned official library as its wire oracle.

The C# port uses one-shot platform AES-GCM and reports protocol failures through exceptions with
error codes. It omits Rust's tracing infrastructure. Generated Google.Protobuf storage classes
retain unknown fields on reserialization. The stage retains `curve25519-dotnet` for arithmetic
used by the core X25519 and XEdDSA implementation.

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
uses the upstream key and certificate scenario with both PKCS#8 and PKCS#1.

Noise NK matches snow 0.10.3's SHA-256 and BLAKE2b transcripts. The official HSM initiator
completes NK with the C# responder and exchanges multi-packet transport messages. Hybrids use
ML-KEM-1024 with the upstream `NKhfs` protocol name. The official CDSI and SVR2 clients accept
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

The test port uses deterministic scenarios for the Rust property-test ranges and retains fixture
coverage for the cryptographic wire formats. Stage 7 adds local TLS socket and HTTP upgrade
coverage for the enclave clients. Exact error permutations and randomized backup scheduling
remain upstream.

## Stage 7 verification

Debug and Release build with zero warnings. The solution passes 590 unit cases and 48 interop
cases with zero skips. The unit and interop assemblies report 47 seconds and 12 seconds
respectively. All tests use local servers, fakes, recordings, or the offline Node oracle.

`LibSignal.Net` wires the production and staging chat, CDSI, SVR2, SVRB, and backup transfer
authorities and their static fallback addresses. It uses the upstream CDSI measurements and
the current and previous SVR2 and current SVRB Raft policies. Custom Nitro endpoints still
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
roots, and optional search response fields. The chat tests replay the capture over WebSocket.
gRPC tests cover unary framing and status trailers, plus server streaming through a fake HTTP handler.

The Rust live DNS, service and fixture collection tests remain upstream. The C# port also does
not reproduce the Tokio virtual-clock scheduling and network-interface harnesses, the BoringSSL
error queue assertions, the full chat status matrix, or the Rust randomized key transparency and
backup harnesses.

The port has these service and platform differences.

- TLS uses the bundled Signal roots and .NET certificate chains and hostname checks. Platform
  support determines which Ed25519 and ML-DSA certificate chains can complete TLS. Native
  trust checks the .NET chain against the eMudhra denylist and checks certificate signatures
  against the distrusted public keys. BoringSSL sees the raw presented chain, while .NET exposes
  its verified chain. The library bundles the Google reflector roots.
- DNS tries the system resolver, wire-format Cloudflare DoH and the upstream static map.
  The system resolver and HTTP pool manage caching. The Rust lookup deduplication, TTL cache,
  DNS64 telemetry, and connection history with per-interface backoff remain upstream.
- The port races IPv4 and IPv6 TCP connections. TLS and HTTP upgrade run on the chosen stream.
  HTTP CONNECT, HTTPS CONNECT, local and remote resolution for SOCKS5, and transparent Signal
  TLS proxies are supported. Domain fronting, reflector routes and SOCKS4 remain upstream.
- WebSocket ping and pong deadlines use .NET's implementation. The app supplies network change
  notifications and reconnect timing. Rust checks the network interface while requests are
  outstanding and tracks HTTP/2 shutdown independently.
- Upstream prefers gRPC for eligible methods when its chat connection shares HTTP/2. The C#
  typed APIs select gRPC when the WebSocket negotiated HTTP/2 and otherwise use their WebSocket
  implementations. The bundled descriptors also expose account, profile, keys, device,
  provisioning, backup and attachment RPCs through the generic unary and server-streaming
  client. The port omits bidirectional message streaming, per-method remote gRPC overrides,
  the exhaustive service-specific error mappings, and unrelated purchase, donation and payment
  service wrappers.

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
gzip. Low-level protobuf and compression errors can use .NET diagnostic text. The randomized
padding sampler uses the operating system CSPRNG. The encryption helper follows upstream's
bucketed export path. The compression interval and randomized padding APIs can be used by a
writer that controls DEFLATE block boundaries.

The port includes upstream unit vectors for keys, framing, sizing, unknown fields,
scrambling, forward secrecy metadata, and attachment locators and pointers, plus the complete
resource-based integration matrix. The rest of the Rust unit error permutations, randomized
property tests, and CLI harness remain upstream.
