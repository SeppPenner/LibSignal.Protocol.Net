# Port of the official libsignal (Rust, v0.110.0) to C#

Goal: LibSignal.Protocol.Net becomes a complete C# library with which a full Signal client can be
built (library only, a UI can come later). License AGPL-3.0-only (decided by the owner on
2026-12-23), the port follows the official Rust sources closely.

Reference sources (read only):

- libsignal v0.110.0: https://github.com/signalapp/libsignal (check out the tag next to this repository to read along)
- SparsePostQuantumRatchet v1.7.1: https://github.com/signalapp/SparsePostQuantumRatchet 
- [libcrux-ml-kem 0.0.13](https://github.com/cryspen/libcrux/tree/libcrux-ml-kem-v0.0.13/libcrux-ml-kem) (Apache-2.0)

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
| 7 | zkgroup, poksho, zkcredential, Ristretto255 | rust/zkgroup, poksho, zkcredential, curve25519-dalek | interop: serialized params, credentials, proofs verify both ways | open |
| 8 | usernames, account-keys, provisioning (PQ), media, device-transfer, crypto helpers, attachment crypto | rust/usernames, account-keys, provisioning, media, crypto | interop where exposed | open |
| 9 | attest (SGX DCAP, Noise), CDSI, SVR2, SVRB | rust/attest, svrb, net (cdsi, svr) | libsignal test vectors | open |
| 10 | net: chat websocket, REST services, registration, keytrans | rust/net, keytrans | mock servers, test vectors | open |
| 11 | message-backup | rust/message-backup | libsignal test cases | open |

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
