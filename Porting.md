# Port of the official libsignal (Rust, v0.110.0) to C#

Goal: LibSignal.Protocol.Net becomes a complete C# library with which a full Signal client can be
built (library only, a UI can come later). License AGPL-3.0-only (decided by the owner on
2026-12-23), the port follows the official Rust sources closely.

Reference sources (read only):

- libsignal v0.110.0: https://github.com/signalapp/libsignal (check out the tag next to this repository to read along)
- SparsePostQuantumRatchet v1.7.1: https://github.com/signalapp/SparsePostQuantumRatchet 
- [libcrux-ml-kem 0.0.13](https://github.com/cryspen/libcrux/tree/libcrux-ml-kem-v0.0.13/libcrux-ml-kem) (Apache-2.0)

Test oracle: npm `@signalapp/libsignal-client` 0.110.0 (prebuilt win32-x64 binary), the same library
Signal Desktop 8.39.3 uses (0.109.3). Testing is local only, no Signal servers, no account.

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
| 3 | KEM keys (Kyber1024, ML-KEM-1024), PQXDH, message version 4, Kyber prekey store | rust/protocol | interop sessions both directions | open |
| 4 | SPQR triple ratchet | spqr crate + rust/protocol | interop multi step ratchet both ways | open |
| 5 | Sender keys, current format (distribution id) | rust/protocol | interop group messages both ways | open |
| 6 | Sealed sender v1 and v2, certificates | rust/protocol | interop seal/unseal both ways | open |
| 7 | zkgroup, poksho, zkcredential, Ristretto255 | rust/zkgroup, poksho, zkcredential, curve25519-dalek | interop: serialized params, credentials, proofs verify both ways | open |
| 8 | usernames, account-keys, provisioning (PQ), media, device-transfer, crypto helpers, attachment crypto | rust/usernames, account-keys, provisioning, media, crypto | interop where exposed | open |
| 9 | attest (SGX DCAP, Noise), CDSI, SVR2, SVRB | rust/attest, svrb, net (cdsi, svr) | libsignal test vectors | open |
| 10 | net: chat websocket, REST services, registration, keytrans | rust/net, keytrans | mock servers, test vectors | open |
| 11 | message-backup | rust/message-backup | libsignal test cases | open |
