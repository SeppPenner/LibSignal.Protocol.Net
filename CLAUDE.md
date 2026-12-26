# Project rules

LibSignal.Protocol.Net is an unofficial C# port of the official Rust libsignal v0.110.0. The packable library is the product and is published as the NuGet package `LibSignal.Protocol.Net`. See [Porting.md](Porting.md) for the scope of each stage.

## Structure

- `src/LibSignal.Protocol.Net/LibSignal.Protocol.Net.csproj` targets `net10.0;net11.0`. The package ID and assembly name are `LibSignal.Protocol.Net`. `GeneratePackageOnBuild` is enabled.
- `LibSignal.Core` contains curve keys, signatures, addresses, service IDs and E164 numbers.
- `LibSignal.Crypto` contains symmetric helpers and the `LibSignal.Crypto.MlKem` implementation. `LibSignal.Spqr` implements the Sparse Post Quantum Ratchet.
- `LibSignal.Crypto.Ristretto` contains the managed Curve25519 arithmetic shared by X25519, XEdDSA and Ristretto255, and the SHA-256 Lizard implementation. `LibSignal.Poksho` contains the SHO and proof primitives. `LibSignal.ZkCredential` implements issuance, presentation, attribute encryption and endorsements.
- `LibSignal.ZkGroup` contains the group, profile, receipt, backup, call link, avatar and donation credential APIs. `LibSignal.AccountKeys` contains account and backup key derivations, PIN hashing and MFA metadata. `LibSignal.Usernames` implements username hashes, proofs and links.
- `LibSignal.Protocol` contains PQXDH, session management, the triple ratchet, wire messages, sender keys, safety numbers, incremental MACs and sealed sender v1 and v2. Stores are Task-returning interfaces with in-memory implementations.
- `LibSignal.Provisioning` contains the v1 and hybrid HPKE v2 provisioning ciphers and envelope protobuf. `LibSignal.DeviceTransfer` generates RSA keys and self-signed DER certificates.
- `LibSignal.Attest` validates SGX DCAP and AWS Nitro evidence, and implements the Noise channels used by CDSI, SVR and HSM enclaves. `LibSignal.Svrb` implements secure backup recovery and its protobufs.
- `LibSignal.Net` contains TLS trust policies, DNS and route scheduling, explicit and CDN reflector proxies, chat WebSocket and streaming gRPC clients, the registration service, and live and injectable enclave transports. `LibSignal.KeyTrans` verifies key transparency proofs and serializes verified monitoring state.
- `LibSignal.MessageBackup` contains the backup protobufs, container and key derivation, frame validation, comparable JSON, takeout export, and fixture scrambling.
- `LibSignal.Service` contains the Signal-Android service layer in the existing `LibSignal.Protocol.Net` assembly and NuGet package. Its generated schemas use `LibSignal.Service.Proto` and its subnamespaces so their types can coexist with the Rust libsignal schemas. Service code uses `LibSignal.Net` for libsignal-net calls.
- `LibSignal.Media` contains the managed media sanitizers in the same assembly and package. Preserve the MIT notices for the sanitizer crates pinned in upstream libsignal's Cargo.lock.
- `src/LibSignal.Protocol.Net.Tests` contains MSTest test vectors and ports of upstream tests. `src/LibSignal.Protocol.Net.InteropTests` tests the library against official libsignal. Both target `net11.0`.
- `src/LibSignal.Service.MockServer` is the non-packable loopback service used by the Stage 10 tests and `examples/SignalConsoleClient`. The console app builds its clients using the public library API.

The runtime dependencies are `Google.Protobuf` for wire and storage serialization, `BouncyCastle.Cryptography` for AES-256-GCM-SIV, Argon2, BLAKE2b, DEFLATE and offline CRL verification, and `System.Formats.Cbor` for Nitro evidence. The build uses `Microsoft.SourceLink.GitHub` and `GitVersion.MsBuild`. Libsodium is a test-only dependency.

## Build and test

```powershell
npm ci --prefix interop
dotnet build src/LibSignal.Protocol.Net.sln
dotnet build src/LibSignal.Protocol.Net.sln -c Release
dotnet test src/LibSignal.Protocol.Net.sln
dotnet run --project examples/SignalConsoleClient
```

- Keep the two library target frameworks and use the newer target for both test projects.
- `TreatWarningsAsErrors` and `NuGetAuditMode=all` apply to every project. Fix warnings and verify zero warnings in Debug and Release.
- `src/Directory.Build.props` enables XML documentation. Document all public and protected types and members, using `<inheritdoc/>` for interface implementations and overrides. Generated protobuf classes carry their own generated-code header and pragma.
- Package versions come from GitVersion and git tags. Keep version changes in the normal release workflow.
- If a registered private feed causes `NU1301`, restore with `dotnet restore src/LibSignal.Protocol.Net.sln --source https://api.nuget.org/v3/index.json`.
- Report actual test results. Keep the official acceptance tests enabled. Write a TRX file for every full run and diagnose any intermittent failure by test name.
- Run `python tools/audit_upstream_tests.py <reference directory> --check` after reviewing the upstream function ledger. Update evidence only after comparing test bodies and checking all parameters.
- Keep network tests local. Use loopback servers with a test root supplied through `SignalTlsPolicy`, or replay recorded data at its recorded verification time.
- Keep Stage 10 client scenarios on the public API and the mock's actual HTTPS, HTTP/2 or WebSocket endpoints. Assert decrypted content and relevant server state. Keep local Noise responder keys and recorded transparency proofs scoped to their fixtures.
- Check ACI and PNI prekey consumption independently, resume CDSI with the token issued by the mock, and exercise both legacy and hybrid provisioning in loopback.
- Pass the pointer's incremental MAC through the normal attachment retrieval path. Persist the account-level SVR2 exposure session before sending the exposure request.
- Drive DNS, connection scheduling and backup timing tests with `TimeProvider`. Seed property test inputs explicitly and use the operating system CSPRNG in production.

### Interop oracle

Put Node.js 24.18.1 or later on PATH. The test assembly launches one `interop/oracle.mjs` process with official `@signalapp/libsignal-client` 0.110.0. It exchanges JSON lines over standard input and output, encodes binary fields as base64, and keeps stores in memory. All interop tests run locally without a Signal account. To run just interop, use `dotnet test src/LibSignal.Protocol.Net.InteropTests/LibSignal.Protocol.Net.InteropTests.csproj`.

## Code conventions

- Mirror the Rust crate structure under the library project. Use PascalCase namespaces and .NET naming under `LibSignal.*`, and enable nullable reference types in new files.
- Keep the wire and storage rules of the upstream protocol. Preserve crypto derivations, ratchet ordering, version checks, and test vectors. Preserve received message bytes when authentication covers the encoding.
- Keep Signal base-mode HPKE on the Curve25519 keys and reuse it for linked-device creation timestamps. Preserve the suite type byte and encapsulated-key framing.
- Keep a candidate session or group update isolated until authentication succeeds. Preserve the upstream ordering of identity callbacks, session writes, and prekey consumption.
- Comments, commit messages, and configuration comments are English. Use regular hyphens and avoid em dashes and en dashes. German text uses real umlauts and ß.
- Every file that ports official libsignal code starts with an AGPL-3.0-only header naming the upstream Rust source, for example `// Port of rust/protocol/src/kem.rs (libsignal v0.110.0)`. `License.txt` contains the license text and the package requires license acceptance. Use `//` for license header lines.
- Signal-Android ports use the same header convention and name the upstream source path and Signal-Android tag. Include moved sources under `lib/network` when they define the shipped behavior.
- Keep the service layer's attachment digests bound to the exact transmitted bytes. The incremental MAC includes the IV, ciphertext and trailing full MAC. Keep the optional plaintext hash bound to the bytes before zero padding.
- Keep decrypted profile avatar bytes private until the final GCM tag has been verified. Exercise the rolling tag buffer at the original Android read sizes.
- Keep oversized content diagnostics limited to protobuf field names and byte counts. Use seeded input lengths for attachment boundary fixtures.
- Keep single-pass attachment uploads bounded and forward-only. Digest bytes already acknowledged during a resume and require each one-shot HTTP body to be accepted before sending the next chunk.
- Validate the envelope route before decrypting and the sender certificate before processing sealed inner content. Use the authenticated source for content validation. Install sender-key distributions in the ACI store only after validation.
- Offer retry receipts only to another account for eligible ACI decryption failures. Expose linked-device session reset and PNI prekey maintenance as follow-up actions.
- Keep recipient send results when linked-device sync fails. Allow a sync-only retry, and serialize status entries and blocked-list fields for the originating Android send path.
- Share the session lock across sender and receiver operations for each account store. After a successful distribution send, mark only the devices whose session base key and registration ID still match.
- Restore a missing primary session before sender-key fan-out. Queue the distribution with its own current timestamp, including when the payload is online-only.
- Fetch prekey bundles in bounded parallel batches before fan-out. Recheck each session under the account lock before installing the bundle and report session changes after releasing the lock.
- Verify group changes over their original action bytes and check the signed group identifier before decrypting. Apply changes to a detached snapshot and enforce the next revision when processing a live change.
- Persist reserved prekey IDs and the private records before uploading prekeys. Advance active-key metadata after the upload succeeds and retain older keys long enough to decrypt outstanding messages.
- Read prekey counts before uploading and submit the one-time batches before the repeated-use keys. Keep a pending PNI rotation through partial failures until the PNI maintenance succeeds.
- Persist number-change identity material before submitting it. Check the server's PNI public identity key during recovery and install linked-device updates only from the account's primary device with a fresh server timestamp.
- Validate link archives before publishing them and before exposing their frame streams for import. Download encrypted archives to a private temporary file. Resume a transient upload failure with the same form and fetch a new form when the resume location expires.
- Keep account, storage, groups and CDN authorization scoped to their intended requests. Route signed upload locations through the configured CDN authority, and validate both acknowledged upload offsets and resumed download ranges.
- Preserve the status, headers and body when converting endpoint-specific service errors. Keep storage manifest conflicts in their original binary form and keep backup credential tokens out of diagnostics.
- Preserve unknown storage identifier numbers and legacy Group v1 entries when rewriting manifests. Derive record keys from the manifest's record IKM when present and use the legacy storage root key derivation otherwise.
- Apply the requested long-poll timeout to the framed chat request. Preserve HTTP 204 as a poll that expired before a result was available. Close the provisional socket when its lifetime expires.
- Keep the Android WebSocket call-quality survey in its service schema with microsecond timestamps. Keep login purchase and username lookup requests anonymous.
- Preserve null field presence, explicit Basic credentials and proof selection in the current Android registration requests. Anonymous session requests must omit the device's ambient credentials.
- Keep the legacy WebSocket registration deadline on the in-flight request. Require a recovery password for numberless registration and recovery, and generate temporary signed phone identity keys for recovery by ACI when omitted.
- Reuse `LibSignal.Net` for chat framing, gRPC, TLS, and attested enclave connections. Preserve the originating connection on delivery acknowledgements. Exercise service request shapes and replies with in-process loopback services.
- Publish WebSocket state transitions in order. Let the socket own the shared connection attempt and cancel individual waits independently. Defer idle shutdown while identified deliveries are outstanding.
- Send subscriber and payment requests over the unauthenticated WebSocket. Preserve donation permits on their intended requests and retain status details when decoding payment failures. Derive donation endpoint cases from the public API surface.
- Acquire the single-use donation permit before opening a payment request that requires it. Scope localized mandate caching by locale and bank transfer type, and preserve subscription timestamps expressed as integral JSON numbers with fractional zeros.
- Preserve binary service identifier precedence and UTF-16 body ranges in Android message conversions. For contact sync, advance past the entire raw avatar before reading the next delimited contact.
- Files ported from curve25519-dalek also retain its BSD-3-Clause notice. Package `ThirdPartyNotices.txt` with the library.
- Preserve the fixed-width little-endian bincode layouts, version bytes and rejection of trailing bytes for zkgroup wire values. Preserve each SHO domain label, input ordering, and squeeze size. Credential times are Unix epoch seconds.
- Bind enclave Noise keys to verified evidence. Keep historical SGX TCB allowances inside fixture tests. Preserve signed JSON, DER and COSE inputs as received when checking signatures. Use the timestamps stored with the recorded evidence.
- Keep each standard SVRB enclave as an independent backend with participant ID 1. Complete both phases on the previous SVR2 enclave before uploading a current backup, and derive the PIN with each enclave's own Raft group.
- Send key transparency queries over anonymous chat. Preserve the request failure category across transports and populate missing stored search keys only after monitor verification.
- Test SGX quoting-enclave masks and security-level selection separately from platform certificate path checks. Keep synthetic collateral pinned to its local test root.
- Preserve the independent TLS SNI and HTTP authority on fronted routes, and apply the applicable trust anchors and ALPN to each TLS layer. Keep the plaintext Signal proxy URL behind the development testing option.
- Keep the Android service, storage and CDN front catalogs aligned with the pinned app's country profiles, path prefixes, TLS profiles and trust stores.
- Apply the selected HTTPS route's path prefix to the escaped path and query. Reuse an HTTP connection only for its selected authority, path prefix and protocol.
- Include the initial HTTP/2 preface write in the route attempt. Hand the resulting connection to the HTTP handler at the first SETTINGS frame so an unsuccessful preface cannot pin the route.
- Match preconnected TLS sockets by resolved route and ALPN. Consume them only for authenticated chat, and retain service cooldowns across local network changes.
- Allow TCP route candidates to race. Serialize their service TLS handshakes and WebSocket upgrades, and treat an upgrade disconnect as a failed route attempt. Preserve the upgrade response receipt time and repeated chat response headers.
- Keep independent WebSocket idle deadlines on the configured clock. Only inbound traffic extends the remote disconnect deadline. Serialize explicit Ping frames with WebSocket writes across HTTP/1.1 and HTTP/2.
- Schedule address spacing after applying the greater of the service cooldown and the route cooldown. Test timing and interface changes with a virtual clock.
- Keep DoH candidate races running after interface changes, cache complete dual-family answers, and shuffle static fallback addresses once per resolver. Debounce network change notifications on the configured clock.
- Enforce authentication on typed chat calls and apply backpressure on the event queue. Preserve terminal socket causes and keep registration request deadlines distinct from disconnects.
- Keep the bundled gRPC method paths and protobuf types aligned with the service descriptors. Apply the descriptor's authentication requirement when constructing requests and verify service-specific conversions with local fakes.
- Preserve optional field presence and oneof outcomes in account, backup and profile conversions. Keep MFA metadata errors local to the affected key, reuse the signed presentation across a backup media batch sequence, and verify profile authentication before decoding fields.
- In the legacy profile path, retain the credential request flag and return the decoded profile when the credential is missing, unparseable or fails proof verification. Default omitted group credential and device mismatch arrays to empty.
- Authenticate the message backup container before opening its compressed payload. At completion, require an account frame and a Self recipient. Keep protobuf field presence, oneof paths in unknown field diagnostics, recipient reference order, and canonical JSON field order. Serialize a present backup tier as its validated numeric value. Keep the upstream test resources in `src/LibSignal.Protocol.Net.Tests/MessageBackup/Resources`.
- Keep unusual timestamp warning counts per backup and reject timestamps beyond the upstream hard limit. Update the upstream test module inventory in `Porting.md` when coverage changes.
- Require a complete first gzip member and ignore bytes after its footer. Keep encrypted stream reads bounded and authenticate the same private snapshot used for decryption.
- Maintain the Android service file inventories, the pinned Android network production inventory, and the Rust and Android test function dispositions. Use `python tools/audit_upstream_tests.py <reference directory> --check` to check the pinned files and totals. List live-service dependencies by upstream test name.

## Generated protobuf code

Keep `Google.Protobuf` pinned at 3.37.1 until the generated classes can be regenerated with the matching compiler. Use `Google.Protobuf.Tools` 3.37.1 and its `tools/windows_x64/protoc.exe` (libprotoc 37.1).

Run the following command in `src/LibSignal.Protocol.Net/Protocol/Proto`.

```powershell
protoc --proto_path=. --csharp_out=. wire.proto storage.proto fingerprint.proto service.proto sealed_sender.proto
```

The generated files are `Wire.cs`, `Storage.cs`, `Fingerprint.cs`, `Service.cs`, and `SealedSender.cs`. Prefix each with its existing SPDX and upstream source header. Keep the remaining generated output unformatted. Keep the protobuf packages, field numbers, and presence semantics from Rust and use the schema's `csharp_namespace` for the C# namespace.

The SPQR schema is `src/LibSignal.Protocol.Net/Spqr/Proto/pq_ratchet.proto`. Use the same compiler and preserve the generated filename `PqRatchetProtos.cs` and its source header.

Use the same compiler for `src/LibSignal.Protocol.Net/Provisioning/Proto/provisioning.proto`. Preserve the source header on `Provisioning.cs`.

Use the same compiler for the schemas under `Attest/Proto`, `Svrb/Proto` and `Net/Proto` within the library project. Run it separately for each directory because attestation and CDSI each have a `cds2.proto` with its own package and namespace.

Run the compiler separately in `KeyTrans/Proto` for `wire.proto`, `store.proto` and `chat.proto`. For `Net/Grpc/Proto`, pass that directory as a proto path along with the compiler's `include` directory for the Google protobuf imports. Pass the schemas under `org/signal/chat` and the two schemas in the root. Preserve the upstream packages, field numbers and service descriptors, and keep the C# namespace declarations in the schemas.

Run the compiler separately in `MessageBackup/Proto` for `backup.proto`, `LocalBackup.proto` and `test.proto`. Keep the backup namespaces and source headers on the generated files.

Run the same compiler in `Service/Proto` for the Signal-Android v8.40.2 service schemas, including `DeviceName.proto` from the Android core module.

```powershell
protoc --proto_path=. --csharp_out=. (Get-ChildItem -Name -Filter '*.proto')
```

Keep the upstream protobuf packages, field presence, oneofs and imports. Restore each generated file's source header after regeneration.

## Git and releases

- Use small, focused commits with imperative English subjects. Keep history append-only. Never amend.
- Build, run the tests, and push each verified commit to `origin master` when requested.
- For a requested release, update `PackageReleaseNotes` and `Changelog.md`, commit, and tag with the plain version number. Only push a release tag or run `PushPackage.bat` when explicitly requested.
