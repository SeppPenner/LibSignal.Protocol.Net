Change history
--------------

* **Unreleased** - Replace the signal-csharp API with the port of official libsignal v0.110.0. Add PQXDH, the Double Ratchet with SPQR, Tahini session management, current sender-key groups, safety numbers, and incremental MACs. Add sealed sender v1 and v2, sender and server certificates, and multi-recipient SentMessage parsing. The current API is under `LibSignal.*` and uses asynchronous stores. Remove the legacy sources, schemas, tests, and May-dotnet dependency.

  Replace the curve25519-dotnet dependency with managed X25519 and XEdDSA arithmetic shared with Ristretto255.

  Add encrypted storage manifests and record batches, typed record wrappers, legacy and current item key derivation, and preservation of unknown storage identifiers and fields.

  Add replaceable service account stores, session and sender-key message pipelines, linked-device transcripts, sealed sender, device reconciliation, and retry receipts. Exercise the pipelines with in-process clients.

  Preserve recipient outcomes after a linked-device sync failure and expose a sync-only retry. Sync completed group sends with no successful recipient, include legacy blocked-list fields, and apply fast-start attachment MACs.

  Validate envelope routing and sealed sender metadata before processing content. Store distributions in the ACI store and expose linked-device session reset and PNI prekey rotation in eligible receive failures.

  Add store-aware provisioning overloads, retry archive publication and polling, retain profiles when credential proof verification fails, and parse username links in shared text.

  Reconcile the Android network production inventory. Add app-facing group routing and V2 transcripts, profile batch and V2 workflows, archive credential caching, resumable upload allocation, and PIN validation.

  Queue sender-key distributions with a fresh timestamp and restore missing primary sessions before group fan-out.

  Add stream overloads for opening and validating encrypted backups with bounded memory. Validate the first gzip member, preserve avatar URL path semantics, match canonical group update JSON, and scrub optional payment amounts and fees.

  Stream downloaded linked-device archives with bounded memory and preserve the canonical group expiration update field order.

  Retain the secondary's linking secrets in hybrid provisioning and expose append-only linking state on the primary. Exercise hybrid device linking, CDSI token rejection and PNI prekey consumption over loopback.

  Enforce typed chat authentication, apply backpressure to event delivery, and reconnect registration after an abrupt socket loss. Default omitted HTTP 440 delivery fields. Continue DoH races across interface changes, cache only complete dual-family results, shuffle static addresses and debounce network changes.

  Add Groups v2 encrypted mutations, snapshot and history decryption, signed change verification, group avatar uploads, endorsement processing, and local change application and reconciliation.

  Add account registration and linking workflows, device-name encryption, prekey refresh, number-change preparation, and helpers for username links, encrypted profiles, contact discovery and PIN recovery.

  Add base-mode Signal HPKE through `PublicKey.HpkeSeal` and `PrivateKey.HpkeOpen` and share the receiver with linked-device metadata. Accept zero-length HKDF output.

  Verify local PIN hashes with omitted PHC version and cost fields using the upstream Argon2 defaults.

  Exercise complete client workflows against a local HTTPS and WebSocket mock. Add a console example that registers accounts, links a device, sends messages, transfers an attachment and sends a Groups v2 sender-key message.

  Allow pinned gRPC and enclave connections to custom endpoints. Verify incremental attachment MACs during service retrieval and save the account-level SVR2 backup session before exposure.

  Match the legacy WebSocket registration payloads, preserve session state from error replies, and generate temporary signed phone identity keys for numberless recovery. Require a recovery password for numberless registration and recovery. Start the registration request deadline after establishing the connection.

  Add service result observers that follow transformations and a fetch wrapper that preserves application failures as result values.

  Report a closed delivery connection as an I/O failure when acknowledging a chat message. Keep the acknowledgement bound to the original connection.

  Reject further reflector tunnel I/O after a nonbinary message. Classify upgrade failures returned by the reflector as transport failures.

  Distinguish a missing gRPC username link response from a truncated encrypted username.

  Return an ordered `IReadOnlyList<SvrbClient>` from `SignalNetwork.CreateSvrbClient` so each configured enclave can store and recover the same one-participant plan. Pass the list to `SvrbBackupChain`. Report a failed finalization promptly and cancel outstanding writes.

  Apply SVR2 enclave rotation to account PIN backup, restore, and delete. Retain the pending session after an exposure timeout and classify a close before a reply as a protocol error.

  Honor CDSI retry delays from encrypted WebSocket closes and HTTP upgrade rejection. Remove ambient authorization from anonymous key transparency calls and identify unsolicited gRPC gzip replies as transport failures.

  Preserve verified key transparency mappings across monitor and search. Remove mappings reported missing after a verified version change, and reject decreasing versions or tree sizes.

  Require anonymous chat for key transparency, classify gRPC permission denials like WebSocket HTTP 403, and validate unpadded Base64 response envelopes. Restore absent search keys after verifying direct monitor responses.

  Distinguish malformed profile padding, and identify which encrypted legacy field failed to decode.

  Canonicalize persisted sender-chain keys after authenticated reception. Report a valid plaintext content body without a decryption error report as `InvalidArgument`.

  Preserve the legacy profile when its optional credential cannot be deserialized. Report verification failures for parsed credentials. Compare group candidates by service ID, surface banned join results and default omitted group credential and message device lists to empty.

  Match the Android default urgency for linked-device syncs, retain the explicit priority override and support the legacy call offer and hangup codes. Return a calling failure on a network timeout while honoring caller cancellation.

  Decode Groups v2 and call-link credential batches by redemption day, expose the presence of a linked-device archive location, and resume legacy Android SVR2 PIN changes without resetting attempts on a matching uploaded backup. Preserve local legacy SVR3 session state.

  Complete the local upstream audit for networking, attestation, key transparency, message backup and the Signal-Android service layer. Check both Android file inventories and the Rust and Android test counts against the pinned source trees.

  Deliver server-initiated chat requests with a response callback. Preserve absent bodies and the peer's close classification for subsequent sends.

  Complete the WebSocket close handshake before releasing the chat transport. End chat when a request or acknowledgment write fails, when HTTP/2 begins draining, or when the oldest tracked request stalls after a network interface change.

  Serialize TLS handshakes and WebSocket upgrades while racing TCP routes. Try the remaining routes when an upgrade disconnects, expose the upgrade response time and preserve repeated chat response headers.

  Add configurable local and remote WebSocket Ping deadlines and a separate remote disconnect deadline. Verify the original timing over loopback TLS and send Ping frames on extended HTTP/2 connections.

  Try the next HTTP/2 route when sending the initial preface fails after TLS. Hand off a successful connection before sending any application requests.

  Offer explicit direct-first and proxy-first route ordering. Preserve the separate DNS, TLS and HTTP identities of route candidates.

  Require a Self recipient when completing message backup validation. Verify frame identity, completion and global chat item ordering in both backup processing modes.

  Serialize the validated backup tier as its numeric value in comparable JSON.

  Complete forced prekey rotation and persist pending PNI maintenance across partial uploads. Support the separate gRPC key uploads through the existing keys API.

  Confirm primary number changes, retry mismatched linked devices, reconcile interrupted attempts, and apply authenticated number updates on linked devices.

  Resume verification sessions, register with recovery proofs, decrypt linked-device metadata, and exchange authenticated link archives. Encode and resolve shareable username links and support reclaim and case updates.

  Extend messaging with story recipient transcripts, PNI routing and signatures, and sealed sender authorization fallback.

  Report encryption, delivery, sender key distribution and transcript progress. Support scoped cancellation for in-flight REST requests.

  Fetch missing prekey bundles in parallel before fan-out and preserve session updates made by concurrent sends. Check contact sync framing and username consistency boundaries against the Android cases.

  Classify legacy WebSocket backup upload form HTTP 401 responses as service-specific errors alongside 403 and 413. Exercise both backup upload form paths, anonymous account existence and username lookup replies, and populated and empty gRPC call-quality surveys locally.

  Preserve absolute HTTP and HTTPS signed upload locations in chat forms. Send the upload path and query through the configured CDN client.

  Resolve relative attachment upload locations through the configured CDN. Persist absolute locations for resumed transfers.

  Read profile avatar ciphertext incrementally with the Android nonce and rolling tag buffer. Authenticate the full stream before exposing plaintext.

  Identify an absent SVR2 enclave from its HTTP upgrade rejection. Include the received length when persisted backup state contains an invalid PIN key.

  Add donation permit orchestration, localized configuration and mandate caching, subscription state helpers and reusable subscription idempotency keys. Decode integral subscription timestamps with decimal notation.

  Add exact MobileCoin amounts, arithmetic, stored picomob encoding, backup decimal round trips and locale-aware MobileCoin and fiat formatting.

  Include serialized field sizes in oversized message errors and retain legacy SVR1 authorization in registration-lock metadata. Verify Android prekey, number change, profile and donation JSON reply shapes and exercise attachment boundary and write schedules locally.

  Restore persisted subscriber identifiers, compare them by value and share MobileCoin recovery sizes with storage validation.

  Validate the optional DNS root marker and check DNS name and record bounds and bounded backup frame reads using local fixtures.

  Preserve the service's original and normalized phone numbers in verification-session correction errors.

  Exercise SGX collateral signed by the wrong leaf and collateral chains with extra certificates in local fixtures.

  Verify key transparency log bounds, VRF vectors, signed tree head permutations and monitoring updates against upstream cases.

  Report gRPC constraint field names without echoing violation descriptions and clamp retry delays after rounding the full duration. Exercise stream errors and batch boundaries locally.

  Distinguish an incorrect attachment stream MAC from a truncated trailer. Check the original Android digest, stream read and write, group revision range and device error fixtures.

  Validate DNS compression targets and pointer depth. Allow changing IPv6 use for new lookups while preserving the original policy of pending requests.

  Reject backup frame lengths that overflow a 32-bit varint. Check the original container layouts, padding, authentication and short-read cases.

  Reject unsolicited WebSocket extensions on HTTP/2 connects. Exercise upgrade, ping, route prefix and graceful drain behavior locally.

  Preserve caller cancellation across TCP and TLS connect deadlines, including DNS-over-HTTPS handshakes. Use virtual-clock fixtures for fixed and transport-dependent timeouts.

  Reject unsealed send batches that mix plaintext and encrypted envelopes before selecting WebSocket or gRPC.

  Add managed Ristretto255 and Lizard, Poksho proofs, zkcredential issuance and presentation, and zkgroup group parameters, encryption, signatures, credentials and endorsements. Add account entropy pools, SVR and backup key derivation, PIN hashing, MFA metadata, and username hashes, proofs and links. Extend the official interop suite to verify credential flows and deterministic encodings in both directions.

  Add v1 and post-quantum v2 provisioning ciphers and the provisioning envelope protobuf. Add device transfer RSA keys and self-signed certificates.

  Add SGX DCAP and AWS Nitro attestation, Noise NK and hybrid NKhfs transport, and HSM enclave handshakes. Add offline CDSI, SVR2, and SVRB operations with an injectable WebSocket transport, including resumable SVR2 backup and migration and forward secrecy for backup chains.

  Add production and staging networking with Signal TLS trust anchors, system and HTTPS DNS, static fallback addresses, TCP route racing, and HTTP CONNECT, SOCKS5 and Signal TLS proxies. Add authenticated and unauthenticated chat, delivery acknowledgements, send APIs, registration, and HTTP/2 gRPC calls. Connect CDSI, SVR2 and SVRB to the configured SGX enclaves. Add verification and monitoring for key transparency with the upstream service and auditor keys.

  Add message backup key derivation, legacy and forward secrecy containers, protobuf frame validation, comparable JSON, sanitized JSON Lines export, and deterministic fixture scrambling. Verify backup files and validation errors with the official Node.js bindings and the upstream fixtures.

  Add all 14 Signal-Android v8.40.2 service schemas and their Google.Protobuf types under `LibSignal.Service.Proto`.

  Add legacy profile field and avatar encryption, message padding, and attachment padding under `LibSignal.Service.Crypto`.

  Add attachment AES-CBC streams with HMAC-SHA256, transmitted SHA-256 digests, incremental MACs, sticker key derivation, and double-layer archived media and thumbnail decryption.

  Add MP4 validation and metadata relocation in `LibSignal.Media`, following libsignal's wrapper and mp4san 0.5.4.

  Add WebP chunk and lossless prefix code validation, following libsignal's wrapper and webpsan 0.5.4.

  Add sealed and identified service envelope encryption, typed service provisioning, message model and envelope validation, and linked-device contact framing. Sanitize MP4 and WebP before encrypting attachments for upload.

  Add production and staging domain fronting, CDN reflector tunnels, SOCKS4 and SOCKS4a, and the upstream Signal TLS proxy configuration. Race resolved routes through the TLS handshake and WebSocket upgrade. Track route outcomes and interface changes, and cache Cloudflare DNS-over-HTTPS results by TTL.

  Add bidirectional gRPC for message delivery and identity key checks, additional Signal service descriptors, versioned transport overrides and typed chat and registration error classifications. Verify the TLS route policy with loopback tests and port seeded key transparency, SVRB and message backup properties and validation cases.

  Add TLS preconnection for authenticated chat. Apply service-level backoff independently of route cooldowns, classify failed proxy routes using the outcome of the route race, and verify interface-change grace periods with a virtual clock.

  Add typed methods for the bundled gRPC services and application-level results for sender and SVR credentials, donation permits and receipts, subscription and Signal Login receipt credentials, remote and purchase configuration, exchange rates, calling relays, and sticker upload forms.

  Port upstream backup validation cases for account settings, avatar URLs, groups, distribution lists, chat updates, payments, polls, calls, and message payloads.

  Preserve the untrusted certificate diagnosis when a chat route race exhausts its routes. Check chat upgrade backoff and the SGX and Nitro evidence rejection paths against local fixtures.

  Add typed device management, username mutations, prekey upload and retrieval, and post-quantum provisioning sessions. Verify device IDs, username link handles, downloaded key bundles, and the provisioning public key and stream outcomes against local gRPC responses.

  Exercise Tahini convergence with seeded message, delivery and archive schedules.

  Apply the selected domain front's HTTP authority and path prefix in generic HTTPS, including through explicit proxies and CDN reflector tunnels.

  Preserve address spacing when route and service cooldowns overlap. Port the remaining upstream connect-state scenarios to virtual-clock tests.

  Add account and MFA wrappers, signed backup and streamed media operations, and authenticated and anonymous profile and avatar APIs. Read legacy and current profile formats, verify profile entity tags, and submit both profile formats in one update.

  Add Android service WebSocket lifecycle and health callbacks, HTTPS registration and CDN transport, resumable attachment uploads, and service APIs for accounts, keys, messages, profiles, linked devices, storage, Groups v2, CDSI, SVR2, and archives. Verify the service requests using local TLS HTTP and WebSocket servers.

  Add localized donation configuration, subscriber management, Stripe and PayPal payment requests, receipt credential polling and archive receipt redemption. Preserve payment processor and failed charge details in typed HTTP 440 and 402 exceptions.

  Add Signal-Android's country-specific and combined HTTPS front catalogs for service, storage and CDN traffic, using the Android trust anchors and separate TLS and HTTP authorities.

  Publish ordered service WebSocket state transitions and share the connection result with queued requests. Verify idle shutdown during delivery, disconnect races, and the lifetime of acknowledgements on displaced connections.

  Add a bounded single-pass attachment uploader for CDN 2 and CDN 3 that reports accepted offsets and computes the complete digest during initial and resumed transfers. Reject one-shot bodies that would read a forward-only upload at the wrong offset.

  Add typed backup credential checks, CDN backup metadata and avatar retrieval, and calling requests with temporary redirects. Decode message, registration, storage and CDN upload errors at their endpoints and exercise their public methods against local services.

  Add the HTTPS message fallback, account and archive error conversions, legacy push models, and linked-device polling timeouts. Verify the remaining account, profile, prekey, archive, provisioning and enclave paths over local WebSocket, HTTP and gRPC fixtures.

  Port Android's calling, rate-limit challenge, conditional remote configuration, username lookup, re-registration provisioning and Signal Login purchase endpoints.

  Add current Android registration and linked-device claiming for accounts with or without a phone number. Verify the three account proof variants, registration errors, and CDN offset recovery against local services.

  Verify SGX collateral masks, certificate paths and signing keys. Expand chat message response coverage and reject malformed device mismatches and invalid sync-send responses.

  Port backup unit cases covering chat styles, quotes, link previews, reactions, stickers, shared contacts, gift badges, folders, notification profiles, timestamps and encrypted framing. Record upstream test module coverage in the porting ledger.

* **Version 1.0.1.0 (2026-12-18)** : Rebuilt the library on the tested signal-csharp port, moved to Net 10.0 and Net 11.0, added the curve25519-dotnet, Google.Protobuf and May-dotnet dependencies, relicensed to AGPL-3.0-only, updated the NuGet packages, moved Google.Protobuf to 3.37.1 and regenerated the protobuf classes, fixed all build warnings (XML documentation for the whole public API) and turned warnings into errors.
* **Version 1.0.0.0 (2019-06-21)** : 1.0 release.
