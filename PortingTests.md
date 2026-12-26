# Upstream test function ledger

The pinned sources are libsignal v0.110.0 and Signal-Android v8.40.2.
Each row counts one declared test function. Multiple case attributes or
property inputs on a function count once. A row is open until every
applicable case under the function has been reconciled.

Regenerate with `python tools/audit_upstream_tests.py <reference directory>`.
The script retains the existing review entries by source path and function.

## rust/net

### `rust/net/chat/src/api/backups.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `expected_presentation_and_signature` | ported | `SignalGrpcServiceTests.OriginalBackupPresentationAndSignature` recreates the original credential, server parameters and signing keys, then matches the exact serialized presentation and signature. |

### `rust/net/chat/src/api/keytrans/integration_tests.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `search_permutations_integration_test` | not applicable | Requires staging transparency searches over both transports for an ACI with optional E164 and username hash. |
| `search_with_version_integration_test` | not applicable | Queries the deployed staging log for an earlier key version over WebSocket and gRPC. |
| `distinguished_integration_test` | not applicable | Fetches the current staging distinguished head with or without a previous one over both transports. |
| `monitor_permutations_integration_test` | not applicable | Queries the deployed staging log for a monitored ACI with optional E164 and username hash over both transports. |
| `search_with_wrong_identity_key_integration` | not applicable | Checks the deployed staging service denies searches with an incorrect identity key over both transports. |
| `search_for_account_that_isnt` | not applicable | Checks the deployed staging service denies searches for an absent account over both transports. |

### `rust/net/chat/src/api/keytrans/monitor_and_search.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `parameters_merge_with_prefers_other_optionals_and_self_aci` | covered | `KeyTransparencyCheckTests.OriginalNewPhoneAfterVersionChange` checks the same ACI and the combined phone and username query when one comes from monitoring and the other is new. |
| `post_monitor_action_plan_self_version_change_is_error` | covered | `KeyTransparencyCheckTests.OriginalSelfVersionChange` rejects an ACI bump for both phone-discoverability settings without invoking search. |
| `post_monitor_action_plan_version_change_merges_parameters` | ported | `KeyTransparencyCheckTests.OriginalNewPhoneAfterVersionChange` checks both monitored and newly introduced values are sent in the single post-monitor search. |
| `post_monitor_action_plan_without_optional_search_keys` | covered | `KeyTransparencyCheckTests.OriginalOptionalIdentifierPlan` checks the unset/unset row monitors once and performs no search. |
| `post_monitor_action_plan_no_version_change_uses_search_with_optional_search_keys` | covered | `KeyTransparencyCheckTests.OriginalUpdatedPhone` checks the E.164-only search following an unchanged monitor. |
| `post_monitor_action_execute_removes_missing_fields_if_version_changed` | ported | `KeyTransparencyCheckTests.OriginalSearchAfterMonitor` feeds the original populated identifiers with both proofs marked missing and checks both mappings are removed and their missing flags retained. |
| `post_monitor_action_execute_search_err` | ported | `KeyTransparencyCheckTests.OriginalPostMonitorSearchError` feeds a search failure after the monitor succeeds and verifies it propagates unchanged. |
| `post_monitor_action_execute_respects_preserve_aci_flag` | ported | `KeyTransparencyCheckTests.OriginalSearchAfterMonitor` checks both version-change flags select the correct ACI state from positions 1111 and 2222. |
| `check_monitor_error_is_returned` | ported | `KeyTransparencyCheckTests.OriginalMonitorAndSearchFailures` checks monitor errors retain their identity and stop later operations. |
| `check_no_version_change_search_error_is_returned` | ported | `KeyTransparencyCheckTests.OriginalMonitorAndSearchFailures` adds the original username after an unchanged monitor and preserves the search failure. |
| `check_with_version_change_search_error_is_returned` | ported | `KeyTransparencyCheckTests.OriginalMonitorAndSearchFailures` increments the fixture's original ACI pointer and propagates the resulting search failure. |
| `check_no_search_needed` | covered | `KeyTransparencyCheckTests.OriginalOptionalIdentifierPlan` checks the dropped/dropped row invokes only monitor and returns its result. |
| `action_plan_no_changes` | covered | `KeyTransparencyCheckTests.OriginalOptionalIdentifierPlan` checks the unchanged/unchanged row monitors all three identifiers and preserves account state without a search. |
| `action_plan_aci_change` | ported | `KeyTransparencyCheckTests.OriginalFreshSearchPlan` sets the stored ACI search key to the original empty bytes and checks the requested phone and username enter a fresh search without prior state. |
| `action_plan_no_stored_account_data` | ported | `KeyTransparencyCheckTests.OriginalFreshSearchPlan` omits prior state and checks the search for all three requested identifiers. |
| `action_plan_optional_fields` | ported | `KeyTransparencyCheckTests.OriginalOptionalIdentifierPlan` checks all 25 stored/requested combinations with the original contact, E.164 replacement and one-byte username replacement. |
| `action_execute_search_only` | ported | `KeyTransparencyCheckTests.OriginalSearchOnlyResult` checks the exact success and propagated failure without requesting any optional identifiers. |
| `action_execute_monitor_only` | covered | `KeyTransparencyCheckTests.OriginalOptionalIdentifierPlan` checks monitor-only execution with both optional identifiers unchanged. |
| `monitor_then_search_monitor_err` | covered | `KeyTransparencyCheckTests.OriginalMonitorAndSearchFailures` checks the original monitor failure propagates and search never starts. |
| `monitor_then_search_version_change_should_search_for_other` | ported | `KeyTransparencyCheckTests.OriginalContactVersionChange` independently increments each original mapping and checks all requested identifiers enter the single search, which returns the fixture account. |
| `monitor_then_search_version_change_should_fail_for_self` | ported | `KeyTransparencyCheckTests.OriginalSelfVersionChange` independently increments the ACI, phone and username versions and checks each self-check stops with the verification failure. |
| `monitor_then_search_updated_e164` | ported | `KeyTransparencyCheckTests.OriginalUpdatedPhone` checks self and contact modes, searches for E.164 and keeps the monitored ACI at 1111 over the search ACI at 2222. |
| `monitor_then_search_version_change_and_new_field` | ported | `KeyTransparencyCheckTests.OriginalNewPhoneAfterVersionChange` increments the original ACI, introduces E.164 and verifies the returned account has the phone and no missing flags. |
| `monitor_then_search_passes_stored_account_data_to_search` | ported | `KeyTransparencyCheckTests.OriginalMonitorPreservesUnreturnedState` checks the original monitor-only special case retains E.164 at 1111 and updates ACI, username and tree size to 2222. |
| `monitor_then_search_learned_username_hash_preserves_monitored_e164` | ported | `KeyTransparencyCheckTests.OriginalLearnedUsernamePreservesPhone` checks a search for the new username preserves the monitored phone proof with no missing flags. |
| `merge_account_data_preserves_or_overwrites_aci_based_on_flag` | ported | `KeyTransparencyCheckTests.OriginalMergeVerifiedState` checks both preservation flags use the expected ACI at 1111 or 2222. |
| `merge_account_data_does_not_replace_some_with_none` | covered | `KeyTransparencyCheckTests.OriginalOptionalIdentifierPlan` checks that an unchanged E.164 or username survives when a search for the other identifier omits the monitored mapping. |
| `merge_account_data_uses_later_optional` | covered | `KeyTransparencyCheckTests.OriginalMergeVerifiedState` checks a previously absent username is taken from the later account. `OriginalNewPhoneAfterVersionChange` checks a previously absent phone mapping is taken from search. |
| `merge_account_data_prefers_latest_tree_head` | ported | `KeyTransparencyCheckTests.OriginalMergeVerifiedState` uses the original tree sizes 1111 and 2222 and checks the merged result has the later head. |
| `modal_search_missing_e164` | ported | `KeyTransparencyCheckTests.OriginalMissingPhoneByMode` checks all three modes request the E.164 proof and only a nondiscoverable self-check clears its absence. |
| `check_updates_distinguished_when_its_unknown` | ported | `KeyTransparencyCheckTests.OriginalDistinguishedHeadRefresh` passes no stored head, verifies refresh obtains the original root of 32 bytes set to 42, and checks search and persistence use it. |
| `check_does_not_update_distinguished_when_its_recent` | ported | `KeyTransparencyCheckTests.OriginalDistinguishedHeadRefresh` sets the original 60-second age and verifies the refresh call is unnecessary and the stored head persists. |
| `check_propagates_distinguished_update_failure` | ported | `KeyTransparencyCheckTests.OriginalDistinguishedFailure` checks the original error returns before search begins. |
| `is_too_old_for_values_in_the_past` | ported | `KeyTransparencyCheckTests.OriginalDistinguishedHeadRefresh` checks now, six days, the exact 14-day boundary, and one millisecond beyond the boundary with a controlled clock. |
| `is_too_old_value_in_the_future` | ported | `KeyTransparencyCheckTests.OriginalDistinguishedHeadRefresh` sets the stored timestamp one millisecond in the future and confirms the head remains usable. |
| `select_baseline_tree_head_no_stored_head_continues_with_none` | covered | `KeyTransparencyCheckTests.OriginalDistinguishedHeadRefresh` checks refresh receives no baseline when no head was stored. |
| `select_baseline_tree_head_too_old_continues_with_tree_head` | ported | `KeyTransparencyCheckTests.OriginalDistinguishedHeadRefresh` checks the original Unix epoch timestamp requires refresh with the existing tree head as its consistency baseline. |
| `select_baseline_tree_head_recent_breaks_with_tree_head` | covered | `KeyTransparencyCheckTests.OriginalDistinguishedHeadRefresh` checks the recent head reaches search without refresh. |
| `search_versions_as_short_string` | ported | `KeyTransparencyCheckTests.OriginalVersionDescription` compares the exact diagnostic for ACI 42, missing E.164 and username version 73. |

### `rust/net/chat/src/api/keytrans.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `search_returns_data_not_requested` | ported | `ChatKeyTransparencyTests.RecordedChatSearch` replays the upstream signed response while omitting the phone request, username request and both. It checks the exact identity key and the supplied optional identifiers and access key on the wire, then checks the unrequested mapping error. |
| `search_does_not_return_requested_data` | ported | `ChatKeyTransparencyTests.RecordedChatSearch` checks the exact request fields, then omits the phone proof, username proof and both from the signed response and verifies the missing flags and retained state. |
| `reset_account_data_field` | ported | `ChatKeyTransparencyTests.ResetsOnlySelectedIdentifier` clears each optional mapping in turn and compares the parsed storage protobuf with the expected record, including the ACI, tree head and remaining optional mapping. |

### `rust/net/chat/src/api/messages.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_valid_unsealed_sender_message_types` | ported | `LiveSignalTests.UnsealedEnvelopeTypes` sends the six valid Whisper, PreKey and plaintext permutations through the authenticated loopback transport. It rejects an empty batch, SenderKey, and both encrypted/plaintext mixtures before issuing a message request. |

### `rust/net/chat/src/api/registration/session_id.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `parse` | covered | `RegistrationServiceTests.SessionId` checks abc and with-hyphen round-trip and with space is rejected. |
| `url_safe_base64_is_valid` | covered | `RegistrationServiceTests.SessionId` passes the complete URL-safe Base64 alphabet unchanged. |
| `log_safe_session_id` | covered | `RegistrationServiceTests.RedactedSessionId` checks the exact two-character and redacted long strings. |

### `rust/net/chat/src/api/registration.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `registration_lock_debug_redacts_credentials` | ported | `RegistrationServiceTests.RegistrationLockRedactsCredentials` checks the 1,000 ms duration and credential presence in both managed diagnostic strings and verifies the username and password are absent. |

### `rust/net/chat/src/api.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `serialized_group_send_token_is_correct` | ported | `SignalGrpcServiceTests.SerializedGroupSendToken` checks the bincode version, 16 zero bytes and expiration against the original base64 literal. |

### `rust/net/chat/src/grpc/accounts.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_delete_account` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountSettings` checks the authenticated empty delete request and successful reply. |
| `test_get_account_identity` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountIdentity` checks all seven original identifiers and replies including numberless, independent username/link presence, unknown type 9000 and missing identifiers. |
| `test_get_account_data_report` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountDataReport` checks the full original report in both formats and rejects either missing format. |
| `test_set_registration_lock` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountSettings` checks the exact lock value derived from the original repeated 0x42 SVR key. |
| `test_clear_registration_lock` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountSettings` checks the exact authenticated request without a lock value. |
| `test_set_registration_recovery_password` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountSettings` supplies the already-derived password and checks the exact original bytes on the authenticated request. |
| `test_set_registration_recovery_password_from_svr_key` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountSettings` passes the original SVR key and checks identical original derived values on the authenticated request. |
| `test_set_discoverable_by_phone_number` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountSettings` checks both original discoverability values on authenticated requests. |
| `test_generate_totp_key` | ported | `SignalGrpcServiceTests.OriginalGrpcGenerateTotp` checks the exact original key and code-generation parameters and both server limit replies. |
| `test_generate_totp_key_invalid_responses` | ported | `SignalGrpcServiceTests.OriginalGrpcGenerateTotp` checks missing response and parameters, the original uint maximum and zero timestep, and status 13 transport failure. |
| `test_encrypted_metadata_literal_matches_fixed_seed_rng` | ported | `SignalGrpcServiceTests.OriginalEncryptedMfaMetadata` encrypts the original name and timestamp with the fixed SVR key and IV and matches the full 160-byte upstream literal. |
| `test_confirm_totp_key` | ported | `SignalGrpcServiceTests.OriginalGrpcConfirmMfaKey` sends code 123456 and the original metadata ciphertext and checks key 17, failed verification and key limit. |
| `test_confirm_totp_key_invalid_responses` | ported | `SignalGrpcServiceTests.OriginalGrpcConfirmMfaKey` checks the original absent TOTP response, key ID 128 and status 13 transport failure. |
| `test_start_web_authn_registration` | ported | `SignalGrpcServiceTests.OriginalGrpcWebAuthnRegistrationStart` checks all five original results, two credential IDs, mixed and empty algorithm sets and the key limit. |
| `test_start_web_authn_registration_invalid_responses` | ported | `SignalGrpcServiceTests.OriginalGrpcWebAuthnRegistrationStart` checks the original missing response, the two out-of-range algorithm IDs with no usable entry and status 13. |
| `test_finish_web_authn_registration` | ported | `SignalGrpcServiceTests.OriginalGrpcConfirmMfaKey` sends the original attestation bytes, JSON and encrypted metadata and checks key 17, unsuccessful ceremony and limit. |
| `test_finish_web_authn_registration_invalid_responses` | ported | `SignalGrpcServiceTests.OriginalGrpcConfirmMfaKey` checks the three original absent WebAuthn response, out-of-range ID and transport failure cases. |
| `test_start_mfa_verification` | ported | `SignalGrpcServiceTests.OriginalGrpcMfaVerificationStart` checks both factors, each factor alone, missing credential IDs and neither, with the original challenge and five-second timeout. |
| `test_finish_mfa_verification` | ported | `SignalGrpcServiceTests.OriginalGrpcMfaVerificationFinish` sends original code 123456 and empty-object WebAuthn JSON and checks success and failed verification respectively. |
| `test_list_mfa_keys` | ported | `SignalGrpcServiceTests.OriginalGrpcListMfaKeys` checks all ten original valid list replies and per-entry errors, including the authenticated NUL and invalid UTF-8 metadata literals. |
| `test_list_mfa_keys_invalid_responses` | ported | `SignalGrpcServiceTests.OriginalGrpcListMfaKeys` checks key ID 128 and status 13 without accepting a partial list. |
| `test_set_mfa_key_metadata` | ported | `SignalGrpcServiceTests.OriginalGrpcMfaKeyChanges` sends the exact ciphertext with original IDs 17 and 100 and checks update and missing key. |
| `test_set_mfa_key_metadata_invalid_responses` | ported | `SignalGrpcServiceTests.OriginalGrpcMfaKeyChanges` checks the original absent response and status 13 on the metadata update. |
| `test_remove_mfa_key` | ported | `SignalGrpcServiceTests.OriginalGrpcMfaKeyChanges` removes original key 17 and accepts the empty success reply. |
| `test_remove_mfa_key_invalid_responses` | ported | `SignalGrpcServiceTests.OriginalGrpcMfaKeyChanges` maps status 13 on removal of key 17 to the original transport failure. |
| `test_get_entitlements` | ported | `SignalGrpcServiceTests.OriginalGrpcEntitlements` checks both ordered badges, original visibility and expiration values, backup level 200 and empty and malformed replies. |
| `test_get_capabilities` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountCapabilities` checks all four authenticated capability replies, including unknown and unspecified enum values and a missing capability field. |
| `test_answer_challenge` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountChallenge` checks the original push acceptance and CAPTCHA rejection messages. |
| `test_set_zk_credential` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountZkCredential` checks the exact seeded key and four original rotation IDs, including zero and overflow rejection. |

### `rust/net/chat/src/grpc/backups.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_upload_form` | ported | `SignalGrpcServiceTests.OriginalBackupUploadForms` checks the message upload selector, length 12345, exact upstream signed presentation, all five replies and the exact HTTP upload location. |
| `test_get_media_upload_form` | ported | `SignalGrpcServiceTests.OriginalBackupUploadForms` checks the media upload selector, length 12345, exact upstream signed presentation and all five replies. |
| `test_set_public_key` | ported | `SignalGrpcServiceTests.OriginalBackupUnaryReplies` checks the exact public key and signed presentation, success, rejected credential and absent reply. |
| `test_get_cdn_credentials` | ported | `SignalGrpcServiceTests.OriginalBackupUnaryReplies` requests CDN 15 and checks both original header values, rejected credential and absent reply. |
| `test_get_svrb_credentials` | ported | `SignalGrpcServiceTests.OriginalBackupUnaryReplies` checks the original user and pass values, rejected credential and absent reply. |
| `test_refresh` | ported | `SignalGrpcServiceTests.OriginalBackupUnaryReplies` checks the signed refresh request, success, rejected credential and absent reply. |
| `test_delete_all` | ported | `SignalGrpcServiceTests.OriginalBackupUnaryReplies` checks the signed delete-all request, success, rejected credential and absent reply. |
| `test_get_message_backup_info` | ported | `SignalGrpcServiceTests.OriginalBackupUnaryReplies` checks the exact backup directory, name and CDN, rejected credential and absent reply. |
| `test_get_media_backup_info` | ported | `SignalGrpcServiceTests.OriginalBackupUnaryReplies` checks both original directories and 123456789 bytes of space, rejected credential and absent reply. |
| `test_copy_media` | ported | `SignalGrpcServiceTests.OriginalCopyBackupMedia` checks both exact request objects, split keys, empty stream, four item outcomes, malformed ID after the valid prefix and both authentication closure cases. |
| `test_copy_media_in_several_chunks` | ported | `SignalGrpcServiceTests.OriginalBackupMediaChunks` copies 2,020 items in 1000, 1000 and 20 item batches and checks each original ordered ID and CDN. |
| `test_copy_media_in_several_chunks_but_second_chunk_fails` | ported | `SignalGrpcServiceTests.OriginalBackupMediaChunks` copies the first 1000 items, surfaces authentication rejection on the second batch and checks that no third request was sent. |
| `test_delete_media` | ported | `SignalGrpcServiceTests.OriginalDeleteBackupMedia` checks both original CDN and media IDs, empty and complete streams, the malformed ID after the valid prefix and both authentication closure cases. |
| `test_delete_media_in_several_chunks` | ported | `SignalGrpcServiceTests.OriginalBackupMediaChunks` deletes the original 2,020 items in 1000, 1000 and 20 item batches and checks each ordered ID and CDN. |
| `test_delete_media_in_several_chunks_but_second_chunk_fails` | ported | `SignalGrpcServiceTests.OriginalBackupMediaChunks` deletes the first 1000 items and checks the second batch's authentication rejection and that no third request was sent. |
| `test_list_media` | ported | `SignalGrpcServiceTests.OriginalBackupMediaPages` checks all six original requests, page entries, directory names, cursor presence and failures, including the 14-byte invalid ID. |
| `test_redeem_receipt` | ported | `SignalGrpcServiceTests.OriginalBackupReceiptRedemption` recreates the original receipt and checks authenticated success, invalid receipt, missing commitment and missing response. |

### `rust/net/chat/src/grpc/call_quality.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_submit_call_quality_survey` | covered | `SignalGrpcServiceTests.SubmitCallQualitySurvey` checks the original populated and absent fields, the anonymous gRPC method and the HTTP/2 request. |

### `rust/net/chat/src/grpc/credentials.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_check_svr_credentials` | ported | `SignalGrpcServiceTests.ChecksSvrCredentialMap` checks the exact four candidate credentials and all three labeled match outcomes in the original response map. |
| `test_get_sender_certificates` | ported | `SignalGrpcServiceTests.OriginalSenderCertificates` checks the sixteen original scenarios with their historical time, account ID, device, phone values and expiry boundaries. It compares both exact certificate byte arrays on success and distinguishes phone mismatch, trust and malformed replies. |

### `rust/net/chat/src/grpc/devices.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_set_device_name` | ported | `SignalGrpcServiceTests.SetDeviceNameVariants` checks device 3 and the original encrypted name for both successful update and missing device. |
| `test_set_push_token_apns` | ported | `SignalGrpcServiceTests.PlatformPushTokens` checks the exact APNs delivery token and platform-specific request field. |
| `test_set_push_token_fcm` | ported | `SignalGrpcServiceTests.PlatformPushTokens` checks the exact FCM delivery token and platform-specific request field. |
| `test_change_device_password` | ported | `SignalGrpcServiceTests.ChangesDevicePassword` checks the original 32-character password in the authenticated request. |
| `test_remove_device` | ported | `SignalGrpcServiceTests.RemovesDevice` sends the original device IDs 3 and 100 to the unlink endpoint and checks successful handling. |
| `every_grpc_capability_is_accounted_for` | ported | `SignalGrpcServiceTests.DeviceCapabilityInventory` compares every descriptor value with its capability name and wire ordering. |
| `test_set_capabilities` | ported | `SignalGrpcServiceTests.SetDeviceCapabilities` checks the all-capabilities and empty requests, including sorting and deduplication. |
| `test_get_devices` | ported | `SignalGrpcServiceTests.LinkedDeviceList` checks empty, one-device and two-device results, including the original names, IDs, timestamps and registration IDs. |
| `test_clear_push_token` | ported | `SignalGrpcServiceTests.ClearsPushToken` checks the authenticated clear endpoint and its empty request. |

### `rust/net/chat/src/grpc/donations.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_redeem_donation_receipt` | ported | `SignalGrpcServiceTests.DonationRedemptionVariants` checks all six original responses, three visibility mappings, the fixed receipt presentation, request authentication and typed errors. |
| `test_create_donation_permits` | ported | `SignalGrpcServiceTests.OriginalDonationPermits` checks ordered equality of three serialized permits and rejects empty, wrong issuer, wrong count, too distant and unaligned responses using the original fixture seeds. |

### `rust/net/chat/src/grpc/keys.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_pre_key_count` | ported | `SignalGrpcServiceTests.OriginalPreKeyCounts` checks zero and distinct counts for the requested identity type. |
| `test_set_one_time_ec_pre_keys` | ported | `SignalGrpcServiceTests.OriginalOneTimePreKeyUpload` checks one ACI curve key and three PNI curve keys with exact IDs and bytes. |
| `test_set_one_time_kem_pre_keys` | ported | `SignalGrpcServiceTests.OriginalOneTimePreKeyUpload` checks one ACI KEM key and three PNI KEM keys with exact IDs, bytes and signatures. |
| `test_set_signed_ec_pre_key` | ported | `SignalGrpcServiceTests.OriginalSignedPreKeyUpload` checks the signed curve prekey request with both identity types. |
| `test_set_last_resort_kem_pre_key` | ported | `SignalGrpcServiceTests.OriginalSignedPreKeyUpload` checks the last-resort KEM prekey request with both identity types. |
| `test_get_pre_keys` | ported | `SignalGrpcServiceTests.OriginalFetchPreKeys` checks all common response fixtures through the anonymous route and the three original anonymous authorization cases. |
| `test_auth_get_pre_keys` | ported | `SignalGrpcServiceTests.OriginalFetchPreKeys` checks all common response fixtures and the authenticated gRPC route. |
| `test_get_pre_keys_grpc_error` | ported | `SignalGrpcServiceTests.OriginalFetchPreKeys` checks status 13 and the transport failure classification. |
| `test_check_identity_keys` | ported | `SignalGrpcTests.IdentityKeyResults` checks the exact ACI and PNI inputs, fingerprints and all six stream cases through the client. |
| `test_pair_up` | covered | `SignalGrpcTests.OriginalIdentityKeyStreamPairing` checks the eight original input, output and first-error patterns. The managed async enumerator surfaces exceptions as terminal outcomes. Further Rust Result elements after an error have no counterpart in that enumerator. |

### `rust/net/chat/src/grpc/keytrans.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `search_builds_valid_request` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencySearch` checks all eight original combinations of E.164, username hash and previous tree presence. |
| `distinguished_builds_valid_request` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyDistinguished` checks both original requests, including absence and presence of tree size 677. |
| `monitor_builds_valid_request` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyMonitor` checks the four original combinations of stored mappings, indexed proof prefixes and both consistency tree sizes. |
| `monitor_rejects_account_data_mismatch` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyMonitor` rejects the original two requests with an absent stored mapping before sending either request. |
| `search_returns_inner_response` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencySearchWire` checks the actual request unwraps only the inner SearchResponse and preserves its complete original bytes. |
| `monitor_returns_inner_response` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyMonitorWire` checks the original MonitorResponse is extracted without its oneof wrapper. |
| `search_dispatches_to_grpc` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencySearch` checks the shared remote configuration key selects the anonymous SearchV2 request with no WebSocket reply. |
| `distinguished_dispatches_to_grpc` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyDistinguished` checks the same remote configuration key selects DistinguishedV2 and sends previous tree size 677. |
| `monitor_dispatches_to_grpc` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyMonitor` checks the same key selects MonitorV2 with both optional identifiers. |
| `search_permission_denied` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencySearchErrors` and `ChatKeyTransparencyTests.WebSocketPermissionDenied` check that the denial oneof and HTTP 403 both surface as unexpected request failures. |
| `search_missing_response_field` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencySearchErrors` distinguishes the missing oneof diagnostic from a permission denial and from a failed proof. |
| `search_maps_transport_error` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencySearchErrors` checks received gRPC status 4 maps to a timeout. |
| `search_response_is_wire_compatible_with_keytrans` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencySearchWire` checks the tree, auditor and all three tag placements and exact verifier protobuf re-encoding with unknown fields discarded. |
| `distinguished_response_is_wire_compatible_with_keytrans` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyDistinguishedWire` checks the tree, two original opening bytes and exact verifier protobuf re-encoding. |
| `monitor_response_is_wire_compatible_with_keytrans` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyMonitorWire` checks the three tag placements, two inclusion entries and exact verifier protobuf re-encoding. |
| `compression_follows_connection_setting` | ported | `SignalGrpcServiceTests.OriginalGrpcTransparencyCompression` checks all four actual connection option and gzip reply combinations, offer header presence and bytes, and rejects unoffered compression as status 12. |

### `rust/net/chat/src/grpc/login_purchase.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_create_login_receipt_credential` | ported | `SignalGrpcServiceTests.OriginalLoginPurchaseReceipt` uses the original purchase timestamp and identifier, checks both levels across four providers, both incorrect levels and all six time failures. `OriginalPurchaseReceiptErrors` checks every original service error. |

### `rust/net/chat/src/grpc/messages.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_story` | ported | `SignalGrpcServiceTests.GrpcMultiRecipientChatSend` checks the original three-byte story, timestamp, both unresolved IDs, mismatch device lists, malformed replies, authorization rejection and status 13. |
| `ephemeral_story_is_not_allowed` | ported | `SignalGrpcServiceTests.OriginalOnlineOnlyStories` rejects the original online-only multi-recipient story before a gRPC request is sent. |
| `test_group_send` | ported | `SignalGrpcServiceTests.GrpcMultiRecipientChatSend` checks the original group token, payload, timestamp, ephemeral and urgency flags and empty success result. |
| `test_sealed_send` | ported | `SignalGrpcServiceTests.GrpcSealedChatSend` checks the two original per-device payloads, PNI, access key, success and all five malformed or rejected replies. |
| `test_sealed_send_using_group_token` | ported | `SignalGrpcServiceTests.GrpcSealedChatSend` checks the original ACI, both sealed device payloads and serialized group token. |
| `test_sealed_send_unrestricted_access` | ported | `SignalGrpcServiceTests.GrpcSealedChatSend` checks the original ACI, both sealed device payloads and unrestricted authorization oneof. |
| `test_story_single_recipient` | ported | `SignalGrpcServiceTests.GrpcSealedChatSend` checks the original PNI, both sealed payloads and the single-recipient story RPC. |
| `ephemeral_story_is_not_allowed_single_recipient` | ported | `SignalGrpcServiceTests.OriginalOnlineOnlyStories` rejects the original two-device online-only story before dispatch. |
| `test_attachment_get_upload_form_too_large` | ported | `SignalGrpcServiceTests.OriginalGrpcAttachmentUploadForm` sends the authenticated length 12345 request and checks service-specific upload-size rejection. |
| `test_attachment_get_upload_form` | ported | `SignalGrpcServiceTests.OriginalGrpcAttachmentUploadForm` checks the original CDN 2, key and both headers, including the relative location. `CdnEndpointTests.RelativeUploadLocations` verifies the resulting HTTPS upload route. |
| `test_unsealed_send` | ported | `SignalGrpcServiceTests.GrpcAuthenticatedChatSend` checks the exact two plaintext-content device entries and all seven unsealed response cases. |
| `test_sync_send` | ported | `SignalGrpcServiceTests.GrpcAuthenticatedChatSend` checks the exact two plaintext-content device entries, no destination field and all seven sync response cases. |
| `test_report_message` | ported | `SignalGrpcServiceTests.ReportsMessage` checks the original ACI, network-order message GUID and both original spam-token cases. |

### `rust/net/chat/src/grpc/one_time_donations.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_create_stripe_boost` | ported | `SignalGrpcServiceTests.OriginalStripeBoost` checks all six original requests, including card, SEPA and iDEAL, donation levels 1 and 100, both error responses and the exact fixed permit, over an anonymous request. |

### `rust/net/chat/src/grpc/payments.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_currency_conversions` | ported | `SignalGrpcServiceTests.CurrencyConversionsCatalog` checks the original timestamp and both currencies in order with both exact conversion pairs for each currency. |

### `rust/net/chat/src/grpc/profiles/profile_utils.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `allowed_size_slices_are_sorted` | covered | `SignalGrpcServiceTests.OriginalProfileSizeBuckets` checks the emitted legacy lengths at the ordered name and about bucket boundaries and the fixed emoji, sharing and payment lengths. The managed codec selects buckets directly. |
| `padding_roundtrip` | ported | `SignalGrpcServiceTests.OriginalProfilePaddingRoundTrip` checks three independently seeded inputs at every size from zero through three complete 255-byte blocks, including the mandatory extra padding byte or block. |
| `test_tuple_hash` | ported | `SignalGrpcServiceTests.OriginalProfileTupleHash` checks the original zero-, one- and two-element vectors, including their 80-bit output. |
| `etag_test_vectors` | ported | `SignalGrpcServiceTests.ProfileEtagMatchesServer` checks each original vector with both empty and populated input ETags. |
| `successful_roundtrip` | ported | `SignalGrpcServiceTests.OriginalProfileRoundTrip` checks both wire formats with the four original profile inputs, exact request lengths, expected version and data hash, and decoded account metadata. |
| `android_test_vector` | ported | `SignalGrpcServiceTests.OriginalAndroidProfileV1` decrypts all five original Android ciphertexts and checks the corresponding plaintext, account fields and absent V2 metadata. |
| `profile_v2_test_vector` | ported | `SignalGrpcServiceTests.GetProfileV2Vector` replays the original V2 profile and payment ciphertext with the original empty ETag and checks every profile and account field. It also checks a valid ETag and an invalid ETag. |
| `test_profile_decode_invalid_protobuf` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` authenticates and decrypts the original thirteen 0xff bytes and checks the protobuf-specific decode failure. |
| `test_profile_decode_empty_encrypted_profile` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` authenticates an empty encrypted payload and checks its missing-padding diagnostic. |
| `test_profile_decode_zero_padded` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` checks the original [1,2,3,0] payload fails specifically on zero padding. |
| `test_profile_decode_padding_too_big` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` checks the original four-byte payload claiming 255 padding bytes. |
| `test_profile_decode_invalid_padding_byte` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` checks [1,2,255,2] fails because its claimed padding contains a mismatched byte. |
| `test_profile_decode_too_small_for_tag` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` rejects the original three-byte frame before looking for its tag. |
| `test_profile_decode_too_small_for_nonce` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` adds a valid tag to the original two-byte frame and checks nonce length is the reason for rejection. |
| `test_profile_decode_failed_decryption` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` inverts every byte of the valid encrypted profile and checks authentication failure. |
| `test_profile_decode_aci_is_bound` | ported | `SignalGrpcServiceTests.OriginalV2ProfileErrors` substitutes the original 0xbd account bytes and checks the profile tag fails verification. |
| `test_profile_decode_v1_failed_decryption` | ported | `SignalGrpcServiceTests.OriginalV1ProfileFieldErrors` inverts the ciphertext for each of the five legacy fields independently and checks the named field authentication failure. |
| `test_profile_decode_v1_invalid_utf8` | ported | `SignalGrpcServiceTests.OriginalV1ProfileFieldErrors` authenticates the original 0xff input padded to each maximum legacy string bucket and checks the named UTF-8 failure. |
| `test_profile_decode_v1_invalid_boolean` | ported | `SignalGrpcServiceTests.OriginalLegacyBooleanAndLength` checks the original encrypted 0xff value fails the boolean validation. |
| `test_profile_decode_v1_field_too_short_for_length` | ported | `SignalGrpcServiceTests.OriginalLegacyBooleanAndLength` puts the original one-byte payment plaintext in both profile versions and checks its missing-length diagnosis. |
| `test_profile_decode_v1_field_too_short_for_claimed_length` | ported | `SignalGrpcServiceTests.OriginalLegacyBooleanAndLength` authenticates the original 4-byte length field claiming 1,024 missing bytes and checks both profile versions report it. |

### `rust/net/chat/src/grpc/profiles.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_capability` | ported | `SignalGrpcServiceTests.OriginalAnonymousProfileCapabilities` checks all seven original access-key, unrestricted and group token requests and capability outcomes. |
| `test_account_exists` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountExistence` checks both original IDs and each found and missing outcome over the anonymous route. |
| `test_account_exists_invalid` | ported | `SignalGrpcServiceTests.OriginalGrpcAccountExistence` checks the original ACI request and maps received gRPC status 4 to a timeout. |
| `test_get_profile_key_credential` | ported | `SignalGrpcServiceTests.OriginalGrpcProfileKeyCredential` checks all six original responses with the seeded request, exact credential, one-second misaligned expiry, deserialization failure and distinct access or profile errors. |
| `test_get_profile` | ported | `SignalGrpcServiceTests.OriginalGrpcProfileReads`, `SignalGrpcServiceTests.OriginalGrpcProfileConditional` check the four original v1 and v2 profiles, whole ciphertext fixture digests, mismatched and conditional ETags, nullable sharing, corrupt legacy MAC, CDN sanitization and not found. |
| `test_get_profile_unauth` | ported | `SignalGrpcServiceTests.OriginalGrpcProfileReads`, `SignalGrpcServiceTests.OriginalGrpcProfileConditional` and `SignalGrpcServiceTests.OriginalGrpcProfileAuthorization` repeat the complete read matrix anonymously and check both original authorization choices with accepted and rejected replies. |
| `test_set_profile` | ported | `SignalGrpcServiceTests.OriginalGrpcProfileWrites` and `SignalGrpcServiceTests.OriginalGrpcProfileWriteValidation` check both seeded concurrency modes on all four profiles, exact ciphertext digests, all four server rejections and the eight local validation errors before dispatch. |
| `test_extend_avatar_ttl` | ported | `SignalGrpcServiceTests.OriginalExtendAvatarTtl` checks the seeded original presentation and the found, not found and rejected outcomes. |
| `test_delete_avatar` | ported | `SignalGrpcServiceTests.OriginalDeleteAvatar` checks the exact presentation and original success and invalid-credential replies. |
| `test_get_avatar_upload_form` | ported | `SignalGrpcServiceTests.OriginalAvatarUploadForm` checks the exact presentation, length 1234, seven original S3 fields and invalid credentials. |
| `test_get_avatar_credential` | ported | `SignalGrpcServiceTests.OriginalAvatarCredential` uses the exact deterministic credential request, checks the complete serialized credential and verifies missing-key rejection. |
| `validate_avatar_cdn_url_validation_config` | ported | `SignalGrpcServiceTests.OriginalAvatarCdnConfiguration` checks the four original CDN configurations. |
| `validate_url` | ported | `SignalGrpcServiceTests.OriginalAvatarCdnUrls` checks all ten exact URL inputs, including path traversal, non-ASCII and a null character. |
| `test_sanitize_single_field_long` | ported | `SignalGrpcServiceTests.OriginalOverlongProfileField` checks each of six independently oversized fields and the exact diagnostic with original and allowed lengths. |
| `test_sanitize_all_fields_long` | ported | `SignalGrpcServiceTests.OriginalAllOverlongProfileFields` checks all six fields removed together and all six field-specific diagnostics. |
| `test_sanitize_avatar_url` | ported | `SignalGrpcServiceTests.OriginalInvalidProfileAvatarUrl` clears the original out-of-policy URL only and reports its validation error. |

### `rust/net/chat/src/grpc/provisioning.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_session_state` | ported | `SignalProvisioningSessionTests.OriginalProvisioningSequence` runs the address, duplicate address, envelope, duplicate envelope and stream closure sequences. |
| `test_session_close_error` | ported | `SignalProvisioningSessionTests.StreamClosureDetails` checks the transport status, malformed frame and timeout details. |
| `test_open_provisioning_session_disconnect` | ported | `SignalProvisioningSessionTests.OriginalProvisioningStreamDisconnect` checks the anonymous stream and captured disconnect status. |
| `test_provisioning_session` | ported | `SignalProvisioningSessionTests.OriginalProvisioningSession` verifies the original QR, sent key, complete decrypted payload and address and envelope permutations. |
| `test_session_qr_code_contents` | ported | `SignalProvisioningSessionTests.OriginalProvisioningQrCode` checks the fixed address, public key, link version and primary-device platform flag. |
| `test_session_closed_before_address` | ported | `SignalProvisioningSessionTests.OriginalProvisioningSession` checks stream closure before the address. |
| `test_session_provision_message_before_qr_code_contents` | ported | `SignalProvisioningSessionTests.OriginalProvisioningReceiveBeforeQr` verifies that the address and envelope can arrive before the QR URI is requested. |
| `test_session_errors` | ported | `SignalProvisioningSessionTests.OriginalProvisioningStreamFailures` checks unavailable and deadline status plus the malformed address and envelope ordering. |
| `test_get_provisioning_public_key` | ported | `SignalGrpcServiceTests.OriginalProvisioningPublicKey` verifies the original six request and response combinations. |
| `test_send_provisioning_message` | ported | `SignalGrpcServiceTests.OriginalSendProvisioningMessage` checks the four original envelopes and corresponding request and status. |
| `test_send_provisioning_message_too_large` | ported | `SignalGrpcServiceTests.OriginalSendProvisioningMessage` rejects the original 96 KiB plus one byte envelope before creating a request. |

### `rust/net/chat/src/grpc/remote_configuration.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_badges` | ported | `SignalGrpcServiceTests.BadgeCatalog` checks both the matching ETag request and the empty ETag request, with the original two complete badge protobufs and returned ETag. |

### `rust/net/chat/src/grpc/stickers.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_sticker_upload_forms` | ported | `SignalGrpcServiceTests.StickerUploadForms` checks the manifest, all fields on three ordered forms and both incorrect-count and absent-manifest errors. |

### `rust/net/chat/src/grpc/subscriptions.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_product_configuration` | ported | `SignalGrpcServiceTests.OriginalPurchaseProductConfiguration` checks the full original XTS and USD configuration, all levels and prices, both platform fields, unsigned IDs and SEPA limit. |
| `test_get_product_configuration_malformed_cases` | ported | `SignalGrpcServiceTests.OriginalPurchaseProductConfiguration` checks missing backup, missing Login, explicit zero badge duration and filtering both unrecognized payment methods. |
| `test_get_receipt_credential` | ported | `SignalGrpcServiceTests.OriginalSubscriptionReceipt` checks the five original expiration outcomes and exact serialized credentials. `OriginalPurchaseReceiptErrors` checks all six original service errors, preserved charge details and anonymous requests. |

### `rust/net/chat/src/grpc/usernames.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_hash_lookup` | ported | `SignalGrpcServiceTests.OriginalUsernameHashReplies` sends the original four-byte hash through the protobuf transport and applies the same response parser as chat. A second matrix exercises chat with a full hash and checks its short-input error. |
| `test_link_lookup` | ported | `SignalGrpcServiceTests.OriginalUsernameLinkReplies` uses the exact handle, entropy and recorded ciphertext and distinguishes successful decode, absent username, truncated data and missing response. |
| `test_reserve_username_hash` | ported | `SignalGrpcServiceTests.ReserveUsernameVariants` checks both original 32-byte candidates in order, the first candidate as the winner, and the unavailable response. |
| `expected_test_proof_matches_fixed_seed_rng` | ported | `SignalGrpcServiceTests.OriginalSeededUsernameProof` replays the recorded ChaCha20 random bytes for seed 0 and checks the exact upstream proof for moxie.01. |
| `test_confirm_username` | ported | `SignalGrpcServiceTests.ConfirmUsernameVariants` checks the exact username hash, ciphertext, returned link handle and both explicit failures. Each request's fresh proof is verified, and `OriginalSeededUsernameProof` independently checks the exact seeded fixture. |
| `test_confirm_username_invalid_responses` | ported | `SignalGrpcServiceTests.ConfirmUsernameVariants` checks the missing oneof, the original three-byte link handle, and gRPC status 13. |
| `test_set_username_link` | ported | `SignalGrpcServiceTests.OriginalUsernameSetLink` checks the original ciphertext, both retention flags, the exact returned handle and the absent-username error. |
| `test_delete_username_hash` | ported | `SignalGrpcServiceTests.OriginalUsernameDelete` checks the authenticated empty reservation delete request, exact gRPC method and successful response. |
| `test_delete_username_link` | ported | `SignalGrpcServiceTests.OriginalUsernameDelete` checks the authenticated empty username-link delete request, exact gRPC method and successful response. |

### `rust/net/chat/src/grpc.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_extract_server_side_error` | ported | `ChatFailureTests.ExtractSignalErrorDetail` selects the Signal domain amid unrelated `Any` entries and checks retained detail payloads. |
| `test_extract_server_side_error_without_details` | ported | `ChatFailureTests.MissingSignalErrorDetail` checks missing, empty and unrelated details with the same gRPC status. |
| `test_simple_error_conversion` | covered | `ChatFailureTests.SignalErrorDetails` checks every upstream reason and the corresponding managed failure kind. |
| `test_retry_later` | ported | `ChatFailureTests.FirstRetryDetail` checks both reasons, repeated detail ordering, rounding of 10 seconds and 2 nanoseconds to 11 seconds, and absent delays. `RetryDelayBounds` covers signed duration bounds. |
| `test_constraint_violated` | ported | `ChatFailureTests.ConstraintViolationFieldNames` checks the same two field names, excluded description, reason and localized text, and selection of the first decodable detail. |
| `test_transport_errors` | ported | `SignalGrpcTests.StreamHttpTransportFailure` asserts the .NET HTTP protocol failure reaches the streaming caller before any message. The Hyper associated-type assertion has no .NET equivalent. |
| `test_challenge_required` | ported | `ChatFailureTests.GrpcRateLimitChallenge` checks all six token, option and retry permutations. |
| `test_stream` | ported | `SignalGrpcTests.StreamResponsePermutations` yields all five ordered replies and then EOF. |
| `test_stream_with_invalid_request` | ported | `SignalGrpcTests.StreamInvalidRequest` rejects an invalid protobuf request type before invoking the transport. |
| `test_stream_with_failed_send` | ported | `SignalGrpcTests.StreamResponsePermutations` reports an initial permission error before yielding a frame and excludes the private gRPC message from the exception. |
| `test_stream_with_server_side_error_on_send` | ported | `SignalGrpcServiceTests.BackupDeleteStreamClosure` surfaces typed backup authentication failure before yielding a frame. |
| `test_stream_with_bad_item` | ported | `SignalGrpcTests.StreamResponsePermutations` yields the first three frames then reports the malformed protobuf. |
| `test_stream_with_grpc_error` | ported | `SignalGrpcTests.StreamResponsePermutations` yields all five frames before reporting the permission trailer without its private message. |
| `test_stream_with_server_side_error` | covered | `SignalGrpcServiceTests.BackupDeleteStreamClosure` yields the completed deletion before reporting the typed `STREAM_CLOSED` error. |
| `test_chunking` | ported | `SignalGrpcServiceTests.DeleteBackupMediaChunking` checks the exact request and reverse-per-chunk reply order over five chunks with a short final batch. |
| `test_single_chunk` | ported | `SignalGrpcServiceTests.DeleteBackupMediaChunking` checks a single 24-item request and all 24 replies in service order. |
| `test_chunking_early_exit` | ported | `SignalGrpcServiceTests.DeleteBackupMediaChunking` reports a malformed item in the third chunk after preceding successes and sends no further requests. |

### `rust/net/chat/src/logging.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `redact_uuid` | ported | `ChatDiagnosticsReferenceTests.OriginalRedactedUuid` checks the exact masked UUID and both typed ID forms. |
| `redact_e164` | ported | `ChatDiagnosticsReferenceTests.OriginalRedactedPhone` checks all three original numbers around the length cutoff. |
| `redact_hex` | ported | `ChatDiagnosticsReferenceTests.OriginalRedactedHex` checks all four original hexadecimal inputs and skipped-character counts. |
| `redact_base64` | ported | `ChatDiagnosticsReferenceTests.OriginalRedactedBase64` checks all eleven original padding and length permutations. |
| `debug_as_str_of_bytes` | ported | `ChatDiagnosticsReferenceTests.OriginalPublicBytes` checks the empty, UTF-8 and two fallback hexadecimal values through the explicitly public-data formatter. |
| `redact_bytes_as_hex` | ported | `ChatDiagnosticsReferenceTests.OriginalRedactedBytes` checks all three original byte fixtures and masked suffixes. |

### `rust/net/chat/src/registration/service.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `spawned_task_exits_after_inactivity` | ported | `RegistrationServiceTests.OriginalRegistrationInactivity` establishes a connection without any request bytes and sees a close at exactly 90 virtual seconds. |
| `spawned_chat_disconnect_results_in_failed_request` | ported | `RegistrationServiceTests.OriginalRegistrationDisconnect` checks resubmission after a close frame. `RegistrationServiceTests.RegistrationRetriesAbruptDisconnect` verifies resubmission after TCP reset and EOF on a real WebSocket. |
| `send_request_retries_connect_on_transient_failure` | ported | `RegistrationServiceTests.OriginalRegistrationConnectRetry` injects the original two connect timeouts and checks the third attempt and its successful reply. |
| `send_request_fails_on_timeout` | ported | `RegistrationServiceTests.OriginalRegistrationResponseTimeout` checks a request times out at 30 virtual seconds once sent and that connection establishment has a separate lifetime. |
| `request_sent_to_task_cancelled_before_send` | ported | `RegistrationServiceTests.OriginalRegistrationCancelBeforeSend` queues a second request behind the first, cancels it, finishes the first and sees only the idle close. |

### `rust/net/chat/src/registration.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `fake_pni_keys_should_be_verifiable_by_server` | ported | `RegistrationServiceTests.OriginalTemporaryPniSignatures` reads both generated public keys from the actual recovery request, verifies their signatures and checks the original registration and prekey ID limits. |
| `fake_pni_keys_do_not_reuse_ids` | ported | `RegistrationServiceTests.OriginalTemporaryPniIdReuse` checks the three original ID comparisons across successive generations with seeded randomness. |
| `register_account_without_number_rejects_empty_recovery_password` | ported | `RegistrationServiceTests.OriginalNumberlessRecoveryPassword` rejects the original empty password and valid receipt before connecting, and checks the same precondition for recovery by ACI. |
| `create_session` | ported | `RegistrationServiceTests.OriginalRegistrationWorkflow` sends the exact minimal create frame for +18005550101 and checks ID, request permission and all other initial fields. |
| `resume_session` | ported | `RegistrationServiceTests.OriginalRegistrationWorkflow` resumes abcabc with the exact bodyless GET and checks that the original state is cached. |
| `resume_session_and_make_requests` | ported | `RegistrationServiceTests.OriginalRegistrationWorkflow` uses the same connection for the exact resume GET and captcha PATCH with request IDs 0 and 1 and checks that verification becomes true. |
| `session_state_is_cached_from_error_responses` | ported | `RegistrationServiceTests.OriginalRegistrationErrorState` checks the original 418, 409 and two 429 replies, the 60-second retry header and all four replacement cache states. |

### `rust/net/chat/src/stream_util.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `finite_streams_finish_immediately` | ported | `SignalGrpcTests.FiniteReplyLengths` drains streams of lengths 0 through 9 in order and verifies stable completion. Managed enumeration yields one item per move without the native bridge's five-item return boundary. |
| `reading_in_chunks_eventually_gets_everything` | ported | `SignalGrpcTests.FiniteReplyLengths` reads all ten replies exactly once in order and verifies stable completion. Managed enumeration has no native chunk size setting. |
| `poll_pending_does_not_finish_early` | ported | `SignalGrpcTests.PendingReplyStreamDoesNotFinishEarly` leaves an empty HTTP/2 reply stream pending for ten virtual seconds and checks completion after the service closes the stream. |
| `partially_pending_streams_wait_for_debounce` | not applicable | Compares partial-batch release at a one-second timer against immediate release of five items in the native-to-Java and Swift bridge. Managed gRPC yields each available reply without bridge batching. |
| `slow_streams_wait_for_debounce` | not applicable | Checks the native bridge coalesces four replies spaced 300 ms apart into a single timed return. Managed iteration exposes the replies individually. |
| `debounce_timer_starts_immediately_if_there_are_pending_elements` | not applicable | Drops a partially polled Rust bridge future at 650 ms and verifies the restarted native batch contains the buffered items. Managed gRPC has no timed output batches or poll-and-drop API. |
| `fast_streams_stop_at_chunk_size` | not applicable | Checks the native bridge returns at the fifth item before its debounce timer. Managed streaming reads one reply at a time without the native chunk boundary. |
| `stream_starting_with_error_returns_error` | ported | `SignalGrpcTests.StopsAtFirstInvalidFrame` checks a malformed first frame fails before yielding a reply and that subsequent enumeration ends without an extra read. |
| `stream_with_error_after_elements` | ported | `SignalGrpcTests.StopsAtFirstInvalidFrame` preserves each valid prefix of one, two or three replies and stops at the malformed frame with no further reads. |
| `absurdly_large_limits` | not applicable | Uses usize::MAX and Duration::MAX to test overflow in native bridge batch limits. Managed enumerators have no configurable batching limit or debounce timer. |
| `duration_of_zero` | not applicable | Checks a zero-duration native bridge debounce still drains all ready replies into one chunk. Managed gRPC returns each ready reply by demand. |
| `reading_in_chunks_eventually_gets_everything_even_with_cancellation` | not applicable | Drops Rust poll futures repeatedly while retaining buffered replies in the bridge batcher. Managed gRPC cancellation ends the call and has no separate batch future to abandon and resume. |
| `test_take_until_first_error` | ported | `SignalGrpcTests.FiniteReplyLengths` checks empty and three-item successful streams. `StopsAtFirstInvalidFrame` checks the same three-item prefix followed by an error while later frames are still available. |
| `test_take_until_first_error_does_not_keep_polling` | ported | `SignalGrpcTests.StopsAtFirstInvalidFrame` checks that the byte count stops at the invalid frame and a subsequent move performs no read. |

### `rust/net/chat/src/ws/backups.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_get_upload_form` | ported | `LiveSignalTests.LegacyBackupUploadForm` checks the exact anonymous message-backup GET path, original signed request headers, absent body, original HTTP form and all four error statuses. |
| `test_get_media_upload_form` | ported | `LiveSignalTests.LegacyBackupUploadForm` checks the exact anonymous media-backup GET path, original signed request headers, absent body, original HTTP form and all four error statuses. |

### `rust/net/chat/src/ws/keytrans.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `distinguished_dispatches_to_ws` | ported | `SignalGrpcServiceTests.OriginalWsTransparencyDistinguished` selects WebSocket via the shared override, checks the exact GET and decodes the original empty protobuf from JSON without gRPC traffic. |

### `rust/net/chat/src/ws/messages.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_sealed_send` | ported | `LiveSignalTests.OriginalSingleMessageReplies` verifies the authenticated delivery key, ciphertext data, destination, status, mismatch, retry and challenge cases. |
| `test_sealed_send_using_group_token` | ported | `LiveSignalTests.OriginalSingleMessageReplies` checks the exact group-send token and anonymous single-recipient success and error replies. |
| `test_sealed_send_unrestricted_access` | ported | `LiveSignalTests.OriginalSingleMessageReplies` checks the unrestricted delivery header and original anonymous recipient reply cases. |
| `test_individual_story_send` | ported | `LiveSignalTests.OriginalSingleMessageReplies` checks the story query, sealed payload and original individual reply matrix. |
| `test_unsealed_send` | ported | `LiveSignalTests.OriginalSingleMessageReplies` checks authenticated encrypted delivery, its exact body and original status, mismatch, retry and challenge variants. |
| `test_sync_send` | ported | `LiveSignalTests.OriginalSingleMessageReplies` routes to the linked sender identity with the original payload and response variants. |
| `test_story` | ported | `LiveSignalTests.OriginalMultiRecipientReplies` checks the multi-recipient story query, content type, binary body, and status and recipient mismatches. |
| `test_group_send` | ported | `LiveSignalTests.OriginalMultiRecipientReplies` checks the exact group token, request path, binary body and empty success response. |
| `test_get_upload_form` | ported | `LiveSignalTests.OriginalAttachmentUploadReplies` checks the original authenticated GET, exact HTTP location, CDN, key, headers and 413 and 500 responses. `CdnEndpointTests.Endpoint` checks that HTTP locations still use the configured HTTPS CDN. |

### `rust/net/chat/src/ws/profiles.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_it` | covered | `LiveSignalTests.LegacyAccountExistence` checks anonymous HEAD requests and all four ACI and PNI found and missing combinations. |

### `rust/net/chat/src/ws/registration/error.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `error_type_status_mapping` | ported | `RegistrationServiceTests.OriginalRegistrationStatusMappings` checks the original operation-specific, generic and retry classifications. |
| `error_type_from_status` | ported | `RegistrationServiceTests.OriginalRegistrationStatusMappings` checks the original error matrix for all six operations including the 30-second retry and structured provider rejection. |
| `register_account_423_without_svr2_credentials_is_registration_lock` | ported | `RegistrationServiceTests.OriginalRegistrationLockWithoutCredentials` preserves 423 as registration lock when the reply omits optional SVR2 credentials. |
| `register_account_error_from_status_per_method` | ported | `RegistrationServiceTests.OriginalAccountStatusMappings` checks four registration methods through the original status matrix, including method-specific 401s and lock details. |

### `rust/net/chat/src/ws/registration/request.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `registration_create_session_request_as_chat_request` | ported | `RegistrationServiceTests.OriginalRegistrationSessionRequests` checks the exact create-session JSON, APN credentials and mobile network fields. |
| `registration_get_session_request_as_chat_request` | ported | `RegistrationServiceTests.OriginalRegistrationSessionRequests` checks the exact GET request, path, empty headers and absent body. |
| `registration_update_session_request_as_chat_request` | ported | `RegistrationServiceTests.OriginalRegistrationSessionRequests` checks the three exact PATCH bodies for captcha, push token and push challenge. |
| `registration_request_verification_as_chat_request` | ported | `RegistrationServiceTests.OriginalRegistrationSessionRequests` checks the original SMS request and Accept-Language plus the submitted code. |
| `registration_response_deserialize` | ported | `RegistrationServiceTests.OriginalRegistrationSessionRequests` checks all original session-state booleans, timers and requested information. |
| `check_svr2_credentials_request` | ported | `RegistrationServiceTests.OriginalRegistrationSvr2Credentials` checks the exact POST path and JSON for the original token candidates. |
| `check_svr2_credentials_response_parse` | ported | `RegistrationServiceTests.OriginalRegistrationSvr2Credentials` checks both original token keys and their exact match statuses. |
| `register_account_request` | ported | `RegistrationServiceTests.OriginalAccountRegistration` compares the complete original request fixture, including the signed EC and KEM material and numeric unidentified access key bytes. |
| `register_account_request_fetches_messages_no_push_tokens` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks fetchesMessages true and omission of the notification field in the original polling case. |
| `register_account_request_without_pni` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks the original omitted identity, registration ID and signed prekeys. |
| `register_account_request_with_recovery_password` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks the original recovery password encoding and authorization. |
| `register_account_request_with_one_time_password` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks the original ACI authorization and exact one-time password. |
| `register_account_request_without_number` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks the receipt presentation, numberless authorization and omitted PNI data. |
| `reregister_account_without_number_request` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks original ACI recovery authorization, recovery password body and PNI fields. |
| `register_account_response_parse` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks the original account ID, PNI, number, username, storage and entitlement reply data. |
| `register_account_response_parse_without_phone_number` | ported | `RegistrationServiceTests.OriginalAccountRegistration` checks both original numberless replies with absent or null optionals. |

### `rust/net/chat/src/ws/usernames.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_hash_lookup` | covered | `LiveSignalTests.LegacyUsernameHash` checks success, malformed ACI, missing and server error replies and URL-safe encoding. The managed entry point requires a 32-byte hash. |
| `test_link_lookup` | covered | `LiveSignalTests.LegacyUsernameLink` checks success from the upstream encrypted fixture, malformed base64, missing and server error replies. |
| `test_link_lookup_with_bad_entropy` | covered | `LiveSignalTests.LegacyUsernameLink` checks the synthetic bad entropy fixture and its HMAC error. |
| `test_link_lookup_with_bad_username` | covered | `LiveSignalTests.LegacyUsernameLink` checks the authenticated invalid username fixture and its validation reason. |
| `test_grpc_override` | covered | `SignalGrpcServiceTests.UsernameHashTransportSelection` checks the HTTP/2 upgrade, anonymous gRPC not-found reply, and configuration selection of the legacy frame. |

### `rust/net/chat/src/ws.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `try_parse_empty` | ported | `ChatResponseReferenceTests.OriginalEmptyResponse` checks the original codes, missing body and headers, presence of empty bytes, malformed content type and optional proof challenge. |
| `try_parse_empty_without_rate_limit_challenges` | ported | `ChatResponseReferenceTests.OriginalEmptyResponse` checks the original no-challenge cases and returns 428 as an ordinary error with its body preserved. |
| `try_parse_json` | ported | `ChatResponseReferenceTests.OriginalJsonResponse` checks the original content type, absent and malformed bodies, typed JSON values and failing statuses. |

### `rust/net/infra/src/certs.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `distrusted_emudhra_spkis_match_hashes` | ported | `ServiceTrustTests.DistrustedKeysMatchHashes` checks the length and positional SHA-256 digest of every blocked SPKI. |
| `recognizes_certificate_signed_by_distrusted_emudhra_key` | ported | `ServiceTrustTests.DistrustedSubjectAndSigner` exercises the shared subject and signer checks with disposable local keys, including a clean certificate using the same issuer name and an unrelated signing key. |
| `x509_verify_mismatch_leaves_errors_in_boringssl_error_queue` | not applicable | Checks that Rust drains BoringSSL's thread-local verification error queue after a mismatch. The managed certificate predicate uses Bouncy Castle and the TLS layer uses SslStream, with no BoringSSL error stack. |
| `rejects_certificate_signed_by_omitted_distrusted_intermediate` | ported | `ServiceTrustTests.TlsRejectsLeafWithOmittedBlockedIssuer` sends a locally generated leaf without its blocked issuer in a real IPv6 loopback TLS handshake. It supplies a permissive platform result and checks authentication still fails. SslStream supplies platform validation before invoking its callback, so the BoringSSL assertion about callback order is specific to the native verifier. |
| `verify_certificate_via_rustls` | ported | `ServiceTrustTests.TlsRootVerification` sends an HTTP request over real loopback TLS and checks the response under the matching local trust root. The Rust synchronous and Tokio blocking verifier adapters both correspond to SslStream's certificate callback. |
| `verify_certificate_failure_via_rustls` | ported | `ServiceTrustTests.TlsRootVerification` uses an unrelated local trust root, checks the secure-connection failure and absence of an HTTP request. The managed exception reports AuthenticationException instead of OpenSSL's verify result. |

### `rust/net/infra/src/dns/custom_resolver.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `works_correctly_when_both_results_are_within_resolution_delay` | ported | `SignalDnsTests.DohResponsesWithinGrace` tests both arrival orders, retaining both families within 50 ms and serving the second lookup from cache. |
| `works_correctly_when_second_response_is_after_resolution_delay` | ported | `SignalDnsTests.DohCachesLateReply` checks each family can appear alone when it wins and the other arrives after the grace period. |
| `works_correctly_if_transport_only_returns_one_response` | ported | `SignalDnsTests.DohMissingFamily` accepts the IPv4 result when the other family reports no data. |
| `works_correctly_if_transport_returns_third_response` | not applicable | The Rust transport test passes a stream that can yield more than one result for the same DNS query. The managed HTTP transport completes one task per family and has no third response callback. |
| `returns_second_result_if_first_result_fails` | ported | `SignalDnsTests.DohMissingFamily` succeeds with IPv6 after a failed IPv4 result and a delay beyond the grace period. |
| `returns_error_if_both_results_fail` | ported | `SignalDnsTests.DohMissingFamily` returns no addresses when both family requests fail. |
| `cache_results_returned_if_not_expired` | covered | `SignalDnsTests.CachedResultExpires` checks two-family cache reuse and expiry. `SignalDnsTests.DohRequeriesAfterSingleFamilyAnswer` checks that IPv4-only and partial replies trigger a fresh query. |
| `cache_ttl_limited` | covered | `SignalDnsTests.CachedResultExpires` checks a 3,000-second answer is cached only through the 300-second limit. |
| `results_cached_even_if_received_late` | ported | `SignalDnsTests.DohCachesLateReply` waits beyond the grace period, then checks the next call returns both addresses from the original two family queries. |
| `returns_error_if_failed_to_connect_to_transport` | ported | `SignalDnsTests.DohServerAddressPolicy` checks the original connection error reaches the transport caller when all permitted routes fail. |
| `returns_error_if_transport_never_sends_results` | ported | `SignalDnsTests.ResolverSequence` checks the caller deadline returns no addresses when the HTTPS DNS transport does not reply in time. |
| `respects_ipv6_filter_for_dns_server_itself` | ported | `SignalDnsTests.DohServerAddressPolicy` checks both flag values and the exact set of Cloudflare endpoints attempted. |
| `outcomes_recorded` | ported | `SignalDnsTests.DohServerOutcomesAffectNextLookup` fails IPv6, succeeds over IPv4 and checks the next connection starts only the successful IPv4 route. |
| `cache_cleared_on_network_event` | covered | `SignalDnsTests.CachedResultExpires` invalidates the cache with `OnNetworkChanged` and confirms the next lookup queries transport. `SignalDnsTests.NetworkChangeDebouncesRouteResets` checks the one-second window on the public network manager. |
| `outstanding_lookups_before_network_event_do_not_end_up_in_cache` | ported | `SignalDnsTests.DohDoesNotCachePreChangeReply` changes networks with a pending query and checks its response is returned without filling the cache. |

### `rust/net/infra/src/dns/dns_message.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_requests_identical` | covered | `SignalDnsTests.QueryNameEncoding` matches the entire reference A query. |
| `request_allows_dot_at_the_end` | covered | `SignalDnsTests.QueryNameEncoding` checks the trailing root label produces the same bytes. |
| `invalid_name_too_long` | covered | `SignalDnsTests.QueryNameLengthLimits` accepts the 127-label name and rejects one additional byte. |
| `invalid_name_empty_label` | covered | `SignalDnsTests.EmptyQueryLabel` checks the four upstream invalid names and consecutive root labels. |
| `invalid_name_label_too_long` | covered | `SignalDnsTests.QueryNameLengthLimits` accepts 63 bytes in a label and rejects 64. |
| `valid_response_parsed_correctly` | ported | `SignalDnsTests.ReadsMinimumAddressTtl` checks the matching transaction, both original addresses and one-second common TTL. `CachedResultExpires` checks the one-second cache boundary. |
| `invalid_message_error_parsing_data` | covered | `SignalDnsTests.ReadsOnlyMatchingAddressRecords` checks an empty malformed reply yields no addresses. |
| `compressed_name_format_handled_correctly` | ported | `SignalDnsTests.CompressedDnsOwnerName` accepts both literal and compressed forms of the same owner name and consumes the correct number of bytes before each address. |
| `compressed_name_format_handles_errors` | ported | `SignalDnsTests.InvalidCompressedDnsOwnerName` rejects a backward pointer to a malformed name and a target beyond the packet. |
| `error_response_code_handled_correctly` | covered | `SignalDnsTests.ReadsOnlyMatchingAddressRecords` checks response code 2 yields no addresses for fallback. |
| `response_with_no_answers_handled_correctly` | covered | `SignalDnsTests.ReadsOnlyMatchingAddressRecords` checks an otherwise valid reply with no answers yields an empty result. |
| `unexpected_resource_record_is_skipped` | covered | `SignalDnsTests.ReadsOnlyMatchingAddressRecords` skips a CNAME and returns the later A record. |
| `record_with_invalid_data_is_skipped` | covered | `SignalDnsTests.ReadsOnlyMatchingAddressRecords` skips an A record with three bytes of data, then returns the valid A record. The managed resolver has a fixed address decoder. |
| `compressed_name_pointer_depth_limit` | ported | `SignalDnsTests.DnsCompressionDepth` accepts 127 pointer follows and rejects 128 in a full DNS packet. |

### `rust/net/infra/src/dns/lookup_result.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `lookup_result_iterates_in_the_right_order` | ported | `SignalDnsTests.InterleaveAddressFamilies` checks the four original lists and the exact IPv6-first ordering. |

### `rust/net/infra/src/dns.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_dns_lookup_without_fallback` | ported | `SignalDnsTests.ResolveAddressFamilies` tests IPv4, IPv6, dual-stack, missing and timed-out answers with fallback disabled. |
| `test_dns_lookup_fallback` | ported | `SignalDnsTests.ResolveAddressFamilies` checks missing and timed-out primary responses return the configured static addresses. |
| `test_fallback_timing` | ported | `SignalDnsTests.ResolveAddressFamilies` holds the system response past its five-second deadline and verifies fallback becomes available at the deadline. |
| `test_dns_lookup_ipv6_disabled` | ported | `SignalDnsTests.ResolveAddressFamilies` verifies IPv4 only, IPv6 only, dual and fallback outcomes with IPv6 disabled. |
| `test_ipv6_enabled_flag_is_passed_with_request` | ported | `SignalDnsTests.DnsIpv6FlagSelectsQueryFamilies` verifies the A and AAAA request sequence across true, false and true settings. |
| `test_flag_value_used_from_the_time_of_request` | ported | `SignalDnsTests.DnsIpv6FlagSeparatesPendingLookups` changes policy while the first lookup is pending and confirms its original dual-stack result. |
| `test_in_flight_requests_respect_ipv6_flag_value` | ported | `SignalDnsTests.DnsIpv6FlagSeparatesPendingLookups` proves that requests under different IPv6 policies do not share an in-flight lookup. |
| `test_lookup_sequence` | ported | `SignalDnsTests.ResolverSequence` checks all seven combinations of answer, timeout and missing result for system, HTTPS and static DNS. |
| `test_request_joins_in_flight_request` | ported | `SignalDnsTests.DnsSharesPendingLookupOnly` starts three callers before the answer and verifies one transport call and three equal responses. |
| `test_starting_new_lookup_if_previous_done` | ported | `SignalDnsTests.DnsSharesPendingLookupOnly` checks the next system lookup after completion starts a new request. |

### `rust/net/infra/src/errors.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `consistent_cert_hashes` | ported | `ServiceTrustTests.OriginalConsistentCertificateHashes` rejects two real TLS handshakes and checks the same ordered SHA-256 fingerprints of their DER certificates. |

### `rust/net/infra/src/http_client.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `http_client_e2e_test` | ported | `SignalHttpTests.Http2RequestPath` sends the empty POST over pinned HTTP/2 with both prefixes and a distinct authority, then checks the response status, header and body. |
| `pending_requests_cancelled_on_explicit_disconnect` | ported | `SignalHttpTests.CancelPendingHttp2Requests` runs ready and pending streams together and verifies explicit cancellation reaches the caller and the server. |
| `http_client_invalid_hostname` | ported | `SignalHttpTests.InvalidHttpAuthority` checks the same invalid authority reports a request error and the service receives no request. |
| `test_default_header_merging` | ported | `SignalHttpTests.DefaultHeaderMerging` verifies all three original header sets, including repeated values and per-request precedence, over HTTP/2. |

### `rust/net/infra/src/lib.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `connection_info_description` | ported | `SignalRouteProviderReferenceTests.OriginalConnectionInfoDescription` checks the original IPv4 and IPv6, direct and proxy, and resolver provenance strings. |

### `rust/net/infra/src/route/connect/interface_monitor.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `network_change_timeout` | covered | `SignalRouteTests.InterfaceChangeAbortsConnection` checks the same timeout outcome for detected source-address changes with and without a network event. |
| `connection_can_still_finish_normally` | covered | `SignalRouteTests.InterfaceMonitorPreservesCompletedResult` checks the twelve combinations of event, success or failure, and completion time, including the original error instance. |

### `rust/net/infra/src/route/connect/logging.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_fast_connection` | ported | `SignalRouteProviderReferenceTests.OriginalConnectionLoggingThreshold` completes a connection at 50 ms and confirms no warning before the original 100 ms threshold. |
| `test_slow_connection` | ported | `SignalRouteProviderReferenceTests.OriginalConnectionLoggingThreshold` observes the warning at 100 ms and the unchanged connection result at 150 ms. |

### `rust/net/infra/src/route/connect/preconnect.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `passthrough` | ported | `TlsPreconnectTests.ForwardWhenCacheEmpty` checks that a successful socket and a failing exception pass through unchanged and counts both calls. |
| `successes_are_used_unless_timed_out` | covered | `TlsPreconnectTests.ReusesOnlyOneUnexpiredConnection` checks an immediate hit, single-use ownership, expiration at 1.5 seconds and two fresh connections. |
| `respects_should_field` | ported | `TlsPreconnectTests.DispositionDependsOnConnectionOutcome` bypasses a matching saved route, then confirms reuse without another connector call. |
| `connect_without_wrapper_ignores_saved` | covered | `TlsPreconnectTests.DispositionDependsOnConnectionOutcome` checks the managed bypass flag, which provides the behavior of Rust's unwrapped route. |
| `only_one_success_is_saved` | ported | `TlsPreconnectTests.DispositionDependsOnConnectionOutcome` saves route 1 then 2 and confirms requesting route 1 calls the connector once. |
| `success_clears_saved_connection` | ported | `TlsPreconnectTests.DispositionDependsOnConnectionOutcome` connects to route 2, then requires a fresh route 1 connection and checks both calls. |
| `failure_preserves_saved_connection` | ported | `TlsPreconnectTests.DispositionDependsOnConnectionOutcome` verifies a failing route -2 leaves the saved route 1 socket available and confirms only one connector call. |

### `rust/net/infra/src/route/connect/static_tcp_timeout.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_success_returns_immediately` | ported | `RouteConnectorDeadlineTests.TcpSuccessReturnsImmediately` completes a 100 ms connection before the five-second deadline and checks elapsed fake time. |
| `test_failure_returns_immediately` | ported | `RouteConnectorDeadlineTests.TcpFailureReturnsImmediately` preserves the socket failure and verifies no elapsed fake time. |
| `test_timeout_returns_tcp_connection_failed` | ported | `RouteConnectorDeadlineTests.TcpDeadlineExpires` uses the real connection deadline helper to abort a 10-second TCP attempt after five seconds with a TCP timeout. |

### `rust/net/infra/src/route/connect/variable_timeout.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_success` | ported | `RouteConnectorDeadlineTests.TlsDeadlineUsesTransportDuration` completes a 500 ms TLS attempt over a 300 ms transport with the deadline set to 1,500 ms. |
| `test_min_timeout_failure` | ported | `RouteConnectorDeadlineTests.TlsDeadlineUsesTransportDuration` times out a 1,001 ms TLS attempt at the 1,000 ms minimum when the transport took 1 ms. |
| `test_variable_timeout_failure` | ported | `RouteConnectorDeadlineTests.TlsDeadlineUsesTransportDuration` times out a 1,600 ms TLS attempt at 1,500 ms after a 300 ms transport. |

### `rust/net/infra/src/route/http.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `http_provider_route_order` | ported | `SignalRouteProviderReferenceTests.OriginalHttpProviderOrder` compares ordered direct and named front routes, endpoints, authorities and ALPN. |

### `rust/net/infra/src/route/proxy.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `proxy_from_parts_signal_tls` | ported | `SignalProxyConfigurationTests.SignalTlsRoutes` checks the seven original domain, IPv4 and IPv6 configurations, default or explicit port and system proxy trust. |
| `proxy_from_parts_signal_tcp` | ported | `SignalProxyConfigurationTests.SignalTcpRoutes` checks both original development TCP selections, with default 80 or explicit 8080, and requires the development flag. |
| `proxy_from_parts_signal_http` | ported | `SignalProxyConfigurationTests.HttpRoutes` checks original HTTP and HTTPS scheme selection, ports, credentials, domain and IP hosts and proxy-side target resolution. |
| `proxy_from_parts_signal_socks4` | ported | `SignalProxyConfigurationTests.Socks4Routes` checks all eight original route settings and the correct local or remote target DNS flag. |
| `proxy_from_parts_signal_socks5` | ported | `SignalProxyConfigurationTests.Socks5Routes` checks all nine aliases, host, port and credential combinations and the SOCKS5h DNS flag. |
| `proxy_from_parts_invalid` | ported | `SignalProxyConfigurationTests.InvalidProxyParts` checks all five original failures and their separate managed diagnostics. |

### `rust/net/infra/src/route/resolve.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `returns_error_on_resolution_failure` | ported | `SignalRouteTests.RouteFailsWhenNameHasNoAddresses` checks the pending lookup for hostname, signals no DNS records and asserts the managed HTTP race reports no route. |
| `runs_resolutions_in_parallel` | ported | `SignalRouteTests.ResolvesLocalSocksRoute` requires both original route lookups to start before either completes and tries both reply orders. Managed route providers resolve at most the proxy and the service, while the Rust generic provider fixture accepts an arbitrary three-host vector. |
| `resolve_hostnames_in_real_route` | ported | `SignalRouteTests.ResolvesLocalSocksRoute` checks the original six address pairs in order and verifies each race key has the expected host, port, proxy scheme and target address. |

### `rust/net/infra/src/route/schedule.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `single_resolved_route_e2e` | ported | `SignalRouteTests.ScheduleResolvedRouteGroups` starts a single group's IPv6 address immediately and its IPv4 address after 300 ms. |
| `multiple_resolved_routes_e2e` | ported | `SignalRouteTests.ScheduleResolvedRouteGroups` starts each first address immediately and each second address on the next wave. |
| `connection_outcome_delay_bounds` | ported | `SignalRouteTests.CooldownDelayBounds` checks zero at expiry, seeded ages under the cap, and saturation at five consecutive failures for each managed age cutoff. |
| `connection_outcomes_delays_failing_route` | covered | `SignalRouteTests.CooldownRemembersAndClearsOutcomes` compares each of the five consecutive failure delays with the managed service backoff parameters. `CooldownDelayBounds` also checks the sixth failure remains saturated. |
| `connection_outcomes_reset_by_cutoff` | ported | `SignalRouteTests.CooldownResetCutoff` records three failures, retains the newest through an earlier cutoff and clears the penalty at the current cutoff. |
| `connection_outcomes_delays_decrease_over_time` | ported | `SignalRouteTests.CooldownDecayAndPromotion` checks strictly decreasing delays at five ages and zero at expiry. |
| `connection_outcomes_delays_distinguish_short_and_long_term` | ported | `SignalRouteTests.CooldownDecayAndPromotion` verifies short-term expiry at five minutes and a remaining long-term delay. |
| `connection_outcomes_prefers_long_term` | ported | `SignalRouteTests.CooldownDecayAndPromotion` compares each delay for short-then-long and long-then-short failure sequences. |
| `connection_outcomes_resets_after_sleep` | ported | `SignalRouteTests.CooldownExpiresAcrossSystemSleep` moves wall time independently of monotonic time and verifies the halfway and expiration outcomes. |
| `min_kvq_stream_debounce` | ported | `SignalRouteTests.RepeatedOutOfOrderResolution` checks the ten groups in the upstream arrival order. It verifies immediate in-order results, preserving an in-progress deadline after a timed-out observation, restarting a deadline after the next in-order group, sorted late completions and final termination. |
| `schedule_waits_for_first` | ported | `SignalRouteTests.ScheduleWaitsForResolvedInput` verifies the pending race completes only after the first resolved group arrives. |
| `schedule_respects_order_of_routes_in_groups` | ported | `SignalRouteTests.ScheduleResolvedRouteGroups` checks the three-group order of the immediate and delayed address waves. |

### `rust/net/infra/src/route.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `websocket_routes` | ported | `SignalRouteProviderReferenceTests.OriginalWebSocketRoutes` checks the three original endpoint, SNI, HTTP authority, TLS policy, path and ALPN configurations, and connects to the direct route locally using three separate names. |
| `tls_proxy_route` | covered | `SignalRouteProviderReferenceTests.OriginalProxyRouteOrder` checks the independent outer TLS proxy settings and target route. `SignalInfrastructureTests.ProxiedChat` checks transparent TLS on both legs with separate trust and a working inner WebSocket. |
| `socks_proxy_route` | covered | `SignalRouteProviderReferenceTests.OriginalProxyRouteOrder` checks the original remote-DNS SOCKS5 route before its direct fallback, target and proxy ports and separate TLS name. `SignalInfrastructureTests.ProxiedChat` checks real SOCKS5h negotiation and target TLS. |
| `direct_then_proxy_preserves_global_ordering` | ported | `SignalRouteProviderReferenceTests.OriginalProxyRouteOrder` checks the original two direct destinations before either proxied route, the target ports and SNI names, and the shared outer TLS proxy resolution. |
| `reflector_proxy_expands_in_provider_order` | ported | `SignalRouteProviderReferenceTests.OriginalReflectorProviderOrder` checks all 15 named combined fronts in order, endpoints, authorities, ALPN and the exact User-Agent and target authority headers. `SignalRouteTests.ReflectorTunnel` verifies those headers on the outer WebSocket. |
| `connection_proxy_on_top_of_websocket_route_is_provider` | not applicable | Checks a nested Rust RouteProvider generic satisfies a compile-time trait bound and never establishes a connection. Managed route providers use concrete route records and delegates. |
| `connect_slows_down_after_starting_a_connection` | covered | `SignalRouteTests.ConnectionStartsStaggerWithPendingCount` verifies only the first attempt starts immediately, the second is still pending at 499 ms and begins at 500 ms, and the third gets a longer delay. |
| `connect_takes_first_successful` | ported | `SignalRouteRaceTests.OriginalFirstSuccessfulRoute` tries the original IPv6 sequence, returns route E and retains the four preceding failures while canceling an unfinished route without penalizing it. |
| `connect_interleaves_resolved_routes` | ported | `SignalRouteRaceTests.OriginalResolvedRouteInterleave` checks the exact six-candidate IPv6 connection order across the original 3, 2 and 1 address groups. |
| `connect_succeeds_if_some_routes_hang_indefinitely` | ported | `SignalRouteRaceTests.OriginalRoutesCanRemainPending` allows A and B to wait indefinitely for fixture responses while C succeeds and verifies both losing waits cancel. |
| `start_connections_sooner_if_previous_ones_finish` | ported | `SignalRouteRaceTests.OriginalStaggerAdaptsToCompletion` starts B at 500 ms, fails A at 750 ms and starts C exactly at 1,000 ms. |
| `fallback_error_chosen_if_no_successes` | ported | `SignalRouteRaceTests.OriginalFallbackAfterAllFailures` completes all six later-route failures before A, retains all seven penalties and returns A's failure. |
| `fatal_error_wins_over_fallback_error` | ported | `SignalRouteRaceTests.OriginalFallbackPrecedence` returns the exact fatal error despite an earlier fallback and checks the remaining route was never reached. |
| `success_wins_over_fallback_error` | ported | `SignalRouteRaceTests.OriginalFallbackPrecedence` returns the successful connection despite an earlier fallback and verifies the race does not try the remaining route. |

### `rust/net/infra/src/stream.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `correctly_working_stream` | ported | `SignalStreamTests.OriginalDuplexStreamReadsAndWrites` checks the original four-byte write, 64-byte concurrent echo, four 16-byte segments and received count, then half-closes and reads clean EOF. |
| `problematic_stream` | not applicable | A custom Tokio poll_write and poll_write_vectored report 33 written bytes for both 64-byte and 32-byte buffers. The managed Stream write methods complete or throw and expose no byte count for the wrapper to validate. |
| `problematic_stream_causes_ssl_abort` | not applicable | A custom Tokio stream reports 1,000 successful write bytes after the BoringSSL handshake regardless of input length. SslStream receives a .NET Stream whose write methods expose completion or an exception, with no arbitrary byte count. |

### `rust/net/infra/src/tcp_ssl/proxy/https.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `successful_connect` | ported | `ProxyTunnelTests.HttpConnect` checks the exact CONNECT target, Host and Basic credentials and bidirectional tunnel bytes. |
| `authorization_rejected` | ported | `ProxyTunnelTests.HttpConnect` answers the CONNECT request with HTTP 407 and checks the caller reports tunnel failure. |

### `rust/net/infra/src/tcp_ssl/proxy/reflector.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `raw_reflector_success_test` | ported | `ReflectorStreamTests.OriginalReflectorExchange` checks the original path, both authorities and both exact binary payloads over localhost TLS. |
| `upgrade_failure_maps_to_proxy_protocol` | ported | `ReflectorStreamTests.OriginalReflectorUpgradeFailure` returns the original HTTP 403 and checks the reported reflector tunnel failure. |
| `text_frame_rejected` | ported | `ReflectorStreamTests.OriginalReflectorTextPoisoning` reads the exact unexpected text frame and receives an InvalidDataException. |
| `writes_larger_than_frame_cap_are_chunked` | ported | `ReflectorStreamTests.OriginalReflectorFrameLimit` sends the original 64-KiB plus 100-byte payload and checks the exact two binary messages required by managed Stream.WriteAsync. |
| `stream_is_poisoned_after_error` | ported | `ReflectorStreamTests.OriginalReflectorTextPoisoning` checks subsequent read, write and flush operations all fail immediately after the invalid frame, with valid data already pending. |

### `rust/net/infra/src/tcp_ssl/proxy/socks.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `socks5_server_basic_e2e` | ported | `ProxyTunnelTests.Socks5Connect` checks both authentication modes, both IPv4 and hostname targets, and the tunneled bytes. |
| `server_rejects_authentication` | ported | `ProxyTunnelTests.Socks5AuthenticationRejected` checks the supplied username and password and rejects authentication before any destination request. |
| `protocol_display_and_debug_are_log_safe` | ported | `ProxyTunnelTests.ProxyDiagnosticsRedactCredentials` checks SOCKS4 and SOCKS5 diagnostics expose the proxy host and protocol while suppressing credentials. |

### `rust/net/infra/src/tcp_ssl/proxy.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `connect_through_proxy` | covered | `SignalInfrastructureTests.ProxiedChat` uses localhost TLS to the proxy, a second TLS session with separate trust to the destination, and checks an HTTP upgrade and health response inside the tunnel. |
| `connect_through_unencrypted_proxy` | covered | `SignalInfrastructureTests.ProxiedChat` uses a plaintext connection to the localhost proxy and checks the TLS destination, HTTP upgrade and health response. |

### `rust/net/infra/src/tcp_ssl.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `alpn_mismatch` | covered | `SignalInfrastructureTests.OriginalTlsAlpnMismatch` verifies both original HTTP/1.1 and HTTP/2 disagreement directions yield a TLS failure and leave certificate validation clear. The inverted check of BoringSSL error stack text has no .NET provider counterpart. |
| `cert_mismatch` | covered | `SignalInfrastructureTests.TlsRoutePolicy` uses a different trusted root against the original self-issued leaf scenario. `LiveSignalTests.RejectUntrustedCertificate` checks the dedicated managed error and exact leaf SHA-256 digest. Verification codes are chosen by the active TLS provider. |

### `rust/net/infra/src/utils/binary_heap.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `min_heap_ordering` | covered | `RoutePriorityReferenceTests.OriginalMinimumRouteQueue` checks the original 10, 20, 1 and 2 priorities are attempted as 1, 2, 10 and 20 and the exhausted race reports failure. |
| `min_heap_extend_peek_empty` | covered | `RoutePriorityReferenceTests.OriginalMinimumRouteQueue` checks the route queue starts empty, surfaces both original priority 2 items before 3, and drains the remaining priorities. |
| `min_kv_queue_ordering` | covered | `RoutePriorityReferenceTests.OriginalMinimumRouteQueue` checks the original four priorities keep their associated payloads through ordered removal and exhaustion. |
| `min_kv_queue_extend_peek_empty` | covered | `RoutePriorityReferenceTests.OriginalMinimumRouteQueue` checks the original three smallest key and payload pairs and retains both entries with priority 5. |

### `rust/net/infra/src/utils/oneshot_broadcast.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `oneshot_broadcast_completes_for_multiple_receivers` | covered | `SignalDnsTests.DnsSharesPendingLookupOnly` starts three pending consumers and checks they all receive the one shared lookup's answer. |
| `oneshot_broadcast_can_be_used_multiple_times` | covered | `SignalDnsTests.DnsSharesPendingLookupOnly` repeatedly awaits the original completed lookup and verifies the result is retained. |
| `oneshot_broadcast_completes_receiver_cloned_after_completion` | covered | `SignalDnsTests.DnsSharesPendingLookupOnly` obtains a second reference to the original completed task and verifies it immediately returns the same answer. |
| `oneshot_broadcast_sender_error_if_no_receivers` | not applicable | Rust watch::Sender.send returns the rejected value 42 after all cloned receiver handles drop. The managed pending lookup is represented by a Task and completing that task has no receiver-count ownership contract. |
| `oneshot_broadcast_receiver_error_if_sender_dropped` | not applicable | Drops the Rust watch producer before sending and checks RecvError in its receiver. There is no separate managed producer handle whose destruction fails a Task. |

### `rust/net/infra/src/utils.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `sleep_and_catch_up_showcase` | not applicable | Compares pending spawned-task execution after Tokio sleep, clock advance and sleep_and_catch_up on a paused runtime. Managed tests drive timers and synchronize their continuations explicitly. The library exposes no equivalent scheduler drain operation. |

### `rust/net/infra/src/ws/attested.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `attested_connection_happy_path` | ported | `AttestedConnectionReferenceTests.OriginalAttestedExchange` uses the original evidence message, 2022 attestation collateral and private key on loopback WebSocket and checks the exact encrypted echo. |
| `attested_connection_invalid_handshake` | ported | `AttestedConnectionReferenceTests.OriginalAttestedExchange` rejects the original evidence callback with its attestation error before any Noise handshake bytes reach the peer. |
| `attested_connection_invalid_decode` | ported | `AttestedConnectionReferenceTests.OriginalAttestedExchange` feeds the original authenticated echo to a float protobuf parser and checks the decode failure through the enclave exchange. |

### `rust/net/infra/src/ws/connection.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `sends_outgoing_messages` | covered | `WebSocketConnectionReferenceTests.OriginalWebSocketOutgoingAndClose` sends the exact original text, awaits socket write completion and checks normal close and EOF on the peer. The caller's task supplies completion for that write. |
| `receives_incoming_messages` | covered | `WebSocketConnectionReferenceTests.OriginalWebSocketIncomingMessages` checks original text and binary bytes, consumes the ping and pong as control traffic, verifies the exact pong payload and observes the empty close. |
| `handles_error_on_failed_send` | ported | `WebSocketConnectionReferenceTests.OriginalWebSocketSendAfterReset` delivers the first original text, stalls the second write under backpressure and verifies a transport failure on the write and subsequent receive after the peer resets. |
| `terminates_gracefully_after_outgoing_close` | covered | `WebSocketConnectionReferenceTests.OriginalWebSocketOutgoingAndClose` closes output explicitly, verifies the peer sees normal close and disposes the stream. Managed writes are owned by the socket caller. |
| `handles_remote_close_with_error` | ported | `WebSocketConnectionReferenceTests.OriginalWebSocketAbnormalClose` receives the original Going Away code and reason, preserved in the managed close event. |
| `handles_error_from_remote` | ported | `WebSocketConnectionReferenceTests.OriginalWebSocketRemoteReset` observes premature WebSocket transport loss from a real TCP reset. |
| `sends_ping_after_local_inactivity` | ported | `WebSocketConnectionReferenceTests.OriginalWebSocketLocalIdlePing` checks two distinct masked Ping payloads at 123 and 246 virtual seconds over TLS without a Pong. `SignalWebSocketTests.Http2IndependentIdlePing` checks the same control path on extended CONNECT. |
| `sends_ping_after_remote_inactivity_then_time_out` | ported | `WebSocketConnectionReferenceTests.OriginalWebSocketIdleDeadlines` captures the masked Ping at exactly 12 virtual seconds and the disconnect at exactly 20 seconds without a reply, independently of caller cancellation. |
| `incoming_message_resets_server_timeout` | ported | `WebSocketConnectionReferenceTests.OriginalWebSocketIdleDeadlines` receives the original server text at 10 seconds, sends the original client text at 20 seconds and checks Ping at 20 seconds and disconnection at 30 seconds from the last inbound message. |

### `rust/net/infra/src/ws.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `websocket_client_sends_pong_on_server_ping` | ported | `SignalWebSocketTests.RepliesToServerPing` checks a zero-length masked pong at the loopback server while the client only receives. |
| `ws_over_h2` | ported | `SignalWebSocketTests.Http2UpgradeAndPeerClose` checks extended CONNECT, the request header, the retained HTTP/2 transport and receipt of a peer close with no payload. `ClientWebSocket` reports that close as status 1000 with an empty reason. |
| `ws_over_h2_handles_rejected_by_server` | ported | `SignalWebSocketTests.Http2UpgradeRejection` induces the original 400 response with a bad test header and checks the preserved upgrade status. |
| `ws_over_h2_handles_io_error` | ported | `SignalWebSocketTests.Http2UpgradeConnectionLoss` aborts extended CONNECT before a reply and checks the resulting transport exception. |
| `ws_over_h2_handles_unexpected_ws_extensions` | ported | `SignalWebSocketTests.Http2UnexpectedExtension` checks the original unsolicited extension is rejected as a header error. |
| `ws_over_h2_applies_path_prefix_correctly` | ported | `SignalWebSocketTests.Http2UpgradeAndPeerClose` checks the front authority, original `/service/chat` path and peer close. |
| `ws_over_h2_with_graceful_shutdown` | ported | `SignalWebSocketTests.Http2UpgradeSurvivesGracefulShutdown` verifies shared transport before shutdown, rejects new streams after GOAWAY, sends empty and nonempty messages and completes the client-initiated close. |

### `rust/net/src/cdsi.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `parse_lookup_response_entries` | ported | `CdsiReferenceTests.OriginalLookupTriples` checks four exact triples and 42 debug permits. |
| `serialize_e164s` | ported | `CdsiReferenceTests.OriginalLookupNumbers` replays the five original big-endian numbers in the new and previous request fields. |
| `serialize_acis_and_access_keys` | ported | `CdsiReferenceTests.OriginalLookupAccessKeys` checks all 160 ordered bytes of the five original ACI and access key pairs. |
| `lookup_success` | ported | `CdsiReferenceTests.OriginalLookupSequence` checks the exact original token, acknowledgment, record and permit count across encrypted Noise packets. |
| `large_request_split` | covered | `EnclaveClientTests.LargeLookupUsesOneMessagePerProtobuf` checks that both payloads exceed ten Noise packets. It decodes the reassembled request and checks both number fields, every ACI/access-key pair and the token against independent expectations, then verifies all 20,000 returned numbers. |
| `websocket_close_with_rate_limit_exceeded_after_initial_request` | ported | `CdsiReferenceTests.OriginalLookupSequence` checks the original 4008 close and 12,345-second retry delay before receiving the token. |
| `websocket_close_with_rate_limit_exceeded_after_token_ack` | ported | `CdsiReferenceTests.OriginalLookupSequence` checks the original 4008 close and 513-second delay after the token acknowledgment. |
| `websocket_rejected_with_http_429_too_many_requests` | ported | `CdsiReferenceTests.OriginalLookupUpgradeRateLimit` checks the configured CDSI path and credentials on loopback TLS and maps the exact 100-second retry from HTTP 429. |
| `websocket_invalid_token_close` | ported | `CdsiReferenceTests.OriginalLookupSequence` sends the original invalid token and distinguishes code 4101 without a retry delay. |

### `rust/net/src/certs.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `signal_root_certs_drops_only_expired_roots` | ported | `ServiceTrustTests.SelectsSignalTrustRoots` checks each exact embedded DER and total anchor count across all four RSA and Ed25519 retirement settings, always retaining ML-DSA-87. |

### `rust/net/src/chat/server_requests.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `provisioning_address` | ported | `ProvisioningRequestTests.OriginalProvisioningAddress` decodes the original address and also checks the verb, path and address errors. |
| `provisioning_envelope` | ported | `ProvisioningRequestTests.OriginalProvisioningEnvelope` preserves the full original encoded envelope and its fields. |
| `malformed_provisioning_events` | ported | `ProvisioningRequestTests.OriginalMalformedProvisioningEvents` runs the original GET, missing body, invalid address protobuf and unrecognized path inputs. |

### `rust/net/src/chat/ws.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `sends_requests_and_receives_responses` | ported | `LiveSignalTests.OriginalChatRequestReplies` checks the three exact paths and request IDs, full request metadata, response headers, missing body and matching response routing. |
| `receives_incoming_server_requests_and_responds` | ported | `LiveSignalTests.OriginalIncomingChatRequests` checks all three arbitrary server requests and their exact response envelopes, including IDs and canonical reasons. |
| `send_error_if_server_disconnected_before_response` | ported | `LiveSignalTests.OriginalLocalCloseWithRequest` checks local closure with a pending request. `LiveSignalTests.OriginalChatCloseCodes` checks the original normal remote close while a response is pending. |
| `request_succeeds_even_if_followed_immediately_by_close` | ported | `LiveSignalTests.OriginalReplyBeforeClose` writes the original reply immediately before the close frame and verifies the request succeeds and the close is still recorded. |
| `disconnects_server_on_client_disconnect` | ported | `LiveSignalTests.OriginalChatLocalClose` receives the original normal WebSocket close on the peer after disconnect. |
| `client_disconnect_twice` | ported | `LiveSignalTests.OriginalChatLocalClose` disconnects the same connection twice and verifies it stays closed and rejects a later request. |
| `send_failure_causes_disconnect` | ported | `ChatInterfaceReferenceTests.OriginalChatSendFailureDisconnects` injects the original connection reset on a request or acknowledgment write and checks the closed connection. |
| `sends_listener_close_on_remote_disconnect` | ported | `LiveSignalTests.OriginalChatListenerClose` starts listening before the remote close and verifies the event stream and connection completion report the same close. |
| `is_not_connected_after_remote_close` | ported | `LiveSignalTests.OriginalChatListenerClose` verifies the closed connection and a rejected subsequent request after the normal remote close. |
| `websocket_close_code_maps_to_correct_error` | ported | `LiveSignalTests.OriginalChatCloseCodes` checks codes 4401, 4409, 1000 and 4499 remain available in the original exception and map to the expected public failure kind. |
| `continues_on_invalid_incoming_message` | ported | `LiveSignalTests.OriginalInvalidChatFrames` sends each of the five exact malformed messages and confirms the following GET / request with ID 555 arrives and can be acknowledged. |
| `request_id_wraps_around` | ported | `LiveSignalTests.OriginalChatIdWrap` checks consecutive requests use ulong.MaxValue and present zero IDs and verifies both replies correlate even in reverse order. |
| `listener_panic_on_receive_incoming` | not applicable | Panics inside the Rust worker-owned event callback. ChatConnection publishes events to a managed async enumerable. Application exceptions during consumption do not run inside the receive worker. |
| `listener_panic_during_task_panic_doesnt_abort` | not applicable | Tests a Rust listener panic during task unwinding and verifies that a second panic does not abort. Managed async enumeration has no worker-owned Rust listener or panic unwinding. |
| `reports_alerts_and_the_server_timestamp` | ported | `LiveSignalTests.OriginalChatUpgradeNotifications` checks the original four combinations of alerts and timestamp, event order and count, and unrelated headers. |
| `send_after_ws_close_returns_proper_error` | ported | `LiveSignalTests.OriginalChatCloseCodes` starts a later send after the connection closes and checks it throws the same classified disconnect cause. |
| `connection_close_with_in_flight_request` | ported | `LiveSignalTests.OriginalChatCloseCodes` closes the peer with a request still pending, preserves the original close code and checks the same error is reported to the pending request and on Completion. |
| `connection_close_if_no_response_for_x_seconds` | ported | `ChatInterfaceReferenceTests.OriginalChatInterfaceTimeouts` checks the interface change and deadline, including unrelated inbound frames and acknowledgment traffic. `SignalWebSocketTests.RepliesToServerPing` checks platform WebSocket control traffic. |
| `connection_close_if_no_response_for_x_seconds_handles_max_timeout` | ported | `ChatInterfaceReferenceTests.OriginalChatInterfaceTimeouts` checks the maximum timeout without waiting on the wall clock. |
| `connection_close_if_no_response_for_x_seconds_only_if_interface_actually_changed` | ported | `ChatInterfaceReferenceTests.OriginalChatInterfaceTimeouts` keeps a stalled connection open while the interface snapshot stays stable. |
| `connection_close_if_no_response_for_x_seconds_only_does_one_check_per_x_seconds` | ported | `ChatInterfaceReferenceTests.OriginalChatInterfaceTimeouts` checks the interface snapshot query count and clock boundaries. |
| `connection_close_if_no_response_for_x_seconds_only_waits_for_first_in_set` | ported | `ChatInterfaceReferenceTests.OriginalChatMonitorsOnlyFirstRequest` completes the first pending request and lets the preexisting later one wait across the deadline. |
| `connection_close_if_no_response_for_x_seconds_only_checks_first_in_set` | ported | `ChatInterfaceReferenceTests.OriginalChatMonitorsOnlyFirstRequest` completes a later pending request and closes when the first request stalls across an interface change. |
| `send_keepalive_on_network_change` | ported | `LiveSignalTests.OriginalNetworkChangeProbe` signals the explicit managed network change while idle and checks the exact GET /v1/keepalive path. |
| `network_change_sender_can_be_dropped` | not applicable | Drops a Tokio watch producer and checks the stream performs no checks for 300 virtual seconds. Managed chat network changes are explicit calls without a separate producer or watch stream. |
| `do_not_send_keepalive_on_network_change_if_there_is_already_an_outstanding_request` | ported | `ChatInterfaceReferenceTests.OriginalChatInterfaceTimeouts` verifies that a pending request suppresses the probe and times out after the interface change with interleaved application frames. |
| `h2_shutdown_results_in_ws_shutdown` | ported | `SignalWebSocketTests.OriginalChatClosesOnHttp2GoAway` injects a real HTTP/2 GOAWAY, with and without unrelated frames, and verifies the chat closes immediately. |

### `rust/net/src/chat.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `proto_into_response_works_with_valid_data` | ported | `ChatResponseTransportReferenceTests.OriginalChatResponseEnvelope` checks HTTP 200, the original uppercase HOST header and the exact `content` body. |
| `proto_into_response_works_with_valid_data_and_no_body` | ported | `ChatResponseTransportReferenceTests.OriginalChatResponseEnvelope` checks HTTP 200 and the original HOST value with an absent body. |
| `proto_into_response_works_and_headers_parsed_correctly` | ported | `ChatResponseTransportReferenceTests.OriginalChatResponseHeaderValues` preserves the two Forwarded values in order, the empty User-Agent value and the trimmed Host value. |
| `proto_into_response_fails_for_invalid_data` | ported | `ChatResponseTransportReferenceTests.OriginalInvalidChatResponseEnvelope` rejects the original out-of-range and missing statuses and all four malformed header lines. |
| `html_status_tests` | ported | `ChatResponseTransportReferenceTests.OriginalChatHttpUpgradeStatuses` checks all six original 403, 499, 429 and 500 responses over loopback TLS, including absent confirmation and the exact 20-second retry delay. |
| `preconnect_same_route` | ported | `TlsPreconnectTests.OriginalChatPreconnectSameRoute` checks the saved TLS socket, exactly one remaining dial on failure and the distinct counts for a later non-preconnected attempt. |

### `rust/net/src/connect_state.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `connect_ws_successful` | ported | `SignalRouteTests.WebSocketUpgradeFallsBack` closes the first transport during upgrade and verifies the binary reply and winning `proxyf` front without a same-route reconnect. |
| `connect_ws_timeout` | ported | `ChatConnectTimingReferenceTests.OriginalConnectStateDeadline` leaves the route transports pending and asserts the exact 31-second overall timeout. `SignalRouteTests.WebSocketUpgradeDeadline` checks the same deadline after TLS. |
| `service_wide_error_is_recorded` | covered | `SignalRouteTests.ServiceCooldownSurvivesInterfaceReset` checks two service failures, the exact cooldown curve and unaffected per-route history. `ConfirmedUpgradeRejectionRecordsServiceCooldown` checks expiry at five minutes. |
| `ws_rejected_status_controls_service_wide_backoff` | ported | `SignalRouteTests.ConfirmedUpgradeRejectionRecordsServiceCooldown` checks all five original statuses with an empty confirmation header and expires their cooldown at five minutes. |
| `client_abort_transport_error_is_fatal` | covered | `SignalRouteTests.ClientAbortStopsSharedRace` propagates the underlying local abort immediately, with no second route and no route or service cooldown. WebSocket connect uses that race. |
| `self_signed_cert_is_reported_as_dedicated_error` | covered | `SignalRouteTests.UntrustedCertificateAsFallback` checks that the original typed certificate error is returned after route failures and loses to success or a fatal abort. `LiveSignalTests.RejectUntrustedCertificate` uses a local TLS peer and checks the certificate diagnostic. |
| `cooldowns_reset_on_network_change_even_during_connect` | covered | `SignalRouteTests.NetworkChangeReschedulesQueuedRoutes` resets the history while two addresses are queued and checks that they start at 500 and 800 ms. |
| `service_level_cooldowns_are_applied_too` | ported | `SignalRouteTests.ServiceAndRouteCooldowns` checks the two IPv4 routes with three prior failures on the bad route, exact time for the service delay and the additional bad-route delay. |
| `service_level_cooldowns_do_not_stack_with_route_cooldowns` | covered | `SignalRouteTests.ServiceAndRouteCooldowns` checks one prior failure per scope and a second attempt exactly 300 ms after the first. |
| `connect_h2_successful` | ported | `SignalRouteTests.Http2HandshakeFallsBack` establishes TLS with HTTP/2 ALPN, fails the initial preface on the first route and checks the exact preface and `proxyf` label on the winning route. `SignalGrpcTests.BidirectionalStreaming` checks actual requests and responses after handoff. |
| `client_abort_transport_error_is_fatal_for_h2` | covered | `SignalRouteTests.ClientAbortStopsSharedRace` checks the same shared scheduler used by HTTP/2 route selection, including early abort and the absence of fallback or cooldown. |
| `outcome_processing_long_term_vs_short_term` | covered | `SignalRouteTests.ClassifiesDirectAndProxiedOutcomes` checks all six original direct/front success and failure sequences and their long-term cooldown classification. |
| `preconnect_records_outcomes` | ported | `SignalRouteTests.PreconnectionRecordsOutcomes` checks the exact failed and successful attempt counts before and after preconnection, with distinct SNI values on the same address. |

### `rust/net/src/env.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `svr2_endpoints_have_known_group_id` | ported | `SignalEnvironmentReferenceTests.OriginalSvr2GroupIds` checks the current staging and production enclaves and the previous production enclave against the three original group IDs. |
| `chat_has_confirmation_header` | ported | `SignalEnvironmentReferenceTests.OriginalWebSocketConfirmationPolicies` checks the exact timestamp header and both rejection cases on the direct and all fronted chat routes in production and staging. |
| `cdsi_has_no_confirmation_header` | ported | `SignalEnvironmentReferenceTests.OriginalWebSocketConfirmationPolicies` checks rejection with and without a timestamp for direct and all fronted CDSI routes in production and staging. |
| `connect_config_routes_respect_route_provider_settings` | ported | `SignalRouteProviderReferenceTests.OriginalRouteProviderSettings` checks direct port 123, system trust, TLS 1.2 minimum, HTTP/1.1 and front selection. A local socket verifies the Nagle setting on every offered route in all four cases. |
| `live_resolve_eq_static_resolution` | not applicable | Resolves deployed Signal chat and CDSI hostnames through live Cloudflare DNS and compares their current address sets to the static configuration. |

### `rust/net/src/svr2/types.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `storable_data_valid_size` | covered | `Svr2ClientTests.OriginalSvr2DataBounds` checks both inclusive ends and an interior size through the production SVR2 request. The Rust fixture instantiates its const-generic wrapper over 2 through 4 bytes, while the managed validator uses the protocol's 16 through 48 bytes. |
| `storable_data_invalid_size` | covered | `Svr2ClientTests.OriginalSvr2DataBounds` checks empty, one below and one above the managed SVR2 wire bounds, with zero requests on rejection. The Rust const-generic test uses the same boundary relationships over 2 through 4 bytes. |

### `rust/net/src/svr2.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `is_enclave_not_found` | ported | `Svr2ClientTests.OriginalEnclaveNotFound` checks upgrade statuses 404 and 500, missing backup data and protocol errors. |
| `serialize_deserialize_round_trip_preserves_fields` | ported | `Svr2ClientTests.OriginalBackupRoundTrip` starts a successful backup and checks the exact completed protobuf on round trip. |
| `deserialize_bad_pin_length` | ported | `Svr2ClientTests.OriginalSavedBackupValidation` checks the same 16-byte PIN in complete and pending states, including the diagnostic length. |
| `deserialize_rejects_bad_input` | ported | `Svr2ClientTests.OriginalSavedBackupValidation` rejects the original 42 zero bytes and retains the protobuf decoding error. |
| `backup_one_shot` | ported | `Svr2ClientTests.BackupRestoreAndDelete` checks backup and expose in one session and verifies a subsequent finish opens no connection. |
| `backup_expose_fail` | ported | `Svr2ClientTests.OriginalRejectedExposeThenResume` checks two `Error` statuses, preserved pending data and an expose-only successful retry. |
| `do_backup_non_ok_status_is_protocol_error` | ported | `Svr2ClientTests.OriginalNonOkBackupAndExpose` checks a backup reply with `Unset` status. |
| `do_backup_wrong_response_kind_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks a deletion reply to a backup request. |
| `do_expose_non_ok_status_is_protocol_error` | ported | `Svr2ClientTests.OriginalNonOkBackupAndExpose` checks both `Unset` and `Error` expose replies. |
| `do_expose_wrong_response_kind_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks a deletion reply to an expose request. |
| `do_restore_pin_mismatch` | ported | `Svr2ClientTests.InvalidRestoreStatus` checks `PinMismatch` with exactly two attempts remaining. |
| `do_restore_missing` | ported | `Svr2ClientTests.InvalidRestoreStatus` checks `Missing` with zero remaining attempts and no data. |
| `do_restore_unset_status_is_protocol_error` | ported | `Svr2ClientTests.InvalidRestoreStatus` checks `Unset` with zero remaining attempts and no data. |
| `do_restore_wrong_response_kind_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks a deletion reply to a restore request. |
| `do_remove_wrong_response_kind_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks a successful backup reply to a delete request. |
| `do_backup_empty_inner_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks a backup reply with the inner oneof absent. |
| `do_expose_empty_inner_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks an expose reply with the inner oneof absent. |
| `do_restore_empty_inner_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks a restore reply with the inner oneof absent. |
| `do_remove_empty_inner_is_protocol_error` | ported | `Svr2ClientTests.UnexpectedResponse` checks a delete reply with the inner oneof absent. |
| `migration_serialize_round_trip` | ported | `Svr2ClientTests.OriginalMigrationRoundTrip` matches the exact complete and partial migration protobufs and original measurements. |
| `migration_writes_current` | ported | `Svr2ClientTests.OriginalMigrationActions` checks the original PIN, encoded key and attempts on the restore, backup and expose sequence. |
| `migration_skips_write_when_current_already_has_data` | ported | `Svr2ClientTests.OriginalMigrationActions` checks that an exact existing key causes only a restore probe. |
| `migration_reports_data_mismatch_when_current_holds_different_data` | ported | `Svr2ClientTests.OriginalMigrationActions` checks the original 48 zero bytes, the mismatch error and no write. |
| `migration_resumes_expose_without_rebackup` | ported | `Svr2ClientTests.OriginalMigrationActions` checks a failed expose and a second run that neither derives the PIN nor repeats backup. |
| `migration_is_noop_when_already_migrated` | ported | `Svr2ClientTests.OriginalMigrationActions` compares the original completed state and checks no connection or PIN derivation. |
| `migration_runs_when_current_enclave_changed` | ported | `Svr2ClientTests.OriginalMigrationActions` checks the original old and new measurements, a fresh restore probe, and the updated persisted measurement. |

### `rust/net/src/svrb/ppss_ops.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `do_backup_fails_with_the_first_error` | ported | `SvrbBackupChainTests.OriginalParticipantConnectionErrorOrder`. Backup surfaces the first participant connection error when subsequent connections fail differently. |
| `do_restore_fails_with_the_first_error` | ported | `SvrbBackupChainTests.OriginalParticipantConnectionErrorOrder`. Restore surfaces the original first participant error before decoding the three restore shares. |
| `do_query_fails_with_the_first_error` | ported | `SvrbBackupChainTests.OriginalParticipantConnectionErrorOrder`. Query propagates the original first participant error while peers return a different error. |
| `do_remove_fails_if_all_connections_failed` | ported | `SvrbBackupChainTests.OriginalParticipantConnectionErrorOrder`. Best-effort removal reports the first error when all three participant connections fail. |

### `rust/net/src/svrb.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `aes_roundtrip` | ported | `SvrbBackupChainTests.OriginalRecoveryEncryption` checks the original plaintext bytes over production encryption and decryption and rejects a modified ciphertext. |
| `backup_key_created_and_restored` | ported | `SvrbBackupChainTests.OriginalBackupRestoreKey` creates and restores the original key from fixed secret and password material. |
| `backup_key_created_and_restore_failed_due_to_restore_mismatch` | ported | `SvrbBackupChainTests.OriginalBackupRestoreKey` restores with the original divergent participant fixture and checks the key mismatch. |
| `backup_store_restore_store` | ported | `SvrbBackupChainTests.OriginalStoreRestoreStore` restores a stored key and stores it again, checking the restored key and the second payload. |
| `restore_primary_success` | ported | `SvrbBackupChainTests.OriginalPrimaryAndFallback` checks primary success, the remaining attempts and that fallback is untouched. |
| `restore_primary_error_fallback_success` | ported | `SvrbBackupChainTests.OriginalPrimaryAndFallback` checks primary network failure, fallback success and the original tries counts. |
| `restore_primary_error_fallback_error` | ported | `SvrbBackupChainTests.OriginalPrimaryAndFallback` checks both failures and that the original primary error prevails. |
| `backup_deletes_previous` | ported | `SvrbBackupChainTests.OriginalBackupDeletesBothPrevious` checks removal of both previous backups after publishing the new token. |
| `restore_invalid_metadata_too_many_pairs` | ported | `SvrbBackupChainTests.MetadataPairLimit` rejects the original four pairs before sending restore traffic. |
| `simple_scenario` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` publishes and restores a single backup and checks the four original slots. |
| `multiple_backups` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` publishes two backups and restores the latest token. |
| `second_backup_interrupted` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` interrupts the second backup before publish and restores the first. |
| `second_and_third_backup_interrupted` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` interrupts the second and third backup and restores the first. |
| `extremely_poorly_timed_power_outage` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` restores published metadata after losing local recovery state before cleanup. |
| `extremely_poorly_timed_power_outage_with_next_backup_interrupted` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` interrupts the next backup after metadata publication and restores the last published token. |
| `backup_after_restore` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` restores the original backup, publishes a replacement and checks the restored latest token. |
| `backup_after_restore_interrupted` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` interrupts the backup that follows a restore and checks both original slots and the restored token. |
| `backup_after_restore_second_interrupted` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` interrupts a second subsequent backup and checks that the original token remains restorable. |
| `backup_from_previous_enclave` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` restores with current enclave slots empty and the original token available on a previous enclave. |
| `backup_after_previous_enclave_removed` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` moves the backup through a previous enclave change and restores after the previous enclave is removed. |
| `backup_fails_when_one_current_enclave_fails` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` fails the backup for each current-enclave outage and checks that published slots stay unchanged. `FinalizeReportsFirstCompletedFailure` observes the original error while a second backend is held pending and checks cancellation and skipped previous-backend cleanup. |
| `backup_succeeds_when_previous_enclave_fails` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` backs up and restores while a previous enclave is unreachable. |
| `backup_restore_succeeds_after_partial_write_failure` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` checks failed replacement publication and recovery of the original token after a partial write. |
| `operations_fail_if_all_enclaves_fail` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` checks backup, restore and remove errors while all four enclaves are down. |
| `backup_succeeds_if_multiple_previous_fail` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` publishes and restores while both previous enclaves are unreachable. |
| `remove_succeeds_if_multiple_previous_fail` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` removes current copies while both previous enclaves are unreachable. |
| `remove_succeeds_on_working_enclaves` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` removes the copies on reachable enclaves and verifies the four resulting slots. |
| `backup_not_removed_on_upload_after_restore` | ported | `SvrbBackupChainTests.OriginalBackupScenarios` restores and uploads again while preserving the previous copy required by published metadata. |
| `proptest_latest_backup_is_always_restored` | ported | `SvrbBackupChainTests.LatestBackupSurvivesSeededSchedules` runs 256 seeded schedules using the original eight actions and checks recovery of the last published token. |

### `rust/net/src/ws.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `classify_errors` | ported | `ChatResponseTransportReferenceTests.OriginalWebSocketUpgradeClassifications` sends a TCP reset or HTTP 400 over TLS, checks the original five confirmation permutations and verifies the rejection receipt time. |

### `rust/net/tests/cdsi_connect.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `can_connect_to_cdsi_staging` | not applicable | Connects to the deployed staging CDSI enclave with staging credentials and current attestation collateral. |

### `rust/net/tests/chat_connect_timing.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `all_routes_connect_hangs_forever` | ported | `ChatConnectTimingReferenceTests.OriginalAllChatRoutesTimeOut` holds all three TCP dials, checks the original stagger and asserts 16.5 seconds overall. |
| `only_proxies_are_reachable` | ported | `ChatConnectTimingReferenceTests.OriginalChatFrontReachability` holds the direct dial and verifies the first front wins at 500 ms over TLS and WebSocket. |
| `direct_connect_fails_after_30s_but_proxies_reachable` | ported | `ChatConnectTimingReferenceTests.OriginalChatFrontReachability` schedules direct refusal after 30 seconds and verifies the front wins at 500 ms. |
| `transport_connects_but_websocket_never_responds` | ported | `ChatConnectTimingReferenceTests.OriginalChatUpgradeSilence` completes TLS on all three paths, verifies that only the direct route starts its WebSocket upgrade and asserts the original 60-second timeout. |
| `connect_again_skips_timed_out_routes` | ported | `ChatConnectTimingReferenceTests.OriginalChatFrontReachability` makes two consecutive connections with only fronts reachable and checks that both succeed in exactly 500 ms, as in the original. |
| `runs_one_tls_handshake_at_a_time` | ported | `ChatConnectTimingReferenceTests.OriginalChatSerialTls` checks the three TCP start times, no ClientHello on either other socket and a direct win at 2,999 ms. |
| `first_tls_hangs_then_fallback_succeeds` | ported | `ChatConnectTimingReferenceTests.OriginalChatSerialTls` stalls the direct ClientHello and verifies the first front wins at the original 3,000 ms deadline. |
| `custom_dns_failure` | ported | `ChatConnectTimingReferenceTests.OriginalChatDnsFailure` checks both original 3- and 7-second DNS failures and the absence of TCP attempts. |
| `slow_dns` | ported | `ChatConnectTimingReferenceTests.OriginalChatSlowDnsSuccess` checks the direct route opens at three seconds. `OriginalAllChatRoutesTimeOut` checks the 19.5-second combined DNS and TCP result. |

### `rust/net/tests/dns_lookup.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `system_dns_lookup` | ported | `SignalDnsTests.SystemLocalhostLookup` checks the real local system resolver returns both loopback addresses in the same order. |
| `dns_over_https_lookup` | not applicable | Requires live Cloudflare DNS-over-HTTPS queries for current A and AAAA records of signal.org. |

### `rust/net/tests/svr2_connect.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `connecting_to_missing_enclave_is_enclave_not_found` | not applicable | Checks HTTP 404 from the deployed staging SVR2 service for a nonexistent enclave measurement. |

## rust/attest

### `rust/attest/src/cds2.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `attest_cds2` | covered | `SgxAttestationTests.RecordedCds2` starts the hybrid handshake with the same recorded quote, measurement and validity time. |

### `rust/attest/src/cert_chain.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `sort_reversed` | covered | `SgxCollateralTests.SortCertificateChain` checks the same three permutations and asserts the exact leaf, intermediate and root. |
| `sort_ordered` | covered | `SgxCollateralTests.SortCertificateChain` checks the same three permutations and asserts the exact leaf, intermediate and root. |
| `sort_unordered` | covered | `SgxCollateralTests.SortCertificateChain` checks the same three permutations and asserts the exact leaf, intermediate and root. |
| `sort_small` | covered | `SgxCollateralTests.ShortCertificateChains` checks a root by itself and a leaf issued directly by the root. |
| `sort_singleton` | covered | `SgxCollateralTests.ShortCertificateChains` checks a root by itself and a leaf issued directly by the root. |
| `validate_valid_chain` | covered | `SgxCollateralTests.SortsLongCertificateChain` checks the ordered five-certificate path and validates a complete four-certificate path. Removing its intermediate makes the managed chain parser reject it. |
| `validate_invalid_chain` | covered | `SgxCollateralTests.SortsLongCertificateChain` checks the ordered five-certificate path and validates a complete four-certificate path. Removing its intermediate makes the managed chain parser reject it. |
| `validate_revoked_from_root` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` exercises root revocation of the platform CA, intermediate revocation of the leaf, unrelated serials and empty revocation lists. |
| `validate_revoked_from_intermediate` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` exercises root revocation of the platform CA, intermediate revocation of the leaf, unrelated serials and empty revocation lists. |
| `validate_other_revoked` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` exercises root revocation of the platform CA, intermediate revocation of the leaf, unrelated serials and empty revocation lists. |
| `validate_no_revoked` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` exercises root revocation of the platform CA, intermediate revocation of the leaf, unrelated serials and empty revocation lists. |
| `new_chain_from_unsorted_certs` | covered | `SgxCollateralTests.SortsLongCertificateChain` checks the ordered five-certificate path and validates a complete four-certificate path. Removing its intermediate makes the managed chain parser reject it. |
| `validate_checks_chains_match` | covered | `SgxCollateralTests.RejectsSuperfluousCertificates` rejects a second unrelated root and a supplied path that repeats the trusted root. |
| `validate_checks_chain_lengths_match` | covered | `SgxCollateralTests.RejectsSuperfluousCertificates` rejects a second unrelated root and a supplied path that repeats the trusted root. |

### `rust/attest/src/dcap/endorsements.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `verify_signature_chain_integrity` | not applicable | The Rust body only embeds the byte fixture. The parser invocation is commented out and the function makes no assertion. |
| `make_endorsements` | covered | `SgxCollateralTests.RecordedEndorsementsHeader` parses the same endorsements with version 1 and enclave type 2. |
| `make_endorsements_header` | covered | `SgxCollateralTests.RecordedEndorsementsHeader` parses the same endorsements with version 1 and enclave type 2. |
| `parse_tcb_info_v3` | covered | `SgxAttestationTests.ParseTcbInfo` checks both recorded layouts, their common hardware identity and TCB status, all 16 components and the v3 advisory. |
| `parse_tcb_info_v2` | covered | `SgxAttestationTests.ParseTcbInfo` checks both recorded layouts, their common hardware identity and TCB status, all 16 components and the v3 advisory. |

### `rust/attest/src/dcap/evidence.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `from_bytes` | covered | `SgxAttestationTests.RecordedQuoteSignatures` checks the recorded measurement and public key. |
| `custom_claims` | covered | `SgxAttestationTests.CustomClaims` checks the three claim names and values with and without trailing NUL, then checks truncation and an empty collection. |
| `null_terminated_claims` | covered | `SgxAttestationTests.CustomClaims` checks the three claim names and values with and without trailing NUL, then checks truncation and an empty collection. |
| `underflow_claims` | covered | `SgxAttestationTests.CustomClaims` checks the three claim names and values with and without trailing NUL, then checks truncation and an empty collection. |
| `empty_claims` | covered | `SgxAttestationTests.CustomClaims` checks the three claim names and values with and without trailing NUL, then checks truncation and an empty collection. |

### `rust/attest/src/dcap/sgx_quote.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_quote_from_disk` | covered | `SgxAttestationTests.RecordedQuoteSignatures` parses and verifies signatures from the recorded quote. |
| `isv_sig_bad_body` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `isv_sig_bad_mrenclave` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `isv_sig_bad_sig` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `qe_sig_bad_report` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `qe_sig_bad_sig` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `qe_sig_bad_signer` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `qe_report_bad_attest_key` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `qe_report_bad_report` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `qe_report_bad_auth_data` | covered | `SgxAttestationTests.QuoteVerificationLayers` applies the matching report, signature or authentication-data mutation and asserts which verification layer rejects it. |
| `deserialize_bad_version` | covered | `SgxAttestationTests.BadQuoteEncoding` checks quote version, truncation and unsupported key type. |
| `deserialize_underflow` | covered | `SgxAttestationTests.BadQuoteEncoding` checks quote version, truncation and unsupported key type. |
| `deserialize_unsupported_key_type` | covered | `SgxAttestationTests.BadQuoteEncoding` checks quote version, truncation and unsupported key type. |

### `rust/attest/src/dcap/sgx_x509.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_deserialization` | covered | `SgxAttestationTests.ParsePckExtension` checks the same PCE ID, PCE SVN and first component in the recorded DER extension. |

### `rust/attest/src/dcap.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_verify_remote_attestation` | covered | `SgxAttestationTests.RecordedCds2` uses the recorded time, then adds a harmless advisory or advances the clock two years, checking the recorded key or expiry rejection. |
| `test_verify_remote_attestation_accepted_sw_advisories_not_present` | covered | `SgxAttestationTests.RecordedCds2` uses the recorded time, then adds a harmless advisory or advances the clock two years, checking the recorded key or expiry rejection. |
| `test_attestation_metrics` | covered | `SgxAttestationTests.Metrics` checks all three recorded Unix timestamps. |
| `test_verify_remote_attestation_expired_attestation` | covered | `SgxAttestationTests.RecordedCds2` uses the recorded time, then adds a harmless advisory or advances the clock two years, checking the recorded key or expiry rejection. |
| `debug_flag` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `tcb_fmspc_mismatch` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `tcb_pceid_mismatch` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `bad_vendor_id` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `bad_mrsigner` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `check_attributes` | covered | `SgxCollateralTests.QuotingEnclaveAttributeMask` checks the eleven upstream attribute permutations. |
| `check_miscselct` | covered | `SgxCollateralTests.QuotingEnclaveMiscMask` checks all eight distinct miscellaneous mask permutations. |
| `qe_id_valid_tcb_level` | covered | `SgxCollateralTests.QuotingEnclaveTcbLevel` checks current, outdated and revoked levels at the upstream version boundaries. |
| `qe_id_unknown` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `qe_id_outdated_tcb_level` | covered | `SgxCollateralTests.QuotingEnclaveTcbLevel` checks current, outdated and revoked levels at the upstream version boundaries. |
| `qe_id_revoked_tcb_level` | covered | `SgxCollateralTests.QuotingEnclaveTcbLevel` checks current, outdated and revoked levels at the upstream version boundaries. |
| `revoked_pck` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` varies the corresponding certificate serial or issuer role against a pinned local root. |
| `revoked_other_pck` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` varies the corresponding certificate serial or issuer role against a pinned local root. |
| `revoked_other_root` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` varies the corresponding certificate serial or issuer role against a pinned local root. |
| `revoked_tcb_signer` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` varies the corresponding certificate serial or issuer role against a pinned local root. |
| `revoked_qe_id_signer` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` varies the corresponding certificate serial or issuer role against a pinned local root. |
| `v2_tcb_level` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `tcb_level_too_low_tcb_info` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `tcb_level_too_low_enclave_identity` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `unsupported_tcb_level` | covered | `SgxCollateralTests.AttestationPolicy` varies the stated report or TCB field while signing the fixture with the local keys. |
| `sw_hardening_needed` | covered | `SgxCollateralTests.AttestationPolicy` checks acceptance with the named advisory on the caller's allowlist and rejection when it is absent. The managed entry point applies this policy when verifying. |
| `tcb_signed_with_pck_should_fail` | ported | `SgxCollateralTests.CertificateRolesAndRevocation` signs TCB info with the PCK leaf and checks the signer role error. |
| `qe_id_signed_with_pck_should_fail` | ported | `SgxCollateralTests.CertificateRolesAndRevocation` signs the QE identity with the PCK leaf and checks the signer role error. |
| `pck_crl_signed_with_nonsgx_cert_should_fail` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` varies the corresponding certificate serial or issuer role against a pinned local root. |
| `pck_signed_with_nonsgx_cert_should_fail` | covered | `SgxCollateralTests.CertificateRolesAndRevocation` varies the corresponding certificate serial or issuer role against a pinned local root. |
| `tcb_signed_with_pck_extra_certs_before_root_should_fail` | ported | `SgxCollateralTests.CollateralSignerPathMustMatchVerifiedPath` signs TCB info with the PCK leaf and inserts an alternate path before the trusted root. |
| `tcb_signed_with_pck_extra_certs_after_root_should_fail` | ported | `SgxCollateralTests.CollateralSignerPathMustMatchVerifiedPath` signs TCB info with the PCK leaf and appends a cloned issuer. |
| `qe_id_signed_with_pck_extra_certs_after_root_should_fail` | ported | `SgxCollateralTests.CollateralSignerPathMustMatchVerifiedPath` signs the QE identity with the PCK leaf and appends a cloned issuer. |

### `rust/attest/src/error.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_basic` | not applicable | Asserts the Rust contextual error's Display string and standard Error trait source. |
| `test_propagation` | not applicable | Exercises Rust Result propagation with a context label and error source chain. C# uses AttestationException and InnerException directly. |
| `test_propagation_across_domains` | not applicable | Exercises Rust ContextError conversion between two type-level domains. The managed API has no domain-specific ContextError type. |
| `test_propagate_std_error` | not applicable | Exercises a Rust standard Error implementation wrapped into ContextError with the ? operator. The managed API uses exception constructors. |

### `rust/attest/src/nitro.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_extract_attestation_doc` | covered | `NitroAttestationTests.RecordedEvidence` verifies the two recorded documents at their fixture times and checks PCRs for the second. |
| `test_attestation` | covered | `NitroAttestationTests.RecordedEvidence` verifies the two recorded documents at their fixture times and checks PCRs for the second. |
| `test_expired_cert` | covered | `NitroAttestationTests.InvalidCertificateTime` rejects the recorded chain before its start and after expiry. |
| `test_not_yet_valid_cert` | covered | `NitroAttestationTests.InvalidCertificateTime` rejects the recorded chain before its start and after expiry. |
| `test_invalid_signature` | covered | `NitroAttestationTests.InvalidCose` verifies each corresponding COSE mutation and its failure category. |
| `test_invalid_cose_sign1_signature_len` | covered | `NitroAttestationTests.InvalidCose` verifies each corresponding COSE mutation and its failure category. |
| `test_invalid_cose_sign1_empty_payload` | covered | `NitroAttestationTests.InvalidCose` verifies each corresponding COSE mutation and its failure category. |
| `test_invalid_cose_sign1_payload_too_large` | covered | `NitroAttestationTests.InvalidCose` verifies each corresponding COSE mutation and its failure category. |
| `test_invalid_cose_sign1_invalid_header` | covered | `NitroAttestationTests.InvalidCose` verifies each corresponding COSE mutation and its failure category. |
| `test_canonical_serialization` | covered | `NitroAttestationTests.CanonicalStructure` matches the upstream encoded signature input byte for byte. |
| `test_non_string_keys` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_empty_module_id` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_invalid_digest` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_zero_timestamp` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_empty_pcrs` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_too_many_pcrs` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_invalid_pcr_index` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_invalid_pcr_length` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_empty_certificate` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_certificate_too_long` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_public_key_too_long` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_user_data_too_long` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |
| `test_nonce_too_long` | covered | `NitroAttestationTests.InvalidDocument` exercises each corresponding field mutation and checks the resulting error. |

### `rust/attest/src/sgx_session.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_clock_skew` | covered | `SgxAttestationTests.RecordedSessionClockSkew` exercises all four offsets from the recorded CRL start and expiry. |
| `test_happy_path` | covered | `SgxAttestationTests.RecordedSession` uses the recorded responder key, checks the NK response length and both encrypted transport directions. |
| `test_mismatched_keys` | covered | `SgxAttestationTests.RecordedSessionRejectsWrongPrivateKey` checks the two upstream alternate key inputs, with and without the explicit clamp. |
| `test_invalid_private_key` | covered | `SgxAttestationTests.RecordedSessionRejectsWrongPrivateKey` checks the two upstream alternate key inputs, with and without the explicit clamp. |

### `rust/attest/src/svr2.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `attest_svr2` | covered | `SgxAttestationTests.RecordedSvr2` starts the recorded hybrid session and rejects the same quote with a zero group ID. |
| `attest_svr2_bad_config` | covered | `SgxAttestationTests.RecordedSvr2` starts the recorded hybrid session and rejects the same quote with a zero group ID. |
| `raft_config_matches` | covered | `SgxAttestationTests.RaftConfigFields` checks the valid config and the seven separate field mismatches. |

### `rust/attest/src/util.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_strip_trailing_null_byte` | covered | `SgxAttestationTests.CustomClaims` checks both forms of the claim names. The Rust helper's standalone empty-slice mutation has no managed helper counterpart. |
| `test_read_from_bytes` | not applicable | Tests advancing a Rust borrowed slice by reinterpreting a repr(C) struct with zerocopy. .NET parsers use explicit BinaryPrimitives reads. |
| `test_read_bytes` | not applicable | Asserts the output and remaining borrow after replacing a mutable Rust slice. The managed parsers use span slicing and explicit offsets. |

### `rust/attest/tests/hsm_enclave.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_hsm_enclave_happy_path` | covered | `NoiseTests.HsmMeasurement` checks the requested hash, the 80-byte reply, rejection of the alternate hash and the two 19-byte transport messages. |
| `test_hsm_enclave_codehash_mismatch` | covered | `NoiseTests.HsmMeasurement` checks the requested hash, the 80-byte reply, rejection of the alternate hash and the two 19-byte transport messages. |

## rust/keytrans

### `rust/keytrans/src/commitments.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_commit` | covered | `KeyTransparencyTests.Commitment` matches the four upstream key, value and digest combinations. |

### `rust/keytrans/src/guide.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_version_proof_guide` | covered | `TreeProofTests.GuidesProofSearch` checks both requested versions, bounds and the returned step. |
| `test_most_recent_proof_guide` | covered | `TreeProofTests.GuidesProofSearch` checks all four latest-version ranges and the returned step. |

### `rust/keytrans/src/implicit.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `direct_path_values` | covered | `TreeProofTests.BoundedMonitoringPath` exercises all nine inputs with the managed contract, which yields only the right-hand ancestors used for monitoring. |
| `parent_values` | ported | `TreeProofTests.ParentWithinTree` checks all eight in-range, truncated and out-of-range parent results. |
| `root_prop` | covered | `TreeProofTests.ImplicitTreeProperties` checks that the root lies within and covers the whole search range. |
| `frontier_prop` | covered | `TreeProofTests.ImplicitTreeProperties` checks bounded length, each entry in range and the final leaf. |
| `full_monitoring_path_prop` | covered | `TreeProofTests.ImplicitTreeProperties` checks the same path length bound for valid nodes. |
| `full_monitoring_path_rejects_entry_outside_range` | covered | `TreeProofTests.ImplicitTreeProperties` rejects positions before the start and at or above the size. |
| `next_monitor_prop` | covered | `TreeProofTests.ImplicitTreeProperties` checks the smallest pointer bounds for lists of one to seven entries. |
| `monitoring_path_rejects_node_outside_range` | covered | `TreeProofTests.MonitoringRejectsOutOfRangeNodes` checks the same exhaustive sweep. `MonitoringPaths` checks path `[3]` starting at position 2. |
| `next_monitor_returns_none_for_some_large_entries` | covered | `TreeProofTests.NextMonitorLargeEntries` checks each of the six original empty and large-position outcomes. |

### `rust/keytrans/src/lib.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `auditor_keys_new` | ported | `VerificationTests.AuditorKeyCount` uses the upstream seeds and checks zero, one and three keys. |
| `monitoring_data_try_from` | covered | `KeyTransparencyTests.StoredMonitoringBoundaries` checks all ten input combinations. |
| `account_data_accepts_well_formed_store` | covered | `KeyTransparencyTests.StoredAccountRootLength` accepts a persisted 32-byte root and restores the head. |
| `account_data_rejects_malformed_stored_root` | covered | `KeyTransparencyTests.StoredAccountRootLength` rejects empty, short and long stored roots. |
| `find_matching_works` | ported | `VerificationTests.MatchAuditorReplies` verifies configured keys are matched in reordered, extra and missing reply sets. `AuditorKeyCount` checks the managed empty configuration boundary at construction. |
| `monitoring_data_debug` | not applicable | Rust formats private monitoring data with a custom `Debug` trait that includes redacted suffixes. Managed monitoring state inherits the default type-name `ToString` and has no field formatter. |

### `rust/keytrans/src/log.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `test_math` | ported | `TreeProofTests.LogTreeTopology` checks the node navigation and verifies a six-to-eight consistency proof from the specified full subtrees. `BatchCopathLayouts` verifies both copath layouts. |
| `node_width_bounds` | ported | `TreeProofTests.LogTreeSizeBounds` applies every size to managed inclusion. It computes a root for nonempty supported sizes and rejects empty and oversized trees before traversal. Managed traversal takes leaf counts directly. |
| `root_bounds` | ported | `TreeProofTests.LogTreeSizeBounds` verifies roots for sizes one, five and the maximum, and rejects empty and oversized trees at the proof entry point. |
| `test_evaluate_batch_proof` | covered | `TreeProofTests.BatchInclusion` verifies the same six leaves, seven proof hashes and expected root. |
| `test_verify_consistency_proof` | covered | `TreeProofTests.VerifyConsistency` accepts the expected roots and rejects substituting either one for the other. |

### `rust/keytrans/src/verify.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `verify_timestamps_error` | ported | `VerificationTests.TreeHeadClockWindow` rejects signed timestamps one second beyond both operator and auditor limits. |
| `verify_timestamps_success` | ported | `VerificationTests.TreeHeadClockWindow` accepts current and near-limit signed timestamps using the service's operator and auditor limits. |
| `get_consistency_verifier_permutations` | ported | `VerificationTests.BaselineMetadata` checks all sixteen metadata combinations. Smaller baselines reach proof validation, where the fixture's placeholder proof is rejected. |
| `monitoring_data_update_with_real_data` | ported | `VerificationTests.AdvanceRecordedMonitoring` applies the 38 upstream counters and checks the new pointer and version. |
| `monitoring_data_update_success` | ported | `VerificationTests.AdvanceMonitoring` advances the pointer from 10 to 15 and the counter from 1 to 2. |
| `monitor_rejects_stored_position_at_or_past_tree_size` | ported | `VerificationTests.MonitorPositions` checks the initial position guard with position and size 10. |
| `monitor_rejects_entry_position_past_tree_size` | ported | `VerificationTests.MonitorPositions` rejects entry 2 in a tree of size 2. |
| `monitor_rejects_entry_position_before_stored_position` | ported | `VerificationTests.MonitorPositions` rejects entry 0 with stored position 2. |
| `monitor_accepts_valid_positions` | ported | `VerificationTests.MonitorPositions` confirms all three position pairs reach the subsequent proof checks. |
| `update_rejects_stored_position_at_or_past_tree_size` | ported | `VerificationTests.RejectMonitoringUpdate` rejects position 10 at size 10. |
| `update_rejects_pointer_past_tree_size` | ported | `VerificationTests.RejectMonitoringUpdate` rejects a stored pointer of 100 at size 4. |
| `monitoring_data_update_bad_version` | ported | `VerificationTests.RejectMonitoringUpdate` rejects counter 0 at ancestor 11 when pointer 10 stores counter 1. |
| `monitoring_data_update_unchanged` | ported | `VerificationTests.AdvanceMonitoring` preserves pointer 10 and counter 1 when no counters are reported. |
| `monitoring_data_update_inconsistent_versions` | ported | `VerificationTests.MergeMonitoringPointers` rejects converging mappings with counters 2 and 3. |
| `collect_ensuring_consistency` | ported | `VerificationTests.ReadCountersAndRetainDistinctPointers` preserves distinct mappings. `MergeMonitoringPointers` checks equal and unequal duplicates. `KeyTransparencyTests.MonitorEmpty` returns no mappings for an empty request. |
| `find_updated_mapping` | ported | `VerificationTests.AdvanceMonitoring` checks an empty update, multiple updates and an off-path update. `RejectMonitoringUpdate` checks a lower version on an ancestor. |
| `version_extractor_success` | ported | `VerificationTests.ReadCountersAndRetainDistinctPointers` advances through reported counters and preserves the pointer with no matching proof entry. |
| `version_extractor_bad_proof_step` | ported | `VerificationTests.MonitorStepRequiresPrefix` rejects a proof step without a prefix before reading its counter. |
| `frontier_only_version_increment_is_detected` | ported | `VerificationTests.FrontierReportsLatestVersion` exposes version 1 from frontier node 19 while advancing the pointer along the proven ancestor path. |
| `verify_full_tree_head_server_signature` | ported | `VerificationTests.OperatorSignature` checks valid, missing, wrong-key, unknown-auditor and extra operator signatures. |

### `rust/keytrans/src/vrf.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `string_to_point_is_some` | ported | `KeyTransparencyTests.DecodeVrfPoint` checks all six original encodings and acceptance outcomes. |
| `public_key_try_from` | ported | `KeyTransparencyTests.CanonicalVrfPublicKey` accepts the original canonical encoding and rejects the value above the field. |
| `test_encode_to_curve_try_and_increment` | ported | `KeyTransparencyTests.RfcVrfCurvePoint` checks the encoded point against all three upstream vectors. |
| `try_and_increment_terminates` | covered | `TreeProofTests.VrfEncodingTerminates` encodes 256 seeded inputs of the same key and message lengths. |
| `test_proof_to_hash` | covered | `KeyTransparencyTests.RfcVrfProof` compares the result for all three RFC vectors. |
| `test_proof_to_hash_fails` | ported | `KeyTransparencyTests.RfcVrfProof` rejects message `a` and a flipped bit at each of the 80 proof byte positions for all three vectors. |

## rust/message-backup

### `rust/message-backup/macros/src/lib.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `has_unknown_fields` | not applicable | Compares exact Rust syn token trees generated by a derive macro for struct fields and enum variants. The managed unknown-field visitor walks Google.Protobuf descriptors without this Rust compiler expansion. |

### `rust/message-backup/src/args.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `parse_hex_bytes` | covered | `BackupWireTests.HexArgumentValue` and `HexArgumentErrors` check all four original values and exact diagnostics. |

### `rust/message-backup/src/backup/account_data.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `account_data_custom_colors_ordering` | not applicable | Compares input-order-sensitive Rust Store vector equality through a test-only PartialEq implementation. Managed account comparisons expose canonical JSON. `BackupAccountPermutationTests.ComparableAccountData` checks that the same color entries serialize equally after reversal. |
| `valid_account_data` | ported | `BackupAccountPermutationTests.ValidAccountProjection` checks the retained account fields, username link, subscriber data, color and style, download settings, and platform-specific settings. |
| `with` | covered | `BackupAccountPermutationTests.AccountDataVariants` checks the upstream field mutations, including error reasons, absent optional settings, profile and username keys, platform settings, and username validation. |
| `avatar_url` | covered | `BackupAccountPermutationTests.AvatarUrl` checks the original ASCII, scheme, authority, user information, dot-segment and encoded path permutations. `BackupParityTests.AvatarUrlPath` checks the root rule through public validation. |

### `rust/message-backup/src/backup/call.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_individual_call` | ported | `BackupPollPaymentCallTests.IndividualCallFields` checks ID 33333, video, accepted, outgoing, start timestamp and read status. |
| `individual_call` | covered | `BackupPollPaymentCallTests.IndividualCallFields` rejects unknown type, state and direction, and the out-of-range start timestamp. |
| `valid_group_call` | ported | `BackupPollPaymentCallTests.GroupCallFields` checks absent call ID and starter, retained ringer ACI, accepted state, both timestamps and read status. |
| `group_call` | ported | `BackupPollPaymentCallTests.GroupCallParticipants` checks absent ringer, existing, missing and invalid recipients and deleted and PNI-only contacts. `GroupCallFields` checks unknown state and optional and out-of-range timestamps. |
| `valid_ad_hoc_call` | ported | `BackupPollPaymentCallTests.AdHocCallFields` checks ID 888888 and the timestamp and call-link recipient projection. |
| `ad_hoc_call` | covered | `BackupPollPaymentCallTests.AdHocCallFields` rejects unknown state, missing recipient, a contact, a deleted contact and an invalid timestamp. |
| `valid_call_link` | ported | `BackupPollPaymentCallTests.CallLinkFields` checks the root and admin keys, NONE restrictions, original expiration and empty name. |
| `call_link` | covered | `BackupPollPaymentCallTests.CallLinkFields` rejects a short root key, an empty present admin key and invalid expiration. It accepts a missing admin key and both unknown restriction representations. |

### `rust/message-backup/src/backup/chat/admin_deleted.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `admin_deleted_message` | ported | `BackupUpdatePayloadTests.AdminDeleted` checks self, contact and deleted-contact success and rejects the missing, group, call-link and release-notes recipients with the original error category and recipient ID. |
| `admin_deleted_message_success` | ported | `BackupUpdatePayloadTests.AdminDeleted` checks that the valid fixture projects the self recipient as the deleting admin. |

### `rust/message-backup/src/backup/chat/chat_style.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_chat_style` | covered | `BackupUpdatePayloadTests.ChatStyleFields` checks the gradient-aqua wallpaper, auto bubble color and dimming setting. |
| `valid_gradient` | ported | `BackupUpdatePayloadTests.CustomChatColorFields` verifies angle 123 and both ARGB/position pairs in canonical position order. |
| `valid_custom_chat_color` | ported | `BackupUpdatePayloadTests.CustomChatColorFields` checks key 333 and the retained ARGB value 0xFF123456. |
| `custom_color` | covered | `BackupUpdatePayloadTests.CustomChatColorFields` checks uneven counts, an empty gradient, extra stops, an out-of-range stop and a transparent solid. |
| `chat_style` | covered | `BackupUpdatePayloadTests.ChatStyleFields` checks absent wallpaper, absent bubble color, unknown color ID and presets, and valid and empty wallpaper photo pointers. |
| `custom_color_map_sorts_when_serializing` | covered | `BackupUpdatePayloadTests.CustomChatColorsSortById` verifies reversed insertion orders serialize identically and checks numeric key order. |
| `custom_color_map_rejects_duplicates` | covered | `BackupUpdatePayloadTests.CustomChatColorFields` rejects a repeated key 333 and checks the diagnostic. |
| `custom_color_map_rejects_id_zero` | covered | `BackupUpdatePayloadTests.CustomChatColorFields` rejects key zero and checks the diagnostic. |

### `rust/message-backup/src/backup/chat/contact_message.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_contact_message` | ported | `BackupUpdatePayloadTests.ContactMessageAttachments` checks the empty contact attachment projection and the original self reaction, timestamp and emoji. |
| `contact_message` | ported | `BackupUpdatePayloadTests.ContactMessageAttachments` checks all sixteen mutations, including absent and malformed attachments, avatar, contact fields, nicknames and ACI sizes. |

### `rust/message-backup/src/backup/chat/gift_badge.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_gift_badge` | ported | `BackupUpdatePayloadTests.GiftBadgePresentation` uses the upstream seeded receipt and checks redeemed state, version, proof bytes and points, serial, expiration and level. |
| `gift_badge` | covered | `BackupUpdatePayloadTests.GiftBadgePresentation` rejects an empty presentation on Redeemed and a nonempty presentation on Failed, and accepts an empty presentation on Failed. |

### `rust/message-backup/src/backup/chat/group.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `validate_field_value` | ported | `BackupUpdatePayloadTests.GroupUpdateFields` checks original count, ACI, service ID, invitee and access-level inputs, including the 17-byte PNI rejection and retained invitee identities. It passes the original unrestricted value of 123 through the duration field. |
| `group_invitation_revoked_update_error_is_legible` | ported | `BackupUpdatePayloadTests.OriginalGroupInvitationRevokedError` checks the exact standalone error with a present empty inviter ACI. |
| `group_member_added_inviter_table` | ported | `BackupUpdatePayloadTests.GroupUpdateInviter` checks all four original inviter and invitation states with the 16-byte 0xaa ACI and the exact error. `BackupParityTests.GroupUpdateProjection` checks exact canonical field order for member additions and expiration timer updates, as well as the migration unit variants. |
| `group_terminate_change_update` | ported | `BackupUpdatePayloadTests.GroupUpdateAccountId` checks the original absent, 16-byte 0xaa and present-empty updater ACIs and the default delete flag. |

### `rust/message-backup/src/backup/chat/link.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `link_preview` | ported | `BackupUpdatePayloadTests.LinkPreviews` checks all nine cases on the original Signal link, title, description, file-pointer and timestamp fixture. |

### `rust/message-backup/src/backup/chat/payment.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_payment_notification` | covered | `BackupPollPaymentCallTests.PaymentNotificationFields` compares the complete 123 MOB, zero fee and note projection with no details. |
| `payment_notification` | covered | `BackupPollPaymentCallTests.PaymentNotificationFields` checks the exact invalid amount and fee strings and preserves independent absence of each. |
| `valid_transaction` | ported | `BackupPollPaymentCallTests.PaymentTransaction` checks the initial status, exact original timestamp and block, block index 123, one key image and absent receipt and raw transaction. |
| `transaction` | ported | `BackupPollPaymentCallTests.PaymentTransaction` checks the exact oversized timestamp for both fields independently. |
| `invalid_transaction_identification` | ported | `BackupPollPaymentCallTests.PaymentTransaction` checks the empty identification and exact three-byte input for both fields, expecting the specific validation failures. |
| `parse_mob_amount` | covered | `BackupPollPaymentCallTests.MobileCoinAmount` checks all eight literal forms, preserves their spelling and reports invalid values. |

### `rust/message-backup/src/backup/chat/pinned.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `pin_message_update` | ported | `BackupUpdatePayloadTests.PinUpdate` checks both successful authors and all six invalid author or timestamp paths using the original timestamp and hard bound. |
| `pin_message_update_success` | ported | `BackupUpdatePayloadTests.PinUpdate` compares the retained Self author and exact target timestamp through the comparable update. |
| `pin_details` | ported | `BackupUpdatePayloadTests.PinExpiry` checks absent expiry, false never, invalid pin and expiry timestamps, and a one-millisecond reversal at the hard limit. |
| `pin_details_success` | ported | `BackupUpdatePayloadTests.PinExpiry` checks the original pin time and its concrete expiry one millisecond later. |
| `pin_details_concrete_expiration` | ported | `BackupUpdatePayloadTests.PinExpiry` checks that a default pin time and the original concrete expiry of 42 produce an At projection. |
| `pin_details_never_expires` | ported | `BackupUpdatePayloadTests.PinExpiry` checks that a default pin time and the true flag produce exactly Never. |

### `rust/message-backup/src/backup/chat/poll.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `poll_vote_success` | ported | `BackupPollPaymentCallTests.FullPollProjection` checks the original self voter identity and vote count 42. |
| `poll_vote` | ported | `BackupPollPaymentCallTests.PollVote` uses the original default vote count and checks all seven combinations of self, contact, invalid recipient kinds and absent ID. |
| `length_check` | ported | `BackupPollPaymentCallTests.PollGraphemeLength` checks the helper at limit ten with both bounds and all five original strings, including the repeated family emoji. |
| `poll_option_success` | ported | `BackupPollPaymentCallTests.FullPollProjection` checks the original test label, self voter and vote count 42. |
| `poll_option` | ported | `BackupPollPaymentCallTests.PollTextBounds` checks empty input and the original 1, 100 and 101-character boundaries through poll conversion. `FullPollProjection` checks a populated option. |
| `poll_option_non_unique_voters` | ported | `BackupPollPaymentCallTests.PollVariants` duplicates both self and contact in one option and checks both identifiers in the typed validation failure. The managed message lists them in input order. |
| `poll_success` | ported | `BackupPollPaymentCallTests.FullPollProjection` checks the exact question, multiple-answer flag, all four ordered options and votes, unfinished state and the original self reaction. |
| `poll` | ported | `BackupPollPaymentCallTests.PollVariants` checks every option count and reaction permutation and the cross-option self duplicate when multiple votes are disabled. `PollTextBounds` checks the four exact question boundaries. |
| `poll_terminate_success` | ported | `BackupPollPaymentCallTests.PollTerminationTimestamp` compares the complete original question and the timestamp verbatim. |
| `poll_terminate` | ported | `BackupPollPaymentCallTests.PollTerminationTimestamp` checks the valid result and first out-of-range timestamp. `PollTextBounds` checks all four exact question limits. |

### `rust/message-backup/src/backup/chat/quote.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `attachment` | ported | `BackupUpdatePayloadTests.QuoteAttachments` checks the original video MIME type, file name, minimal thumbnail and 16-byte client UUID, with all nine input mutations. |
| `quote` | ported | `BackupUpdatePayloadTests.QuoteFields` checks the target time, self author, original text, style range and complete attachment projection, plus the invalid, missing and limit cases. |
| `private_reply_descriptor` | ported | `BackupUpdatePayloadTests.QuoteFields` checks missing, unknown and valid group identifiers and verifies the exact retained group in a private reply. |

### `rust/message-backup/src/backup/chat/reactions.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_reaction` | ported | `BackupUpdatePayloadTests.ReactionFields` checks the retained original self identity, emoji and timestamp for sort order 3. |
| `reaction` | covered | `BackupUpdatePayloadTests.ReactionFields` rejects missing, group, deleted and PNI-only authors and invalid timestamps, checking the validation reason for each. |
| `duplicate_reactions_are_rejected` | ported | `BackupUpdatePayloadTests.ReactionFields` rejects two reactions from self. `ReactionsAcceptTiedRanks` accepts two distinct authors with the original tied rank. |
| `reactions_are_sorted_when_serialized` | ported | `BackupUpdatePayloadTests.ReactionsSerializeInOrder` verifies JSON equality after reversing the input order and rescaling ranks 10 and 20 to 100 and 200. It uses distinct authors because the managed parser enforces uniqueness. |

### `rust/message-backup/src/backup/chat/standard_message.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_standard_message` | ported | `BackupUpdatePayloadTests.StandardMessageFields` checks the original inline text range, quote, attachment, reaction, empty link previews and minimal long-text pointer. |
| `standard_message` | ported | `BackupUpdatePayloadTests.StandardMessageFields` drives the original six mutations, including 2,048 and 2,049 bytes with a long-text pointer and an ordinary attachment. |

### `rust/message-backup/src/backup/chat/sticker_message.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `sticker_message` | covered | `BackupUpdatePayloadTests.StickerMessageFields` accepts an empty reaction list and rejects an appended empty reaction with its emoji error. |

### `rust/message-backup/src/backup/chat/story_reply.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_story_reply_message` | ported | `BackupUpdatePayloadTests.StoryReplyFields` checks original text and monospace range, absent long-text pointer and the populated reaction. |
| `story_reply_message` | ported | `BackupUpdatePayloadTests.StoryReplyFields` checks all ten reply, long-text, emoji and reaction mutations with the original fixture data. |

### `rust/message-backup/src/backup/chat/text.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_text` | ported | `BackupUpdatePayloadTests.TextBodyRanges` checks the complete test message text with the original start, length and monospace effect. |
| `text` | ported | `BackupUpdatePayloadTests.TextBodyRanges` checks all six mutations including exact UTF-8 byte limit and overflow, absent effect without unknown fields, empty mention and the 16-byte reference ACI. |
| `ranges_are_sorted_when_serialized` | covered | `BackupUpdatePayloadTests.TextRangesSerializeInOrder` reverses the original monospace and bold ranges and compares the resulting JSON, including the first start offset. |

### `rust/message-backup/src/backup/chat/update_message.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `call_chat_update` | ported | `BackupUpdatePayloadTests.OriginalCallChatUpdate` checks all four original call cases with the exact reference payload, self ringer and maximum-ulong missing starter. |
| `chat_update_message_no_item` | ported | `BackupUpdatePayloadTests.OriginalEmptyChatUpdate` checks the exact empty-update error and distinction for no unknown fields. |
| `chat_update_message_item` | covered | `BackupUpdatePayloadTests.UpdateVariants` checks the original simple and timer payloads and the incomplete name, E.164, learned profile and missing pin author errors. `OriginalPinAndPollChatUpdates` checks the original self ID, timestamp, question and retained fields. |
| `test_session_switchover_validate_author` | covered | `BackupUpdatePayloadTests.SessionSwitchoverAuthor` checks the original E.164 and the exact behavior for Self and Release Notes. |
| `updates_for_every_chat` | covered | `BackupUpdatePayloadTests.BlockUpdateDestination` checks both blocked and unblocked updates in the five original chat categories, including contacts with and without ACI. |

### `rust/message-backup/src/backup/chat/view_once_message.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_view_once_message` | ported | `BackupUpdatePayloadTests.ViewOnceMessageFields` checks the original attachment UUID and minimal pointer, and the self reaction and timestamp. |
| `view_once_message` | ported | `BackupUpdatePayloadTests.ViewOnceMessageFields` checks the four original reaction, viewed and invalid attachment permutations. |

### `rust/message-backup/src/backup/chat/voice_message.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_voice_message` | ported | `BackupUpdatePayloadTests.VoiceMessageFields` checks original quote, reaction, and voice flag on the original attachment and UUID. |
| `voice_message` | ported | `BackupUpdatePayloadTests.VoiceMessageFields` checks the two reaction changes, absent quote, and zero and two attachment counts. |

### `rust/message-backup/src/backup/chat.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_chat` | ported | `BackupUpdatePayloadTests.OriginalValidChat` checks the reference contact, empty item list and all default chat projections. |
| `chat_notify_settings` | ported | `BackupUpdatePayloadTests.OriginalChatNotificationSettings` checks all 81 combinations of absent, true and false for the original group notification settings. |
| `chat` | ported | `BackupUpdatePayloadTests.OriginalChatFrame` validates every original chat mutation, including the precise recipient IDs, duplicate pin order 183324 and all legacy and current notification flag cases. |
| `valid_chat_item` | ported | `BackupUpdatePayloadTests.OriginalValidChatItem` checks incoming timestamps, missing revisions, 24-hour duration, exact pinned expiry, global order, sender ACI and the original standard message payload. |
| `chat_item` | ported | `BackupUpdatePayloadTests.OriginalChatItemFrame` checks the 27 original item mutations, including all recipient and timestamp failures, outgoing Pending and Failed, direction and revision precedence. |
| `expiring_message` | ported | `BackupUpdatePayloadTests.OriginalExpiringChatItem` checks all six source expiration offsets with the original five-hour gap between receiving and starting the backup. |
| `expiring_message_timer_not_started` | ported | `BackupUpdatePayloadTests.OriginalTimerNotStarted` checks the original 12- and 25-hour durations across both backup purposes and the takeout rejection. |
| `takeout_export_rejects_view_once_messages_with_attachment` | ported | `BackupUpdatePayloadTests.OriginalTakeoutViewOnce` checks the original takeout rejection with the reference attachment and reaction. |
| `takeout_export_allows_view_once_messages_without_attachment` | ported | `BackupUpdatePayloadTests.OriginalTakeoutViewOnce` checks the original takeout acceptance without attachment and preserves the reaction. |
| `expiration_start_without_duration` | ported | `BackupUpdatePayloadTests.OriginalExpirationStartAndDuration` removes the duration from the original item and checks its specific mismatch error. |
| `expiration_duration_without_start` | ported | `BackupUpdatePayloadTests.OriginalExpirationStartAndDuration` checks the same unread, read, outgoing Pending and outgoing Sent sequence with a 24-hour timer and absent start. |
| `outgoing_sends_are_sorted_when_serialized` | ported | `BackupUpdatePayloadTests.OriginalOutgoingStatusOrder` compares byte-identical direction JSON in both orders and checks both original statuses, including the sealed sender flag. |
| `validate_chat_recipient` | ported | `BackupUpdatePayloadTests.OriginalChatRecipient` checks all 12 reference destination, author and item combinations, including polls and poll termination in Release Notes. |
| `private_reply` | ported | `BackupUpdatePayloadTests.OriginalPrivateReply` checks all 20 reference quote cases, including known and unknown groups, wrong quoted authors, voice replies, revisions and a contact without an ACI. |

### `rust/message-backup/src/backup/chat_folder.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_chat_folder` | ported | `BackupUpdatePayloadTests.CustomChatFolders` checks the original name, ID, both filters and both defaults, no included recipients and the exact excluded contact. |
| `folder` | ported | `BackupUpdatePayloadTests.CustomChatFolders` checks all 19 upstream mutations including the previously missing explicit and repeated inclusion with default groups turned off. |
| `valid_all_folder` | covered | `BackupUpdatePayloadTests.AllChatsFolder` checks the All projection using the original allowed options and A2 ID. |
| `all_folder` | covered | `BackupUpdatePayloadTests.AllChatsFolder` checks all nine validation mutations including nonempty include and exclude lists with the original unknown ID. |

### `rust/message-backup/src/backup/favorite_sticker.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_favorite_sticker_list` | ported | `BackupUpdatePayloadTests.FavoriteStickerFields` checks the original ordered IDs 1 and 2, both with timestamp 1700000000000. |
| `empty_list_is_valid` | covered | `BackupUpdatePayloadTests.FavoriteStickerFields` accepts a default list and keeps zero stickers. |
| `sticker_count` | ported | `BackupUpdatePayloadTests.FavoriteStickerFields` checks the original 500 and 501 distinct sequential sticker IDs and the exact over-limit count. |
| `too_many_is_checked_before_stickers` | ported | `BackupUpdatePayloadTests.FavoriteStickerFields` uses 501 invalid duplicate stickers with empty pack IDs and checks the limit error occurs first. |
| `rejects_duplicate_sticker` | ported | `BackupUpdatePayloadTests.FavoriteStickerFields` adds sticker 1 again with a different pack key and checks the exact duplicate pack and sticker diagnostic. |
| `same_sticker_id_in_different_packs_is_not_a_duplicate` | ported | `BackupUpdatePayloadTests.FavoriteStickerFields` adds sticker 1 under the original 0x33-filled 16-byte pack ID and checks all three survive. |
| `invalid_sticker_reports_index` | ported | `BackupUpdatePayloadTests.FavoriteStickerFields` clears the second sticker's key and checks index 1 and its reason. |
| `favorite_sticker` | ported | `BackupUpdatePayloadTests.FavoriteStickerFields` checks all seven variants for ID, key, zero sticker ID and oversized time through the single-sticker validation path within the list. |

### `rust/message-backup/src/backup/file.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_locator_info` | ported | `BackupValidationTests.FileLocator` checks the exact plaintext hash, key, size, transit tuple, media CDN and local key. |
| `valid_locator_info_with_digest` | ported | `BackupValidationTests.FileLocator` checks the exact encrypted digest, key, size and transit tuple and absent media CDN and local key. |
| `locator_info` | ported | `BackupValidationTests.FileLocator` checks the original plaintext locator and its eleven field mutations with exact validation errors and accepted projections. |
| `locator_info_with_digest` | ported | `BackupValidationTests.FileLocator` checks the original digest locator and nine mutations, including both repeated missing-transit rows, bad key and each half of the transit pair. |
| `file_pointer` | ported | `BackupValidationTests.FilePointerFields` checks all 27 original optional-field, presence, size and duration permutations from the populated file pointer fixture. |

### `rust/message-backup/src/backup/notification_profile.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_notification_profile` | ported | `BackupUpdatePayloadTests.NotificationProfileFields` compares all original attributes, including profile ID, timestamps, schedule, weekday selection and original allowed contact. |
| `profile` | ported | `BackupUpdatePayloadTests.NotificationProfileFields` checks all twenty original mutations, including the variation-selector emoji, both clock fields, missing or duplicate days, exact member kinds and ID lengths. |

### `rust/message-backup/src/backup/recipient/group/members.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_member` | ported | `BackupGroupDistributionTests.GroupVariants` checks the original complete member fields and typed administrator role. |
| `member` | ported | `BackupGroupDistributionTests.GroupVariants` checks all seven original mutations of member ID, role and joined-at-version. |
| `valid_member_pending_profile_key` | ported | `BackupGroupDistributionTests.GroupVariants` checks all fields of the original invitee and inviter record. |
| `member_pending_profile_key` | ported | `BackupGroupDistributionTests.GroupVariants` checks all eleven original invitee, inviter, role and timestamp mutations. |
| `valid_member_pending_admin_approval` | ported | `BackupGroupDistributionTests.GroupVariants` checks the original requester ACI and timestamp. |
| `member_pending_admin_approval` | ported | `BackupGroupDistributionTests.GroupVariants` checks all three original requester and timestamp failures. |
| `valid_member_banned` | ported | `BackupGroupDistributionTests.GroupVariants` checks the original banned ACI and timestamp. |
| `member_banned` | ported | `BackupGroupDistributionTests.GroupVariants` checks all three original banned user and timestamp failures. |

### `rust/message-backup/src/backup/recipient/group.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_group` | ported | `BackupGroupDistributionTests.GroupVariants` checks the original fully populated group and all four member lists. |
| `group_data` | ported | `BackupGroupDistributionTests.GroupVariants` checks the original master key, story send mode and required snapshot permutations. |
| `group_snapshot` | ported | `BackupGroupDistributionTests.GroupVariants` checks the original title and description attribute variants, avatar URL, access control, disappearing timer and version. |
| `group_member_lists_sorted_when_serializing` | ported | `BackupGroupDistributionTests.OriginalGroupMemberOrdering` reverses each of four distinct member lists and compares the canonical string, including the sorted keys. |

### `rust/message-backup/src/backup/recipient.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `requires_destination` | ported | `BackupRecipientPermutationTests.OriginalMissingDestination` checks both an unset oneof and an unknown wire field 999. |
| `valid_destination_self` | ported | `BackupRecipientPermutationTests.OriginalSelfDestination` checks the original Self destination survives validation and storage. |
| `valid_destination_contact` | ported | `BackupRecipientPermutationTests.ContactFrame` checks every field and both public identity key components of the original populated contact. |
| `destination_contact` | ported | `BackupRecipientPermutationTests.ContactFrame` checks the original contact mutations across identifiers, timestamps, visibility and names, registration, and identity state. |
| `valid_destination_group` | ported | `BackupGroupDistributionTests.OriginalGroupDestination` compares the original root and group fields with populated snapshot. |
| `destination_group` | ported | `BackupGroupDistributionTests.OriginalGroupDestination` checks the missing snapshot and both original timestamp mutations. |
| `valid_distribution_list` | ported | `BackupGroupDistributionTests.DistributionVariants` checks every original retained list field and resolves both contact members. |
| `destination_distribution_list` | ported | `BackupGroupDistributionTests.DistributionVariants` checks all fifteen original variants of IDs, timestamps, oneof, privacy mode and member resolution. |

### `rust/message-backup/src/backup/serialize.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `can_serialize` | ported | `BackupUpdatePayloadTests.OriginalComparableSerialization` renders the original account and empty collections and compares the complete output with the upstream JSON fixture byte for byte after normalizing checkout line endings. It also checks the public completion rules reject a backup with no Self recipient. |
| `shuffled_chats_and_recipient_ids` | ported | `BackupUpdatePayloadTests.ComparableBackupOrder` checks byte-for-byte equality for the original two contacts, group, three chats and three messages after renumbering and reordering the non-message frames. |
| `shuffled_chat_item_frames_not_equal` | ported | `BackupUpdatePayloadTests.ComparableBackupOrder` reverses the two original chat item frames and checks that canonical JSON distinguishes their global order. |
| `favorite_stickers_are_serialized_in_canonical_order` | ported | `BackupUpdatePayloadTests.ComparableFavoriteStickerOrder` checks canonical timestamp and sticker-ID order, explicitly checks ascending pack-ID order for tied timestamps, and compares each input permutation. |

### `rust/message-backup/src/backup/sticker.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid_sticker_pack` | ported | `BackupUpdatePayloadTests.StickerPackKeys` checks the original pack ID and all 32 retained key bytes. |
| `sticker_pack` | ported | `BackupUpdatePayloadTests.StickerPackKeys` checks the original 45-byte and absent key failures against the same pack identifier. |
| `valid_message_sticker` | ported | `BackupUpdatePayloadTests.StickerMessageFields` checks the exact pack ID, key, sticker ID 9988, absent emoji and minimal file pointer. |
| `message_sticker` | ported | `BackupUpdatePayloadTests.StickerMessageFields` checks all seven original mutations for invalid and missing keys, unknown IDs, missing pointer and invalid pointer. |

### `rust/message-backup/src/backup/time.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `timestamp_accepted` | ported | `BackupUpdatePayloadTests.ReferenceTimestampUnits` checks the fixed date and contemporary clock timestamp are returned unchanged without warnings. |
| `timestamp_rejected` | ported | `BackupUpdatePayloadTests.ReferenceTimestampUnits` checks all four combinations of fixed and contemporary timestamps in seconds and microseconds, including exact diagnostic field, value and direction. |
| `timestamp_hard_error` | ported | `BackupUpdatePayloadTests.TimestampUnits` checks all three original oversized inputs for the exact typed validation failure and empty warning tracker. |

### `rust/message-backup/src/backup.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `rejects_duplicate_id` | ported | `BackupCompletionTests.FrameIdentity` checks duplicate recipient and chat frames in both backup modes and verifies the exact IDs in the errors. |
| `rejects_missing_foreign_key` | ported | `BackupCompletionTests.FrameIdentity` checks missing contact, chat and redirected author in the validation and comparable modes. |
| `rejects_multiple_account_data` | ported | `BackupCompletionTests.AccountAndSelfCompletion` adds the original populated account twice in both modes and checks the exact repeated-frame failure. |
| `rejects_missing_account_data` | ported | `BackupCompletionTests.AccountAndSelfCompletion` completes an empty backup in both modes and checks its missing-account error. |
| `rejects_missing_all_folder` | ported | `BackupUpdatePayloadTests.AllChatsFolderCompletion` uses the original custom-folder data and contact in both modes and checks the missing All Chats error. |
| `allows_lone_all_folder` | ported | `BackupUpdatePayloadTests.AllChatsFolderCompletion` completes with one original All Chats folder and the Self recipient in both modes. |
| `rejects_duplicate_all_folder` | ported | `BackupUpdatePayloadTests.AllChatsFolderCompletion` completes with two identical original All Chats folders and checks the duplicate error before Self validation. |
| `sticker_pack_same_id` | ported | `BackupUpdatePayloadTests.StickerPackConflicts` checks both repeated classes and both cross-class combinations with the original pack ID. |
| `sticker_pack_installed_and_hidden_checked_before_key` | ported | `BackupUpdatePayloadTests.StickerPackConflicts` checks both cross-class orders report the exact pack conflict before an empty key. |
| `accepts_distinct_installed_and_hidden_sticker_packs` | ported | `BackupCompletionTests.DistinctStickerPacks` checks both original pack identifiers and their keys survive in their respective lists. |
| `rejects_multiple_favorite_sticker_lists` | ported | `BackupCompletionTests.RepeatedFavoriteStickerList` checks a second empty favorite list fails after the populated two-entry list in both modes. |
| `chat_item_order` | ported | `BackupCompletionTests.GlobalChatItemOrder` interleaves two chats with the same original group recipient and checks global indices [0,2,4] and [1,3,5]. |
| `duplicate_contact_id` | ported | `BackupCompletionTests.ContactIdentifiers` checks each duplicate field across IDs 10 and 20 in both modes and compares the complete completion failure. |
| `duplicate_non_contact_recipient` | ported | `BackupCompletionTests.NonContactIdentifiers` checks all six duplicate destination kinds across IDs 10 and 20 in both modes, with exact error text. |
| `pni_matching_aci_is_okay` | ported | `BackupCompletionTests.ContactIdentifiers` checks the same UUID may appear in an ACI and PNI on different contacts, in both modes. |
| `missing_self` | ported | `BackupCompletionTests.AccountAndSelfCompletion` checks that completion fails when only the account is present and succeeds once the Self recipient arrives, in both modes. |
| `zero_recipient_id` | ported | `BackupCompletionTests.FrameIdentity` checks recipient ID zero fails in both modes and retains the precise recipient error. |
| `zero_chat_id` | ported | `BackupCompletionTests.FrameIdentity` checks chat ID zero fails in both modes with a registered recipient and the precise chat error. |

### `rust/message-backup/src/bin/validator/main.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `cli_parse_empty` | not applicable | Checks the Rust validator's Clap error for the missing positional `<FILE>` argument. The managed library has no validator executable or argv parser. |
| `cli_parse_no_keys_plaintext_binproto` | not applicable | Checks the Rust validator accepts a positional filename without any key flags and keeps the remote-backup default. Managed callers pass their stream and purpose directly. |
| `cli_parse_derive_keys` | not applicable | Checks the Rust validator parses its account entropy and ACI arguments into derived-key mode. `BackupWireTests.KeyVectors` checks the managed derivation APIs. |
| `cli_parse_derive_keys_with_metadata` | not applicable | Checks the Rust validator parses a metadata file path and account entropy while leaving the ACI and token flags absent. Managed callers supply backup metadata and key inputs through separate APIs. |
| `cli_parse_key_parts` | not applicable | Checks the Rust validator's `--hmac-key` and `--aes-key` argument group. Managed callers provide both raw components to a strongly typed constructor. |
| `cli_parse_key_parts_all_required` | not applicable | Checks the Rust CLI rejects an HMAC key with the required AES key flag omitted. The managed constructor requires both operands. |
| `cli_parse_derive_key_flags_conflict_with_key_parts_flags` | not applicable | Checks mutually exclusive command-line flags. The managed library exposes separate construction and derivation APIs. |
| `cli_parse_purpose` | not applicable | Checks nine aliases in the Rust command-line parser. The managed validator receives a typed `BackupPurpose`. |

### `rust/message-backup/src/frame/aes_read.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `aes_reader_round_trip` | covered | `BackupFrameTests.ContainerPayloadRoundTrip` checks empty input, alphabet, repeated 0xab and 1,024 sequential bytes through the authenticated container. |
| `aes_reader_inner_returns_pending` | not applicable | Rust sends 15, 1, 17 and 15 ciphertext bytes and polls for decrypted blocks before EOF. Managed `BackupContainer.Open` authenticates a complete buffer and has no observable intermediate ciphertext polls. `BackupFrameTests.ContainerSnapshotReadBoundaries` reads the same plaintext with different application buffer sizes. |
| `aes_reader_too_short` | covered | `BackupFrameTests.AuthenticatedContainerRejectsBadBlocks` checks a 10-byte short ciphertext with independently calculated authentication. |
| `into_inner` | not applicable | Checks extraction and cursor inspection of the Rust AES reader after partial consumption. Managed input is a span and its output is a decompression stream. |

### `rust/message-backup/src/frame/block_stream.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `empty` | not applicable | Rust polls a separate ciphertext block stream for immediate EOF. Managed `BackupContainer.Open` has no block stream and rejects an empty ciphertext body. |
| `multiple_blocks` | not applicable | Rust checks three emitted chunks with exact two-byte boundaries, including a ragged last chunk. The managed reader emits decompressed bytes without exposing such chunks. |
| `reader_returns_pending` | not applicable | Rust retains one byte from `abc` across `Pending`, completes a second block with `d` and emits `e` at EOF. The managed container receives all ciphertext at once. |
| `reader_returns_error` | not applicable | Injects a Rust ciphertext-stream I/O error after emitting a block. Managed container input is a span. `BackupFrameTests.FrameShortReadsAndIoError` checks source errors in the separate stream-based frame reader. |
| `exact_block_stream_valid` | not applicable | Asserts exact block items from the Rust `ExactBlockStream` adapter. Managed CBC receives the complete authenticated ciphertext and exposes decompressed bytes. |
| `exact_block_stream_ragged_block` | covered | `BackupFrameTests.AuthenticatedContainerRejectsBadBlocks` rejects authenticated ciphertext with a ragged final block. |
| `exact_block_stream_converts_error` | not applicable | Asserts generic conversion of a Rust source error into the wrapper's item error type. Managed authenticated ciphertext input is a span and has no item errors. |

### `rust/message-backup/src/frame/cbc.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `stream_empty` | not applicable | Asserts the Rust CBC transform emits no items for an empty source stream. Managed container decryption requires a padded ciphertext and exposes no raw CBC stream. |
| `stream_decrypts` | covered | `BackupFrameTests.ContainerPayloadRoundTrip` checks CBC decryption through the complete container, including payloads that span multiple ciphertext blocks. |
| `stream_passes_errors` | not applicable | Rust injects an unexpected EOF as an item after an AES block. Managed CBC receives a span. `BackupFrameTests.AuthenticatedContainerRejectsBadBlocks` checks an observable short-block failure. |

### `rust/message-backup/src/frame/forward_secrecy.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `valid` | ported | `BackupFrameTests.UpstreamContainerRoundTrip` accepts a modern header with both original pairs and zero IV before reading its authenticated payload. |
| `invalid` | covered | `BackupValidationTests.ForwardSecrecyMetadata` checks the four upstream missing-field and pair-count permutations plus an invalid IV. |

### `rust/message-backup/src/frame/mac_read.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `mac_read` | covered | `BackupFrameTests.UpstreamRawContainerErrors` verifies authentication of the upstream independently tagged bytes before rejecting truncated ciphertext. Managed container authentication consumes a snapshot rather than finalizing an incremental read adapter. |

### `rust/message-backup/src/frame/unpad.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `empty` | not applicable | Rust polls an empty `UnpadLast` source for no plaintext blocks. Managed .NET AES removes padding from an authenticated ciphertext and exposes no unpad iterator. |
| `single` | covered | `BackupFrameTests.ContainerPayloadRoundTrip` and `AuthenticatedContainerRejectsBadBlocks` check unpadded plaintext and rejection of incorrect block padding through the container. |
| `multiple` | covered | `BackupFrameTests.ContainerPayloadRoundTrip` checks the managed container preserves all preceding plaintext across multi-block decryptions. |
| `last_is_all_padding` | ported | `BackupFrameTests.ContainerWithFullPaddingBlock` authenticates and decrypts a container with a final AES block consisting entirely of PKCS#7 padding. |
| `empty_without_padding` | not applicable | Asserts a raw all-padding block emits no items from Rust's unpad stream. A managed container needs gzip data after CBC and has no raw plaintext block iterator. |

### `rust/message-backup/src/frame.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `frame_from_raw_too_short` | covered | `BackupFrameTests.InvalidContainerPrefix` checks a zero-byte container yields an unexpected EOF. |
| `frame_from_raw_invalid_hmac` | ported | `BackupFrameTests.UpstreamRawContainerErrors` rejects the original 16-byte body and all-zero tag under the upstream key. |
| `frame_failed_decrypt` | ported | `BackupFrameTests.UpstreamRawContainerErrors` authenticates the original 26-byte body and rejects the remaining 10-byte ciphertext. |
| `frame_round_trip` | ported | `BackupFrameTests.UpstreamContainerRoundTrip` checks the original plaintext in both layouts with and without the 55 bytes of gzip padding. `BackupFrameTests.GzipMember` checks footer validation and the first-member boundary. |
| `mismatched_hmac` | ported | `BackupFrameTests.CallerCannotSwapAuthenticatedContents` replaces the caller buffer with a second valid container and verifies reads retain the first authenticated payload in both padding cases. Managed authentication and decryption share a snapshot. |
| `invalid_start_of_file` | ported | `BackupFrameTests.InvalidContainerPrefix` checks all eight original prefixes, including the overflowing six-byte metadata length. |

### `rust/message-backup/src/json/exporter.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `export_frames_returns_empty_chunk_for_no_frames` | covered | `BackupExporterTests.EmptyAndSingleFrameBatches` checks an empty batch yields no results. |
| `export_frames_formats_frame_boundaries_correctly` | covered | `BackupExporterTests.EmptyAndSingleFrameBatches` checks the single self recipient frame renders one JSON object with no error. |
| `export_frames_handles_disappearing_messages` | ported | `BackupExporterTests.DisappearingFrameIsFiltered` checks the original disappearing message produces neither a line nor a validation error. |
| `export_frames_reports_validation_error_for_filtered_frame` | covered | `BackupExporterTests.DisappearingFrameIsFiltered` checks the original invalid disappearing frame stays filtered and reports an error when validation is on. |
| `export_frames_strips_view_once_attachment` | ported | `BackupExporterTests.RemovesAttachmentsAndDisappearingRevisions` exports the isolated view-once message and requires the attachment field to be absent. |
| `export_frames_filters_disappearing_revisions` | ported | `BackupExporterTests.RemovesAttachmentsAndDisappearingRevisions` exports the isolated revision fixture and checks that no disappearing revision remains. |
| `export_frames_with_unknown_fields` | covered | `BackupExporterTests.UnknownFieldsAndIndependentRenderingFailures` requires the exact call-link JSON and the original unknown field tag and path diagnostic. |
| `export_frames_reports_rendering_error_without_aborting_batch` | covered | `BackupExporterTests.UnknownFieldsAndIndependentRenderingFailures` checks enum value 50 produces the expected error and the following self recipient still renders. |
| `finish_returns_closing_chunk_without_validation` | covered | `BackupExporterTests.FinishWithoutFrames` checks successful finalization with validation disabled. |
| `finish_reports_validation_error_when_enabled` | covered | `BackupExporterTests.FinishWithoutFrames` checks a whole-backup completion error without frames. |
| `exporter_matches_known_output` | covered | `BackupWireTests.TakeoutCanonical` checks a line and no error for each canonical frame, successful completion and the entire expected JSONL. |

### `rust/message-backup/src/key.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `message_backup_key_known` | covered | `BackupWireTests.KeyVectors` checks both derived key components against the original forward secrecy fixture. |
| `message_backup_key_legacy` | covered | `BackupWireTests.KeyVectors` checks both legacy key components using the same account entropy and ACI without a token. |

### `rust/message-backup/src/padding.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `flush_interval_values` | covered | `BackupWireTests.FlushInterval` checks the same ten position and estimate combinations against upstream constants. |
| `flush_interval_is_monotone_and_clamped` | covered | `BackupSizingProperties.BlockIntervals` checks monotonicity and the limits at the original 97,003-byte steps. |
| `estimate_holds_a_fixed_interval_until_the_backup_crosses_it` | covered | `BackupSizingProperties.BlockIntervals` checks a fixed interval below the estimate and recomputation at and above it. |
| `the_unknown_length_interval_is_sqrt_2_larger` | covered | `BackupSizingProperties.BlockIntervals` checks the square-root-of-two ratio for the same three totals and tolerance. |
| `an_estimate_of_zero_is_no_estimate` | ported | `BackupSizingProperties.BlockIntervals` checks explicit zero and omitted estimates produce the same interval for 1,048,576 bytes. |
| `sigma_values` | ported | `BackupSizingProperties.PaddingScale` checks all four original scales through deterministic sampling, using a sample at the mean. |
| `padding_is_never_zero` | covered | `BackupSizingProperties.PaddingIsPositiveAndMinimumSizeIsEnforced` checks 100,000 seeded draws with the minimum block and a 10 MiB backup. |
| `padding_distribution_matches_sigma` | covered | `BackupSizingProperties.PaddingDistribution` checks the original sample count, expected mean, standard deviation and tolerances. |
| `padding_spreads_sizes` | covered | `BackupSizingProperties.PaddingSpreadsSizes` checks more than 20 distinct results in 25 seeded draws and excludes the unpadded length. |
| `minimum_backup_size_is_enforced` | covered | `BackupSizingProperties.PaddingIsPositiveAndMinimumSizeIsEnforced` checks 1,000 draws for all four original compressed sizes. |

### `rust/message-backup/src/parse.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `read_length_delimited_empty` | ported | `BackupWireTests.DelimitedRecords` checks an empty source immediately yields EOF. |
| `read_length_delimited_truncated` | ported | `BackupWireTests.DelimitedRecords` checks the same length of ten with exactly nine body bytes. |
| `read_length_delimited_huge_length_truncated` | covered | `BackupWireTests.LargeDelimitedRecords` checks the `uint.MaxValue` varint followed by no payload. |
| `read_length_delimited_larger_than_preallocation` | covered | `BackupWireTests.LargeDelimitedRecords` checks the original 0xab payload of three 64 KiB preallocation chunks plus one byte, and EOF. |
| `read_length_delimited_exceeds_max_len` | covered | `BackupFrameTests.ReadRecordMaximumLength` rejects `hello` with a four-byte limit before reading its body and accepts it at the five-byte limit. |
| `read_length_delimited_multiple_messages` | covered | `BackupFrameTests.ReadsConsecutiveUpstreamRecords` checks all three original messages and clean EOF. |
| `varint_read_with_empty_target_slice` | ported | `BackupFrameTests.ReadingLengthNeverUsesEmptyBuffer` reads the original two records and EOF on a source that forbids zero-length reads. |

### `rust/message-backup/src/scramble/randomize.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `randomize_url` | ported | `BackupWireTests.ScramblesUrl` checks all eight exact seeded outputs, including schemes, empty path components and UTF-8. |

### `rust/message-backup/src/unknown.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `no_extra_fields` | ported | `BackupWireTests.NoUnknownFieldsInKnownFixtures` checks the default and populated source, round trip and expanded-schema fixtures with the managed protobuf visitor. |
| `has_unknown_fields_top_level` | ported | `BackupWireTests.UnknownTopLevelTag` checks all 11 original extra-field mutations, exact tag numbers and empty root paths with the managed protobuf visitor. |
| `unknown_fields_in_nested_message` | ported | `BackupWireTests.UnknownFieldsInNestedMessage` checks tag 711 in repeated element 1 and unknown enum 3 inside the map value's oneof with both exact paths. |

### `rust/message-backup/tests/test_cases.rs`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `is_valid_json_proto` | covered | `MessageBackupInteropTests.ValidJsonProto` validates every original JSON protobuf fixture and verifies empty unknown-field lists using the managed library and official Node binding. |
| `can_serialize_json_proto` | covered | `MessageBackupInteropTests.ValidJsonProto` serializes every original valid JSON protobuf fixture into nonempty canonical JSON. |
| `serialized_account_settings_is_valid` | covered | `MessageBackupInteropTests.ComparableJson` compares the complete canonical JSON of the original binary fixture, allowing only checkout line-ending differences. |
| `scrambler_smoke_test` | covered | `BackupWireTests.ScrambledCanonical` scrambles the exact original canonical backup and compares the deterministic JSON to the upstream fixture. |
| `encrypted_proto_matches_source` | covered | `BackupWireTests.EncryptedMatchesSource` authenticates and decrypts both original containers and compares every protobuf field to the corresponding JSON source. |
| `encrypt_tool_can_encrypt` | ported | `MessageBackupInteropTests.ValidJsonProto` encrypts each original fixture in both container formats using IV bytes I and verifies validation succeeds with no unknown fields in the managed library and official Node binding. |
| `is_valid_encrypted_proto` | covered | `MessageBackupInteropTests.ContainerRoundTrip` checks both original encrypted files with the managed reader and the official Node binding and asserts zero unknown fields in each. It also checks the managed writer with the binding. |
| `invalid_jsonproto` | covered | `MessageBackupInteropTests.SemanticError` checks exact upstream validation error messages for all ten original invalid fixtures using both managed validation and the official binding. |

## Android src/test

### `Android src/test/java/org/signal/core/util/BuildSizeTreeTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `empty message has zero encoded size` | covered | `ProtobufSizeTreeTests.EmptyAndAbsentFields` compares the empty message to `DataMessage(0)`. |
| `string field shows utf8 byte size` | covered | `ProtobufSizeTreeTests.Utf8Bytes` checks `hello` with `DataMessage` as root and a five-byte body. |
| `multi-byte utf8 string shows correct byte size` | covered | `ProtobufSizeTreeTests.Utf8Bytes` checks the same emoji is four UTF-8 bytes. |
| `ByteString field shows raw byte size` | covered | `ProtobufSizeTreeTests.BytesField` checks the 100-byte profile key size. |
| `null and empty fields are omitted` | covered | `ProtobufSizeTreeTests.EmptyAndAbsentFields` requires the entire `hi` diagnostic to contain only the root and body. |
| `nested message field shows indented sub-tree` | covered | `ProtobufSizeTreeTests.NestedContentFields` checks the four-byte `test` body inside `Content` with the expected indentation. |
| `repeated message field shows count and total size with elements` | covered | `ProtobufSizeTreeTests.RepeatedMessageFields` checks both original body ranges, their payload sizes and list indices. |
| `deeply nested structure shows correct indentation` | ported | `ProtobufSizeTreeTests.NestedContentFields` checks the `hi` variant and depth of its 32-byte master key and 50-byte group change. |
| `encoded sizes match wire adapter` | ported | `ProtobufSizeTreeTests.NestedContentFields` checks `hello world` against the generated protobuf size at both message levels. |
| `multiple top-level fields are all included` | covered | `ProtobufSizeTreeTests.NestedContentFields` checks both `dataMessage` and the empty `pniSignatureMessage`. |
| `custom root name is used` | covered | `ProtobufSizeTreeTests.Utf8Bytes` checks `x` under the requested `MyCustomName` root. |

### `Android src/test/java/org/whispersystems/signalservice/api/crypto/AttachmentCipherStreamUtilTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `getCiphertextLength should return the correct length` | covered | `AttachmentCipherTests.CiphertextLengthSweep` compares real ciphertext size against the calculator at each plaintext length 0 through 1024. The deterministic IV and key exercise the same CBC length boundaries. |

### `Android src/test/java/org/whispersystems/signalservice/api/crypto/AttachmentCipherTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `attachment_encryptDecrypt_nonIncremental_encryptedDigest` | covered | `AttachmentCipherTests.RegularAttachment` reads and compares the complete one-MiB input without an incremental MAC, checking the encrypted digest alone. |
| `attachment_encryptDecrypt_nonIncremental_plaintextHash` | covered | `AttachmentCipherTests.RegularAttachment` reads and compares the complete one-MiB input without an incremental MAC, checking the plaintext SHA-256 alone. |
| `attachment_encryptDecrypt_nonIncremental_bothIntegrityChecks` | covered | `AttachmentCipherTests.RegularAttachment` reads and compares the complete one-MiB input without an incremental MAC, checking both integrity digests. |
| `attachment_encryptDecrypt_incremental_encryptedDigest` | covered | `AttachmentCipherTests.RegularAttachment` reads and compares the complete one-MiB input with the inferred 64 KiB incremental MAC, checking the encrypted digest alone. |
| `attachment_encryptDecrypt_incremental_plaintextHash` | covered | `AttachmentCipherTests.RegularAttachment` reads and compares the complete one-MiB input with the inferred 64 KiB incremental MAC, checking the plaintext SHA-256 alone. |
| `attachment_encryptDecrypt_incremental_bothIntegrityChecks` | covered | `AttachmentCipherTests.RegularAttachment` reads and compares the complete one-MiB input with the inferred 64 KiB incremental MAC, checking both integrity digests. |
| `attachment_encryptDecrypt_nonIncremental_manyFileSizes` | covered | `AttachmentCipherTests.LargeMediaBoundaries` reads and compares 100 seeded one-MiB-plus-offset payloads without an incremental MAC, enabling both integrity checks. |
| `attachment_encryptDecrypt_incremental_manyFileSizes` | covered | `AttachmentCipherTests.LargeMediaBoundaries` reads and compares 100 seeded one-MiB-plus-offset payloads with the inferred 64 KiB incremental MAC, enabling both integrity checks. |
| `attachment_encryptDecrypt_skipAll_manyFileSizes` | covered | `AttachmentCipherTests.LargeMediaBoundaries` authenticates and discards all 100 seeded payloads through Stream.Null and checks terminal EOF. The CLR Stream API consumes bytes through reads. |
| `attachment_encryptDecryptEmpty_nonIncremental` | covered | `AttachmentCipherTests.RegularAttachment` checks exact empty plaintext and encrypted digest without an incremental MAC. |
| `attachment_encryptDecryptEmpty_incremental` | covered | `AttachmentCipherTests.RegularAttachment` checks exact empty plaintext and encrypted digest with the inferred 64 KiB incremental MAC. |
| `attachment_decryptFailOnBadKey_nonIncremental` | ported | `AttachmentCipherTests.AuthenticationFailures` encrypts the one-MiB input without an incremental MAC, opens with an all-zero key and no incremental metadata, and checks the immediate attachment MAC failure. |
| `attachment_decryptFailOnBadKey_incremental` | ported | `AttachmentCipherTests.AuthenticationFailures` encrypts the one-MiB input with the inferred 64 KiB incremental MAC, opens with an all-zero key and no incremental metadata, and checks the immediate attachment MAC failure. |
| `attachment_decryptFailOnBadMac_nonIncremental` | ported | `AttachmentCipherTests.AuthenticationFailures` increments the last trailer byte without an incremental MAC and checks the named attachment MAC failure when opening. |
| `attachment_decryptFailOnBadMac_incremental` | ported | `AttachmentCipherTests.AuthenticationFailures` increments the last trailer byte with the inferred 64 KiB incremental MAC and checks the named final chunk MAC failure while draining. |
| `attachment_decryptFailOnBadEncryptedDigest_nonIncremental` | ported | `AttachmentCipherTests.AuthenticationFailures` supplies only an all-zero encrypted digest without an incremental MAC and checks the digest mismatch when opening. |
| `attachment_decryptFailOnBadEncryptedDigest_incremental` | ported | `AttachmentCipherTests.AuthenticationFailures` supplies only an all-zero encrypted digest with the inferred 64 KiB incremental MAC and checks the digest mismatch while draining. |
| `attachment_decryptFailOnBadPlaintextHash_nonIncremental` | ported | `AttachmentCipherTests.AuthenticationFailures` increments the original plaintext hash's first byte without an incremental MAC and checks the independent plaintext hash error after reading. |
| `attachment_decryptFailOnBadPlaintextHash_incremental` | ported | `AttachmentCipherTests.AuthenticationFailures` increments the original plaintext hash's first byte with the inferred 64 KiB incremental MAC and checks the independent plaintext hash error after reading. |
| `attachment_decryptFailOnBadIncrementalDigest` | ported | `AttachmentCipherTests.AuthenticationFailures` uses a same-length invalid MAC sequence with the valid encrypted digest and asserts the exact incremental MAC verification failure. |
| `archiveInnerAndOuterLayer_encryptDecryptEmpty` | covered | `AttachmentCipherTests.ArchivedAttachment` checks empty output with a padded inner and outer layer and no incremental MACs. |
| `archiveInnerAndOuterLayer_decryptFailOnBadKey_nonIncremental` | ported | `AttachmentCipherTests.WrongArchiveKey` uses the Gwen Stacy payload without an incremental MAC and checks that the original incorrect outer archive key fails immediately even with its unrelated plaintext digest. |
| `archiveInnerAndOuterLayer_decryptFailOnBadKey_incremental` | ported | `AttachmentCipherTests.WrongArchiveKey` uses the Gwen Stacy payload with the inferred 64 KiB incremental MAC and checks that the original incorrect outer archive key fails immediately even with its unrelated plaintext digest. |
| `archive_encryptDecrypt_nonIncremental` | ported | `AttachmentCipherTests.ArchivedAttachment` reads the inner attachment without an incremental MAC through the original unpadded service-side outer layer and compares the entire one-MiB plaintext. |
| `archive_encryptDecrypt_incremental` | ported | `AttachmentCipherTests.ArchivedAttachment` reads the inner attachment with the inferred 64 KiB incremental MAC through the original unpadded service-side outer layer and compares the entire one-MiB plaintext. |
| `archive_encryptDecrypt_nonIncremental_manyFileSizes` | ported | `AttachmentCipherTests.LargeMediaBoundaries` checks 100 seeded one-MiB-plus-offset payloads without an incremental MAC with the original unpadded outer layer. |
| `archive_encryptDecrypt_incremental_manyFileSizes` | ported | `AttachmentCipherTests.LargeMediaBoundaries` checks 100 seeded one-MiB-plus-offset payloads with the inferred 64 KiB incremental MAC with the original unpadded outer layer. |
| `archiveThumbnail_encryptDecrypt_manyFileSizes` | covered | `AttachmentCipherTests.LargeMediaBoundaries` checks exact 100 seeded large payloads and the retained thumbnail padding size and zero bytes through the unpadded outer layer. |
| `archiveEncryptDecrypt_decryptFailOnInnerBadMac` | ported | `AttachmentCipherTests.ArchivedCombinedMacFailure` matches the original damaged inner MAC, wrong outer key and encrypted digest in the plaintext hash field. `ArchivedMacFailure` independently proves inner MAC rejection with the correct outer key. |
| `archiveEncryptDecrypt_decryptFailOnOuterMac` | ported | `AttachmentCipherTests.ArchivedCombinedMacFailure` matches the original damaged outer MAC and wrong outer key. `ArchivedMacFailure` independently proves outer MAC rejection with the right keys. |
| `archiveThumbnailEncryptDecrypt_decryptFailOnInnerBadMac` | ported | `AttachmentCipherTests.ArchivedCombinedMacFailure` matches the original damaged inner MAC, wrong outer key and drained thumbnail. `ArchivedMacFailure` independently checks the inner MAC using the correct keys. |
| `archiveThumbnailEncryptDecrypt_decryptFailOnOuterMac` | ported | `AttachmentCipherTests.ArchivedCombinedMacFailure` matches the original damaged outer MAC and wrong outer key. `ArchivedMacFailure` independently checks the damaged outer MAC with the correct keys. |
| `sticker_encryptDecrypt` | ported | `AttachmentCipherTests.Sticker` checks the exact one-MiB plaintext under the derived pack key with no message padding. |
| `sticker_encryptDecryptEmpty` | covered | `AttachmentCipherTests.Sticker` checks the empty ciphertext payload round trip with the derived pack key. |
| `sticker_decryptFailOnBadKey` | ported | `AttachmentCipherTests.Sticker` checks an immediate attachment MAC error with an all-zero 32-byte pack key and the original padded one-MiB input. |
| `sticker_decryptFailOnBadMac` | ported | `AttachmentCipherTests.Sticker` increments the final MAC byte of the padded one-MiB payload and checks the immediate named MAC failure. |
| `outputStream_writeAfterFlush` | covered | `AttachmentCipherTests.OutputWriteSchedules` writes two one-MiB arrays separated by one flush, then compares the full concatenated plaintext. |
| `outputStream_flushMultipleTimes` | covered | `AttachmentCipherTests.OutputWriteSchedules` writes two one-MiB arrays separated by three flushes and checks the full decryption. |
| `outputStream_singleByteWrite` | covered | `AttachmentCipherTests.OutputWriteSchedules` writes a whole MiB a byte at a time and compares the plaintext. |
| `outputStream_mixedSingleByteAndArrayWrites` | covered | `AttachmentCipherTests.OutputWriteSchedules` writes the original 512-byte array and 512 individual bytes and checks the complete result. |
| `outputStream_singleByteWriteWithFlushes` | covered | `AttachmentCipherTests.OutputWriteSchedules` writes 256 bytes individually and flushes at original indexes 0, 64, 128 and 192. |

### `Android src/test/java/org/whispersystems/signalservice/api/crypto/DigestValidatingInputStreamTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `success - read byte by byte` | ported | `ValidatingStreamTests.DigestFixtures` reads the original greeting byte by byte and validates at EOF. |
| `success - read byte array` | ported | `ValidatingStreamTests.DigestFixtures` copies the complete original long greeting and checks the digest and EOF. |
| `success - read byte array with offset and length` | ported | `ValidatingStreamTests.DigestIncreasingOffsets` uses the original text, 1024-byte buffer and ten-byte reads into advancing offsets. |
| `success - empty data` | ported | `ValidatingStreamTests.DigestFixtures` verifies the empty input digest at its first EOF. |
| `success - alternative digest, md5` | ported | `ValidatingStreamTests.DigestFixtures` checks the same MD5 input and plaintext. |
| `success - multiple reads after close` | ported | `ValidatingStreamTests.DigestFixtures` checks the original repeated-read input and three single-byte EOF results before closing. |
| `failure - read byte by byte` | ported | `ValidatingStreamTests.DigestFixtures` rejects an all-zero SHA-256 digest on the EOF read in byte-by-byte mode. |
| `failure - read byte array` | ported | `ValidatingStreamTests.DigestFixtures` rejects the all-zero digest over the original bulk-read input. |

### `Android src/test/java/org/whispersystems/signalservice/api/crypto/MacValidatingInputStreamTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `success - simple byte array read` | ported | `ValidatingStreamTests.MacFixtures` reads the original greeting and trailing MAC in bulk. |
| `success - byte by byte` | ported | `ValidatingStreamTests.MacFixtures` returns the complete original greeting and trailer byte by byte. |
| `success - many different sizes` | ported | `ValidatingStreamTests.MacLargePayloadSweep` reads one hundred seeded inputs from the original 256 KiB to 2 MiB range. |
| `success - empty data` | ported | `ValidatingStreamTests.MacFixtures` verifies an input containing only the trailer for an empty payload. |
| `success - data exactly MAC length` | ported | `ValidatingStreamTests.MacPayloadMatchesTagLength` reads the original sequential 32-byte payload and its 32-byte tag. |
| `success - multiple reads after end of stream` | ported | `ValidatingStreamTests.MacFixtures` checks the original text and three repeated EOF reads. |
| `failure - invalid MAC` | ported | `ValidatingStreamTests.MacFailureDetails` verifies the original wrong-key diagnostic. |
| `failure - insufficient data for MAC` | ported | `ValidatingStreamTests.MacFailureDetails` checks the original 31-byte input and reports the expected and actual tag lengths. |

### `Android src/test/java/org/whispersystems/signalservice/api/crypto/ProfileCipherTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `testEncryptDecrypt` | covered | `ProfileCipherTests.EncryptedName` encrypts and decrypts the original embedded NUL at the 53-byte target size. |
| `testEmpty` | covered | `ProfileCipherTests.EncryptedName` round-trips the empty string with the original 26-byte target size. |
| `testStreams` | covered | `ProfileCipherTests.AvatarCiphertextCursor` checks construction at byte 28, the source cursor after every read and exact end position for 2,048-, 16- and 5-byte buffers in the production rolling reader. `ProfileCipherTests.AvatarStream` checks the exact avatar in all three buffer sizes through the authenticated public stream. |
| `testStreamBadAuthentication` | covered | `ProfileCipherTests.BadAvatarAuthentication` flips the same last byte and checks IOException before any plaintext is exposed. |
| `testEncryptLengthBucket1` | covered | `ProfileCipherTests.EncodedBuckets` uses Peter-NUL-Parker at padding 53 and checks exactly 108 Base64 characters. |
| `testEncryptLengthBucket2` | covered | `ProfileCipherTests.EncodedBuckets` uses Peter-NUL-Parker at padding 257 and checks exactly 380 Base64 characters. |
| `testTargetNameLength` | ported | `ProfileCipherTests.NameBucket` checks the exact 52-, 53- and 54-byte letter-and-digit inputs, and adds matching UTF-8 byte lengths with multibyte names. |

### `Android src/test/java/org/whispersystems/signalservice/api/crypto/SkippingOutputStreamTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `givenZeroToSkip_whenIWriteInt_thenIGetIntInOutput` | ported | `ValidatingStreamTests.SkippingWrites` writes byte 0 with no skip and requires output `00`. |
| `givenOneToSkip_whenIWriteIntTwice_thenIGetSecondIntInOutput` | ported | `ValidatingStreamTests.SkippingWrites` writes 0 and 1 while skipping one byte and requires output `01`. |
| `givenZeroToSkip_whenIWriteArray_thenIGetArrayInOutput` | ported | `ValidatingStreamTests.SkippingWrites` verifies all five bytes of the upstream array are returned. |
| `givenNonZeroToSkip_whenIWriteArray_thenIGetEndOfArrayInOutput` | ported | `ValidatingStreamTests.SkippingWrites` skips three of the five bytes and checks output `0405`. |
| `givenSkipGreaterThanByteArray_whenIWriteArray_thenIGetNoOutput` | ported | `ValidatingStreamTests.SkippingWrites` skips ten bytes against a five-byte write and requires empty output. |
| `givenZeroToSkip_whenIWriteArrayRange_thenIGetArrayRangeInOutput` | ported | `ValidatingStreamTests.SkippingWrites` checks offset 1 and length 3, with output `020304`. |
| `givenNonZeroToSkip_whenIWriteArrayRange_thenIGetEndOfArrayRangeInOutput` | ported | `ValidatingStreamTests.SkippingWrites` checks offset 3 and length 2 with one byte skipped. |
| `givenSkipGreaterThanByteArrayRange_whenIWriteArrayRange_thenIGetNoOutput` | ported | `ValidatingStreamTests.SkippingWrites` skips ten bytes against a two-byte ranged write and checks empty output. |
| `givenSkipGreaterThanByteArrayRange_whenIWriteArrayRangeTwice_thenIGetExpectedOutput` | ported | `ValidatingStreamTests.SkippingWrites` writes the two-byte range twice, skips three and checks output `05`. |

### `Android src/test/java/org/whispersystems/signalservice/api/donations/DonationsApiTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `createSubscriber attaches the Donation-Permit header` | covered | `DonationsApiTests.Endpoint` checks `CreateSubscriberAsync` forwards the supplied permit in the anonymous PUT request. |
| `putSubscription omits the Donation-Permit header` | covered | `DonationsApiTests.Endpoint` checks `PutSubscriptionAsync` sends only its content type and no permit. |
| `createStripeSubscriptionPaymentMethod attaches the Donation-Permit header when a permit is provided` | covered | `DonationsApiTests.Endpoint` verifies the supplied permit appears in the Stripe subscription payment-method request. |
| `createStripeOneTimePaymentIntent attaches the Donation-Permit header when a permit is provided` | covered | `DonationsApiTests.Endpoint` checks the supplied permit appears in the Stripe one-time intent request. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/DecryptedGroupUtil_apply_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_DecryptedGroupUtil_knows_about_all_fields_of_DecryptedGroupChange` | covered | `GroupsV2OperationsTests.SchemaInventory` checks the complete decrypted change field inventory through field 28 and separately lists storage-only fields. |
| `apply_revision` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` checks the original revision-only transition from nine to ten. |
| `apply_new_member` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` adds the second member after the first and compares the entire snapshot. |
| `apply_new_member_already_in_the_group` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` repeats the second member in a two-member group and verifies a single retained member entry. |
| `apply_new_member_already_in_the_group_by_uuid` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` replaces the profile key of an equal ACI while preserving both member positions. |
| `apply_remove_member` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` removes the first of two members and retains the other at revision 14. |
| `apply_remove_members` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` removes both original members and verifies the revision-14 empty group. |
| `apply_remove_members_not_found` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` keeps the existing member when the only requested removal is absent. |
| `apply_modify_member_role` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` promotes one member to administrator and demotes the other in the same revision. |
| `not_able_to_apply_modify_member_role_for_non_member` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` rejects an administrator role change for an absent member while another member is present. |
| `not_able_to_apply_modify_member_role_for_no_role` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` rejects a role action whose target exists and whose role was omitted. |
| `apply_modify_member_profile_keys` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` replaces the second member's profile key and retains the first member and member order. |
| `cant_apply_modify_member_profile_keys_if_member_not_in_group` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` rejects an update for a third ACI when two other members are present. |
| `apply_modify_admin_profile_keys` | ported | `DecryptedGroupChangeTests.AppliesExactMemberDeltas` sets only the profile key on the action and verifies the target retains its administrator role. |
| `apply_new_pending_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` adds an invitation and preserves the existing member. |
| `apply_new_pending_member_already_pending` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` replays the invitation and retains one pending record and the unchanged member. |
| `apply_new_pending_member_already_in_group` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` rejects an invitation to one of the two current members. |
| `remove_pending_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` removes an invitation using only its encrypted ID and leaves the existing member. |
| `cannot_remove_pending_member_if_not_in_group` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` ignores a removal with no matching ciphertext and leaves the existing member. |
| `promote_pending_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` promotes the invited member with its profile key and preserves the first member. |
| `cannot_promote_pending_member_if_not_in_group` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` rejects promotion of an absent administrator invitation. |
| `skip_promote_pending_member_by_direct_add` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` adds two previously invited members directly, removes their invitations and retains the third invitation. |
| `skip_promote_requesting_member_by_direct_add` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` adds two previously requesting members directly, removes their requests and retains the third request. |
| `title` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` replaces Old title with New title and checks the full revision-11 snapshot. |
| `description` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` replaces Old description with New Description and checks the whole snapshot. |
| `isAnnouncementGroup` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` changes Disabled to Enabled and preserves the rest of the snapshot. |
| `avatar` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` uses both original avatar strings and checks the replacement. |
| `timer` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` changes the duration from 100 to 2000 and checks the whole snapshot. |
| `attribute_access` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` changes only attribute access and preserves the member policy. |
| `membership_access` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` changes only membership access and preserves the attribute policy. |
| `change_both_access_levels` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` updates both original access policies within one revision. |
| `invite_link_access` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` updates unsatisfiable invite access to administrator and retains both other policies. |
| `apply_new_requesting_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` appends the second requesting member and checks the original order. |
| `apply_remove_requesting_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` removes the first of two requesting members and keeps the second. |
| `promote_requesting_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` promotes the original default and administrator roles with their profile keys and retains the third request. |
| `cannot_apply_promote_requesting_member_without_a_role` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` rejects an approval for an actual request with the role omitted. |
| `invite_link_password` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` checks replacement of all 16 password bytes. |
| `invite_link_password_not_changed` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` changes only the revision and keeps all 16 password bytes. |
| `apply_new_banned_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` adds the ban alongside the original member and checks the full snapshot. |
| `apply_new_banned_member_already_banned` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` repeats a ban without duplicating it or changing the existing member. |
| `remove_banned_member` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` removes the original ban and preserves the current member. |
| `promote_pending_member_pni_aci` | ported | `DecryptedGroupChangeTests.AppliesExactInvitationDeltas` uses the original matching stored PNI bytes and replaces the invitation with the complete promoted member. |
| `apply_modify_member_label` | ported | `DecryptedGroupChangeTests.AppliesExactMemberLabels` checks the original member, party emoji and Test Label in the entire revision-11 result. |
| `apply_modify_member_label_clear` | ported | `DecryptedGroupChangeTests.AppliesExactMemberLabels` clears both original label fields and leaves the rest of the member unchanged. |
| `apply_modify_member_label_for_non_member` | ported | `DecryptedGroupChangeTests.AppliesExactMemberLabels` rejects the exact separate non-member identifier with the original label text and emoji. |
| `apply_sets_member_label_access` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` applies member label access while retaining the two separate administrator policies. |
| `apply_terminate_group` | ported | `DecryptedGroupChangeTests.AppliesExactAttributeDeltas` sets termination on the original otherwise-empty revision-10 group. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/DecryptedGroupUtil_empty_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_GroupChangeField_knows_about_all_fields_of_DecryptedGroupChange` | covered | `GroupsV2OperationsTests.SchemaInventory` checks every decrypted change field number, with metadata and managed local fields explicitly accounted for. |
| `empty_change_set` | ported | `GroupsV2OperationsTests.EmptyGroupActions` checks an empty changed-field set for the default decrypted message. |
| `not_empty_with_add_member_field_3` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 3 alone and checks the named action and its visible classification. |
| `not_empty_with_delete_member_field_4` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 4 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_member_roles_field_5` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 5 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_profile_keys_field_6` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 6 alone and checks the named action and its silent classification. |
| `not_empty_with_add_pending_members_field_7` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 7 alone and checks the named action and its visible classification. |
| `not_empty_with_delete_pending_members_field_8` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 8 alone and checks the named action and its visible classification. |
| `not_empty_with_promote_delete_pending_members_field_9` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 9 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_title_field_10` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 10 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_avatar_field_11` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 11 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_disappearing_message_timer_field_12` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 12 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_attributes_field_13` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 13 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_member_access_field_14` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 14 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_add_from_invite_link_access_field_15` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 15 alone and checks the named action and its visible classification. |
| `not_empty_with_an_add_requesting_member_field_16` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 16 alone and checks the named action and its visible classification. |
| `not_empty_with_a_delete_requesting_member_field_17` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 17 alone and checks the named action and its visible classification. |
| `not_empty_with_a_promote_requesting_member_field_18` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 18 alone and checks the named action and its visible classification. |
| `not_empty_with_a_new_invite_link_password_19` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 19 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_description_field_20` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 20 alone and checks the named action and its visible classification. |
| `not_empty_with_modify_announcement_field_21` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 21 alone and checks the named action and its visible classification. |
| `not_empty_with_add_banned_member_field_22` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 22 alone and checks the named action and its silent classification. |
| `not_empty_with_delete_banned_member_field_23` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 23 alone and checks the named action and its visible classification. |
| `not_empty_with_promote_pending_pni_aci_members_field_24` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 24 alone and checks the named action and its visible classification. |
| `silent_with_modify_member_label_field_26` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 26 alone and checks the named action and its silent classification. |
| `not_empty_with_modify_member_label_access_field_27` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 27 alone and checks the named action and its visible classification. |
| `not_empty_with_terminate_group_field_28` | ported | `GroupsV2OperationsTests.IncludesGroupAction` sets decrypted field 28 alone and checks the named action and its visible classification. |
| `silent_with_profile_keys_and_banned_members` | ported | `DecryptedGroupChangeTests.SilentProfileKeyCombinations` requires profile keys plus new bans to be silent and nonempty. |
| `not_silent_with_profile_keys_and_new_members` | ported | `DecryptedGroupChangeTests.SilentProfileKeyCombinations` requires profile keys plus new members to be visible and nonempty. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/DecryptedGroupUtilTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `can_extract_editor_uuid_from_decrypted_group_change` | ported | `DecryptedGroupChangeTests.ExtractsPendingAndRemovedAcis` extracts the exact ACI from the change editor field. |
| `can_extract_uuid_from_decrypted_pending_member` | ported | `DecryptedGroupChangeTests.ExtractsPendingAndRemovedAcis` parses the pending member's exact ACI bytes. |
| `can_extract_uuid_from_bad_decrypted_pending_member` | ported | `DecryptedGroupChangeTests.ExtractsPendingAndRemovedAcis` returns null for the original malformed 18-byte representation. |
| `can_extract_uuids_for_all_pending_including_bad_entries` | ported | `DecryptedGroupChangeTests.ExtractsPendingAndRemovedAcis` preserves both ordered ACIs and substitutes the unknown ACI for the malformed one. |
| `can_extract_uuids_for_all_deleted_pending_excluding_bad_entries` | ported | `DecryptedGroupChangeTests.ExtractsPendingAndRemovedAcis` preserves both ordered removed invitation IDs and drops the malformed entry. |
| `can_extract_uuids_for_all_deleted_members_excluding_bad_entries` | ported | `DecryptedGroupChangeTests.ExtractsPendingAndRemovedAcis` preserves both ordered removed member IDs and drops the malformed entry. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupChangeReconstructTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_GroupChangeReconstruct_knows_about_all_fields_of_DecryptedGroup` | covered | `GroupsV2OperationsTests.SchemaInventory` checks all decrypted snapshot field numbers through 14 and identifies the additional storage fields. |
| `empty_to_empty` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` compares two empty snapshots and requires a wholly empty change. |
| `revision_set_to_the_target` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks the change from revision 10 to revision 20. |
| `title_change` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` reconstructs the exact single A-to-B title change. |
| `description_change` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` reconstructs the exact single A-to-B description change. |
| `announcement_group_change` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks the disabled-to-enabled delta. |
| `avatar_change` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` reconstructs the exact single A-to-B avatar change. |
| `timer_change` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks the timer replacement from 100 to 200. |
| `access_control_change_attributes` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks only the new administrator attribute policy. |
| `access_control_change_membership` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks only the new member membership policy. |
| `access_control_change_membership_and_attributes` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks both simultaneous policy changes. |
| `new_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks the complete addition of one member to an empty group. |
| `removed_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks the full change with the sole removed member. |
| `new_member_and_existing_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` adds the second member without duplicating the first in the delta. |
| `removed_member_and_remaining_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` returns only the removed ACI and preserves the remaining member. |
| `new_member_by_invite` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks the full promotion record after a pending invitation becomes a member. |
| `uninvited_member_by_invite` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks removal with the matching plain identifier and ciphertext. |
| `new_invite` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks the full added pending invitation. |
| `to_admin` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` changes only the role to administrator and checks the entire change. |
| `to_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` changes only the role to default and checks the entire change. |
| `profile_key_change_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` updates a profile key without changing the existing administrator role. |
| `new_invite_access` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks the administrator-to-unsatisfiable invite-link delta. |
| `new_requesting_members` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` returns the complete new request with its profile key. |
| `new_requesting_members_ignores_existing_by_uuid` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` ignores the altered profile key on the original request and emits only the second ACI. |
| `removed_requesting_members` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` reports the exact deleted requesting ACI. |
| `promote_requesting_members` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks the administrator approval retained by the upstream fixture's repeated builder assignments. The earlier request and approval assignments are overwritten in that fixture. |
| `new_invite_link_password` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks the complete replacement 16-byte invite-link password. |
| `new_banned_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks the complete new ban record. |
| `removed_banned_member` | ported | `DecryptedGroupChangeTests.ReconstructsExactMembershipDeltas` checks the complete removed ban record. |
| `member_label_change` | ported | `DecryptedGroupChangeTests.ReconstructsExactLabelDeltas` checks the exact ACI, party emoji and New Label text. |
| `member_label_clear` | ported | `DecryptedGroupChangeTests.ReconstructsExactLabelDeltas` clears the original label and party emoji on the same ACI. |
| `new_member_label_access` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks administrator-to-member label access in isolation. |
| `terminate_group` | ported | `DecryptedGroupChangeTests.ReconstructsExactAttributeDeltas` checks a single transition to a terminated group. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupChangeUtil_changeIsEmpty_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_GroupChangeUtil_knows_about_all_fields_of_GroupChange_Actions` | covered | `GroupsV2OperationsTests.SchemaInventory` checks encrypted action field numbers 1 through 28. |
| `empty_change_set` | ported | `GroupsV2OperationsTests.EmptyGroupActions` checks an empty default encrypted action message. |
| `not_empty_with_add_member_field_3` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 3 alone and verifies the change is nonempty. |
| `not_empty_with_delete_member_field_4` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 4 alone and verifies the change is nonempty. |
| `not_empty_with_modify_member_roles_field_5` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 5 alone and verifies the change is nonempty. |
| `not_empty_with_modify_profile_keys_field_6` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 6 alone and verifies the change is nonempty. |
| `not_empty_with_add_pending_members_field_7` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 7 alone and verifies the change is nonempty. |
| `not_empty_with_delete_pending_members_field_8` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 8 alone and verifies the change is nonempty. |
| `not_empty_with_promote_delete_pending_members_field_9` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 9 alone and verifies the change is nonempty. |
| `not_empty_with_modify_title_field_10` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 10 alone and verifies the change is nonempty. |
| `not_empty_with_modify_avatar_field_11` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 11 alone and verifies the change is nonempty. |
| `not_empty_with_modify_disappearing_message_timer_field_12` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 12 alone and verifies the change is nonempty. |
| `not_empty_with_modify_attributes_field_13` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 13 alone and verifies the change is nonempty. |
| `not_empty_with_modify_member_access_field_14` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 14 alone and verifies the change is nonempty. |
| `not_empty_with_modify_add_from_invite_link_field_15` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 15 alone and verifies the change is nonempty. |
| `not_empty_with_add_requesting_members_field_16` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 16 alone and verifies the change is nonempty. |
| `not_empty_with_delete_requesting_members_field_17` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 17 alone and verifies the change is nonempty. |
| `not_empty_with_promote_requesting_members_field_18` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 18 alone and verifies the change is nonempty. |
| `not_empty_with_promote_requesting_members_field_19` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 19 alone and verifies the change is nonempty. |
| `not_empty_with_modify_description_field_20` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 20 alone and verifies the change is nonempty. |
| `not_empty_with_modify_description_field_21` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 21 alone and verifies the change is nonempty. |
| `not_empty_with_add_banned_member_field_22` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 22 alone and verifies the change is nonempty. |
| `not_empty_with_delete_banned_member_field_23` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 23 alone and verifies the change is nonempty. |
| `not_empty_with_promote_pending_pni_aci_members_field_24` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 24 alone and verifies the change is nonempty. |
| `not_empty_with_modify_member_label_field_26` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 26 alone and verifies the change is nonempty. |
| `not_empty_with_modify_member_label_access_field_27` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 27 alone and verifies the change is nonempty. |
| `not_empty_with_terminate_group_field_28` | covered | `GroupsV2OperationsTests.IncludesGroupAction` sets encrypted action field 28 alone and verifies the change is nonempty. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupChangeUtil_resolveConflict_decryptedOnly_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_resolveConflict_knows_about_all_fields_of_DecryptedGroupChange` | covered | `GroupsV2OperationsTests.SchemaInventory` enumerates the corresponding generated descriptor and verifies the exact field numbers. |
| `ensure_resolveConflict_knows_about_all_fields_of_DecryptedGroup` | covered | `GroupsV2OperationsTests.SchemaInventory` enumerates the corresponding generated descriptor and verifies the exact field numbers. |
| `field_3__changes_to_add_existing_members_are_excluded` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` discards additions for members already present and keeps the middle addition. It compares the complete decrypted delta. |
| `field_4__changes_to_remove_missing_members_are_excluded` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps only the removal of the member present in the group. It compares the complete decrypted delta. |
| `field_4__delete_data_for_missing_members_is_excluded` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps delete-data for the retained member and removes it for the missing member. It compares the complete decrypted delta. |
| `field_5__role_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps both a promotion and a demotion. It compares the complete decrypted delta. |
| `field_5__unnecessary_role_changes_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps the only actual role change and removes identical or missing-member actions. It compares the complete decrypted delta. |
| `field_6__profile_key_changes` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps only the changed profile key in a four-action batch. It compares the complete decrypted delta. |
| `field_7__add_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps only the fresh invitation, discarding the full member and existing invite. It compares the complete decrypted delta. |
| `field_8__delete_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps the deletion for the existing invitation, preserving its ciphertext. It compares the complete decrypted delta. |
| `field_9__promote_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps the promotion for the existing invitation, preserving its presentation. It compares the complete decrypted delta. |
| `field_3_to_9__add_of_pending_member_converted_to_a_promote` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` rewrites an existing invitation's addition as a promotion with the original presentation. It compares the complete decrypted delta. |
| `field_10__title_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed title. It compares the complete decrypted delta. |
| `field_10__no_title_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged title. It compares the complete decrypted delta. |
| `field_11__avatar_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed avatar path. It compares the complete decrypted delta. |
| `field_11__no_avatar_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged avatar path. It compares the complete decrypted delta. |
| `field_12__timer_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed disappearing-message duration. It compares the complete decrypted delta. |
| `field_12__no_timer_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged disappearing-message duration. It compares the complete decrypted delta. |
| `field_13__attribute_access_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed attribute access. It compares the complete decrypted delta. |
| `field_13__no_attribute_access_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged attribute access. It compares the complete decrypted delta. |
| `field_14__membership_access_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed membership access. It compares the complete decrypted delta. |
| `field_14__no_membership_access_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged membership access. It compares the complete decrypted delta. |
| `field_15__no_membership_access_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged invite-link access. It compares the complete decrypted delta. |
| `field_16__changes_to_add_requesting_members_when_full_members_are_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` removes requests for existing full members and keeps the new request. It compares the complete decrypted delta. |
| `field_16__changes_to_add_requesting_members_when_pending_are_promoted` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` promotes both invitees in the original reverse order and keeps the new request. It compares the complete decrypted delta. |
| `field_17__changes_to_remove_missing_requesting_members_are_excluded` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps deletion of the existing request and removes deletions for missing requests. It compares the complete decrypted delta. |
| `field_18__promote_requesting_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps approval of the existing request and removes the full and missing member approvals. It compares the complete decrypted delta. |
| `field_19__password_change_is_kept` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed 16-byte invite-link password. It compares the complete decrypted delta. |
| `field_20__description_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed description. It compares the complete decrypted delta. |
| `field_20__no_description_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged description. It compares the complete decrypted delta. |
| `field_21__announcement_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps an announcement-mode change from disabled to enabled. It compares the complete decrypted delta. |
| `field_21__no_announcement_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged announcement mode. It compares the complete decrypted delta. |
| `field_22__add_banned_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` removes the existing ban and keeps both new bans in order. It compares the complete decrypted delta. |
| `field_23__delete_banned_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps removal of the existing ban and discards missing bans. It compares the complete decrypted delta. |
| `field_24__promote_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps the PNI-to-ACI promotion for the missing member and discards the promotion for a full member. It compares the complete decrypted delta. |
| `field_26__member_label_change_removed_when_same_as_group_state` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` removes a label matching existing text and emoji. It compares the complete decrypted delta. |
| `field_26__member_label_change_removed_when_member_not_in_group` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` removes a label targeting a missing member. It compares the complete decrypted delta. |
| `field_26__member_label_change_preserved_when_label_differs` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` keeps an actual label change. It compares the complete decrypted delta. |
| `field_27__member_label_access_change_preserved_when_differs_from_group_state` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps changed member-label access. It compares the complete decrypted delta. |
| `field_27__member_label_access_change_removed_when_same_as_group_state` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes unchanged member-label access. It compares the complete decrypted delta. |
| `field_28__terminate_group_preserved_when_group_not_terminated` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` keeps termination on a live group and preserves the revision. It compares the complete decrypted delta. |
| `field_28__terminate_group_removed_when_group_already_terminated` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` clears redundant termination and preserves the revision. It compares the complete decrypted delta. |
| `field_28__terminate_group_delete_data_preserved_when_group_not_terminated` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` keeps termination with membership clearing on a live group. It compares the complete decrypted delta. |
| `field_28__terminate_group_delete_data_removed_when_group_already_terminated` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` clears redundant termination and membership clearing on an already terminated group. It compares the complete decrypted delta. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupChangeUtil_resolveConflict_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_resolveConflict_knows_about_all_fields_of_DecryptedGroupChange` | covered | `GroupsV2OperationsTests.SchemaInventory` enumerates the corresponding generated descriptor and verifies the exact field numbers. |
| `ensure_resolveConflict_knows_about_all_fields_of_GroupChange` | covered | `GroupsV2OperationsTests.SchemaInventory` enumerates the corresponding generated descriptor and verifies the exact field numbers. |
| `ensure_resolveConflict_knows_about_all_fields_of_DecryptedGroup` | covered | `GroupsV2OperationsTests.SchemaInventory` enumerates the corresponding generated descriptor and verifies the exact field numbers. |
| `empty_actions` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` checks both conflict overloads preserve empty changes. |
| `field_3__changes_to_add_existing_members_are_excluded` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` discards additions for members already present and keeps the middle addition. It compares the complete wire action set. |
| `field_4__changes_to_remove_missing_members_are_excluded` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps only the removal of the member present in the group. It compares the complete wire action set. |
| `field_5__role_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps both a promotion and a demotion. It compares the complete wire action set. |
| `field_5__unnecessary_role_changes_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps the only actual role change and removes identical or missing-member actions. It compares the complete wire action set. |
| `field_6__profile_key_changes` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps only the changed profile key in a four-action batch. It compares the complete wire action set. |
| `field_7__add_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps only the fresh invitation, discarding the full member and existing invite. It compares the complete wire action set. |
| `field_8__delete_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps the deletion for the existing invitation, preserving its ciphertext. It compares the complete wire action set. |
| `field_9__promote_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` keeps the promotion for the existing invitation, preserving its presentation. It compares the complete wire action set. |
| `field_3_to_9__add_of_pending_member_converted_to_a_promote` | ported | `DecryptedGroupChangeTests.ReconcilesExactMemberConflicts` rewrites an existing invitation's addition as a promotion with the original presentation. It compares the complete wire action set. |
| `field_10__title_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed title. It compares the complete wire action set. |
| `field_10__no_title_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged title. It compares the complete wire action set. |
| `field_11__avatar_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed avatar path. It compares the complete wire action set. |
| `field_11__no_avatar_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged avatar path. It compares the complete wire action set. |
| `field_12__timer_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed disappearing-message duration. It compares the complete wire action set. |
| `field_12__no_timer_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged disappearing-message duration. It compares the complete wire action set. |
| `field_13__attribute_access_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed attribute access. It compares the complete wire action set. |
| `field_13__no_attribute_access_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged attribute access. It compares the complete wire action set. |
| `field_14__membership_access_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed membership access. It compares the complete wire action set. |
| `field_14__no_membership_access_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged membership access. It compares the complete wire action set. |
| `field_15__no_membership_access_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged invite-link access. It compares the complete wire action set. |
| `field_16__changes_to_add_requesting_members_when_full_members_are_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` removes requests for existing full members and keeps the new request. It compares the complete wire action set. |
| `field_16__changes_to_add_requesting_members_when_pending_are_promoted` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` promotes both invitees in the original reverse order and keeps the new request. It compares the complete wire action set. |
| `field_17__changes_to_remove_missing_requesting_members_are_excluded` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps deletion of the existing request and removes deletions for missing requests. It compares the complete wire action set. |
| `field_18__promote_requesting_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps approval of the existing request and removes the full and missing member approvals. It compares the complete wire action set. |
| `field_19__password_change_is_kept` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed 16-byte invite-link password. It compares the complete wire action set. |
| `field_20__description_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps the changed description. It compares the complete wire action set. |
| `field_20__no_description_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged description. It compares the complete wire action set. |
| `field_21__announcement_change_is_preserved` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps an announcement-mode change from disabled to enabled. It compares the complete wire action set. |
| `field_21__announcement_change_is_removed` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes the unchanged announcement mode. It compares the complete wire action set. |
| `field_22__add_banned_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` removes the existing ban and keeps both new bans in order. It compares the complete wire action set. |
| `field_23__delete_banned_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps removal of the existing ban and discards missing bans. It compares the complete wire action set. |
| `field_24__promote_pending_members` | ported | `DecryptedGroupChangeTests.ReconcilesExactRequestAndBanConflicts` keeps the PNI-to-ACI promotion for the missing member and discards the promotion for a full member. It compares the complete wire action set. |
| `field_26__member_label_change_removed_when_same_as_group_state` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` removes a label matching existing text and emoji. It compares the complete wire action set. |
| `field_26__member_label_change_preserved_when_differs_from_group_state` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` keeps an actual label change. It compares the complete wire action set. |
| `field_26__member_label_change_removed_when_member_not_in_group` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` removes a label targeting a missing member. It compares the complete wire action set. |
| `field_27__member_label_access_change_preserved_when_differs_from_group_state` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` keeps changed member-label access. It compares the complete wire action set. |
| `field_27__member_label_access_change_removed_when_same_as_group_state` | ported | `DecryptedGroupChangeTests.ReconcilesExactAttributeConflicts` removes unchanged member-label access. It compares the complete wire action set. |
| `field_28__terminate_group_preserved_when_group_not_terminated` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` keeps termination on a live group and preserves the revision. It compares the complete wire action set. |
| `field_28__terminate_group_removed_when_group_already_terminated` | ported | `DecryptedGroupChangeTests.ReconcilesExactLabelAndTerminationConflicts` clears redundant termination and preserves the revision. It compares the complete wire action set. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Operations_ban_Test.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `addBanToEmptyList` | ported | `GroupsV2OperationsTests.BanCapacity` adds one ban to an empty list with capacity 10 and compares the added identifier. |
| `addBanToPartialFullList` | ported | `GroupsV2OperationsTests.BanCapacity` adds one ban to a list of five with capacity 10 without deleting entries. |
| `addBanToFullList` | ported | `GroupsV2OperationsTests.BanCapacity` adds one ban to a full list and checks the exact oldest deletion. |
| `addMultipleBanToFullList` | ported | `GroupsV2OperationsTests.BanCapacity` adds two bans to a full list and checks the ordered oldest deletions. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Operations_decrypt_change_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_GroupV2Operations_decryptChange_knows_about_all_fields_of_DecryptedGroupChange` | covered | `GroupsV2OperationsTests.SchemaInventory` checks the entire decrypted scope, including the upstream field 28 and reserved high-numbered fields. |
| `cannot_decrypt_change_with_epoch_higher_than_known` | ported | `GroupsV2OperationsTests.SkipsUnsupportedTrustedEpoch` returns no change for a trusted empty envelope at the first unsupported epoch. |
| `can_pass_revision_through_encrypt_and_decrypt_methods` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` compares the complete revision-one projection and explicit editor. |
| `can_decrypt_member_additions_field3` | ported | `GroupsV2OperationsTests.DecryptsTrustedMemberAddition` checks the complete revision-10 addition with the exact editor, profile key, default role and join revision. |
| `can_decrypt_member_direct_join_field3` | ported | `GroupsV2OperationsTests.DecryptsTrustedMemberAddition` uses the direct-join credential factory and checks the full revision-10 result with the ACI editor. |
| `can_decrypt_member_additions_direct_to_admin_field3` | covered | `GroupsV2OperationsTests.DecryptsTrustedMemberAddition` covers the addition with the DEFAULT role. Despite its name, the upstream body is the same as the non-admin addition. |
| `cannot_decrypt_member_additions_with_bad_cipher_text_field3` | ported | `GroupsV2OperationsTests.RejectsMalformedMemberCiphertext` rejects a five-byte presentation in a trusted addition. |
| `can_decrypt_member_removals_field4` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` uses the removal factory and checks the ACI in the complete revision-10 result. |
| `cannot_decrypt_member_removals_with_bad_cipher_text_field4` | ported | `GroupsV2OperationsTests.RejectsMalformedMemberCiphertext` rejects a five-byte encrypted service ID in a trusted removal. |
| `can_decrypt_modify_member_action_role_to_admin_field5` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the complete role-change result for administrator. |
| `can_decrypt_modify_member_action_role_to_member_field5` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the complete role-change result for default member. |
| `can_decrypt_modify_member_profile_key_action_field6` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks a presentation-based revision-10 update with the exact key, member ID, unknown role and sentinel join revision. |
| `can_decrypt_member_invitations_field7` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` uses an uncredentialed candidate and checks the complete revision-13 result, including ciphertext, inviter ID and default role. |
| `can_decrypt_pending_member_removals_field8` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks both the plaintext and encrypted service IDs in the full removal result. |
| `can_decrypt_pending_member_removals_with_bad_cipher_text_field8` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` preserves the malformed 60-byte removal ciphertext and emits the sentinel ACI. |
| `can_decrypt_promote_pending_member_field9` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the credential-based invitation acceptance, key, member, role and sentinel revision. |
| `can_decrypt_title_field_10` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks the full projection of New title. |
| `can_decrypt_avatar_key_field_11` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks the full projection of New avatar. |
| `can_decrypt_timer_value_field_12` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks the full projection of duration 100. |
| `can_pass_through_new_attribute_access_rights_field_13` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks a complete change limited to member attribute access. |
| `can_pass_through_new_membership_rights_field_14` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks a complete change limited to administrator membership access. |
| `can_pass_through_new_add_by_invite_link_rights_field_15` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks a complete change limited to administrator invite-link access. |
| `can_pass_through_new_add_by_invite_link_rights_field_15_unsatisfiable` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks a complete change limited to unsatisfiable invite-link access. |
| `can_decrypt_member_requests_field16` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the credential-based revision-10 request, with the original no-timestamp projection. |
| `can_decrypt_member_requests_refusals_field17` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks revision 10 with both removal of the requesting member and a ban record. |
| `can_decrypt_promote_requesting_members_field18` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the complete revision-15 approval with the member's ACI and default role. |
| `can_pass_through_new_invite_link_password_field19` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks all 16 password bytes in the complete change projection. |
| `can_pass_through_new_description_field20` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks the full projection of New Description. |
| `can_pass_through_new_announcment_only_field21` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks a complete change limited to enabling announcements. |
| `can_decrypt_member_bans_field22` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the complete revision-13 ban including the banned ACI. |
| `can_decrypt_banned_member_removals_field23` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the complete revision-13 unban including the unbanned ACI. |
| `can_decrypt_promote_pending_pni_aci_member_field24` | ported | `GroupsV2OperationsTests.DecryptsPniPromotion` checks that the editor becomes the ACI after a PNI promotion and checks all retained fields and revision five. |
| `can_decrypt_modify_member_label_field26` | ported | `GroupsV2OperationsTests.DecryptsMembershipActions` checks the complete projection with Label Text and the fire emoji. |
| `member_label_text_is_treated_as_unset_on_decryption_error_field26` | ported | `GroupsV2OperationsTests.DecryptsInvalidSingleLabelField` uses the original eight malformed label bytes, leaves the emoji absent and checks that both decode to empty. |
| `member_label_emoji_is_treated_as_unset_on_decryption_error_field26` | ported | `GroupsV2OperationsTests.DecryptsInvalidSingleLabelField` uses the original eight malformed emoji bytes, leaves the text absent and checks that both decode to empty. |
| `can_pass_through_new_member_label_access_field_27` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks a complete change limited to administrator label access. |
| `can_pass_through_terminate_group_field_28` | ported | `GroupsV2OperationsTests.DecryptsSingleChangeFields` checks the full result of the original false clear-membership termination action. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Operations_decrypt_group_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_GroupOperations_knows_about_all_fields_of_Group` | covered | `GroupsV2OperationsTests.SchemaInventory` checks all 14 Group field numbers, including the upstream maximum. |
| `decrypt_title_field_2` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` decrypts the standalone Title! field. |
| `avatar_field_passed_through_3` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` passes through the standalone AvatarCdnKey. |
| `decrypt_message_timer_field_4` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` decrypts the standalone timer of 123. |
| `pass_through_access_control_field_5` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` checks the complete access proto with member, administrator and unsatisfiable policies. |
| `set_revision_field_6` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` passes through revision 99. |
| `decrypt_full_members_field_7` | covered | `GroupsV2OperationsTests.DecryptsGroupMemberCollections` checks both full members in order with the original roles, profile keys and revisions 4 and 7. |
| `decrypt_pending_members_field_8` | covered | `GroupsV2OperationsTests.DecryptsGroupMemberCollections` checks all three pending members in order, preserving each inviter, ciphertext, role and original timestamp. |
| `decrypt_requesting_members_field_9` | covered | `GroupsV2OperationsTests.DecryptsGroupMemberCollections` checks both requesting members in order, with distinct identities, profile keys and timestamps 5000 and 15000. |
| `pass_through_group_link_password_field_10` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` passes through all 16 password bytes. |
| `decrypt_description_field_11` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` decrypts the standalone Description! field. |
| `decrypt_announcements_field_12` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` checks enabled announcements on a group containing only that attribute. |
| `decrypt_banned_members_field_13` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` checks exactly one banned member and compares the entire default projection with its ACI. |
| `pass_through_terminated_field_14` | ported | `GroupsV2OperationsTests.DecryptsSingleGroupFields` checks a standalone termination flag. |

### `Android src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Operations_decrypt_groupJoinInfo_Test.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ensure_GroupOperations_knows_about_all_fields_of_Group` | covered | `GroupsV2OperationsTests.SchemaInventory` checks all eight GroupJoinInfo field numbers, including the upstream maximum. |
| `decrypt_title_field_2` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` decrypts the standalone Title! field. |
| `avatar_field_passed_through_3` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` preserves standalone AvatarCdnKey. |
| `member_count_passed_through_4` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` passes through standalone count 97. |
| `add_from_invite_link_access_control_passed_though_5_administrator` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` retains standalone administrator access. |
| `add_from_invite_link_access_control_passed_though_5_any` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` retains standalone any-member access. |
| `revision_passed_though_6` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` passes through standalone revision 11. |
| `pending_approval_passed_though_7_true` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` checks a separate pending approval value of true. |
| `pending_approval_passed_though_7_false` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` checks a separate pending approval value of false. |
| `decrypt_description_field_8` | ported | `GroupsV2OperationsTests.DecryptsSingleJoinFields` decrypts the standalone Description! field. |

### `Android src/test/java/org/whispersystems/signalservice/api/json/ConvertedModelJsonTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `preKeyState` | covered | `ConvertedModelJsonTests.LegacyPreKeyJson` compares the complete JSON request with the original four prekey sets, IDs and unpadded public key and signature strings. |
| `preKeyResponse` | ported | `ConvertedModelJsonTests.LegacyPreKeyJson` reads the exact one-device JSON, requires exactly one decoded bundle and checks the identity, device, registration and all three key fields. |
| `changePhoneNumberRequest` | covered | `ConvertedModelJsonTests.NumberChangeJson` checks all original JSON fields, key encodings, credentials, device IDs and registration ID. The managed model Base64-encodes the message bytes, while the Kotlin JSON fixture copies a preformatted string. |
| `signalServiceProfile` | covered | `ConvertedModelJsonTests.ProfileJson` uses the original JSON and checks the service UUID, payment bytes, unrestricted access, four named capability values and both badge fields. |
| `subscriptionsConfiguration` | covered | `ConvertedModelJsonTests.SubscriptionConfigurationAndIntentJson` compares both payment methods, the badge ID, free media duration and configured Play product. |
| `donationIntentResult` | covered | `ConvertedModelJsonTests.SubscriptionConfigurationAndIntentJson` decodes the exact Stripe intent identifier and client secret. |
| `identityCheckRequest` | covered | `ChatServiceEndpointTests.Endpoint` checks the complete elements request, original UUID and fingerprint computed from the fixture identity key. |
| `identityCheckResponse` | covered | `ChatServiceEndpointTests.Endpoint` decodes the one-element reply and confirms the returned identity key under the exact UUID. |
| `registrationLockFailure` | covered | `ConvertedModelJsonTests.RegistrationLockAndAuthorizationJson` checks the original 423 payload length and remaining duration, both credential usernames and missing SVR3 credentials. |
| `authCredentials` | covered | `ConvertedModelJsonTests.RegistrationLockAndAuthorizationJson` round-trips the exact username and password JSON and checks the computed Basic header. |
| `singleArgumentConstructorsBindByName` | covered | `ConvertedModelJsonTests.SingleFieldPaymentsJson` checks the exact Stripe client secret and derived ID. The receipt endpoint binds the original four-byte response value and reports a typed malformed-response failure when credential decoding fails. |

### `Android src/test/java/org/whispersystems/signalservice/api/kbs/MasterKeyTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `wrong_length_too_short` | covered | `SignalStorageTests.MasterKeyValueSemantics` rejects a 31-byte `SvrKey`. |
| `wrong_length_too_long` | covered | `SignalStorageTests.MasterKeyValueSemantics` rejects a 33-byte `SvrKey`. |
| `invalid_input_null` | covered | `SignalStorageTests.MasterKeyValueSemantics` rejects a null key using the managed argument error. |
| `equality` | covered | `SignalStorageTests.MasterKeyValueSemantics` checks equality and matching hashes for independent 32-byte arrays. |
| `in_equality` | ported | `SignalStorageTests.MasterKeyValueSemantics` checks inequality and distinct hashes after changing the first byte to one. |

### `Android src/test/java/org/whispersystems/signalservice/api/messages/EnvelopeContentValidatorTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `validate - ensure mismatched timestamps are marked invalid` | ported | `EnvelopeContentValidatorTests.DataAndEditBounds` rejects the data timestamp 12345 against envelope timestamp 1234. |
| `validate - ensure polls without a question are marked invalid` | ported | `EnvelopeContentValidatorTests.PollCreation` rejects an absent question in a poll with two options and an explicit allow-multiple setting. |
| `validate - ensure polls with a question exceeding 200 characters are marked invalid` | ported | `EnvelopeContentValidatorTests.PollCreation` rejects a 202-character question with two valid options. |
| `validate - ensure polls without at least two options are marked invalid` | ported | `EnvelopeContentValidatorTests.PollCreation` rejects a question with exactly one option. |
| `validate - ensure poll options that exceed 100 characters are marked invalid ` | ported | `EnvelopeContentValidatorTests.PollCreation` rejects a 101-character option alongside a valid second option. |
| `validate - ensure polls with a question of 200 multi-codepoint graphemes are marked valid` | ported | `EnvelopeContentValidatorTests.PollCreation` accepts a question of 200 joined family emoji graphemes. |
| `validate - ensure polls with a question exceeding 200 multi-codepoint graphemes are marked invalid` | ported | `EnvelopeContentValidatorTests.PollCreation` rejects a question of 201 joined family emoji graphemes. |
| `validate - ensure poll options of 100 multi-codepoint graphemes are marked valid` | ported | `EnvelopeContentValidatorTests.PollCreation` accepts the 100-flag option and the 100-combining-mark option in the same poll. |
| `validate - ensure poll options exceeding 100 multi-codepoint graphemes are marked invalid` | ported | `EnvelopeContentValidatorTests.PollCreation` rejects a 101-flag option. |
| `validate - ensure polls without an explicit allow multiple votes option are marked invalid ` | ported | `EnvelopeContentValidatorTests.PollCreation` rejects a poll with its allow-multiple field absent. |
| `validate - ensure poll terminate without timestamps are marked invalid ` | covered | `EnvelopeContentValidatorTests.PollTermination` rejects a poll termination without the target timestamp. |
| `validate - ensure poll votes without a valid aci are marked invalid` | ported | `EnvelopeContentValidatorTests.PollVote` rejects the three bytes `bad` in the vote author field. |
| `validate - plaintext content via envelope type with valid decryption error message is valid` | ported | `EnvelopeContentValidatorTests.PlaintextContent` accepts the sender-key decryption error report under the plaintext envelope type. |
| `validate - plaintext content via ciphertext message type (sealed sender) with valid decryption error message is valid` | ported | `EnvelopeContentValidatorTests.PlaintextContent` accepts the sender-key decryption error report in a sealed envelope whose ciphertext type is plaintext. |
| `validate - plaintext content via envelope type with unexpected DataMessage is invalid` | ported | `EnvelopeContentValidatorTests.PlaintextContent` rejects a matching-timestamp data message carried as plaintext. |
| `validate - plaintext content via ciphertext message type (sealed sender) with unexpected DataMessage is invalid` | ported | `EnvelopeContentValidatorTests.PlaintextContent` rejects a matching-timestamp data message carried as a sealed plaintext payload. |
| `validate - plaintext content via envelope type without DecryptionErrorMessage is invalid` | ported | `EnvelopeContentValidatorTests.PlaintextContent` rejects an empty plaintext envelope payload. |
| `validate - plaintext content via ciphertext message type (sealed sender) without DecryptionErrorMessage is invalid` | ported | `EnvelopeContentValidatorTests.PlaintextContent` rejects an empty sealed plaintext payload. |
| `validate - plaintext content with SyncMessage is invalid` | ported | `EnvelopeContentValidatorTests.PlaintextContent` rejects an empty sync message carried as plaintext. |
| `validate - regular encrypted message is not subject to plaintext validation` | ported | `EnvelopeContentValidatorTests.PlaintextContent` accepts a normal Double Ratchet data message with the matching timestamp. |
| `validate - ensure poll votes with too many option indexes are marked invalid` | ported | `EnvelopeContentValidatorTests.PollVote` rejects eleven zero option indexes with a valid target, timestamp and count. |
| `validate - ensure poll votes with max option indexes are marked valid` | ported | `EnvelopeContentValidatorTests.PollVote` accepts option indexes 0 through 9 with the original target, timestamp and count. |
| `validate - ensure pin messages without a valid aci are marked invalid` | ported | `EnvelopeContentValidatorTests.Pin` rejects the three bytes `bad` as the author of an otherwise valid 60-second pin. |
| `validate - ensure pin messages without a target timestamp are marked invalid` | ported | `EnvelopeContentValidatorTests.Pin` rejects a 60-second pin with no target timestamp. |
| `validate - ensure pin messages without a pin duration are marked invalid` | ported | `EnvelopeContentValidatorTests.Pin` rejects a pin with neither duration field. |
| `validate - ensure pin messages with pinDurationForever set to false but no seconds are marked invalid` | ported | `EnvelopeContentValidatorTests.Pin` rejects a pin that explicitly sets forever to false and omits the seconds. |
| `validate - ensure pin messages with a pin duration in seconds are marked valid` | ported | `EnvelopeContentValidatorTests.Pin` accepts a pin with the 60-second duration and valid author and timestamp. |
| `validate - ensure pin messages with pinDurationForever set to true are marked valid` | ported | `EnvelopeContentValidatorTests.Pin` accepts a pin with the forever flag and valid author and timestamp. |
| `validate - ensure quote body range mentions with invalid aci are marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the legacy mention `not-a-uuid` in a quote. |
| `validate - ensure quote body range mentions with valid aci are marked valid` | ported | `EnvelopeContentValidatorTests.Ranges` accepts a valid legacy ACI mention in the quote containing `hello`. |
| `validate - ensure quote body range with a negative start is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the unsigned wire representation of start -1 on a bold quote range. |
| `validate - ensure quote body range with a negative length is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the unsigned wire representation of length -2 on a bold quote range. |
| `validate - ensure quote body range extending past the end of the text is marked valid` | ported | `EnvelopeContentValidatorTests.Ranges` accepts the bold quote range starting at 3 with length 10 on `hello`. |
| `validate - ensure body range whose start plus length overflows is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects start 1 plus Int32.MaxValue in a mention on `hello`. |
| `validate - ensure body range extending past the end of the body is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects a bold range starting at 3 with length 10 on the short inline body. |
| `validate - ensure an attachment with an oversized audio wave form is marked invalid` | ported | `EnvelopeContentValidatorTests.Waveform` rejects the CDN-key attachment with 101 waveform bars. |
| `validate - ensure an attachment with a max size audio wave form is marked valid` | ported | `EnvelopeContentValidatorTests.Waveform` accepts the CDN-key attachment with 100 waveform bars. |
| `validate - ensure an edit message attachment with an oversized audio wave form is marked invalid` | ported | `EnvelopeContentValidatorTests.Waveform` rejects the CDN-key attachment with 101 waveform bars in an edit. |
| `validate - ensure body range extending past the end of the body is marked valid when a long text attachment is present` | ported | `EnvelopeContentValidatorTests.Ranges` accepts a range extending past `hello` when the plain-text attachment is present. |
| `validate - ensure body range with negative start is marked invalid even when a long text attachment is present` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the unsigned wire representation of start -1 even with the long-text attachment. |
| `validate - ensure body range that exactly covers the body is marked valid` | ported | `EnvelopeContentValidatorTests.Ranges` accepts the bold range [0,5) over `hello`. |
| `validate - ensure style body range missing start is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects a bold body range that supplies only the length. |
| `validate - ensure style body range missing length is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects a bold body range that supplies only the start. |
| `validate - ensure style body range with both start and length is marked valid` | ported | `EnvelopeContentValidatorTests.Ranges` accepts a bold body range with start 0 and length 1. |
| `validate - ensure quote style body range missing start is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects a bold quote range that supplies only the length. |
| `validate - ensure sync blocked with invalid string aci and empty binary list is marked invalid` | ported | `EnvelopeContentValidatorTests.BlockedList` rejects `not-a-uuid` in the legacy list while the binary list is empty. |
| `validate - ensure sync blocked with invalid binary aci and empty string list is marked invalid` | ported | `EnvelopeContentValidatorTests.BlockedList` rejects the three bytes `bad` in the binary list while the legacy list is empty. |
| `validate - ensure sync blocked with valid acis is marked valid` | ported | `EnvelopeContentValidatorTests.BlockedList` accepts the original remote ACI in the legacy list with an empty binary list. |
| `validate - ensure story body range with negative length is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the unsigned wire representation of length -3 in a bold story text range. |
| `validate - ensure story body range with negative start is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the unsigned wire representation of start -1 in a bold story text range. |
| `validate - ensure story body range extending past the end of the text is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the range starting at 2 with length 10 over text `abc`. |
| `validate - ensure story style body range missing length is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects a styled story range with an absent length. |
| `validate - ensure story body range that exactly covers the text is marked valid` | ported | `EnvelopeContentValidatorTests.Ranges` accepts the bold range [0,3) on the story text. |
| `validate - ensure story body range within the bounds of the file attachment caption is marked valid` | ported | `EnvelopeContentValidatorTests.Ranges` accepts the italic range [0,3) over a media caption of `abc`. |
| `validate - ensure story body range extending past the end of the file attachment caption is marked invalid` | ported | `EnvelopeContentValidatorTests.Ranges` rejects the range starting at 2 with length 10 over a media caption of `abc`. |
| `validate - ensure story context with a valid author but missing sentTimestamp is marked invalid` | ported | `EnvelopeContentValidatorTests.StoryContext` rejects a valid reaction with a story context missing the sent timestamp. |
| `validate - ensure story context with a valid author and sentTimestamp is marked valid` | ported | `EnvelopeContentValidatorTests.StoryContext` accepts a valid reaction with the original story author and sent timestamp 1000. |
| `validate - ensure edit message with mismatched nested timestamp is marked invalid` | ported | `EnvelopeContentValidatorTests.DataAndEditBounds` rejects an edit with nested timestamp 5678 and envelope timestamp 1234. |
| `validate - ensure edit message with missing nested timestamp is marked invalid` | ported | `EnvelopeContentValidatorTests.DataAndEditBounds` rejects an edit with an absent nested timestamp. |
| `validate - ensure edit message with nested timestamp matching the envelope is marked valid` | ported | `EnvelopeContentValidatorTests.DataAndEditBounds` accepts a matching nested timestamp in an edit targeting timestamp 1000. |
| `validate - ensure data message body of exactly 2048 bytes is marked valid` | ported | `EnvelopeContentValidatorTests.DataAndEditBounds` accepts a 2,048-byte ASCII inline body. |
| `validate - ensure data message body over 2048 bytes is marked invalid` | covered | `EnvelopeContentValidatorTests.DataAndEditBounds` rejects a 2,049-byte ASCII inline body. |
| `validate - ensure data message body over 2048 UTF-8 bytes is marked invalid` | covered | `EnvelopeContentValidatorTests.DataAndEditBounds` rejects 1,025 copies of a two-byte UTF-8 character. |
| `validate - ensure edit message body over 2048 bytes is marked invalid` | covered | `EnvelopeContentValidatorTests.DataAndEditBounds` rejects a 2,049-byte ASCII edit body. |
| `validate - ensure sync sent body over 2048 bytes is marked invalid` | covered | `EnvelopeContentValidatorTests.DataAndEditBounds` rejects a 2,049-byte sent body from the local source to the original destination. |
| `validate - ensure sync sent without a timestamp is marked invalid` | ported | `EnvelopeContentValidatorTests.SentTranscript` rejects a sent payload with destination and data timestamp but no sent timestamp. |
| `validate - ensure sync sent with a timestamp and valid destination is marked valid` | ported | `EnvelopeContentValidatorTests.DataAndEditBounds` accepts the sent payload with destination and both timestamps present. |
| `validate - ensure sync sent with story recipients but no story message and not a recipient update is marked invalid` | ported | `EnvelopeContentValidatorTests.SentTranscript` rejects story recipients without a story or recipient-update flag. |
| `validate - ensure sync sent story recipient update without a story message is marked valid` | ported | `EnvelopeContentValidatorTests.SentTranscript` accepts a recipient update with the original destination and reply setting without a story. |
| `validate - ensure sync sent story recipient with an invalid destination is marked invalid` | ported | `EnvelopeContentValidatorTests.SentTranscript` rejects `not-a-uuid` as the story recipient destination when a story is present. |
| `validate - ensure sync sent story recipient without isAllowedToReply is marked invalid` | ported | `EnvelopeContentValidatorTests.SentTranscript` rejects a valid story recipient with no reply-permission field when a story is present. |
| `validate - ensure sync read without a timestamp is marked invalid` | ported | `EnvelopeContentValidatorTests.ReadSync` rejects a read receipt with a valid legacy ACI and no timestamp. |
| `validate - ensure sync read with a valid aci and timestamp is marked valid` | ported | `EnvelopeContentValidatorTests.ReadSync` accepts a read receipt with the original legacy ACI and timestamp 1000. |
| `validate - ensure sync outgoing payment with mobileCoin missing required fields is marked invalid` | ported | `EnvelopeContentValidatorTests.PaymentSync` rejects the otherwise populated MobileCoin payment without a ledger block index. |
| `validate - ensure sync outgoing payment with all mobileCoin fields is marked valid` | ported | `EnvelopeContentValidatorTests.PaymentSync` accepts the original address, amounts, receipt and ledger block index. |
| `validate - ensure one-to-one call event with a malformed conversationId is marked invalid` | ported | `EnvelopeContentValidatorTests.CallEvent` rejects the one-to-one call with the three bytes `bad` as its conversation ID. |
| `validate - ensure one-to-one call event with a valid aci conversationId is marked valid` | ported | `EnvelopeContentValidatorTests.CallEvent` accepts the one-to-one call with the original ACI conversation ID and no timestamp. |
| `validate - ensure observed ad-hoc call event without a timestamp is marked invalid` | ported | `EnvelopeContentValidatorTests.CallEvent` rejects an incoming observed ad hoc call for the byte string `room` without a timestamp. |
| `validate - ensure observed ad-hoc call event with a timestamp is marked valid` | ported | `EnvelopeContentValidatorTests.CallEvent` accepts the incoming observed ad hoc call for `room` with timestamp 1000. |
| `validate - ensure call message hangup without a type is marked invalid` | ported | `EnvelopeContentValidatorTests.Hangup` rejects hangup ID 1 with no type. |
| `validate - ensure call message hangup with a type is marked valid` | ported | `EnvelopeContentValidatorTests.Hangup` accepts hangup ID 1 with HANGUP_NORMAL. |
| `validate - ensure call message without a hangup is marked valid` | ported | `EnvelopeContentValidatorTests.Hangup` accepts the busy call message with ID 1 and no hangup. |
| `validate - ensure a sync message with no source is marked invalid rather than throwing` | ported | `EnvelopeContentValidatorTests.ReadSync` rejects an empty sync payload from an envelope without a source. |

### `Android src/test/java/org/whispersystems/signalservice/api/messages/multidevice/DeviceContactsReaderTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `round trip - reads multiple contacts in order` | ported | `DeviceContactsTests.ContactOrder` reads all three original addresses in order and reaches end of input. |
| `round trip - preserves every field` | ported | `DeviceContactsTests.ContactRoundTrip` checks the complete field projection and reads the avatar payload. |
| `round trip - contact with only an e164` | ported | `DeviceContactsTests.SingleAddress` round-trips the E164 with no ACI. |
| `round trip - contact with only an aci` | ported | `DeviceContactsTests.SingleAddress` round-trips the ACI with no E164. |
| `round trip - zero expire timer and version read back as absent but zero inbox position is kept` | ported | `DeviceContactsTests.ContactRoundTrip` normalizes explicit zero timer and version to absent and retains zero inbox position. |
| `round trip - avatars of differing sizes stay aligned with their contacts` | ported | `DeviceContactsTests.DifferingAvatarSizes` checks the exact long and short avatars around the contact without an avatar. |
| `round trip - closing an avatar stream does not close the contacts stream` | ported | `DeviceContactsTests.AvatarAlignment` reads the next contact after closing the first avatar. |
| `round trip - skips an unread avatar` | ported | `DeviceContactsTests.AvatarAlignment` reads the next contact without consuming the first avatar. |
| `round trip - skips the rest of a partially read avatar` | ported | `DeviceContactsTests.AvatarAlignment` leaves a partial avatar and checks the next contact is still aligned. |
| `wire - parses a legacy string aci` | ported | `DeviceContactsTests.WireAddresses` parses the legacy ACI string with no numeric fallback. |
| `wire - prefers the binary aci over the string aci` | ported | `DeviceContactsTests.WireAddresses` uses the binary ACI when both encode different identities. |
| `wire - an unparseable aci falls back to the e164` | ported | `DeviceContactsTests.WireAddresses` retains the E164 and omits the unparseable ACI. |
| `wire - an all-zero aci is treated as absent and falls back to the e164` | ported | `DeviceContactsTests.WireAddresses` retains the E164 and omits the all-zero ACI. |
| `wire - a contact with no address is skipped and counted` | ported | `DeviceContactsTests.WireAddresses` skips the addressless contact and checks the skip count. |
| `wire - a contact with an unparseable aci and no e164 is skipped and counted` | ported | `DeviceContactsTests.WireAddresses` skips a contact with only an unparseable ACI and checks the count. |
| `wire - a skipped contact's avatar is skipped with it` | ported | `DeviceContactsTests.WireAddresses` consumes the skipped contact's raw avatar before parsing the next record. |
| `wire - zero expire timer is treated as absent but zero inbox position is kept` | ported | `DeviceContactsTests.WireTimers` maps an explicit zero timer to absent and retains a zero inbox position. |
| `wire - positive expire timer and version are kept` | ported | `DeviceContactsTests.WireTimers` checks both positive timer and version from the framed record. |
| `wire - avatar without a content type defaults to image wildcard` | ported | `DeviceContactsTests.AvatarContentType` checks the image wildcard and the three original payload bytes. |
| `wire - avatar with a content type keeps it` | ported | `DeviceContactsTests.AvatarContentType` checks the original JPEG content type and payload bytes. |
| `wire - avatar message without a length means no avatar` | ported | `DeviceContactsTests.WireAvatarPresence` distinguishes missing length from length zero and reaches end of input. |
| `wire - zero length avatar is present and empty` | ported | `DeviceContactsTests.WireAvatarPresence` keeps the zero-length stream and verifies immediate EOF. |
| `wire - empty input yields no contacts` | ported | `DeviceContactsTests.RecordFraming` enumerates an empty stream without a record. |
| `wire - record lengths above 127 use multi-byte varints` | ported | `DeviceContactsTests.MultiByteRecordLength` reads the 300-byte name with the original multibyte prefix. |
| `wire - unknown proto fields are ignored` | ported | `DeviceContactsTests.UnknownFields` uses unknown protobuf field 99 and checks the retained address and name. |
| `malformed - garbage contact details fail the read with an IOException` | covered | `DeviceContactsTests.MalformedMiddleRecord` rejects the original four FF bytes as an InvalidProtocolBufferException between valid records. `RecordFraming` also rejects a single-record malformed protobuf. |
| `malformed - a varint truncated by end of input fails the read` | ported | `DeviceContactsTests.OriginalLengthFailures` detects EOF during the varint prefix. |
| `malformed - contact details truncated by end of input fail the read` | ported | `DeviceContactsTests.OriginalLengthFailures` detects EOF during the declared contact payload. |
| `malformed - an avatar truncated by end of input fails the read after the avatar is consumed` | ported | `DeviceContactsTests.TruncatedAvatar` detects a short payload while consuming the avatar. |
| `malformed - an avatar truncated by end of input fails the read even if left unread` | ported | `DeviceContactsTests.TruncatedAvatar` detects a short payload while advancing past the unread avatar. |
| `malformed - an out of range contact details length fails the read` | ported | `DeviceContactsTests.OriginalLengthFailures` rejects each original out-of-range length with the managed invalid-data error. |
| `malformed - an avatar length above the int range fails the read` | ported | `DeviceContactsTests.AvatarLength` rejects the oversized unsigned avatar length before a stream is exposed. |
| `malformed - a record with no address does not stop later good records` | ported | `DeviceContactsTests.MalformedMiddleRecord` retains both valid neighbors and increments the missing-address count. |
| `malformed - a record that does not decode stops the read before later good records` | ported | `DeviceContactsTests.MalformedMiddleRecord` checks the first good record and fails on the original malformed middle record. |
| `write - the avatar length on the wire is the byte count actually read, not the declared length` | ported | `DeviceContactsTests.WriterAvatarLengthUsesData` checks the actual wire header length and the payload independently of the caller's declared size. |
| `write - an empty avatar is omitted and its stream is still closed` | ported | `DeviceContactsTests.AvatarLength` checks that the empty avatar is omitted and closes its stream. |

### `Android src/test/java/org/whispersystems/signalservice/api/NetworkResultTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `generic success` | ported | `NetworkResultTests.FetchClassification` captures a successful value. |
| `generic non-successful status code` | ported | `NetworkResultTests.FetchClassification` checks the same status exception, code 404 and body text. |
| `generic network error` | ported | `NetworkResultTests.FetchClassification` checks the same transport exception and the NetworkError result type. |
| `generic application error` | ported | `NetworkResultTests.FetchClassification` checks that the fetch adapter returns the same application exception as an ApplicationError. |
| `then - generic` | ported | `NetworkResultTests.MapAndThenRespectSuccess` chains a successful 1 into a successful 2. |
| `then - doesn't run on error` | ported | `NetworkResultTests.MapAndThenRespectSuccess` preserves the original application exception without invoking the next operation. |
| `map - generic` | ported | `NetworkResultTests.MapAndThenRespectSuccess` maps a successful 1 to 2. |
| `map - doesn't run on error` | ported | `NetworkResultTests.MapAndThenRespectSuccess` preserves the original application exception without invoking the mapper. |
| `runIfSuccessful - doesn't run on error` | ported | `NetworkResultTests.SuccessObservation` checks that the callback does not run on the application error. |
| `runIfSuccessful - runs on success` | ported | `NetworkResultTests.SuccessObservation` checks that the callback runs on success. |
| `runIfSuccessful - runs before error` | ported | `NetworkResultTests.SuccessObservation` checks that the success callback runs before the later application error. |
| `runOnStatusCodeError - simple call` | ported | `NetworkResultTests.ErrorObservation` observes the original status exception when the handler is attached to the completed failure. |
| `runOnStatusCodeError - ensure only called once` | ported | `NetworkResultTests.ErrorObservation` checks the status observer runs once through map, then and another map. |
| `runOnStatusCodeError - called when placed before a failing then` | ported | `NetworkResultTests.ErrorObservation` observes the status error after registration on a success and one failing operation. |
| `runOnStatusCodeError - called when placed two spots before a failing then` | ported | `NetworkResultTests.ErrorObservation` observes the status error after registration on a success, an intermediate success and a failing operation. |
| `runOnStatusCodeError - should not be called for successful results` | ported | `NetworkResultTests.OtherOutcomesDoNotInvokeObserver` leaves successful, network and the other error category free of status callbacks. |
| `runOnApplicationError - simple call` | ported | `NetworkResultTests.ErrorObservation` observes the original application exception when the handler is attached to the completed failure. |
| `runOnApplicationError - ensure only called once` | ported | `NetworkResultTests.ErrorObservation` checks the application observer runs once through map, then and another map. |
| `runOnApplicationError - called when placed before a failing then` | ported | `NetworkResultTests.ErrorObservation` observes the application error after registration on a success and one failing operation. |
| `runOnApplicationError - called when placed two spots before a failing then` | ported | `NetworkResultTests.ErrorObservation` observes the application error after registration on a success, an intermediate success and a failing operation. |
| `runOnApplicationError - should not be called for successful results` | ported | `NetworkResultTests.OtherOutcomesDoNotInvokeObserver` leaves successful, network and the other error category free of application callbacks. |

### `Android src/test/java/org/whispersystems/signalservice/api/payments/FiatFormatterTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `givenAFiatCurrency_whenIFormatWithDefaultOptions_thenIExpectADefaultFormattedString` | covered | `MobileCoinTests.FormatsFiat` checks $100.00 in en-US. |
| `givenANegative_whenIFormatWithAlwaysPositive_thenIExpectPositive` | covered | `MobileCoinTests.FormatsFiat` checks that -100 with the absolute option renders $100.00. |
| `givenALargeFiatCurrency_whenIFormatWithDefaultOptions_thenIExpectGrouping` | covered | `MobileCoinTests.FormatsFiat` checks $1,000.00. |
| `givenAFiatCurrency_whenIFormatWithoutUnit_thenIExpectAStringWithoutUnit` | covered | `MobileCoinTests.FormatsFiat` checks 1.00 with the currency symbol disabled. |

### `Android src/test/java/org/whispersystems/signalservice/api/payments/MobileCoinFormatterTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `givenAMoneyCurrency_whenIFormatWithDefaultOptions_thenIExpectADefaultFormattedString` | covered | `MobileCoinTests.FormatsMobileCoin` checks 1 MOB in en-US. |
| `givenALargeMoneyCurrency_whenIFormatWithDefaultOptions_thenIExpectGrouping` | covered | `MobileCoinTests.FormatsMobileCoin` checks -1,000 MOB. |
| `givenANegative_whenIFormatWithAlwaysPositive_thenIExpectPositive` | covered | `MobileCoinTests.FormatsMobileCoin` checks that -100 with the absolute option renders 100 MOB. |
| `givenAnAmount_whenIFormatWithoutSpaceBeforeUnit_thenIExpectNoSpaceBeforeUnit` | covered | `MobileCoinTests.FormatsMobileCoin` checks 100MOB. |
| `givenAnAmount_whenIFormatWithoutUnit_thenIExpectNoSpaceBeforeUnit` | covered | `MobileCoinTests.FormatsMobileCoin` checks 100 with the currency code disabled. |
| `givenAnAmount_whenIFormatWithAlwaysPrefixSign_thenIExpectSignOnPositiveValues` | covered | `MobileCoinTests.FormatsMobileCoin` checks +100 MOB. |
| `givenAMoneyCurrency_whenIToStringWithDefaultOptions_thenIExpectADefaultFormattedString` | covered | `MobileCoinTests.FormatsMobileCoin` checks 1 MOB through the common managed formatting entry point. |
| `givenAnAmount_whenIToStringWithAlwaysPrefixSign_thenIExpectSignOnPositiveValues` | covered | `MobileCoinTests.FormatsMobileCoin` checks +1 MOB. |
| `givenAnAmount_whenIToStringWithMaximumFractionalDigitsOf4_thenIExpectRoundingAndTruncating` | covered | `MobileCoinTests.FormatsMobileCoin` rounds 1.1234567 to 1.1235 MOB. |
| `givenAnAmount_whenIToStringWithMaximumFractionalDigitsOf5_thenIExpectToSee5Places` | covered | `MobileCoinTests.FormatsMobileCoin` rounds 1.1234507 to 1.12345 MOB. |
| `givenAnAmount_whenIToStringWithMaximumFractionalDigitsOf5ButFewerActual_thenIExpectToSeeFewerPlaces` | covered | `MobileCoinTests.FormatsMobileCoin` checks 1.120003 renders as 1.12 MOB. |

### `Android src/test/java/org/whispersystems/signalservice/api/payments/MoneyTest_MobileCoin.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `create_zero` | covered | `MobileCoinTests.SignsAndCurrency` checks that zero has neither sign. |
| `create_positive` | covered | `MobileCoinTests.SignsAndCurrency` checks that 1 is positive and is never negative. |
| `create_negative` | covered | `MobileCoinTests.SignsAndCurrency` checks that -1 is negative and is never positive. |
| `toString_format` | ported | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the exact MOB:-1000324560000000 string from -1000.32456. |
| `toAmountString_format` | ported | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the exact plain decimal -1000.32456. |
| `toAmountString_format_roundValuesUsePlainDecimalNotScientificNotation` | covered | `MobileCoinTests.PlainDecimalAndStoredEncoding` checks 1, 10, 1000, 0.001 and the suppression of the trailing zero in 1234.50. |
| `backupSerialization_decimalStringRoundTrips` | ported | `MobileCoinTests.PlainDecimalAndStoredEncoding` round-trips the seven original values and checks the decoded canonical text. |
| `currency` | covered | `MobileCoinTests.SignsAndCurrency` checks MOB and precision 12, which are static on the managed amount type. |
| `equality` | ported | `MobileCoinTests.SignsAndCurrency` checks value and hash equality of independently constructed amounts of 1. |
| `inequality` | ported | `MobileCoinTests.SignsAndCurrency` checks distinct values and hash codes for 1 and 10. |
| `negate` | covered | `MobileCoinTests.SignsAndCurrency` checks that negation of 1 yields -1. |
| `abs` | covered | `MobileCoinTests.SignsAndCurrency` checks the zero, positive and negative magnitudes. JVM reference identity has no counterpart for the managed amount struct. |
| `require_cast` | not applicable | Checks reference identity after downcasting the Java Money base class to MobileCoin. The managed amount is a value type with no Money base class or downcast. |
| `serialize_negative` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks exact negative picomob storage encoding. |
| `parse_negative` | covered | `MobileCoinTests.PlainDecimalAndStoredEncoding` round-trips the stored -1000.32456 value. |
| `parseOrThrow` | covered | `MobileCoinTests.PlainDecimalAndStoredEncoding` round-trips -123.6323 with the managed throwing parser. |
| `parse_zero` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the value from MOB:0000000000000000 against the zero amount. The managed amount is a value type. |
| `parse_fail_empty` | covered | `MobileCoinTests.RejectsStoredAmount` rejects the empty string with FormatException. |
| `parse_fail_null` | covered | `MobileCoinTests.RejectsStoredAmount` rejects a null string with FormatException. |
| `parse_fail_unknown_currency` | covered | `MobileCoinTests.RejectsStoredAmount` rejects XYZ:123 with FormatException. |
| `parse_fail_no_value` | covered | `MobileCoinTests.RejectsStoredAmount` rejects MOB without the separator and amount with FormatException. |
| `parse_fail_too_many_parts` | covered | `MobileCoinTests.RejectsStoredAmount` rejects MOB:1:2 with FormatException. |
| `parseOrThrowOrThrow_fail_empty` | covered | `MobileCoinTests.RejectsStoredAmount` rejects the empty string. The managed parser throws FormatException directly, without a checked-exception adapter. |
| `parseOrThrowOrThrow_fail_null` | covered | `MobileCoinTests.RejectsStoredAmount` rejects a null string. The managed parser throws FormatException directly, without a checked-exception adapter. |
| `parseOrThrowOrThrow_fail_unknown_currency` | covered | `MobileCoinTests.RejectsStoredAmount` rejects XYZ:123. The managed parser throws FormatException directly, without a checked-exception adapter. |
| `parseOrThrowOrThrow_fail_no_value` | covered | `MobileCoinTests.RejectsStoredAmount` rejects MOB without the separator and amount. The managed parser throws FormatException directly, without a checked-exception adapter. |
| `parseOrThrowOrThrow_fail_too_many_parts` | covered | `MobileCoinTests.RejectsStoredAmount` rejects MOB:1:2. The managed parser throws FormatException directly, without a checked-exception adapter. |
| `from_big_integer_picoMobileCoin` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the equality of 352324.325232123456 coins and 352324325232123456 picomob. |
| `from_big_integer_picoMobileCoin_zero` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks that a zero BigInteger produces the zero amount. |
| `from_very_large_big_integer_picoMobileCoin` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the exact same fixture, 352324325232123456 picomob, as from_big_integer_picoMobileCoin. |
| `to_picoMob_bigInteger` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks 21324.325232 as BigInteger 21324325232000000. |
| `precision_loss_on_creation` | ported | `MobileCoinTests.RejectsPrecisionLoss` throws ArithmeticException when constructing 10376293.0000000000001. |
| `precision_loss_on_creation_negative` | ported | `MobileCoinTests.RejectsPrecisionLoss` throws ArithmeticException when constructing -10376293.0000000000001. |
| `from_picoMob` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` converts 1234567890987654321 picomob to 1234567.890987654321 coins. |
| `to_picoMob` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks 1234567890987654321 as a UInt64 transaction amount. |
| `from_large_picoMob` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks 0x9000000000000000 decodes to 10376293.541461622784. |
| `from_large_negative` | covered | `MobileCoinTests.PlainDecimalAndStoredEncoding` checks the exact negative decimal -1234567.890987654321. |
| `to_large_picoMob` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` preserves the full unsigned value 0x9000000000000000. |
| `from_maximum_picoMob` | ported | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the raw 18446744073709551615 digits at UInt64.MaxValue. |
| `from_maximum_picoMob_and_back` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks that the maximum amount converts back to UInt64.MaxValue. |
| `large_mobile_coin_value_exceeding_64_bits` | ported | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the raw 18446744073709551616 digits above UInt64.MaxValue. |
| `large_mobile_coin_value_exceeding_64_bits_toPicoMobUint64_failure` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks OverflowException for 18446744.073709551616 coins. |
| `negative_to_pico_mob_uint64` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks OverflowException for -1 coin. |
| `greater_than` | covered | `MobileCoinTests.SortsAndCompares` checks positive, negative, equal and reverse ordering for greater-than. |
| `less_than` | covered | `MobileCoinTests.SortsAndCompares` checks positive, negative, equal and reverse ordering for less-than. |
| `zero_constant` | covered | `MobileCoinTests.SignsAndCurrency` checks that construction from zero equals MobileCoin.Zero. |
| `to_zero` | not applicable | The sole assertion is JVM reference identity of the singleton returned by Money.toZero. The managed MobileCoin struct exposes the zero value as MobileCoin.Zero. |
| `max_long_value` | covered | `MobileCoinTests.PicomobEncodingAndUInt64Limits` checks the exact MOB:18446744073709551615 stored encoding of MobileCoin.MaxValue. |

### `Android src/test/java/org/whispersystems/signalservice/api/payments/MoneyTest_MobileCoin_add.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `add_0` | covered | `MobileCoinTests.AddsAndSubtracts` checks 0 + 0 = 0. |
| `add_1_rhs` | covered | `MobileCoinTests.AddsAndSubtracts` checks 0 + 1 = 1. |
| `add_1_lhs` | covered | `MobileCoinTests.AddsAndSubtracts` checks 1 + 0 = 1. |
| `add_2` | covered | `MobileCoinTests.AddsAndSubtracts` checks 1 + 1 = 2. |
| `add_fraction` | covered | `MobileCoinTests.AddsAndSubtracts` checks 1 + 2.2 = 3.2. |
| `add_negative_fraction` | covered | `MobileCoinTests.AddsAndSubtracts` checks -5.2 + 1 = -4.2. |

### `Android src/test/java/org/whispersystems/signalservice/api/payments/MoneyTest_MobileCoin_comparators.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `sort_ascending` | covered | `MobileCoinTests.SortsAndCompares` sorts [2, 1] to [1, 2]. |
| `sort_descending` | covered | `MobileCoinTests.SortsAndCompares` sorts [1, 2] to [2, 1]. |

### `Android src/test/java/org/whispersystems/signalservice/api/payments/MoneyTest_MobileCoin_subtract.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `subtract_0` | covered | `MobileCoinTests.AddsAndSubtracts` checks 0 - 0 = 0. |
| `subtract_1_rhs` | covered | `MobileCoinTests.AddsAndSubtracts` checks 0 - 1 = -1. |
| `subtract_1_lhs` | covered | `MobileCoinTests.AddsAndSubtracts` checks 1 - 0 = 1. |
| `subtract_2` | covered | `MobileCoinTests.AddsAndSubtracts` checks 1 - 1 = 0. |
| `subtract_fraction` | covered | `MobileCoinTests.AddsAndSubtracts` checks 2.2 - 1 = 1.2. |
| `subtract_negative_fraction` | covered | `MobileCoinTests.AddsAndSubtracts` checks 1 - (-5.2) = 6.2. |

### `Android src/test/java/org/whispersystems/signalservice/api/payments/MoneyTest_MobileCoin_sum.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `sum_empty_list` | covered | `MobileCoinTests.Sums` checks empty -> 0 by value. |
| `sum_1` | covered | `MobileCoinTests.Sums` checks [1] -> 1 by value. |
| `sum_2` | covered | `MobileCoinTests.Sums` checks [1, 2] -> 3 by value. |
| `sum_negatives` | covered | `MobileCoinTests.Sums` checks [1, -2] -> -1 by value. |

### `Android src/test/java/org/whispersystems/signalservice/api/push/PushTransportDetailsTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `testV3Padding` | covered | `ServicePaddingTests.MessagePadding` checks every length 0 through 238 against the original three size buckets, then verifies unpadding. |

### `Android src/test/java/org/whispersystems/signalservice/api/push/ServiceIdTests.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `ServiceId parseOrNull String` | covered | `ServiceIdentifierTests.GeneralText` checks null, empty, asdf, bare ACI and prefixed PNI. |
| `ServiceId parseOrNull ByteArray` | covered | `ServiceIdentifierTests.GeneralBytes` checks null, empty, three-byte invalid input and both ACI and PNI in standard and fixed-width encodings. |
| `ACI parseOrNull String` | covered | `ServiceIdentifierTests.AciText` rejects null, empty, invalid and PNI strings, and parses the bare ACI. |
| `ACI parseOrNull ByteArray` | covered | `ServiceIdentifierTests.AciBytes` rejects null, empty, three-byte and PNI inputs, and checks raw UUID, standard and fixed-width ACI encodings. |
| `PNI parseOrNull String` | covered | `ServiceIdentifierTests.PniText` rejects null, empty and invalid input, and checks both bare and prefixed forms. |
| `PNI parseOrNull ByteArray` | covered | `ServiceIdentifierTests.PniBytes` rejects the four original invalid cases, including tagged ACI, and accepts raw UUID and PNI encodings. |
| `PNI parsePrefixedOrNull` | covered | `ServiceIdentifierTests.PrefixedPni` rejects null, empty, asdf and a bare UUID, and parses its prefixed form. |

### `Android src/test/java/org/whispersystems/signalservice/api/services/DonationsServiceTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `givenASubscriberId_whenIGetASuccessfulResponse_thenItIsMappedWithTheCorrectStatusCodeAndNonEmptyObject` | covered | `DonationsApiTests.Endpoint` checks the subscriber path and returns a populated typed response from status 200. |
| `givenASubscriberId_whenIGetAnUnsuccessfulResponse_thenItIsMappedWithTheCorrectStatusCodeAndEmptyObject` | covered | `DonationsApiTests.Endpoint` checks an HTTP 403 produces a typed status exception from the same subscriber lookup. |
| `givenAPermitProvider_whenICreateDonationIntent_thenTheProvidersPermitIsForwarded` | covered | `DonationsServiceTests.ForwardsPermit` checks the original USD 500 amount, CARD method, level and provider permit. |
| `givenAPermitProvider_whenICreateStripeSubscriptionPaymentMethod_thenTheProvidersPermitIsForwarded` | covered | `DonationsServiceTests.ForwardsPermit` checks the subscriber, CARD method and provider permit. |
| `givenAPermitProvider_whenICreateSubscriber_thenTheProvidersPermitIsForwarded` | covered | `DonationsServiceTests.ForwardsPermit` checks the subscriber path, PUT method and provider permit. |
| `givenAFailingPermitProvider_whenICreateSubscriber_thenItFailsAndNoSubscriberIsCreated` | covered | `DonationsServiceTests.RejectedPermitPreventsSubscriberCreation` checks status 429 and verifies the socket is never connected. |
| `whenIPutSubscription_thenNoPermitIsEverAttached` | covered | `DonationsApiTests.Endpoint` checks the permit-free refresh constructs a distinct PUT with no permit header. |

### `Android src/test/java/org/whispersystems/signalservice/api/storage/SignalContactRecordTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `contacts_with_same_identity_key_contents_are_equal` | covered | `SignalStorageTests.ContactEquality` checks equal contacts and hashes using separate identity key buffers. |
| `contacts_with_different_identity_key_contents_are_not_equal` | covered | `SignalStorageTests.ContactEquality` changes byte zero to one and checks contact and hash inequality. |

### `Android src/test/java/org/whispersystems/signalservice/api/storage/SignalStorageCipherTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `symmetry` | covered | `SignalStorageTests.CipherRoundTrip` encrypts and decrypts 1,337 bytes with one key and compares plaintext. |
| `badKeyOnDecrypt` | covered | `SignalStorageTests.RejectsInvalidCiphertext` increments the first byte of a cloned key and checks authentication failure on the 1,337-byte ciphertext. |

### `Android src/test/java/org/whispersystems/signalservice/api/subscriptions/ActiveSubscriptionTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `given an active subscription, when I check isPaymentFailure, then I expect false` | covered | `DonationsServiceTests.ReadsSubscriptionState` sends the literal upstream JSON and checks the active flag and absence of payment failure. |
| `given an absent processor and payment method, when I decode, then I expect the fallback values` | covered | `DonationsServiceTests.ReadsSubscriptionState` checks the omitted fields default to STRIPE and UNKNOWN. |
| `given no active subscription, when I check isInProgress, then I expect false` | covered | `DonationsServiceTests.ReadsSubscriptionState` checks an absent subscription and absent charge failure do not report an in-progress payment. |

### `Android src/test/java/org/whispersystems/signalservice/api/util/CredentialsProviderTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `usernameWithDefaultDeviceId` | covered | `ServiceTransportTests.DeviceCredentials` checks the default device username contains only the UUID. |
| `usernameWithDeviceId` | covered | `ServiceTransportTests.DeviceCredentials` checks the linked-device username appends `.42`. |
| `usernameWithNullAci` | covered | `ServiceTransportTests.RegistrationCredentials` checks missing ACI produces no managed WebSocket username or credentials and preserves the REST phone-number fallback. |

### `Android src/test/java/org/whispersystems/signalservice/api/util/OptionalUtilTest.java`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `absent_are_equal` | not applicable | Compares two empty Java Optional byte arrays. Managed callers use nullable values and have no Optional equality helper. |
| `first_non_absent_not_equal` | not applicable | Compares present and empty Java Optional byte arrays in that order. No Optional equality interface is exposed in the managed library. |
| `second_non_absent_not_equal` | not applicable | Compares empty and present Java Optional byte arrays in the reverse order. No Optional equality interface is exposed in the managed library. |
| `equal_contents` | not applicable | Checks Java Optional equality and hashing for cloned byte arrays. Managed storage models use their own value equality, exercised in `SignalStorageTests.ContactEquality`. |
| `in_equal_contents` | not applicable | Checks Java Optional hashes for two distinct byte arrays. Managed storage records use protobuf content equality and hashing. |
| `hash_code_absent` | not applicable | Checks the Java Optional helper defines hash zero for absence. Managed record hashing has no Optional helper contract. |
| `or_singleAbsent` | not applicable | Checks Java Optional varargs fallback with one empty argument. Managed callers use built-in nullable coalescing. |
| `or_multipleAbsent` | not applicable | Checks Java Optional varargs fallback with two empty arguments. Managed callers use built-in nullable coalescing. |
| `or_firstHasValue` | not applicable | Checks the first present Java Optional prevents fallback. Managed callers use built-in nullable coalescing. |
| `or_secondHasValue` | not applicable | Checks Java Optional varargs fallback reaches the second argument. Managed callers use built-in nullable coalescing. |

### `Android src/test/java/org/whispersystems/signalservice/api/websocket/SignalWebSocketTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `readMessageBatch fails without opening a connection when none exists` | ported | `ServiceTransportTests.MessageBatches` checks the read fails with IOException and the connection factory has not run. |
| `readMessageBatch does not replace a connection that died mid batch` | ported | `ServiceWebSocketLifecycleTests.DrainsClosedConnectionBatch` drains both original buffered messages in order and the queue marker after the original transport closes, without a second factory call. |
| `sendAck responds on the delivering connection` | ported | `ServiceTransportTests.MessageBatches` receives the original ID 7 acknowledgement with status 200 on the same connection. |
| `sendAck throws instead of acking on a replacement connection` | ported | `ServiceWebSocketLifecycleTests.ReadAndAcknowledgeAfterInterruption` reconnects once, rejects the old delivery with IOException, and checks that the new peer receives no stale acknowledgement. |
| `sendAck throws and does not reconnect when the delivering connection is dead` | ported | `ServiceWebSocketLifecycleTests.ReadAndAcknowledgeAfterInterruption` checks IOException after closure and that the factory still has exactly one call. |
| `new connection waits for the previous one to finish closing` | ported | `ServiceWebSocketLifecycleTests.ReplacementFollowsTransportClose` asserts the first established transport has finished closing when the second factory is entered. |
| `registering a keep alive token without connecting does not open a connection` | covered | `ServiceTransportTests.IdleLease` checks zero connection attempts on registration and uses a later explicit connection to show the lease is retained. |
| `registering a keep alive token connects in the background` | ported | `ServiceWebSocketLifecycleTests.KeepAliveTokenOpensConnection` starts exactly one handshake during asynchronous registration and completes it without an explicit connection request. |
| `scheduled disconnect waits until the queue is drained` | ported | `ServiceWebSocketLifecycleTests.IdleWaitsForEmptyQueue` uses the original 50 ms idle timeout, checks the connection is still open at ten seconds, then drains the empty marker and verifies closure after two seconds. |
| `scheduled disconnect waits for the batch in progress to be acked` | covered | `ServiceWebSocketLifecycleTests.IdleWaitsForDelivery` drives virtual time before queue drain, through the callback and until the acknowledgement, then checks the exact closure state sequence. |

### `Android src/test/java/org/whispersystems/signalservice/internal/crypto/PaddingInputStreamTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `stressTest` | covered | `ServicePaddingTests.NumerousAttachmentSizes` reads all lengths 0 through 2048, checking the original 42-byte pattern, exact output length and all-zero suffix. |
| `getPaddedSize does not truncate sizes above Int MAX_VALUE` | covered | `ServicePaddingTests.LargeAttachments` checks the same five inputs around Int32.MaxValue and up to 100 GiB, requiring output at least as large as input. |
| `getMaxUnpaddedSize does not truncate sizes above Int MAX_VALUE` | covered | `ServicePaddingTests.LargeBudget` checks that the plaintext exceeds Int32.MaxValue and fits the original 100 GiB padded budget. |

### `Android src/test/java/org/whispersystems/signalservice/internal/crypto/SecondaryProvisioningCipherTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `decrypt` | covered | `ServiceProvisioningTests.Link` checks the complete decrypted linking protobuf, including raw key bytes, binary and text ACI, number, read receipts, user agent presence, code and version. |
| `decryptRegistrationProvisionEnvelope` | covered | `ServiceProvisioningTests.Registration` compares the full original registration protobuf with the 64-character entropy pool, ACI, E164 and restore token. |
| `encryptToInvalidPublicKeyFails` | covered | `ServiceProvisioningTests.InvalidPublicKey` rejects both original all-zero encodings for their wrong length or type byte, with ProvisioningException. |

### `Android src/test/java/org/whispersystems/signalservice/internal/push/ContentRange_parse_Test.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `rangeStart` | ported | `ServiceTransportTests.ParseVersionRange` checks start in both original version headers. |
| `rangeEnd` | ported | `ServiceTransportTests.ParseVersionRange` checks end in both original version headers. |
| `totalSize` | ported | `ServiceTransportTests.ParseVersionRange` checks total in both original version headers. |

### `Android src/test/java/org/whispersystems/signalservice/internal/push/ContentRange_parse_withInvalidStrings_Test.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `parse_should_be_absent` | covered | `ServiceTransportTests.InvalidVersionRange` checks null and the other five original malformed strings. |

### `Android src/test/java/org/whispersystems/signalservice/internal/push/exceptions/InAppPaymentProcessorErrorTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `givenTestJson_whenIFromJson_thenIExpectProperlyParsedError` | covered | `DonationsServiceTests.ReadsProcessorFailure` uses the exact Stripe 440 JSON and checks processor, failure code, network status and outcome type. It also checks the message. |

### `Android src/test/java/org/whispersystems/signalservice/internal/push/GroupMismatchedDevicesTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `testSimpleParse` | ported | `ServiceTransportTests.GroupDeviceErrors` checks both UUIDs and the original missing and extra device lists. |

### `Android src/test/java/org/whispersystems/signalservice/internal/push/GroupStaleDevicesTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `testSimpleParse` | ported | `ServiceTransportTests.GroupDeviceErrors` checks both UUIDs and the original stale device lists. |

### `Android src/test/java/org/whispersystems/signalservice/internal/push/http/DigestingRequestBodyTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `givenSameKeyAndIV_whenIWriteToBuffer_thenIExpectSameDigests` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` compares the full SHA-256 and absent incremental digest for identical key and IV at zero and the 35,000-byte resume offset for the 70,000-byte input. |
| `givenSameKeyAndIV_whenIWriteToBuffer_thenIExpectSameContents` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` checks the exact 70,000-byte input ciphertext length and full and 35,000-byte-offset output bytes. |

### `Android src/test/java/org/whispersystems/signalservice/internal/push/http/DigestingUploadStreamTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `chunked upload produces same ciphertext and digest as single request` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` compares the whole one-million-byte ciphertext and SHA-256 with 100,000-byte HTTP bodies. |
| `chunked upload produces same incremental digest as single request` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` compares ciphertext, SHA-256, full incremental MAC and MAC chunk size using the original 64,000-byte upload blocks. |
| `resumed chunked upload writes remaining ciphertext and full digest` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` omits the original 123,457-byte prefix and compares the emitted suffix and full SHA-256. |
| `chunks smaller than the read buffer produce same ciphertext and digest as single request` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` compares the entire stream and digest for 1,000-byte and 4,099-byte bodies. |
| `resuming at full length writes nothing and still produces full digest` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` skips the complete encrypted stream and checks no bytes were written and the full digest is present. |
| `writing chunks out of order fails` | ported | `DigestingUploadStreamTests.OriginalChunkOrder` tries to write the second 100,000-byte body first and checks that it fails before consuming any bytes. |
| `each chunk writes exactly its declared length` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` checks each 300,000-byte body and the final remainder against Content-Length and verifies the digest producer is still pending between those chunks. |
| `resumed incremental chunked upload produces the same incremental digest` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` checks the suffix after the original 200,003-byte offset plus the complete SHA-256 and incremental digest. |
| `chunks that exactly divide the content produce the full ciphertext` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` sends the original ciphertext in two equal bodies and checks the exact bytes, final offset and digest. |
| `a zero length chunk before the end writes nothing and does not finish the stream` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` serializes an empty managed body, checks zero output and an unchanged open router, then sends and checks the full ciphertext. |
| `digestWithoutSending computes the digest of the remaining input` | ported | `DigestingUploadStreamTests.OriginalCiphertextChunks` drains the full original stream through the resume-skip path with zero bytes sent and compares the digest. |
| `unencrypted data is sent unchanged across chunks` | ported | `DigestingUploadStreamTests.OriginalPlaintextChunks` sends the original 250,000-byte input in 64,000-byte chunks, checking every byte and an independent SHA-256. |
| `progress is reported against the full length and never goes backwards across chunks` | covered | `DigestingUploadStreamTests.SinglePassCreate` checks both reported offsets against the acknowledged ciphertext lengths across the CDN 3 chunk boundary. Managed progress reports the accepted byte offset and supplies total length in the request. |
| `canceling stops the chunk that is being written` | ported | `DigestingUploadStreamTests.OriginalCancellationBetweenChunks` finishes the original 100,000-byte first chunk, cancels the next body and confirms neither the read offset nor the digest advances after cancellation. `CancelDuringTransfer` also cancels a real body already in flight. |
| `requesting more than remains fails` | ported | `DigestingUploadStreamTests.OriginalChunkBounds` rejects lengths beyond the remaining bytes before dispatch, including a negative length and a byte past the accepted end. |
| `writing a chunk twice fails` | ported | `DigestingUploadStreamTests.OriginalChunkOrder` verifies serializing a previously consumed HTTP body fails and leaves the offset unchanged. |
| `a start past the end is rejected` | ported | `DigestingUploadStreamTests.OriginalChunkBounds` checks the CDN writer rejects a negative offset and an offset beyond the total. |

### `Android src/test/java/org/whispersystems/signalservice/internal/util/BlacklistingTrustManagerTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `default trust store is wrapped with the blacklist` | not applicable | Checks that JVM X509TrustManager.getAcceptedIssuers() returns a nonempty array. SslStream invokes platform trust directly without exposing an accepted-issuer list on the managed policy. |
| `blacklist matches the published eMudhra intermediates` | covered | `ServiceTrustTests.DistrustedIntermediates` reads all sixteen original PEM fixture entries and checks the exact distinct SPKI hash set. |
| `every published eMudhra intermediate is rejected even when the delegate trusts it` | covered | `ServiceTrustTests.DistrustedIntermediates` checks that each original certificate is blocked with an otherwise successful platform trust result. |
| `a rejected intermediate cannot poison the delegate cache` | ported | `ServiceTrustTests.RejectedIssuerCannotAuthorizeLeaf` rejects the full, platform-trusted chain with a generated blocked intermediate. It verifies a fresh chain cannot find the omitted intermediate and rejects the remaining leaf even when supplied a successful platform decision. The Android fake delegate's internal cache flag has no SslStream equivalent. |
| `a certificate that is not blacklisted is accepted and the delegate is consulted` | covered | `ServiceTrustTests.PlatformTrustIsPreserved` builds a locally trusted unrelated chain and checks that the blacklist preserves the platform's acceptance. |
| `a rejection from the delegate is propagated` | covered | `ServiceTrustTests.PlatformTrustIsPreserved` passes a platform chain error for the unrelated certificate and confirms the callback still rejects it. |

### `Android src/test/java/org/whispersystems/signalservice/internal/websocket/LibSignalChatConnectionTest.kt`

| Upstream test function | Disposition | C# evidence or reason |
|---|---|---|
| `orderOfStatesOnSuccessfulConnect` | covered | `ServiceWebSocketLifecycleTests.StateOrderAndQueuedRequests` checks the exact initial Disconnected, Connecting and Connected sequence and keeps the listener active. |
| `orderOfStatesOnConnectionFailure` | covered | `ServiceWebSocketLifecycleTests.FailedConnectionAndRetry` checks the exact Disconnected, Connecting and Failed sequence after the simulated connection error. |
| `orderOfStatesOnConnectAndDisconnect` | covered | `ServiceWebSocketLifecycleTests.StateOrderAndQueuedRequests` checks the original complete sequence through Disconnecting and Disconnected on both listeners, without ignoring the upstream flaky scenario. |
| `orderOfStatesOnDisconnectFailure` | not applicable | Completes the injected native Java ChatConnection.disconnect future exceptionally and observes the Rx adapter's state translation. The managed WebSocket closes its own transport in DisposeAsync and has no separate Java/native disconnect completion callback. |
| `keepAliveSuccess` | ported | `ServiceWebSocketLifecycleTests.OriginalKeepAlive` checks one health response for an anonymous HTTP 200 probe and no message error. |
| `keepAliveFailure` | ported | `ServiceWebSocketLifecycleTests.OriginalKeepAlive` checks the original HTTP 400 and 500 responses each report one anonymous error and no successful probe. |
| `keepAliveConnectionFailure` | ported | `ServiceWebSocketLifecycleTests.OriginalKeepAlive` withholds the probe response, advances the request deadline and checks Connected, Disconnecting and Disconnected, one peer shutdown and no health callbacks. |
| `connectionInterruptedTest` | ported | `ServiceWebSocketLifecycleTests.OriginalDirectInterruption` checks a peer-initiated error observes Connected then Disconnected without any probe response or message error. |
| `isConnectedDirectlyReflectsConnectionInfo` | ported | `ServiceWebSocketLifecycleTests.OriginalDirectInterruption` checks false before opening, true for the direct loopback connection and false after interruption. |
| `isConnectedDirectlyFalseForProxiedRoute` | covered | `SignalInfrastructureTests.ProxiedChat` calls the service adapter on real loopback proxy routes, checks the transport is open and that IsConnectedDirectly is false. |
| `onServerTimestampForwardsToHealthMonitor` | ported | `ServiceWebSocketLifecycleTests.OriginalKeepAlive` forwards the original 1234567890 timestamp to exactly one anonymous health callback. |
| `regressionTestReadRequestThrowsOnDisconnect` | ported | `ServiceWebSocketLifecycleTests.OriginalReadDuringDisconnect` keeps a delivery read pending until explicit disconnect, then checks IOException. |
| `readRequest reports 4409 when the server displaced the connection` | covered | `ServiceWebSocketLifecycleTests.ReadAndAcknowledgeAfterInterruption` checks close code 4409 is translated to ConnectedElsewhere during and after the interruption. |
| `readRequest reports a plain close for other interruptions` | covered | `ServiceWebSocketLifecycleTests.OriginalDirectInterruption` checks close code 1011 produces a plain Closed I/O failure. `ReadAndAcknowledgeAfterInterruption` also checks normal code 1000. |
| `readRequestDoesTimeOut` | covered | `ServiceWebSocketLifecycleTests.ReadTimeout` advances the original 10-ms delivery read deadline and checks TimeoutException and a surviving connection. |
| `incomingRequests` | ported | `ServiceWebSocketLifecycleTests.OriginalIncomingRequests` checks msgA, msgB, queue-empty, msgC in order, sends exact 200 OK message acknowledgements, then checks that no further delivery is ready. |
| `regressionTestDisconnectWhileConnecting` | covered | `ServiceTransportTests.DisconnectWhileConnecting` keeps the factory pending until explicitly disconnected and verifies the caller unblocks in Disconnected. `ServiceWebSocketLifecycleTests.StartingCallerCanCancelWithoutCancelingConnection` verifies that canceling the opening caller leaves the shared attempt active for a queued request. |
| `regressionTestSendWhileConnecting` | covered | `ServiceWebSocketLifecycleTests.StateOrderAndQueuedRequests` starts one request while the upgrade is held, completes the same attempt, and verifies its received response. |
| `testSendFailsWhenConnectionFails` | covered | `ServiceWebSocketLifecycleTests.FailedConnectionAndRetry` keeps a request waiting during connection and checks the same IOException terminates the connection and request with no successful dispatch to the service. |
| `regressionTestSendAfterConnectionFutureCompletesButBeforeStateUpdates` | ported | `ServiceWebSocketLifecycleTests.OriginalSendBeforeStateUpdate` holds the adapter in Connecting after the transport completes. It sends GET /test during that window and verifies a single connection attempt and a successful response once the state is published. |
| `testQueueLargeNumberOfRequestsWhileConnecting` | ported | `ServiceWebSocketLifecycleTests.OriginalLargeQueue` keeps all 100,000 original request paths pending before one upgrade, verifies each path arrives once and observes 100,000 complete original success replies. |
| `sendRequestSuspend logs libsignal request failures without a stack trace` | not applicable | Inspects the installed Android logger for a warning from the coroutine sendRequestSuspend wrapper and verifies its JVM throwable argument is null. The managed async request path has no coroutine wrapper or Android warning callback. |
| `sendRequestSuspend logs unexpected failures with a stack trace` | not applicable | Inspects the Android logger's throwable argument for an injected JVM IllegalStateException in the coroutine wrapper. The managed request leaves the exception on the task and does not use this logger. |
| `sendRequest logs libsignal request failures without a stack trace` | not applicable | Inspects the warning emitted by the RxJava Single sendRequest wrapper after a native exception. Managed Task-based sends have no RxJava warning callback or throwable argument. |

<!-- upstream-file-inventory -->
## Function totals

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

## Android service file inventory

File paths are relative to the indicated tree under `lib/libsignal-service`. The common
prefix `java/org/whispersystems/signalservice/` is omitted.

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
| `api/messages/EnvelopeContentValidatorTest.kt` | ported | `EnvelopeContentValidatorTests` combines the Android cases into table-driven fixtures. |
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
