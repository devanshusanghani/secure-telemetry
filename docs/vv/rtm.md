# Requirements traceability and verification cross-reference (RTM / VCRM)

Chain: stakeholder need (SN) → system requirement (STR) → design element →
verification method → verifying artifact → status. Test names are the exact
pytest function names in `tests/`; the same links exist in SysML v2 as
`satisfy` (02-requirements.sysml) and `verify` (07-verification.sysml).

**Status key:** ✅ passing on the committed tree (local, replay data) ·
⏳ needs the deployed system on daily-server (Dev runs it) · ➖ not done.

Status as of commit `cda53f0` (2026-11-27), run on the committed tree with Python 3.10.12 (the
daily-server version), tiers run separately: **263 passed, 3 skipped** (the Windows-only
permission test; the two D5 TLC tests, which need `TLA2TOOLS` and passed 2/2 in the cloud
workspace), 2 deselected (e2e and conformance, which need `ST_BASE_URL`).

## Forward trace

| STR | Needs | Design element | Method | Verifying tests / artifacts | Status |
|---|---|---|---|---|---|
| STR-001 TLS 1.3 only | SN-06 | `tls.py`, `api_main.py` | T, D | `test_tls13_roundtrip`, `test_tls12_client_refused` (unit + integration; the integration test presents a valid client cert and asserts the protocol-version alert), `test_plaintext_refused`, `test_api_tls13_only`, `test_contexts_pin_tls13_and_verify`, `test_client_refuses_tls12_only_server`, `test_client_refuses_server_from_untrusted_ca`, `test_client_refuses_wrong_hostname`; `deploy/smoke.sh` TLS 1.2 probe | ✅ / ⏳ smoke |
| STR-002 mTLS ingest binding | SN-07 | `ingest_server.py`, `policy.py`, `deploy/pki/` | T, D | `test_unlisted_cert_403`, `test_publish_for_other_asset_403`, `test_untrusted_client_cert_refused`, `test_client_without_cert_refused_when_ca_required`, `test_health_needs_health_action`, `test_identity_binds_actions_and_asset`, `test_invalid_policy_fails_startup`, `test_reg_d2_reader_cert_cannot_publish`, `test_reg_d2_no_admin_or_read_routes_on_ingest`, `test_reg_d1_idle_socket_does_not_block`, `test_uplink_delivers_to_ingest`, `test_gateway_leaf_is_client_auth_only`, `test_spoofed_gateway_cannot_inject_for_another_vehicle`, `test_malformed_body_for_other_asset_is_403_and_audited` | ✅ |
| STR-003 Deny by default | SN-01 | `pdp.decide()` | T, A | `test_decision_table` (68 rows), `test_exception_inside_decide_is_indeterminate`, `test_decision_is_not_truthy`, `test_random_histories_hold_invariants`, `test_unauthenticated_401`, `test_cross_asset_read_403`, `test_session_idle_expiry_15min`, `test_session_absolute_expiry_8h`; TLC `ReadsAuthorized` | ✅ |
| STR-004 AuthN ≠ AuthZ | SN-01, 03, 04, 05 | `_ALLOWED_BY_KIND`, owner-only grants, no registration route | T, A | `test_dealer_and_manufacturer_default_403`, `test_no_registration_route`, `test_self_registration_is_impossible`, `test_password_alone_never_reads`, `test_reads_filtered_to_granted_signals`, `test_grantee_cannot_grant_onwards`, `test_admin_cannot_enroll_or_reenroll_owned_asset`, `test_kia_dealer_takeover_chain_fails`, `test_acc_*` (7 scenarios) | ✅ |
| STR-005 Fresh MFA | SN-02, 05 | `_mfa_fresh`, `auth.reauth` | T, A | `test_offer_requires_owner_and_fresh_mfa`, `test_acc_stale_mfa_blocks_transfer_until_reauth`, `test_reauth_sets_mfa_at`, `test_totp_replay_same_step_rejected`, `test_totp_one_step_skew_ok`, `test_totp_two_steps_skew_rejected`, `test_mfa_token_single_use`, `test_mfa_token_expires_after_120s`, `test_login_happy_path`, `test_wrong_totp_counts_toward_lockout`, `test_reauth_guessing_locks_and_kills_session`, `test_successful_mfa_resets_failure_count`, `test_stolen_session_guesses_are_bounded_even_if_owner_keeps_logging_in`, `test_password_lockout_does_not_end_existing_sessions`; TLC `SensitiveNeedsFreshMfa` (now covering all six sensitive actions) | ✅ |
| STR-006 Epoch-bound grants | SN-01, 02 | `pdp.py` epoch check, `storage.load_samples`/`latest_samples` | T, A | `test_samples_stored_sealed_with_epoch`, `test_acc_transfer_cuts_off_old_parties`, `test_acc_buyer_cannot_see_previous_owner_history`, `test_reg_d3_row_moved_to_other_epoch_fails`, `test_reg_tlc_stale_grant_does_not_survive_transfer`, `test_latest_only_recent`, `test_grant_listing_hides_other_epochs`, `test_grant_for_one_engine_never_reads_another_engine`; TLC `NoStaleAuthority`, `ReadsAuthorized` (with the grant's asset recorded) (and the bug config that violates it) | ✅ |
| STR-007 Atomic transfer | SN-02 | `ownership.accept_transfer` (`BEGIN IMMEDIATE`), unique pending index | T, A | `test_accept_atomic`, `test_one_pending_transfer_per_asset`, `test_second_pending_offer_conflict`, `test_accept_by_wrong_user_denied`, `test_accept_after_cancel_denied`, `test_accept_expired_denied`, `test_two_threads_accept_one_wins`, `test_crash_mid_accept_leaves_no_partial_state`, `test_replayed_accept_and_stale_session_fail`, `test_cancel_racing_accept_is_consistent`, `test_offer_racing_accept_leaves_no_stale_offer`, `test_grant_racing_accept_leaves_no_old_epoch_grant`, `test_dealer_cannot_accept_an_offer_naming_someone_else`, `test_accept_is_audited_in_the_same_transaction`; TLC `OwnerUnique`, `OffersFromOwner`, `TransferOnlyToNamedBuyer` | ✅ |
| STR-008 Enrollment code | SN-05 | `register_asset`, `enroll`, `cli.py register-asset` | T | `test_enroll_code_single_use`, `test_enroll_code_expired`, `test_enroll_wrong_code`, `test_admin_cannot_enroll_or_reenroll_owned_asset`, `test_register_asset_writes_policy_and_prints_code`, `test_admin_actions_need_password_and_totp`, `test_register_asset_checks_the_policy_before_touching_the_database` | ✅ |
| STR-009 Encrypted at rest | SN-06 | `SampleCipher`, `aad_for`, SQLCipher `db.connect` | T, I | `test_db_file_is_ciphertext`, `test_wal_file_is_ciphertext_while_open`, `test_wrong_db_key_refused`, `test_short_db_key_refused`, `test_sample_roundtrip`, `test_roundtrip_through_database`, `test_reg_d3_row_moved_to_other_asset_fails`, `test_reg_d3_row_with_changed_signal_fails`, `test_reg_d3_separator_or_empty_ids_rejected`, `test_identifier_checks`, `test_hardlinked_or_copied_key_refused` | ✅ |
| STR-010 Passive CAN | SN-08 | `SshCandumpSource`, `LogReplaySource`, `Uplink` bounded deque | T, I | `test_ssh_command_is_read_only`, `test_ssh_source_restarts_after_exit`, `test_ssh_source_reports_no_frames_when_quiet`, `test_uplink_buffers_when_server_down_then_drains`, `test_buffer_bounded_drops_oldest`, `test_quiet_source_still_reports_health`, `test_source_error_is_raised_not_swallowed`, `test_ssh_source_survives_undecodable_bytes`, `test_hostile_host_or_iface_rejected`; inspection of `deploy/restricted-ssh.md` (forced-command key) | ✅ / ⏳ live boards |
| STR-011 Drop SA 0x27 | SN-09 | `pipeline.py` | T, D | `test_mitm_sa_0x27_dropped_and_counted`; e2e replay of the S01 MITM window | ✅ / ⏳ e2e |
| STR-012 J1939 validity | SN-09 | `decode.py` `RAW_MAX`, `catalog.py` | T | `test_validity_rule_no_sample_for_0xff` (pipeline + j1939), `test_abs_bitfield_validity`, `test_fuel_level_taken_from_sa_0x31_for_s01`, `test_tap_compare_engine_speed`, `test_odd_lines_skipped`, `test_parse_line_fuzz`, `test_parse_candump_L_format`, `test_pgn_of_pdu1_and_pdu2`, `test_sa_of`, `test_signal_ids_engine_and_brakes`, `test_catalog_unknown_asset_keyerror`, `test_data_page_bits_are_part_of_the_pgn`, `test_page_one_frame_is_not_decoded_as_a_catalog_signal` | ✅ |
| STR-013 No secrets | SN-10 | `.gitignore`, secret scan in `tools/check.sh`, `check_key_files` | T, I | `test_reg_d4_secret_paths_ignored`, `test_reg_d4_fixtures_are_not_ignored`, `test_same_key_path_refused`, `test_world_readable_key_refused`, `test_missing_key_refused`, `test_cert_key_mismatch_refused`, `test_wrong_key_error_has_no_key_material`, `test_no_key_material_in_deploy_dir`, `test_deploy_scripts_fail_fast_and_never_echo_secrets`, `test_make_ca_refuses_to_overwrite`, `test_documented_deploy_steps_are_runnable_as_tsrv`; `tools/build_archive.sh` (planted key, key file and CAN_Data path each refused) | ✅ | <!-- pragma: allowlist secret -->
| STR-014 Uniform errors | SN-13 | `_send`/`_deny`, FastAPI handlers | T | `test_error_bodies_uniform_no_internals`, `test_validation_error_is_400_uniform`, `test_malformed_body_400_no_trace`, `test_unknown_route_404`, `test_unknown_user_and_wrong_password_same_error`, `test_injection_and_mass_assignment_rejected`, `test_openapi_matches_snapshot`, `test_parallel_requests_never_500`, `test_parallel_authenticated_reads_and_writes_never_500`, `test_route_exception_does_not_escape_the_app`, `test_unsupported_method_gets_json_error`, `test_hostile_bodies_get_400_json`, `test_telemetry_cap_returns_newest_and_flags_truncation`, `test_limit_keeps_newest_samples_oldest_first`, `test_deployed_api_probe` | ✅ / ⏳ probe |
| STR-015 Append-only audit | SN-11 | audit triggers, `record_audit` | T | `test_audit_is_append_only`, `test_every_attempt_audited`, `test_owner_reads_audit_others_cannot`, `test_owner_reads_audit`, `test_allowed_reads_are_audited_for_the_owner`, `test_audit_rejects_insert_or_replace`, `test_buyer_does_not_see_previous_owners_audit`, `test_audit_view_is_capped_to_newest` | ✅ |
| STR-016 Replay protection | SN-09 | `ingest_seq`, `Uplink._next_seq` | T | `test_seq_replay_409`, `test_seq_strictly_increasing_across_restarts`, `test_reg_d3_row_with_changed_seq_fails`, `test_duplicate_sample_rejected`, `test_failed_store_does_not_burn_the_seq` | ✅ |
| STR-017 Time window + epoch at capture | SN-09, 02 | `PAST_WINDOW`/`FUTURE_WINDOW`, `epoch_at`, `MAX_AGE` | T | `test_ts_301s_old_400`, `test_ts_31s_future_400`, `test_samples_stored_sealed_with_epoch`, `test_stale_samples_dropped_before_send`, `test_replay_rebases_to_wallclock`, `test_replay_paces_by_speed`, `test_replay_timestamps_follow_speed`, `test_reg_d3_row_with_changed_capture_ts_fails` | ✅ |
| STR-018 Rate limits | SN-12 | lockout, token bucket, size caps | T | `test_lockout_after_5_failures`, `test_concurrent_wrong_passwords_cannot_exceed_lockout`, `test_password_brute_force_locks_account`, `test_oversized_request_body_refused_before_parsing`, `test_overlong_fields_are_400`, `test_body_over_drain_cap_still_gets_413`, `test_rate_limit_429`, `test_body_too_large_413`, `test_window_over_24h_400`, `test_non_finite_window_400`, `test_unknown_signal_400` | ✅ |

## Needs coverage (backward trace)

| Need | Requirements | Validation |
|---|---|---|
| SN-01 owner controls access | STR-003, 004, 006 | `test_acc_owner_sees_all_current_signals` |
| SN-02 clean transfer | STR-005, 006, 007, 017 | `test_acc_transfer_cuts_off_old_parties`, `test_acc_buyer_cannot_see_previous_owner_history` |
| SN-03 service scope | STR-004, 006 | `test_acc_service_sees_only_service_signals` |
| SN-04 manufacturer gets nothing by default | STR-004 | `test_acc_manufacturer_sees_nothing_until_granted` |
| SN-05 no dealer takeover | STR-004, 005, 007, 008 | `test_acc_dealer_cannot_take_over`, `test_kia_dealer_takeover_chain_fails` |
| SN-06 confidentiality in transit and at rest | STR-001, 002, 009 | TLS + DB tests; traffic diagrams ⏳ |
| SN-07 per-vehicle credential | STR-002 | `test_spoofed_gateway_cannot_inject_for_another_vehicle` |
| SN-08 bus not disturbed | STR-010 | inspection + live capture ⏳ |
| SN-09 trustworthy data | STR-011, 012, 016, 017 | MITM replay e2e ⏳ |
| SN-10 no secrets published | STR-013 | `tools/build_archive.sh` refusal checks ✅ |
| SN-11 accountability | STR-015 | `test_owner_reads_audit` |
| SN-12 abuse resistance | STR-018 | `test_password_brute_force_locks_account` |
| SN-13 honest errors | STR-014 | `test_error_bodies_uniform_no_internals` |
| SN-14 checkable contract and evidence | STR-014, all | `test_openapi_matches_snapshot`, conformance probe ⏳, `models/results.md`, `evidence/` ⏳ |

## Defect regression trace

| Defect | Description | Regression test | Status |
|---|---|---|---|
| D1 | TLS handshake in the accept loop stalls the server | `test_reg_d1_idle_socket_does_not_block` | ✅ fixed |
| D2 | Any CA-trusted cert reads everything and reaches `/admin/*` | `test_reg_d2_reader_cert_cannot_publish`, `test_reg_d2_no_admin_or_read_routes_on_ingest` | ✅ fixed |
| D3 | Constant AAD lets rows be swapped/moved | `test_reg_d3_*` (6) | ✅ fixed |
| D4 | `.gitignore` misses keys, DBs, captures, raw data | `test_reg_d4_secret_paths_ignored`, `test_reg_d4_fixtures_are_not_ignored` | ✅ fixed |
| D5 | Transfer model true by construction, no attacker | `test_reg_d5_each_removed_guard_is_caught` (4 bug configs: epoch, owner, buyer, asset guard), `test_good_config_has_no_error` (need `TLA2TOOLS`) | ✅ fixed |
| TLC-1 | Stale grant survives transfer when epoch check removed | `test_reg_tlc_stale_grant_does_not_survive_transfer` | ✅ guarded |
| PT-1 | Cross-asset cert got 400 instead of 403 (pentest) | `test_publish_for_other_asset_403` | ✅ fixed |
| FR-1 | Concurrent API requests returned 500 (SQLite thread check) | `test_parallel_requests_never_500` | ✅ fixed |
| FR-2 | Documented deploy could not run as `tsrv` (gateway certs unreadable, package not importable, no pytest in service venv) | `test_documented_deploy_steps_are_runnable_as_tsrv` | ✅ fixed |
| FR-3 | Wrong TOTP codes were never counted; a stolen session could guess reauth codes without limit | `test_wrong_totp_counts_toward_lockout`, `test_reauth_guessing_locks_and_kills_session` | ✅ fixed |
| FR-4 | Concurrent wrong passwords lost counter updates and bypassed lockout | `test_concurrent_wrong_passwords_cannot_exceed_lockout` | ✅ fixed |
| FR-6 | Capped telemetry query returned the oldest rows without saying so | `test_limit_keeps_newest_samples_oldest_first`, `test_telemetry_cap_returns_newest_and_flags_truncation` | ✅ fixed |
| FR-7 | A quiet board produced no health line | `test_quiet_source_still_reports_health` | ✅ fixed |
| FR-8 | Cancel/offer/grant racing accept left inconsistent state | `test_cancel_racing_accept_is_consistent`, `test_offer_racing_accept_leaves_no_stale_offer`, `test_grant_racing_accept_leaves_no_old_epoch_grant`, `test_grant_listing_hides_other_epochs` | ✅ fixed |
| FR-9 | Allowed reads were not audited (STR-015 claim was false) | `test_allowed_reads_are_audited_for_the_owner`, `test_audit_rejects_insert_or_replace`, `test_buyer_does_not_see_previous_owners_audit`, `test_audit_view_is_capped_to_newest` | ✅ fixed |
| FR2-1 | Ingest seq committed before samples: a failed store burned the seq (retry got 409) | `test_failed_store_does_not_burn_the_seq` | ✅ fixed |
| FR2-2 | Shape validation ran before the cross-asset check; the denial was audited in the other owner's log | `test_malformed_body_for_other_asset_is_403_and_audited` | ✅ fixed |
| FR2-3 | Hostile ingest input (huge ints, deep nesting, huge seq, other methods, > 4 MiB) dropped the connection or returned HTML | `test_hostile_bodies_get_400_json`, `test_unsupported_method_gets_json_error`, `test_body_over_drain_cap_still_gets_413` | ✅ fixed |
| FR2-4 | PGN read the data page from bit 25: page-1 frames fabricated catalog values | `test_data_page_bits_are_part_of_the_pgn`, `test_page_one_frame_is_not_decoded_as_a_catalog_signal` | ✅ fixed |
| FR2-5 | `INSERT OR REPLACE` rewrote audit rows | `test_audit_rejects_insert_or_replace` | ✅ fixed |
| FR2-6 | Anyone could end a user's sessions with 5 wrong passwords; a stolen session's reauth guesses were refilled by the owner's logins; pending MFA grew without bound | `test_password_lockout_does_not_end_existing_sessions`, `test_stolen_session_guesses_are_bounded_even_if_owner_keeps_logging_in`, `test_pending_mfa_challenges_do_not_accumulate` | ✅ fixed |
| FR2-7 | Audit view crossed ownership epochs and was unbounded; accept was audited after the commit | `test_buyer_does_not_see_previous_owners_audit`, `test_audit_view_is_capped_to_newest`, `test_accept_is_audited_in_the_same_transaction` | ✅ fixed |
| FR2-8 | Gateway: a source error exited 0; one bad byte killed the SSH reader; replay at speed ≠ 1 drifted out of the time window; host/iface not validated | `test_source_error_is_raised_not_swallowed`, `test_ssh_source_survives_undecodable_bytes`, `test_replay_timestamps_follow_speed`, `test_hostile_host_or_iface_rejected` | ✅ fixed |
| FR2-9 | API had no body cap; route exceptions reached uvicorn's log with a traceback | `test_oversized_request_body_refused_before_parsing`, `test_overlong_fields_are_400`, `test_route_exception_does_not_escape_the_app` | ✅ fixed |
| FR2-10 | `build_archive.sh` used the working-copy baseline, failed open on grep errors, followed symlinks, missed upper-case/raw-key/key-log/SQLite/candump forms, left an old zip after a refusal | planted-file runs (symlink, `SERVER.KEY`, key log, SQLite file, candump line in docs: each refused; clean tree builds) | ✅ fixed |
| FR2-11 | Deploy: code owned by the checkout user; smoke checks passed on any failure; CA unreadable by operators | `test_deployed_code_is_root_owned_and_tracked_files_only`, `test_smoke_negative_checks_assert_the_specific_refusal`, `test_public_ca_is_readable_by_operators_and_smoke_uses_it` | ✅ fixed |
| FR2-12 | Hard-linked or copied key files passed the distinct-key check | `test_hardlinked_or_copied_key_refused` | ✅ fixed |
| FR2-13 | TLA+ attacker actions were `FALSE`; removing the owner, buyer or asset guard went undetected; three sensitive actions missing from the MFA property | `test_reg_d5_each_removed_guard_is_caught` | ✅ fixed |
| FR2-14 | `register-asset` replaced an enrollment code before checking the policy binding | `test_register_asset_checks_the_policy_before_touching_the_database` | ✅ fixed |
