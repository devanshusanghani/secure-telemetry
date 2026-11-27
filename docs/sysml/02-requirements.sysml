package Requirements {
    /* View 2 — system requirements STR-001..STR-018 in EARS form, traced to the
       parts that satisfy them (view 3, imported below). The authoritative
       `verify` relationships live in 07-verification.sysml (each verification
       case states `objective { verify <STR>; }`); the reverse index at the end
       of this file repeats that mapping for reading convenience.
       Rendered: diagrams/02-requirements.puml */

    import Structure::*;

    // ---------------------------------------------------------- definitions
    requirement def Tls13Only {
        doc /* When any client connects to any listener, or the gateway connects to the server, the system shall use TLS 1.3 only and shall refuse TLS 1.2 and plaintext connections. */
        subject server : DailyServer;
    }
    requirement def MtlsIngestBinding {
        doc /* When a gateway publishes telemetry, the ingest server shall require a CA-signed client certificate, map its SHA-256 fingerprint via the access policy to exactly one asset and the publish action, and shall refuse unlisted or untrusted certificates (403) and any batch for another asset. */
        subject ingest : IngestServer;
    }
    requirement def DenyByDefault {
        doc /* When any subject requests any action, the system shall evaluate the request in pdp.decide() against subject kind, asset, ownership epoch, grants and time, and shall deny with a reason code whenever a precondition fails or an error occurs (fail closed, indeterminate). */
        subject pdp : PolicyDecisionPoint;
    }
    requirement def AuthNotAuthz {
        doc /* When an authenticated subject requests access, the system shall grant nothing on the strength of authentication or organization label alone; a person shall receive data only as current owner or through an owner-created scoped grant, no account shall alter an asset it does not own, and there shall be no self-registration route. */
        subject pdp : PolicyDecisionPoint;
    }
    requirement def FreshMfaForSensitive {
        doc /* When a subject performs a sensitive action (grant, revoke, offer, cancel, accept, enroll), the system shall require MFA verified within the last 300 s, refreshed only by a non-replayed TOTP, and shall deny stale_mfa otherwise. */
        subject auth : AuthService;
    }
    requirement def EpochBoundGrants {
        doc /* When a subject reads telemetry, the system shall return only rows stamped with the asset's current ownership epoch, and a grant shall authorize reads only while grant.epoch == asset.epoch and now is within [not_before, not_after]. */
        subject pdp : PolicyDecisionPoint;
    }
    requirement def AtomicTransfer {
        doc /* When the named buyer accepts a pending, unexpired offer bound to the current epoch, the system shall in one BEGIN IMMEDIATE transaction set the owner to the buyer, increment the epoch, record the epochs row, delete all grants for the asset and mark the offer accepted; on any failure it shall roll back with no partial state. */
        subject ownership : OwnershipService;
    }
    requirement def EnrollCodeSingleUse {
        doc /* When a claimant enrolls an asset, the system shall accept a one-time enrollment code of at least 128 bits stored only as a hash and valid for 24 h, only for an unowned asset, and shall consume the code on success; an admin shall never touch an asset that already has an owner. */
        subject ownership : OwnershipService;
    }
    requirement def EncryptedAtRest {
        doc /* When samples are stored, the system shall seal each row with AES-256-GCM under K_row with AAD binding asset|epoch|signal|seq|capture_ts, inside a SQLCipher-encrypted database under K_db, such that a row moved or altered for any of those fields fails to open. */
        subject store : EncryptedStore;
    }
    requirement def PassiveCanOnly {
        doc /* When the gateway reads a CAN bus, it shall only listen — via a read-only restricted SSH candump key, a replay log, or a receive-only SocketCAN socket — shall never transmit on the bus, and shall keep undelivered samples only in a bounded in-memory buffer with nothing persisted on the device. */
        subject gw : Gateway;
    }
    requirement def DropMitmSa {
        doc /* When the gateway receives a CAN frame from source address 0x27 (the MITM device), it shall drop the frame before any decoding and count it. */
        subject pipeline : Pipeline;
    }
    requirement def J1939Validity {
        doc /* When the gateway decodes a signal, it shall pin each signal to exactly one source address in the per-asset catalog and shall emit no sample when the raw value is a J1939-71 not-available/error code (above 0xFA / 0xFAFF / 0xFAFFFFFF), when the field is not a value, or when the frame is not an extended 29-bit J1939 id. */
        subject pipeline : Pipeline;
    }
    requirement def NoSecretsInRepo {
        doc /* When the repository, deployment or an archive is produced, it shall contain no private keys, databases, TOTP seeds or raw study data; the CA key shall live only on the team's machines, and startup shall refuse shared or world-readable key files. */
        subject pki : Pki;
    }
    requirement def UniformErrors {
        doc /* When any request fails, the system shall return a uniform JSON body {"error": code} from the fixed code set (unauthenticated, forbidden, bad_request, conflict, not_found, too_large, rate_limited, internal) and shall not expose stack traces, SQL, paths or key material. */
        subject server : DailyServer;
    }
    requirement def AuditAppendOnly {
        doc /* When an ownership decision, an allowed or denied read, a grant or audit listing, or an ingest denial for wrong asset, unregistered asset or replayed seq is made, the system shall append exactly one audit row recording actor, action, asset, outcome and reason; the audit table shall reject every update, delete and replace, and an owner shall see only the current ownership epoch's events. */
        subject audit : AuditLog;
    }
    requirement def ReplayProtection {
        doc /* When a batch arrives, the server shall require a per-asset seq strictly greater than the last seen and shall answer 409 conflict otherwise; the gateway shall never reuse a sequence number, including across restarts. */
        subject ingest : IngestServer;
    }
    requirement def TimeWindow {
        doc /* When a batch arrives, the server shall accept a sample timestamp only within [receipt - 300 s, receipt + 30 s] and shall answer 400 otherwise, stamping each stored sample with the ownership epoch in force at capture time; the gateway shall drop samples older than 290 s before sending. */
        subject ingest : IngestServer;
    }
    requirement def RateLimits {
        doc /* When a client exceeds a configured limit — login lockout after 5 failed password or TOTP attempts for 900 s, 5 failed reauths ending a session, an API request body over 64 KiB (413), ingest token bucket of 20 requests/s per certificate fingerprint, request body over 1 MiB, or over 2000 samples in a batch — the system shall refuse the request with 429, 413 or 400 respectively. */
        subject server : DailyServer;
    }

    // ------------------------------------------------------------ usages
    requirement STR001 : Tls13Only;
    requirement STR002 : MtlsIngestBinding;
    requirement STR003 : DenyByDefault;
    requirement STR004 : AuthNotAuthz;
    requirement STR005 : FreshMfaForSensitive;
    requirement STR006 : EpochBoundGrants;
    requirement STR007 : AtomicTransfer;
    requirement STR008 : EnrollCodeSingleUse;
    requirement STR009 : EncryptedAtRest;
    requirement STR010 : PassiveCanOnly;
    requirement STR011 : DropMitmSa;
    requirement STR012 : J1939Validity;
    requirement STR013 : NoSecretsInRepo;
    requirement STR014 : UniformErrors;
    requirement STR015 : AuditAppendOnly;
    requirement STR016 : ReplayProtection;
    requirement STR017 : TimeWindow;
    requirement STR018 : RateLimits;

    // ------------------------------------------------- satisfaction (view 3 parts)
    // satisfy <requirement> by <part in 03-structure.sysml>;

    satisfy STR001 by dailyServer.ingestServer;   // tls.py server_context: min=max=TLSv1_3, no tickets
    satisfy STR001 by dailyServer.readerApi;      // api_main.py tightens uvicorn's context to TLS 1.3
    satisfy STR001 by gatewayAEng45;              // tls.py client_context pins TLS 1.3

    satisfy STR002 by dailyServer.ingestServer;   // ingest_server.py do_POST + _identity()
    satisfy STR002 by dailyServer.accessPolicyFile; // policy.py fingerprint -> actions + bound asset
    satisfy STR002 by offlineCa;                  // deploy/pki: one client cert per asset

    satisfy STR003 by dailyServer.policyDecisionPoint; // pdp.py decide(): except -> Deny(indeterminate)
    satisfy STR003 by dailyServer.readerApi;      // api.py: every route resolves the session first

    satisfy STR004 by dailyServer.policyDecisionPoint; // _ALLOWED_BY_KIND: org label is not an input
    satisfy STR004 by dailyServer.readerApi;      // api.py: no registration route exists
    satisfy STR004 by dailyServer.ownershipService; // ownership.py: grants created by owner only

    satisfy STR005 by dailyServer.authService;    // auth.py MFA_FRESH_SECONDS = 300, reauth()
    satisfy STR005 by dailyServer.policyDecisionPoint; // _mfa_fresh() checked before ownership

    satisfy STR006 by dailyServer.policyDecisionPoint; // pdp.py grant.epoch == asset.epoch
    satisfy STR006 by dailyServer.encryptedStore; // storage.py load/latest filter by epoch

    satisfy STR007 by dailyServer.ownershipService; // accept_transfer: BEGIN IMMEDIATE
    satisfy STR007 by dailyServer.encryptedStore.db; // db.py one_pending_transfer unique index

    satisfy STR008 by dailyServer.ownershipService; // register_asset/enroll: hashed code
    satisfy STR008 by provisioningCli;            // cli.py register-asset prints the code once

    satisfy STR009 by dailyServer.encryptedStore.db; // db.py PRAGMA key, K_db, WAL encrypted
    satisfy STR009 by dailyServer.encryptedStore.cipher; // storage.py AES-256-GCM + aad_for()

    satisfy STR010 by gatewayAEng45;              // gateway/sources.py read-only argv, no shell
    satisfy STR010 by sshCandumpLink;             // restricted authorized_keys: command="candump -L can0"
    satisfy STR010 by gatewayAEng45.uplink;       // uplink.py bounded deque, memory only

    satisfy STR011 by gatewayAEng45.pipeline;     // pipeline.py sa_of(can_id) == MITM_SA
    satisfy STR012 by gatewayAEng45.pipeline;     // j1939/decode.py raw_value + RAW_MAX
    satisfy STR012 by signalCatalog;              // j1939/catalog.py one source_sa per signal

    satisfy STR013 by offlineCa;                  // deploy/pki/make_ca.py: CA never on the server
    satisfy STR013 by dailyServer.keyFileChecks;  // config.py check_key_files: distinct, 0600

    satisfy STR014 by dailyServer.ingestServer;   // _send/_deny uniform codes
    satisfy STR014 by dailyServer.readerApi;      // api.py exception handlers -> {"error": code}

    satisfy STR015 by dailyServer.auditLog;       // audit_no_update / audit_no_delete triggers
    satisfy STR015 by dailyServer.ownershipService; // _refuse/_audit on every attempt

    satisfy STR016 by dailyServer.ingestServer;   // ingest_seq table, 409
    satisfy STR016 by gatewayAEng45.uplink;       // _next_seq: max(last+1, clock ms)

    satisfy STR017 by dailyServer.ingestServer;   // PAST_WINDOW=300, FUTURE_WINDOW=30
    satisfy STR017 by gatewayAEng45.uplink;       // MAX_AGE=290 stale drop before send
    satisfy STR017 by dailyServer.ownershipService; // epoch_at(): epoch in force at capture time

    satisfy STR018 by dailyServer.ingestServer;   // _RateLimiter token bucket, 413 cap
    satisfy STR018 by dailyServer.authService;    // LOCKOUT_FAILURES=5, LOCKOUT_SECONDS=900

    /* Reverse verify index — the authoritative `objective { verify ...; }`
       relationships are declared in 07-verification.sysml:
       STR-001: test_tls13_roundtrip, test_tls12_client_refused (unit+integration),
                test_plaintext_refused, test_api_tls13_only, test_contexts_pin_tls13_and_verify
       STR-002: test_unlisted_cert_403, test_publish_for_other_asset_403,
                test_untrusted_client_cert_refused, test_health_needs_health_action,
                test_identity_binds_actions_and_asset, test_reg_d2_*, test_reg_d1_idle_socket_does_not_block,
                test_uplink_delivers_to_ingest, test_gateway_leaf_is_client_auth_only,
                test_register_asset_writes_policy_and_prints_code
       STR-003: test_decision_table, test_exception_inside_decide_is_indeterminate,
                test_random_histories_hold_invariants, test_unauthenticated_401,
                test_cross_asset_read_403, test_session_idle_expiry_15min, test_session_absolute_expiry_8h
       STR-004: test_dealer_and_manufacturer_default_403, test_no_registration_route,
                test_reads_filtered_to_granted_signals, test_acc_* stakeholder scenarios,
                test_grantee_cannot_grant_onwards, test_admin_cannot_enroll_or_reenroll_owned_asset
       STR-005: test_offer_requires_owner_and_fresh_mfa,
                test_acc_stale_mfa_blocks_transfer_until_reauth, test_reauth_sets_mfa_at,
                test_totp_replay_same_step_rejected, test_mfa_token_* , test_login_happy_path
       STR-006: test_samples_stored_sealed_with_epoch, test_acc_transfer_cuts_off_old_parties,
                test_acc_buyer_cannot_see_previous_owner_history, test_reg_d3_row_moved_to_other_epoch_fails
       STR-007: test_accept_atomic, test_one_pending_transfer_per_asset,
                test_second_pending_offer_conflict, test_accept_* denials,
                test_two_threads_accept_one_wins, test_crash_mid_accept_leaves_no_partial_state
       STR-008: test_enroll_code_single_use, test_enroll_code_expired, test_enroll_wrong_code,
                test_admin_cannot_enroll_or_reenroll_owned_asset,
                test_register_asset_writes_policy_and_prints_code
       STR-009: test_db_file_is_ciphertext, test_wal_file_is_ciphertext_while_open,
                test_wrong_db_key_refused, test_sample_roundtrip, test_reg_d3_row_* binding
       STR-010: test_ssh_command_is_read_only, test_ssh_source_restarts_after_exit,
                test_uplink_buffers_when_server_down_then_drains, test_buffer_bounded_drops_oldest
       STR-011: test_mitm_sa_0x27_dropped_and_counted
       STR-012: test_validity_rule_no_sample_for_0xff (pipeline+j1939), test_abs_bitfield_validity,
                test_fuel_level_taken_from_sa_0x31_for_s01, test_tap_compare_engine_speed,
                test_odd_lines_skipped, test_signal_ids_engine_and_brakes
       STR-013: test_reg_d4_secret_paths_ignored, test_reg_d4_fixtures_are_not_ignored,
                test_same_key_path_refused, test_world_readable_key_refused,
                test_wrong_key_error_has_no_key_material
       STR-014: test_error_bodies_uniform_no_internals, test_validation_error_is_400_uniform,
                test_malformed_body_400_no_trace, test_unknown_route_404,
                test_unknown_user_and_wrong_password_same_error, test_deployed_api_probe
       STR-015: test_audit_is_append_only, test_every_attempt_audited,
                test_owner_reads_audit_others_cannot, test_owner_reads_audit
       STR-016: test_seq_replay_409, test_seq_strictly_increasing_across_restarts,
                test_reg_d3_row_with_changed_seq_fails
       STR-017: test_ts_301s_old_400, test_ts_31s_future_400, test_samples_stored_sealed_with_epoch,
                test_stale_samples_dropped_before_send, test_replay_rebases_to_wallclock,
                test_reg_d3_row_with_changed_capture_ts_fails
       STR-018: test_lockout_after_5_failures, test_rate_limit_429, test_body_too_large_413,
                test_window_over_24h_400 */
}
