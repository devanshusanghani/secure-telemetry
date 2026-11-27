package Verification {
    /* View 7 — verification cases. Each usage is named by its REAL pytest node
       id (grep of tests/ on 2026-11-26) and verifies STR ids from
       02-requirements.sysml. e2e/conformance tiers run when ST_BASE_URL is set.
       Rendered: diagrams/07-verification.puml. */

    import Requirements::*;
    import Structure::*;

    // ------------------------------------------------------------ methods
    verification def UnitPdpTableTest {
        doc /* Exhaustive decision table and fail-closed checks over
               roles x actions x signals x epochs. */
        subject pdp : PolicyDecisionPoint;
    }
    verification def UnitPropertyModelTest {
        doc /* hypothesis-generated random operation sequences checked against
               the TLA+ invariants after every step. */
        subject pdp : PolicyDecisionPoint;
    }
    verification def UnitPolicyLoadingTest {
        doc /* Machine-identity policy parsing and startup refusal. */
        subject policy : AccessPolicyFile;
    }
    verification def UnitTlsConfigTest {
        doc /* TLS 1.3 pinning, verification and key-file hygiene at context level. */
        subject server : DailyServer;
    }
    verification def UnitAuthTest {
        doc /* Argon2id login, TOTP, lockout, session expiry, reauth. */
        subject auth : AuthService;
    }
    verification def UnitOwnershipTest {
        doc /* Enroll, grants, offers, accepts, audit at service level. */
        subject ownership : OwnershipService;
    }
    verification def UnitDbEncryptionTest {
        doc /* SQLCipher file-level encryption, schema guards, sample roundtrip. */
        subject store : EncryptedStore;
    }
    verification def UnitGatewayPipelineTest {
        doc /* Decode pipeline: drops, validity rule, catalog pinning, fuzz. */
        subject pipeline : Pipeline;
    }
    verification def UnitGatewaySourcesTest {
        doc /* Read-only sources: SSH argv, restart backoff, replay rebase. */
        subject gw : Gateway;
    }
    verification def UnitJ1939Test {
        doc /* J1939 primitives: PGN/SA math, bitfield validity, catalogs. */
        subject pipeline : Pipeline;
    }
    verification def IntegrationIngestTest {
        doc /* Real mTLS ingest server in-process: every status code path. */
        subject ingest : IngestServer;
    }
    verification def IntegrationGatewayToIngestTest {
        doc /* Live gateway uplink delivering sealed batches end to end. */
        subject gw : Gateway;
    }
    verification def IntegrationApiTest {
        doc /* FastAPI app with TLS 1.3: auth, filtered reads, uniform errors. */
        subject api : ReaderApi;
    }
    verification def IntegrationPkiCliTest {
        doc /* deploy/pki scripts and the provisioning CLI. */
        subject pki : Pki;
    }
    verification def RegressionD1HandshakeTest {
        doc /* Defect D1: a silent client must not stall the accept loop. */
        subject ingest : IngestServer;
    }
    verification def RegressionD2CertScopeTest {
        doc /* Defect D2: no CA-trusted cert reads data or reaches admin routes. */
        subject ingest : IngestServer;
    }
    verification def RegressionD3RowBindingTest {
        doc /* Defect D3: AAD binds each row to asset|epoch|signal|seq|ts. */
        subject store : EncryptedStore;
    }
    verification def RegressionD4SecretsTest {
        doc /* Defect D4: secret paths ignored by git, fixtures still tracked. */
        subject pki : Pki;
    }
    verification def AcceptanceStakeholderTest {
        doc /* Stakeholder demo scenarios as named tests (validation tier). */
        subject server : DailyServer;
    }
    verification def ChaosTransferRaceTest {
        doc /* Two racing accepts and crash-mid-accept isolation. */
        subject ownership : OwnershipService;
    }
    verification def ChaosGatewayResilienceTest {
        doc /* Server down: buffer, drop oldest, resume; seq never reused. */
        subject gw : Gateway;
    }
    verification def ConformanceProbeTest {
        doc /* Probe of the published API contract against a deployed base URL. */
        subject api : ReaderApi;
    }

    // ------------------------------------------------- unit tier (pytest -m unit)
    verification 'tests/unit/test_pdp_table.py::test_decision_table' : UnitPdpTableTest {
        subject pdp :> dailyServer.policyDecisionPoint;
        objective { verify STR003; verify STR004; verify STR005; verify STR006; }
    }
    verification 'tests/unit/test_pdp_table.py::test_exception_inside_decide_is_indeterminate' : UnitPdpTableTest {
        subject pdp :> dailyServer.policyDecisionPoint;
        objective { verify STR003; }
    }
    verification 'tests/unit/test_pdp_table.py::test_grantview_rejects_raw_json_signals' : UnitPdpTableTest {
        subject pdp :> dailyServer.policyDecisionPoint;
        objective { verify STR003; }
    }
    verification 'tests/unit/test_pdp_properties.py::test_random_histories_hold_invariants' : UnitPropertyModelTest {
        subject pdp :> dailyServer.policyDecisionPoint;
        objective { verify STR003; verify STR004; verify STR006; verify STR007; }
    }
    verification 'tests/unit/test_policy.py::test_identity_binds_actions_and_asset' : UnitPolicyLoadingTest {
        subject policy :> dailyServer.accessPolicyFile;
        objective { verify STR002; }
    }
    verification 'tests/unit/test_policy.py::test_invalid_policy_fails_startup' : UnitPolicyLoadingTest {
        subject policy :> dailyServer.accessPolicyFile;
        objective { verify STR002; }
    }
    verification 'tests/unit/test_tls_config.py::test_tls13_roundtrip' : UnitTlsConfigTest {
        subject server :> dailyServer;
        objective { verify STR001; }
    }
    verification 'tests/unit/test_tls_config.py::test_tls12_client_refused' : UnitTlsConfigTest {
        subject server :> dailyServer;
        objective { verify STR001; }
    }
    verification 'tests/unit/test_tls_config.py::test_client_refuses_tls12_only_server' : UnitTlsConfigTest {
        subject server :> dailyServer;
        objective { verify STR001; }
    }
    verification 'tests/unit/test_tls_config.py::test_contexts_pin_tls13_and_verify' : UnitTlsConfigTest {
        subject server :> dailyServer;
        objective { verify STR001; }
    }
    verification 'tests/unit/test_tls_config.py::test_same_key_path_refused' : UnitTlsConfigTest {
        subject server :> dailyServer;
        objective { verify STR013; }
    }
    verification 'tests/unit/test_tls_config.py::test_world_readable_key_refused' : UnitTlsConfigTest {
        subject server :> dailyServer;
        objective { verify STR013; }
    }
    verification 'tests/unit/test_auth.py::test_login_happy_path' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR005; }
    }
    verification 'tests/unit/test_auth.py::test_unknown_user_and_wrong_password_same_error' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR014; }
    }
    verification 'tests/unit/test_auth.py::test_mfa_token_single_use' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR005; }
    }
    verification 'tests/unit/test_auth.py::test_mfa_token_expires_after_120s' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR005; }
    }
    verification 'tests/unit/test_auth.py::test_totp_replay_same_step_rejected' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR005; }
    }
    verification 'tests/unit/test_auth.py::test_session_idle_expiry_15min' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR003; }
    }
    verification 'tests/unit/test_auth.py::test_session_absolute_expiry_8h' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR003; }
    }
    verification 'tests/unit/test_auth.py::test_lockout_after_5_failures' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR018; }
    }
    verification 'tests/unit/test_auth.py::test_reauth_sets_mfa_at' : UnitAuthTest {
        subject auth :> dailyServer.authService;
        objective { verify STR005; }
    }
    verification 'tests/unit/test_ownership.py::test_enroll_code_single_use' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR008; }
    }
    verification 'tests/unit/test_ownership.py::test_enroll_code_expired' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR008; }
    }
    verification 'tests/unit/test_ownership.py::test_enroll_wrong_code' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR008; }
    }
    verification 'tests/unit/test_ownership.py::test_admin_cannot_enroll_or_reenroll_owned_asset' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR004; verify STR008; }
    }
    verification 'tests/unit/test_ownership.py::test_grant_then_revoke' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR004; }
    }
    verification 'tests/unit/test_ownership.py::test_grantee_cannot_grant_onwards' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR004; }
    }
    verification 'tests/unit/test_ownership.py::test_offer_requires_owner_and_fresh_mfa' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR005; }
    }
    verification 'tests/unit/test_ownership.py::test_second_pending_offer_conflict' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR007; }
    }
    verification 'tests/unit/test_ownership.py::test_accept_by_wrong_user_denied' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR007; }
    }
    verification 'tests/unit/test_ownership.py::test_accept_after_cancel_denied' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR007; }
    }
    verification 'tests/unit/test_ownership.py::test_accept_expired_denied' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR007; }
    }
    verification 'tests/unit/test_ownership.py::test_accept_atomic' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR007; }
    }
    verification 'tests/unit/test_ownership.py::test_every_attempt_audited' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR015; }
    }
    verification 'tests/unit/test_ownership.py::test_owner_reads_audit_others_cannot' : UnitOwnershipTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR015; }
    }
    verification 'tests/unit/test_db.py::test_db_file_is_ciphertext' : UnitDbEncryptionTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; }
    }
    verification 'tests/unit/test_db.py::test_wal_file_is_ciphertext_while_open' : UnitDbEncryptionTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; }
    }
    verification 'tests/unit/test_db.py::test_wrong_db_key_refused' : UnitDbEncryptionTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; }
    }
    verification 'tests/unit/test_db.py::test_sample_roundtrip' : UnitDbEncryptionTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; }
    }
    verification 'tests/unit/test_db.py::test_one_pending_transfer_per_asset' : UnitDbEncryptionTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR007; }
    }
    verification 'tests/unit/test_db.py::test_audit_is_append_only' : UnitDbEncryptionTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR015; }
    }
    verification 'tests/unit/test_db.py::test_wrong_key_error_has_no_key_material' : UnitDbEncryptionTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR014; }
    }
    verification 'tests/unit/test_gateway_pipeline.py::test_mitm_sa_0x27_dropped_and_counted' : UnitGatewayPipelineTest {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR011; }
    }
    verification 'tests/unit/test_gateway_pipeline.py::test_validity_rule_no_sample_for_0xff' : UnitGatewayPipelineTest {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR012; }
    }
    verification 'tests/unit/test_gateway_pipeline.py::test_fuel_level_taken_from_sa_0x31_for_s01' : UnitGatewayPipelineTest {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR012; }
    }
    verification 'tests/unit/test_gateway_pipeline.py::test_odd_lines_skipped' : UnitGatewayPipelineTest {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR012; }
    }
    verification 'tests/unit/test_gateway_pipeline.py::test_tap_compare_engine_speed' : UnitGatewayPipelineTest {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR012; }
    }
    verification 'tests/unit/test_gateway_pipeline.py::test_parse_line_fuzz' : UnitGatewayPipelineTest {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR012; }
    }
    verification 'tests/unit/test_gateway_sources.py::test_ssh_command_is_read_only' : UnitGatewaySourcesTest {
        subject gw :> gatewayAEng45;
        objective { verify STR010; }
    }
    verification 'tests/unit/test_gateway_sources.py::test_ssh_source_restarts_after_exit' : UnitGatewaySourcesTest {
        subject gw :> gatewayAEng45;
        objective { verify STR010; }
    }
    verification 'tests/unit/test_gateway_sources.py::test_replay_rebases_to_wallclock' : UnitGatewaySourcesTest {
        subject gw :> gatewayAS01;
        objective { verify STR017; }
    }
    verification 'tests/unit/test_j1939.py::test_abs_bitfield_validity' : UnitJ1939Test {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR012; }
    }
    verification 'tests/unit/test_j1939.py::test_signal_ids_engine_and_brakes' : UnitJ1939Test {
        subject pipeline :> gatewayAEng45.pipeline;
        objective { verify STR012; }
    }

    // ---------------------------------------------- integration tier (in-process)
    verification 'tests/integration/test_ingest.py::test_seq_replay_409' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR016; }
    }
    verification 'tests/integration/test_ingest.py::test_ts_301s_old_400' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR017; }
    }
    verification 'tests/integration/test_ingest.py::test_ts_31s_future_400' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR017; }
    }
    verification 'tests/integration/test_ingest.py::test_samples_stored_sealed_with_epoch' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR006; verify STR009; verify STR017; }
    }
    verification 'tests/integration/test_ingest.py::test_unlisted_cert_403' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR002; }
    }
    verification 'tests/integration/test_ingest.py::test_publish_for_other_asset_403' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR002; }
    }
    verification 'tests/integration/test_ingest.py::test_untrusted_client_cert_refused' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR001; verify STR002; }
    }
    verification 'tests/integration/test_ingest.py::test_tls12_client_refused' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR001; }
    }
    verification 'tests/integration/test_ingest.py::test_plaintext_refused' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR001; }
    }
    verification 'tests/integration/test_ingest.py::test_rate_limit_429' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR018; }
    }
    verification 'tests/integration/test_ingest.py::test_body_too_large_413' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR018; }
    }
    verification 'tests/integration/test_ingest.py::test_malformed_body_400_no_trace' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR014; }
    }
    verification 'tests/integration/test_ingest.py::test_unknown_route_404' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR014; }
    }
    verification 'tests/integration/test_ingest.py::test_health_needs_health_action' : IntegrationIngestTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR002; }
    }
    verification 'tests/integration/test_gateway_to_ingest.py::test_uplink_delivers_to_ingest' : IntegrationGatewayToIngestTest {
        subject gw :> gatewayAEng45;
        objective { verify STR002; verify STR010; }
    }
    verification 'tests/integration/test_api.py::test_api_tls13_only' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR001; }
    }
    verification 'tests/integration/test_api.py::test_unauthenticated_401' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR003; }
    }
    verification 'tests/integration/test_api.py::test_no_registration_route' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR004; }
    }
    verification 'tests/integration/test_api.py::test_dealer_and_manufacturer_default_403' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR004; }
    }
    verification 'tests/integration/test_api.py::test_reads_filtered_to_granted_signals' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR004; verify STR006; }
    }
    verification 'tests/integration/test_api.py::test_cross_asset_read_403' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR003; verify STR004; }
    }
    verification 'tests/integration/test_api.py::test_error_bodies_uniform_no_internals' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR014; }
    }
    verification 'tests/integration/test_api.py::test_validation_error_is_400_uniform' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR014; }
    }
    verification 'tests/integration/test_api.py::test_owner_reads_audit' : IntegrationApiTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR015; }
    }
    verification 'tests/integration/test_pki_cli.py::test_register_asset_writes_policy_and_prints_code' : IntegrationPkiCliTest {
        subject pki :> pki;
        objective { verify STR002; verify STR008; }
    }
    verification 'tests/integration/test_pki_cli.py::test_gateway_leaf_is_client_auth_only' : IntegrationPkiCliTest {
        subject pki :> pki;
        objective { verify STR002; }
    }

    // ------------------------------------------------ regression tier (D1..D4)
    verification 'tests/regression/test_reg_d1_idle_socket.py::test_reg_d1_idle_socket_does_not_block' : RegressionD1HandshakeTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR002; }
    }
    verification 'tests/regression/test_reg_d2_cert_scope.py::test_reg_d2_reader_cert_cannot_publish' : RegressionD2CertScopeTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR002; }
    }
    verification 'tests/regression/test_reg_d2_cert_scope.py::test_reg_d2_no_admin_or_read_routes_on_ingest' : RegressionD2CertScopeTest {
        subject ingest :> dailyServer.ingestServer;
        objective { verify STR002; }
    }
    verification 'tests/regression/test_reg_d3_row_binding.py::test_reg_d3_row_moved_to_other_asset_fails' : RegressionD3RowBindingTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR006; verify STR009; }
    }
    verification 'tests/regression/test_reg_d3_row_binding.py::test_reg_d3_row_moved_to_other_epoch_fails' : RegressionD3RowBindingTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR006; verify STR009; }
    }
    verification 'tests/regression/test_reg_d3_row_binding.py::test_reg_d3_row_with_changed_seq_fails' : RegressionD3RowBindingTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; verify STR016; }
    }
    verification 'tests/regression/test_reg_d3_row_binding.py::test_reg_d3_row_with_changed_signal_fails' : RegressionD3RowBindingTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; }
    }
    verification 'tests/regression/test_reg_d3_row_binding.py::test_reg_d3_row_with_changed_capture_ts_fails' : RegressionD3RowBindingTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; verify STR017; }
    }
    verification 'tests/regression/test_reg_d3_row_binding.py::test_reg_d3_separator_or_empty_ids_rejected' : RegressionD3RowBindingTest {
        subject store :> dailyServer.encryptedStore;
        objective { verify STR009; }
    }
    verification 'tests/regression/test_reg_d4_gitignore.py::test_reg_d4_secret_paths_ignored' : RegressionD4SecretsTest {
        subject pki :> pki;
        objective { verify STR013; }
    }
    verification 'tests/regression/test_reg_d4_gitignore.py::test_reg_d4_fixtures_are_not_ignored' : RegressionD4SecretsTest {
        subject pki :> pki;
        objective { verify STR013; }
    }

    // ------------------------------------------- acceptance tier (stakeholders)
    verification 'tests/acceptance/test_stakeholder_scenarios.py::test_acc_owner_sees_all_current_signals' : AcceptanceStakeholderTest {
        subject server :> dailyServer;
        objective { verify STR004; verify STR006; }
    }
    verification 'tests/acceptance/test_stakeholder_scenarios.py::test_acc_service_sees_only_service_signals' : AcceptanceStakeholderTest {
        subject server :> dailyServer;
        objective { verify STR004; }
    }
    verification 'tests/acceptance/test_stakeholder_scenarios.py::test_acc_manufacturer_sees_nothing_until_granted' : AcceptanceStakeholderTest {
        subject server :> dailyServer;
        objective { verify STR004; }
    }
    verification 'tests/acceptance/test_stakeholder_scenarios.py::test_acc_dealer_cannot_take_over' : AcceptanceStakeholderTest {
        subject server :> dailyServer;
        objective { verify STR004; }
    }
    verification 'tests/acceptance/test_stakeholder_scenarios.py::test_acc_transfer_cuts_off_old_parties' : AcceptanceStakeholderTest {
        subject server :> dailyServer;
        objective { verify STR006; verify STR007; }
    }
    verification 'tests/acceptance/test_stakeholder_scenarios.py::test_acc_buyer_cannot_see_previous_owner_history' : AcceptanceStakeholderTest {
        subject server :> dailyServer;
        objective { verify STR006; }
    }
    verification 'tests/acceptance/test_stakeholder_scenarios.py::test_acc_stale_mfa_blocks_transfer_until_reauth' : AcceptanceStakeholderTest {
        subject server :> dailyServer;
        objective { verify STR005; }
    }

    // ------------------------------------------------------- chaos tier
    verification 'tests/chaos/test_transfer_race.py::test_two_threads_accept_one_wins' : ChaosTransferRaceTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR007; }
    }
    verification 'tests/chaos/test_transfer_race.py::test_crash_mid_accept_leaves_no_partial_state' : ChaosTransferRaceTest {
        subject ownership :> dailyServer.ownershipService;
        objective { verify STR007; }
    }
    verification 'tests/chaos/test_gateway_resilience.py::test_uplink_buffers_when_server_down_then_drains' : ChaosGatewayResilienceTest {
        subject gw :> gatewayAEng45;
        objective { verify STR010; }
    }
    verification 'tests/chaos/test_gateway_resilience.py::test_buffer_bounded_drops_oldest' : ChaosGatewayResilienceTest {
        subject gw :> gatewayAEng45;
        objective { verify STR010; }
    }
    verification 'tests/chaos/test_gateway_resilience.py::test_stale_samples_dropped_before_send' : ChaosGatewayResilienceTest {
        subject gw :> gatewayAEng45;
        objective { verify STR017; }
    }
    verification 'tests/chaos/test_gateway_resilience.py::test_seq_strictly_increasing_across_restarts' : ChaosGatewayResilienceTest {
        subject gw :> gatewayAEng45;
        objective { verify STR016; }
    }

    // ------------------------------------------- conformance tier (needs ST_BASE_URL)
    verification 'tests/conformance/test_probe.py::test_deployed_api_probe' : ConformanceProbeTest {
        subject api :> dailyServer.readerApi;
        objective { verify STR014; }
    }
}
