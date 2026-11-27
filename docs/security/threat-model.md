# Threat model (STRIDE per trust boundary)

Scope: the deployed prototype on `daily-server` (telemetry server, live
gateways) plus the offline PKI on the team laptop. The attacker classes come
from the two incident studies: **Kia** (any logged-in account treated as
authorized, dealer escalation, self-registration, owner takeover by VIN +
email) and **Ziv** (shared fleet credential, broker that shows every vehicle
to every subscriber, open debug ports, weak challenge-response).

## Trust boundaries

| TB | Boundary | Crossing | Protection |
|---|---|---|---|
| TB0 | Vehicle CAN bus ↔ lab board | CAN frames | Passive read only; SA allowlist per signal; SA 0x27 dropped. **CAN source addresses authenticate nothing.** |
| TB0→TB1 | Lab board ↔ daily-server | `candump -L` over SSH | Per-asset key, forced command `candump -L <if>`, `no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding` |
| TB1a | Gateway process (user `tgw`) ↔ ingest (user `tsrv`) | HTTPS POST `/v1/ingest`, loopback :8443 | TLS 1.3 mTLS; fingerprint → one asset + `publish`; seq + time window |
| TB1b | Server processes ↔ storage | SQLite file + WAL | SQLCipher (K_db) + per-row AES-256-GCM with AAD (K_row); keys 0600, distinct files |
| TB2 | Human client ↔ API | HTTPS :9443 | TLS 1.3 server auth; password (argon2id) + TOTP; opaque hashed session; PDP on every route |
| TB3 | Team laptop (offline CA) ↔ server | Signed leaf certs, policy entries | CA key never leaves the laptop; leaf private keys copied once with 0600 |

The deployed units bind both services to `127.0.0.1` only (the design allowed
`192.168.1.1` too; the units do not use it). Users and the probe reach them from
a daily-server shell, not directly.

## STRIDE

| # | Boundary | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|---|
| T1 | TB2 | S | Self-register an account, then act as dealer (Kia) | No registration route; accounts only from the admin CLI with admin password + TOTP | `test_no_registration_route`, `test_self_registration_is_impossible`, `test_admin_actions_need_password_and_totp` |
| T2 | TB2 | E | Logged-in dealer or manufacturer reads data or demotes the owner | Role grants nothing; PDP requires current owner or a scoped grant; only the owner offers a transfer; only the named buyer accepts | `test_kia_dealer_takeover_chain_fails`, `test_dealer_and_manufacturer_default_403`, `test_acc_dealer_cannot_take_over` |
| T3 | TB2 | S | Stolen password alone | MFA must be completed before any authority; fresh MFA (≤ 300 s) for sensitive actions | `test_password_alone_never_reads`, `test_offer_requires_owner_and_fresh_mfa` |
| T4 | TB2 | S | Online password guessing | 5 failures → 15 min lockout (attempts reserved atomically, so parallel guesses are counted); the same error for an unknown user and a wrong password; a dummy hash equalizes timing; a password lockout never ends existing sessions | `test_lockout_after_5_failures`, `test_concurrent_wrong_passwords_cannot_exceed_lockout`, `test_password_brute_force_locks_account`, `test_unknown_user_and_wrong_password_same_error` |
| T5 | TB2 | S | TOTP replay or a long-lived MFA token | Same-step reuse rejected; ±1 step; MFA token single use, 120 s; wrong TOTP codes count toward the 5-attempt lockout, and a locked account loses its sessions, so a stolen session token gets at most 5 reauth guesses | `test_totp_replay_same_step_rejected`, `test_mfa_token_single_use`, `test_mfa_token_expires_after_120s`, `test_wrong_totp_counts_toward_lockout`, `test_reauth_guessing_locks_and_kills_session`, `test_stolen_session_guesses_are_bounded_even_if_owner_keeps_logging_in` |
| T6 | TB2 | S | Session theft from the DB | Only SHA-256 of the session token stored; 15 min idle, 8 h absolute; logout kills it | `test_session_token_stored_hashed`, `test_session_idle_expiry_15min`, `test_logout_kills_session` |
| T7 | TB2 | E | Old owner or old grantee keeps access after a sale | Accept is atomic: owner := buyer, epoch += 1, all grants deleted; PDP also requires `grant.epoch == asset.epoch` | `test_acc_transfer_cuts_off_old_parties`, `test_reg_tlc_stale_grant_does_not_survive_transfer`, TLC `NoStaleAuthority` |
| T8 | TB2 | I | Buyer reads the previous owner's history | Samples stamped with the epoch in force at capture time; reads filtered to the current epoch | `test_acc_buyer_cannot_see_previous_owner_history` |
| T9 | TB2 | T/R | Replayed accept, competing offers, accept by the wrong account, accept after cancel or expiry | Offer bound to asset, epoch, owner and buyer; one pending offer per asset (unique index); every attempt audited | `test_replayed_accept_and_stale_session_fail`, `test_accept_by_wrong_user_denied`, `test_accept_after_cancel_denied`, `test_accept_expired_denied`, `test_second_pending_offer_conflict` |
| T10 | TB2 | T | Two accepts race | `BEGIN IMMEDIATE` on accept, and on offer, cancel, grant and revoke, so a decision and its write cannot be split by a concurrent accept | `test_two_threads_accept_one_wins`, `test_cancel_racing_accept_is_consistent`, `test_offer_racing_accept_leaves_no_stale_offer`, `test_grant_racing_accept_leaves_no_old_epoch_grant` |
| T11 | TB2 | E | Grantee re-shares access | Grant/revoke/offer are owner-only | `test_grantee_cannot_grant_onwards` |
| T12 | TB2 | E | Admin takes over an owned asset | ADMIN action denied `already_enrolled` on any owned asset | `test_admin_cannot_enroll_or_reenroll_owned_asset` |
| T13 | TB2 | T/D | Injection, mass assignment or oversized bodies | Pydantic models forbid extra fields and bound every string; identifier regex; parameterized SQL; bodies over 64 KiB refused with 413 before parsing | `test_injection_and_mass_assignment_rejected`, `test_validation_error_is_400_uniform` |
| T14 | TB2/TB1a | I | Errors leak internals | Uniform `{"error": code}` on both listeners (stdlib errors included); reason codes only in the audit log; an outer guard keeps exceptions (and their tracebacks) out of the server log | `test_error_bodies_uniform_no_internals`, `test_malformed_body_400_no_trace` |
| T15 | TB1a | S | Gateway cert for vehicle A publishes for vehicle B (Ziv shared credential) | Fingerprint bound to one asset; the binding is checked right after JSON decoding, before the rest of the body, and the denial is audited under the caller's own asset (never in the other owner's log) | `test_spoofed_gateway_cannot_inject_for_another_vehicle`, `test_publish_for_other_asset_403`, `test_malformed_body_for_other_asset_is_403_and_audited` |
| T16 | TB1a | S | Any CA-signed cert (e.g. a reader's) publishes or reaches admin routes (D2) | Policy maps fingerprint → actions; ingest exposes no read/admin routes | `test_reg_d2_*`, `test_unlisted_cert_403` |
| T17 | TB1a | T | Replay a captured batch | Per-asset seq strictly increasing → 409; TLS 1.3 without tickets | `test_seq_replay_409` |
| T18 | TB1a | T | Back- or forward-dated samples | Window −300 s / +30 s → 400 | `test_ts_301s_old_400`, `test_ts_31s_future_400` |
| T19 | TB1a | D | Slowloris / idle handshake stalls the server (D1) | Handshake off the accept loop with a timeout | `test_reg_d1_idle_socket_does_not_block` |
| T20 | TB1a | D | Flood, huge body or hostile JSON | Token bucket per fingerprint → 429; 1 MiB → 413 (drained up to 4 MiB, answered above that too); ≤ 2000 samples; huge numbers, deep nesting and `seq` > 2^53 → 400 | `test_rate_limit_429`, `test_body_too_large_413`, `test_body_over_drain_cap_still_gets_413`, `test_hostile_bodies_get_400_json` |
| T21 | TB1a/TB2 | I/T | Downgrade to TLS 1.2 or plaintext; MITM with another CA | TLS 1.3 only; clients verify CA and hostname | `test_tls12_client_refused`, `test_plaintext_refused`, `test_client_refuses_server_from_untrusted_ca`, `test_client_refuses_wrong_hostname` |
| T22 | TB1b | I | Copy of the DB file read offline | SQLCipher on pages and WAL; wrong key refused without key material in the error | `test_db_file_is_ciphertext`, `test_wal_file_is_ciphertext_while_open`, `test_wrong_key_error_has_no_key_material` |
| T23 | TB1b | T | Row moved to another asset/epoch/signal/seq/time via SQL (D3) | AAD binds all five fields | `test_reg_d3_*` |
| T24 | TB1b | R | Audit rows altered, deleted or replaced | Triggers reject UPDATE, DELETE and INSERT OR REPLACE; the accept row is written in the transfer's own transaction | `test_audit_is_append_only`, `test_audit_rejects_insert_or_replace`, `test_accept_is_audited_in_the_same_transaction` |
| T25 | TB0 | S/T | Spoofed frames from the MITM device (SA 0x27) | Dropped before decode and counted | `test_mitm_sa_0x27_dropped_and_counted` |
| T26 | TB0 | T | Another ECU or device claims a signal's SA, or sends N/A codes | One SA per signal; J1939-71 validity rule | `test_fuel_level_taken_from_sa_0x31_for_s01`, `test_validity_rule_no_sample_for_0xff` |
| T27 | TB0→TB1 | E | Gateway SSH key used for a shell or tunnel on a lab board | Forced command, no pty/forwarding; gateway runs a fixed argv, no shell | `test_ssh_command_is_read_only`, `deploy/restricted-ssh.md` |
| T28 | TB0 | D | Collector disturbs the bus | Never transmits; listen-only sources | Inspection; `test_ssh_command_is_read_only` |
| T29 | TB3/repo | I | Keys, seeds or raw data published (code-review zero) | `.gitignore`, secret scan in the gate, deploy dir holds no keys, startup refuses bad key files | `test_reg_d4_*`, `test_no_key_material_in_deploy_dir`, `test_same_key_path_refused`, `test_world_readable_key_refused` |
| T31 | TB0 | T | Page-1 frame (DP/EDP set) aliases a catalog PGN and fabricates a value | PGN includes DP and EDP bits | `test_data_page_bits_are_part_of_the_pgn`, `test_page_one_frame_is_not_decoded_as_a_catalog_signal` |
| T32 | TB1 host | E | One gateway instance reads another asset's key (all run as `tgw`) | Not mitigated on the host (W26); per-asset binding still holds on the wire | `test_unit_is_hardened_and_unprivileged` |
| T30 | TB1 host | E/I | Compromise of daily-server root or of user `tsrv`; any local account connecting to the loopback services or reading command lines with `ps` | Out of scope to prevent: hardened systemd units limit blast radius only | `test_unit_is_hardened_and_unprivileged`; see known weakness W4 |

## Residual risk

The accepted residual risks, with the reason for each, are in
[known-weaknesses.md](known-weaknesses.md). The assumptions these mitigations
rely on are in [assumptions.md](assumptions.md).
