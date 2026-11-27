package Actions {
    /* View 5 — activities. AuthorizationDecision mirrors secure_telemetry/
    pdp.py _decide() rule-for-rule (comments quote the real reason codes);
    IngestPipeline mirrors gateway/pipeline.py + uplink.py + ingest_server.py;
    AcceptTransferTransaction mirrors ownership.py accept_transfer().
    Rendered: diagrams/05-authorization-decision.puml, 05-ingest-pipeline.puml,
    05-accept-transfer.puml. */

    import Structure::*;

    // ---------------- terminal outcomes of decide() (pdp.py reason codes) ----
    action def AllowOk            { doc /* Decision(true, "ok") */ }
    action def DenyUnauthenticated{ doc /* Decision(false, "unauthenticated") — no session, or a person/admin without user_id or mfa_at. */ }
    action def DenyForbiddenAction{ doc /* Decision(false, "forbidden_action") — the action is not one the subject's principal type may ever perform. */ }
    action def DenyStaleMfa       { doc /* Decision(false, "stale_mfa") — sensitive action with MFA older than 300 s (or admin action). */ }
    action def DenyAlreadyEnrolled{ doc /* Decision(false, "already_enrolled") — admin branch: an owned asset; enroll branch: asset already has an owner. */ }
    action def DenyNoAsset        { doc /* Decision(false, "no_asset") — the asset id is unknown. */ }
    action def DenyWrongAsset     { doc /* Decision(false, "wrong_asset") — ingest: the gateway certificate's asset is not this asset. */ }
    action def DenyNotNamedBuyer  { doc /* Decision(false, "not_named_buyer") — accept: offer not pending / wrong asset or epoch / not from the owner / expired / not naming this subject / subject is the owner. */ }
    action def DenyNoGrant        { doc /* Decision(false, "no_grant") — owner-only action by a non-owner, or a read with no live grant covering (asset, epoch, time, signal, mode). */ }
    action def DenyIndeterminate  { doc /* Decision(false, "indeterminate") — any exception: decide() fails closed (public wrapper). */ }

    // ---------------------------------------------------------------------
    // AuthorizationDecision — pdp.decide(subject, action, asset, grants, now,
    // signal, offer). Principal-type gate (pdp._ALLOWED_BY_KIND):
    //   admin   -> {admin}
    //   gateway -> {ingest}
    //   person  -> everything except ingest and admin
    // Owner-only set: grant, revoke, offer, cancel, read_audit.
    // Sensitive set: grant, revoke, offer, cancel, accept, enroll.
    // ---------------------------------------------------------------------
    action def AuthorizationDecision {
        in attribute subject_kind : String;    // person | admin | gateway | anonymous
        in attribute user_id : Integer;
        in attribute gateway_asset : String;   // asset bound to the client certificate
        in attribute mfa_at : Real;            // last successful TOTP time
        in attribute action : String;          // read_stored|read_live|grant|revoke|offer|cancel|accept|enroll|read_audit|ingest|admin
        in attribute asset_id : String;
        in attribute asset_owner_id : Integer; // NULL until enrolled
        in attribute asset_epoch : Integer;
        in attribute grants : GrantView[0..*]; // only the subject's own grants for this asset
        in attribute now : Real;
        in attribute signal : String;          // required for reads
        in attribute offer : TransferOffer;    // stored pending offer, for accept
        out attribute decision : Decision;

        // Rule 1 — authentication is a precondition, never a grant (spec §5.7).
        if (subject_kind == "anonymous"
            or ((subject_kind == "person" or subject_kind == "admin")
                and (user_id == null or mfa_at == null)))
        then DenyUnauthenticated
        else {
            // Rule 2 — principal-type gate.
            if (action not in allowed_by_kind[subject_kind])
            then DenyForbiddenAction
            else {
                // Rule 3 — admin branch: register/re-issue code, nothing else.
                if (action == "admin") {
                    if (mfa_fresh(mfa_at, now) == false) then DenyStaleMfa
                    else {
                        if (asset_owner_id != null) then DenyAlreadyEnrolled   // admins never touch an owned asset (Kia)
                        else AllowOk;
                    }
                }
                // Rule 4 — the asset must exist for everything else.
                else {
                    if (asset_id == null) then DenyNoAsset
                    else {
                        // Rule 5 — ingest: the certificate is the identity.
                        if (action == "ingest") {
                            if (gateway_asset != asset_id) then DenyWrongAsset
                            else AllowOk;
                        }
                        else {
                            // Rule 6 — freshness BEFORE ownership on purpose:
                            // a stale session learns nothing about who owns the
                            // asset (spec §5.4, amended).
                            if (action in {grant, revoke, offer, cancel, accept, enroll}
                                and mfa_fresh(mfa_at, now) == false)
                            then DenyStaleMfa
                            else {
                                // Rule 7 — enroll: only an unowned asset.
                                if (action == "enroll") {
                                    if (asset_owner_id != null) then DenyAlreadyEnrolled
                                    else AllowOk;
                                }
                                // Rule 8 — accept: the stored offer must be
                                // pending, unexpired, for this asset and epoch,
                                // from the current owner, naming this subject
                                // (who is not the owner). The buyer always comes
                                // from the stored offer, never the request.
                                else if (action == "accept") {
                                    if (offer_names(offer, asset, subject, now) == false)
                                    then DenyNotNamedBuyer
                                    else AllowOk;
                                }
                                // Rule 9 — owner-only actions.
                                else if (action in {grant, revoke, offer, cancel, read_audit}) {
                                    if (is_owner(user_id, asset_owner_id) == false)
                                    then DenyNoGrant
                                    else AllowOk;
                                }
                                // Rule 10 — reads: owner, then grant match on
                                // (asset, grantee, epoch, window, signal, mode).
                                else {
                                    if (is_owner(user_id, asset_owner_id)) then AllowOk
                                    else if (signal == null) then DenyNoGrant
                                    else if (any_grant_matches(grants, asset_id, user_id,
                                            asset_epoch, now, signal, read_mode[action]))
                                    then AllowOk
                                    else DenyNoGrant;
                                }
                            }
                        }
                    }
                }
            }
        };

        // Any exception above is converted by the public decide() wrapper:
        // try _decide(...) except Exception -> DenyIndeterminate. (modeled as
        // the default outcome of a raised error; GrantView with raw JSON
        // signals raises TypeError inside and lands here too)
    }

    // ---------------------------------------------------------------------
    // IngestPipeline — CAN frame to sealed row. gateway/pipeline.py,
    // gateway/uplink.py, ingest_server.py _store(), storage.py.
    // ---------------------------------------------------------------------
    action def IngestPipeline {
        in item can_line : String;             // one candump line
        in attribute asset_id : String;
        out attribute http_status : Integer;   // 201 | 400 | 403 | 409 | 413 | 429

        first parse;
        action parse { doc /* parse_line(): line -> Frame or None. Never raises. */ }
        if (frame == null) then countMalformed       // stats["malformed"] += 1
        else {
            if (frame.extended == false) then countUnwanted      // 11-bit cluster ids are not J1939
            else {
                if (sa_of(frame.can_id) == 0x27) then countMitmDropped   // dropped before ANY decoding
                else {
                    if (catalog.by_pgn_sa[(pgn_of(frame.can_id), sa_of(frame.can_id))] == null)
                    then countUnwanted                          // unknown (PGN, SA) combination
                    else {
                        first decodeEachSignal;
                        action decodeEachSignal {
                            doc /* raw_value(data, start_byte, n_bytes, bits):
                                    None when the field is outside the data or
                                    the raw value is a J1939-71 error /
                                    not-available code (> 0xFA / 0xFAFF /
                                    0xFAFFFFFF) -> countNotAvailable, no sample
                                    is ever fabricated. */
                        }
                        then scaleAndOffset;   // raw * scale + offset -> DecodedSample(signal, ts, value)
                    }
                }
            }
        };

        // --- uplink (gateway/uplink.py): memory only, nothing on disk -------
        then buffer;
        action buffer {
            doc /* Bounded deque (max 10 000): when full the OLDEST sample is
                   dropped and counted (buffer_dropped). No at-rest copy exists
                   on the device. */
        }
        then dropStale;       // pop while head.ts < now - 290 s (stale_dropped)
        then makeBatch;
        action makeBatch {
            doc /* Take up to 2000 samples; body = {asset_id, seq, samples:[{signal, ts, value}]}.
                   seq = max(last_seq + 1, wallclock_ms) so a restarted gateway
                   never reuses a number. */
        }
        then mtlsPost;        // POST /v1/ingest over TLS 1.3 mTLS, 10 s timeout

        // --- server checks, in ingest_server.py order ------------------------
        then serverChecks;
        action serverChecks {
            doc /* (1) fingerprint -> AccessPolicy identity; publish action and
                   bound asset required, else 403 forbidden. (2) token bucket
                   per fingerprint (20/s), else 429. (3) Content-Length: missing
                   -> 411, > 1 MiB -> 413 (drained up to 4 MiB). (4) decode JSON
                   and read asset_id only, else 400. (5) certificate asset must
                   equal body asset, else 403, audited wrong_asset under the
                   caller's own asset -- before the rest of the body is checked.
                   (6) exact shape, 0 <= seq <= 2^53, finite ts/value, 1..2000
                   samples, else 400. (7) signal in the asset catalog, else 400.
                   (8) every ts within [receipt-300 s, receipt+30 s], else 400.
                   (9) decide(gateway, ingest, asset): the asset must be
                   registered, else 403. */
        }
        then replayCheck;
        action replayCheck {
            doc /* BEGIN IMMEDIATE; SELECT last_seq FROM ingest_seq; if
                   seq <= last_seq -> rollback, audit reason "replay",
                   409 conflict. The seq advance is NOT committed here: it
                   commits together with the sealed samples below. */
        }
        then stampEpoch;
        action stampEpoch {
            doc /* epoch_at(asset_id, ts): the ownership epoch whose started_at
                   <= capture ts (None -> 0). Late pre-transfer data keeps the
                   old epoch and is never shown to the buyer. */
        }
        then seal;
        action seal {
            doc /* SampleCipher.seal(): AES-256-GCM under K_row with AAD
                   asset|epoch|signal|seq|capture_ts; insert rows in one
                   transaction; 201 {"stored": n}. */
        }
        then handleStatus;
        action handleStatus {
            doc /* 201 -> pop batch (sent). 400/413 -> pop batch (rejected:
                   bad data will never be accepted). 403/409/429/5xx -> keep
                   and retry later (failures). */
        }
    }

    // ---------------------------------------------------------------------
    // AcceptTransferTransaction — ownership.py accept_transfer(): all-or-nothing.
    // ---------------------------------------------------------------------
    action def AcceptTransferTransaction {
        in attribute buyer_kind : String;      // the subject calling accept
        in attribute buyer_user_id : Integer;
        in attribute transfer_id : Integer;
        in attribute now : Real;
        out attribute outcome : String;        // accepted | Denied(reason)

        first beginImmediate;
        action beginImmediate {
            doc /* conn.commit() then BEGIN IMMEDIATE: the write lock is taken
                   BEFORE the offer is read, so two racing accepts serialize. */
        }
        then loadOfferAndAsset;
        action loadOfferAndAsset {
            doc /* SELECT the transfers row and the assets row; build the
                   OfferView FROM THE STORED ROW — the buyer identity is never
                   taken from the request. */
        }
        then decideAccept;
        action decideAccept {
            doc /* decide(buyer, accept, asset, grants, now, offer=stored):
                   rules 1..8 of AuthorizationDecision apply (unauthenticated,
                   forbidden_action, stale_mfa, not_named_buyer ...). */
        }
        if (decision.allow == false) then rollbackAndAudit
        else {
            first setOwnerAndEpoch;
            action setOwnerAndEpoch {
                doc /* UPDATE assets SET owner_id = buyer, epoch = epoch + 1. */
            }
            then recordEpoch;   // INSERT INTO epochs(asset_id, epoch+1, now)
            then deleteGrants;  // DELETE FROM grants WHERE asset_id: every old
                                // grantee loses access at once (epoch mismatch)
            then markAccepted;  // UPDATE transfers SET status='accepted'
            then commit;        // one commit: no partial state is ever visible
        };
        then auditAllow;        // one audit row after the commit (actor, accept,
                                // asset, allow, "ok")

        action rollbackAndAudit {
            doc /* conn.rollback(); audit the deny with its reason code; raise
                   Denied(reason) -> uniform 403/409/400 to the client. */
        }
    }
}
