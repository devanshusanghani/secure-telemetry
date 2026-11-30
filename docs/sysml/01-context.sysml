package Context {
    /* View 1 — system context: actors and use cases (incl. attacker use cases).
       Ground truth: secure_telemetry/api.py, ingest_server.py, ownership.py,
       pdp.py, gateway/, spec §5.3. Rendered: diagrams/01-context.puml */

    import Structure::*;

    // ------------------------------------------------------------------ actors
    // Human roles (secure_telemetry/db.py users.org, spec §5.3). An org label
    // grants nothing by itself (STR-004): authority comes only from owning an
    // asset at the current epoch or from an owner-created scoped grant.

    part def Owner { doc /* Current owner of an asset at the current ownership epoch. */ }
    part def ServiceProvider { doc /* Maintenance org: reads only what an owner granted. */ }
    part def Manufacturer { doc /* Manufacturer org: default rights are nothing (Kia). */ }
    part def Dealer { doc /* Dealer org: not an ownership authority (Kia lesson). */ }
    part def Buyer { doc /* Person named in a pending transfer offer. */ }
    part def ProvisioningAdmin { doc /* Admin kind account: registers assets, issues enrollment codes; never touches an owned asset. */ }
    part def Attacker { doc /* Adversary: stolen session, MITM CAN device (SA 0x27), replayed batch, cross-asset cert, TLS downgrade. */ }

    // ------------------------------------------------------------------ system
    // The system under consideration is the daily-server deployment plus the
    // gateways; assets/lab boards are its environment (see 03-structure.sysml).

    // ------------------------------------------------------------- use cases
    use case def ReadStoredTelemetry {
        doc /* GET /v1/assets/{id}/telemetry — stored history, filtered by grants, epoch and window (max 24 h). */
        subject server : DailyServer;
        actor reader : Owner;
        actor grantee : ServiceProvider;
        include AuthorizationDecision;
    }
    use case def ReadLiveTelemetry {
        doc /* GET /v1/assets/{id}/latest — newest sample per signal, max 10 s old. */
        subject server : DailyServer;
        actor reader : Owner;
        actor grantee : ServiceProvider;
        include AuthorizationDecision;
    }
    use case def GrantScopedAccess {
        doc /* POST /v1/assets/{id}/grants — owner creates a scoped, time-boxed, epoch-bound grant. Sensitive action: fresh MFA. */
        subject server : DailyServer;
        actor owner : Owner;
        include AuthorizationDecision;
    }
    use case def RevokeAccess {
        doc /* DELETE /v1/assets/{id}/grants/{grant_id} — owner deletes a grant; effective immediately. */
        subject server : DailyServer;
        actor owner : Owner;
        include AuthorizationDecision;
    }
    use case def EnrollAsset {
        doc /* POST /v1/assets/{id}/enroll — claimant presents the one-time enrollment code; owner set, epoch = 1. */
        subject server : DailyServer;
        actor claimant : Owner;
        actor admin : ProvisioningAdmin;
        include AuthorizationDecision;
    }
    use case def OfferTransfer {
        doc /* POST /v1/assets/{id}/transfers — owner names a buyer; one pending offer per asset, 24 h expiry. */
        subject server : DailyServer;
        actor owner : Owner;
        include AuthorizationDecision;
    }
    use case def AcceptTransfer {
        doc /* POST /v1/transfers/{tid}/accept — the named buyer only; owner, epoch, grants and offer change in one transaction. */
        subject server : DailyServer;
        actor buyer : Buyer;
        include AuthorizationDecision;
    }
    use case def CancelTransfer {
        doc /* POST /v1/transfers/{tid}/cancel — owner cancels a pending offer. */
        subject server : DailyServer;
        actor owner : Owner;
        include AuthorizationDecision;
    }
    use case def ReadAudit {
        doc /* GET /v1/assets/{id}/audit — owner reads the append-only audit log for the asset. */
        subject server : DailyServer;
        actor owner : Owner;
        include AuthorizationDecision;
    }
    use case def IngestTelemetry {
        doc /* POST /v1/ingest on :8443 — gateway publishes sealed batches over mTLS for its bound asset only. */
        subject server : DailyServer;
        actor gw : Gateway;
        include AuthorizationDecision;
    }
    use case def AuthorizationDecision {
        doc /* Every route and ingest call asks pdp.decide() — the single denial point (STR-003). */
        subject pdp : PolicyDecisionPoint;
    }

    // --------------------------------------------------------- attacker use cases
    // Each is a scenario the system must defeat; the verifying tests are named
    // in view 7 and in docs/vv/rtm.md (pentest, unit and integration tiers).

    use case def DealerTakeover {
        doc /* Kia dealer-portal failure: a self-registered dealer account tries to demote/replace the owner. Denied: no self-registration route, dealer is not an owner-only actor, no_grant. */
        subject server : DailyServer;
        actor attacker : Attacker;
        include AuthorizationDecision;
    }
    use case def InjectFromKnownMitmSa {
        doc /* The S01 MITM device injects frames at source address 39 (0x27). Dropped before decoding, counted as mitm_dropped (STR-011). Limitation: a CAN source address authenticates nothing; a node that spoofs a legitimate address (e.g. 0x00) is not detected (known weakness W3). */
        subject gw : Gateway;
        actor attacker : Attacker;
    }
    use case def ReplayIngest {
        doc /* Replayed or reordered batch: per-asset seq must strictly increase, else 409 conflict (STR-016). */
        subject server : DailyServer;
        actor attacker : Attacker;
        include AuthorizationDecision;
    }
    use case def CrossAssetRead {
        doc /* A subject or gateway credentialed for one asset reads another: 403 (cert->asset binding, grant asset match). */
        subject server : DailyServer;
        actor attacker : Attacker;
        include AuthorizationDecision;
    }
    use case def DowngradeTls {
        doc /* TLS 1.2 or plaintext connection attempt: refused, both listeners pin TLS 1.3 (STR-001). */
        subject server : DailyServer;
        actor attacker : Attacker;
    }
}
