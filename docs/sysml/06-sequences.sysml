package Sequences {
    /* View 6 — time-ordered scenarios as SysML v2 occurrences. Real routes,
       ports and status codes from api.py / ingest_server.py / ownership.py.
       Rendered: diagrams/06-seq-ingest.puml, 06-seq-login.puml,
       06-seq-read-allowed-denied.puml, 06-seq-transfer.puml. */

    import Structure::*;

    // local message payloads not needed structurally
    item def EnrollRequest { attribute code : String; }
    item def TransferAccept { attribute transfer_id : Integer; }

    // ------------------------------------------------------------------
    // 1. mTLS ingest — gateway A-ENG-45 -> daily-server :8443.
    // ------------------------------------------------------------------
    occurrence def MtlsIngest {
        doc /* One batch from a live asset, happy path. */
        ref part gw : Gateway;                       // gatewayAEng45 (uid tgw)
        ref part ingest : IngestServer;              // dailyServer.ingestServer :8443
        ref part policy : AccessPolicyFile;          // fingerprint -> asset binding
        ref part pdp : PolicyDecisionPoint;
        ref part store : EncryptedStore;
        ref part audit : AuditLog;

        message tls13Handshake of ApiRequest from gw to ingest;
        doc /* TLS 1.3 only, CERT_REQUIRED; handshake runs in the worker thread
               with a 5 s timeout (defect D1 fix). */
        message certFingerprint of ApiRequest from ingest to policy;
        message identityBound of Decision from policy to ingest;
        doc /* sha256(DER cert) -> {actions: [publish, health], asset: A-ENG-45};
               an unlisted or untrusted cert ends here with 403 forbidden. */
        message postIngest of IngestBatch from gw to ingest;
        doc /* POST /v1/ingest {asset_id, seq, samples:[{signal, ts, value}]} */
        message askDecide of Decision from ingest to pdp;
        doc /* decide(gateway, ingest, asset): cert asset == body asset, else
               403 (reason wrong_asset, audited). */
        message allowIngest of Decision from pdp to ingest;
        message checkSeq of Decision from ingest to store;
        doc /* BEGIN IMMEDIATE on ingest_seq: seq must exceed last_seq, else
               409 conflict (reason "replay", audited). */
        message stampAndSeal of StoredAck from ingest to store;
        doc /* epoch_at(asset, ts) then AES-256-GCM seal with AAD
               asset|epoch|signal|seq|ts, one insert transaction. */
        message reply201 of IngestStatus from ingest to gw;
        doc /* 201 {"stored": n}. Accepted batches are not audited (CAN-rate
               volume); they are traceable through ingest_seq and the access
               log. A 413 or 429 answers without any state change. */
    }

    // ------------------------------------------------------------------
    // 2. Login + TOTP — client -> reader API :9443.
    // ------------------------------------------------------------------
    occurrence def LoginTotp {
        doc /* Argon2id password then TOTP; opaque session stored hashed. */
        ref part client : Clients;                   // apiClients (TB2)
        ref part api : ReaderApi;                    // dailyServer.readerApi :9443
        ref part auth : AuthService;
        ref part store : EncryptedStore;

        message postLogin of LoginRequest from client to api;
        doc /* POST /v1/auth/login {username, password}; unknown user and wrong
               password produce the same 401 {"error":"unauthenticated"}; 5
               failures lock the account for 900 s (429 rate_limited). */
        message verifyArgon2 of LoginRequest from api to auth;
        message mfaToken of SessionToken from auth to client;
        doc /* 200 {mfa_token}: single-use, 120 s, held only in process memory. */
        message postMfa of MfaChallenge from client to api;
        doc /* POST /v1/auth/mfa {mfa_token, code} */
        message checkTotp of MfaChallenge from api to auth;
        doc /* pyotp verify with valid_window=1; a replayed step is rejected via
               totp_last_step (rowcount must be 1). */
        message sessionToken of SessionToken from auth to client;
        doc /* 200 {session}: 256-bit opaque; only its SHA-256 hash is stored. */
        message keepHashed of SessionToken from auth to store;
        doc /* Later: idle > 900 s or age > 8 h deletes the row; POST
               /v1/auth/reauth {code} refreshes mfa_at for sensitive actions. */
    }

    // ------------------------------------------------------------------
    // 3. Allowed read — owner, stored history.
    // ------------------------------------------------------------------
    occurrence def AllowedRead {
        doc /* The owner reads a stored signal at the current epoch. */
        ref part ownerClient : Clients;
        ref part api : ReaderApi;                    // :9443
        ref part auth : AuthService;
        ref part pdp : PolicyDecisionPoint;
        ref part store : EncryptedStore;
        ref part audit : AuditLog;

        message getTelemetry of TelemetryQuery from ownerClient to api;
        doc /* GET /v1/assets/A-ENG-45/telemetry?signal=engine_speed&since=... ;
               Bearer session. */
        message resolveSession of SessionToken from api to auth;
        message subject of Decision from auth to api;
        doc /* Subject(person, user_id, mfa_at) — authentication only. */
        message decide of Decision from api to pdp;
        doc /* decide(owner, read_stored, asset, grants, signal="engine_speed"):
                   is_owner at epoch n -> allow "ok". */
        message allow of Decision from pdp to api;
        message loadEpoch of TelemetryQuery from api to store;
        doc /* load_samples filtered to asset, epoch = n, granted signals,
               window (<= 24 h), limit 10 000; each envelope opened with its
               own AAD. */
        message samples of IngestBatch from store to api;
        message ok200 of ApiResponse from api to ownerClient;
        doc /* 200 {asset_id, epoch, samples}. */
        message allowRow of AuditRow from api to audit;   // allow, "ok"
    }

    // ------------------------------------------------------------------
    // 4. Denied reads — five distinct reasons, one uniform 403/401 body.
    // ------------------------------------------------------------------
    occurrence def DeniedReadOutsider {
        doc /* No or invalid Bearer token. */
        ref part outsider : Clients;
        ref part api : ReaderApi;
        message getTelemetry of TelemetryQuery from outsider to api;
        message unauthorized401 of ErrorBody from api to outsider;
        doc /* 401 {"error":"unauthenticated"} — rule 1. */
    }
    occurrence def DeniedReadDealer {
        doc /* Authenticated dealer (org label) with no grant — the Kia scenario. */
        ref part dealerClient : Clients;
        ref part api : ReaderApi;
        ref part pdp : PolicyDecisionPoint;
        ref part audit : AuditLog;
        message getTelemetry of TelemetryQuery from dealerClient to api;
        message decide of Decision from api to pdp;
        doc /* org "dealer" is not an input to decide(); not the owner, no
               grant -> Deny("no_grant"). */
        message denyNoGrant of Decision from pdp to api;
        message denyRow of AuditRow from api to audit;   // deny, "no_grant"
        message forbidden403 of ErrorBody from api to dealerClient;
        doc /* 403 {"error":"forbidden"} — the reason code goes to the audit
               log, not the client. */
    }
    occurrence def DeniedReadWrongSignal {
        doc /* A service grantee asks for a signal outside its grant. */
        ref part serviceClient : Clients;
        ref part api : ReaderApi;
        ref part pdp : PolicyDecisionPoint;
        message getTelemetry of TelemetryQuery from serviceClient to api;
        doc /* GET .../telemetry?signal=fuel_level with a grant of
               {engine_speed, coolant_temp} at epoch n. */
        message decide of Decision from api to pdp;
        doc /* grant matches asset and epoch, but signal not in grant.signals
               -> Deny("no_grant"). */
        message forbidden403 of ErrorBody from api to serviceClient;
    }
    occurrence def DeniedReadCrossAsset {
        doc /* A subject credentialed/granted for A-ENG-45 reads A-DET-46. */
        ref part serviceClient : Clients;
        ref part api : ReaderApi;
        ref part pdp : PolicyDecisionPoint;
        message getOtherAsset of TelemetryQuery from serviceClient to api;
        doc /* GET /v1/assets/A-DET-46/telemetry?signal=engine_speed */
        message decide of Decision from api to pdp;
        doc /* grants are per (asset, grantee, epoch): no grant row for
               A-DET-46 -> Deny("no_grant"). For a gateway the same rule is
               decide(wrong_asset) on ingest. */
        message forbidden403 of ErrorBody from api to serviceClient;
    }
    occurrence def DeniedReadAfterRevoke {
        doc /* The owner revoked the grant; the very next read is denied. */
        ref part serviceClient : Clients;
        ref part api : ReaderApi;
        ref part pdp : PolicyDecisionPoint;
        message getTelemetry of TelemetryQuery from serviceClient to api;
        message decide of Decision from api to pdp;
        doc /* The grant row was deleted; nothing is cached -> Deny("no_grant"). */
        message forbidden403 of ErrorBody from api to serviceClient;
    }

    // ------------------------------------------------------------------
    // 5. Transfer offer / accept.
    // ------------------------------------------------------------------
    occurrence def TransferOfferAccept {
        doc /* Owner offers, named buyer accepts: one atomic transaction. */
        ref part ownerClient : Clients;
        ref part buyerClient : Clients;
        ref part api : ReaderApi;                    // :9443
        ref part auth : AuthService;
        ref part pdp : PolicyDecisionPoint;
        ref part ownership : OwnershipService;
        ref part store : EncryptedStore;
        ref part audit : AuditLog;

        message offer of GrantSpec from ownerClient to api;
        doc /* POST /v1/assets/A-ENG-45/transfers {buyer: "buyer"} with Bearer
               session and fresh MFA (mfa_at <= 300 s old, else 403 stale_mfa). */
        message decideOffer of Decision from api to pdp;
        doc /* decide(owner, offer, asset): rule 9 owner-only -> allow. */
        message insertOffer of TransferOffer from ownership to store;
        doc /* Unique partial index: a second pending offer -> 409 conflict. */
        message created201 of TransferOffer from api to ownerClient;
        doc /* 201 {transfer_id}; expires after 24 h, bound to epoch n. */

        message accept of TransferAccept from buyerClient to api;
        doc /* POST /v1/transfers/{transfer_id}/accept — fresh MFA required. */
        message beginImmediate of Decision from ownership to store;
        doc /* BEGIN IMMEDIATE before reading the offer (see 05-actions). */
        message decideAccept of Decision from ownership to pdp;
        doc /* decide(buyer, accept, ...): offer pending, this epoch, from the
               current owner, naming THIS subject -> allow; anything else
               Deny("not_named_buyer") -> 403. */
        message ownerEpochGrantsOffer of Decision from ownership to store;
        doc /* owner := buyer; epoch := n+1; epochs row; DELETE grants;
               offer accepted — one commit. */
        message acceptAudit of AuditRow from ownership to audit;
        message accepted204 of ApiResponse from api to buyerClient;   // 204
    }

    // ------------------------------------------------------------------
    // 6. Post-transfer: the old owner and old grantee are cut off at once.
    // ------------------------------------------------------------------
    occurrence def PostTransferDenial {
        doc /* Every reader is re-evaluated against the new epoch n+1. */
        ref part oldOwnerClient : Clients;           // the seller
        ref part oldGranteeClient : Clients;         // e.g. the service account
        ref part buyerClient : Clients;
        ref part api : ReaderApi;
        ref part pdp : PolicyDecisionPoint;
        ref part store : EncryptedStore;
        ref part audit : AuditLog;

        message oldOwnerRead of TelemetryQuery from oldOwnerClient to api;
        message decideOldOwner of Decision from api to pdp;
        doc /* is_owner false at epoch n+1 -> Deny("no_grant"). */
        message forbidden403Owner of ErrorBody from api to oldOwnerClient;

        message oldGranteeRead of TelemetryQuery from oldGranteeClient to api;
        message decideOldGrantee of Decision from api to pdp;
        doc /* grant rows deleted AND grant.epoch != asset.epoch -> Deny("no_grant"). */
        message forbidden403Grantee of ErrorBody from api to oldGranteeClient;
        message denyRow of AuditRow from api to audit;

        message buyerRead of TelemetryQuery from buyerClient to api;
        message decideBuyer of Decision from api to pdp;
        doc /* is_owner at epoch n+1 -> allow. */
        message loadNewEpoch of TelemetryQuery from api to store;
        doc /* load_samples filters epoch = n+1: pre-transfer samples keep the
               epoch in force at capture time and are invisible to the buyer. */
        message ok200 of ApiResponse from api to buyerClient;
    }

    // ------------------------------------------------------------------
    // 7. Account invitation and vehicle enrollment.
    // ------------------------------------------------------------------
    occurrence def EnrollAccountAndVehicle {
        doc /* Sequence rendered in diagrams/06-seq-enroll.puml. */
        ref part inviterClient : Clients;             // dealer or owner
        ref part inviteeClient : Clients;             // named username
        ref part adminClient : Clients;               // CLI on daily-server
        ref part api : ReaderApi;                     // :9443
        ref part auth : AuthService;
        ref part pdp : PolicyDecisionPoint;
        ref part ownership : OwnershipService;
        ref part store : EncryptedStore;
        ref part audit : AuditLog;

        message inviteNamedUser of EnrollRequest from inviterClient to api;
        doc /* Fresh MFA; POST /v1/invites names the username and returns a
               single-use code shown once for out-of-band delivery. */
        message redeemInvite of EnrollRequest from inviteeClient to api;
        doc /* The invitee supplies the bound username and code, chooses their
               own password, and receives their own TOTP otpauth secret. */
        message createAccount of LoginRequest from api to auth;
        message persistAccount of Decision from auth to store;
        message registerAsset of EnrollRequest from adminClient to ownership;
        doc /* The admin registers the unowned asset and delivers its single-use
               enrollment code to the owner out of band. */
        message reauthOwner of MfaChallenge from inviteeClient to api;
        message enrollAsset of EnrollRequest from inviteeClient to ownership;
        doc /* Fresh MFA (<= 300 s); the PDP requires an unowned asset and a
               matching enrollment-code hash. */
        message decideEnroll of Decision from ownership to pdp;
        message establishEpoch1 of Decision from ownership to store;
        doc /* owner_id := invitee; epoch := 1; INSERT epochs(1, now). */
        message enrolled204 of ApiResponse from api to inviteeClient;
        message replayEnroll of EnrollRequest from inviteeClient to ownership;
        message denyAlreadyEnrolled of Decision from pdp to ownership;
        message replayForbidden403 of ErrorBody from api to inviteeClient;
        doc /* Reusing the code is refused because the asset is already owned. */
        message denyRow of AuditRow from ownership to audit;
    }

    // ------------------------------------------------------------------
    // 8. Telemetry path — bus capture through current-epoch read.
    // ------------------------------------------------------------------
    occurrence def TelemetryPath {
        doc /* Sequence rendered in diagrams/06-seq-telemetry.puml. */
        ref part bus : Vehicle;
        ref part gw : Gateway;
        ref part ingest : IngestServer;               // :8443
        ref part policy : AccessPolicyFile;
        ref part ownership : OwnershipService;
        ref part store : EncryptedStore;
        ref part ownerClient : Clients;
        ref part api : ReaderApi;                     // :9443
        ref part pdp : PolicyDecisionPoint;
        ref part audit : AuditLog;

        message candumpReadOnly of IngestBatch from bus to gw;
        doc /* SSH forced command candump -L provides read-only bus capture. */
        message decodeJ1939 of IngestBatch from gw to gw;
        doc /* The gateway decodes J1939 and drops SA 0x27 before cataloging. */
        message postIngestTls13 of IngestBatch from gw to ingest;
        doc /* mTLS 1.3 POST /v1/ingest; the client-certificate fingerprint is
               bound to the publishing asset, and a wrong asset is refused. */
        message bindIdentity of Decision from ingest to policy;
        message stampEpoch of Decision from ingest to ownership;
        doc /* epoch_at(asset, ts) stamps each sample with the ownership epoch
               in force at its timestamp. */
        message sealAndStore of StoredAck from ingest to store;
        doc /* AES-256-GCM per row with asset|epoch|signal|seq|ts AAD, persisted
               in the encrypted SQLCipher store. */
        message getCurrentEpoch of TelemetryQuery from ownerClient to api;
        message decideRead of Decision from api to pdp;
        doc /* The PDP checks owner or grant permissions for the requested mode
               and signals; denied reads return the uniform 403 response. */
        message loadCurrentEpoch of TelemetryQuery from api to store;
        doc /* latest_samples/load_samples filter epoch = asset.epoch, so only
               samples from the current ownership epoch are returned. */
        message samples of IngestBatch from store to api;
        message allowRow of AuditRow from api to audit;
        message ok200 of ApiResponse from api to ownerClient;
    }
}
