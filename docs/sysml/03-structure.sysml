package Structure {
    /* View 3 — parts and interconnection. Self-contained: every other view
       imports this package. Trust boundaries are carried as the attribute
       trustBoundary on each top-level usage:
         TB0 = asset / lab board zone (CAN bus, passive listen only)
         TB1 = daily-server host (gateways uid tgw, services uid tsrv,
               keys under /etc/secure-telemetry/*, 0600)
         TB2 = campus / VPN clients (instructor vantage, CSU VPN)
       Ground truth: secure_telemetry/gateway/, ingest_server.py, api.py,
       api_main.py, db.py, storage.py, policy.py, tls.py, config.py, cli.py,
       deploy/pki/, spec §5.1, §5.6, §5.8. Rendered: diagrams/03-structure.puml */

    // ---------------------------------------------------------------- items
    item def CanFrame {
        attribute can_id : Integer;      // 29-bit extended J1939 id or 11-bit cluster id
        attribute extended : Boolean;
        attribute channel : String;      // can0 / can1
        attribute ts : Real;             // gateway receive time (board clocks untrusted)
    }
    item def DecodedSample {
        attribute signal : String;       // e.g. engine_speed (SPN 190)
        attribute ts : Real;
        attribute value : Real;          // raw * scale + offset
    }
    item def IngestBatch {
        attribute asset_id : String;
        attribute seq : Integer;         // strictly increasing per asset
        attribute samples : DecodedSample[1..2000];
    }
    item def StoredAck { attribute stored : Integer; }
    item def ErrorBody {
        attribute error : String;        // fixed code set, never internals
    }
    item def IngestStatus { attribute http_status : Integer; }   // 201|400|403|409|413|429
    item def ApiRequest {
        attribute method : String;       // GET/POST/DELETE
        attribute route : String;        // e.g. /v1/assets/{asset_id}/telemetry
        attribute bearer : String;       // opaque session token (hashed server-side)
    }
    item def ApiResponse { attribute http_status : Integer; }
    item def LoginRequest { attribute username : String; attribute password : String; }
    item def MfaChallenge { attribute mfa_token : String; attribute code : String; }
    item def SessionToken { doc /* 256-bit opaque; only its SHA-256 hash is stored. */ }
    item def TelemetryQuery {
        attribute asset_id : String;
        attribute signal : String[1..10];
        attribute since : Real;          // default now-3600, window <= 86400
        attribute until : Real;
    }
    item def GrantSpec {
        attribute grantee : String;      // username
        attribute signals : String[1..20];
        attribute modes : String[1..2];  // stored / live
        attribute not_after : Real;
    }
    item def GrantView {
        attribute asset_id : String;
        attribute grantee_id : Integer;
        attribute signals : String[0..*];  // frozenset in code (model.py)
        attribute modes : String[0..*];
        attribute not_before : Real;
        attribute not_after : Real;
        attribute epoch : Integer;      // must equal asset.epoch to count
    }
    item def TransferOffer {
        attribute asset_id : String;
        attribute from_id : Integer;
        attribute to_id : Integer;      // the named buyer; never taken from a request
        attribute epoch : Integer;
        attribute expires : Real;       // 24 h
        attribute status : String;      // pending|accepted|cancelled|expired
    }
    item def AuditRow {
        attribute ts : Real; attribute actor : String; attribute action : String;
        attribute asset_id : String; attribute outcome : String; attribute reason : String;
    }
    item def Decision { attribute allow : Boolean; attribute reason : String; }

    // ---------------------------------------------------------------- ports
    port def CandumpOut { out item frames : CanFrame[0..*]; }
    port def CandumpIn  { in  item frames : CanFrame[0..*]; }
    port def IngestClientPort { out item batches : IngestBatch[0..*]; in item status : IngestStatus[0..*]; }
    port def IngestServerPort { in  item batches : IngestBatch[0..*]; out item status : IngestStatus[0..*]; }
    port def ApiClientPort { out item requests : ApiRequest[0..*]; in item responses : ApiResponse[0..*]; }
    port def ApiServerPort { in  item requests : ApiRequest[0..*]; out item responses : ApiResponse[0..*]; }

    // ------------------------------------------------------------ interfaces
    interface def SshCandumpLink {
        doc /* Read-only CAN tap: `ssh <alias> candump -L <iface>` with a key restricted
               in the board's authorized_keys to exactly that command (no-pty,
               no-port-forwarding). Frames cross the TB0/TB1 boundary inside SSH. */
        end boardSide : CandumpOut;
        end gatewaySide : CandumpIn;
        item flow of CanFrame from boardSide to gatewaySide;
    }
    interface def ReplayLink {
        doc /* S01_bb candump fixture replayed through the same code path,
               timestamps rebased to wall clock. */
        end logSide : CandumpOut;
        end gatewaySide : CandumpIn;
        item flow of CanFrame from logSide to gatewaySide;
    }
    interface def MtlsIngestLink {
        doc /* TLS 1.3 mutual auth to 127.0.0.1:8443 on daily-server (loopback). The client certificate's
               SHA-256 fingerprint maps (access policy) to exactly one asset and
               the publish action. 413/429 are answered without draining secrets. */
        end gatewaySide : IngestClientPort;
        end serverSide : IngestServerPort;
        item flow of IngestBatch from gatewaySide to serverSide;
        item flow of IngestStatus from serverSide to gatewaySide;
    }
    interface def TlsApiLink {
        doc /* TLS 1.3 server-auth to 127.0.0.1:9443 on daily-server (loopback;
               people reach it from a daily-server SSH session). Humans authenticate with
               Argon2id password + TOTP (never self-registration) and carry an
               opaque Bearer session; authorization is per request in the PDP. */
        end clientSide : ApiClientPort;
        end serverSide : ApiServerPort;
        item flow of ApiRequest from clientSide to serverSide;
        item flow of ApiResponse from serverSide to clientSide;
    }

    // ---------------------------------------------------------- part defs
    part def Ecu {
        attribute source_address : Integer;  // 0x00 engine, 0x03 transmission, 0x0B brakes, 0x31 body
    }
    part def CanBus { attribute iface : String; }
    part def Asset {
        attribute id : String;
        part bus : CanBus[0..2];
        part ecus : Ecu[0..*];
    }
    part def LabBoard {
        attribute host : String;      // ssh alias
        attribute address : String;   // 192.168.1.0/26 device subnet
        attribute iface : String;
        port candump : CandumpOut;
    }
    part def ReplayLog {
        attribute path : String;      // tests/fixtures/s01_excerpt.log (trimmed, no GPS PGNs)
        port candump : CandumpOut;
    }

    // gateway internals (secure_telemetry/gateway/)
    part def CanSource { doc /* Abstract read-only frame source. Never transmits. */ }
    part def SshCandumpSource :> CanSource {
        attribute host_alias : String;
        attribute iface : String;
        doc /* Fixed argv, no shell; restart backoff 1 s doubling to 30 s. */
    }
    part def LogReplaySource :> CanSource {
        attribute path : String;
        attribute speed : Real = 1.0;
        doc /* Wall-clock rebased so ts passes the server's freshness window. */
    }
    part def SocketCanSource :> CanSource {
        attribute iface : String;
        doc /* python-can, receive_own_messages=False (bbb_48 if it returns). */
    }
    part def SignalCatalog {
        doc /* j1939/catalog.py: per-asset; exactly one source address per signal;
               SA 0x27 never a catalog source. */
        attribute signals : String[0..*];
    }
    part def Pipeline {
        doc /* gateway/pipeline.py: drop SA 0x27 before decoding; drop non-extended
               ids; unknown (PGN, SA) unwanted; J1939-71 not-available yields no
               sample. Counters: frames, malformed, mitm_dropped, unwanted,
               not_available, samples. Never raises. */
    }
    part def Uplink {
        doc /* gateway/uplink.py: bounded memory-only buffer; seq strictly
               increasing across restarts; 400/413 drop, 403/409/429/5xx retry. */
        attribute max_buffer : Integer = 10000;
        attribute max_batch : Integer = 2000;
        attribute max_age_s : Real = 290.0;    // under the server's 300 s window
    }
    part def Gateway {
        attribute asset_id : String;
        attribute uid : String;               // tgw on daily-server
        attribute key_dir : String;           // /etc/secure-telemetry/gateway (0600)
        part source : CanSource;
        part catalog : SignalCatalog;
        part pipeline : Pipeline;
        part uplink : Uplink;
        port can_in : CandumpIn;
        port ingest_out : IngestClientPort;
    }

    // server internals (secure_telemetry/*.py)
    part def IngestServer {
        doc /* ingest_server.py: stdlib ThreadingHTTPServer, TLS 1.3 CERT_REQUIRED;
               handshake in the worker thread with a timeout (D1 fix). */
        attribute listen_port : Integer = 8443;
        attribute bindAddress : String = "127.0.0.1";
        attribute max_body_bytes : Integer = 1048576;
        attribute max_samples : Integer = 2000;
        attribute past_window_s : Real = 300.0;
        attribute future_window_s : Real = 30.0;
        attribute rate_per_second : Real = 20.0;   // token bucket per fingerprint
        attribute handshake_timeout_s : Real = 5.0;
        attribute request_timeout_s : Real = 10.0;
        port mtls : IngestServerPort;
    }
    part def ReaderApi {
        doc /* api.py + api_main.py: FastAPI under uvicorn, context tightened to
               TLS 1.3. Every route resolves the session, then asks the PDP. */
        attribute listen_port : Integer = 9443;
        attribute bindAddress : String = "127.0.0.1";
        port tls : ApiServerPort;
    }
    part def PolicyDecisionPoint {
        doc /* pdp.py decide(): the one function every route and ingest call asks;
               deny by default, fail closed (see 05-actions.sysml). */
    }
    part def OwnershipService {
        doc /* ownership.py: register/enroll/grant/revoke/offer/cancel/accept,
               epoch_at, audit_for; grant, revoke, offer, cancel and accept each
               decide and write under one BEGIN IMMEDIATE. */
    }
    part def AuthService {
        doc /* auth.py: Argon2id + TOTP, opaque hashed sessions. Every password
               or TOTP attempt is reserved atomically before it is verified;
               5 failures lock the account for 900 s. A lock from wrong passwords
               only blocks new logins; a lock from TOTP guessing also ends the
               user's sessions; each session also dies after 5 failed reauths. */
        attribute idle_seconds : Integer = 900;
        attribute absolute_seconds : Integer = 28800;
        attribute mfa_token_seconds : Integer = 120;
        attribute lockout_failures : Integer = 5;
        attribute lockout_seconds : Integer = 900;
        attribute mfa_fresh_seconds : Real = 300.0;
    }
    part def SqlCipherDb {
        doc /* db.py: whole-database encryption under K_db (32-byte file, PRAGMA
               key as first statement); users, sessions, assets, epochs, grants,
               transfers, samples, ingest_seq, audit; WAL; append-only audit
               triggers. */
    }
    part def SampleCipher {
        doc /* storage.py: per-sample AES-256-GCM under K_row;
               AAD = asset|epoch|signal|seq|capture_ts; envelope "STEL\\x02" ||
               nonce || ciphertext. */
    }
    part def EncryptedStore {
        part db : SqlCipherDb;
        part cipher : SampleCipher;
    }
    part def AuditLog { doc /* db.py audit table + audit_no_update/audit_no_delete triggers. */ }
    part def AccessPolicyFile {
        doc /* policy.py: {"clients": {"<sha256 fp>": {"actions": ["publish","health"], "asset": "..."}}} */
    }
    part def KeyFileChecks {
        doc /* config.py check_key_files(): TLS key, K_db, K_row distinct and 0600. */
    }
    part def DailyServer {
        attribute uid : String;              // tsrv
        attribute key_dir : String;          // /etc/secure-telemetry/server (0600)
        part ingestServer : IngestServer;
        part readerApi : ReaderApi;
        part policyDecisionPoint : PolicyDecisionPoint;
        part ownershipService : OwnershipService;
        part authService : AuthService;
        part encryptedStore : EncryptedStore;
        part auditLog : AuditLog;
        part accessPolicyFile : AccessPolicyFile;
        part keyFileChecks : KeyFileChecks;
    }
    part def ProvisioningCli {
        doc /* cli.py on the daily-server shell: bootstrap-admin (only while no
               admin exists), create-user, register-asset; admin actions need
               password + TOTP. */
    }
    part def Pki {
        doc /* deploy/pki: private CA on the team's machines; the CA key is never
               on daily-server; server SAN daily-server.research.colostate.edu;
               one client cert per asset, SAN URI urn:asset:<id>, clientAuth only. */
    }
    part def OfflineCa { doc /* make_ca.py: refuses to overwrite an existing CA. */ }
    part def LeafCert { attribute san : String; attribute eku : String; }
    part def Clients {
        doc /* TB2: instructor/peers over campus network or CSU VPN; reach the API
               from the daily-server shell or the subnet. */
        port api : ApiClientPort;
    }

    // ------------------------------------------------- usages by trust zone
    // TB0 — asset / board zone (strictly passive; nothing installed on boards)
    part aEng45 : Asset {
        attribute id = "A-ENG-45"; attribute trustBoundary = "TB0";
        part bus : CanBus { attribute iface = "can0"; }
        part engine : Ecu { attribute source_address = 0x00; }   // Cummins
        part retarder : Ecu { attribute source_address = 0x0F; }
    }
    part aDet46 : Asset {
        attribute id = "A-DET-46"; attribute trustBoundary = "TB0";
        part bus : CanBus { attribute iface = "can0"; }
        part engine : Ecu { attribute source_address = 0x00; }   // Detroit CPC4
    }
    part aBrk51 : Asset {
        attribute id = "A-BRK-51"; attribute trustBoundary = "TB0";
        part bus : CanBus { attribute iface = "can1"; }
        part brakes : Ecu { attribute source_address = 0x0B; }   // Bendix
    }
    part aS01 : Asset {
        attribute id = "A-S01"; attribute trustBoundary = "TB0";
        doc /* Recorded truck drive: can1 is the J1939 bus (engine 0x00,
               transmission 0x03, brakes 0x0B, body 0x31); can0 carries cluster
               traffic including the Phase-2 MITM device. */
        part can0 : CanBus { attribute iface = "can0"; }
        part can1 : CanBus { attribute iface = "can1"; }
        part engine : Ecu { attribute source_address = 0x00; }
        part transmission : Ecu { attribute source_address = 0x03; }
        part brakes : Ecu { attribute source_address = 0x0B; }
        part body : Ecu { attribute source_address = 0x31; }
        part mitmDevice : Ecu {
            attribute source_address = 0x27;   // attacker, two approved windows
            attribute trustBoundary = "TB0";
        }
    }
    part beacon4 : LabBoard {
        attribute host = "beacon_4"; attribute address = "192.168.1.45";
        attribute iface = "can0"; attribute trustBoundary = "TB0";
    }
    part beacon46 : LabBoard {
        attribute host = "beacon_46"; attribute address = "192.168.1.46";
        attribute iface = "can0"; attribute trustBoundary = "TB0";
    }
    part beaglebone : LabBoard {
        attribute host = "beaglebone"; attribute address = "192.168.1.51";
        attribute iface = "can1"; attribute trustBoundary = "TB0";
    }
    part s01ReplayLog : ReplayLog {
        attribute path = "tests/fixtures/s01_excerpt.log"; attribute trustBoundary = "TB0";
    }

    // TB1 — daily-server host (192.168.1.1; jump host for the device subnet)
    part gatewayAEng45 : Gateway {
        attribute asset_id = "A-ENG-45"; attribute trustBoundary = "TB1";
        part source : SshCandumpSource { attribute host_alias = "beacon_4"; attribute iface = "can0"; }
    }
    part gatewayADet46 : Gateway {
        attribute asset_id = "A-DET-46"; attribute trustBoundary = "TB1";
        part source : SshCandumpSource { attribute host_alias = "beacon_46"; attribute iface = "can0"; }
    }
    part gatewayABrk51 : Gateway {
        attribute asset_id = "A-BRK-51"; attribute trustBoundary = "TB1";
        part source : SshCandumpSource { attribute host_alias = "beaglebone"; attribute iface = "can1"; }
    }
    part gatewayAS01 : Gateway {
        attribute asset_id = "A-S01"; attribute trustBoundary = "TB1";
        doc /* Replay through the same pipeline/uplink code path; can also run on
               the laptop through the SSH tunnel for a real-interface capture. */
        part source : LogReplaySource { attribute path = "tests/fixtures/s01_excerpt.log"; }
    }
    part dailyServer : DailyServer {
        attribute uid = "tsrv"; attribute trustBoundary = "TB1";
        attribute key_dir = "/etc/secure-telemetry/server";
    }
    part provisioningCli : ProvisioningCli { attribute trustBoundary = "TB1"; }
    part signalCatalog : SignalCatalog {
        doc /* The union of per-asset catalogs: engine set (engine_speed SPN 190,
               coolant_temp 110, oil_pressure 100, vehicle_speed 84, fuel_level 96
               from SA 0x31 on A-S01) and brake set (brake_pedal 521, abs_active
               563, front_axle_speed 904, wheel_speed_fl 1592 from SA 0x0B). */
    }

    // PKI — offline zone (team machines; CA key never crosses to TB1)
    part pki : Pki { doc /* Root of trust for all TLS identities. */ }
    part offlineCa : OfflineCa { doc /* Trust zone: offline (team machines only). */ }
    part serverCert : LeafCert { attribute san = "daily-server.research.colostate.edu"; }
    part gatewayCertAEng45 : LeafCert { attribute san = "urn:asset:A-ENG-45"; attribute eku = "clientAuth"; }
    part gatewayCertADet46 : LeafCert { attribute san = "urn:asset:A-DET-46"; attribute eku = "clientAuth"; }
    part gatewayCertABrk51 : LeafCert { attribute san = "urn:asset:A-BRK-51"; attribute eku = "clientAuth"; }

    // TB2 — campus / VPN clients
    part apiClients : Clients { attribute trustBoundary = "TB2"; }

    // ---------------------------------------------------------- connections
    // read-only CAN taps (TB0 -> TB1), frames restamped at the gateway
    interface sshCandumpLink : SshCandumpLink connect beacon4.candump to gatewayAEng45.can_in;
    interface sshCandumpLink46 : SshCandumpLink connect beacon46.candump to gatewayADet46.can_in;
    interface sshCandumpLinkBrk : SshCandumpLink connect beaglebone.candump to gatewayABrk51.can_in;
    interface replayLink : ReplayLink connect s01ReplayLog.candump to gatewayAS01.can_in;

    // gateway -> ingest, TLS 1.3 mTLS on :8443, one cert per asset
    interface mtlsIngestAEng45 : MtlsIngestLink connect gatewayAEng45.ingest_out to dailyServer.ingestServer.mtls;
    interface mtlsIngestADet46 : MtlsIngestLink connect gatewayADet46.ingest_out to dailyServer.ingestServer.mtls;
    interface mtlsIngestABrk51 : MtlsIngestLink connect gatewayABrk51.ingest_out to dailyServer.ingestServer.mtls;
    interface mtlsIngestAS01 : MtlsIngestLink connect gatewayAS01.ingest_out to dailyServer.ingestServer.mtls;

    // humans -> reader API, TLS 1.3 server-auth on :9443
    interface tlsApiLink : TlsApiLink connect apiClients.api to dailyServer.readerApi.tls;
}
