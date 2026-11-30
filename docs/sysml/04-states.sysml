package States {
    /* View 4 — state machines. Ground truth: ownership.py (register/enroll/
       offer/cancel/accept, epochs), auth.py (IDLE_SECONDS=900,
       ABSOLUTE_SECONDS=28800, MFA_TOKEN_SECONDS=120, MFA_FRESH_SECONDS=300),
       ingest_server.py (_store: 400/403/409/413/429 branches).
       Rendered: diagrams/04-ownership-states.puml, 04-session-states.puml. */

    import Structure::*;

    // ------------------------------------------------------------------
    // OwnershipLifecycle — one asset (db.py assets/epochs/transfers tables).
    // Registered: owner NULL, epoch 0, enrollment code issued (hashed, 24 h).
    // Owned(epoch n): owner set; every read and grant is bound to epoch n.
    // TransferPending: exactly one pending offer (unique index), bound to
    // epoch n, naming the buyer, expiring after 24 h.
    // ------------------------------------------------------------------
    state def OwnershipLifecycle {
        doc /* Registered -> Owned(epoch n) -> TransferPending -> Owned(n+1);
               cancel/expire return to Owned(n) with nothing changed. */

        first Registered;

        state Registered {
            doc /* Asset row exists (admin registered it); enroll_code_hash set;
                   owner_id NULL; epoch 0. */
        }
        state Owned {
            doc /* owner_id set; epoch >= 1; epochs row (asset_id, epoch,
                   started_at) records when it began. */
            entry recordEpochStart;   // INSERT INTO epochs
        }
        state TransferPending {
            doc /* transfers row status='pending', from_id = current owner,
                   to_id = named buyer, epoch = current epoch, expires = now+24h. */
            entry createOffer;        // one pending per asset, else conflict (409)
        }

        transition enrollT
            first Registered
            accept enrollWithValidCodeThenOwnedByNobody   // enroll(): owner set, epoch := 1, code consumed
            then Owned;
        transition reofferCodeT
            first Registered
            accept adminReissuesCodeWhileUnowned          // register_asset() on an unowned asset
            then Registered;
        transition offerT
            first Owned
            accept ownerOffersNamingBuyerWithFreshMfa     // offer_transfer()
            then TransferPending;
        transition cancelT
            first TransferPending
            accept ownerCancelsPendingOffer               // cancel_transfer(): status='cancelled'
            then Owned;
        transition expireT
            first TransferPending
            accept offerExpiresAfter24h                   // stale offers marked expired
            then Owned;
        transition acceptT
            first TransferPending
            accept namedBuyerAcceptsWithFreshMfa          // one transaction: owner:=buyer,
            then Owned;                                   // epoch:=n+1, grants deleted,
                                                          // offer accepted (see 05-actions)
        transition registerT
            first Owned
            accept never                                 // an admin can never touch an owned asset (Kia)
            then Registered;
    }

    // ------------------------------------------------------------------
    // SessionLifecycle — one human login (auth.py sessions table; the pending
    // MFA challenge lives only in process memory and dies with the process).
    // ------------------------------------------------------------------
    state def SessionLifecycle {
        doc /* PasswordVerified/MfaPending (120 s) -> Active -> FreshMfa window
               -> Expired idle/absolute -> LoggedOut. */

        first LoggedOut;

        state LoggedOut {
            doc /* No session row (or token unknown/hashed-mismatch): 401
                   unauthenticated. */
        }
        state MfaPending {
            doc /* begin_login() verified the Argon2id password and issued a
                   single-use mfa_token, valid 120 s, process-local, never
                   stored. Lockout: 5 failed password or TOTP attempts -> 900 s
                   (rate_limited); a TOTP-guessing lock also ends the sessions. */
            entry issueMfaToken;
        }
        state Active {
            doc /* complete_mfa() consumed the challenge on a non-replayed TOTP
                   (totp_last_step advances) and created a session row: token
                   stored SHA-256-hashed, created/last_seen/mfa_at set. Idle
                   limit 900 s, absolute limit 28800 s. */
            entry createHashedSessionRow;

            first FreshMfa;
            state FreshMfa {
                doc /* mfa_at within 300 s: sensitive actions (grant, revoke,
                       offer, cancel, accept, enroll) allowed. */
            }
            state StaleMfa {
                doc /* mfa_at older than 300 s: reads still allowed, sensitive
                       actions denied stale_mfa. */
            }
            transition staleT
                first FreshMfa
                accept mfaOlderThan300s
                then StaleMfa;
            transition reauthT
                first StaleMfa
                accept reauthWithNonReplayedTotp   // POST /v1/auth/reauth -> mfa_at := now
                then FreshMfa;
        }
        state Expired {
            doc /* resolve_session() deleted the row; the token is worthless. */
        }

        transition loginT
            first LoggedOut
            accept passwordVerifiedArgon2          // POST /v1/auth/login -> mfa_token
            then MfaPending;
        transition mfaT
            first MfaPending
            accept totpAcceptedWithinOneStepNoReplay  // POST /v1/auth/mfa -> session token
            then Active;
        transition mfaExpireT
            first MfaPending
            accept mfaTokenExpiresOrReusedAfter120s
            then LoggedOut;
        transition idleT
            first Active
            accept idleOver900s
            then Expired;
        transition absoluteT
            first Active
            accept ageOver28800s
            then Expired;
        transition logoutT
            first Active
            accept logout                            // POST /v1/auth/logout -> row deleted
            then LoggedOut;
    }

    // ------------------------------------------------------------------
    // GrantLifecycle — one grant row (db.py grants; created by owner only).
    // ------------------------------------------------------------------
    state def GrantLifecycle {
        doc /* Active -> Revoked | Expired | VoidedByTransfer. A grant authorizes
               reads only while grant.epoch == asset.epoch and
               not_before <= now <= not_after. */

        first Active;

        state Active {
            doc /* Row inserted by create_grant(): grantee, signals subset of the
                   asset catalog, modes subset of {stored, live}, not_before=now,
                   not_after (owner-chosen), epoch = current asset epoch. */
            entry insertGrantRow;   // owner only, fresh MFA required
        }
        state Revoked {
            doc /* DELETE /v1/assets/{asset_id}/grants/{grant_id}: row deleted;
                   denial is immediate on the next read (no cache). */
        }
        state Expired {
            doc /* now > not_after: row may remain but decide() matches nothing. */
        }
        state VoidedByTransfer {
            doc /* accept_transfer() deleted every grant for the asset when the
                   epoch advanced; old grantees are denied no_grant immediately. */
        }

        transition revokeT
            first Active
            accept ownerRevokesGrant
            then Revoked;
        transition expireT
            first Active
            accept nowPassesNotAfter
            then Expired;
        transition voidT
            first Active
            accept ownershipTransferAcceptedEpochAdvanced
            then VoidedByTransfer;
    }

    // ------------------------------------------------------------------
    // IngestBatchLifecycle — one POST /v1/ingest batch (ingest_server.py).
    // ------------------------------------------------------------------
    state def IngestBatchLifecycle {
        doc /* Received -> Rejected(400/403/409/413/429) | Stored(201). Every
               terminal state answers a uniform JSON body and denials are
               audited. Checks run in the coded order (see 05-actions). */

        first Received;

        state Received {
            doc /* TLS 1.3 handshake done in the worker thread (5 s timeout) with
                   CERT_REQUIRED; certificate fingerprint resolved to an identity. */
        }
        state Stored {
            doc /* 201 {"stored": n}: ingest_seq advance and the samples commit in
                   ONE BEGIN IMMEDIATE transaction (a failed store can be retried); each
                   sample stamped with the epoch in force at capture time
                   (epoch_at) and sealed with AAD asset|epoch|signal|seq|ts. */
            entry sealAndInsertRows;
        }
        state Rejected {
            doc /* Uniform {"error": code} (also for stdlib-level errors such as an
                   unsupported method). Audited: wrong_asset (under the caller's own
                   asset), a PDP deny and a replayed seq. Other rejections are logged
                   only. */
            state badRequest400 {   // malformed JSON, wrong shape, unknown signal, ts outside window, > 2000 samples
            }
            state forbidden403 {    // unlisted cert, no publish action, cert asset != body asset (decide: wrong_asset)
            }
            state conflict409 {     // seq <= last_seq for the asset (replay)
            }
            state tooLarge413 {     // Content-Length > 1 MiB (drained up to 4 MiB so the client can read it)
            }
            state rateLimited429 {  // token bucket per fingerprint (20/s)
            }
        }

        transition storeT
            first Received
            accept allChecksPassAndDecideAllowsIngest
            then Stored;
        transition bad400T
            first Received
            accept malformedOrUnknownSignalOrStaleTimestamp
            then Rejected;
        transition forbidden403T
            first Received
            accept certNotListedOrBoundToAnotherAsset
            then Rejected;
        transition conflict409T
            first Received
            accept seqNotStrictlyIncreasing
            then Rejected;
        transition tooLarge413T
            first Received
            accept bodyOverOneMiB
            then Rejected;
        transition rateLimited429T
            first Received
            accept tokenBucketEmpty
            then Rejected;
    }

    // entry actions referenced above (see 05-actions.sysml for full bodies)
    action recordEpochStart { doc /* INSERT INTO epochs(asset_id, epoch, started_at). */ }
    action createOffer { doc /* INSERT INTO transfers ... 'pending' (unique index guards one per asset). */ }
    action issueMfaToken { doc /* secrets.token_urlsafe(32); hash kept in process memory 120 s. */ }
    action createHashedSessionRow { doc /* INSERT INTO sessions (token_hash, user_id, created, last_seen, mfa_at). */ }
    action insertGrantRow { doc /* INSERT INTO grants (asset_id, grantee_id, signals, modes, not_before, not_after, epoch, created_by). */ }
    action sealAndInsertRows { doc /* store_samples(): seal each Sample, insert in one transaction. */ }
}
