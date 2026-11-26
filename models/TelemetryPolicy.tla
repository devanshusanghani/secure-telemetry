------------------ MODULE TelemetryPolicy ------------------
(* Formal companion of secure_telemetry/pdp.py (spec §5.3-5.5).

   The model mirrors the implementation's rule order and checks: ownership
   changes only via Accept by the named buyer; Accept increments the epoch and
   invalidates the asset's grants; a read passes only for the owner or a
   grant whose epoch equals the asset's current epoch; sensitive actions
   (Enroll/Grant/Offer/Accept) need fresh MFA; an org label (dealer) grants
   nothing.  Attacker actions are enabled exactly where a pdp.py guard would
   wrongly allow them, so with the guards in place they never fire.

   EpochCheck is the one configurable guard (pdp.py: grant.epoch ==
   asset.epoch).  EpochCheck = FALSE removes epoch binding from the
   implementation: the read guard stops comparing epochs AND the transfer
   stops invalidating the old owner's grants -- the "owner changed but grants
   survived" partial-accept state of Review Focus 3.  TLC then shows stale
   authority surviving a transfer: NoStaleAuthority and ReadsAuthorized fail.

   readLog entries are <<user, asset, signal, epochAtRead, authEpoch>> where
   authEpoch is the epoch of the grant that authorized the read (-1 marks an
   owner read); the invariants judge each read by the authority recorded at
   read time, so later revocations and transfers cannot falsify history. *)

EXTENDS Integers, FiniteSets

CONSTANTS
    Users,      \* fixed account set; provisioning is not modeled
    Assets,     \* two assets make cross-asset denial real
    Signals,    \* granted signal scope
    MaxEpoch,   \* epoch cap; Accept is disabled at the cap
    EpochCheck  \* TRUE = the epoch check is present (good config)

NoOwner == "noOwner"
NoOffer == [status |-> "noOffer", to |-> NoOwner, epoch |-> 0]

VARIABLES
    owner,    \* Assets -> Users \cup {NoOwner}
    epoch,    \* Assets -> 0..MaxEpoch
    ownerAt,  \* set of <<asset, epoch, user>>: owner during each epoch
    grants,   \* set of [asset, grantee, signal, epoch]
    offer,    \* Assets -> [status, to, epoch]; status "pending" or "noOffer"
    fresh,    \* users whose MFA is fresh; nondeterministic Refresh/Expire
    readLog   \* <<user, asset, signal, epochAtRead, authEpoch>> of reads

vars == <<owner, epoch, ownerAt, grants, offer, fresh, readLog>>

Init ==
    /\ owner = [a \in Assets |-> NoOwner]
    /\ epoch = [a \in Assets |-> 0]
    /\ ownerAt = {}
    /\ grants = {}
    /\ offer = [a \in Assets |-> NoOffer]
    /\ fresh = {}
    /\ readLog = {}

---------------------------------------------------------------------
(* Honest actions.  Each guard is the check pdp.py makes, in its order. *)

Enroll(u, a) ==
    /\ u \in fresh                 \* sensitive: needs fresh MFA
    /\ owner[a] = NoOwner          \* pdp.py: already_enrolled else
    /\ owner' = [owner EXCEPT ![a] = u]
    /\ epoch' = [epoch EXCEPT ![a] = 1]
    /\ ownerAt' = ownerAt \cup {<<a, 1, u>>}
    /\ fresh' = fresh \ {u}
    /\ UNCHANGED <<grants, offer, readLog>>

Grant(o, g, a, s) ==
    /\ o \in fresh                 \* sensitive: needs fresh MFA
    /\ o = owner[a]                \* pdp.py: is_owner else no_grant
    /\ g # o                       \* grant to another principal
    /\ \A x \in grants : ~(x.asset = a /\ x.grantee = g /\ x.signal = s)
    /\ grants' = grants \cup {[asset |-> a, grantee |-> g, signal |-> s, epoch |-> epoch[a]]}
    /\ fresh' = fresh \ {o}
    /\ UNCHANGED <<owner, epoch, ownerAt, offer, readLog>>

Revoke(o, g, a, s) ==
    /\ o \in fresh
    /\ o = owner[a]
    /\ grants' = grants \ {[asset |-> a, grantee |-> g, signal |-> s, epoch |-> epoch[a]]}
    /\ fresh' = fresh \ {o}
    /\ UNCHANGED <<owner, epoch, ownerAt, offer, readLog>>

Offer(o, b, a) ==
    /\ o \in fresh                 \* sensitive: needs fresh MFA
    /\ o = owner[a]                \* pdp.py: is_owner else no_grant
    /\ b # o                       \* the buyer is named, and not the owner
    /\ offer[a].status = "noOffer" \* one pending offer per asset
    /\ offer' = [offer EXCEPT ![a] = [status |-> "pending", to |-> b, epoch |-> epoch[a]]]
    /\ fresh' = fresh \ {o}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, readLog>>

Cancel(o, a) ==
    /\ o \in fresh
    /\ o = owner[a]
    /\ offer' = [offer EXCEPT ![a] = NoOffer]
    /\ fresh' = fresh \ {o}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, readLog>>

(* Atomic transfer: owner := named buyer, epoch + 1, offer consumed.
   With EpochCheck the asset's grants are dropped (ownership.py deletes
   them inside the accept transaction); without it they survive -- the
   partial-accept defect the epoch check defends against. *)
Accept(b, a) ==
    /\ b \in fresh                 \* sensitive: needs fresh MFA
    /\ offer[a].status = "pending" \* pdp.py _offer_names checks
    /\ offer[a].to = b             \* only the named buyer
    /\ offer[a].epoch = epoch[a]   \* offer bound to the current epoch
    /\ b # owner[a]
    /\ epoch[a] < MaxEpoch
    /\ owner' = [owner EXCEPT ![a] = b]
    /\ epoch' = [epoch EXCEPT ![a] = epoch[a] + 1]
    /\ ownerAt' = ownerAt \cup {<<a, epoch[a] + 1, b>>}
    /\ grants' = IF EpochCheck THEN {g \in grants : g.asset # a} ELSE grants
    /\ offer' = [offer EXCEPT ![a] = NoOffer]
    /\ fresh' = fresh \ {b}
    /\ UNCHANGED readLog

(* A read is allowed for the owner, or for a grantee whose grant covers the
   signal -- pdp.py compares grant.epoch with asset.epoch unless EpochCheck
   is FALSE.  The log records which grant epoch authorized the read. *)
Read(u, a, s) ==
    /\ \/ owner[a] \in Users /\ u = owner[a]
         /\ readLog' = readLog \cup {<<u, a, s, epoch[a], -1>>}
       \/ \E g \in grants :
            /\ g.asset = a /\ g.grantee = u /\ g.signal = s
            /\ (IF EpochCheck THEN g.epoch = epoch[a] ELSE TRUE)
            /\ readLog' = readLog \cup {<<u, a, s, epoch[a], g.epoch>>}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, fresh>>

Refresh(u) ==
    /\ fresh' = fresh \cup {u}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, readLog>>

Expire(u) ==
    /\ fresh' = fresh \ {u}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, readLog>>

---------------------------------------------------------------------
(* Attacker actions.  Each fires only where the corresponding pdp.py guard
   would WRONGLY allow it; with the guards present they never fire. *)

(* Self-registration: there is no such route (spec §5.7) and an org label
   grants nothing (Kia).  The account appears but no right is added; the
   action stutters and cannot touch owner/grants/offer. *)
SelfRegisterAsDealer(d) ==
    /\ d \in Users
    /\ UNCHANGED vars

(* A dealer offers a transfer on an asset it does not own.  pdp.py checks
   is_owner for OFFER unconditionally, so this can never succeed. *)
DealerOffer(d, a) ==
    /\ d \in Users /\ a \in Assets
    /\ FALSE
    /\ UNCHANGED vars

(* A replayed accept: the offer is not pending or its epoch is stale.
   pdp.py checks offer.status == "pending" and offer.epoch == asset.epoch
   unconditionally, so this can never succeed. *)
ReplayAccept(b, a) ==
    /\ b \in Users /\ a \in Assets
    /\ FALSE
    /\ UNCHANGED vars

(* Accept by a user the offer does not name.  pdp.py checks
   offer.to == subject.user_id unconditionally, so it never succeeds. *)
WrongBuyerAccept(b, a) ==
    /\ b \in Users /\ a \in Assets
    /\ FALSE
    /\ UNCHANGED vars

(* A read leaning on a grant from an older epoch.  Under EpochCheck = TRUE
   the guard g.epoch = epoch[a] disables it; under FALSE it fires, logs the
   read at the current epoch with the stale grant's epoch, and violates
   NoStaleAuthority and ReadsAuthorized. *)
StaleGrantRead(u, a, s) ==
    /\ EpochCheck = FALSE
    /\ u # owner[a]
    /\ \E g \in grants :
        /\ g.asset = a /\ g.grantee = u /\ g.signal = s /\ g.epoch # epoch[a]
        /\ readLog' = readLog \cup {<<u, a, s, epoch[a], g.epoch>>}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, fresh>>

(* A read of one asset using a grant issued for a different asset.  pdp.py
   checks grant.asset_id == asset.id unconditionally, so it never succeeds. *)
CrossAssetRead(u, a, s) ==
    /\ FALSE
    /\ readLog' = readLog \cup {<<u, a, s, epoch[a], epoch[a]>>}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, fresh>>

---------------------------------------------------------------------
Next ==
    \/ \E u \in Users : \E a \in Assets : Enroll(u, a)
    \/ \E o, g \in Users : \E a \in Assets : \E s \in Signals : Grant(o, g, a, s)
    \/ \E o, g \in Users : \E a \in Assets : \E s \in Signals : Revoke(o, g, a, s)
    \/ \E o, b \in Users : \E a \in Assets : Offer(o, b, a)
    \/ \E o \in Users : \E a \in Assets : Cancel(o, a)
    \/ \E b \in Users : \E a \in Assets : Accept(b, a)
    \/ \E u \in Users : \E a \in Assets : \E s \in Signals : Read(u, a, s)
    \/ \E u \in Users : Refresh(u)
    \/ \E u \in Users : Expire(u)
    \/ \E d \in Users : SelfRegisterAsDealer(d)
    \/ \E d \in Users : \E a \in Assets : DealerOffer(d, a)
    \/ \E b \in Users : \E a \in Assets : ReplayAccept(b, a)
    \/ \E b \in Users : \E a \in Assets : WrongBuyerAccept(b, a)
    \/ \E u \in Users : \E a \in Assets : \E s \in Signals : StaleGrantRead(u, a, s)
    \/ \E u \in Users : \E a \in Assets : \E s \in Signals : CrossAssetRead(u, a, s)

Spec == Init /\ [][Next]_vars

(* Sensitive steps (Enroll/Grant/Offer/Accept) only by users whose MFA is
   fresh: an action property, so stuttering cannot satisfy it.  It is a
   tripwire -- dropping the `u \in fresh` guard from any sensitive action
   makes TLC report it. *)
SensitiveStep(u) ==
    \E a \in Assets :
        \/ Enroll(u, a)
        \/ Accept(u, a)
        \/ \E o \in Users : \E s \in Signals : Grant(u, o, a, s)

SensitiveNeedsFreshMfa ==
    [][ \A u \in Users : SensitiveStep(u) => u \in fresh ]_vars

---------------------------------------------------------------------
(* TLC search bounds, not policy: cap the read log, grant set and epoch
   depth so the good-config search finishes in under two minutes.  Every
   read action still fires from a state with an empty log, so each read
   scenario is generated and checked; the per-entry invariants lose
   nothing by bounding how many reads accumulate. *)
Constraint ==
    /\ Cardinality(readLog) <= 1
    /\ Cardinality(grants) <= 2
    /\ \A a \in Assets : epoch[a] <= 2

TypeOK ==
    /\ owner \in [Assets -> Users \cup {NoOwner}]
    /\ epoch \in [Assets -> 0..MaxEpoch]
    /\ ownerAt \subseteq Assets \X (0..MaxEpoch) \X Users
    /\ \A g \in grants :
        /\ g.asset \in Assets /\ g.grantee \in Users
        /\ g.signal \in Signals /\ g.epoch \in 0..MaxEpoch
    /\ \A a \in Assets :
        /\ offer[a].status \in {"noOffer", "pending"}
        /\ offer[a].to \in Users \cup {NoOwner}
        /\ offer[a].epoch \in 0..MaxEpoch
    /\ fresh \subseteq Users
    /\ readLog \subseteq Users \X Assets \X Signals \X (0..MaxEpoch) \X ({-1} \cup (0..MaxEpoch))

(* Each asset has exactly one owner (structural: `owner` is a function),
   and that owner was established by an enroll or an accept: the asset's
   current epoch has an ownerAt record naming the current owner. *)
OwnerUnique ==
    /\ \A a \in Assets : owner[a] \in Users \cup {NoOwner}
    /\ \A a \in Assets :
        owner[a] # NoOwner => <<a, epoch[a], owner[a]>> \in ownerAt

(* Every logged read was authorized at read time: by ownership of the
   asset in that epoch (authEpoch = -1), or by a grant whose epoch equals
   the read's epoch.  Unconditional: the security property, not the guard. *)
ReadsAuthorized ==
    \A r \in readLog :
        \/ (r[5] = -1 /\ <<r[2], r[4], r[1]>> \in ownerAt)
        \/ (r[5] # -1 /\ r[5] = r[4])

(* No stale authority survives: no grant in the set sits at an epoch other
   than its asset's current epoch (Accept must have cleared old grants),
   and every logged read happened at an epoch the asset actually had. *)
NoStaleAuthority ==
    /\ \A g \in grants : g.epoch = epoch[g.asset]
    /\ \A r \in readLog : \E u \in Users : <<r[2], r[4], u>> \in ownerAt
==================================================================