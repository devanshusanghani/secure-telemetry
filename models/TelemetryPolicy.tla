------------------ MODULE TelemetryPolicy ------------------
(* Formal companion of secure_telemetry/pdp.py and ownership.py (spec §5.3-5.5).

   The attacker is any user (the dealer included) taking any action with any
   arguments: Next lets every user try every Enroll/Grant/Revoke/Offer/Cancel/
   Accept/Read on every asset. The guards in those actions are the checks
   pdp.py makes. Four guards are switches, so the model can show that each
   one is needed (D5: the model must be able to fail):

     EpochCheck - grant.epoch == asset.epoch, and Accept drops old grants
     OwnerCheck - only the current owner offers / cancels (Kia: dealer offer)
     BuyerCheck - only the buyer the pending offer names accepts it
     AssetCheck - a grant authorizes reads of its own asset only

   With all four TRUE, TLC reports no error. Setting any one to FALSE makes TLC
   report a named violation (see models/results.md and the _bug_*.cfg files).

   readLog entries are <<user, asset, signal, epochAtRead, authEpoch,
   authAsset>>: authEpoch/authAsset identify the grant that authorized the
   read (authEpoch = -1 marks an owner read), so the invariants judge each
   read by the authority recorded at read time. *)

EXTENDS Integers, FiniteSets

CONSTANTS
    Users,      \* fixed account set; provisioning is not modeled
    Assets,     \* two assets make cross-asset denial real
    Signals,    \* granted signal scope
    MaxEpoch,   \* epoch cap; Accept is disabled at the cap
    EpochCheck, \* TRUE = grant/epoch binding present (good config)
    OwnerCheck, \* TRUE = only the owner offers and cancels
    BuyerCheck, \* TRUE = only the named buyer accepts
    AssetCheck  \* TRUE = a grant is valid for its own asset only

NoOwner == "noOwner"
NoOffer == [status |-> "noOffer", from |-> NoOwner, to |-> NoOwner, epoch |-> 0]

VARIABLES
    owner,    \* Assets -> Users \cup {NoOwner}
    epoch,    \* Assets -> 0..MaxEpoch
    ownerAt,  \* set of <<asset, epoch, user>>: owner during each epoch
    grants,   \* set of [asset, grantee, signal, epoch]
    offer,    \* Assets -> [status, from, to, epoch]; status "pending" or "noOffer"
    fresh,    \* users whose MFA is fresh; nondeterministic Refresh/Expire
    readLog   \* <<user, asset, signal, epochAtRead, authEpoch, authAsset>> of reads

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
    /\ OwnerCheck => o = owner[a]  \* pdp.py: is_owner else no_grant
    /\ owner[a] # NoOwner
    /\ b # o                       \* the buyer is named, and not the offerer
    /\ offer[a].status = "noOffer" \* one pending offer per asset
    /\ offer' = [offer EXCEPT ![a] = [status |-> "pending", from |-> o, to |-> b, epoch |-> epoch[a]]]
    /\ fresh' = fresh \ {o}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, readLog>>

Cancel(o, a) ==
    /\ o \in fresh
    /\ OwnerCheck => o = owner[a]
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
    /\ BuyerCheck => offer[a].to = b  \* only the named buyer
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
         /\ readLog' = readLog \cup {<<u, a, s, epoch[a], -1, a>>}
       \/ \E g \in grants :
            /\ AssetCheck => g.asset = a
            /\ g.grantee = u /\ g.signal = s
            /\ EpochCheck => g.epoch = epoch[a]
            /\ readLog' = readLog \cup {<<u, a, s, epoch[a], g.epoch, g.asset>>}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, fresh>>

Refresh(u) ==
    /\ fresh' = fresh \cup {u}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, readLog>>

Expire(u) ==
    /\ fresh' = fresh \ {u}
    /\ UNCHANGED <<owner, epoch, ownerAt, grants, offer, readLog>>

---------------------------------------------------------------------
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

Spec == Init /\ [][Next]_vars

(* Sensitive steps (spec §5.4 rule 4: enroll, grant, revoke, offer, cancel,
   accept) only by users whose MFA is fresh: an action property, so
   stuttering cannot satisfy it.  Dropping the `u \in fresh` guard from any
   of the six makes TLC report it. *)
SensitiveStep(u) ==
    \E a \in Assets :
        \/ Enroll(u, a)
        \/ Accept(u, a)
        \/ Cancel(u, a)
        \/ \E o \in Users : Offer(u, o, a)
        \/ \E o \in Users : \E s \in Signals : Grant(u, o, a, s)
        \/ \E o \in Users : \E s \in Signals : Revoke(u, o, a, s)

SensitiveNeedsFreshMfa ==
    [][ \A u \in Users : SensitiveStep(u) => u \in fresh ]_vars

(* Ownership of an owned asset changes only to the buyer named by a pending
   offer that the current owner made (Kia: no takeover by anyone else). *)
TransferOnlyToNamedBuyer ==
    [][ \A a \in Assets :
          (owner[a] # NoOwner /\ owner'[a] # owner[a]) =>
              /\ offer[a].status = "pending"
              /\ offer[a].from = owner[a]
              /\ offer[a].to = owner'[a] ]_vars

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
        /\ offer[a].from \in Users \cup {NoOwner}
        /\ offer[a].to \in Users \cup {NoOwner}
        /\ offer[a].epoch \in 0..MaxEpoch
    /\ fresh \subseteq Users
    /\ readLog \subseteq Users \X Assets \X Signals \X (0..MaxEpoch) \X ({-1} \cup (0..MaxEpoch)) \X Assets

(* Each asset has exactly one owner (structural: `owner` is a function),
   and that owner was established by an enroll or an accept: the asset's
   current epoch has an ownerAt record naming the current owner. *)
OwnerUnique ==
    /\ \A a \in Assets : owner[a] \in Users \cup {NoOwner}
    /\ \A a \in Assets :
        owner[a] # NoOwner => <<a, epoch[a], owner[a]>> \in ownerAt

(* Every logged read was authorized at read time: by ownership of the
   asset in that epoch (authEpoch = -1), or by a grant for THIS asset whose
   epoch equals the read's epoch.  Unconditional: the security property. *)
ReadsAuthorized ==
    \A r \in readLog :
        /\ r[6] = r[2]
        /\ \/ (r[5] = -1 /\ <<r[2], r[4], r[1]>> \in ownerAt)
           \/ (r[5] # -1 /\ r[5] = r[4])

(* A pending offer was made by the asset's current owner, for this epoch. *)
OffersFromOwner ==
    \A a \in Assets :
        offer[a].status = "pending" => (offer[a].from = owner[a] /\ offer[a].epoch = epoch[a])

(* No stale authority survives: no grant in the set sits at an epoch other
   than its asset's current epoch (Accept must have cleared old grants),
   and every logged read happened at an epoch the asset actually had. *)
NoStaleAuthority ==
    /\ \A g \in grants : g.epoch = epoch[g.asset]
    /\ \A r \in readLog : \E u \in Users : <<r[2], r[4], u>> \in ownerAt
==================================================================