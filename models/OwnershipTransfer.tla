------------------- MODULE OwnershipTransfer -------------------
EXTENDS FiniteSets, Naturals

CONSTANTS Enrollees, InitialOwner, Successor, NoOffer, InitialGrants,
          OfferScope, AcceptScope, MaxTime, MaxOffers

ASSUME InitialOwner \in Enrollees
ASSUME Successor \in Enrollees
ASSUME InitialOwner # Successor
ASSUME InitialGrants \subseteq Enrollees
ASSUME OfferScope # AcceptScope
ASSUME MaxOffers \in Nat \ {0}
Roles == {"owner", "successor", "authentication"}

(* Durable device authority is structural, not a recordHolder flag.
   alive is a role-keyed map: losing a participant does not remove ownership.
   Serial IDs distinguish expired offers from later offers at the same version. *)
VARIABLES device, alive, clock
vars == <<device, alive, clock>>

Init ==
    /\ device = [owner |-> InitialOwner, version |-> 1, grants |-> InitialGrants,
                  sessions |-> {}, pending |-> NoOffer, serial |-> 0]
    /\ alive = [role \in Roles |-> TRUE]
    /\ clock = 0

Session(subject, scope, offerId) ==
    [subject |-> subject, scope |-> scope, offerId |-> offerId]
OfferSession == Session(InitialOwner, OfferScope, 0)
AcceptSession ==
    Session(Successor, AcceptScope, device.serial)

OfferSessionAllowed ==
    /\ alive["owner"] /\ alive["authentication"]
    /\ device.owner = InitialOwner
    /\ device.pending = NoOffer
    /\ device.serial < MaxOffers

AcceptSessionAllowed ==
    /\ alive["successor"] /\ alive["authentication"]
    /\ device.pending # NoOffer
    /\ device.pending.buyer = Successor
    /\ clock < device.pending.expires

CreateOfferSession ==
    /\ OfferSessionAllowed
    /\ OfferSession \notin device.sessions
    /\ device' = [device EXCEPT !.sessions = @ \cup {OfferSession}]
    /\ UNCHANGED <<alive, clock>>

CreateAcceptSession ==
    /\ AcceptSessionAllowed
    /\ AcceptSession \notin device.sessions
    /\ device' = [device EXCEPT !.sessions = @ \cup {AcceptSession}]
    /\ UNCHANGED <<alive, clock>>

OfferTransfer ==
    /\ OfferSessionAllowed
    /\ OfferSession \in device.sessions
    /\ device' = [device EXCEPT
                   !.serial = @ + 1,
                   !.pending = [id |-> device.serial + 1, buyer |-> Successor,
                                version |-> device.version, expires |-> clock + 1],
                   !.sessions = @ \ {OfferSession}]
    /\ UNCHANGED <<alive, clock>>

(* This local abstraction requires a participating successor to accept.
   OwnershipTransferAsync separately permits a submitted, authenticated
   request to commit after its sender disappears. Only the device commit
   changes ownership; absence and expiration never undo a completed transfer. *)
AcceptTransfer ==
    /\ AcceptSessionAllowed
    /\ AcceptSession \in device.sessions
    /\ device' = [device EXCEPT !.owner = Successor, !.version = @ + 1,
                   !.grants = {}, !.sessions = {}, !.pending = NoOffer]
    /\ UNCHANGED <<alive, clock>>

(* Abandonment is resolved by deadline, not by guessing that a party is dead.
   No successor can use a late acceptance or an old session for the next offer.
   Clearing authorizations does NOT clear the current owner's title or grants. *)
ExpireOffer ==
    /\ device.pending # NoOffer
    /\ clock >= device.pending.expires
    /\ device' = [device EXCEPT !.pending = NoOffer, !.sessions = {}]
    /\ UNCHANGED <<alive, clock>>

LoseParty(role) ==
    /\ alive[role]
    /\ alive' = [alive EXCEPT ![role] = FALSE]
    /\ UNCHANGED <<device, clock>>

Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<device, alive>>

Next ==
    \/ CreateOfferSession \/ CreateAcceptSession
    \/ OfferTransfer \/ AcceptTransfer \/ ExpireOffer \/ Tick
    \/ \E role \in Roles : LoseParty(role)

Spec == Init /\ [][Next]_vars /\ WF_vars(ExpireOffer)

TransferSafety ==
    /\ alive \in [Roles -> BOOLEAN]
    /\ clock \in 0..MaxTime
    /\ device.owner \in {InitialOwner, Successor}
    /\ device.version \in {1, 2}
    /\ device.serial \in 0..MaxOffers
    /\ (device.owner = InitialOwner <=> device.version = 1)
    /\ (device.owner = Successor
        => /\ device.grants = {} /\ device.sessions = {} /\ device.pending = NoOffer)
    /\ (device.pending = NoOffer
        \/ /\ device.owner = InitialOwner
           /\ device.pending.id = device.serial
           /\ device.pending.buyer = Successor
           /\ device.pending.version = device.version)

AbandonmentSafety ==
    /\ [] [alive' # alive => UNCHANGED device]_vars
    /\ [] [ExpireOffer
           => UNCHANGED <<device.owner, device.version, device.grants>>]_vars
    /\ [] [device.owner = Successor => device.owner' = Successor]_vars

(* Conditional progress is expiration, not forced acceptance. Fair scheduling
   clears any offer once its deadline is reached, even if both humans are lost. *)
AbandonmentProgress ==
    (device.pending # NoOffer /\ clock >= device.pending.expires)
        ~> device.pending = NoOffer

TransferSessionAuthorization ==
    /\ [] [CreateOfferSession => OfferSessionAllowed]_vars
    /\ [] [CreateAcceptSession => AcceptSessionAllowed]_vars

=================================================================
