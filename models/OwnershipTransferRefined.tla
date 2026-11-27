---------------- MODULE OwnershipTransferRefined ----------------
EXTENDS Naturals, FiniteSets

CONSTANTS Enrollees, InitialOwner, InitialGrants, NoOffer, MaxVersion,
          MaxTime, MaxOffers
ASSUME InitialOwner \in Enrollees
ASSUME InitialGrants \subseteq Enrollees
Scopes == {"offer", "accept"}

VARIABLES device, participants, clock, history
vars == <<device, participants, clock, history>>

(* Account availability is independent of title. The authentication provider
   can disappear too; a participant loss neither destroys nor moves the record. *)
Init ==
    /\ device = [owner |-> InitialOwner, version |-> 1, grants |-> InitialGrants,
                  sessions |-> {}, pending |-> NoOffer, serial |-> 0]
    /\ participants = [humans |-> [u \in Enrollees |-> TRUE], authentication |-> TRUE]
    /\ clock = 0
    /\ history = {}

Allowed(u, scope) ==
    /\ u \in Enrollees
    /\ participants.humans[u] /\ participants.authentication
    /\ CASE scope = "offer" ->
              device.owner = u /\ device.version < MaxVersion
              /\ device.pending = NoOffer /\ device.serial < MaxOffers
         [] scope = "accept" ->
              device.pending # NoOffer /\ device.pending.buyer = u
              /\ clock < device.pending.expires

(* Distinct session IDs exercise competing authorizations. The offer ID is
   necessary: ownership version alone cannot distinguish an expired offer
   from its replacement to another buyer. *)
CreateSession(u, scope, id) ==
    /\ Allowed(u, scope)
    /\ Cardinality(device.sessions) < 2
    /\ \A s \in device.sessions : s.id # id
    /\ LET s == [id |-> id, subject |-> u, scope |-> scope,
                 version |-> device.version, offerId |-> device.serial,
                 expires |-> clock + 1]
       IN device' = [device EXCEPT !.sessions = @ \cup {s}]
    /\ UNCHANGED <<participants, clock, history>>

Fresh(s, scope) ==
    /\ s \in device.sessions
    /\ s.scope = scope /\ s.version = device.version
    /\ clock < s.expires
    /\ Allowed(s.subject, scope)
    /\ (scope = "accept" => s.offerId = device.pending.id)

Offer(s, buyer) ==
    /\ Fresh(s, "offer")
    /\ buyer \in Enrollees \ {device.owner}
    /\ device' = [device EXCEPT !.serial = @ + 1,
                   !.pending = [id |-> device.serial + 1, buyer |-> buyer,
                                version |-> device.version, expires |-> clock + 1],
                   !.sessions = @ \ {s}]
    /\ UNCHANGED <<participants, clock, history>>

Accept(s) ==
    /\ Fresh(s, "accept")
    /\ history' = history \cup {
         [old |-> device.owner, buyer |-> device.pending.buyer,
          version |-> device.version, accepted |-> clock,
          sessionExpiry |-> s.expires, offerExpiry |-> device.pending.expires]}
    /\ device' = [device EXCEPT !.owner = device.pending.buyer,
                   !.version = @ + 1, !.grants = {}, !.sessions = {},
                   !.pending = NoOffer]
    /\ UNCHANGED <<participants, clock>>

ExpireOffer ==
    /\ device.pending # NoOffer
    /\ clock >= device.pending.expires
    /\ device' = [device EXCEPT !.pending = NoOffer, !.sessions = {}]
    /\ UNCHANGED <<participants, clock, history>>

Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ device' = [device EXCEPT !.sessions = {s \in @ : s.expires > clock + 1}]
    /\ UNCHANGED <<participants, history>>

LoseHuman(u) ==
    /\ participants.humans[u]
    /\ participants' = [participants EXCEPT !.humans[u] = FALSE]
    /\ UNCHANGED <<device, clock, history>>

LoseAuthentication ==
    /\ participants.authentication
    /\ participants' = [participants EXCEPT !.authentication = FALSE]
    /\ UNCHANGED <<device, clock, history>>

Next ==
    \/ \E u \in Enrollees, scope \in Scopes, id \in 0..1 : CreateSession(u, scope, id)
    \/ \E s \in device.sessions, buyer \in Enrollees : Offer(s, buyer)
    \/ \E s \in device.sessions : Accept(s)
    \/ \E u \in Enrollees : LoseHuman(u)
    \/ LoseAuthentication \/ Tick \/ ExpireOffer

Spec == Init /\ [][Next]_vars /\ WF_vars(ExpireOffer)

TransferSafety ==
    /\ participants \in [humans : [Enrollees -> BOOLEAN], authentication : BOOLEAN]
    /\ device.owner \in Enrollees
    /\ device.version \in 1..MaxVersion
    /\ device.serial \in 0..MaxOffers
    /\ clock \in 0..MaxTime
    /\ device.grants \subseteq Enrollees
    /\ (device.version >= 2 => device.grants = {})
    /\ (device.pending = NoOffer
        \/ /\ device.pending.buyer \in Enrollees \ {device.owner}
           /\ device.pending.id = device.serial
           /\ device.pending.version = device.version)
    /\ \A h \in history :
         /\ h.old # h.buyer
         /\ h.accepted < h.sessionExpiry /\ h.accepted < h.offerExpiry
         /\ h.version < device.version

AtomicInvalidation ==
    [] [device.version' # device.version
        => /\ device.sessions' = {}
           /\ device.grants' = {} /\ device.pending' = NoOffer]_vars

AbandonmentSafety ==
    /\ [] [participants' # participants => UNCHANGED device]_vars
    /\ [] [ExpireOffer
           => UNCHANGED <<device.owner, device.version, device.grants>>]_vars

AbandonmentProgress ==
    (device.pending # NoOffer /\ clock >= device.pending.expires)
        ~> device.pending = NoOffer

=================================================================
