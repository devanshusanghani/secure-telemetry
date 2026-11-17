------------------- MODULE OwnershipTransfer -------------------
EXTENDS FiniteSets, Naturals

CONSTANTS
    Enrollees,
    InitialOwner,
    Successor,
    NoOwner,
    NoOffer,
    InitialGrants,
    EnrollScope,
    OfferScope,
    AcceptScope

ASSUME InitialOwner \in Enrollees
ASSUME Successor \in Enrollees
ASSUME InitialOwner # Successor
ASSUME InitialGrants \subseteq Enrollees
ASSUME EnrollScope # OfferScope
ASSUME EnrollScope # AcceptScope
ASSUME OfferScope # AcceptScope

SessionScopes == {EnrollScope, OfferScope, AcceptScope}
SessionRights == Enrollees \X SessionScopes

VARIABLES owner, tokenValid, sessions, grants, pending, version
vars == <<owner, tokenValid, sessions, grants, pending, version>>

(* Enrollment status is fixed: both transfer participants are Enrollees.
   Sessions hold operation-specific authorization established at session creation. *)
Init ==
    /\ owner = NoOwner
    /\ tokenValid = TRUE
    /\ sessions = {}
    /\ grants = {}
    /\ pending = NoOffer
    /\ version = 0

(* Session creation is the authorization point. Each action abstracts successful
   authentication, including fresh MFA for the sensitive operation; provider and
   factor validation are not modeled. Initial enrollment requires the asset token. *)
CreateEnrollSession ==
    /\ owner = NoOwner
    /\ tokenValid
    /\ <<InitialOwner, EnrollScope>> \notin sessions
    /\ sessions' = sessions \cup {<<InitialOwner, EnrollScope>>}
    /\ UNCHANGED <<owner, tokenValid, grants, pending, version>>

CreateOfferSession ==
    /\ owner = InitialOwner
    /\ version = 1
    /\ <<InitialOwner, OfferScope>> \notin sessions
    /\ sessions' = sessions \cup {<<InitialOwner, OfferScope>>}
    /\ UNCHANGED <<owner, tokenValid, grants, pending, version>>

CreateAcceptSession ==
    /\ owner = InitialOwner
    /\ pending = <<Successor, version>>
    /\ <<Successor, AcceptScope>> \notin sessions
    /\ sessions' = sessions \cup {<<Successor, AcceptScope>>}
    /\ UNCHANGED <<owner, tokenValid, grants, pending, version>>

EnrollSessionAllowed ==
    /\ owner = NoOwner
    /\ tokenValid

OfferSessionAllowed ==
    /\ owner = InitialOwner
    /\ version = 1

AcceptSessionAllowed ==
    /\ owner = InitialOwner
    /\ pending = <<Successor, version>>

(* Enrollment consumes both the one-time authorization and its scoped session. *)
Enroll ==
    /\ owner = NoOwner
    /\ tokenValid
    /\ <<InitialOwner, EnrollScope>> \in sessions
    /\ owner' = InitialOwner
    /\ tokenValid' = FALSE
    /\ grants' = InitialGrants
    /\ version' = 1
    /\ sessions' = sessions \ {<<InitialOwner, EnrollScope>>}
    /\ UNCHANGED pending

(* The current owner must use a session authorized for offering transfer. *)
OfferTransfer ==
    /\ owner = InitialOwner
    /\ <<InitialOwner, OfferScope>> \in sessions
    /\ pending = NoOffer
    /\ version = 1
    /\ pending' = <<Successor, version>>
    /\ sessions' = sessions \ {<<InitialOwner, OfferScope>>}
    /\ UNCHANGED <<owner, tokenValid, grants, version>>

(* The named successor's accept session authorizes one atomic ownership change.
   Clear all remaining sessions and old grants to prevent stale authority. *)
AcceptTransfer ==
    /\ pending = <<Successor, version>>
    /\ owner = InitialOwner
    /\ <<Successor, AcceptScope>> \in sessions
    /\ owner' = Successor
    /\ grants' = {}
    /\ pending' = NoOffer
    /\ version' = version + 1
    /\ sessions' = {}
    /\ UNCHANGED tokenValid

Next ==
    \/ CreateEnrollSession
    \/ CreateOfferSession
    \/ CreateAcceptSession
    \/ Enroll
    \/ OfferTransfer
    \/ AcceptTransfer

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(CreateAcceptSession)
    /\ WF_vars(AcceptTransfer)

TypeOK ==
    /\ owner \in {NoOwner, InitialOwner, Successor}
    /\ tokenValid \in BOOLEAN
    /\ sessions \subseteq SessionRights
    /\ grants \subseteq Enrollees
    /\ pending \in {NoOffer} \cup ({Successor} \X {1})
    /\ version \in {0, 1, 2}

TransferSafety ==
    /\ TypeOK
    /\ (owner = NoOwner
        => /\ tokenValid
           /\ version = 0
           /\ grants = {})
    /\ (owner = InitialOwner
        => /\ ~tokenValid
           /\ version = 1)
    /\ (owner = Successor
        => /\ ~tokenValid
           /\ version = 2
           /\ grants = {}
           /\ sessions = {})
    /\ (pending = NoOffer
        \/ /\ owner = InitialOwner
           /\ pending = <<Successor, version>>)

TransferProgress == pending # NoOffer ~> owner = Successor

(* Check that each session-creation action is guarded by its corresponding
   authorization condition across every behavior admitted by Spec. *)
TransferSessionAuthorization ==
    /\ [] [CreateEnrollSession => EnrollSessionAllowed]_vars
    /\ [] [CreateOfferSession => OfferSessionAllowed]_vars
    /\ [] [CreateAcceptSession => AcceptSessionAllowed]_vars

=================================================================
