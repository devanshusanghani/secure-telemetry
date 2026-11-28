------------------- MODULE OwnershipTransferAsync -------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Owner, Buyer, Reader, NoOffer, NoResult, MaxTime, MaxMessages, MaxOffers
ASSUME Cardinality({Owner, Buyer, Reader}) = 3
ASSUME MaxOffers \in Nat \ {0}

Attempts == 1..MaxOffers
OfferIds == {[operation |-> "offer", attempt |-> n] : n \in Attempts}
AcceptIds == {[operation |-> "accept", attempt |-> n] : n \in Attempts}
ReadId == [operation |-> "read", attempt |-> 0]
Ids == OfferIds \cup AcceptIds \cup {ReadId}
Actors == {Owner, Buyer, Reader}
Actor(id) == CASE id.operation = "offer" -> Owner
                 [] id.operation = "accept" -> Buyer
                 [] OTHER -> Reader

(* All state groups are named maps. Request IDs bind an immutable operation,
   attempt, authenticated actor, and this single device's epoch 1. A changed
   payload or replacement offer requires a new ID, not a mutated retry. *)
VARIABLES device, worker, clients, providerAlive, clock, network
vars == <<device, worker, clients, providerAlive, clock, network>>
Idle == [request |-> NoResult, phase |-> "idle", assertion |-> NoResult]
Result(id, ok, version) == [id |-> id, ok |-> ok, version |-> version]
Packet(kind, id) == [kind |-> kind, id |-> id]
AuthReply(id) == [kind |-> "authReply", id |-> id, issued |-> clock]
Response(result) == [kind |-> "response", result |-> result]
HasRoom == Cardinality(network) < MaxMessages
OfferId(n) == [operation |-> "offer", attempt |-> n]
AcceptId(n) == [operation |-> "accept", attempt |-> n]

Init ==
    /\ device = [owner |-> Owner, version |-> 1, grants |-> {Reader},
                  pending |-> NoOffer, serial |-> 0,
                  results |-> [id \in Ids |-> NoResult], reads |-> {}]
    /\ worker = Idle
    /\ clients = [a \in Actors |-> [alive |-> TRUE, observed |-> {}, notices |-> {}]]
    /\ providerAlive = TRUE
    /\ clock = 0
    /\ network = {}

KnownSuccess(a, id) ==
    \E r \in clients[a].observed : r.id = id /\ r.ok
DeliveredReads ==
    {r.id : r \in {r \in clients[Reader].observed : r.id = ReadId /\ r.ok}}

(* Clients know messages, not the authoritative record. The owner may attempt
   a replacement after learning that an earlier offer was recorded; only the
   device checks expiry. Notice receipt is neither ownership nor read authority. *)
CanSend(id) ==
    /\ clients[Actor(id)].alive
    /\ CASE id.operation = "offer" ->
              id.attempt = 1 \/ KnownSuccess(Owner, OfferId(id.attempt - 1))
         [] id.operation = "accept" -> id.attempt \in clients[Buyer].notices
         [] OTHER -> clients[Buyer].notices # {}

SendRequest(id) ==
    /\ CanSend(id) /\ HasRoom
    /\ Packet("request", id) \notin network
    /\ network' = network \cup {Packet("request", id)}
    /\ UNCHANGED <<device, worker, clients, providerAlive, clock>>

ReceiveRequest(id) ==
    /\ worker.phase = "idle"
    /\ Packet("request", id) \in network
    /\ network' = network \ {Packet("request", id)}
    /\ worker' = [request |-> id, phase |-> "received", assertion |-> NoResult]
    /\ UNCHANGED <<device, clients, providerAlive, clock>>

SendAuthQuery ==
    /\ worker.phase = "received" /\ HasRoom
    /\ Packet("authQuery", worker.request) \notin network
    /\ network' = network \cup {Packet("authQuery", worker.request)}
    /\ worker' = [worker EXCEPT !.phase = "waiting"]
    /\ UNCHANGED <<device, clients, providerAlive, clock>>

(* Provider disappearance stops verification, not device ownership. A signed
   assertion already sent remains valid until expiry even if its issuer or
   requester disappears. The device cannot atomically know remote liveness. *)
VerifyAtProvider(id) ==
    /\ providerAlive /\ clients[Actor(id)].alive
    /\ Packet("authQuery", id) \in network
    /\ network' = (network \ {Packet("authQuery", id)}) \cup {AuthReply(id)}
    /\ UNCHANGED <<device, worker, clients, providerAlive, clock>>

ReceiveAuthReply(m) ==
    /\ worker.phase = "waiting"
    /\ m \in network /\ m.kind = "authReply"
    /\ m.id = worker.request
    /\ network' = network \ {m}
    /\ worker' = [worker EXCEPT !.phase = "verified", !.assertion = m]
    /\ UNCHANGED <<device, clients, providerAlive, clock>>

FreshProof ==
    /\ worker.assertion # NoResult
    /\ worker.assertion.id = worker.request
    /\ worker.assertion.issued <= clock
    /\ clock < worker.assertion.issued + 1

Guard(id) ==
    /\ device.version = 1
    /\ CASE id.operation = "offer" ->
              device.owner = Owner /\ device.pending = NoOffer
              /\ id.attempt = device.serial + 1
         [] id.operation = "accept" ->
              device.pending # NoOffer /\ device.pending.buyer = Buyer
              /\ device.pending.id = id.attempt
              /\ clock < device.pending.expires
         [] OTHER -> Reader \in device.grants

(* ONLY this local transaction can transfer ownership. It rechecks the exact
   offer ID and deadline, so delayed acceptance cannot consume a replacement
   offer. A valid submitted request may commit after a human disappears.
   Commit atomically persists the new record AND its immutable retry outcome. *)
Commit ==
    /\ worker.phase = "verified" /\ FreshProof
    /\ device.results[worker.request] = NoResult
    /\ Guard(worker.request)
    /\ LET id == worker.request
           v == IF id.operation = "accept" THEN 2 ELSE device.version
       IN device' = [device EXCEPT
            !.owner = IF id.operation = "accept" THEN Buyer ELSE @,
            !.version = v,
            !.grants = IF id.operation = "accept" THEN {} ELSE @,
            !.serial = IF id.operation = "offer" THEN id.attempt ELSE @,
            !.pending = CASE id.operation = "offer" ->
                                [id |-> id.attempt, buyer |-> Buyer, expires |-> clock + 1]
                          [] id.operation = "accept" -> NoOffer
                          [] OTHER -> @,
            !.results[id] = Result(id, TRUE, v),
            !.reads = IF id = ReadId
                      THEN @ \cup {[id |-> id, version |-> device.version,
                                    owner |-> device.owner, granted |-> Reader \in device.grants]}
                      ELSE @]
    /\ worker' = [worker EXCEPT !.phase = "committed"]
    /\ UNCHANGED <<clients, providerAlive, clock, network>>

RecoverResult ==
    /\ worker.phase = "verified" /\ FreshProof
    /\ device.results[worker.request] # NoResult
    /\ worker' = [worker EXCEPT !.phase = "committed"]
    /\ UNCHANGED <<device, clients, providerAlive, clock, network>>

(* Retrying an expired offer returns its historical recording result; it never
   recreates that offer. Acceptance retry after a lost ACK returns the committed
   transfer. Failed attempts do not consume IDs or overwrite known success. *)
Reject ==
    /\ worker.phase = "verified"
    /\ (~FreshProof
        \/ (device.results[worker.request] = NoResult /\ ~Guard(worker.request)))
    /\ HasRoom
    /\ network' = network \cup {Response(Result(worker.request, FALSE, device.version))}
    /\ worker' = Idle
    /\ UNCHANGED <<device, clients, providerAlive, clock>>

SendAck ==
    /\ worker.phase = "committed" /\ HasRoom
    /\ network' = network \cup {Response(device.results[worker.request])}
    /\ worker' = Idle
    /\ UNCHANGED <<device, clients, providerAlive, clock>>

ReceiveResponse(m) ==
    /\ m \in network /\ m.kind = "response"
    /\ clients[Actor(m.result.id)].alive
    /\ network' = network \ {m}
    /\ clients' = [clients EXCEPT ![Actor(m.result.id)].observed = @ \cup {m.result}]
    /\ UNCHANGED <<device, worker, providerAlive, clock>>

SendNotice(n) ==
    /\ clients[Owner].alive /\ KnownSuccess(Owner, OfferId(n))
    /\ HasRoom /\ Packet("notice", OfferId(n)) \notin network
    /\ network' = network \cup {Packet("notice", OfferId(n))}
    /\ UNCHANGED <<device, worker, clients, providerAlive, clock>>

ReceiveNotice(n) ==
    /\ clients[Buyer].alive /\ Packet("notice", OfferId(n)) \in network
    /\ network' = network \ {Packet("notice", OfferId(n))}
    /\ clients' = [clients EXCEPT ![Buyer].notices = @ \cup {n}]
    /\ UNCHANGED <<device, worker, providerAlive, clock>>

(* Expiry is independent of participant liveness and authentication. It clears
   only pending intent; current ownership/grants/outcomes survive. At the
   deadline a late accept fails even before this housekeeping step is scheduled. *)
ExpireOffer ==
    /\ device.pending # NoOffer
    /\ clock >= device.pending.expires
    /\ device' = [device EXCEPT !.pending = NoOffer]
    /\ UNCHANGED <<worker, clients, providerAlive, clock, network>>

LoseParty(a) ==
    /\ clients[a].alive
    /\ clients' = [clients EXCEPT ![a].alive = FALSE]
    /\ UNCHANGED <<device, worker, providerAlive, clock, network>>

LoseProvider ==
    /\ providerAlive
    /\ providerAlive' = FALSE
    /\ UNCHANGED <<device, worker, clients, clock, network>>

Drop(m) ==
    /\ m \in network
    /\ network' = network \ {m}
    /\ UNCHANGED <<device, worker, clients, providerAlive, clock>>

(* Reset in-flight work on timeout/crash without a deviceAvailable toggle.
   Old messages remain possible; IDs, fresh assertions, and deadline guards
   prevent them from executing a different transaction after restart. *)
ResetWorker ==
    /\ worker.phase # "idle"
    /\ worker' = Idle
    /\ UNCHANGED <<device, clients, providerAlive, clock, network>>

Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<device, worker, clients, providerAlive, network>>

Next ==
    \/ \E id \in Ids : SendRequest(id) \/ ReceiveRequest(id) \/ VerifyAtProvider(id)
    \/ \E m \in network : ReceiveAuthReply(m) \/ ReceiveResponse(m) \/ Drop(m)
    \/ \E n \in Attempts : SendNotice(n) \/ ReceiveNotice(n)
    \/ \E a \in {Owner, Buyer} : LoseParty(a)
    \/ SendAuthQuery \/ Commit \/ RecoverResult \/ Reject \/ SendAck
    \/ ExpireOffer \/ LoseProvider \/ ResetWorker \/ Tick

Spec == Init /\ [][Next]_vars /\ WF_vars(ExpireOffer)

OwnershipSafety ==
    /\ device.owner \in {Owner, Buyer}
    /\ device.version \in {1, 2}
    /\ (device.owner = Owner <=> device.version = 1)
    /\ device.grants = IF device.version = 1 THEN {Reader} ELSE {}
    /\ device.serial \in 0..MaxOffers
    /\ (device.pending = NoOffer
        \/ /\ device.owner = Owner /\ device.pending.buyer = Buyer
           /\ device.pending.id = device.serial)
    /\ \A id \in Ids :
         device.results[id] = NoResult
         \/ device.results[id] = Result(id, TRUE, IF id.operation = "accept" THEN 2 ELSE 1)

ProtocolSafety ==
    /\ Cardinality(network) <= MaxMessages
    /\ clock \in 0..MaxTime
    /\ worker.phase \in {"idle", "received", "waiting", "verified", "committed"}
    /\ (worker.phase = "idle" <=> worker.request = NoResult)
    /\ \A a \in Actors : \A r \in clients[a].observed :
         /\ Actor(r.id) = a
         /\ (r.ok => device.results[r.id] = r)
    /\ \A r \in device.reads :
         /\ r.id = ReadId /\ r.version = 1 /\ r.owner = Owner /\ r.granted
    /\ DeliveredReads \subseteq {r.id : r \in device.reads}

AtomicDeviceCommit ==
    /\ [] [device.version' # device.version
           => /\ device.owner' = Buyer /\ device.grants' = {}
              /\ device.pending' = NoOffer
              /\ device.results' # device.results]_vars
    /\ [] [device.results' # device.results => FreshProof]_vars
    /\ [] [device.reads' # device.reads
           => device.version = 1 /\ Reader \in device.grants /\ FreshProof]_vars

Idempotency ==
    [] [\A id \in Ids :
          device.results[id] # NoResult => device.results'[id] = device.results[id]]_vars

AbandonmentSafety ==
    /\ [] [providerAlive' # providerAlive => UNCHANGED device]_vars
    /\ [] [(\E a \in Actors : clients'[a].alive # clients[a].alive)
           => UNCHANGED device]_vars
    /\ [] [ExpireOffer
           => UNCHANGED <<device.owner, device.version, device.grants, device.results>>]_vars
    /\ [] [device.owner = Buyer => device.owner' = Buyer]_vars
    /\ [] [Commit /\ worker.request.operation = "accept"
           => /\ clock < device.pending.expires
              /\ worker.request.attempt = device.pending.id]_vars

AbandonmentProgress ==
    (device.pending # NoOffer /\ clock >= device.pending.expires)
        ~> device.pending = NoOffer

(* Expected-failure reachability probes, not safety requirements. *)
NoUnknownCommittedTransfer ==
    ~(device.owner = Buyer /\ worker.phase = "idle" /\ network = {}
      /\ ~(\E n \in Attempts : KnownSuccess(Buyer, AcceptId(n))))
NoPostTransferReadDelivery ==
    [] [DeliveredReads' # DeliveredReads => device.version # 2]_vars
NoAbandonedOfferRecovery ==
    ~(device.serial = 2 /\ device.pending # NoOffer
      /\ ~clients[Buyer].alive /\ device.owner = Owner)
(* Each probe confirms that a fresh proof already in flight can authorize the
   device commit after one remote party is lost. Liveness is not a commit guard. *)
NoOwnerLostCommit ==
    [] [Commit /\ worker.request.operation = "accept" => clients[Owner].alive]_vars
NoSuccessorLostCommit ==
    [] [Commit /\ worker.request.operation = "accept" => clients[Buyer].alive]_vars
NoProviderLostCommit ==
    [] [Commit /\ worker.request.operation = "accept" => providerAlive]_vars

(* No completion guarantee for permanent human/provider loss or packet loss.
   Only expiration has fairness, conditional on the modeled deadline being
   reached. Time truncation is a finite-check bound, not a real-world clock stop. *)
=================================================================
