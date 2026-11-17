---------------------- MODULE AccessPolicy ----------------------
EXTENDS FiniteSets

CONSTANTS
    Owner,
    Maintenance,
    Manufacturer,
    Outsider,
    OwnerRole,
    MaintenanceRole,
    ManufacturerRole,
    EngineSpeed,
    CoolantTemp,
    FuelLevel

Users == {Owner, Maintenance, Manufacturer, Outsider}
Enrollees == {Owner, Maintenance, Manufacturer}
Roles == {OwnerRole, MaintenanceRole, ManufacturerRole}
Data == {EngineSpeed, CoolantTemp, FuelLevel}

RoleAssignments ==
    [user \in Enrollees |->
        CASE user = Owner -> {OwnerRole}
          [] user = Maintenance -> {MaintenanceRole}
          [] OTHER -> {ManufacturerRole}]

RolePermissions ==
    [role \in Roles |->
        CASE role = OwnerRole -> {EngineSpeed, CoolantTemp, FuelLevel}
          [] role = MaintenanceRole -> {EngineSpeed}
          [] OTHER -> {CoolantTemp}]

ASSUME RoleAssignments \in [Enrollees -> SUBSET Roles]
ASSUME RolePermissions \in [Roles -> SUBSET Data]

VARIABLE readLog
vars == <<readLog>>

AllowedData(user) ==
    UNION {RolePermissions[role] : role \in RoleAssignments[user]}

Init ==
    readLog = {}

(* Only enrollees can read, and only data permitted by one of their roles.
   The set records successful reads so AccessSafety checks every modeled read. *)
Read(user, datum) ==
    /\ user \in Enrollees
    /\ datum \in AllowedData(user)
    /\ readLog' = readLog \cup {<<user, datum>>}

Next ==
    \E user \in Users :
        \E datum \in Data : Read(user, datum)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ readLog \subseteq Users \X Data

(* Every recorded read belongs to an enrollee and is covered by that user's roles. *)
AccessSafety ==
    /\ TypeOK
    /\ \A read \in readLog :
        /\ read[1] \in Enrollees
        /\ read[2] \in AllowedData(read[1])

==================================================================
