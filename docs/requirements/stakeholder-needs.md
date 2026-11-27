# Stakeholder needs

Source of the needs: the SYSE 549 Secure Telemetry assignment, the two
incident studies the design answers (Curry et al., *Hacking Kia*, 2024; Ziv &
Alfasi, escar USA 2025), and Dev's direction for this project (TLS/HTTPS,
limited access to resources, ownership transfer, Owner / Manufacturer /
Service / Dealer roles, least privilege: *"Even if you have authentication does
not mean you should have authorization"*).

Each need is written in the stakeholder's terms. The system requirements that
answer it are in [srs.md](srs.md); the trace down to tests is in
[../vv/rtm.md](../vv/rtm.md).

## Stakeholders

| ID | Stakeholder | Interest |
|---|---|---|
| SH-1 | Vehicle owner | Decides who sees which data about their vehicle; can sell it |
| SH-2 | Service (maintenance) provider | Needs engine health data to do the job, nothing more |
| SH-3 | Manufacturer | Wants fleet health data; has no automatic right to it |
| SH-4 | Dealer | Takes vehicles in trade; must not be an ownership authority |
| SH-5 | Buyer | Gets the vehicle's data from the day they own it, and only that |
| SH-6 | Provisioning admin | Registers assets and gateway certificates, creates accounts |
| SH-7 | Instructor / evaluator | Probes and reviews the deployed system; scores it |
| SH-8 | Lab device owners (other students) | Their boards and buses must not be disturbed |
| SH-9 | Course team (CANopy Security) | Must explain and defend every part in the presentation |

## Needs

| ID | Need | From |
|---|---|---|
| SN-01 | The owner chooses who can see each kind of data, for how long, and whether live or historical. Nobody else gets data by default. | SH-1, Kia |
| SN-02 | When the vehicle is sold, the buyer takes over in one step and everyone who had access under the old owner, the old owner included, loses it at that moment. | SH-1, SH-5 |
| SN-03 | Service sees the signals the owner shared with it (typically engine speed, coolant, oil pressure) and nothing else. | SH-2 |
| SN-04 | Being "the manufacturer" grants nothing; it sees only what an owner explicitly grants. | SH-3, assignment README |
| SN-05 | A dealer, or anyone with a valid login, cannot look up an owner, demote them, start a transfer, or enroll themselves as owner. | SH-4, Kia |
| SN-06 | Data is protected on every link and on disk; an eavesdropper on the network or someone who copies the database file learns nothing. | SH-1, Ziv |
| SN-07 | Each vehicle has its own credential; one stolen gateway credential cannot publish or read for another vehicle. | Ziv |
| SN-08 | The collector never transmits on, or otherwise disturbs, the vehicle bus. | SH-8 |
| SN-09 | Data shown is trustworthy: spoofed frames (the MITM device at SA 0x27), "not available" codes and replayed or stale batches are not presented as real values. | SH-1, SH-7 |
| SN-10 | No keys, passwords, TOTP seeds, databases or raw study data are published in the repository or the submission. | SH-7, SH-9 |
| SN-11 | Every attempt to change ownership, grant access or read data is recorded and the owner can review it. | SH-1, SH-7 |
| SN-12 | The system resists guessing and flooding: repeated bad logins and oversized or excessive uploads are refused. | SH-7 |
| SN-13 | Errors tell a client what failed in plain terms without exposing internals. | SH-7 |
| SN-14 | The evaluator can check the system against a published contract, and the team can show evidence (tests, model checks, traffic diagrams) for every claim. | SH-7, SH-9 |

## Validation scenarios

Validation asks "did we build the right thing" from the stakeholder's side.
Each scenario is an automated acceptance or penetration test
(`tests/acceptance/`, `tests/pentest/`) and, after deployment, a live demo step.

| Scenario | Needs | Test |
|---|---|---|
| Owner sees all current signals | SN-01 | `test_acc_owner_sees_all_current_signals` |
| Service sees only shared signals | SN-03 | `test_acc_service_sees_only_service_signals` |
| Manufacturer sees nothing until granted | SN-04 | `test_acc_manufacturer_sees_nothing_until_granted` |
| Dealer cannot take over | SN-05 | `test_acc_dealer_cannot_take_over`, `test_kia_dealer_takeover_chain_fails` |
| Transfer cuts off old parties | SN-02 | `test_acc_transfer_cuts_off_old_parties` |
| Buyer cannot see previous owner's history | SN-02 | `test_acc_buyer_cannot_see_previous_owner_history` |
| Stale MFA blocks transfer until re-auth | SN-02, SN-05 | `test_acc_stale_mfa_blocks_transfer_until_reauth` |
| Spoofed gateway cannot inject for another vehicle | SN-07 | `test_spoofed_gateway_cannot_inject_for_another_vehicle` |
| Password alone never reads data | SN-05 | `test_password_alone_never_reads` |
| No self-registration | SN-05 | `test_self_registration_is_impossible` |
