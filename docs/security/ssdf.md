# Secure development lifecycle: NIST SSDF (SP 800-218) mapping

How this project followed each SSDF practice group, with the artifact that
shows it. Gaps are stated, not hidden.

## PO: Prepare the organization

| Practice | What we did | Evidence |
|---|---|---|
| PO.1 Define security requirements | Security needs written before code, from the Kia and Ziv incidents; 18 EARS requirements | `docs/requirements/`, design §1–§5 |
| PO.2 Roles and responsibilities | Dev: lead, reviewer, deployer (holds SSH keys and sudo). AI: implementer under a written plan. Fable 5.2: independent reviewer. | design §12, `AGENTS.md` |
| PO.3 Toolchains | One gate script: ruff, mypy strict, bandit, pip-audit, detect-secrets, pytest | `tools/check.sh` |
| PO.4 Criteria for security checks | Definition of done: gate green, named tests pass, committed tree verified | `AGENTS.md` "Definition of done" |
| PO.5 Secure environments | Keys and data outside the repo; services run as unprivileged users under hardened systemd units | `.gitignore`, `deploy/systemd/` |

## PS: Protect the software

| Practice | What we did | Evidence |
|---|---|---|
| PS.1 Protect code from tampering and leaks | Secret scan in the gate with an audited baseline; `.gitignore` for keys, DBs, captures, raw CAN data; regression test that those paths stay ignored | `.secrets.baseline`, `test_reg_d4_*` |
| PS.2 Integrity of releases | Submission archive built from `git archive` of a tagged commit plus a secret scan | Task 17 `tools/build_archive.sh` (not done yet). Signed tags: not done. |
| PS.3 Archive and provenance | Git history; vendored J1939 decoder carries attribution to DriverID_Pipeline | `secure_telemetry/j1939/` headers |

## PW: Produce well-secured software

| Practice | What we did | Evidence |
|---|---|---|
| PW.1 Design to meet requirements, threat model | STRIDE per trust boundary before implementation; design reviewed and approved with changes (rev 3) | `docs/security/threat-model.md`, design spec |
| PW.2 Review the design | Plan review (`fable.json`), builder check, Dev approval | design header |
| PW.4 Reuse well-secured components | `ssl` (TLS 1.3), argon2-cffi, pyotp, SQLCipher, `cryptography` AES-GCM, FastAPI/pydantic; no home-made crypto | `requirements.txt` |
| PW.5 Secure coding | Deny by default, fail closed, uniform errors, strict input models, parameterized SQL for all data (f-strings only in PRAGMA lines built from validated bytes and constants), Python 3.10 compatibility | `pdp.py`, `api.py` |
| PW.6 Compiler and tool settings | ruff security rules (S), mypy strict on the security core, TLS context pinned | `pyproject.toml`, `tls.py` |
| PW.7 Review and analyze code | Static analysis on every commit; independent review of batch 1 (all Important+ findings fixed in `b5ba212`); whole-branch final review (Task 17) | `tools/check.sh`, review notes |
| PW.8 Test executable code | Unit → integration → regression → acceptance → pentest → chaos; formal model checking with an attacker; planted-bug checks; committed-tree verification | `docs/vv/` |
| PW.9 Secure defaults | No registration route; nothing granted by role; TLS 1.3 only; services bound to loopback + lab interface; startup refuses weak key files | `test_no_registration_route`, `test_servers_bind_loopback_and_use_tls_files` |

## RV: Respond to vulnerabilities

| Practice | What we did | Evidence |
|---|---|---|
| RV.1 Identify vulnerabilities | Defects D1–D5 found in the inherited code; one pentest finding (cross-asset 400 → 403); dependency audit in the gate | design §3, `tests/pentest/` |
| RV.2 Assess and remediate | Each defect fixed with a regression test named after it | `tests/regression/test_reg_*` |
| RV.3 Root-cause analysis | TLC counterexample replayed against the real code; the stale-grant path guarded twice (grant deletion and epoch check) | `models/results.md`, `test_reg_tlc_stale_grant_does_not_survive_transfer` |
| Disclosure | Residual risks published | `docs/security/known-weaknesses.md` |

## Gaps

Signed tags and releases; pinned, hash-checked dependencies (`requirements.txt` uses lower bounds only); SBOM generation; coverage measurement on the final
tree; `mutmut`; a vulnerability disclosure contact. All are in scope for a
production system and out of scope for the course deadline.
