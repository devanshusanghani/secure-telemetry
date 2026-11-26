# TLC verification record

TLC2 `2026.11.15.002146` (revision `bc1b506`), Java 21.0.10, Windows x64.
Both checks used one worker and `-XX:+UseParallelGC`.

| Model/configuration | Result | States generated | Distinct states | Complete graph depth |
| --- | --- | ---: | ---: | ---: |
| `AccessPolicy.tla` / `AccessPolicy.cfg` | No error; `AccessSafety` holds | 161 | 32 | 6 |
| `OwnershipTransfer.tla` / `OwnershipTransfer.cfg` | No error; `TransferSafety`, `TransferProgress`, and `TransferSessionAuthorization` hold | 11 | 9 | 7 |

No counterexample traces were produced. See the modeled examples in
[`README.md`](./README.md); they are abstract action sequences, not captured
traffic or TLC counterexamples.

Commands from the repository root (replace the JAR path with the local
TLA+ tools JAR location):

```powershell
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\AccessPolicy.cfg models\AccessPolicy.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransfer.cfg models\OwnershipTransfer.tla
```

## TelemetryPolicy (attacker model) — verification run 2026-11-26

TLC2 Version 2026.11.26.020825 (rev 1138302), OpenJDK, 2 workers, run by
Claude in the cloud workspace on the committed `models/TelemetryPolicy.tla`.

| Configuration | Result | States generated | Distinct states | Depth |
| --- | --- | ---: | ---: | ---: |
| `TelemetryPolicy.cfg` (EpochCheck = TRUE; Users = {alice, buyer, dealer}, Assets = {a1, a2}, Signals = {s1}, MaxEpoch 3, constraint readLog ≤ 1, grants ≤ 2, epoch ≤ 2) | **No error**: TypeOK, OwnerUnique, ReadsAuthorized, NoStaleAuthority hold; SensitiveNeedsFreshMfa holds | 13,613,065 | 716,048 | 29 |
| `TelemetryPolicy_bug.cfg` (EpochCheck = FALSE, otherwise identical) | **Invariant NoStaleAuthority is violated** (expected) | 10,894 | 1,693 | 9 |

The bug configuration proves the model can fail (defect D5): with the epoch
binding removed, `Accept(buyer, a2)` moves the asset to epoch 2 while the
epoch-1 grant survives (trace: `traces/TelemetryPolicy_bug_counterexample.txt`,
states 5 → 9). The implementation guards that path twice — ownership.py
deletes the asset's grants inside the accept transaction and pdp.py requires
`grant.epoch == asset.epoch` — and `tests/regression/test_reg_tlc_stale_grant.py`
replays the trace against the real code.

The first attempt with 4 users and 2 signals did not finish in 3 minutes
(> 600 k distinct states); the bound was reduced to keep the check
reproducible. Results apply only to these finite configurations.

Reproduce (repo root, Java 11+):

```bash
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -workers 2 -config models/TelemetryPolicy.cfg models/TelemetryPolicy.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -workers 2 -config models/TelemetryPolicy_bug.cfg models/TelemetryPolicy.tla
```
