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
