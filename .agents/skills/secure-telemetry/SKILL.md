---
name: secure-telemetry
description: "Use when changing anything in the secure-telemetry repo: the model-test-code-trace loop, commands, and recipes for adding a signal, a route, a TLA+ action or a regression test."
---

# Secure Telemetry

## The loop

1. Express the behavior as a TLA+ action and state the invariant it must preserve.
2. Run TLC and retain the result or counterexample.
3. Translate the behavior or counterexample into a failing pytest.
4. Implement the smallest production change that makes the test pass.
5. Run the focused test, then `bash tools/check.sh`.
6. Capture redacted trace/evidence tied to the test ID.
7. Reconcile the model, test, code, and trace before declaring the change done.
8. Append decisions to `docs/ai/MEMORY.md`.

## Recipes

### Add a signal

1. Add the per-asset catalog entry with its PGN, SPN, source address, byte layout, scale, offset, unit, and sensitivity.
2. Add a decode test using real fixture bytes, including the J1939 not-available value.
3. Add or update the access-matrix row for the signal and its modes.

### Add a route

1. Add all allow and deny rows to the PDP decision table first.
2. Add integration tests for at least one allowed and one denied request.
3. Implement the handler so it calls `decide()` before reading or mutating state.

### Add a TLA+ action

1. Add the action and the invariant it affects.
2. Run TLC on the checked configuration.
3. Record the run in `models/results.md`.
4. Turn any counterexample into a regression test before fixing the model or code.

### Add a regression test

1. Name it `test_reg_<id>`.
2. Reproduce the defect and observe the test fail.
3. Apply the smallest fix.
4. Run the regression test and the full check suite.
