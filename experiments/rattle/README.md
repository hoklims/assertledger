# Target credit for two attempts

Under policy v1, a timeout or crash cannot establish that a test detected a
fault. The [Rattle function](src/main.rt) states a narrower, checkable contract
for a single required target and two attempts. Both must produce an attributed
assertion failure and discover at least one candidate test. All other pairs
receive zero credit.

The [shared cases](src/cases.rs) cover all 1,024 ordered pairs formed from
eight normalized outcomes, two attribution states and two discovery states
per attempt. Even inconsistent combinations are intentional inputs. The
numeric tags belong only to the experiment. Tag 1 denotes `ASSERTION_FAILURE`.

## Run the Rust side

From the repository root, run
`cargo test --locked -p assertledger-core --test rattle_target_credit`.
The [integration test](../../crates/core/tests/rattle_target_credit.rs)
edits the two observations in an in-memory copy of the v1 replay fixture.
It keeps the controls, reference, neutral world and weak candidate fixed.
For this fixture the sole target has weight 1 and the threshold is 1,000
per mille, so detection, eligibility and campaign verification must agree.
The test checks the credited target IDs and weight, then replays each result.

## Run the Rattle side

Use trusted inputs on x86-64 Linux. The [research preview](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
is unaudited. The module expects a sibling checkout named `rattle` with its
[compiler built from source](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
and Bazelisk available as `bazel`. From the AssertLedger root, run the following
as one command so a failed step stops the comparison.

```sh
test "$(git -C ../rattle rev-parse HEAD)" = 3237c1496bb7566637d2bacf51c67d8c984d4e56 &&
cargo test --locked -p assertledger-core --test rattle_target_credit &&
cd experiments/rattle &&
bazel run //:target_credit
```

Bazel must check the contract and the executable must pass the shared cases.
Cargo alone does not run Rattle. A successful Rattle check would cover the
model under Rattle's assumptions. Adapter attribution, manifest parsing,
other policies and the production Rust executable remain outside that proof.
