# Add checks and porting governance

CapCov v2 combines contract parity, behavioral replay, differential porting, fault schedules, and specification governance inside `kernel/worker.shen`.

## OpenAPI and OpenSpec 3-way parity (`[contract]`)

Configure OpenAPI 3.0/3.1 JSON and/or OpenSpec Markdown (`### Requirement:` / `#### Scenario:`):

```toml
[contract.openapi]
document = "api/openapi.json"
prefix = "/api"

[contract.openspec]
root = "openspec"
```

Each surface has three statuses: **declared**, **discovered**, and **exercised**. Use `[[contract.exemptions]]` with exact `(declared, discovered, exercised)` triples and a `reason`.

## Stateful journeys, boundary vectors, and EFSM flows

Multi-step journeys (`[replay.journeys.<name>]`) support HTTP and CLI steps with `capture`, traversal-safe `{var}` interpolation, `json`, `json_predicates`, `text_equals`/`text_contains`, `file_digests`, and fixture-confined `sqlite` `before`/`after` checks:

```toml
[replay.journeys.create-and-archive]
steps = [
  { method = "POST", path = "/notes", request_json = { title = "ship it" }, status = 201, json_predicates = { "/id" = { exists = true, type = "string", min_length = 1 } }, capture = { id = { json = "/id" } } },
  { method = "POST", path = "/notes/{id}/archive", status = 200, json = { "/archived" = true } },
  { method = "GET", path = "/notes", status = 200, json = { "/0/archived" = true } },
]

[vectors.archive-missing]
method = "POST"
path = "/notes/missing/archive"
status = 404
```

Configure `[flows]` (`initial_facts`, `max_states`, `max_depth`, `[[flows.transitions]]`) to synthesize minimal prerequisite journeys via `capcov flows` (and execute them via `capcov replay` or `capcov flows --execute`). Unreachable guarded transitions emit `unreachable-efsm-transition` and block `gate`.

### Source-first replay waves

Generate `impact --changed FILE ...` reports after `discover --static-only`
in separate planning work directories on each side of a port, using the changed
files on that side. This skips the configured runtime build and needs no
observation or replay. `impact --affected-by SYMBOL_OR_FILE` can seed the plan directly;
existing `check --changed` and `explain --affected-by` reports work too. Use both
graphs so a dependency missing from one side can still prioritize a check:

```sh
capcov --config shared.toml replay-plan \
  --impact incumbent-impact.json --impact candidate-impact.json \
  --wave-steps 20 --out-dir replay-waves
```

CapCov puts journeys and vectors matching either report in the first waves,
then schedules the rest. A journey always stays intact, even if it exceeds
the step budget. Unresolved flows stay visible in the plan. An empty impact
report moves checks to the remaining waves; it does not eliminate them.

To run a wave on both implementations, append its generated TOML fragment to
a diagnostic policy that omits the original `[replay]`, `[vectors]`, and
`[flows]` sections. Use the same wave assertions, equivalent initial fixtures,
and separate work directories. Keep setup dependencies within a journey;
each wave starts from its own fixture state. Use the same wave policy on both
sides for `diff`, and collect `discover` and `observe` as usual before
comparing the work directories. Diff compares the evidence collected by the
configured checks; it does not compare arbitrary response bodies.

Have one verifier run paired waves and share their results so individual
agents don't repeat them. Treat the wave files and any holdout inputs as
verifier-private. Run the original policy for the full qualification gate;
these diagnostic fragments do not carry evidence forward to later builds.

## Differential porting (`record`, `[expectations]`, `diff`)

1. Run the passing, complete incumbent pipeline and export expectations:
   `capcov --config incumbent/capcov.toml --work inc-work record --out expectations.json`
2. Pin `expectations.json` in the candidate policy:
   ```toml
   [expectations]
   path = "expectations.json"
   sha256 = "<64-hex>"

   [[expectations.overrides]]
   kind = "vector"
   key = "archive-missing"
   incumbent = "fail"
   expected = "pass"
   reason = "Fixed incumbent 200-on-missing bug to return 404"
   ```
3. Run `capcov diff inc-work cand-work` to inspect surface, branch, store, journey, and vector deltas. A one-sided delta reports `unknown` when the other run lacks the scoped evidence needed to establish absence. Redundant or mismatched overrides fail `gate` as `obsolete_overrides`.

## Deterministic fault qualification (`[faults]`)

Configure `[faults]` (`max_schedules`, `inject = ["timeout", "http_503", "crash_before", "crash_after"]`, `ops`, `stores`) and run `capcov faults [--serve]`. `worker.shen` checks every schedule for:
- `effect_applied_twice` (non-idempotent retry after indeterminate `info` event)
- `acknowledged_effect_lost` (`ok` acknowledgment missing durable store effect)
- `silent_partial_commit` (the same failed operation's effect is present in some monitored stores and missing from others)
- `pending_operation_unresolved` (unsettled `info` / `invoke` forces `unresolved`)

Choose a monitored store set that shares the tested effects for cross-store qualification. The proxy's `crash_before` disconnects the client before forwarding the request. `crash_after` drops the response after the upstream operation returns. To qualify a crash between in-process side effects, instrument the target and collect the resulting history and snapshots through a trusted faults producer.

## FODA feature variability (`[features]`) and 3-tier claims (`[[claims]]`)

Define `mandatory`, `optional`, `alt` (XOR), `or`, `requires`, `excludes`, `[features.profiles.<name>]`, and `[features.surfaces]`. Select a profile via `--profile NAME` or `[features].active`. Deselected-only surfaces are scoped out cleanly (`scoped_out_surfaces`), while live traffic hitting a deselected surface fails `gate` with `deselected-feature-active`.

Track behavioral claims across three tiers (`confirmed`, `inferred`, `gap`) in `[[claims]]` or a SHA-256 pinned `[claims_file]`:
- `confirmed`: requires `>= 1` bound runtime check (`journey:`, `vector:`, `outcome:`, `fault:`) all passing.
- `inferred`: fails unless promoted or explicitly `waived = true` with `reason`.
- `gap`: fails as `open-behavioral-gap` unless `waived = true` with `reason`; a waived gap whose bound checks now pass fails as `obsolete-gap-waiver`.

## JUnit outcomes (`[outcomes]`) and Python dispatch recovery (`[[environment.python]]`)

`capcov outcomes` collects `CAPCOV_JUNIT` into `outcomes.json` and adjudicates via `judge-role`. `[[environment.python]]` recovers literal-registry dispatches into `call_edge(..., "config-recovered", ...)` facts or `env-recovery-unresolved` blind spots.
