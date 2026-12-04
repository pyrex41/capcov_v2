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
