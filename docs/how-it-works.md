# How CapCov makes a decision

Consider `POST /notes/{id}/archive`. The source tells CapCov where that route is registered. A recorded `POST /notes/7/archive` tells it that a test exercised the route. Either input can be useful by itself; the comparison tells you what agrees and what needs attention.

## From inputs to a report

1. **Discover (`discover`).** CapCov snapshots files inside `--target`, runs Tree-sitter surface/branch/call/store discovery (plus optional Go pattern folding, a pinned `[routes]` file for registrations built at run time, SCIP resolution and Python config recovery), optionally builds `[runtime]` into `<work>/runtime/service`, and inventories `[contract.openapi]` / `[contract.openspec]` declarations.
2. **Observe (`observe`).** CapCov ingests HTTP HARs (`--har` / `--capture`), CLI transcripts (`--cli`), RPC JSONL logs (`--rpc`), OpenTelemetry traces (`--otlp`, OTLP/JSON from the Collector `file` exporter), and runtime branch traces (`--branch-trace`), optionally supervising the staged `[runtime]` binary via `--serve`.
3. **Supplemental evidence (`outcomes`, `replay`, `flows`, `faults`).** JUnit outcomes, multi-step stateful journeys & boundary vectors, EFSM flow plans, and deterministic fault/crash schedules publish signed `capcov-evidence/v2` envelopes.
4. **Judge (`check`, `explain`, `gate`).** Python verifies run tickets, snapshots, and HMAC envelopes, then submits a single `judge-v2` request to `kernel/worker.shen`. **100% of adjudication lives in Shen.**

```text
Source + contracts + policy ── discover ── static.json / contract.json ──┐
Traffic (HAR/CLI/RPC/OTLP) ── observe  ── observe.json                 ──┼── judge-v2 (worker.shen) ── check / explain / gate
JUnit / Replay / Faults     ── collect  ── outcomes/replay/faults.json  ──┘
```

## Polymorphic surface matching

CapCov v2 supports five tagged surface forms:

- `["http", Method, Path]` -> canonical shape normalizes `{name}` to `{param}`. A segment trie tries literal segments before `{param}` and flags `ambiguous-route-match` if multiple templates match.
- `["cli", SubcommandList, ArgShape]` -> canonical shape normalizes `<name>` positional parameters to `<param>` while keeping flags literal, using a CLI argument trie with `ambiguous-cli-match`.
- `["rpc", Service, Method]` -> exact matching.
- `["fn", Module, Symbol]` -> exact matching.
- `["branch", ParentSurface, BranchId]` -> intra-handler branches and guards bound to a parent surface.

## Rule authority invariants

All rules in `kernel/worker.shen` obey three invariants:

1. **No static-to-runtime promotion:** Static declarations, call graphs, or contracts never satisfy runtime, outcome, replay, or fault obligations.
2. **Scoped negation safety:** An empty support set establishes `absent` ONLY when the role holds a matching scoped completeness witness and zero affecting `unresolved` blind spots. Otherwise truth stays `unknown` (`unresolved`), which cannot be exempted into a pass.

| Found in source | Seen in traffic | Report |
| --- | --- | --- |
| Yes | Yes | `both` |
| Yes | No, captured scope complete | `static_only` |
| No, discovery complete | Yes | `runtime_only` |
| No, discovery complete | No, captured scope complete | `neither` |
| Unknown on either side | | `unresolved` |

3. **Unified obsolescence detection:** Two-way exemptions, 3-way contract exemptions, `[[expectations.overrides]]`, and claim/gap waivers all use 3-valued compatibility checks. Redundant or mismatched exemptions fail `gate`, while `unknown` candidate evidence never falsely marks a compatible exemption obsolete.

## Graph reachability and per-surface closure

With Tree-sitter AST call/store edges, `environment.py` `config-recovered` edges, router `mount_prefix` edges, and optional SCIP resolution, `worker.shen` performs `*cc-fuel*`-metered BFS from each surface's `handler_symbol`s:

- `must_reach` passes if the target symbol or `store:<entity>` is reachable along discovered edges.
- `forbid_reach` passes ONLY if `scip-graph/v2` is complete AND no symbol reachable from **that** surface has an `unresolved_call` (`reachability_closed == true`). Dynamic/unresolved calls in unrelated routes never poison closure on other surfaces.
- `explain --affected-by <sym|file>` and `check --changed <files>` slice findings via the reverse `symbol_affects` / `file_affects` index.
