# CapCov v2 implementation plan

## Goal

Build CapCov v2 into a complete epistemic verification engine for reverse-engineering, porting, and autonomous ("Dark Factory") software engineering, without recreating v1's multi-engine sprawl.

Every capability in CapCov lowers onto two invariant primitives:

1. **One external envelope (`capcov-evidence/v2`).** Canonical UTF-8 JSON carrying typed relational `facts`, Local Closed-World `closed` witnesses, `unresolved` blind spots, input digests, and per-run HMAC-SHA-256 authentication.
2. **One supervised adjudication kernel (`kernel/worker.shen` on `shen-jit` v0.13).** A fuel-metered (`*cc-fuel*`), data-only (`json.decode`, never `eval`), 1 MiB frame-bounded relational and Prolog engine over `shen.dict` indices. Python handles byte I/O, confinement, snapshots, process/socket supervision, and normalization; Shen owns producer admission, completeness and rule-authority checks, graph closure, reconciliation, obsolescence detection, and gate verdicts.

Runtime dependencies stay strictly limited to Python 3.13 stdlib, pinned `tree-sitter` grammars, and pinned `shen-jit` in `flake.nix` on macOS ARM64 (`aarch64-darwin`) and Linux x86-64 (`x86_64-linux`). No Soufflé C++ toolchain or third-party Python packages are added.

## Foundation shipped (`capcov-evidence/v1`)

The initial clean-sheet release established the Python host, supervised `shen-jit` worker, HMAC-sealed `capcov-evidence/v1` envelopes, Tree-sitter route discovery with `candidate_query` blind spots, HAR observation, 2-way and OpenAPI 3-way route reconciliation, 1-hop SCIP handler resolution, Python literal-registry dispatch recovery, JUnit outcomes, and single-request HTTP/SQLite replay.

The phases below evolve v2 via a clean break to `capcov-evidence/v2` while the codebase is young, closing every architectural gap across v1 (`millstonehq/capcov`), autonomous holdout gating (Attractor / Kilroy), specification recovery (Reversa), intra-handler branch verification (Locksmith Loop), and multi-domain porting (Syzygy).

---

## Unified schema (`capcov-evidence/v2`)

### Polymorphic surface identities

Replace HTTP-only `[Method, Path]` pairs across envelopes, targets, exemptions, and `worker.shen` with tagged canonical tuples:

- `["http", Method, Path]` → canonical shape `["http", Method, CanonicalPath]` (`{id}` normalized to `{param}`, matched via segment trie with literal priority and ambiguity detection).
- `["cli", SubcommandList, ArgShape]` → e.g. `["cli", ["notes", "archive"], ["<id>", "--force"]]`.
- `["rpc", Service, Method]` → e.g. `["rpc", "notes.v1.NotesService", "ArchiveNote"]`.
- `["fn", Module, Symbol]` → intermediate library, module, or FFI entrypoints.
- `["branch", ParentSurface, BranchId]` → intra-handler conditional, guard, and error branches.

### Roles, relations, and completeness witnesses

| Role | Relations | Scoped completeness witness |
| --- | --- | --- |
| `static` | `static_surface(Surface, Handler, File, Line)`<br/>`static_branch(Surface, BranchId, Kind, File, Line)`<br/>`handler_symbol(Surface, Sym, File, Line)`<br/>`call_edge(CallerSym, CalleeSym, EdgeKind, File, Line)`<br/>`store_op(OwnerSym, StoreEntity, OpKind, File, Line)`<br/>`unresolved_call(CallerSym, Kind, File, Line)` | `static-inventory/v2` `@ [source_sha256, policy_sha256]`<br/>`scip-graph/v2` `@ [source_sha256, relations_sha256]` |
| `contract` | `declared_surface(Surface, Doc, PointerOrAnchor)`<br/>`declared_scenario(CapId, SurfaceOrNull, Doc, Line)` | `openapi-inventory/v2` or `openspec-inventory/v2` `@ [source_sha256, policy_sha256]` |
| `observe` | `runtime_surface(Surface, Status)`<br/>`runtime_negative_surface(Surface, Status)`<br/>`runtime_branch(Surface, BranchId, TraceId)` | `har-capture/v2` `@ [run_id, scheme, host, port]`<br/>`cli-transcript/v2` `@ [run_id, binary_sha256]`<br/>`rpc-capture/v2` `@ [run_id, authority]` |
| `outcomes` | `command_exit(ExitCode)`<br/>`test_observation(CaseId, StatusList)` | `junit-outcomes/v2` `@ [run_id, policy_sha256]` |
| `replay` | `replay_step(Journey, StepIdx, Surface, OutcomeTag, Checks)`<br/>`vector_case(VectorId, Surface, OutcomeTag, Checks)` | `behavioral-replay/v2` `@ [run_id, policy_sha256]` |
| `faults` | `fault_history(ScheduleId, EventSeq)`<br/>`fault_final_state(ScheduleId, StoreSnapshot)` | `fault-schedules/v2` `@ [run_id, policy_sha256]` |

---

## Staged roadmap

### Phase 1: Clean-break `v2` protocol, holdout isolation, and managed provenance

Make CapCov safe as an external `goal_gate` referee over an untrusted coding-agent worktree, close the live-binary provenance gap, and introduce polymorphic surfaces.

- **Three-root confinement.** Decouple the read-only **Policy Root** (`--config`: `capcov.toml`, pinned `[plugins.*]`, `expectations.json`, boundary vectors), the untrusted **Target Root** (`--target`: source snapshot, repo contracts, SCIP exports), and the mutable **Fixture Root** (`--fixture-root`: per-run SQLite databases and fixture files). Reject symlinks and `..` escapes in every root.
- **Untrusted execution.** Use the verifier policy’s `[execution].launcher` to delegate target commands to an external isolation boundary with a minimal environment. Keep policy and sealed evidence on the verifier side.
- **Managed binary provenance (`--serve`).** Support optional `[runtime].build` and `[runtime].serve` commands (and `--serve`) so CapCov builds/spawns the service from the verified `source_sha256` checkout on an ephemeral port, records the binary digest in `binding`, runs `observe` or `replay`, and tears down the process group cleanly.
- **Anti-memorization holdout output (`gate --redact`).** Emit deterministic failure classifications (`surface`, `journey`, `step`, `failure_kind`, `verdict`, exit status `0|1|2`) while redacting expected/observed payload literals, body digests, SQLite cell values, and concrete path parameter values so autonomous retry loops cannot hardcode lookup tables.
- **Polymorphic surfaces and structured status classes.** Migrate envelopes (`capcov-evidence/v2`, `capcov-producer/v2`, `capcov-run/v2\0`) and `worker.shen` to tagged surfaces (`http`, `cli`, `rpc`, `fn`, `branch`) and unified `static-inventory/v2` witnesses (`[source_sha256, policy_sha256]`). Separate HAR `2xx/3xx` (`runtime_surface`), `4xx` (`runtime_negative_surface`), and `5xx`/malformed (`unresolved` blind spot), and add CLI transcript and RPC JSONL observers.

**Acceptance criteria:** A `0500` read-only verifier directory outside an untrusted repo runs `discover → observe → replay → gate --redact` via `--target`, `--fixture-root`, and `--serve`, leaking zero holdout expectation literals on failure; `http`, `cli`, `rpc`, and `fn` surfaces reconcile in `worker.shen`.

---

### Phase 2: Unified Shen/JIT relational kernel and rule-authority checks

Eliminate split-brain Python verdict stitching (`aux_reports`) by moving 100% of epistemic judgment into `worker.shen`.

- **Single `judge-v2` request.** Admit all six roles (`static`, `contract`, `observe`, `outcomes`, `replay`, `faults`) against exact scope shapes (`cc.admit`) inside one fuel-budgeted worker call.
- **Stratified relational engine and structural meta-checks.** Evaluate rules over `shen.dict` indices and Shen Prolog under three non-negotiable authority invariants:
  1. *No static-to-runtime promotion:* static declarations or contracts never discharge an execution, replay, outcome, or fault obligation.
  2. *Scoped negation safety:* `absent` requires a valid scoped completeness witness and zero affecting `unresolved` entries; otherwise truth stays `unknown` (`unresolved`), which cannot be waived into a pass.
  3. *Unified obsolescence detection:* surface exemptions, 3-way parity exemptions, expectation overrides, and gap waivers share 3-valued compatibility checking; redundant exemptions fail `gate`, while `unknown` inventories never falsely mark a compatible exemption obsolete.
- **Ground `why` and `why_not` explanations.** `explain` returns supporting fact rows, shortest derivation/call chains, and the exact missing witness or blocking blind spot for any surface, journey, outcome, or claim.

**Acceptance criteria:** Python contains zero verdict-combination or obsolescence logic; adversarial tests verify role spoofing, scope mismatches, fuel exhaustion, >1 MiB frame handling, and crash-free recovery across all six roles.

---

### Phase 3: Soundy static graph closure and intra-handler branch denominators

Deliver multi-hop call/store reachability, blast-radius slicing, and intra-handler branch tracking natively in Tree-sitter + SCIP + `worker.shen`.

- **Order-independent SCIP and call/store exporter.** Hash canonical normalized SCIP relations (`relations_sha256`) so `scip-go` map-order churn never breaks pins while retaining raw `artifact_sha256` provenance. Emit `scip-unindexed-file` for omitted snapshot sources and `scip-duplicate-definition` on colliding definitions. Combine Tree-sitter callable/call-site spans with SCIP occurrences to emit `call_edge`, `store_op` (configurable store/SQL query profiles across languages), and `unresolved_call` (interface, higher-order, or dynamic calls).
- **Config dispatch and router mount composition.** Feed resolved Python registry dispatches from `environment.py` directly into `call_edge(..., "config-recovered", ...)` and compose router `mount_prefix` declarations into served paths.
- **Intra-handler branch denominators ("Locked Paragraphs").** Capture optional `branch_nodes` / `exception_nodes` inside matched handlers as `static_branch` obligations so a single happy-path `200` call cannot mask unexercised guard or error branches.
- **Per-surface reachability closure and impact slicing.** Run `*cc-fuel*`-metered BFS in `worker.shen` to compute `surface_reaches`, `surface_touches_store`, reverse `symbol_affects`, and **per-surface `reachability_closed(Surface)`** (isolating dynamic calls to affected subgraphs rather than poisoning the whole repository). Support `[graph]` `must_reach` / `forbid_reach` invariants and `explain --affected-by <symbol|file>` / `check --changed <files>`.

**Acceptance criteria:** Multi-hop `route → handler → service → repo → store` reachability traverses both SCIP and config-recovered registry edges; unindexed files, duplicate definitions, and `forbid_reach` routes with unresolved calls fail `gate`; dynamic calls in unrelated routes do not revoke closure elsewhere.

---

### Phase 4: Stateful journeys, boundary vectors, and EFSM flow planning

Verify multi-step stateful behavior across storage rewrites, dynamic resource IDs, CLI tools, boundary inputs, and state-transition models.

- **Multi-step journeys (`[replay.journeys]`).** Support ordered steps over HTTP (`request_json`, `request_form`, safe `headers`, `status`, exact `json` pointers, structural `json_predicates` such as `exists`/`type`/`length` for UUIDs and timestamps, bounded UTF-8 `text_equals`/`text_contains`) and CLI (`argv`, `stdin`, `exit_status`, `stdout`/`stderr`, confined file digests). Support scalar `capture` (JSON pointer or header) with traversal-safe `{var}` interpolation, optional white-box `sqlite` `before`/`after` checks, `replay-attempt.json` write-ahead locking, trickling-socket `Timer` shutdown, and automatic step withholding after any `unresolved` mutating step.
- **Boundary vectors (`[vectors]`).** Execute declarative edge-case vectors per surface (empty values, Unicode/percent-encoding edge cases, numeric bounds, `401`/`403` auth boundaries, `404` missing IDs, idempotent replay) into `vector_case` evidence.
- **Fact-state EFSM flow planner (`capcov/flows.py`).** Implement a bounded STRIPS/EFSM guarded transition planner (`facts`, `preconditions`, `action`, `add`/`remove` effects, `max_states`) emitting shortest-prerequisite journeys for every reachable transition and reporting unreachable transitions as `unresolved` gaps.

**Acceptance criteria:** `examples/go-har` passes end-to-end stateful journey and boundary-vector verification with zero SQLite dependency; dynamic ID capture catches a `200 OK` no-op mutation bug; EFSM planning generates minimal prerequisite scenarios and blocks `gate` on unreachable guarded transitions.

---

### Phase 5: Differential porting (`record`, `expectations.json`, and `diff`)

Turn incumbent-to-replacement verification into an auditable workflow that separates regressions from intentional bug fixes.

- **`capcov record --out expectations.json`.** Seal an authenticated incumbent run's observed surfaces, journey step projections, and boundary vector outcomes into a canonical `capcov-expectations/v2` artifact (`incumbent_source_sha256`, `incumbent_run_id`, `policy_sha256`). Refuse to emit expectations if any incumbent observation is `unresolved` or incomplete.
- **Candidate gate with audited overrides (`[expectations]` and `[[expectations.overrides]]`).** Verify candidate evidence against pinned `expectations.json` inside `worker.shen`. Intentional port changes require an override naming `incumbent`, `expected`, and `reason`; mismatched `incumbent` preconditions or redundant overrides fail `gate` as obsolete.
- **`capcov diff <incumbent-work> <candidate-work>`.** Produce a read-only diagnostic comparison across two authenticated work directories (`surface_deltas`, `branch_deltas`, `store_deltas`, `journey_deltas`, `vector_deltas`, and `unresolved` gaps).

**Acceptance criteria:** Porting a service with one preserved behavior, one regression, and one fixed incumbent bug fails `gate` initially, surfaces both deltas in `capcov diff`, and passes `gate` once the regression is repaired and the bug fix is recorded in `[[expectations.overrides]]`.

---

### Phase 6: Deterministic fault and crash-schedule qualification (`capcov faults`)

Qualify multi-store and retry invariants under deterministic crashes and transient failures through the shared `capcov-evidence/v2` + `worker.shen` pipeline.

- **Stdlib fault harness (`capcov/faults.py`).** Instrument fake/proxy stores and external calls to enumerate bounded crash points (before/after each side effect) and indeterminate `info` responses (`503`/timeout), recording Jepsen-style `ok` / `fail` / `info` histories and final store snapshots into `faults.json`.
- **Shen consistency invariants.** Adjudicate `effect_applied_twice` (non-idempotent retry after `info`), `acknowledged_effect_lost` (`ok` without durable final state), `silent_partial_commit` (cross-store divergence after `fail`), and `pending_operation_unresolved` (in-flight write at judgment time forces `unresolved`).

**Acceptance criteria:** Naive retry-on-timeout fails with `effect_applied_twice`; unsettled histories fail as `unresolved`; idempotent implementations pass across all enumerated schedules.

---

### Phase 7: Spec recovery, OpenSpec parity, and FODA variability (`[claims]`, `[features]`, `openspec`)

Complete the specification and product-line layer so recovered claims, markdown specs, and scoped feature subsets integrate cleanly into `gate`.

- **OpenSpec contract producer (`[contract.openspec]`).** Parse `<root>/**/spec.md` (`### Requirement:` and `#### Scenario:`) into `declared_surface` / `declared_scenario` facts with `openspec-inventory/v2` completeness witnesses for 3-way parity.
- **FODA feature variability (`capcov/features.py` + `worker.shen`).** Validate `mandatory`, `optional`, `alt` (XOR), and `or` feature trees with `requires` / `excludes` constraints and active `profile` selection, scoping deselected features out of the active port's denominator without ad-hoc per-route exemptions.
- **Traceable claim and gap ledger (`capcov/claims.py` + `worker.shen`).** Ingest `[[claims]]` or enrolled `claims.json` (the deterministic handoff from Reversa or human archaeology) across three tiers:
  - `confirmed`: must bind to `>= 1` runtime check (`journeys`, `vectors`, `outcomes`, or `faults`) and all bound checks must `pass`.
  - `inferred`: blocks `gate` as `uncorroborated-inferred-claim` until promoted with runtime evidence or explicitly exempted.
  - `gap`: blocks `gate` as `open-behavioral-gap` until resolved or explicitly waived with a reason.

**Acceptance criteria:** FODA profile selection scopes denominators and rejects invalid feature combinations; OpenSpec scenarios participate in 3-way parity; `confirmed`, `inferred`, and `gap` claims enforce runtime corroboration and explicit gap burn-down.

---

## Module layout

- `kernel/worker.shen`: fuel-metered `shen-jit` kernel (admission, authority meta-checks, surface/parity reconciliation, soundy graph BFS, journey/vector/fault/claim/FODA judgment, obsolescence, explanations).
- `capcov/evidence.py`: `capcov-evidence/v2` canonical JSON, three-root snapshot confinement, HMAC sealing/verification, row validation.
- `capcov/surfaces.py`: syntax, normalization, and traversal-safe parameter interpolation for `http`, `cli`, `rpc`, `fn`, and `branch` surfaces.
- `capcov/producers.py`: Tree-sitter surface, branch, and store discovery; HAR, CLI transcript, and RPC observation.
- `capcov/scip.py` & `capcov/environment.py`: order-independent `scip-relations/v2` export, unindexed-file checks, SCIP + AST + config-recovered call graph and router mounts.
- `capcov/contract.py`: OpenAPI 3.0/3.1 JSON and OpenSpec Markdown `contract` producers.
- `capcov/replay.py` & `capcov/flows.py`: stateful HTTP/CLI journeys, captures, boundary vectors, SQLite transitions, and EFSM flow planning.
- `capcov/porting.py`: `capcov record` (`capcov-expectations/v2`), overrides, and `capcov diff`.
- `capcov/faults.py`: deterministic crash/fault schedule runner and history collector.
- `capcov/claims.py` & `capcov/features.py`: FODA constraint/profile resolver and `confirmed`/`inferred`/`gap` claim loader.
- `capcov/outcomes.py`, `capcov/plugin.py`, `capcov/commands.py`, `capcov/worker.py`: JUnit outcomes, TOCTOU-safe external executables (`capcov-producer/v2`), managed `--serve` lifecycle, and worker supervision.
- `capcov/__main__.py`: CLI entrypoint (`discover`, `observe`, `outcomes`, `replay`, `flows`, `faults`, `record`, `diff`, `check`, `explain`, `gate`).

## References

- Upstream lineage: [millstonehq/capcov](https://github.com/millstonehq/capcov) and behavioral reference fork [pyrex41/capcov at `2deb6c8`](https://github.com/pyrex41/capcov/tree/2deb6c8d730a2b2b335f842dfd09e7076e7c8303).
- Runtime & indexing: [Shen/JIT](https://github.com/tizoc/shen-jit), [Tree-sitter](https://tree-sitter.github.io/tree-sitter/), and [SCIP](https://github.com/sourcegraph/scip).
- Research foundations: Murphy, Notkin & Sullivan ([Software Reflexion Models, FSE 1995](https://doi.org/10.1145/222124.222136)); Etzioni, Golden & Weld (Local Closed-World Assumptions, 1994); Livshits et al. ([Soundiness, CACM 2015](https://doi.org/10.1145/2644805)); Kang et al. (FODA, 1990); StrongDM Attractor & Kilroy (holdout-gated autonomous pipelines); Macedo & da Costa ([Reversa, arXiv:2605.18684](https://arxiv.org/abs/2605.18684)); Ferenczi et al. ([Locksmith Loop, arXiv:2607.28271](https://arxiv.org/abs/2607.28271)); UC Berkeley Syzygy (dual code-test differential porting).
