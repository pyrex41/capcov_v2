# Research and technology

When you port or audit a system, you usually have several accounts of what it does: source code, specs, test traffic, behavioral journeys, fault histories, and recovered claims. CapCov keeps these accounts separate under one epistemic kernel so you can see what supports a claim and what would settle a gap.

## Where CapCov comes from

**CapCov v1.** The [original project](https://github.com/millstonehq/capcov) and the [v1 fork at `2deb6c8`](https://github.com/pyrex41/capcov/tree/2deb6c8d730a2b2b335f842dfd09e7076e7c8303) established structural-vs-runtime surface reconciliation. CapCov v2 (`capcov-evidence/v2`) is a clean-break successor unifying all six evidence roles inside `kernel/worker.shen`.

**Software Reflexion Models & Local Closed-World Assumptions.** Murphy, Notkin, and Sullivan ([FSE 1995](https://doi.org/10.1145/222124.222136)) and Etzioni, Golden, and Weld (1994) inform CapCov's three-valued reconciliation (`present`, `absent`, `unknown`) and scoped completeness witnesses: missing evidence means `absent` only when a producer accounts for its scope with zero unresolved blind spots.

**Soundiness & Per-Surface Closure.** Livshits et al. ([CACM 2015](https://doi.org/10.1145/2644805)) motivate soundy static call/store graph closure: unresolved dynamic calls or unindexed files revoke `reachability_closed` only on affected subgraphs rather than poisoning unrelated routes.

**FODA, Reversa, Locksmith Loop, Syzygy, and Attractor/Kilroy.**
- Kang et al. (FODA, 1990) inform `[features]` variability trees and profile-scoped denominators.
- [Reversa](https://arxiv.org/abs/2605.18684) informs traceable three-tier claims (`confirmed`, `inferred`, `gap`) and OpenSpec parity.
- [Locksmith Loop](https://arxiv.org/abs/2607.28271) informs opt-in intra-handler `static_branch` / `runtime_branch` denominators.
- Syzygy informs differential porting (`record`, `expectations.json`, `[[expectations.overrides]]`, `diff`).
- Holdout-gated autonomous pipelines (Attractor / Kilroy) inform three-root confinement (`0500` Policy Root), managed `--serve` provenance, and `gate --redact`.

## What each tool contributes

| Tool | What it contributes | What it cannot tell you by itself |
| --- | --- | --- |
| [Tree-sitter](https://tree-sitter.github.io/tree-sitter/) | Discovers polymorphic surfaces (`http`, `cli`, `rpc`, `fn`), opt-in `static_branch` nodes, AST calls, `store_op` patterns, and `unresolved_call` sites. | Cross-file symbol resolution or runtime behavior. |
| [SCIP](https://github.com/sourcegraph/scip) | Connects handler spans and call sites via order-independent `scip-relations/v2` (`relations_sha256`), flagging unindexed files and duplicate definitions. | Whether a route ran or mutated state. |
| Python 3.13 stdlib | Enforces three-root confinement, snapshots, HMAC sealing, `--serve` supervision, HAR/CLI/RPC/OTLP observation, stateful journeys/EFSM flows, and deterministic fault proxy schedules. | Epistemic verdicts (100% delegated to Shen). |
| [Shen/JIT](https://github.com/tizoc/shen-jit) v0.13 | Executes fuel-metered admission, authority meta-checks, trie matching, graph BFS, differential porting, fault invariants, FODA scoping, claim governance, and ground explanations. | Whether external inputs accurately represent production. |
