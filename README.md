# CapCov

**An evidence framework for reverse-engineering, porting, and holdout-gated verification.**

Before replacing a service, you need to know what the old one does, which behaviors the port must preserve, and where you're still guessing. CapCov brings source call/store graphs, multi-modal traffic recordings, stateful behavioral checks, fault schedules, and specification claims together under one audited judgment kernel.

```text
Existing system ── discover, observe, replay, faults ── capcov-evidence/v2 + expectations
Evidence ────────── record & scope expectations ───────── contracts, FODA, claims, overrides
Port ────────────── run checks against target ─────────── worker.shen verdict, diffs, and gaps
```

**[Start with the notes API →](docs/guide.md)** Find a behavior the recording missed, then run stateful journey and boundary-vector checks against the compiled Go service with `--serve`.

CapCov v2 (`capcov-evidence/v2`) supports HTTP, CLI, RPC, function, and intra-handler branch surfaces across Go, Python, and Tree-sitter-indexed languages, with three-root confinement (`--config`, `--target`, `--fixture-root`), anti-memorization `gate --redact`, multi-hop SCIP + config-recovered call/store closure, differential porting (`record` / `diff`), deterministic fault qualification (`faults`), OpenAPI + OpenSpec 3-way parity, FODA feature scoping, and three-tier claim governance.

For untrusted targets, configure a trusted external sandbox with `[execution].launcher`. Keep policy, evidence, and run keys on the verifier side, and publish only the redacted gate report to the coding agent. [Untrusted execution setup](docs/setup.md#isolate-untrusted-target-execution)

## CLI summary

Global flags: `capcov [--version] [--config PATH] [--target DIR] [--fixture-root DIR] [--work DIR] [--profile NAME] <subcommand>`

| Command | Purpose |
| --- | --- |
| `discover` | Snapshot target sources, build `[runtime]` binary if configured, and publish `static.json` (plus `contract.json`). |
| `impact` | Map changed files or a symbol to affected surfaces after discovery, without runtime evidence. |
| `observe` | Ingest `--har`, `--capture`, `--cli`, `--rpc`, `--branch-trace`, and `--otlp` (OpenTelemetry Collector OTLP/JSON), with optional `--serve`, into `observe.json`. |
| `outcomes` | Run configured test suite (`CAPCOV_JUNIT`), seal `outcomes.json`, and adjudicate via `judge-role`. |
| `replay` | Execute `[replay.journeys]`, `[replay.cases]`, `[vectors]`, and `[flows]` journeys (with optional `--serve`) into `replay.json`. |
| `replay-plan` | Use source impact reports to put affected journeys and vectors first in bounded diagnostic waves, without running replay. |
| `flows` | Plan bounded EFSM prerequisite journeys (`--out`, `--execute`) and detect unreachable guarded transitions. |
| `faults` | Run deterministic HTTP fault schedules against a managed or external origin. In-process crash testing uses an instrumented target and a trusted faults producer. |
| `record --out PATH` | Seal an authenticated passing incumbent run into `capcov-expectations/v2`. |
| `diff <incumbent> <candidate>` | Compare surface, branch, store, journey, and vector evidence across authenticated runs. Missing scoped evidence can make a delta `unknown`. |
| `check [--changed ...] [--profile ...]` | Run unified `judge-v2` and emit the full (or change-sliced) JSON report (exit `0`). |
| `explain [TARGET \| --affected-by SYM_OR_FILE]` | Inspect ground `why` / `why_not` chains and impact slices (exit `0`). |
| `gate [--redact] [--changed ...] [--profile ...]` | Enforce `judge-v2` gate (exit `0` pass, `1` fail, `2` operational failure), with holdout `--redact` support. |

## Documentation

- [Start with the notes API](docs/guide.md): discover routes, observe HARs, and run stateful `--serve` journeys.
- [Set up your service](docs/setup.md): configure adapters, three-root confinement, `--serve`, runtime observation (HAR, CLI, RPC, OpenTelemetry), [routes built in code](docs/setup.md#routes-built-in-code), SCIP, `[plugins.*]`, and the [worker limits on large targets](docs/setup.md#7-worker-limits-on-large-targets-worker).
- [How it works](docs/how-it-works.md): polymorphic surface reconciliation, graph closure, and rule authority invariants.
- [Add checks and porting governance](docs/checks.md): OpenAPI/OpenSpec parity, stateful journeys, EFSM flows, differential porting, fault schedules, FODA, and 3-tier claims.
- [Evidence and worker protocol](docs/evidence.md): `capcov-evidence/v2`, `capcov-producer/v2`, `capcov-expectations/v2`, and `judge-v2` / `judge-role`.
- [Research and technology](docs/foundations.md): intellectual lineage and tool roles.

## Building and testing

Runtime dependencies are strictly Python 3.13 stdlib, pinned `tree-sitter` grammars, and pinned `shen-jit` v0.13 on macOS ARM64 (`aarch64-darwin`) and Linux x86-64 (`x86_64-linux`). Run `nix flake check -L` to build and verify the full test suite.
