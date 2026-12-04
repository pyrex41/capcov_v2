# Research and technology

When you port a system, you usually have several accounts of what it does: source code, specs, test traffic, and the effects people rely on. They can disagree for good reasons. A spec can be stale, a test can miss a branch, and a source query can miss a registration. CapCov keeps these accounts separate so you can see what supports a claim and what would settle it.

## Where CapCov comes from

**CapCov v1.** The [original project](https://github.com/millstonehq/capcov) supplied the idea of comparing capabilities identified in source with those exercised in a run. V2 is a clean-sheet implementation, using the [v1 fork at `2deb6c8`](https://github.com/pyrex41/capcov/tree/2deb6c8d730a2b2b335f842dfd09e7076e7c8303) as its behavioral reference. It carries forward the distinction between structural coverage and demonstrated behavior and gives its producers a common evidence format. The v1 fork's [RealWorld case study](https://github.com/pyrex41/capcov/tree/2deb6c8d730a2b2b335f842dfd09e7076e7c8303/examples/realworld) shows why the distinction matters: an endpoint can respond successfully yet return the wrong `favorited` value. See [the v1 CLI](setup.md#use-an-existing-v1-setup) for legacy artifacts and plugins.

**Software Reflexion Models.** Murphy, Notkin, and Sullivan's [1995 paper](https://doi.org/10.1145/222124.222136) compares a high-level model with relationships extracted from source. CapCov adapts the idea of reporting agreement and disagreement to route inventories from source, traffic, and optionally OpenAPI. A missing route becomes an absence only when the producer accounts for the relevant scope; otherwise it stays unknown. See [the decision rules](how-it-works.md#no-evidence-is-not-always-evidence-of-absence) and the v1 fork's [literature foundations](https://github.com/pyrex41/capcov/blob/2deb6c8d730a2b2b335f842dfd09e7076e7c8303/docs/adr/ADR-0001-capcov-literature-foundations.md) for the broader research background.

**Reversa.** The [Reversa paper](https://arxiv.org/abs/2605.18684) describes using specialized agents to recover operational specifications from legacy projects, trace claims to source, and flag gaps for review. Its COBOL-to-Go case illustrates how recovered specs can guide a port; final parity validation was outside the reported results. CapCov v2 can complement that kind of recovery workflow: use a recovered claim to choose a fixture and write an executable assertion, then collect evidence from the replacement. This is a workflow connection; v2 does not run Reversa agents or import their artifacts.

**Replay and behavioral testing.** A request that reaches a handler is evidence of exercise. A replay assertion adds a separate check: did it return the selected values or produce the expected state change? This draws on characterization and differential testing: observe the incumbent, choose what the port should preserve, and rerun the expectations on the replacement. CapCov checks the cases you write against the service under test; it does not infer an exhaustive model or require the port to copy incumbent bugs.

## What each tool contributes

| Tool | What it contributes | What it cannot tell you by itself |
| --- | --- | --- |
| [Tree-sitter](https://tree-sitter.github.io/tree-sitter/) | Finds route registrations in syntax trees and captures handler names and source locations. A broader candidate query can flag registrations the main query did not classify. | Which definition a handler reference denotes across files, or which route actually ran. |
| [SCIP](https://github.com/sourcegraph/scip) | Uses a separately generated symbol index to connect captured handler references to definitions in the source snapshot. CapCov checks the export's digest and source binding. | Whether a route ran, or whether discovery found every registration. |
| [OpenAPI](https://spec.openapis.org/oas/latest.html) and HAR | OpenAPI supplies declared operations. HAR supplies methods, paths, and statuses from recorded traffic at one origin. | Whether a handler produced the intended effect or whether other deployment modes behave the same. |
| JUnit and HTTP/SQLite replay | Record test-case outcomes and check selected response values and before-and-after database state. | What happened in cases the policy did not ask to check. |
| Python and [Shen/JIT](https://github.com/tizoc/shen-jit) | Python collects and verifies evidence. The Shen worker matches routes, applies the coverage rules, and returns findings with their supporting rows. Nix pins the toolchain. | Whether an external collector actually ran the intended build or fixture. |

For example, Tree-sitter can find `route("POST /notes/{id}/archive", archiveNote)`. SCIP can point to the definition of `archiveNote`. A HAR can show that a test sent `POST /notes/7/archive`. A replay check can verify that the note changed state. Each answers a different question about the same behavior.

Next: [walk through the notes example](guide.md), [configure SCIP](setup.md#resolve-handler-locations-with-scip), or read the [evidence and worker protocol](evidence.md).
