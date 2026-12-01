# CapCov v2 implementation plan

## Goal

Build CapCov v2 as a clean-sheet implementation using the `pyrex41/capcov` fork in `../capcov` at commit `2deb6c8` as the behavioral reference. Ship a Nix-reproducible CLI with a thin Python host and one supervised Shen/JIT worker. Built-in producers and standalone plugins emit deterministic, source-bound `capcov-evidence/v1` envelopes. The Shen kernel checks producer authority and scoped completeness, evaluates declarative rules, and returns explainable coverage and CI gate decisions.

The first release delivers `discover → observe → check → gate → explain` for the fork’s Go/HAR example, with integration tests against the pinned worker on macOS ARM64 and Linux x86-64.

## First release

1. **Define the interfaces.** Freeze one external JSON envelope and one data-only worker protocol. Specify canonical encoding, source and run binding, how producer identity is verified and authorized, and the scope of each completeness witness. Keep evidence collection, hashing, transport, and process supervision in Python. Put reconciliation, exemption handling, and gate decisions in Shen.
2. **Validate the runtime.** Pin Shen/JIT with Nix and run the worker on both target platforms. Check Unicode round-trips and request isolation. Exercise timeout and inference-budget exhaustion, verify that the host reports an operational failure and restarts the worker, and run a successful request after restart.
3. **Port the first producers.** Reuse the fork’s source hashing, Tree-sitter discovery, and HAR observation logic where it fits the evidence contract. Read and verify source bytes for runtime publication, preserve blind spots as unresolved evidence, and connect the Go/HAR fixture through the public CLI.
4. **Deliver coverage and gating.** Use the fork’s typed claim authority, rule packs, and adversarial fixtures as references. Implement four-cell coverage, scoped negation, explicit exemptions, obsolete-exemption detection, and explanations that identify supporting facts or missing witnesses.

## Acceptance criteria

- The Go/HAR example reports list and create as exercised and archive as uncovered. Additional fixtures exercise all four coverage cells and an unknown runtime surface.
- The gate detects when an exemption becomes obsolete because its gap was covered.
- A mismatched source snapshot or run binding prevents reconciliation. A blind spot or missing completeness witness leaves the affected claim unresolved and blocks an unqualified pass.
- The system verifies producer identity before granting authority. An envelope with a self-declared privileged class and digest cannot establish that authority.
- Integration tests use the pinned Shen/JIT worker on macOS ARM64 and Linux x86-64 and cover Unicode, repeated independent requests, timeouts, inference exhaustion, and recovery.

## Follow-on roadmap

1. Port OpenSpec three-way coverage, FODA features, and exact pytest outcomes.
2. Port SCIP-assisted discovery and framework adapters, including a standalone adapter that exercises the executable plugin contract.
3. Port boundary vectors and store observations, then replay qualification and fault histories. Add the unified behavioral IR by running a real replay fixture through the shared evidence and judgment pipeline.

## References

- [Architecture and producer sketches](dump.md). The draft contains competing envelope shapes and worker transports. Resolve those during interface design.
- [Fork Go/HAR fixture](../capcov/examples/go-har), [claim packs](../capcov/specs/claims), and [Shen runtime notes](../capcov/docs/history/shen-runtime-choice.md).
- [Shen/JIT upstream](https://github.com/tizoc/shen-jit).
