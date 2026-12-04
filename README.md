# CapCov

**An evidence framework for reverse-engineering and porting software.**

Before replacing a service, you need to know what the old one does, which behaviors the port must preserve, and where you're still guessing. CapCov brings source findings, traffic recordings, and explicit behavior checks together so you can answer those questions with evidence.

```text
Existing system ── discover and observe ── evidence and gaps
Evidence ── choose what to preserve ── replay checks and contracts
Port ── run those checks ── report differences and unknowns
```

**[Start with the notes API →](docs/guide.md)** Find a behavior the recording missed, then see how to turn it into a check for a port. The first step uses a checked-in recording; there's no service to start.

The current workflow focuses on HTTP services. CapCov helps you discover routes and compare them with recorded traffic or OpenAPI, then check selected responses and SQLite effects on a replacement. You decide which behaviors to preserve or intentionally change and write those expectations down. CapCov reports what the evidence supports; it doesn't generate the port or infer a complete specification.

- [Set up your service](docs/setup.md): discover routes, capture traffic, and gate your CI run.
- [How it works](docs/how-it-works.md): follow one route from evidence to verdict, and see when missing traffic means “unknown.”
- [Add API checks](docs/checks.md): compare OpenAPI, require JUnit cases, or replay requests and verify SQLite changes.
- [Research and technology](docs/foundations.md): where CapCov comes from, and what Tree-sitter, SCIP, and Shen/JIT each contribute.
- [Evidence and worker protocol](docs/evidence.md): formats and interfaces for producers and contributors.

## Where it comes from

CapCov v2 is a clean-sheet successor to [CapCov v1](https://github.com/millstonehq/capcov), using the [v1 fork](https://github.com/pyrex41/capcov/tree/2deb6c8d730a2b2b335f842dfd09e7076e7c8303) as its behavioral reference. [Software Reflexion Models](https://doi.org/10.1145/222124.222136) inform how it compares accounts of a system. [Reversa](https://arxiv.org/abs/2605.18684) is a related approach to recovering traceable specifications and making gaps explicit. CapCov focuses on checking selected claims against source and execution evidence.

Tree-sitter finds route declarations; optional [SCIP](https://github.com/sourcegraph/scip) indexes connect captured handler references to their definitions. [Shen/JIT](https://github.com/tizoc/shen-jit) runs the rules that turn the inventories into findings.

The CLI runs via Nix on macOS ARM64 and Linux x86-64. To build and test it on your platform, run `nix flake check -L`.
