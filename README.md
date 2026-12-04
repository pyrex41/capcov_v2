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
- [Evidence and worker protocol](docs/evidence.md): formats and interfaces for producers and contributors.

The CLI runs via Nix on macOS ARM64 and Linux x86-64. Python collects evidence and [Shen/JIT](https://github.com/tizoc/shen-jit) runs the route comparison. To build and test both on your platform, run `nix flake check -L`.
