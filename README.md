# CapCov

**Which of your API routes did your tests actually hit?**

CapCov compares the routes your service registers with the HTTP requests your tests recorded. If your notes API registers an archive route and your tests only list and create notes, CapCov points to the archive handler, shows that no request matched it, and can fail CI for that gap.

```text
Source code ── discover ──┐
                         ├── compare ── report / CI verdict
HTTP traffic ── observe ──┘
```

**[Start with the notes API →](docs/guide.md)** The walkthrough uses a checked-in recording. No service to start.

- [Set up your service](docs/setup.md): discover routes, capture traffic, and gate your CI run.
- [How it works](docs/how-it-works.md): follow one route from evidence to verdict, and see when missing traffic means “unknown.”
- [Add API checks](docs/checks.md): compare OpenAPI, require JUnit cases, or replay requests and verify SQLite changes.
- [Evidence and worker protocol](docs/evidence.md): formats and interfaces for producers and contributors.

The CLI runs via Nix on macOS ARM64 and Linux x86-64. Python collects evidence and [Shen/JIT](https://github.com/tizoc/shen-jit) runs the route comparison. To build and test both on your platform, run `nix flake check -L`.
