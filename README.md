# CapCov v2

CapCov compares a source inventory with an observed run, explains how it classified each HTTP surface, and reports a CI gate decision. The first release supports Go routes discovered with Tree-sitter, HAR observations, and executable producers registered by digest. Nix pins the toolchain, including [Shen/JIT v0.13](https://github.com/tizoc/shen-jit/releases/tag/v0.13), for macOS ARM64 and Linux x86-64.

## Run the Go/HAR example

From the checkout root, use a fresh work directory.

```sh
config=examples/go-har/capcov.toml
work=$(mktemp -d)
nix run . -- --config "$config" --work "$work" discover
nix run . -- --config "$config" --work "$work" observe --har examples/go-har/e2e/run.har
nix run . -- --config "$config" --work "$work" check
nix run . -- --config "$config" --work "$work" gate
nix run . -- --config "$config" --work "$work" explain 'POST /notes/{id}/archive'
```

| Surface | Handler | Result |
| --- | --- | --- |
| `GET /notes` | `listNotes` | `both`, exercised |
| `POST /notes` | `createNote` | `both`, exercised |
| `POST /notes/{id}/archive` | `archiveNote` | `static_only`, uncovered |

The example's gate exits 1 for the uncovered archive route. `check` and `explain` exit 0 when the judgment succeeds. Operational failures exit 2 and return an `operational_failure` JSON object on stderr. Run `nix flake check -L` to build and test the pinned worker on the current platform.

## Configure a run

Set `[capcov].source` to the source root. The Go adapter's `globs` define the files in the evidence snapshot, including build inputs you want bound to the run. The adapter query captures `@path` and `@handler`. The built-in scan recognizes the configured route calls and reports unclassified calls to the `route` helper or direct `http.Handle` and `http.HandleFunc`.

Set `[observe].origin` to the target HTTP origin. The HAR producer uses the method, path, and response status of requests to that origin. Use `complete = true` when the capture command records the full intended observation scope. Set it to `false` for partial captures. This scope covers the captured run at one origin. It says nothing about other runs, deployment modes, or side effects.

For a fresh capture, pass `observe --capture COMMAND ARG …`. The trusted command builds and runs the service under test and writes a new HAR to the path in `CAPCOV_HAR`. Run it from its expected working directory. CapCov checks the source snapshot before invoking the command and again before publishing. The example instead uses a recorded fixture pinned by the HAR digest and its source snapshot digest under `[observe]`.

The matcher handles exact methods, literal paths, and one nonempty segment per `{parameter}`. Literal matches have priority. Multiple matching templates leave attribution unresolved. Discovery covers the configured route declarations and reports known syntax gaps. Build tags, indirect registration, mounts, route trees, and handler behavior require their own adapters or evidence.

In `capcov.toml`, top-level `targets` may list known surfaces such as `["GET /health"]` to include them even when they have no matching evidence. To accept a known gap, record its exact surface, cell, and reason.

```toml
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Archive is exercised by a separate suite."
```

An exemption becomes obsolete once its surface is exercised, and the gate fails until the exemption is removed. See the [evidence and protocol reference](docs/evidence.md) for the authority and completeness rules.

The Go/HAR fixture comes from CapCov commit `2deb6c8d730a2b2b335f842dfd09e7076e7c8303`. Its [MIT license](examples/go-har/LICENSE) is included.
