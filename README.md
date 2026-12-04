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

Set `[observe].origin` to the target HTTP origin. The HAR producer uses the method, path, and response status of requests to that origin. Static, contract, and HAR routes share path normalization: unreserved escapes are decoded, encoded reserved characters such as `%3A` remain distinct from their literal spellings, and encoded path separators (`%2F`) and NUL (`%00`) are rejected. Template parameter names do not affect route identity.

The `[observe]` policy accepts two optional fields:
- `ignore_paths` (e.g., `["/favicon.ico", "/static/**"]`): skips matching paths on the configured origin without recording coverage or blind spots.
- `ignore_statuses` (integers in `400..599`, e.g., `[400, 401, 403, 404, 422]`): skips expected client/error responses from negative tests without crediting positive `2xx/3xx` route coverage or stripping runtime completeness.

Use `complete = true` when the capture command records the full intended observation scope. Set it to `false` for partial captures. This scope covers the captured run at one origin. It says nothing about other runs, deployment modes, or side effects.

Runtime evidence and reports can contain concrete URL paths from the HAR, including values in route parameters. The built-in HAR producer omits query strings, headers, and bodies. Use test URLs without secrets in path segments when sharing evidence or reports.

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

### Discover routes in multiple languages

Add one `[[adapters]]` entry per discovery profile. A profile sets `name = "treesitter-routes"`,
`language`, `globs`, and `suffixes`. Its Tree-sitter `query` captures
`@route`, `@path`, and `@handler` once per match. Use `@method` for a separate
verb, or put the verb and path in one string literal as in the Go example.
Set `candidate_query` to capture potential registrations as `@route`, including
registrations the narrower query cannot classify. Both queries capture the
same syntax node for a matched registration.

All profile globs contribute to the source snapshot. The combined inventory
is complete only when every profile finishes without gaps. The witness covers
the configured source and policy, including the queries that define each
profile's discovery scope.

### Resolve handlers with SCIP

Export a SCIP index for the exact configured source snapshot with
`scip print --json`. Include files containing handler definitions in the
profile globs. Configure the export relative to the TOML file.

```toml
[scip]
path = "index.scip.json"
sha256 = "<SHA-256 of the JSON export>"
source_sha256 = "<source_sha256 from the discovery binding>"
columns = "utf8" # Set to utf8, utf16, or utf32 as emitted by the indexer.
```

`check` and `explain` show the index digest and link an exact captured handler
reference to its unique indexed definition in the snapshot. Missing or ambiguous
references and definitions appear as unresolved and fail the gate when SCIP is
configured. A changed source binding or index digest is an operational failure.
SCIP resolution uses built-in discovery and resolves source locations without
granting completeness to the static inventory.

### Require test outcomes

Declare the exact JUnit case IDs required for an outcome. The command runs from
the config directory and must write new JUnit XML to `CAPCOV_JUNIT`. Include its
source and any test inputs in the snapshot globs.

```toml
[outcomes]
command = ["sh", "-c", 'python -m pytest --junitxml="$CAPCOV_JUNIT"']
required = { archive = ["tests.test_notes::test_archive"] }
```

After `discover`, run `outcomes` with the same config and work directory.
CapCov binds the JUnit digest and case statuses to the current run. A required
case must appear exactly once and pass, and the test command must exit zero.
`gate` requires this evidence when outcomes are configured. `check` and
`explain` show the missing, ambiguous, skipped, failed, or passing cases.

### Replay HTTP cases

Start the candidate service at `[observe].origin` with the state your cases
expect. Describe the request and the expected response in the run policy.

```toml
[replay.cases.anonymous-read]
method = "GET"
path = "/notes"
status = 200
json = {"/favorited" = false}
```

After `discover`, run `replay` with the same config and work directory.
Cases run in declaration order, against the configured origin, without
following redirects. A case can include a `request_json` body. Response
assertions use JSON pointers, or an empty pointer for the whole JSON value.
Include only fields suitable for CI logs. CapCov stores the selected values
and a body digest for JSON assertions. Supply service fixtures and reset state
before each run so the selected cases receive the intended starting state.
CapCov records the replay attempt before sending requests. If replay is
interrupted before publishing evidence, reset the fixture and start in a
new work directory: the last request may already have changed service state.
An unresolved result after a mutating request also prevents later cases
from running. JSON assertions and SQLite synchronization enforce a 1 MiB
response-body limit; status-only assertions check the response headers.

`gate` requires replay evidence when cases are configured. `explain` shows
expected and observed values, absent fields, and failed observations.

### Verify SQLite effects during replay

Add one or more SQLite assertions to a replay case. Database paths are relative
to the config. Use SQL identifiers for the table, selected column, and key
columns. Key values are bound parameters.

```toml
[replay.cases.archive]
method = "POST"
path = "/notes/1/archive"
status = 200

[[replay.cases.archive.sqlite]]
database = "fixtures/notes.sqlite3"
table = "notes"
key = { id = 1 }
column = "archived"
before = { value = 0 }
after = { value = 1 }
```

Use `{ value = ... }` for a text, integer, or real value. Booleans compare as
SQLite integers. Use `{ null = true }` for SQL NULL in an existing row and
`{ absent = true }` for a missing row. Multiple matching rows are unresolved.
CapCov opens the existing database read-only. All before comparisons must
match before CapCov sends the request. It reads the after state immediately
after the response. The fixture must establish starting state and isolate the
database from concurrent writers.

A regression that returns HTTP 200 with no archive update shows an HTTP
status match and an after comparison with
`"expected":{"value":1},"observed":{"value":0},"match":false`.
A failed before check reports `request withheld because a SQLite precondition failed`.

### Require OpenAPI parity

Point the policy at an OpenAPI 3.0 or 3.1 JSON document relative to the source
root. The optional prefix is empty by default. For a mount such as `/api`,
use a prefix without a trailing slash.

```toml
[contract.openapi]
document = "api/openapi.json"
prefix = "/api"

[[contract.exemptions]]
surface = "POST /api/notes/{param}/archive"
declared = "present"
discovered = "present"
exercised = "absent"
reason = "The archive route is exercised in a separate test suite."
```

Run the usual `discover`, `observe`, and `gate` commands. Migrate any existing
top-level exemptions to `contract.exemptions` when enabling this feature.
The gate compares operations under `paths`, source routes, and HAR traffic.
Server selection, callbacks, webhooks, and schema validation are outside
this inventory. Path Item references and unsupported paths produce gaps.
The document bytes are part of the source snapshot. Update
`observe.recorded_source_sha256` when binding a recorded HAR to the expanded
snapshot.

A finding labels each dimension `present`, `absent`, or `unknown` and includes
support and completeness. For example, a declaration gap may appear as
`"declared":{"status":"absent","support":[],"complete":true}`.
An unresolved Path Item reference appears as
`["unresolved-path-item-reference","api/openapi.json","/paths/~1notes"]`.
Parameter names normalize to `{param}` for matching and exemption lookup.
`explain` accepts the original spelling from the contract or source.
Exemptions must match the exact determinate status triple. Missing
completeness, ambiguous traffic attribution, and obsolete exemptions fail
the gate.

### Recover Python registry dispatch

Each entry names a module-level caller, its source file, a JSON configuration
file, and the config variable used by the caller. Both paths are relative to
the source root and their bytes enter the run snapshot.

```toml
[[environment.python]]
file = "routes.py"
config = "settings.json"
variable = "settings"
caller = "archive_note"
```

For example, `routes.py` can contain the following functions and registry.

```python
def archive_sqlite():
    ...

def archive_memory():
    ...

ARCHIVERS = {"sqlite": archive_sqlite, "memory": archive_memory}

def archive_note():
    return ARCHIVERS[settings["backend"]]()
```

With `{"backend":"sqlite"}` in the declared JSON file, `check`, `gate`, and
`explain` report the call location, config key and selected value, candidate
locations, and the recovered `archive_sqlite` target. With an unregistered
backend the call reports `selected config value has no registry target`.
Each configured entry requires one uniquely resolved dispatch. Route findings
include matching entries for handlers with the same name and source file.
Entries for workers also appear in the report's `environment` section.

Recovery is conditional on the declared JSON config corresponding to the
config variable at runtime and on the supported literal registry pattern.
CapCov parses the module without executing it. It reports visible shadowing,
reassignment, mutation, or registry escape as unresolved. The inferred edge
does not establish route-inventory completeness.

### Run the legacy CLI

Use the default `nix run . -- …` for v2 configs, evidence, and executable
producers. Use `nix run .#capcov-v1 -- …` for upstream v1 artifacts and
plugins. The legacy app runs upstream revision
`1130bc00439e99959aff562e12725e8fb438e8ac`.

The upstream default app uses a core installation. For legacy Go/HAR
discovery with the Tree-sitter adapter, run the same revision's
`capcov-treesitter` package. Then use `capcov-v1` for legacy HAR observation,
reconciliation, reporting, and gating.

```sh
nix run github:millstonehq/capcov/1130bc00439e99959aff562e12725e8fb438e8ac#capcov-treesitter -- discover --target . --out capcov.capabilities.json
```
