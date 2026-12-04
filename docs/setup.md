# Set up CapCov on your service

Start from the [notes API policy](../examples/go-har/capcov.toml). For a live run, you need two inputs: a query that recognizes how your app registers routes, and a test command that records HTTP traffic.

## 1. Describe your route declarations

Set `[capcov].source` to your source root, relative to the policy file. The adapter's `globs` are relative to that root. Include route sources and any build or test inputs you want the run bound to.

The [built-in Go example](../examples/go-har/capcov.toml) captures a route's `@path` and `@handler` from calls such as `route("GET /notes", listNotes)`. CapCov reports unclassified calls to `route`, `http.Handle`, and `http.HandleFunc` that the adapter recognizes as candidates.

For another language or multiple route styles, add a `[[adapters]]` entry per profile:

| Field | What to provide |
| --- | --- |
| `name` | `"treesitter-routes"` |
| `language`, `suffixes` | The Tree-sitter language and filename suffixes to scan |
| `globs` | Files that enter the source snapshot |
| `query` | One `@route`, `@path`, and `@handler` per match. Use `@method` for a separate verb, or put the verb and path in one string literal. |
| `candidate_query` | The wider set of possible registrations, captured as `@route`. Capture the same syntax node as `query` where they overlap. |

An unmatched candidate becomes a blind spot. The combined inventory is complete only when every profile finishes without gaps. Scope the queries to the declarations you intend to check; build tags, indirect registrations, mounts, and route trees may need their own adapter. See the [producer protocol](evidence.md#executable-producers) for supplying an executable adapter.

## 2. Record a test run

Set `[observe].origin` to the scheme, host, and port your tests use:

```toml
[observe]
origin = "http://127.0.0.1:18431"
complete = true
```

Set `complete = true` only if your command records the whole intended scenario at that origin; use `false` for a partial capture.

Give `observe` a command that builds and starts the service as needed, runs the tests, and writes the HAR to the path in `CAPCOV_HAR`. The command runs from your current directory, so invoke CapCov from where the test command expects to run.

```sh
config=capcov.toml
work=$(mktemp -d)
nix run . -- --config "$config" --work "$work" discover
nix run . -- --config "$config" --work "$work" observe --capture ./test/capture-har
nix run . -- --config "$config" --work "$work" gate
```

Here `./test/capture-har` stands for your own recorder script. The [example's Playwright recorder](../examples/go-har/e2e/run.mjs) shows how to write to `CAPCOV_HAR`: pass it as the `recordHar.path` and close the browser context to flush the file. CapCov checks the source before capture and again before publishing.

For a recorded fixture instead, use `observe --har PATH`. Set `observe.recorded_sha256` to the SHA-256 of that HAR (for example, from `shasum -a 256 PATH`). Set `observe.recorded_source_sha256` to `binding.source_sha256` from `discover` for the source that produced the recording.

The built-in HAR producer looks at requests to your chosen origin. It credits `2xx` and `3xx` responses. Use `ignore_paths = ["/favicon.ico", "/static/**"]` to exclude unrelated traffic, or `ignore_statuses = [401, 404]` for expected negative tests. Ignored entries neither count toward coverage nor create blind spots. `ignore_statuses` accepts values from `400` to `599`. Neither filter is accepted with `[plugins.observe]`.

Evidence omits HAR query strings, headers, and bodies, but can still contain concrete URL paths, including values in route parameters. Use fixture URLs without secrets in path segments if you share reports.

## 3. Decide what CI should require

Run `check` for the full report, `explain 'POST /notes/{id}/archive'` for a single route, and `gate` for the CI exit status. Use the same config and work directory for all commands in one run.

| Exit status | Meaning |
| --- | --- |
| `0` | `gate` passed, or `check`/`explain` produced a report. |
| `1` | `gate` produced a failing verdict. |
| `2` | CapCov could not run the command. Read `operational_failure` on stderr. |

To include a route even when neither side reports it, add it to the top-level `targets` list, for example `targets = ["GET /health"]`. To accept a known gap, record the route, the expected gap cell, and a reason:

```toml
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Archive is exercised by a separate suite."
```

An exemption applies to the named gap. Once the gap is gone, an obsolete exemption fails the gate until you remove or update it. To require agreement with OpenAPI or verify what a handler actually does, see [Add API checks](checks.md).

## Resolve handler locations with SCIP

To link captured handler references to definitions, export a SCIP index for the same source snapshot with `scip print --json`. Include files containing the definitions in the snapshot globs.

```toml
[scip]
path = "index.scip.json" # Relative to the policy file.
sha256 = "<SHA-256 of the JSON export>"
source_sha256 = "<source_sha256 from the discovery binding>"
columns = "utf8" # Match the indexer: utf8, utf16, or utf32.
```

`check` and `explain` show resolution results. Missing or ambiguous definitions fail the gate when SCIP is configured; a changed source binding or index digest is an operational failure. SCIP uses built-in discovery and does not grant inventory completeness.

## Use an existing v1 setup

Use `nix run .#capcov-v1 -- …` for upstream v1 artifacts and plugins. It runs upstream revision `1130bc00439e99959aff562e12725e8fb438e8ac`. For legacy Go discovery, use that revision's Tree-sitter package, then return to `capcov-v1` for observation and judgment:

```sh
nix run github:millstonehq/capcov/1130bc00439e99959aff562e12725e8fb438e8ac#capcov-treesitter -- discover --target . --out capcov.capabilities.json
```
