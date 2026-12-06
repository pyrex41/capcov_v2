# Set up CapCov on your service

Start from [examples/go-har/capcov.toml](../examples/go-har/capcov.toml) for static + HAR coverage, or [examples/go-har/capcov-stateful.toml](../examples/go-har/capcov-stateful.toml) for managed `--serve` stateful replay and boundary vectors.

## 1. Three-root confinement

CapCov separates policy, untrusted code, mutable fixtures, and run state:

- `--config PATH` (**Policy Root**): Directory holding `capcov.toml`, pinned `[plugins.*]`, `expectations.json`, and `[claims_file]`. Works when mounted `0500` read-only.
- `--target DIR` (**Target Root**): Source snapshot, repo contracts, and SCIP exports. Defaults to `Policy Root / [capcov].source`.
- `--fixture-root DIR` (**Fixture Root**): Mutable SQLite databases and CLI/replay fixture files. Defaults to Policy Root.
- `--work DIR` (**Work Directory**): Writable `0700` directory owned by the current user, locked via `<work>/lock`, holding `key`, `run.json`, staged runtime binaries, and sealed evidence.

All roots reject symlinks and `..` path escapes.

## 2. Describe your surface declarations (`[[adapters]]`)

Set `[capcov].source` relative to `--target` (default `"."`). Each `[[adapters]]` entry declares:

| Field | What to provide |
| --- | --- |
| `name` | Adapter profile name (e.g. `"treesitter-routes"`). |
| `surface_kind` | `"http"` (default), `"cli"`, `"rpc"`, or `"fn"`. |
| `language`, `suffixes` | Tree-sitter language and file suffixes to scan. |
| `globs` | Files entering the source snapshot. |
| `query` | Tree-sitter query capturing `@handler` plus `@path`/`@method` (HTTP), `@subcommand`/`@args` (CLI), `@service`/`@method` (RPC), or `@module`/`@symbol` (fn). |
| `candidate_query` | Optional wider candidate query (`@route`) to surface unclassified registrations as blind spots. |
| `fold` | Go `http` adapters with a `candidate_query`: fold candidate patterns built from literals into their exact set (see [Routes built in code](#routes-built-in-code)). |
| `mount_prefix` | Optional router mount prefix composed onto discovered HTTP paths. |
| `branch_nodes` / `exception_nodes` | Optional AST node types inside handlers tracked as opt-in `static_branch` obligations. |
| `call_query` | Optional custom Tree-sitter query for AST `call_edge` / `unresolved_call` extraction. |

You can also configure `[[store_profiles]]` (`name`, `language`, `entity`, `op_kind`, `query` or `pattern`) to emit `store_op` facts, and `[graph]` (`must_reach`, `forbid_reach`) invariants.

### Routes built in code

A `candidate_query` reports every registration the main query can't read as a blind spot (`unclassified-route-call`). While one remains, `static-inventory/v2` is not issued. There are two ways to resolve blind spots, and both are exact or nothing.

**Fold them from the source (`fold = true`, Go).** CapCov evaluates the pattern argument when every value reaching it is written in the source:
- string literals, `+`, `const`, and locals declared once and never reassigned or address-taken;
- `for _, v := range` over a slice literal, including fields of struct elements (keyed, or positional when the struct type is declared in the same package);
- parameters of an unexported function whose every reference is a direct call with foldable arguments, one level deep.

The fields of one element and the arguments of one call stay together, so `v.m+" "+v.p` over `{"GET","/a"},{"POST","/b"}` folds to exactly `GET /a` and `POST /b`.

Anything else leaves the site blind: `Sprintf`, map lookups, package-level `var`, method parameters, a function also used as a value, a method-less pattern, or more than 256 patterns. Folded surfaces carry `folded:<call>` as their handler text.

**Declare them in a pinned routes file (`[routes]`).** For what can't be folded, list the surfaces each blind call site registers:

```json
{"format": "capcov-routes/v1",
 "routes": [{"file": "main.go", "line": 13, "surfaces": ["GET /v2/notes"]},
            {"file": "telemetry.go", "line": 40, "surfaces": []}]}
```

```toml
[routes]
file = "routes.json"                 # policy-relative
sha256 = "<SHA-256 of routes.json>"
recorded_source_sha256 = "<source_sha256 of the run it describes>"
```

- **Writing it.** A person can write it. A service can also dump it. In Go 1.22+, each `ServeMux` pattern keeps its registration site, so a test can build the real mux and read `file:line` for every pattern, once per configuration that changes which routes register.
- **What an entry does.** It resolves a blind site only on an exact file and line match. An entry that matches no blind site is an error, so a stale file fails rather than passing silently. `surfaces: []` states that a candidate call is not a route.
- **Provenance.** Declared surfaces carry `routes-file` as their handler text.
- **What it can express.** Surfaces must parse in CapCov's grammar. Go's multi-segment `{name...}` wildcard and method-less patterns can't be declared, so those sites stay blind.

## 3. Managed `--serve` and `[runtime]`

To build and supervise the service under test on an ephemeral `127.0.0.1` port:

```toml
[runtime]
build = ["go", "build", "-o", "{binary}", "."]
serve = ["{binary}"]
ready_path = "/notes"
ready_timeout_seconds = 10.0
```

`discover` stages the compiled binary at `<work>/runtime/service` and binds `runtime_binary_sha256` into `run.json`. `observe --serve`, `replay --serve`, and `faults --serve` verify that digest, spawn the service with `PORT` / `CAPCOV_PORT` / `CAPCOV_ORIGIN` / `BASE_URL` / `CAPCOV_FIXTURE_ROOT`, and seal `<work>/runtime-observe.json` for `observe --serve`.

### Isolate untrusted target execution

Direct execution inherits the verifier's user and environment. The root checks govern CapCov's own file access. For untrusted worktrees, run target commands through an externally managed sandbox, container, VM, or separate OS identity. Configure its trusted launcher in the verifier policy:

```toml
[execution]
launcher = ["/opt/holdout/bin/isolated-run"]
```

CapCov invokes the launcher with a purpose followed by the command and its arguments. The purposes are `build`, `serve`, `capture`, `outcomes`, and `cli-replay`. The launcher receives a minimal `PATH` and `LANG`, plus the inputs for that purpose:

| Purpose | Inputs for the launcher |
| --- | --- |
| `build` | Target working directory and `CAPCOV_BUILD_OUTPUT` for the staged binary. |
| `serve` | Target working directory, `CAPCOV_STAGED_BINARY`, `CAPCOV_FIXTURE_ROOT`, and the port and origin variables above. |
| `capture` | `CAPCOV_HAR` for the output, plus `BASE_URL` and `CAPCOV_ORIGIN` when an origin is configured. |
| `outcomes` | Target working directory and `CAPCOV_JUNIT` for the output. |
| `cli-replay` | Fixture working directory, `CAPCOV_FIXTURE_ROOT`, and the replay command's arguments and standard input. |

Keep the launcher outside the target's writable roots. It must expose only the files, writable outputs, and endpoints each purpose needs. For example, expose the dedicated runtime staging directory for a build while keeping its parent work directory private. Keep the policy root, evidence, run key, and verifier credentials outside the target's view. For managed services, the launcher must make the isolated service reachable on the assigned loopback port and tear down its sandbox when the launch ends. CapCov delegates enforcement to the launcher. A command that simply forwards the arguments provides direct execution.

Pinned producer plugins run as trusted verifier extensions. If one executes target code, it must enforce the same isolation. Publish only the redacted gate report to the coding agent, while keeping the producer and replay output, stderr, and work files private.

## 4. Observe runtime traffic

- **HTTP HAR (`--har` or `--capture`):** Credits `200..399` as `runtime_surface`, records `400..499` as `runtime_negative_surface`, and flags `500..599` or malformed URLs as `unresolved`. Use `ignore_paths` and `ignore_statuses` to filter expected noise.
- **CLI transcripts (`--cli` or `[cli].transcript`):** JSONL entries with `subcommands`/`argv` and `exit_code` (`0` positive, `1..255` negative, signals/timeouts `unresolved`).
- **RPC logs (`--rpc` or `[rpc].log`):** JSONL entries with `service`, `method`, `status` (`"OK"`/`0` positive, client/auth errors negative, `"INTERNAL"`/`"UNAVAILABLE"` `unresolved`).
- **Branch traces (`--branch-trace` or `[observe].branch_trace`):** JSONL entries `{"surface": ..., "branch_id": ..., "trace_id": ...}` issuing `branch-trace/v2`.
- **OpenTelemetry traces (`--otlp` or `[otlp].log`):** OTLP/JSON `ExportTraceServiceRequest` objects, one per line as the OpenTelemetry Collector `file` exporter writes them (a single pretty-printed request is also accepted). Configure `[otlp]` with `service` (the `service.name` to read), optional `complete = true`, `ignore_paths` and `ignore_statuses`. Only SERVER spans of that service name surfaces:
  - a span with `rpc.service` and `rpc.method` is an `rpc` surface, with status from `rpc.response.status_code`, else `rpc.grpc.status_code`, else the HTTP status (2xx/3xx `OK`, 400/401/403/404 to their gRPC codes; anything else `unresolved`);
  - otherwise it is an `http` surface from `http.request.method` (or `http.method`) and `url.path` (or `http.target`). `http.route` is never used: a router that dispatches below a catch-all reports one route for every request.
  - `ignore_paths` match the request's `url.path` and `ignore_statuses` its HTTP status, for `rpc` spans too.
  - 5xx, malformed lines and unreadable attributes are `unresolved`. Client and internal spans (SQL, cache, outbound calls) never name surfaces.
  With `complete = true` and nothing unresolved, the run issues `otlp-trace/v2 @ [run_id, service]`, which closes both `http` and `rpc` surfaces for the gate. Export with an always-on sampler before claiming completeness: a ratio sampler drops requests.

  `complete = true` is a claim you make, not one CapCov can check. Before setting it, confirm the service ran with an always-on sampler (`OTEL_TRACES_SAMPLER=always_on`; many SDKs and services default to a ratio), that every request the driver sent has a SERVER span, and that the exporter reported no failed exports. Stop the Collector before reading the file so it flushes.

  ```toml
  [otlp]
  service = "notes-api"          # resource service.name to read
  complete = true                # only after the checks above
  ignore_paths = ["/healthz"]    # matched against url.path, for rpc spans too
  ignore_statuses = [503]        # matched against the HTTP status, for rpc spans too
  # log = "traces.jsonl"         # or pass --otlp PATH to observe
  ```

  A minimal Collector for local capture (OTLP over HTTP on `127.0.0.1:4318`, one JSON request per line):

  ```yaml
  receivers:
    otlp:
      protocols:
        http:
          endpoint: 0.0.0.0:4318
  exporters:
    file:
      path: /out/spans.jsonl
  service:
    pipelines:
      traces:
        receivers: [otlp]
        exporters: [file]
  ```

  To name an `rpc` surface per operation on a single command endpoint, set `rpc.service` and `rpc.method` on the SERVER span, and `rpc.response.status_code` to a gRPC status name. A status outside `OK` and the admitted client errors (`INVALID_ARGUMENT`, `NOT_FOUND`, `ALREADY_EXISTS`, `PERMISSION_DENIED`, `UNAUTHENTICATED`, `FAILED_PRECONDITION`) is unresolved.

## 5. SCIP index resolution (`[scip]`)

Export a SCIP index as JSON (`scip print --json`) for the exact `source_sha256`:

```toml
[scip]
path = "index.scip.json"
sha256 = "<SHA-256 of index.scip.json>"
source_sha256 = "<source_sha256 from discover>"
columns = "utf8"
```

`capcov/scip.py` normalizes occurrences into order-independent `scip-relations/v2` (`relations_sha256`), emits `handler_symbol` and `scip` `call_edge` rows, and flags `scip-unindexed-file`, `scip-duplicate-definition`, and `scip-unresolved-handler`.

## 6. Holdout CI gates (`gate --redact`)

In autonomous or holdout CI workflows, isolate target execution as described above, mount the policy directory read-only outside `--target`, and run `capcov --config ... --target ... --fixture-root ... --work ... gate --redact`. `--redact` retains `surface`, `journey`, `step`, `vector`, `failure_kind`, `verdict`, and pass/fail booleans while stripping expected/observed payload literals, `body_sha256`, SQLite keys/cells, concrete URL parameter values, and holdout reasons. HTTP and CLI surfaces use matching static or contract shapes where available. Unmatched inputs receive a generic surface label. Operational failures return exit status `2` with a generic error code.

| Exit status | Meaning |
| --- | --- |
| `0` | `gate` passed, `outcomes`/`replay`/`faults` passed, or non-gating command succeeded. |
| `1` | `gate`, `outcomes`, `replay`, or `faults` failed. |
| `2` | Operational failure (`{"operational_failure": "..."}` on stderr). |

## 7. Worker limits on large targets (`[worker]`)

Every judgment runs in the Shen worker under three bounds. Raise them per policy in `[worker]`; each key is optional and bounded:

```toml
[worker]
budget = 5000000          # fuel per judgment: 1..1,000,000,000 (default 100,000)
frame_bytes = 16777216    # largest request or reply: 1 MiB..64 MiB (default 1 MiB)
timeout_seconds = 300     # per judgment: 1..3600 (default 30)
```

- **`budget`.** If you see `worker inference budget exhausted`, raise this. For scale: one Go service with 812 routes and a 9,000-edge call graph needed between 150k and 200k.
- **`frame_bytes`.** If you see `worker request exceeds frame limit`, raise this. The host starts the worker, then sends `["limits", frame_bytes]`, and the worker applies the new bound to its frame reader and its JSON codec. A value outside 1 MiB..64 MiB is refused on both sides.
- **`timeout_seconds`.** If you see `worker timeout`, raise this.
- The table is part of the policy file, so changing it changes `policy_sha256`: start a new work directory. A run that fails on a limit exits with status `2` and never gives a verdict.

The evidence itself can still be trimmed when you need only surface coverage. A `call_query` that matches nothing drops the AST call graph:

```toml
call_query = '((call_expression) @x (#eq? @x "__no_call_graph__"))'
```

The handler text is stored once per surface. So capture `@handler` on a short node rather than on a `func(w, r) { ... }` literal, which stores the whole body:

```
(call_expression
  function: (selector_expression field: (field_identifier) @handler (#match? @handler "^Handle(Func)?$"))
  arguments: (argument_list . (interpreted_string_literal) @path . (_) .))
```

External producer plugins have a separate 1 MiB response limit (`MAX_RESPONSE` in `capcov/plugin.py`). `[worker]` does not change it.

