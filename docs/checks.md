# Add checks to your CI gate

Use these checks when route coverage alone doesn't answer your question:

| Question | Check |
| --- | --- |
| Does the implementation match the API spec? | [OpenAPI parity](#compare-with-openapi) |
| Did a specific test pass? | [JUnit outcomes](#require-junit-test-cases) |
| What did this request return or change? | [HTTP and SQLite replay](#replay-an-http-request) |
| Which function does this Python configuration select? | [Registry dispatch](#resolve-a-python-registry-dispatch) |

## Compare with OpenAPI

Point the policy at an OpenAPI 3.0 or 3.1 JSON file relative to the source root. Omit `prefix` unless the API is mounted under a path such as `/api`; leave off the trailing slash.

```toml
[contract.openapi]
document = "api/openapi.json"
prefix = "/api"
```

Run `discover`, `observe`, and `gate` as usual. Each route now has three statuses: **declared** in the spec, **discovered** in source, and **exercised** in traffic. For example, `present / present / absent` means the implementation agrees with the spec but the captured scenario didn't exercise it.

The inventory covers operations under `paths`. Path Item references and unsupported paths become gaps; server selection, callbacks, webhooks, and schema validation are out of scope. The document joins the source snapshot, so update the source digest if you rebind a recorded HAR.

Replace top-level exemptions with `contract.exemptions` when enabling parity. Give the exact status triple you intend to accept:

```toml
[[contract.exemptions]]
surface = "POST /api/notes/{id}/archive"
declared = "present"
discovered = "present"
exercised = "absent"
reason = "The archive route is exercised in a separate test suite."
```

An exemption can't turn an unknown status into an accepted gap. `explain` accepts either the spec or source parameter spelling.

## Require JUnit test cases

List the exact test IDs required for each named outcome. The trusted command runs from the policy directory and writes a fresh JUnit report to `CAPCOV_JUNIT`. Include the test sources and relevant inputs in your snapshot globs.

```toml
[outcomes]
command = ["sh", "-c", 'python -m pytest --junitxml="$CAPCOV_JUNIT"']
required = { archive = ["tests.test_notes::test_archive"] }
```

After `discover`, run `outcomes` with the same config and work directory. A required case must appear exactly once and pass, and the command must exit zero. When configured, `gate` requires this evidence; `check` and `explain` show which cases are missing, ambiguous, skipped, or failing.

## Replay an HTTP request

Start the candidate service at `[observe].origin`. Set up its initial data, then declare the expected status and any response fields:

```toml
[replay.cases.anonymous-read]
method = "GET"
path = "/notes"
status = 200
json = {"/favorited" = false}
```

After `discover`, run `replay` with the same config and work directory. Cases run in declaration order without following redirects. Use `request_json` to send a JSON body. Response assertions use JSON pointers; `""` refers to the whole value. Selected values and a body digest can appear in evidence, so choose fields suitable for CI logs.

`gate` requires the configured replay evidence. Status-only checks read headers; JSON and SQLite checks enforce a 1 MiB response-body limit. If replay is interrupted before publication, reset the fixture and start a fresh work directory: a request may already have changed service state. An unresolved result after a mutating request prevents later cases from running.

### Verify a SQLite change

A `200` alone doesn't tell you whether a note was archived. Add a before-and-after assertion to check the row:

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

CapCov opens the existing database read-only, relative to the policy directory. Use SQL identifiers for the table and columns; key values are bound parameters. A failed precondition withholds the request. A successful HTTP response with an unchanged row fails the after assertion.

Use `{ value = ... }` for a text, integer, or real value. Booleans compare as SQLite integers. `{ null = true }` means SQL NULL in an existing row; `{ absent = true }` means no row. Multiple matching rows are unresolved. Reset the fixture before each run and isolate it from concurrent writers.

## Resolve a Python registry dispatch

For a module-level function that chooses from a literal registry, CapCov can use the selected JSON settings to recover the target. For example:

```python
ARCHIVERS = {"sqlite": archive_sqlite, "memory": archive_memory}

def archive_note():
    return ARCHIVERS[settings["backend"]]()
```

```toml
[[environment.python]]
file = "routes.py"
config = "settings.json"
variable = "settings"
caller = "archive_note"
```

Both files are relative to the source root and enter the snapshot. With `{"backend":"sqlite"}` in `settings.json`, the report names `archive_sqlite` and shows the candidate and call locations. Findings link entries to handlers with matching names and source files; entries for non-route callers appear in the report's `environment` section.

Each entry must resolve one dispatch. CapCov parses the module without running it and reports unsupported patterns, visible reassignment, shadowing, mutation, or registry escape as unresolved. The result depends on the declared JSON being the config used at runtime and does not establish route-inventory completeness.
