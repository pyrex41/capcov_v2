# CapCov evidence and worker protocol

`capcov-evidence/v1` is a UTF-8 JSON object with exactly these fields.

| Field | Contract |
| --- | --- |
| `format` | Literal `capcov-evidence/v1`. |
| `producer` | Object with `class`, `name`, `version`, and lowercase hex `binary_sha256`. Built-in digests identify their producer module. Executable plugin digests identify the bytes invoked by the host. |
| `binding` | Object with `source_sha256`, sorted unique `source_patterns`, `verification` set to `exact`, `policy_sha256`, `run_id`, and `nonce`. When configured, `source_files` lists explicitly included source-relative files in sorted order. |
| `artifact_sha256` | SHA-256 of the HAR or JUnit XML bytes for `observe` and `outcomes` evidence, or `null` for `static`, `contract`, and `replay` evidence. |
| `facts` | Array of objects containing `rel` and `args`. |
| `closed` | Array of objects containing `rel`, `scope_args`, and `predicate`. |
| `unresolved` | Array of `[kind, file, line]` triples. File and line are both null when unavailable. Lines are one-based. Contract gaps use a JSON Pointer in the third position. |
| `authentication` | Lowercase hex HMAC-SHA-256, computed over the canonical body with this field omitted. |

Canonical encoding uses sorted object keys, compact separators, UTF-8 characters without ASCII escaping, and one terminating LF for stored documents. The MAC excludes the LF. Duplicate keys and non-finite values are invalid. Arrays of facts, closure witnesses, and unresolved findings are sorted by their canonical byte strings and deduplicated. For an unchanged authenticated run and inputs, rerunning the same producer yields the same envelope bytes.

The source digest is SHA-256 of the canonical sorted array of `[relative POSIX path, SHA-256(file bytes)]` pairs. The policy digest is SHA-256 of the exact TOML bytes. `discover` creates a 32-byte random nonce and derives the run ID by hashing the raw nonce bytes. Discovery and observation share the resulting binding. The host authenticates each envelope against the run ticket before forwarding any facts to the worker.

The run ticket binds evidence to source and policy inputs. It does not attest that capture, replay, and outcome collection used the same deployed build or fixture instance. Use a controlled test deployment and fixture for those steps. Start with a fresh work directory after upgrading if CapCov rejects evidence from an earlier producer or receipt format.

Discovery publishes each file atomically. If interrupted between files, rerun `discover` with the same inputs to complete publication, or use a fresh work directory. `gate` requires the configured evidence files. Commands fail promptly if another CapCov command holds the same work-directory lock.

## Authority and scope

The host issues evidence using a private per-work-directory HMAC key. Keep the work directory under the account that runs CapCov. Anyone with access to the key can issue evidence for that directory. A producer name, class, or digest appearing in an envelope never grants authority by itself.

| Producer class | Relation and arguments | Completeness predicate and scope |
| --- | --- | --- |
| `static` | `static_surface` with `[[method, template], handler, file, line]` | `go-query-inventory/v1`, scoped to `[source_sha256]` for the legacy Go adapter. Configured profile inventories use `route-profile-inventory/v1`, scoped to `[source_sha256, policy_sha256]`. |
| `observe` | `runtime_surface` with `[[method, path], status]` | `har-capture-inventory/v1`, scoped to `[run_id, scheme, host, port]`. |
| `contract` | `declared_surface` with `[[method, template], document, pointer]` | `openapi-path-inventory/v1`, scoped to `[source_sha256, policy_sha256]`. |
| `outcomes` | `command_exit` (`[exit_status]`) and `test_observations` (`[case_id, statuses]`) | `junit-outcomes/v1`, scoped to `[run_id, policy_sha256]`. |
| `replay` | `replay_case` (`[case_name, observed]`) | `http-replay/v1`, scoped to `[run_id, policy_sha256]`. |

The kernel verifies the relation, argument types, predicate, and exact scope for the authenticated role. A blind spot prevents the affected producer from issuing a closure witness. A positive fact establishes presence. Absent facts establish absence only under a matching witness. If either side is unknown, the corresponding cell is `unresolved`. When both sides are known, the kernel applies these rules.

| Static | Runtime | Cell |
| --- | --- | --- |
| Present | Present | `both` |
| Present | Absent | `static_only` |
| Absent | Present | `runtime_only` |
| Absent | Absent | `neither` |

A gap requires a matching exemption for the gate to pass. Obsolete exemptions, unresolved findings, and missing closure block a pass. Explanations report supporting rows, whether each side was complete, and any applicable exemption.

## Executable producers

Configure `[plugins.static]` or `[plugins.observe]` with `name`, numeric three-part `version`, `path` relative to the config, and lowercase hex `sha256`. The registration grants one role to an explicitly trusted executable. Register self-contained programs or programs whose interpreter and dependencies are part of the trusted environment.

The host invokes a temporary copy of the exact registered bytes with a minimal environment. The plugin reads one JSON object from stdin and writes one unsigned evidence object to stdout. The input has `format = "capcov-producer/v1"`, the expected `producer`, the current `binding`, `scope_args`, and `files` mapping relative paths to base64 source bytes. The runtime producer also receives `har`, the base64 capture bytes. Return the standard evidence body without `authentication` or `artifact_sha256`. The host validates the role and binding, checks the source again, adds the capture digest, and seals the envelope. Plugins have the access of the invoking user.

## Worker transport

The Python host supervises one Shen/JIT process per session. The process accepts LF-delimited UTF-8 JSON frames up to 1 MiB. Each frame is data decoded by Shen's JSON library. Worker output uses the same framing.

A judgment request is `["judge", budget, [static_scope, runtime_scope], static, runtime, targets, exemptions]` (with an optional trailing `checks` array of `[name, status]` pairs where status is `pass`, `fail`, or `unresolved`). Each role's evidence is `[role, rows, witnesses, unresolved]`, with fact rows encoded as `[relation, args]` and witnesses as `[relation, scope_args, predicate]`. Each target is `[method, path]` and each exemption is `[target, cell, reason]`.

For `static`, `observe`, and `contract` evidence, the worker grants completeness only with one witness, no unresolved entries, and an exact match to the role's relation, predicate, and request scope. The scope must be an array of the documented shape: source digest, policy digest, and run ID positions hold nonempty strings; the runtime scheme is `http` or `https`, the host is a nonempty string, and the port is a JSON integer from 1 through 65535. The host derives and authenticates the identifiers and normalizes the origin. With no witness, the role remains incomplete and the worker does not use its scope.

The response is `["ok", [verdict, findings, obsolete_exemptions, unresolved]]` or `["error", reason]`. Findings are `[target, cell, static_rows, runtime_rows, static_complete, runtime_complete, exemption_or_null]`. An `["echo", payload]` request returns `["ok", payload]` for transport checks. Each judgment has an explicit work budget. The worker charges reconciliation steps and checks the inference count after the bounded coverage query. On timeout, budget exhaustion, process death, or a transport error, the host discards the worker, starts a clean one, and reports an operational failure for that request.

## CI judgment evidence

Coverage judgments include the admitted producer identities, artifact digests,
and completeness witnesses. Missing witnesses and worker-reported blind spots
remain visible even when the surface inventory is empty.

Configured outcome and replay checks publish immutable `capcov-evidence/v1` envelopes (`outcomes.json` and `replay.json`) authenticated with the work directory key. Outcome envelopes retain the test command exit status, JUnit digest, and observed case statuses. Replay envelopes retain HTTP status, selected JSON values and the body digest when applicable, or a reason observation failed. The host verifies each envelope against the same policy and run and passes auxiliary check statuses to the worker so the worker computes the single gate verdict. An absent or inconclusive required check blocks a pass.

### OpenAPI parity evidence

Discovery publishes `contract.json` alongside `static.json`. For example, an
OpenAPI operation under `/notes/{note_id}` produces this fact.

```json
{"rel":"declared_surface","args":[["GET","/notes/{note_id}"],"api.json","/paths/~1notes~1{note_id}/get"]}
```

The worker receives
`["judge-parity", budget, [static_scope, runtime_scope, contract_scope], static, runtime, contract, targets, exemptions]`
(with the same optional trailing `checks` array).
A parity finding contains the canonical surface, three statuses, three arrays
of supporting rows, three completeness flags, and the exemption reason or
`null`. The order is declared, discovered, exercised. An exemption contains
the canonical surface, the exact status triple, and a reason.
Configured targets enter the judgment universe. HAR attribution considers
both inventories, favors exact literal matches, and reports
`["ambiguous-route-match",["GET","/notes/latest"]]` when multiple shapes match.
A positive fact establishes presence even with an incomplete inventory.
When support is empty, only a scoped completeness witness establishes
absence. An incomplete inventory does not make an otherwise compatible
exemption obsolete. Missing completeness, unresolved findings, and obsolete
exemptions block the gate.

### SQLite replay evidence

Each `replay_case` fact's SQLite entry contains the configured database, table, key,
and selected column under `lookup`, along with tagged before and after
observations. A withheld request records the before observations and reason.
The report adds the policy expectations and comparison results. For example,
a request can return the expected status and still have a failing comparison.

```json
{"field":"sqlite","phase":"after","lookup":{"database":"fixtures/notes.sqlite3","table":"notes","key":{"id":1},"column":"archived"},"expected":{"value":1},"observed":{"value":0},"match":false}
```

The envelope establishes a transition around the request under the fixture's
isolation assumptions. Unreadable state is represented by an `unresolved`
value such as `{"unresolved":"SQLite lookup matched multiple rows"}`.

### Python recovery evidence

The report's `environment.findings` includes the two input digests, caller
provenance, and call findings. For example, a mutation may produce this call
finding.

```json
{"source":{"file":"routes.py","line":8,"column":12},"registry":"ARCHIVERS","config_key":"backend","selected_value":"sqlite","candidates":[{"key":"sqlite","target":"archive_sqlite","source":{"file":"routes.py","line":1,"column":1}}],"unresolved":"registry has a visible mutation or escape"}
```

A resolved call includes a `target` with its name and source location.
CapCov derives these findings from the exact Python and JSON snapshot bytes
during judgment and verifies the snapshot before returning the report.
The edge is conditional on the declared configuration and source pattern
and carries no route completeness witness.
