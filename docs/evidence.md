# CapCov v2 evidence and worker protocol

`capcov-evidence/v2` is a UTF-8 JSON object with exactly 8 fields:

| Field | Contract |
| --- | --- |
| `format` | Literal `"capcov-evidence/v2"`. |
| `producer` | Object with `class` (one of 6 roles), `name`, `version`, and 64-hex `binary_sha256`. |
| `binding` | Object with `source_sha256`, sorted unique `source_patterns`, `verification: "exact"`, `policy_sha256`, `run_id` (`sha256(nonce)`), `nonce`, plus optional `source_files`, `binary_sha256`, `runtime_binary_sha256`, and `profile`. |
| `artifact_sha256` | 64-hex SHA-256 of the raw capture/JUnit artifact for `observe` and `outcomes`, or `null` for `static`, `contract`, `replay`, and `faults`. |
| `facts` | Sorted deduplicated array of `{"rel": <str>, "args": [...]}`. |
| `closed` | Sorted deduplicated array of `{"rel": <str>, "scope_args": [...], "predicate": <str>}`. |
| `unresolved` | Sorted deduplicated array of `[kind, file_or_subject_or_null, line_or_detail_or_null]`. |
| `authentication` | 64-hex HMAC-SHA-256 over canonical body without `authentication`. |

Canonical JSON uses sorted keys, compact separators `("," , ":")`, `ensure_ascii=False`, `allow_nan=False`, and one trailing `\n` on disk. Duplicate keys and non-finite numbers are rejected. Run tickets in `<work>/run.json` use HMAC domain `b"capcov-run/v2\0"`; managed `--serve` origin records in `<work>/runtime-observe.json` use `b"capcov-serve/v2\0"`.

## Roles, relations, and completeness witnesses

| Role | Allowed `facts` relations | Scoped completeness witnesses |
| --- | --- | --- |
| `static` | `static_surface`, `static_branch`, `handler_symbol`, `call_edge`, `store_op`, `unresolved_call` | `static-inventory/v2 @ [source_sha256, policy_sha256]`<br/>`scip-graph/v2 @ [source_sha256, relations_sha256]` |
| `contract` | `declared_surface`, `declared_scenario` | `openapi-inventory/v2 @ [source_sha256, policy_sha256]`<br/>`openspec-inventory/v2 @ [source_sha256, policy_sha256]` |
| `observe` | `runtime_surface`, `runtime_negative_surface`, `runtime_branch` | `har-capture/v2 @ [run_id, scheme, host, port]`<br/>`cli-transcript/v2 @ [run_id, binary_sha256]`<br/>`rpc-capture/v2 @ [run_id, authority]`<br/>`branch-trace/v2 @ [run_id, policy_sha256]`<br/>`otlp-trace/v2 @ [run_id, service_name]` |
| `outcomes` | `command_exit`, `test_observation` | `junit-outcomes/v2 @ [run_id, policy_sha256]` |
| `replay` | `replay_step`, `vector_case` | `behavioral-replay/v2 @ [run_id, policy_sha256]` |
| `faults` | `fault_history`, `fault_final_state` | `fault-schedules/v2 @ [run_id, policy_sha256]` |

## External executable producers (`capcov-producer/v2`)

Any of the 6 roles may register `[plugins.<role>]` with `name`, `version`, `path` (confined inside Policy Root), and `sha256`. The host verifies the SHA-256, copies the bytes to a `0700` temp directory, sends canonical JSON on stdin (`format: "capcov-producer/v2"`, `producer`, `binding`, `scope_args`, `files` as base64, and optional `har`/`transcript`/`rpc_log`), and reads at most `1_048_576` bytes from stdout before validating `(format, producer, binding)`, rows, and witness scopes.

## Differential expectations (`capcov-expectations/v2`)

`capcov record --out <path>` emits `capcov-expectations/v2` containing `incumbent_run_id`, `incumbent_source_sha256`, `policy_sha256`, `surfaces`, `journeys`, `vectors`, `branches`, and `store_ops`. Emission is refused (`status=2`) if the incumbent has any `unresolved` entries, missing completeness witnesses, or `verdict != "pass"`.

## Worker protocol (`judge-v2` and `judge-role`)

The Python host supervises `capcov-worker` (compiled from `kernel/worker.shenmod` on `shen-jit` v0.13) using LF-delimited UTF-8 JSON frames capped at `1_048_576` bytes by default (raise with `[worker].frame_bytes`, up to 64 MiB):

- `["echo", Payload]` -> `["ok", Payload]`
- `["limits", FrameBytes]` -> `["ok", FrameBytes]`: sets this process's frame limit (1 MiB..64 MiB); the host sends it first when `[worker].frame_bytes` is set
- `["judge-v2", Budget, Scopes, Envelopes, Policy, Query]` -> `["ok", Report]`
  - `Scopes`: `[StaticScope, ScipScopeOrNull, ContractExpectedList, ObserveScopes, OutcomesScopeOrNull, ReplayScopeOrNull, FaultsScopeOrNull]`
  - `Envelopes`: `[StaticEnv, ContractEnvOrNull, ObserveEnv, OutcomesEnvOrNull, ReplayEnvOrNull, FaultsEnvOrNull]`
  - `Policy`: `[Targets, Exemptions, GraphSpec, ExpectationsOrNull, Overrides, FeaturesSpecOrNull, ClaimsSpec, OutcomesRequiredOrNull, ConfiguredReplayOrNull, FaultPolicyOrNull]`
  - `Query`: `null`, `["surface", Surface]`, `["affected-by", SymOrFile]`, `["changed", FileList]`, `["journey", Name]`, `["vector", Id]`, `["outcome", Name]`, `["claim", Id]`, or `["fault", Id]`
- `["judge-role", Budget, Role, Scope, Envelope, RolePolicy]` -> `["ok", RoleReport]` for `outcomes`, `replay`, and `faults`.

`cc.run-budgeted` enforces `*cc-fuel*` across steps, dictionary scans, trie matches, BFS expansions, and Prolog inferences. Oversized frames drain cleanly and return `["error", "worker frame exceeds limit"]` without crashing the worker loop.
