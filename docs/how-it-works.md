# How CapCov makes a decision

Consider `POST /notes/{id}/archive`. The source tells CapCov where that route is registered. A recorded `POST /notes/7/archive` tells it that a test exercised the route. Either input can be useful by itself; the comparison tells you what agrees and what needs attention.

## From inputs to a report

1. **Discover.** The Python CLI snapshots the files selected by the policy and runs the source adapter. It records each route with its handler and source location. If an OpenAPI document is configured, it records the declared operations too.
2. **Observe.** The built-in HAR adapter reads the requests and response statuses for the configured origin. It records the method, normalized path, and status of eligible responses.
3. **Compare.** The CLI verifies that the saved evidence belongs to this source, policy, and work directory. The Shen/JIT worker matches concrete requests to routes, classifies each route, and reports coverage gaps. The final verdict also accounts for any required checks.

```text
Source + policy ── discover ── static.json ──┐
                                            ├── match routes ── check / explain / gate
Recorded traffic ── observe ── observe.json ─┘
```

Methods must match. A literal route wins over a template; `{id}` matches one nonempty segment. Parameter names do not affect route identity. If two templates could explain the same request, CapCov reports ambiguity instead of crediting either. Static, OpenAPI, and HAR paths share normalization; for example, `%3a` and `%3A` are equivalent, but `%3A` and a literal `:` stay distinct.

## No evidence is not always evidence of absence

An adapter that can account for its whole configured scope records that its inventory is complete. A positive observation can count even in an incomplete inventory. A missing observation counts as absence only if that inventory is complete.

| Found in source | Seen in traffic | Report |
| --- | --- | --- |
| Yes | Yes | `both` |
| Yes | No, captured scope complete | `static_only` |
| No, discovery complete | Yes | `runtime_only` |
| No, discovery complete | No, captured scope complete | `neither` |
| Unknown on either side | | `unresolved` |

The table applies to routes the report considers: discovered routes, attributed traffic, and routes explicitly listed as `targets`. For example, if the recording is partial and the archive request is missing, its traffic status is unknown. With [OpenAPI parity](checks.md#compare-with-openapi), the report shows `present`, `absent`, or `unknown` for each of the three inventories: declared, discovered, and exercised.

## What a passing gate tells you

A passing gate requires complete inventories, no unresolved findings or obsolete exemptions, and agreement within the stated scope after accounting for valid exemptions. Any required supplemental checks must pass too. Route coverage alone says nothing about other deployment modes or whether a handler changed state correctly. Use [JUnit and replay checks](checks.md) to make those behavior requirements explicit.

The work-directory metadata binds the evidence to the source and policy used for the run. It does not prove that separately run collectors used the same deployed binary or fixture instance; arrange that in your test setup. See the [evidence and worker protocol](evidence.md) for how the binding, completeness records, and judgment messages are represented.

For a port, carry the **expectations** forward, then collect new evidence on the replacement. The incumbent's HAR is useful for discovering scenarios, but its evidence is bound to the incumbent's source snapshot. A passing gate on the port says it met the requirements of its run policy; it isn't a claim of general equivalence.
