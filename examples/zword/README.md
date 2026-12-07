# First-pass replay planning from Zword

This prototype links a native binary's static call graph to CapCov's behavioral
flow model. Give it saved `zword xref-to` JSON pages from one index, plus an
explicit map from flow transitions to handler addresses and effects of interest
to target addresses. A direct-call path from a handler to an effect is a reason
to run that transition's journey. CapCov's existing planner supplies the
prerequisites, request values, captures and assertions.

For example, bind a notes service's `archive` transition to its archive handler,
and `persist-note` to its persistence function. The focused replay still runs
`create → archive` if `archive` needs a note. A separate journey without a known
path is deferred, not declared unaffected. The script deliberately does not
infer business-state transitions or test assertions from decompiled code.

## Run

After a native sweep, use `zword xref-build BINARY_ID SWEEP_ID` and save the JSON
from `zword xref-to BINARY_ID INDEX_ID 0xADDRESS` for the effect and relevant
intermediate callees. Follow `next_offset` for paged results. Only direct calls
participate in the prototype. Find addresses for the exact swept binary and
declare them in a verifier-owned `bindings.toml`:

```toml
binary_id = "<Zword binary ID>"

[handlers]
archive = "0x140001000" # name from [[flows.transitions]]

[effects]
persist-note = "0x140002000"
```

From the CapCov repo root:

```sh
PYTHONPATH=. python3 examples/zword/plan.py \
  capcov.toml bindings.toml refs/*.json --replay-fragment focused-replay.toml
```

The JSON report includes call-site bytes, graph pins, known page gaps, selected
and deferred journeys, and selected versus full flow step counts. The optional
fragment is ordinary CapCov `[replay.journeys]` configuration. Append it to a
separate diagnostic config with the same runtime and fixture setup, omitting
`[flows]` so CapCov does not also run the full flow plan. Use a fresh work
directory for `discover` and `replay` under that config. Run the original
configuration for the full gate. The fragment does not include standalone
vectors or manually configured journeys.

This bridge only produces a replay plan. A missing call path may reflect an
unsupplied page, indirect dispatch, inlining, or incomplete discovery. No
negative reachability or runtime verdict is inferred from the reference index.
