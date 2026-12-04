# Learn what a port needs to preserve

Imagine replacing a notes API. Its end-to-end test lists and creates notes. Is that everything a replacement needs to support? You'll compare the existing service's source and traffic, find a missing observation, and see how that becomes a test for the port.

From the checkout root, run the commands below with [Nix](https://nixos.org/download/) and flakes enabled, on macOS ARM64 or Linux x86-64. The example uses a checked-in HAR (an HTTP traffic recording), so you don't need to start the API.

```sh
config=examples/go-har/capcov.toml
work=$(mktemp -d)
nix run . -- --config "$config" --work "$work" discover >/dev/null
nix run . -- --config "$config" --work "$work" observe --har examples/go-har/e2e/run.har >/dev/null
nix run . -- --config "$config" --work "$work" explain 'POST /notes/{id}/archive'
```

`discover` reads the [Go source](../examples/go-har/main.go). `observe` reads the traffic recording. Both save their evidence in `$work`; the commands above hide their JSON output so you see just the report from `explain`. Its `findings` array includes this route (excerpt):

```json
{
  "surface": "POST /notes/{id}/archive",
  "cell": "static_only",
  "static_support": [[["POST", "/notes/{id}/archive"], "archiveNote", "main.go", 21]],
  "runtime_support": [],
  "runtime_complete": true
}
```

- `static_support` points to `archiveNote` in `main.go`.
- `runtime_support` is empty, and `runtime_complete` is `true`. Within this recording, CapCov has enough evidence to call it a gap.

Run `check` for the full report:

```sh
nix run . -- --config "$config" --work "$work" check
```

| Route | In source? | In the recording? | Result |
| --- | --- | --- | --- |
| `GET /notes` | Yes | Yes | `both` |
| `POST /notes` | Yes | Yes | `both` |
| `POST /notes/{id}/archive` | Yes | No | `static_only` |

Now ask the same question as CI:

```sh
nix run . -- --config "$config" --work "$work" gate
```

Expect `"verdict":"fail"` and exit status `1`. That's a gap in what you've verified about the old service. It doesn't tell you whether archive works or what the port should do.

## Why missing traffic can mean two things

In a complete recording, no archive request means the scenario didn't exercise the route. In a partial recording, a missing request tells you less: it might simply have gone unrecorded. CapCov reports `unresolved` in that case instead of `static_only`. The same distinction applies to routes missing from discovery.

Your work directory keeps the evidence for one run. Reuse it within that run; start a fresh one for a new capture or changed inputs.

## Turn the gap into a porting check

1. **Investigate the old service.** Seed a known note, exercise `POST /notes/1/archive`, and inspect the response and what changed. Record the new scenario if you want it counted in coverage.
2. **Write down the behavior you intend to preserve.** For example, if callers rely on a `200` and the note being archived, add a [replay case](checks.md#replay-an-http-request) for the response and a [SQLite assertion](checks.md#verify-a-sqlite-change) if the replacement should preserve that database effect. If the port changes storage, prefer a check on an observable API effect. An incumbent bug you intend to fix belongs in an explicit new expectation.
3. **Run the same expectations against the replacement.** Start it with an equivalent fixture and collect evidence in a fresh work directory for that implementation. CapCov checks the port against the expectations you supplied. It does not compare two work directories or establish equivalence outside the cases you checked.

Next: [set up CapCov on your service](setup.md), or read [how it works](how-it-works.md) for the decision rules and what a pass proves.

The [example fixture](../examples/go-har) comes from CapCov commit `2deb6c8d730a2b2b335f842dfd09e7076e7c8303` and includes its [MIT license](../examples/go-har/LICENSE).
