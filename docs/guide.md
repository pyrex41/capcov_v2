# Learn what a port needs to preserve

Imagine replacing a notes API. Its end-to-end test lists and creates notes. Is that everything a replacement needs to support? You'll compare the existing service's source and traffic, find a missing observation, and then run a stateful multi-step journey against the compiled Go service.

From the checkout root, run the commands below with [Nix](https://nixos.org/download/) and flakes enabled, on macOS ARM64 or Linux x86-64. The first step uses a checked-in HAR (an HTTP traffic recording), so you don't need to start the API.

```sh
config=examples/go-har/capcov.toml
work=$(mktemp -d)
nix run . -- --config "$config" --work "$work" discover >/dev/null
nix run . -- --config "$config" --work "$work" observe --har examples/go-har/e2e/run.har >/dev/null
nix run . -- --config "$config" --work "$work" explain 'POST /notes/{id}/archive'
```

`discover` reads the [Go source](../examples/go-har/main.go). `observe` reads the traffic recording. Both save their `capcov-evidence/v2` envelopes in `$work`; `explain` reports the finding for that route (with normalized canonical shape `POST /notes/{param}/archive`):

```json
{
  "surface": "POST /notes/{param}/archive",
  "surface_tuple": ["http", "POST", "/notes/{param}/archive"],
  "cell": "static_only",
  "discovered": {
    "status": "present",
    "complete": true,
    "support": [["static_surface", [["http", "POST", "/notes/{id}/archive"], "archiveNote", "main.go", 29]]]
  },
  "exercised": {
    "status": "absent",
    "complete": true,
    "support": []
  },
  "failure_kind": "static_only"
}
```

Run `check` for the full report:

```sh
nix run . -- --config "$config" --work "$work" check
```

| Route | In source? | In the recording? | Result |
| --- | --- | --- | --- |
| `GET /notes` | Yes | Yes | `both` |
| `POST /notes` | Yes | Yes | `both` |
| `POST /notes/{param}/archive` | Yes | No | `static_only` |

Now ask the same question as CI:

```sh
nix run . -- --config "$config" --work "$work" gate
```

Expect `"verdict":"fail"` and exit status `1`.

## Why missing traffic can mean two things

In a complete recording, no archive request means the scenario didn't exercise the route. In a partial recording, a missing request tells you less: it might simply have gone unrecorded. CapCov reports `unresolved` in that case instead of `static_only`.

Your work directory keeps the evidence for one run. Reuse it within that run; start a fresh one for a new capture or changed inputs.

## Run stateful journeys with `--serve`

[examples/go-har/capcov-stateful.toml](../examples/go-har/capcov-stateful.toml) adds `[runtime]` build/serve commands, a multi-step stateful journey (`POST /notes` -> capture dynamic `id` -> `POST /notes/{id}/archive` -> `GET /notes` asserting `"archived": true`), and boundary `[vectors]` (with zero SQLite dependency):

```sh
work2=$(mktemp -d)
nix run . -- --config examples/go-har/capcov-stateful.toml --work "$work2" discover >/dev/null
nix run . -- --config examples/go-har/capcov-stateful.toml --work "$work2" replay --serve
```

If an implementation returns `200 OK` on `POST /notes/{id}/archive` without actually persisting `archived = true`, step 2 (`GET /notes`) catches the no-op mutation bug immediately.

For porting, run `capcov record --out expectations.json` on a passing incumbent work directory, point the replacement's policy at `expectations.json` under `[expectations]`, and use `capcov diff` and `capcov gate` to track regressions vs intentional `[[expectations.overrides]]`.

Next: [set up CapCov on your service](setup.md), or read [how it works](how-it-works.md).

The [example fixture](../examples/go-har) derives from CapCov commit `2deb6c8d730a2b2b335f842dfd09e7076e7c8303` and includes its [MIT license](../examples/go-har/LICENSE).
