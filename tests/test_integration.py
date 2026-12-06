"""End-to-end integration tests for CapCov v2 (capcov-evidence/v2) across Phases 1-7."""

from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from capcov import evidence

HERE = Path(__file__).resolve().parents[1]
EXAMPLE = HERE / "examples/go-har"


def _cli(config, work, *args, target=None, fixture_root=None, profile=None, status=0, cwd=HERE):
    cmd = [sys.executable, "-m", "capcov"]
    if config is not None:
        cmd.extend(["--config", str(config)])
    if target is not None:
        cmd.extend(["--target", str(target)])
    if fixture_root is not None:
        cmd.extend(["--fixture-root", str(fixture_root)])
    if work is not None:
        cmd.extend(["--work", str(work)])
    if profile is not None:
        cmd.extend(["--profile", profile])
    cmd.extend(str(a) for a in args)
    proc = subprocess.run(cmd, capture_output=True, cwd=cwd)
    assert proc.returncode == status, (
        f"command {cmd!r} exited {proc.returncode} (expected {status})\n"
        f"stdout: {proc.stdout.decode(errors='replace')}\n"
        f"stderr: {proc.stderr.decode(errors='replace')}"
    )
    stream = proc.stderr if status == 2 else proc.stdout
    return json.loads(stream.decode("utf-8").splitlines()[-1])


def _go_adapter_toml(extra=""):
    return (
        '[[adapters]]\n'
        'name = "treesitter-routes"\n'
        'language = "go"\n'
        'globs = ["*.go", "go.mod"]\n'
        'query = """\n'
        '(call_expression\n'
        '  function: (identifier) @fn (#eq? @fn "route")\n'
        '  arguments: (argument_list (interpreted_string_literal) @path . (identifier) @handler))\n'
        '"""\n'
        f"{extra}\n"
    )


class Phase1HoldoutAndPolymorphicTests(unittest.TestCase):
    def test_readonly_policy_root_three_root_confinement_serve_and_redact_zero_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_root = root / "policy"
            target_root = root / "target"
            fixture_root = root / "fixtures"
            work_dir = root / "work"
            policy_root.mkdir()
            target_root.mkdir()
            fixture_root.mkdir()

            self.enterContext(patch.dict(os.environ, {"CAPCOV_TEST_VERIFIER_SECRET": "private"}))
            launcher_path = root / "launcher.py"
            launcher_log = root / "launcher.log"
            launcher_path.write_text(
                "import os, sys\n"
                "assert 'CAPCOV_TEST_VERIFIER_SECRET' not in os.environ\n"
                f"with open({str(launcher_log)!r}, 'a') as log:\n"
                "    print(sys.argv[1], file=log)\n"
                "os.execv(sys.argv[2], sys.argv[2:])\n",
                encoding="utf-8",
            )
            build = [
                sys.executable, "-c",
                "import shutil, sys; shutil.copyfile('app.py', sys.argv[1])",
                "{binary}",
            ]

            # Target server written in Python (no external toolchain needed)
            (target_root / "app.py").write_text(
                'import json, os, sqlite3, sys\n'
                'from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n'
                '\n'
                'def route(spec, fn): pass\n'
                '\n'
                'def get_note():\n'
                '    return 200\n'
                '\n'
                'route("GET /notes/{id}", get_note)\n'
                '\n'
                'class H(BaseHTTPRequestHandler):\n'
                '    def log_message(self, *a): pass\n'
                '    def do_GET(self):\n'
                '        db = os.path.join(os.environ["CAPCOV_FIXTURE_ROOT"], "notes.sqlite3")\n'
                '        with sqlite3.connect(db) as c:\n'
                '            row = c.execute("SELECT title FROM notes WHERE id = ?", ("SECRET_DB_KEY",)).fetchone()\n'
                '        val = row[0] if row else "missing"\n'
                '        body = json.dumps({"title": val, "secret": "SECRET_OBSERVED_VAL"}).encode()\n'
                '        self.send_response(200)\n'
                '        self.send_header("Content-Type", "application/json")\n'
                '        self.send_header("Content-Length", str(len(body)))\n'
                '        self.end_headers()\n'
                '        self.wfile.write(body)\n'
                '\n'
                'if __name__ == "__main__":\n'
                '    port = int(os.environ["PORT"])\n'
                '    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()\n',
                encoding="utf-8",
            )

            db_path = fixture_root / "notes.sqlite3"
            with closing(sqlite3.connect(db_path)) as conn:
                conn.execute("CREATE TABLE notes (id TEXT PRIMARY KEY, title TEXT)")
                conn.execute("INSERT INTO notes (id, title) VALUES ('SECRET_DB_KEY', 'SECRET_CELL_VAL')")
                conn.commit()

            capture_script = policy_root / "capture.py"
            capture_script.write_text(
                "import json, os, pathlib, urllib.request\n"
                "base = os.environ['CAPCOV_ORIGIN']\n"
                "urllib.request.urlopen(base + '/notes/SECRET_PARAM_VAL').read()\n"
                "har = {'log': {'entries': [\n"
                "  {'request': {'method': 'GET', 'url': base + '/notes/SECRET_PARAM_VAL'}, 'response': {'status': 200}},\n"
                "  {'request': {'method': 'GET', 'url': base + '/SECRET_UNMATCHED'}, 'response': {'status': 200}},\n"
                "]}}\n"
                "pathlib.Path(os.environ['CAPCOV_HAR']).write_text(json.dumps(har))\n",
                encoding="utf-8",
            )

            config_path = policy_root / "capcov.toml"
            config_path.write_text(
                '[capcov]\n'
                'source = "."\n\n'
                '[[adapters]]\n'
                'name = "py-routes"\n'
                'language = "python"\n'
                'globs = ["*.py"]\n'
                'suffixes = [".py"]\n'
                'query = """\n'
                '(call function: (identifier) @f (#eq? @f "route")\n'
                '  arguments: (argument_list (string) @path . (identifier) @handler)) @route\n'
                '"""\n\n'
                '[execution]\n'
                f'launcher = {json.dumps([sys.executable, str(launcher_path)])}\n\n'
                '[runtime]\n'
                f'build = {json.dumps(build)}\n'
                f'serve = [{json.dumps(sys.executable)}, "{{binary}}"]\n'
                'ready_path = "/notes/ready"\n\n'
                '[observe]\n'
                'complete = true\n\n'
                '[replay.journeys.holdout-check]\n'
                'steps = [\n'
                '  { method = "GET", path = "/notes/SECRET_PARAM_VAL", status = 200, json = { "/secret" = "SECRET_EXPECTED_PAYLOAD" }, sqlite = [{ database = "notes.sqlite3", table = "notes", key = { id = "SECRET_DB_KEY" }, column = "title", before = { value = "SECRET_CELL_VAL" }, after = { value = "SECRET_NEW_CELL" } }] },\n'
                '  { method = "GET", path = "/SECRET_UNMATCHED", status = 200 }\n'
                ']\n\n'
                '[[claims]]\n'
                'id = "holdout-gap"\n'
                'tier = "gap"\n'
                'surface = "GET /notes/{id}"\n'
                'waived = true\n'
                'reason = "SECRET_CLAIM_REASON"\n',
                encoding="utf-8",
            )

            # Mount policy_root as 0500 read-only and files as 0400!
            for item in policy_root.iterdir():
                item.chmod(0o400)
            policy_root.chmod(0o500)
            try:
                disc = _cli(config_path, work_dir, "discover", target=target_root, fixture_root=fixture_root)
                self.assertEqual(disc["format"], "capcov-evidence/v2")
                self.assertIn("runtime_binary_sha256", disc["binding"])

                obs = _cli(
                    config_path,
                    work_dir,
                    "observe",
                    "--serve",
                    "--capture",
                    sys.executable,
                    str(capture_script),
                    target=target_root,
                    fixture_root=fixture_root,
                )
                self.assertEqual(obs["format"], "capcov-evidence/v2")
                self.assertTrue((work_dir / "runtime-observe.json").is_file())

                rep = _cli(
                    config_path,
                    work_dir,
                    "replay",
                    "--serve",
                    target=target_root,
                    fixture_root=fixture_root,
                    status=1,
                )
                self.assertEqual(rep["verdict"], "fail")

                redacted = _cli(
                    config_path,
                    work_dir,
                    "gate",
                    "--redact",
                    target=target_root,
                    fixture_root=fixture_root,
                    status=1,
                )
                self.assertEqual(redacted["verdict"], "fail")
                serialized = json.dumps(redacted)
                for secret in (
                    "SECRET_PARAM_VAL",
                    "SECRET_UNMATCHED",
                    "SECRET_EXPECTED_PAYLOAD",
                    "SECRET_OBSERVED_VAL",
                    "SECRET_DB_KEY",
                    "SECRET_CELL_VAL",
                    "SECRET_NEW_CELL",
                    "SECRET_CLAIM_REASON",
                    "body_sha256",
                ):
                    self.assertNotIn(secret, serialized, f"gate --redact leaked {secret!r}")

                self.assertEqual(
                    {row["surface"] for row in redacted["findings"]},
                    {"GET /notes/{param}", "GET /{param}"},
                )
                journey = redacted["replay"]["journeys"][0]
                self.assertEqual(journey["failure_kind"], "replay-step-failed")
                self.assertEqual(
                    [step["surface_tuple"] for step in journey["steps"]],
                    [["http", "GET", "/notes/{param}"], ["http", "GET", "/{param}"]],
                )
                self.assertEqual(
                    [(c["field"], c.get("phase"), c["match"]) for c in journey["steps"][0]["checks"]["items"]],
                    [("status", None, True), ("json", None, False), ("sqlite", "before", True), ("sqlite", "after", False)],
                )
                error = _cli(policy_root / "SECRET_POLICY_PATH", work_dir, "gate", "--redact", status=2)
                self.assertEqual(error, {"operational_failure": "gate-operational-failure"})
                self.assertEqual(launcher_log.read_text().splitlines(), ["build", "serve", "capture", "serve"])
            finally:
                policy_root.chmod(0o700)

    def test_polymorphic_http_cli_rpc_fn_reconcile_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            work = root / "work"
            src.mkdir()

            (src / "app.py").write_text(
                'def http_route(p, fn): pass\n'
                'def cli_cmd(sub, args, fn): pass\n'
                'def rpc_ep(svc, meth, fn): pass\n'
                'def fn_ep(fn): pass\n'
                '\n'
                'def get_notes(): pass\n'
                'def cli_archive(): pass\n'
                'def rpc_archive(): pass\n'
                'def helper_fn(): pass\n'
                '\n'
                'http_route("GET /notes", get_notes)\n'
                'cli_cmd("notes archive", "<id> --force", cli_archive)\n'
                'rpc_ep("notes.v1.NotesService", "ArchiveNote", rpc_archive)\n'
                'fn_ep(helper_fn)\n',
                encoding="utf-8",
            )
            har_path = root / "run.har"
            har_bytes = evidence.canonical({
                "log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:8080/notes"}, "response": {"status": 200}}]}
            })
            har_path.write_bytes(har_bytes)

            cli_log = root / "cli.jsonl"
            cli_log.write_text(
                json.dumps({"subcommands": ["notes", "archive"], "args": ["42", "--force"], "exit_code": 0}) + "\n",
                encoding="utf-8",
            )
            rpc_log = root / "rpc.jsonl"
            rpc_log.write_text(
                json.dumps({"service": "notes.v1.NotesService", "method": "ArchiveNote", "status": "OK"}) + "\n",
                encoding="utf-8",
            )
            source_sha, _ = evidence.snapshot(src, ["*.py"])

            config_path = root / "capcov.toml"
            config_path.write_text(
                '[capcov]\n'
                'source = "src"\n\n'
                '[[adapters]]\n'
                'name = "py-http"\n'
                'surface_kind = "http"\n'
                'language = "python"\n'
                'globs = ["*.py"]\n'
                'suffixes = [".py"]\n'
                'query = """(call function: (identifier) @f (#eq? @f "http_route") arguments: (argument_list (string) @path . (identifier) @handler)) @route"""\n\n'
                '[[adapters]]\n'
                'name = "py-cli"\n'
                'surface_kind = "cli"\n'
                'language = "python"\n'
                'globs = ["*.py"]\n'
                'suffixes = [".py"]\n'
                'query = """(call function: (identifier) @f (#eq? @f "cli_cmd") arguments: (argument_list (string) @subcommand . (string) @args . (identifier) @handler)) @route"""\n\n'
                '[[adapters]]\n'
                'name = "py-rpc"\n'
                'surface_kind = "rpc"\n'
                'language = "python"\n'
                'globs = ["*.py"]\n'
                'suffixes = [".py"]\n'
                'query = """(call function: (identifier) @f (#eq? @f "rpc_ep") arguments: (argument_list (string) @service . (string) @method . (identifier) @handler)) @route"""\n\n'
                '[[adapters]]\n'
                'name = "py-fn"\n'
                'surface_kind = "fn"\n'
                'language = "python"\n'
                'globs = ["*.py"]\n'
                'suffixes = [".py"]\n'
                'query = """(call function: (identifier) @f (#eq? @f "fn_ep") arguments: (argument_list (identifier) @handler)) @route"""\n\n'
                '[observe]\n'
                'origin = "http://127.0.0.1:8080"\n'
                'complete = true\n'
                f'recorded_sha256 = "{evidence.digest(har_bytes)}"\n'
                f'recorded_source_sha256 = "{source_sha}"\n\n'
                '[cli]\n'
                f'binary_sha256 = "{"f" * 64}"\n\n'
                '[rpc]\n'
                'authority = "127.0.0.1:9000"\n\n'
                '[[exemptions]]\n'
                'surface = "fn:app::helper_fn"\n'
                'cell = "static_only"\n'
                'reason = "Internal library fn tested via RPC"\n',
                encoding="utf-8",
            )

            _cli(config_path, work, "discover")
            _cli(config_path, work, "observe", "--har", har_path, "--cli", cli_log, "--rpc", rpc_log)
            report = _cli(config_path, work, "gate", status=0)
            self.assertEqual(report["verdict"], "pass")
            cells = {f["surface"]: f["cell"] for f in report["findings"]}
            self.assertEqual(
                cells,
                {
                    "GET /notes": "both",
                    "cli:notes archive <param> --force": "both",
                    "rpc:notes.v1.NotesService/ArchiveNote": "both",
                    "fn:app::helper_fn": "static_only",
                },
            )


class OtlpObserveTests(unittest.TestCase):
    def _project(self, root, otlp_toml):
        src = root / "src"
        src.mkdir()
        (src / "app.py").write_text(
            'def http_route(p, fn): pass\n'
            'def rpc_ep(svc, meth, fn): pass\n'
            'def get_notes(): pass\n'
            'def archive(): pass\n'
            'def purge(): pass\n'
            'http_route("GET /notes/{id}", get_notes)\n'
            'rpc_ep("command", "archive", archive)\n'
            'rpc_ep("command", "purge", purge)\n',
            encoding="utf-8",
        )
        config = root / "capcov.toml"
        config.write_text(
            '[capcov]\nsource = "src"\n\n'
            '[[adapters]]\nname = "py-http"\nsurface_kind = "http"\nlanguage = "python"\nglobs = ["*.py"]\n'
            'suffixes = [".py"]\n'
            'query = """(call function: (identifier) @f (#eq? @f "http_route") arguments: (argument_list (string) @path . (identifier) @handler)) @route"""\n\n'
            '[[adapters]]\nname = "py-rpc"\nsurface_kind = "rpc"\nlanguage = "python"\nglobs = ["*.py"]\n'
            'suffixes = [".py"]\n'
            'query = """(call function: (identifier) @f (#eq? @f "rpc_ep") arguments: (argument_list (string) @service . (string) @method . (identifier) @handler)) @route"""\n\n'
            + otlp_toml,
            encoding="utf-8",
        )
        return config

    def _spans(self, root, *spans):
        path = root / "spans.jsonl"
        lines = []
        for service, kind, attrs in spans:
            rows = [{"key": k, "value": ({"intValue": str(v)} if isinstance(v, int) else {"stringValue": v})}
                    for k, v in attrs.items()]
            lines.append(json.dumps({"resourceSpans": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
                "scopeSpans": [{"spans": [{"kind": kind, "attributes": rows}]}],
            }]}))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_complete_otlp_capture_closes_http_and_rpc(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = self._project(root, '[otlp]\nservice = "svc"\ncomplete = true\n')
            spans = self._spans(
                root,
                ("svc", 2, {"http.request.method": "GET", "url.path": "/notes/41", "http.route": "/",
                            "http.response.status_code": 200}),
                ("svc", 2, {"rpc.service": "command", "rpc.method": "archive", "http.response.status_code": 200}),
                ("svc", 3, {"rpc.service": "command", "rpc.method": "purge", "http.response.status_code": 200}),
                ("elsewhere", 2, {"rpc.service": "command", "rpc.method": "purge", "http.response.status_code": 200}),
            )
            work = root / "work"
            _cli(config, work, "discover")
            observed = _cli(config, work, "observe", "--otlp", spans)
            self.assertIsNotNone(observed)
            envelope = json.loads((work / "observe.json").read_text())
            self.assertIn(
                {"rel": "runtime_surface", "scope_args": [envelope["binding"]["run_id"], "svc"],
                 "predicate": "otlp-trace/v2"},
                envelope["closed"],
            )
            report = _cli(config, work, "gate", status=1)
            cells = {f["surface"]: f["cell"] for f in report["findings"]}
            # The CLIENT span and the other service's server span do not exercise command/purge.
            self.assertEqual(cells, {
                "GET /notes/{param}": "both",
                "rpc:command/archive": "both",
                "rpc:command/purge": "static_only",
            })

    def test_incomplete_or_failing_capture_leaves_missing_surfaces_unresolved(self):
        for otlp_toml, extra in (
            ('[otlp]\nservice = "svc"\n', ()),
            ('[otlp]\nservice = "svc"\ncomplete = true\n',
             (("svc", 2, {"http.request.method": "GET", "url.path": "/boom", "http.response.status_code": 500}),)),
        ):
            with self.subTest(otlp_toml=otlp_toml), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                config = self._project(root, otlp_toml)
                spans = self._spans(
                    root,
                    ("svc", 2, {"rpc.service": "command", "rpc.method": "archive", "http.response.status_code": 200}),
                    *extra,
                )
                work = root / "work"
                _cli(config, work, "discover")
                _cli(config, work, "observe", "--otlp", spans)
                envelope = json.loads((work / "observe.json").read_text())
                self.assertEqual(envelope["closed"], [])
                report = _cli(config, work, "check")
                cells = {f["surface"]: f["cell"] for f in report["findings"]}
                self.assertNotEqual(cells.get("rpc:command/purge"), "static_only")

    def test_otlp_flag_requires_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = self._project(root, '[observe]\norigin = "http://127.0.0.1:8080"\n')
            spans = self._spans(root)
            work = root / "work"
            _cli(config, work, "discover")
            _cli(config, work, "observe", "--otlp", spans, status=2)


class WorkerLimitsConfigTests(unittest.TestCase):
    def test_worker_table_sets_budget_and_rejects_unknown_keys(self):
        spans_attrs = ("svc", 2, {"rpc.service": "command", "rpc.method": "archive", "http.response.status_code": 200})
        helper = OtlpObserveTests()
        for worker_toml, status, needle in (
            ('[worker]\nbudget = 50\n', 2, "inference budget exhausted"),
            ('[worker]\nbudget = 5000000\nframe_bytes = 4194304\ntimeout_seconds = 120\n', 0, None),
            ('[worker]\nfuel = 5\n', 2, "unknown keys"),
            ('[worker]\nframe_bytes = 100\n', 2, "frame_bytes"),
        ):
            with self.subTest(worker_toml=worker_toml), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                config = helper._project(root, '[otlp]\nservice = "svc"\ncomplete = true\n\n' + worker_toml)
                spans = helper._spans(root, spans_attrs)
                work = root / "work"
                if needle in (None, "inference budget exhausted"):
                    _cli(config, work, "discover")
                    _cli(config, work, "observe", "--otlp", spans)
                    report = _cli(config, work, "check", status=status)
                    if needle:
                        self.assertIn(needle, report["operational_failure"])
                else:
                    report = _cli(config, work, "discover", status=2)
                    self.assertIn(needle, report["operational_failure"])

class RoutesFileTests(unittest.TestCase):
    GO = (
        'package main\n\nimport (\n\t"fmt"\n\t"net/http"\n)\n\n'
        'func h(w http.ResponseWriter, r *http.Request) {}\n\n'
        'func main() {\n'
        '\tmux := http.NewServeMux()\n'
        '\tmux.HandleFunc("GET /notes", h)\n'                       # line 12
        '\tmux.HandleFunc(fmt.Sprintf("GET /v%d/notes", 2), h)\n'   # line 13: never foldable
        '\tmux.Handle(nil, nil)\n'                                  # line 14: not a route at all
        '\thttp.ListenAndServe(":8080", mux)\n'
        '}\n'
    )

    def _project(self, root, routes=None, *, sha=None, source_sha=None):
        src = root / "src"
        src.mkdir(exist_ok=True)
        (src / "main.go").write_text(self.GO, encoding="utf-8")
        text = (
            '[capcov]\nsource = "src"\n\n'
            '[[adapters]]\nname = "go-mux"\nlanguage = "go"\nglobs = ["*.go"]\nfold = true\n'
            'query = """(call_expression function: (selector_expression field: (field_identifier) @handler '
            '(#match? @handler "^Handle(Func)?$")) arguments: (argument_list . (interpreted_string_literal) @path . (_) .))"""\n'
            'candidate_query = """(call_expression function: (selector_expression field: (field_identifier) @fn '
            '(#match? @fn "^Handle(Func)?$"))) @route"""\n'
        )
        if routes is not None:
            data = json.dumps(routes).encode()
            (root / "routes.json").write_bytes(data)
            src_sha, _ = evidence.snapshot(src, ["*.go"])
            text += (
                '\n[routes]\nfile = "routes.json"\n'
                f'sha256 = "{sha or evidence.digest(data)}"\n'
                f'recorded_source_sha256 = "{source_sha or src_sha}"\n'
            )
        config = root / "capcov.toml"
        config.write_text(text, encoding="utf-8")
        return config

    def _static(self, work):
        return json.loads((work / "static.json").read_text())

    def test_routes_file_resolves_blind_sites_and_closes_the_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "work"
            _cli(self._project(root), work, "discover")
            static = self._static(work)
            self.assertEqual(static["closed"], [])
            self.assertEqual(sorted(u[2] for u in static["unresolved"]), [13, 14])

        routes = {"format": "capcov-routes/v1", "routes": [
            {"file": "main.go", "line": 13, "surfaces": ["GET /v2/notes"]},
            {"file": "main.go", "line": 14, "surfaces": []},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "work"
            _cli(self._project(root, routes), work, "discover")
            static = self._static(work)
            self.assertEqual(static["unresolved"], [])
            self.assertEqual([c["predicate"] for c in static["closed"]], ["static-inventory/v2"])
            surfaces_found = sorted(
                (f["args"][0][2], f["args"][1]) for f in static["facts"] if f["rel"] == "static_surface"
            )
            self.assertEqual(surfaces_found, [("/notes", "HandleFunc"), ("/v2/notes", "routes-file")])

    def test_routes_file_must_match_blind_sites_and_its_pins(self):
        good = [{"file": "main.go", "line": 13, "surfaces": ["GET /v2/notes"]}]
        for routes, kwargs, needle in (
            ({"format": "capcov-routes/v1", "routes": [{"file": "main.go", "line": 12, "surfaces": ["GET /x"]}]},
             {}, "matches no blind route site"),
            ({"format": "capcov-routes/v1", "routes": good}, {"sha": "0" * 64}, "routes file digest"),
            ({"format": "capcov-routes/v1", "routes": good}, {"source_sha": "1" * 64}, "source snapshot"),
            ({"format": "capcov-routes/v1", "routes": good + good}, {}, "duplicate"),
            ({"format": "capcov-routes/v1", "routes": [{"file": "main.go", "line": 13, "surfaces": ["nonsense"]}]},
             {}, "surface"),
            ({"format": "other", "routes": good}, {}, "format"),
        ):
            with self.subTest(needle=needle), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                report = _cli(self._project(root, routes, **kwargs), root / "work", "discover", status=2)
                self.assertIn(needle, report["operational_failure"])

class Phase3StaticGraphAndBranchesTests(unittest.TestCase):
    def test_multihop_scip_config_recovered_forbid_reach_isolation_and_slicing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            work = root / "work"
            src.mkdir()

            main_py = (
                'def route(p, fn): pass\n'
                'def archive_fast():\n'
                '    save_repo()\n'
                'def archive_slow(): pass\n'
                'ARCHIVERS = {"fast": archive_fast, "slow": archive_slow}\n'
                'def archive_note():\n'
                '    return ARCHIVERS[settings["mode"]]()\n'
                'def unsafe_handler(cb):\n'
                '    return cb()\n'
                'route("POST /notes/{id}/archive", archive_note)\n'
                'route("GET /unsafe", unsafe_handler)\n'
            )
            repo_py = (
                'def save_repo():\n'
                '    write_sql("notes")\n'
                'def write_sql(tbl): pass\n'
            )
            (src / "main.py").write_text(main_py, encoding="utf-8")
            (src / "repo.py").write_text(repo_py, encoding="utf-8")
            (src / "settings.json").write_bytes(evidence.canonical({"mode": "fast"}))

            source_sha, _ = evidence.snapshot(src, ["*.py"], ["main.py", "settings.json"])

            def span_for(text, needle, line_idx):
                col = text.splitlines()[line_idx].index(needle)
                return [line_idx, col, col + len(needle)]

            scip_doc = evidence.canonical({
                "documents": [
                    {
                        "relative_path": "main.py",
                        "occurrences": [
                            {"range": span_for(main_py, "archive_note", 5), "symbol": "scip py main.archive_note().", "symbol_roles": 1},
                            {"range": span_for(main_py, "archive_note", 9), "symbol": "scip py main.archive_note().", "symbol_roles": 0},
                            {"range": span_for(main_py, "archive_fast", 1), "symbol": "scip py main.archive_fast().", "symbol_roles": 1},
                            {"range": span_for(main_py, "save_repo", 2), "symbol": "scip py repo.save_repo().", "symbol_roles": 0},
                            {"range": span_for(main_py, "unsafe_handler", 7), "symbol": "scip py main.unsafe_handler().", "symbol_roles": 1},
                            {"range": span_for(main_py, "unsafe_handler", 10), "symbol": "scip py main.unsafe_handler().", "symbol_roles": 0},
                        ],
                    },
                    {
                        "relative_path": "repo.py",
                        "occurrences": [
                            {"range": span_for(repo_py, "save_repo", 0), "symbol": "scip py repo.save_repo().", "symbol_roles": 1},
                            {"range": span_for(repo_py, "write_sql", 1), "symbol": "scip py repo.write_sql().", "symbol_roles": 0},
                            {"range": span_for(repo_py, "write_sql", 2), "symbol": "scip py repo.write_sql().", "symbol_roles": 1},
                        ],
                    },
                ]
            })
            (src / "index.scip.json").write_bytes(scip_doc)

            har_bytes = evidence.canonical({
                "log": {
                    "entries": [
                        {"request": {"method": "POST", "url": "http://127.0.0.1:8080/notes/1/archive"}, "response": {"status": 200}},
                        {"request": {"method": "GET", "url": "http://127.0.0.1:8080/unsafe"}, "response": {"status": 200}},
                    ]
                }
            })
            (root / "run.har").write_bytes(har_bytes)

            branch_trace = root / "branches.jsonl"
            branch_trace.write_text(
                json.dumps({"surface": "POST /notes/{id}/archive", "branch_id": "conditional:return_statement:L7:C5", "trace_id": "t1"}) + "\n"
                + json.dumps({"surface": "GET /unsafe", "branch_id": "conditional:return_statement:L9:C5", "trace_id": "t2"}) + "\n",
                encoding="utf-8",
            )

            config_path = root / "capcov.toml"
            config_text = (
                '[capcov]\n'
                'source = "src"\n\n'
                '[[adapters]]\n'
                'name = "py-routes"\n'
                'language = "python"\n'
                'globs = ["*.py"]\n'
                'suffixes = [".py"]\n'
                'query = """(call function: (identifier) @f (#eq? @f "route") arguments: (argument_list (string) @path . (identifier) @handler)) @route"""\n'
                'branch_nodes = ["return_statement"]\n\n'
                '[[store_profiles]]\n'
                'name = "sql-write"\n'
                'language = "python"\n'
                'entity = "notes"\n'
                'op_kind = "write"\n'
                'pattern = "write_sql"\n\n'
                '[[environment.python]]\n'
                'file = "main.py"\n'
                'config = "settings.json"\n'
                'variable = "settings"\n'
                'caller = "archive_note"\n\n'
                '[scip]\n'
                'path = "index.scip.json"\n'
                f'sha256 = "{evidence.digest(scip_doc)}"\n'
                f'source_sha256 = "{source_sha}"\n'
                'columns = "utf8"\n'
                'language = "python"\n\n'
                '[observe]\n'
                'origin = "http://127.0.0.1:8080"\n'
                'complete = true\n'
                f'recorded_sha256 = "{evidence.digest(har_bytes)}"\n'
                f'recorded_source_sha256 = "{source_sha}"\n'
                'branch_trace = "branches.jsonl"\n\n'
                '[graph]\n'
                'must_reach = [{ surface = "POST /notes/{id}/archive", target = "store:notes" }]\n'
                'forbid_reach = [{ surface = "POST /notes/{id}/archive", target = "store:secrets" }]\n'
            )
            config_path.write_text(config_text, encoding="utf-8")

            _cli(config_path, work, "discover")
            _cli(config_path, work, "observe", "--har", root / "run.har", "--branch-trace", branch_trace)
            rep = _cli(config_path, work, "gate", status=0)
            self.assertEqual(rep["verdict"], "pass")
            by_surf = {f["surface"]: f for f in rep["findings"]}
            self.assertTrue(by_surf["POST /notes/{param}/archive"]["reachability_closed"])
            self.assertFalse(by_surf["GET /unsafe"]["reachability_closed"])
            self.assertEqual(rep["graph"][0]["verdict"], "pass")
            self.assertEqual(rep["graph"][1]["verdict"], "pass")

            # Impact slicing: explain --affected-by and check --changed
            aff = _cli(config_path, work, "explain", "--affected-by", "store:notes")
            self.assertEqual(aff["impacted_surfaces"], [["http", "POST", "/notes/{param}/archive"]])
            chg = _cli(config_path, work, "check", "--changed", "repo.py")
            self.assertEqual(chg["impacted_surfaces"], [["http", "POST", "/notes/{param}/archive"]])

            # forbid_reach on /unsafe MUST fail due to unresolved dynamic call
            config_bad = root / "capcov_bad.toml"
            config_bad.write_text(
                config_text.replace(
                    'forbid_reach = [{ surface = "POST /notes/{id}/archive", target = "store:secrets" }]',
                    'forbid_reach = [{ surface = "GET /unsafe", target = "store:secrets" }]',
                ),
                encoding="utf-8",
            )
            work_bad = root / "work_bad"
            _cli(config_bad, work_bad, "discover")
            _cli(config_bad, work_bad, "observe", "--har", root / "run.har", "--branch-trace", branch_trace)
            rep_bad = _cli(config_bad, work_bad, "gate", status=1)
            self.assertEqual(rep_bad["graph"][1]["failure_kind"], "unresolved-forbid-reach-call")


class Phase4ExampleGoHarAndFlowsTests(unittest.TestCase):
    def test_base_go_har_example_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            config = EXAMPLE / "capcov.toml"
            har = EXAMPLE / "e2e/run.har"
            _cli(config, work, "discover")
            _cli(config, work, "observe", "--har", har)
            exp = _cli(config, work, "explain", "POST /notes/{id}/archive")
            self.assertEqual(exp["findings"][0]["surface"], "POST /notes/{param}/archive")
            self.assertEqual(exp["findings"][0]["cell"], "static_only")
            gate = _cli(config, work, "gate", status=1)
            self.assertEqual(gate["verdict"], "fail")
            self.assertEqual(
                {f["surface"]: f["cell"] for f in gate["findings"]},
                {
                    "GET /notes": "both",
                    "POST /notes": "both",
                    "POST /notes/{param}/archive": "static_only",
                },
            )

    @unittest.skipUnless(shutil.which("go") is not None, "Go toolchain required for --serve build")
    def test_go_har_stateful_serve_journey_vectors_and_noop_bug_catch(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env = {**os.environ, "HOME": str(tmp_path), "GOCACHE": str(tmp_path / "go-cache")}
            work = tmp_path / "work"
            config = EXAMPLE / "capcov-stateful.toml"
            capture_script = tmp_path / "capture.py"
            capture_script.write_text(
                "import json, os, pathlib, urllib.request\n"
                "base = os.environ['CAPCOV_ORIGIN']\n"
                "urllib.request.urlopen(base + '/notes').read()\n"
                "req = urllib.request.Request(base + '/notes', data=json.dumps({'title': 'obs'}).encode(), headers={'Content-Type': 'application/json'}, method='POST')\n"
                "created = json.loads(urllib.request.urlopen(req).read())\n"
                "urllib.request.urlopen(urllib.request.Request(base + '/notes/' + created['id'] + '/archive', method='POST')).read()\n"
                "har = {'log': {'entries': [\n"
                "  {'request': {'method': 'GET', 'url': base + '/notes'}, 'response': {'status': 200}},\n"
                "  {'request': {'method': 'POST', 'url': base + '/notes'}, 'response': {'status': 201}},\n"
                "  {'request': {'method': 'POST', 'url': base + '/notes/' + created['id'] + '/archive'}, 'response': {'status': 200}},\n"
                "]}}\n"
                "pathlib.Path(os.environ['CAPCOV_HAR']).write_text(json.dumps(har))\n",
                encoding="utf-8",
            )
            # Run with GOCACHE/HOME set in subprocess environment
            for cmd_args, expected_rc in [
                (["--config", str(config), "--work", str(work), "discover"], 0),
                (["--config", str(config), "--work", str(work), "observe", "--serve", "--capture", sys.executable, str(capture_script)], 0),
                (["--config", str(config), "--work", str(work), "replay", "--serve"], 0),
                (["--config", str(config), "--work", str(work), "gate"], 0),
            ]:
                proc = subprocess.run([sys.executable, "-m", "capcov", *cmd_args], capture_output=True, cwd=HERE, env=env)
                self.assertEqual(proc.returncode, expected_rc, proc.stderr.decode())
                out = json.loads(proc.stdout)
            self.assertEqual(out["verdict"], "pass")
            self.assertEqual(out["replay"]["journeys"][0]["verdict"], "pass")

            # Introduce a 200 OK no-op mutation bug in a copied target dir and verify replay --serve catches it!
            buggy = tmp_path / "buggy"
            shutil.copytree(EXAMPLE, buggy, copy_function=shutil.copyfile)
            for item in [buggy, *buggy.rglob("*")]:
                item.chmod(0o700 if item.is_dir() else 0o600)
            main_go = buggy / "main.go"
            main_go.write_text(
                main_go.read_text().replace("notes[i].Archived = true", "// BUG: noop"),
                encoding="utf-8",
            )
            work_bug = tmp_path / "work_bug"
            for cmd_args, expected_rc in [
                (["--config", str(config), "--target", str(buggy), "--work", str(work_bug), "discover"], 0),
                (["--config", str(config), "--target", str(buggy), "--work", str(work_bug), "replay", "--serve"], 1),
            ]:
                proc = subprocess.run([sys.executable, "-m", "capcov", *cmd_args], capture_output=True, cwd=HERE, env=env)
                self.assertEqual(proc.returncode, expected_rc, proc.stderr.decode())
                bug_rep = json.loads(proc.stdout)
            self.assertEqual(bug_rep["verdict"], "fail")
            self.assertEqual(bug_rep["journeys"][0]["steps"][2]["outcome_tag"], "fail")

    def test_efsm_flows_plan_execute_and_unreachable_transition_blocks_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "app.py").write_text('def route(p, fn): pass\ndef h(): pass\nroute("GET /notes", h)\n', encoding="utf-8")

            config_path = root / "capcov.toml"
            config_path.write_text(
                '[capcov]\nsource = "src"\n'
                '[[adapters]]\nname = "py"\nlanguage = "python"\nglobs = ["*.py"]\nsuffixes = [".py"]\n'
                'query = """(call function: (identifier) @f (#eq? @f "route") arguments: (argument_list (string) @path . (identifier) @handler)) @route"""\n'
                '[observe]\norigin = "http://127.0.0.1:8080"\ncomplete = true\n'
                '[flows]\ninitial_facts = []\n'
                '[[flows.transitions]]\nname = "reachable"\npreconditions = []\nadd = ["done"]\nremove = []\nstep = { method = "GET", path = "/notes", status = 200 }\n'
                '[[flows.transitions]]\nname = "unreachable"\npreconditions = ["impossible_guard"]\nadd = []\nremove = []\nstep = { method = "GET", path = "/notes", status = 200 }\n',
                encoding="utf-8",
            )
            plan_out = root / "plan.json"
            plan = _cli(config_path, None, "flows", "--out", plan_out)
            self.assertTrue(plan_out.is_file())
            self.assertEqual(plan["covered_transitions"], ["reachable"])
            self.assertEqual(plan["unreachable_transitions"], ["unreachable"])
            self.assertEqual(plan["unresolved"], [["unreachable-efsm-transition", "unreachable", None]])

            # Executing replay + gate with unreachable EFSM transition blocks gate!
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def do_GET(self):
                    self.send_response(200)
                    self.end_headers()

            with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as srv:
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    port = srv.server_address[1]
                    har_bytes = evidence.canonical({
                        "log": {"entries": [{"request": {"method": "GET", "url": f"http://127.0.0.1:{port}/notes"}, "response": {"status": 200}}]}
                    })
                    src_sha, _ = evidence.snapshot(src, ["*.py"])
                    config_path.write_text(
                        config_path.read_text().replace(
                            'origin = "http://127.0.0.1:8080"\ncomplete = true',
                            f'origin = "http://127.0.0.1:{port}"\ncomplete = true\n'
                            f'recorded_sha256 = "{evidence.digest(har_bytes)}"\n'
                            f'recorded_source_sha256 = "{src_sha}"',
                        ),
                        encoding="utf-8",
                    )
                    (root / "run.har").write_bytes(har_bytes)
                    work = root / "work"
                    _cli(config_path, work, "discover")
                    _cli(config_path, work, "observe", "--har", root / "run.har")
                    _cli(config_path, work, "replay", status=1)
                    gate = _cli(config_path, work, "gate", status=1)
                    self.assertIn(["unreachable-efsm-transition", "unreachable", None], gate["unresolved"])
                finally:
                    srv.shutdown()


class Phase5To7DifferentialFaultsAndSpecTests(unittest.TestCase):
    def test_differential_porting_record_diff_regression_and_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inc_dir = root / "inc"
            cand_dir = root / "cand"
            inc_dir.mkdir()
            cand_dir.mkdir()
            src_code = 'def route(p, fn): pass\ndef get_notes(): pass\ndef archive(): pass\nroute("GET /notes", get_notes)\nroute("POST /notes/{id}/archive", archive)\n'
            (inc_dir / "app.py").write_text(src_code, encoding="utf-8")
            (cand_dir / "app.py").write_text(src_code, encoding="utf-8")

            state = {"regression": True, "fixed_missing": True}

            class PortServer(BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def do_GET(self):
                    code = 500 if state["regression"] else 200
                    body = b'{"ok":true}' if code == 200 else b'{"ok":false}'
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                def do_POST(self):
                    # Incumbent returns buggy 200 on missing; candidate returns fixed 404
                    code = 404 if state["fixed_missing"] else 200
                    self.send_response(code)
                    self.end_headers()

            with ThreadingHTTPServer(("127.0.0.1", 0), PortServer) as srv:
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    port = srv.server_address[1]
                    har_bytes = evidence.canonical({
                        "log": {"entries": [
                            {"request": {"method": "GET", "url": f"http://127.0.0.1:{port}/notes"}, "response": {"status": 200}},
                            {"request": {"method": "POST", "url": f"http://127.0.0.1:{port}/notes/1/archive"}, "response": {"status": 200}},
                        ]}
                    })
                    (root / "run.har").write_bytes(har_bytes)
                    inc_sha, _ = evidence.snapshot(inc_dir, ["*.py"])

                    base_toml = (
                        '[capcov]\nsource = "."\n'
                        '[[adapters]]\nname = "py"\nlanguage = "python"\nglobs = ["*.py"]\nsuffixes = [".py"]\n'
                        'query = """(call function: (identifier) @f (#eq? @f "route") arguments: (argument_list (string) @path . (identifier) @handler)) @route"""\n'
                        '[observe]\n'
                        f'origin = "http://127.0.0.1:{port}"\ncomplete = true\n'
                        f'recorded_sha256 = "{evidence.digest(har_bytes)}"\n'
                        f'recorded_source_sha256 = "{inc_sha}"\n'
                        '[replay.journeys.list-ok]\n'
                        'steps = [{ method = "GET", path = "/notes", status = 200, json = { "/ok" = true } }]\n'
                    )
                    # Incumbent expects 200 on missing note (buggy), candidate checks 404 (fixed)
                    inc_cfg = inc_dir / "capcov.toml"
                    inc_cfg.write_text(
                        base_toml + '[vectors.archive-missing]\nmethod = "POST"\npath = "/notes/missing/archive"\nstatus = 200\n',
                        encoding="utf-8",
                    )
                    state["regression"] = False
                    state["fixed_missing"] = False
                    inc_work = root / "inc_work"
                    _cli(inc_cfg, inc_work, "discover")
                    _cli(inc_cfg, inc_work, "observe", "--har", root / "run.har")
                    _cli(inc_cfg, inc_work, "replay")
                    exp_path = root / "expectations.json"
                    _cli(inc_cfg, inc_work, "record", "--out", exp_path)
                    exp_sha = evidence.digest(exp_path.read_bytes())

                    # Candidate has regression (GET /notes -> 500) AND bug fix (archive-missing -> 404)
                    shutil.copy2(exp_path, cand_dir / "expectations.json")
                    cand_cfg = cand_dir / "capcov.toml"
                    cand_cfg.write_text(
                        base_toml
                        + '[vectors.archive-missing]\nmethod = "POST"\npath = "/notes/missing/archive"\nstatus = 404\n'
                        + f'[expectations]\npath = "expectations.json"\nsha256 = "{exp_sha}"\n',
                        encoding="utf-8",
                    )
                    state["regression"] = True
                    state["fixed_missing"] = True
                    cand_work1 = root / "cand_work1"
                    _cli(cand_cfg, cand_work1, "discover")
                    _cli(cand_cfg, cand_work1, "observe", "--har", root / "run.har")
                    _cli(cand_cfg, cand_work1, "replay", status=1)
                    gate1 = _cli(cand_cfg, cand_work1, "gate", status=1)
                    self.assertEqual(gate1["verdict"], "fail")

                    diff_rep = _cli(None, None, "diff", inc_work, cand_work1)
                    self.assertEqual([d["journey"] for d in diff_rep["journey_deltas"]], ["list-ok"])
                    self.assertEqual([d["vector"] for d in diff_rep["vector_deltas"]], ["archive-missing"])

                    # Repair regression and record intentional override for the bug fix -> gate passes!
                    state["regression"] = False
                    cand_cfg.write_text(
                        cand_cfg.read_text()
                        + '\n[[expectations.overrides]]\nkind = "vector"\nkey = "archive-missing"\n'
                        + 'incumbent = "pass"\nexpected = "fail"\n'
                        + 'reason = "Fixed incumbent 200-on-missing bug to 404"\n',
                        encoding="utf-8",
                    )
                    cand_work2 = root / "cand_work2"
                    _cli(cand_cfg, cand_work2, "discover")
                    _cli(cand_cfg, cand_work2, "observe", "--har", root / "run.har")
                    _cli(cand_cfg, cand_work2, "replay")
                    gate2 = _cli(cand_cfg, cand_work2, "gate", status=0)
                    self.assertEqual(gate2["verdict"], "pass")
                finally:
                    srv.shutdown()

    def test_faults_qualification_naive_unsettled_and_idempotent_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('def route(p, fn): pass\ndef create(): pass\nroute("POST /items", create)\n', encoding="utf-8")
            mode = {"idempotent": False}
            store_state = {"effects": {}, "records": {}}
            lock = threading.Lock()

            class FaultSrv(BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def do_GET(self):
                    if self.path == "/_probe":
                        with lock:
                            payload = evidence.canonical(store_state)
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                def do_POST(self):
                    if self.path == "/_reset":
                        with lock:
                            store_state["effects"].clear()
                            store_state["records"].clear()
                        self.send_response(200)
                        self.end_headers()
                        return
                    eid = self.headers.get("X-CapCov-Effect-Id", "e1")
                    idem = self.headers.get("Idempotency-Key", "")
                    with lock:
                        if mode["idempotent"] and idem and idem in store_state["records"]:
                            pass
                        else:
                            store_state["effects"][eid] = store_state["effects"].get(eid, 0) + 1
                            if idem:
                                store_state["records"][idem] = "ok"
                    self.send_response(201)
                    self.end_headers()

            with ThreadingHTTPServer(("127.0.0.1", 0), FaultSrv) as srv:
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    port = srv.server_address[1]
                    har_bytes = evidence.canonical({
                        "log": {"entries": [{"request": {"method": "POST", "url": f"http://127.0.0.1:{port}/items"}, "response": {"status": 201}}]}
                    })
                    (root / "run.har").write_bytes(har_bytes)
                    src_sha, _ = evidence.snapshot(root, ["*.py"])
                    cfg_base = (
                        '[capcov]\nsource = "."\n'
                        '[[adapters]]\nname = "py"\nlanguage = "python"\nglobs = ["*.py"]\nsuffixes = [".py"]\n'
                        'query = """(call function: (identifier) @f (#eq? @f "route") arguments: (argument_list (string) @path . (identifier) @handler)) @route"""\n'
                        f'[observe]\norigin = "http://127.0.0.1:{port}"\ncomplete = true\n'
                        f'recorded_sha256 = "{evidence.digest(har_bytes)}"\nrecorded_source_sha256 = "{src_sha}"\n'
                        '[faults]\nmax_schedules = 5\ninject = ["timeout", "http_503", "crash_before", "crash_after"]\n'
                        'timeout_seconds = 0.2\nreset_path = "/_reset"\n'
                        'stores = [{ name = "primary", probe_path = "/_probe" }]\n'
                    )
                    cfg_naive = root / "naive.toml"
                    cfg_naive.write_text(
                        cfg_base + 'ops = [{ name = "create", method = "POST", path = "/items", idempotency_header = "Idempotency-Key", retry = true }]\n',
                        encoding="utf-8",
                    )
                    w1 = root / "w1"
                    _cli(cfg_naive, w1, "discover")
                    _cli(cfg_naive, w1, "observe", "--har", root / "run.har")
                    f_naive = _cli(cfg_naive, w1, "faults", status=1)
                    self.assertIn("effect_applied_twice", {s["failure_kind"] for s in f_naive["schedules"]})

                    # Unsettled history (retry = false) -> unresolved!
                    cfg_unsettled = root / "unsettled.toml"
                    cfg_unsettled.write_text(
                        cfg_base + 'ops = [{ name = "create", method = "POST", path = "/items", idempotency_header = "Idempotency-Key", retry = false }]\n',
                        encoding="utf-8",
                    )
                    w2 = root / "w2"
                    _cli(cfg_unsettled, w2, "discover")
                    _cli(cfg_unsettled, w2, "observe", "--har", root / "run.har")
                    f_uns = _cli(cfg_unsettled, w2, "faults", status=1)
                    self.assertFalse(f_uns["complete"])
                    self.assertIn("pending_operation_unresolved", {s["failure_kind"] for s in f_uns["schedules"]})

                    # Idempotent server -> passes across all schedules and gate passes!
                    mode["idempotent"] = True
                    w3 = root / "w3"
                    _cli(cfg_naive, w3, "discover")
                    _cli(cfg_naive, w3, "observe", "--har", root / "run.har")
                    f_ok = _cli(cfg_naive, w3, "faults", status=0)
                    self.assertEqual(f_ok["verdict"], "pass")
                    gate_ok = _cli(cfg_naive, w3, "gate", status=0)
                    self.assertEqual(gate_ok["verdict"], "pass")
                finally:
                    srv.shutdown()

    def test_openspec_foda_profiles_and_three_tier_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "openspec").mkdir(parents=True)
            (src / "app.py").write_text(
                'def route(p, fn): pass\ndef list_notes(): pass\ndef archive_note(): pass\n'
                'route("GET /notes", list_notes)\nroute("POST /notes/{id}/archive", archive_note)\n',
                encoding="utf-8",
            )
            (src / "openspec" / "spec.md").write_text(
                "# Notes\n### Requirement: list-notes\n#### Scenario: basic\nCalls `GET /notes`.\n"
                "### Requirement: archive-note\n#### Scenario: archive\nCalls `POST /notes/{id}/archive`.\n",
                encoding="utf-8",
            )
            script = root / "junit_runner.py"
            script.write_text(
                "import os, pathlib\n"
                "pathlib.Path(os.environ['CAPCOV_JUNIT']).write_text('<testsuite><testcase classname=\"t\" name=\"ok\"/></testsuite>')\n",
                encoding="utf-8",
            )
            har_min = evidence.canonical({
                "log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:8080/notes"}, "response": {"status": 200}}]}
            })
            (root / "min.har").write_bytes(har_min)
            src_sha, _ = evidence.snapshot(src, ["*.py", "openspec/**/spec.md", "openspec/spec.md"])

            cfg_path = root / "capcov.toml"
            cfg_path.write_text(
                '[capcov]\nsource = "src"\n'
                '[[adapters]]\nname = "py"\nlanguage = "python"\nglobs = ["*.py"]\nsuffixes = [".py"]\n'
                'query = """(call function: (identifier) @f (#eq? @f "route") arguments: (argument_list (string) @path . (identifier) @handler)) @route"""\n'
                '[contract.openspec]\nroot = "openspec"\n'
                '[observe]\norigin = "http://127.0.0.1:8080"\ncomplete = true\n'
                f'recorded_sha256 = "{evidence.digest(har_min)}"\nrecorded_source_sha256 = "{src_sha}"\n'
                '[outcomes]\n'
                f'command = [{json.dumps(sys.executable)}, {json.dumps(str(script))}]\n'
                'required = { smoke = ["t::ok"] }\n'
                '[features]\n'
                'active = "minimal"\n'
                'mandatory = ["core"]\n'
                'optional = ["archive"]\n'
                'alt = [["storage", ["memory", "sqlite"]]]\n'
                '[features.profiles.minimal]\nselected = ["core", "memory"]\n'
                '[features.profiles.bad]\nselected = ["core", "memory", "sqlite"]\n'
                '[features.surfaces]\n"POST /notes/{id}/archive" = ["archive"]\n'
                '[[claims]]\nid = "c-list"\ntier = "confirmed"\nsurface = "GET /notes"\nchecks = ["outcome:smoke"]\nwaived = false\n'
                '[[claims]]\nid = "c-arch"\ntier = "gap"\nsurface = "POST /notes/{id}/archive"\nwaived = false\n',
                encoding="utf-8",
            )

            # Invalid FODA profile rejected with operational failure status=2
            bad_err = _cli(cfg_path, root / "w_bad", "discover", profile="bad", status=2)
            self.assertIn("alt", bad_err["operational_failure"])

            # Valid minimal profile scopes out archive route & its unwaived gap claim!
            work = root / "w_min"
            _cli(cfg_path, work, "discover", profile="minimal")
            _cli(cfg_path, work, "observe", "--har", root / "min.har")
            _cli(cfg_path, work, "outcomes")
            gate = _cli(cfg_path, work, "gate", status=0)
            self.assertEqual(gate["verdict"], "pass")
            self.assertEqual(gate["scoped_out_surfaces"], [["http", "POST", "/notes/{param}/archive"]])
            self.assertEqual([f["surface"] for f in gate["findings"]], ["GET /notes"])
            self.assertEqual(gate["claims"][0]["verdict"], "pass")

    def test_external_static_and_contract_plugins_and_operational_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "app.py").write_text("# plugin scanned\n", encoding="utf-8")
            src_sha, _ = evidence.snapshot(src, ["*.py"])

            static_plug = root / "plug_static.py"
            static_plug.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "req = json.load(sys.stdin)\n"
                "out = {\n"
                "  'format': 'capcov-evidence/v2',\n"
                "  'producer': req['producer'],\n"
                "  'binding': req['binding'],\n"
                "  'facts': [{'rel': 'static_surface', 'args': [['http', 'GET', '/health'], 'h', 'app.py', 1]}],\n"
                "  'closed': [{'rel': 'static_surface', 'scope_args': req['scope_args'], 'predicate': 'static-inventory/v2'}],\n"
                "  'unresolved': [],\n"
                "}\n"
                "sys.stdout.write(json.dumps(out))\n",
                encoding="utf-8",
            )
            static_plug.chmod(0o700)

            contract_plug = root / "plug_contract.py"
            contract_plug.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "req = json.load(sys.stdin)\n"
                "out = {\n"
                "  'format': 'capcov-evidence/v2',\n"
                "  'producer': req['producer'],\n"
                "  'binding': req['binding'],\n"
                "  'facts': [{'rel': 'declared_surface', 'args': [['http', 'GET', '/health'], 'api.json', '/paths/~1health/get']}],\n"
                "  'closed': [{'rel': 'declared_surface', 'scope_args': req['scope_args'], 'predicate': 'openapi-inventory/v2'}],\n"
                "  'unresolved': [],\n"
                "}\n"
                "sys.stdout.write(json.dumps(out))\n",
                encoding="utf-8",
            )
            contract_plug.chmod(0o700)

            har_bytes = evidence.canonical({
                "log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:8080/health"}, "response": {"status": 200}}]}
            })
            (root / "run.har").write_bytes(har_bytes)

            cfg_path = root / "capcov.toml"
            cfg_path.write_text(
                '[capcov]\nsource = "src"\nsource_patterns = ["*.py"]\n'
                '[plugins.static]\nname = "ext-static"\nversion = "1.0.0"\npath = "plug_static.py"\n'
                f'sha256 = "{evidence.digest(static_plug.read_bytes())}"\n'
                '[plugins.contract]\nname = "ext-contract"\nversion = "1.0.0"\npath = "plug_contract.py"\n'
                f'sha256 = "{evidence.digest(contract_plug.read_bytes())}"\n'
                '[contract]\n'
                '[observe]\norigin = "http://127.0.0.1:8080"\ncomplete = true\n'
                f'recorded_sha256 = "{evidence.digest(har_bytes)}"\nrecorded_source_sha256 = "{src_sha}"\n',
                encoding="utf-8",
            )
            work = root / "work"
            _cli(cfg_path, work, "discover")
            _cli(cfg_path, work, "observe", "--har", root / "run.har")
            gate = _cli(cfg_path, work, "gate", status=0)
            self.assertEqual(gate["verdict"], "pass")
            self.assertEqual(gate["findings"][0]["statuses"], ["present", "present", "present"])

            # Tampered observe.json -> operational failure status 2
            obs_file = work / "observe.json"
            tampered = evidence.parse(obs_file.read_bytes())
            tampered["facts"] = []
            evidence.write_canonical(obs_file, tampered)
            self.assertIn("authentication failed", _cli(cfg_path, work, "gate", status=2)["operational_failure"])

            # Symlinked config -> operational failure status 2
            sym_cfg = root / "sym.toml"
            sym_cfg.symlink_to(cfg_path)
            self.assertIn("symlink", _cli(sym_cfg, work, "check", status=2)["operational_failure"])


if __name__ == "__main__":
    unittest.main()
