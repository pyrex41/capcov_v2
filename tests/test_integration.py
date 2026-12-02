from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread
import unittest

from capcov import evidence
from capcov.worker import Worker, WorkerFailure

HERE = Path(__file__).resolve().parents[1]
EXAMPLE = HERE / "examples/go-har"


class Pipeline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.example = Path(temp.name) / "example"
        shutil.copytree(EXAMPLE, self.example, copy_function=shutil.copyfile)
        for directory in [self.example, *self.example.rglob("*/")]:
            directory.chmod(0o700)
        self.work = Path(temp.name) / "run"
        self.config = self.example / "capcov.toml"
        self.har = self.example / "e2e/run.har"

    def cli(self, *command, status=0, work=None):
        run = subprocess.run(
            [sys.executable, "-m", "capcov", "--config", str(self.config),
             "--work", str(work or self.work), *map(str, command)],
            capture_output=True, cwd=HERE,
        )
        self.assertEqual(run.returncode, status, run.stderr.decode())
        return json.loads(run.stderr.splitlines()[-1] if status == 2 else run.stdout)

    def prepare(self, *, work=None):
        self.cli("discover", work=work)
        self.cli("observe", "--har", self.har, work=work)

    def rewrite_har(self, entries):
        old = self.har.read_bytes()
        new = evidence.canonical({"log": {"entries": entries}})
        self.har.write_bytes(new)
        self.config.write_text(self.config.read_text().replace(
            hashlib.sha256(old).hexdigest(), hashlib.sha256(new).hexdigest()))

    @staticmethod
    def request(method, path):
        return {"request": {"method": method, "url": "http://127.0.0.1:18431" + path},
                "response": {"status": 200}}

    def add_policy(self, text):
        with self.config.open("a") as config:
            config.write(text)

    def bind_sources(self, *files, patterns=("*.go", "go.mod")):
        snapshot, _ = evidence.snapshot(self.example, patterns, files)
        self.config.write_text(re.sub(
            r'recorded_source_sha256 = "[^"]+"', f'recorded_source_sha256 = "{snapshot}"',
            self.config.read_text(),
        ))

    def openapi(self, paths):
        name = "api.json"
        (self.example / name).write_bytes(evidence.canonical({"openapi": "3.1.0", "paths": paths}))
        self.add_policy('\n[contract.openapi]\ndocument = "api.json"\nprefix = "/notes"\n')
        self.bind_sources(name)
        return self.example / name

    def test_openapi_parity_and_explain_both_spellings(self):
        document = self.openapi({
            "/": {"get": {}, "post": {}},
            "/{note_id}/archive": {"post": {"responses": {"200": {"$ref": "#/components/responses/OK"}}}},
        })
        go = self.example / "main.go"
        go.write_text(go.read_text().replace('"/notes"', '"/notes/"').replace(' /notes"', ' /notes/"'))
        self.bind_sources(document.name)
        self.rewrite_har([self.request("GET", "/notes/"), self.request("POST", "/notes/"),
                          self.request("POST", "/notes/12/archive")])
        self.prepare()
        report = self.cli("gate")
        witness, = report["coverage_evidence"]["contract"]["completeness_witnesses"]
        self.assertEqual(witness["scope_args"], [
            report["binding"]["source_sha256"], report["binding"]["policy_sha256"],
        ])
        left = self.cli("explain", "POST /notes/{note_id}/archive")
        right = self.cli("explain", "POST /notes/{id}/archive")
        self.assertEqual(left, right)
        row, = left["findings"]
        self.assertEqual(row["surface"], "POST /notes/{param}/archive")
        self.assertEqual(row["declared"]["support"][0], [
            ["POST", "/notes/{note_id}/archive"], "api.json", "/paths/~1{note_id}~1archive/post",
        ])
        self.assertEqual(row["discovered"]["support"][0][0][1], "/notes/{id}/archive")
        document.write_bytes(document.read_bytes() + b"\n")
        self.assertIn("snapshot", self.cli("gate", status=2)["operational_failure"])

    def test_openapi_missing_dimensions_and_exact_exemptions(self):
        self.config.write_text('targets = ["GET /notes/future"]\n' + self.config.read_text())
        self.openapi({"/{note}/show": {"get": {}}, "/{id}/archive": {"post": {}}})
        self.rewrite_har([self.request("GET", "/notes"), self.request("POST", "/notes"),
                          self.request("GET", "/notes/42/show")])
        self.prepare()
        findings = {row["surface"]: row for row in self.cli("gate", status=1)["findings"]}
        expected = {
            "GET /notes": ["absent", "present", "present"],
            "POST /notes": ["absent", "present", "present"],
            "GET /notes/{param}/show": ["present", "absent", "present"],
            "POST /notes/{param}/archive": ["present", "present", "absent"],
            "GET /notes/future": ["absent"] * 3,
        }
        for name, statuses in expected.items():
            self.assertEqual([findings[name][field]["status"]
                              for field in ("declared", "discovered", "exercised")], statuses)
            self.add_policy(f'''
[[contract.exemptions]]
surface = {json.dumps(name)}
declared = {json.dumps(statuses[0])}
discovered = {json.dumps(statuses[1])}
exercised = {json.dumps(statuses[2])}
reason = "Fixture parity gap"
''')
        other = self.work.with_name("exempt")
        self.prepare(work=other)
        self.cli("gate", work=other)
        self.rewrite_har([self.request("GET", "/notes"), self.request("POST", "/notes"),
                          self.request("GET", "/notes/42/show"), self.request("POST", "/notes/42/archive")])
        other = self.work.with_name("obsolete")
        self.prepare(work=other)
        report = self.cli("gate", work=other, status=1)
        self.assertEqual(report["obsolete_exemptions"][0][0], ["POST", "/notes/{param}/archive"])

    def test_openapi_literal_priority_and_ambiguity(self):
        self.openapi({
            "/{id}/active": {"get": {}}, "/latest/{state}": {"get": {}}, "/latest/active": {"get": {}},
        })
        self.rewrite_har([self.request("GET", "/notes/latest/active")])
        self.prepare()
        report = self.cli("gate", status=1)
        self.assertEqual(report["unresolved"], [])
        literal, = self.cli("explain", "GET /notes/latest/active")["findings"]
        self.assertEqual(literal["exercised"]["status"], "present")
        document = self.example / "api.json"
        spec = evidence.parse(document.read_bytes())
        del spec["paths"]["/latest/active"]
        document.write_bytes(evidence.canonical(spec))
        self.bind_sources(document.name)
        other = self.work.with_name("ambiguous")
        self.prepare(work=other)
        report = self.cli("gate", work=other, status=1)
        self.assertIn(["ambiguous-route-match", ["GET", "/notes/latest/active"]], report["unresolved"])
        template, = self.cli("explain", "GET /notes/{id}/active", work=other)["findings"]
        self.assertEqual(template["exercised"]["status"], "unknown")

    def test_openapi_refs_syntax_empty_and_duplicate_shapes(self):
        document = self.openapi({
            "/{id}/archive": {"post": {}},
            "/reference": {"$ref": "#/components/pathItems/ref"},
            "/partial-{id}": {"get": {}},
        })
        self.prepare()
        report = self.cli("gate", status=1)
        self.assertEqual({row[0] for row in report["unresolved"]}, {
            "unresolved-path-item-reference", "unsupported-openapi-route",
        })
        row, = self.cli("explain", "GET /notes")["findings"]
        self.assertEqual(row["declared"]["status"], "unknown")

        for name, paths, diagnostic in [
            ("empty", {}, "empty-openapi-inventory"),
            ("duplicate", {"/{id}": {"get": {}}, "/{alias}": {"get": {}}}, "duplicate OpenAPI"),
            ("malformed", {"/broken": {"get": []}}, "invalid OpenAPI operation"),
        ]:
            with self.subTest(name=name):
                document.write_bytes(evidence.canonical({"openapi": "3.0.3", "paths": paths}))
                self.bind_sources(document.name)
                other = self.work.with_name(name)
                if name == "empty":
                    self.prepare(work=other)
                    self.assertIn(diagnostic, [row[0] for row in self.cli("gate", work=other, status=1)["unresolved"]])
                else:
                    self.assertIn(diagnostic, self.cli("discover", work=other, status=2)["operational_failure"])

    def test_openapi_requires_migration_of_two_way_exemptions(self):
        self.add_policy('''
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Old exemption"
''')
        self.openapi({"/": {"get": {}}})
        self.assertIn("migrate two-way exemptions", self.cli("discover", status=2)["operational_failure"])

    def test_sqlite_archive_replay(self):
        database = self.example / "notes.sqlite3"
        db_uri = database.as_uri()

        class Archive(BaseHTTPRequestHandler):
            update = True
            requests = 0

            def do_POST(self):
                Archive.requests += 1
                if self.update:
                    with closing(sqlite3.connect(db_uri, uri=True)) as db, db:
                        db.execute("UPDATE notes SET archived = 1 WHERE id = 1")
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Archive)
        thread = Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        port = str(server.server_port)
        original = self.har.read_bytes()
        updated = original.replace(b"18431", port.encode())
        self.har.write_bytes(updated)
        self.config.write_text(self.config.read_text().replace("18431", port).replace(
            evidence.digest(original), evidence.digest(updated),
        ))
        self.add_policy('''
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Archive is independently exercised by replay."

[replay.cases.archive]
method = "POST"
path = "/notes/1/archive"
status = 200

[[replay.cases.archive.sqlite]]
database = "notes.sqlite3"
table = "notes"
key = { id = 1 }
column = "archived"
before = { value = 0 }
after = { value = 1 }

[[replay.cases.archive.sqlite]]
database = "notes.sqlite3"
table = "notes"
key = { id = 99 }
column = "archived"
before = { absent = true }
after = { absent = true }

[[replay.cases.archive.sqlite]]
database = "notes.sqlite3"
table = "notes"
key = { id = 1 }
column = "annotation"
before = { null = true }
after = { null = true }
''')
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE notes (id INTEGER, archived INTEGER, annotation TEXT, private TEXT)")
            db.execute("INSERT INTO notes VALUES (1, 0, NULL, 'unselected fixture data')")
        self.prepare()
        self.assertEqual(self.cli("replay")["verdict"], "pass")
        self.cli("gate")
        self.assertNotIn(b"unselected fixture data", (self.work / "replay.json").read_bytes())

        Archive.update = False
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("UPDATE notes SET archived = 0")
        other = self.work.with_name("regressed")
        self.prepare(work=other)
        self.cli("replay", work=other, status=1)
        row, = self.cli("gate", work=other, status=1)["replay"]["findings"]
        self.assertTrue(row["checks"][0]["match"])
        self.assertFalse(row["checks"][2]["match"])
        self.assertEqual(row["checks"][2]["observed"], {"value": 0})

        for scenario, sql, observed in [
            ("withheld", "UPDATE notes SET archived = 1", {"value": 1}),
            ("duplicate", "INSERT INTO notes SELECT * FROM notes", {"unresolved": "SQLite lookup matched multiple rows"}),
        ]:
            with self.subTest(scenario=scenario):
                with closing(sqlite3.connect(database)) as db, db:
                    db.execute(sql)
                other = self.work.with_name(scenario)
                self.prepare(work=other)
                row, = self.cli("replay", work=other, status=1)["findings"]
                self.assertIn("withheld", row["reason"])
                self.assertEqual(row["checks"][0]["observed"], observed)
                self.assertTrue(all(check["phase"] == "before" for check in row["checks"]))
        self.assertEqual(Archive.requests, 2)

    def test_environment_recovery(self):
        source = self.example / "routes.py"
        settings = self.example / "settings.json"
        program = '''def fast(): pass
def slow(): pass
REGISTRY = {"fast": fast, "slow": slow}

def handle():
    return REGISTRY[settings["mode"]]()

def worker():
    return REGISTRY[settings["mode"]]()

register(get, "/env", handle)
'''
        source.write_text(program)
        self.add_policy("""
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Unexercised archive"

[[adapters]]
name = "treesitter-routes"
language = "python"
globs = ["*.py"]
suffixes = [".py"]
query = '''
(call
  function: (identifier) @register
  arguments: (argument_list (identifier) @method . (string) @path . (identifier) @handler)
  (#eq? @register "register")) @route
'''
candidate_query = '''
(call function: (identifier) @register (#eq? @register "register")) @route
'''

[[environment.python]]
file = "routes.py"
config = "settings.json"
variable = "settings"
caller = "handle"

[[environment.python]]
file = "routes.py"
config = "settings.json"
variable = "settings"
caller = "worker"
""")
        self.rewrite_har([self.request("GET", "/notes"), self.request("POST", "/notes"),
                          self.request("GET", "/env")])
        for scenario, data, text, reason in [
            ("fast", {"mode": "fast"}, program, None),
            ("slow", {"mode": "slow"}, program, None),
            ("unknown", {"mode": "other"}, program, "no registry target"),
            ("missing", {}, program, "config key is missing"),
            ("unsupported", {"mode": "fast"}, program.replace('settings["mode"]', 'settings.get("mode")'),
             "unsupported registry selector"),
            ("mutated", {"mode": "fast"}, program + 'REGISTRY.update({"fast": slow})\n', "mutation or escape"),
            ("shadowed", {"mode": "fast"}, program.replace("def handle():", "def handle(REGISTRY):"), "shadowed"),
            ("reassigned", {"mode": "fast"}, program + "REGISTRY = {}\n", "reassigned"),
        ]:
            with self.subTest(scenario=scenario):
                source.write_text(text)
                settings.write_bytes(evidence.canonical(data))
                self.bind_sources(settings.name, patterns=("*.go", "go.mod", "*.py"))
                other = self.work.with_name(scenario)
                self.prepare(work=other)
                report = self.cli("gate", work=other, status=int(reason is not None))
                self.assertEqual(self.cli("check", work=other), report)
                explanation = self.cli("explain", "GET /env", work=other)
                handler, = explanation["findings"][0]["environment"]
                call, = handler["calls"]
                self.assertEqual(handler["caller"], "handle")
                self.assertEqual({target["target"] for target in call["candidates"]}, {"fast", "slow"})
                worker = report["environment"]["findings"][1]
                self.assertEqual(worker["caller"], "worker")
                if reason is None:
                    self.assertEqual(call["target"]["name"], scenario)
                    self.assertEqual(call["selected_value"], scenario)
                    self.assertEqual(worker["calls"][0]["target"]["name"], scenario)
                else:
                    self.assertIn(reason, call["unresolved"])
                for path in (settings, source):
                    previous = path.read_bytes()
                    path.write_bytes(previous + b"\n")
                    self.assertIn("snapshot", self.cli("check", work=other, status=2)["operational_failure"])
                    path.write_bytes(previous)

    def test_reference_example(self):
        self.prepare()
        report = self.cli("check")
        self.assertEqual({f["surface"]: f["cell"] for f in report["findings"]}, {
            "GET /notes": "both", "POST /notes": "both", "POST /notes/{id}/archive": "static_only"
        })
        explained = self.cli("explain", "POST /notes/{id}/archive")["findings"]
        self.assertEqual(len(explained), 1)
        self.assertEqual(explained[0]["static_support"][0][1], "archiveNote")
        self.assertTrue(explained[0]["runtime_complete"])
        self.assertEqual(self.cli("gate", status=1), report)

    def test_replay_detects_a_behavioral_regression_on_a_covered_route(self):
        class Notes(BaseHTTPRequestHandler):
            favorited = False

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(evidence.canonical({"favorited": self.favorited}))

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Notes)
        thread = Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        port = str(server.server_port)
        raw = self.har.read_bytes()
        updated = raw.replace(b"18431", port.encode())
        self.har.write_bytes(updated)
        self.config.write_text(self.config.read_text().replace("18431", port).replace(
            evidence.digest(raw), evidence.digest(updated),
        ) + """
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Archive behavior has its own test."

[replay.cases.anonymous-read]
method = "GET"
path = "/notes"
status = 200
json = {"/favorited" = false}
""")
        self.prepare()
        self.assertEqual(self.cli("gate", status=1)["replay"]["verdict"], "unresolved")
        self.assertEqual(self.cli("replay")["verdict"], "pass")
        self.assertEqual(self.cli("gate")["verdict"], "pass")

        Notes.favorited = True
        other = self.work.with_name("regression")
        self.prepare(work=other)
        self.cli("replay", work=other, status=1)
        self.cli("gate", work=other, status=1)
        report = self.cli("explain", "GET /notes", work=other)
        self.assertEqual(report["findings"][0]["cell"], "both")
        self.assertEqual(report["replay"]["findings"][0]["checks"][1], {
            "field": "json", "pointer": "/favorited", "expected": False,
            "observed": True, "match": False,
        })

    def test_required_outcomes_pass_and_fail_with_fresh_evidence(self):
        runner = self.example / "run-tests.py"
        runner.write_text(
            "import os, pathlib\n"
            "pathlib.Path(os.environ['CAPCOV_JUNIT']).write_text("
            "'<testsuite><testcase classname=\"notes\" name=\"archive\"/></testsuite>')\n"
        )
        with self.config.open("a") as config:
            config.write(f"""
[[exemptions]]
surface = "POST /notes/{{id}}/archive"
cell = "static_only"
reason = "Archive behavior has its own test."

[outcomes]
command = [{json.dumps(sys.executable)}, "run-tests.py"]
required = {{archive = ["notes::archive"]}}
""")
        self.prepare()
        self.assertEqual(self.cli("gate", status=1)["outcomes"]["verdict"], "unresolved")
        self.assertEqual(self.cli("outcomes")["findings"][0]["tests"][0]["status"], "passed")
        self.assertEqual(self.cli("gate")["outcomes"]["verdict"], "pass")

        policy = self.config.read_text()
        self.config.write_text(policy.replace("notes::archive", "notes::missing"))
        other = self.work.with_name("other")
        self.prepare(work=other)
        self.assertEqual(self.cli("outcomes", work=other, status=1)["verdict"], "fail")
        self.assertEqual(
            self.cli("gate", work=other, status=1)["outcomes"]["findings"][0]["tests"][0]["status"],
            "missing",
        )

    def test_mixed_profiles_with_unclassified_registration(self):
        (self.example / "routes.py").write_text(
            'register(get, "/health", health)\nregister(get, dynamic_path, health)\n'
        )
        with self.config.open("a") as config:
            config.write("""
[[adapters]]
name = "treesitter-routes"
language = "python"
globs = ["*.py"]
suffixes = [".py"]
query = '''
(call
  function: (identifier) @register
  arguments: (argument_list (identifier) @method . (string) @path . (identifier) @handler)
  (#eq? @register "register")) @route
'''
candidate_query = '''
(call function: (identifier) @register (#eq? @register "register")) @route
'''
""")
        envelope = self.cli("discover")
        self.assertEqual(envelope["closed"], [])
        self.assertIn(["unclassified-route-call", "routes.py", 2], envelope["unresolved"])
        self.assertIn(
            {"rel": "static_surface", "args": [["GET", "/health"], "health", "routes.py", 1]},
            envelope["facts"],
        )
        self.assertEqual(len(envelope["facts"]), 4)

    def test_scip_resolves_across_files_and_rejects_changed_index(self):
        entry = self.example / "main.go"
        entry.write_text(entry.read_text().replace(
            "func listNotes(", "func oldListNotes(",
        ))
        (self.example / "handlers.go").write_text("package main\n\nfunc listNotes() {}\n")
        snapshot, _ = evidence.snapshot(self.example, ["*.go", "go.mod"])

        def occurrences(file, role):
            lines = (self.example / file).read_text().splitlines()
            return [
                {"range": [line, text.index(name), text.index(name) + len(name)],
                 "symbol": f"scip-go gomod example . notes/{name}().", "symbol_roles": role}
                for line, text in enumerate(lines)
                for name in ("listNotes", "createNote", "archiveNote")
                if name in text and text.lstrip().startswith("func " if role else "route(")
            ]

        index = self.example / "index.scip.json"
        data = evidence.canonical({"documents": [
            {"relative_path": "main.go", "occurrences": occurrences("main.go", 0) + occurrences("main.go", 1)},
            {"relativePath": "handlers.go", "occurrences": occurrences("handlers.go", 1)},
        ]})
        index.write_bytes(data)
        config = re.sub(
            r'recorded_source_sha256 = "[^"]+"',
            f'recorded_source_sha256 = "{snapshot}"',
            self.config.read_text(),
        )
        self.config.write_text(config + f"""
[scip]
path = "index.scip.json"
sha256 = "{evidence.digest(data)}"
source_sha256 = "{snapshot}"
columns = "utf8"
""")
        self.prepare()
        explanation = self.cli("explain", "GET /notes")
        self.assertEqual(explanation["scip"]["unresolved"], [])
        self.assertEqual(
            explanation["findings"][0]["handler_resolution"][0]["definitions"],
            [{"file": "handlers.go", "line": 3, "byte_column": 5}],
        )
        index.write_bytes(data + b"\n")
        self.assertEqual(self.cli("check", status=2)["operational_failure"], "SCIP index digest mismatch")

    def test_four_cells_and_obsolete_exemption(self):
        self.config.write_text('targets = ["GET /neither"]\n' + self.config.read_text() + '''
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Known missing archive scenario"
''')
        self.rewrite_har([self.request("GET", "/notes"), self.request("POST", "/notes/12/archive"),
                          self.request("GET", "/unknown")])
        self.prepare()
        report = self.cli("gate", status=1)
        self.assertEqual({f["surface"]: f["cell"] for f in report["findings"]}, {
            "GET /neither": "neither", "GET /notes": "both", "POST /notes": "static_only",
            "POST /notes/{id}/archive": "both", "GET /unknown": "runtime_only",
        })
        self.assertEqual(report["obsolete_exemptions"][0][0], ["POST", "/notes/{id}/archive"])

    def test_exemption_allows_known_gap(self):
        self.config.write_text(self.config.read_text() + '''
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Known missing archive scenario"
''')
        self.prepare()
        self.assertEqual(self.cli("gate")["verdict"], "pass")

    def test_obsolete_exemption_alone_fails_gate(self):
        self.config.write_text(self.config.read_text() + '''
[[exemptions]]
surface = "POST /notes/{id}/archive"
cell = "static_only"
reason = "Known missing archive scenario"
''')
        self.rewrite_har([self.request("GET", "/notes"), self.request("POST", "/notes"),
                          self.request("POST", "/notes/12/archive")])
        self.prepare()
        result = self.cli("gate", status=1)
        self.assertTrue(all(finding["cell"] == "both" for finding in result["findings"]))
        self.assertEqual(len(result["obsolete_exemptions"]), 1)
        self.assertFalse(result["unresolved"])

    def test_capture_evidence_is_immutable_and_excludes_har_credentials(self):
        entry = self.request("GET", "/notes?token=example-private-token")
        entry["request"]["headers"] = [{"name": "Authorization", "value": "Bearer example-secret"}]
        fresh_har = self.example / "fresh.har"
        fresh_har.write_bytes(evidence.canonical({"log": {"entries": [entry]}}))
        self.cli("discover")
        script = "import os, shutil, sys; shutil.copyfile(sys.argv[1], os.environ['CAPCOV_HAR'])"
        self.cli("observe", "--capture", sys.executable, "-c", script, fresh_har)
        observed = self.work / "observe.json"
        before = observed.read_bytes()
        self.assertNotIn(b"example-private-token", before)
        self.assertNotIn(b"example-secret", before)
        error = self.cli("observe", "--har", self.har, status=2)
        self.assertIn("already published with different bytes", error["operational_failure"])
        self.assertEqual(observed.read_bytes(), before)

    def test_no_runtime_witness(self):
        self.config.write_text(self.config.read_text().replace("complete = true", "complete = false"))
        self.prepare()
        finding, = self.cli("explain", "POST /notes/{id}/archive")["findings"]
        self.assertEqual(finding["cell"], "unresolved")
        self.assertFalse(finding["runtime_complete"])
        self.assertEqual(self.cli("gate", status=1)["verdict"], "fail")

    def test_go_blind_spot_prevents_static_negation(self):
        path = self.example / "main.go"
        path.write_text(path.read_text().replace('route("POST /notes", createNote)', 'route(os.Getenv("PATTERN"), createNote)'))
        old_source, = re.findall(r'recorded_source_sha256 = "([a-f0-9]+)"', self.config.read_text())
        current_source = evidence.snapshot(self.example, ["*.go", "go.mod"])[0]
        self.config.write_text(self.config.read_text().replace(old_source, current_source))
        self.prepare()
        finding, = self.cli("explain", "POST /notes")["findings"]
        self.assertEqual(finding["cell"], "unresolved")
        self.assertFalse(finding["static_complete"])
        self.assertIn("unclassified-route-call", [row[0] for row in self.cli("check")["unresolved"]])

    def test_evidence_is_deterministic_within_run(self):
        self.prepare()
        before = {role: (self.work / f"{role}.json").read_bytes() for role in ("static", "observe")}
        self.prepare()
        self.assertEqual(before, {role: (self.work / f"{role}.json").read_bytes() for role in before})

    def test_tampered_forged_and_mismatched_evidence(self):
        self.prepare()
        observed = self.work / "observe.json"
        original = observed.read_bytes()
        altered = evidence.parse(original)
        altered["facts"] = []
        observed.write_bytes(evidence.canonical(altered) + b"\n")
        self.assertIn("authentication", self.cli("check", status=2)["operational_failure"])

        # Keep the genuine privileged producer fields and substitute an invented credential.
        altered["authentication"] = "a" * 64
        observed.write_bytes(evidence.canonical(altered) + b"\n")
        self.assertIn("authentication", self.cli("check", status=2)["operational_failure"])

        observed.write_bytes(original)
        ticket = evidence.parse((self.work / "run.json").read_bytes())["binding"]
        key = (self.work / "key").read_bytes()
        recorded = evidence.parse(original)
        for field in ("run_id", "source_sha256"):
            wrong = evidence.seal(key, recorded["producer"], {**ticket, field: "a" * 64})
            observed.write_bytes(evidence.canonical(wrong) + b"\n")
            self.assertIn("binding mismatch", self.cli("check", status=2)["operational_failure"])

        observed.write_bytes(original)
        (self.example / "main.go").write_bytes(b"package changed\n")
        self.assertIn("snapshot", self.cli("gate", status=2)["operational_failure"])

    def test_literal_priority_and_template_ambiguity(self):
        go = self.example / "main.go"
        go.write_text(go.read_text().replace('route("GET /notes", listNotes)', '''
            route("GET /notes", listNotes)
            route("GET /notes/{id}", listNotes)
            route("GET /{group}/active", listNotes)
            route("GET /notes/latest", listNotes)
        '''))
        old, = re.findall(r'recorded_source_sha256 = "([a-f0-9]+)"', self.config.read_text())
        current = evidence.snapshot(self.example, ["*.go", "go.mod"])[0]
        self.config.write_text(self.config.read_text().replace(old, current))
        self.rewrite_har([self.request("GET", "/notes/latest"), self.request("GET", "/notes/active")])
        self.prepare()
        report = self.cli("gate", status=1)
        findings = {row["surface"]: row for row in report["findings"]}
        self.assertEqual(findings["GET /notes/latest"]["cell"], "both")
        self.assertEqual(findings["GET /notes/{id}"]["cell"], "unresolved")
        self.assertIn(["ambiguous-route-match", ["GET", "/notes/active"]], report["unresolved"])

    def test_recorded_capture_rejects_another_source(self):
        source = self.example / "main.go"
        source.write_bytes(source.read_bytes() + b"\n// different source\n")
        self.cli("discover")
        error = self.cli("observe", "--har", self.har, status=2)
        self.assertIn("recorded HAR source snapshot mismatch", error["operational_failure"])

    def test_registered_executable_plugin(self):
        path = self.example / "plugin"
        path.write_text(f"#!{sys.executable}\n" + '''
import json
import sys

request = json.load(sys.stdin)
assert "main.go" in request["files"]
assert request["format"] == "capcov-producer/v1"
json.dump({
    "format": "capcov-evidence/v1",
    "producer": request["producer"],
    "binding": request["binding"],
    "facts": [{"rel": "static_surface", "args": [["GET", "/notes"], "listNotes", "main.go", 19]}],
    "closed": [],
    "unresolved": [],
}, sys.stdout)
''')
        self.config.write_text(self.config.read_text() + f'''
[plugins.static]
name = "fixture-plugin"
version = "1.0.0"
path = "plugin"
sha256 = "{hashlib.sha256(path.read_bytes()).hexdigest()}"
''')
        self.prepare()
        finding, = self.cli("explain", "GET /notes")["findings"]
        self.assertEqual(finding["cell"], "both")
        self.assertFalse(finding["static_complete"])
        self.assertEqual(self.cli("gate", status=1)["verdict"], "fail")
        path.write_text(path.read_text() + "\n# changed")
        error = self.cli("discover", status=2)
        self.assertIn("plugin executable digest mismatch", error["operational_failure"])

    def test_source_change_after_capture_prevents_publication(self):
        self.cli("discover")
        source = self.example / "main.go"
        script = ("import os, pathlib, shutil, sys;"
                  "shutil.copyfile(sys.argv[1], os.environ['CAPCOV_HAR']);"
                  "pathlib.Path(sys.argv[2]).write_text('package mutated\\n')")
        report = self.cli("observe", "--capture", sys.executable, "-c", script, self.har, source, status=2)
        self.assertIn("source snapshot mismatch", report["operational_failure"])
        self.assertFalse((self.work / "observe.json").exists())


class Supervision(unittest.TestCase):
    def test_unicode_and_independent_requests(self):
        with Worker() as worker:
            pid = worker.process.pid
            self.assertEqual(worker.request(["echo", 'café 🐊 "別"\n']), 'café 🐊 "別"\n')
            self.assertEqual(worker.request(["echo", ["別", 2]]), ["別", 2])
            self.assertEqual(worker.process.pid, pid)

    def test_timeout_restarts_real_worker(self):
        with Worker() as worker:
            original = worker.process
            os.kill(original.pid, signal.SIGSTOP)
            with self.assertRaisesRegex(WorkerFailure, "timeout"):
                worker.request(["echo", "stopped"], timeout=0.1)
            self.assertIsNotNone(original.poll())
            self.assertEqual(worker.request(["echo", "recovered"]), "recovered")

    def test_inference_exhaustion_restarts_real_worker(self):
        static = ["static", [], [["static_surface", ["source"], "go-query-inventory/v1"]], []]
        runtime = ["observe", [], [["runtime_surface", ["run"], "har-capture-inventory/v1"]], []]
        args = [[["source"], ["run"]], static, runtime, [["GET", "/test"]], []]
        with Worker() as worker:
            original = worker.process
            with self.assertRaisesRegex(WorkerFailure, "inference"):
                worker.request(["judge", 0, *args])
            self.assertIsNotNone(original.poll())
            self.assertEqual(worker.request(["judge", 1000, *args])[1][0][1], "neither")

    def test_worker_rejects_role_and_completeness_violation(self):
        context = [["source"], ["run"]]
        no_runtime = ["observe", [], [], []]
        static_witness = ["static_surface", ["source"], "go-query-inventory/v1"]
        with Worker() as worker:
            against_policy = [
                ("producer role", no_runtime),
                ("evidence rows", ["static", [["runtime_surface", [["GET", "/x"], 200]]], [], []]),
                ("completeness", ["static", [], [static_witness], [["blind", "x", 1]]]),
                ("completeness", ["static", [], [["static_surface", ["other"], "go-query-inventory/v1"]], []]),
            ]
            for reason, invalid_static in against_policy:
                with self.subTest(reason=reason), self.assertRaisesRegex(WorkerFailure, reason):
                    worker.request(["judge", 1000, context, invalid_static, no_runtime, [], []])

    def test_worker_rejects_wrong_contract_authority_and_scope(self):
        static = ["static", [], [], []]
        runtime = ["observe", [], [], []]
        scope = [["source"], ["run"], ["source", "policy"]]
        declaration = ["declared_surface", [["GET", "/x"], "api.json", "/paths/~1x/get"]]
        wrong_witness = ["declared_surface", ["source", "other-policy"], "openapi-path-inventory/v1"]
        with Worker() as worker:
            for role, expected in [
                (["static", [declaration], [], []], "producer role"),
                (["contract", [declaration], [wrong_witness], []], "completeness"),
                (["contract", [["runtime_surface", [["GET", "/x"], 200]]], [], []], "evidence rows"),
            ]:
                with self.subTest(expected=expected), self.assertRaisesRegex(WorkerFailure, expected):
                    worker.request(["judge-parity", 1000, scope, static, runtime, role, [], []])
