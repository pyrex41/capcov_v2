"""Comprehensive unit tests for M3 producers, SCIP normalization, environment recovery, contracts, and outcomes."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from capcov import contract, environment, evidence, outcomes, producers, scip, surfaces
from capcov.worker import Worker


def _go_adapter(**extra):
    base = {
        "name": "treesitter-routes",
        "language": "go",
        "globs": ["*.go", "go.mod"],
        "query": """
        (call_expression
          function: (identifier) @fn (#eq? @fn "route")
          arguments: (argument_list (interpreted_string_literal) @path . (identifier) @handler))
        """,
    }
    base.update(extra)
    return base


class DiscoverStaticTests(unittest.TestCase):
    def test_multi_hop_go_ast_store_and_unresolved_isolation(self):
        files = {
            "go.mod": b"module example\n\ngo 1.22\n",
            "main.go": b"""package main

import (
\t"fmt"
\t"net/http"
)

type Notifier interface {
\tNotify(id string)
}

func route(pattern string, handler http.HandlerFunc) { http.HandleFunc(pattern, handler) }

func main() {
\troute("GET /notes", listNotes)
\troute("POST /notes/{id}/archive", archiveNote)
\troute("POST /notes/notify", notifyHandler)
}

func listNotes(w http.ResponseWriter, r *http.Request) {
\tfmt.Fprint(w, "ok")
}

func archiveNote(w http.ResponseWriter, r *http.Request) {
\tarchiveService(r.PathValue("id"))
}

func notifyHandler(w http.ResponseWriter, r *http.Request) {
\tvar n Notifier
\tn.Notify("1")
}
""",
            "service.go": b"""package main

func archiveService(id string) {
\tsaveNoteRepo(id)
}
""",
            "repo.go": b"""package main

import "database/sql"

func saveNoteRepo(id string) {
\tvar db *sql.DB
\tdb.Exec("UPDATE notes SET archived = 1", id)
}
""",
        }
        store_profiles = [
            {
                "name": "sql-exec",
                "language": "go",
                "entity": "notes",
                "op_kind": "write",
                "query": """
                (call_expression
                  function: (selector_expression field: (field_identifier) @m (#eq? @m "Exec"))) @op
                """,
            }
        ]
        locations = {}
        facts, blind = producers.discover(
            files,
            [_go_adapter(mount_prefix="/api")],
            locations=locations,
            store_profiles=store_profiles,
        )
        self.assertEqual(blind, [])
        evidence.validate_rows("static", facts, [], blind)

        surfaces_found = [r["args"][0] for r in facts if r["rel"] == "static_surface"]
        self.assertEqual(
            surfaces_found,
            [
                ["http", "GET", "/api/notes"],
                ["http", "POST", "/api/notes/notify"],
                ["http", "POST", "/api/notes/{id}/archive"],
            ],
        )

        handler_syms = {tuple(r["args"][0]): r["args"][1] for r in facts if r["rel"] == "handler_symbol"}
        self.assertEqual(handler_syms[("http", "POST", "/api/notes/{id}/archive")], "local:main.go:archiveNote")
        self.assertEqual(handler_syms[("http", "GET", "/api/notes")], "local:main.go:listNotes")

        edges = {(r["args"][0], r["args"][1], r["args"][2]) for r in facts if r["rel"] == "call_edge"}
        self.assertIn(("local:main.go:archiveNote", "local:service.go:archiveService", "ast"), edges)
        self.assertIn(("local:service.go:archiveService", "local:repo.go:saveNoteRepo", "ast"), edges)

        stores = {(r["args"][0], r["args"][1], r["args"][2]) for r in facts if r["rel"] == "store_op"}
        self.assertIn(("local:repo.go:saveNoteRepo", "notes", "write"), stores)

        unres = {(r["args"][0], r["args"][1]) for r in facts if r["rel"] == "unresolved_call"}
        # Interface dispatch inside notifyHandler is captured, while fmt.Fprint / w / r do not false-positive
        self.assertEqual(unres, {("local:main.go:notifyHandler", "interface-dispatch")})

        # No opt-in branch_nodes -> zero static_branch rows
        self.assertEqual([r for r in facts if r["rel"] == "static_branch"], [])

    def test_opt_in_static_branches_go_and_python(self):
        files = {
            "main.go": b"""package main

func route(pattern string, handler func()) {}

func main() {
\troute("POST /notes/{id}/archive", archiveNote)
}

func archiveNote() {
\tif true {
\t\treturn
\t}
}
""",
        }
        # Default: no static_branch
        facts_no_branch, _ = producers.discover(files, [_go_adapter()])
        self.assertEqual([r for r in facts_no_branch if r["rel"] == "static_branch"], [])

        # Opt-in branch_nodes
        facts_with_branch, blind = producers.discover(
            files,
            [_go_adapter(branch_nodes=["if_statement"])],
        )
        self.assertEqual(blind, [])
        evidence.validate_rows("static", facts_with_branch, [], blind)
        branches = [r["args"] for r in facts_with_branch if r["rel"] == "static_branch"]
        self.assertEqual(len(branches), 1)
        self.assertEqual(branches[0][0], ["http", "POST", "/notes/{id}/archive"])
        self.assertEqual(branches[0][2], "conditional")
        self.assertEqual(branches[0][3], "main.go")
        self.assertEqual(branches[0][4], 10)

    def test_polymorphic_adapters_cli_rpc_fn_and_python_exceptions(self):
        files = {
            "cli.py": b"""def cmd(sub, args, fn): pass

def archive_cmd(note_id):
    try:
        if not note_id:
            raise ValueError("missing")
    except ValueError:
        return 1
    return 0

cmd("notes archive", "<id> --force", archive_cmd)
""",
            "rpc.py": b"""def rpc_method(svc, meth, fn): pass

def archive_note():
    return "OK"

rpc_method("notes.v1.NotesService", "ArchiveNote", archive_note)
""",
            "lib.py": b"""def export_fn(fn): pass

def compute():
    return 42

export_fn(compute)
""",
        }
        adapters = [
            {
                "name": "py-cli",
                "language": "python",
                "surface_kind": "cli",
                "globs": ["cli.py"],
                "suffixes": [".py"],
                "query": """
                (call
                  function: (identifier) @f (#eq? @f "cmd")
                  arguments: (argument_list (string) @subcommand . (string) @args . (identifier) @handler)) @route
                """,
                "exception_nodes": ["try_statement", "except_clause"],
            },
            {
                "name": "py-rpc",
                "language": "python",
                "surface_kind": "rpc",
                "globs": ["rpc.py"],
                "suffixes": [".py"],
                "query": """
                (call
                  function: (identifier) @f (#eq? @f "rpc_method")
                  arguments: (argument_list (string) @service . (string) @method . (identifier) @handler)) @route
                """,
            },
            {
                "name": "py-fn",
                "language": "python",
                "surface_kind": "fn",
                "globs": ["lib.py"],
                "suffixes": [".py"],
                "query": """
                (call
                  function: (identifier) @f (#eq? @f "export_fn")
                  arguments: (argument_list (identifier) @handler)) @route
                """,
            },
        ]
        facts, blind = producers.discover(files, adapters)
        self.assertEqual(blind, [])
        evidence.validate_rows("static", facts, [], blind)

        surfs = [r["args"][0] for r in facts if r["rel"] == "static_surface"]
        self.assertIn(["cli", ["notes", "archive"], ["<id>", "--force"]], surfs)
        self.assertIn(["rpc", "notes.v1.NotesService", "ArchiveNote"], surfs)
        self.assertIn(["fn", "lib", "compute"], surfs)

        branches = [r["args"] for r in facts if r["rel"] == "static_branch"]
        self.assertEqual(len(branches), 2)
        self.assertTrue(all(b[2] == "exception" for b in branches))

    def test_custom_call_query_router_mount_and_blind_spots(self):
        files = {
            "main.go": b"""package main

func route(pattern string, handler func()) {}
func main() {
\troute("bad-pattern", okHandler)
\troute(dynamicPattern(), okHandler)
}
func okHandler() { helper() }
func helper() {}
""",
            "broken.go": b"package main\nfunc broken( {\n",
        }
        facts, blind = producers.discover(
            files,
            [
                _go_adapter(
                    call_query="(call_expression function: (identifier) @callee) @call",
                ),
            ],
            mounts=[{"file": "main.go", "parent": "main", "child": "subRouter", "line": 4}],
        )
        evidence.validate_rows("static", facts, [], blind)
        blind_kinds = {b[0] for b in blind}
        self.assertIn("go-parse-error", blind_kinds)
        self.assertIn("unsupported-route-pattern", blind_kinds)

        edges = {(r["args"][0], r["args"][1], r["args"][2]) for r in facts if r["rel"] == "call_edge"}
        self.assertIn(("local:main.go:main", "local:main.go:subRouter", "router-mount"), edges)
        self.assertIn(("local:main.go:okHandler", "local:main.go:helper", "ast"), edges)

        # Missing sources blind spot
        facts_empty, blind_empty = producers.discover({"README.md": b"hi"}, [_go_adapter()])
        self.assertEqual(facts_empty, [])
        self.assertEqual(blind_empty, [["no-go-sources", None, None]])


_FOLD_ROUTES_GO = b"""package main

import (
	"net/http"
	"os"
)

const apiBase = "/api/v1"

var packageRoutes = []string{"GET /pkg"}

func h(w http.ResponseWriter, r *http.Request) {}

func registerSave(mux *http.ServeMux, name string) {
	mux.HandleFunc("POST /save/"+name, h) // L15
}

func registerBad(mux *http.ServeMux, name string) {
	mux.HandleFunc("GET /bad/"+name, h) // L19
}

func registerValue(mux *http.ServeMux, name string) {
	mux.HandleFunc("GET /value/"+name, h) // L23
}

func routes(mux *http.ServeMux) {
	for _, seg := range []string{"a-list", "b-list"} {
		mux.HandleFunc("GET /x/"+seg+"/items", h) // L28
	}
	table := []struct{ pattern, body string }{{"GET /p1", "x"}, {pattern: "POST /p2", body: "y"}}
	for _, rt := range table {
		rt := rt
		mux.HandleFunc(rt.pattern, h) // L33
	}
	base := apiBase + "/docs"
	mux.HandleFunc("GET "+base, h) // L36
	for _, v := range []struct{ m, p string }{{"GET", "/a"}, {"POST", "/b"}} {
		mux.HandleFunc(v.m+" "+v.p, h) // L38
	}
	registerSave(mux, "doc")
	registerSave(mux, "task")
	registerBad(mux, "ok")
	registerBad(mux, os.Getenv("X"))
	registerValue(mux, "a")
	f := registerValue
	_ = f
	p := "GET /r1"
	p = "GET /r2"
	mux.HandleFunc(p, h) // L49
	for _, pattern := range packageRoutes {
		mux.HandleFunc(pattern, h) // L51
	}
	for _, a := range []string{"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "aa", "ab", "ac", "ad", "ae", "af", "ag"} {
		for _, b := range []string{"b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "ba", "bb", "bc", "bd", "be", "bf", "bg"} {
			mux.HandleFunc("GET /"+a+"/"+b, h) // L55
		}
	}
	mux.HandleFunc("GET /literal", h) // L58
}
"""

_FOLD_ADAPTER = {
    "name": "go-mux",
    "language": "go",
    "globs": ["*.go"],
    "query": """
    (call_expression
      function: (selector_expression field: (field_identifier) @handler (#match? @handler "^Handle(Func)?$"))
      arguments: (argument_list . (interpreted_string_literal) @path . (_) .))
    """,
    "candidate_query": """
    (call_expression
      function: (selector_expression field: (field_identifier) @fn (#match? @fn "^Handle(Func)?$"))) @route
    """,
    "call_query": '((call_expression) @x (#eq? @x "__none__"))',
}


class FoldRouteTests(unittest.TestCase):
    def _surfaces(self, facts):
        return sorted(
            (" ".join(f["args"][0][1:]), f["args"][1], f["args"][3]) for f in facts if f["rel"] == "static_surface"
        )

    def test_without_fold_every_built_pattern_is_blind(self):
        facts, blind = producers.discover({"main.go": _FOLD_ROUTES_GO}, [dict(_FOLD_ADAPTER)])
        self.assertEqual(self._surfaces(facts), [("GET /literal", "HandleFunc", 58)])
        self.assertEqual(
            sorted(b[2] for b in blind if b[0] == "unclassified-route-call"),
            [15, 19, 23, 28, 33, 36, 38, 49, 51, 55],
        )

    def test_fold_resolves_exact_sets_and_leaves_unsound_sites_blind(self):
        facts, blind = producers.discover({"main.go": _FOLD_ROUTES_GO}, [dict(_FOLD_ADAPTER, fold=True)])
        evidence.validate_rows("static", facts, [], blind)
        self.assertEqual(self._surfaces(facts), sorted([
            ("POST /save/doc", "folded:HandleFunc", 15),
            ("POST /save/task", "folded:HandleFunc", 15),
            ("GET /x/a-list/items", "folded:HandleFunc", 28),
            ("GET /x/b-list/items", "folded:HandleFunc", 28),
            ("GET /p1", "folded:HandleFunc", 33),
            ("POST /p2", "folded:HandleFunc", 33),
            ("GET /api/v1/docs", "folded:HandleFunc", 36),
            # Fields of one element stay together: no GET /b or POST /a.
            ("GET /a", "folded:HandleFunc", 38),
            ("POST /b", "folded:HandleFunc", 38),
            ("GET /literal", "HandleFunc", 58),
        ]))
        # 19: one caller passes a non-literal. 23: the function is also used as a value. 49: reassigned local.
        # 51: package-level var. 55: 17 x 17 = 289 patterns, over the cap.
        self.assertEqual(sorted(b[2] for b in blind if b[0] == "unclassified-route-call"), [19, 23, 49, 51, 55])


class ObserveTests(unittest.TestCase):
    def test_observe_har_statuses_and_malformed(self):
        har_data = evidence.canonical({
            "log": {
                "entries": [
                    {"request": {"method": "GET", "url": "http://127.0.0.1:8080/notes"}, "response": {"status": 200}},
                    {"request": {"method": "POST", "url": "http://127.0.0.1:8080/notes"}, "response": {"status": 201}},
                    {"request": {"method": "GET", "url": "http://127.0.0.1:8080/health/live"}, "response": {"status": 200}},
                    {"request": {"method": "POST", "url": "http://127.0.0.1:8080/notes/99/archive"}, "response": {"status": 404}},
                    {"request": {"method": "GET", "url": "http://127.0.0.1:8080/ignored"}, "response": {"status": 418}},
                    {"request": {"method": "GET", "url": "http://127.0.0.1:8080/boom"}, "response": {"status": 503}},
                    {"request": {"method": "GET", "url": "http://127.0.0.1:8080/notes/../secret"}, "response": {"status": 200}},
                    {"request": {"method": "GET", "url": "http://other:8080/notes"}, "response": {"status": 200}},
                ]
            }
        })
        facts, blind = producers.observe_har(
            har_data,
            ("http", "127.0.0.1", 8080),
            ignore_paths=["/health/**"],
            ignore_statuses=[418],
        )
        evidence.validate_rows("observe", facts, [], blind)
        pos = [r["args"] for r in facts if r["rel"] == "runtime_surface"]
        neg = [r["args"] for r in facts if r["rel"] == "runtime_negative_surface"]
        self.assertEqual(pos, [[["http", "GET", "/notes"], 200], [["http", "POST", "/notes"], 201]])
        self.assertEqual(neg, [[["http", "POST", "/notes/99/archive"], 404]])
        self.assertIn(["server-error-har-response", None, 503], blind)
        self.assertIn(["unclassified-har-entry", None, None], blind)

    def test_observe_cli_rpc_and_branch_trace(self):
        cli_log = "\n".join([
            json.dumps({"subcommands": ["notes", "list"], "args": [], "exit_code": 0}),
            json.dumps({"argv": ["notes", "archive", "42", "--force"], "exit_code": 2}),
            json.dumps({"subcommands": ["notes", "crash"], "args": [], "exit_code": -11, "signal": "SIGSEGV"}),
            "{broken json",
        ])
        cli_facts, cli_blind = producers.observe_cli(
            cli_log,
            "a" * 64,
            subcommand_prefixes=[["notes", "archive"]],
        )
        evidence.validate_rows("observe", cli_facts, [], cli_blind)
        self.assertEqual(
            cli_facts,
            [
                {"rel": "runtime_surface", "args": [["cli", ["notes", "list"], []], 0]},
                {"rel": "runtime_negative_surface", "args": [["cli", ["notes", "archive"], ["42", "--force"]], 2]},
            ],
        )
        self.assertEqual(
            cli_blind,
            [
                ["unsuccessful-cli-entry", ["cli", ["notes", "crash"], []], "SIGSEGV"],
                ["unclassified-cli-entry", None, "line:4"],
            ],
        )

        rpc_log = "\n".join([
            json.dumps({"service": "notes.v1.NotesService", "method": "ListNotes", "status": "OK"}),
            json.dumps({"service": "notes.v1.NotesService", "method": "ArchiveNote", "status": "NOT_FOUND"}),
            json.dumps({"service": "notes.v1.NotesService", "method": "Broken", "status": "INTERNAL"}),
            "not-json",
        ])
        rpc_facts, rpc_blind = producers.observe_rpc(rpc_log, "127.0.0.1:9000")
        evidence.validate_rows("observe", rpc_facts, [], rpc_blind)
        self.assertEqual(
            rpc_facts,
            [
                {"rel": "runtime_surface", "args": [["rpc", "notes.v1.NotesService", "ListNotes"], "OK"]},
                {"rel": "runtime_negative_surface", "args": [["rpc", "notes.v1.NotesService", "ArchiveNote"], "NOT_FOUND"]},
            ],
        )
        self.assertEqual(
            rpc_blind,
            [
                ["unsuccessful-rpc-entry", ["rpc", "notes.v1.NotesService", "Broken"], "INTERNAL"],
                ["unclassified-rpc-entry", None, "line:4"],
            ],
        )

        branch_log = "\n".join([
            json.dumps({"surface": "POST /notes/{id}/archive", "branch_id": "guard:not-found", "trace_id": "t-1"}),
            json.dumps({"surface": ["cli", ["notes", "archive"], ["<id>"]], "branch_id": "flag:force", "trace_id": "t-2"}),
        ])
        b_facts, b_blind = producers.observe_branch_trace(branch_log)
        self.assertEqual(b_blind, [])
        witness = producers.branch_trace_witness({"run_id": "b" * 64, "policy_sha256": "c" * 64})
        evidence.validate_rows("observe", b_facts, [witness], b_blind)
        self.assertEqual(len(b_facts), 2)
        self.assertEqual(witness["predicate"], "branch-trace/v2")


def _otlp_line(service, spans, scope="test"):
    return json.dumps({"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
        "scopeSpans": [{"scope": {"name": scope}, "spans": spans}],
    }]})


def _otlp_span(kind, **attrs):
    rows = []
    for key, value in attrs.items():
        key = key.replace("__", ".")
        if isinstance(value, bool):
            rows.append({"key": key, "value": {"boolValue": value}})
        elif isinstance(value, int):
            rows.append({"key": key, "value": {"intValue": str(value)}})
        else:
            rows.append({"key": key, "value": {"stringValue": value}})
    return {"traceId": "0" * 32, "spanId": "1" * 16, "name": "span", "kind": kind, "attributes": rows}


class ObserveOtlpTests(unittest.TestCase):
    def test_server_spans_name_http_and_rpc_surfaces(self):
        server, client = 2, 3
        log = "\n".join([
            _otlp_line("notes-go", [
                # http.route is "/" for a catch-all router; the path comes from url.path.
                _otlp_span(server, http__request__method="GET", url__path="/notes", http__route="/",
                           http__response__status_code=200),
                _otlp_span(server, http__method="DELETE", http__target="/notes/7?force=1", http__status_code=404),
                _otlp_span(server, http__request__method="GET", url__path="/boom", http__response__status_code=503),
                _otlp_span(server, http__request__method="GET", url__path="/health/live", http__response__status_code=200),
                _otlp_span(server, http__request__method="GET", url__path="/teapot", http__response__status_code=418),
                _otlp_span(client, http__request__method="GET", url__path="/upstream", http__response__status_code=200),
                _otlp_span("SPAN_KIND_INTERNAL", db__system="mysql"),
            ]),
            _otlp_line("notes-ref", [
                _otlp_span(server, http__request__method="POST", url__path="/api/command", rpc__system="notes",
                           rpc__service="command", rpc__method="issue", http__response__status_code=200),
                _otlp_span(server, http__request__method="POST", url__path="/api/command", rpc__system="notes",
                           rpc__service="command", rpc__method="role", http__response__status_code=403),
                _otlp_span(server, rpc__service="command", rpc__method="task",
                           rpc__response__status_code="FAILED_PRECONDITION", http__response__status_code=409),
                _otlp_span(server, rpc__service="command", rpc__method="job", http__response__status_code=409),
            ]),
            _otlp_line("other", [_otlp_span(server, http__request__method="GET", url__path="/x",
                                            http__response__status_code=200)]),
            "{not json",
        ])
        facts, blind = producers.observe_otlp(log, "notes-go", ignore_paths=["/health/**"], ignore_statuses=[418])
        evidence.validate_rows("observe", facts, [], blind)
        self.assertEqual(facts, [
            {"rel": "runtime_negative_surface", "args": [["http", "DELETE", "/notes/7"], 404]},
            {"rel": "runtime_surface", "args": [["http", "GET", "/notes"], 200]},
        ])
        self.assertEqual(blind, [
            ["server-error-otlp-span", ["http", "GET", "/boom"], 503],
            ["unclassified-otlp-entry", None, "line:4"],
        ])

        facts, blind = producers.observe_otlp(log, "notes-ref")
        evidence.validate_rows("observe", facts, [], blind)
        self.assertEqual(facts, [
            {"rel": "runtime_surface", "args": [["rpc", "command", "issue"], "OK"]},
            {"rel": "runtime_negative_surface", "args": [["rpc", "command", "role"], "PERMISSION_DENIED"]},
            {"rel": "runtime_negative_surface", "args": [["rpc", "command", "task"], "FAILED_PRECONDITION"]},
        ])
        # A 409 with no RPC status of its own has no gRPC equivalent in the admitted set: unresolved, never a pass.
        self.assertIn(["unsuccessful-otlp-span", ["rpc", "command", "job"], None], blind)

    def test_ignore_filters_apply_to_rpc_spans(self):
        server = 2
        log = _otlp_line("notes-ref", [
            _otlp_span(server, http__request__method="GET", url__path="/api/doc/1", rpc__service="app",
                       rpc__method="document", rpc__response__status_code="UNAVAILABLE",
                       http__response__status_code=503),
            _otlp_span(server, http__request__method="GET", url__path="/internal/x", rpc__service="app",
                       rpc__method="probe", http__response__status_code=500),
            _otlp_span(server, http__request__method="GET", url__path="/api/doc/2", rpc__service="app",
                       rpc__method="document", http__response__status_code=200),
        ])
        facts, blind = producers.observe_otlp(log, "notes-ref", ignore_paths=["/internal/**"], ignore_statuses=[503])
        self.assertEqual(facts, [{"rel": "runtime_surface", "args": [["rpc", "app", "document"], "OK"]}])
        self.assertEqual(blind, [])
        # Without the filters both failures stay unresolved.
        _, blind = producers.observe_otlp(log, "notes-ref")
        self.assertEqual(len(blind), 2)

    def test_witness_scope_and_whole_document(self):
        doc = _otlp_line("svc", [_otlp_span(2, http__request__method="GET", url__path="/a",
                                            http__response__status_code=204)])
        facts, blind = producers.observe_otlp(json.dumps(json.loads(doc), indent=2), "svc")
        self.assertEqual(blind, [])
        witness = producers.otlp_witness("b" * 64, "svc")
        evidence.validate_rows("observe", facts, [witness], blind)
        self.assertEqual(witness["predicate"], "otlp-trace/v2")
        with self.assertRaises(ValueError):
            evidence.validate_rows("observe", facts, [producers.otlp_witness("b" * 64, "")], blind)
        with self.assertRaises(ValueError):
            producers.observe_otlp(doc, "")

    def test_malformed_attributes_are_unresolved_not_dropped(self):
        bad = json.dumps({"resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "svc"}}]},
            "scopeSpans": [{"spans": [{"kind": 2, "attributes": [{"key": "http.response.status_code",
                                                                    "value": {"intValue": "12x"}}]}]}],
        }]})
        facts, blind = producers.observe_otlp(bad, "svc")
        self.assertEqual(facts, [])
        self.assertEqual(blind, [["unclassified-otlp-entry", None, "line:1"]])


class ScipAndEnvironmentTests(unittest.TestCase):
    def test_order_independent_relations_sha256_and_multi_hop_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            main_go = (
                "package main\n"
                "func route(p string, h func()) {}\n"
                "func main() {\n"
                '    route("POST /notes", createNote)\n'
                "}\n"
                "func createNote() {\n"
                "    saveNote()\n"
                "}\n"
            )
            repo_go = (
                "package main\n"
                "func saveNote() {\n"
                "    writeDB()\n"
                "}\n"
                "func writeDB() {}\n"
            )
            (root / "main.go").write_text(main_go, encoding="utf-8")
            (root / "repo.go").write_text(repo_go, encoding="utf-8")
            source_id, files = evidence.snapshot(root, ["*.go"])

            def span_for(text, needle, line_no):
                col = text.splitlines()[line_no].index(needle)
                return [line_no, col, col + len(needle)]

            doc_main = {
                "relative_path": "main.go",
                "occurrences": [
                    {"range": span_for(main_go, "createNote", 3), "symbol": "scip-go pkg createNote().", "symbol_roles": 0},
                    {"range": span_for(main_go, "createNote", 5), "symbol": "scip-go pkg createNote().", "symbol_roles": 1},
                    {"range": span_for(main_go, "saveNote", 6), "symbol": "scip-go pkg saveNote().", "symbol_roles": 0},
                ],
            }
            doc_repo = {
                "relativePath": "repo.go",
                "occurrences": [
                    {"range": span_for(repo_go, "saveNote", 1), "symbol": "scip-go pkg saveNote().", "symbol_roles": 1},
                    {"range": span_for(repo_go, "writeDB", 2), "symbol": "scip-go pkg writeDB().", "symbol_roles": 0},
                    {"range": span_for(repo_go, "writeDB", 4), "symbol": "scip-go pkg writeDB().", "symbol_roles": 1},
                ],
            }
            scip_a = evidence.canonical({"documents": [doc_main, doc_repo]})
            scip_b = evidence.canonical({
                "documents": [
                    {"relative_path": "repo.go", "occurrences": list(reversed(doc_repo["occurrences"]))},
                    {"relativePath": "main.go", "occurrences": list(reversed(doc_main["occurrences"]))},
                ]
            })
            (root / "a.scip.json").write_bytes(scip_a)
            (root / "b.scip.json").write_bytes(scip_b)
            spec_a = {"path": "a.scip.json", "sha256": evidence.digest(scip_a), "source_sha256": source_id, "columns": "utf8"}
            spec_b = {"path": "b.scip.json", "sha256": evidence.digest(scip_b), "source_sha256": source_id, "columns": "utf8"}

            rel_a = scip.export_relations(spec_a, root, source_id, files)
            rel_b = scip.export_relations(spec_b, root, source_id, files)
            self.assertEqual(tuple(rel_a), tuple(rel_b))
            self.assertEqual(rel_a.relations_sha256, rel_b.relations_sha256)
            self.assertEqual(rel_a.unindexed_files, [])
            self.assertEqual(rel_a.duplicate_definitions, [])

            locations = {}
            discover_facts, blind = producers.discover(files, [_go_adapter()], locations=locations, use_scip=True)
            self.assertEqual(blind, [])
            meta, scip_facts, gaps, rsha = scip.resolve(spec_a, root, source_id, files, locations, discover_facts)
            self.assertEqual(gaps, [])
            self.assertEqual(rsha, rel_a.relations_sha256)
            evidence.validate_rows("static", scip_facts, [], gaps)

            hs = [r["args"] for r in scip_facts if r["rel"] == "handler_symbol"]
            self.assertEqual(hs, [[["http", "POST", "/notes"], "scip-go pkg createNote().", "main.go", 4]])
            scip_edges = {(r["args"][0], r["args"][1], r["args"][2]) for r in scip_facts if r["rel"] == "call_edge"}
            self.assertIn(("scip-go pkg createNote().", "scip-go pkg saveNote().", "scip"), scip_edges)
            self.assertIn(("scip-go pkg saveNote().", "scip-go pkg writeDB().", "scip"), scip_edges)

    def test_scip_unindexed_file_and_duplicate_definitions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.go").write_text("package main\nfunc dup() {}\n", encoding="utf-8")
            (root / "b.go").write_text("package main\nfunc dup() {}\n", encoding="utf-8")
            (root / "extra.go").write_text("package main\nfunc extra() {}\n", encoding="utf-8")
            source_id, files = evidence.snapshot(root, ["*.go"])
            idx = evidence.canonical({
                "documents": [
                    {"relative_path": "a.go", "occurrences": [{"range": [1, 5, 8], "symbol": "scip-go dup().", "symbol_roles": 1}]},
                    {"relative_path": "b.go", "occurrences": [{"range": [1, 5, 8], "symbol": "scip-go dup().", "symbol_roles": 1}]},
                ]
            })
            (root / "index.scip.json").write_bytes(idx)
            spec = {"path": "index.scip.json", "sha256": evidence.digest(idx), "source_sha256": source_id, "columns": "utf8", "language": "go"}
            _, _, gaps, _ = scip.resolve(spec, root, source_id, files, {}, [])
            self.assertIn(["scip-unindexed-file", "extra.go", None], gaps)
            self.assertIn(["scip-duplicate-definition", "scip-go dup().", None], gaps)

    def test_environment_recovery_facts_and_safety_checks(self):
        base_program = '''def fast():
    pass

def slow():
    pass

REGISTRY = {"fast": fast, "slow": slow}

def handle():
    return REGISTRY[settings["mode"]]()
'''
        configured = list(environment.entries({"python": [
            {"file": "routes.py", "config": "settings.json", "variable": "settings", "caller": "handle"}
        ]}))
        facts, unresolved = environment.collect(configured, {
            "routes.py": base_program.encode(),
            "settings.json": evidence.canonical({"mode": "fast"}),
        })
        self.assertEqual(unresolved, [])
        self.assertEqual(
            facts,
            [{"rel": "call_edge", "args": ["local:routes.py:handle", "local:routes.py:fast", "config-recovered", "routes.py", 10]}],
        )
        evidence.validate_rows("static", facts, [], unresolved)

        for bad_src, bad_cfg in [
            (base_program + 'REGISTRY.update({"fast": slow})\n', {"mode": "fast"}),
            (base_program.replace("def handle():", "def handle(REGISTRY):"), {"mode": "fast"}),
            (base_program.replace("def handle():", "def handle[REGISTRY]():"), {"mode": "fast"}),
            ('settings = {"mode": "slow"}\n' + base_program, {"mode": "fast"}),
            (base_program, {"mode": "unknown"}),
        ]:
            facts, unresolved = environment.collect(configured, {
                "routes.py": bad_src.encode(),
                "settings.json": evidence.canonical(bad_cfg),
            })
            self.assertEqual(facts, [])
            self.assertEqual(len(unresolved), 1)
            self.assertEqual(unresolved[0][0], "env-recovery-unresolved")
            evidence.validate_rows("static", facts, [], unresolved)


class ContractAndOutcomesTests(unittest.TestCase):
    def test_openapi_openspec_and_three_way_exemptions(self):
        files = {
            "api.json": evidence.canonical({
                "openapi": "3.1.0",
                "paths": {
                    "/": {"get": {}, "post": {}},
                    "/{id}/archive": {"post": {}},
                },
            }),
            "openspec/notes/spec.md": b"""# Notes Spec

### Requirement: list-notes
<!-- surface: GET /notes -->

#### Scenario: lists all notes
Returns all notes.

### Requirement: archive-note
#### Scenario: archives existing note
Calls `POST /notes/{id}/archive`.

#### Scenario: archives missing note
Calls `POST /notes/{id}/archive` and returns 404.

### Requirement: cli-archive
Calls `cli:notes archive <id> --force`.
""",
            "openspec/bad/spec.md": b"""# Bad Spec
#### Scenario: orphan scenario
""",
        }
        doc, prefix = contract.config({"document": "api.json", "prefix": "/notes"})
        oa_rows, oa_gaps = contract.inventory(files, doc, prefix)
        self.assertEqual(oa_gaps, [])
        evidence.validate_rows("contract", oa_rows, [], oa_gaps)
        self.assertEqual(len(oa_rows), 3)

        os_rows, os_gaps = contract.openspec_inventory(files, {"root": "openspec/notes"})
        self.assertEqual(os_gaps, [])
        evidence.validate_rows("contract", os_rows, [], os_gaps)
        decl_surfs = [r["args"][0] for r in os_rows if r["rel"] == "declared_surface"]
        # Multiple scenarios referencing POST /notes/{id}/archive emit only one declared_surface
        self.assertEqual(
            decl_surfs,
            [
                ["http", "GET", "/notes"],
                ["http", "POST", "/notes/{id}/archive"],
                ["cli", ["notes", "archive"], ["<id>", "--force"]],
            ],
        )
        decl_scens = [r["args"][0] for r in os_rows if r["rel"] == "declared_scenario"]
        self.assertEqual(
            decl_scens,
            [
                "list-notes::lists all notes",
                "archive-note::archives existing note",
                "archive-note::archives missing note",
                "cli-archive",
            ],
        )

        # Parse error and empty openspec inventory
        _, bad_gaps = contract.openspec_inventory(files, {"root": "openspec/bad"})
        self.assertIn("openspec-parse-error", [g[0] for g in bad_gaps])
        _, empty_gaps = contract.openspec_inventory({}, {"root": "openspec"})
        self.assertEqual(empty_gaps[0][0], "empty-openspec-inventory")

        # Exemptions normalization across http and cli
        exs = contract.exemptions({
            "exemptions": [
                {"surface": "POST /notes/{note_id}/archive", "declared": "present", "discovered": "present", "exercised": "absent", "reason": "r1"},
                {"surface": "cli notes archive <note_id> --force", "declared": "present", "discovered": "absent", "exercised": "absent", "reason": "r2"},
            ]
        })
        self.assertEqual(exs[0][0], ["http", "POST", "/notes/{param}/archive"])
        self.assertEqual(exs[1][0], ["cli", ["notes", "archive"], ["<param>", "--force"]])

    def test_outcomes_collect_v2_without_python_verdict_logic(self):
        self.assertFalse(hasattr(outcomes, "judge"))
        xml = """<testsuites>
  <testsuite name="suite">
    <testcase classname="pkg.TestNotes" name="test_create"/>
    <testcase classname="pkg.TestNotes" name="test_archive"><failure message="bad"/></testcase>
  </testsuite>
</testsuites>"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            script = tmp_path / "run_tests.py"
            script.write_text(
                f"import os, pathlib\npathlib.Path(os.environ['CAPCOV_JUNIT']).write_text({xml!r})\n",
                encoding="utf-8",
            )
            binding = {"run_id": "a" * 64, "policy_sha256": "b" * 64}
            res = outcomes.collect({"command": [sys.executable, str(script)]}, tmp_path, binding=binding)
            self.assertEqual(res["unresolved"], [])
            self.assertEqual(res["closed"], [{
                "rel": "test_observation",
                "scope_args": ["a" * 64, "b" * 64],
                "predicate": "junit-outcomes/v2",
            }])
            self.assertIn({"rel": "command_exit", "args": [0]}, res["facts"])
            self.assertIn({"rel": "test_observation", "args": ["pkg.TestNotes::test_create", ["passed"]]}, res["facts"])
            self.assertIn({"rel": "test_observation", "args": ["pkg.TestNotes::test_archive", ["failure"]]}, res["facts"])


class KernelSmokeTests(unittest.TestCase):
    def test_m3_facts_judge_v2_in_worker_shen(self):
        worker_bin = os.environ.get("CAPCOV_WORKER")
        if not worker_bin or not Path(worker_bin).is_file():
            self.skipTest("CAPCOV_WORKER not set")

        files = {
            "routes.py": b'''def fast():
    pass

def slow():
    pass

REGISTRY = {"fast": fast, "slow": slow}

def route(spec, fn): pass

def archive_note():
    return REGISTRY[settings["mode"]]()

def unsafe_handler(cb):
    return cb()

route("POST /notes/{id}/archive", archive_note)
route("GET /unsafe", unsafe_handler)
''',
            "settings.json": evidence.canonical({"mode": "fast"}),
        }
        adapter = {
            "name": "py-routes",
            "language": "python",
            "globs": ["*.py"],
            "suffixes": [".py"],
            "query": """
            (call
              function: (identifier) @f (#eq? @f "route")
              arguments: (argument_list (string) @path . (identifier) @handler)) @route
            """,
            "branch_nodes": ["return_statement"],
        }
        store_profiles = [
            {
                "name": "fast-store",
                "language": "python",
                "entity": "notes",
                "op_kind": "write",
                "pattern": r"def fast\(",
            }
        ]
        configured = list(environment.entries({"python": [
            {"file": "routes.py", "config": "settings.json", "variable": "settings", "caller": "archive_note"}
        ]}))
        env_facts, unresolved = environment.collect(configured, files)
        self.assertEqual(unresolved, [])
        resolved_sites = {(r["args"][3], r["args"][4]) for r in env_facts}
        disc_facts, disc_blind = producers.discover(
            files, [adapter], store_profiles=store_profiles, resolved_sites=resolved_sites,
        )
        self.assertEqual(disc_blind, [])

        static_facts = evidence._ordered(disc_facts + env_facts)
        obs_facts, obs_blind = producers.observe_branch_trace(
            json.dumps({"surface": "POST /notes/{id}/archive", "branch_id": "conditional:return_statement:L12:C5", "trace_id": "tr1"})
            + "\n"
            + json.dumps({"surface": "GET /unsafe", "branch_id": "conditional:return_statement:L15:C5", "trace_id": "tr2"})
        )
        self.assertEqual(obs_blind, [])
        har_facts, har_blind = producers.observe_har(
            evidence.canonical({
                "log": {
                    "entries": [
                        {"request": {"method": "POST", "url": "http://127.0.0.1:8080/notes/1/archive"}, "response": {"status": 200}},
                        {"request": {"method": "GET", "url": "http://127.0.0.1:8080/unsafe"}, "response": {"status": 200}},
                    ]
                }
            }),
            ("http", "127.0.0.1", 8080),
        )
        self.assertEqual(har_blind, [])

        src_sha = "1" * 64
        pol_sha = "2" * 64
        run_id = "3" * 64
        scopes = [
            [src_sha, pol_sha],
            None,
            [],
            [["har-capture/v2", [run_id, "http", "127.0.0.1", 8080]], ["branch-trace/v2", [run_id, pol_sha]]],
            None,
            None,
            None,
        ]
        static_env = [
            "static",
            [[r["rel"], r["args"]] for r in static_facts],
            [["static_surface", [src_sha, pol_sha], "static-inventory/v2"]],
            [],
        ]
        observe_env = [
            "observe",
            [[r["rel"], r["args"]] for r in (obs_facts + har_facts)],
            [
                ["runtime_surface", [run_id, "http", "127.0.0.1", 8080], "har-capture/v2"],
                ["runtime_branch", [run_id, pol_sha], "branch-trace/v2"],
            ],
            [],
        ]
        policy = [
            [],
            [],
            [[[["http", "POST", "/notes/{id}/archive"], "store:notes"]], []],
            None,
            [],
            None,
            [],
            None,
            None,
            None,
        ]
        with Worker(executable=Path(worker_bin)) as worker:
            report = worker.request([
                "judge-v2",
                500000,
                scopes,
                [static_env, None, observe_env, None, None, None],
                policy,
                None,
            ])
        self.assertEqual(report["verdict"], "pass", report)
        self.assertEqual(report["graph"][0]["verdict"], "pass")

        # Also test forbid_reach with SCIP isolation: unrelated unresolved_call in GET /unsafe
        # must NOT revoke reachability_closed on POST /notes/{id}/archive!
        scip_scopes = [
            [src_sha, pol_sha],
            [src_sha, "4" * 64],
            [],
            [["har-capture/v2", [run_id, "http", "127.0.0.1", 8080]], ["branch-trace/v2", [run_id, pol_sha]]],
            None,
            None,
            None,
        ]
        scip_static_env = [
            "static",
            [[r["rel"], r["args"]] for r in static_facts],
            [
                ["static_surface", [src_sha, pol_sha], "static-inventory/v2"],
                ["call_edge", [src_sha, "4" * 64], "scip-graph/v2"],
            ],
            [],
        ]
        forbid_clean_policy = [
            [],
            [],
            [[], [[["http", "POST", "/notes/{id}/archive"], "store:secrets"]]],
            None,
            [],
            None,
            [],
            None,
            None,
            None,
        ]
        forbid_unsafe_policy = [
            [],
            [],
            [[], [[["http", "GET", "/unsafe"], "store:secrets"]]],
            None,
            [],
            None,
            [],
            None,
            None,
            None,
        ]
        with Worker(executable=Path(worker_bin)) as worker:
            clean_rep = worker.request([
                "judge-v2",
                500000,
                scip_scopes,
                [scip_static_env, None, observe_env, None, None, None],
                forbid_clean_policy,
                None,
            ])
            unsafe_rep = worker.request([
                "judge-v2",
                500000,
                scip_scopes,
                [scip_static_env, None, observe_env, None, None, None],
                forbid_unsafe_policy,
                None,
            ])
        self.assertEqual(clean_rep["verdict"], "pass", clean_rep)
        self.assertEqual(clean_rep["graph"][0]["verdict"], "pass")
        self.assertEqual(unsafe_rep["verdict"], "fail", unsafe_rep)
        self.assertEqual(unsafe_rep["graph"][0]["failure_kind"], "unresolved-forbid-reach-call")


if __name__ == "__main__":
    unittest.main()
