"""Comprehensive unit tests for M4 stateful replay journeys, boundary vectors, and EFSM flows."""

from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest

from capcov import commands, evidence, flows, replay, worker


class _ThreadedServer:
    def __init__(self, handler_cls):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        host, port = self.server.server_address
        return ("http", host, port), self.server

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _new_binding():
    nonce = "11" * 32
    return {
        "nonce": nonce,
        "policy_sha256": "22" * 32,
        "run_id": evidence.digest(bytes.fromhex(nonce)),
        "source_patterns": ["**/*.py"],
        "source_sha256": "33" * 32,
        "verification": "exact",
    }


def _worker_bin():
    env_bin = os.environ.get("CAPCOV_WORKER")
    if env_bin and Path(env_bin).exists():
        return env_bin
    return shutil.which("capcov-worker")


class ReplayJourneysAndVectorsTests(unittest.TestCase):
    def test_legacy_cases_normalized_and_sealed_as_replay_step(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(evidence.canonical({"status": "ok"}))

            def log_message(self, *args):
                pass

        journeys = replay.cases({
            "cases": {
                "health": {
                    "method": "GET",
                    "path": "/health",
                    "status": 200,
                    "json": {"/status": "ok"},
                }
            }
        })
        self.assertEqual(list(journeys), ["health"])
        self.assertEqual(len(journeys["health"]), 1)

        with tempfile.TemporaryDirectory() as tmp, _ThreadedServer(Handler) as (target, _):
            binding = _new_binding()
            key = b"k" * 32
            collected = replay.collect(journeys, target, Path(tmp), binding)
            evidence.validate_rows(
                "replay", collected["facts"], collected["closed"], collected["unresolved"]
            )
            env = evidence.seal(
                key,
                replay.ISSUER,
                binding,
                artifact_sha256=collected["artifact_sha256"],
                facts=collected["facts"],
                closed=collected["closed"],
                unresolved=collected["unresolved"],
            )
            verified = evidence.verify(evidence.canonical(env) + b"\n", key, [replay.ISSUER], binding)
            self.assertEqual(verified["facts"][0]["rel"], "replay_step")
            self.assertEqual(verified["facts"][0]["args"][0], "health")
            self.assertEqual(verified["facts"][0]["args"][1], 0)
            self.assertEqual(verified["facts"][0]["args"][2], ["http", "GET", "/health"])
            self.assertEqual(verified["facts"][0]["args"][3], "pass")
            self.assertEqual(
                verified["closed"],
                [{
                    "rel": "replay_step",
                    "scope_args": [binding["run_id"], binding["policy_sha256"]],
                    "predicate": "behavioral-replay/v2",
                }],
            )

    def test_multistep_http_journey_capture_and_catches_200_noop_bug(self):
        state = {"next_id": 1, "notes": {}, "noop_archive": False, "requests": []}
        lock = threading.Lock()

        class NotesHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                with lock:
                    state["requests"].append(("POST", self.path, self.headers.get("X-Trace")))
                    if self.path == "/notes":
                        payload = json.loads(raw.decode("utf-8"))
                        nid = f"note-{state['next_id']}"
                        state["next_id"] += 1
                        state["notes"][nid] = {
                            "id": nid,
                            "title": payload["title"],
                            "archived": False,
                            "created_at": "2026-12-04T00:00:00Z",
                        }
                        self.send_response(201)
                        self.send_header("Location", f"/notes/{nid}")
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(evidence.canonical(state["notes"][nid]))
                        return
                    if self.path.startswith("/notes/") and self.path.endswith("/archive"):
                        nid = self.path.split("/")[2]
                        if nid not in state["notes"]:
                            self.send_response(404)
                            self.end_headers()
                            return
                        if not state["noop_archive"]:
                            state["notes"][nid]["archived"] = True
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(evidence.canonical({"ok": True}))
                        return
                    if self.path == "/form-echo":
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                with lock:
                    state["requests"].append(("GET", self.path, None))
                    if self.path.startswith("/notes/"):
                        nid = self.path.split("/")[2]
                        if nid not in state["notes"]:
                            self.send_response(404)
                            self.end_headers()
                            return
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(evidence.canonical(state["notes"][nid]))
                        return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                pass

        journeys = replay.normalize_journeys({
            "journeys": {
                "create-and-archive": {
                    "steps": [
                        {
                            "method": "POST",
                            "path": "/notes",
                            "headers": {"X-Trace": "run-1"},
                            "request_json": {"title": "milk"},
                            "status": [200, 299],
                            "json": {"/title": "milk", "/archived": False},
                            "json_predicates": {
                                "/id": {"exists": True, "type": "string", "min_length": 5, "regex": r"^note-\d+$"},
                                "/deleted_at": {"exists": False},
                            },
                            "capture": {
                                "id": {"json": "/id"},
                                "loc_id": {"header": "Location", "regex": r"/notes/([^/]+)$"},
                            },
                        },
                        {
                            "method": "POST",
                            "path": "/notes/{id}/archive",
                            "status": 200,
                            "json": {"/ok": True},
                        },
                        {
                            "method": "GET",
                            "path": "/notes/{loc_id}",
                            "status": [200, 204],
                            "json": {"/archived": True},
                            "text_contains": "\"archived\":true",
                        },
                    ]
                },
                "form-check": {
                    "steps": [
                        {
                            "method": "POST",
                            "path": "/form-echo",
                            "request_form": {"a": "hello", "b": 7},
                            "status": 200,
                            "text_equals": "a=hello&b=7",
                        }
                    ]
                },
            }
        })
        vectors = replay.normalize_vectors({
            "missing-note": {
                "method": "GET",
                "path": "/notes/unknown-id",
                "status": [401, 404],
            },
            "auth-or-missing": {
                "method": "POST",
                "path": "/notes/unknown-id/archive",
                "status": {"min": 400, "max": 499},
            },
        })

        with tempfile.TemporaryDirectory() as tmp, _ThreadedServer(NotesHandler) as (target, _):
            binding = _new_binding()
            collected = replay.collect(journeys, target, Path(tmp), binding, vectors=vectors)
            evidence.validate_rows("replay", collected["facts"], collected["closed"], collected["unresolved"])
            self.assertTrue(collected["closed"])
            self.assertEqual(collected["unresolved"], [])
            tags = [(row["rel"], row["args"][0], row["args"][-2]) for row in collected["facts"]]
            self.assertEqual(
                tags,
                [
                    ("replay_step", "create-and-archive", "pass"),
                    ("replay_step", "create-and-archive", "pass"),
                    ("replay_step", "create-and-archive", "pass"),
                    ("replay_step", "form-check", "pass"),
                    ("vector_case", "missing-note", "pass"),
                    ("vector_case", "auth-or-missing", "pass"),
                ],
            )

            # Now enable the 200 OK no-op archive bug on the server: step 1 still returns 200 OK,
            # but step 2 GET /notes/{loc_id} catches archived == false != true!
            state["noop_archive"] = True
            buggy = replay.collect(journeys, target, Path(tmp), binding, vectors=vectors)
            evidence.validate_rows("replay", buggy["facts"], buggy["closed"], buggy["unresolved"])
            step_outcomes = [
                (row["args"][1], row["args"][3])
                for row in buggy["facts"]
                if row["rel"] == "replay_step" and row["args"][0] == "create-and-archive"
            ]
            self.assertEqual(step_outcomes, [(0, "pass"), (1, "pass"), (2, "fail")])

            worker_exe = _worker_bin()
            if worker_exe:
                with worker.Worker(worker_exe) as w:
                    scope = [binding["run_id"], binding["policy_sha256"]]
                    policy = replay.configured_policy(journeys, vectors)
                    pass_env = ["replay", [[r["rel"], r["args"]] for r in collected["facts"]],
                                [[c["rel"], c["scope_args"], c["predicate"]] for c in collected["closed"]],
                                collected["unresolved"]]
                    pass_report = w.judge_role(100_000, "replay", scope, pass_env, policy)
                    self.assertEqual(pass_report["verdict"], "pass")
                    self.assertTrue(pass_report["complete"])

                    fail_env = ["replay", [[r["rel"], r["args"]] for r in buggy["facts"]],
                                [[c["rel"], c["scope_args"], c["predicate"]] for c in buggy["closed"]],
                                buggy["unresolved"]]
                    fail_report = w.judge_role(100_000, "replay", scope, fail_env, policy)
                    self.assertEqual(fail_report["verdict"], "fail")
                    self.assertTrue(fail_report["complete"])

    def test_traversal_injection_in_captured_var_rejected_before_wire_request(self):
        for bad_id in ("../secret", "a/b", "a\\b", "%2fetc", "%2e%2e", "bad\nid"):
            with self.subTest(bad_id=bad_id):
                seen_paths = []

                class MaliciousHandler(BaseHTTPRequestHandler):
                    def do_POST(self):
                        seen_paths.append(self.path)
                        self.send_response(201)
                        self.end_headers()
                        self.wfile.write(evidence.canonical({"id": bad_id}))

                    def do_GET(self):
                        seen_paths.append(self.path)
                        self.send_response(200)
                        self.end_headers()

                    def log_message(self, *args):
                        pass

                journeys = replay.normalize_journeys({
                    "journeys": {
                        "exploit": {
                            "steps": [
                                {
                                    "method": "POST",
                                    "path": "/notes",
                                    "status": 201,
                                    "capture": {"id": {"json": "/id"}},
                                },
                                {
                                    "method": "GET",
                                    "path": "/notes/{id}",
                                    "status": 200,
                                },
                            ]
                        }
                    }
                })
                with tempfile.TemporaryDirectory() as tmp, _ThreadedServer(MaliciousHandler) as (target, _):
                    with self.assertRaises(ValueError):
                        replay.collect(journeys, target, Path(tmp), _new_binding())
                    # Only the initial POST was sent; the interpolated GET was never issued.
                    self.assertEqual(seen_paths, ["/notes"])

    def test_header_smuggling_and_json_predicate_validation(self):
        for bad_header in ("Host", "Transfer-Encoding", "Connection", "Content-Length", "Upgrade"):
            with self.assertRaises(ValueError):
                replay.validate_step({
                    "method": "GET",
                    "path": "/notes",
                    "headers": {bad_header: "evil"},
                    "status": 200,
                })
        with self.assertRaises(ValueError):
            replay.validate_step({
                "method": "GET",
                "path": "/notes",
                "headers": {"X-Bad": "val\r\nInjected: 1"},
                "status": 200,
            })
        with self.assertRaises(ValueError):
            replay.validate_step({
                "method": "GET",
                "path": "/notes",
                "json_predicates": {"/id": {"exists": False, "type": "string"}},
            })
        with self.assertRaises(ValueError):
            replay.validate_step({
                "method": "GET",
                "path": "/notes",
                "json_predicates": {"/id": {"min_length": 5, "max_length": 2}},
            })

    def test_cli_replay_rejects_output_overflow_while_process_is_running(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream), tempfile.TemporaryDirectory() as tmp:
                steps = replay.validate_journey_steps("noisy", [{
                    "argv": [
                        sys.executable,
                        "-c",
                        f"import sys, time; sys.{stream}.buffer.write(b'x' * "
                        f"{replay.MAX_BODY + 1}); sys.{stream}.flush(); time.sleep(10)",
                    ],
                    "surface": "cli noisy",
                    "exit_status": 0,
                    "timeout": 3,
                }])
                result = replay.collect({"noisy": steps}, base=Path(tmp), binding=_new_binding())
                _, _, _, outcome, checks = result["facts"][0]["args"]
                self.assertEqual(outcome, "unresolved")
                self.assertEqual(checks["reason"], "CLI output exceeded body limit")
                self.assertNotIn("body_sha256", checks)
                self.assertFalse(result["closed"])

    def test_successful_commands_clean_up_background_children(self):
        parent = """
import pathlib, socket, subprocess, sys
with socket.create_server(("127.0.0.1", 0)) as listener:
    subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(3)"],
        pass_fds=(listener.fileno(),),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    pathlib.Path("port").write_text(str(listener.getsockname()[1]))
"""
        argv = [sys.executable, "-c", parent]
        for runner in ("command", "replay"):
            with self.subTest(runner=runner), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if runner == "command":
                    self.assertEqual(commands.run(argv, cwd=root, env=os.environ), 0)
                else:
                    self.assertEqual(replay._run_cli_process(argv, None, root, 2), (0, b"", b"", None))
                port = int((root / "port").read_text())
                deadline = time.monotonic() + 1
                while True:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            if time.monotonic() >= deadline:
                                self.fail(f"{runner} left a child running after successful exit")
                    except ConnectionRefusedError:
                        break
                    time.sleep(0.01)

    def test_cli_multistep_journey_file_digests_and_capture(self):
        tool_script = (
            "import json, os, pathlib, sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'create':\n"
            "    data = sys.stdin.read().strip()\n"
            "    pathlib.Path('created.txt').write_text(data, encoding='utf-8')\n"
            "    print(json.dumps({'id': 'item-42', 'data': data}))\n"
            "elif cmd == 'show':\n"
            "    item_id = sys.argv[2]\n"
            "    if item_id == 'missing':\n"
            "        sys.stderr.write('not found: missing\\n')\n"
            "        sys.exit(2)\n"
            "    content = pathlib.Path('created.txt').read_text(encoding='utf-8')\n"
            "    print(f'{item_id}:{content}')\n"
        )
        expected_file_sha = evidence.digest(b"hello-cli")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture_root = tmp_path / "fixtures"
            fixture_root.mkdir()
            tool = tmp_path / "tool.py"
            tool.write_text(tool_script, encoding="utf-8")

            journeys = replay.normalize_journeys({
                "journeys": {
                    "cli-lifecycle": {
                        "steps": [
                            {
                                "argv": [sys.executable, str(tool), "create"],
                                "surface": "cli tool create",
                                "stdin": "hello-cli\n",
                                "exit_status": 0,
                                "file_digests": {"created.txt": expected_file_sha},
                                "capture": {"id": {"json": "/id"}},
                            },
                            {
                                "argv": [sys.executable, str(tool), "show", "<id>"],
                                "surface": "cli tool show <id>",
                                "exit_status": 0,
                                "stdout_equals": "item-42:hello-cli\n",
                                "stdout_contains": "item-42",
                            },
                        ]
                    }
                }
            })
            vectors = replay.normalize_vectors({
                "cli-missing": {
                    "argv": [sys.executable, str(tool), "show", "missing"],
                    "surface": "cli tool show <id>",
                    "exit_status": 2,
                    "stderr_contains": "not found",
                }
            })
            binding = _new_binding()
            collected = replay.collect(journeys, None, fixture_root, binding, vectors=vectors)
            evidence.validate_rows("replay", collected["facts"], collected["closed"], collected["unresolved"])
            self.assertTrue(collected["closed"])
            self.assertEqual(
                [(r["rel"], r["args"][0], r["args"][-2]) for r in collected["facts"]],
                [
                    ("replay_step", "cli-lifecycle", "pass"),
                    ("replay_step", "cli-lifecycle", "pass"),
                    ("vector_case", "cli-missing", "pass"),
                ],
            )

            # Reject file_digests symlink escape inside fixture_root.
            outside = tmp_path / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            (fixture_root / "link.txt").symlink_to(outside)
            bad_journeys = replay.normalize_journeys({
                "journeys": {
                    "symlink-check": {
                        "steps": [{
                            "argv": [sys.executable, "-c", "print('ok')"],
                            "exit_status": 0,
                            "file_digests": {"link.txt": evidence.digest(b"secret")},
                        }]
                    }
                }
            })
            with self.assertRaises(ValueError):
                replay.collect(bad_journeys, None, fixture_root, binding)

    def test_sqlite_confined_checks_and_escape_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture_root = tmp_path / "fixture"
            fixture_root.mkdir()
            outside = tmp_path / "outside.sqlite3"
            with closing(sqlite3.connect(outside)) as db, db:
                db.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, archived INTEGER)")
                db.execute("INSERT INTO notes VALUES (1, 0)")

            db_path = fixture_root / "app.sqlite3"
            with closing(sqlite3.connect(db_path)) as db, db:
                db.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, archived INTEGER)")
                db.execute("INSERT INTO notes VALUES (1, 0)")

            class SqliteHandler(BaseHTTPRequestHandler):
                def do_POST(self):
                    with closing(sqlite3.connect(db_path)) as db, db:
                        db.execute("UPDATE notes SET archived = 1 WHERE id = 1")
                    self.send_response(200)
                    self.end_headers()

                def log_message(self, *args):
                    pass

            journeys = replay.normalize_journeys({
                "cases": {
                    "archive": {
                        "method": "POST",
                        "path": "/notes/1/archive",
                        "status": 200,
                        "sqlite": [{
                            "database": "app.sqlite3",
                            "table": "notes",
                            "key": {"id": 1},
                            "column": "archived",
                            "before": {"value": 0},
                            "after": {"value": 1},
                        }],
                    }
                }
            })
            binding = _new_binding()
            with _ThreadedServer(SqliteHandler) as (target, _):
                ok_res = replay.collect(journeys, target, fixture_root, binding)
                evidence.validate_rows("replay", ok_res["facts"], ok_res["closed"], ok_res["unresolved"])
                self.assertEqual(ok_res["facts"][0]["args"][3], "pass")
                self.assertTrue(ok_res["closed"])

                # Second run finds archived=1 instead of before=0 -> withheld as unresolved without sending POST.
                pre_fail = replay.collect(journeys, target, fixture_root, binding)
                self.assertEqual(pre_fail["facts"][0]["args"][3], "unresolved")
                self.assertIn("precondition failed", pre_fail["facts"][0]["args"][4]["reason"])
                self.assertEqual(pre_fail["closed"], [])

                # Traversal & symlink escapes rejected.
                with self.assertRaises(ValueError):
                    replay.normalize_journeys({
                        "cases": {
                            "esc": {
                                "method": "GET",
                                "path": "/notes",
                                "status": 200,
                                "sqlite": [{
                                    "database": "../outside.sqlite3",
                                    "table": "notes",
                                    "key": {"id": 1},
                                    "column": "archived",
                                    "before": {"value": 0},
                                    "after": {"value": 0},
                                }],
                            }
                        }
                    })
                (fixture_root / "link.sqlite3").symlink_to(outside)
                sym_journeys = replay.normalize_journeys({
                    "cases": {
                        "sym": {
                            "method": "POST",
                            "path": "/notes/1/archive",
                            "status": 200,
                            "sqlite": [{
                                "database": "link.sqlite3",
                                "table": "notes",
                                "key": {"id": 1},
                                "column": "archived",
                                "before": {"value": 0},
                                "after": {"value": 1},
                            }],
                        }
                    }
                })
                with self.assertRaises(ValueError):
                    replay.collect(sym_journeys, target, fixture_root, binding)

    def test_wal_trickling_timer_max_body_and_post_unresolved_withholding(self):
        class SlowAndLargeHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path == "/trickle":
                    self.send_response(200)
                    self.send_header("Content-Length", "100")
                    self.end_headers()
                    self.wfile.write(b"a")
                    self.wfile.flush()
                    time.sleep(1.0)
                    return
                if self.path == "/huge":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"x" * (replay.MAX_BODY + 16))
                    return
                self.send_response(200)
                self.end_headers()

            def do_GET(self):
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as tmp, _ThreadedServer(SlowAndLargeHandler) as (target, _):
            tmp_path = Path(tmp)
            fixture = tmp_path / "fixture"
            fixture.mkdir()
            work = tmp_path / "work"
            evidence.check_work_dir(work, create=True)
            binding = _new_binding()

            # Invalid config fails before WAL replay-attempt.json is created.
            with self.assertRaises(ValueError):
                replay.normalize_journeys({
                    "journeys": {"bad": {"steps": [{"method": "GET", "path": "/x", "json": {"bad": 1}}]}}
                })
            self.assertFalse((work / "replay-attempt.json").exists())

            # Trickling-socket Timer interrupts slow POST -> unresolved, and withholds step 1,
            # subsequent journey, and subsequent vector!
            journeys = replay.normalize_journeys({
                "journeys": {
                    "trickle-j": {
                        "steps": [
                            {"method": "POST", "path": "/trickle", "status": 200, "timeout": 0.25},
                            {"method": "GET", "path": "/after", "status": 200},
                        ]
                    },
                    "second-j": {
                        "steps": [
                            {"method": "GET", "path": "/never-called", "status": 200},
                        ]
                    },
                }
            })
            vectors = replay.normalize_vectors({
                "vec-after": {"method": "GET", "path": "/vec-never", "status": 200},
            })

            res = replay.collect(journeys, target, fixture, binding, vectors=vectors, work=work)
            self.assertTrue((work / "replay-attempt.json").exists())
            evidence.validate_rows("replay", res["facts"], res["closed"], res["unresolved"])
            self.assertEqual(res["closed"], [])
            outcomes = [(r["rel"], r["args"][0], r["args"][-2], r["args"][-1].get("reason", "")) for r in res["facts"]]
            self.assertEqual(outcomes[0][2], "unresolved")
            self.assertEqual(outcomes[1][2], "unresolved")
            self.assertIn("withheld after unresolved mutation", outcomes[1][3])
            self.assertEqual(outcomes[2][2], "unresolved")
            self.assertIn("withheld after unresolved mutation", outcomes[2][3])
            self.assertEqual(outcomes[3], ("vector_case", "vec-after", "unresolved", outcomes[3][3]))
            self.assertIn("withheld after unresolved mutation", outcomes[3][3])

            # WAL blocks re-running replay on the same work dir once replay-attempt.json exists.
            with self.assertRaises(ValueError):
                replay.collect(journeys, target, fixture, binding, vectors=vectors, work=work)

            # MAX_BODY bounded read triggers unresolved on > 1 MiB response.
            work2 = tmp_path / "work2"
            evidence.check_work_dir(work2, create=True)
            huge_j = replay.normalize_journeys({
                "cases": {"huge": {"method": "POST", "path": "/huge", "status": 200}}
            })
            huge_res = replay.collect(huge_j, target, fixture, binding, work=work2)
            self.assertEqual(huge_res["facts"][0]["args"][3], "unresolved")
            self.assertIn("body limit", huge_res["facts"][0]["args"][4]["reason"])
            self.assertEqual(huge_res["closed"], [])


class EFSMFlowsTests(unittest.TestCase):
    def test_efsm_minimal_journeys_and_live_replay_execution(self):
        notes = {}
        counter = {"n": 0}

        class FlowHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if self.path == "/notes":
                    counter["n"] += 1
                    nid = f"n{counter['n']}"
                    notes[nid] = {"id": nid, "archived": False}
                    self.send_response(201)
                    self.end_headers()
                    self.wfile.write(evidence.canonical(notes[nid]))
                    return
                if self.path.startswith("/notes/") and self.path.endswith("/archive"):
                    nid = self.path.split("/")[2]
                    notes[nid]["archived"] = True
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(evidence.canonical(notes[nid]))
                    return
                self.send_response(404)
                self.end_headers()

            def do_DELETE(self):
                if self.path.startswith("/notes/"):
                    nid = self.path.split("/")[2]
                    notes.pop(nid, None)
                    self.send_response(204)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                pass

        flow_cfg = {
            "initial_facts": ["ready"],
            "max_states": 64,
            "max_depth": 8,
            "transitions": [
                {
                    "name": "create",
                    "preconditions": ["ready"],
                    "add": ["has-note"],
                    "remove": [],
                    "step": {
                        "method": "POST",
                        "path": "/notes",
                        "request_json": {"title": "efsm"},
                        "status": 201,
                        "capture": {"id": {"json": "/id"}},
                    },
                },
                {
                    "name": "archive",
                    "preconditions": ["has-note"],
                    "add": ["archived"],
                    "remove": [],
                    "step_template": {
                        "method": "POST",
                        "path": "/notes/{id}/archive",
                        "status": 200,
                        "json": {"/archived": True},
                    },
                },
                {
                    "name": "delete-archived",
                    "preconditions": ["archived"],
                    "add": ["deleted"],
                    "remove": ["has-note", "archived"],
                    "step": {
                        "method": "DELETE",
                        "path": "/notes/{id}",
                        "status": 204,
                    },
                },
            ],
        }

        plan_result = flows.plan(flow_cfg)
        self.assertEqual(plan_result["covered_transitions"], ["create", "archive", "delete-archived"])
        self.assertEqual(plan_result["unreachable_transitions"], [])
        self.assertEqual(plan_result["unresolved"], [])
        # Prefix subsumption collapses [create], [create, archive], [create, archive, delete-archived]
        # into a single minimal 3-step journey!
        self.assertEqual(len(plan_result["journeys"]), 1)
        j_name, j_steps = plan_result["journeys"][0]
        self.assertEqual(j_name, "flow-delete-archived")
        self.assertEqual(len(j_steps), 3)
        # Plan output is strictly JSON-canonicalizable.
        evidence.canonical(plan_result)

        with tempfile.TemporaryDirectory() as tmp, _ThreadedServer(FlowHandler) as (target, _):
            binding = _new_binding()
            journeys = flows.journeys_dict(plan_result)
            collected = replay.collect(journeys, target, Path(tmp), binding)
            evidence.validate_rows("replay", collected["facts"], collected["closed"], collected["unresolved"])
            self.assertTrue(collected["closed"], collected["unresolved"])
            self.assertEqual([r["args"][3] for r in collected["facts"]], ["pass", "pass", "pass"])

    def test_efsm_unreachable_transition_and_depth_state_bounds(self):
        flow_cfg = {
            "initial_facts": ["start"],
            "max_states": 16,
            "max_depth": 2,
            "transitions": [
                {
                    "name": "step-1",
                    "preconditions": ["start"],
                    "add": ["s1"],
                    "step": {"method": "GET", "path": "/s1", "status": 200},
                },
                {
                    "name": "step-2",
                    "preconditions": ["s1"],
                    "add": ["s2"],
                    "step": {"method": "GET", "path": "/s2", "status": 200},
                },
                {
                    "name": "step-3-too-deep",
                    "preconditions": ["s2"],
                    "add": ["s3"],
                    "step": {"method": "GET", "path": "/s3", "status": 200},
                },
                {
                    "name": "impossible-guard",
                    "preconditions": ["missing-capability"],
                    "add": ["done"],
                    "step": {"method": "POST", "path": "/secret", "status": 200},
                },
            ],
        }
        plan_result = flows.plan(flow_cfg)
        self.assertEqual(plan_result["covered_transitions"], ["step-1", "step-2"])
        self.assertEqual(plan_result["unreachable_transitions"], ["step-3-too-deep", "impossible-guard"])
        self.assertEqual(
            plan_result["unresolved"],
            [
                ["unreachable-efsm-transition", "step-3-too-deep", None],
                ["unreachable-efsm-transition", "impossible-guard", None],
            ],
        )

        class OkHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as tmp, _ThreadedServer(OkHandler) as (target, _):
            binding = _new_binding()
            journeys = flows.journeys_dict(plan_result)
            collected = replay.collect(
                journeys,
                target,
                Path(tmp),
                binding,
                extra_unresolved=plan_result["unresolved"],
            )
            evidence.validate_rows("replay", collected["facts"], collected["closed"], collected["unresolved"])
            # Unreachable EFSM transition must suppress completeness witness!
            self.assertEqual(collected["closed"], [])
            self.assertEqual(collected["unresolved"], plan_result["unresolved"])

            worker_exe = _worker_bin()
            if worker_exe:
                with worker.Worker(worker_exe) as w:
                    scope = [binding["run_id"], binding["policy_sha256"]]
                    env = ["replay", [[r["rel"], r["args"]] for r in collected["facts"]],
                           [[c["rel"], c["scope_args"], c["predicate"]] for c in collected["closed"]],
                           collected["unresolved"]]
                    rep = w.judge_role(100_000, "replay", scope, env, replay.configured_policy(journeys))
                    self.assertEqual(rep["verdict"], "fail")
                    self.assertFalse(rep["complete"])
                    self.assertIn(["unreachable-efsm-transition", "impossible-guard", None], rep["unresolved"])

        # max_states=1 prevents exploring beyond initial_facts.
        bounded_states = flows.plan({
            "initial_facts": ["a"],
            "max_states": 1,
            "max_depth": 4,
            "transitions": [
                {"name": "t1", "preconditions": ["a"], "add": ["b"], "step": {"method": "GET", "path": "/1", "status": 200}},
                {"name": "t2", "preconditions": ["b"], "add": ["c"], "step": {"method": "GET", "path": "/2", "status": 200}},
            ],
        })
        self.assertEqual(bounded_states["covered_transitions"], ["t1"])
        self.assertEqual(bounded_states["unreachable_transitions"], ["t2"])


if __name__ == "__main__":
    unittest.main()
