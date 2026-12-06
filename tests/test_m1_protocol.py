"""Comprehensive unit tests for CapCov v2 M1 protocol, surfaces, plugins, commands, and worker."""

from base64 import b64decode
import hmac
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from types import SimpleNamespace
import unittest

from capcov import commands, evidence, outcomes, plugin, surfaces, worker
from capcov.__main__ import _collect_har_bytes


def _write_exec(path: Path, body: str) -> str:
    path.write_text(f"#!{sys.executable}\n{textwrap.dedent(body)}", encoding="utf-8")
    path.chmod(0o755)
    return evidence.digest(path.read_bytes())


class SurfacesTests(unittest.TestCase):
    def test_polymorphic_surface_validation_and_shape(self):
        http_s = surfaces.surface("http", "POST", "/notes/{id}/archive", template=True)
        self.assertEqual(http_s, ["http", "POST", "/notes/{id}/archive"])
        self.assertEqual(surfaces.shape(http_s), ["http", "POST", "/notes/{param}/archive"])
        self.assertEqual(surfaces.format_surface(http_s), "POST /notes/{id}/archive")

        cli_s = surfaces.surface("cli", ["notes", "archive"], ["<id>", "--force"], template=True)
        self.assertEqual(cli_s, ["cli", ["notes", "archive"], ["<id>", "--force"]])
        self.assertEqual(surfaces.shape(cli_s), ["cli", ["notes", "archive"], ["<param>", "--force"]])
        self.assertEqual(surfaces.format_surface(cli_s), "cli:notes archive <id> --force")

        rpc_s = surfaces.surface("rpc", "notes.v1.NotesService", "ArchiveNote")
        self.assertEqual(surfaces.shape(rpc_s), ["rpc", "notes.v1.NotesService", "ArchiveNote"])
        self.assertEqual(surfaces.format_surface(rpc_s), "rpc:notes.v1.NotesService/ArchiveNote")

        fn_s = surfaces.surface("fn", "notes.repo", "archive_note")
        self.assertEqual(surfaces.shape(fn_s), ["fn", "notes.repo", "archive_note"])
        self.assertEqual(surfaces.format_surface(fn_s), "fn:notes.repo::archive_note")

        br_s = surfaces.surface("branch", http_s, "guard:not-found", template=True)
        self.assertEqual(
            surfaces.shape(br_s),
            ["branch", ["http", "POST", "/notes/{param}/archive"], "guard:not-found"],
        )
        self.assertEqual(
            surfaces.format_surface(br_s),
            "branch:POST /notes/{id}/archive#guard:not-found",
        )

    def test_parse_surface_shorthands_and_roundtrip(self):
        cases = [
            ("GET /notes/{id}", ["http", "GET", "/notes/{id}"]),
            ("http POST /notes/{id}/archive", ["http", "POST", "/notes/{id}/archive"]),
            ("cli notes archive <id> --force", ["cli", ["notes", "archive"], ["<id>", "--force"]]),
            ("cli notes list", ["cli", ["notes", "list"], []]),
            ("rpc notes.v1.NotesService/ArchiveNote", ["rpc", "notes.v1.NotesService", "ArchiveNote"]),
            ("rpc notes.v1.NotesService ArchiveNote", ["rpc", "notes.v1.NotesService", "ArchiveNote"]),
            ("fn notes.repo::archive_note", ["fn", "notes.repo", "archive_note"]),
            ("fn notes.repo archive_note", ["fn", "notes.repo", "archive_note"]),
            (
                ["branch", ["http", "POST", "/notes/{id}/archive"], "guard:not-found"],
                ["branch", ["http", "POST", "/notes/{id}/archive"], "guard:not-found"],
            ),
        ]
        for raw, expected in cases:
            parsed = surfaces.parse_surface(raw, template=True)
            self.assertEqual(parsed, expected)
            reparsed = surfaces.parse_surface(surfaces.format_surface(parsed), template=True)
            self.assertEqual(reparsed, expected)
        self.assertEqual(
            surfaces.parse_surface('["cli", ["notes", "add"], [""]]'),
            ["cli", ["notes", "add"], [""]],
        )

    def test_surface_rejects_invalid_and_traversal_inputs(self):
        for bad in (
            ("http", "get", "/notes"),
            ("http", "GET", "//notes"),
            ("http", "GET", "/notes/../secret"),
            ("http", "GET", "/notes/%2e%2e/secret"),
            ("http", "GET", "/notes/a%2Fb"),
            ("http", "GET", "/notes/a%00b"),
            ("http", "GET", "/notes/%FF"),
            ("cli", [], []),
            ("cli", ["bad sub"], []),
            ("cli", ["notes"], ["bad\narg"]),
            ("rpc", "svc with space", "Method"),
            ("fn", "mod", "sym\0"),
            ("branch", ["branch", ["http", "GET", "/a"], "b1"], "b2"),
            ("branch", ["http", "GET", "/a"], ""),
        ):
            with self.assertRaises(ValueError, msg=f"expected failure for {bad!r}"):
                surfaces.surface(*bad, template=True)

        # Concrete mode rejects template placeholders.
        with self.assertRaises(ValueError):
            surfaces.surface("http", "GET", "/notes/{id}", template=False)
        with self.assertRaises(ValueError):
            surfaces.surface("cli", ["notes"], ["<id>"], template=False)

    def test_origin_and_ignore_pattern(self):
        self.assertEqual(surfaces.origin("HTTP://LocalHost:8080/x"), ("http", "localhost", 8080))
        self.assertEqual(surfaces.origin("https://example.com/a"), ("https", "example.com", 443))
        self.assertEqual(surfaces.normalize_ignore_pattern("/health/**"), "/health/**")
        with self.assertRaises(ValueError):
            surfaces.origin("http://user@example.com/")

    def test_interpolation_safe_and_rejects_traversal(self):
        self.assertEqual(
            surfaces.interpolate_path("/notes/{id}/items/{item}", {"id": 42, "item": "a?b#c:1"}),
            "/notes/42/items/a%3Fb%23c%3A1",
        )
        self.assertEqual(
            surfaces.interpolate_cli(["<id>", "--tag={tag}", "--force"], {"id": "n-1", "tag": "ok"}),
            ["n-1", "--tag=ok", "--force"],
        )
        for unsafe in ("", ".", "..", "../x", "a/b", "a\\b", "%2f", "%2F", "%2e%2e", "%5c", "%00", "a\nb", "a\0b"):
            with self.assertRaises(ValueError, msg=f"expected path rejection for {unsafe!r}"):
                surfaces.interpolate_path("/notes/{id}", {"id": unsafe})
            with self.assertRaises(ValueError, msg=f"expected cli rejection for {unsafe!r}"):
                surfaces.interpolate_cli(["<id>"], {"id": unsafe})
        with self.assertRaises(ValueError):
            surfaces.interpolate_path("/notes/{id}", {})
        with self.assertRaises(ValueError):
            surfaces.interpolate_cli(["<id>"], {})


class WorkerLimitsTests(unittest.TestCase):
    def test_limits_spec_defaults_bounds_and_unknown_keys(self):
        self.assertEqual(worker.limits(None), {"budget": 100_000, "frame_bytes": 1_048_576, "timeout_seconds": 30})
        self.assertEqual(
            worker.limits({"budget": 5_000_000, "frame_bytes": 16_777_216, "timeout_seconds": 300}),
            {"budget": 5_000_000, "frame_bytes": 16_777_216, "timeout_seconds": 300},
        )
        for bad in (
            {"budget": 0}, {"budget": 1_000_000_001}, {"budget": True}, {"budget": 1.5},
            {"frame_bytes": 1_048_575}, {"frame_bytes": 67_108_865},
            {"timeout_seconds": 0}, {"timeout_seconds": 3601},
            {"fuel": 10}, [],
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                worker.limits(bad)

    def test_worker_frame_limit_follows_configuration(self):
        payload = "x" * 2_000_000
        with worker.Worker() as small:
            with self.assertRaisesRegex(worker.WorkerError, "frame limit"):
                small.echo(payload)
        with worker.Worker(frame_bytes=4_194_304) as large:
            self.assertEqual(large.echo(payload, timeout=20), payload)
            # A restarted process gets the same limit again.
            large.close()
            self.assertEqual(large.echo(payload, timeout=20), payload)


class EvidenceProtocolTests(unittest.TestCase):
    def test_canonical_and_parse_strictness(self):
        raw = evidence.canonical({"b": 1, "a": [True, None, "π"]})
        self.assertEqual(raw, '{"a":[true,null,"π"],"b":1}'.encode("utf-8"))
        self.assertEqual(evidence.parse(raw), {"a": [True, None, "π"], "b": 1})

        for bad_bytes in (
            b'{"a":1,"a":2}',
            b'{"a":NaN}',
            b'{"a":Infinity}',
            b"\xff\xfe",
        ):
            with self.assertRaises(ValueError):
                evidence.parse(bad_bytes)

        with self.assertRaises(ValueError):
            evidence.canonical({"x": float("nan")})

    def test_three_root_confinement_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            policy_dir = tmp_path / "policy"
            target_dir = tmp_path / "target"
            fixture_dir = tmp_path / "fixture"
            work_dir = tmp_path / "work"
            outside_file = tmp_path / "secret.txt"
            outside_file.write_text("secret", encoding="utf-8")

            policy_dir.mkdir()
            (policy_dir / "capcov.toml").write_text("", encoding="utf-8")
            target_dir.mkdir()
            (target_dir / "src").mkdir()
            (target_dir / "src" / "main.go").write_text("package main\n", encoding="utf-8")
            fixture_dir.mkdir()

            # Read-only 0500 policy root works seamlessly, including default source_setting=".".
            policy_dir.chmod(0o500)
            try:
                p_root, t_root, f_root = evidence.resolve_roots(
                    config_path=policy_dir / "capcov.toml",
                    target_dir=target_dir,
                    fixture_root=fixture_dir,
                    source_setting="src",
                )
                self.assertEqual(p_root, policy_dir.resolve())
                self.assertEqual(t_root, (target_dir / "src").resolve())
                self.assertEqual(f_root, fixture_dir.resolve())

                p_root2, t_root2, f_root2 = evidence.resolve_roots(
                    config_path=policy_dir / "capcov.toml",
                    target_dir=target_dir,
                    fixture_root=fixture_dir,
                    source_setting=".",
                )
                self.assertEqual(p_root2, policy_dir.resolve())
                self.assertEqual(t_root2, target_dir.resolve())
                self.assertEqual(f_root2, fixture_dir.resolve())
            finally:
                policy_dir.chmod(0o700)

            self.assertEqual(evidence.confine_path(target_dir, ".", allow_dot=True), target_dir.resolve())
            with self.assertRaises(ValueError):
                evidence.confine_path(target_dir, ".", allow_dot=False)

            # Reject .. traversal & absolute & symlinks.
            with self.assertRaises(ValueError):
                evidence.resolve_roots(
                    config_path=policy_dir / "capcov.toml",
                    target_dir=target_dir,
                    source_setting="../policy",
                )
            with self.assertRaises(ValueError):
                evidence.confine_path(target_dir, "../secret.txt")
            with self.assertRaises(ValueError):
                evidence.confine_path(target_dir, "/etc/passwd")

            symlink_dir = target_dir / "src" / "linkdir"
            symlink_dir.symlink_to(tmp_path)
            with self.assertRaises(ValueError):
                evidence.confine_path(target_dir / "src", "linkdir/secret.txt")
            with self.assertRaises(ValueError):
                evidence.snapshot(target_dir / "src", ["**/*.txt"])
            symlink_dir.unlink()

            # Work dir 0700 + flock enforcement.
            with evidence.lock_work(work_dir, create=True) as locked:
                self.assertEqual(locked, work_dir.resolve())
                self.assertEqual(stat.S_IMODE(work_dir.stat().st_mode), 0o700)
                with self.assertRaises(ValueError):
                    with evidence.lock_work(work_dir):
                        pass

            work_dir.chmod(0o755)
            with self.assertRaises(ValueError):
                evidence.check_work_dir(work_dir)
            work_dir.chmod(0o700)

    def test_run_ticket_and_serve_provenance_domains(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            evidence.check_work_dir(work, create=True)
            key = evidence.local_key(work / "key", create=True)
            src_sha = "a" * 64
            pol_sha = "b" * 64
            bin_sha = "c" * 64
            rt_sha = "d" * 64

            ticket = evidence.issue_run_ticket(
                work,
                key,
                source_sha256=src_sha,
                policy_sha256=pol_sha,
                source_patterns=["**/*.go"],
                source_files=["api/openapi.json", "cmd/main.go"],
                binary_sha256=bin_sha,
                runtime_binary_sha256=rt_sha,
                profile="full",
            )
            binding = ticket["binding"]
            self.assertEqual(binding["source_files"], ["api/openapi.json", "cmd/main.go"])
            self.assertEqual(binding["runtime_binary_sha256"], rt_sha)
            self.assertEqual(binding["profile"], "full")

            verified = evidence.verify_run_ticket(
                work, key, expected_source_sha256=src_sha, expected_policy_sha256=pol_sha
            )
            self.assertEqual(verified, binding)

            # Ensure domain separation: run_mac != serve_mac on same bytes, and tampering fails.
            self.assertNotEqual(evidence.run_mac(key, binding), evidence.serve_mac(key, binding))
            tampered = dict(ticket)
            tampered["binding"] = {**binding, "profile": "minimal"}
            evidence.write_canonical(work / "run.json", tampered, durable=True)
            with self.assertRaises(ValueError):
                evidence.verify_run_ticket(work, key)

            # Restore valid ticket, test runtime-observe.json provenance.
            evidence.write_canonical(work / "run.json", ticket, durable=True)
            obs = evidence.seal_runtime_observe(
                work, key, binding, binary_sha256=rt_sha, origin_tuple=("http", "127.0.0.1", 54321)
            )
            self.assertEqual(obs["origin"], ["http", "127.0.0.1", 54321])
            verified_obs = evidence.verify_runtime_observe(
                work, key, binding, expected_binary_sha256=rt_sha
            )
            self.assertEqual(verified_obs["binary_sha256"], rt_sha)

            with self.assertRaises(ValueError):
                evidence.verify_runtime_observe(work, key, binding, expected_binary_sha256="e" * 64)
            bad_obs = {**obs, "origin": ["http", "127.0.0.1", 54322]}
            evidence.write_canonical(work / "runtime-observe.json", bad_obs, durable=True)
            with self.assertRaises(ValueError):
                evidence.verify_runtime_observe(work, key, binding)

    def test_six_role_validate_rows_and_envelope_seal_verify(self):
        key = b"k" * 32
        binding = {
            "nonce": "1" * 64,
            "policy_sha256": "2" * 64,
            "run_id": evidence.digest(bytes.fromhex("1" * 64)),
            "source_patterns": ["**/*.go"],
            "source_sha256": "3" * 64,
            "verification": "exact",
        }
        src_sha = binding["source_sha256"]
        pol_sha = binding["policy_sha256"]
        run_id = binding["run_id"]
        rel_sha = "4" * 64
        art_sha = "5" * 64

        role_samples = {
            "static": (
                None,
                [
                    {"rel": "static_surface", "args": [["http", "POST", "/notes/{id}"], "CreateNote", "main.go", 12]},
                    {"rel": "static_branch", "args": [["http", "POST", "/notes/{id}"], "guard:empty", "guard", "main.go", 15]},
                    {"rel": "handler_symbol", "args": [["http", "POST", "/notes/{id}"], "pkg.CreateNote", "main.go", 12]},
                    {"rel": "call_edge", "args": ["pkg.CreateNote", "repo.Save", "scip", "main.go", 18]},
                    {"rel": "store_op", "args": ["repo.Save", "notes", "write", "repo.go", 30]},
                    {"rel": "unresolved_call", "args": ["pkg.Debug", "interface-call", "main.go", 22]},
                ],
                [
                    {"rel": "static_surface", "scope_args": [src_sha, pol_sha], "predicate": "static-inventory/v2"},
                    {"rel": "call_edge", "scope_args": [src_sha, rel_sha], "predicate": "scip-graph/v2"},
                ],
                [["scip-unindexed-file", "extra.go", 1]],
            ),
            "contract": (
                None,
                [
                    {"rel": "declared_surface", "args": [["http", "GET", "/notes"], "openapi.json", "/paths/~1notes/get"]},
                    {"rel": "declared_scenario", "args": ["list-notes", ["http", "GET", "/notes"], "spec.md", 10]},
                ],
                [
                    {"rel": "declared_surface", "scope_args": [src_sha, pol_sha], "predicate": "openapi-inventory/v2"},
                ],
                [],
            ),
            "observe": (
                art_sha,
                [
                    {"rel": "runtime_surface", "args": [["http", "GET", "/notes"], 200]},
                    {"rel": "runtime_negative_surface", "args": [["cli", ["notes"], ["--bad"]], 2]},
                    {"rel": "runtime_surface", "args": [["rpc", "svc.Notes", "List"], "OK"]},
                    {"rel": "runtime_negative_surface", "args": [["rpc", "svc.Notes", "Get"], "NOT_FOUND"]},
                    {"rel": "runtime_branch", "args": [["http", "POST", "/notes/{id}"], "guard:empty", "trace-1"]},
                ],
                [
                    {"rel": "runtime_surface", "scope_args": [run_id, "http", "127.0.0.1", 8080], "predicate": "har-capture/v2"},
                    {"rel": "runtime_branch", "scope_args": [run_id, pol_sha], "predicate": "branch-trace/v2"},
                ],
                [["server-error-har-response", None, 503]],
            ),
            "outcomes": (
                art_sha,
                [
                    {"rel": "command_exit", "args": [0]},
                    {"rel": "test_observation", "args": ["TestNotes", ["passed"]]},
                ],
                [{"rel": "test_observation", "scope_args": [run_id, pol_sha], "predicate": "junit-outcomes/v2"}],
                [],
            ),
            "replay": (
                None,
                [
                    {
                        "rel": "replay_step",
                        "args": [
                            "create-note",
                            0,
                            ["http", "POST", "/notes"],
                            "pass",
                            {
                                "status": 201,
                                "body_sha256": art_sha,
                                "items": [{"field": "status", "expected": 201, "observed": 201, "match": True}],
                            },
                        ],
                    },
                    {
                        "rel": "vector_case",
                        "args": [
                            "missing-note",
                            ["http", "GET", "/notes/{id}"],
                            "pass",
                            {"status": 404, "items": []},
                        ],
                    },
                ],
                [{"rel": "replay_step", "scope_args": [run_id, pol_sha], "predicate": "behavioral-replay/v2"}],
                [],
            ),
            "faults": (
                None,
                [
                    {
                        "rel": "fault_history",
                        "args": [
                            "sched-01",
                            [
                                {
                                    "seq": 0,
                                    "op": "create_note",
                                    "kind": "invoke",
                                    "idempotency_key": "k1",
                                    "effect_id": "e1",
                                    "store": "primary",
                                },
                                {
                                    "seq": 1,
                                    "op": "create_note",
                                    "kind": "ok",
                                    "idempotency_key": "k1",
                                    "effect_id": "e1",
                                    "store": "primary",
                                },
                            ],
                        ],
                    },
                    {
                        "rel": "fault_final_state",
                        "args": [
                            "sched-01",
                            {"stores": {"primary": {"effects": {"e1": 1}, "records": {"n1": "ok"}}}},
                        ],
                    },
                ],
                [{"rel": "fault_history", "scope_args": [run_id, pol_sha], "predicate": "fault-schedules/v2"}],
                [],
            ),
        }

        for role, (artifact, facts, closed, unresolved) in role_samples.items():
            evidence.validate_rows(role, facts, closed, unresolved)
            prod = evidence.producer_identity(role, f"test-{role}", b"code")
            env = evidence.seal(
                key, prod, binding, artifact_sha256=artifact, facts=facts, closed=closed, unresolved=unresolved
            )
            self.assertEqual(env["format"], "capcov-evidence/v2")
            verified = evidence.verify(evidence.canonical(env) + b"\n", key, [prod], binding)
            self.assertEqual(verified["producer"], prod)

        # Artifact digest rules.
        static_prod = evidence.producer_identity("static", "s", b"code")
        with self.assertRaises(ValueError):
            evidence.seal(key, static_prod, binding, artifact_sha256=art_sha)
        obs_prod = evidence.producer_identity("observe", "o", b"code")
        with self.assertRaises(ValueError):
            evidence.seal(key, obs_prod, binding, artifact_sha256=None)

        # Reject invalid row cases.
        with self.assertRaises(ValueError):
            evidence.validate_rows("outcomes", [{"rel": "test_observation", "args": ["T", ["passed"]]}], [], [])
        with self.assertRaises(ValueError):
            evidence.validate_rows(
                "observe",
                [{"rel": "runtime_surface", "args": [["http", "GET", "/notes"], 500]}],
                [],
                [],
            )
        with self.assertRaises(ValueError):
            evidence.validate_rows(
                "observe",
                [{"rel": "runtime_surface", "args": [["http", "GET", "/notes/{id}"], 200]}],
                [],
                [],
            )
        with self.assertRaises(ValueError):
            evidence.validate_rows(
                "static",
                [],
                [{"rel": "runtime_surface", "scope_args": [src_sha], "predicate": "har-capture/v2"}],
                [],
            )
        # Reject invalid EdgeKind, Checks, EventSeq, StoreSnapshot, unresolved.
        with self.assertRaises(ValueError):
            evidence.validate_rows(
                "static",
                [{"rel": "call_edge", "args": ["a", "b", "unknown-kind", "main.go", 1]}],
                [],
                [],
            )
        with self.assertRaises(ValueError):
            evidence.validate_rows(
                "replay",
                [{"rel": "vector_case", "args": ["v1", ["http", "GET", "/notes"], "pass", {"bad_key": 1}]}],
                [],
                [],
            )
        with self.assertRaises(ValueError):
            evidence.validate_rows(
                "faults",
                [{"rel": "fault_history", "args": ["s1", [{"seq": 0, "op": "x", "kind": "bad", "idempotency_key": "", "effect_id": "", "store": "db"}]]}],
                [],
                [],
            )
        with self.assertRaises(ValueError):
            evidence.validate_rows(
                "faults",
                [{"rel": "fault_final_state", "args": ["s1", {"stores": {"db": {"effects": {"e1": -1}, "records": {}}}}]}],
                [],
                [],
            )
        with self.assertRaises(ValueError):
            evidence.validate_rows("static", [], [], [["BadKind", None, None]])
        with self.assertRaises(ValueError):
            evidence.validate_rows("static", [], [], [["bad-file", "../escape.go", 1]])

        # Surface normalization inside validate_rows.
        norm_facts = [{"rel": "static_surface", "args": [["http", "GET", "/notes/%7e%61"], "H", "main.go", 3]}]
        evidence.validate_rows("static", norm_facts, [], [])
        self.assertEqual(norm_facts[0]["args"][0], ["http", "GET", "/notes/~a"])


class PluginProtocolTests(unittest.TestCase):
    def test_plugin_collect_six_roles_and_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_root = Path(tmp)
            scope = ["a" * 64, "b" * 64]
            binding = {
                "nonce": "1" * 64,
                "policy_sha256": "b" * 64,
                "run_id": evidence.digest(bytes.fromhex("1" * 64)),
                "source_patterns": ["**/*.go"],
                "source_sha256": "a" * 64,
                "verification": "exact",
            }

            echo_plugin = policy_root / "echo_plugin.py"
            sha = _write_exec(
                echo_plugin,
                """
                import json, os, sys
                req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
                assert req["format"] == "capcov-producer/v2"
                assert os.getcwd() != "/"
                assert "CAPCOV_SECRET" not in os.environ
                role = req["producer"]["class"]
                scope = req["scope_args"]
                by_role = {
                    "static": ([{"rel": "static_surface", "args": [["fn", "m", "f"], "f", "m.py", 1]}], "static_surface", "static-inventory/v2"),
                    "contract": ([{"rel": "declared_surface", "args": [["http", "GET", "/x"], "api.json", "/paths/~1x/get"]}], "declared_surface", "openapi-inventory/v2"),
                    "observe": ([{"rel": "runtime_surface", "args": [["cli", ["run"], []], 0]}], "runtime_surface", "cli-transcript/v2"),
                    "outcomes": ([{"rel": "command_exit", "args": [0]}], "test_observation", "junit-outcomes/v2"),
                    "replay": ([{"rel": "vector_case", "args": ["v1", ["http", "GET", "/x"], "pass", {"status": 200}]}], "replay_step", "behavioral-replay/v2"),
                    "faults": ([{"rel": "fault_history", "args": ["s1", []]}], "fault_history", "fault-schedules/v2"),
                }
                facts, rel, pred = by_role[role]
                resp = {
                    "format": "capcov-evidence/v2",
                    "producer": req["producer"],
                    "binding": req["binding"],
                    "facts": facts,
                    "closed": [{"rel": rel, "scope_args": scope, "predicate": pred}],
                    "unresolved": [],
                }
                sys.stdout.buffer.write(json.dumps(resp).encode("utf-8"))
                """,
            )

            os.environ["CAPCOV_SECRET"] = "must-not-leak"
            try:
                for role in evidence.ROLES:
                    spec = {"name": f"plug-{role}", "version": "1.0.0", "path": "echo_plugin.py", "sha256": sha}
                    issuer = plugin.identity(role, spec)
                    extra_kwargs = (
                        {"artifact_key": "transcript", "artifact_bytes": b'{"argv":["run"],"exit_code":0}\n'}
                        if role == "observe"
                        else {}
                    )
                    body = plugin.collect(
                        spec, issuer, binding, scope, {"m.py": b"def f(): pass\n"}, policy_root=policy_root, **extra_kwargs
                    )
                    self.assertEqual(body["format"], "capcov-evidence/v2")
                    self.assertEqual(len(body["closed"]), 1)
            finally:
                os.environ.pop("CAPCOV_SECRET", None)

            # Failure: digest mismatch
            spec = {"name": "plug-static", "version": "1.0.0", "path": "echo_plugin.py", "sha256": "0" * 64}
            with self.assertRaises(ValueError):
                plugin.collect(spec, plugin.identity("static", spec), binding, scope, {}, policy_root=policy_root)

            # Failure: symlink traversal inside policy_root
            sym = policy_root / "sym.py"
            sym.symlink_to(echo_plugin)
            spec_sym = {"name": "plug-static", "version": "1.0.0", "path": "sym.py", "sha256": sha}
            with self.assertRaises(ValueError):
                plugin.collect(spec_sym, plugin.identity("static", spec_sym), binding, scope, {}, policy_root=policy_root)

            # Failure: response > MAX_RESPONSE
            big_plugin = policy_root / "big.py"
            big_sha = _write_exec(
                big_plugin,
                """
                import sys
                sys.stdin.buffer.read()
                sys.stdout.buffer.write(b"x" * (1048576 + 10))
                """,
            )
            big_spec = {"name": "big", "version": "1.0.0", "path": "big.py", "sha256": big_sha}
            with self.assertRaises(ValueError):
                plugin.collect(big_spec, plugin.identity("static", big_spec), binding, scope, {}, policy_root=policy_root)

            # Failure: scope witness mismatch
            bad_scope = policy_root / "bad_scope.py"
            bad_scope_sha = _write_exec(
                bad_scope,
                """
                import json, sys
                req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
                resp = {
                    "format": "capcov-evidence/v2",
                    "producer": req["producer"],
                    "binding": req["binding"],
                    "facts": [],
                    "closed": [{"rel": "static_surface", "scope_args": ["forged"], "predicate": "static-inventory/v2"}],
                    "unresolved": [],
                }
                sys.stdout.buffer.write(json.dumps(resp).encode("utf-8"))
                """,
            )
            bs_spec = {"name": "bad-scope", "version": "1.0.0", "path": "bad_scope.py", "sha256": bad_scope_sha}
            with self.assertRaises(ValueError):
                plugin.collect(bs_spec, plugin.identity("static", bs_spec), binding, scope, {}, policy_root=policy_root)

            # Failure: timeout kills process group
            slow_plugin = policy_root / "slow.py"
            slow_sha = _write_exec(
                slow_plugin,
                """
                import sys, time
                sys.stdin.buffer.read()
                time.sleep(5)
                """,
            )
            slow_spec = {"name": "slow", "version": "1.0.0", "path": "slow.py", "sha256": slow_sha}
            with self.assertRaises(subprocess.TimeoutExpired):
                plugin.collect(
                    slow_spec,
                    plugin.identity("static", slow_spec),
                    binding,
                    scope,
                    {},
                    policy_root=policy_root,
                    timeout=0.2,
                )


class CommandsAndManagedServiceTests(unittest.TestCase):
    def test_capture_and_outcomes_reject_symlink_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "artifact"
            target.write_text("<testsuite/>")

            def argv(variable):
                return [
                    sys.executable, "-c",
                    "import os, sys; os.symlink(sys.argv[1], os.environ[sys.argv[2]])",
                    str(target), variable,
                ]

            args = SimpleNamespace(har=None, capture=argv("CAPCOV_HAR"))
            with self.assertRaisesRegex(ValueError, "symlink"):
                _collect_har_bytes(args, {}, None, origin_url=None, launcher=None)
            with self.assertRaisesRegex(ValueError, "symlink"):
                outcomes.collect({"command": argv("CAPCOV_JUNIT")}, root)

    def test_readiness_deadline_bounds_trickling_response_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service_path = root / "service.py"
            binary_sha = _write_exec(
                service_path,
                """
                from contextlib import suppress
                import os, socket, time
                from pathlib import Path

                with socket.create_server(("127.0.0.1", int(os.environ["PORT"]))) as listener:
                    peer, _ = listener.accept()
                    with peer:
                        peer.recv(1024)
                        Path("probe-started").touch()
                        with suppress(OSError):
                            peer.sendall(b"HTTP/1.1 200 OK\\r\\nX-Delay: ")
                            for _ in range(30):
                                peer.sendall(b"x")
                                time.sleep(0.1)
                            peer.sendall(b"\\r\\nContent-Length: 0\\r\\n\\r\\n")
                    time.sleep(5)
                """,
            )
            service = commands.ManagedService(
                {
                    "serve": ["{binary}"],
                    "ready_path": "/health",
                    "ready_timeout_seconds": 0.75,
                },
                target_root=root,
                fixture_root=root,
                binary_path=service_path,
                expected_binary_sha256=binary_sha,
            )
            started = time.monotonic()
            with self.assertRaises(TimeoutError), service:
                pass
            self.assertTrue((root / "probe-started").is_file())
            self.assertLess(time.monotonic() - started, 2.5)

    def test_managed_service_cleans_up_child_after_leader_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service_path = root / "service.py"
            binary_sha = _write_exec(
                service_path,
                """
                import os, signal, socket, time

                if os.fork() == 0:
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    with socket.create_server(("127.0.0.1", int(os.environ["PORT"]))) as listener:
                        while True:
                            peer, _ = listener.accept()
                            peer.close()
                else:
                    while True:
                        time.sleep(1)
                """,
            )
            service = commands.ManagedService(
                {"serve": ["{binary}"]},
                target_root=root,
                fixture_root=root,
                binary_path=service_path,
                expected_binary_sha256=binary_sha,
            )
            pid = None
            try:
                with service as (_, host, port, _, _):
                    process = service._process
                    pid = process.pid
                    process.terminate()
                    process.wait(timeout=2)
                deadline = time.monotonic() + 1
                while True:
                    try:
                        with socket.create_connection((host, port), timeout=0.1):
                            if time.monotonic() >= deadline:
                                self.fail("a child process survived managed service cleanup")
                    except ConnectionRefusedError:
                        break
                    time.sleep(0.01)
            finally:
                if pid is not None:
                    try:
                        os.killpg(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_build_runtime_and_managed_service_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_root = root / "target"
            fixture_root = root / "fixtures"
            stage_dir = root / "work" / "runtime"
            target_root.mkdir()
            fixture_root.mkdir()

            server_script = textwrap.dedent(f"""\
                #!{sys.executable}
                import http.server, json, os, sys

                port = int(sys.argv[1])
                assert os.environ["PORT"] == str(port)
                assert os.environ["CAPCOV_PORT"] == str(port)
                assert os.environ["CAPCOV_ORIGIN"] == f"http://127.0.0.1:{{port}}"
                assert os.environ["BASE_URL"] == f"http://127.0.0.1:{{port}}"
                assert os.environ["CAPCOV_FIXTURE_ROOT"] == sys.argv[2]

                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(json.dumps({{"ok": True, "path": self.path}}).encode())
                    def log_message(self, *args):
                        pass

                http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
                """)
            builder = target_root / "build_it.py"
            _write_exec(
                builder,
                f"""
                import os, sys
                out_path = sys.argv[1]
                with open(out_path, "w", encoding="utf-8") as fh:
                    fh.write({server_script!r})
                os.chmod(out_path, 0o755)
                """,
            )

            runtime_spec = {
                "build": [sys.executable, "build_it.py", "{binary}"],
                "serve": ["{binary}", "{port}", "{fixture_root}"],
                "ready_path": "/health",
                "ready_timeout_seconds": 5.0,
            }
            bin_path, bin_sha = commands.build_runtime(
                runtime_spec, target_root=target_root, stage_dir=stage_dir
            )
            self.assertEqual(bin_path, (stage_dir / "service").resolve())
            self.assertEqual(evidence.digest(bin_path.read_bytes()), bin_sha)

            with commands.ManagedService(
                runtime_spec,
                target_root=target_root,
                fixture_root=fixture_root,
                binary_path=bin_path,
                expected_binary_sha256=bin_sha,
            ) as svc:
                scheme, host, port, origin_url, actual_sha = svc
                self.assertEqual((scheme, host, actual_sha), ("http", "127.0.0.1", bin_sha))
                self.assertEqual(origin_url, f"http://127.0.0.1:{port}")
                conn = http.client.HTTPConnection(host, port, timeout=2)
                conn.request("GET", "/notes")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read()), {"ok": True, "path": "/notes"})
                conn.close()

            # Service must be terminated after context exit.
            with self.assertRaises(OSError):
                conn = http.client.HTTPConnection(host, port, timeout=0.5)
                conn.request("GET", "/notes")

            # Tampered binary digest must be rejected before spawning.
            with self.assertRaises(ValueError):
                with commands.ManagedService(
                    runtime_spec,
                    target_root=target_root,
                    fixture_root=fixture_root,
                    binary_path=bin_path,
                    expected_binary_sha256="0" * 64,
                ):
                    pass

            # Prebuilt binary inside target_root stages cleanly without writing to target_root.
            prebuilt_spec = {"binary": "build_it.py", "serve": ["{binary}"]}
            pre_path, pre_sha = commands.build_runtime(
                prebuilt_spec, target_root=target_root, stage_dir=root / "work2" / "runtime"
            )
            self.assertEqual(pre_sha, evidence.digest(builder.read_bytes()))
            self.assertEqual(pre_path.name, "service")

            # commands.run timeout kills process group cleanly.
            with self.assertRaises(subprocess.TimeoutExpired):
                commands.run([sys.executable, "-c", "import time; time.sleep(5)"], env=os.environ.copy(), timeout=0.1)


class WorkerSupervisionTests(unittest.TestCase):
    def test_worker_v2_requests_frame_limits_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_worker = Path(tmp) / "fake_worker.py"
            _write_exec(
                fake_worker,
                """
                import json, os, sys
                # Ensure SHEN_JIT_* env vars are stripped.
                for k in os.environ:
                    assert not k.startswith("SHEN_JIT_")
                while True:
                    line = sys.stdin.buffer.readline()
                    if not line:
                        break
                    if len(line) > 1048577:
                        sys.stdout.buffer.write(json.dumps(["error", "worker frame exceeds limit"]).encode() + b"\\n")
                        sys.stdout.buffer.flush()
                        continue
                    req = json.loads(line.decode("utf-8"))
                    op = req[0]
                    if op == "echo":
                        if req[1] == "sleep":
                            import time
                            time.sleep(2)
                        if req[1] == "crash":
                            os._exit(1)
                        if req[1] == "oversize":
                            sys.stdout.buffer.write(b'["ok","' + b"a" * 1048576 + b'"]\\n')
                            sys.stdout.buffer.flush()
                            continue
                        sys.stdout.buffer.write(json.dumps(["ok", req[1]]).encode() + b"\\n")
                    elif op == "judge-v2":
                        sys.stdout.buffer.write(json.dumps(["ok", {"verdict": "pass", "query": req[5]}]).encode() + b"\\n")
                    elif op == "judge-role":
                        sys.stdout.buffer.write(json.dumps(["ok", {"verdict": "pass", "role": req[2]}]).encode() + b"\\n")
                    else:
                        sys.stdout.buffer.write(json.dumps(["error", "unknown worker request"]).encode() + b"\\n")
                    sys.stdout.buffer.flush()
                """,
            )

            os.environ["SHEN_JIT_LEAK"] = "1"
            try:
                with worker.Worker(str(fake_worker)) as w:
                    self.assertEqual(w.echo({"hello": "v2"}), {"hello": "v2"})

                    scopes = [[], None, [], [], None, None, None]
                    envelopes = [None] * 6
                    policy = [[], [], [[], []], None, [], None, [], None, None, None]
                    self.assertEqual(
                        w.judge_v2(1000, scopes, envelopes, policy, query=["surface", ["http", "GET", "/notes"]]),
                        {"verdict": "pass", "query": ["surface", ["http", "GET", "/notes"]]},
                    )
                    self.assertEqual(
                        w.judge_role(1000, "faults", ["r", "p"], ["faults", [], [], []], [[]]),
                        {"verdict": "pass", "role": "faults"},
                    )

                    # Request exceeding MAX_FRAME is rejected before sending, worker stays usable.
                    with self.assertRaises(worker.WorkerError):
                        w.echo("x" * worker.MAX_FRAME)
                    self.assertEqual(w.echo("still-alive"), "still-alive")

                    # Response exceeding MAX_FRAME triggers WorkerError and closes/recovers cleanly.
                    with self.assertRaises(worker.WorkerError):
                        w.echo("oversize")
                    self.assertEqual(w.echo("recovered-after-oversize"), "recovered-after-oversize")

                    # Crash triggers WorkerError, and next call restarts automatically.
                    with self.assertRaises(worker.WorkerError):
                        w.echo("crash")
                    self.assertEqual(w.echo("restarted"), "restarted")

                    # Timeout triggers WorkerError, and next call recovers automatically.
                    with self.assertRaises(worker.WorkerError):
                        w.echo("sleep", timeout=0.15)
                    self.assertEqual(w.echo("after-timeout"), "after-timeout")
            finally:
                os.environ.pop("SHEN_JIT_LEAK", None)


if __name__ == "__main__":
    unittest.main()
