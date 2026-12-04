"""Standalone M5 tests for porting, faults, FODA features, and 3-tier claims."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from capcov import claims, evidence, faults, features, porting, surfaces


def _make_work(root, *, binding, key, envelopes):
    work = Path(root)
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence.write_canonical(work / "run.json", {"binding": binding, "authentication": evidence.run_mac(key, binding)}, durable=True)
    for role, env in envelopes.items():
        evidence.write_canonical(work / f"{role}.json", env, durable=True)
    return work


class _StubWorker:
    def __init__(self, report):
        self.report = report
        self.calls = []

    def judge_v2(self, budget, scopes, envelopes, policy, query=None, *, timeout=30):
        self.calls.append((budget, scopes, envelopes, policy, query))
        return self.report


class FeaturesFodaTests(unittest.TestCase):
    def _base_features(self):
        return {
            "active": "minimal",
            "mandatory": ["core"],
            "optional": ["archive", "audit"],
            "alt": [["storage", ["sqlite", "memory"]]],
            "or": [["auth", ["token", "session"]]],
            "requires": [["audit", "archive"]],
            "excludes": [["memory", "audit"]],
            "profiles": {
                "minimal": {"selected": ["core", "memory", "token"]},
                "full": {"selected": ["core", "sqlite", "token", "session", "archive", "audit"]},
            },
            "surfaces": {
                "POST /notes/{id}/archive": ["archive"],
                "GET /audit": ["audit"],
            },
        }

    def test_valid_profiles_and_worker_spec(self):
        spec = self._base_features()
        res = features.validate_profile(spec)
        self.assertEqual(res["profile"], "minimal")
        self.assertEqual(res["selected"], ["core", "memory", "token"])
        self.assertEqual(
            res["assignments"],
            [
                ["archive", False],
                ["audit", False],
                ["core", True],
                ["memory", True],
                ["session", False],
                ["sqlite", False],
                ["token", True],
            ],
        )
        self.assertEqual(
            res["surface_features"],
            [
                [["http", "GET", "/audit"], ["audit"]],
                [["http", "POST", "/notes/{param}/archive"], ["archive"]],
            ],
        )

        full_spec = features.build_spec(spec, profile="full")
        self.assertEqual(full_spec[0], "full")
        self.assertIn(["audit", True], full_spec[1])
        self.assertIsNone(features.build_spec(None))

    def test_invalid_foda_combinations_rejected(self):
        cases = []

        # 1. Missing mandatory
        s = self._base_features()
        s["profiles"]["bad"] = {"selected": ["memory", "token"]}
        cases.append(("bad", s, "mandatory"))

        # 2. alt == 0
        s = self._base_features()
        s["profiles"]["bad"] = {"selected": ["core", "token"]}
        cases.append(("bad", s, "alt"))

        # 3. alt > 1
        s = self._base_features()
        s["profiles"]["bad"] = {"selected": ["core", "sqlite", "memory", "token"]}
        cases.append(("bad", s, "alt"))

        # 4. or == 0
        s = self._base_features()
        s["profiles"]["bad"] = {"selected": ["core", "memory"]}
        cases.append(("bad", s, "or"))

        # 5. requires violated
        s = self._base_features()
        s["profiles"]["bad"] = {"selected": ["core", "sqlite", "token", "audit"]}
        cases.append(("bad", s, "requires"))

        # 6. excludes violated
        s = self._base_features()
        s["profiles"]["bad"] = {"selected": ["core", "memory", "token", "archive", "audit"]}
        cases.append(("bad", s, "excludes"))

        # 7. unknown feature in profile
        s = self._base_features()
        s["profiles"]["bad"] = {"selected": ["core", "memory", "token", "ghost"]}
        cases.append(("bad", s, "unknown feature"))

        # 8. unknown profile name
        cases.append(("nonexistent", self._base_features(), "unknown FODA profile"))

        for prof_name, feat_spec, expected_substr in cases:
            with self.subTest(expected=expected_substr):
                with self.assertRaises(features.FeatureValidationError) as ctx:
                    features.validate_profile(feat_spec, profile=prof_name)
                self.assertIn(expected_substr, str(ctx.exception))

        # 9. --profile when [features] absent
        with self.assertRaises(features.FeatureValidationError):
            features.validate_profile(None, profile="minimal")

        # 10. duplicate feature declaration across mandatory/optional
        s = self._base_features()
        s["optional"].append("core")
        with self.assertRaises(features.FeatureValidationError):
            features.validate_profile(s)


class ClaimsTests(unittest.TestCase):
    def test_inline_and_pinned_claims_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_root = Path(tmp)
            external_toml = policy_root / "extra-claims.toml"
            external_bytes = (
                '[[claims]]\n'
                'id = "delete-gap"\n'
                'tier = "gap"\n'
                'surface = "DELETE /notes/{id}"\n'
                'waived = true\n'
                'reason = "Planned for next release"\n'
            ).encode("utf-8")
            external_toml.write_bytes(external_bytes)
            config = {
                "claims": [
                    {
                        "id": "note-archive-persists",
                        "tier": "confirmed",
                        "surface": "POST /notes/{id}/archive",
                        "checks": ["journey:create-and-archive", "fault:sched-001"],
                        "waived": False,
                        "reason": "Backed by replay and fault harness",
                    },
                    {
                        "id": "list-inferred",
                        "tier": "inferred",
                        "waived": False,
                    },
                ],
                "claims_file": {
                    "path": "extra-claims.toml",
                    "sha256": evidence.digest(external_bytes),
                },
            }
            loaded = claims.load_claims(policy_root, config)
            self.assertEqual(
                loaded,
                [
                    [
                        "note-archive-persists",
                        "confirmed",
                        ["http", "POST", "/notes/{param}/archive"],
                        [["journey", "create-and-archive"], ["fault", "sched-001"]],
                        False,
                        "Backed by replay and fault harness",
                    ],
                    [
                        "list-inferred",
                        "inferred",
                        None,
                        [],
                        False,
                        None,
                    ],
                    [
                        "delete-gap",
                        "gap",
                        ["http", "DELETE", "/notes/{param}"],
                        [],
                        True,
                        "Planned for next release",
                    ],
                ],
            )

    def test_json_claims_file_and_validation_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_root = Path(tmp)
            json_path = policy_root / "claims.json"
            payload = evidence.canonical({
                "claims": [
                    {"id": "c1", "tier": "confirmed", "checks": ["vector:v1"], "waived": False}
                ]
            })
            json_path.write_bytes(payload)
            loaded = claims.load_claims(
                policy_root,
                {"claims_file": {"path": "claims.json", "sha256": evidence.digest(payload)}},
            )
            self.assertEqual(loaded, [["c1", "confirmed", None, [["vector", "v1"]], False, None]])

            # Tampered sha256
            with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
                claims.load_claims(policy_root, {"claims_file": {"path": "claims.json", "sha256": "0" * 64}})

            # Traversal outside policy_root
            with self.assertRaises(ValueError):
                claims.load_claims(policy_root, {"claims_file": {"path": "../claims.json", "sha256": "0" * 64}})

            # Duplicate ID across inline & file
            with self.assertRaisesRegex(ValueError, "duplicate claim id"):
                claims.load_claims(
                    policy_root,
                    {
                        "claims": [{"id": "c1", "tier": "gap", "waived": False}],
                        "claims_file": {"path": "claims.json", "sha256": evidence.digest(payload)},
                    },
                )

            # Missing explicit boolean waived
            with self.assertRaisesRegex(ValueError, "explicit boolean 'waived'"):
                claims.normalize_claim({"id": "c2", "tier": "gap"})
            with self.assertRaisesRegex(ValueError, "explicit boolean 'waived'"):
                claims.normalize_claim({"id": "c2", "tier": "gap", "waived": "true"})

            # Invalid tier or check prefix
            with self.assertRaisesRegex(ValueError, "invalid tier"):
                claims.normalize_claim({"id": "c2", "tier": "speculative", "waived": False})
            with self.assertRaisesRegex(ValueError, "unsupported claim check kind"):
                claims.normalize_claim({"id": "c2", "tier": "confirmed", "checks": ["static:foo"], "waived": False})
            with self.assertRaisesRegex(ValueError, "invalid claim check target"):
                claims.normalize_claim({"id": "c2", "tier": "confirmed", "checks": ["journey:"], "waived": False})


class PortingTests(unittest.TestCase):
    def _setup_valid_incumbent(self, tmp_path, *, include_replay=True, verdict="pass", env_unresolved=()):
        policy_root = tmp_path / "policy"
        target_root = tmp_path / "target"
        work_dir = tmp_path / "work"
        policy_root.mkdir()
        target_root.mkdir()
        (target_root / "main.go").write_text("package main\nfunc listNotes() {}\n", encoding="utf-8")

        config_text = (
            '[capcov]\n'
            'source = "."\n'
            '[[adapters]]\n'
            'name = "treesitter-routes"\n'
            'language = "go"\n'
            'globs = ["*.go"]\n'
            '[observe]\n'
            'origin = "http://127.0.0.1:8080"\n'
        )
        if include_replay:
            config_text += (
                '[replay.journeys.create-and-archive]\n'
                'steps = [{method = "POST", path = "/notes", capture = {id = {json = "/id"}}}, '
                '{method = "POST", path = "/notes/{id}/archive"}]\n'
                '[vectors.archive-missing]\n'
                'method = "POST"\n'
                'path = "/notes/missing/archive"\n'
                '[[flows.transitions]]\n'
                'name = "list-notes"\n'
                'step = {method = "GET", path = "/notes", status = 200}\n'
            )
        config_path = policy_root / "capcov.toml"
        config_path.write_text(config_text, encoding="utf-8")

        policy_sha = evidence.digest(config_path.read_bytes())
        source_sha, _ = evidence.snapshot(target_root, ["*.go"])

        work_dir.mkdir(mode=0o700)
        key = evidence.local_key(work_dir / "key", create=True)
        binding = evidence.issue_run_ticket(
            work_dir,
            key,
            source_sha256=source_sha,
            policy_sha256=policy_sha,
            source_patterns=["*.go"],
        )["binding"]
        run_id = binding["run_id"]

        static_issuer = evidence.producer_identity("static", "treesitter-v2", b"static")
        observe_issuer = evidence.producer_identity("observe", "har-observer-v2", b"observe")
        replay_issuer = evidence.producer_identity("replay", "replay-v2", b"replay")

        static_env = evidence.seal(
            key,
            static_issuer,
            binding,
            facts=[
                {"rel": "static_surface", "args": [["http", "GET", "/notes"], "listNotes", "main.go", 2]},
                {"rel": "static_branch", "args": [["http", "POST", "/notes/{id}/archive"], "guard:not-found", "guard", "main.go", 2]},
                {"rel": "handler_symbol", "args": [["http", "POST", "/notes/{id}/archive"], "local:main.go:archive", "main.go", 2]},
                {"rel": "store_op", "args": ["local:main.go:archive", "notes", "write", "main.go", 2]},
            ],
            closed=[{"rel": "static_surface", "scope_args": [source_sha, policy_sha], "predicate": "static-inventory/v2"}],
            unresolved=list(env_unresolved),
        )
        observe_env = evidence.seal(
            key,
            observe_issuer,
            binding,
            artifact_sha256=evidence.digest(b"har-bytes"),
            facts=[
                {"rel": "runtime_surface", "args": [["http", "GET", "/notes"], 200]},
            ],
            closed=[{"rel": "runtime_surface", "scope_args": [run_id, "http", "127.0.0.1", 8080], "predicate": "har-capture/v2"}],
        )

        envelopes = {"static": static_env, "observe": observe_env}
        if include_replay:
            replay_env = evidence.seal(
                key,
                replay_issuer,
                binding,
                facts=[
                    {
                        "rel": "replay_step",
                        "args": [
                            "create-and-archive",
                            0,
                            ["http", "POST", "/notes"],
                            "pass",
                            {
                                "status": 201,
                                "body_sha256": "a" * 64,
                                "items": [
                                    {"field": "json", "pointer": "/title", "expected": "hello", "observed": "hello", "match": True},
                                    {"field": "json_predicate", "pointer": "/id", "predicate": {"type": "string"}, "observed": "1", "match": True},
                                    {"field": "sqlite", "phase": "before", "lookup": {"table": "notes"}, "expected": 0, "observed": 0, "match": True},
                                    {"field": "sqlite", "phase": "after", "lookup": {"table": "notes"}, "expected": 1, "observed": 1, "match": True},
                                ],
                            },
                        ],
                    },
                    {
                        "rel": "replay_step",
                        "args": [
                            "create-and-archive",
                            1,
                            ["http", "POST", "/notes/{id}/archive"],
                            "pass",
                            {"status": 200},
                        ],
                    },
                    {
                        "rel": "vector_case",
                        "args": [
                            "archive-missing",
                            ["http", "POST", "/notes/{id}/archive"],
                            "pass",
                            {"status": 404},
                        ],
                    },
                ],
                closed=[{"rel": "replay_step", "scope_args": [run_id, policy_sha], "predicate": "behavioral-replay/v2"}],
            )
            envelopes["replay"] = replay_env

        for role, env in envelopes.items():
            evidence.write_canonical(work_dir / f"{role}.json", env, durable=True)

        report = {
            "verdict": verdict,
            "unresolved": list(env_unresolved),
            "completeness": {
                "declared": None,
                "static": True,
                "scip": False,
                "observe": True,
                "branch_trace": True,
                "outcomes": True,
                "replay": True,
                "faults": True,
            },
            "findings": [
                {
                    "surface": "GET /notes",
                    "surface_tuple": ["http", "GET", "/notes"],
                    "declared": None,
                    "discovered": {"status": "present", "complete": True, "support": []},
                    "exercised": {"status": "present", "complete": True, "support": []},
                    "reachable_stores": [],
                },
                {
                    "surface": "POST /notes/{param}/archive",
                    "surface_tuple": ["http", "POST", "/notes/{param}/archive"],
                    "declared": None,
                    "discovered": {"status": "present", "complete": True, "support": []},
                    "exercised": {"status": "present", "complete": True, "support": []},
                    "reachable_stores": [["notes", "write"]],
                },
            ],
            "branches": [
                {
                    "surface": "branch:POST /notes/{param}/archive#guard:not-found",
                    "parent_tuple": ["http", "POST", "/notes/{param}/archive"],
                    "branch_id": "guard:not-found",
                    "status": "present",
                },
                {
                    "surface": "branch:POST /notes/{param}/archive#guard:exempted",
                    "parent_tuple": ["http", "POST", "/notes/{param}/archive"],
                    "branch_id": "guard:exempted",
                    "status": "absent",
                },
            ],
        }
        return policy_root, target_root, config_path, work_dir, key, binding, envelopes, report

    def test_record_projects_expectations_and_loads_with_sha_pinning(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            policy_root, target_root, config_path, work_dir, _, binding, _, report = self._setup_valid_incumbent(tmp_path)
            stub = _StubWorker(report)
            out_path = policy_root / "expectations.json"

            doc = porting.record(work_dir, out_path, config_path=config_path, target_root=target_root, worker=stub)
            self.assertEqual(len(stub.calls), 1)
            self.assertEqual(
                stub.calls[0][3][8],
                [[["create-and-archive", 2], ["flow-list-notes", 1]], ["archive-missing"]],
            )
            self.assertEqual(doc["format"], "capcov-expectations/v2")
            self.assertEqual(doc["incumbent_run_id"], binding["run_id"])
            self.assertEqual(doc["incumbent_source_sha256"], binding["source_sha256"])
            self.assertEqual(doc["policy_sha256"], binding["policy_sha256"])

            # Deterministic checks projection strips volatile body_sha256, json_predicate, sqlite before
            step0 = doc["journeys"]["create-and-archive"][0]
            self.assertEqual(step0["checks"]["status"], 201)
            self.assertNotIn("body_sha256", step0["checks"])
            self.assertEqual(
                step0["checks"]["items"],
                [
                    {"expected": "hello", "field": "json", "match": True, "pointer": "/title"},
                    {"expected": 1, "field": "sqlite", "lookup": {"table": "notes"}, "match": True, "phase": "after"},
                ],
            )
            self.assertEqual(doc["branches"], [[["http", "POST", "/notes/{param}/archive"], "guard:not-found"]])
            self.assertEqual(doc["store_ops"], [[["http", "POST", "/notes/{param}/archive"], "notes", "write"]])
            self.assertEqual(doc["vectors"]["archive-missing"]["surface"], ["http", "POST", "/notes/{param}/archive"])

            sha = evidence.digest(out_path.read_bytes())
            loaded = porting.load_expectations(policy_root, {"path": "expectations.json", "sha256": sha})
            self.assertEqual(loaded, doc)
            worker_exp = porting.to_worker_expectations(loaded)
            self.assertEqual(len(worker_exp), 5)

            # Tampered sha256 rejected
            with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
                porting.load_expectations(policy_root, {"path": "expectations.json", "sha256": "f" * 64})

    def test_record_refuses_incomplete_unresolved_or_failing_incumbent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, target_root, config_path, work_dir, key, binding, envs, report = self._setup_valid_incumbent(
                tmp_path, verdict="fail"
            )
            out_path = tmp_path / "exp.json"
            with self.assertRaisesRegex(ValueError, "verdict"):
                porting.record(work_dir, out_path, config_path=config_path, target_root=target_root, worker=_StubWorker(report))
            self.assertFalse(out_path.exists())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, target_root, config_path, work_dir, _, _, _, report = self._setup_valid_incumbent(
                tmp_path, env_unresolved=[["go-parse-error", "main.go", 1]]
            )
            with self.assertRaisesRegex(ValueError, "unresolved"):
                porting.record(work_dir, tmp_path / "exp.json", config_path=config_path, target_root=target_root, worker=_StubWorker(report))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, target_root, config_path, work_dir, key, binding, envs, report = self._setup_valid_incumbent(tmp_path)
            # Strip completeness witness from observe.json
            bad_obs = evidence.seal(
                key,
                envs["observe"]["producer"],
                binding,
                artifact_sha256=envs["observe"]["artifact_sha256"],
                facts=envs["observe"]["facts"],
                closed=[],
            )
            evidence.write_canonical(work_dir / "observe.json", bad_obs, durable=True)
            with self.assertRaisesRegex(ValueError, "completeness witnesses"):
                porting.record(work_dir, tmp_path / "exp.json", config_path=config_path, target_root=target_root, worker=_StubWorker(report))

    def test_parse_overrides_all_kinds_and_validation(self):
        spec = {
            "path": "expectations.json",
            "sha256": "a" * 64,
            "overrides": [
                {
                    "kind": "surface",
                    "surface": "GET /notes/{note_id}",
                    "incumbent": ["present", "absent"],
                    "expected": ["present", "present"],
                    "reason": "Fixed unexercised incumbent endpoint",
                },
                {
                    "kind": "journey",
                    "key": "create-and-archive",
                    "incumbent": "fail",
                    "expected": "pass",
                    "reason": "Fixed persistence bug",
                },
                {
                    "kind": "vector",
                    "key": "archive-missing",
                    "incumbent": "fail",
                    "expected": "pass",
                    "reason": "Now returns 404",
                },
                {
                    "kind": "branch",
                    "surface": "branch:POST /notes/{id}/archive#guard:not-found",
                    "incumbent": "absent",
                    "expected": "present",
                    "reason": "Branch now exercised",
                },
                {
                    "kind": "store_op",
                    "surface": "POST /notes/{id}/archive",
                    "store": "notes",
                    "op": "write",
                    "incumbent": "absent",
                    "expected": "present",
                    "reason": "Persists to notes store",
                },
            ],
        }
        parsed = porting.parse_overrides(spec)
        self.assertEqual(
            parsed,
            [
                ["surface", ["http", "GET", "/notes/{param}"], ["present", "absent"], ["present", "present"], "Fixed unexercised incumbent endpoint"],
                ["journey", "create-and-archive", "fail", "pass", "Fixed persistence bug"],
                ["vector", "archive-missing", "fail", "pass", "Now returns 404"],
                ["branch", ["branch", ["http", "POST", "/notes/{param}/archive"], "guard:not-found"], "absent", "present", "Branch now exercised"],
                ["store_op", [["http", "POST", "/notes/{param}/archive"], "notes", "write"], "absent", "present", "Persists to notes store"],
            ],
        )

        with self.assertRaisesRegex(ValueError, "invalid override kind"):
            porting.parse_overrides([{"kind": "unknown", "key": "x", "incumbent": 1, "expected": 2, "reason": "r"}])
        with self.assertRaisesRegex(ValueError, "reason"):
            porting.parse_overrides([{"kind": "journey", "key": "j", "incumbent": "a", "expected": "b", "reason": "   "}])

    def test_diff_authenticated_deltas_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            inc_work = tmp_path / "inc"
            cand_work = tmp_path / "cand"
            key1 = b"\x01" * 32
            key2 = b"\x02" * 32
            inc_work.mkdir(mode=0o700)
            cand_work.mkdir(mode=0o700)
            evidence.write_canonical(inc_work / "key", {})  # replaced below
            (inc_work / "key").write_bytes(key1)
            (inc_work / "key").chmod(0o600)
            (cand_work / "key").write_bytes(key2)
            (cand_work / "key").chmod(0o600)

            b1 = evidence.issue_run_ticket(
                inc_work, key1, source_sha256="1" * 64, policy_sha256="a" * 64, source_patterns=["*.go"]
            )["binding"]
            b2 = evidence.issue_run_ticket(
                cand_work, key2, source_sha256="2" * 64, policy_sha256="a" * 64, source_patterns=["*.go"]
            )["binding"]

            s_id = evidence.producer_identity("static", "treesitter-v2", b"s")
            o_id = evidence.producer_identity("observe", "har-observer-v2", b"o")
            r_id = evidence.producer_identity("replay", "replay-v2", b"r")

            _make_work(
                inc_work,
                binding=b1,
                key=key1,
                envelopes={
                    "static": evidence.seal(
                        key1, s_id, b1,
                        facts=[
                            {"rel": "static_surface", "args": [["http", "GET", "/notes"], "list", "a.go", 1]},
                            {"rel": "static_surface", "args": [["http", "POST", "/notes/{id}/archive"], "arch", "a.go", 2]},
                            {"rel": "static_branch", "args": [["http", "POST", "/notes/{id}/archive"], "guard:404", "guard", "a.go", 3]},
                            {"rel": "handler_symbol", "args": [["http", "POST", "/notes/{id}/archive"], "sym:arch", "a.go", 2]},
                            {"rel": "store_op", "args": ["sym:arch", "notes", "write", "a.go", 4]},
                        ],
                        closed=[{"rel": "static_surface", "scope_args": ["1" * 64, "a" * 64], "predicate": "static-inventory/v2"}],
                    ),
                    "observe": evidence.seal(
                        key1, o_id, b1,
                        artifact_sha256="3" * 64,
                        facts=[
                            {"rel": "runtime_surface", "args": [["http", "GET", "/notes"], 200]},
                            {"rel": "runtime_surface", "args": [["http", "POST", "/notes/7/archive"], 200]},
                            {"rel": "runtime_branch", "args": [["http", "POST", "/notes/{id}/archive"], "guard:404", "t1"]},
                        ],
                        closed=[
                            {"rel": "runtime_surface", "scope_args": [b1["run_id"], "http", "127.0.0.1", 8080], "predicate": "har-capture/v2"},
                            {"rel": "runtime_branch", "scope_args": [b1["run_id"], "a" * 64], "predicate": "branch-trace/v2"},
                        ],
                    ),
                    "replay": evidence.seal(
                        key1, r_id, b1,
                        facts=[
                            {"rel": "replay_step", "args": ["j1", 0, ["http", "POST", "/notes"], "pass", {"status": 201}]},
                            {"rel": "vector_case", "args": ["v1", ["http", "POST", "/notes/{id}/archive"], "pass", {"status": 404}]},
                        ],
                        closed=[{"rel": "replay_step", "scope_args": [b1["run_id"], "a" * 64], "predicate": "behavioral-replay/v2"}],
                    ),
                },
            )

            _make_work(
                cand_work,
                binding=b2,
                key=key2,
                envelopes={
                    "static": evidence.seal(
                        key2, s_id, b2,
                        facts=[
                            {"rel": "static_surface", "args": [["http", "GET", "/notes"], "list", "a.go", 1]},
                            {"rel": "static_surface", "args": [["http", "POST", "/notes/{id}/archive"], "arch", "a.go", 2]},
                            {"rel": "static_branch", "args": [["http", "POST", "/notes/{id}/archive"], "guard:404", "guard", "a.go", 3]},
                            {"rel": "handler_symbol", "args": [["http", "POST", "/notes/{id}/archive"], "sym:arch", "a.go", 2]},
                            {"rel": "store_op", "args": ["sym:arch", "notes", "delete", "a.go", 4]},
                        ],
                        closed=[{"rel": "static_surface", "scope_args": ["2" * 64, "a" * 64], "predicate": "static-inventory/v2"}],
                    ),
                    "observe": evidence.seal(
                        key2, o_id, b2,
                        artifact_sha256="4" * 64,
                        facts=[
                            {"rel": "runtime_surface", "args": [["http", "GET", "/notes"], 200]},
                        ],
                        closed=[
                            {"rel": "runtime_surface", "scope_args": [b2["run_id"], "http", "127.0.0.1", 8080], "predicate": "har-capture/v2"},
                            {"rel": "runtime_branch", "scope_args": [b2["run_id"], "a" * 64], "predicate": "branch-trace/v2"},
                        ],
                    ),
                    "replay": evidence.seal(
                        key2, r_id, b2,
                        facts=[
                            {"rel": "replay_step", "args": ["j1", 0, ["http", "POST", "/notes"], "fail", {"status": 500}]},
                            {"rel": "vector_case", "args": ["v1", ["http", "POST", "/notes/{id}/archive"], "pass", {"status": 404}]},
                        ],
                        closed=[{"rel": "replay_step", "scope_args": [b2["run_id"], "a" * 64], "predicate": "behavioral-replay/v2"}],
                    ),
                },
            )

            delta = porting.diff(inc_work, cand_work)
            self.assertEqual(len(delta["surface_deltas"]), 1)
            self.assertEqual(delta["surface_deltas"][0]["surface"], "POST /notes/{param}/archive")
            self.assertEqual(delta["surface_deltas"][0]["incumbent"], {"discovered": "present", "exercised": "present"})
            self.assertEqual(delta["surface_deltas"][0]["candidate"], {"discovered": "present", "exercised": "absent"})

            self.assertEqual(len(delta["branch_deltas"]), 1)
            self.assertEqual(delta["branch_deltas"][0]["candidate"], "absent")
            self.assertEqual(
                [(row["op"], row["change"], row["incumbent"], row["candidate"]) for row in delta["store_deltas"]],
                [("delete", "unknown", "unknown", "present"), ("write", "unknown", "present", "unknown")],
            )
            self.assertEqual(len(delta["journey_deltas"]), 1)
            self.assertEqual(delta["journey_deltas"][0]["journey"], "j1")
            self.assertEqual(delta["vector_deltas"], [])
            self.assertEqual(delta["unresolved"], [])

            # A branch trace closes branches, and a SCIP witness closes the reachable graph.
            # Neither establishes completeness for the surface inventory or HTTP observations.
            archive = ["http", "POST", "/notes/{id}/archive"]
            scip_witness = {"rel": "call_edge", "scope_args": ["2" * 64, "d" * 64], "predicate": "scip-graph/v2"}
            static_facts = [{"rel": "handler_symbol", "args": [archive, "sym:arch", "a.go", 2]}]
            for unresolved_call, store_status in (([], "absent"), ([
                {"rel": "unresolved_call", "args": ["sym:arch", "dynamic", "a.go", 5]}
            ], "unknown")):
                _make_work(
                    cand_work, binding=b2, key=key2, envelopes={
                        "static": evidence.seal(
                            key2, s_id, b2, facts=static_facts + unresolved_call, closed=[scip_witness],
                        ),
                        "observe": evidence.seal(
                            key2, o_id, b2, artifact_sha256="4" * 64,
                            closed=[{"rel": "runtime_branch", "scope_args": [b2["run_id"], "a" * 64], "predicate": "branch-trace/v2"}],
                        ),
                    },
                )
                (cand_work / "replay.json").unlink(missing_ok=True)
                delta = porting.diff(inc_work, cand_work)
                self.assertEqual(len(delta["surface_deltas"]), 2)
                for row in delta["surface_deltas"]:
                    self.assertEqual(row["change"], "unknown")
                    self.assertEqual(row["candidate"], {"discovered": "unknown", "exercised": "unknown"})
                self.assertEqual(delta["branch_deltas"][0]["candidate"], "absent")
                self.assertEqual(delta["branch_deltas"][0]["change"], "unknown")
                self.assertEqual(delta["store_deltas"][0]["candidate"], store_status)
                self.assertEqual(delta["store_deltas"][0]["change"], "removed" if store_status == "absent" else "unknown")
                self.assertEqual(delta["journey_deltas"][0]["change"], "unknown")
                self.assertEqual(delta["vector_deltas"][0]["change"], "unknown")

            # Tamper candidate static.json -> diff rejects
            (cand_work / "static.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                porting.diff(inc_work, cand_work)

    def test_record_wires_full_policy_features_claims_faults_and_contract_scopes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            policy_root = tmp_path / "policy"
            target_root = tmp_path / "target"
            work_dir = tmp_path / "work"
            policy_root.mkdir()
            target_root.mkdir()
            (target_root / "main.go").write_text("package main\nfunc listNotes() {}\n", encoding="utf-8")
            (target_root / "openapi.json").write_text('{"openapi":"3.0.0","paths":{}}\n', encoding="utf-8")

            config_path = policy_root / "capcov.toml"
            config_path.write_text(
                '[capcov]\n'
                'source = "."\n'
                '[[adapters]]\n'
                'name = "treesitter-routes"\n'
                'language = "go"\n'
                'globs = ["*.go"]\n'
                '[contract]\n'
                'openapi = "openapi.json"\n'
                '[observe]\n'
                'branch_trace = "trace.jsonl"\n'
                '[cli]\n'
                'binary = "notes"\n'
                '[outcomes]\n'
                'command = ["true"]\n'
                'required = { basic = ["TestA"] }\n'
                '[faults]\n'
                'max_schedules = 2\n'
                'inject = ["timeout"]\n'
                'ops = [{name = "op1", method = "POST", path = "/notes"}]\n'
                '[features]\n'
                'active = "base"\n'
                'mandatory = ["core"]\n'
                '[features.profiles.base]\n'
                'selected = ["core"]\n'
                '[[claims]]\n'
                'id = "c1"\n'
                'tier = "confirmed"\n'
                'checks = ["outcome:basic"]\n'
                'waived = false\n',
                encoding="utf-8",
            )
            policy_sha = evidence.digest(config_path.read_bytes())
            source_sha, _ = evidence.snapshot(target_root, ["*.go"], ["openapi.json"])
            work_dir.mkdir(mode=0o700)
            key = evidence.local_key(work_dir / "key", create=True)
            binding = evidence.issue_run_ticket(
                work_dir,
                key,
                source_sha256=source_sha,
                policy_sha256=policy_sha,
                source_patterns=["*.go"],
                source_files=["openapi.json"],
                profile="base",
                binary_sha256="b" * 64,
            )["binding"]
            run_id = binding["run_id"]
            envs = {
                "static": evidence.seal(
                    key, evidence.producer_identity("static", "treesitter-v2", b"s"), binding,
                    facts=[{"rel": "static_surface", "args": [["http", "GET", "/notes"], "list", "main.go", 2]}],
                    closed=[{"rel": "static_surface", "scope_args": [source_sha, policy_sha], "predicate": "static-inventory/v2"}],
                ),
                "contract": evidence.seal(
                    key, evidence.producer_identity("contract", "openapi-v2", b"c"), binding,
                    facts=[{"rel": "declared_surface", "args": [["http", "GET", "/notes"], "openapi.json", "/paths/~1notes/get"]}],
                    closed=[{"rel": "declared_surface", "scope_args": [source_sha, policy_sha], "predicate": "openapi-inventory/v2"}],
                ),
                "observe": evidence.seal(
                    key, evidence.producer_identity("observe", "cli-v2", b"o"), binding,
                    artifact_sha256="1" * 64,
                    facts=[{"rel": "runtime_surface", "args": [["cli", ["notes"], []], 0]}],
                    closed=[
                        {"rel": "runtime_surface", "scope_args": [run_id, "b" * 64], "predicate": "cli-transcript/v2"},
                        {"rel": "runtime_branch", "scope_args": [run_id, policy_sha], "predicate": "branch-trace/v2"},
                    ],
                ),
                "outcomes": evidence.seal(
                    key, evidence.producer_identity("outcomes", "junit-v2", b"u"), binding,
                    artifact_sha256="2" * 64,
                    facts=[{"rel": "command_exit", "args": [0]}, {"rel": "test_observation", "args": ["TestA", ["passed"]]}],
                    closed=[{"rel": "test_observation", "scope_args": [run_id, policy_sha], "predicate": "junit-outcomes/v2"}],
                ),
                "faults": evidence.seal(
                    key, faults.ISSUER, binding,
                    facts=[
                        {"rel": "fault_history", "args": ["clean", [{"seq": 0, "op": "op1", "kind": "ok", "idempotency_key": "k", "effect_id": "e", "store": "p"}]]},
                        {"rel": "fault_final_state", "args": ["clean", {"stores": {"p": {"effects": {"e": 1}, "records": {}}}}]},
                    ],
                    closed=[{"rel": "fault_history", "scope_args": [run_id, policy_sha], "predicate": "fault-schedules/v2"}],
                ),
            }
            for role, env in envs.items():
                evidence.write_canonical(work_dir / f"{role}.json", env, durable=True)

            report = {
                "verdict": "pass",
                "unresolved": [],
                "completeness": {
                    "declared": True, "static": True, "scip": False,
                    "observe": True, "branch_trace": True, "outcomes": True, "replay": True, "faults": True,
                },
                "findings": [
                    {
                        "surface": "GET /notes",
                        "surface_tuple": ["http", "GET", "/notes"],
                        "declared": {"status": "present", "complete": True, "support": []},
                        "discovered": {"status": "present", "complete": True, "support": []},
                        "exercised": {"status": "present", "complete": True, "support": []},
                        "reachable_stores": [],
                    }
                ],
                "branches": [],
            }
            stub = _StubWorker(report)
            doc = porting.record(work_dir, policy_root / "exp.json", config_path=config_path, target_root=target_root, worker=stub)
            self.assertEqual(doc["surfaces"][0]["declared"], "present")
            _, scopes, _, policy, _ = stub.calls[0]
            self.assertEqual(scopes[2], [["openapi-inventory/v2", [source_sha, policy_sha]]])
            self.assertEqual(scopes[3], [
                ["cli-transcript/v2", [run_id, "b" * 64]],
                ["branch-trace/v2", [run_id, policy_sha]],
            ])
            self.assertEqual(scopes[4], [run_id, policy_sha])
            self.assertEqual(scopes[6], [run_id, policy_sha])
            self.assertEqual(policy[5], ["base", [["core", True]], []])  # FeaturesSpec
            self.assertEqual(policy[6], [["c1", "confirmed", None, [["outcome", "basic"]], False, None]])  # ClaimsSpec
            self.assertEqual(policy[9], [["clean", "sched-001-op1-timeout"]])  # FaultPolicy


class _FaultTargetState:
    def __init__(self, *, idempotent):
        self.idempotent = idempotent
        self.lock = threading.Lock()
        self.effects = {}
        self.records = {}
        self.seen_keys = set()

    def reset(self):
        with self.lock:
            self.effects.clear()
            self.records.clear()
            self.seen_keys.clear()


def _start_fault_target(*, idempotent):
    state = _FaultTargetState(idempotent=idempotent)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/__probe":
                with state.lock:
                    body = json.dumps({"effects": dict(state.effects), "records": dict(state.records)}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b""
            if self.path == "/__reset":
                state.reset()
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/notes":
                idem_key = self.headers.get("Idempotency-Key", "")
                eff_id = self.headers.get("X-CapCov-Effect-Id", "create_note")
                with state.lock:
                    if state.idempotent and idem_key and idem_key in state.seen_keys:
                        pass
                    else:
                        if idem_key:
                            state.seen_keys.add(idem_key)
                        state.effects[eff_id] = state.effects.get(eff_id, 0) + 1
                        state.records[eff_id] = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                resp = b'{"ok":true}'
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state


class FaultsHarnessTests(unittest.TestCase):
    def _binding(self):
        nonce = "ab" * 32
        return {
            "nonce": nonce,
            "policy_sha256": "cd" * 32,
            "run_id": evidence.digest(bytes.fromhex(nonce)),
            "source_patterns": ["*.go"],
            "source_sha256": "ef" * 32,
            "verification": "exact",
        }

    def test_idempotent_vs_naive_vs_unsettled_schedules(self):
        faults_spec = {
            "max_schedules": 8,
            "inject": ["timeout", "http_503", "crash_before", "crash_after"],
            "timeout_seconds": 0.1,
            "reset_path": "/__reset",
            "ops": [
                {
                    "name": "create_note",
                    "method": "POST",
                    "path": "/notes",
                    "request_json": {"title": "fault-test"},
                    "idempotency_header": "Idempotency-Key",
                    "store": "primary",
                    "effect_id": "op_create_note",
                }
            ],
            "stores": [{"name": "primary", "probe_path": "/__probe"}],
        }
        binding = self._binding()
        expected_ids = ["clean", "sched-001-create_note-timeout", "sched-002-create_note-http_503", "sched-003-create_note-crash_before", "sched-004-create_note-crash_after"]
        self.assertEqual(faults.schedule_ids(faults_spec), expected_ids)
        self.assertEqual(faults.policy(faults_spec), [expected_ids])

        # 1. Idempotent server: every schedule applies op_create_note exactly once
        server, _ = _start_fault_target(idempotent=True)
        try:
            origin = ("http", "127.0.0.1", server.server_address[1])
            with tempfile.TemporaryDirectory() as tmp:
                res = faults.collect(faults_spec, origin, Path(tmp), binding)
                self.assertIsNone(res["artifact_sha256"])
                self.assertEqual(res["unresolved"], [])
                self.assertEqual(
                    res["closed"],
                    [{"rel": "fault_history", "scope_args": [binding["run_id"], binding["policy_sha256"]], "predicate": "fault-schedules/v2"}],
                )
                evidence.validate_rows("faults", res["facts"], res["closed"], res["unresolved"])
                states = {r["args"][0]: r["args"][1] for r in res["facts"] if r["rel"] == "fault_final_state"}
                histories = {r["args"][0]: r["args"][1] for r in res["facts"] if r["rel"] == "fault_history"}
                for sid in expected_ids:
                    self.assertEqual(states[sid]["stores"]["primary"]["effects"], {"op_create_note": 1})
                    kinds = [ev["kind"] for ev in histories[sid]]
                    self.assertEqual(kinds[-1], "ok")
        finally:
            server.shutdown()
            server.server_close()

        # 2. Naive server: timeout, http_503, and crash_after double-apply (count == 2)
        server, _ = _start_fault_target(idempotent=False)
        try:
            origin = ("http", "127.0.0.1", server.server_address[1])
            with tempfile.TemporaryDirectory() as tmp:
                res = faults.collect(faults_spec, origin, Path(tmp), binding)
                evidence.validate_rows("faults", res["facts"], res["closed"], res["unresolved"])
                states = {r["args"][0]: r["args"][1] for r in res["facts"] if r["rel"] == "fault_final_state"}
                self.assertEqual(states["clean"]["stores"]["primary"]["effects"]["op_create_note"], 1)
                self.assertEqual(states["sched-003-create_note-crash_before"]["stores"]["primary"]["effects"]["op_create_note"], 1)
                for dup_sid in ("sched-001-create_note-timeout", "sched-002-create_note-http_503", "sched-004-create_note-crash_after"):
                    self.assertEqual(states[dup_sid]["stores"]["primary"]["effects"]["op_create_note"], 2)
        finally:
            server.shutdown()
            server.server_close()

        # 4. max_schedules bounds enumeration deterministically
        capped_spec = {
            **faults_spec,
            "max_schedules": 3,
            "ops": [
                *faults_spec["ops"],
                {"name": "second_op", "method": "POST", "path": "/notes", "idempotency_header": "Idempotency-Key"},
            ],
        }
        self.assertEqual(
            faults.schedule_ids(capped_spec),
            ["clean", "sched-001-create_note-timeout", "sched-002-create_note-http_503"],
        )

        # 3. Unsettled (retry = False): fault-schedules/v2 witness issued cleanly, EventSeq ends in 'info'
        unsettled_spec = {**faults_spec, "retry": False, "inject": ["timeout"]}
        server, _ = _start_fault_target(idempotent=True)
        try:
            origin = ("http", "127.0.0.1", server.server_address[1])
            with tempfile.TemporaryDirectory() as tmp:
                res = faults.collect(unsettled_spec, origin, Path(tmp), binding)
                evidence.validate_rows("faults", res["facts"], res["closed"], res["unresolved"])
                self.assertEqual(len(res["closed"]), 1)
                histories = {r["args"][0]: r["args"][1] for r in res["facts"] if r["rel"] == "fault_history"}
                self.assertEqual([e["kind"] for e in histories["sched-001-create_note-timeout"]], ["invoke", "info"])
        finally:
            server.shutdown()
            server.server_close()

    def test_sqlite_store_snapshot_and_confinement(self):
        server, _ = _start_fault_target(idempotent=True)
        try:
            origin = ("http", "127.0.0.1", server.server_address[1])
            with tempfile.TemporaryDirectory() as tmp:
                fixture_root = Path(tmp)
                db_path = fixture_root / "app.db"
                with sqlite3.connect(db_path) as conn:
                    conn.execute("CREATE TABLE effects (effect_id TEXT PRIMARY KEY, cnt INTEGER)")
                    conn.execute("CREATE TABLE notes (id TEXT PRIMARY KEY, title TEXT)")
                    conn.execute("INSERT INTO effects VALUES ('e1', 1)")
                    conn.execute("INSERT INTO notes VALUES ('1', 'hello')")
                    conn.commit()

                spec = {
                    "max_schedules": 1,
                    "inject": ["timeout"],
                    "timeout_seconds": 0.1,
                    "ops": [{"name": "ping", "method": "POST", "path": "/notes", "effect_id": "e1"}],
                    "stores": [
                        {
                            "name": "sqlstore",
                            "sqlite": {
                                "path": "app.db",
                                "effects_query": "SELECT effect_id, cnt FROM effects",
                                "records_query": "SELECT id, title FROM notes",
                            },
                        }
                    ],
                }
                res = faults.collect(spec, origin, fixture_root, self._binding())
                evidence.validate_rows("faults", res["facts"], res["closed"], res["unresolved"])
                snap = [r["args"][1] for r in res["facts"] if r["rel"] == "fault_final_state"][0]
                self.assertEqual(snap["stores"]["sqlstore"]["records"], {"1": "hello"})

                # Path traversal in sqlite.path must be rejected
                bad_spec = {
                    **spec,
                    "stores": [
                        {
                            "name": "sqlstore",
                            "sqlite": {
                                "path": "../escape.db",
                                "effects_query": "SELECT effect_id, cnt FROM effects",
                            },
                        }
                    ],
                }
                with self.assertRaises(ValueError):
                    faults.collect(bad_spec, origin, fixture_root, self._binding())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
