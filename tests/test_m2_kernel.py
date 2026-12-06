"""Direct adversarial and functional tests for the CapCov v2 Shen/JIT kernel."""

import json
import os
import selectors
import subprocess
import time
import unittest
from pathlib import Path

MAX_FRAME = 1_048_576
DEFAULT_BUDGET = 200_000


def _find_worker():
    env_path = os.environ.get("CAPCOV_WORKER")
    if env_path and os.path.exists(env_path):
        return env_path
    scratch_worker = Path(
        "/Users/reuben/.gemini/antigravity-cli/scratch/teamwork_tmp/"
        "f4e8fe30-57b3-45d9-af43-23571b532133/capcov-worker"
    )
    if scratch_worker.exists():
        return str(scratch_worker)
    return "capcov-worker"


class KernelError(RuntimeError):
    pass


class RawWorker:
    """Minimal stdlib-only JSON-line harness for capcov-worker (zero coupling to capcov/)."""

    def __init__(self, executable=None):
        self.executable = executable or _find_worker()
        self.process = None

    def _start(self):
        self.process = subprocess.Popen(
            [self.executable],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            env={k: v for k, v in os.environ.items() if not k.startswith("SHEN_JIT_")},
        )
        os.set_blocking(self.process.stdin.fileno(), False)
        os.set_blocking(self.process.stdout.fileno(), False)

    def close(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait()
            self.process.stdin.close()
            self.process.stdout.close()
            self.process = None

    def __enter__(self):
        if self.process is None:
            self._start()
        return self

    def __exit__(self, *exc):
        self.close()

    def _exchange(self, frame, timeout):
        deadline = time.monotonic() + timeout
        buf = bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(self.process.stdin, selectors.EVENT_WRITE)
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0 or not (events := sel.select(rem)):
                    raise KernelError("worker timeout")
                for key, event in events:
                    if event == selectors.EVENT_WRITE:
                        n = os.write(key.fd, frame)
                        frame = frame[n:]
                        if not frame:
                            sel.unregister(key.fd)
                            sel.register(self.process.stdout, selectors.EVENT_READ)
                        continue
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        raise KernelError("worker exited before replying")
                    buf.extend(chunk)
                    if len(buf) > MAX_FRAME + 1:
                        raise KernelError("worker response exceeds frame limit")
                    if b"\n" in chunk:
                        if buf.count(b"\n") != 1 or buf[-1] != 10:
                            raise KernelError("worker returned multiple responses")
                        return json.loads(bytes(buf))

    def request(self, req, *, timeout=5.0):
        raw = json.dumps(req, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(raw) > MAX_FRAME + 1:
            raise KernelError("worker request exceeds frame limit")
        if self.process is None:
            self._start()
        try:
            reply = self._exchange(memoryview(raw), timeout)
            if isinstance(reply, list) and len(reply) == 2:
                if reply[0] == "ok":
                    return reply[1]
                if reply[0] == "error" and isinstance(reply[1], str):
                    raise KernelError(reply[1])
            raise KernelError(f"invalid worker response: {reply!r}")
        except (OSError, ValueError, KernelError) as exc:
            self.close()
            raise KernelError(str(exc)) from exc


# --- Fixture builders ---

SRC_SHA = "a" * 64
POL_SHA = "b" * 64
REL_SHA = "c" * 64
RUN_ID = "d" * 64
BIN_SHA = "e" * 64


def make_scopes(
    *,
    scip=False,
    contracts=(),
    observe=(("har-capture/v2", [RUN_ID, "http", "127.0.0.1", 8080]),),
    outcomes=False,
    replay=False,
    faults=False,
):
    return [
        [SRC_SHA, POL_SHA],
        [SRC_SHA, REL_SHA] if scip else None,
        [[pred, [SRC_SHA, POL_SHA]] for pred in contracts],
        [[pred, args] for pred, args in observe],
        [RUN_ID, POL_SHA] if outcomes else None,
        [RUN_ID, POL_SHA] if replay else None,
        [RUN_ID, POL_SHA] if faults else None,
    ]


def make_envelopes(
    *,
    static_facts=(),
    static_witnesses=None,
    static_blind=(),
    contract_facts=None,
    contract_witnesses=None,
    contract_blind=(),
    observe_facts=(),
    observe_witnesses=None,
    observe_blind=(),
    outcomes_env=None,
    replay_env=None,
    faults_env=None,
):
    if static_witnesses is None:
        static_witnesses = [["static_surface", [SRC_SHA, POL_SHA], "static-inventory/v2"]]
    if observe_witnesses is None:
        observe_witnesses = [["runtime_surface", [RUN_ID, "http", "127.0.0.1", 8080], "har-capture/v2"]]
    static_env = ["static", list(static_facts), list(static_witnesses), list(static_blind)]
    contract_env = (
        ["contract", list(contract_facts), list(contract_witnesses or []), list(contract_blind)]
        if contract_facts is not None
        else None
    )
    observe_env = ["observe", list(observe_facts), list(observe_witnesses), list(observe_blind)]
    return [static_env, contract_env, observe_env, outcomes_env, replay_env, faults_env]


def make_policy(
    *,
    targets=(),
    exemptions=(),
    must_reach=(),
    forbid_reach=(),
    expectations=None,
    overrides=(),
    features=None,
    claims=(),
    outcomes_req=None,
    configured_replay=None,
    fault_policy=None,
):
    return [
        list(targets),
        list(exemptions),
        [list(must_reach), list(forbid_reach)],
        expectations,
        list(overrides),
        features,
        list(claims),
        outcomes_req,
        configured_replay,
        fault_policy,
    ]


class KernelTransportAndBudgetTests(unittest.TestCase):
    def test_echo_unicode_and_persistent_pid(self):
        with RawWorker() as w:
            pid = w.process.pid
            self.assertEqual(w.request(["echo", 'café 🐊 "別"\n']), 'café 🐊 "別"\n')
            self.assertEqual(w.request(["echo", {"k": [1, True, None]}]), {"k": [1, True, None]})
            self.assertEqual(w.process.pid, pid)

    def test_oversized_frame_survival_and_truncated_frame(self):
        exe = _find_worker()
        oversized = b'["echo","' + b"x" * 1_048_600 + b'"]\n'
        followup = b'["echo","still-alive"]\n'
        proc = subprocess.run([exe], input=oversized + followup, capture_output=True, timeout=5)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        lines = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(lines[0], ["error", "worker frame exceeds limit"])
        self.assertEqual(lines[1], ["ok", "still-alive"])

        trunc = subprocess.run([exe], input=b'["echo"', capture_output=True, timeout=5)
        self.assertEqual(trunc.returncode, 0, trunc.stderr.decode())
        self.assertEqual(json.loads(trunc.stdout), ["error", "truncated worker frame"])

    def test_limits_request_raises_the_frame_limit_within_bounds(self):
        exe = _find_worker()
        big = b'["echo","' + b"x" * 2_000_000 + b'"]\n'
        frames = (
            b'["limits",1000]\n'            # below the 1 MiB floor
            b'["limits",67108865]\n'        # above the 64 MiB ceiling
            b'["limits","4194304"]\n'       # not an integer
            b'["limits",4194304]\n'
            + big
            + b'["echo","after"]\n'
        )
        proc = subprocess.run([exe], input=frames, capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        lines = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(lines[0], ["error", "invalid worker limits"])
        self.assertEqual(lines[1], ["error", "invalid worker limits"])
        self.assertEqual(lines[2], ["error", "invalid worker limits"])
        self.assertEqual(lines[3], ["ok", 4194304])
        self.assertEqual(lines[4], ["ok", "x" * 2_000_000])
        self.assertEqual(lines[5], ["ok", "after"])
        # The raised limit still bounds frames.
        over = b'["limits",1048576]\n["limits",2097152]\n' + b'["echo","' + b"x" * 2_200_000 + b'"]\n["echo","alive"]\n'
        proc = subprocess.run([exe], input=over, capture_output=True, timeout=20)
        lines = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(lines[2], ["error", "worker frame exceeds limit"])
        self.assertEqual(lines[3], ["ok", "alive"])

    def test_unknown_requests_and_v1_clean_break(self):
        with RawWorker() as w:
            for req in (
                ["judge", 1000, [["s"], ["r", "http", "localhost", 80]], ["static", [], [], []], ["observe", [], [], []], [], []],
                ["judge-parity", 1000],
                ["bogus"],
                123,
            ):
                with self.assertRaisesRegex(KernelError, "unknown worker request"):
                    w.request(req)
            self.assertEqual(w.request(["echo", "ok"]), "ok")

    def test_fuel_exhaustion_and_recovery(self):
        scopes = make_scopes()
        envs = make_envelopes(
            static_facts=[["static_surface", [["http", "GET", "/notes"], "h", "main.go", 1]]],
            observe_facts=[["runtime_surface", [["http", "GET", "/notes"], 200]]],
        )
        policy = make_policy()
        with RawWorker() as w:
            for budget in (0, 1, 5, -10):
                with self.assertRaisesRegex(KernelError, "budget exhausted"):
                    w.request(["judge-v2", budget, scopes, envs, policy, None])
            rep = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, policy, None])
            self.assertEqual(rep["verdict"], "pass")

    def test_query_filtering_keeps_medium_inventory_under_1mib(self):
        n = 250
        static_facts = [
            ["static_surface", [["http", "GET", f"/r{i}/{{id}}"], f"h{i}", "main.go", i + 1]]
            for i in range(n)
        ]
        obs_facts = [
            ["runtime_surface", [["http", "GET", f"/r{i}/42"], 200]]
            for i in range(n)
        ]
        scopes = make_scopes()
        envs = make_envelopes(static_facts=static_facts, observe_facts=obs_facts)
        policy = make_policy()
        with RawWorker() as w:
            full = w.request(["judge-v2", 500_000, scopes, envs, policy, None])
            self.assertEqual(full["verdict"], "pass")
            self.assertEqual(len(full["findings"]), n)

            filtered = w.request(
                ["judge-v2", 500_000, scopes, envs, policy, ["surface", ["http", "GET", "/r7/{other}"]]]
            )
            self.assertEqual(filtered["verdict"], "pass")
            self.assertEqual(len(filtered["findings"]), 1)
            self.assertEqual(filtered["findings"][0]["surface"], "GET /r7/{param}")
            encoded = json.dumps(filtered).encode("utf-8")
            self.assertLess(len(encoded), 16_384)


class AdmissionAndSecurityTests(unittest.TestCase):
    def test_rejects_forged_roles_and_bad_rows_across_all_6_roles(self):
        base_scopes = make_scopes(
            contracts=("openapi-inventory/v2",),
            outcomes=True,
            replay=True,
            faults=True,
        )
        valid_envs = make_envelopes(
            contract_facts=[],
            contract_witnesses=[["declared_surface", [SRC_SHA, POL_SHA], "openapi-inventory/v2"]],
            outcomes_env=["outcomes", [["command_exit", [0]]], [["test_observation", [RUN_ID, POL_SHA], "junit-outcomes/v2"]], []],
            replay_env=["replay", [], [["replay_step", [RUN_ID, POL_SHA], "behavioral-replay/v2"]], []],
            faults_env=["faults", [], [["fault_history", [RUN_ID, POL_SHA], "fault-schedules/v2"]], []],
        )
        policy = make_policy()
        with RawWorker() as w:
            # Verify baseline passes
            self.assertEqual(w.request(["judge-v2", DEFAULT_BUDGET, base_scopes, valid_envs, policy, None])["verdict"], "pass")

            # Role spoofing at every slot 0..5
            for idx, wrong_role in enumerate(["observe", "static", "contract", "replay", "faults", "outcomes"]):
                spoofed = list(valid_envs)
                spoofed[idx] = [wrong_role, [], [], []]
                with self.assertRaisesRegex(KernelError, "unauthorized producer role"):
                    w.request(["judge-v2", DEFAULT_BUDGET, base_scopes, spoofed, policy, None])

            # Cross-role row smuggling & invalid schemas
            bad_rows_cases = [
                (0, ["static", [["runtime_surface", [["http", "GET", "/x"], 200]]], [], []]),
                (0, ["static", [["static_surface", [["http", "GET", "/x"], "h", "../escape.go", 1]]], [], []]),
                (0, ["static", [["static_surface", [["http", "GET", "/x"], "h", "main.go", 0]]], [], []]),
                (0, ["static", [["call_edge", ["a", "b", "bogus-kind", "main.go", 1]]], [], []]),
                (0, ["static", [["store_op", ["a", "db", "upsert", "main.go", 1]]], [], []]),
                (1, ["contract", [["static_surface", [["http", "GET", "/x"], "h", "main.go", 1]]], [], []]),
                (2, ["observe", [["runtime_surface", [["http", "GET", "/x"], 500]]], [], []]),
                (2, ["observe", [["runtime_negative_surface", [["http", "GET", "/x"], 200]]], [], []]),
                (2, ["observe", [["runtime_surface", [["cli", ["cmd"], []], 1]]], [], []]),
                (2, ["observe", [["runtime_negative_surface", [["rpc", "S", "M"], "INTERNAL"]]], [], []]),
                (3, ["outcomes", [["command_exit", [0]], ["command_exit", [0]]], [], []]),
                (4, ["replay", [["replay_step", ["j", -1, ["http", "GET", "/x"], "pass", {}]]], [], []]),
                (4, ["replay", [["vector_case", ["v", ["http", "GET", "/x"], "bogus", {}]]], [], []]),
                (5, ["faults", [["fault_history", ["s1", [{"seq": 1, "op": "o", "kind": "bad", "idempotency_key": "", "effect_id": "", "store": ""}]]]], [], []]),
                (5, ["faults", [["fault_final_state", ["s1", {"stores": {"s": {"effects": {"e": -1}, "records": {}}}}]]], [], []]),
            ]
            for idx, bad_env in bad_rows_cases:
                envs = list(valid_envs)
                envs[idx] = bad_env
                with self.subTest(idx=idx, bad_env=bad_env), self.assertRaisesRegex(KernelError, "unauthorized evidence rows"):
                    w.request(["judge-v2", DEFAULT_BUDGET, base_scopes, envs, policy, None])

    def test_rejects_wrong_witnesses_and_scope_mismatches(self):
        scopes = make_scopes(scip=False, contracts=("openapi-inventory/v2",))
        policy = make_policy()
        with RawWorker() as w:
            bad_witness_envs = [
                # v1 predicate rejected
                make_envelopes(static_witnesses=[["static_surface", [SRC_SHA, POL_SHA], "go-query-inventory/v1"]],
                               contract_facts=[], contract_witnesses=[["declared_surface", [SRC_SHA, POL_SHA], "openapi-inventory/v2"]]),
                # Wrong policy sha
                make_envelopes(static_witnesses=[["static_surface", [SRC_SHA, "f" * 64], "static-inventory/v2"]],
                               contract_facts=[], contract_witnesses=[["declared_surface", [SRC_SHA, POL_SHA], "openapi-inventory/v2"]]),
                # SCIP witness when scip not configured in Scopes
                make_envelopes(static_witnesses=[["static_surface", [SRC_SHA, POL_SHA], "static-inventory/v2"],
                                                 ["call_edge", [SRC_SHA, REL_SHA], "scip-graph/v2"]],
                               contract_facts=[], contract_witnesses=[["declared_surface", [SRC_SHA, POL_SHA], "openapi-inventory/v2"]]),
                # Wrong contract predicate (openspec when openapi expected)
                make_envelopes(contract_facts=[], contract_witnesses=[["declared_surface", [SRC_SHA, POL_SHA], "openspec-inventory/v2"]]),
                # Wrong observe run_id
                make_envelopes(observe_witnesses=[["runtime_surface", ["0" * 64, "http", "127.0.0.1", 8080], "har-capture/v2"]],
                               contract_facts=[], contract_witnesses=[["declared_surface", [SRC_SHA, POL_SHA], "openapi-inventory/v2"]]),
            ]
            for envs in bad_witness_envs:
                with self.assertRaisesRegex(KernelError, "unauthorized completeness witness"):
                    w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, policy, None])

    def test_valid_witness_with_blind_marks_incomplete_not_crash(self):
        scopes = make_scopes()
        envs = make_envelopes(
            static_facts=[["static_surface", [["http", "GET", "/notes"], "h", "main.go", 1]]],
            static_blind=[["go-parse-error", "bad.go", 10]],
            observe_facts=[["runtime_surface", [["http", "GET", "/notes"], 200]]],
        )
        with RawWorker() as w:
            rep = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(), None])
            self.assertEqual(rep["verdict"], "fail")
            self.assertFalse(rep["completeness"]["static"])
            self.assertIn(["go-parse-error", "bad.go", 10], rep["unresolved"])


class PolymorphicSurfacesTriesAndAuthorityTests(unittest.TestCase):
    def test_reconciles_http_cli_rpc_fn_and_three_way_openapi_openspec(self):
        scopes = make_scopes(
            contracts=("openapi-inventory/v2", "openspec-inventory/v2"),
            observe=(
                ("har-capture/v2", [RUN_ID, "http", "127.0.0.1", 8080]),
                ("cli-transcript/v2", [RUN_ID, BIN_SHA]),
                ("rpc-capture/v2", [RUN_ID, "127.0.0.1:50051"]),
            ),
        )
        http_s = ["http", "POST", "/notes/{id}/archive"]
        cli_s = ["cli", ["notes", "archive"], ["<note_id>", "--force"]]
        rpc_s = ["rpc", "notes.v1.NotesService", "ArchiveNote"]
        fn_s = ["fn", "notes.repo", "archive_note"]
        envs = make_envelopes(
            static_facts=[
                ["static_surface", [http_s, "Archive", "http.go", 10]],
                ["static_surface", [cli_s, "cliArchive", "cli.go", 20]],
                ["static_surface", [rpc_s, "rpcArchive", "rpc.go", 30]],
                ["static_surface", [fn_s, "archive_note", "repo.go", 40]],
            ],
            contract_facts=[
                ["declared_surface", [["http", "POST", "/notes/{note_id}/archive"], "api.json", "/paths/archive/post"]],
                ["declared_surface", [cli_s, "specs/cli/spec.md", "L12"]],
                ["declared_surface", [rpc_s, "specs/rpc/spec.md", "L20"]],
                ["declared_surface", [fn_s, "specs/fn/spec.md", "L30"]],
                ["declared_scenario", ["CAP-1", http_s, "specs/http/spec.md", 5]],
            ],
            contract_witnesses=[
                ["declared_surface", [SRC_SHA, POL_SHA], "openapi-inventory/v2"],
                ["declared_surface", [SRC_SHA, POL_SHA], "openspec-inventory/v2"],
            ],
            observe_facts=[
                ["runtime_surface", [["http", "POST", "/notes/42/archive"], 200]],
                ["runtime_surface", [["cli", ["notes", "archive"], ["42", "--force"]], 0]],
                ["runtime_surface", [rpc_s, "OK"]],
                ["runtime_surface", [fn_s, "OK"]],
                ["runtime_negative_surface", [["http", "POST", "/notes/404/archive"], 404]],
            ],
            observe_witnesses=[
                ["runtime_surface", [RUN_ID, "http", "127.0.0.1", 8080], "har-capture/v2"],
                ["runtime_surface", [RUN_ID, BIN_SHA], "cli-transcript/v2"],
                ["runtime_surface", [RUN_ID, "127.0.0.1:50051"], "rpc-capture/v2"],
            ],
        )
        with RawWorker() as w:
            rep = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(), None])
            self.assertEqual(rep["verdict"], "pass")
            by_surf = {f["surface"]: f for f in rep["findings"]}
            self.assertEqual(set(by_surf), {
                "POST /notes/{param}/archive",
                "cli:notes archive <param> --force",
                "rpc:notes.v1.NotesService/ArchiveNote",
                "fn:notes.repo::archive_note",
            })
            self.assertEqual(len(by_surf["POST /notes/{param}/archive"]["negative_support"]), 1)

    def test_http_and_cli_trie_priority_empty_segment_and_ambiguity(self):
        scopes = make_scopes(
            observe=(
                ("har-capture/v2", [RUN_ID, "http", "127.0.0.1", 8080]),
                ("cli-transcript/v2", [RUN_ID, BIN_SHA]),
            )
        )
        static_facts = [
            ["static_surface", [["http", "GET", "/notes/{id}/active"], "h1", "a.go", 1]],
            ["static_surface", [["http", "GET", "/notes/latest/{state}"], "h2", "a.go", 2]],
            ["static_surface", [["http", "GET", "/notes/latest/active"], "h3", "a.go", 3]],
            ["static_surface", [["cli", ["notes", "show"], ["<id>", "--json"]], "c1", "c.go", 1]],
            ["static_surface", [["cli", ["notes", "show"], ["latest", "<fmt>"]], "c2", "c.go", 2]],
            ["static_surface", [["cli", ["notes", "show"], ["latest", "--json"]], "c3", "c.go", 3]],
        ]
        # Literal wins over param in both HTTP and CLI; empty segment "" never matches param
        envs_ok = make_envelopes(
            static_facts=static_facts,
            observe_facts=[
                ["runtime_surface", [["http", "GET", "/notes/latest/active"], 200]],
                ["runtime_surface", [["http", "GET", "/notes/12/active"], 200]],
                ["runtime_surface", [["http", "GET", "/notes/latest/closed"], 200]],
                ["runtime_surface", [["cli", ["notes", "show"], ["latest", "--json"]], 0]],
                ["runtime_surface", [["cli", ["notes", "show"], ["12", "--json"]], 0]],
                ["runtime_surface", [["cli", ["notes", "show"], ["latest", "--yaml"]], 0]],
            ],
            observe_witnesses=[
                ["runtime_surface", [RUN_ID, "http", "127.0.0.1", 8080], "har-capture/v2"],
                ["runtime_surface", [RUN_ID, BIN_SHA], "cli-transcript/v2"],
            ],
        )
        with RawWorker() as w:
            rep = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_ok, make_policy(), None])
            self.assertEqual(rep["verdict"], "pass")

            # Empty segment /notes//active is invalid HTTP path, while /notes/ -> ["", "notes", ""]
            # Test empty arg "" in CLI never matching <param>
            envs_empty_arg = make_envelopes(
                static_facts=[["static_surface", [["cli", ["notes", "get"], ["<id>"]], "cg", "c.go", 1]]],
                observe_facts=[["runtime_surface", [["cli", ["notes", "get"], [""]], 0]]],
                observe_witnesses=[
                    ["runtime_surface", [RUN_ID, "http", "127.0.0.1", 8080], "har-capture/v2"],
                    ["runtime_surface", [RUN_ID, BIN_SHA], "cli-transcript/v2"],
                ],
            )
            rep_empty = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_empty_arg, make_policy(), None])
            self.assertEqual(rep_empty["verdict"], "fail")
            by_s = {f["surface"]: f for f in rep_empty["findings"]}
            self.assertEqual(by_s["cli:notes get <param>"]["cell"], "static_only")

            # Remove literal routes -> ambiguity on both HTTP and CLI
            amb_static = [r for r in static_facts if r[1][1] not in ("h3", "c3")]
            envs_amb = make_envelopes(
                static_facts=amb_static,
                observe_facts=[
                    ["runtime_surface", [["http", "GET", "/notes/latest/active"], 200]],
                    ["runtime_surface", [["cli", ["notes", "show"], ["latest", "--json"]], 0]],
                ],
                observe_witnesses=[
                    ["runtime_surface", [RUN_ID, "http", "127.0.0.1", 8080], "har-capture/v2"],
                    ["runtime_surface", [RUN_ID, BIN_SHA], "cli-transcript/v2"],
                ],
            )
            rep_amb = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_amb, make_policy(), None])
            self.assertEqual(rep_amb["verdict"], "fail")
            self.assertIn(["ambiguous-route-match", ["http", "GET", "/notes/latest/active"], None], rep_amb["unresolved"])
            self.assertIn(["ambiguous-cli-match", ["cli", ["notes", "show"], ["latest", "--json"]], None], rep_amb["unresolved"])

    def test_authority_checks_no_promotion_scoped_negation_and_obsolescence(self):
        # 1. Negative runtime (4xx) + static + call_edge + store_op must NEVER credit positive runtime
        scopes = make_scopes()
        s = ["http", "POST", "/notes"]
        envs = make_envelopes(
            static_facts=[
                ["static_surface", [s, "Create", "main.go", 10]],
                ["handler_symbol", [s, "Create", "main.go", 10]],
                ["store_op", ["Create", "notes", "write", "main.go", 12]],
            ],
            observe_facts=[["runtime_negative_surface", [s, 400]]],
        )
        with RawWorker() as w:
            rep = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(), None])
            self.assertEqual(rep["verdict"], "fail")
            self.assertEqual(rep["findings"][0]["cell"], "static_only")

            # 2. Incomplete runtime witness -> unknown, CANNOT be waived with static_only exemption
            envs_incomplete = make_envelopes(
                static_facts=[["static_surface", [s, "Create", "main.go", 10]]],
                observe_facts=[],
                observe_witnesses=[],
            )
            ex_compat = [[s, "static_only", "Pending client test"]]
            rep_unk = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_incomplete, make_policy(exemptions=ex_compat), None])
            self.assertEqual(rep_unk["verdict"], "fail")
            self.assertEqual(rep_unk["findings"][0]["cell"], "unresolved")
            # Authority #3: compatible exemption is NOT falsely marked obsolete when runtime is unknown!
            self.assertEqual(rep_unk["obsolete_exemptions"], [])

            # 3. Dead "neither" exemption IS obsolete even when runtime is incomplete
            dead_neither = [[["http", "GET", "/typo"], "neither", "Dead"]]
            rep_dead = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_incomplete, make_policy(exemptions=dead_neither), None])
            self.assertEqual(rep_dead["verdict"], "fail")
            self.assertEqual(rep_dead["obsolete_exemptions"], dead_neither)

            # 4. Redundant "static_only" when runtime IS present fails as obsolete
            envs_both = make_envelopes(
                static_facts=[["static_surface", [s, "Create", "main.go", 10]]],
                observe_facts=[["runtime_surface", [s, 201]]],
            )
            rep_obs = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_both, make_policy(exemptions=ex_compat), None])
            self.assertEqual(rep_obs["verdict"], "fail")
            self.assertEqual(rep_obs["obsolete_exemptions"], ex_compat)

    def test_intra_handler_branches_and_branch_trace(self):
        s = ["http", "POST", "/notes/{id}/archive"]
        scopes_with_trace = make_scopes(
            observe=(
                ("har-capture/v2", [RUN_ID, "http", "127.0.0.1", 8080]),
                ("branch-trace/v2", [RUN_ID, POL_SHA]),
            )
        )
        scopes_no_trace = make_scopes()
        static_facts = [
            ["static_surface", [s, "Archive", "main.go", 10]],
            ["static_branch", [s, "guard:not-found", "guard", "main.go", 15]],
        ]
        obs_w_both = [
            ["runtime_surface", [s, 200]],
            ["runtime_branch", [s, "guard:not-found", "trace-1"]],
        ]
        obs_w_only_har = [["runtime_surface", [s, 200]]]
        w_both = [
            ["runtime_surface", [RUN_ID, "http", "127.0.0.1", 8080], "har-capture/v2"],
            ["runtime_branch", [RUN_ID, POL_SHA], "branch-trace/v2"],
        ]
        with RawWorker() as w:
            # Missing branch-trace/v2 -> unknown (cannot pass, exemption not obsolete)
            envs_no_tr = make_envelopes(static_facts=static_facts, observe_facts=obs_w_only_har)
            ex = [[["branch", s, "guard:not-found"], "static_only", "Hard to trigger"]]
            rep_no_tr = w.request(["judge-v2", DEFAULT_BUDGET, scopes_no_trace, envs_no_tr, make_policy(exemptions=ex), None])
            self.assertEqual(rep_no_tr["verdict"], "fail")
            self.assertEqual(rep_no_tr["branches"][0]["failure_kind"], "unresolved-branch-trace")
            self.assertEqual(rep_no_tr["obsolete_exemptions"], [])

            # Complete branch-trace/v2 without branch hit -> unexercised-static-branch unless exempted
            envs_miss = make_envelopes(static_facts=static_facts, observe_facts=obs_w_only_har, observe_witnesses=w_both)
            self.assertEqual(w.request(["judge-v2", DEFAULT_BUDGET, scopes_with_trace, envs_miss, make_policy(), None])["verdict"], "fail")
            self.assertEqual(w.request(["judge-v2", DEFAULT_BUDGET, scopes_with_trace, envs_miss, make_policy(exemptions=ex), None])["verdict"], "pass")

            # Observed branch passes without exemption, and makes old exemption obsolete
            envs_hit = make_envelopes(static_facts=static_facts, observe_facts=obs_w_both, observe_witnesses=w_both)
            self.assertEqual(w.request(["judge-v2", DEFAULT_BUDGET, scopes_with_trace, envs_hit, make_policy(), None])["verdict"], "pass")
            rep_obs = w.request(["judge-v2", DEFAULT_BUDGET, scopes_with_trace, envs_hit, make_policy(exemptions=ex), None])
            self.assertEqual(rep_obs["verdict"], "fail")
            self.assertEqual(len(rep_obs["obsolete_exemptions"]), 1)


class GraphBFSAndFODATests(unittest.TestCase):
    def test_multihop_bfs_forbid_reach_isolation_and_affected_by(self):
        route_a = ["http", "GET", "/notes"]
        route_b = ["http", "POST", "/admin/exec"]
        static_facts = [
            ["static_surface", [route_a, "ListNotes", "routes.go", 10]],
            ["static_surface", [route_b, "ExecAdmin", "admin.go", 10]],
            ["handler_symbol", [route_a, "sym:ListNotes", "routes.go", 10]],
            ["handler_symbol", [route_b, "sym:ExecAdmin", "admin.go", 10]],
            ["call_edge", ["sym:ListNotes", "sym:NotesSvc.List", "scip", "service.go", 20]],
            ["call_edge", ["sym:NotesSvc.List", "sym:NotesRepo.All", "config-recovered", "repo.go", 30]],
            ["store_op", ["sym:NotesRepo.All", "notes", "read", "repo.go", 35]],
            # Route B has an unresolved dynamic call, and route A does NOT
            ["unresolved_call", ["sym:ExecAdmin", "interface-call", "admin.go", 15]],
        ]
        obs_facts = [
            ["runtime_surface", [route_a, 200]],
            ["runtime_surface", [route_b, 200]],
        ]
        with RawWorker() as w:
            # 1. With SCIP complete: route A passes forbid_reach(secrets) despite route B's unresolved_call!
            scopes_scip = make_scopes(scip=True)
            envs_scip = make_envelopes(
                static_facts=static_facts,
                static_witnesses=[
                    ["static_surface", [SRC_SHA, POL_SHA], "static-inventory/v2"],
                    ["call_edge", [SRC_SHA, REL_SHA], "scip-graph/v2"],
                ],
                observe_facts=obs_facts,
            )
            pol_a = make_policy(must_reach=[[route_a, "store:notes"]], forbid_reach=[[route_a, "store:secrets"]])
            rep_a = w.request(["judge-v2", DEFAULT_BUDGET, scopes_scip, envs_scip, pol_a, None])
            self.assertEqual(rep_a["verdict"], "pass")
            self.assertTrue(rep_a["findings"][0]["reachability_closed"])
            self.assertFalse(rep_a["findings"][1]["reachability_closed"])

            # Route B forbid_reach MUST fail with unresolved-forbid-reach-call
            pol_b = make_policy(forbid_reach=[[route_b, "store:secrets"]])
            rep_b = w.request(["judge-v2", DEFAULT_BUDGET, scopes_scip, envs_scip, pol_b, None])
            self.assertEqual(rep_b["verdict"], "fail")
            self.assertEqual(rep_b["graph"][0]["failure_kind"], "unresolved-forbid-reach-call")

            # 2. Without SCIP: must_reach still passes via config-recovered/ast, forbid_reach fails scip-missing-for-forbid-reach
            scopes_no_scip = make_scopes(scip=False)
            envs_no_scip = make_envelopes(static_facts=static_facts, observe_facts=obs_facts)
            rep_must = w.request(["judge-v2", DEFAULT_BUDGET, scopes_no_scip, envs_no_scip,
                                  make_policy(must_reach=[[route_a, "store:notes"]]), None])
            self.assertEqual(rep_must["verdict"], "pass")
            rep_forb = w.request(["judge-v2", DEFAULT_BUDGET, scopes_no_scip, envs_no_scip, pol_a, None])
            self.assertEqual(rep_forb["verdict"], "fail")
            self.assertEqual(rep_forb["graph"][1]["failure_kind"], "scip-missing-for-forbid-reach")

            # 3. Reverse impact queries: affected-by symbol/store and changed files
            q_sym = w.request(["judge-v2", DEFAULT_BUDGET, scopes_scip, envs_scip, pol_a, ["affected-by", "store:notes"]])
            self.assertEqual(q_sym["impacted_surfaces"], [route_a])
            self.assertEqual(len(q_sym["findings"]), 1)

            q_chg = w.request(["judge-v2", DEFAULT_BUDGET, scopes_scip, envs_scip, pol_a, ["changed", ["repo.go"]]])
            self.assertEqual(q_chg["impacted_surfaces"], [route_a])

    def test_foda_scoping_and_deselected_feature_active(self):
        core = ["http", "GET", "/notes"]
        arch = ["http", "POST", "/notes/{id}/archive"]
        scopes = make_scopes()
        static_facts = [
            ["static_surface", [core, "List", "main.go", 10]],
            ["static_surface", [arch, "Archive", "main.go", 20]],
            ["static_branch", [arch, "guard:archived", "guard", "main.go", 22]],
        ]
        features = [
            "minimal",
            [["core", True], ["archive", False]],
            [[core, ["core"]], [arch, ["archive"]]],
        ]
        with RawWorker() as w:
            # Deselected surface omitted from static/observe passes cleanly without exemptions
            envs_ok = make_envelopes(static_facts=static_facts, observe_facts=[["runtime_surface", [core, 200]]])
            rep = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_ok, make_policy(features=features), None])
            self.assertEqual(rep["verdict"], "pass")
            self.assertEqual(rep["scoped_out_surfaces"], [["http", "POST", "/notes/{param}/archive"]])
            self.assertEqual([f["surface"] for f in rep["findings"]], ["GET /notes"])

            # Runtime traffic hitting deselected parameterized route fails with deselected-feature-active!
            envs_leak = make_envelopes(
                static_facts=static_facts,
                observe_facts=[
                    ["runtime_surface", [core, 200]],
                    ["runtime_surface", [["http", "POST", "/notes/77/archive"], 200]],
                ],
            )
            rep_leak = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_leak, make_policy(features=features), None])
            self.assertEqual(rep_leak["verdict"], "fail")
            self.assertTrue(any(u[0] == "deselected-feature-active" for u in rep_leak["unresolved"]))


class OutcomesReplayFaultsAndJudgeRoleTests(unittest.TestCase):
    def test_judge_role_outcomes_replay_faults_and_rejection(self):
        scope = [RUN_ID, POL_SHA]
        with RawWorker() as w:
            with self.assertRaisesRegex(KernelError, "unauthorized producer role"):
                w.request(["judge-role", DEFAULT_BUDGET, "static", scope, ["static", [], [], []], None])

            # Outcomes: pass vs non-zero exit / missing case
            out_ok = ["outcomes", [["command_exit", [0]], ["test_observation", ["t1", ["passed"]]]],
                      [["test_observation", scope, "junit-outcomes/v2"]], []]
            rep_o = w.request(["judge-role", DEFAULT_BUDGET, "outcomes", scope, out_ok, [["smoke", ["t1"]]]])
            self.assertEqual(rep_o["verdict"], "pass")

            rep_o_miss = w.request(["judge-role", DEFAULT_BUDGET, "outcomes", scope, out_ok, [["smoke", ["t1", "t2"]]]])
            self.assertEqual(rep_o_miss["verdict"], "fail")

            # Replay: pass vs unresolved step
            s = ["http", "POST", "/notes"]
            rep_ok = ["replay",
                      [["replay_step", ["j1", 0, s, "pass", {"status": 201}]],
                       ["vector_case", ["v1", s, "pass", {"status": 201}]]],
                      [["replay_step", scope, "behavioral-replay/v2"]], []]
            self.assertEqual(
                w.request(["judge-role", DEFAULT_BUDGET, "replay", scope, rep_ok, [[["j1", 1]], ["v1"]]])["verdict"],
                "pass",
            )
            rep_unres = ["replay",
                         [["replay_step", ["j1", 0, s, "unresolved", {"reason": "timeout"}]]],
                         [["replay_step", scope, "behavioral-replay/v2"]], []]
            r_unres = w.request(["judge-role", DEFAULT_BUDGET, "replay", scope, rep_unres, [[["j1", 1]], []]])
            self.assertEqual(r_unres["verdict"], "fail")
            self.assertFalse(r_unres["complete"])
            self.assertIn(["unresolved-replay-step", "j1", 0], r_unres["unresolved"])

            # Faults: idempotent pass, effect_applied_twice, acknowledged_effect_lost, silent_partial_commit, pending_operation_unresolved
            fw = [["fault_history", scope, "fault-schedules/v2"]]
            idempotent_env = [
                "faults",
                [
                    ["fault_history", ["s-idem", [
                        {"seq": 1, "op": "create", "kind": "invoke", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                        {"seq": 2, "op": "create", "kind": "info", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                        {"seq": 3, "op": "create", "kind": "ok", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                    ]]],
                    ["fault_final_state", ["s-idem", {"stores": {"primary": {"effects": {"e1": 1}, "records": {"n1": "ok"}}}}]],
                ],
                fw, [],
            ]
            self.assertEqual(
                w.request(["judge-role", DEFAULT_BUDGET, "faults", scope, idempotent_env, [["s-idem"]]])["verdict"],
                "pass",
            )

            twice_env = [
                "faults",
                [
                    ["fault_history", ["s-twice", [
                        {"seq": 1, "op": "create", "kind": "info", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                        {"seq": 2, "op": "create", "kind": "ok", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                    ]]],
                    ["fault_final_state", ["s-twice", {"stores": {"primary": {"effects": {"e1": 2}, "records": {}}}}]],
                ],
                fw, [],
            ]
            r_twice = w.request(["judge-role", DEFAULT_BUDGET, "faults", scope, twice_env, [["s-twice"]]])
            self.assertEqual(r_twice["verdict"], "fail")
            self.assertEqual(r_twice["schedules"][0]["failure_kind"], "effect_applied_twice")

            lost_env = [
                "faults",
                [
                    ["fault_history", ["s-lost", [
                        {"seq": 1, "op": "create", "kind": "ok", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                    ]]],
                    ["fault_final_state", ["s-lost", {"stores": {"primary": {"effects": {}, "records": {}}}}]],
                ],
                fw, [],
            ]
            self.assertEqual(
                w.request(["judge-role", DEFAULT_BUDGET, "faults", scope, lost_env, [["s-lost"]]])["schedules"][0]["failure_kind"],
                "acknowledged_effect_lost",
            )

            partial_history = [
                {"seq": 1, "op": "xfer", "kind": "invoke", "idempotency_key": "k1",
                 "effect_id": "e1", "store": "db1"},
                {"seq": 2, "op": "xfer", "kind": "fail", "idempotency_key": "k1",
                 "effect_id": "e1", "store": "db2"},
            ]
            partial_env = [
                "faults",
                [
                    ["fault_history", ["s-part", partial_history]],
                    ["fault_final_state", ["s-part", {"stores": {
                        "db1": {"effects": {"e1": 1}, "records": {}},
                        "db2": {"effects": {}, "records": {}},
                    }}]],
                ],
                fw, [],
            ]
            self.assertEqual(
                w.request(["judge-role", DEFAULT_BUDGET, "faults", scope, partial_env, [["s-part"]]])["schedules"][0]["failure_kind"],
                "silent_partial_commit",
            )

            for had_partial_commit in (True, False):
                with self.subTest(had_partial_commit=had_partial_commit):
                    stores = {
                        "db1": {"effects": {"earlier": 1}, "records": {}},
                        "db2": {"effects": {}, "records": {}},
                    }
                    if had_partial_commit:
                        stores["db1"]["effects"]["e1"] = 1
                    history = [
                        {"seq": 0, "op": "earlier", "kind": "ok", "idempotency_key": "earlier",
                         "effect_id": "earlier", "store": "db1"},
                        *partial_history,
                    ]
                    env = [
                        "faults",
                        [
                            ["fault_history", ["s-part", history]],
                            ["fault_final_state", ["s-part", {"stores": stores}]],
                        ],
                        fw, [],
                    ]
                    result = w.request(["judge-role", DEFAULT_BUDGET, "faults", scope, env, [["s-part"]]])
                    self.assertEqual(result["verdict"], "fail" if had_partial_commit else "pass")
                    self.assertEqual(
                        result["schedules"][0]["failure_kind"],
                        "silent_partial_commit" if had_partial_commit else None,
                    )

            pending_env = [
                "faults",
                [
                    ["fault_history", ["s-pend", [
                        {"seq": 1, "op": "create", "kind": "invoke", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                        {"seq": 2, "op": "create", "kind": "info", "idempotency_key": "k1", "effect_id": "e1", "store": "primary"},
                    ]]],
                    ["fault_final_state", ["s-pend", {"stores": {"primary": {"effects": {}, "records": {}}}}]],
                ],
                fw, [],
            ]
            r_pend = w.request(["judge-role", DEFAULT_BUDGET, "faults", scope, pending_env, [["s-pend"]]])
            self.assertEqual(r_pend["verdict"], "fail")
            self.assertFalse(r_pend["complete"])
            self.assertEqual(r_pend["schedules"][0]["verdict"], "unresolved")
            self.assertEqual(r_pend["schedules"][0]["failure_kind"], "pending_operation_unresolved")


class DifferentialAndClaimsTests(unittest.TestCase):
    def test_differential_porting_overrides_and_unknown_preservation(self):
        s_ok = ["http", "GET", "/notes"]
        s_fix = ["http", "POST", "/notes/{id}/archive"]
        scopes = make_scopes(replay=True)
        static_facts = [
            ["static_surface", [s_ok, "List", "main.go", 1]],
            ["static_surface", [s_fix, "Archive", "main.go", 2]],
            ["handler_symbol", [s_fix, "sym:Archive", "main.go", 2]],
            ["store_op", ["sym:Archive", "notes", "write", "main.go", 5]],
        ]
        obs_facts = [
            ["runtime_surface", [s_ok, 200]],
            ["runtime_surface", [["http", "POST", "/notes/1/archive"], 200]],
        ]
        replay_env = [
            "replay",
            [
                ["replay_step", ["j1", 0, s_ok, "pass", {"status": 200}]],
                ["vector_case", ["v-fix", s_fix, "pass", {"status": 404}]],
            ],
            [["replay_step", [RUN_ID, POL_SHA], "behavioral-replay/v2"]],
            [],
        ]
        envs = make_envelopes(static_facts=static_facts, observe_facts=obs_facts, replay_env=replay_env)
        # Incumbent had v-fix returning 200 (buggy), candidate returns 404 (fixed)
        expectations = [
            [
                {"surface": s_ok, "declared": "absent", "discovered": "present", "exercised": "present"},
                {"surface": s_fix, "declared": "absent", "discovered": "present", "exercised": "present"},
            ],
            {"j1": [{"step": 0, "surface": s_ok, "outcome_tag": "pass", "checks": {"status": 200}}]},
            {"v-fix": {"surface": s_fix, "outcome_tag": "pass", "checks": {"status": 200}}},
            [],
            [[s_fix, "notes", "write"]],
        ]
        with RawWorker() as w:
            # Without override -> fails differential
            rep_fail = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(expectations=expectations), None])
            self.assertEqual(rep_fail["verdict"], "fail")
            self.assertEqual(rep_fail["differential"]["vectors"][0]["failure_kind"], "differential-vector-regression")

            # With valid override -> passes
            ovs = [["vector", "v-fix", "pass", "fail", "Fixed incumbent 200-on-missing bug to 404"]]
            rep_pass = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs,
                                  make_policy(expectations=expectations, overrides=ovs), None])
            self.assertEqual(rep_pass["verdict"], "pass")

            # Redundant override (candidate already matches incumbent) -> obsolete_overrides
            red_ov = [["surface", s_ok, ["present", "present"], ["present", "absent"], "Bogus"]]
            rep_red = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs,
                                 make_policy(expectations=expectations, overrides=red_ov), None])
            self.assertEqual(rep_red["verdict"], "fail")
            self.assertEqual(rep_red["obsolete_overrides"], red_ov)

            # Unknown candidate evidence does NOT mark compatible surface override obsolete!
            envs_unk = make_envelopes(static_facts=static_facts, observe_facts=[], observe_witnesses=[], replay_env=replay_env)
            compat_ov = [["surface", s_fix, ["present", "present"], ["present", "absent"], "Pending obs"]]
            exp_with_absent = [
                [
                    {"surface": s_ok, "declared": "absent", "discovered": "present", "exercised": "present"},
                    {"surface": s_fix, "declared": "absent", "discovered": "present", "exercised": "present"},
                ],
                {"j1": [{"step": 0, "surface": s_ok, "outcome_tag": "pass", "checks": {"status": 200}}]},
                {"v-fix": {"surface": s_fix, "outcome_tag": "pass", "checks": {"status": 404}}},
                [],
                [[s_fix, "notes", "write"]],
            ]
            rep_unk = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs_unk,
                                 make_policy(expectations=exp_with_absent, overrides=compat_ov), None])
            self.assertEqual(rep_unk["verdict"], "fail")
            self.assertEqual(rep_unk["obsolete_overrides"], [])

    def test_three_tier_claims_and_gap_waiver_obsolescence(self):
        s = ["http", "GET", "/notes"]
        scopes = make_scopes(outcomes=True)
        envs = make_envelopes(
            static_facts=[["static_surface", [s, "List", "main.go", 1]]],
            observe_facts=[["runtime_surface", [s, 200]]],
            outcomes_env=["outcomes", [["command_exit", [0]], ["test_observation", ["t1", ["passed"]]]],
                          [["test_observation", [RUN_ID, POL_SHA], "junit-outcomes/v2"]], []],
        )
        with RawWorker() as w:
            # Confirmed passing
            c_ok = [["c1", "confirmed", s, [["outcome", "smoke"]], False, None]]
            self.assertEqual(
                w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs,
                           make_policy(outcomes_req=[["smoke", ["t1"]]], claims=c_ok), None])["verdict"],
                "pass",
            )
            # Confirmed with 0 checks -> uncorroborated-confirmed-claim
            c_bad = [["c1", "confirmed", s, [], False, None]]
            rep_bad = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(claims=c_bad), None])
            self.assertEqual(rep_bad["verdict"], "fail")
            self.assertEqual(rep_bad["claims"][0]["failure_kind"], "uncorroborated-confirmed-claim")

            # Inferred unwaived -> blocks; inferred waived with reason -> passes
            c_inf_no = [["c2", "inferred", s, [], False, None]]
            self.assertEqual(
                w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(claims=c_inf_no), None])["claims"][0]["failure_kind"],
                "uncorroborated-inferred-claim",
            )
            c_inf_yes = [["c2", "inferred", s, [], True, "Legacy behavior verified manually"]]
            self.assertEqual(
                w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(claims=c_inf_yes), None])["verdict"],
                "pass",
            )

            # Gap unwaived -> open-behavioral-gap; waived -> pass; waived when bound check passes -> obsolete_waivers!
            c_gap_no = [["g1", "gap", s, [], False, None]]
            self.assertEqual(
                w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(claims=c_gap_no), None])["claims"][0]["failure_kind"],
                "open-behavioral-gap",
            )
            c_gap_waived = [["g1", "gap", s, [], True, "Scheduled for next milestone"]]
            self.assertEqual(
                w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(claims=c_gap_waived), None])["verdict"],
                "pass",
            )
            c_gap_closed = [["g1", "gap", s, [["outcome", "smoke"]], True, "Already closed"]]
            rep_closed = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs,
                                    make_policy(outcomes_req=[["smoke", ["t1"]]], claims=c_gap_closed), None])
            self.assertEqual(rep_closed["verdict"], "fail")
            self.assertEqual(len(rep_closed["obsolete_waivers"]), 1)


class QueriesCollisionsAndMalformedPolicyTests(unittest.TestCase):
    def test_all_query_variants_and_ground_why_chains(self):
        s = ["http", "POST", "/notes"]
        scopes = make_scopes(scip=True, outcomes=True, replay=True, faults=True)
        envs = make_envelopes(
            static_facts=[
                ["static_surface", [s, "Create", "main.go", 10]],
                ["handler_symbol", [s, "sym:Create", "main.go", 10]],
                ["call_edge", ["sym:Create", "sym:Save", "scip", "repo.go", 20]],
                ["store_op", ["sym:Save", "notes", "write", "repo.go", 25]],
            ],
            static_witnesses=[
                ["static_surface", [SRC_SHA, POL_SHA], "static-inventory/v2"],
                ["call_edge", [SRC_SHA, REL_SHA], "scip-graph/v2"],
            ],
            observe_facts=[["runtime_surface", [s, 201]]],
            outcomes_env=["outcomes", [["command_exit", [0]], ["test_observation", ["t1", ["passed"]]]],
                          [["test_observation", [RUN_ID, POL_SHA], "junit-outcomes/v2"]], []],
            replay_env=["replay",
                        [["replay_step", ["j1", 0, s, "pass", {"status": 201}]],
                         ["vector_case", ["v1", s, "pass", {"status": 201}]]],
                        [["replay_step", [RUN_ID, POL_SHA], "behavioral-replay/v2"]], []],
            faults_env=["faults",
                        [["fault_history", ["sched1", [{"seq": 1, "op": "create", "kind": "ok",
                                                        "idempotency_key": "k", "effect_id": "e1", "store": "primary"}]]],
                         ["fault_final_state", ["sched1", {"stores": {"primary": {"effects": {"e1": 1}, "records": {}}}}]]],
                        [["fault_history", [RUN_ID, POL_SHA], "fault-schedules/v2"]], []],
        )
        pol = make_policy(
            must_reach=[[s, "store:notes"]],
            forbid_reach=[[s, "store:secrets"]],
            claims=[["c1", "confirmed", s, [["journey", "j1"], ["fault", "sched1"]], False, None]],
            outcomes_req=[["smoke", ["t1"]]],
            configured_replay=[[["j1", 1]], ["v1"]],
            fault_policy=[["sched1"]],
        )
        with RawWorker() as w:
            full = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, pol, None])
            self.assertEqual(full["verdict"], "pass")
            self.assertEqual(len(full["graph"][0]["why"]), 3)  # handler -> call_edge -> store_op

            q_j = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, pol, ["journey", "j1"]])
            self.assertEqual(len(q_j["replay"]["journeys"]), 1)
            self.assertEqual(q_j["findings"], [])

            q_v = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, pol, ["vector", "v1"]])
            self.assertEqual(len(q_v["replay"]["vectors"]), 1)

            q_o = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, pol, ["outcome", "smoke"]])
            self.assertEqual(len(q_o["outcomes"]["groups"]), 1)

            q_c = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, pol, ["claim", "c1"]])
            self.assertEqual(len(q_c["claims"]), 1)

            q_f = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, pol, ["fault", "sched1"]])
            self.assertEqual(len(q_f["faults"]["schedules"]), 1)

            # forbid-reach-violated and must-reach-failed
            pol_bad = make_policy(must_reach=[[s, "store:missing"]], forbid_reach=[[s, "store:notes"]])
            rep_bad = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, pol_bad, None])
            self.assertEqual(rep_bad["verdict"], "fail")
            self.assertEqual(rep_bad["graph"][0]["failure_kind"], "must-reach-failed")
            self.assertEqual(rep_bad["graph"][1]["failure_kind"], "forbid-reach-violated")
            self.assertEqual(len(rep_bad["graph"][1]["why"]), 3)

    def test_collisions_and_malformed_policy_never_corrupt_stdout(self):
        scopes = make_scopes(contracts=("openapi-inventory/v2",))
        envs = make_envelopes(
            static_facts=[
                ["static_surface", [["http", "GET", "/x/{id}"], "h1", "a.go", 1]],
                ["static_surface", [["http", "GET", "/x/{other}"], "h2", "a.go", 2]],
            ],
            contract_facts=[
                ["declared_surface", [["http", "GET", "/y/{a}"], "api.json", "/paths/1"]],
                ["declared_surface", [["http", "GET", "/y/{b}"], "api.json", "/paths/2"]],
            ],
            contract_witnesses=[["declared_surface", [SRC_SHA, POL_SHA], "openapi-inventory/v2"]],
        )
        with RawWorker() as w:
            rep = w.request(["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(), None])
            self.assertEqual(rep["verdict"], "fail")
            self.assertIn(["colliding-static-surfaces", ["http", "GET", "/x/{param}"], None], rep["unresolved"])
            self.assertIn(["colliding-declared-surfaces", ["http", "GET", "/y/{param}"], None], rep["unresolved"])

            # Malformed policy/query inputs must return clean ["error", ...] without stdout corruption
            bad_reqs = [
                ["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(expectations="bad"), None],
                ["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(expectations=[123]), None],
                ["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(), ["bogus-query", 1]],
                ["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(), ["affected-by", 123]],
                ["judge-v2", DEFAULT_BUDGET, scopes, envs, make_policy(claims=[["c1", "confirmed", None, [], False, None], ["c1", "gap", None, [], False, None]]), None],
            ]
            for req in bad_reqs:
                with self.assertRaises(KernelError):
                    w.request(req)
                self.assertEqual(w.request(["echo", "alive"]), "alive")


if __name__ == "__main__":
    unittest.main()
