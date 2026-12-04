"""Deterministic stdlib HTTP/TCP fault-injecting proxy and crash-schedule harness."""

from contextlib import closing
import http.client
import json
from pathlib import Path
import re
import socket
import sqlite3
import threading

from . import evidence, surfaces

ISSUER = evidence.producer_identity("faults", "fault-harness-v2", Path(__file__).read_bytes())
RELATION = "fault_history"
STATE_RELATION = "fault_final_state"
PREDICATE = "fault-schedules/v2"

VALID_INJECT_FAULTS = frozenset({"timeout", "http_503", "crash_before", "crash_after"})
DEFAULT_INJECT_FAULTS = ("timeout", "http_503", "crash_before", "crash_after")
DEFAULT_MAX_SCHEDULES = 16
_HOP_HEADERS = frozenset({"connection", "content-length", "host", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"})
_SELECT_ONLY = re.compile(r"^\s*SELECT\b", re.IGNORECASE)


def _has_control(text):
    return any(char in text for char in "\r\n\0")


def _line_str(value, label):
    if not isinstance(value, str) or not value or _has_control(value):
        raise ValueError(f"invalid {label}")
    return value


def _validate_http_path(path, label):
    if not isinstance(path, str) or not path.startswith("/") or _has_control(path):
        raise ValueError(f"{label} must be an HTTP path starting with '/'")
    return path


def _validate_sqlite_select(sql, label):
    if not isinstance(sql, str) or not _SELECT_ONLY.match(sql) or ";" in sql.strip().rstrip(";"):
        raise ValueError(f"{label} must be a single read-only SELECT query")
    return sql.strip().rstrip(";")


def parse_config(faults_spec):
    """Validate and normalize [faults] configuration."""
    if faults_spec is None:
        return None
    if not isinstance(faults_spec, dict):
        raise ValueError("[faults] must be a table")

    max_schedules = faults_spec.get("max_schedules", DEFAULT_MAX_SCHEDULES)
    if type(max_schedules) is not int or max_schedules <= 0:
        raise ValueError("faults.max_schedules must be a positive integer")

    raw_inject = faults_spec.get("inject", list(DEFAULT_INJECT_FAULTS))
    if not isinstance(raw_inject, list) or not raw_inject:
        raise ValueError("faults.inject must be a nonempty list")
    inject = []
    seen_inject = set()
    for item in raw_inject:
        if not isinstance(item, str) or item not in VALID_INJECT_FAULTS:
            raise ValueError(f"unsupported fault injection kind {item!r}; expected {sorted(VALID_INJECT_FAULTS)}")
        if item not in seen_inject:
            seen_inject.add(item)
            inject.append(item)

    timeout_seconds = faults_spec.get("timeout_seconds", 0.5)
    if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
        raise ValueError("faults.timeout_seconds must be a positive number")

    default_retry = faults_spec.get("retry", True)
    if type(default_retry) is not bool:
        raise ValueError("faults.retry must be a boolean")

    reset_path = faults_spec.get("reset_path")
    if reset_path is not None:
        reset_path = _validate_http_path(reset_path, "faults.reset_path")

    raw_stores = faults_spec.get("stores", [])
    if not isinstance(raw_stores, list):
        raise ValueError("faults.stores must be a list")
    stores = []
    seen_stores = set()
    for raw_store in raw_stores:
        if not isinstance(raw_store, dict):
            raise ValueError("each entry in faults.stores must be a table")
        name = _line_str(raw_store.get("name"), "store name")
        if name in seen_stores:
            raise ValueError(f"duplicate fault store name: {name!r}")
        seen_stores.add(name)
        probe_path = raw_store.get("probe_path")
        sqlite_spec = raw_store.get("sqlite")
        if probe_path is None and sqlite_spec is None:
            raise ValueError(f"store {name!r} requires 'probe_path' or 'sqlite'")
        if probe_path is not None and sqlite_spec is not None:
            raise ValueError(f"store {name!r} cannot specify both 'probe_path' and 'sqlite'")
        if probe_path is not None:
            probe_path = _validate_http_path(probe_path, f"store {name!r} probe_path")
        if sqlite_spec is not None:
            if not isinstance(sqlite_spec, dict) or not sqlite_spec.get("path"):
                raise ValueError(f"store {name!r} sqlite config requires 'path'")
            _line_str(sqlite_spec["path"], f"store {name!r} sqlite.path")
            effects_query = sqlite_spec.get("effects_query")
            records_query = sqlite_spec.get("records_query")
            if effects_query is not None:
                effects_query = _validate_sqlite_select(effects_query, f"store {name!r} effects_query")
            if records_query is not None:
                records_query = _validate_sqlite_select(records_query, f"store {name!r} records_query")
            if effects_query is None and records_query is None:
                raise ValueError(f"store {name!r} sqlite requires 'effects_query' or 'records_query'")
            sqlite_spec = {
                "path": sqlite_spec["path"],
                "effects_query": effects_query,
                "records_query": records_query,
            }
        stores.append({"name": name, "probe_path": probe_path, "sqlite": sqlite_spec})

    raw_ops = faults_spec.get("ops")
    if not isinstance(raw_ops, list) or not raw_ops:
        raise ValueError("faults.ops must be a nonempty list")
    ops = []
    default_store = stores[0]["name"] if stores else "primary"
    for raw_op in raw_ops:
        if not isinstance(raw_op, dict):
            raise ValueError("each entry in faults.ops must be a table")
        op_name = _line_str(raw_op.get("name"), "op name")
        method = raw_op.get("method")
        if not isinstance(method, str) or not surfaces.METHOD.fullmatch(method):
            raise ValueError(f"op {op_name!r} has invalid HTTP method {method!r}")
        path = _validate_http_path(raw_op.get("path"), f"op {op_name!r} path")
        request_json = raw_op.get("request_json")
        if request_json is not None:
            evidence.canonical(request_json)
        headers = raw_op.get("headers", {})
        if not isinstance(headers, dict):
            raise ValueError(f"op {op_name!r} headers must be a table")
        clean_headers = {}
        for hk, hv in headers.items():
            hname = _line_str(hk, f"op {op_name!r} header name")
            hval = _line_str(hv, f"op {op_name!r} header value")
            if hname.lower() in _HOP_HEADERS:
                raise ValueError(f"op {op_name!r} disallows hop-by-hop header {hname!r}")
            clean_headers[hname] = hval
        idem_header = raw_op.get("idempotency_header")
        if idem_header is not None:
            idem_header = _line_str(idem_header, f"op {op_name!r} idempotency_header")
            if idem_header.lower() in _HOP_HEADERS:
                raise ValueError(f"op {op_name!r} disallows hop-by-hop idempotency_header {idem_header!r}")
        store_name = raw_op.get("store", default_store)
        if store_name != "":
            store_name = _line_str(store_name, f"op {op_name!r} store")
        effect_id = raw_op.get("effect_id")
        if effect_id is not None:
            effect_id = _line_str(effect_id, f"op {op_name!r} effect_id")
        op_retry = raw_op.get("retry", default_retry)
        if type(op_retry) is not bool:
            raise ValueError(f"op {op_name!r} retry must be a boolean")
        ops.append({
            "name": op_name,
            "method": method,
            "path": path,
            "request_json": request_json,
            "headers": clean_headers,
            "idempotency_header": idem_header,
            "store": store_name,
            "effect_id": effect_id,
            "retry": op_retry,
        })

    return {
        "max_schedules": max_schedules,
        "inject": inject,
        "timeout_seconds": float(timeout_seconds),
        "retry": default_retry,
        "reset_path": reset_path,
        "stores": stores,
        "ops": ops,
    }


def enumerate_schedules(faults_spec):
    """Build deterministic list of fault schedule descriptors bounded by max_schedules."""
    cfg = parse_config(faults_spec)
    if cfg is None:
        return []
    schedules = [{"id": "clean", "fault_op_idx": None, "fault": "none"}]
    seq = 1
    for op_idx, op in enumerate(cfg["ops"]):
        for fault_kind in cfg["inject"]:
            if len(schedules) >= cfg["max_schedules"]:
                return schedules
            schedules.append({
                "id": f"sched-{seq:03d}-{op['name']}-{fault_kind}",
                "fault_op_idx": op_idx,
                "fault": fault_kind,
            })
            seq += 1
    return schedules


def schedule_ids(faults_spec):
    """Return deterministic list of configured schedule IDs."""
    return [entry["id"] for entry in enumerate_schedules(faults_spec)]


def policy(faults_spec):
    """Build FaultPolicyOrNull ([ConfiguredScheduleIds] or None) for worker.shen."""
    if faults_spec is None:
        return None
    return [schedule_ids(faults_spec)]


def _read_http_message(sock, *, max_header_bytes=65536, is_response=False):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > max_header_bytes:
            raise ValueError("HTTP header exceeds limit")
    header_end = buf.index(b"\r\n\r\n") + 4
    head = bytes(buf[:header_end])
    rest = bytearray(buf[header_end:])

    header_lines = head[:-4].decode("latin-1").split("\r\n")
    content_length = None
    chunked = False
    for line in header_lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        lname = name.strip().lower()
        lval = value.strip().lower()
        if lname == "content-length":
            content_length = int(lval)
        elif lname == "transfer-encoding" and "chunked" in lval:
            chunked = True

    if chunked:
        body = bytearray()
        while True:
            while b"\r\n" not in rest:
                chunk = sock.recv(4096)
                if not chunk:
                    return head + bytes(body) + bytes(rest)
                rest.extend(chunk)
            line_end = rest.index(b"\r\n")
            size_line = bytes(rest[:line_end]).split(b";", 1)[0].strip()
            body.extend(rest[:line_end + 2])
            del rest[:line_end + 2]
            chunk_size = int(size_line, 16)
            if chunk_size == 0:
                while b"\r\n" not in rest:
                    more = sock.recv(4096)
                    if not more:
                        break
                    rest.extend(more)
                if rest[:2] == b"\r\n":
                    body.extend(b"\r\n")
                else:
                    body.extend(rest)
                break
            needed = chunk_size + 2
            while len(rest) < needed:
                more = sock.recv(needed - len(rest))
                if not more:
                    break
                rest.extend(more)
            body.extend(rest[:needed])
            del rest[:needed]
        return head + bytes(body)

    if content_length is not None and content_length > 0:
        while len(rest) < content_length:
            more = sock.recv(content_length - len(rest))
            if not more:
                break
            rest.extend(more)
        return head + bytes(rest[:content_length])

    if is_response and content_length is None:
        status_line = header_lines[0].split(" ", 2)
        code = int(status_line[1]) if len(status_line) >= 2 and status_line[1].isdigit() else 200
        if code not in {204, 304} and not 100 <= code < 200:
            while True:
                more = sock.recv(4096)
                if not more:
                    break
                rest.extend(more)
    return head + bytes(rest)


class FaultProxy:
    """Local stdlib HTTP/TCP proxy that deterministically injects faults on armed requests."""

    def __init__(self, target_host, target_port, *, timeout_hold_seconds=0.75, origin_timeout=5.0):
        self.target_host = target_host
        self.target_port = target_port
        self.timeout_hold_seconds = float(timeout_hold_seconds)
        self.origin_timeout = float(origin_timeout)
        self._lock = threading.Lock()
        self._armed_fault = "none"
        self._stop_event = threading.Event()
        self._sock = None
        self._thread = None
        self._handlers = []
        self.host = "127.0.0.1"
        self.port = None

    def arm(self, fault_kind):
        if fault_kind not in {"none", *VALID_INJECT_FAULTS}:
            raise ValueError(f"unsupported armed fault: {fault_kind!r}")
        with self._lock:
            self._armed_fault = fault_kind

    def _consume_fault(self):
        with self._lock:
            fault = self._armed_fault
            self._armed_fault = "none"
            return fault

    def _handle_client(self, client_sock):
        try:
            client_sock.settimeout(self.origin_timeout)
            req_bytes = _read_http_message(client_sock, is_response=False)
            if not req_bytes:
                return
            fault = self._consume_fault()
            if fault == "crash_before":
                return

            with socket.create_connection((self.target_host, self.target_port), timeout=self.origin_timeout) as origin_sock:
                origin_sock.settimeout(self.origin_timeout)
                origin_sock.sendall(req_bytes)
                resp_bytes = _read_http_message(origin_sock, is_response=True)

            if fault == "crash_after":
                return
            if fault == "timeout":
                self._stop_event.wait(self.timeout_hold_seconds)
                return
            if fault == "http_503":
                client_sock.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                return
            client_sock.sendall(resp_bytes)
        except OSError:
            return
        finally:
            try:
                client_sock.close()
            except OSError:
                pass

    def _accept_loop(self):
        while not self._stop_event.is_set():
            try:
                client_sock, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._handle_client, args=(client_sock,), daemon=True)
            self._handlers.append(worker)
            worker.start()

    def __enter__(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind((self.host, 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        for handler in self._handlers:
            handler.join(timeout=1.0)


def _normalize_probe_store(store_name, payload):
    if not isinstance(payload, dict):
        raise ValueError(f"probe response for store {store_name!r} must be a JSON object")
    if "stores" in payload and isinstance(payload["stores"], dict) and store_name in payload["stores"]:
        entry = payload["stores"][store_name]
    else:
        entry = payload
    if not isinstance(entry, dict):
        raise ValueError(f"store {store_name!r} probe payload must be an object")
    effects = entry.get("effects", {})
    records = entry.get("records", {})
    if not isinstance(effects, dict) or not isinstance(records, dict):
        raise ValueError(f"store {store_name!r} probe requires 'effects' and 'records' objects")
    clean_effects = {}
    for eid, count in effects.items():
        if type(count) is not int or count < 0:
            raise ValueError(f"store {store_name!r} effect count for {eid!r} must be a non-negative int")
        clean_effects[str(eid)] = count
    return {"effects": clean_effects, "records": {str(k): v for k, v in records.items()}}


def _read_sqlite_store(store_spec, fixture_root):
    sqlite_cfg = store_spec["sqlite"]
    db_path = evidence.confine_path(fixture_root, sqlite_cfg["path"], must_exist=True)
    uri = f"{db_path.as_uri()}?mode=ro"
    effects = {}
    records = {}
    with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as conn:
        if sqlite_cfg["effects_query"] is not None:
            rows = conn.execute(sqlite_cfg["effects_query"]).fetchall()
            for row in rows:
                if len(row) == 1:
                    eid = str(row[0])
                    effects[eid] = effects.get(eid, 0) + 1
                elif len(row) >= 2:
                    eid = str(row[0])
                    cnt = int(row[1])
                    if cnt < 0:
                        raise ValueError("negative effect count in SQLite store")
                    effects[eid] = cnt
        if sqlite_cfg["records_query"] is not None:
            rows = conn.execute(sqlite_cfg["records_query"]).fetchall()
            for row in rows:
                if len(row) >= 2:
                    records[str(row[0])] = row[1]
    return {"effects": effects, "records": records}


def read_store_snapshot(stores_cfg, *, origin_host, origin_port, fixture_root, timeout=2.0):
    """Capture a canonical StoreSnapshot across HTTP probe_path and/or fixture-confined SQLite."""
    stores = {}
    for store_spec in stores_cfg:
        name = store_spec["name"]
        if store_spec["probe_path"] is not None:
            with closing(http.client.HTTPConnection(origin_host, origin_port, timeout=timeout)) as conn:
                conn.request("GET", store_spec["probe_path"], headers={"Connection": "close"})
                resp = conn.getresponse()
                body = resp.read(1_048_576 + 1)
                if len(body) > 1_048_576:
                    raise ValueError(f"probe response for store {name!r} exceeded 1 MiB")
                if not 200 <= resp.status <= 299:
                    raise RuntimeError(f"probe endpoint {store_spec['probe_path']} returned HTTP {resp.status}")
                stores[name] = _normalize_probe_store(name, evidence.parse(body))
        elif store_spec["sqlite"] is not None:
            stores[name] = _read_sqlite_store(store_spec, fixture_root)
    return {"stores": stores}


def _snapshot_delta(before_snap, after_snap):
    stores = {}
    before_stores = before_snap.get("stores", {})
    for store_name, state in after_snap.get("stores", {}).items():
        prev_effects = before_stores.get(store_name, {}).get("effects", {})
        effects = {}
        for eid, after_count in state["effects"].items():
            delta = after_count - prev_effects.get(eid, 0)
            if delta > 0:
                effects[eid] = delta
            elif after_count == 0 and prev_effects.get(eid, 0) == 0:
                effects[eid] = 0
        stores[store_name] = {"effects": effects, "records": state["records"]}
    return {"stores": stores}


def _send_op_request(proxy_host, proxy_port, op, *, idempotency_key, effect_id, timeout):
    headers = {"Connection": "close", **op["headers"]}
    if op["idempotency_header"] is not None:
        headers[op["idempotency_header"]] = idempotency_key
    headers["X-CapCov-Effect-Id"] = effect_id
    body = None
    if op["request_json"] is not None:
        body = json.dumps(op["request_json"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    with closing(http.client.HTTPConnection(proxy_host, proxy_port, timeout=timeout)) as conn:
        conn.request(op["method"], op["path"], body=body, headers=headers)
        resp = conn.getresponse()
        resp.read(1_048_576)
        return resp.status


def _send_reset(origin_host, origin_port, reset_path, *, timeout):
    with closing(http.client.HTTPConnection(origin_host, origin_port, timeout=timeout)) as conn:
        conn.request("POST", reset_path, body=b"", headers={"Connection": "close"})
        resp = conn.getresponse()
        resp.read(65536)
        if not 200 <= resp.status <= 299:
            raise RuntimeError(f"fault reset endpoint {reset_path} returned HTTP {resp.status}")


def collect(faults_spec, expected_origin, fixture_root, binding):
    """Execute deterministic fault schedules and return faults role evidence payload."""
    cfg = parse_config(faults_spec)
    if cfg is None:
        raise ValueError("[faults] configuration is required")
    scheme, target_host, target_port = expected_origin
    if scheme != "http":
        raise ValueError("faults harness currently requires http origin")

    # Pre-validate SQLite confinement up front so invalid paths raise operational failure (status 2).
    for store_spec in cfg["stores"]:
        if store_spec["sqlite"] is not None:
            evidence.confine_path(fixture_root, store_spec["sqlite"]["path"], must_exist=True)

    schedules = enumerate_schedules(cfg)
    facts = []
    unresolved = []
    timeout = cfg["timeout_seconds"]

    with FaultProxy(target_host, target_port, timeout_hold_seconds=timeout + 0.15, origin_timeout=max(timeout * 4.0, 2.0)) as proxy:
        for sched in schedules:
            sched_id = sched["id"]
            try:
                if cfg["reset_path"] is not None:
                    _send_reset(target_host, target_port, cfg["reset_path"], timeout=max(timeout * 2.0, 1.0))
                before_snap = read_store_snapshot(
                    cfg["stores"],
                    origin_host=target_host,
                    origin_port=target_port,
                    fixture_root=fixture_root,
                    timeout=max(timeout * 2.0, 1.0),
                )
            except (OSError, http.client.HTTPException, ValueError, RuntimeError, sqlite3.Error) as exc:
                unresolved.append(["unresolved-fault-schedule", sched_id, str(exc)])
                continue

            event_seq = []
            seq_num = 0
            for op_idx, op in enumerate(cfg["ops"]):
                idem_key = f"{sched_id}:{op_idx}:{op['name']}"
                if op["effect_id"] is not None:
                    effect_id = op["effect_id"].replace("{schedule}", sched_id)
                else:
                    effect_id = idem_key
                store = op["store"]

                fault = sched["fault"] if op_idx == sched["fault_op_idx"] else "none"
                event_seq.append({
                    "seq": seq_num,
                    "op": op["name"],
                    "kind": "invoke",
                    "idempotency_key": idem_key,
                    "effect_id": effect_id,
                    "store": store,
                })
                seq_num += 1

                proxy.arm(fault)
                attempt_kind = "info"
                try:
                    status = _send_op_request(
                        proxy.host,
                        proxy.port,
                        op,
                        idempotency_key=idem_key,
                        effect_id=effect_id,
                        timeout=timeout,
                    )
                    if 200 <= status <= 399:
                        attempt_kind = "ok"
                    elif status == 503 or fault == "http_503":
                        attempt_kind = "info"
                    else:
                        attempt_kind = "fail"
                except (OSError, TimeoutError, http.client.HTTPException):
                    attempt_kind = "info"

                event_seq.append({
                    "seq": seq_num,
                    "op": op["name"],
                    "kind": attempt_kind,
                    "idempotency_key": idem_key,
                    "effect_id": effect_id,
                    "store": store,
                })
                seq_num += 1

                if attempt_kind == "info" and op["retry"]:
                    event_seq.append({
                        "seq": seq_num,
                        "op": op["name"],
                        "kind": "invoke",
                        "idempotency_key": idem_key,
                        "effect_id": effect_id,
                        "store": store,
                    })
                    seq_num += 1
                    proxy.arm("none")
                    retry_kind = "info"
                    try:
                        status = _send_op_request(
                            proxy.host,
                            proxy.port,
                            op,
                            idempotency_key=idem_key,
                            effect_id=effect_id,
                            timeout=timeout,
                        )
                        if 200 <= status <= 399:
                            retry_kind = "ok"
                        elif status == 503:
                            retry_kind = "info"
                        else:
                            retry_kind = "fail"
                    except (OSError, TimeoutError, http.client.HTTPException):
                        retry_kind = "info"
                    event_seq.append({
                        "seq": seq_num,
                        "op": op["name"],
                        "kind": retry_kind,
                        "idempotency_key": idem_key,
                        "effect_id": effect_id,
                        "store": store,
                    })
                    seq_num += 1

            try:
                after_snap = read_store_snapshot(
                    cfg["stores"],
                    origin_host=target_host,
                    origin_port=target_port,
                    fixture_root=fixture_root,
                    timeout=max(timeout * 2.0, 1.0),
                )
                delta_snap = _snapshot_delta(before_snap, after_snap)
            except (OSError, http.client.HTTPException, ValueError, RuntimeError, sqlite3.Error) as exc:
                unresolved.append(["unresolved-fault-schedule", sched_id, str(exc)])
                continue

            facts.append({"rel": RELATION, "args": [sched_id, event_seq]})
            facts.append({"rel": STATE_RELATION, "args": [sched_id, delta_snap]})

    closed = []
    if not unresolved:
        closed.append({
            "rel": RELATION,
            "scope_args": [binding["run_id"], binding["policy_sha256"]],
            "predicate": PREDICATE,
        })

    return {
        "facts": facts,
        "closed": closed,
        "unresolved": unresolved,
        "artifact_sha256": None,
    }
