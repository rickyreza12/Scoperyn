#!/usr/bin/env python3
"""Exercise the built local gateway with disposable synthetic data."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, ProxyHandler

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target" / "debug" / ("scoperyn.exe" if os.name == "nt" else "scoperyn")
OPENER = build_opener(ProxyHandler({}))


def check(condition, label):
    if not condition:
        raise RuntimeError(f"FAIL: {label}")
    print(f"PASS: {label}")


def request(base, path, token=None, body=None, expected=200):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = Request(base + path, data=data, headers=headers)
    try:
        with OPENER.open(req, timeout=3) as response:
            status, raw = response.status, response.read()
    except HTTPError as error:
        with error:
            status, raw = error.code, error.read()
    if status != expected:
        raise RuntimeError(f"{path}: expected HTTP {expected}, got {status}")
    return json.loads(raw) if raw else None


def wait_ready(base, process):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Local server exited before readiness")
        try:
            if request(base, "/health") == {"status": "ok"}:
                return
        except (URLError, TimeoutError):
            pass
        time.sleep(0.1)
    raise RuntimeError("Local server readiness timeout")


def smoke(base, tokens):
    agent = tokens["agent_acme"]
    manager = tokens["manager_acme"]
    other = tokens["agent_other"]
    check(request(base, "/health") == {"status": "ok"}, "health")
    read = {"tool": "customer.read", "resource": "customer-001", "arguments": {}}
    request(base, "/v1/execute", body=read, expected=401)
    request(base, "/v1/tools", expected=401)
    check(True, "unauthenticated requests rejected")
    catalog = request(base, "/v1/tools", agent)
    check(any(item["name"] == "customer.read" for item in catalog), "tool discovery")
    allowed = request(base, "/v1/execute", agent, read)
    check(allowed["allowed"] is True and allowed["status"] == "allowed", "owned customer read")
    denied = request(base, "/v1/execute", agent, dict(read, resource="customer-002"))
    check(denied["allowed"] is False and denied["status"] == "denied", "cross-tenant resource denied")
    other_event = request(base, "/v1/execute", other, dict(read, resource="customer-002"))
    check(other_event["allowed"] is True, "other tenant legitimate read")
    sensitive = {"tool": "admin.disable_customer", "resource": "customer-001",
                 "arguments": {"reason": "Synthetic smoke test"}}
    pending = request(base, "/v1/execute", agent, sensitive)
    check(pending["allowed"] is False and pending["status"] == "approval_required", "approval required")
    approval = {"subject_id": "agent_acme", "request": sensitive, "ttl_seconds": 60}
    request(base, "/v1/approvals", agent, approval, expected=403)
    check(True, "agent cannot issue approval")
    receipt = request(base, "/v1/approvals", manager, approval)
    check(receipt["subject_id"] == "agent_acme" and bool(receipt["id"]), "manager approval")
    approved = dict(sensitive, approval_id=receipt["id"])
    execution = request(base, "/v1/execute", agent, approved)
    check(execution["allowed"] is True, "approved sensitive operation")
    replay = request(base, "/v1/execute", agent, approved)
    check(replay["allowed"] is False and replay["status"] == "denied", "approval replay denied")
    updated = request(base, "/v1/execute", agent, read)
    check(updated["allowed"] is True and updated["result"]["customer"]["status"] == "disabled", "synthetic state updated")

    def rpc(method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        reply = request(base, "/mcp", agent, body)
        if reply.get("id") != 1 or reply.get("jsonrpc") != "2.0" or "result" not in reply:
            raise RuntimeError(f"Invalid MCP reply for {method}")
        return reply["result"]

    init = rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                              "clientInfo": {"name": "smoke", "version": "1"}})
    check(init["serverInfo"]["name"] == "scoperyn", "MCP initialize")
    check(any(item["name"] == "customer.read" for item in rpc("tools/list")["tools"]), "MCP tools/list")
    for resource, expected in (("customer-001", True), ("customer-002", False)):
        result = rpc("tools/call", {"name": "customer.read", "arguments": {"resource": resource}})
        decision = json.loads(result["content"][0]["text"])
        check(decision["allowed"] is expected and result["isError"] is not expected,
              f"MCP policy for {resource}")
    request(base, "/v1/audit", agent, expected=403)
    check(True, "agent audit access denied")
    audit = request(base, "/v1/audit", manager)
    ids = {event["id"] for event in audit}
    check({allowed["event_id"], denied["event_id"], execution["event_id"], replay["event_id"]} <= ids
          and other_event["event_id"] not in ids, "manager audit contains decisions and isolates tenants")


def main():
    if not BINARY.is_file():
        raise RuntimeError("Build first: cargo build --bin scoperyn")
    with tempfile.TemporaryDirectory(prefix="scoperyn-smoke-") as directory:
        env = dict(os.environ, SCOPERYN_DB=str(Path(directory) / "smoke.db"))
        # The port is released immediately before launch; another process could
        # claim it in that interval, in which case readiness fails.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            env["SCOPERYN_ADDR"] = f"127.0.0.1:{port}"
            seed = subprocess.run([str(BINARY), "demo-init"], env=env, cwd=ROOT,
                                  capture_output=True, text=True, timeout=15)
            if seed.returncode:
                raise RuntimeError("Synthetic database initialization failed")
            tokens = {}
            for line in seed.stdout.splitlines():
                name, separator, token = line.partition(": ")
                if separator:
                    tokens[name] = token.strip()
            if not all(len(tokens.get(name, "")) >= 32
                       for name in ("agent_acme", "agent_other", "manager_acme")):
                raise RuntimeError("Synthetic seed credentials missing")
        process = subprocess.Popen([str(BINARY)], env=env, cwd=ROOT,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            base = f"http://127.0.0.1:{port}"
            wait_ready(base, process)
            smoke(base, tokens)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    print("HTTP smoke checks passed; temporary database removed.")


if __name__ == "__main__":
    main()
