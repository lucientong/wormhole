"""Run unprivileged inside the server's loopback-only network namespace."""

import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HOST = "127.0.0.1"
CONTROL_PORT, ADMIN_PORT = 7000, 7001
DATA = bytes(range(256)) * 4096


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def api(path, admin, body=None, expected=200):
    conn = http.client.HTTPConnection(HOST, ADMIN_PORT, timeout=4)
    headers = {"Content-Type": "application/json"}
    if admin:
        headers["Authorization"] = "Bearer " + admin
    try:
        conn.request("POST" if body else "GET", path, json.dumps(body) if body else None, headers)
        res = conn.getresponse()
        require(res.status == expected, f"{path} HTTP {res.status}")
        return json.loads(res.read())
    finally:
        conn.close()


def eventually(check):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (ConnectionRefusedError, ConnectionResetError):
            pass
        time.sleep(0.15)
    raise RuntimeError("loopback timeout")


class Backend(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.hits += 1
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        self.wfile.write(DATA)


def transfer(home, port, token, denied):
    context = ssl.create_default_context(cafile=str(home / "cert.pem"))
    name = "denied" if denied else "matrix"

    def fetch():
        conn = http.client.HTTPSConnection(HOST, port, context=context, timeout=5)
        try:
            conn.request("GET", "/echo", headers={"Host": name + ".example.test"})
            res = conn.getresponse()
            return res.status, res.read()
        finally:
            conn.close()

    with http.server.ThreadingHTTPServer((HOST, 0), Backend) as backend, tempfile.TemporaryFile() as log:
        backend.hits = 0
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        args = [str(home / "wormhole"), "client", "--server", f"{HOST}:{CONTROL_PORT}",
                "--local-host", HOST, "--local", str(backend.server_port),
                "--subdomain", name, "--p2p=false", "--tls", "--tls-ca", str(home / "cert.pem")]
        proc = subprocess.Popen(args, env={"HOME": str(home), "WORMHOLE_TOKEN": token},
                                cwd=home, stdout=log, stderr=log)
        try:
            if denied:
                eventually(lambda: b"authentication failed" in os.pread(log.fileno(), 65536, 0).lower())
                require(fetch()[0] != 200 and backend.hits == 0, "unauthorized upstream traffic")
            else:
                eventually(lambda: fetch() == (200, DATA))
                require(proc.poll() is None and backend.hits > 0, "tunnel transfer")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            finally:
                backend.shutdown()


def exercise(home, port, phase, admin):
    eventually(lambda: api("/health", None)["status"] == "healthy")
    api("/teams", None, expected=401)
    tokens = home / f"tokens-{port}"
    if phase == "seed":
        api("/teams", admin, {"name": "smoke"}, 201)
        args = {"team": "smoke", "role": "member"}
        revoked, valid = [api("/tokens/generate", admin, args)["token"] for _ in range(2)]
        require(revoked != valid, "distinct synthetic tokens")
        api("/tokens/revoke", admin, {"token": revoked})
        tokens.write_text(json.dumps([revoked, valid]))
    else:
        revoked, valid = json.loads(tokens.read_text())

    require(any(t["name"] == "smoke" for t in api("/teams", admin)), "team persistence")
    events = api("/audit", admin)
    require({"token_generated", "token_revoked"} <= {e["type"] for e in events}, "audit history")
    require(len(api("/audit?type=token_revoked", admin)) == 1, "filtered audit history")
    error = api("/tokens/refresh", admin, {"token": revoked}, 400)
    require("revoked" in error["error"], "revocation persistence")
    transfer(home, port, revoked, True)
    transfer(home, port, valid, False)
    require(api("/stats", admin)["audit_store_errors"] == 0, "audit write errors")


if __name__ == "__main__":
    os.umask(0o077)
    require(os.getuid() != 0 and {n for _, n in socket.if_nameindex()} == {"lo"}, "isolation")
    exercise(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.stdin.read())
