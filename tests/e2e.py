"""Loopback-only test for a disposable container. Uses generated decoys only."""
import base64
import hashlib
import hmac
import http.client
import json
import os
import queue
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

root = Path("/scratch")
assert os.geteuid() == 0 and os.getenv("CANARY_DISPOSABLE") == "1"
assert not (root / "edge").exists()
canary = "/canary"
actor = 55001
receiver = 55002
hub_user = dict(user=receiver, group=receiver, extra_groups=[])
edge = ["-node", "edge-01", "-state", str(root / "edge")]
hub = ["-node", "hub-01", "-state", str(root / "server/state")]
cert = root / "server/tls.pem"
tls_key = root / "server/tls.key"
agent_key = root / "server/keys/edge-01.key"
webhook_key = root / "server/out.key"
bait = root / "baits/.env"


def run(*args, **kw):
    return subprocess.check_output([canary, *args], timeout=10, **kw)


@contextmanager
def process(*args, broken_output=False, **kw):
    p = subprocess.Popen([canary, *args], stdout=subprocess.PIPE if broken_output else subprocess.DEVNULL,
                         stderr=subprocess.PIPE, text=True, **kw)
    if broken_output:
        p.stdout.close()  # A real EPIPE must not shut down the sensor.
    p.messages = queue.Queue(maxsize=32)

    def drain_diagnostics():
        for line in p.stderr:
            try:
                p.messages.put_nowait(line.strip()[:250])
            except queue.Full:
                pass

    reader = threading.Thread(target=drain_diagnostics, daemon=True)
    reader.start()
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)
            raise
        finally:
            reader.join(timeout=1)
            p.stderr.close()
        assert p.returncode == 0, (args[0], p.returncode)


def read_ready(proc, prefix):
    try:
        line = proc.messages.get(timeout=8)
    except queue.Empty:
        raise AssertionError(("missing ready message", prefix, proc.poll())) from None
    assert line.startswith(prefix), line
    return line


def setup():
    os.umask(0o077)
    for name in ("baits", "server", "server/keys"):
        d = root / name
        d.mkdir()
        os.chown(d, actor if name == "baits" else receiver, -1)
    run("keygen", "-out", agent_key, **hub_user)
    run("keygen", "-out", webhook_key, **hub_user)
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-days", "1", "-keyout", tls_key, "-out", cert],
                   stderr=subprocess.DEVNULL, check=True, timeout=10, **hub_user)
    os.environ["SSL_CERT_FILE"] = str(cert)


def http_attempt(port, header):
    context = ssl.create_default_context(cafile=str(cert))
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
    conn.request("GET", "/v1/records", headers={"Authorization": header})
    response = conn.getresponse()
    assert response.status == 401 and not response.read()
    conn.close()


def pg_attempt(port, db_user):
    # The optional pgx fixture uses the same TLS endpoint, with no password.
    if Path("/pg-test-client").is_file():
        subprocess.run(["/pg-test-client"], check=True, timeout=5, env={
            "HOME": str(root), "PGHOST": "127.0.0.1", "PGPORT": str(port),
            "PGDATABASE": "reports", "PGUSER": db_user, "PGSSLMODE": "verify-full",
            "PGSSLROOTCERT": str(cert)})
        return
    context = ssl.create_default_context(cafile=str(cert))
    with socket.create_connection(("127.0.0.1", port), timeout=4) as conn:
        conn.sendall(struct.pack("!II", 8, 80877103))
        assert conn.recv(1) == b"S"
        with context.wrap_socket(conn, server_hostname="127.0.0.1") as tls:
            fields = b"user\x00" + db_user.encode() + b"\x00database\x00reports\x00\x00"
            tls.sendall(struct.pack("!II", len(fields)+8, 196608) + fields)
            response = tls.makefile("rb")
            assert response.read(1) == b"E"
            length, = struct.unpack("!I", response.read(4))
            assert 4 < length < 1024
            assert b"C28000" in response.read(length - 4)
            response.close()


def collect():
    records = []
    secret_key = bytes.fromhex(webhook_key.read_text().strip())

    class Webhook(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            event = json.loads(data)
            prefix = "v1\nhub-01\n" + self.headers["X-Canary-Timestamp"]
            prefix += "\nevent\n" + event["id"] + "\n"
            expected = hmac.new(secret_key, prefix.encode() + data, hashlib.sha256)
            assert hmac.compare_digest("sha256=" + expected.hexdigest(),
                                       self.headers["X-Canary-Signature"])
            assert self.headers["Idempotency-Key"] == event["id"]
            records.append(event)
            self.send_response(204)
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Webhook) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for _ in range(2):
                run("relay", *hub, "-key-file", webhook_key, "-webhook",
                    "http://127.0.0.1:%d/hook" % server.server_port, "-once", **hub_user)
        finally:
            server.shutdown()
            thread.join()
    assert len({r["id"] for r in records}) == len(records)
    return records


def exercise():
    setup()
    with process("serve", *hub, "-agents-dir", agent_key.parent,
                 "-listen", "127.0.0.1:0", "-pg-listen", "127.0.0.1:0",
                 "-tls-cert", cert, "-tls-key", tls_key, **hub_user) as srv:
        api = read_ready(srv, "HTTP ready on ").split()[3]
        pg = read_ready(srv, "PostgreSQL decoy ready on ").split()[4]
        url = "https://" + api
        p = json.loads(run("plant", *edge, "-kind", "env", "-path", bait, "-owner",
                           str(actor), "-url", url, "-postgres", pg, "-label", "demo"))
        values = dict(line.split("=", 1) for line in bait.read_text().splitlines())
        sync = ["relay", *edge, "-key-file", agent_key, "-hub", url, "-once"]
        run(*sync)
        placements = json.loads(run("list", *hub[2:], **hub_user))
        assert placements["id"] == p["id"] and not placements["local"]
        assert placements["placed_at"] == p["placed_at"]
        with process("watch", *edge, "-uids", str(actor), broken_output=True) as watcher:
            read_ready(watcher, "watch ready, armed=1 action=kill")
            info = json.loads(run("status", *edge[2:]))
            assert info["watch_lock_held"] and info["local_files"][0]["state"] == "original"
            assert info["local_files"][0]["armed"]
            assert info["deliveries"][0]["pending"] == 0
            assert info["events"] == 0
            for operation, status in (
                ("open(p,'rb').read()", 0),
                ("open(p,'ab').write(b'\\n')", -signal.SIGKILL),
                ("os.rename(p,p+'.moved')", -signal.SIGKILL),
            ):
                code = "import os,time; p='/scratch/baits/.env'; " + operation + "; time.sleep(0.35)"
                child = subprocess.run([sys.executable, "-IB", "-c", code], timeout=3,
                                       user=actor, group=actor, extra_groups=[])
                assert child.returncode == status, (operation, child.returncode)
        info = json.loads(run("status", *edge[2:]))
        assert not info["watch_lock_held"] and info["local_files"][0]["state"] == "missing"
        assert not info["local_files"][0]["armed"]
        assert info["deliveries"][0]["pending"] >= 3
        run(*sync)
        assert json.loads(run("status", *edge[2:]))["deliveries"][0]["pending"] == 0
        # Reuse the planted values after the original file has been moved.
        api_port = int(api.split(":")[1])
        http_attempt(api_port, "Bearer invalid")
        http_attempt(api_port, "Bearer " + values["API_TOKEN"])
        pair = values["APP_USERNAME"] + ":" + values["APP_PASSWORD"]
        http_attempt(api_port, "Basic " + base64.b64encode(pair.encode()).decode())
        pg_attempt(int(values["DB_PORT"]), values["DB_USER"])
        records = collect()
        for event in records:
            assert event["placement"]["id"] == p["id"]
            assert event["placement"]["node"] == "edge-01"
            assert event["placement"]["path"] == str(bait)
        kinds = {e["kind"]: e for e in records}
        assert kinds["file.read"]["action"] == "logged"
        for k in ("file.modify", "file.rename"):
            assert kinds[k]["process"]["uid"] == actor
            assert kinds[k]["action"] == "sigkill_sent"
        assert kinds["file.rename"]["to"] == str(bait) + ".moved"
        secrets = [e for e in records if e["kind"].startswith("secret.")]
        assert len(secrets) == 3 and all(e["source_ip"] == "127.0.0.1" for e in secrets)
        assert kinds["secret.api_token"]["evidence"] == "http.api_token"
        assert kinds["secret.app_login"]["evidence"] == "http_basic.app_user+app_password"
        assert kinds["secret.db_login"]["evidence"] == "postgres_startup.db_user"
        history = run("events", *hub[2:], "-id", p["id"], **hub_user)
        assert [json.loads(row) for row in history.splitlines()] == records
        for key in ["API_TOKEN", "APP_USERNAME", "APP_PASSWORD", "DB_USER", "DB_PASSWORD"]:
            assert values[key].encode() not in history
        run("retire", *edge, "-id", p["id"])
        run(*sync)
        http_attempt(api_port, "Bearer " + values["API_TOKEN"])
        assert run("events", *hub[2:], **hub_user) == history
        assert json.loads(run("list", *hub[2:], **hub_user))["retired_at"]
        print("PASS signed delivery, TLS, per-node placement, file reactions, login probes and retirement")
        print("Events:", ", ".join(sorted(kinds)))


if __name__ == "__main__":
    exercise()
