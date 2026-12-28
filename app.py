#!/usr/bin/env python3
"""Blockchain voting server: JSON API + static vanilla-JS UI. Standard library only.

    python3 app.py                      # resume the saved election on http://127.0.0.1:8000
    python3 app.py --new                # back up the saved election, start a new one
    python3 app.py --port 9000 --difficulty 4 --data mydata
    python3 app.py --resume <id>        # back up current state, restore election <id>

Public API                                  Admin API (header X-Admin-Token)
  GET  /api/info      election + counts       GET  /api/admin/voters
  GET  /api/chain     the full ledger         POST /api/admin/voters   {voter_id}
  GET  /api/results   server-side tally       POST /api/admin/mine
  GET  /api/tx/<hash> receipt status          POST /api/admin/close
  POST /api/register  blind-sign a ballot     POST /api/admin/election {title, candidates}
  POST /api/vote      submit a ballot
"""
import argparse
import hmac
import json
import mimetypes
import os
import re
import secrets
import signal
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from node import ElectionNode
from registrar import RegistrarError
from voting_contract import ContractError, HEX_RE

BASE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(BASE, "static")
MAX_BODY = 16 * 1024
PAGES = {"/": "index.html", "/verify": "verify.html", "/admin": "admin.html"}
TX_RE = re.compile(r"^[0-9a-f]{64}$")
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class HttpError(Exception):
    def __init__(self, status, message, code="error"):
        super().__init__(message)
        self.status, self.message, self.code = status, message, code


def make_handler(node, admin_token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "VoteNode/1.0"
        sys_version = ""

        def log_message(self, fmt, *args):  # one short line per request, no bodies
            sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

        # ------------------------------------------------------------- output
        def _send(self, status, body, ctype, extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, status=200):
            self._send(status, json.dumps(obj).encode(), "application/json; charset=utf-8")

        def _read_json(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                raise HttpError(400, "Bad Content-Length")
            if length <= 0 or length > MAX_BODY:
                raise HttpError(413 if length > MAX_BODY else 400, "Missing or oversized request body")
            try:
                data = json.loads(self.rfile.read(length))
            except ValueError:
                raise HttpError(400, "Body must be valid JSON")
            if not isinstance(data, dict):
                raise HttpError(400, "Body must be a JSON object")
            return data

        def _require_admin(self):
            given = self.headers.get("X-Admin-Token", "")
            if not hmac.compare_digest(given.encode(), admin_token.encode()):
                raise HttpError(401, "Admin token missing or wrong", "unauthorized")

        # ------------------------------------------------------------ routing
        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def _dispatch(self, method):
            path = self.path.split("?", 1)[0]
            try:
                if path.startswith("/api/"):
                    self._api(method, path)
                elif method == "GET":
                    self._static(path)
                else:
                    raise HttpError(405, "Method not allowed")
            except HttpError as e:
                self._json({"error": e.message, "code": e.code}, e.status)
            except ContractError as e:
                self._json({"error": str(e), "code": e.code}, 422)
            except RegistrarError as e:
                self._json({"error": str(e), "code": "registrar"}, e.status)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:  # never leak internals to the client
                sys.stderr.write("internal error: %r\n" % (e,))
                self._json({"error": "Internal server error", "code": "internal"}, 500)

        def _static(self, path):
            name = PAGES.get(path, path.lstrip("/"))
            full = os.path.realpath(os.path.join(STATIC, name))
            if not full.startswith(STATIC + os.sep) or not os.path.isfile(full):
                raise HttpError(404, "Not found", "not_found")
            ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript", "text/javascript"):
               ctype += "; charset=utf-8"
            with open(full, "rb") as f:
                self._send(200, f.read(), ctype)

        def _api(self, method, path):
            if method == "GET":
                if path == "/api/info":
                    return self._json(node.info())
                if path == "/api/chain":
                    return self._json({"difficulty": node.difficulty, "chain": node.snapshot()})
                if path == "/api/results":
                    return self._json(node.results())
                if path.startswith("/api/tx/"):
                    h = path[len("/api/tx/"):]
                    if not TX_RE.match(h):
                        raise HttpError(400, "Receipt must be 64 hex characters", "bad_request")
                    return self._json(node.find_tx(h))
                if path == "/api/admin/voters":
                    self._require_admin()
                    return self._json({"voters": node.registrar.list_voters()})
                raise HttpError(404, "Unknown endpoint", "not_found")

            body = self._read_json()
            if path == "/api/register":
                blinded = body.get("blinded")
                if not isinstance(blinded, str) or not HEX_RE.match(blinded):
                    raise HttpError(400, "'blinded' must be lowercase hex", "bad_request")
                if node.contract.status != "open":
                    raise HttpError(409, "Voting is closed", "closed")
                sig = node.registrar.issue(body.get("voter_id"), body.get("access_code"), int(blinded, 16))
                return self._json({"blind_signature": format(sig, "x")})
            if path == "/api/vote":
                receipt = node.submit_vote(body)
                return self._json({"receipt": receipt, "status": "pending"}, 202)

            self._require_admin()
            if path == "/api/admin/voters":
                code = node.registrar.add_voter(body.get("voter_id"))
                return self._json({"voter_id": str(body["voter_id"]).upper(), "access_code": code}, 201)
            if path == "/api/admin/mine":
                block = node.mine_pending()
                return self._json({"mined": bool(block), "block": block["index"] if block else None})
            if path == "/api/admin/close":
                with node.lock:  # so no vote can arrive between the count and the close
                    waiting = len(node.pending)
                    block = node.close_election()
                return self._json({"closed": True, "block": block["index"], "mined_votes": waiting})
            if path == "/api/admin/election":
                try:
                    node.create_election(body.get("title"), body.get("candidates"))
                except ValueError as e:
                    raise HttpError(400, str(e), "bad_request")
                return self._json({"created": True}, 201)
            raise HttpError(404, "Unknown endpoint", "not_found")

    return Handler


def load_admin_token(data_dir):
    path = os.path.join(data_dir, "admin_token.txt")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    token = secrets.token_urlsafe(18)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token)
    return token


STATE_FILES = ("chain.json", "registrar_key.json", "voters.json", "admin_token.txt", "demo_voters.txt")


def archive_state(data_dir):
    """Move the saved election into backup-<election id>, so the next start is fresh.
    Returns the backup folder, or None if there was nothing to move."""
    found = [n for n in STATE_FILES if os.path.exists(os.path.join(data_dir, n))]
    if not found:
        return None
    # without a readable id (damaged or missing chain.json), name the folder by time
    backup = os.path.join(data_dir, f"backup-{election_id_in(data_dir) or time.strftime('%Y%m%d-%H%M%S')}")
    if any(os.path.exists(os.path.join(backup, n)) for n in STATE_FILES):
        backup += f"-{secrets.token_hex(2)}"  # never overwrite an existing backup
    os.makedirs(backup, mode=0o700, exist_ok=True)
    for name in found:
        os.replace(os.path.join(data_dir, name), os.path.join(backup, name))
    return backup


def election_id_in(folder):
    """The id of the election saved in `folder`, or None if there is no readable one."""
    try:
        with open(os.path.join(folder, "chain.json"), "r", encoding="utf-8") as f:
            return json.loads(json.load(f)[0]["transactions"][0]["data"])["election_id"]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return None


def resume_election(data_dir, election_id):
    """Make `election_id` the current election again. The election it replaces is backed up.
    Raises ValueError, before moving anything, if no saved election has that id."""
    if election_id_in(data_dir) == election_id:
        return
    saved = {}  # id -> backup folder
    if os.path.isdir(data_dir):
        for name in sorted(os.listdir(data_dir)):
            folder = os.path.join(data_dir, name)
            found = election_id_in(folder) if name.startswith("backup-") else None
            if found and os.path.isfile(os.path.join(folder, "registrar_key.json")):
                saved[found] = folder
    if election_id not in saved:
        listing = "".join(f"\n  {i}  ({os.path.basename(f)})" for i, f in saved.items())
        raise ValueError(f"No saved election with id {election_id!r}." +
                         (f" Saved elections:{listing}" if saved else " There are no saved elections."))
    archive_state(data_dir)
    source = saved[election_id]
    for name in STATE_FILES:
        if os.path.exists(os.path.join(source, name)):
            os.replace(os.path.join(source, name), os.path.join(data_dir, name))
    if not os.listdir(source):
        os.rmdir(source)


def require_free_port(host, port):
    """Exit if the port is taken, so a second start cannot move a running server's files."""
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
        except OSError as e:
            sys.exit(f"Cannot use {host}:{port} ({e.strerror}). Is the server already running?")


def start_miner(node, interval):
    """Mine queued votes in batches. Batching + sorting by hash hides voting order."""
    def loop():
        while True:
            time.sleep(interval)
            try:
                node.mine_pending()
            except Exception as e:  # keep the miner alive
                sys.stderr.write("miner error: %r\n" % (e,))
    threading.Thread(target=loop, daemon=True).start()


def stop_on_signals():
    """Make Ctrl+C, kill and a closed terminal all raise KeyboardInterrupt."""
    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    hup = getattr(signal, "SIGHUP", None)  # not on Windows
    if hup is not None and signal.getsignal(hup) != signal.SIG_IGN:  # leave nohup working
        signal.signal(hup, stop)


def build_server(host, port, node, admin_token):
    return ThreadingHTTPServer((host, port), make_handler(node, admin_token))


def main():
    ap = argparse.ArgumentParser(description="Blockchain voting demo server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--data", default=os.path.join(BASE, "data"))
    ap.add_argument("--difficulty", type=int, default=3, help="leading zero hex digits required (0-8)")
    ap.add_argument("--mine-interval", type=float, default=5.0, help="seconds between automatic blocks")
    which = ap.add_mutually_exclusive_group()
    which.add_argument("--new", action="store_true",
                       help="start a new election; the current one is backed up")
    which.add_argument("--resume", metavar="ID",
                       help="restore a previous election by its id; the current one is backed up")
    args = ap.parse_args()

    require_free_port(args.host, args.port)
    if args.resume:
        try:
            resume_election(args.data, args.resume)
        except ValueError as e:
            sys.exit(str(e))
    elif args.new:
        backup = archive_state(args.data)
        if backup:
            print(f"Previous election moved to {backup}", flush=True)

    first_run = not os.path.exists(os.path.join(args.data, "registrar_key.json"))
    if first_run:
        print("First start: generating a 2048-bit registrar key (a few seconds)...", flush=True)
    try:
        node = ElectionNode(args.data, args.difficulty)
    except RuntimeError as e:
        sys.exit(f"{e}\nUse --new to back it up and start a new election.")
    token = load_admin_token(args.data)
    start_miner(node, args.mine_interval)
    server = build_server(args.host, args.port, node, token)
    print(f"\n  Election  : {node.info()['election_id']}  ({node.info()['title']})")
    print(f"  Voting UI : http://{args.host}:{args.port}/")
    print(f"  Audit     : http://{args.host}:{args.port}/verify")
    print(f"  Admin     : http://{args.host}:{args.port}/admin")
    print(f"  Admin token (also in {os.path.join(args.data, 'admin_token.txt')}): {token}")
    demo = os.path.join(args.data, "demo_voters.txt")
    if os.path.exists(demo):
        print(f"  Demo voter IDs and access codes: {demo}")
    print("\n  Ctrl+C to stop.\n", flush=True)
    try:
        stop_on_signals()
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for name in ("SIGINT", "SIGTERM", "SIGHUP"):  # a second signal must not cut mining short
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.SIG_IGN)
        server.server_close()
        node.shutdown()
        print("\nStopped.")


if __name__ == "__main__":
    main()