"""The HTTP API. See docs/API.md. Every request needs the token, and it listens on this machine only unless told otherwise."""

import hmac
import json
import re
import socket
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from linktrace import __version__
from linktrace.links import MAX_TEXT, BadLink
from linktrace.phishtank import FeedProblem, update

SCOPE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
LEAST_TOKEN = 32
MAX_BODY = 4 * MAX_TEXT + 1_024
MAX_CONNECTIONS = 32
LINGER = 5  # Seconds to let a refused caller finish sending.


class Refused(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code = status, code


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = "linkTrace", "", "HTTP/1.1"
    timeout = 20

    def log_message(self, *_):
        """Quiet: links and scopes aren't logged."""

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if status >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(data)
        if status in (411, 413):
            self.linger()

    def linger(self):
        """Throw away what a refused caller is still sending. Hanging up on it would lose the answer it was given."""
        until = time.monotonic() + LINGER
        try:
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(1)
            while time.monotonic() < until and self.rfile.read1(65_536):
                pass
        except OSError:
            pass

    def handle_one(self):
        try:
            body = self.body()
            given = self.headers.get("Authorization", "").encode()
            if not hmac.compare_digest(given, b"Bearer " + self.server.token.encode()):
                raise Refused(401, "unauthorised", "Send the token as: Authorization: Bearer <token>")
            match self.command, *self.path.split("?")[0].strip("/").split("/"):
                case "GET", "v1", "health":
                    self.health()
                case "POST", "v1", "check":
                    self.check(self.fields(body))
                case "POST", "v1", "reviews":
                    self.review(self.fields(body))
                case "DELETE", "v1", "scopes", scope:
                    self.answer(200, {"forgotten": self.server.engine.store.forget(self.scope(scope))})
                case _:
                    raise Refused(404, "not_found", "There's nothing at that address.")
        except Refused as problem:
            self.answer(problem.status, {"error": problem.code, "message": str(problem)})
        except BadLink as problem:
            self.answer(422, {"error": "bad_link", "message": str(problem)})
        except sqlite3.Error as problem:
            print(f"linkTrace's database failed: {problem}", file=sys.stderr, flush=True)  # Never says which link.
            self.answer(503, {"error": "database", "message": "linkTrace's database isn't working right now."})

    do_GET = do_POST = do_DELETE = handle_one

    def body(self):
        length = self.headers.get("Content-Length", "0")
        if "Transfer-Encoding" in self.headers or not re.fullmatch(r"[0-9]{1,12}", length):
            raise Refused(411, "length_required", "Send a Content-Length.")
        if int(length) > MAX_BODY:
            raise Refused(413, "too_large", f"Send {MAX_BODY:,} bytes or fewer.")
        return self.rfile.read(int(length))

    @staticmethod
    def fields(body):
        try:
            fields = json.loads(body)
        except (ValueError, RecursionError):
            fields = None
        if not isinstance(fields, dict):
            raise Refused(400, "bad_json", "Send a JSON object.")
        return fields

    @staticmethod
    def scope(scope):
        if not isinstance(scope, str) or not SCOPE.fullmatch(scope):
            raise Refused(400, "bad_scope", "A scope is 1 to 64 letters, numbers, or any of _ . : -")
        return scope

    def health(self):
        store = self.server.engine.store
        state = store.feed()
        self.answer(200, {"version": __version__, "tracing": self.server.tracing, "phishtank": {
            "ready": store.fresh(), "pages": state["entries"], "updated": state["fetched"], "problem": state["problem"]}})

    def check(self, fields):
        url, text, trace = fields.get("url"), fields.get("text"), fields.get("trace", False)
        if isinstance(url, str) == isinstance(text, str) or not isinstance(trace, bool):
            raise Refused(400, "bad_check", 'Send {"url": "..."} or {"text": "..."}, with "trace" as true or false.')
        if trace and not self.server.tracing:
            raise Refused(403, "tracing_off", "Start the server with --allow-trace to follow links.")
        if trace and text is not None:
            raise Refused(400, "bad_check", "Trace one url at a time.")
        scope = None if fields.get("scope") is None else self.scope(fields["scope"])
        engine = self.server.engine
        if text is not None:
            self.answer(200, {"links": [result.as_dict() for result in engine.scan(text, scope)]})
        elif not trace:
            self.answer(200, engine.check(url, scope).as_dict())
        elif not self.server.traces.acquire(blocking=False):
            raise Refused(503, "busy", "Too many links are being followed. Try again shortly.")
        else:
            try:
                result = engine.check(url, scope, trace=True)
            finally:
                self.server.traces.release()
            self.answer(200, result.as_dict())

    def review(self, fields):
        scope = self.scope(fields.get("scope"))
        url, scam, whole = fields.get("url"), fields.get("scam"), fields.get("site", False)
        if not isinstance(url, str) or not isinstance(scam, bool) or not isinstance(whole, bool):
            raise Refused(400, "bad_review", 'Send {"scope": "...", "url": "...", "scam": true or false}.')
        try:
            value = self.server.engine.review(scope, url, scam, whole_site=whole)
        except BadLink:
            raise
        except ValueError as problem:
            raise Refused(409, "not_saved", str(problem)) from None
        self.answer(200, {"saved": value, "scam": scam})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, engine, token, *, tracing=False, at_once=4):
        if len(token) < LEAST_TOKEN:
            raise ValueError(f"The token needs at least {LEAST_TOKEN} characters.")
        self.engine, self.token, self.tracing = engine, token, tracing
        self.traces, self.connections = threading.BoundedSemaphore(at_once), threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.closing = threading.Event()
        super().__init__(address, Handler)

    def keep_updated(self, every=1_800):
        """Look for a newer PhishTank list in the background. update() decides whether one is due."""
        def work():
            while not self.closing.is_set():
                try:
                    update(self.engine.store)
                except FeedProblem:
                    pass  # It's saved, and /v1/health shows it.
                except sqlite3.Error as problem:
                    if not self.closing.is_set():
                        print(f"PhishTank's list couldn't be saved: {problem}", file=sys.stderr, flush=True)
                self.closing.wait(every)
        threading.Thread(target=work, daemon=True, name="phishtank").start()

    def server_close(self):
        self.closing.set()
        super().server_close()

    def process_request(self, request, address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.connections.release()

    def handle_error(self, request, address):
        """A caller that hangs up part way isn't worth a traceback."""
