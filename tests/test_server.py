"""The HTTP API and the command line."""

import contextlib
import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from linktrace import Engine, FeedProblem, Store
from linktrace.__main__ import main
from linktrace.links import read
from linktrace.server import MAX_BODY, Server

TOKEN = "t" * 40


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.store.replace_phish([("bad.example/login", 7, "Netflix")])
        self.store.note(fetched=self.store.clock(), entries=1)
        self.server = Server(("127.0.0.1", 0), Engine(self.store), TOKEN)
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        body = json.dumps(body) if isinstance(body, dict) else body
        with contextlib.closing(connection):
            connection.request(method, path, body, {"Authorization": f"Bearer {TOKEN}"} if headers is None else headers)
            reply = connection.getresponse()
            return reply.status, json.loads(reply.read())

    def test_check_then_review_then_check_again(self):
        link = {"url": "https://bad.example/login", "scope": "server-1"}
        status, result = self.ask("POST", "/v1/check", link)
        self.assertEqual((status, result["verdict"], result["reasons"][0]["code"]), (200, "scam", "phishtank"))
        saved = {"saved": "bad.example/login", "scam": False}
        self.assertEqual(self.ask("POST", "/v1/reviews", link | {"scam": False}), (200, saved))
        self.assertEqual(self.ask("POST", "/v1/check", link)[1]["verdict"], "clear")
        self.assertEqual(self.ask("DELETE", "/v1/scopes/server-1")[1], {"forgotten": 1})
        self.assertEqual(self.ask("POST", "/v1/check", link)[1]["verdict"], "scam")

    def test_checks_every_link_in_a_message(self):
        found = self.ask("POST", "/v1/check", {"text": "https://example.com and [discord.com](https://d1scord.com/a)"})[1]["links"]
        self.assertEqual([link["verdict"] for link in found], ["clear", "suspicious"])
        self.assertEqual([reason["code"] for reason in found[1]["reasons"]], ["lookalike", "mismatch"])

    def test_every_address_needs_the_token(self):
        for method, path in (("GET", "/v1/health"), ("POST", "/v1/check"), ("POST", "/v1/reviews"), ("DELETE", "/v1/scopes/a"),
                             ("GET", "/anything")):
            for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN}):
                self.assertEqual(self.ask(method, path, headers=headers)[0], 401)
        with self.assertRaises(ValueError):
            Server(("127.0.0.1", 0), self.server.engine, "short")

    def test_wrong_requests_get_a_clear_answer(self):
        link = "https://example.com/"
        for method, path, body, status, code in (
                ("POST", "/v1/check", "nonsense", 400, "bad_json"), ("POST", "/v1/check", "[" * 50_000, 400, "bad_json"),
                ("POST", "/v1/check", {}, 400, "bad_check"), ("POST", "/v1/check", {"url": link, "text": link}, 400, "bad_check"),
                ("POST", "/v1/check", {"url": "nope"}, 422, "bad_link"),
                ("POST", "/v1/check", {"url": link, "scope": "no spaces"}, 400, "bad_scope"),
                ("POST", "/v1/check", {"url": link, "trace": True}, 403, "tracing_off"),
                ("POST", "/v1/reviews", {"url": link, "scope": "a"}, 400, "bad_review"),
                ("POST", "/v1/reviews", {"url": link, "scam": True}, 400, "bad_scope"),
                ("POST", "/v1/reviews", {"url": "https://bit.ly/a", "scope": "a", "scam": True, "site": True}, 409, "not_saved"),
                ("POST", "/v1/check", "x" * (MAX_BODY + 1), 413, "too_large"), ("GET", "/v1/nothing", None, 404, "not_found")):
            with self.subTest(path=path, code=code):
                found, answer = self.ask(method, path, body)
                self.assertEqual((found, answer["error"]), (status, code))

    def test_following_links_has_to_be_allowed_and_has_a_limit(self):
        self.server.tracing = True
        follow = patch("linktrace.engine.Engine.check.__kwdefaults__",
                       {"shown": None, "trace": False, "follow": lambda link: ([read("https://bad.example/login")], None)})
        with follow:
            self.assertEqual(self.ask("POST", "/v1/check", {"url": "https://bit.ly/a", "trace": True})[1]["verdict"], "scam")
        for _ in range(4):
            self.server.traces.acquire()
        self.assertEqual(self.ask("POST", "/v1/check", {"url": "https://bit.ly/a", "trace": True})[1]["error"], "busy")

    def test_a_database_problem_is_answered_without_naming_the_link(self):
        self.store.close()
        with contextlib.redirect_stderr(io.StringIO()) as told:
            status, answer = self.ask("POST", "/v1/check", {"url": "https://private.example/"})
        self.assertEqual((status, answer["error"]), (503, "database"))
        self.assertIn("database failed", told.getvalue())
        self.assertNotIn("private.example", told.getvalue())

    def test_health_shows_how_fresh_the_list_is(self):
        health = self.ask("GET", "/v1/health")[1]
        self.assertEqual((health["phishtank"]["ready"], health["phishtank"]["pages"], health["tracing"]), (True, 1, False))

    def test_the_list_is_updated_in_the_background_and_failures_are_survived(self):
        done = threading.Event()

        def failing(store):
            if done.is_set():
                self.server.closing.set()
            done.set()
            raise FeedProblem("no")
        with patch("linktrace.server.update", failing):
            self.server.keep_updated(every=0.01)
            self.assertTrue(self.server.closing.wait(5))


class CommandTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        environment = patch.dict("os.environ", {"LINKTRACE_DATA": str(Path(folder.name) / "links.db"), "LINKTRACE_TOKEN": ""})
        environment.start()
        self.addCleanup(environment.stop)

    def run_it(self, *arguments):
        with contextlib.redirect_stdout(io.StringIO()) as shown, contextlib.redirect_stderr(shown):
            with self.assertRaises(SystemExit) as stopped:
                main(list(arguments))
        return stopped.exception.code, shown.getvalue()

    def test_checking_links(self):
        code, shown = self.run_it("check", "https://example.com/")
        self.assertEqual(code, 0)
        self.assertIn("nothing found", shown)
        self.assertNotIn("safe", shown)
        code, shown = self.run_it("check", "https://d1scord.com/a", "nope")
        self.assertEqual(code, 1)
        self.assertIn("hxxps://d1scord[.]com/a\n  suspicious", shown)
        self.assertIn("not checked", shown)
        self.assertEqual(json.loads(self.run_it("check", "--json", "https://d1scord.com/a")[1])["verdict"], "suspicious")

    def test_a_review_is_remembered(self):
        self.assertIn("is fine", self.run_it("review", "fine", "https://d1scord.com/", "--site")[1])
        self.assertEqual(self.run_it("check", "https://d1scord.com/a")[0], 0)
        self.assertEqual(self.run_it("review", "scam", "https://google.com/", "--site")[0], 2)

    def test_updating_and_status(self):
        self.assertIn("no list yet", self.run_it("status")[1])
        with patch("linktrace.__main__.update", side_effect=FeedProblem("PhishTank couldn't be reached.")):
            self.assertEqual(self.run_it("update"), (2, "PhishTank couldn't be reached.\n"))

    def test_the_api_needs_a_token_to_start(self):
        code, _ = self.run_it("serve", "--port", "0")
        self.assertIn("LINKTRACE_TOKEN", code)
