"""Following links, with stand-in answers. The one real connection is to a server these tests start themselves."""

import socket
import threading
import time
import unittest
from unittest.mock import patch

from linktrace import SCAM, SUSPICIOUS, Engine, Store
from linktrace.links import read
from linktrace.tracer import MOST, TraceStopped, ask, public, resolve, trace


def answers(**places):
    """A stand-in for the web: {host: where it points}."""
    def ask(link, method, timeout):
        target = places.get(link.host.split(".")[0])
        return (302, target) if target else (200, None)
    return ask


class PrivateAddressTests(unittest.TestCase):
    def test_only_the_open_internet_counts_as_public(self):
        for address in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
                        "224.0.0.1", "::1", "::", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
                        "ff02::1"):
            with self.subTest(address):
                self.assertFalse(public(address))
        for address in ("8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"):
            with self.subTest(address):
                self.assertTrue(public(address))

    def test_a_name_with_any_private_address_is_refused(self):
        def found(*addresses):
            return patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", (address, 443)) for address in addresses])
        for addresses in (("127.0.0.1",), ("8.8.8.8", "10.0.0.1"), ()):
            with self.subTest(addresses), found(*addresses), self.assertRaises(TraceStopped):
                resolve("example.com", 443)
        with found("2606:4700::1", "8.8.8.8"):
            self.assertEqual(resolve("example.com", 443), ["8.8.8.8", "2606:4700::1"])

    def test_a_redirect_to_this_machine_is_never_opened(self):
        with patch("socket.create_connection") as connect:
            for link in ("http://127.0.0.1/", "http://[::1]/", "http://2130706433/", "http://169.254.169.254/latest/"):
                hops, stopped = trace(read(link))
                self.assertEqual((hops, stopped), ([], "It leads to a private address, so it wasn't opened."))
        connect.assert_not_called()


class FollowingTests(unittest.TestCase):
    def follow(self, start, **places):
        hops, stopped = trace(read(start), ask=answers(**places))
        return [hop.url for hop in hops], stopped

    def test_follows_to_the_end(self):
        self.assertEqual(self.follow("https://a.example/", a="https://b.example/x", b="/y"), (["https://b.example/x", "https://b.example/y"],
                                                                                           "It goes round in a circle."))
        self.assertEqual(self.follow("https://a.example/", a="//b.example/x"), (["https://b.example/x"], None))

    def test_stops_at_anything_that_is_not_a_normal_page(self):
        for target, words in (("javascript:alert(1)", "isn't a web page"), ("file:///etc/passwd", "isn't a web page"),
                              ("https://b.example:22/", "unusual port")):
            with self.subTest(target):
                self.assertIn(words, self.follow("https://a.example/", a=target)[1])

    def test_stops_after_too_many_steps_or_too_long(self):
        def onwards(link, method, timeout):
            return 302, f"https://n{int(link.host[1:-8]) + 1}.example/"
        hops, stopped = trace(read("https://n0.example/"), ask=onwards)
        self.assertEqual(len(hops), MOST)
        self.assertIn("more than", stopped)
        ticks = iter(range(0, 1_000, 10))
        self.assertIn("too long", trace(read("https://n0.example/"), ask=onwards, clock=lambda: next(ticks))[1])

    def test_asks_again_when_a_site_refuses_head(self):
        asked = []

        def ask(link, method, timeout):
            asked.append(method)
            return (405, None) if method == "HEAD" else (200, None)
        self.assertEqual(trace(read("https://a.example/"), ask=ask), ([], None))
        self.assertEqual(asked, ["HEAD", "GET"])

    def test_where_a_link_ends_up_changes_the_verdict(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        store.replace_phish([("bad.example/login", 7, "Other")])
        store.note(fetched=store.clock())
        for target, verdict in (("https://bad.example/login", SCAM), ("https://d1scord.com/", SUSPICIOUS)):
            result = Engine(store).check("https://bit.ly/a", trace=True, follow=lambda link, to=target: ([read(to)], None))
            self.assertEqual((result.verdict, result.hops, result.notes), (verdict, [target], []))
            self.assertTrue(result.reasons[0].text.startswith("It ends up at"))

    def test_checking_never_connects_unless_asked(self):
        with patch("socket.getaddrinfo") as look_up, patch("socket.create_connection") as connect:
            Engine().check("https://example.com/")
            Engine().scan("https://example.com/ https://bit.ly/a")
        look_up.assert_not_called()
        connect.assert_not_called()


class ConnectionTests(unittest.TestCase):
    def serve(self, answer):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def work():
            try:
                caller, _ = listener.accept()
                with caller:
                    self.asked = caller.recv(4_096)
                    answer(caller)
            except OSError:
                pass  # The caller hung up, which is what some of these tests are for.
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        return read(f"http://example.com:{listener.getsockname()[1]}/a?b")

    def ask(self, link, timeout=2):
        with patch("linktrace.tracer.resolve", return_value=["127.0.0.1"]):
            return ask(link, "HEAD", timeout)

    def test_reads_only_the_headers(self):
        link = self.serve(lambda caller: caller.sendall(b"HTTP/1.1 301 Moved\r\nLocation: https://example.org/\r\n\r\n"))
        self.assertEqual(self.ask(link), (301, "https://example.org/"))
        self.assertTrue(self.asked.startswith(b"HEAD /a?b HTTP/1.1\r\nHost: example.com"))

    def test_a_site_cannot_stall_by_sending_a_little_at_a_time(self):
        def drip(caller):
            caller.sendall(b"HTTP/1.1 200 OK\r\n")
            for _ in range(60):
                caller.sendall(b"X: y\r\n")
                time.sleep(0.1)
        start = time.monotonic()
        with self.assertRaisesRegex(TraceStopped, "too long"):
            self.ask(self.serve(drip), 0.5)
        self.assertLess(time.monotonic() - start, 3)

    def test_nonsense_is_explained(self):
        with self.assertRaisesRegex(TraceStopped, "properly"):
            self.ask(self.serve(lambda caller: caller.sendall(b"SSH-2.0-OpenSSH\r\n\r\n")))
