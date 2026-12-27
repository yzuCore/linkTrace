"""Reading links and names. Nothing here opens one."""

import unittest
from pathlib import Path

from linktrace import CLEAR, SUSPICIOUS, BadLink, Engine
from linktrace.links import MAX_LINKS, find, read, shared, site
from linktrace.lookalikes import lookalike, owner


class ReadingTests(unittest.TestCase):
    def test_reads_links_the_way_a_browser_does(self):
        for given, wanted in (
                ("Example.COM", "https://example.com/"), ("http://example.com:80/a#b", "http://example.com/a"),
                ("https://example.com:8443/a?b=c", "https://example.com:8443/a?b=c"),
                ("https://münchen.de/", "https://xn--mnchen-3ya.de/"),
                ("http://2130706433/", "http://127.0.0.1/"), ("http://0x7f.1/", "http://127.0.0.1/"),
                ("http://017700000001/", "http://127.0.0.1/"), ("https://[2001:DB8::1]/", "https://[2001:db8::1]/"),
                ("https:\\\\evil.example\\@good.com/", "https://evil.example/@good.com/"),
                ("https://good.com@evil.example/", "https://evil.example/")):
            with self.subTest(given):
                self.assertEqual(read(given).url, wanted)

    def test_refuses_what_is_not_a_web_link(self):
        for given in ("", "hello", "javascript://example.com/", "ftp://example.com/", "https://", "https://example.com:99999/",
                      "http://999.1.1.1/", "http://1.2.3.4.5/", "http://example.123/", "https://a..b/", "two links.com", "https://exa\x00mple.com/",
                      "https://[::1/", "https://example.com/" + "a" * 5_000):
            with self.subTest(given[:40]), self.assertRaises(BadLink):
                read(given)

    def test_a_password_in_a_link_is_never_shown(self):
        link = read("https://someone:hunter2@example.com/")
        self.assertNotIn("hunter2", repr(link))
        self.assertNotIn("hunter2", str(Engine().check(link).as_dict()))

    def test_the_same_page_has_the_same_key(self):
        same = {read(link).key for link in ("http://example.com/a", "https://example.com/a/", "https://example.com/a?utm_source=x",
                                            "https://example.com/a?fbclid=1&utm_medium=y")}
        self.assertEqual(same, {"example.com/a"})
        self.assertEqual(read("https://example.com/?id=1&usp=sharing&n=2").key, "example.com?id=1&n=2")
        self.assertNotEqual(read("https://example.com/?id=1").key, read("https://example.com/?id=2").key)

    def test_finds_links_in_a_message(self):
        found = find("See https://example.com/a), (https://example.org/b_(c)). [here](https://example.net/d_(e)) and `http://e.io`!")
        self.assertEqual([(link.url, words) for link, words in found], [
            ("https://example.com/a", None), ("https://example.org/b_(c)", None), ("https://example.net/d_(e)", "here"),
            ("http://e.io/", None)])
        self.assertEqual(find("https://example.com/a https://example.com/a no-link"), [(read("example.com/a"), None)])
        self.assertEqual(len(find(" ".join(f"https://example.com/{n}" for n in range(100)))), MAX_LINKS)

    def test_knows_which_part_of_a_name_was_registered(self):
        for host, wanted in (("a.b.example.com", "example.com"), ("login.example.co.uk", "example.co.uk"),
                             ("x.someone.github.io", "someone.github.io"), ("shop.blogspot.com.tr", "shop.blogspot.com.tr"),
                             ("a.b.storage.googleapis.com", "b.storage.googleapis.com"), ("192.0.2.1", "192.0.2.1")):
            with self.subTest(host):
                self.assertEqual(site(host), wanted)
        self.assertTrue(shared("someone.github.io") and shared("shop.blogspot.ae"))
        self.assertFalse(shared("github.com"))


class LookalikeTests(unittest.TestCase):
    def test_notices_names_made_to_look_like_a_brand(self):
        for host, brand in (
                ("d1scord.com", "Discord"), ("dlscord.gift", "Discord"), ("discordd.com", "Discord"), ("dicsord.com", "Discord"),
                ("disc-ord.com", "Discord"), ("discord.xyz", "Discord"),
                ("discord-nitro.com", "Discord"), ("discordgift.site", "Discord"), ("d\u0456scord.com", "Discord"),
                ("steamcommunlty.com", "Steam"), ("steam-skins.com", "Steam sign-in"),
                ("discord.com.login.evil.example", "Discord"), ("rnicrosoft.com", "Microsoft"), ("paypal.top", "PayPal"),
                ("netflix-71f05.web.app", "Netflix"), ("instagramsupporte.vercel.app", "Instagram")):
            with self.subTest(host):
                self.assertEqual((lookalike(read(host).host) or [None])[0], brand)

    def test_real_sites_with_similar_names_are_left_alone(self):
        lines = Path(__file__).with_name("harmless.txt").read_text("utf-8").splitlines()
        hosts = [line for line in lines if line and not line.startswith("#")]
        self.assertGreater(len(hosts), 100)
        for host in hosts:
            with self.subTest(host):
                self.assertEqual(Engine().check(host).verdict, CLEAR)

    def test_a_scam_word_without_a_brand_means_nothing(self):
        for host in ("service.com", "nitro.build", "support.example.com", "login.free.nf", "steam-cleaning-service.com"):
            with self.subTest(host):
                self.assertIsNone(lookalike(host))

    def test_country_sites_belong_to_the_brand(self):
        self.assertEqual((owner("www.google.it"), owner("amazon.co.jp")), ("Google", "Amazon"))
        self.assertIsNone(owner("discord.it"))  # Discord has no country sites.


class SignTests(unittest.TestCase):
    def codes(self, link, **more):
        result = Engine().check(link, **more)
        return result.verdict, [reason.code for reason in result.reasons], [note.code for note in result.notes]

    def test_signs_in_the_link_itself(self):
        for link, wanted in (
                ("https://discord.com@evil.example/", (SUSPICIOUS, ["disguised"], [])),
                ("https://discord.com%2Fnitro@evil.example/", (SUSPICIOUS, ["disguised"], [])),
                ("https://someone@github.com/a/b", (CLEAR, [], [])), ("http://8.8.8.8/", (SUSPICIOUS, ["bare_address"], [])),
                ("http://192.168.1.1/", (CLEAR, [], ["local_address"])), ("http://[::1]/", (CLEAR, [], ["local_address"])),
                ("https://bit.ly/abc", (CLEAR, [], ["short_link"])),
                ("https://ex\u0430mple-shop.com/", (SUSPICIOUS, ["mixed_letters"], []))):
            with self.subTest(link):
                self.assertEqual(self.codes(link), wanted)

    def test_words_that_name_a_different_website(self):
        for words, target, verdict in (
                ("discord.com/nitro", "https://evil.example/", SUSPICIOUS),
                ("https://example.org", "https://example.com", SUSPICIOUS),
                ("**www.example.org**", "https://example.com", SUSPICIOUS),
                ("example.com", "https://www.example.com/a", CLEAR),
                ("youtube.com", "https://youtu.be/a", CLEAR), ("bot.py", "https://github.com/a", CLEAR),
                ("v1.0.1", "https://github.com/a", CLEAR), ("click here", "https://example.com", CLEAR)):
            with self.subTest(words):
                self.assertEqual(Engine().scan(f"[{words}]({target})")[0].verdict, verdict)
