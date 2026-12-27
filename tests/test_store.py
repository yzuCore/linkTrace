"""PhishTank's list and people's decisions, with made-up lists instead of downloads."""

import gzip
import io
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from linktrace import CLEAR, SCAM, Engine, FeedProblem, Store, phishtank, update
from linktrace.store import FRESH, MAX_REVIEWS

HEADER = "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"


def made_up(*extra, filler=phishtank.FEWEST):
    rows = [f"{n},https://bad{n}.example/login,,2026-12-01T00:00:00+00:00,yes,,yes,Other\n" for n in range(filler)]
    return gzip.compress((HEADER + "".join(rows) + "".join(f"{line}\n" for line in extra)).encode())


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.now = 1_000_000.0
        self.store = Store(":memory:", clock=lambda: self.now)
        self.addCleanup(self.store.close)
        self.engine = Engine(self.store)

    def load(self, *extra):
        return update(self.store, force=True, fetch=lambda etag: (made_up(*extra), '"one"'))


class PhishTankTests(StoreCase):
    def test_a_confirmed_page_is_a_scam_and_the_rest_of_its_site_is_not(self):
        self.load("77,https://sites.google.com/view/bad,,2026-12-01T00:00:00+00:00,yes,,yes,AT&amp;T")
        result = self.engine.check("http://sites.google.com/view/bad/?utm_source=x")
        self.assertEqual((result.verdict, result.reasons[0].code), (SCAM, "phishtank"))
        self.assertIn("#77", result.reasons[0].text)
        self.assertIn("AT&T", result.reasons[0].text)
        self.assertEqual(self.engine.check("https://sites.google.com/view/good").verdict, CLEAR)

    def test_only_confirmed_pages_that_are_still_online_count(self):
        self.load("1,https://unsure.example/,,,no,,yes,Other", "2,https://gone.example/,,,yes,,no,Other",
                  "3,not a link,,,yes,,yes,Other")
        self.assertEqual(self.store.feed()["entries"], phishtank.FEWEST)
        self.assertEqual(self.engine.check("https://unsure.example/").verdict, CLEAR)

    def test_a_mistaken_report_cannot_mark_a_well_known_site(self):
        fronts = ("https://www.google.com/", "https://bit.ly/", "https://vercel.app/", "https://wikipedia.org/")
        self.load(*(f"{n},{link},,,yes,,yes,Other" for n, link in enumerate((*fronts, "https://bad-page.vercel.app/"), 5_000)))
        for link in fronts:
            self.assertEqual(self.engine.check(link).verdict, CLEAR)
        self.assertEqual(self.engine.check("https://bad-page.vercel.app/").verdict, SCAM)

    def test_an_old_list_is_not_used(self):
        self.assertEqual([note.code for note in self.engine.check("https://bad1.example/login").notes], ["no_list"])
        self.load()
        self.assertEqual(self.engine.check("https://bad1.example/login").verdict, SCAM)
        self.now += FRESH + 1
        result = self.engine.check("https://bad1.example/login")
        self.assertEqual((result.verdict, result.notes[0].code), (CLEAR, "no_list"))

    def test_a_broken_download_keeps_the_list_from_before(self):
        self.load()
        for data in (b"", b"not gzip", made_up()[:-40], gzip.compress(b"a,b\n1,2\n"), made_up(filler=10)):
            with self.subTest(data[:12]), self.assertRaises(FeedProblem):
                update(self.store, force=True, fetch=lambda etag, data=data: (data, None))
            self.assertEqual(self.engine.check("https://bad1.example/login").verdict, SCAM)
        self.assertTrue(self.store.feed()["problem"])
        self.assertEqual(self.store.feed()["etag"], '"one"')

    def test_a_list_that_is_far_too_large_is_refused(self):
        with patch.object(phishtank, "MAX_LIST", 1_000), self.assertRaisesRegex(FeedProblem, "larger"):
            self.load()

    def test_downloads_only_when_one_is_due(self):
        asked = []

        def fetch(etag):
            asked.append(etag)
            return None if etag else (made_up(), '"one"')

        self.assertTrue(update(self.store, fetch=fetch))
        self.assertFalse(update(self.store, fetch=fetch))
        self.assertEqual(asked, [None])
        self.now += phishtank.WAIT
        self.assertFalse(update(self.store, fetch=fetch))  # It hasn't changed, but now it's known to be fresh.
        self.assertEqual((asked, self.store.feed()["fetched"]), ([None, '"one"'], self.now))
        self.assertLess(3 * 86_400 / min(phishtank.WAIT, phishtank.RETRY), 75)


class DownloadTests(unittest.TestCase):
    def opening(self, answer):
        opener = unittest.mock.Mock()
        opener.open.side_effect = answer if isinstance(answer, Exception) else None
        opener.open.return_value = answer
        return patch("urllib.request.build_opener", return_value=opener), opener

    def test_explains_what_went_wrong(self):
        def problem(code):
            return urllib.error.HTTPError("https://data.phishtank.com/", code, "", {}, io.BytesIO())
        for answer, words in ((problem(509), "limit"), (problem(500), "500"), (TimeoutError(), "reached")):
            patched, _ = self.opening(answer)
            with self.subTest(words), patched, self.assertRaisesRegex(FeedProblem, words):
                phishtank.download()
        patched, opener = self.opening(problem(304))
        with patched:
            self.assertIsNone(phishtank.download('"one"'))
        self.assertEqual(opener.open.call_args.args[0].get_header("If-none-match"), '"one"')

    def test_a_key_is_used_but_never_repeated(self):
        key = "a1" * 20
        patched, opener = self.opening(TimeoutError())
        with patched, patch.dict("os.environ", {"LINKTRACE_PHISHTANK_KEY": key}), self.assertRaises(FeedProblem) as raised:
            phishtank.download()
        self.assertIn(key, opener.open.call_args.args[0].full_url)
        self.assertNotIn(key, str(raised.exception))
        with patch.dict("os.environ", {"LINKTRACE_PHISHTANK_KEY": "../../elsewhere"}), self.assertRaises(FeedProblem) as raised:
            phishtank.download()
        self.assertNotIn("elsewhere", str(raised.exception))

    def test_redirects_must_stay_with_phishtank(self):
        handler = phishtank.OnlyPhishTank()
        request = phishtank.urllib.request.Request("https://data.phishtank.com/data/online-valid.csv.gz")
        self.assertIsNotNone(handler.redirect_request(request, None, 302, "", {}, "https://cdn.phishtank.com/a"))
        for address in ("http://cdn.phishtank.com/a", "https://phishtank.com.evil.example/", "https://evilphishtank.com/"):
            with self.subTest(address), self.assertRaises(FeedProblem):
                handler.redirect_request(request, None, 302, "", {}, address)


class ReviewTests(StoreCase):
    def test_a_decision_beats_the_list_but_only_in_its_own_scope(self):
        self.load()
        self.engine.review("one", "https://bad1.example/login", False)
        self.engine.review("one", "https://www.fine.example/a", True, whole_site=True)
        self.assertEqual(self.engine.check("https://bad1.example/login", "one").verdict, CLEAR)
        self.assertEqual(self.engine.check("https://bad1.example/login", "two").verdict, SCAM)
        self.assertEqual(self.engine.check("https://deep.fine.example/b", "one").verdict, SCAM)
        self.assertEqual(self.engine.check("https://deep.fine.example/b").verdict, CLEAR)

    def test_the_exact_page_beats_the_whole_site(self):
        self.engine.review("one", "https://example.com/", True, whole_site=True)
        self.engine.review("one", "https://example.com/fine", False)
        self.assertEqual(self.engine.check("https://example.com/fine", "one").verdict, CLEAR)
        self.assertEqual(self.engine.check("https://example.com/other", "one").verdict, SCAM)

    def test_sites_that_everyone_uses_cannot_be_marked_whole(self):
        for link in ("https://www.google.com/", "https://bit.ly/a", "https://github.io/", "https://www.start.page/a", "https://reddit.com"):
            with self.subTest(link), self.assertRaises(ValueError):
                self.engine.review("one", link, True, whole_site=True)
        self.engine.review("one", "https://someone.github.io/", True, whole_site=True)
        self.engine.review("one", "https://reddit.com/", False, whole_site=True)

    def test_decisions_can_be_undone_forgotten_and_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "new" / "links.db"
            store = Store(path, prefix="linktrace_")
            for scope in ("one", "two"):
                Engine(store).review(scope, "https://example.com/a", True)
            store.close()
            store = Store(path, prefix="linktrace_")
            self.addCleanup(store.close)
            self.assertTrue(store.decided("one", "example.com/a", []))
            self.assertTrue(store.undo("one", "page", "example.com/a"))
            self.assertFalse(store.undo("one", "page", "example.com/a"))
            self.assertEqual((store.forget("one"), store.forget("two")), (0, 1))
            store.close()

    def test_a_scope_has_a_limit(self):
        with self.store.changing():
            self.store.run("INSERT INTO {p}reviews VALUES (?,?,?,?,?)",
                           many=(("one", "page", str(n), 1, 0) for n in range(MAX_REVIEWS)))
        with self.assertRaises(ValueError):
            self.engine.review("one", "https://example.com/", True)
        self.engine.review("two", "https://example.com/", True)

    def test_a_prefix_cannot_carry_anything_else(self):
        with self.assertRaises(ValueError):
            Store(":memory:", prefix="a; DROP TABLE b")
