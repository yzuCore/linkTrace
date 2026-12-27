"""Measure linkTrace against PhishTank's list and links from ordinary documents. Links are read as text and never opened.

python tools/measure.py <online-valid.csv.gz> <folder with documents>...
"""

import csv
import gzip
import io
import os
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from linktrace import CLEAR, BadLink, Engine, Store, phishtank
from linktrace.links import FOUND, read, site, tidy

SUFFIXES = (".md", ".rst", ".txt", "METADATA", "package.json")
LONGEST = 25  # Seconds to spend reading documents.


def tally(name, links, engine, examples=0):
    verdicts, codes, seen, start = Counter(), Counter(), {}, time.perf_counter()
    for link in links:
        result = engine.check(link)
        verdicts[result.verdict] += 1
        for reason in result.reasons:
            codes[reason.code] += 1
            seen.setdefault(f"{result.host}: {reason.text}")
    each = (time.perf_counter() - start) / max(1, len(links)) * 1e6
    print(f"{name}: {len(links):,} links, {dict(verdicts)}, {dict(codes)}, {each:.0f} µs each")
    for line in list(seen)[:examples]:
        print(f"    {line}")


def readable(texts):
    links = {}
    for text in texts:
        try:
            link = read(text)
        except BadLink:
            continue
        links[link.url] = link
    return list(links.values())


def loaded(data):
    store = Store(":memory:")
    phishtank.update(store, fetch=lambda etag: (data, None))
    return store


def documents(folders):
    until = time.monotonic() + LONGEST
    for folder in folders:
        for path, _, names in os.walk(folder):
            for name in names:
                if name.endswith(SUFFIXES) and time.monotonic() < until:
                    try:
                        yield Path(path, name).read_text("utf-8", "ignore")[:400_000]
                    except OSError:
                        continue


def later(rows, cut):
    """Learn from reports made before a date, then see how many of the later ones would have been noticed."""
    text = io.StringIO()
    writer = csv.DictWriter(text, rows[0])
    writer.writeheader()
    writer.writerows(row for row in rows if row["submission_time"] < cut)
    store = loaded(gzip.compress(text.getvalue().encode(), 1))
    tally(f"Reported from {cut} on, with only the list from before", readable(
        row["url"] for row in rows if row["submission_time"] >= cut), Engine(store))
    store.close()


def main():
    data = Path(sys.argv[1]).read_bytes()
    start = time.perf_counter()
    with tempfile.TemporaryDirectory() as folder:
        store = Store(Path(folder, "size.db"))
        phishtank.update(store, fetch=lambda etag: (data, None))
        size = Path(folder, "size.db").stat().st_size
        print(f"{store.feed()['entries']:,} pages loaded in {time.perf_counter() - start:.1f} s, {size / 1e6:.1f} MB")
        store.close()
    rows = list(csv.DictReader(io.StringIO(gzip.decompress(data).decode("utf-8", "replace"), newline="")))
    store = loaded(data)
    phish = readable(row["url"] for row in rows)
    tally("PhishTank's pages, with the list", phish, Engine(store))
    tally("PhishTank's pages, by the link alone", phish, Engine())
    for cut in sorted({row["submission_time"][:7] for row in rows})[-3:]:
        later(rows, f"{cut}-01")
    files, texts, masked = 0, set(), Counter()
    engine = Engine(store)
    for text in documents(sys.argv[2:]):
        files += 1
        texts.update(tidy(link.split("](")[0]) for link in FOUND.findall(text) if not set(link) & set('{}$"'))
        masked.update(f"{result.host}: {reason.text}" for result in engine.scan(text) if result.verdict != CLEAR
                      for reason in result.reasons)
    links = readable(texts)
    print(f"{files:,} documents, {len({site(link.host) for link in links}):,} sites")
    tally("Links in ordinary documents", links, engine, 40)
    print(f"Documents read as messages: {sum(masked.values())} flags")
    for line, count in masked.most_common(25):
        print(f"    {count}x {line}")
    store.close()


if __name__ == "__main__":
    main()
