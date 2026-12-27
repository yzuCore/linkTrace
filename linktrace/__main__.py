"""The command line: linktrace update | check | review | status | serve"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

from linktrace import __version__
from linktrace.engine import CLEAR, Engine
from linktrace.links import BadLink
from linktrace.phishtank import FeedProblem, update
from linktrace.server import Server
from linktrace.store import Store


def database():
    return Path(os.environ.get("LINKTRACE_DATA") or Path.home() / ".linktrace" / "linktrace.db")


def broken(url):
    """A bad link written so that no terminal makes it clickable."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def updating(options, store):
    changed = update(store, force=options.force)
    print(f"PhishTank: {store.feed()['entries']:,} confirmed pages" + ("" if changed else " · already up to date"))


def checking(options, store):
    engine, bad = Engine(store), False
    for given in options.links:
        try:
            result = engine.check(given, "local", trace=options.trace)
        except BadLink as problem:
            bad = True
            print(json.dumps({"url": given, "error": str(problem)}) if options.json else f"{given}\n  not checked · {problem}")
            continue
        bad = bad or result.verdict != CLEAR
        if options.json:
            print(json.dumps(result.as_dict()))
            continue
        show = str if result.verdict == CLEAR else broken
        print(f"{show(result.url)}\n  {'nothing found' if result.verdict == CLEAR else result.verdict}")
        for hop in result.hops:
            print(f"  → {show(hop)}")
        for reason in result.reasons + result.notes:
            print(f"  · {reason.text}")
    return bad


def reviewing(options, store):
    value = Engine(store).review("local", options.link, options.verdict == "scam", whole_site=options.site)
    print(f"Saved: {value} is {'a scam' if options.verdict == 'scam' else 'fine'}.")


def showing(_, store):
    state = store.feed()
    if state["fetched"] is None:
        print("PhishTank: no list yet, run: linktrace update")
    else:
        hours = max(0, store.clock() - state["fetched"]) / 3_600
        print(f"PhishTank: {state['entries']:,} confirmed pages · checked {hours:.0f} hours ago"
              + ("" if store.fresh() else " · too old to use, run: linktrace update"))
    if state["problem"]:
        print(f"Last try: {state['problem']}")


def serving(options, store):
    try:
        token = os.environ.get("LINKTRACE_TOKEN", "")
        server = Server((options.host, options.port), Engine(store), token, tracing=options.allow_trace)
    except ValueError as problem:
        sys.exit(f"{problem} Set it in LINKTRACE_TOKEN.")
    print(f"Listening on http://{options.host}:{server.server_port}", flush=True)
    server.keep_updated()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(arguments=None):
    parser = argparse.ArgumentParser(prog="linktrace", description="Says whether a link looks like a scam, and why.")
    parser.add_argument("--version", action="version", version=f"linkTrace {__version__}")
    parts = parser.add_subparsers(required=True)
    part = parts.add_parser("update", help="download PhishTank's list if it's due")
    part.add_argument("--force", action="store_true", help="download it even if it isn't")
    part.set_defaults(run=updating)
    part = parts.add_parser("check", help="check links")
    part.add_argument("links", nargs="+", metavar="link")
    part.add_argument("--trace", action="store_true", help="follow each link to where it ends up, which visits the site")
    part.add_argument("--json", action="store_true")
    part.set_defaults(run=checking)
    part = parts.add_parser("review", help="remember that a link is fine or a scam")
    part.add_argument("verdict", choices=("fine", "scam"))
    part.add_argument("link")
    part.add_argument("--site", action="store_true", help="the whole site, not only this page")
    part.set_defaults(run=reviewing)
    part = parts.add_parser("status", help="show how fresh PhishTank's list is")
    part.set_defaults(run=showing)
    part = parts.add_parser("serve", help="run the HTTP API")
    part.add_argument("--host", default="127.0.0.1")
    part.add_argument("--port", type=int, default=8792)
    part.add_argument("--allow-trace", action="store_true", help="let callers ask for links to be followed")
    part.set_defaults(run=serving)
    options = parser.parse_args(arguments)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    store = None
    try:
        store = Store(database(), clock=time.time)
        sys.exit(1 if options.run(options, store) else 0)
    except (FeedProblem, OSError, ValueError) as problem:
        print(problem, file=sys.stderr)
        sys.exit(2)
    finally:
        if store is not None:
            store.close()


if __name__ == "__main__":
    main()
