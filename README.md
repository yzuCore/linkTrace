# linkTrace

linkTrace says whether a link looks like a scam, and why. It runs on your own machine, and the links you check aren't
sent to anyone.

It's made for [Actualic](https://actualic.net/), but it doesn't need it. Use it from Python, over HTTP or from the
command line. It needs nothing except Python.

- **Confirmed phishing pages.** It keeps a copy of [PhishTank](https://phishtank.org/)'s list, so checks are local.
- **Lookalike names.** `d1scord.com`, `discord.com.login.example`, `discord-nitro.com` and letters from other alphabets.
- **Disguised links.** `[discord.com](https://somewhere-else.example)`, or a familiar name before an `@`.
- **Tracing.** Ask it to follow a short link and it checks everywhere the link goes. It's off unless you ask.
- **It listens to people.** Mark a link as fine or as a scam, and that decision wins from then on.

There are three answers: **scam** (it's on PhishTank's list, or someone marked it), **suspicious** (something about the
link looks wrong) and **clear**, which only means **nothing was found**. It never means a link is safe: most new scam
links aren't on any list yet.

## Start

You need Python 3.12 or newer.

```
python -m pip install .
linktrace update
linktrace check https://d1scord.com/gift
```

```
hxxps://d1scord[.]com/gift
  suspicious
  · This doesn't look like the real Discord: the name is one letter off.
```

`linktrace update` downloads PhishTank's list (about 1.4 MB). Run it daily, or leave `linktrace serve` running, which
does it by itself. A list more than 7 days old isn't used, and the answer says so.

`check` ends with exit code 0 if nothing was found, 1 if something was, or if a link couldn't be read, and 2 if
linkTrace had a problem.

## From Python

```python
from linktrace import CLEAR, Engine, Store, update

store = Store("linktrace.db")
update(store)  # Only downloads when it's due.
engine = Engine(store)

for result in engine.scan(message, scope="my-server"):  # Every link in some text.
    if result.verdict != CLEAR:
        print(result.url, result.verdict, [reason.text for reason in result.reasons])

engine.review("my-server", "https://example.com/page", scam=False)  # Someone looked, and it was fine.
```

A **scope** is whatever should keep its own decisions, such as one Discord server. Everything blocks, so in async code
use `asyncio.to_thread`. To use it from another program or language, see [the HTTP API](docs/API.md).

## How well it does

Measured on 27 December 2026 with PhishTank's list of that day and `tools/measure.py`. Links were only read as text.

- **Ordinary links.** None of 8,317 links from 1,630 software documents were flagged. They came from only 297 sites, so
  that's a narrow sample. `tests/harmless.txt` has 162 more real sites with names close to a brand. None of those
  are flagged either, but one of them had to be added as an exception.
- **Links on the list.** They're recognised, apart from 13 front pages of big or shared sites, which are skipped on
  purpose so that a mistaken report can't block all of Google.
- **New phishing links.** This is the weak part. Given only the list from before December, linkTrace noticed **17 of the
  1,897** pages reported in December. Judged by the link alone, it noticed 100 of all 39,664.

So nearly all of what it catches comes from the list, and the list has to be fresh. Most phishing pages use ordinary
names, or sit on services such as Google Docs, where the link itself looks fine. The name checks are meant for the
Discord, Steam and Roblox scams people post in chats. PhishTank has few of those, so how many it catches or misses
hasn't been measured.

A check takes about 0.2 ms, and the list takes 1.4 MB on disk.

## Tracing

`linktrace check --trace <link>` follows redirects, up to 8 of them and 15 seconds. It reads only the headers of each
answer and never the page. It won't open anything on a private network, or on unusual ports.

The site does see a visit from your machine, and a link that works once may be used up. Redirects made by a page's own
script aren't followed.

## Decisions

```
linktrace review fine https://example.com/page
linktrace review scam https://example.com/ --site
```

`--site` covers the whole site. Sites that lots of people share, such as Google or bit.ly, can't be marked as a scam as
a whole.

## What it saves

In one SQLite file on your machine:

- **PhishTank's list**, with each address as a short hash.
- **Decisions**: the link or site, what was decided and when, for each scope. `store.undo` removes one and
  `store.forget(scope)` removes them all.

Links that are only checked are never saved or logged. To use a database you already have, give the tables a prefix:
`Store("my.db", prefix="linktrace_")`.

## Settings

| Variable | What it is | Normally |
|---|---|---|
| `LINKTRACE_DATA` | The database used by the command line and `serve` | `~/.linktrace/linktrace.db` |
| `LINKTRACE_TOKEN` | The API's token, 32 characters or more | None, and the API won't start without it |
| `LINKTRACE_PHISHTANK_KEY` | A PhishTank key, if you have one | None. It works without, for up to 75 downloads in three days |
| `LINKTRACE_PHISHTANK_USER` | The name linkTrace gives PhishTank when it downloads | `linktrace` |

## PhishTank

The list comes from [PhishTank](https://phishtank.org/), a free community project run by Cisco Talos. linkTrace isn't
connected to either. Each copy of linkTrace downloads its own list. Don't put the list in a repository or pass it on
without checking [their terms](https://phishtank.org/terms.php).

## In Actualic

Actualic has its own copy of the engine in `security/linktrace`, without the server, command line or tracing. After
committing a change here:

```
python tools/copy_to_actualic.py ../Actualic
```

`--check` says whether the copy matches, and changes nothing.

## Tests

```
python -m unittest
```

They use made-up lists and stand-in answers, so nothing is downloaded and no scam link is ever opened.

## Licence

linkTrace's code is under the [Apache License 2.0](LICENSE). You can use, change and share it, including commercially, as long as you keep the licence and [NOTICE](NOTICE) and say what you changed. The linkTrace name and logos aren't included.

PhishTank's data isn't part of linkTrace and has [its own terms](https://phishtank.org/terms.php).
