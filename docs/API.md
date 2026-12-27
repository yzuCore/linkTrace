# HTTP API

Start it with a token of at least 32 characters:

```
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put that in the `LINKTRACE_TOKEN` environment variable, then run `linktrace serve`. It listens on
`http://127.0.0.1:8792`, which only this machine can reach. It has no encryption of its own, so don't open it to the
internet. To use it from another machine, go through a private network or an HTTPS proxy.

Every request needs `Authorization: Bearer <token>`. Every body and answer is JSON. PhishTank's list is kept up to date
while it runs.

## Check a link

`POST /v1/check`

| Field | |
|---|---|
| `url` | One link. Leave it out if you send `text` |
| `text` | A message of up to 20,000 characters. Up to 25 links in it are checked, including `[words](link)` |
| `scope` | Optional. Uses that scope's decisions. 1 to 64 letters, numbers, or `_ . : -` |
| `trace` | Optional. `true` follows a `url` to where it ends up. It needs `linktrace serve --allow-trace`, and it visits the site |

```
curl -H "Authorization: Bearer $LINKTRACE_TOKEN" -d '{"url": "https://d1scord.com/gift"}' http://127.0.0.1:8792/v1/check
```

```json
{
  "url": "https://d1scord.com/gift",
  "host": "d1scord.com",
  "verdict": "suspicious",
  "hops": [],
  "reasons": [
    {"code": "lookalike", "text": "This doesn't look like the real Discord: the name is one letter off."}
  ],
  "notes": []
}
```

With `text`, the answer is `{"links": [...]}` with one of these for each link.

| Field | |
|---|---|
| `verdict` | `clear` (nothing found, which doesn't mean it's safe), `suspicious` or `scam` |
| `reasons` | What's wrong with it. The words can be shown to people |
| `notes` | Worth knowing, but nothing against the link |
| `hops` | Where the link went, if it was traced |

| Reason | Verdict | |
|---|---|---|
| `phishtank` | scam | PhishTank confirmed this exact page |
| `reviewed` | scam | Someone in this scope marked it |
| `lookalike` | suspicious | The name imitates a known site |
| `mixed_letters` | suspicious | The name mixes alphabets |
| `disguised` | suspicious | There's a decoy name before an `@` |
| `mismatch` | suspicious | The words name a different website |
| `bare_address` | suspicious | It's a public IP address instead of a name |

The notes are `allowed`, `short_link`, `local_address`, `no_list` (PhishTank's list is missing or too old) and
`trace_stopped`.

## Say what a link is

`POST /v1/reviews` with `{"scope": "my-server", "url": "https://example.com/page", "scam": false}`

That decision is used from then on in that scope, and only there. Add `"site": true` to cover the whole site. Send it
again to change your mind. A scope can keep 5,000.

## Forget a scope

`DELETE /v1/scopes/<scope>` deletes its decisions, and returns `{"forgotten": <how many>}`.

## Check it's running

`GET /v1/health` returns the version, whether tracing is allowed, and the state of PhishTank's list:

```json
{
  "version": "0.1.0",
  "tracing": false,
  "phishtank": {"ready": true, "pages": 39221, "updated": 1798413000.0, "problem": null}
}
```

`ready` is false when there's no list, or it's more than 7 days old. `problem` says why the last download failed.

## Errors

Errors look like `{"error": "bad_link", "message": "Give one web link."}`.

| Status | `error` | |
|---|---|---|
| 400 | `bad_json`, `bad_check`, `bad_scope`, `bad_review` | Something in the request is wrong |
| 401 | `unauthorised` | The token is missing or wrong |
| 403 | `tracing_off` | The server wasn't started with `--allow-trace` |
| 404 | `not_found` | Wrong address |
| 409 | `not_saved` | Lots of people use that site, or the scope is full |
| 411, 413 | `length_required`, `too_large` | The body has no length, or is too big |
| 422 | `bad_link` | It isn't a web link |
| 503 | `busy`, `database` | Four links are already being traced, or the database isn't working |
