# Atomdrift Scan Server API

`atomscan serve` is designed to mirror the [Atomdrift public API](https://api.atomdrift.org/).
<a id="running-the-server"></a>The default base URL is `http://127.0.0.1:49999`.

## Authentication

If authentication is enabled, send `Authorization: Bearer <token>` on both endpoints.
`GET /healthz` needs no token and returns `200` when ready or `503` otherwise.

## GET /v1/lookup

    curl 'http://127.0.0.1:49999/v1/lookup?purl=pkg:npm/left-pad@1.3.0'

Look up a decision without starting a scan. Use `purl` (package URL), `sha256`
(64 hex digits), or `url`. URL-encode query values. One lookup returns a JSON object.
Repeat `purl` or `sha256` (up to 50 values of one kind) for an array in request order.

What the server can't answer itself, it looks up on [OpenHash](privacy.md#atomdrift-openhash).
URLs are never sent. Start the server with `--local` to keep lookups on your network.

## POST /v1/analyze

    curl --data-binary @app.tgz http://127.0.0.1:49999/v1/analyze

Send raw bytes with an optional `X-Filename` header, or send an empty body with
`?purl=` or `?url=` (HTTP or HTTPS). Scan reuses known decisions, its own or OpenHash's, unless you pass `reanalyze=1`.
As on the command line, OpenHash also gives a second opinion on anything flagged,
even with `reanalyze=1`. Only `--local` turns that off.

Expect one JSON object or newline-delimited JSON (`application/x-ndjson`).
Skip progress lines until you see `decision`. If the stream ends without one, retry.

`full=1` returns the [full report](JSON.md#--format-json-full-the-full-result)
instead of a decision. Read from the line with `"v":8` through the end of the stream.
Scan returns the report Hopper holds, and analyzes only when there is none; add
`reanalyze=1` for a new analysis. `/v1/lookup?full=1` takes one artifact and never
analyzes: without a stored report, it returns the decision.

## Schema

| [`decision`](JSON.md#--format-json-the-decision) | Meaning |
| --- | --- |
| `allow` | Benign, suspicious, or dual-use. |
| `block` | Hostile at the requested sensitivity. |
| `unanalyzed` | No known verdict. Submit the artifact to `/v1/analyze`. |
| `unavailable` | Scan couldn't return a verdict. Check `reason`. |

## False-positive rate

Both endpoints accept either [`level`](INTEGRATION.md#choose-a-sensitivity-level) (0–9, default 5)
or `fpr` (0–32767 per 100 million benign files). Higher values flag more files.

## Errors and warnings

On HTTP errors, use `error.code` for logic and `error.message` for display.
For `429` or a streamed refusal (`"state":"refused"`), respect any retry delay
in the `Retry-After` header or the `retry_after_secs` field.

If OpenHash was needed but couldn't answer, you still get a `200` and a decision,
plus a `warning` for display. In a batch, each result has its own:

```json
{"decision":"unanalyzed","warning":"OpenHash not consulted: anonymous quota exceeded; wait until 2026-12-23T00:00:00Z or upgrade your account at https://console.atomdrift.com/"}
```

The text after the colon is the technical cause:

- `quota exceeded` (or `anonymous quota exceeded`), when it resets in the server's time zone, and where to get more
- `HTTP 503 Service Unavailable`, or any other unexpected status
- `connection timed out after 4s`, or `no response within 15s` once connected
- `connection failed: tcp connect error: Connection refused (os error 61)`, or a DNS, TLS, or proxy error
- `request failed: …` when an open connection broke
- `unreadable response: …`
- `it had no answer for this artifact just now`

There's no warning when `--local` turned OpenHash off.
