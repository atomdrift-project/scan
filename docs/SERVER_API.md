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

## POST /v1/analyze

    curl --data-binary @app.tgz http://127.0.0.1:49999/v1/analyze

Send raw bytes with an optional `X-Filename` header, or send an empty body with
`?purl=` or `?url=` (HTTP or HTTPS). Scan reuses known decisions unless you pass `force=1`.

Expect one JSON object or newline-delimited JSON (`application/x-ndjson`).
Skip progress lines until you see `decision`. If the stream ends without one, retry.

`full=1` forces analysis and returns the [full report](JSON.md#--format-json-full-the-full-result)
instead of a decision. Read from the line with `"v":8` through the end of the stream.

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

## Errors

On HTTP errors, use `error.code` for logic and `error.message` for display.
For `429` or a streamed refusal (`"state":"refused"`), respect any retry delay
in the `Retry-After` header or the `retry_after_secs` field.
