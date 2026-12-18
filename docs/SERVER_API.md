# Atomdrift Scan Server API

`atomscan serve` is an HTTP daemon that takes an artifact and answers whether
to let it through. It binds to loopback by default. Pass `--token-file` to
require a bearer token on every route but `/healthz`.

## Running the server

    atomscan serve --token-file ~/.tok/scan

| Flag                  | Default           | Meaning |
| --------------------- | ----------------- | ------- |
| `--bind`              | `127.0.0.1:49999` | Listen address. |
| `--workers`           | 3 per physical core, at least 2 | Concurrent analyses. Past it a request gets `429`, never a queue. |
| `--max-size-mb`       | `100`             | Largest artifact accepted, uploaded or read from disk. |
| `--max-rss-gb`        | `0` (auto)        | RSS ceiling. `0` reads the cgroup or system limit; `-1` disables the check. |
| `--allow-cidr`        | none              | Comma-separated networks, besides loopback, allowed to connect. |
| `--token-file`        | none              | File holding the bearer token. See [Authentication](#authentication). |
| `--allow-local-paths` | none              | Directory `?path=` may read from. Repeatable. See [Local files](#local-files). |
| `--hopper`            | none              | The primary hopper's address(es), in preference order; the first that answers as the primary at startup is used. Results are filed there, and lookups this server cannot answer are deferred to it. |
| `--hopper-replica`    | none              | Replica address(es), chosen the same way. Lookups fall back to it only when the primary does not answer. |
| `--analysis-timeout`  | `2040`            | Per-request analysis budget in seconds; `0` disables. |

Global flags (`--follow`, `--llm`, `--fpr`, …) apply as they do to a scan;
`atomscan --help` lists them. Environment variables are listed in
[Environment variables](env_vars.md).

The listener binds before the model loads. Until it has, analyses answer
`503` with code `starting`; poll `/healthz` until it answers `200`. Models and traits are
refreshed once at startup (`-u` forces it, `--no-update` skips it), so picking
up new ones means a restart. If the traits cannot be refreshed the server exits;
`--no-update` runs on the installed ones. A models refresh that fails is logged
and the installed models are used. If the traits still cannot be resolved the
server never becomes ready: every analysis answers `503` with code
`init_failed`, `/healthz` answers `503` with status `failed`, and the log
names the path.

## Authentication

`--token-file PATH` reads the token from the first non-empty line of `PATH`
and requires it on every route except `/healthz`:

    curl -H "Authorization: Bearer $(cat ~/.tok/scan)" …

The examples below abbreviate that header as `$AUTH`.

- **Loopback is not exempt.** A Cloudflare tunnel's connector dials the server
  over loopback, so every remote request arrives with a loopback address.
  Exempting loopback would exempt the internet.
- **A token is at least 16 bytes** of the RFC 6750 `token68` alphabet. Anything
  else could not be sent in a header, so the server refuses to start rather
  than answer `401` forever.
- **Missing means fatal.** If `--token-file` is set and the file is missing,
  empty or unreadable, the server does not start.
- **Only a digest is kept**, so the token cannot surface in a log or a core.
- **Rotation needs a restart.** The token is read once.

A missing and a wrong token get the same `401` with `WWW-Authenticate: Bearer`.

## Endpoints

Every error has one shape, with a stable `code`:

    {"error": {"code": "invalid_purl", "message": "not a package URL"}}

### `GET /v1/lookup`

What is known about an artifact, as a decision. Never analyzes and never
takes a slot.

    GET /v1/lookup?purl=<url-encoded>
    GET /v1/lookup?sha256=<64 hex>
    GET /v1/lookup?url=<url-encoded>
    GET /v1/lookup?purl=a&purl=b                  up to 50 per request
    GET /v1/lookup?purl=…&level=4
    GET /v1/lookup?purl=…&fpr=2400

Answers from this server's own index first, then from `--hopper`, falling
back to `--hopper-replica` only when the primary does not answer. With no
hopper it answers from the index alone.

    {
      "decision": "block",
      "purl": "pkg:npm/evil@1.0.0",
      "sha256": "2cf24dba…",
      "severity": "hostile",
      "fires_at": 3,
      "cutoff": 6000,
      "likelihood": 0.99,
      "reason": "Postinstall launches a reverse shell.",
      "findings": [{"id": "objectives/execution/shell/bash", "crit": 5}],
      "engine_version": "3.0.0",
      "traits_version": "e9489",
      "analyzed_at": "2026-08-01T00:00:00Z",
      "ingested_at": "2026-07-29T18:20:00Z",
      "schema": 4
    }

One artifact answers with one object; repeated keys answer with a list, in
the order asked. A request names artifacts one way — `purl`, `sha256` or
`url`, never two — and naming two kinds is a `409 multiple_locators`. More
than 50, or more than one `url`, is a `413 too_many_packages`.

A digest names its bytes forever. A name does only when it cannot come to
mean other bytes: a published npm, crates.io, Go, NuGet or Maven release, or a
commit. Every other name — a gem, a PyPI release, a git tag, a version-less
PURL — is answered from this server's index for 30 minutes after the analysis
that last resolved it, then resolved again. A `?url=` is judged by the PURL it
parses into when it is a registry download (`registry.npmjs.org`,
`static.crates.io`, …), so a published tarball's URL answers like its PURL.
A PyPI file's URL (`files.pythonhosted.org`) is immutable too, because PyPI
never replaces or reuses a filename, though its release by PURL is not. Any
other URL is a mutable name. `POST /v1/analyze?url=` answers from the same
index before it fetches anything, as `?purl=` does; `force=1` fetches anyway.

The known-good filters answer alone only for a package or URL in a list:
a gate, which needs allow or block. One artifact asked about alone, and any
digest, is answered with what hopper holds (the review, the reason, the
package), and by the filters only when hopper holds nothing or cannot be
reached.

`X-Scan-Source` names the layer that answered: `scan:index`, `scan:bloom`,
`scan:replica`, `scan:primary`, or `none` when nothing could. A list reports
the most expensive layer any row reached, in that order.

| `decision`    | Meaning |
| ------------- | ------- |
| `allow`       | Analyzed; not hostile at the caller's level. |
| `block`       | Analyzed; hostile at the caller's level. |
| `unanalyzed`  | Nobody has analyzed it. |
| `unavailable` | We could not answer. Says nothing about the artifact. |

`unanalyzed` is a claim about the artifact and `unavailable` a claim about
us; a caller's policy is entitled to treat them differently.

#### False-positive rate

Both lookup and analyze accept `level=0..9`, a sensitivity level relative to
each artifact's recommendation, or `fpr=0..32767`, a false-positive-rate level
per 100 million benign files. The legacy `false_positive_budget` scales with
the recommendation (25 is the recommendation; a legacy record gets the number
as sent). Send at most one of these parameters.
Duplicates, conflicts, empty values, nonintegers and out-of-range values
are a 400. Omission and `level=5` use each artifact's recorded recommendation
(or 25 for a legacy record with no policy). A mixed-model batch can
therefore resolve the same sensitivity level to different false-positive-rate
levels. With today's recommendation of 1250, `level=4` and `fpr=625` agree.

The response can carry `cutoff` (the bundle's recommended false-positive-rate
level) and `likelihood` (estimated probability `0.0`–`1.0`
that the artifact is hostile at a 1-in-1,000 reference base rate; `0.0` for
clean/cleared, `1.0` for confirmed bad, omitted without a measured level).
`fires_at` is the strictest false-positive-rate level at which the artifact
is hostile (`-1` means it is hostile at none). Against the requested
false-positive-rate level `N`, `decision` is `block` and `severity` is `hostile` when
`fires_at <= N`, `suspicious` when
`fires_at <= min(32767, max(500, 32 × N))` (capped at `25000` for legacy
records), and otherwise `benign`. That rule is the whole of it, so a client
can rescore any answer at its own level. A grade nothing measured travels as
a `fires_at`: a conviction is `0`, a clearing `-1`, and a suspicious grade (an
assigned class, an uncorroborated sighting, or a clearing hostile rules
contest) sits mid-band, at the geometric middle of the suspicious range at
`cutoff` (`model::suspicious_level`). Only a `dual-use` review overrides
`severity` (below). `severity` is `null` when there is no verdict.

A requested level changes how Scan grades the answer, not what it analyzes.
Different levels can share an analysis. `full=1` returns canonical evidence
and classes, without the caller's level.

`label` is a person's ruling on these exact bytes, and `null` when no review
settled them: `good` (cleared, `fires_at` `-1`), `bad` (confirmed malicious,
`fires_at` `0`) or `dual-use` (legitimate, but capable of misuse). A dual-use
artifact keeps its measured `fires_at`, answers `severity: "dual-use"` and is
never a `block`: whether to run such a tool is the caller's policy, which can
read the label. `findings` stay the analysis's, and so does `reason` unless
the reviewer described the artifact,
so a ruling that confirms the analysis can be told from one that overturns it. One exception: a
`good` ruling on bytes that two or more distinct hostile rules still match is
held at `severity: "suspicious"`, and still allowed.

`reason` is one sentence about the artifact: the description a reviewer gave
when they ruled on it, else the sentence the interpreting model wrote, and
`null` when neither did. A reviewer's description holds only while their ruling
does. It is never a citation, a label or a rule's description: those are
findings.

`findings` are the strongest reasons the artifact is at its level. Every
field but `id` and `crit` is there only when the answer has it to give.

| Field      | On          | Meaning |
| ---------- | ----------- | ------- |
| `id`       | all         | The rule's id, or `intel/…` for outside evidence. |
| `crit`     | all         | `3` notable, `4` suspicious, `5` hostile. |
| `desc`     | a rule      | The rule's one-line description. |
| `file`     | a rule      | The file inside the artifact the rule matched in; absent for the artifact itself. A member of a nested archive is the members joined by `!!`. |
| `off`      | a rule      | Byte offset in `file` of the first match. |
| `line`     | a rule      | 1-based line of that byte, in a text file. |
| `pkg`      | a reference | The package the artifact points at. |
| `url`      | a reference | The URL it points at, when that is not a package. |
| `sha256`   | a reference | The bytes it resolved to. |
| `fires_at` | a reference | The `fires_at` of those bytes. |
| `feeds`    | `intel/`    | How many independent threat feeds hold it hostile; absent when nobody counted. |

A finding says where, never what: no answer carries a sample's bytes. A
caller holding the artifact reads `off` in `file` for itself, and the digest
it asked by is its guarantee that the bytes are the ones the answer is about.
A match in text decoded out of a file is placed where the text was decoded
from, since the decoded bytes exist in no file.

#### schema

Every decision carries `schema`, the version of its shape: `4` today. It rises
when what a decision says changes, and from 2 on only by adding a field or a
value, so a reader written against an earlier schema still reads a later one. A cache in
front of this server serves a stored answer only to a caller whose
`min_schema` it meets, and asks again for one that does not. An answer with no
`schema` is `1`.

| `schema` | Since |
| -------- | ----- |
| `1` | The original shape. |
| `2` | `fires_at` is the false-positive-rate level; `label` and `findings` say why. A review is `label`, never a sentence in `reason`. Outside evidence is an `intel/` finding: `intel/feed/…` for a threat-feed citation, `intel/ref/…` for a hostile dependency, URL or file the artifact points at or holds (`intel/reference/…` before). `own_fires_at` and `feed` are gone: `traits_at` dates rules the same way on every feed. |
| `3` | A finding says where, never what: a rule's `file` is the path inside the artifact (no longer led by the artifact's own name), beside `off` and `line`; a reference carries `pkg` or `url`, `sha256` and `fires_at`; a citation carries `feeds`. `reason` is only the interpreting model's sentence. A digest, or one artifact asked about alone, is answered with what hopper holds, not the known-good filters' word alone. |
| `4` | `ingested_at` says when the bytes were first received (RFC 3339): by hopper, or, for an answer this server holds alone, when it first judged them. A reader keeps an answer about long-known bytes longer than one about bytes first seen minutes ago. |

[Choose a sensitivity level](INTEGRATION.md#choose-a-sensitivity-level) explains both kinds of level.

### `POST /v1/analyze`

Analyze an artifact and answer with the same decision.

    POST /v1/analyze?purl=pkg:npm/left-pad@1.3.0&level=4
    POST /v1/analyze?url=https://example.com/app.tgz
    POST /v1/analyze                         <the artifact as the body>
    POST /v1/analyze?path=/srv/incoming/app.tgz
    POST /v1/analyze?sha256=<64 hex>&refresh=1

Name exactly one artifact. A body is the artifact itself, analyzed under the
digest of its bytes; `X-Filename` names it so cleave can type it by
extension.

A body may come with one `?url=` or one `?purl=`, never both. Either is the
caller's unverified claim about where the bytes came from: it does not name the
artifact, and the answer is looked up by digest alone. A `?url=` sent with a
body is filed in hopper as the source of the bytes. It must be an `http`,
`https`, `ftp`, `scp`, `sftp` or `tcp` URL with a host, no credentials and at
most 2048 bytes. Without a body, `?url=` is fetched and must be `http` or
`https`.

A verdict already held answers immediately and takes no slot. `force=1`
analyzes regardless. `full=1` answers with the full result instead of the
decision: the version 8 body scan uploads to hopper (see
[JSON.md](JSON.md)), as `application/x-ndjson`. Only an analysis produces
one, and the server keeps none, so `full=1` implies `force=1`: it always runs
an analysis and takes a slot, even for an artifact whose verdict is already
held. The analysis cache usually makes a repeat cheap. It streams like a
decision (below), and its lines end the stream: read until a line carries
`"v":8`, and that line and every one after it are the result. `fresh=1` (or `X-Hopper-Fresh: 1`) skips the bloom
filters. `refresh=1` reconciles one digest with hopper, analyzing it here
when hopper's verdict is missing or from other traits.

The requested artifact is always analyzed. `follow` chooses which references
found inside it are also fetched and analyzed: `dependencies`, `references`,
`ci-actions` (implies `dependencies`), `all` or `none`, comma-separated or
repeated. It may narrow the server's own policy (`--follow`); naming a
category the server does not follow is a `400 follow_not_allowed`. A request
under any policy may be answered from a verdict already held,
and every analysis is filed whatever policy produced it, so the index and
hopper keep one verdict per artifact; pass `force=1` to analyze under exactly
the requested policy. Requests under different policies never share an
in-flight analysis. `X-Scan-Follow` names the policy an analysis ran under.

Two requests for the same artifact share one analysis. The reply is
newline-delimited JSON: progress frames while the run goes on, then the
decision. Read lines until one carries `decision`.

    {"state":"analyzing","elapsed_ms":1002,"phase":"fetch","purl":"…"}
    {"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0",…}

Nothing is sent for the first 250 ms, so an outcome that needed no work keeps
an ordinary status: `429` at capacity is a real `429` a router can act on.
Once streaming starts the status is committed, and a failure arrives as
`decision: unavailable` with a `reason`. A stream that ends without a
decision was cut short; the analysis continues, and a retry joins it.

Headers: `X-Total-Ms`, `X-Scan-Source` (`scan:index`, `scan:cached`,
`scan:analysis`, …), `X-Scan-Follow`, and `X-Scan-Purl` with the normalized
coordinate.

#### Local files

`?path=` analyzes a file already on the server's host. It is off unless the
server was started with `--allow-local-paths <DIR>`, and the server refuses to
start with it unless it is bound to `127.0.0.1`, or both `--allow-cidr` and
`--token-file` are set. Bound to `127.0.0.1` without a token, it warns at
startup: a tunnel makes any caller a loopback caller.

The path must be absolute. It is resolved, checked against the allowed
directories, and opened once without following a final symlink; the
analysis runs on the bytes read from that handle, so what is analyzed is
what was checked. A file that does not exist, lies outside the allowed
directories, or is not a regular file gets the same `403 path_not_allowed`,
so the route does not reveal which paths exist. The answer is the decision an
upload of the same bytes would get.

### `GET /healthz`

Whether the server can analyze: `200` once the model has loaded, `503` while
it loads or after startup failed. The only route that needs no token, so a
kubelet, load balancer or tunnel can probe it without holding a credential.

    {"status": "ok"}

`status` is `ok`, `starting` or `failed`, and the body says nothing else, with
or without a token. The peer check still applies: a probe from outside
loopback must come from an `--allow-cidr` network.

In Kubernetes one route serves all three probes. A failed startup never
recovers, so letting the liveness probe restart the pod is the right outcome:

    startupProbe:
      httpGet: { path: /healthz, port: 49999 }
      periodSeconds: 5
      failureThreshold: 60
    readinessProbe:
      httpGet: { path: /healthz, port: 49999 }
    livenessProbe:
      httpGet: { path: /healthz, port: 49999 }

The kubelet probes from the node's address, so `--allow-cidr` must cover it
as well as the clients, and `--bind` must leave loopback.

## Status codes

| Code | Cause |
| ---- | ----- |
| 400  | Malformed request: a bad locator or level, or a `follow` wider than the server's. |
| 401  | Missing or wrong bearer token. |
| 409  | Two kinds of locator in one request (`multiple_locators`). |
| 403  | Peer not allowed, or a `?path=` refused. |
| 413  | Artifact larger than `--max-size-mb`, or a lookup naming more than 50. |
| 415  | Unsupported file, archive or compression format. |
| 422  | The artifact is corrupt, truncated, encrypted, or past a depth or count limit, or could not be retrieved. |
| 429  | At capacity. `Retry-After` says when to try again. |
| 500  | Internal error. |
| 503  | Starting, failed to start, or over the memory ceiling. |
| 504  | The analysis exceeded `--analysis-timeout`. |

## Logging

The server logs to stderr. Every request produces one access line when its
response is ready, and every other line about it repeats its `id`:

    INFO scan::server::access: POST /v1/analyze id=9 status=200 dur_ms=10351
      peer=127.0.0.1 auth="token" purl="pkg:npm/left-pad@1.3.0" trace="bl-9f2c"

| Field       | Meaning |
| ----------- | ------- |
| `id`        | Server-assigned request id. |
| `status`    | HTTP status returned. |
| `dur_ms`    | Wall time from arrival to response. |
| `peer`      | Socket peer. Behind a tunnel, always loopback. |
| `fwd`       | Client address a proxy reported. Logged, never trusted. |
| `auth`      | `token`, `open`, `anon`, or the reason a request was refused. |
| `shared`    | `true` when the request rode an analysis already in flight. |
| `streamed`  | `true` when the answer was streamed. |
| `sha256`, `purl`, `url`, `path` | The artifact, as validated. Caller text is control-stripped and bounded, so it cannot forge a line. |
| `cred_len`, `cred_fp` | On a `bad-token` rejection: the length and first four SHA-256 bytes of what was sent, to tell a wrong token from a server that has not been restarted since rotation. |
| `trace`     | The caller's `X-Request-Id`. |
| `ua`        | `User-Agent`, truncated. |

A `/healthz` probe answered `200` is logged at `debug`, so a probe every few
seconds does not fill the log; one answered `503` is a warning like any other.

`RUST_LOG` overrides the default levels (`scan=info,cleave=warn`).

## Security

- **Bind is loopback.** Changing `--bind` changes who can reach every route.
- **No TLS.** Put a proxy that terminates TLS in front of a server reachable
  from anywhere else.
- **Local files are opt-in, per directory**, and refused at startup on a
  server reachable from the network without both an address allow-list and a
  token.
- **Upload names are sanitized** to `[A-Za-z0-9_.-]`, `..` collapsed, at most
  63 bytes; the caller's name is never used on disk.
- **Sizes are capped while streaming**, not after.
- **Capacity is a hard limit.** Past `--workers`, `429`; past the RSS ceiling,
  `503`. There is no queue.
- **Static analysis only.** No artifact is executed.

## Example session

    $ atomscan serve --token-file ~/.tok/scan &
    $ AUTH="Authorization: Bearer $(cat ~/.tok/scan)"
    $ curl -s http://127.0.0.1:49999/healthz | jq -r .status
    ok
    $ curl -s -H "$AUTH" -X POST \
        'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0' | jq .decision
    "allow"
