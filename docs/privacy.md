# Privacy and network behavior

atomscan never sends telemetry, and never sends a file's contents, path, or
name unless you point it at a destination. It does reach out to the Internet
for four reasons, and each has an off switch.

## What it connects to by default

- **rule updates**: refreshes rules, models, and filters when they are over
  24 hours old. Says nothing about your files. Disable with `--no-update`.
- **release check**: once a day, to say a newer atomscan exists. Says nothing
  about your files. Disable with `SCAN_NO_UPDATE_CHECK=1`.
- **following discovered references**: fetches the dependencies and URLs a
  scanned artifact names, so a benign package cannot hide a compromised
  payload behind a download. The registry or host sees a request for that
  package or URL. Set `--follow=none` to analyze only the requested artifact.
- **Atomdrift Uplink lookups**: asks `api.atomdrift.org` whether a file or
  package has already been judged, to skip repeating the work. Sends SHA-256
  digests and public package names. Disable with `--local`.

## Atomdrift Uplink

Uplink is asked about:

- the SHA-256 of each local file of 1 MiB or more
- the SHA-256 of each known-bad, sighted, suspicious, or hostile file, and of
  each file a suspicious or hostile rule fired on
- the SHA-256 of each downloaded dependency
- the PURL of each package on a mainstream public registry

No account is needed and nothing identifying is sent: never a path, a file
name, a URL, or a file's contents.

An answer may raise your local verdict. It lowers one in only three cases:

- a reviewer cleared the file
- the service's known-good filters match it
- the service holds a lower analysis of the same bytes, and no suspicious or
  hostile rule fired here

A card shows when Uplink settled a verdict; see
[Understanding results](results.md#the-percentage). Uplink is off when your
rules are a git checkout.

## What only happens if you ask

- **`--llm`** (or `SCAN_LLM`): sends excerpts of code and the findings about
  them, not the original file, to the endpoint you name. By default that is
  `http://localhost:8000/v1`, on your own machine.
- **`--hopper`** (or `SCAN_HOPPER`): uploads the file, its provenance, and its
  verdict to the hopper instance you name.
- **`atomscan login`**: signs this computer in to Atomdrift, for the paid rule
  feeds.
- **`atomscan purl`** and **`atomscan url`**: request the package or URL you
  named from its registry or host.

`atomscan -f interpret FILE` prints what `--llm` would send, byte-for-byte,
without contacting anything.

## Keep a scan to itself

`--local` (or `SCAN_LOCAL=1`) keeps analysis on this machine: no Uplink
lookups, and no files sent to a hopper or to an LLM other than one on this
machine, whatever else is configured. Rules and models still update, and
following references still fetches what they name. It is also the
reproducible mode.

`--offline` makes no network connection at all, which implies `--local`. The
rules and models must already be installed, and the commands that need the
network (`url`, `purl`, `rules update`, `serve`, `login`) refuse to run.

```bash
atomscan rules update        # once, while you are connected
atomscan --offline ./project
```

## What atomscan does with a file

atomscan reads a file; it never executes it. To unpack one, it does run `7z`,
`upx`, and `innoextract` on it, if you have them installed.

Anything a scanned file can make atomscan do, beyond being judged, is a
security bug. Report it as described in
[SECURITY.md](../SECURITY.md).

## Stored credentials

atomscan reads these, if they exist:

- `~/.tok/llm`: bearer token for an `--llm` endpoint
- `~/.tok/openrouter`: OpenRouter key, for `--llm openrouter`
- `~/.tok/hopper`: token for a `--hopper` instance

`SCAN_LLM_KEY` and `SCAN_TOKEN` supply credentials from the environment
instead; see [Environment variables](ENVIRONMENT.md).

## Verifying a release

Release archives carry build provenance and a signed checksum list; the
commands to check both are in the [README](../README.md#install).

## Hosts and ports

> **To be written**
>
> - Every hostname, port and protocol atomscan contacts, for a firewall
>   allow-list: updates, release check, Uplink, sign-in, installer.
> - The registries and hosts that following may contact, by ecosystem.
> - Proxy support (`HTTPS_PROXY`), custom certificate authorities, and
>   behavior behind TLS interception.

## What each request contains

> **To be written**
>
> - For each connection: the request fields, headers and user agent, with one
>   captured example.
> - What signing in stores on disk, and what it adds to a request.
> - How to observe the traffic yourself (`--verbose`, a local proxy).

## What Atomdrift keeps

> **To be written**
>
> - What Uplink records about a lookup, for how long, and who can read it.
> - Whether lookups are linked to an account or an address.
> - A link to the privacy policy and the data-processing terms.

## Air-gapped use

> **To be written**
>
> - Copying rules, models and filters to a host with no network, and
>   verifying them on arrival.
> - A recommended update schedule, and what an old ruleset costs in
>   detection.
> - `SCAN_MODELS_DIR` and `CLEAVE_TRAITS_DIR`.
> - How rule and model bundles are authenticated when installed.

## Scanning live malware safely

> **To be written**
>
> - The threat model: what a hostile input may attempt against the scanner.
> - Recommended isolation: an unprivileged user, a container or a virtual
>   machine, no credentials in the environment.
> - The macOS entitlement trade-off described in SECURITY.md.
> - Files written during a scan: temporary directories, caches, cleanup.
> - Hardening `atomscan serve`; see [Server API](SERVER_API.md#security).
