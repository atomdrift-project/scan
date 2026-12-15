# Privacy and network behavior

atomscan never sends telemetry, files contents, paths, or names. It does reach out to the Internet for four reasons, and each has an off switch.

## What Atomdrift Scan uses the Internet for, by default

- **rule updates**: refreshes rules, models, and filters when they are over
  24 hours old. Says nothing about your files. Disable with `--no-update`.
- **release check**: once a day, to say a newer atomscan exists. Says nothing
  about your files. Disable with `SCAN_NO_UPDATE_CHECK=1`.
- **following discovered references**: fetches the dependencies and URLs a
  scanned artifact names, so a benign package cannot hide a compromised
  payload behind a download. The registry or host sees a request for that
  package or URL. Set `--follow=none` to analyze only the requested artifact.
- **Atomdrift OpenHash lookups**: asks `api.atomdrift.org` whether a file or
  package has already been judged, to skip repeating the work. Sends SHA-256
  digests and public package names. Disable with `--local`

If you want to disable all connectivity, use `--local`.

## Atomdrift OpenHash

OpenHash is our open threat-feed aggregation site. Think of it like an open-source version of VirusTotal. To reduce system overhead and improve accuracy, 
Atomdrift Scan will consult OpenHash for these scenarios:

- the SHA-256 of each local file of 1 MiB or more
- the SHA-256 of each any hostile or suspsicious file
- the SHA-256 of each downloaded dependency 
- the PURL of each package on a mainstream public registry

No account is needed and nothing identifying is sent: never a path, a file
name, a URL, or a file's contents. We don't even record your IP address.

This feature can be disabled by using the `--local` flag, which is admittedly slower and a little less accurate.

## Optional LLM support

If `--llm` is provided, Atomdrift Scan will send excerpts of code and findings to that OpenAI-compatible endpoint. By default that is (`http://localhost:8000/v1` - your own machine). The LLM feature may be useful if you've disabled API connectivity using `--local`.

To preview what it would send, use: `atomscan -f interpret FILE`

## Airgap Execution

TODO(t): Streamline this process.

The easy answer is to use `atomscan --offline`, but the complication is that you need to download the rules first! Your best bet is to use atomscan first on a machine or VM with Internet connectivity, copy the rules files to the new machine; and the use `atomscan --offline <path>`. We use XDG-compliant paths, for example:

* macOS: `~/Library/Application\ Support/atomdrift/`
* UNIX: `~/.local/share/atomdrift`

Alternatively, you can checkout a copy of:

* https://github.com/atomdrift-project/traits - heuristics rules
* https://github.com/atomdrift-project/azoth - ML models

And then set these environment variables:

* `CLEAVE_TRAITS_DIR=/path/to/traits`
* `SCAN_MODELS_DIR=/path/to/azoth`.

## Stored credentials

atomscan reads these, if they exist:

- `~/.tok/llm`: bearer token for an `--llm` endpoint
- `~/.tok/openrouter`: OpenRouter key, for `--llm openrouter`

`SCAN_LLM_KEY` and `SCAN_TOKEN` supply credentials from the environment
instead; see [Environment variables](env_vars.md).

## Hosts and ports

* `api.atomdrift.org:443` - API requests, including rules downloads
