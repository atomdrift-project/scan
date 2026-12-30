# Environment variables

For advanced users and integrations, we have a plethora of environment variables designed to tweak how the scanner operates.

Normal configuration is done via the command line (`atomscan --help`). 

## Flags with an environment fallback

| Variable | Flag |
| --- | --- |
| `SCAN_HOPPER` | `--hopper`: `http://` or `https://` base URL(s), comma-separated. A value that cannot be a hopper address (no scheme, an unexpanded variable, a placeholder host) stops the run before it scans, as does a hopper that cannot be reached or refuses the token in `~/.tok/hopper`. `serve` checks only the spelling, so it can start while hopper is down. |
| `SCAN_UPLOAD` | Legacy Hopper URL list. Used when `--hopper` and `SCAN_HOPPER` are unset. |
| `SCAN_HOPPER_REPLICA` | `--hopper-replica` |
| `SCAN_FOLLOW` | `--follow` |
| `SCAN_DRIFT` | `--drift`: release-drift mode for PURL scans (`off`, the default, or `fast`, `balanced`, `slow`). |
| `SCAN_REGISTRY_MAP` | `--registry-map` |
| `SCAN_TOKEN` | An Atomdrift sign-in token, in place of `atomscan login`: how CI reaches the paid feeds and OpenHash with no saved sign-in. |
| `SCAN_LOCAL` | `--local`: never ask Atomdrift OpenHash, from a scan or `serve`; a configured hopper or LLM and rule updates still run. |
| `SCAN_FEED` | `--feed`: the rule feed for this run (`auto`, the default, or `zero-day`, `supporter`, `oss`). |
| `PORT` | Port for `serve` when `--bind` is not given (binds `0.0.0.0:$PORT`, e.g. Cloud Run). |
| `SCAN_BIND` | `--bind`: listen address for `serve`, when `--bind` and `PORT` are not given. |
| `SCAN_ALLOW_CIDR` | `--allow-cidr`: peer CIDR list (or `private`) for `serve`, when `--allow-cidr` is not given. |
| `SCAN_SERVER_TOKEN` | Bearer token for `serve`, in place of `--token-file`. Fails closed if set and empty. |

With Hopper configured, `atomscan drift` renews the scans of both artifacts.
When the ordinary scan admits an LLM review, its opinion is saved with that scan.
The drift rules and any differential LLM opinion are attached to the newer
artifact. The baseline keeps its previous drift opinions. For a release with
multiple files, Scan uploads each changed file that has a counterpart in the
older release. Test blinders and `--test-prompt` disable these uploads.

## LLM second opinion

| Variable | Meaning |
| --- | --- |
| `SCAN_LLM` | Endpoint list, when `--llm` is not given. |
| `SCAN_LLM_MODEL` | Model name for `SCAN_LLM`, when `--llm-model` is not given and the endpoint names none itself. |
| `SCAN_LLM_KEY` | Key for the first endpoint listed, whichever service it is, in place of its `~/.tok` file. It never goes to a different provider later in the list. |
| `SCAN_LLM_TIMEOUT_SECS` | Response timeout in seconds per attempt (default `60`). Set `0` to disable the response timeout. Connection and queue timeouts still apply. For positive values, the minimum is 30 seconds for hosted providers, 180 for `@high` or higher, and 300 for `drift` when any model specifies an effort level. |
| `SCAN_LLM_CONCURRENCY` | LLM calls in flight per process. Default: physical cores, 4–16. |
| `SCAN_LLM_BACKGROUND_CONCURRENCY` | Of those, how many work nobody waits on may hold. Default: a quarter, at least one. |
| `SCAN_LLM_SYSTEM_PROMPT_FILE` | Replace the built-in grading prompt with this file. Cached verdicts key on the prompt, so an override never replays built-in ones. |

## Host settings

| Variable | Meaning |
| --- | --- |
| `SCAN_MODELS_DIR` | Use the model bundle in this directory, and never update it. |
| `SCAN_NO_ANALYSIS_CACHE` | `1` disables every analysis cache in the stack (scan, cleave, filefacts, stng) while keeping compiled rules, for honest benchmarks. Nothing is read from or left for another run; a file the run holds several copies of is still analyzed once. |
| `SCAN_NO_UPDATE_CHECK` | `1` skips the once-a-day check for a newer release. |
| `SCAN_NO_UPLOAD` | `1` disables CLI result and artifact uploads; Hopper corpus lookups continue. |
| `CLEAVE_RAYON_THREADS` | Width of the analysis thread pool. Default: the physical core count; on x86-64 hosts with SMT, every logical CPU below 8 cores and half again the physical count from 8 up. |
| `CLEAVE_TRAITS_DIR` | Read traits from this directory instead of the installed ones (shared with cleave). |
| `RUST_LOG` | Log filter, e.g. `scan=debug`. |
| `DEBUG_HTTP` | `1` logs every HTTP exchange to the console, scan's and fletch's alike (OpenHash and hopper lookups, uploads, LLM calls, downloads, dependency fetches): method, URL, bytes sent and received, total and time-to-headers latency, and status. A URL's user name and password are never logged; its query is. |
| `MALLOC_CONF` | Not read for configuration; on FreeBSD, scan warns about an option known to break allocation. |
