# Integrating with Atomdrift Scan

Atomdrift Scan reads a file and calls it **benign**, **suspicious**, or
**hostile**. For a given rules version, the answer is the same every time.
[Privacy and network behavior](privacy.md) lists the connections it makes,
and the flags that turn them off.

This guide is for wiring it into a pipeline: a registry gating uploads, a CI
check, an ingestion pipeline.

## Start in one minute

```bash
# install (Linux/macOS via Homebrew)
brew install atomdrift-project/tap/scan

# or build from source — needs Rust 1.97+
git clone https://github.com/atomdrift-project/scan.git && cd scan && make install

# scan a file, a directory, or an archive (archives unpack automatically)
atomscan suspicious_package.tar.gz
atomscan ./incoming/
```

A clean run prints a one-line summary and exits `0`. A finding is printed
inline and changes the exit code. For most integrations, that exit code is
the whole interface.

To refresh the models before a scan, add `-u` (a failed update is
non-fatal); the models also auto-refresh when the local ruleset is over
24h stale. Disable that automatic refresh with `--no-update`, and silence the
once-a-day update notice with `SCAN_NO_UPDATE_CHECK=1`.

## Choose a path

Start with the CLI; move to the server when volume demands it.

| Path         | Use when                                                  | Cost                                            | Reference                          |
| ------------ | -------------------------------------------------------- | ----------------------------------------------- | ---------------------------------- |
| **CLI**      | One-shot or batch, up to ~5 scans/min.                   | Reloads the model on every run.                 | `atomscan --help`                 |
| **HTTP server** | Sustained traffic past ~5 scans/min.                 | You run a long-lived process.                   | [SERVER_API.md](SERVER_API.md)     |
| **Rust library** | You are already in Rust and want in-process calls. | More setup, weaker API stability. See [Library](#library). | `cargo doc` — `scan::Analyzer` |

A registry gating uploads on ingest should start with the **CLI** and grow
into the **HTTP server**.

## Gate on the exit code

The CLI turns a verdict into an exit code, so a gate is one line:

```bash
atomscan ./package/ || echo "flagged — block this upload"
```

| Code | Meaning                                          |
| ---- | ------------------------------------------------ |
| `0`  | All clean.                                        |
| `1`  | At least one **hostile** file.                    |
| `2`  | At least one **suspicious** or reviewed **dual-use** file, none hostile. |
| `3`  | An error occurred, nothing hostile or suspicious. |
| `4`  | The rule set was incomplete — see below.          |
| `130`| Interrupted (Ctrl-C) before every file was analyzed. |
| `141`| Stdout closed before every file was analyzed, with nothing reached flagged. |

The most severe verdict wins: one hostile file in a tree returns `1` no
matter what else is in it. A typical policy blocks on `1`, sends `2` to a
human, and pages on `3`.

`4` means the YARA engine ran degraded: rule sources failed to compile, or
scanning was disabled mid-run after an engine panic. The scan finished, but
with fewer rules than the trait set defines, so a clean or merely suspicious
result proves nothing — the detection that would have fired may simply not
have been loaded. It outranks `2` and `3` for that reason, and `1` outranks
it in turn: a hostile verdict still stands, because missing rules can only
cost you detections, never invent one.

Treat `4` as "run it again", not as a verdict. Gate on it the way you gate on
a failed build rather than a flagged artifact, and do not let it fall into a
`>= 2` bucket that a policy reads as "suspicious, needs a human" — nobody can
review a scan that did not fully happen.

## Set the false-positive level

An FPR is a model calibration target, in false positives per 100 million
benign files. Lower values are stricter. This is a model-only target for
one file, not a guarantee for live traffic or the chance of flagging a
package because of a member, rule, review or external sighting.

```bash
atomscan ./pkg/                # use the bundle's recommendation, same as -5
atomscan -4 ./pkg/             # one step stricter (half the recommendation)
atomscan -9 ./pkg/             # the loosest preset, capped at 32767
atomscan --fpr 5000 ./pkg/     # exact target, independent of the model default
atomscan --fpr 0 ./pkg/        # fitted cut targeting 0.5 per 100 million
```

Presets `-0` through `-9` halve or double the default per step around `-5`
(`default_fpr * 2^(level - 5)`, rounded to a whole number, floored at 1 when
positive and capped at 32767). On a continuous-curve bundle, `--fpr 0` targets
0.5 per 100 million, half the FPR 1 target. Exact FPR accepts integers
from 0 to 32767 and is not rescaled. Use one preset or one exact budget.
Replace an old `-l N` or `--level N` invocation with `--fpr N` to keep
the same numeric budget. Legacy records without policy metadata use 25.

The chosen FPR grades the compact answer and display, without changing the
evidence the scan collects or its archived full JSON. API callers can set
the policy per request. See [Server API](SERVER_API.md#false-positive-rate).

## Output formats

`-f` is a global flag, so it comes before the path:

```bash
atomscan -f json ./pkg/       # NDJSON, one decision per file
atomscan -f json-full ./pkg/  # the full result per file, as uploaded to hopper
atomscan -f tiny ./pkg/    # compact text, built to feed a local LLM
atomscan ./pkg/            # default: human-readable terminal output
```

JSON gives you one line per file whatever the verdict: the same decision
`/v1/analyze` answers with. Read `decision` to act, `severity` for the grade
and `fires_at` for the level (`-1` means not flagged). `json-full` is the
whole result: every juror's opinion, the archive's members and each file's
findings. [JSON.md](JSON.md) describes both.

## A second opinion: `--llm`

`--llm` sends non-trivial samples to a **local** LLM and blends its
read into the verdict (kept in the full result's `llm` object). It talks to an
OpenAI-compatible endpoint at `http://localhost:8000/v1` by default. Nothing
leaves your network.

```bash
atomscan --llm ./pkg/
```

No model name is baked in. Unless you pin one with `--llm-model`, atomscan
asks the endpoint what it serves (`GET /v1/models`) and takes the largest
model listed — so whatever you started the server with is what gets used. If
the endpoint lists nothing, the scan stops with an error rather than guessing.

We recommend `Qwen/Qwen3.8-27B` under vLLM; a Qwen3-class model works well
generally, and ~9B is enough if that is what fits.

Point it elsewhere with `--llm` and `--llm-model`. `--llm openrouter`
uses `https://openrouter.ai/api/v1`; the key is `SCAN_LLM_KEY` or
`~/.tok/openrouter`, and `--llm-model` defaults to `openrouter/auto`, OpenRouter's
own router — nothing else from its billed catalog is ever guessed.

An endpoint that requires a bearer token is authenticated without any flag:
put the token in `~/.tok/llm` (mode 0600, first non-empty line) and atomscan
sends it on every request. `SCAN_LLM_KEY` overrides the file. `~/.tok/llm` is
never sent to OpenRouter, which takes `~/.tok/openrouter` or nothing. Without a token the
endpoint answers 401, which costs the second opinion but not the scan: the
verdict falls back to ML alone and the reason appears in the `llm` section.
A server running under a service account reads `~/.tok/llm` from that
account's home.

### Failing over between endpoints

Comma-separate `--llm` to name a chain, tried in order. For example, the
Atomdrift Uplink hosted endpoint with OpenRouter behind it:

```bash
atomscan --llm 'https://llm.example/v1,openrouter' ./project
```

The first endpoint that answers wins, so an outage on the first costs a retry
rather than the second opinion, and the billed public API is only reached when
the free one cannot answer — put the endpoint you would rather not pay for
last. Any refusal moves to the next: unreachable, timeout, 5xx, or a 4xx such
as the 401 from a host you hold no token for. The `llm` section names the model
that actually graded, not the one configured first.

Each link resolves independently. `--llm-model` pairs with `--llm`
positionally — a blank slot asks that endpoint what it serves, and a single
name (no comma) applies to the whole chain — and each takes its own key, so the
example above asks the Uplink endpoint what it serves, authenticating with `~/.tok/llm`, and
sends `openrouter/auto` to OpenRouter with `~/.tok/openrouter`; adding
`--llm-model ',qwen/qwen3.8-27b'` would pin that second slot instead. A link
that cannot be used (no key) is dropped with a warning while the rest carry on; only
when *nothing* is usable does the scan stop, and a lone endpoint with a
problem is still an error rather than a silent no-op. Which samples qualify is
not a flag: a sample is sent when ML flagged it at any calibrated level — the
model's own per-route cutoff — or when cleave surfaced a suspicious/hostile
finding, whichever comes first.

## Following references: `--follow` (experimental)

`--follow` retrieves references discovered inside the requested artifact,
analyzes them, and folds their results back into its verdict. Choose declared
manifest/lockfile dependencies (`dependencies`), packages and URLs named by
install/download commands (`references`), or third-party CI actions
(`ci-actions`, which also implies dependencies). A bare `--follow` and the
default select `dependencies,references`; `all` also includes CI actions.

`--follow-depth N` sets how many levels are followed, the same for every kind
of reference. `0` follows nothing; `1`, the default for a scan, fetches what
the scanned artifact references (its declared dependencies, the packages its code imports,
the URLs and packages its commands fetch) but nothing those payloads reference
in turn. Each further level follows one more step: `2` reaches a dependency's
own dependencies and a downloaded script's second stage, and a script that
pulls a loader that runs a `curl | bash` dropper needs `3` to be caught as one
chain. Each level multiplies the registry lookups and downloads. A service that
answers for other hosts (`atomscan serve`) defaults to `2`.

```bash
atomscan --follow=dependencies ./pkg/             # manifests and lockfiles only
atomscan --follow --follow-depth 3 ./pkg/          # dependencies and references, 3 levels
atomscan --follow=all --follow-depth 3 ./pkg/      # include CI actions too
```

This is the only analysis phase that makes additional network requests. Use
`--follow=none` for air-gapped or transparent-proxy gates that already know
which artifacts will be requested. Set the default per
deployment with `SCAN_FOLLOW` instead of the flag if that suits you better.

## Library

The in-process Rust API is the most direct path and the least stable. Until
1.0, minor releases may break it, so **pin a commit** of
`github.com/atomdrift-project/scan`. Start with `scan::Analyzer`: load it once
from a model bundle, then call `scan_bytes` or `scan_file`. Call
`scan::runtime::install_rayon_pool()` at startup, so analysis runs on a pool
with the deep stacks nested archives need. Results serialize to the same JSON
envelope as every other path.

## CI recipes

> **To be written**
>
> - A complete job for GitHub Actions, GitLab CI and Jenkins: install, cache
>   the rules between runs, scan, act on the exit status.
> - Signing a runner in with `SCAN_TOKEN`.
> - Failing only on what a change introduces
>   ([isomer-action](https://github.com/atomdrift-project/isomer-action)).
> - A pre-commit hook.
> - A container image, if one is published.

## Gate policies

> **To be written**
>
> - A policy table by pipeline type: which exit status blocks, which warns,
>   which retries.
> - A recommended level for each: pull-request check, release gate, registry
>   upload, triage queue.
> - Handling a suspicious result without blocking the team.
> - Recording an accepted finding, so it does not block again.

## Reproducible gates

> **To be written**
>
> - Pinning the atomscan version and the rules version.
> - A fixed network boundary: which flags, and what each costs in detection.
> - Storing `atomscan version` output and the JSON report with the build.

## Sizing

> **To be written**
>
> - Measured scans per minute for the CLI and the server on reference
>   hardware.
> - When to move from the CLI to the server, with numbers.
> - Memory and disk needed by a runner.

## Other output formats

> **To be written**
>
> - Mapping the JSON decision to SARIF or to a code-scanning dashboard, or a
>   plain statement that this is not supported.
> - Sending results to a SIEM.
