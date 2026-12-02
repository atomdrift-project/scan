# Atomdrift Scan

[![Latest release](https://img.shields.io/github/v/release/atomdrift-project/scan)](https://github.com/atomdrift-project/scan/releases/latest)
[![License](https://img.shields.io/github/license/atomdrift-project/scan)](LICENSE)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://slsa.dev)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/atomdrift-project/scan/badge)](https://scorecard.dev/viewer/?uri=github.com/atomdrift-project/scan)

Atomdrift Scan is a modern ML-based malware scanner designed to detect 0-day attacks against the software supply-chain. 

It's designed to be fast, flexible, and embeddable in any workflow or security tool you have in mind, and can operate against files, archives, URLs, PURLs, or processes. For a given rules version, a verdict is deterministic.

Rather than waiting for someone to report a sample and publish its signature or hash, Atomdrift Scan judges never-before-seen code by what it does. See [how it compares](https://atomdrift.org/compare/) with other scanners.

<p align="center">
  <img src="media/screenshot.png" alt="Atomdrift Scan terminal output" width="760">
</p>

How does Atomdrift get such great results? First, it covers more ground than any other scanner:

- 100+ supported file formats: from C source to ELF to PDF
- Detection rules covering malware on every platform from AIX to iOS to Windows
- Millions of hashes of known-good and known-bad files, including the NSRL allowlist
- Integrated AST analysis using [tree-sitter](https://tree-sitter.github.io/)
- Automated binary reverse engineering via [binform](https://github.com/atomdrift-project/binform)

Most importantly, the rules are refreshed continuously from new samples and threat research, and `atomscan` picks up new rules every day.

## Install

If you are on a UNIX-flavored host (macOS, Linux, BSD, illumos, Android):

```bash
curl -fsSL https://install.atomdrift.org/scan.sh | sh
```

If you are on Windows:

```powershell
irm https://install.atomdrift.org/scan.ps1 | iex
```

To check a download yourself instead, fetch an archive, `SHA256SUMS` and
`SHA256SUMS.sigstore.json` from the
[releases page](https://github.com/atomdrift-project/scan/releases), then:

```bash
# Provenance: these exact bytes were built by this repository's release workflow.
gh attestation verify atomscan-<version>-<target>.tar.gz --repo atomdrift-project/scan

# SLSA Build Level 3 provenance, with slsa-verifier and atomscan.intoto.jsonl
# from the same release.
slsa-verifier verify-artifact atomscan-<version>-<target>.tar.gz \
  --provenance-path atomscan.intoto.jsonl \
  --source-uri github.com/atomdrift-project/scan --source-tag v<version>

# Or, without gh: verify the signed checksum list, then the archive against it.
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/atomdrift-project/scan/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c SHA256SUMS
```

Or, if you have [Rust](https://rust-lang.org/) installed and just want to build it from source:

```shell
make install
```

If deeper binary analysis is required, you should also install
[7-Zip](https://7-zip.org/), [upx](https://upx.github.io/), and [innoextract](https://github.com/dscharrer/innoextract).

On Windows, using winget:

```powershell
winget install --exact --id 7zip.7zip
winget install --exact --id UPX.UPX
winget install --exact --id dscharrer.innoextract
```

On Unix-like systems, install upstream 7-Zip (`brew install sevenzip`, `apt install 7zip`) rather than `p7zip` — its `7z` cannot read APFS, so `.dmg` contents go unscanned.

## Usage

```bash
# Scan a file, directory, or archive recursively:
atomscan ./project
atomscan release.tgz

# Fetch a package from its registry and scan it.
atomscan purl npm/left-pad@1.3.0

# Fetch and scan a URL.
atomscan url https://example.com/download

# EXPERIMENTAL: Scan running process executables, or triage the wider host
atomscan ps
atomscan sys

# JSON output for programmatic access
atomscan -f json ./project
```

Exit codes make CI integration trivial:

- `0`: all samples are benign
- `1`: hostile sample detected
- `2`: suspicious sample detected, or one a review ruled dual-use
- `3`: analysis error
- `4`: the rule set was incomplete — the scan ran with fewer rules than the
  trait set defines, so anything short of hostile proves nothing. Re-run it.
- `130`: interrupted (Ctrl-C) before every file was analyzed
- `141`: stdout closed (`| head`) before every file was analyzed and nothing reached was flagged

## How it works

![Diagram](media/diagram.png "Atomdrift Scan Diagram")

1. [stng](https://github.com/atomdrift-project/stng) extracts content, even if obfuscated
2. [cleave](https://github.com/atomdrift-project/cleave) unpacks containers and extracts capabilities
3. The report is converted into a standardized feature vector, standardized across file types.
4. LightGBM model ensembles (the [azoth](https://github.com/atomdrift-project/azoth) model bundle) score the sample.

### Networking and privacy

atomscan will never send telemetry data. It will however reach out to the Internet for 4 reasons:

- **rule updates**: every 24h; disable with `--no-update`
- **release check**: once a day, to say a newer atomscan exists; disable with `SCAN_NO_UPDATE_CHECK=1`
- **following discovered references**: to detect if a benign package depends on or downloads a compromised payload. Set `--follow=none` to analyze only the requested artifact.
- **Atomdrift Uplink lookups**: to skip analyzing what the service has already judged. A scan asks `api.atomdrift.org` about the SHA-256 of each local file of 1 MiB or more that the known-good filters do not vouch for (while the rest of the tree is analyzed, so asking costs no time), each known-bad, sighted, suspicious or hostile file, each file a suspicious or hostile rule fired on, and each downloaded dependency, and about the PURLs of packages on mainstream public registries. An answer reached under the installed traits, or newer ones, stands in for the analysis; any other is weighed after it, and may raise the local verdict but not lower it. Three answers do lower it: a review that cleared the file; the service's known-good filters, which count as this machine's own do (no two hostile rules contesting it); and a lower analysis of the same bytes, where no suspicious or hostile rule fired here and the local verdict is a model's number alone. A card's stamp shows what the service did: `✓` confirmed, `↑` raised, `↓` lowered; a file lowered from hostile to benign prints as one line. A run that uploads to a hopper analyzes every file and uploads its own verdict; there an answer under newer traits is weighed too, and may lower the verdict shown. No account is needed and nothing identifying is sent: never a path, a file name, a URL or a file's contents. Off when the traits are a git checkout.

Two flags keep a scan to itself. `--local` (or `SCAN_LOCAL=1`) keeps analysis on this machine: no Uplink lookups, and no files sent to a hopper or to an LLM other than one on this machine, whatever else is configured. Rules and models still update, and following references still fetches what they name. It is also the reproducible mode. `--offline` makes no network connection at all, which implies `--local`; the rules and models must already be installed.

Downloaded dependencies are analyzed under the current rules unless a local
analysis report or a matching-analyzer corpus verdict can be reused. A recent
clean verdict from another analyzer does not replace analysis of downloaded
bytes. Package-coordinate lookups may still use that recent clean verdict to
avoid downloading an already-known dependency.

## Tune the false-positive level

Use `-l` to choose a pool-adjusted false-positive level:

- `-l0`: zero observed calibration FPs; the strictest setting.
- `-l1`: one FP in the benign calibration pool.
- `-l25`: the default; one FP plus an estimated additional 24 per 100 million
  benign files (approximately “one plus 25 per 100 million”).
- `-l1000`: one FP plus an estimated additional 999 per 100 million benign files.

Levels are calibration targets measured on a benign pool, not guaranteed
future rates. The full definition is in the
[integration guide](docs/INTEGRATION.md#set-the-false-positive-level).

### Optional local LLM (interpretation)

For additional interpretation, users can provide access to an LLM via the `--llm` flag. This flag serves two purposes:

* Provides a large-language model text interpretation of the results
* Steer edge cases based on agreement/disagreement with the ML model (up to 33%)

By default, atomscan sends the interpreted evidence (not the original file) to `http://localhost:8000/v1` - to be used with a local service like Ollama or vLLM; but it can also be setup to use a remote service like Claude, ChatGPT, or DeepSeek.

No model is hardcoded: unless you pass `--llm-model`, atomscan asks the endpoint which models it serves and uses the largest one it lists. We recommend serving `Qwen/Qwen3.8-27B`.

If the endpoint requires a bearer token, put it in `~/.tok/llm` (mode 0600) and atomscan sends it automatically; `SCAN_LLM_KEY` overrides that file.

`--llm` also takes a comma-separated failover chain, tried in order — `--llm 'https://llm.example/v1,openrouter'` grades on your own endpoint and reaches for the billed one only when it cannot answer.

```bash
atomscan --llm ./project
atomscan --llm http://model-host:8000/v1 --llm-model my-model ./project
atomscan --llm openrouter --llm-model qwen/qwen3.8-27b ./project
```

`--llm openrouter` talks to `https://openrouter.ai/api/v1`. The key comes from `SCAN_LLM_KEY` or `~/.tok/openrouter` (first non-empty line). `--llm-model` defaults to `openrouter/auto` (OpenRouter's own auto-router) if omitted — the rest of the catalog is not auto-selected.

## Coverage

The scanner recognizes more than 100 file and container types. Representative
coverage includes:

| Category | Formats |
| --- | --- |
| **Binaries and bytecode** | Mach-O, ELF, PE, WebAssembly, Android DEX, Java `.class`, Python `.pyc`, BEAM |
| **Source** | Python, JavaScript, TypeScript, Go, Rust, Java, C, C++, C#, Ruby, PHP, Perl, Lua, Swift, Objective-C, Kotlin, Scala, Groovy, Zig, Elixir, Clojure, Shell, PowerShell, Batch, VBScript, AppleScript, JCL |
| **Build, manifest, and lock files** | package.json, package-lock.json, Cargo.toml, Cargo.lock, pyproject.toml, requirements.txt, Poetry, Pipenv, Composer, Yarn, pnpm, Go modules, binding.gyp, GitHub Actions, systemd units, Makefile, Dockerfile |
| **Archives and disk images** | ZIP, TAR, gzip, bzip2, XZ, zstd, 7-Zip, RAR, CAB, ASAR, DMG, ISO |
| **Packages and containers** | deb, rpm, APK, npm, wheel, egg, sdist, gem, crate, conda, NuGet, IPA, CRX, XPI, VSIX, OCI/Docker images, FreeBSD, Arch, Void, and Gentoo packages |
| **Documents and data** | OLE2, OOXML, OpenDocument, PDF, RTF, Markdown, HTML, XML, SVG, plist, JPEG, PNG, LNK, CHM, Python pickle |

The rule set includes platform-specific behaviors for Linux, macOS, Windows,
Android, iOS, the BSDs, AIX, Solaris, QNX, z/OS, ESXi, OpenWrt, VxWorks,
RouterOS, FortiOS, PAN-OS, IOS-XE, Junos, NetScaler, and Ivanti appliances.

Release binaries are published for Linux (x86_64, arm64, LoongArch, POWER,
RISC-V and s390x; glibc and musl), macOS (arm64 and x86_64), Windows
(x86_64), FreeBSD (x86_64) and illumos (x86_64). Other BSDs are built on a
best-effort basis. Test depth varies by target; see the
[build workflow](.github/workflows/build.yml) for the current matrix.

## Rule feeds

Scan's rules come from one of three feeds. They carry the same rules and
differ only in how long a ruleset waits after it passes QA: `oss` (up to 8
days, no account), `supporter` (72 hours, an Atomdrift Early Supporter plan),
and `zero-day` (no delay, a Business or Critical plan).

```bash
atomscan login                       # sign this computer in to Atomdrift
atomscan --feed=supporter fs ~/src   # insist on one feed for this run
```

`--feed` defaults to `auto`: the best feed your plan opens, or `oss` when this
computer is not signed in. A named feed is insisted on: without a sign-in it
shows a link to approve this computer at the Atomdrift console, which takes
care of the subscription, and one your plan does not include stops the run.
`SCAN_FEED` sets it from the environment. The sign-in is shared with cleave
and hood, and CI can supply a token with `SCAN_TOKEN` instead.
`atomscan version` shows the feed in use.

## NSRL Modern allowlist

`atomscan rules update` installs the NSRL Modern allowlist as its own Bloom
bundle, versioned separately from the daily known-good/known-bad filters. The
first download is about 512 MiB; after that, the daily rules check downloads
filter bytes only when the NSRL manifest changes.

An NSRL SHA-256 hit is an additional good signal. A bad, sighted-hostile,
sighted-suspicious, or conflicted match in Scan's primary bundle always takes
precedence. The primary SHA-256 revocation filter must be loaded before NSRL
can permit skipping. When both PURL and digest are supplied, each key still
needs a good match. Slow mode continues to analyze all inputs.

`atomscan version` reports NSRL separately, and NSRL content changes invalidate cached analysis verdicts.

## Documentation

Start at the [documentation index](docs/README.md).

- [Getting started](docs/getting-started.md) — install, first scan, common
  commands
- [Understanding results](docs/results.md) — what a verdict means, and what to
  do when a file is flagged
- [Scanning packages and dependencies](docs/packages.md) — `purl`, `url` and
  `--follow`
- [CI and automation](docs/INTEGRATION.md) — CLI, server, library, exit codes,
  and deployment choices
- [Privacy and network behavior](docs/privacy.md) — every connection, and how
  to turn it off
- [How it works](docs/how-it-works.md) — the pipeline, reproducibility, and
  the limits
- [Fixing a wrong verdict](docs/wrong-verdicts.md) — report or fix a false
  positive or a miss
- [FAQ](docs/faq.md)

Reference:

- [JSON report schema](docs/JSON.md) — machine-readable output fields
- [Server API](docs/SERVER_API.md) — long-running HTTP service
- [Environment variables](docs/ENVIRONMENT.md) — the few settings read from the
  environment
- [Dependency storage design](docs/design/dependencies.md) — a proposal, not yet
  implemented, for storing fetched dependencies as independent artifacts

## Related projects

- [cleave](https://github.com/atomdrift-project/cleave) — capability extraction
  and static analysis
- [azoth](https://github.com/atomdrift-project/azoth) — the trained model
  bundle: weights, thresholds, and feature specification
- [hopper](https://github.com/atomdrift-project/hopper) — the sample store and
  work queue scan can upload results to
- [Atomdrift Lab](https://lab.atomdrift.org/) — free sample analysis

## License

Atomdrift Scan is available under the [Apache License 2.0](LICENSE).

Release binaries also bundle third-party code under its own licenses. That
includes UnRAR (compiled in through the `unrar-ng-sys` crate), which is
distributed under the UnRAR license: its source may be used to handle RAR
archives, but not to develop a RAR-compatible archiver or to re-create the RAR
compression algorithm.

## Contributing

Contributions are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) covers the
toolchain, `make lint` and `make test`. Report security issues as described in
[SECURITY.md](SECURITY.md).
