# Atomdrift Scan

[![Latest release](https://img.shields.io/github/v/release/atomdrift-project/scan)](https://github.com/atomdrift-project/scan/releases/latest)
[![License](https://img.shields.io/github/license/atomdrift-project/scan)](LICENSE)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://slsa.dev)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/atomdrift-project/scan/badge)](https://scorecard.dev/viewer/?uri=github.com/atomdrift-project/scan)

Atomdrift Scan is a ML-based malware scanner designed to detect 0-day attacks against the software supply-chain, supporting 170+ file formats: from C to Lua to NPM to ELF. As of December 2026 - it detects [95% of zero-day attacks](https://atomdrift.org/compare/) (20%+ more than any other scanner, commercial or OSS). It's designed to be used by everyone from end-users to software and security engineers.

<p align="center">
  <img src="docs/media/screenshot.png" alt="Atomdrift Scan terminal output" width="760">
</p>

This tool takes a unique approach that allows it to detect malware no matter the file type:

- We first break down a file into behavioral atoms using [cleave](https://github.com/atomdrift-project/cleave) and a database of 200,000+ deterministic rules.
- These atoms are assembled into a molecule compound based on detected behaviors
- We match these behaviors against previous malware observations using LightGBM ensembles (file type, file group, general)
- We constantly monitor threat feeds for new attacks; and use a reinforcement learning system to improve our rules if new samples are inadequately detected.
- We optionally use local LLM's as a 4th opinion (after heuristics, ML, and threat feeds)

Atomdrift Scan is designed to be fast, embeddable, and deterministic, and can operate against files, URLs, PURLs, or processes, even in an air-gapped environment!

We have a [speedy 5-question survey](https://atomdrift.org/survey) to learn how
& why you are using Atomdrift, and what improvements we should make. We would
love to hear from you! 🙏

## Install

For UNIX-based users (macOS, Linux, BSD, illumos, Android):

```bash
curl -fsSL https://install.atomdrift.org/scan.sh | sh
```

Windows:

```powershell
irm https://install.atomdrift.org/scan.ps1 | iex
```

Or, if you have [Rust](https://rust-lang.org/) installed and 15 minutes to spare, build it from source:

```shell
make install
```

## Usage

```bash
# Scan a file, directory, or archive recursively:
atomscan ~/Downloads

# Fetch a package from its registry and scan it.
atomscan purl npm/left-pad@1.3.0

# Fetch and scan a URL.
atomscan url https://example.com/download

# Judge what a release added to the one before it (experimental).
atomscan drift npm/left-pad@1.3.0

# JSON output for programmatic access
atomscan -f json /bin/ls
```

Exit codes make CI integration trivial:

- `0`: all samples are benign
- `1`: hostile sample detected
- `2`: suspicious or dual-use sample detected
- `3`+: analysis error

`atomscan drift` has [its own codes](docs/packages.md#exit-codes), so a pipeline can
fail only on what a release added.

## How it works

![Diagram](docs/media/diagram.png "Atomdrift Scan Diagram")

1. [stng](https://github.com/atomdrift-project/stng) extracts content, even if obfuscated
2. [cleave](https://github.com/atomdrift-project/cleave) unpacks containers and extracts capabilities
3. The report is converted into a standardized feature vector, standardized across file types.
4. LightGBM model ensembles (the [azoth](https://github.com/atomdrift-project/azoth) model bundle) score the sample.
5. If suspicious, sample is verified checked against [OpenHash](https://sha256.is) unless `--local` is passed.
 
## False-Positive Sensitivity

We offer two ways to tune the scanner: a gzip-style sensitivity level (`-0` through `-9`), or a false-positive-rate level (`--fpr N`).

The default sensitivity level is 5, calibrated as of December 2026 to 1161 false positives per 100M files (0.001161%); though our goal is far fewer. For more info, see [Choose a sensitivity level](docs/INTEGRATION.md#choose-a-sensitivity-level) and [LEVELS.md](https://github.com/atomdrift-project/azoth/blob/main/LEVELS.md) for how the models are calibrated.

### Optional LLM (interpretation)

For an additional opinion, users can provide access to an LLM via the `--llm` flag, which adds interpretation of results, and edge-case steering. It can be a local server or, with your own API key, `--llm=claude`, `gemini`, `openai` or `openrouter`. See [LLM support](docs/LLM.md).

## Documentation

Start at the [documentation index](docs/README.md).

- [Getting started](docs/getting-started.md) — install, first scan, common
  commands
- [Docker and Podman](docs/containers.md), [Kubernetes](docs/kubernetes.md),
  and [Cloud Run](docs/cloud-run.md)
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
- [FAQ](docs/FAQ.md)

## Related projects

- [cleave](https://github.com/atomdrift-project/cleave) — capability extraction
  and static analysis
- [azoth](https://github.com/atomdrift-project/azoth) — the trained model
  bundle: weights, thresholds, and feature specification
- [hopper](https://github.com/atomdrift-project/hopper) — the sample store and
  work queue scan can upload results to
- [OpenHash](https://sha256.is/) — online sample corpus

## License

Atomdrift Scan is available under the [Apache License 2.0](LICENSE).

## Contributing

Contributions are welcome - see [CONTRIBUTING.md](.github/CONTRIBUTING.md)!
