# Atomdrift Scan

[![Latest release](https://img.shields.io/github/v/release/atomdrift-project/scan)](https://github.com/atomdrift-project/scan/releases/latest)
[![License](https://img.shields.io/github/license/atomdrift-project/scan)](LICENSE)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://slsa.dev)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/atomdrift-project/scan/badge)](https://scorecard.dev/viewer/?uri=github.com/atomdrift-project/scan)

Atomdrift Scan is a ML-based malware scanner designed to detect 0-day attacks against the software supply-chain, supporting 100+ file formats: from C to Lua to NPM to ELF. As of Dec 2, 2026 - it detects ~90% of zero-day attacks (30%+ more than any other scanner, commercial or OSS). 

Rather than waiting for someone to report a sample Atomdrift Scan judges never-before-seen code by what it does. It's model data is powered by an intensive reinforcement-learning system, which ensures that detection gets better every day. AS is designed to be fast, embeddable, and determistic, and can operate against files, URLs, PURLs, or processes, even in an air-gapped environment.

<p align="center">
  <img src="media/screenshot.png" alt="Atomdrift Scan terminal output" width="760">
</p>

How does Atomdrift get such great results? First, it covers more ground than any other scanner:

- Ensemble ML models for 100+ file formats: from C source to ELF to PDF
- Integrated AST analysis using [tree-sitter](https://tree-sitter.github.io/)
- Automated binary reverse engineering via [binform](https://github.com/atomdrift-project/binform)
- Automatic rule and hash updates for fast local execution
- (optional) OpenHash support for Cloud-based confirmation of suspicious samples
- (optional) local or Cloud-based LLM support as a second opinion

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
atomscan ./project
atomscan release.tgz

# Fetch a package from its registry and scan it.
atomscan purl npm/left-pad@1.3.0

# Fetch and scan a URL.
atomscan url https://example.com/download

# JSON output for programmatic access
atomscan -f json ./project
```

Exit codes make CI integration trivial:

- `0`: all samples are benign
- `1`: hostile sample detected
- `2`: suspicious or dual-use sample detected
- `3`: analysis error
- `4`: incomplete rule set

## How it works

![Diagram](media/diagram.png "Atomdrift Scan Diagram")

1. [stng](https://github.com/atomdrift-project/stng) extracts content, even if obfuscated
2. [cleave](https://github.com/atomdrift-project/cleave) unpacks containers and extracts capabilities
3. The report is converted into a standardized feature vector, standardized across file types.
4. LightGBM model ensembles (the [azoth](https://github.com/atomdrift-project/azoth) model bundle) score the sample.
5. If suspicious, sample is verified checked against [OpenHash](https://sha256.is) unless `--local` is passed.
 
## Tune the false-positive level

Use `-l` to choose a pool-adjusted false-positive level:

- `-l0`: zero observed calibration FPs; the strictest setting.
- `-l1`: one FP in the benign calibration pool.
- `-l25`: the default; one FP plus an estimated additional 24 per 100 million
  benign files (approximately “one plus 25 per 100 million”).

Levels are calibration targets measured on a benign pool, not guaranteed
future rates. The full definition is in the
[integration guide](docs/INTEGRATION.md#set-the-false-positive-level).

### Optional local LLM (interpretation)

For additional analysis, users can provide access to an LLM via the `--llm` flag, which adds:

* A large-language model text interpretation of the results
* Steering of edge cases based on agreement/disagreement with the ML model (up to 33%)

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

Contributions are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md).
