# CI and automation

Want to stop a bad package from reaching your build? [Install atomscan](getting-started.md#install)
and make this the last command in your CI step.

```sh
atomscan .
```

The step fails if atomscan finds a hostile, suspicious, or dual-use file
or encounters a scan error.

## Gate on the exit code

For a completed scan, the first matching row wins. One hostile file in a
tree of thousands is enough to return `1`.

| Exit | What happened | Suggested action |
| --- | --- | --- |
| `1` | Hostile file found | Block the build. |
| `4` | Some YARA rules failed to load or run | Fix the rule error and rescan. |
| `2` | Suspicious or dual-use file found | [Review the finding](results.md#when-a-file-is-flagged). |
| `3` | A file couldn't be scanned | Check stderr and retry. |
| `0` | Clean scan | Carry on. |

An interrupted scan (`130`) or closed output pipe (`141`) can leave files unchecked.
If the `--llm` endpoint can't be used, atomscan exits `69` without scanning anything.
Any other startup failure can also exit `1`. Check stderr before calling it malware.

`atomscan drift` and scans with `--drift` use [different codes](packages.md#exit-codes),
which tell a new finding from one the last release already had.

Need a report? Run `atomscan -f json ./project > scan.jsonl`. Redirecting to a file
preserves the exit code. Piping straight into `jq` can hide it.
See [JSON output](JSON.md) for per-file decisions.

## Choose a sensitivity level

Start with `-5`, the model's recommendation. Turn it up to flag more files
or down to get fewer false positives.

```sh
atomscan -4 ./package
atomscan -9 ./package
```

Each step up doubles the target false-positive rate. Each step down halves it.
The default moves with the model. For a fixed target across releases, use
`--fpr N` instead of `-0` through `-9`.

`--fpr 500` targets 500 false positives per 100 million benign files.
The range is 0–32767. The strictest setting, `--fpr 0`, targets 0.5 per
100 million. Each file in an archive counts separately.
[See how one file scores](JSON.md#reading-fires_at).

## CI recipes

Both jobs install the release binary and [optional unpackers](FAQ.md#do-i-need-7-zip-upx-or-innoextract).
For a paid feed, expose a CI secret as [`SCAN_TOKEN`](env_vars.md) in the scan step.

### GitHub Actions

Save as `.github/workflows/atomscan.yml`.

```yaml
name: atomscan
on: [pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - run: |
          sudo apt-get update -qq
          sudo apt-get install -y upx-ucl 7zip innoextract
          curl -fsSL https://install.atomdrift.org/scan.sh |
            sh -s -- --method binary --dir "$HOME/.local/bin" --no-tools
          "$HOME/.local/bin/atomscan" .
```

### GitLab CI

Add this job to `.gitlab-ci.yml`.

```yaml
atomscan:
  image: ubuntu:24.04
  script:
    - apt-get update -qq
    - apt-get install -y curl ca-certificates upx-ucl 7zip innoextract
    - curl -fsSL https://install.atomdrift.org/scan.sh | sh -s -- --method binary --dir /usr/local/bin --no-tools
    - atomscan .
```

## Beyond CI

For a steady stream of uploads, the [HTTP server](SERVER_API.md) keeps the
models in memory. In Rust, pin a commit and reuse `scan::Analyzer` across
calls to `scan_file` or `scan_bytes`. Call `scan::runtime::install_rayon_pool()`
at startup so nested archives have enough stack space.
