# Atomdrift Scan JSON

Use `-f json` to decide what to do with a file. Use `-f json-full` to dig
into the evidence. Both write newline-delimited JSON to stdout.

## `--format json`: the decision

One object per file, even if atomscan skipped it or couldn't scan it.
Here's a closer look at [our test script](getting-started.md#see-a-detection).

```sh
atomscan -f json test.sh | jq -c '{decision, severity, fires_at, cutoff}'
```

```json
{"decision":"allow","severity":"suspicious","fires_at":1068,"cutoff":500}
```

**Why allow a suspicious file?** Only hostile files get `block`.
To catch suspicious and dual-use files in CI, check `severity` or the
[exit code](INTEGRATION.md#gate-on-the-exit-code). This scan exited `2`.

| Field | Meaning |
| --- | --- |
| `decision` | `allow`, `block`, `unanalyzed` (no verdict yet), or `unavailable` (couldn't get one) |
| `severity` | `benign`, `suspicious`, `hostile`, `dual-use`, or `null` without a verdict |
| `sha256`, `purl`, `url` | File digest, package URL, or download URL, when known |
| `fires_at`, `cutoff` | The file's firing threshold and the model's recommended setting. [See below](#reading-fires_at). |
| `likelihood` | Estimated likelihood of hostility from 0 to 1, when available |
| `label` | A reviewer's ruling on these bytes (`good`, `bad`, `dual-use`), or `null` |
| `reason` | A short explanation or error, when available |
| `warning` | Present only when something the answer wanted was missing, such as `OpenHash not consulted: HTTP 503 Service Unavailable`. The decision still stands on everything else. |
| `findings` | The strongest evidence, most severe first |
| `engine_version`, `traits_version` | Scanner build and rules commit |
| `ingested_at`, `analyzed_at`, `traits_at` | First seen, analyzed, and rules committed (RFC 3339) |
| `drift` | Present when `--drift` ran on the package: `previous`, `source` (`stored` or `local`), `steered`, `verdict` (what the release added), `existing_verdict` (what was already there), and any `was_dual_use`/`traits`/`heuristic`/`ml`/`llm`/`reason`. The two verdicts decide the [exit code](packages.md#exit-codes). |
| `schema` | Decision format version, currently `4` |

The [server](SERVER_API.md) uses the same fields. Results from OpenHash add
`source` (`openhash`). The CLI adds `path` and, for results from local filters,
a `source` of `bloom`.
`atomscan ps` also reports `pids` and whether the binary was `deleted`.

### Reading `fires_at`

For values from 0 to 32767, lower means stronger evidence. Our example turns
hostile at `--fpr 1068`. At this model's [default setting](INTEGRATION.md#choose-a-sensitivity-level)
of 500, it's suspicious. A value of `-1` means it never fires. `null` means
there's no numeric threshold. A dual-use ruling always allows the file.

### Reading `findings`

Each finding has an `id` and a `crit` score (3 notable, 4 suspicious, 5 hostile).
A rule can include a description (`desc`), archive path (`file`), byte offset
(`off`), and 1-based `line`. Nested paths use `!!` between archives.

- `intel/feed/…` cites threat feeds. `feeds` counts independent sources.
- `intel/ref/…` points to a dependency, command, URL, or archive member.
  Look for `pkg` or `url`, plus `sha256` and `fires_at` when known.

## `--format json-full`: the full result

```sh
atomscan -f json-full app.tgz > report.jsonl
```

Each analyzed artifact starts a new report. Read the lines in order.

| Line | What to look for |
| --- | --- |
| Header | `"v":8`, scan metadata in `scan`, and the number of file lines in `files` |
| Files | The artifact first, then archive members. Each has `sha256`, `size`, and `type`. |
| Reports | Findings and facts. A file's `report` is the SHA-256 of its report line. |

Read `verdict` for the outcome and `ml`, `floor`, `llm`, or `openhash` for the
evidence behind it. `contents` lists archive members. By default, atomscan keeps
up to 256 members for their findings, plus their parent containers.
If OpenHash couldn't be reached, the artifact's line has a `warning` instead of `openhash`.
`refs` lists dependencies, commands, and URLs. A `sha256` means atomscan fetched the reference.

For a scored file, `floor.class` shows the heuristic judgment even when ML
agrees or scores higher. The existing hostile rules take priority. Otherwise
one hostile trait or two suspicious traits on a file warrant a suspicious
reading. A file below both thresholds reads benign. In standalone scans, `review`
and `clear` leave the verdict unchanged.

[Artifact grading](grading.md) blends the file and drift evidence into
`verdict.class`. A comparison can carry `drift_traits`,
`drift_heuristic`, `drift_llm`, and `drift_ml` opinions. `drift_traits` is what
cleave's diff rules found, and `drift_heuristic` is the built-in heuristic.
A judge's `class` is its own verdict.
The optional `drift_llm.corroborated` flag informs the combined verdict.
`drift_ml` scores the added and changed content with the file model and shares
the same baseline and patch identifiers as the other drift judges. It steers
`verdict` incrementally only when isolating the changes outranks the
whole-artifact file model, so the file model is never double-counted. For a
`pe` artifact, `scanners.clamav` can vote even without a comparison.
When that vote changes the result, `verdict.by` reads `clamav`.
A `review` can second a hostile vote. Read `verdict.class` and
`verdict.fires_at` for the result and `verdict.by` for attribution.
The individual readings keep their own levels.

Changing sensitivity only regrades the compact decision. `json-full` reuses a
recent full result when it has one and otherwise analyzes the file, even if
OpenHash already has a verdict. When you scan a directory, files that local filters
recognize as good still get a single `decision` line. Use `--mode slow` to analyze those too.

## Render saved reports locally

`atomscan render report.jsonl -f interpret` previews the [LLM input](LLM.md)
from a saved report. Give it a `-f json-full` / OpenHash `?full=1` v8 NDJSON
result, a compact v8 or v9 cleave report, or a raw v3 snapshot.

This command is experimental. Add `--llm` to send the preview to your
configured model and get its grade, model name, and reason.
