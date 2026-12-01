# Atomdrift Scan JSON

The CLI writes JSON in two shapes, one record per scanned file:

| Format | What each record is |
| --- | --- |
| `--format json` | a decision: the object `/v1/analyze` answers with |
| `--format json-full` | the full result: the version 8 body scan uploads to hopper |

The server answers the same two: `/v1/analyze` returns the decision, and
`/v1/analyze?full=1` returns the full result.

## `--format json`: the decision

One JSON object per line, per file, whatever the verdict:

```json
{"decision":"block","purl":null,"path":"./pkg/evil.tgz","sha256":"ab12…","severity":"hostile",
 "fires_at":12,"reason":null,"findings":[{"id":"objectives/c2/backdoor::a","crit":5,"file":"package/install.js"}],
 "engine_version":"3.0.0","traits_version":"e9489","analyzed_at":"2026-11-12T15:00:00Z"}
```

| Field | Meaning |
| --- | --- |
| `decision` | `allow`, `block`, `unanalyzed` or `unavailable` |
| `severity` | `benign`, `suspicious`, `hostile` or `dual-use`; `null` when there is no verdict |
| `fires_at` | the tightest false-positive level at which the file grades hostile (see below) |
| `reason` | one sentence from the analysis: the LLM's own account of the artifact when one ran, whether or not the verdict followed it; a review does not replace it (its ruling is `label`) |
| `label` | a person's ruling on these exact bytes, when Uplink holds one: `good` (cleared), `bad` (confirmed malicious) or `dual-use` (legitimate, but capable of misuse); `null` otherwise. `dual-use` is its own `severity` and never a `block` |
| `findings` | at most three findings at crit 4 or 5, worst first; with `label`, they say why `fires_at` is what it is. An `intel/` finding is outside evidence no local rule produced: `intel/feed/…` a threat-feed citation, `intel/reference/…` a hostile dependency, URL or file the artifact points at or holds |
| `sha256`, `purl` | what the file is |
| `engine_version`, `analyzed_at` | which scan build produced it, and when |
| `traits_version` | the traits revision it was reached under, as a full commit; `null` when the answer names none, which a reader must treat as rules it cannot identify |
| `traits_at`, `feed` | when those traits were committed (RFC 3339) and the feed they came from (`oss`, `supporter`, `zero-day`): together, whether they are newer than a reader's own; `null` when not said |
| `schema` | the version of this shape, `2`; from here it rises only by adding fields or values, so a reader of an earlier one still reads it ([SERVER_API.md](SERVER_API.md#schema)) |

The fields are the server's ([SERVER_API.md](SERVER_API.md)), with those the
CLI adds: `path`, the file it was asked about; `source`, what answered for a
file the CLI did not analyze (`bloom` or `uplink`); and for `atomscan ps`,
`pids` and `deleted`.

The CLI decides by the class it graded the file at, which follows its own
`-l` exactly as the terminal does, so the JSON and the terminal agree. The
server reaches the same answer from `fires_at` and the caller's
`false_positive_budget`.

Files the CLI did not analyze still get a line:

| Case | `decision` | `source` | `reason` |
| --- | --- | --- | --- |
| known good to the bloom filters | `allow`, severity `benign` | `bloom` | `known good` |
| in neither filter set, fast mode | `unanalyzed` | `bloom` | why it was not analyzed |
| taken from the corpus (Atomdrift Uplink) | the corpus verdict at the CLI's level | `uplink` | the corpus's |
| analysis failed | `unavailable` | | the error |

A failed file still makes the process exit 3.

### `fires_at`

`fires_at` is a property of the file and the model, not of anyone's
setting: the lowest pool-adjusted false-positive level at which the model
flags the file as hostile. Levels are defined in
[INTEGRATION.md](INTEGRATION.md#set-the-false-positive-level).

- `fires_at` in the calibrated grid (`0..=25000` today; consumers should
  tolerate `50000`) → the lowest level at which the file fires. Lower
  means it fires under a stricter calibrated allowance: `lvl=2` fires at
  one FP plus an estimated additional 1/100M; `lvl=500` fires at one FP
  plus an estimated additional 499/100M. These are targets, not guarantees
  of future observed rates.
- `lvl == 25001` or `lvl == 25002` → off-grid trait-floor override
  markers (`grid_max + 1/2`) where Atomdrift Scan manually raised a model-clean
  result to suspicious because cleave found confident severe traits.
- `lvl == -1` (sentinel) → the file fires at **no** grid level. Nothing
  short of disabling the model would flag it — it is clean.
- `lvl == null` → a library caller supplied manual probability cutoffs, so
  no level table applies.

A file is **hostile** at level `N` when `fires_at <= N`, **suspicious** when
`fires_at <= min(grid_max, max(500, 100 × N))`, and **benign** otherwise.
`N` defaults to the model bundle's `default_severity_level` (`25` on current
bundles), so the default suspicious ceiling is L2500.

## `--format json-full`: the full result

The body scan uploads to hopper, written to stdout: JSON lines, a header,
one line per file, then one line per report. Several files scanned in one
run write one body each, each starting with its header. The types that
write it are in `src/engine/v8.rs`; in short:

- **Header:** `{"v":8,"scan":{"engine","ruleset","ruleset_at","feed","level","at"},"files":N}`.
  `ruleset` is the installed traits' full commit (cleave's own revision for a
  git checkout); `ruleset_at`, when it was committed, and `feed`, where it came
  from, are present only when the install says.
  An upload also names its `worker`, which hopper requires, and postdoc's
  adds `ms`, how long the analysis took.
- **File lines:** the scanned artifact first, then up to 256 of its members,
  the gravest first, and the containers on the way to them. Each carries
  `sha256`, `size`, `type`, its `verdict`, one object per juror (`ml`,
  `floor`, and on the artifact `llm`, and `uplink` when Uplink was asked:
  `class`, `fires_at`, `reason`, `label` (a review's label:
  `good`, `bad` or `dual-use`), `analyzed_at`, `engine`, `ruleset` (the
  rules it was reached under; equal to the header's, they are this run's)
  and `findings`), `ident` when the file claims an
  identity, `contents` for a container, `refs` on the artifact, and `report`,
  the sha256 of its report line. The artifact's `verdict` also says what the
  LLM gate decided of it, whether or not the LLM then ran: `llm_admission` is
  `required`, `optional` or `none` (not admitted), and absent when no gate ran
  (no `--llm` and no deferred pass). Hopper queues an admitted artifact no LLM
  has described to be described.
- **Report lines:** each file's cleave findings and facts, with nothing that
  says where the file sat; a source in another file is cited by its sha256.

A file with no analysis has no full result: a bloom, Uplink or failed file
gets its decision line instead, as in `--format json`. When the Uplink juror
moved an analyzed file's verdict, its full result shows where to
(`"by":"uplink"`), with the local jurors beside it.
The `uplink` juror is never uploaded, and an upload carries scan's own
verdict: hopper is Uplink's source. A reader tells the two apart by the
header's `"v":8` against a decision's `decision` key.

`--all-members` (hidden, for coverage tools) gives every member cleave listed
a line, analyzed or not, rather than the 256 an upload keeps: a member with no
`verdict` was listed and not analyzed. It needs `--format json-full`, and it
changes only what is written to stdout: an upload with `--hopper` is the same
with or without it.

## Render saved reports locally

**Experimental:** the `render` command and its candidate JSON formats may change.

`atomscan render report.json --format interpret` reads a saved cleave report
(or the `raw` report of a JSON line saved by an older scan) and uses the live primary-context budget and
annotation rewrite. It does not load models, analyze the original files, fetch
references, or update rules. `--format tiny` renders the payload view without
that budget or rewrite, and `terminal` renders cleave's terminal view; neither
synthesizes an ML verdict. Use `-` as
the input path to read one JSON document from stdin.

With `--llm` (and the usual `--llm-model`/`SCAN_LLM*` settings),
`render` sends the interpret render to the LLM with the live grading prompt and
prints `{"grade","model","reason"}` instead: the grade alone, with no ML
admission gate or blend, for checking that a saved report grades as its live
scan did. It queues at background priority.

For a byte-for-byte comparison, use:

```sh
atomscan render before.json --format interpret > before.txt
atomscan render after.json --format interpret > after.txt
diff -u before.txt after.txt
```

Rendered output goes to stdout, and warnings go to stderr. Run both inputs with the
same renderer build.

The reader accepts compact v9 or v8 reports and cleave's raw v3 snapshots
(`cleave --format snapshot SAMPLE -o before.json`); unknown schemas fail.
Reports store no context annotations: the renderer derives them from each
file's findings exactly as a live analysis does, so a saved report renders as
its analysis did.

The initial interpretation replay supports artifacts and their archive members.
Fetched subjects and registry sidecars additionally require saved dependency
verdicts and registry provenance, which the compact report does not fully carry;
those inputs are rejected rather than rendered with missing subjects.
