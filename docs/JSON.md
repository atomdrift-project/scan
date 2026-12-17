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
 "fires_at":12,"cutoff":6000,"likelihood":0.99,"reason":null,
 "findings":[{"id":"objectives/c2/backdoor::a","crit":5,"file":"package/install.js"}],
 "engine_version":"3.0.0","traits_version":"e9489","analyzed_at":"2026-11-12T15:00:00Z",
 "ingested_at":"2026-11-12T15:00:00Z","schema":4}
```

| Field | Meaning |
| --- | --- |
| `decision` | `allow`, `block`, `unanalyzed` or `unavailable` |
| `severity` | `benign`, `suspicious`, `hostile` or `dual-use`; `null` when there is no verdict |
| `fires_at` | the strictest false-positive-rate level (0–32767) at which this artifact is hostile, or `-1` when it is hostile at none ([reading it](#reading-fires_at)) |
| `cutoff` | the model's recommended false-positive-rate level, which sensitivity level 5 uses, when known |
| `likelihood` | estimated probability (`0.0`–`1.0`) the artifact is hostile at a 1-in-1,000 base rate; `0.0` for clean/cleared, `1.0` for confirmed bad, omitted when unmeasured or fixed |
| `reason` | one sentence about the artifact: when a person reviewed it and described it, their description; otherwise the analysis's, the LLM's own account when one ran, whether or not the verdict followed it. The ruling itself is `label` |
| `label` | a person's ruling on these exact bytes, when OpenHash holds one: `good` (cleared), `bad` (confirmed malicious) or `dual-use` (legitimate, but capable of misuse); `null` otherwise. `dual-use` is its own `severity` and never a `block` |
| `findings` | at most three findings at crit 4 or 5, worst first; with `label`, they say why `fires_at` is what it is. An `intel/` finding is outside evidence no local rule produced: `intel/feed/…` a threat-feed citation, `intel/ref/…` (`dep`, `cmd`, `url`, `member`) a hostile dependency, install command, URL or file the artifact points at or holds; earlier releases wrote `intel/reference/dependency`, `…/command`, `…/url_fetch` and `…/member` |
| `sha256`, `purl` | what the file is |
| `engine_version`, `analyzed_at` | which scan build produced it, and when |
| `ingested_at` | when the bytes were first received: by hopper for a corpus answer, else when first judged here |
| `traits_version` | the traits revision it was reached under, as a full commit; `null` when the answer names none, which a reader must treat as rules it cannot identify |
| `traits_at` | when those traits were written (RFC 3339): later than a reader's own means newer rules, whichever feed carries them; `null` when not said |
| `schema` | the version of this shape, `4`; from here it rises only by adding fields or values, so a reader of an earlier one still reads it ([SERVER_API.md](SERVER_API.md#schema)) |

The fields are the server's ([SERVER_API.md](SERVER_API.md)), with those the
CLI adds: `path`, the file it was asked about; `source`, what answered for a
file the CLI did not analyze (`bloom` or `uplink`); and for `atomscan ps`,
`pids` and `deleted`.

Compact JSON and the terminal grade the model's evidence at your sensitivity
level or false-positive-rate level. The server accepts both. A review or an
assigned class can settle severity whatever the level.

Files the CLI did not analyze still get a line:

| Case | `decision` | `source` | `reason` |
| --- | --- | --- | --- |
| known good to the bloom filters | `allow`, severity `benign` | `bloom` | `known good` |
| in neither filter set, fast mode | `unanalyzed` | `bloom` | why it was not analyzed |
| taken from the corpus (Atomdrift OpenHash) | the corpus verdict at your sensitivity level | `uplink` | the corpus's |
| analysis failed | `unavailable` | | the error |

A failed file still makes the process exit 3.

### Reading `fires_at`

`fires_at` from 0 through 32767 is the strictest false-positive-rate level at
which the file is hostile; `-1` means it never fired on the calibrated curve or
grid, and `null` means no numeric level applies (for example, a manual
threshold). On a continuous curve it is the ceiling of the file's real-valued
firing point.

For model-only grading, a `fires_at` at or below your false-positive-rate
level `N` is hostile. A higher one up to `min(32767, max(500, 32 × N))` is
suspicious. Otherwise the grade is benign.
[Choose a sensitivity level](INTEGRATION.md#choose-a-sensitivity-level) works
one file through. Grades nothing measured carry a
`fires_at` that reads the same way (a suspicious one sits at the geometric middle
of the range at `cutoff`), so the arithmetic holds for every answer except a
`dual-use` review. See [Server API](SERVER_API.md#false-positive-rate) for
response policy.

## `--format json-full`: the full result

The body scan uploads to hopper, written to stdout: JSON lines, a header,
one line per file, then one line per report. Several files scanned in one
run write one body each, each starting with its header. The types that
write it are in `src/engine/v8.rs`. It records the evidence collected at the
analysis operating point. Sensitivity levels and `--fpr` change compact decisions
and display, not the full report or its archived class.

The lines are:

- **Header:** `{"v":8,"scan":{"engine","ruleset","ruleset_at","feed","cutoff","at"},"files":N}`.
  `ruleset` is the installed traits' full commit (cleave's own revision for a
  git checkout); `ruleset_at`, when it was committed, and `feed`, where it came
  from, are present only when the install says.
  For a calibrated bundle, `cutoff` is its recommended false-positive-rate
  level, per 100 million benign files (the wire maximum is fixed at 32767).
  An upload also names its `worker`, which hopper requires, and postdoc's
  adds `ms`, how long the analysis took.
- **File lines:** the scanned artifact first, then up to 256 of its members,
  the gravest first, and the containers on the way to them. Each carries
  `sha256`, `size`, `type`, its `verdict`, one object per juror (`ml`,
  `floor`, and on the artifact `llm`, and `uplink` when OpenHash was asked:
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
  `refs` lists what the artifact points at, one per distinct `kind` (`dep`,
  `cmd` or `url`), `name` and `version`: the references its own files
  declare, and the bytes scan fetched from those files without one (a URL a
  text hunt found, an undeclared import). A ref scan fetched carries the
  `sha256` of what it got, the sample hopper files those bytes under; one
  without it was not fetched. Earlier releases wrote `dependency`, `command`
  and `url_fetch`, and only a `url_fetch` ref carried a `sha256`.
- **Report lines:** each file's cleave findings and facts, with nothing that
  says where the file sat; a source in another file is cited by its sha256.

A file with no analysis has no full result: a bloom, OpenHash or failed file
gets its decision line instead, as in `--format json`. When the OpenHash juror
moved an analyzed file's verdict, its full result shows where to
(`"by":"uplink"`), with the local jurors beside it.
The `uplink` juror is never uploaded, and an upload carries scan's own
verdict: hopper is OpenHash's source. A reader tells the two apart by the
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
