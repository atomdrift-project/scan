# Grading an artifact with drift or ClamAV

**ML is the base; corroborating jurors steer `fires_at` upward.**
Only the file LLM may lower a verdict (unchanged from [blend.rs](../src/interpret/blend.rs)).
A quiet diff or clean ClamAV result never lowers confidence.

[Grading](../src/engine/v8/grading.rs) applies to an artifact upload when
Scan records a comparison or Postdoc reports a ClamAV alarm on a PE file.
Either can arrive first. Without either, the ordinary file verdict stands.
[`atomscan drift`](../crates/drift/src/lib.rs) still reports what
changed and keeps `existing_verdict` separate.

## File and dependency verdicts

The file LLM judges the artifact and its bundled or decoded members. Its
admission, prompt, and vote use that same scope. A manifest and the package's
own registry identity are evidence about the package. Fetched files and their
registry records are separate. A good dependency verdict from Hopper takes
precedence over cached analysis of the same bytes.

Scan combines the file verdict with the strongest external verdict for the
local result after file review. A benign file vote cannot clear a hostile
dependency. Hopper receives the file verdict and references separately so it
can attribute a dependency alarm and withdraw it when the dependency is cleared.

## Jurors and upward steering

Match the artifact digest and scan policy, and require matching `base` and
`patch` across drift opinions. Missing, failed, skipped and stale opinions
abstain (`1×`), including absent legacy heuristics.

Start from the ordinary file verdict's `fires_at` level `L_base` (which already
reflects ML, `floor`, and any eligible `file_llm` blend). When `L_base` is
`Clean`, anchor it at `suspicious_ceiling` (`32 × Ld`, `6624` at `Ld = 207`).
Divide `L_base` by the product of active upward multipliers:

`L_final = floor(L_base / Π k_i)`

Dividing `fires_at` by `k` multiplies the implied odds `4 × Ld / L` by `k`.

| Juror | Input | `S` (`k`) | `H` (`k`) |
| --- | --- | ---: | ---: |
| `drift_traits` | Trait floor over the findings of cleave's diff rules (`gained:`, `lost:`, `delta.`). One hostile rule gives H; one suspicious rule with confidence ≥ 0.76 gives S | `2×` | `6×` |
| `drift_heuristic` | Class from the [built-in combinations](../crates/drift/src/heuristics.rs) of gained capabilities | `2×` | `6×` |
| `drift_llm` | [Model class](../crates/drift/src/llm.rs). A hostile class gets the `6×` weight when the cited addition or a structural sabotage heuristic (`StrippedDistribution`) is corroborated, and `2×` otherwise. An opinion formed without any readable code counts as S at most, and cannot clear | `2×` | `6×` |
| `drift_ml` | File model's class for the added/changed content alone, rebuilt with its manifest as a package of the release's own format. Its cuts are for a file met alone, so a benign class becomes S when the release gained a hostile finding or a diff rule finds the change suspicious, the score is ≥ 0.5 and its odds are at least 20 times those of the same files before. Applied incrementally only when stronger than whole-artifact `ml` (`B→S: 2×`, `S→H: 3×`, `B→H: 6×`; `1×` when `drift_ml <= ml`) so the file model is never double-counted | `2×` | `6×` |
| `scanners.clamav` | On a PE artifact, use Postdoc's class. Malware signatures give H; PUA, heuristic and grayware findings give S | `2×` | `8×` |
| `floor` | File heuristic below. Corroboration only: `H` when ML is also `H`, or `review` (`S`) when a drift or ClamAV alarm fires | `2×` | `2×` |

**Diff rules and the heuristic vote separately.** Both read the traits a
release gained, so they can agree on the same evidence, and two H votes reach
hostile from a clean ML reading. On a tie `verdict.by` names `drift_traits`,
which cites a rule. Records written before the split hold the stronger of
the two as `drift_heuristic`.

**Injection guard.** Both LLMs can read the same [injected instructions](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).
If an eligible `file_llm` already escalated the base verdict, `drift_llm` adds
only its incremental ratio (`3×` for `file_llm = S, drift_llm = H`; `1×`
otherwise). Exclude a file read flagged `inject` or judged unreadable,
restoring the pre-LLM base. Skip the drift LLM on grader-directed text in its
prompt, including changelogs. A response based only on binary hints or metadata
abstains. Injection itself earns no boost.

**ClamAV scope.** Check the artifact's detected type (`pe`), regardless of
filename. An archive containing a PE does not qualify. ClamAV contributes once
even if it runs again. A clean, unsupported, failed or timed-out result
replaces any previous hit and abstains. Other external scanners do not vote.

## Decide in order

1. Start with the [ordinary file verdict](../src/interpret/blend.rs). Only
   the file LLM may soften it, and only without a hostile finding. Clearing
   H to benign also requires no suspicious finding.
2. Multiply the active upward jurors and compute `L_final = floor(L_base / Π k_i)`.
   - If neither the base verdict nor any juror is `H`, clamp `L_final >= Ld + 1`
     so `S`-only jurors never cross into hostile.
   - `L_final <= Ld` (with at least one `H`) sets **hostile**; `Ld < L_final <= 32 × Ld`
     sets **suspicious**.
3. Keep the ordinary file verdict whenever it already outranks the steered
   candidate (for example, `L = 0`). Attribution goes to the juror with the
   largest multiplier.

In manual-threshold mode (no numeric level), `base == H` or an `H` juror paired
with `base == S` or combined `k >= 32` blocks; any `k > 1` raises to at least
suspicious.

## Confidence examples

At active cutoff `Ld = 207` (`suspicious_ceiling = 6624`), using the [display
estimates](../src/engine/verdict.rs) (`P = 4 × Ld / (4 × Ld + L)`):

| Scenario | Base | Multiplier | Result (`fires_at`) | Display |
| --- | --- | ---: | --- | ---: |
| Lone ML `H` (`L = 10`) + quiet diff | `H` (10) | `1×` | `H` (10) | 99% |
| `num2words` (`ML = H 94`, `floor = H`, diff benign) | `H` (94) | `2×` | `H` (47) | 95% |
| `ML = H` (41) + `clamav = S` | `H` (41) | `2×` | `H` (20) | 98% |
| `node-ipc` (`ML = S 257`, `drift_traits = H`) | `S` (257) | `6×` | `H` (42) | 95% |
| Mid ML `S` (1000) + `drift_llm = H` | `S` (1000) | `6×` | `H` (166) | 83% |
| Weak ML `S` (3000) + `drift_llm = H` | `S` (3000) | `6×` | `S` (500) | 62% |
| ML `Clean` + lone `drift_heuristic = H` | `B` (6624) | `6×` | `S` (1104) | 43% |
| ML `Clean` + lone `clamav = H` | `B` (6624) | `8×` | `S` (828) | 50% |
| ML `Clean` + `drift_traits = H` + `drift_heuristic = H` | `B` (6624) | `36×` | `H` (184) | 82% |
| ML `Clean` + `drift_heuristic = H` + `drift_llm = H` | `B` (6624) | `36×` | `H` (184) | 82% |
| ML `Clean` + lone `drift_heuristic = S` | `B` (6624) | `2×` | `S` (3312) | 20% |
| ML `Clean` + `drift_heuristic = S` + `drift_llm = S` | `B` (6624) | `4×` | `S` (1656) | 33% |

## File heuristic

Use the [first match](../src/engine/verdict.rs) per file. Confident means
≥0.76. A family is the first two segments of the trait path.

| Arm | Requirement | Vote |
| --- | --- | --- |
| `certain` | Dependency withdrawn as malware, or crit-5 at 1.0 in a file ≤16 KiB | H |
| `crit5` | ≥3 confident crit-4/5 findings across ≥3 families, including ≥2 crit-5 (≥3 for a binary with a verified signer) | H |
| `crit4` | Confident crit-4 findings in ≥3 families | S |
| `review` | Any crit-5 or ≥2 crit-4 at any confidence | S for agreement only |
| `clear` | Otherwise | Benign |

## Checks

A dash means no recorded judgment. The first two rows use the public
judge panels. The last two show the new artifact before and after grading. ClamAV abstained on all four.

| Artifact | ML | Floor | LLM | Diff rules | Diff LLM | Result |
| --- | --- | --- | --- | --- | --- | --- |
| [axim-os 1.1.16](https://sha256.is/140f3cc479a6c284858ae679e5280c7193356e828c8c9cf14c7a8d7d59ba04ad) | H | — | H | — | — | H |
| [anacron 2.3-46](https://sha256.is/2e419587f1c31f77f07b5442de8932c7d8fdd39d7113fd9058b59d0a82a53c69) | H | — | H | H | S | H |
| node-ipc 12.0.0 → 12.0.1 | S | S | — | H | — | S at 257 → H at 42 |
| num2words 0.5.15 → 0.5.16 | H | H | — | Benign | — | H at 94 → H at 47 |

Both num2words releases were hostile. The diff was benign. ML and the
file heuristic earned the increase on the new release.

Ordinary scans graded 44 of 50 malicious or affected files H, two S and
four benign. Of 209 clean or remediated files, one graded S and none H.
All four misses had `floor.arm=review`. Test routing those to review
separately. All six attacks below H produced hostile CLI comparisons.
Only node-ipc had a hostile diff rule. The other five gained hostile file
findings, which the CLI also counts. Three clean upgrades and four fixes
remained benign in separate pair checks.

Sample from `supplychain-attack-data` build `96d4914`, first two distinct
SHA-256s per incident and label in `pairs.yaml` among exact files ≤1 MiB,
excluding label conflicts. Scan 3.4.2, model v28.23, traits `793e6b1150e`,
default sensitivity, `--offline --mode slow`. The replay used neither ClamAV
nor live LLMs and does not estimate false positives on routine upgrades.
