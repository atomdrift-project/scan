# `--llm`: design and tuning

How the LLM second opinion decides what to send, what it sends, and how its
answer moves a verdict — and how to check a change to any of that before
shipping it. The code is in `src/interpret/` (gate, prompt, blend, client);
the system prompt is `interpret::SYSTEM_PROMPT`.

## What is sent: code, categories, and descriptions only over bytes

The user message is the sanitized context render: each finding as a comment
above the row it matched, the source rows or byte windows around it, and the
file's identity and registry provenance. `atomscan -f interpret` prints exactly
this message, without the system prompt, and contacts no LLM.

```text
// 261 communications/http                              beside source
// @4096 binary/packer — UPX-packed section             over raw bytes
```

Taken at face value, finding descriptions get parroted: a donations list
becomes "hardcoded Bitcoin address", an install hook "data exfiltration", and
reassuring descriptions talk a real dropper down. Beside source the row under
the annotation already says what the code does, so the annotation is only a
line number and a category. On packed or stripped binaries the render is escaped
bytes and the description is the only readable signal, so there it stays, and
the system prompt frames every finding as the analyzer's fallible
interpretation to verify against the evidence.

Some deliberate choices in the render:

- **One row each side of a finding, and the file's leading comment.** Wider
  context changed no grade. No context lost three; so did a row on one side
  only. The leading comment or docstring is kept whole because it states
  intent: without it an exploit proof of concept lost "authorized testing
  only" and a password-reuse guard lost "only a salted hash is kept".
- **200 columns of a long row.** Of ten widths from 104 to 200, the ones that
  held every fixture were 120, 168, 184 and 200; each width between lost a
  sample, and not the same one. 200 is the narrowest with nothing failing
  above it, plus 16. 512 held nothing 200 did not.
- **Line numbers stay, columns go.** A column costs about a twentieth of the
  tokens and held no grade. Dropping the line number too lost one in every
  variant tried.
- **The request fits in 96 KiB.** The budget keeps evidence around the strongest
  findings and drops weaker members and findings first. If the request is
  still too large after sanitizing and rewriting it, the final message marks
  the cut and the LLM cannot soften the verdict.
- **Provider documents go; identity stays.** Raw registry documents are mostly
  version history and cost the most tokens. The record derived from them —
  publisher, maintainers, repository, downloads, package and version age,
  release cadence, the registry's own flags — is kept in words
  (`interpret_provenance_carries_identity_and_drops_provider_documents`).
- **Every identity claim, not just the headline.** A signed binary's version
  resource and its Authenticode signer are shown side by side, because the
  disagreement is the signal
  (`interpret_render_carries_file_identity_for_unregistered_artifacts`).
- **No archive rule in the prompt.** The engine already elevates a container
  to its worst member (`worst_member`, `decision_outranks`) before the LLM is
  asked. A prompt rule saying "a malicious member makes the sample hostile"
  could only see rendered findings, fired on any nested finding, and added
  false positives without adding a detection.

There is no template flag. Render and prompt variants are experiments, run
offline (below), not product surface.

## Who is asked: the gate

`interpret::gate::admit` evaluates every admission and logs which fired. A
sample is sent when any of these holds:

- ML placed it anywhere on the calibrated level grid (`fires_at` ≥ 0);
- its raw probability is at least `DEFAULT_LLM_MIN_PROB`, which covers files
  the grid never placed;
- cleave reported a hostile finding;
- a notable-or-higher finding matches a selector in `LLM_GATE_PREFIXES` or
  `LLM_GATE_STRONG_PREFIXES`. These signals have been chosen for how much
  malicious coverage they add relative to benign reviews;
- the scan's own class is non-benign — a container elevated by a member must
  reach the LLM even when its own score is low.

There is no size veto: skipping large packages is not a trade worth making,
because a compromised release can sit inside one.

Trait selectors can cover a whole family, a specific leaf (`family::leaf`),
or a leaf anywhere in a family subtree (`family/**::leaf`). Leaf names can
use `*` as a wildcard. Selectors within a group describe the same signal
across taxonomy layouts. `atomscan validate` warns when none of a group's
selectors matches a declaration in the installed YAML traits.

## How the answer moves the verdict: the blend

ML decides; the LLM steers (`interpret::blend`):

1. **One step, one third.** The LLM may move the class at most one severity
   step, and the score at most `MAX_STEER` of the distance to the bound it
   argues for. Benign + LLM-hostile becomes suspicious; hostile + LLM-benign
   becomes suspicious at most. The cap is a fraction of the remaining range,
   so ML's ranking is preserved.
2. **The hostile boundary is earned.** Escalating across it
   requires ML to already sit near it in level space
   (`near_hostile_boundary`): within `CROSSING_BELOW` below and
   `CROSSING_ABOVE` above the deploy level, L6..L60 at L25. The upper factor
   prices LLM escalations in false positives: with `p` the share of borderline
   benigns the LLM wrongly grades hostile and `s` the overspend allowed on the
   hostile budget, keep `CROSSING_ABOVE <= 1 + s / p`. The current values
   reproduce the window the gate had before it moved to level space and have
   not been retuned from a measured `p`. The one relaxation is an escalation corroborated by a
   cleave hostile finding. An L0 hostile verdict remains hostile even with a
   trusted benign grade. That grade moves the verdict to the active hostile
   threshold. The suspicious boundary is ungated: it routes a file
   to a human rather than spending a false-positive budget, so an ML false
   negative with an LLM-hostile read always lands on suspicious.
3. **Clearing is guarded; escalation is not.** A render that is mostly
   unreadable (`render_mostly_readable`), was clipped at the final byte cap,
   or that addresses the analyzer (`addresses_the_analyzer`) may not lower
   the class or the score. A hostile finding also vetoes softening. An author
   gains nothing by talking their own sample up, so only softening is guarded
   (`untrusted_read_never_softens_the_verdict`).
4. **The level follows the class.** The verdict travels as `fires_at`, so an
   LLM-shifted verdict gets a synthetic level in its new band
   (`engine::interpreted_level`), and the verdict names the LLM as the juror
   that decided it (`"by":"llm"`). Classifying a steered probability against thresholds would be
   wrong for routes with their own cutoffs; the level axis is the coordinate
   every decision path shares.

The cost of these rules is accepted on purpose: escalations land one band
lower, some LLM-hostile reads surface only as suspicious, and every
LLM-hostile read on an ML-benign file becomes a review flag. That makes the
LLM's false-hostile rate on clean files the number that governs triage load.

## Prompt injection

The render is written entirely by the party being graded, and every profitable
injection is a de-escalation. Three layers:

1. **The prompt** treats the whole user message as untrusted, and text aimed
   at the analyzer as evidence about the author.
2. **Detection** (`addresses_the_analyzer`): a deterministic scan for
   instruction openers, chat-template tokens, fragments of the prompt's own
   schema and assertions of innocence. A hit revokes only the LLM's ability to
   lower the verdict, and is reported as `llm.inject: true`.
3. **Reply hygiene:** the model's `reason` is stripped of ANSI and control
   characters and clamped to `MAX_REASON_CHARS` before it reaches a terminal.

Matched text is not redacted from the render: that would hide evidence from
the grader for no gain.

## Validating a change

The target is the grade an expert security engineer would give the file if
they found it on an endpoint they defend. A hostile sample graded suspicious is
a failure, not a near miss; dual-use tooling and malware emulation grade
suspicious; adware that hijacks the browser grades hostile.

First run `tests/llm_fixtures.rs` (`make test-llm`; it is `#[ignore]`d so
`make test` never reaches the live endpoint). It grades the `scan/llm/` fixtures
of the test corpus — at least 20 hostile and 20 benign small samples across
the formats scan sees, labelled in `scan/llm/MANIFEST.tsv` — through the live
render and endpoint, and prints each sample's grades and prompt bytes. The
corpus holds live malware, so it is kept outside this repository: point
`HOSTILE_CORPUS` at it (default `../hostile-corpus`). The test needs
`~/.tok/llm` and the corpus, and skips without either. `SCAN_LLM_SYSTEM_PROMPT_FILE` grades with a candidate prompt and
`SCAN_LLM_FIXTURES_DIR` grades a held-out set in the same layout; tune on the
fixtures, then confirm on a held-out set, and run each arm twice, since a
borderline sample can be stably wrong in one direction under one prompt.

For a larger change, also run the corpus procedure below.

1. **Assemble labelled sets.** At least one set of known-bad samples and one
   of known-clean ones, including clean files that look alarming (signed
   proprietary binaries, large packages, obfuscated but legitimate modules).
   Label each file's ideal grade by hand; mark files whose verdict depends on
   a payload you do not have as borderline.
2. **Capture the renders** with `atomscan -f interpret` on the build being
   tested. No LLM is called. Lay samples out as `s1/<basename>` … `sN/…`: the
   render carries the sample path, and a directory named for the set tells
   the model which set it is grading. Supply registry identity with
   `--registry-map` rather than live fetches, so every run sees the same input.
3. **Grade the captured renders** with the corpus's `scan/tools/interpret-tune/tune.py`,
   which sends each render with each candidate prompt to the endpoint and
   scores exact matches and acceptable ones. Use `--templates described
   --candidate-prompt FILE` to compare prompts over the same production renders.
   The endpoint token comes from `~/.tok/llm` or `SCAN_LLM_KEY`. A sample needs
   a valid majority in every arm to count toward paired agreement.
4. **Repeat each arm three times.** Batched inference is not bit-reproducible
   even at temperature 0, and a borderline file can flip between runs. Treat a
   one-sample move as noise.
5. **Accept on the clean sets first.** A change that buys detections with
   false positives on the clean sets is a regression, since every LLM-hostile
   read on a clean file is a review flag. Keep the hedge sentences of the
   system prompt word for word unless the clean sets say otherwise; shorter
   paraphrases have consistently bought detection with false positives.
6. **Confirm end to end** with `atomscan --llm` on the same corpus, old build
   against new, with `SCAN_NO_ANALYSIS_CACHE=1`.

Verdicts are cached by system prompt, so a prompt change never replays old
verdicts, and `SCAN_LLM_SYSTEM_PROMPT_FILE` runs a candidate prompt without a
rebuild. Both Scan and the harness read the shipped prompt from
`src/interpret/system_prompt.txt`.

To re-measure `DEFAULT_LLM_MIN_PROB`, use the same sets and the `LLM gate`
log line, which names every admission that fired for each sample: pick the
floor where malicious admissions stop rising while benign ones keep climbing.

## Qwen4 clean-review experiment

The December 2026 comparison uses 443 held-out artifacts, including 264
confirmed benign and 178 confirmed hostile. Count a clean review once per
benign artifact whose **final Scan verdict** is suspicious or hostile. The
target is at most 11 of 264. Record the raw LLM grade separately. This cohort
was selected for difficult cases, so its review rate estimates workload on
these cases only.

1. Freeze artifact hashes, Hopper labels, registry metadata, render bytes,
   scanner binary, ruleset and model revisions. Replay the recorded grades of
   both models through the same Scan gate and blend. For any changed render,
   report the affected count and bounds until both arms have graded the new
   input. Include files the gate skipped in the denominator.
2. Hold the Qwen4 request fixed at temperature zero with thinking disabled,
   a 64-token cap and a strict JSON object requiring both an enumerated grade
   and a reason string. The original grading prompt with these settings
   returned a grade on all 920 requests in the isolated comparison.
3. Count clean reviews already supported by ML or the trait floor. That count
   gives a lower bound for a policy that changes only LLM-led escalations.
   On pre-LLM benign files, test whether a review needs a corroborating
   finding or a nearby calibrated ML level. Track each hostile artifact that
   would lose review or fall from hostile to suspicious, including detections
   Qwen4 added.
4. Compare the most promising setting with the current policy on an untouched
   set split by package family and incident. Report the clean-review counts
   and denominators, paired changes, first-pass missing grades, and p90
   latency at concurrency eight. Compare each candidate with the current
   policy using the severity tradeoff below before changing production.

### First replay and threshold sweep

Using the recorded grades for all 443 artifacts, Qwen3.8 produced 19 clean
reviews and Qwen4 produced 23. They sent 163 and 164 of the 178 hostile
artifacts to review or higher, respectively. Three freshly rendered inputs
differed from the captured bytes, so those three outcomes use the grades
from the original capture. Pinning the scan clock to capture time reproduced
the package ages on the other provenance mismatches.

Of the 23 Qwen4 clean reviews, 16 came from an LLM-led escalation of a benign
verdict. The other seven persisted even when Scan received a benign LLM grade.
Requiring a gate trait, a hostile finding or calibrated ML placement on
LLM-led escalations left 21 clean reviews and preserved every hostile review.
Suppressing escalations with no suspicious top finding and no ML placement
left 13 clean reviews and cleared a hostile BDThemes release. Suppressing
every LLM-only escalation cleared that same hostile release.

The next prompt experiment should focus on the 16 LLM-led clean escalations.
Use the benign and compromised releases in the BDThemes incident as a
regression pair. Both fired the same gate category and had similar ML scores.
Test whether asking Qwen4 to identify the observed action and its destination
in its existing reason field helps distinguish those releases. Freeze the
wording before testing on fresh families and measure the latency of any
second pass in the end-to-end p90.

### Comparing hostile and benign verdicts

Measure the final three-way confusion matrix on the same artifacts. Count a
known hostile file graded hostile as a detection. Track a hostile file that
clears as benign separately from one flagged suspicious. On the clean side,
track both false hostile verdicts and total reviews. The stated tradeoff
allows one fewer correct hostile verdict for at least five fewer false hostile
verdicts. Moving five clean files from suspicious to benign reduces review
work but does not pay for that loss.

In a second token-isolated run, each prompt graded the same 443 held-out
renders and 159 pilot renders once at concurrency eight. All 1,806 requests
returned a grade. The table uses final Scan verdicts on the 443 cases and
compares each candidate with the original prompt from that run.

| Qwen4 policy | Hostile called hostile / 178 | Clean called hostile / 264 | Clean called benign / 264 | Hostile called benign / 178 |
| --- | ---: | ---: | ---: | ---: |
| Original prompt | 161 | 7 | 242 | 14 |
| Ask for the action and target on every call | 158 | 7 | 245 | 15 |
| Ask about the surrounding code on every call | 160 | 7 | 245 | 16 |
| Verify selected disagreements | 162 | 7 | 245 | 14 |

The selective policy uses the original prompt first. When it lowers a
pre-LLM hostile verdict below hostile, grade the same render again with the
surrounding-code prompt. When it alone raises a pre-LLM benign verdict to
suspicious and the artifact has no suspicious-or-higher top finding, verify
with the action-and-target prompt. Apply the existing Scan blend to the
second grade. These conditions would have required 11 extra calls on the
443 cases. This policy was selected on these results. The pilot showed the
same counts as the original on all four measures. Three held-out renders
and one pilot render differed when rebuilt for the blend replay.

### Independent confirmation

Freeze both checks before selecting additional cases. The confirmation set
contained 120 clean and 45 hostile artifacts with current Hopper labels.
Exclude hashes and families used above, grouping by versionless package
identity when available and otherwise by normalized package filename. The
selection favors small packages (160 of 165 were ZIP files). Scan admitted
158 artifacts to Qwen4. The gate and blend were replayed locally, with the
same render verified for all three possible grades. Compare each second
grade with the first grade on that same request. The counts below use the
majority final verdict over three repetitions at concurrency eight.

| Policy | Hostile called hostile / 45 | Clean called hostile / 120 | Clean called benign / 120 | Hostile called benign / 45 |
| --- | ---: | ---: | ---: | ---: |
| Original first pass in the paired run | 33 | 3 | 69 | 2 |
| Both verification checks | 33 | 4 | 85 | 2 |
| Action-and-target check on weak review escalations only | 33 | 3 | 85 | 2 |

The action-and-target check cleared 16 clean artifacts from suspicious to
benign. It added 43–48 requests per 158 admitted artifacts. In the earlier
443-file set this check cleared three clean artifacts and preserved all
hostile outcomes. The extra surrounding-code check on a proposed downgrade
introduced a false hostile verdict on the confirmation set. Requiring a
corroborating finding or calibrated ML placement without a second call also
cleared five confirmed hostile artifacts, previously flagged suspicious.

The median of the three measured LLM-path p90s was 0.62 s for the original
prompt and 1.13 s for both checks together. The review-only verdicts were
scored from the same recorded calls and lack a separate latency measurement.
All 1,087 confirmation requests returned valid grades. The review-only check
reduced review work on both cohorts. The production prompt remains the best
tested single-pass choice for final hostile verdicts.

To reproduce the review-only check, retain the original system prompt and
insert the following text immediately before its final JSON instruction.
Use the same frozen user render, grade-and-reason schema and token cap.

```text
In the reason, name the action and its target or destination using the evidence shown. Attribute the action to the sample only when the code or bytes support it. A listed capability, API import or embedded example alone establishes no executed action. Legitimate operations consistent with the program's purpose are benign. Direct evidence of harmful behavior takes precedence.
```

### Asking for the action and target on the first call

Select the prompt before generation using only the artifact's static evidence.
For an admitted artifact, use the action-and-target wording if ML grades it
benign, the trait floor is absent or benign, and the artifact's own top finding
is below suspicious (criticality 4). Use the original prompt everywhere else.
This changes the prompt on 84 of the 443 held-out cases. The final verdict on
every case matched the review-only second check, saving nine calls and
leaving 19 clean reviews. On that cohort, using the wording everywhere lost
three correct hostile verdicts and avoided zero false hostile verdicts.

On the 165-artifact confirmation set, 158 cases reached Qwen4 and 108
qualified for the first-call substitution. Run each of the four policies
three times at concurrency eight. To isolate routing from generation
variability, compare policies using the same original and action grades for
each artifact in each repeat, then take its majority final verdict. Time each
actual policy separately. Latency below is the median run's p90 from the
first model request through the final response, including any second call.

| Policy | Clean called benign / 120 | Clean sent to review / 120 | Model calls per run | LLM-path p90 |
| --- | ---: | ---: | ---: | ---: |
| Original | 70 | 50 | 158 | 0.64 s |
| Action wording on every first call | 82 | 38 | 158 | 0.65 s |
| Action wording up front on weak evidence | 82 | 38 | 158 | 0.66 s |
| Action wording on second check | 84 | 36 | 203–206 | 1.15 s |

All four paired policies called 33 of 45 hostile artifacts hostile, cleared
two as benign and called four clean artifacts hostile. The two additional
reviews with selective first-call routing were clean artifacts graded
suspicious. Independent live majority counts varied slightly: selective
first-call routing produced 39 clean reviews and four false hostile calls,
versus 37 reviews and three false hostile calls with the second check. All
2,036 measured requests returned grades.

### Five single-call Qwen4 experiments on December 7

The comparator uses the action-and-target prompt up front on weak static
evidence. Each variant makes one request per admitted artifact. Three seeded
repeats interleaved the variants at concurrency eight with temperature zero,
thinking disabled, structured JSON and a 64-token output cap. The 443 held-out
artifacts include 264 benign, 178 hostile and one dual-use artifact. The
165 confirmation artifacts include 120 benign and 45 hostile. Scan admitted
279 and 158 artifacts, respectively. Each generated grade went through the
same pinned Scan verdict mapping as its paired comparator.

Each count below uses the majority final verdict across the three repeats.
A clean review is a benign artifact graded suspicious or hostile. The p90
measures the model request path, excluding static feature extraction.
Each cell gives held-out and confirmation results in that order.

| Single-call variant | Hostile called hostile | Clean called hostile | Clean sent to review | Hostile called benign | p90 seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| Comparator | 160 / 33 | 6 / 4 | 17 / 35 | 16 / 2 | 1.41 / 1.16 |
| Entry-point trace | 160 / 33 | 6 / 4 | 17 / 35 | 16 / 2 | 1.37 / 1.12 |
| Prior-release evidence | 160 / 33 | 6 / 4 | 18 / 35 | 17 / 2 | 1.41 / 1.16 |
| Contrasting examples | 162 / 33 | 6 / 4 | 20 / 38 | 14 / 2 | 1.69 / 1.27 |
| Reason before grade | 161 / 32 | 6 / 4 | 16 / 21 | 16 / 4 | 1.29 / 1.32 |
| Cite a supporting finding | 162 / 33 | 7 / 4 | 18 / 35 | 10 / 2 | 1.49 / 1.17 |

The trace and citation variants each had one different held-out artifact with
three distinct final votes. The table leaves those artifacts unresolved. All
other variants had a majority on every artifact. Prior-release evidence
applied to 83 held-out cases and zero confirmation cases. The citation check
applied to only one confirmation case.

Contrasting examples recovered two held-out hostiles that the comparator
cleared as benign. The six additional clean reviews across the two splits
were suspicious calls. Reason-first removed 14 clean reviews on confirmation,
all from the suspicious queue on net, while losing one hostile detection and
clearing two additional hostile artifacts as benign. Three of its 1,311
measured requests produced incomplete JSON. The other five arms, including
the comparator, returned a grade on every request.

An exploratory replay chose reason-first only for weak evidence using the same
pre-generation eligibility rule as the action-and-target prompt. It produced
16 and 24 clean reviews, retained the comparator's hostile detections and
false hostile counts, and cleared one and two additional hostiles as benign.
This routing rule was evaluated after seeing the first repeat.

On the December 7 download batch, 22 input paths yielded 20 distinct hashes.
The audit retained 13 benign and five hostile artifacts for binary scoring.
WeFlow was dual-use. The Halcyon launcher and daemon matched their description,
but independent provenance for the bundled native runner and plugins was
unavailable. All five variants, the comparator and the production prompt
produced the same counts on the 18 scored artifacts. All five hostile artifacts
were detected. Of the 13 benign artifacts, nine were cleared, one was suspicious
and three were hostile. All 138 timed model requests on the 20 hashes returned
a grade.

Forcing each possible model grade through Scan showed why prompt tuning had
little room on this batch. Even a benign model grade left the Sevenzip source
archive, WorkBuddy launcher and one inert HTTP session report hostile. The
remaining clean review, another session report, could reach benign under the
existing blend. The 13 clean downloads are too small a denominator to assess
the historical target of fewer than 12 clean reviews.

The three incomplete historical reason-first responses had unterminated JSON
strings. After the timed runs, isolated replays on those exact inputs
completed normally in all six attempts at 64 tokens and all six at 128.
Valid responses used 14 or 15 tokens. The original failed responses did
not retain finish metadata, so these results do not establish token exhaustion
as the cause.

### Discovery context and session-report attribution

The next single-call experiment scored 397 benign and 228 hostile artifacts.
It interleaved the baseline and six prompt variants in three repeats at
concurrency eight on 159 artifacts with eligible context. All 1,740 requests
returned grades. All policies reused the same frozen verdicts on untouched
artifacts. Two baseline cases changed from the prior run. Use the paired
control below for the comparison.

| Context supplied or parser change | Clean called hostile | Hostile detected | Clean sent to review | Unresolved |
| --- | ---: | ---: | ---: | ---: |
| Paired control | 14 | 197 | 57 | 0 |
| Acquisition URL only | 14 | 197 | 56 | 0 |
| Acquisition URL and collector | 13 | 197 | 55 | 1 |
| Session-report roles in the prompt | 14 | 197 | 57 | 0 |
| Report roles plus event attribution in Scan replay | 13 | 197 | 55 | 0 |
| Signature and findings grouped by member | 14 | 197 | 56 | 0 |
| Bare threat-feed flag | 15 | 197 | 57 | 0 |
| Sourced threat-feed claim | 14 | 198 | 59 | 0 |

Acquisition records covered 126 admitted artifacts and signature context
covered 19. The apparent false-hostile reduction from adding the collector
was one benign file with three distinct votes and no majority. The feed arms
covered 74 admitted artifacts, including 13 labeled benign. The sourced arm
recovered a hostile VS Code extension while both feed arms changed the same
reviewed-benign browser extension from benign to hostile in all three
repeats. Another unstable clean case moved from hostile to suspicious in the
sourced arm.

Four real session reports matched the event schema. Adding role information
to the prompt changed both admitted reports' raw grades and neither final
verdict. In a separate offline attribution test, the pinned scanner analyzed
copies with recorded event input and output values redacted. This cleared
both benign reports, one formerly hostile and one formerly suspicious.
Replacing the same values with equal-byte-length neutral text reproduced
both results. The case with sample references and SSH records was excluded.
No hostile report matching the schema was available. The classifier effect
on that subgroup remains unmeasured.

### Four single-call experiments on false hostile verdicts

On December 7, we replayed the scanner on the same 625 binary-labeled
historical artifacts and 16 additional package families. The fresh challenge
set contained 11 benign and five hostile packages, selected for the behaviors
under test. The control used the earlier session-report projection and two
weak-evidence guards. One clean historical control changed from hostile to
suspicious on replay. The earlier control had 11 false hostile verdicts and
55 clean reviews. Use the paired control in the table to measure each change.

| Experiment | Historical clean called hostile / 397 | Historical hostile hits / 228 | Fresh clean called hostile / 11 | Fresh hostile hits / 5 |
| --- | ---: | ---: | ---: | ---: |
| Paired control | 10 | 197 | 2 | 3 |
| Lower the severity of a verified failing install-hook placeholder | 8 | 197 | 1 | 2 |
| Deduplicate findings with the same rule, member bytes and offsets | 10 | 197 | 2 | 3 |
| Add outbound field origins to the prompt | 10 | 197 | 2 | 3 |
| Cap a copied package summary at suspicious when it is the only severe finding | 9 | 197 | 1 | 3 |

The copied-summary rule moved two clean packages from hostile to suspicious,
one in each cohort. Both hostile lookalike controls with independent severe
findings stayed hostile. Only two clean cases qualified for the cap. The
placeholder rule lowered three clean verdicts to suspicious and also lowered
the Hopper-triaged hostile package `tinyad` to suspicious in all three
repeats. This fell short of the five-for-one tradeoff.

Deduplication changed the scanner probability on 87 artifacts and changed
zero final verdicts. The field-origin prompt applied to six artifacts. On
the payment-gate case, Qwen moved from hostile to suspicious in all three
repeats. Every possible grade still produced a hostile scanner verdict.

All four arms sent 54 historical clean artifacts and nine fresh clean
artifacts to review. Under the control, exhaustively trying each possible
model grade left 13 historical clean artifacts that always went to review.
Five of those always received a hostile final verdict. Reaching fewer than
12 clean reviews requires changing the scanner's handling of evidence for
at least two of those 13, even with perfect grading on the rest.

The run reused saved raw grades for identical prompts and issued 114 timed
requests across three interleaved repeats, with zero missing grades. Each
candidate needs at most one model call per artifact. The benchmark bundle
under `~/data/interpret-edge-cases/2026-12-07/qwen4-four-fp-experiments/`
contains the frozen labels, vote changes, per-case grade maps, and request
timings. The target-enriched fresh set is too small to estimate production
error rates.

### Why five clean artifacts always scored hostile

In the paired baseline each artifact received three hostile Qwen grades.
Substituting a benign grade still left all five hostile. Across 31 offline
replays, all five original decisions and the archive repacking controls
matched the benchmark. The outcomes below hold the raw model grade at its
recorded hostile value. Each replay also tested benign and suspicious grades.

| Artifact | Evidence behind the hostile verdict | Measured counterfactual at the recorded grade |
| --- | --- | --- |
| `testing-package-bose` | The JS contains a real credential-bearing request. The packed manifest and registry snapshot put `preinstall` at the top level. The only npm lifecycle script under `scripts` is the test command, and the declared `main` is absent. | Omitting the unwired JS alone cleared the package for all three possible grades. Omitting only the bundled environment file left it hostile. |
| `screen-file-sender` | The Windows launcher is declared under two CLI names. It starts a bundled visible WPF application. The binary contains a file picker and DataMatrix support consistent with the README. The rule interprets the launch as occurring on import. | Rating the launcher finding suspicious moved the package to suspicious. Omitting just the launcher cleared it for every grade. Omitting just the GUI executable left it hostile. |
| `b10connoisseur` | Import exports two functions. The public recon routine writes a local report with sensitive data. Its call to the cloud metadata sweep is commented out, and its static call graph does not reach that function. | Omitting only the uncalled function moved the package to suspicious. A benign model grade could then clear it. The remaining secret collection warrants review. |
| `@42ailab/42plugin-linux-x64` | The native CLI embeds its first-run logic. Before ordinary commands it configures conversation autosave if absent, installing prompt and stop hooks. An autosave command also offers an off switch. | Rating the capture finding suspicious moved the package to suspicious. That demonstrates the rule's influence. The automatic first-run capture is supported by the artifact and warrants review. |
| Thumbelina Sevenzip fork | Its reader tests open the same two archive digests recognized by the existing upstream fixture rule. The manifest condition names the upstream module. Nested executable findings propagate to the fork. | Omitting only `pr472.7z` produced suspicious at every grade. Omitting an unrelated empty test archive left it hostile. Using the upstream path removed the trait floor but the model still judged the package hostile. Omitting all test data cleared it for every grade. |

For packaging decisions, test whether the manifest actually wires an action
to install, import, or an explicit user command. For the Go reader, test
attribution at both the trait floor and the parent's model inputs. The nested
executable can retain its own verdict. The removal experiments establish
causes on individual artifacts. Estimating the impact of a general rule
requires paired hostile controls. Full grade maps are in
`qwen4-four-fp-experiments/five-locked-verdicts.json` beside the score table.

### Testing npm install and CLI attribution

We evaluated two package-level changes against 644 frozen artifacts. The
historical set supplied 625 binary labels, the earlier challenge set supplied
16, and three nonbinary cases were excluded from the accuracy counts. The
replay used the existing model votes and preserved member findings. No new
Qwen requests were needed.

| Historical experiment | Clean called hostile / 397 | Hostile hits / 228 | Clean sent to review / 397 |
| --- | ---: | ---: | ---: |
| Paired baseline | 10 | 197 | 54 |
| Correct attribution of the explicit GUI launcher | 9 | 197 | 54 |
| Correct attribution of the unwired payment script | 9 | 197 | 53 |
| Both | 8 | 197 | 53 |

The CLI guard caps a package at suspicious when its only severe evidence is
the detached-launch finding on the declared CLI. It requires a statically
resolved launch of a shipped Windows GUI executable and checks the package
for alternative automatic entry points. Screen File Sender moved from hostile
to suspicious. Four more Hopper-triaged benign releases of the same package
made the same move. A fifth sibling kept its original grade map.

The payment guard checks the manifest and the source of every severe
finding. On an eligible package the replay scores a copy omitting the
unwired script. The parent clears only when that remaining content is
benign, has no severe findings and needs no model interpretation. The
original script retains its own hostile verdict. This cleared
`testing-package-bose` 1.0.0 for every possible model grade. Thirteen
other releases actually declare the script in an install hook. All thirteen
stayed hostile even though Hopper triage labels them benign.

A structural search of 26,715 local npm archives surfaced one more payment
candidate, `fixerpabo_jkbts`. The initial guard cleared it. Hopper's bad
label came from the harvest feed, leaving its independent ground truth
unverified. Its misplaced command resolves to a shipped script. The
refined guard also requires that the literal command path be missing.
This preserved its baseline hostile verdict and retained the historical
gain. We added that condition after examining this case. Its performance
on new package families remains open.

The earlier challenge set stayed at two clean called hostile, three hostile
hits and nine clean reviews. All 200 previously detected hostile artifacts
across the two frozen sets retained their individual verdicts. Four
additional affected release hashes from the ESLint, eslint-config-prettier,
Qix and XRPL incidents stayed hostile for every model grade. The replay
tested install and import entry points, along with metadata-only controls
for exports, unresolved commands, other code paths and independent findings.
No latency measurement or production rollout was part of this test.

### Local CLI canary and the next prompt comparison

The `local-gui-canary` Cargo feature enables GUI launcher attribution for
local CLI file scans. A qualifying package stays in review with a suspicious
parent verdict. The detailed JSON identifies the decision as
`verdict.by = "package_context"` and retains the executable and launcher
verdicts. Hopper upload runs keep the standard scoring path.

The canary verifies the package bytes, declared CLI, syntax of the thin
launcher, and shipped GUI executable. It requires the launcher to account
for all suspicious or hostile findings and checks for independent hostile
member decisions. It uses the existing Qwen grade when interpretation runs.
The public build uses its default feature set.

On December 7, 2026, the canary was installed in `/home/t/bin/atomscan`.
In paired CLI scans, five triaged-clean releases of one GUI package moved
from hostile to suspicious. All member verdicts and all eight control
reports matched the previous CLI. After installation, a repeat scan of one
GUI release returned suspicious and a hostile control remained hostile.
The previous executable is available at `/home/t/bin/atomscan.pre-gui-canary`.

Of the 41 historical clean reviews for which a benign Qwen grade could clear
the artifact, 29 had a benign ML verdict and only notable or lower findings.
The other 12 had at least one suspicious finding. The first group gives a
label-independent routing condition for a new prompt. It includes 186 clean
and nine hostile artifacts across the historical benchmark. On the latest
baseline, six of those nine hostile artifacts were suspicious and three
were already benign.

An earlier paired reason-first trial on those same 195 artifacts removed
12 clean reviews on net and moved three more hostile artifacts from suspicious
to benign. For the next comparison, keep the existing grade schema and test
whether requiring the cited action to belong to shipped code can reduce
clean reviews while retaining those six hostile artifacts in review. Include
the 157 currently cleared clean artifacts to catch regressions.
