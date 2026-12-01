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
