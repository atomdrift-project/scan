# How it works

How does Atomdrift Scan judge code nobody has reported yet? It looks at what
the code does, instead of waiting for its hash to appear on a list.

## The pipeline

1. **Known files.** atomscan checks the file's SHA-256 against filters of
   known-good and known-bad files. Known-good is skipped, known-bad is
   flagged, and everything else goes on.
2. **Extraction.** [stng](https://github.com/atomdrift-project/stng) extracts
   content, even if obfuscated.
   [cleave](https://github.com/atomdrift-project/cleave) unpacks containers
   and works out what the code is capable of: opening a socket, reading
   credentials, installing persistence.
3. **Features.** The report is converted into a feature vector, standardized
   across file types.
4. **Models.** Model ensembles (the
   [azoth](https://github.com/atomdrift-project/azoth) model bundle) score
   the sample.
5. **Level.** Your preset or exact budget (`--fpr`) turns that score into benign,
   suspicious, or hostile.

Three optional steps can change the answer:

- [Atomdrift Uplink](privacy.md#atomdrift-uplink) answers for files it has
  already judged.
- [`--follow`](packages.md#following-references) analyzes what the artifact
  refers to, and folds those verdicts in.
- [`--llm`](INTEGRATION.md#a-second-opinion---llm) asks a language model for a
  second opinion.

## Scan modes

Use `--mode` to trade thoroughness for speed:

- `fast`: step 1 only. Anything in neither filter is left unscanned.
- `balanced`: the default. Step 1, then a full scan of everything unknown.
- `slow`: no filters; every file is scanned in full.

## Reproducibility

For a given rules version, a verdict is deterministic. To reproduce one
later:

- record the output of `atomscan version` alongside the result
- run with `--local`, so no outside answer takes part
- run with `--follow=none`, or keep the fetched dependencies fixed

JSON reports carry timestamps, so two reports of the same verdict are not
byte-for-byte identical.

## Limits

Use Atomdrift Scan as one layer, not the only one:

- **It does not run code.** Behavior that only exists at run time (a payload
  fetched later, logic that waits for the right environment) is visible only
  as far as the code gives it away.
- **It cannot read what it cannot unpack.** An unsupported packer, or an
  encrypted archive it has no password for, hides its contents.
- **It judges intent, not flaws.** It will not tell you about known
  vulnerabilities.
- **It reports; it does not protect.** There is no on-access scanning,
  quarantine, or removal.
- **Levels are targets.** L0 means no false positive was observed in
  calibration, not that none can happen.
- **Rules have an age.** The `oss` feed trails the newest rules by up to
  eight days.
- **Exit code `4` means a degraded scan.** Fewer rules ran than exist, so a
  clean result from that scan proves nothing.

A new technique can slip past every rule and model. When one does, we want to
know: see [Fixing a wrong verdict](wrong-verdicts.md).

## One sample, start to finish

> **To be written**
>
> - A single real sample traced through each stage, with the intermediate
>   output of each: extracted strings, findings, score, level, verdict.
> - The pipeline diagram (`media/diagram.png`), redrawn to match these steps.

## Accuracy

See [how it compares](https://atomdrift.org/compare/) with other scanners.

> **To be written**
>
> - Measured detection and false-positive rates, with the date and the rules
>   version.
> - The method: corpus size and composition, how samples are labelled, what
>   is held out.
> - How to reproduce the measurement.
> - A link to the published comparison with other scanners, and its method.

## Levels in detail

> **To be written**
>
> - How levels are calibrated: the benign pool, its size and its sources.
> - What "one plus N per 100 million" means, with a worked example.
> - Why a reader's real false-positive rate may differ from the target.
> - How suspicious is derived from the hostile level.
> - When rules override the model and raise a verdict.

## Rules and models

> **To be written**
>
> - The kinds of rule: atomic, composite, third-party YARA; how many of each.
> - The rule hierarchy and criticality, and its relation to the Malware
>   Behavior Catalog.
> - Model routing: the general model and the format specialists.
> - How often rules and models are released; the three feeds.
> - The NSRL allowlist, and how known-good and known-bad conflicts resolve.
> - Supported file formats, in full.

## Evasion

> **To be written**
>
> - Known classes of evasion, and the current answer to each.
> - How to report an evasion, and how such reports are handled.

## Performance

> **To be written**
>
> - Throughput and memory on reference hardware, by mode and input type.
> - What the caches hold, and their effect on a second scan.
> - Tuning: `CLEAVE_RAYON_THREADS`, `--mode`, the server.

## Compared with other tools

> **To be written**
>
> - Signature antivirus, YARA alone, sandboxes, dependency scanners: what
>   each sees that atomscan does not, and the reverse.
> - Which tools to run together.
