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
5. **Sensitivity.** Your
   [sensitivity level](INTEGRATION.md#choose-a-sensitivity-level), or a
   false-positive-rate level set with `--fpr`, turns that score into benign,
   suspicious, or hostile.

Three optional steps can change the answer:

- [Atomdrift OpenHash](privacy.md#atomdrift-openhash) answers for files it has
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
- **False-positive rates are targets.** They are measured on benign files
  in calibration. Even `--fpr 0` aims for 0.5 false positives per 100 million
  benign files, not none.
- **Rules have an age.** The `oss` feed trails the newest rules by up to
  eight days.
- **Exit code `4` means a degraded scan.** Fewer rules ran than exist, so a
  clean result from that scan proves nothing.

A new technique can slip past every rule and model. When one does, we want to
know: see [It flagged a tool I trust](FAQ.md#it-flagged-a-tool-i-trust-why).

## One sample, start to finish

> **To be written**
>
> - A single real sample traced through each stage, with the intermediate
>   output of each: extracted strings, findings, score, false-positive-rate
>   level, verdict.
> - The pipeline diagram (`docs/media/diagram.png`), redrawn to match these steps.

## Accuracy

See [how it compares](https://atomdrift.org/compare/) with other scanners.
