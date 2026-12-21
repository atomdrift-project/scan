# How it works

How do you spot malware nobody's seen before? Start with what the code can do.

Take [our one-line shell script](getting-started.md#see-a-detection). Bash is
pretty handy. So are TCP sockets. Hook an interactive shell's input and output
up to a remote socket, though, and you've got a reverse shell.

## The pipeline

1. **Check the SHA-256.** Local filters recognize known files. [OpenHash](privacy.md#atomdrift-openhash) may already have a verdict.
2. **Unpack the file.** [cleave](https://github.com/atomdrift-project/cleave) opens archives and uses [stng](https://github.com/atomdrift-project/stng) to extract strings, even obfuscated ones.
3. **Identify behaviors.** [Rules](https://github.com/atomdrift-project/traits) pick out clues like the shell and socket above. We call these building blocks *atoms*.
4. **Score the combination.** Our [LightGBM models](https://github.com/atomdrift-project/azoth) weigh those behaviors together. Your [sensitivity setting](INTEGRATION.md#choose-a-sensitivity-level) determines what gets flagged.

A perfectly ordinary installer can download a nasty surprise. When you scan
a local project, atomscan [follows dependencies and downloads](packages.md#following-references)
one step by default and folds what it finds into the verdict. You can also ask an
[LLM for a second opinion](LLM.md).

## Scan modes

| `--mode` | What gets scanned |
| --- | --- |
| `balanced` (default) | Skip known-good files, flag known-bad ones, and investigate the rest. |
| `fast` | Check local filters only. Unknown files stay unanalyzed. |
| `slow` | Skip the filters and scan every file. |

## Reproducibility

Keep the file, the output of `atomscan version`, and your command line.
To compare two runs, use the same rules, models, and sensitivity.
[`--offline`](privacy.md#scanning-offline) keeps changing registry contents,
remote verdicts, and LLM responses out of the comparison.

## Limits

- **We never run the code.** A payload generated at runtime may stay hidden.
- **We can only inspect what we can unpack.** An unknown packer or a [missing password](packages.md#encrypted-archives) can hide files.
- **We look for malicious behavior.** A benign dependency can still have vulnerabilities.
- **We miss things.** See [how we compare](https://atomdrift.org/compare/) or [report a miss](FAQ.md#it-flagged-a-tool-i-trust-why).
