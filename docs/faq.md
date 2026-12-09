# Frequently asked questions

Short answers, each with a link to the long one.

## General

### What is Atomdrift Scan?

An ML-based malware scanner, designed to detect 0-day attacks against
the software supply-chain. Point it at a file, archive, package, URL, or
running process and it tells you whether it is benign, suspicious, or
hostile. See [Getting started](getting-started.md).

### How is it different from an antivirus?

Rather than waiting for someone to report a sample and publish its signature
or hash, Atomdrift Scan judges never-before-seen code by what it does.
[How it works](how-it-works.md) explains the pipeline.

### Does it replace my antivirus?

No. atomscan reports what it finds; it does not watch your system, quarantine
files, or remove them. Use it as one layer. See
[the limits](how-it-works.md#limits).

### What does it cost?

Nothing. The scanner is Apache 2.0, and the `oss` rule feed is free with no
account. Paid plans get new rules sooner: the `oss` feed trails by up to
eight days.

### Which platforms does it run on?

We publish release binaries for Linux, macOS, Windows, FreeBSD, and illumos.
The [README](../README.md#coverage) lists the architectures.

### Do I need a GPU or an LLM?

No. The models run on a CPU, and `--llm` is optional.

## Verdicts

### Is a benign verdict proof that a file is safe?

No. It means atomscan found no reason to flag it.
[The limits](how-it-works.md#limits) say what it cannot see.

### It flagged a tool I trust. Why?

Security tools and malware do a lot of the same things. Read the evidence on
the card, and if you still think atomscan is wrong, we want to know: see
[Fixing a wrong verdict](wrong-verdicts.md).

### Can I suppress or allow-list a finding?

Not yet. Until you can, see
[Accepting a known finding](results.md#accepting-a-known-finding).

### What does FPR 25 mean?

On a continuous-curve model, it targets 25 false positives per 100
million benign files. It is not the default for every model. Without a
selector, Scan uses the model's recommendation, or 25 for an older saved
record without policy metadata. See
[CI and automation](INTEGRATION.md#set-the-false-positive-level).

### What does the percentage mean?

How far the model leans toward hostile. It is scaled for display, so don't
treat it as a probability. See
[Understanding results](results.md#the-percentage).

### Why did the same file get two different verdicts?

Something changed between the runs: the rules, the level, an answer from
Uplink, or a dependency that was fetched. Compare `atomscan version` on both,
and try again with `--local`. See
[Reproducibility](how-it-works.md#reproducibility).

### What does exit code 4 mean?

The rule engine ran degraded, so the scan used fewer rules than exist. Treat
it as "run it again", not as a verdict.

## Privacy

### Are my files uploaded?

No, unless you configure a hopper (`--hopper` or `SCAN_HOPPER`). By default
atomscan sends SHA-256 digests and public package names to Atomdrift Uplink,
and `--local` stops even that. See
[Privacy and network behavior](privacy.md).

### Does it need a network connection?

By default it uses one: to update rules, look up digests, and fetch
dependencies. Once the rules are installed, `--offline` makes no connection
at all.

### Does it run the files it scans?

Never. It reads them. It does run `7z`, `upx`, and `innoextract` to unpack
them, if you have those installed.

### What does `--llm` send?

Excerpts of code and the findings about them, to the endpoint you name, which
by default is on your own machine. `atomscan -f interpret FILE` prints exactly
what would be sent.

## Operation

### How often do the rules change?

Every day. atomscan refreshes them whenever yours are more than 24 hours old.

### How large is the download?

The NSRL allowlist is about 512 MiB the first time. After that, updates only
fetch what changed.

### Why install 7-Zip, upx, and innoextract?

They unpack formats atomscan does not unpack itself, so without them some
contents go unscanned. Install upstream 7-Zip rather than `p7zip`.

### Why was the scan so fast?

Files that match the known-good filters are skipped. Use `--mode slow` if you
want every file scanned in full.

### Can it open an encrypted archive?

Yes, if it has the password. It tries the common ones on its own; give it
more with `--zip-password`.

### Can it scan a running system?

`atomscan ps` scans the executables of running processes, and `atomscan sys`
adds the common persistence and staging locations. Both are experimental.

### How do I use it in CI?

Gate on the exit code. [CI and automation](INTEGRATION.md) shows how.

## Project

### Where do I get help?

Start with this page. If your question is not here, open an issue in the
relevant GitHub repository: the common ones end up on this page. Support is
best-effort; for commercial support, see
[Support](https://atomdrift.org/support/).

### How do I report a wrong verdict?

See [Fixing a wrong verdict](wrong-verdicts.md#report-it).

### How do I report a security vulnerability?

See [SECURITY.md](../SECURITY.md).

### Where are the rules?

In the [traits](https://github.com/atomdrift-project/traits) repository. We
accept changes to them; see
[Fixing a wrong verdict](wrong-verdicts.md#send-it-to-us).

### How do I contribute?

Contributions are welcome; [CONTRIBUTING.md](../CONTRIBUTING.md) covers the
toolchain, `make lint`, and `make test`.

## Questions still to answer

> **To be written**
>
> Add each question only when users have asked it. Record the date each
> answer was last checked.
>
> **Comparisons**
>
> - How does it compare with ClamAV, VirusTotal, YARA, and dependency
>   scanners? One paragraph each, linking the published comparison.
> - Should I run it alongside them?
>
> **Licensing**
>
> - Under what terms are the rules and the models distributed?
> - May I use it commercially, or ship it inside a product?
> - May I redistribute or mirror the rule feeds?
>
> **Plans and accounts**
>
> - What does each plan include, and how do I sign a CI runner in?
> - What happens to scans when a plan lapses?
>
> **Performance**
>
> - How long does a large repository take? How much memory?
> - How do I make it faster?
>
> **Troubleshooting**
>
> - The install script failed.
> - It cannot reach the network from behind a proxy.
> - "The rule set was incomplete" keeps appearing.
> - A `.dmg` or installer shows no contents.
> - macOS refuses to run the binary.
> - The scan stops on a very large or deeply nested archive.
>
> **Stability**
>
> - What does "experimental" promise?
> - How are versions numbered, and what may change between them?
> - Is the JSON output stable?
>
> **Trust**
>
> - Who maintains the project, and how is it funded?
> - How are the rules reviewed before release?
> - Has the scanner been audited?
