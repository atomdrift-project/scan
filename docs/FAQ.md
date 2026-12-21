# Frequently asked questions

## General

### Does it replace my antivirus?

Nope. Point atomscan at a file, package, URL, or process and it'll tell you
what looks fishy. It doesn't watch your machine, quarantine files, or delete anything.

### How does it spot brand-new malware?

A file can be brand new and still pull some very old tricks. We look at
[what the code can do](how-it-works.md), even if we've never seen that file.

### What does it cost?

The scanner and rules are free and open source (Apache 2.0).

### How often do the rules update?

We publish open-source rules every 8 days and sponsor updates every 2 days.
The [Zero-Day Feed](https://console.atomdrift.com/) gets updates as soon as
they pass QA. Run `atomscan rules update` to grab the latest for your feed.

### Where does it run?

We ship binaries for Linux, macOS, Windows, FreeBSD, and illumos.
[Install it](getting-started.md#install) or [use a container](containers.md).

### Do I need a GPU or an LLM?

Your CPU will do just fine. [LLM support](LLM.md) is optional.

## Verdicts

### It flagged a tool I trust. Why?

Security tools and malware have a lot in common. Both might scan a network
or poke around in another process. [Check what triggered the finding](results.md).

Think we got it wrong? Look up the file's SHA-256 on
[Atomdrift OpenHash](https://sha256.is/) and click **Rescan**.
You can also [report a false positive or a miss](https://github.com/atomdrift-project/scan/issues/new).

### Can I suppress a finding?

Not yet. For a file you've verified, [make an exception in CI](results.md#when-a-file-is-flagged)
for that exact SHA-256.

### Does benign mean safe?

No. It means we didn't flag it. [Here's what we can miss](how-it-works.md#limits).

### What does the percentage mean?

How strongly the model leans toward hostile. [Read a sample result](results.md#the-percentage).

## Privacy

### Does it run the files it scans?

Hell no.

### Does it upload my files?

By default, no. [OpenHash](privacy.md#atomdrift-openhash) looks up hashes
and public package names. [Optional services](privacy.md#optional-services)
can receive code excerpts or entire files.

### Can I scan offline?

Yes. [Download the rules and models first](privacy.md#scanning-offline),
then run `atomscan --offline ./project`.

## Operation

### Why was the scan so fast?

We skip files we already know are good. Try [`--mode slow`](how-it-works.md#scan-modes)
to scan them too.

### Do I need 7-Zip, UPX, or innoextract?

They're optional. They help unpack disk images, packed executables, and
Windows installers. For APFS images, use [upstream 7-Zip](https://7-zip.org/).

### Can it open encrypted archives?

It tries common passwords. Add more with [`--zip-password`](packages.md#encrypted-archives).

### Can it scan a running system?

`atomscan ps` scans running executables. `atomscan sys` also checks common
persistence and staging locations. Both are experimental.

### How do I use it in CI?

Run `atomscan .` and [check the exit code](INTEGRATION.md#gate-on-the-exit-code).

## Project

- [Where are the rules?](https://github.com/atomdrift-project/traits)
- [How do I contribute?](../.github/CONTRIBUTING.md)
- [How do I report a security vulnerability?](../.github/SECURITY.md)
- [Open an issue](https://github.com/atomdrift-project/scan/issues/new) or [get commercial support](https://atomdrift.org/support/).
