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
or hash, Atomdrift Scan locally judges never-before-seen code by what it does.
[How it works](how-it-works.md) explains the pipeline.

### Does it replace my antivirus?

No. atomscan reports what it finds; it does not watch your system, quarantine
files, or remove them. Use it as one layer. See [the limits](how-it-works.md#limits).

### What does it cost?

Nothing. The scanner and rules are open-source (Apache 2.0).

### How often do the rules update?

Every 8 days.

If that's too slow, we offer two options:

- Project sponsors get rule updates every 2 days.
- Zero-Day Feed customers get rule updates every 15 minutes.

To get started, sign up at https://console.atomdrift.com/

### Which platforms does it run on?

We publish release binaries for Linux, macOS, Windows, FreeBSD, and illumos.
The [README](../README.md#coverage) lists the architectures. We aim to run anywhere - patches welcome!

### Do I need a GPU or an LLM?

No. The models run on a CPU. There is optional local LLM support via `--llm` if you want an additional review by one.

## Verdicts

### Is a benign verdict proof that a file is safe?

No, it just means we didn't detect anything. In this life, there are no guarantees.

### It flagged a tool I trust. Why?

Who knows! If you know the SHA256 checksum for the file, you can file an appeal by clicking the Rescan button on [Atomdrift OpenHash](https://sha256.is/). Fresh re-interpretations are generally published within 15 minutes of submission.

The most likely false-positives are other tools that implement security scanners. Them's just the rules.

### Can I suppress or allow-list a finding?

Not yet!

### What does the percentage mean?

How far the model leans toward hostile. It is scaled for display, so don't
treat it as a probability. See [Understanding results](results.md#the-percentage).

## Privacy

### Are my files uploaded?

No.

### Does it need a network connection?

No, but it does use ony by default for the following:

- Downloading new rules
- Checking the [Atomdrift OpenHash](https://sha256.is/) threat-feed for any details relating to a SHA256 or PURL.

If you want to operate strictly airgapped, use `--offline`.

### Does it run the files it scans?

Fuck no.

### What does `--llm` send?

If you use the optional LLM grader, it sends notable excerpts to the LLM for it's opinion. For example:

```
== PRIMARY lithium.sparc64 ==
lithium.sparc64 elf 2.0MB 848
// os/env — 139820 LD_PRELOAD environment variable
139820: LD_PRELOAD= LD_AUDIT= LD_PRELOAD LD_AUDIT
139860- LD_DEBUG

// process/debug — 139890 Unix debugger and tracing-tool name lexicon
// process/debug — 139908 References Frida server or agent
// anti-analysis/tool-detect — 1398e0 Frida dynamic-instrumentation ref
139890: gdb lldb strace ltrace rr  radare2 r2  rizin
1398d0: ghidra ida frida valgrind /libfrida frida-ag
139910: ent frida-gadget frida-server lldb-server liblldb
139950- lib

// communications/ip — 139987 IPv4-shaped binary text; may be version
// fs/path — 1399d0 Hidden path prefix in /tmp
139987:  31.59.220.93 LITHIUM_HOST LITHIUM_PORT host ./lithi
1399c7: um.conf /tmp/.lithium.conf /etc/lithium.conf /var/ru
139a07- n/.lithium.conf

// fs/path — 139a18 Native binary references transient staging path
// fs/path — 139a40 Hidden file in /var/tmp
// fs/proc — 139a70 Process executable path template via /proc
// fs/proc — 139a80 Procfs process stat path template
139a18: /dev/shm/.lithium.conf /tmp/.lithium /var/tmp/.lithium
139a58: lithium LITHIUM_TAG /proc/%d/exe /proc/%d/stat /proc
139a98-  (deleted) /tmp /dev/shm /var/run
```

This allows atomdrift get 

## Operation

### How large is the rules download?

As of December 2026, roughly 1GiB. We'd like to make it smaller in the future.

### Why install 7-Zip, upx, and innoextract?

These are strictly optional, but it helps fills in a couple of file extraction gaps. For most people, there's no need to do this.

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

Open up an issue in this repository.

For commercial support, see [Support](https://atomdrift.org/support/).

### How do I report a security vulnerability?

See [SECURITY.md](../.github/SECURITY.md). TL;DR: open an issue.

### Where are the rules?!?!?!

In the [traits](https://github.com/atomdrift-project/traits) repository. 

### How do I contribute?

Contributions are welcome; [CONTRIBUTING.md](../.github/CONTRIBUTING.md) covers the
toolchain, `make lint`, and `make test`.
