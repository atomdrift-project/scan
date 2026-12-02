# Atomdrift Scan documentation

Atomdrift Scan (`atomscan`) tells you whether a file, archive, package, URL,
or running process is benign, suspicious, or hostile, by reading what the
code does. It never runs it.

## Start here

| If you want to | Read |
| --- | --- |
| Install it and run your first scan | [Getting started](getting-started.md) |
| Read a verdict and act on it | [Understanding results](results.md) |
| Vet a package and everything it depends on | [Scanning packages and dependencies](packages.md) |
| Gate a pipeline | [CI and automation](INTEGRATION.md) |
| Know what leaves your machine | [Privacy and network behavior](privacy.md) |
| Know how a verdict is reached, and where it falls short | [How it works](how-it-works.md) |
| Report or fix a wrong verdict | [Fixing a wrong verdict](wrong-verdicts.md) |
| Get a short answer | [FAQ](faq.md) |

## Reference

- [JSON output](JSON.md)
- [Server API](SERVER_API.md)
- [Environment variables](ENVIRONMENT.md)
- Command line: `atomscan --help`, `atomscan <command> --help`

## Design notes

For contributors.

- [`--llm`: design and tuning](interpret-tuning.md)
- [Dependency storage](design/dependencies.md) (proposal)

## Writing these documents

- One topic per file. Start with a `# Title`. No front matter.
- Link to other documents by relative path, so links work on GitHub and on the
  website.
- Write the way the project [README](../README.md) does: talk to the reader
  as "you", keep atomscan as the subject of the sentence, and give the reason
  with the instruction.
- Be confident, and be exact. A claim needs a number or a command behind it.
- Every command and output shown must have been run.
- Mark a gap with a `> **To be written**` block listing what belongs there.
  Remove the block when the section is written.
