# Scanning packages and dependencies

A supply-chain attack arrives as code you never chose to read: a dependency,
an installer, a CI action. Atomdrift Scan fetches any of them and judges it
before it reaches your build.

## Scan a package by name

```bash
# The pkg: prefix is optional:
atomscan purl npm/left-pad@1.3.0
atomscan purl pkg:pypi/requests@2.31.0
```

The argument is a [Package URL](https://github.com/package-url/purl-spec).
Leave the version off and you get the registry's current release.

atomscan downloads and unpacks the package. It does not install it, and it
never runs an install script. Above the verdict you get what the registry
says about the package: its age, publisher, downloads, license, and any
deprecation notice.

## Scan a download

```bash
atomscan url https://example.com/install.sh
```

If you were about to pipe that URL into a shell, scan it first. atomscan
fetches the bytes and judges them; nothing is executed.

## Compare two releases

```bash
atomscan drift npm/left-pad@1.3.0
atomscan drift npm/left-pad@1.1.0 npm/left-pad@1.3.0
```

A hijacked package is usually yesterday's package plus a few lines. `drift`
judges only what the newer release added, so you can check an upgrade before
you take it.

Name one package and it is held against the release before it. Name two and the
older comes first; each can then be a package, a URL, a file or a directory.

The release before is the next lower version its registry still offers. A final
release is not held against a prerelease. This works for npm, PyPI, Cargo,
RubyGems, Go, Maven, NuGet, Composer, Open VSX and Debian. It asks the
registry only, so it works with `--local`.

A Debian release is compared twice over: its source package and its built
`.deb`. Add `?arch=source` or `?arch=arm64` to compare just one.

| Exit | What the newer release did |
| --- | --- |
| `1` | Added something hostile |
| `2` | Added something suspicious |
| `5` | Added neither, but scans as hostile, as the older one did |
| `6` | Added neither, but scans as suspicious, as the older one did |
| `0` | None of these. Anything bad it removed is not counted. |

Errors exit as [a scan's](INTEGRATION.md#gate-on-the-exit-code) do.

`drift` is experimental: its verdicts, options and JSON may change between
releases.

Add `--patch FILE` to save the changed text as a unified diff. Changed
binaries, and text inside a `.deb`, are named in it and not shown.

Both releases are graded as a scan grades them, with the same models and the
same sensitivity. References the newer release adds are
[followed](#following-references) and judged as part of what it added.

A release that starts to depend on a package npm withdrew as malware is hostile,
whatever else it changed. An ordinary scan says the same.

One new hostile finding makes a release hostile. Anything weaker needs a second
signal that agrees, because ordinary releases often gain one suspicious
behavior. A suspicious finding counts when:

- there is one about a file and another about the change itself, or
- the model's score climbed to at least 20 times the old odds, for the whole
  release or for the added and changed files scored on their own.

A climb in the score with no such finding makes a release suspicious at most. A
finding with nothing to second it is still listed, under a benign verdict.

With [`--llm`](LLM.md), a model also reads the change beside the changelog and
says what the changelog leaves out. It is sent the findings, the lines added to
the changelog, and up to 96 KB of the diff, riskiest files first. An alarm from
it makes a release suspicious at most. It never lowers a verdict, and if it
can't answer, the verdict stands without it.

To see what the model and the LLM make of a release without our rules, add
`--test-trait-downgrades`, which counts every suspicious and hostile finding as
notable, or `--test-trait-drops`, which leaves every finding out. These are for testing:
the verdict and exit code change with them. `--test-prompt` prints what the LLM
would be sent, without asking it, and needs no `--llm`.

## Scan a project

```bash
atomscan ./project
```

atomscan reads the manifests and lock files in the tree and, by default,
follows what they name.

## Following references

A package can be clean in itself and still depend on, or download, one that
is not. `--follow` fetches what the scanned artifact refers to, analyzes it,
and folds the result back into the verdict. It is experimental.

Choose what to follow:

- `dependencies`: what manifests and lock files declare
- `references`: packages and URLs named by install and download commands
- `ci-actions`: third-party actions named in CI configuration (this also
  implies `dependencies`)
- `all`: everything above
- `none`: only the artifact you asked about

A bare `--follow`, and the default, select `all`. `atomscan serve` uses the
same defaults.

`--follow-depth N` sets how many steps to follow. The default is `1`: what
the artifact refers to, and nothing those payloads refer to in turn. `2`
reaches a dependency's own dependencies. Each step multiplies the downloads,
so raise it deliberately.

```bash
atomscan --follow=none ./project              # this tree only
atomscan --follow=dependencies ./project      # only declared dependencies
atomscan --follow --follow-depth 2 ./project  # two steps deep
```

`SCAN_FOLLOW` sets the default for a whole deployment.

A server that stays silent for 1.5 seconds is given up on, and not asked
again. After three timeouts in a row, from any servers, atomscan assumes you
may be offline and follows nothing new for a minute. URLs that appear only in
source comments are not followed, unless the file also looks like a
downloader.

Following contacts registries and the hosts an artifact names; see
[Privacy and network behavior](privacy.md).

## Encrypted archives

atomscan tries common passwords on its own; give it more with
`--zip-password`, as many times as you need:

```bash
atomscan --zip-password infected sample.zip
```
