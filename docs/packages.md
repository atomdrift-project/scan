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

Add `--drift` (`--drift=fast|balanced|slow`, bare `--drift` selects `balanced`)
to also run release-drift analysis against the previous release and blend its
jurors into the scan verdict (and onto followed PURL dependencies under
`--follow`). `fast` diffs against a stored baseline from OpenHash (`?full=1`)
or Hopper (behaving like `balanced` under `--local`); `balanced` escalates to a
local previous-release fetch when new 4-level trait directories appear, or on a
baseline miss when the package lands on S0–S9 or any judge flags suspicious;
`slow` always fetches and diffs the previous release locally.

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

### Exit codes

`drift` and any scan with `--drift` share these codes. Without `--drift`, a scan
keeps [its own](INTEGRATION.md#gate-on-the-exit-code).

The first digit says whether it's new. The second says how bad it is.

| | Already there | New |
| --- | --- | --- |
| Dual-use | `11` | `21` |
| Suspicious | `12` | `22` |
| Hostile | `13` | `23` |

| Exit | Meaning |
| --- | --- |
| `0` | Nothing to report. Anything bad that was removed is not counted. |
| `64` | The command line is wrong |
| `66` | A file or release doesn't exist or can't be read |
| `69` | The network or a service didn't answer, or the older release couldn't be compared |
| `70` | Internal error, or some rules failed to load |

If several apply, anything new wins, then a failure, then what was already there.
A finding counts as new unless a finished comparison shows that the older release
was as bad. An interrupted run exits `130`, and a closed output pipe `141`.

To fail a build only on something new, or when there is no answer:

```sh
atomscan drift "$ACCEPTED" "$NEW" || [ $(($? / 10)) -eq 1 ]
```

Let `$ACCEPTED` be the last release someone approved, not just the one before.
The second release of a hijacked package adds nothing to the first, so against
that one it exits `13`. `--drift` always compares with the release before.

Dual-use is a reviewer's ruling that a file is legitimate but open to misuse.
It carries over to the next release for as long as that adds nothing suspicious
or hostile.

`drift` and `--drift=slow` judge a change the same way. They can still differ when:

- `--drift` also grades what the package depends on. A hostile dependency is
  already there only if the older release had it and the dependency's own last
  release was hostile too.
- `fast` and `balanced` may compare stored scans instead of files, or skip the
  comparison. What they can't show to be old counts as new.
- There is no earlier release. `drift` exits `66`. A scan exits on its own verdict
  and says that nothing was compared.

`drift` is experimental: its verdicts, options and JSON may change between
releases.

Add `--patch FILE` to save the changed text as a unified diff. Changed
binaries, and text inside a `.deb`, are named in it and not shown.

Both releases are graded as a scan grades them, with the same models and the
same sensitivity. References the newer release adds are
[followed](#following-references) and judged as part of what it added.

A release that starts to depend on a package npm withdrew as malware is hostile,
whatever else it changed. An ordinary scan says the same.

One new hostile finding makes a release hostile. Built-in drift heuristics can
also flag combinations of new behaviors, even when each trait is only notable.
They check which behavior families are new across the release and which
findings appeared together in a file. Decoded content belongs to its carrier,
but byte offsets are compared only within the same view. An archive summary
can establish a package change. It cannot establish that two operations occur
in the same file.

For a patch, prerelease or same-version change touching at most 16 files,
Drift also checks these patterns. Each warrants **suspicious** at most.
A stronger, more specific verdict takes priority.

A patch that introduces a nonempty npm `preinstall`, `install` or
`postinstall` script in an existing manifest also warrants review. Drift
checks the manifest directly, so this works even when behavior families
stay the same. Go build constraints select source files and require
evidence of what the selected code does.

A release that gains a finding naming known malware also warrants review:
a malware family, or a dependency known to carry malware. The dependency
may be the only thing the release changed.

| Pattern | Evidence required |
|---|---|
| Behavioral expansion | At least eight new behavior families, including an objective, account for at least half the new artifact's families. Removals number at most half the additions. Both sides need whole-artifact counts, including unchanged members. |
| Concentrated execution | A single edit of up to three lines introduces execution and at least two other new families in the edited lines of an existing source file. The original must have at least 40 lines. Each side of the edit is limited to 1 KiB and each file to 1 MiB. |
| Runtime delivery | The same package entrypoint gains a download operation, file writes, process launch and a platform check. A literal URL alone is insufficient. These operations need review because an installer can also perform them legitimately. |
| Public API expansion | A newly declared runtime dependency uses a floating pre-1.0 range such as `^0.4.2` or `~0.8.1`. The same package's public entrypoint adds both an import of that dependency and a matching export. A matching name suggests a connection without proving data flow. |
| Hidden build dependency | Both the Cargo manifest and its sibling lockfile gain source evidence of dependency impersonation. Dependency impersonation and a hidden dependency must both be new to the release. |

`heuristic.detail` shows the counts, source location, entrypoint declaration
or dependency and export names behind these decisions. The API check can
run even when no new behavioral family was recorded. Both entrypoint
checks use the package references resolved by Cleave, including the
default npm entrypoint when no public entrypoint is declared.

When no more specific heuristic applies, Drift votes **suspicious** if a
new `objectives/` family has a newly gained trait rated at least notable
with confidence ≥ 0.90 and nonempty matches at two distinct byte offsets.
The family is the first four levels of the trait path. Both matches must
belong to that one trait in one file view. For a lone objective in a
file or archive member, Drift checks the matched bytes against the previous
version of that file. Moving old code to new offsets does not count.
Decoded views have their own offsets and remain eligible for review
without comparing them to the encoded file.

Web shell source templates need three separate corroborating matches in
the same family. Repeated template delimiters on their own are insufficient.
Collection objectives also require a second objective family that matches
the same site, since applications may legitimately collect data.

Drift favors two qualifying families that cite the same byte range, then
higher confidence. The JSON identifies the primary trait in
`heuristic.profile` and the second, when present, in
`heuristic.supporting_profile`. Shared evidence can describe a single
behavior, so this vote alone cannot make a release hostile.

Drift also checks these combinations in a single file view for any release
size. Each warrants **suspicious** on its own, even when individual words or
API names already occurred elsewhere in the old file.

| Pattern | Evidence required |
|---|---|
| Nested install | A new dependency masquerade pattern, lifecycle hook, package install and dependency setup all cite the same range. The two install behaviors must be new to the release. |
| Package task | A task and a package runner share two distinct matches. A separate setting in that task falls inside a new window control match. |
| Credential POST | A new credential theft pattern and an HTTP header trait share two distinct matches inside one added POST request. |
| Downloaded hook | A gained network download matches a lifecycle hook at the same location, and a gained pipe to an interpreter overlaps that location. |
| Suppressed credential POST | The release gains HTTP POST behavior and adds a file that sends a credential in the request body. A nearby failure suppression match supports review. |

Drift raises the credential POST vote to **hostile** when two distinct
credential value theft traits match separate, nonoverlapping requests to
the same new host. It reads the recorded request ranges in the original
file or archive member and checks that each contains a single literal HTTP
or HTTPS destination. The hostname must be absent from the baseline member,
ignoring ASCII case. A repeated match for one trait, a decoded view alone
or an unavailable source cannot establish this stronger vote.

A newly added decoded view can also vote **hostile** when all three
behaviors are new to the release. Script injection must share two ranges
with remote code loading and cite separate evidence of browser input
theft. Transfer hijacking must share two ranges with an HTTP interceptor
and appear alongside separate evidence of obfuscation. The third behavior
must cite two distinct sites outside the primary finding in the same view.

A stronger combination can vote **hostile** even with downgraded traits.
A newly gained data theft trait and a new credential access, HTTP exfiltration
or cloud exfiltration family must cite the same two new byte ranges at
distinct offsets in one file. An older trait in the same theft family does
not rule out this combination. The theft trait must also cite a separate
location outside the supporting profile. Drift verifies the shared bytes
against the baseline. Decoded views alone cannot establish this combination.

Drift also votes **hostile** when a new destructive build recipe, a new
root filesystem wipe finding and a new directory deletion trait all cite
the same range in the recipe. The recipe finding must cite a second site.

A distribution that removes at least 16 files, at least four times the
number retained, and adds no files warrants review when the package gains
both a degraded dependency and a broken distribution objective.

For example, a newly detected file trigger sharing a location with a backdoor
pattern warrants review. If a strong backdoor finding also shares that site
with new log masking, the heuristic votes hostile. A narrow release that gains
a lookalike dependency while the unused dependency count rises is suspicious.
That change alone doesn't establish that the dependency ran.

Outside the heuristics, an individual suspicious finding needs a second
signal. It counts when

- there is one about a file and another about the change itself, or
- the model's score climbed to at least 20 times the old odds, for the whole
  release or for the added and changed files scored on their own.

A climb in the score with no such finding makes a release suspicious at most. A
finding with nothing to second it is still listed, under a benign verdict.

With [`--llm`](LLM.md), qualifying changes get a second look. The model sees
selected findings, changelog additions and excerpts from the riskiest files
within a 4,000-byte prompt budget. A hostile assessment with verified evidence
can raise the verdict to hostile. The model never lowers a verdict. If it
can't answer, the verdict stands without it.

Use `--test-trait-downgrades` to count every suspicious and hostile finding as
notable. The heuristics still see the behaviors, confidence and recorded
locations. Use `--test-trait-drops` to leave out the findings and disable the
behavior vote. These test modes affect both verdict and exit code.
`--test-prompt` prints what the LLM
would be sent, without asking it, and needs no `--llm`.

### Reading the drift report

The banner identifies the feed and counts the rules used for the comparison.
Drift analyzes both inputs directly, so it omits the hash filter count shown
on bulk scans. Use `atomscan version` to inspect the installed filters.

Read from the verdict down to the evidence. Empty sections are omitted.
The metrics, symbols and strings each have their own ten-row limit across
the entire comparison, including files outside the evidence preview.

| Section | What to look for |
| --- | --- |
| Release and verdict | Older → newer input, release type and version steps when known, then the main reason for the verdict. `STILL` marks a risk present in both releases. |
| Heuristics, TEST and LLM | The behavior or file that triggered a heuristic, any active test mode, and the model's assessment and summary. The LLM line also reports a skipped review, a missing endpoint or an error. |
| Native identity | Mach-O, PE or ELF identity, signer and changed signing dates when available. A changed Mach-O install name appears under **Dylib ID**. A standalone binary can show up to three changed component versions by architecture. `≈` estimates commits from two Git describe counts with the same tag. It cannot establish ancestry. |
| Added traits or file path | Findings beside changed lines or binary offsets with hex and printable bytes. Up to three paths, with one representative per trait family and up to ten findings for a single path or six per path for multiple paths. Findings that share evidence share a preview. |
| Files and references | Files touched out of the total, including counts added and removed. A single changed artifact skips the file count. Checked and unchecked references are counted separately. |
| New install hooks | Newly declared npm lifecycle scripts, listed once by name across the archive and manifests. |
| Strings | Added and removed totals and up to ten distinct new strings with their file paths. The preview favors recognizable hosts, URLs, commands and suspicious paths. It skips very short strings and some binary noise. |
| Imported symbols and Exported symbols | Added and removed totals by kind. Up to ten new symbol names **combined**, with library and file when known. Each kind gets five slots when both have enough examples. Spare slots go to the other kind. |
| Changed metrics | The ten largest distinct numeric changes, one per line, with old → new values, a percentage change and file path when applicable. Identical changes across files share a row with a count of additional files. |

**Trait colors** follow Cleave's criticality scale in Scan's terminal theme.
Hostile captions are bold red, suspicious bold amber, notable blue, baseline
green and component gray. Each caption reflects the trait's own criticality
after any test downgrade, independently of the release verdict.

When a heuristic identifies an install hook, the card shows the manifest,
the changed local script named in the command when available, and the file
that supplied the evidence. This ordering helps trace the change. It does
not prove that the hook reached the payload. Within a file, the finding
supporting the verdict takes priority over other members of its family.

In a text diff, `−` and `+` mark removed and added lines. Long replacement
lines show a window around the first differing byte. On a binary row,
`+` means the match overlaps a newly recorded symbol or string. An unmarked
offset locates the finding without claiming that those bytes changed.
Each group shows up to one unmarked byte row and lists additional raw matches
under `also at`. Under **Decoded**, offsets refer to the named decoded
content. When bytes are unavailable, the offsets accompany the description.

**Reading the change column.** Green `▲` means an increase and red `▼` a
decrease. The colors describe direction only. Percentages use the magnitude
of the old value as the denominator. A move from zero shows an arrow alone.
The arrows also appear when color is disabled.

**Metric selection.** Drift ranks numeric changes retained by Cleave. Cleave
filters out changes below 9% of the larger absolute value and values that
round to the same two decimal places. Drift then ranks by the absolute size
of the change relative to the old value. A fall from 10 to 5 ranks above a
rise from 1,000 to 1,100. For ranking only, a change from zero has the same
weight as a 100% change. If fewer than ten
changes have values on both sides, remaining rows show nonzero measurements
recorded on only one side, largest magnitude first. `now` and `was` identify
the available value. A missing measurement is never assumed to be zero.
After selection, Drift places character and whitespace statistics last
within each group. **Digit share** measures digits as a fraction of
alphanumeric characters. A rise from 2% to 3% appears as `▲ 50.0%`.

**Sample counts.** Symbol and string totals count recorded changes per file
before sampling. The **Strings** metric counts extracted occurrences, so its
difference can disagree with the number of distinct strings added or removed.

Use `atomscan -f json-full drift OLD NEW` to see the full recorded comparison.
The verdict and findings are in `.drift`. Each entry in `.diff.files[]` has
the available `scopes`, including `traits`, `metrics`, `kv`, `symbols` and
`strings`. Use `-f json` for the verdict report alone.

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
