# Fixing a wrong verdict

A false positive or a missed detection is a bug, and we want to hear about
it. Often the fix is a change to a rule, which you can make yourself.

## Confirm it

First, rule out the usual suspects:

```bash
# Are your rules current? They change every day.
atomscan -u FILE

# Is this the local verdict, or an outside answer?
atomscan --local FILE

# Was the file analyzed, or skipped as known-good?
atomscan --mode slow FILE

# At what level does the file fire?
atomscan -f json FILE
```

In the JSON, `fires_at` is the lowest level that flags the file, and `-1`
means no level does. A miss at the default level may be a detection at a
higher one.

Check the exit code too: `3` or `4` means the scan did not fully happen, so
there is no verdict to dispute yet.

## Report it

Open an [issue](https://github.com/atomdrift-project/scan/issues/new) and
include what you can of:

- the output of `atomscan version`
- the command you ran
- the line `atomscan -f json FILE` prints for the file
- the sample's SHA-256, and where it can be found
- for a false positive: what the software is, and why the flagged behavior is
  legitimate
- for a miss: what the sample does, and how you know

Never attach live malware to an issue.

A bug that lets a scanned file misbehave is a security issue;
[SECURITY.md](../SECURITY.md) covers it.

## Fix it

A verdict comes from two places:

- **rules**, which live in
  [traits](https://github.com/atomdrift-project/traits). We accept changes to
  them, and its
  [RULES.md](https://github.com/atomdrift-project/traits/blob/main/RULES.md)
  documents the rule language.
- **models**, which live in
  [azoth](https://github.com/atomdrift-project/azoth). They change by
  retraining, so report the sample.

Start with the rules.

### Find the rule

In the JSON, each entry in `findings` has an `id`:

```text
objectives/command-and-control/reverse-shell/dev-tcp::dev-tcp-bash-stdin-redirect
```

The part before `::` is a directory in the traits repository. The part after
is the `id` of a rule in a file there.

### Test your change

Point atomscan at your checkout of the traits repository:

```bash
CLEAVE_TRAITS_DIR=~/src/traits atomscan --no-update FILE
```

Uplink is off when the rules are a git checkout, so the verdict you see is
your rules' own.

### Send it to us

Open a pull request against
[traits](https://github.com/atomdrift-project/traits). We commit accepted
changes to our staging tree first, and they reach the public repository from
there, so expect your fix to arrive with a later rules release.

You don't have to wait for it: your checkout overrides the installed rules
for as long as you point `CLEAVE_TRAITS_DIR` at it.

### Change the scanner

If the problem is a crash, a parse failure, or a wrong exit code,
[CONTRIBUTING.md](../CONTRIBUTING.md) covers the toolchain, `make lint`, and
`make test`.

## Walkthrough: fixing a false positive

> **To be written**
>
> - One real false positive, from the issue to the merged change, with the
>   diff.
> - Choosing the fix: narrow the rule, add an exclusion, or lower its
>   criticality. When each is right.
> - Checking that the fix does not hide real malware: the near-miss test.
> - The validation commands to run before a pull request.

## Walkthrough: fixing a miss

> **To be written**
>
> - One real miss, from the sample to the merged rule.
> - Choosing where the new rule belongs in the hierarchy.
> - Writing the rule: a link to the rule language reference, and the
>   smallest useful example.
> - Combining existing findings instead of writing a new pattern.
> - Checking the new rule against benign software.

## Samples and fixtures

> **To be written**
>
> - How to send a sample to the maintainers without publishing it.
> - Handling confidential or customer samples.
> - Fixture rules: where a test input goes, size limits, compression.
> - Why live malware is never committed, and what is committed instead.

## From merge to users

> **To be written**
>
> - How a pull request against traits is landed through the staging tree,
>   and what the contributor sees happen to it.
> - What happens after a rule is merged: QA, then each feed and its delay.
> - When a reported sample reaches the models.
> - How to confirm a fix has reached your installation
>   (`atomscan rules list`).

## Disputing a review

> **To be written**
>
> - How to contest a reviewer's label (good, bad, dual-use) on a file.
> - Who decides, and how long it takes.

## What maintainers need

> **To be written**
>
> - A checklist for a pull request that will be accepted.
> - Expected response times.
> - How contributors are credited.
