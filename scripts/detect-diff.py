#!/usr/bin/env python3
"""Diff two `atomscan --format json` outputs by detection outcome.

Used by `make check-typed-detection` to prove a performance change did not
alter WHAT is detected, only how fast. Each output line is a decision record
(docs/JSON.md); records are keyed by `sha256`, so paths and temp dirs don't
matter. Compared per record:

  - the verdict: (decision, severity, fires_at)
  - the findings it names: the set of (id, crit, file)

Exit 0 = identical detection, 1 = any difference (printed), 2 = usage or
parse error, including an output with no decision records at all (a format
change must never read as "identical").
"""

import json
import sys


def load(path):
    verdicts = {}  # sha256 -> (decision, severity, fires_at)
    findings = {}  # (sha256, id, crit, file) -> True
    paths = {}  # sha256 -> path or purl, for fetch-drift filtering
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            sha = rec.get("sha256")
            if not isinstance(sha, str) or not sha:
                continue
            verdicts[sha] = (rec.get("decision"), rec.get("severity"), rec.get("fires_at"))
            paths[sha] = rec.get("path") or rec.get("purl") or ""
            for finding in rec.get("findings") or []:
                key = (sha, finding.get("id"), finding.get("crit"), finding.get("file", ""))
                findings[key] = True
    if not verdicts:
        raise ValueError(f"{path}: no decision records (is it `--format json` output?)")
    return verdicts, findings, paths


def diff_maps(name, a, b, limit=20):
    bad = 0
    for k in sorted(a.keys() - b.keys(), key=str):
        bad += 1
        if bad <= limit:
            print(f"  {name} removed: {k}")
    for k in sorted(b.keys() - a.keys(), key=str):
        bad += 1
        if bad <= limit:
            print(f"  {name} added:   {k}")
    for k in sorted(a.keys() & b.keys(), key=str):
        if a[k] != b[k]:
            bad += 1
            if bad <= limit:
                print(f"  {name} changed: {k}: {a[k]} -> {b[k]}")
    if bad > limit:
        print(f"  ... and {bad - limit} more {name} differences")
    return bad


def is_fetch_derived(path):
    """Content pulled over the network by --follow, not shipped in the corpus.

    Its presence varies run to run (transient registry failures, rate limits),
    so a fetch-enabled comparison must not hard-fail on it.
    """
    return ".registry.json" in path or path.startswith("pkg:") or "!!pkg:" in path


def main():
    args = [a for a in sys.argv[1:] if a != "--allow-fetch-drift"]
    allow_fetch_drift = len(args) != len(sys.argv) - 1
    if len(args) != 2:
        print(f"usage: {sys.argv[0]} [--allow-fetch-drift] baseline.json current.json", file=sys.stderr)
        return 2
    try:
        av, af, ap = load(args[0])
        bv, bf, bp = load(args[1])
    except (OSError, ValueError) as e:
        print(f"detect-diff: {e}", file=sys.stderr)
        return 2
    if allow_fetch_drift:
        # Fetch-derived findings are reported but do not fail the diff; corpus
        # records and their verdicts remain the hard gate.
        fetched = lambda f, p: {k for k in f if is_fetch_derived(k[3]) or is_fetch_derived(p.get(k[0], ""))}
        a_drift, b_drift = fetched(af, ap), fetched(bf, bp)
        af = {k: v for k, v in af.items() if k not in a_drift}
        bf = {k: v for k, v in bf.items() if k not in b_drift}
        print(
            f"fetch drift (non-fatal): {len(a_drift - b_drift)} gone, "
            f"{len(b_drift - a_drift)} new fetch-derived findings"
        )
    bad = diff_maps("verdict", av, bv) + diff_maps("finding", af, bf)
    if bad:
        print(f"DETECTION CHANGED: {bad} difference(s)")
        return 1
    print(f"detection identical: {len(av)} verdicts, {len(af)} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
