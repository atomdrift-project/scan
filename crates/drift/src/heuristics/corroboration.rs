//! Independent evidence from the same newly decoded payload.

use super::{
    Criticality, DECODED, Heuristic, ROOT, Reason, TraitChange, Verdict, disjoint, family,
    shown_path, strong_in, two_sites,
};
use cleave::types::{FileDiffEntry, FileStatus};
use std::collections::HashSet;

struct Rule {
    primary: &'static str,
    linked: &'static str,
    independent: &'static str,
    reason: Reason,
}

const RULES: &[Rule] = &[
    Rule {
        primary: "objectives/impact/infect/script",
        linked: "objectives/execution/payload/network-script-eval",
        independent: "objectives/exfiltration/stealer/input",
        reason: Reason::ScriptInjectionAndTheft,
    },
    Rule {
        primary: "objectives/impact/crypto-manipulation/hijack-transfer",
        linked: "micro-behaviors/communications/http/intercept",
        independent: "objectives/anti-static/obfuscation/obfuscator",
        reason: Reason::ObfuscatedTransferHijack,
    },
];

pub(super) fn added_credential_post(
    files: &[FileDiffEntry],
    novel: &HashSet<&str>,
) -> Option<Heuristic> {
    if !novel.contains("micro-behaviors/communications/http/post") {
        return None;
    }
    files
        .iter()
        .filter(|file| {
            file.status == FileStatus::Added && file.path != ROOT && !file.path.contains(DECODED)
        })
        .find_map(|file| {
            let flow = suppressed_credential_post(&file.scopes.traits.as_ref()?.added)?;
            Some(Heuristic {
                verdict: Verdict::Suspicious,
                reason: Reason::SuppressedCredentialPost,
                path: shown_path(&file.path),
                detail: None,
                trigger_path: None,
                profile: Some(flow.id.clone()),
                supporting_profile: None,
            })
        })
}

fn suppressed_credential_post(gains: &[TraitChange]) -> Option<&TraitChange> {
    let in_folder = |folder, confidence| {
        gains.iter().filter(move |gain| {
            gain.crit >= Criticality::Notable && gain.conf >= confidence && prefix(&gain.id, folder)
        })
    };
    let flow = in_folder(
        "micro-behaviors/communications/http/request/credential-body-flow",
        0.95,
    )
    .find(|gain| gain.spans.iter().any(|span| span[1] != 0))?;
    // The failure handling must be near the outbound body in the new file.
    // The flow trait already identifies what the HTTP operation sends.
    let close = in_folder("micro-behaviors/communications/http/request/payload", 0.9)
        .flat_map(|gain| &gain.spans)
        .any(|&[start, size]| {
            let end = start.saturating_add(size);
            size > 0
                && in_folder(
                    "micro-behaviors/data/control-flow/error-handling/suppress",
                    0.85,
                )
                .flat_map(|gain| &gain.spans)
                .any(|&[offset, length]| length != 0 && offset >= end && offset - end <= 128)
        });
    close.then_some(flow)
}

fn prefix(id: &str, folder: &str) -> bool {
    id.strip_prefix(folder)
        .is_some_and(|tail| tail.starts_with("::") || tail.starts_with('/'))
}

pub(super) fn downloaded_hook(
    pipe: &TraitChange,
    gains: &[TraitChange],
    novel: &HashSet<&str>,
) -> bool {
    const DOWNLOAD: &str = "micro-behaviors/communications/http/download";
    novel.contains(DOWNLOAD)
        && strong_in(gains, "metadata/package/scripts/lifecycle").any(|hook| {
            hook.spans.iter().any(|&span| {
                span[1] > 0
                    && pipe
                        .spans
                        .iter()
                        .any(|&other| other[1] > 0 && !disjoint(span, other))
                    && gains.iter().any(|download| {
                        download.crit >= Criticality::Notable
                            && download.conf >= 0.8
                            && family(&download.id) == DOWNLOAD
                            && download.spans.contains(&span)
                    })
            })
        })
}

pub(super) fn decoded(
    profile: &TraitChange,
    group: &str,
    gains: &[TraitChange],
    novel: &HashSet<&str>,
) -> Option<Reason> {
    let rule = RULES.iter().find(|rule| rule.primary == group)?;
    if novel.contains(rule.linked)
        && novel.contains(rule.independent)
        && strong_in(gains, rule.linked)
            .any(|linked| two_sites(profile, |site| linked.spans.contains(&site)))
        && strong_in(gains, rule.independent).any(|independent| {
            two_sites(independent, |site| {
                profile
                    .spans
                    .iter()
                    .all(|&other| other[1] == 0 || disjoint(site, other))
            })
        })
    {
        Some(rule.reason)
    } else {
        None
    }
}
