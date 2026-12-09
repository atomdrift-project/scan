//! What a file says it is: the header line, and the signer, product and
//! trust claims beneath it.

use std::fmt::Write as _;

use cleave::output::sample_text;
use cleave::types::{Criticality, FileAnalysis, SuppressionKind};

use super::{format_size, tiny_field, tiny_path};

/// Contact addresses shown per file; a file can list hundreds.
const MAX_EMAILS: usize = 4;

/// Maximum structural anomaly tokens surfaced beneath a file's identity block.
const MAX_ANOMALIES: usize = 6;

/// High-signal unlocated binary structural anomalies surfaced beneath identity
/// so bloated decoy strings cannot bury tampering or container-geometry facts.
/// Ordered from strongest tampering/evasion signals to supporting context.
const STRUCTURAL_ANOMALIES: &[(&str, &str)] = &[
    (
        "metadata/binary/header/geometry::pe-entry-branch-outside-pdata",
        "entry-branch-outside-pdata",
    ),
    (
        "metadata/binary/header/geometry::pe-entry-point-outside-pdata",
        "entry-point-outside-pdata",
    ),
    (
        "metadata/binary/header/geometry::pe-init-data-header-size-mismatch",
        "header-data-size-mismatch",
    ),
    (
        "metadata/binary/header/geometry::pe-code-header-size-mismatch",
        "header-code-size-mismatch",
    ),
    (
        "metadata/binary/section/layout::dominant-low-entropy-writable-data-layout",
        "dominant-low-entropy-data",
    ),
    (
        "metadata/binary/section/reloc::relocs-stripped-with-declared-reloc-blocks",
        "relocs-stripped-with-reloc-table",
    ),
    (
        "metadata/binary/section/permission::pe-multiple-executable-writable-sections",
        "multiple-rwx-sections",
    ),
    (
        "metadata/binary/layout/overlay::large-near-zero-entropy-overlay",
        "large-zero-filler-overlay",
    ),
    (
        "metadata/binary/layout/overlay::large-high-entropy-overlay",
        "large-high-entropy-overlay",
    ),
    (
        "metadata/binary/layout/checksum::pe-checksum-mismatch",
        "pe-checksum-mismatch",
    ),
    (
        "metadata/hardening/mitigation::post-2020-timestamp-without-aslr",
        "no-aslr-post-2020",
    ),
];

/// Emit a single compact `  anomalies  ...` line when high-signal unlocated
/// binary structural anomalies fired on `file`. Omitted when none fired so
/// clean files pay zero tokens.
pub(super) fn render_anomalies(out: &mut String, file: &FileAnalysis) {
    let mut labels: Vec<&'static str> = Vec::new();
    let push = |labels: &mut Vec<&'static str>, label: &'static str| {
        if labels.len() < MAX_ANOMALIES && !labels.contains(&label) {
            labels.push(label);
        }
    };

    for &(rule_id, label) in STRUCTURAL_ANOMALIES {
        if file
            .findings
            .iter()
            .any(|f| f.src.is_none() && f.crit != Criticality::Filtered && f.id == rule_id)
        {
            push(&mut labels, label);
        }
    }

    // Also inspect `filefacts` structural flags directly when present, in case
    // the report predates a corresponding YAML rule.
    if let Some(values) = file.filefacts.as_ref().map(|ff| &ff.values) {
        if values
            .get("pe.entry_branch_outside_pdata")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            push(&mut labels, "entry-branch-outside-pdata");
        }
        if values
            .get("pe.entry_point_outside_pdata")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            push(&mut labels, "entry-point-outside-pdata");
        }
    }

    if !labels.is_empty() {
        let _ = writeln!(out, "  anomalies  {}", labels.join(", "));
    }
}

/// Cryptographic integrity verdict for a signed file's signature, refined
/// beyond `filefacts::Trust` (which folds tampered, cryptographically broken,
/// and unchecked signatures alike into `Trust::Unverified`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SignatureStatus {
    /// No signature present.
    Unsigned,
    /// Signature verifies and covers the file's bytes (tier comes from `id.trust`).
    Valid,
    /// Signature is present, but verification could not be completed or its
    /// integrity was not confirmed against the whole image.
    Unverified,
    /// Signature's own cryptography failed verification.
    Invalid,
    /// File bytes were modified after signing (Authenticode digest mismatch or
    /// Mach-O code-page mismatch).
    Tampered,
    /// Signing certificate is known compromised, leaked, or revoked.
    Compromised,
    /// Signature cryptography verified and covers the bytes, but the attested
    /// signing time fell outside the certificate's validity window.
    OutsideValidity,
}

/// Default signature status derived from `filefacts::Trust` alone when no
/// per-file findings or `filefacts` values are supplied.
fn default_signature_status(id: &filefacts::Identity) -> SignatureStatus {
    use filefacts::Trust;
    match id.trust {
        Trust::Unsigned => SignatureStatus::Unsigned,
        Trust::System
        | Trust::Platform
        | Trust::DeveloperId
        | Trust::CaSigned
        | Trust::SelfSigned
        | Trust::AdHoc => SignatureStatus::Valid,
        _ => SignatureStatus::Unverified,
    }
}

/// Refine a file's signature status from its native findings, suppressions,
/// and parsed `filefacts` values so post-signing tampering and broken
/// signatures are never collapsed into a generic "unverified" label.
pub(super) fn signature_status(file: &FileAnalysis, id: &filefacts::Identity) -> SignatureStatus {
    let has_native = |pred: &dyn Fn(&str) -> bool| {
        file.findings
            .iter()
            .any(|f| f.src.is_none() && f.crit != Criticality::Filtered && pred(f.id.as_str()))
    };
    let is_carved_child = has_native(&|tid| {
        tid == "metadata/binary/layout/embedded::embedded-pe-child"
            || tid == "metadata/signature/certificate/integrity::non-whole-signed-image-context"
    });
    let unless_suppressed = |rule_id: &str| {
        file.suppressions
            .iter()
            .any(|s| s.kind == SuppressionKind::Unless && s.id == rule_id)
    };
    let digest_suppressed = is_carved_child
        || unless_suppressed(
            "metadata/signature/certificate/integrity::pe-signature-digest-mismatch",
        );
    let invalid_suppressed = is_carved_child
        || unless_suppressed(
            "metadata/signature/certificate/integrity::pe-signature-not-verifiable",
        );

    let values = file.filefacts.as_ref().map(|ff| &ff.values);
    let pe_integrity = values
        .and_then(|v| v.get("pe.signature_integrity"))
        .and_then(serde_json::Value::as_str);
    let pe_digest_matches = values
        .and_then(|v| v.get("pe.signatures[0].digest_matches"))
        .and_then(serde_json::Value::as_bool);
    let pe_signed_within_validity = values
        .and_then(|v| v.get("pe.signatures[0].signed_within_validity"))
        .and_then(serde_json::Value::as_bool);
    let macho_page_mismatch = values
        .and_then(|v| v.get("macho.code_signature.code_page_mismatches"))
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|pages| pages > 0);

    // 1. Tampered (bytes changed after signing).
    if has_native(&|tid| {
        tid == "metadata/signature/certificate/integrity::pe-signature-digest-mismatch"
    }) || macho_page_mismatch
        || (!digest_suppressed
            && (has_native(&|tid| tid.starts_with("metadata/signature/invalid/tampered"))
                || pe_integrity == Some("tampered")))
    {
        return SignatureStatus::Tampered;
    }

    // 2. Cryptographically invalid signature.
    if has_native(&|tid| {
        tid == "metadata/signature/certificate/integrity::pe-signature-not-verifiable"
    }) || (!invalid_suppressed
        && (has_native(&|tid| tid.starts_with("metadata/signature/invalid/bad-signature"))
            || (pe_integrity == Some("invalid") && pe_digest_matches != Some(true))))
    {
        return SignatureStatus::Invalid;
    }

    // 3. Compromised / leaked / revoked certificate.
    if has_native(&|tid| tid.starts_with("metadata/signature/certificate/compromised")) {
        return SignatureStatus::Compromised;
    }

    // 4. Signed outside the certificate's validity window.
    if has_native(&|tid| {
        tid == "metadata/signature/certificate/integrity::pe-signature-outside-validity-window"
    }) || (!is_carved_child && pe_signed_within_validity == Some(false))
    {
        return SignatureStatus::OutsideValidity;
    }

    default_signature_status(id)
}

/// Whether the signer certificate's name is only an unauthenticated *claim*
/// rather than a CA-vouched, intact signature covering this file.
fn signer_is_claimed(id: &filefacts::Identity, status: SignatureStatus) -> bool {
    !matches!(
        status,
        SignatureStatus::Valid | SignatureStatus::OutsideValidity
    ) || matches!(
        id.trust,
        filefacts::Trust::SelfSigned
            | filefacts::Trust::AdHoc
            | filefacts::Trust::Unverified
            | filefacts::Trust::Unsigned
    )
}

/// The `path\ttype size score[\theadline]` line that opens a file's block.
pub(super) fn header(out: &mut String, file: &FileAnalysis) {
    out.push_str(&tiny_field(&tiny_path(&file.path)));
    out.push('\t');
    out.push_str(&tiny_field(&file.file_type));
    out.push(' ');
    out.push_str(&format_size(file.size));
    let _ = write!(out, " {}", file.score);
    if let Some(headline) = file.identity.as_ref().and_then(|id| {
        let status = signature_status(file, id);
        identity_headline_with_status(id, status, Some(file.file_type.as_str()))
    }) {
        out.push('\t');
        out.push_str(&headline);
    }
    out.push('\n');
}

/// The identity claims the headline consumed, by value.
///
/// Mirrors [`identity_headline`]'s selection exactly so [`render_identity`]
/// can show everything it *didn't* pick without repeating what it did. Kept
/// beside the headline rather than derived from its rendered string: the
/// headline truncates and joins, and matching on that text would silently
/// start duplicating the moment either changes.
fn headline_claims(id: &filefacts::Identity) -> Vec<&str> {
    use filefacts::Trust;
    let mut used = Vec::new();
    // what — the subject, in the same order the headline tries them.
    if let Some(c) = &id.identifier {
        used.push(c.value.as_str());
    } else if let Some(c) = &id.title {
        used.push(c.value.as_str());
    } else if let Some(c) = &id.name {
        used.push(c.value.as_str());
        // The version is folded into the subject only when the name is used.
        if let Some(v) = &id.version {
            used.push(v.value.as_str());
        }
    }
    // who — the responsible party, most authoritative first.
    if let Some(s) = id.signer.as_ref().and_then(signer_name) {
        used.push(s);
    } else if let Some(a) = id.authors.first().and_then(author_name) {
        used.push(a);
    } else if let Some(c) = &id.organization {
        used.push(c.value.as_str());
    } else if let Some(c) = &id.team_id {
        used.push(c.value.as_str());
    }
    // provenance — the producing tool stands in only when nothing signed it
    // (and no signature failure overrode it).
    if matches!(id.trust, Trust::Unsigned)
        && let Some(c) = &id.producer
    {
        used.push(c.value.as_str());
    }
    used
}

/// Supplementary identity lines: every claim the artifact makes about itself
/// that the headline had no room for, plus the forensic fields that never
/// belonged in a headline (the build path — which often leaks the dev
/// account — contact emails, stable unique ids).
///
/// These are rendered as labelled pairs rather than folded into prose because
/// the *disagreements* are the point. A PE whose version resource names one
/// company while its Authenticode chain names another, a document whose
/// author is not the account that produced it, a Mach-O whose bundle id does
/// not match its team — each is a supply-chain signal that only exists when
/// both halves are on the page. The headline shows one of each pair by
/// design; this shows the rest, and lets the reader notice.
///
/// Emitted only when present, so most files render nothing here.
#[cfg(test)]
pub(super) fn render_identity(out: &mut String, id: &filefacts::Identity) {
    render_identity_with_status(out, id, default_signature_status(id));
}

/// Supplementary identity lines for `file`, incorporating its refined
/// [`SignatureStatus`] (tampered, invalid, valid, etc.).
pub(super) fn render_identity_for_file(
    out: &mut String,
    file: &FileAnalysis,
    id: &filefacts::Identity,
) {
    render_identity_with_status(out, id, signature_status(file, id));
}

fn render_identity_with_status(
    out: &mut String,
    id: &filefacts::Identity,
    status: SignatureStatus,
) {
    let used = headline_claims(id);
    let fresh = |v: &str| !v.is_empty() && !used.contains(&v);

    // What it claims to be, beyond the one the headline picked.
    let mut claims: Vec<String> = Vec::new();
    {
        let mut push_claim = |key: &str, claim: &Option<filefacts::Claim>, max: usize| {
            if let Some(c) = claim
                && fresh(&c.value)
            {
                claims.push(format!("{key}=\"{}\"", truncate_end(&c.value, max)));
            }
        };
        push_claim("product", &id.project, 48);
        push_claim("company", &id.organization, 48);
        push_claim("file", &id.name, 48);
        push_claim("title", &id.title, 48);
        push_claim("id", &id.identifier, 64);
        push_claim("version", &id.version, 24);
        push_claim("team", &id.team_id, 32);
        push_claim("producer", &id.producer, 32);
        // The rights holder, unless it only restates the company or the signer
        // (`© Microsoft Corporation. All rights reserved.` beside a Microsoft
        // signature says nothing new). A holder that differs from both is a
        // disagreement worth a token.
        if let Some(c) = &id.copyright {
            let holder = copyright_holder(&c.value);
            let restates = [
                id.organization.as_ref().map(|o| o.value.as_str()),
                id.signer.as_ref().and_then(|s| s.organization.as_deref()),
            ]
            .into_iter()
            .flatten()
            .any(|company| copyright_holder(company) == holder);
            if !holder.is_empty() && !restates && fresh(&c.value) {
                claims.push(format!("copyright=\"{}\"", truncate_end(&c.value, 48)));
            }
        }
    }
    if !claims.is_empty() {
        let _ = writeln!(out, "  claims  {}", claims.join(" "));
    }

    // What it says it is for, in the publisher's words. Prose rather than a
    // token, so it gets its own line. It is the claim the behaviour is held
    // against: a package calling itself a "CLI core binary for Windows x64"
    // is expected to ship executables.
    if let Some(c) = &id.description
        && fresh(&c.value)
        && ![&id.name, &id.project, &id.title, &id.identifier]
            .into_iter()
            .flatten()
            .any(|other| other.value.trim().eq_ignore_ascii_case(c.value.trim()))
    {
        let _ = writeln!(out, "  about  \"{}\"", truncate_end(&c.value, 100));
    }

    // Who signed it, in the signature's own words. The headline reduces a
    // signer to one name; a chain that a reader can compare against the
    // claims above needs the issuer, subject, and cryptographic status too.
    let status_note = signer_status_note(id, status);
    if let Some(signer) = &id.signer {
        let mut parts: Vec<String> = Vec::new();
        if let Some(note) = status_note {
            parts.push(format!("status=\"{note}\""));
        }
        for (key, value) in [
            ("CN", &signer.common_name),
            ("O", &signer.organization),
            ("subject", &signer.subject),
            ("issuer", &signer.issuer),
            ("at", &signer.signed_at),
        ] {
            if let Some(v) = value
                && fresh(v)
            {
                parts.push(format!("{key}=\"{}\"", truncate_end(v, 64)));
            }
        }
        if !parts.is_empty() {
            let label = if signer_is_claimed(id, status) {
                "claimed-signer"
            } else {
                "signer"
            };
            let _ = writeln!(out, "  {label}  {}", parts.join(" "));
        }
    } else if matches!(
        status,
        SignatureStatus::Tampered
            | SignatureStatus::Invalid
            | SignatureStatus::Compromised
            | SignatureStatus::OutsideValidity
    ) && let Some(note) = status_note
    {
        let _ = writeln!(out, "  signature  status=\"{note}\"");
    }

    // Every named party, not just the one the headline chose.
    let authors: Vec<String> = id
        .authors
        .iter()
        .filter_map(|a| {
            let name = a.name.as_deref().or(a.email.as_deref())?;
            if !fresh(name) {
                return None;
            }
            let mut text = truncate_end(name, 48);
            if let Some(email) = a.email.as_deref().filter(|e| Some(*e) != a.name.as_deref()) {
                let _ = write!(text, " <{}>", truncate_end(email, 48));
            }
            let _ = write!(text, " ({})", a.role);
            Some(text)
        })
        .collect();
    if !authors.is_empty() {
        let _ = writeln!(out, "  authors  {}", authors.join(", "));
    }

    // Where it says it lives. A repository or homepage that disagrees with the
    // package name is the classic clone-and-rename tell.
    let urls: Vec<String> = id
        .urls
        .iter()
        .map(|u| format!("{:?}={}", u.kind, truncate_end(&u.url, 72)).to_lowercase())
        .collect();
    if !urls.is_empty() {
        let _ = writeln!(out, "  links  {}", urls.join(" "));
    }

    if let Some(bp) = &id.build_path {
        let _ = writeln!(out, "  build  {}", truncate_mid(&bp.value, 72));
    }
    if !id.emails.is_empty() {
        let emails: Vec<String> = id
            .emails
            .iter()
            .take(MAX_EMAILS)
            .map(|e| truncate_end(e, 48))
            .collect();
        let _ = writeln!(out, "  contact  {}", emails.join(", "));
    }
    if !id.unique_ids.is_empty() {
        let ids: Vec<String> = id
            .unique_ids
            .iter()
            .map(|(k, v)| format!("{k}={}", truncate_end(v, 16)))
            .collect();
        let _ = writeln!(out, "  ids  {}", ids.join(" "));
    }
}

/// The concise identity headline: the 2-3 facts a security engineer
/// actually needs — *what it claims to be*, *who is responsible*, and
/// *how it's signed* — deduplicated, never a 100-field dump.
///
/// Shape: `<what> — <who> · <provenance>`.
/// - **what**: the canonical id / title / name (version folded in for
///   packages). For binaries this is the bundle id; for documents the
///   title; for packages `name version`.
/// - **who**: the responsible party, picked in order of authority —
///   verified signer org, then named author/maintainer, then a claimed
///   company, then a publisher namespace, then an explicit `ad hoc`.
/// - **provenance**: the trust tier when signed (System/Developer-ID/…),
///   otherwise the producing tool (Word/Excel/…) for documents.
///
/// Each slot is dropped when absent or when it would merely echo another.
/// Returns `None` when there is nothing worth showing.
#[cfg(test)]
pub(super) fn identity_headline(id: &filefacts::Identity) -> Option<String> {
    identity_headline_with_status(id, default_signature_status(id), None)
}

fn identity_headline_with_status(
    id: &filefacts::Identity,
    status: SignatureStatus,
    file_type: Option<&str>,
) -> Option<String> {
    use filefacts::Trust;

    // what — canonical identity; fold the version in for package-style names.
    let what = match (&id.identifier, &id.title, &id.name) {
        (Some(c), _, _) | (None, Some(c), _) => Some(truncate_end(&c.value, 48)),
        (None, None, Some(c)) => Some(match &id.version {
            Some(v) => truncate_end(&format!("{} {}", c.value, v.value), 48),
            None => truncate_end(&c.value, 48),
        }),
        (None, None, None) => None,
    };

    // who — responsible party, most authoritative first. `ad hoc` stands
    // in only when nothing is named. A signer whose signature is tampered,
    // invalid, unverified, or self-signed is marked `claimed:` so the reader
    // never treats an unverified certificate subject as a verified vendor.
    let (raw_who, from_signer) = if let Some(s) = id.signer.as_ref().and_then(signer_name) {
        (Some(s), true)
    } else {
        (
            id.authors
                .first()
                .and_then(author_name)
                .or_else(|| id.organization.as_ref().map(|c| c.value.as_str()))
                .or_else(|| id.team_id.as_ref().map(|c| c.value.as_str()))
                .or_else(|| matches!(id.trust, Trust::AdHoc).then_some("ad hoc")),
            false,
        )
    };
    let who = raw_who
        .map(|w| truncate_end(w, 28))
        // Dropped when it just echoes `what`.
        .filter(|w| Some(w.as_str()) != what.as_deref())
        .map(|w| {
            if from_signer && signer_is_claimed(id, status) {
                format!("claimed: {w}")
            } else {
                w
            }
        });

    // provenance — signature status/trust tier when signed, else the producing
    // tool (or explicit `unsigned` for native code-signed binary formats).
    let third = if status != SignatureStatus::Unsigned {
        Some(trust_text(id, status))
    } else {
        id.producer
            .as_ref()
            .map(|c| truncate_end(&c.value, 28))
            .filter(|p| Some(p.as_str()) != who.as_deref())
            .or_else(|| {
                file_type
                    .is_some_and(|ft| matches!(ft, "pe" | "dll" | "macho"))
                    .then(|| "unsigned".to_string())
            })
    };

    // Assemble at most three parts. `—` introduces the party; `·` the rest.
    let mut parts: Vec<(&str, String)> = Vec::new();
    if let Some(w) = what {
        parts.push(("·", w));
    }
    if let Some(w) = who {
        parts.push(("—", w));
    }
    if let Some(t) = third {
        parts.push(("·", t));
    }
    if parts.is_empty() {
        return None;
    }
    let mut s = String::new();
    for (i, (sym, text)) in parts.iter().enumerate() {
        if i > 0 {
            let _ = write!(s, " {sym} ");
        }
        s.push_str(text);
    }
    Some(s)
}

/// The name a signature gives its signer: the organization, else the common
/// name. Shared by the headline and [`headline_claims`] so the two agree.
fn signer_name(signer: &filefacts::Signer) -> Option<&str> {
    signer
        .organization
        .as_deref()
        .or(signer.common_name.as_deref())
}

/// An author's name, else their email.
fn author_name(author: &filefacts::Party) -> Option<&str> {
    author.name.as_deref().or(author.email.as_deref())
}

/// Whether a file is signed by the platform vendor with a signature that
/// verified one of its claims, and raised nothing above notable.
///
/// Such a file's header and identity lines already say what it is (a
/// Microsoft-signed C runtime, an Apple system library). Listing its
/// capabilities, the file and memory APIs every runtime imports, spends the
/// LLM view's budget on facts that argue neither way and pushes the
/// artifact's own code further down the page.
pub(super) fn vouched_and_quiet(file: &FileAnalysis) -> bool {
    use filefacts::Trust;
    let Some(id) = &file.identity else {
        return false;
    };
    let vouched = matches!(id.trust, Trust::Platform | Trust::System)
        && claim_verified(id)
        && signature_status(file, id) == SignatureStatus::Valid;
    vouched
        && !file
            .findings
            .iter()
            .any(|f| f.src.is_none() && f.crit >= Criticality::Suspicious)
}

/// Human-readable cryptographic status note for the `signer` / `claimed-signer`
/// detail line beneath the file header.
fn signer_status_note(id: &filefacts::Identity, status: SignatureStatus) -> Option<&'static str> {
    use filefacts::Trust;
    match status {
        SignatureStatus::Unsigned => None,
        SignatureStatus::Tampered => Some("tampered (modified after signing)"),
        SignatureStatus::Invalid => Some("invalid (signature verification failed)"),
        SignatureStatus::Compromised => Some("compromised (revoked/stolen certificate)"),
        SignatureStatus::OutsideValidity => Some("signed outside certificate validity"),
        SignatureStatus::Unverified => Some("unverified"),
        SignatureStatus::Valid => match id.trust {
            Trust::SelfSigned => Some("self-signed"),
            Trust::AdHoc => Some("ad-hoc"),
            _ => Some("valid"),
        },
    }
}

/// The signature status and trust tier label for the headline, suffixed with
/// `✓` when a valid signature cryptographically verified one of the identity
/// claims.
fn trust_text(id: &filefacts::Identity, status: SignatureStatus) -> String {
    use filefacts::Trust;
    match status {
        SignatureStatus::Tampered => "signed+tampered".to_string(),
        SignatureStatus::Invalid => "signed+invalid".to_string(),
        SignatureStatus::Compromised => "signed+compromised".to_string(),
        SignatureStatus::Unverified => "signed+unverified".to_string(),
        SignatureStatus::Unsigned => "unsigned".to_string(),
        SignatureStatus::OutsideValidity => match id.trust {
            Trust::System => "signed+outside-validity (system)".to_string(),
            Trust::Platform => "signed+outside-validity (platform)".to_string(),
            Trust::DeveloperId => "signed+outside-validity (developer-id)".to_string(),
            Trust::CaSigned => "signed+outside-validity (ca-signed)".to_string(),
            Trust::SelfSigned => "self-signed+outside-validity".to_string(),
            _ => "signed+outside-validity".to_string(),
        },
        SignatureStatus::Valid => {
            let word = match id.trust {
                Trust::System => "signed+valid (system)",
                Trust::Platform => "signed+valid (platform)",
                Trust::DeveloperId => "signed+valid (developer-id)",
                Trust::CaSigned => "signed+valid (ca-signed)",
                Trust::SelfSigned => "self-signed+valid",
                Trust::AdHoc => "ad-hoc+valid",
                _ => "signed+valid",
            };
            if claim_verified(id) {
                format!("{word} ✓")
            } else {
                word.to_string()
            }
        }
    }
}

/// Whether a signature cryptographically verified one of the identity claims.
fn claim_verified(id: &filefacts::Identity) -> bool {
    [
        &id.name,
        &id.identifier,
        &id.organization,
        &id.team_id,
        &id.version,
        &id.project,
    ]
    .into_iter()
    .flatten()
    .any(|c| c.verified)
}

/// A claim value cut to `max` characters keeping head and tail (for paths:
/// `/home/user/…/main.rs`), with the sample's controls and invisible
/// characters made visible first (see [`sample_text`]).
fn truncate_mid(s: &str, max: usize) -> String {
    let s = sample_text(s);
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max {
        return s.into_owned();
    }
    let head = max.saturating_sub(1) / 2;
    let tail = max.saturating_sub(1) - head;
    let h: String = chars[..head].iter().collect();
    let t: String = chars[chars.len() - tail..].iter().collect();
    format!("{h}…{t}")
}

/// The rights holder a copyright notice names, folded for comparison: the
/// letters left once the `©` / `(c)` / `Copyright` / `All rights reserved`
/// boilerplate, years and punctuation are gone. Applied to a company name too,
/// so `© 2024 Tencent. All rights reserved.` and `Tencent` compare equal.
fn copyright_holder(s: &str) -> String {
    let lower = s.to_lowercase();
    let stripped = ["all rights reserved", "copyright", "(c)"]
        .iter()
        .fold(lower, |acc, boilerplate| acc.replace(boilerplate, " "));
    stripped.chars().filter(|c| c.is_alphabetic()).collect()
}

/// A claim value cut to `max` characters, with the sample's controls and
/// invisible characters made visible first (see [`sample_text`]).
fn truncate_end(s: &str, max: usize) -> String {
    let s = sample_text(s);
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max {
        return s.into_owned();
    }
    let h: String = chars[..max].iter().collect();
    format!("{h}…")
}
