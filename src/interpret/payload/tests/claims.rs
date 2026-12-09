//! What a file says it is: the header and identity lines.

use super::*;

/// A package's self-description reaches the reader on its own line, cut to
/// fit, and is not repeated when it merely echoes the package name.
#[test]
fn package_description_renders_as_an_about_line() {
    let id = identity(serde_json::json!({
        "name": {"value": "@acme/cli-win32-x64", "source": "npm.name"},
        "identifier": {"value": "@acme/cli-win32-x64", "source": "npm.name"},
        "version": {"value": "5.6.1", "source": "npm.version"},
        "description": {
            "value": "Sandbox CLI core binary for Windows x64",
            "source": "npm.description",
        },
        "trust": "unsigned",
    }));
    let lines = identity_lines(&id);
    assert!(
        lines.contains("  about  \"Sandbox CLI core binary for Windows x64\"\n"),
        "{lines}"
    );

    let long = identity(serde_json::json!({
        "description": {"value": "x".repeat(150), "source": "whl.summary"},
        "trust": "unsigned",
    }));
    let lines = identity_lines(&long);
    assert!(
        lines.contains(&format!("about  \"{}…\"", "x".repeat(100))),
        "{lines}"
    );

    let echo = identity(serde_json::json!({
        "identifier": {"value": "left-pad", "source": "npm.name"},
        "description": {"value": "left-pad", "source": "npm.description"},
        "trust": "unsigned",
    }));
    assert!(!identity_lines(&echo).contains("about"));

    // A PE FileDescription that restates its ProductName adds nothing.
    let product = identity(serde_json::json!({
        "name": {"value": "tool.exe", "source": "pe.version.original_filename"},
        "project": {"value": "Acme Tool", "source": "pe.version.product_name"},
        "description": {"value": "acme tool", "source": "pe.version.description"},
        "trust": "unsigned",
    }));
    assert!(!identity_lines(&product).contains("about"));
}

/// A copyright notice becomes one claims token when it names someone other
/// than the company or signer, and is dropped when it only restates them.
#[test]
fn copyright_renders_only_when_it_names_a_different_holder() {
    let differs = identity(serde_json::json!({
        "name": {"value": "sandbox-cli.exe", "source": "pe.version.original_filename"},
        "organization": {"value": "Acme Ltd", "source": "pe.version.company"},
        "copyright": {
            "value": "Copyright (C) 2024 Tencent. All Rights Reserved. Licensed to example users",
            "source": "pe.version.copyright",
        },
        "trust": "unsigned",
    }));
    let lines = identity_lines(&differs);
    assert!(
        lines.contains(&format!(
            "copyright=\"{}…\"",
            "Copyright (C) 2024 Tencent. All Rights Reserved."
        )),
        "{lines}"
    );

    let restates = identity(serde_json::json!({
        "name": {"value": "msvcp140.dll", "source": "pe.version.original_filename"},
        "organization": {"value": "Microsoft Corporation", "source": "pe.signatures[0]"},
        "copyright": {
            "value": "© Microsoft Corporation. All rights reserved.",
            "source": "pe.version.copyright",
        },
        "trust": "platform",
    }));
    assert!(!identity_lines(&restates).contains("copyright"));

    let bare = identity(serde_json::json!({
        "name": {"value": "a.exe", "source": "pe.version.original_filename"},
        "copyright": {"value": "Copyright (C) 2024", "source": "pe.version.copyright"},
        "trust": "unsigned",
    }));
    assert!(!identity_lines(&bare).contains("copyright"));
}

/// A signed PE that claims one company in its version resource and carries
/// another on its Authenticode chain. The headline can only name one of
/// them; the disagreement is the signal, so both must reach the reader.
#[test]
fn pe_identity_shows_the_version_resource_beside_the_signature() {
    let id = identity(serde_json::json!({
        "name": {"value": "setup.exe", "source": "pe.version.original_filename"},
        "project": {"value": "Contoso Updater", "source": "pe.version.product_name"},
        "version": {"value": "3.5.1", "source": "pe.version.file_version"},
        "organization": {"value": "Contoso Ltd", "source": "pe.version.company_name"},
        "signer": {
            "common_name": "Vanguard Tech Limited",
            "organization": "Vanguard Tech Limited",
            "issuer": "DigiCert Trusted G4 Code Signing RSA4096",
            "signed_at": "2024-01-05T00:00:00Z",
            "source": "pe.signatures[0]",
        },
        "trust": "ca_signed",
        "build_path": {"value": "C:\\Users\\dev\\proj\\src\\main.rs", "source": "strings"},
    }));
    let headline = identity_headline(&id).expect("headline");
    let lines = identity_lines(&id);

    // The headline names the signer; the claims line names what the binary
    // says about itself, and the two disagree in plain sight.
    assert!(headline.contains("Vanguard Tech Limited"), "{headline}");
    assert!(lines.contains(r#"product="Contoso Updater""#), "{lines}");
    assert!(lines.contains(r#"company="Contoso Ltd""#), "{lines}");
    // The signer's own words, so the chain can be judged rather than trusted.
    assert!(lines.contains("issuer=\"DigiCert"), "{lines}");
    assert!(lines.contains("at=\"2024-01-05"), "{lines}");
    // The build path still reaches the reader.
    assert!(lines.contains(r"C:\Users\dev"), "{lines}");
    // Nothing the headline already showed is repeated.
    assert!(
        !lines.contains("O=\"Vanguard"),
        "signer org duplicated: {lines}"
    );
    assert!(
        !lines.contains("CN=\"Vanguard"),
        "signer name duplicated: {lines}"
    );
    assert!(
        !lines.contains(r#"file="setup.exe""#),
        "subject duplicated: {lines}"
    );
    assert!(
        !lines.contains(r#"version="3.5.1""#),
        "folded version duplicated: {lines}"
    );
}

/// A Mach-O keeps its team id and bundle version beside the signing
/// identity: a Developer ID whose team does not match the bundle it ships
/// is the same class of tell as the PE above.
#[test]
fn macho_identity_keeps_team_and_bundle_version() {
    let id = identity(serde_json::json!({
        "identifier": {"value": "com.contoso.helper", "source": "macho.bundle_identifier"},
        "version": {"value": "1.4.0", "source": "macho.bundle_version"},
        "team_id": {"value": "AB12CD34EF", "source": "macho.code_signature"},
        "signer": {
            "common_name": "Developer ID Application: Contoso Ltd (AB12CD34EF)",
            "organization": "Contoso Ltd",
            "source": "macho.code_signature",
        },
        "trust": "developer_id",
    }));
    let headline = identity_headline(&id).expect("headline");
    let lines = identity_lines(&id);
    assert!(headline.contains("com.contoso.helper"), "{headline}");
    assert!(headline.contains("developer-id"), "{headline}");
    // The identifier is the subject, so the version is *not* folded in and
    // must be carried here instead.
    assert!(lines.contains(r#"version="1.4.0""#), "{lines}");
    assert!(lines.contains(r#"team="AB12CD34EF""#), "{lines}");
    assert!(lines.contains("CN=\"Developer ID Application"), "{lines}");
}

/// An Office document names an author, a company and the application that
/// produced it. The headline shows two of the three; all three matter when
/// a document arrives from outside the company it claims.
#[test]
fn docx_identity_keeps_company_beside_author_and_producer() {
    let id = identity(serde_json::json!({
        "title": {"value": "Q3 Vendor Invoice", "source": "docprops.core.title"},
        "authors": [
            {"name": "Aleksandr Petrov", "email": "a.petrov@example.invalid",
             "role": "author", "source": "office.creator"},
            {"name": "Finance Bot", "role": "last_modified_by",
             "source": "docprops.core.lastModifiedBy"},
        ],
        "organization": {"value": "Contoso Ltd", "source": "docprops.app.company"},
        "producer": {"value": "Microsoft Office Word", "source": "docprops.app.application"},
        "trust": "unsigned",
    }));
    let headline = identity_headline(&id).expect("headline");
    let lines = identity_lines(&id);
    assert!(headline.contains("Q3 Vendor Invoice"), "{headline}");
    assert!(headline.contains("Aleksandr Petrov"), "{headline}");
    // The company the document claims — dropped from the headline because
    // an author outranked it — and the second party that touched it.
    assert!(lines.contains(r#"company="Contoso Ltd""#), "{lines}");
    assert!(lines.contains("Finance Bot"), "{lines}");
    assert!(lines.contains("(last_modified_by)"), "{lines}");
    // The author the headline already named is not repeated, but their
    // address — which the headline has no room for — is not lost either.
    assert!(!lines.contains("authors  Aleksandr Petrov,"), "{lines}");
    // Unsigned, so the producer is the headline's third slot: not repeated.
    assert!(!lines.contains(r#"producer="Microsoft"#), "{lines}");
}

/// A signed artifact shows its producing tool too: the headline spends its
/// third slot on the trust tier, so the tool would otherwise vanish.
#[test]
fn a_signed_artifact_still_names_its_producing_tool() {
    let id = identity(serde_json::json!({
        "title": {"value": "Quarterly Report", "source": "docprops.core.title"},
        "producer": {"value": "LibreOffice 7.6", "source": "docprops.app.application"},
        "signer": {"common_name": "Contoso Ltd", "source": "ooxml.signature"},
        "trust": "ca_signed",
    }));
    let headline = identity_headline(&id).expect("headline");
    assert!(headline.contains("ca-signed"), "{headline}");
    assert!(!headline.contains("LibreOffice"), "{headline}");
    assert!(
        identity_lines(&id).contains(r#"producer="LibreOffice 7.6""#),
        "{}",
        identity_lines(&id)
    );
}

/// The whole point is that this reaches the LLM view, which has no rich
/// header — only the minimal header plus these lines.
#[test]
fn tiny_view_carries_the_full_identity_block() {
    let mut file = src_file(
        0,
        "setup.exe",
        5,
        vec![finding_with("t/one", Criticality::Notable)],
        vec![ctx_line(
            1,
            "MZ",
            Some(ctx_note("t/one", Criticality::Notable, 1)),
        )],
    );
    file.file_type = "pe".to_string();
    file.identity = Some(identity(serde_json::json!({
        "name": {"value": "setup.exe", "source": "pe.version.original_filename"},
        "project": {"value": "Contoso Updater", "source": "pe.version.product_name"},
        "organization": {"value": "Contoso Ltd", "source": "pe.version.company_name"},
        "signer": {"organization": "Vanguard Tech Limited", "source": "pe.signatures[0]"},
        "trust": "ca_signed",
    })));
    let tiny = render(&report_with_files(vec![file]));
    assert!(tiny.contains("Vanguard Tech Limited"), "{tiny}");
    assert!(tiny.contains(r#"product="Contoso Updater""#), "{tiny}");
    assert!(tiny.contains(r#"company="Contoso Ltd""#), "{tiny}");
}

/// The view keeps the identity lines (claims, unique ids) for a file it
/// renders, but draws no location-less note, whatever its grade. (The plain
/// half of cleave's `terminal_view_trims_counts_claims_ids_and_locationless_notables`.)
#[test]
fn tiny_view_keeps_identity_lines_but_no_locationless_notes() {
    let mut file = src_file(
        0,
        "Installer",
        5,
        vec![
            finding_with("t/notable-note", Criticality::Notable),
            finding_with("t/suspicious-note", Criticality::Suspicious),
            finding_with("t/windowed", Criticality::Notable),
        ],
        vec![ctx_line(
            1,
            "WINDOWED_BYTES",
            Some(ctx_note("t/windowed", Criticality::Notable, 1)),
        )],
    );
    file.file_type = "macho".to_string();
    file.identity = Some(identity(serde_json::json!({
        "name": {"value": "authorization", "source": "macho.name"},
        "project": {"value": "Contoso Updater", "source": "macho.product"},
        "signer": {"organization": "Contoso Ltd", "source": "macho.signature"},
        "unique_ids": {"cdhash": "39aa9a55c001d58cdeadbeef"},
        "trust": "ad_hoc",
    })));
    let tiny = render(&report_with_files(vec![file]));
    assert!(tiny.contains("claims"), "{tiny}");
    assert!(tiny.contains("cdhash"), "{tiny}");
    assert!(tiny.contains("t/windowed"), "{tiny}");
    assert!(!tiny.contains("t/notable-note"), "{tiny}");
    assert!(!tiny.contains("t/suspicious-note"), "{tiny}");
}

/// A signed PE modified after signing carries a valid certificate bag whose
/// image digest no longer matches. The identity must mark the signer as
/// claimed and the signature as tampered rather than generic "unverified".
#[test]
fn tampered_signed_pe_renders_as_claimed_and_tampered() {
    let mut file = src_file(
        0,
        "meeting.exe",
        470,
        vec![
            finding_with(
                "metadata/signature/invalid/tampered/signer::tencent-technology-shenzhen-company-limited",
                Criticality::Notable,
            ),
            finding_with(
                "metadata/signature/certificate/integrity::pe-signature-digest-mismatch",
                Criticality::Suspicious,
            ),
            finding_with("t/windowed", Criticality::Notable),
        ],
        vec![ctx_line(
            1,
            "MZ",
            Some(ctx_note("t/windowed", Criticality::Notable, 1)),
        )],
    );
    file.file_type = "pe".to_string();
    file.identity = Some(identity(serde_json::json!({
        "name": {"value": "腾讯会议", "source": "pe.version.product_name"},
        "version": {"value": "3.37.1.426", "source": "pe.version.file_version"},
        "signer": {
            "common_name": "Tencent Technology (Shenzhen) Company Limited",
            "organization": "Tencent Technology (Shenzhen) Company Limited",
            "subject": "CN=Tencent Technology (Shenzhen) Company Limited,O=Tencent Technology (Shenzhen) Company Limited",
            "issuer": "CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1",
            "signed_at": "2025-08-25T17:08:50Z",
            "source": "pe.signatures[0]",
        },
        "trust": "unverified",
    })));
    let tiny = render(&report_with_files(vec![file]));
    let header = tiny.lines().next().unwrap_or_default();
    assert!(
        header.contains("claimed: Tencent Technology") && header.contains("signed+tampered"),
        "expected claimed + signed+tampered in header: {header}"
    );
    assert!(
        tiny.contains("  claimed-signer  status=\"tampered (modified after signing)\""),
        "expected claimed-signer tampered status line:\n{tiny}"
    );
}

/// A carved embedded PE whose digest-mismatch trait was suppressed because the
/// carved extent does not reproduce the original file stays unverified rather
/// than being mislabelled as tampered.
#[test]
fn suppressed_carved_pe_digest_mismatch_stays_unverified() {
    let mut file = src_file(
        0,
        "installer.exe##pe@0x1000",
        20,
        vec![
            finding_with(
                "metadata/signature/invalid/tampered/signer::sysinternals",
                Criticality::Notable,
            ),
            finding_with(
                "metadata/binary/layout/embedded::embedded-pe-child",
                Criticality::Notable,
            ),
            finding_with("t/windowed", Criticality::Notable),
        ],
        vec![ctx_line(
            1,
            "MZ",
            Some(ctx_note("t/windowed", Criticality::Notable, 1)),
        )],
    );
    file.file_type = "pe".to_string();
    file.suppressions.push(cleave::types::Suppression {
        id: "metadata/signature/certificate/integrity::pe-signature-digest-mismatch".into(),
        crit: Criticality::Suspicious,
        kind: cleave::types::SuppressionKind::Unless,
        by: vec![],
    });
    file.identity = Some(identity(serde_json::json!({
        "name": {"value": "procmon.sys", "source": "pe.version.original_filename"},
        "signer": {"organization": "Microsoft Corporation", "source": "pe.signatures[0]"},
        "trust": "unverified",
    })));
    let tiny = render(&report_with_files(vec![file]));
    assert!(tiny.contains("signed+unverified"), "{tiny}");
    assert!(!tiny.contains("signed+tampered"), "{tiny}");
}

/// Distinct cryptographic states — valid, invalid, compromised, outside-validity,
/// self-signed, tampered ad-hoc, and unsigned — each render with an explicit
/// status label so the grader never confuses them.
#[test]
fn signature_states_render_distinct_status_labels() {
    let make_pe = |trust: &str, verified: bool, extra_finding: Option<&str>| {
        let mut findings = vec![finding_with("t/w", Criticality::Notable)];
        if let Some(id) = extra_finding {
            findings.push(finding_with(id, Criticality::Suspicious));
        }
        let mut f = src_file(
            0,
            "app.exe",
            10,
            findings,
            vec![ctx_line(
                1,
                "MZ",
                Some(ctx_note("t/w", Criticality::Notable, 1)),
            )],
        );
        f.file_type = "pe".to_string();
        let mut id = serde_json::json!({
            "name": {"value": "app.exe", "source": "pe.version.original_filename", "verified": verified},
            "trust": trust,
        });
        if trust != "unsigned" {
            id["signer"] = serde_json::json!({
                "organization": "Contoso Ltd",
                "issuer": "DigiCert CA",
                "source": "pe.signatures[0]",
            });
        }
        f.identity = Some(identity(id));
        render(&report_with_files(vec![f]))
    };

    let valid = make_pe("ca_signed", true, None);
    assert!(valid.contains("signed+valid (ca-signed) ✓"), "{valid}");
    assert!(valid.contains("  signer  status=\"valid\""), "{valid}");
    assert!(!valid.contains("claimed: Contoso"), "{valid}");

    let invalid = make_pe(
        "unverified",
        false,
        Some("metadata/signature/invalid/bad-signature/signer::contoso-ltd"),
    );
    assert!(
        invalid.contains("claimed: Contoso Ltd · signed+invalid"),
        "{invalid}"
    );
    assert!(
        invalid.contains("  claimed-signer  status=\"invalid (signature verification failed)\""),
        "{invalid}"
    );

    let compromised = make_pe(
        "ca_signed",
        true,
        Some("metadata/signature/certificate/compromised::revoked-cert"),
    );
    assert!(
        compromised.contains("claimed: Contoso Ltd · signed+compromised"),
        "{compromised}"
    );
    assert!(
        compromised
            .contains("  claimed-signer  status=\"compromised (revoked/stolen certificate)\""),
        "{compromised}"
    );

    let outside = make_pe(
        "ca_signed",
        true,
        Some("metadata/signature/certificate/integrity::pe-signature-outside-validity-window"),
    );
    assert!(
        outside.contains("signed+outside-validity (ca-signed)"),
        "{outside}"
    );
    assert!(
        outside.contains("  signer  status=\"signed outside certificate validity\""),
        "{outside}"
    );

    let self_signed = make_pe("self_signed", false, None);
    assert!(
        self_signed.contains("claimed: Contoso Ltd · self-signed+valid"),
        "{self_signed}"
    );
    assert!(
        self_signed.contains("  claimed-signer  status=\"self-signed\""),
        "{self_signed}"
    );

    let unsigned = make_pe("unsigned", false, None);
    assert!(unsigned.contains("app.exe · unsigned"), "{unsigned}");

    // Tampered ad-hoc Mach-O detected via filefacts code_page_mismatches with no X.509 signer.
    let mut macho = src_file(
        0,
        "helper",
        25,
        vec![finding_with("t/w", Criticality::Notable)],
        vec![ctx_line(
            1,
            "MH",
            Some(ctx_note("t/w", Criticality::Notable, 1)),
        )],
    );
    macho.file_type = "macho".to_string();
    macho.identity = Some(identity(serde_json::json!({
        "identifier": {"value": "com.example.helper", "source": "macho.code_signature"},
        "trust": "unverified",
    })));
    macho.filefacts = Some(cleave::types::FilefactsView {
        values: serde_json::json!({
            "macho": { "code_signature": { "code_page_mismatches": 2 } }
        })
        .into(),
        ..Default::default()
    });
    let macho_out = render(&report_with_files(vec![macho]));
    assert!(macho_out.contains("signed+tampered"), "{macho_out}");
    assert!(
        macho_out.contains("  signature  status=\"tampered (modified after signing)\""),
        "{macho_out}"
    );
}

/// High-signal unlocated binary structural anomalies surface on a compact
/// `anomalies` line beneath the identity block so bloated decoy strings cannot
/// bury container-tampering evidence.
#[test]
fn structural_binary_anomalies_render_beneath_identity() {
    let mut file = src_file(
        0,
        "trojan.exe",
        200,
        vec![
            finding_with(
                "metadata/binary/section/layout::dominant-low-entropy-writable-data-layout",
                Criticality::Suspicious,
            ),
            finding_with(
                "metadata/binary/section/reloc::relocs-stripped-with-declared-reloc-blocks",
                Criticality::Suspicious,
            ),
            finding_with(
                "metadata/binary/layout/checksum::pe-checksum-mismatch",
                Criticality::Notable,
            ),
            finding_with("t/windowed", Criticality::Notable),
        ],
        vec![ctx_line(
            1,
            "MZ",
            Some(ctx_note("t/windowed", Criticality::Notable, 1)),
        )],
    );
    file.file_type = "pe".to_string();
    file.filefacts = Some(cleave::types::FilefactsView {
        values: serde_json::json!({
            "pe": { "entry_branch_outside_pdata": true }
        })
        .into(),
        ..Default::default()
    });
    let tiny = render(&report_with_files(vec![file]));
    assert!(
        tiny.contains("  anomalies  dominant-low-entropy-data, relocs-stripped-with-reloc-table, pe-checksum-mismatch, entry-branch-outside-pdata\n"),
        "expected compact structural anomalies line:\n{tiny}"
    );
}

// ---------------------------------------------------------------------------
// Dedup and selection
// ---------------------------------------------------------------------------
