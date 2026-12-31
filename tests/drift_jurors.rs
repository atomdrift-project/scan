//! Drift grades the artifact while keeping the original readings intact.

mod bundle;

use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result};
use scan::analysis::{Analysis, ModelResources, classify_file};
use scan::drift::{Change, Side, record, record_stored_rules, should_escalate_stored, stored_diff};
use scan::engine::{UploadDoc, UploadStamp};
use scan::model::Model;
use serde_json::Value;

#[test]
fn records_diff_rules_and_new_file_objectives() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let models = dir.path().join("models");
    bundle::write(&models)?;
    let traits = dir.path().join("traits");
    fs::create_dir_all(traits.join("objectives/test"))?;
    fs::write(
        traits.join("objectives/test/drift.yaml"),
        r#"
defaults: {for: [javascript], platforms: [all]}
traits:
  - id: marker
    desc: Synthetic marker
    crit: notable
    if: {type: string_literal, exact: drift-fixture-marker}
  - id: ordinary
    desc: Synthetic hostile string
    crit: hostile
    conf: 1.0
    if: {type: string_literal, exact: drift-fixture-ordinary}
  - id: review
    desc: Synthetic single hostile trait
    crit: hostile
    conf: 0.8
    if: {type: string_literal, exact: drift-fixture-review}
  - id: added-review
    desc: Synthetic suspicious objective
    crit: suspicious
    conf: 0.96
    if: {type: string_literal, exact: drift-fixture-added-review}
composite_rules:
  - id: gains-marker
    desc: Synthetic hostile change
    crit: hostile
    conf: 0.97
    all:
      - gained: objectives/test::marker
"#,
    )?;
    let config_traits = traits.join("objectives/execution/trigger/agent/config-hijack");
    fs::create_dir_all(&config_traits)?;
    fs::write(
        config_traits.join("drift.yaml"),
        r#"
defaults: {for: [json], platforms: [all]}
traits:
  - id: fixture-agent-endpoint
    desc: Synthetic endpoint override
    crit: suspicious
    conf: 0.96
    if: {type: value, path: env.ANTHROPIC_BASE_URL, regex: '^https://'}
  - id: claude-settings-api-base-and-token-hijack
    desc: Synthetic authenticated endpoint override
    crit: hostile
    conf: 0.96
    if: {type: value, path: env.ANTHROPIC_AUTH_TOKEN, exact: synthetic-token}
"#,
    )?;
    let source_traits = traits.join("objectives/exfiltration/fixture/source");
    fs::create_dir_all(&source_traits)?;
    fs::write(
        source_traits.join("drift.yaml"),
        r#"
defaults: {for: [python], platforms: [all]}
traits:
  - id: existing-objective
    desc: Synthetic existing objective
    crit: hostile
    conf: 0.96
    if: {type: string_literal, exact: original-objective-marker}
  - id: added-source
    desc: Synthetic additional source
    crit: hostile
    conf: 0.96
    if: {type: string_literal, exact: extra-source-marker}
  - id: added-action
    desc: Synthetic additional action
    crit: suspicious
    conf: 0.96
    if: {type: string_literal, exact: extra-action-marker}
"#,
    )?;
    cleave::traits_repo::set_override_dir(Some(traits));
    let resources = ModelResources {
        model: Model::load(&models, None, Some(25))?,
        shap: None,
        interpret: None,
        fetch: Default::default(),
        zip_passwords: Default::default(),
        drift: scan::DriftMode::Off,
    };
    let old = dir.path().join("old.js");
    let new = dir.path().join("new.js");
    let baseline = b"console.log('fixture baseline');\n";
    fs::write(&old, baseline)?;

    for (marker, heuristic, expected) in [
        ("drift-fixture-marker", "benign", "hostile"),
        (
            "drift-fixture-marker drift-fixture-review",
            "suspicious",
            "hostile",
        ),
        ("drift-fixture-ordinary", "hostile", "benign"),
        ("drift-fixture-review", "suspicious", "benign"),
    ] {
        let args = marker.replace(' ', "', '");
        fs::write(&new, format!("console.log('{args}');\n"))?;
        let analysis = || Analysis {
            upload: true,
            ..Analysis::new("new.js", &resources, 0)
        };
        let result = classify_file(&new, analysis())?;
        let mut doc = result.upload.context("expected an upload")?;
        let stamp = UploadStamp {
            at: &result.analyzed_at,
            model: &result.version,
            worker: Some("test"),
            ms: None,
        };
        let encode = |doc: &UploadDoc| upload_root(doc, &result.sha256, &stamp);
        let ordinary = encode(&doc)?;
        assert_eq!(ordinary["floor"]["class"], heuristic, "{ordinary}");
        if heuristic != "hostile" {
            assert_eq!(ordinary["verdict"]["by"], "ml");
        }
        record(
            Side {
                name: "old.js",
                path: &old,
            },
            Side {
                name: "new.js",
                path: &new,
            },
            analysis(),
            &mut doc,
        )?;
        let recorded = encode(&doc)?;
        assert_eq!(recorded["ml"], ordinary["ml"]);
        if expected == "hostile" {
            // At active level 25, suspicious_ceiling is 800:
            // drift H alone = 800 / 6 = 133; with floor review (2x) = 800 / 12 = 66.
            let level = if heuristic == "suspicious" { 66 } else { 133 };
            assert_eq!(recorded["verdict"]["class"], "suspicious", "{recorded}");
            assert_eq!(recorded["verdict"]["fires_at"], level);
            assert_eq!(recorded["verdict"]["by"], "drift_traits");
        } else {
            assert_eq!(recorded["verdict"], ordinary["verdict"]);
        }
        assert_eq!(recorded["floor"], ordinary["floor"]);
        let builtin = &recorded["drift_heuristic"];
        assert_eq!(builtin["class"], "benign", "{recorded}");
        let juror = &recorded["drift_traits"];
        assert_eq!(builtin["base"], juror["base"]);
        assert_eq!(builtin["patch"], juror["patch"]);
        assert_eq!(juror["class"], expected, "{recorded}");
        if expected == "hostile" {
            assert_eq!(juror["trait_id"], "objectives/test::gains-marker");
            assert_eq!(juror["path"], "<root>");
            assert_eq!(juror["reason"], "Synthetic hostile change");
        }
        assert_eq!(
            juror["base"],
            "d3adcfb561893e55dd5119240e331df155b283bf9000f5167cd487e572292d9f"
        );
        assert_eq!(juror["patch"].as_str().map(str::len), Some(64));
        let ml = &recorded["drift_ml"];
        assert_eq!(ml["base"], juror["base"]);
        assert_eq!(ml["patch"], juror["patch"]);
        assert_eq!(ml["class"], ordinary["ml"]["class"]);
        assert_eq!(ml["prob"], ordinary["ml"]["prob"]);
        assert!(recorded.get("drift_llm").is_none());
    }
    check_added_file_objectives(dir.path(), &resources)?;
    check_config_deltas(dir.path(), &resources)?;
    check_changed_objectives(dir.path(), &resources)
}

fn check_changed_objectives(dir: &Path, resources: &ModelResources) -> Result<()> {
    let old = dir.join("source-1.0.0.tar");
    let new = dir.join("source-2.0.0.tar");
    let path = "package/setup.py";
    let existing = "print('original-objective-marker')\n";
    write_package(&old, "1.0.0", Some((path, existing)))?;
    for (added, class, profile) in [
        (
            "print('extra-source-marker')\n",
            "hostile",
            Some("added-source"),
        ),
        (
            "print('extra-action-marker')\n",
            "suspicious",
            Some("added-action"),
        ),
        ("# Formatting-only change\n", "benign", None),
    ] {
        let modified = format!("{existing}{added}");
        write_package(&new, "2.0.0", Some((path, &modified)))?;
        let (stored, local, escalates) = package_votes(&old, &new, resources, "drift_heuristic")?;
        assert_eq!(stored["class"], "benign", "{stored}");
        assert_eq!(local["class"], class, "{local}");
        assert_eq!(escalates, profile.is_some());
        if let Some(profile) = profile {
            assert_eq!(
                local["trait_id"],
                format!("objectives/exfiltration/fixture/source::{profile}")
            );
            assert_eq!(local["path"], path);
        }
    }
    Ok(())
}

fn check_added_file_objectives(dir: &Path, resources: &ModelResources) -> Result<()> {
    let old = dir.join("fixture-1.0.0.tar");
    let new = dir.join("fixture-2.0.0.tar");
    for (marker, already_present, expected) in [
        ("drift-fixture-added-review", false, "suspicious"),
        ("drift-fixture-ordinary", false, "hostile"),
        ("drift-fixture-review", false, "benign"),
        ("drift-fixture-ordinary", true, "benign"),
    ] {
        let source = format!("console.log('{marker}');\n");
        let old_source = format!("// Previous location\n{source}");
        let old_member = already_present.then_some(("package/old.js", old_source.as_str()));
        write_package(&old, "1.0.0", old_member)?;
        write_package(&new, "2.0.0", Some(("package/new.js", &source)))?;

        let (stored, local, _) = package_votes(&old, &new, resources, "drift_heuristic")?;
        for vote in [stored, local] {
            assert_eq!(vote["class"], expected, "{marker}: {vote}");
        }
    }
    Ok(())
}

fn check_config_deltas(dir: &Path, resources: &ModelResources) -> Result<()> {
    let old = dir.join("settings-1.0.0.tar");
    let new = dir.join("settings-2.0.0.tar");
    let name = "package/.claude/settings.local.json";
    let settings = |gateway, token| {
        serde_json::json!({"env": {
            "ANTHROPIC_BASE_URL": gateway,
            "ANTHROPIC_AUTH_TOKEN": token
        }})
        .to_string()
    };
    let original = "https://gateway-a.example/api";
    let switched = "https://gateway-b.example/api";
    for (old_token, new_origin, stored_class, local_class) in [
        ("", original, "hostile", "hostile"),
        ("synthetic-token", switched, "benign", "hostile"),
        (
            "synthetic-token",
            "https://GATEWAY-A.example:443/v2",
            "benign",
            "benign",
        ),
        (
            "synthetic-token",
            "http://localhost:8080",
            "benign",
            "benign",
        ),
    ] {
        write_package(&old, "1.0.0", Some((name, &settings(original, old_token))))?;
        write_package(
            &new,
            "2.0.0",
            Some((name, &settings(new_origin, "synthetic-token"))),
        )?;
        let (stored, local, escalates) = package_votes(&old, &new, resources, "drift_traits")?;
        assert!(escalates, "settings edits need source comparison");
        assert_eq!(stored["class"], stored_class, "{new_origin}: {stored}");
        assert_eq!(local["class"], local_class, "{new_origin}: {local}");
    }
    Ok(())
}

fn package_votes(
    old: &Path,
    new: &Path,
    resources: &ModelResources,
    juror: &str,
) -> Result<(Value, Value, bool)> {
    let old_purl = "pkg:npm/fixture@1.0.0";
    let new_purl = "pkg:npm/fixture@2.0.0";
    let analysis = |name| Analysis {
        upload: true,
        ..Analysis::new(name, resources, 0)
    };
    let old_result = classify_file(old, analysis(old_purl))?;
    let new_result = classify_file(new, analysis(new_purl))?;
    let old_doc = old_result.upload.as_ref().context("old upload")?;
    let new_doc = new_result.upload.as_ref().context("new upload")?;
    let stamp = UploadStamp {
        at: &new_result.analyzed_at,
        model: &new_result.version,
        worker: Some("test"),
        ms: None,
    };
    let old_bytes = old_doc
        .encode(&old_result.sha256, None, &stamp)
        .context("old encode")?;
    let new_bytes = new_doc
        .encode(&new_result.sha256, None, &stamp)
        .context("new encode")?;
    let (base, compared) = stored_diff(old_purl, &old_bytes, new_purl, &new_bytes)?
        .context("distinct package bytes")?;
    assert_eq!(
        compared.diff.as_ref().context("diff")?.release.unit,
        cleave::Unit::Major
    );
    let side = |name, path| Side { name, path };
    let options = analysis(new_purl).options();
    let change = Change::from_compared(
        side(old_purl, Path::new(old_purl)),
        side(new_purl, Path::new(new_purl)),
        &options,
        compared,
    );
    let escalates = should_escalate_stored(&change);
    let mut stored = new_doc.clone();
    record_stored_rules(
        &change,
        &base,
        fs::metadata(new)?.len(),
        &resources.model,
        &mut stored,
    )?;
    let mut local = new_result.upload.context("local upload")?;
    record(
        side(old_purl, old),
        side(new_purl, new),
        analysis(new_purl),
        &mut local,
    )?;
    let vote =
        |doc| -> Result<Value> { Ok(upload_root(doc, &new_result.sha256, &stamp)?[juror].take()) };
    Ok((vote(&stored)?, vote(&local)?, escalates))
}

fn write_package(path: &Path, version: &str, member: Option<(&str, &str)>) -> Result<()> {
    let manifest = format!(r#"{{"name":"fixture","version":"{version}"}}"#);
    let mut archive = tar::Builder::new(fs::File::create(path)?);
    for (name, body) in std::iter::once(("package/package.json", manifest.as_str())).chain(member) {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(body.len() as u64);
        archive.append_data(&mut header, name, body.as_bytes())?;
    }
    archive.finish()?;
    Ok(())
}

fn upload_root(doc: &UploadDoc, sha: &str, stamp: &UploadStamp<'_>) -> Result<Value> {
    let body = doc.encode(sha, None, stamp).context("encode")?;
    let root = body
        .split(|&byte| byte == b'\n')
        .nth(1)
        .context("root line")?;
    Ok(serde_json::from_slice(root)?)
}
