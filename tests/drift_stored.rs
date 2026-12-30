//! Equal-truncation stored v8 NDJSON diff and `balanced` escalation tests.

mod bundle;

use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result};
use scan::analysis::{Analysis, ModelResources, classify_file};
use scan::drift::{Change, Side, record_stored_rules, should_escalate_stored, stored_diff};
use scan::engine::UploadStamp;
use scan::model::Model;

#[test]
fn stored_v8_diff_uses_equal_truncation_and_escalates_on_new_trait_dir() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let models = dir.path().join("models");
    bundle::write(&models)?;
    let traits = dir.path().join("traits");
    fs::create_dir_all(traits.join("objectives/test/drift/stored"))?;
    fs::write(
        traits.join("objectives/test/drift/stored/rules.yaml"),
        r#"
defaults: {for: [javascript], platforms: [all]}
traits:
  - id: baseline-marker
    desc: Baseline marker
    crit: notable
    if: {type: string_literal, exact: drift-stored-baseline}
  - id: added-marker
    desc: Added marker in new dir
    crit: notable
    if: {type: string_literal, exact: drift-stored-added}
composite_rules:
  - id: gains-stored-marker
    desc: Synthetic hostile stored change
    crit: hostile
    conf: 0.97
    all:
      - gained: objectives/test/drift/stored::added-marker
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
    let quiet = dir.path().join("quiet.js");
    fs::write(&old, b"console.log('drift-stored-baseline');\n")?;
    fs::write(
        &new,
        b"console.log('drift-stored-baseline', 'drift-stored-added');\n",
    )?;
    fs::write(
        &quiet,
        b"console.log('drift-stored-baseline', 'harmless');\n",
    )?;

    let classify = |path: &Path, name: &str| -> Result<(scan::ScanResult, Vec<u8>)> {
        let analysis = Analysis {
            upload: true,
            ..Analysis::new(name, &resources, 0)
        };
        let result = classify_file(path, analysis)?;
        let doc = result.upload.as_ref().context("upload")?;
        let stamp = UploadStamp {
            at: &result.analyzed_at,
            model: &result.version,
            worker: Some("test"),
            ms: None,
        };
        let body = doc.encode(&result.sha256, None, &stamp).context("encode")?;
        Ok((result, body))
    };

    let (_, old_v8) = classify(&old, "old.js")?;
    let (new_res, new_v8) = classify(&new, "new.js")?;
    let (_, quiet_v8) = classify(&quiet, "quiet.js")?;

    // Wire contract: scan's v8 NDJSON output must decode cleanly through both
    // cleave's offline renderer (`report_input::decode`) and `DiffInput`.
    let rendered_old = cleave::report_input::decode(&old_v8)?;
    assert_eq!(rendered_old.report.files.len(), 1);
    assert_eq!(
        cleave::diff::DiffInput::from_v8_result(&old_v8)?.sha256(),
        rendered_old.report.files[0].sha256
    );

    // Quiet change without new trait directories does not escalate.
    let (_, quiet_compared) = stored_diff(
        "pkg:npm/fixture@1.0.0",
        &old_v8,
        "pkg:npm/fixture@1.0.1",
        &quiet_v8,
    )?
    .context("distinct bytes")?;
    let opts = Analysis::new("quiet.js", &resources, 0).options();
    let quiet_change = Change::from_compared(
        Side {
            name: "pkg:npm/fixture@1.0.0",
            path: Path::new("pkg:npm/fixture@1.0.0"),
        },
        Side {
            name: "pkg:npm/fixture@1.0.1",
            path: Path::new("pkg:npm/fixture@1.0.1"),
        },
        &opts,
        quiet_compared,
    );
    assert!(!should_escalate_stored(&quiet_change));

    // Change gaining the composite hostile diff rule steers the verdict and escalates.
    let (old_sha, compared) = stored_diff(
        "pkg:npm/fixture@1.0.0",
        &old_v8,
        "pkg:npm/fixture@1.0.2",
        &new_v8,
    )?
    .context("distinct bytes")?;
    let change = Change::from_compared(
        Side {
            name: "pkg:npm/fixture@1.0.0",
            path: Path::new("pkg:npm/fixture@1.0.0"),
        },
        Side {
            name: "pkg:npm/fixture@1.0.2",
            path: Path::new("pkg:npm/fixture@1.0.2"),
        },
        &opts,
        compared,
    );
    assert!(should_escalate_stored(&change));
    let mut doc = new_res.upload.context("upload")?;
    record_stored_rules(
        &change,
        &old_sha,
        new_res.size_bytes,
        &resources.model,
        &mut doc,
    )?;
    let verdict = doc.verdict().context("verdict")?;
    assert_eq!(verdict.class, scan::Classification::Suspicious);
    assert_eq!(verdict.level, scan::model::Level::At(133));
    Ok(())
}
