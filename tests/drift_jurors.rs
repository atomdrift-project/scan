//! Drift grades the artifact while keeping the original readings intact.

mod bundle;

use std::fs;

use anyhow::{Context as _, Result};
use scan::analysis::{Analysis, ModelResources, classify_file};
use scan::drift::{Side, record};
use scan::engine::UploadStamp;
use scan::model::Model;
use serde_json::Value;

#[test]
fn records_only_the_diff_rules_in_the_drift_floor() -> Result<()> {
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
composite_rules:
  - id: gains-marker
    desc: Synthetic hostile change
    crit: hostile
    conf: 0.97
    all:
      - gained: objectives/test::marker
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
        let encode = |doc: &scan::engine::UploadDoc| -> Result<Value> {
            let body = doc.encode(&result.sha256, None, &stamp).context("encode")?;
            let root = body
                .split(|&byte| byte == b'\n')
                .nth(1)
                .context("root line")?;
            Ok(serde_json::from_slice(root)?)
        };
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
            assert_eq!(recorded["verdict"]["by"], "drift_heuristic");
        } else {
            assert_eq!(recorded["verdict"], ordinary["verdict"]);
        }
        assert_eq!(recorded["floor"], ordinary["floor"]);
        let juror = &recorded["drift_heuristic"];
        assert_eq!(juror["class"], expected, "{recorded}");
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
    Ok(())
}
