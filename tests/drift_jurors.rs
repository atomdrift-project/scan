//! Recording a drift opinion must leave the scan's verdict intact.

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
composite_rules:
  - id: gains-marker
    desc: Synthetic hostile change
    crit: hostile
    conf: 1.0
    all:
      - gained: objectives/test::marker
"#,
    )?;
    cleave::traits_repo::set_override_dir(Some(traits));
    let resources = ModelResources {
        model: Model::load(&models, None, None)?,
        shap: None,
        interpret: None,
        fetch: Default::default(),
        zip_passwords: Default::default(),
    };
    let old = dir.path().join("old.js");
    let new = dir.path().join("new.js");
    let baseline = b"console.log('fixture baseline');\n";
    fs::write(&old, baseline)?;

    for (marker, expected) in [
        ("drift-fixture-marker", "hostile"),
        ("drift-fixture-ordinary", "benign"),
    ] {
        fs::write(&new, format!("console.log('{marker}');\n"))?;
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
        assert_eq!(recorded["verdict"], ordinary["verdict"]);
        let juror = &recorded["drift_heuristic"];
        assert_eq!(juror["class"], expected, "{recorded}");
        assert_eq!(
            juror["base"],
            "d3adcfb561893e55dd5119240e331df155b283bf9000f5167cd487e572292d9f"
        );
        assert_eq!(juror["patch"].as_str().map(str::len), Some(64));
        assert!(recorded.get("drift_llm").is_none());
    }
    Ok(())
}
