use super::names::METRIC_RENAMES;
use super::report::{
    BASE_TRAIT_PATH_DEPTH, FileSummary, FindingSummary, RawFinding, metric_fields, numeric_metrics,
    ranked_ngram_paths, summarize_findings,
};
use super::spec::default_tiered_min_crit;
use super::structure::{
    file_symbols, finding_paths, kv_tokens, kv_tokens_with_options, relative_depths,
};
use super::write::{capped_triples, ranked_tiered_path_tokens, write_code_features};
use super::*;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;

#[test]
fn ranked_tokens_keep_strongest_with_stable_ties() {
    let mut summary = FindingSummary::default();
    for i in (0..600).rev() {
        let path = format!("path{i:04}");
        summary.sample_paths.insert(path.clone(), 3);
        summary.path_scores.insert(path, 3.0);
    }
    summary.sample_paths.insert("strong".into(), 5);
    summary.path_scores.insert("strong".into(), 4.5);
    for (order, limit) in [(2, 512), (3, 128), (4, 64)] {
        let tokens = ranked_tiered_path_tokens(&summary, 3, &HashMap::new(), order);
        let mut expected: Vec<_> = (0..limit - 1).map(|i| format!("n:path{i:04}")).collect();
        expected.push("h:strong".into());
        expected.sort();
        assert_eq!(tokens, expected);
    }
}

#[test]
fn ranked_score_uses_paired_severity_and_confidence() {
    let summary = summarize_findings(&[
        RawFinding {
            id: "a/b::one".into(),
            crit: 5,
            conf: 0.7,
            ..RawFinding::default()
        },
        RawFinding {
            id: "a/b::two".into(),
            crit: 3,
            conf: 1.0,
            ..RawFinding::default()
        },
        RawFinding {
            id: "a/b::low".into(),
            crit: 5,
            conf: 0.1,
            ..RawFinding::default()
        },
    ]);
    assert_eq!(summary.path_scores["a/b"], 5.0 * f64::from(0.7_f32));
    assert_eq!(summary.path_scores["a"], 5.0 * f64::from(0.7_f32));
}

#[test]
fn ranked_base_paths_select_before_vocabulary_filtering() {
    let findings: Vec<_> = (0..600)
        .rev()
        .map(|i| RawFinding {
            id: format!("path{i:04}::trait"),
            conf: 1.0,
            crit: 3,
            ..RawFinding::default()
        })
        .collect();
    assert_eq!(
        ranked_ngram_paths(&findings, 128),
        (0..128).map(|i| format!("path{i:04}")).collect::<Vec<_>>()
    );
}

fn paths(id: &str) -> Vec<&str> {
    finding_paths(id, BASE_TRAIT_PATH_DEPTH).collect()
}

/// An ATT&CK ID whose first four bytes straddle a codepoint must not take
/// the analysis task down with it. `atk` is copied straight from a finding
/// and nothing validates it, so hostile or mojibake input reaches the
/// tactic-prefix slice directly; in production this panicked 38 analyses
/// with "end byte index 4 is not a char boundary".
#[test]
fn attack_tactic_prefix_tolerates_non_ascii_technique_id() {
    // T(0) ü(1..3) ─(3..6) — byte 4 lands inside the box char.
    let codes = ["T\u{fc}\u{2500}x".to_string(), "T1059.001".to_string()];
    let lookup =
        super::name_index::NameIndex::new(Arc::new(["agg:attack_tactic_count"].iter().collect()));
    let mut vec = vec![0.0f32; 1];
    write_code_features(
        &FindingSummary::default(),
        &codes,
        &[],
        &mut FeatureWriter {
            vec: &mut vec,
            lookup: &lookup,
        },
    );
    // The unusable ID is skipped; the well-formed one still counts.
    assert_eq!(
        vec[0], 1.0,
        "expected only the ASCII technique to yield a tactic prefix"
    );
}

/// The ordinals the writers compare against are cleave's criticality ranks.
#[test]
fn criticality_ordinals_match_cleave_ranks() {
    use cleave::Criticality;
    assert_eq!(u32::from(Criticality::Baseline.rank()), CRIT_BASELINE);
    assert_eq!(u32::from(Criticality::Notable.rank()), CRIT_NOTABLE);
    assert_eq!(u32::from(Criticality::Suspicious.rank()), CRIT_SUSPICIOUS);
    assert_eq!(u32::from(Criticality::Hostile.rank()), CRIT_HOSTILE);
}

/// `kv:` tokens come from boolean and string metrics only, as in
/// collimator with shape mode off.
#[test]
fn kv_tokens_cover_booleans_and_strings_only() {
    let metrics = serde_json::json!({
        "pe": {"signed": true, "subsystem": "  windows   gui ", "sections": 4},
        "text": "not a group",
    });
    let mut tokens = kv_tokens(Some(&metrics));
    tokens.sort();
    assert_eq!(tokens, ["kv:pe.signed=true", "kv:pe.subsystem=windows gui"]);
    assert!(kv_tokens(None).is_empty());
}

#[test]
fn trait_depth_prefixes_are_configurable() {
    let id = "objectives/evasion/process/injection::method";
    assert_eq!(finding_paths(id, 1).collect::<Vec<_>>(), ["objectives"]);
    assert_eq!(
        finding_paths(id, 2).collect::<Vec<_>>(),
        ["objectives", "objectives/evasion"]
    );
    assert_eq!(
        finding_paths(id, 4).collect::<Vec<_>>(),
        [
            "objectives",
            "objectives/evasion",
            "objectives/evasion/process",
            "objectives/evasion/process/injection",
        ]
    );
    assert_eq!(
        finding_paths("métadata/format::x", 12).collect::<Vec<_>>(),
        ["métadata", "métadata/format"]
    );
}

#[test]
fn renamed_metrics_resolve_for_numbers_and_categorical_tokens() {
    for &(old_group, old_key, new_group, new_key) in METRIC_RENAMES {
        for value in [
            serde_json::json!(5.27),
            serde_json::json!(true),
            serde_json::json!("signed"),
        ] {
            let mut metrics = serde_json::json!({});
            metrics[new_group] = serde_json::json!({new_key: value});
            let original = metrics.clone();
            let fields: Vec<_> = metric_fields(Some(&metrics)).collect();
            assert!(fields.contains(&(old_group, old_key, &value)));
            if value.is_number() || value.is_boolean() {
                assert_eq!(
                    numeric_metrics(Some(&metrics))[old_group][old_key],
                    if value.is_boolean() { 1.0 } else { 5.27 }
                );
            } else {
                assert!(
                    kv_tokens(Some(&metrics)).contains(&format!("kv:{old_group}.{old_key}=signed"))
                );
            }
            assert!(
                kv_tokens_with_options(Some(&metrics), true, false)
                    .contains(&format!("kv:{old_group}.{old_key}:exists"))
            );
            assert_eq!(metrics, original, "aliasing must not mutate the report");
        }
    }
}

#[test]
fn historical_metrics_fill_v9_names_and_sibling_aliases() {
    for &(old_group, old_key, new_group, new_key) in METRIC_RENAMES {
        for value in [
            serde_json::json!(0),
            serde_json::Value::Null,
            serde_json::json!(false),
            serde_json::json!(5.27),
            serde_json::json!("signed"),
        ] {
            let metrics = serde_json::json!({old_group: {old_key: value}});
            let original = metrics.clone();
            let fields: Vec<_> = metric_fields(Some(&metrics)).collect();
            assert!(fields.contains(&(new_group, new_key, &value)));
            assert_eq!(metrics, original);
        }
    }
    let metrics = serde_json::json!({"ast": {"max_array_len": 0, "max_array_length": 12}});
    let fields: Vec<_> = metric_fields(Some(&metrics)).collect();
    assert!(fields.contains(&("ast", "array_literal_max_length", &serde_json::json!(12))));
    assert!(fields.contains(&("ast", "max_array_len", &serde_json::json!(0))));
}

#[test]
fn metric_aliases_preserve_explicit_values_and_malformed_groups() {
    for value in [
        serde_json::json!(0),
        serde_json::Value::Null,
        serde_json::json!(false),
        serde_json::json!("old"),
    ] {
        let metrics =
            serde_json::json!({"file": {"entropy": 5.27}, "binary": {"overall_entropy": value}});
        let fields: Vec<_> = metric_fields(Some(&metrics)).collect();
        let old: Vec<_> = fields
            .iter()
            .filter(|(g, k, _)| *g == "binary" && *k == "overall_entropy")
            .collect();
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].2, &value);
    }
    for group in [
        serde_json::Value::Null,
        serde_json::json!(3),
        serde_json::json!([]),
    ] {
        let metrics = serde_json::json!({"file": {"entropy": 5.27}, "binary": group});
        assert!(
            !metric_fields(Some(&metrics)).any(|(g, k, _)| g == "binary" && k == "overall_entropy")
        );
    }
    assert_eq!(metric_fields(None).count(), 0);
}

#[test]
fn member_metadata_is_independent_of_archive_depth() {
    let names = [
        "present:objectives",
        "maxcrit:objectives",
        "score:hopper_score",
        "score:density",
        "inter:javascript*score",
        "formula:skeleton_len",
        "formula:unique_elements",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let spec = anchor_spec(vec!["objectives".into()], vec![], vec![], names);
    let ctx = ExtractContext::new(&spec);
    for score in [0, 124] {
        for formula in [None, Some("O₂H₄")] {
            let mut file: cleave::types::CompactFile = serde_json::from_value(serde_json::json!({
                "id": 7, "sha": "member", "path": "pkg.vsix!!main.js",
                "type": "javascript", "size": 2048, "risk": score,
                "mol": formula,
                "traits": [{"id": "objectives/execution::shell", "conf": 1.0, "crit": 4}]
            }))
            .expect("member fixture");
            let expected = ctx
                .extract_from_parsed(&ParsedReport::from_compact_files(&[&file], ctx.raw_needs()));
            for depth in [0, 1, 3] {
                file.depth = depth;
                let parsed = ParsedReport::from_compact_file(&file, ctx.raw_needs());
                assert_eq!(parsed.sample_score, score);
                assert_eq!(parsed.formula_str, formula.unwrap_or(""));
                assert_eq!(
                    parsed.elements_str,
                    if formula.is_some() { "OH" } else { "" }
                );
                assert_eq!(ctx.extract_from_parsed(&parsed), expected, "depth {depth}");
            }
        }
    }
}

#[test]
fn an_unplaced_member_is_the_same_file_outside_its_archive() {
    let member: cleave::types::CompactFile = serde_json::from_value(serde_json::json!({
        "id": 7, "parent": 1, "depth": 2, "sha": "member", "path": "skill.tgz!!scripts/init.js",
        "type": "javascript", "size": 2048, "risk": 124, "mol": "O₂H₄",
        "traits": [{"id": "objectives/execution::shell", "conf": 1.0, "crit": 4}]
    }))
    .expect("member fixture");
    let spec = anchor_spec(vec!["objectives".into()], vec![], vec![], vec![]);
    let needs = ExtractContext::new(&spec).raw_needs();
    let placed = ParsedReport::from_compact_file(&member, needs);

    let alone = placed
        .unplaced()
        .expect("a member has a reading of its own");
    assert_eq!(alone.summaries[0].depth, 0);
    assert_eq!(alone.summaries[0].parent, None);
    assert_eq!(alone.formula_str, placed.formula_str);
    assert_eq!(alone.sample_score, placed.sample_score);
    assert_eq!(alone.summaries[0].findings, placed.summaries[0].findings);

    // It is alone already, and so is not read a third time.
    assert!(alone.unplaced().is_none());
}

#[test]
fn archive_depths_are_relative_order_independent_and_cycle_safe() {
    let root = FileSummary {
        id: Some(10),
        depth: 2,
        ..Default::default()
    };
    let child = FileSummary {
        id: Some(20),
        parent: Some(10),
        depth: 3,
        ..Default::default()
    };
    let nested = FileSummary {
        id: Some(30),
        parent: Some(20),
        ..Default::default()
    };
    assert_eq!(
        relative_depths(&[root.clone(), child.clone(), nested.clone()]),
        vec![0, 1, 2]
    );
    assert_eq!(
        relative_depths(&[nested, child.clone(), root]),
        vec![2, 1, 0]
    );
    assert_eq!(relative_depths(&[child]), vec![0]);
    let cycle = [
        FileSummary {
            id: Some(1),
            parent: Some(2),
            ..Default::default()
        },
        FileSummary {
            id: Some(2),
            parent: Some(1),
            ..Default::default()
        },
    ];
    assert_eq!(relative_depths(&cycle), vec![0, 0]);
    let chain: Vec<_> = (0..5000u32)
        .rev()
        .map(|id| FileSummary {
            id: Some(id),
            parent: id.checked_sub(1),
            ..Default::default()
        })
        .collect();
    assert_eq!(relative_depths(&chain)[0], 4999);
}

#[test]
fn hostile_depth_weight_preserves_the_models_base_abi() -> Result<()> {
    let report: cleave::types::CompactReport = serde_json::from_value(serde_json::json!({
        "v": "9",
        "files": [
            {"id": 10, "path": "outer.7z", "sha": "outer", "size": 1024, "risk": 5,
             "depth": 2, "type": "7z", "traits": [
                {"id": "objectives/execution::one", "crit": 5, "conf": 1.0},
                {"id": "objectives/execution::ignored", "crit": 5, "conf": 0.1}
            ]},
            {"id": 20, "pid": 10, "path": "outer.7z!!member.exe", "sha": "member", "size": 512, "risk": 10,
             "depth": 3, "type": "pe", "traits": [
                {"id": "objectives/execution::two", "crit": 5, "conf": 1.0},
                {"id": "objectives/execution::three", "crit": 5, "conf": 1.0}
            ]}
        ]
    }))?;
    for (abi, base, expected) in [(20, None, 8.0), (21, None, 2.0), (22, Some(20), 8.0)] {
        let mut spec = anchor_spec(
            vec![],
            vec![],
            vec![],
            vec!["agg:hostile_depth_weight".into()],
        );
        spec.version = abi;
        spec.abi_version = abi;
        spec.base_feature_abi = base;
        let context = ExtractContext::new(&spec);
        assert_eq!(
            context.try_extract(&report)?,
            vec![expected],
            "ABI {abi}, base {base:?}"
        );
    }
    Ok(())
}

#[test]
fn explicit_metric_transform_overrides_legacy_defaults() -> Result<()> {
    for (transform, expected) in [("identity", 9.0_f32), ("log1p_abs", 10.0_f32.ln())] {
        let mut file = tempfile::NamedTempFile::new()?;
        let value = serde_json::json!({
            "version":21,"abi_version":21,"trait_path_depth":3,"presence_vocab":["metadata"],
            "feature_names":["metrics:text_max_inline_whitespace_run"],"total_features":1,
            "metric_transforms":{"text_max_inline_whitespace_run":transform},"standardized":false
        });
        serde_json::to_writer(&mut file, &value)?;
        let spec = FeatureSpec::load(file.path())?;
        let report = serde_json::from_value(serde_json::json!({"v":"8","files":[{
            "id":0,"path":"test.go","type":"go","sha":"fixture","size":100,
            "facts":{"metrics":{"text":{"max_inline_whitespace_run":9}}}
        }]}))?;
        assert!((ExtractContext::new(&spec).extract(&report)[0] - expected).abs() < 1e-6);
    }
    Ok(())
}

#[test]
fn new_metric_contract_is_required() -> Result<()> {
    for (version, transforms, succeeds) in [
        (20, None, true),
        (21, None, false),
        (21, Some("identity"), true),
        (21, Some("log10"), false),
    ] {
        let mut file = tempfile::NamedTempFile::new()?;
        let mut value = serde_json::json!({"version":version,"abi_version":version,
                "trait_path_depth":3,"presence_vocab":["metadata"],
                "feature_names":["metrics:text_max_inline_whitespace_run"],"total_features":1,"standardized":false});
        if let Some(t) = transforms {
            value["metric_transforms"] = serde_json::json!({"text_max_inline_whitespace_run":t});
        }
        serde_json::to_writer(&mut file, &value)?;
        assert_eq!(FeatureSpec::load(file.path()).is_ok(), succeeds, "{value}");
    }
    Ok(())
}

#[test]
fn specs_older_than_the_deployed_abi_are_refused() -> Result<()> {
    for version in [16, 19] {
        let mut file = tempfile::NamedTempFile::new()?;
        let value = serde_json::json!({"version":version,"abi_version":version,
                "trait_path_depth":3,"presence_vocab":["metadata"],
                "feature_names":["present:metadata"],"total_features":1,"standardized":false});
        serde_json::to_writer(&mut file, &value)?;
        assert!(FeatureSpec::load(file.path()).is_err(), "{value}");
    }
    Ok(())
}

#[test]
fn unknown_keyword_sources_are_refused_at_parse() {
    let spec = serde_json::from_value::<FeatureSpec>(serde_json::json!({
        "version":23,"abi_version":23,"base_feature_abi":20,"trait_path_depth":3,
        "presence_vocab":["metadata"],"keyword_vocabs":{"nameword":["x"]},
        "feature_names":["present:metadata"],"total_features":1,"standardized":false
    }));
    assert!(spec.is_err());
}

#[test]
fn capped_triples_counts_the_bounded_enumeration() {
    for n in 0_usize..60 {
        let mut enumerated = 0;
        for i in 0..n {
            for j in (i + 1)..n {
                enumerated += (j + 20).min(n).saturating_sub(j + 1);
            }
        }
        assert_eq!(capped_triples(n, 20), enumerated, "n = {n}");
    }
}

/// An empty `atk` or `mbc` is no code. Collimator skips it, so counting it would
/// put one technique or behavior more in every count than the model trained on.
#[test]
fn empty_attack_and_mbc_codes_are_not_codes() {
    let report: cleave::types::CompactReport = serde_json::from_value(serde_json::json!({
        "v": "8", "files": [{"id": 0, "sha": "root", "path": "pkg.tgz", "type": "npm", "size": 4096,
            "depth": 0, "risk": 10, "traits": [
                {"id": "micro-behaviors/os/sysinfo/hostname::raw", "crit": 2, "conf": 0.9, "atk": "", "mbc": ""},
                {"id": "objectives/execution/shell::sh", "crit": 3, "conf": 0.9, "atk": "T1059", "mbc": "E1059"}
            ]}]}))
    .expect("empty code fixture");
    let parsed = ParsedReport::from_compact_report(&report, RawNeeds::all(), None);
    assert_eq!(parsed.attack_codes, ["T1059"]);
    assert_eq!(parsed.mbc_codes, ["E1059"]);
}

#[test]
fn aggregate_metadata_still_comes_only_from_root() {
    let report: cleave::types::CompactReport = serde_json::from_value(
            serde_json::json!({"v": "8", "files": [
                {"id": 1, "sha": "member", "path": "pkg.vsix!!main.js", "type": "javascript", "size": 2048,
                 "depth": 1, "risk": 124, "mol": "O₂"},
                {"id": 0, "sha": "root", "path": "pkg.vsix", "type": "vsix", "size": 4096,
                 "depth": 0, "risk": 10, "mol": "H₄"}
            ]}),
        ).expect("aggregate fixture");
    let parsed = ParsedReport::from_compact_report(&report, RawNeeds::all(), None);
    assert_eq!(parsed.sample_score, 10);
    assert_eq!(parsed.formula_str, "H₄");
    assert_eq!(parsed.summaries.len(), 2);
    let keep = ["member".to_owned()].into_iter().collect();
    let filtered = ParsedReport::from_compact_report(&report, RawNeeds::all(), Some(&keep));
    assert_eq!(filtered.sample_score, 0);
    assert!(filtered.formula_str.is_empty());
    assert_eq!(filtered.summaries.len(), 1);
}

/// Unlike report parity, this exercises the entry point used to grade an
/// embedded file. Expected vectors must come from its training DB row.
#[test]
#[ignore = "needs SCAN_MODELS_DIR with a member training extraction fixture"]
fn member_features_match_training_fixture() -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Sample {
        report: cleave::types::CompactReport,
        expected_features: Vec<f32>,
    }
    #[derive(serde::Deserialize)]
    struct Fixture {
        samples: Vec<Sample>,
    }
    let dir = crate::env::path(crate::env::SCAN_MODELS_DIR).context("SCAN_MODELS_DIR")?;
    let spec = FeatureSpec::load(&dir.join("general/feature_spec.json"))?;
    let fixture: Fixture =
        serde_json::from_slice(&std::fs::read(dir.join("extraction_fixture.json"))?)?;
    assert!(!fixture.samples.is_empty());
    let ctx = ExtractContext::new(&spec);
    for sample in fixture.samples {
        assert_eq!(
            sample.report.files.len(),
            1,
            "fixture must contain only the graded member"
        );
        let parsed = ParsedReport::from_compact_file(&sample.report.files[0], ctx.raw_needs());
        let actual = ctx.extract_from_parsed(&parsed);
        assert_eq!(actual.len(), sample.expected_features.len());
        for (i, (actual, expected)) in actual.iter().zip(&sample.expected_features).enumerate() {
            assert!(
                actual.is_finite() && expected.is_finite() && (actual - expected).abs() <= 1e-5,
                "{}: serving={actual}, training={expected}",
                spec.feature_names.get(i).unwrap_or("?")
            );
        }
    }
    Ok(())
}

#[test]
fn individual_scoring_reuses_included_members_and_parses_gaps() {
    let files: Vec<cleave::types::CompactFile> = (0..5)
        .map(|id| {
            serde_json::from_value(serde_json::json!({
                "id": id, "path": "same", "sha": "same", "type": "go", "size": 1,
                "depth": id, "risk": id, "formula": format!("F{id}"),
                "traits": [{"id": format!("test/example::item-{id}"), "conf": 1.0, "crit": 4}]
            }))
            .expect("compact file")
        })
        .collect();
    let needs = RawNeeds::all();
    let parent = ParsedReport::from_compact_files(&[&files[0], &files[1], &files[3]], needs);
    let inputs = parent.member_inputs(files.iter().skip(1));
    assert_eq!(inputs.len(), 4);
    for input in inputs {
        let expected = ParsedReport::from_compact_file(input.file, needs);
        // The parent's own summary of the member, where it has one.
        let held = match input.file.id {
            1 => Some(&parent.summaries[1]),
            3 => Some(&parent.summaries[2]),
            _ => None,
        };
        assert_eq!(
            input.summary.map(std::ptr::from_ref),
            held.map(std::ptr::from_ref)
        );
        let actual = input.parse(needs);
        assert_eq!(actual.summaries, expected.summaries);
        assert_eq!(actual.sample_score, expected.sample_score);
        assert_eq!(actual.formula_str, expected.formula_str);
    }
}

#[test]
fn trait_depth_is_per_route_for_shared_report() {
    let file: cleave::types::CompactFile = serde_json::from_value(serde_json::json!({
        "id": 0, "sha": "fixture", "path": "fixture", "type": "go", "size": 1,
        "traits": [{"id": "objectives/evasion/process/injection::method", "conf": 1.0, "crit": 4}]
    }))
    .expect("compact fixture");
    let names = vec![
        "present:objectives/evasion/process/injection".to_string(),
        "maxcrit:objectives/evasion/process/injection".to_string(),
        "tierbi:s:objectives + s:objectives/evasion/process/injection".to_string(),
        "tiertri:s:objectives + s:objectives/evasion + s:objectives/evasion/process/injection"
            .to_string(),
    ];
    let mut spec = anchor_spec(
        vec!["objectives/evasion/process/injection".to_string()],
        vec![],
        vec![],
        names,
    );
    let shared = ParsedReport::from_compact_file(&file, RawNeeds::all());
    spec.trait_path_depth = 4;
    let deep = ExtractContext::new(&spec);
    assert_eq!(deep.extract_from_parsed(&shared), [1.0, 4.0, 1.0, 1.0]);
    assert!(std::sync::Arc::ptr_eq(
        &shared.at_trait_path_depth(4),
        &shared.at_trait_path_depth(4)
    ));
    spec.trait_path_depth = 3;
    let default = ExtractContext::new(&spec);
    assert_eq!(default.extract_from_parsed(&shared), [0.0; 4]);
    assert_eq!(deep.extract_from_parsed(&shared), [1.0, 4.0, 1.0, 1.0]);
}

#[test]
fn test_finding_paths_deep() {
    assert_eq!(
        paths("objectives/evasion/process/injection::technique-x"),
        vec![
            "objectives",
            "objectives/evasion",
            "objectives/evasion/process"
        ]
    );
}

#[test]
fn test_finding_paths_two_levels() {
    assert_eq!(
        paths("metadata/format::no-functions"),
        vec!["metadata", "metadata/format"]
    );
}

#[test]
fn test_finding_paths_one_level() {
    assert_eq!(paths("standalone"), vec!["standalone"]);
}

/// `file_symbols` reads imports/exports/functions PLUS the
/// filefacts AST symbol kinds (`tgt` = call targets, `mbr` = member
/// chains). Tokens shorter than 2 chars are dropped to match collimator's
/// `_file_symbols` threshold.
#[test]
fn file_symbols_picks_up_targets_and_members() {
    let file: cleave::types::CompactFile = serde_json::from_value(serde_json::json!({
        "id": 0,
        "path": "lib.rs",
        "type": "rust",
        "sha": "a".repeat(64),
        "size": 1024,
        "facts": {
            "imp": [["libc", "open"], ["libc", "x"]],   // "x" too short, skipped
            "tgt": ["client.get", "attempt.url().origin", "a"],
            "mbr": ["window.localStorage", "process.env.PATH"],
            "exp": [["exported_fn"]],
            "funcs": [["render"], ["x"]]                // "x" too short, skipped
        }
    }))
    .expect("fixture is a valid compact file");
    let syms = file_symbols(&file.facts);
    assert!(
        syms.is_sorted(),
        "symbols are sorted for the n-gram writers"
    );
    assert_eq!(
        *FileSummary::from_compact(&file, RawNeeds::all()).symbols,
        syms
    );

    for expected in [
        "open",                 // import
        "libc!open",            // composite import
        "exported_fn",          // export
        "render",               // function
        "client.get",           // target
        "attempt.url().origin", // target
        "window.localStorage",  // member chain
        "process.env.PATH",     // member chain
    ] {
        assert!(
            syms.iter().any(|s| s == expected),
            "expected {expected:?} in symbol set, got {syms:?}"
        );
    }
    assert!(
        syms.iter().all(|s| s != "a" && s != "x"),
        "1-char symbols should be filtered out"
    );
}

#[test]
fn test_standardize() {
    let spec = FeatureSpec {
        ensemble_aggregation: Default::default(),
        package_findings_v1: false,
        version: 20,
        abi_version: 20,
        base_feature_abi: None,
        keyword_vocabs: HashMap::new(),
        presence_vocab: Arc::default(),
        filetype_vocab: StrList::default(),
        element_vocab: StrList::default(),
        bigram_vocab: StrList::default(),
        ghost_vocab: StrList::default(),
        skeleton_vocab: StrList::default(),
        rare_element_vocab: StrList::default(),
        trigram_vocab: StrList::default(),
        metric_vocab: StrList::default(),
        metric_transforms: None,
        metric_getters: Vec::new(),
        metric_reference_year: 0,
        metric_correlations: HashMap::new(),
        crit_unigram_vocab: StrList::default(),
        crit_bigram_vocab: StrList::default(),
        crit_trigram_vocab: StrList::default(),
        attack_bigram_vocab: StrList::default(),
        attack_trigram_vocab: StrList::default(),
        mbc_bigram_vocab: StrList::default(),
        mbc_trigram_vocab: StrList::default(),
        tiered_bigram_vocab: StrList::default(),
        tiered_trigram_vocab: StrList::default(),
        tiered_quadgram_vocab: StrList::default(),
        kv_vocab: StrList::default(),
        symbol_vocab: StrList::default(),
        symbol_bigram_vocab: StrList::default(),
        symbol_trigram_vocab: StrList::default(),
        feature_names: Arc::default(),
        total_features: 3,
        feature_means: Some(vec![0.0, 1.0, 2.0]),
        feature_stds: Some(vec![1.0, 2.0, 0.5]),
        standardized: true,
        trait_path_depth: BASE_TRAIT_PATH_DEPTH,
        tiered_min_crit: default_tiered_min_crit(),
        tiered_branch_min_crit: HashMap::new(),
    };
    let mut features = vec![1.0, 3.0, 3.0];
    spec.standardize(&mut features);
    assert_eq!(features[0], 0.0);
    assert!((features[1] - 1.0).abs() < 1e-6);
    assert!((features[2] - 2.0).abs() < 1e-6);
}

#[test]
fn test_load_rejects_missing_feature_names() -> Result<()> {
    let mut file = tempfile::NamedTempFile::new()?;
    writeln!(
        file,
        "{{\"version\":20,\"abi_version\":20,\"trait_path_depth\":3,\"presence_vocab\":[\"objectives\"],\"filetype_vocab\":[\"sh\"],\"total_features\":51,\"standardized\":false}}"
    )?;
    let Err(err) = FeatureSpec::load(file.path()) else {
        anyhow::bail!("missing feature_names should be rejected");
    };
    assert!(err.to_string().contains("feature_names length"));
    Ok(())
}

/// Minimal spec carrying only the fields the offset-family anchoring reads.
fn anchor_spec(
    presence_vocab: Vec<String>,
    bigram_vocab: Vec<String>,
    trigram_vocab: Vec<String>,
    feature_names: Vec<String>,
) -> FeatureSpec {
    FeatureSpec {
        ensemble_aggregation: Default::default(),
        package_findings_v1: false,
        version: 20,
        abi_version: 20,
        base_feature_abi: None,
        keyword_vocabs: HashMap::new(),
        presence_vocab: Arc::new(presence_vocab.into()),
        bigram_vocab: bigram_vocab.into(),
        trigram_vocab: trigram_vocab.into(),
        total_features: feature_names.len(),
        feature_names: Arc::new(feature_names.into()),
        filetype_vocab: StrList::default(),
        element_vocab: StrList::default(),
        ghost_vocab: StrList::default(),
        skeleton_vocab: StrList::default(),
        rare_element_vocab: StrList::default(),
        metric_vocab: StrList::default(),
        metric_transforms: None,
        metric_getters: Vec::new(),
        metric_reference_year: 0,
        metric_correlations: HashMap::new(),
        crit_unigram_vocab: StrList::default(),
        crit_bigram_vocab: StrList::default(),
        crit_trigram_vocab: StrList::default(),
        attack_bigram_vocab: StrList::default(),
        attack_trigram_vocab: StrList::default(),
        mbc_bigram_vocab: StrList::default(),
        mbc_trigram_vocab: StrList::default(),
        tiered_bigram_vocab: StrList::default(),
        tiered_trigram_vocab: StrList::default(),
        tiered_quadgram_vocab: StrList::default(),
        kv_vocab: StrList::default(),
        symbol_vocab: StrList::default(),
        symbol_bigram_vocab: StrList::default(),
        symbol_trigram_vocab: StrList::default(),
        feature_means: None,
        feature_stds: None,
        standardized: false,
        trait_path_depth: BASE_TRAIT_PATH_DEPTH,
        tiered_min_crit: default_tiered_min_crit(),
        tiered_branch_min_crit: HashMap::new(),
    }
}

#[test]
fn offset_families_anchor_to_real_spec_positions() {
    // feature_names deliberately places every offset family somewhere a
    // hand-maintained running cursor would NOT land. Anchoring must follow
    // the spec, not the cursor — this is the exact drift that ran the
    // unsigned-bigram block off the end of the vector in production.
    let feature_names = vec![
        "filler:0".to_string(),              // 0
        "present:objectives".to_string(),    // 1
        "maxcrit:objectives".to_string(),    // 2
        "filler:1".to_string(),              // 3
        "bigrams:a + b".to_string(),         // 4
        "bigrams:a + c".to_string(),         // 5
        "trigram:a + b + c".to_string(),     // 6
        "unsigned_bigram:a + b".to_string(), // 7
        "unsigned_bigram:a + c".to_string(), // 8
    ];
    let spec = anchor_spec(
        vec!["objectives".to_string()],
        vec!["a + b".to_string(), "a + c".to_string()],
        vec!["a + b + c".to_string()],
        feature_names,
    );
    let ctx = ExtractContext::new(&spec);
    // Each family member resolves to its real feature_names slot by name,
    // wherever a running cursor would have landed.
    assert_eq!(ctx.present_slots, vec![Some(1)]);
    assert_eq!(ctx.maxcrit_slots, vec![Some(2)]);
    assert_eq!(ctx.bigram_slots, vec![Some(4), Some(5)]);
    assert_eq!(ctx.trigram_slots, vec![Some(6)]);
    assert_eq!(ctx.unsigned_bigram_slots, vec![Some(7), Some(8)]);
}

#[test]
fn non_contiguous_offset_family_resolves_each_member_to_its_slot() {
    // The bigram family is laid out REVERSED vs vocab order. The old
    // `base + idx` scheme couldn't represent this and rejected the bundle;
    // the per-member slot map resolves each vocab entry to its true slot
    // (vocab idx 0 -> slot 1, idx 1 -> slot 0), so the bundle is accepted and
    // writes land correctly.
    let feature_names = vec![
        "bigrams:a + c".to_string(), // 0 — vocab idx 1
        "bigrams:a + b".to_string(), // 1 — vocab idx 0
    ];
    let spec = anchor_spec(
        vec![],
        vec!["a + b".to_string(), "a + c".to_string()],
        vec![],
        feature_names,
    );
    let ctx = ExtractContext::new(&spec);
    assert_eq!(ctx.bigram_slots, vec![Some(1), Some(0)]);
}

#[test]
fn shared_vocab_subset_family_maps_only_present_members() {
    // present: and maxcrit: share presence_vocab, but an allowlist prune
    // dropped a maxcrit: name while keeping its present: counterpart. The
    // dropped entry maps to None (skipped); the kept ones resolve to their
    // true slots. Indexing by `base + idx` would misalign them and reject the
    // bundle; this real-world shape is why the slot map exists.
    let feature_names = vec![
        "present:a".to_string(), // 0
        "present:b".to_string(), // 1
        "maxcrit:b".to_string(), // 2  (maxcrit:a was pruned)
    ];
    let spec = anchor_spec(
        vec!["a".to_string(), "b".to_string()],
        vec![],
        vec![],
        feature_names,
    );
    let ctx = ExtractContext::new(&spec);
    assert_eq!(ctx.present_slots, vec![Some(0), Some(1)]);
    assert_eq!(ctx.maxcrit_slots, vec![None, Some(2)]);
}

#[test]
fn fully_absent_family_is_skipped_not_rejected() {
    // bigram_vocab is non-empty but feature_names has no "bigrams:"/
    // "unsigned_bigram:" entries: the family was pruned/disabled in the spec.
    // Every entry maps to None and the extractor skips it — a legitimately
    // smaller model, not an incompatibility, so validation passes.
    let spec = anchor_spec(
        vec![],
        vec!["a + b".to_string()],
        vec![],
        vec!["filler:0".to_string()],
    );
    let ctx = ExtractContext::new(&spec);
    assert_eq!(ctx.bigram_slots, vec![None]);
}

#[test]
fn ngram_writes_match_vocab_membership_on_both_probe_paths() {
    // The writers probe either the file's own id tuples or the vocab,
    // whichever is smaller. Both must set exactly the vocab entries whose
    // every part fired, including self-pairs and parts listed out of order.
    let paths: Vec<String> = (0..10).map(|i| format!("p{i}")).collect();
    let mut all_bigrams = Vec::new();
    for (i, a) in paths.iter().enumerate() {
        for b in &paths[i..] {
            all_bigrams.push(format!("{b} + {a}"));
        }
    }
    let mut all_trigrams = Vec::new();
    for (i, a) in paths.iter().enumerate() {
        for (j, b) in paths.iter().enumerate().skip(i) {
            for c in &paths[j..] {
                all_trigrams.push(format!("{c} + {a} + {b}"));
            }
        }
    }
    // Full vocabs favor walking the file's tuples; sparse ones, the vocab.
    let sparse = |v: &[String]| v.iter().step_by(7).cloned().collect::<Vec<_>>();
    for (bigrams, trigrams) in [
        (sparse(&all_bigrams), sparse(&all_trigrams)),
        (all_bigrams, all_trigrams),
    ] {
        let names = bigrams
            .iter()
            .map(|b| format!("bigrams:{b}"))
            .chain(trigrams.iter().map(|t| format!("trigram:{t}")))
            .collect();
        let spec = anchor_spec(vec![], bigrams, trigrams, names);
        let ctx = ExtractContext::new(&spec);
        for fired in [
            &[][..],
            &[3],
            &[0, 9],
            &[1, 4, 7],
            &[0, 2, 3, 5, 8, 9],
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ] {
            let summary = FileSummary {
                raw_findings: Arc::new(
                    fired
                        .iter()
                        .map(|&i| RawFinding {
                            id: format!("p{i}::rule"),
                            conf: 1.0,
                            crit: CRIT_NOTABLE,
                            ..RawFinding::default()
                        })
                        .collect(),
                ),
                ..FileSummary::default()
            };
            let mut got = vec![0.0f32; spec.total_features];
            let w = &mut FeatureWriter {
                vec: &mut got,
                lookup: &ctx.absolute_lookup,
            };
            ctx.write_bigram_features(std::slice::from_ref(&summary), w, &ctx.bigram_slots);
            ctx.write_trigram_features(std::slice::from_ref(&summary), w);
            let on = |ngram: &str| {
                ngram
                    .split(" + ")
                    .all(|part| fired.iter().any(|i| format!("p{i}") == part))
            };
            let expected: Vec<f32> = spec
                .bigram_vocab
                .iter()
                .chain(&spec.trigram_vocab)
                .map(|ngram| if on(ngram) { 1.0 } else { 0.0 })
                .collect();
            assert_eq!(
                got,
                expected,
                "fired {fired:?}, vocab {}",
                spec.bigram_vocab.len()
            );
        }

        // A report large enough for its files to be ranked in runs apart
        // marks what its files mark one by one.
        let file = |n: usize| FileSummary {
            raw_findings: Arc::new(
                (0..10)
                    .filter(|i| n % 10 == *i || (n / 10) % 10 == *i)
                    .map(|i| RawFinding {
                        id: format!("p{i}::rule"),
                        conf: 1.0,
                        crit: CRIT_NOTABLE,
                        ..RawFinding::default()
                    })
                    .collect(),
            ),
            ..FileSummary::default()
        };
        let many: Vec<FileSummary> = (0..super::report::APART_FILES * 2 + 3).map(file).collect();
        let marks = |files: &[FileSummary]| {
            let mut got = vec![0.0f32; spec.total_features];
            let w = &mut FeatureWriter {
                vec: &mut got,
                lookup: &ctx.absolute_lookup,
            };
            ctx.write_bigram_features(files, w, &ctx.bigram_slots);
            ctx.write_trigram_features(files, w);
            got
        };
        let mut one_by_one = vec![0.0f32; spec.total_features];
        for file in &many {
            for (all, own) in one_by_one.iter_mut().zip(marks(std::slice::from_ref(file))) {
                *all = all.max(own);
            }
        }
        assert!(one_by_one.contains(&1.0) && one_by_one.contains(&0.0));
        assert_eq!(marks(&many), one_by_one);
    }
}

/// Same cases as collimator's `test_legacy_finding_id`: the two extractors
/// must agree, or the deployed model sees different features in training
/// and in service.
const LEGACY_FINDING_ID_CASES: &[(&str, &str)] = &[
    (
        "metadata/signature/verified/platform::apple",
        "metadata/signed/platform::apple",
    ),
    (
        "metadata/signature/verified/developer::abcde12345",
        "metadata/signed/developer::abcde12345",
    ),
    (
        "metadata/signature/unverified/id::com.apple.ls",
        "metadata/signed/id::com.apple.ls",
    ),
    (
        "metadata/signature/self-signed/signer::adobe-inc.",
        "metadata/signed/leaf::adobe-inc.",
    ),
    (
        "metadata/signature/invalid/tampered/subject::microsoft-windows",
        "metadata/signed/unknown::microsoft-windows",
    ),
    (
        "metadata/signature/invalid/bad-signature/signer::valve-corp.",
        "metadata/signed/leaf::valve-corp.",
    ),
    (
        "metadata/signature/invalid/tampered::macho-code-directory",
        "metadata/signed/integrity::macho-code-directory-invalid",
    ),
    (
        "metadata/signature/certificate/integrity::pe-signature-verified",
        "metadata/signed/certificate/signature::pe-signature-verified",
    ),
    (
        "metadata/signature/certificate/issuer/microsoft::microsoft-code-signing-pca-2011",
        "metadata/signed/certificate/issuer/microsoft::microsoft-code-signing-pca-2011",
    ),
    (
        "metadata/signature/certificate/format::phar-signed",
        "metadata/signed/trust-level::phar-signed",
    ),
    (
        "metadata/signature/absent::unsigned",
        "metadata/signed/trust-level::unsigned",
    ),
    (
        "metadata/signature/ad-hoc::adhoc",
        "metadata/signed/trust-level::adhoc",
    ),
    (
        "metadata/signature/code-directory::apple-identifier-prefix",
        "metadata/signed/code-directory::apple-identifier-prefix",
    ),
    (
        "metadata/signature/code-directory::hardened-runtime-dup",
        "metadata/signed/trust-level::hardened-runtime-dup",
    ),
    (
        "metadata/signature/entitlements::get-task-allow",
        "metadata/signed/entitlements::get-task-allow",
    ),
    (
        "well-known/app/system/microsoft/platform::microsoft-nt-kernel-image",
        "metadata/signed/platform::microsoft-nt-kernel-image",
    ),
    // Not renamed: new concepts and unrelated ids pass through.
    (
        "metadata/signature/claim/signer::microsoft-corporation",
        "metadata/signature/claim/signer::microsoft-corporation",
    ),
    (
        "metadata/signature/certificates::x",
        "metadata/signature/certificates::x",
    ),
    (
        "well-known/app/system/microsoft/platform::windows-os-product-name",
        "well-known/app/system/microsoft/platform::windows-os-product-name",
    ),
    (
        "micro-behaviors/fs/file/open::x",
        "micro-behaviors/fs/file/open::x",
    ),
];

#[test]
fn renamed_signature_findings_keep_their_trained_names() {
    for &(new, old) in LEGACY_FINDING_ID_CASES {
        assert_eq!(super::names::legacy_finding_id(new), old, "{new}");
    }
}
#[test]
fn only_verified_empty_content_skips_model_scoring() {
    let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let empty = serde_json::json!({
        "id": 0, "path": "database.yml", "type": "yaml", "size": 0, "sha": empty_sha,
    });
    let nonempty = serde_json::json!({
        "id": 1, "path": "settings.yml", "type": "yaml", "size": 17, "sha": "a".repeat(64),
    });
    let unverified_empty = serde_json::json!({
        "id": 0, "path": "database.yml", "type": "yaml", "size": 0, "sha": "b".repeat(64),
    });
    let is_empty_file = |files: Vec<serde_json::Value>| {
        let report = serde_json::from_value(serde_json::json!({"v": "8", "files": files}))
            .expect("compact report parses");
        ParsedReport::from_compact_report(&report, RawNeeds::default(), None).is_empty_file()
    };
    assert!(is_empty_file(vec![empty.clone()]));
    assert!(!is_empty_file(vec![nonempty.clone()]));
    assert!(!is_empty_file(vec![unverified_empty]));
    assert!(!is_empty_file(vec![empty, nonempty]));
}

/// Which trait categories feed the `crit:` n-grams is the trainer's choice,
/// read from the spec's crit vocabularies: a token they never name forms no
/// feature and takes no part in the n-grams.
#[test]
fn crit_tokens_come_from_the_spec_vocabularies() -> Result<()> {
    let names = vec![
        "crit:h:objectives".to_string(),
        "critbi:h:objectives + h:objectives/c2".to_string(),
    ];
    let mut spec = anchor_spec(vec![], vec![], vec![], names);
    spec.crit_unigram_vocab = ["h:objectives"].iter().collect();
    spec.crit_bigram_vocab = ["h:objectives + h:objectives/c2"].iter().collect();
    let ctx = ExtractContext::new(&spec);
    assert_eq!(
        ctx.crit_tokens,
        std::collections::HashSet::from([
            "h:objectives".to_string(),
            "h:objectives/c2".to_string()
        ])
    );

    let report: cleave::types::CompactReport =
        serde_json::from_value(serde_json::json!({"files": [
            {"id": 0, "size": 1, "type": "js", "sha": "a".repeat(64), "path": "a.js", "traits": [
                {"id": "objectives/c2/beacon", "crit": 5, "conf": 1.0},
                {"id": "micro-behaviors/fs/write", "crit": 5, "conf": 1.0},
            ]},
        ]}))?;
    let features = ctx.extract(&report);
    assert_eq!(
        features,
        vec![1.0, 1.0],
        "an unnamed category changes nothing"
    );
    Ok(())
}
