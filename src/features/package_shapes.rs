//! Distributions over files in package reports, shared with Collimator's v26 layout.

#![expect(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "bounded counts and quantile positions are converted to f32 model inputs"
)]

use std::collections::{HashMap, HashSet};

use super::report::FileSummary;

pub(super) const SPEC_VERSION: u32 = 26;
pub(super) const ADDITIVE_SPEC_VERSION: u32 = 27;
const ROLES: &[&str] = &["container", "manifest", "script", "other"];
const METRICS: &[(&str, &str)] = &[
    ("binary", "overall_entropy"),
    ("ast", "function_count"),
    ("ast", "max_complexity"),
    ("ast", "max_depth"),
    ("ast", "max_array_length"),
    ("ast", "max_string_length"),
    ("text", "line_count"),
    ("text", "max_line_length"),
    ("text", "avg_line_length"),
    ("text", "whitespace_ratio"),
    ("code", "code_line_count"),
    ("code", "comment_line_count"),
];
const STATS: &[&str] = &["observed", "median", "middle_spread", "upper_spread"];

pub(super) fn feature_names() -> HashSet<String> {
    let measurements: Vec<_> = ["byte_size".to_string(), "imports".to_string()]
        .into_iter()
        .chain(
            METRICS
                .iter()
                .map(|(group, field)| format!("{group}.{field}")),
        )
        .collect();
    let mut names = HashSet::new();
    for role in ROLES {
        names.insert(format!("package_shape:{role}:file_count"));
        names.insert(format!("package_shape:{role}:with_facts"));
        for measurement in &measurements {
            for stat in STATS {
                names.insert(format!("package_shape:{role}:{measurement}:{stat}"));
            }
        }
    }
    names
}

fn role(file: &FileSummary) -> &'static str {
    if file.depth == 0 {
        "container"
    } else {
        match file.file_type.as_str() {
            "package.json" => "manifest",
            "batch" | "javascript" | "powershell" | "python" | "python_bytecode" | "shell"
            | "typescript" => "script",
            _ => "other",
        }
    }
}

fn quantile(sorted: &[f64], q: f64) -> f64 {
    let index = (sorted.len() - 1) as f64 * q;
    let lower = index.floor() as usize;
    let upper = index.ceil() as usize;
    let weight = index.fract();
    let difference = sorted[upper] - sorted[lower];
    if weight < 0.5 {
        sorted[lower] + difference * weight
    } else {
        sorted[upper] - difference * (1.0 - weight)
    }
}

fn distribution(
    role: &str,
    name: &str,
    mut values: Vec<f64>,
    total: f64,
    slots: &HashMap<String, usize>,
    features: &mut [f32],
) {
    if values.is_empty() {
        return;
    }
    values.sort_unstable_by(f64::total_cmp);
    let median = quantile(&values, 0.5);
    let pairs = [
        ("observed", values.len() as f64 / total),
        ("median", median),
        (
            "middle_spread",
            quantile(&values, 0.75) - quantile(&values, 0.25),
        ),
        ("upper_spread", values[values.len() - 1] - median),
    ];
    for (name_suffix, value) in pairs {
        if let Some(&slot) = slots.get(&format!("package_shape:{role}:{name}:{name_suffix}")) {
            features[slot] = value as f32;
        }
    }
}

pub(super) fn write(files: &[FileSummary], slots: &HashMap<String, usize>, features: &mut [f32]) {
    for &kind in ROLES {
        let members: Vec<_> = files
            .iter()
            .filter(|file| file.id.is_some() && role(file) == kind)
            .collect();
        if members.is_empty() {
            continue;
        }
        let total = members.len() as f64;
        let facts = members.iter().filter(|file| file.has_facts).count() as f64;
        if let Some(&slot) = slots.get(&format!("package_shape:{kind}:file_count")) {
            features[slot] = total.ln_1p() as f32;
        }
        if let Some(&slot) = slots.get(&format!("package_shape:{kind}:with_facts")) {
            features[slot] = (facts / total) as f32;
        }
        distribution(
            kind,
            "byte_size",
            members.iter().map(|file| file.size_bytes.ln_1p()).collect(),
            total,
            slots,
            features,
        );
        distribution(
            kind,
            "imports",
            members
                .iter()
                .map(|file| (file.import_count as f64).ln_1p())
                .collect(),
            total,
            slots,
            features,
        );
        for &(group, metric) in METRICS {
            let values = members
                .iter()
                .filter_map(|file| file.metrics.get(group)?.get(metric).copied())
                .filter(|value| value.is_finite())
                .map(|value| value.abs().ln_1p())
                .collect();
            distribution(
                kind,
                &format!("{group}.{metric}"),
                values,
                total,
                slots,
                features,
            );
        }
    }
}
