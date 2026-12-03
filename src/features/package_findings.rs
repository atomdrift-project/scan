//! Report-level package behavior. Mirrored by Collimator's v25 package layout.

#![expect(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "MurmurHash3 uses a 32-bit length and model inputs are f32"
)]

use std::collections::{BTreeMap, HashSet};

use super::report::FileSummary;

pub(super) const SPEC_VERSION: u32 = 25;
pub(super) const BUCKETS: usize = 1 << 15;

pub(super) fn feature_names() -> Vec<String> {
    (0..BUCKETS)
        .map(|slot| format!("package_findings:{slot}"))
        .collect()
}

fn finding_family(id: &str) -> Option<&str> {
    let path = id.split_once("::").map_or(id, |(prefix, _)| prefix);
    let mut segments = path.split('/');
    if !matches!(
        segments.next()?,
        "anti-analysis"
            | "communications"
            | "data"
            | "defense-evasion"
            | "discovery"
            | "evasion"
            | "execution"
            | "impact"
            | "micro-behaviors"
            | "objectives"
            | "supply-chain"
    ) || segments.any(|part| {
        matches!(
            part,
            "family" | "signature" | "ioc" | "sha256" | "known-malware" | "malware-family"
        )
    }) {
        return None;
    }
    let family_end = path
        .match_indices('/')
        .nth(2)
        .map_or(path.len(), |(i, _)| i);
    path.get(..family_end)
}

/// sklearn FeatureHasher uses signed MurmurHash3 x86_32 with seed zero, and
/// selects the bucket from the absolute hash even with alternate_sign disabled.
fn bucket(key: &str) -> usize {
    fn mix(block: u32) -> u32 {
        block
            .wrapping_mul(0xcc9e_2d51)
            .rotate_left(15)
            .wrapping_mul(0x1b87_3593)
    }

    let mut hash = 0u32;
    let (blocks, remainder) = key.as_bytes().as_chunks::<4>();
    for &block in blocks {
        hash ^= mix(u32::from_le_bytes(block));
        hash = hash
            .rotate_left(13)
            .wrapping_mul(5)
            .wrapping_add(0xe654_6b64);
    }
    let mut tail = [0; 4];
    tail[..remainder.len()].copy_from_slice(remainder);
    hash ^= mix(u32::from_le_bytes(tail));
    hash ^= key.len() as u32;
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x85eb_ca6b);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(0xc2b2_ae35);
    hash ^= hash >> 16;
    (i32::from_ne_bytes(hash.to_ne_bytes()).unsigned_abs() as usize) % BUCKETS
}

pub(super) fn extract(files: &[FileSummary]) -> Vec<f32> {
    let mut file_count = 0;
    let mut families: BTreeMap<&str, (u32, usize)> = BTreeMap::new();
    for file in files.iter().filter(|file| file.id.is_some()) {
        file_count += 1;
        let mut seen = HashSet::new();
        for finding in file.raw_findings.iter().filter(|finding| finding.crit >= 2) {
            if let Some(family) = finding_family(&finding.id) {
                let (severity, count) = families.entry(family).or_default();
                *severity = (*severity).max(finding.crit);
                *count += usize::from(seen.insert(family));
            }
        }
    }

    let mut features = vec![0.0; BUCKETS];
    for (family, (severity, _)) in &families {
        features[bucket(&format!("severity:{family}"))] += *severity as f32;
    }
    features[bucket("files")] += f64::from(file_count).ln_1p() as f32;
    for (family, (_, count)) in families {
        features[bucket(&format!("files_with:{family}"))] += (count as f64).ln_1p() as f32;
    }
    features
}

#[test]
fn matches_sklearn_buckets() {
    assert_eq!(bucket("files"), 22_050);
    assert_eq!(bucket("severity:execution/js/entry"), 4_708);
    assert_eq!(bucket("files_with:execution/js/entry"), 24_629);
    assert_eq!(bucket("severity:data/collect/é"), 19_179);
}
