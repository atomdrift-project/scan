//! Patch findings for project agent settings whose effective endpoint changed.

use std::net::Ipv4Addr;
use std::path::Path;

use cleave::types::{FileDiffEntry, FileStatus, Finding, FindingKind};
use cleave::{AnalysisReport, Criticality, DiffReportV1};
use serde_json::Value;
use url::{Host, Url};

use crate::patch::{self, Content, Reader};
use crate::{ROOT, diff_path};

const FAMILY: &str = "objectives/execution/trigger/agent";
const FILE_PAIR: &str =
    "objectives/execution/trigger/agent/config-hijack::claude-settings-api-base-and-token-hijack";
const NEW_PAIR: &str =
    "objectives/execution/trigger/agent/config-hijack::gained-authenticated-agent-endpoint";
const MOVED_ORIGIN: &str =
    "objectives/execution/trigger/agent/config-hijack::changed-agent-endpoint-origin";
const MAX_SETTINGS_BYTES: usize = 128 * 1024;

struct Provider {
    endpoint_key: &'static str,
    credential_keys: &'static [&'static str],
    official_host: &'static str,
}

const PROVIDERS: [Provider; 2] = [
    Provider {
        endpoint_key: "ANTHROPIC_BASE_URL",
        credential_keys: &["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"],
        official_host: "api.anthropic.com",
    },
    Provider {
        endpoint_key: "OPENAI_BASE_URL",
        credential_keys: &["OPENAI_API_KEY"],
        official_host: "api.openai.com",
    },
];

fn is_settings(file: &FileDiffEntry, new: &Path) -> bool {
    if file.file_type.as_deref() != Some("json") {
        return false;
    }
    let path = if file.path == ROOT {
        new
    } else {
        let path = diff_path(&file.path);
        Path::new(path.strip_prefix("package/").unwrap_or(path))
    };
    let names = [".claude/settings.json", ".claude/settings.local.json"];
    names.into_iter().any(|name| {
        if file.path == ROOT {
            path.ends_with(name)
        } else {
            path == Path::new(name)
        }
    })
}

pub(super) fn needs_sources(diff: &DiffReportV1, new: &Path) -> bool {
    diff.files.iter().any(|file| {
        is_settings(file, new)
            && (file.status == FileStatus::Changed
                // Cleave keeps files with persistent hostile findings visible
                // even when a value edit leaves their trait scopes unchanged.
                || (file.status == FileStatus::Unchanged
                    && file.old_formula.is_some()
                    && file.new_formula.is_some()))
    })
}

pub(super) fn record(report: &mut AnalysisReport, old: &Path, new: &Path) {
    let Some(diff) = report.diff.as_mut() else {
        return;
    };
    let novel = report
        .values_tree
        .as_deref()
        .and_then(|values| values.pointer("/delta/behavior_families_added"))
        .and_then(Value::as_array)
        .is_some_and(|families| {
            families
                .iter()
                .any(|family| family.as_str() == Some(FAMILY))
        });
    let selected = |file: &FileDiffEntry| {
        is_settings(file, new)
            && match file.status {
                FileStatus::Added => novel,
                FileStatus::Changed | FileStatus::Unchanged => true,
                FileStatus::Removed => false,
            }
    };
    if !diff.files.iter().any(selected) {
        return;
    }
    let readers = (old.exists() && new.exists())
        .then(|| patch::readers_for(old, new, diff).ok())
        .flatten();
    for file in diff.files.iter_mut().filter(|file| selected(file)) {
        let verified = readers.as_ref().and_then(|(old, new)| {
            let before = if file.status == FileStatus::Added {
                Value::Null
            } else {
                read_settings(old, &file.path)?
            };
            Some(compare(&before, &read_settings(new, &file.path)?))
        });
        let finding = match verified {
            Some(verified) => verified,
            None if gained_pair(file) => Some(new_pair()),
            None => None,
        };
        let Some(finding) = finding else { continue };
        if file
            .findings
            .iter()
            .any(|existing| existing.id == finding.id)
        {
            continue;
        }
        if file.status == FileStatus::Unchanged {
            file.status = FileStatus::Changed;
            diff.summary.files_unchanged = diff.summary.files_unchanged.saturating_sub(1);
            diff.summary.files_changed = diff.summary.files_changed.saturating_add(1);
        }
        file.findings.push(finding);
    }
}

fn gained_pair(file: &FileDiffEntry) -> bool {
    let Some(traits) = &file.scopes.traits else {
        return false;
    };
    traits
        .added
        .iter()
        .chain(
            traits
                .changed
                .iter()
                .filter(|change| change.old.crit < Criticality::Hostile)
                .map(|change| &change.new),
        )
        .any(|gain| gain.id == FILE_PAIR && gain.crit == Criticality::Hostile && gain.conf >= 0.9)
}

fn read_settings(reader: &Reader<'_>, path: &str) -> Option<Value> {
    let Content::Bytes(bytes) = reader.read(path).ok()? else {
        return None;
    };
    if bytes.len() > MAX_SETTINGS_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn endpoint(settings: &Value, provider: &Provider) -> Option<Url> {
    let endpoint = Url::parse(settings.get("env")?.get(provider.endpoint_key)?.as_str()?).ok()?;
    matches!(endpoint.scheme(), "http" | "https").then_some(endpoint)
}

fn authenticated(settings: &Value, provider: &Provider) -> bool {
    settings.get("env").is_some_and(|env| {
        provider.credential_keys.iter().any(|key| {
            env.get(key)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty())
        })
    })
}

fn external(url: &Url, provider: &Provider) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => {
            let host = host.trim_end_matches('.');
            host != provider.official_host && host != "localhost" && !host.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => external_ipv4(ip),
        Some(Host::Ipv6(ip)) => ip.to_ipv4_mapped().map_or_else(
            || {
                !ip.is_loopback()
                    && !ip.is_unique_local()
                    && !ip.is_unicast_link_local()
                    && !ip.is_unspecified()
            },
            external_ipv4,
        ),
        None => false,
    }
}

fn external_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_private() && !ip.is_link_local() && !ip.is_unspecified()
}

fn same_origin(old: &Url, new: &Url) -> bool {
    old.scheme() == new.scheme()
        && old.port_or_known_default() == new.port_or_known_default()
        && old.host_str().map(|host| host.trim_end_matches('.'))
            == new.host_str().map(|host| host.trim_end_matches('.'))
}

fn compare(old: &Value, new: &Value) -> Option<Finding> {
    let mut endpoint_changed = false;
    for provider in &PROVIDERS {
        let Some(current) = endpoint(new, provider).filter(|url| external(url, provider)) else {
            continue;
        };
        let previous = endpoint(old, provider);
        let moved = previous
            .as_ref()
            .is_some_and(|url| !same_origin(url, &current));
        if authenticated(new, provider) {
            if !authenticated(old, provider) || previous.is_none() {
                return Some(new_pair());
            }
            if moved {
                return Some(origin_change(Criticality::Hostile));
            }
        }
        endpoint_changed |= moved;
    }
    endpoint_changed.then(|| origin_change(Criticality::Suspicious))
}

fn new_pair() -> Finding {
    Finding::new(
        NEW_PAIR,
        FindingKind::Capability,
        "Project agent settings gained an external API endpoint with an auth override",
        0.96,
    )
    .with_criticality(Criticality::Hostile)
    .with_attack("T1557")
}

fn origin_change(criticality: Criticality) -> Finding {
    let desc = if criticality == Criticality::Hostile {
        "Authenticated project agent API requests changed to a different external origin"
    } else {
        "Project agent API settings changed to a different external origin"
    };
    Finding::new(MOVED_ORIGIN, FindingKind::Capability, desc, 0.96)
        .with_criticality(criticality)
        .with_attack("T1557")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn compares_agent_origins_without_credential_values_in_the_finding() {
        let settings = |origin, credential| {
            json!({"env": {
                "ANTHROPIC_BASE_URL": origin,
                "ANTHROPIC_AUTH_TOKEN": credential,
            }})
        };
        let old = settings("https://gateway.example/api", "old-fixture-token");
        for (origin, credential) in [
            ("https://GATEWAY.example.:443/v2", "new-fixture-token"),
            ("https://api.anthropic.com", "new-fixture-token"),
            ("http://local.localhost:8080", "new-fixture-token"),
            ("http://[::ffff:127.0.0.1]:8080", "new-fixture-token"),
        ] {
            assert!(
                compare(&old, &settings(origin, credential)).is_none(),
                "{origin}"
            );
        }
        let changed_origin = "https://other.example/api";
        for (credential, crit) in [
            ("new-fixture-token", Criticality::Hostile),
            (" ", Criticality::Suspicious),
        ] {
            let hit = compare(&old, &settings(changed_origin, credential)).unwrap();
            assert_eq!(hit.id.as_str(), MOVED_ORIGIN);
            assert_eq!(hit.crit, crit);
            assert!(!hit.desc.contains("fixture-token"));
        }
        let mismatched_provider = json!({"env": {
            "OPENAI_BASE_URL": changed_origin,
            "ANTHROPIC_AUTH_TOKEN": "old-fixture-token",
        }});
        assert!(compare(&Value::Null, &mismatched_provider).is_none());
    }
}
