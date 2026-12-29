//! One fetch session: the hop-by-hop loop that selects references, fetches
//! them, analyzes what lands, and grafts it into the root's report.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use cleave::{AnalysisOptions, AnalysisReport, Finding};
use filefacts::FileType;
use fletch::fetch::{
    Coverage, FetchBudget, FetchError, FetchRecord, Outcome, UrlFetches, fetch_references,
};
use fletch::{RefKind, RefLocator, Reference, Registry, find};
use reqwest::Url;

use crate::analysis_cache::AnalysisCache;
use crate::corpus_precheck::{Precheck, Standing};
use crate::hosts;
use crate::provenance::RegistryProvenance;

use super::age_gate::{
    Gated, Priority, Settled, SkipReason, age_gate, dep_skip_predicate,
    dependency_execution_priority, keep_registry_provenance, lenient_version_cmp, resolved_purl,
    superseded_by_pin, versioned_purl, withdrawn,
};
use super::budget::{
    Deadline, FetchClass, RootBudget, TOTAL_BUDGET, fetch_count_budget_notice, live_fetch_usage,
};
use super::discover::{
    ArchiveSource, CiRefs, LocalNpmPackages, TRAIT_SECURITY_HOLD_RECORD,
    collect_references_from_input, has_download_member_candidates, high_intent_source_shas,
    hunt_download_members_from, image_carrier_urls, inherit_dependency_context, npm_import_name,
    paths_by_sha, skipped_record,
};
use super::imports::{
    AST_IMPORT, annotate_python_import_candidate, attribute_undeclared_npm_imports,
    candidate_static_issues, declared_npm_imports_in_hop, is_python_import_candidate,
    python_candidate_provides_namespace, python_wheel_provides_namespace, reconcile_python_imports,
};
use super::merge::{
    Analyzed, Captured, Graft, Payloads, apply_package_composites, corpus_hit_record,
    document_shas, fetched_url, merge_payload, merge_registry, payload_key, payload_name,
    prepare_dependency_report_with, registry_findings_for_reference, sub_findings,
};
use super::policy::{FetchPolicy, Platform, host_platform, off_host_platform};
use super::registry::{mark_peer_candidate, registry_node};
use super::render::{
    Reporter, artifact_absent, delivered_bytes, dep_display_name, gone_status, manifest_relpath,
};
use super::urls::{
    AsClient, MAX_REDIRECT_HOPS, client_user_agent, has_unexpanded_url_placeholder,
    is_browser_reference, is_browser_script_reference, is_download_to_file_url,
    is_eval_pipeline_url, is_redirect_destination, looks_like_dropper_download_url,
    looks_like_raw_text_payload_url, page_referer, resolve_relative_browser_scripts,
    supports_http_fallback, valid_discovered_url_host,
};
use super::{
    BATCH_PAYLOAD_TARGET, Coordinate, DependencyRegistry, FetchOutcome, Follow, Group, Resources,
    fetch_work_key, immutable_coordinate, locator, pin_verified, registry_digest, report_file_type,
    unpinned_url_work_key,
};

fn is_explicit_url_fetch(reference: &Reference) -> bool {
    is_browser_reference(reference)
        || (reference.kind == RefKind::UrlFetch && reference.source == "ast-fetch-call")
}

pub(super) fn is_registry_security_hold_finding(id: &str) -> bool {
    id.strip_prefix("metadata/registry::")
        .is_some_and(|name| name == TRAIT_SECURITY_HOLD_RECORD || name == "registry-security-hold")
}

/// One group's references after selection and the age gate: the ones to
/// fetch, and the registry records materialized for its dependencies.
struct GroupPlan {
    source_sha: String,
    selected: Vec<Reference>,
    registries: Vec<Gated>,
    /// Settled without a registry record (see `age_gate`), each with why.
    settled: Vec<Settled>,
    /// How many ask for a release withdrawn as malware.
    withdrawn: u64,
}

/// One group after the network phase.
pub(super) struct GroupFetch {
    pub(super) source_sha: String,
    pub(super) registries: Vec<Gated>,
    pub(super) landed: Vec<Landed>,
}

/// One group's analyses, aligned with its [`GroupFetch`]: a sub-report per
/// registry record and an [`Analyzed`] per landed reference, `None` where
/// there was nothing to graft.
pub(super) struct GroupAnalysis {
    pub(super) registries: Vec<Option<AnalysisReport>>,
    pub(super) payloads: Vec<Option<Analyzed>>,
}

/// One selected reference after the network phase: the edge recorded for it,
/// and what the corpus already lets us skip — [`Standing::Analyze`] for
/// anything that went to the network.
pub(super) struct Landed {
    pub(super) reference: Reference,
    pub(super) record: FetchRecord,
    pub(super) standing: Standing,
}

/// How many registry records were materialized for one declaring file, how
/// many of those carry a registry security hold, and how many of its
/// references ask for a release withdrawn under one.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RegistryTally {
    materialized: u64,
    security_held: u64,
    withdrawn: u64,
}

/// One fetch phase: everything `orchestrate` carries from hop to hop.
pub(super) struct FetchSession {
    pub(super) policy: FetchPolicy,
    pub(super) res: &'static Resources,
    /// hopper's corpus, when this process has one to ask.
    pub(super) precheck: Option<Arc<Precheck>>,
    /// How fetched payloads are analyzed: with the same bloom short-circuit
    /// the top-level scan uses, so a trusted binary shipped inside a dependency
    /// isn't needlessly re-disassembled.
    pub(super) opts: AnalysisOptions,
    /// A registry record is canonical JSON we serialized ourselves; its signal
    /// is entirely `registry.*` value facts and no YARA rule targets it, so
    /// YARA's per-analysis setup — paid once per record, hundreds of times a
    /// scan — buys nothing. Built once, because cloning `AnalysisOptions` per
    /// record costs more than the setup it saves.
    registry_opts: AnalysisOptions,
    /// Opened on the first payload actually analyzed, so a scan that analyzes
    /// nothing (every reference age-gated or none present, the common `pkg:`
    /// case) never creates or prunes the cache directory.
    pub(super) acache: OnceLock<Option<AnalysisCache>>,
    /// Where the fetch phase's progress goes: the live in-place dependency tree
    /// on an interactive single-artifact scan, the streamed log above any active
    /// scan bar otherwise, or nothing for machine output. Shared across every
    /// hop, so transitive dependencies join the same view.
    reporter: Reporter,
    pub(super) capture_deps: bool,
    /// One wall-clock reading for the whole run, so every dependency's age is
    /// judged against the same instant.
    pub(super) now: u64,
    /// The host platform, for filtering off-host native-binary dependencies.
    pub(super) host: Platform,
    pub(super) deadline: Deadline,
    pub(super) budget: RootBudget,
    /// Loop guard: a locator is fetched at most once per run, so a chain that
    /// points back at an earlier stage can't cycle. It starts with what the
    /// caller already knows ([`Follow::known`]).
    pub(super) seen: HashSet<String>,
    /// Newest-version gate: only the most recent version of a package in the
    /// dependency tree is fetched and analyzed. A deep lockfile pins many
    /// releases of the same packages, and analyzing every one repeats
    /// near-identical work without detection value the newest release doesn't
    /// provide. Versionless references are exempt (they already resolve to the
    /// latest release), and the kept version is monotone across hops: once a
    /// release is scanned, an older sibling discovered in a later hop never
    /// resurrects the package.
    newest: HashMap<String, String>,
    /// Coordinates (`pkg:eco/name`) for which a version-pinned reference exists
    /// anywhere in the tree. A manifest range (`"puppeteer": "^10.4.0"`) reaches
    /// us version-stripped as a bare `pkg:npm/puppeteer` and would resolve to
    /// `dist-tags/latest` — a version the project never installs. When the
    /// co-located lockfile also pins the coordinate (`pkg:npm/puppeteer@10.4.2`),
    /// that pin is ground truth and must win, so the bare sibling is dropped.
    /// Monotone across hops, mirroring `newest`.
    pub(super) pinned: HashSet<String>,
    /// A redirect page is not a stage. A shortener's safety or preview page
    /// stands where an HTTP 3xx would, naming the payload instead of being it,
    /// so a payload reached through one credits its group a hop and the chain
    /// behind the redirect keeps its full `policy.depth`. Keyed by the payload
    /// content sha that `merge_payload` groups next-hop references under.
    redirect_credit: HashMap<String, u8>,
    /// The URL of the page each fetched document or script runs in, by sha: the
    /// base of any script element it builds.
    pages: HashMap<String, String>,
    /// The URLs Cloudflare answered with its malware warning.
    malware_blocked: HashSet<String>,
    /// Image URLs whose declaring file shows a stego loader: exempt from the
    /// page-asset extension filter. Hop 0 only — later hops hunt payload bytes
    /// before any analysis, so there are no findings to vouch for one.
    pub(super) carriers: HashSet<String>,
    /// Files with strong download/activation intent (ranks 0–2), whose raw
    /// `.txt` download URLs are eligible for fetching.
    high_intent_sources: HashSet<String>,
    /// source content-sha → the declaring manifest's path (relative to the root
    /// artifact), so each dependency row can name the file it came from. A
    /// source discovered only inside a fetched payload (a deeper hop) simply
    /// isn't found and stays unnamed.
    pub(super) manifests: HashMap<String, String>,
    pub(super) graft: Graft,
    pub(super) out: FetchOutcome,
    /// Dependency reports compacted during the current batch's merge, written
    /// into `out.dependencies` when it ends.
    captured: Vec<Captured>,
    /// Registry records materialized per declaring file sha.
    registry_outcomes: BTreeMap<String, RegistryTally>,
    /// Locally supplied copies: source sha → locator → path.
    local_coverage: HashMap<String, HashMap<String, String>>,
}

/// Why a reference past `--follow-depth` is left pending. The operator chose
/// the depth, so what lies past it is not a gap in this scan's coverage (see
/// `dependency_attention`).
pub(super) const DEPTH_LIMIT: &str = "depth limit";

/// Why a reference is left pending when the run stopped before reaching it:
/// its time ran out or it was cancelled. Unlike the depth limit, that is an
/// accident of this run, and the next may get further.
pub(super) const FETCH_TIMEOUT: &str = "fetch timeout";

/// [`FetchSession::fetch_skip_reason`] for a URL with no usable host.
const INVALID_URL: &str = "invalid or local URL host";
/// [`FetchSession::fetch_skip_reason`] for a URL still holding a `${VAR}`.
const URL_TEMPLATE: &str = "unexpanded URL template";
/// [`FetchSession::fetch_skip_reason`] for a URL no code of the file uses.
const COMMENT_URL: &str = "URL only in a comment";
/// [`FetchSession::fetch_skip_reason`] for a host reserved never to resolve
/// (see [`hosts::Placeholder::Reserved`]).
const PLACEHOLDER_URL: &str = "placeholder URL";
/// [`FetchSession::fetch_skip_reason`] for a documentation stand-in somebody
/// could hold, such as `github.com/username/repo.git` (see
/// [`hosts::Placeholder::Stock`]). Recorded for every reference kind.
const STOCK_PLACEHOLDER_URL: &str = "stock placeholder URL";

impl FetchSession {
    /// A session for `report`, whose hop-0 work is `worklist`. `precheck` is
    /// hopper's corpus when this process has one to ask.
    pub(super) fn new(
        report: &AnalysisReport,
        worklist: &[Group],
        res: &'static Resources,
        follow: Follow<'_>,
        precheck: Option<Arc<Precheck>>,
    ) -> Self {
        let Follow {
            policy,
            progress,
            capture_deps,
            zip_passwords,
            cancellation,
            known,
        } = follow;
        let mut opts = AnalysisOptions {
            cancellation: cancellation.cloned(),
            compact_members: true, // compact projection only
            skip_predicate: dep_skip_predicate(),
            ..AnalysisOptions::default()
        };
        crate::engine::add_zip_passwords(&mut opts, zip_passwords);
        // Phantom-dependency signal: a package imperatively installed or loaded
        // somewhere in this artifact but absent from its manifest's declared
        // deps — a covertly-installed companion or a dependency-confusion
        // target. Computed across the whole work-list so a member's
        // `require("x")` is diffed against the root manifest's declarations.
        // Debug, not warn: it means something only when a manifest is present
        // to diff against, and loose files flag every import as undeclared.
        // Gated because the diff needs a copy of every reference in the work
        // list, which a large lockfile makes worth skipping when nobody reads it.
        if tracing::enabled!(tracing::Level::DEBUG) {
            let all_refs: Vec<Reference> = worklist
                .iter()
                .flat_map(|(_, refs)| refs.iter().cloned())
                .collect();
            for u in find::undeclared_packages(&all_refs) {
                tracing::debug!(
                    package = %locator(u),
                    source = %u.source,
                    "undeclared dependency: imperatively acquired but not declared in manifest"
                );
            }
        }
        Self {
            policy,
            res,
            precheck,
            registry_opts: AnalysisOptions {
                yara: false,
                ..opts.clone()
            },
            opts,
            acache: OnceLock::new(),
            reporter: Reporter::new(progress),
            capture_deps,
            now: crate::civil::now_secs(),
            host: host_platform(),
            deadline: Deadline::new(policy.max_duration),
            budget: RootBudget::new(&policy),
            seen: known.cloned().unwrap_or_default(),
            newest: HashMap::new(),
            pinned: HashSet::new(),
            redirect_credit: HashMap::new(),
            pages: HashMap::new(),
            malware_blocked: HashSet::new(),
            carriers: image_carrier_urls(report, worklist),
            high_intent_sources: high_intent_source_shas(report),
            manifests: report
                .files
                .iter()
                .map(|f| (f.sha256.clone(), manifest_relpath(&f.path)))
                .collect(),
            graft: Graft::new(report),
            out: FetchOutcome::default(),
            captured: Vec::new(),
            registry_outcomes: BTreeMap::new(),
            local_coverage: HashMap::new(),
        }
    }

    /// Note that the documents `shas` run in the page at `url`.
    pub(super) fn ran_in(&mut self, shas: Vec<String>, url: &str) {
        self.pages
            .extend(shas.into_iter().map(|sha| (sha, url.to_owned())));
    }

    fn stopped(&mut self) -> bool {
        self.opts
            .cancellation
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            || self.deadline.passed()
    }

    /// Walk the hops: each works from the references found inside the
    /// previous hop's payloads.
    pub(super) fn run(&mut self, report: &mut AnalysisReport, mut worklist: Vec<Group>) {
        let end = self.policy.depth.saturating_add(MAX_REDIRECT_HOPS);
        for hop in 0..end {
            worklist = self.within_depth(worklist, hop);
            if self.stopped() {
                self.defer_groups(&worklist, hop, FETCH_TIMEOUT);
                return;
            }
            if worklist.is_empty() {
                return;
            }
            self.settle_declared_imports(report, &mut worklist);
            self.settle_local_packages(report, &mut worklist);
            for (_, refs) in &mut worklist {
                refs.sort_by_key(|r| {
                    (dependency_execution_priority(r), self.url_fetch_priority(r))
                });
            }
            worklist.sort_by_key(|(_, refs)| {
                refs.iter()
                    .map(|r| (dependency_execution_priority(r), self.url_fetch_priority(r)))
                    .min()
                    .unwrap_or((Priority::Development, u8::MAX))
            });
            self.bid_versions(&worklist);
            worklist = self.hop(report, worklist, hop);
        }
        self.defer_groups(&worklist, end, DEPTH_LIMIT);
    }

    /// The groups hop `hop` may still follow: within `policy.depth`, plus any
    /// redirect credit their declaring payload earned. The rest are deferred.
    fn within_depth(&mut self, worklist: Vec<Group>, hop: u8) -> Vec<Group> {
        let (allowed, deferred): (Vec<Group>, Vec<Group>) =
            worklist.into_iter().partition(|(sha, _)| {
                let credit = self.redirect_credit.get(sha).copied().unwrap_or(0);
                hop < self.policy.depth.saturating_add(credit)
            });
        self.defer_groups(&deferred, hop, DEPTH_LIMIT);
        allowed
    }

    /// Reconcile imports with declarations before policy selection, so a
    /// declared import resolves to the declaration's release rather than
    /// `latest` as a command. A references-only scan keeps the declaration's
    /// constraint while following the observed import.
    fn settle_declared_imports(&mut self, report: &AnalysisReport, worklist: &mut [Group]) {
        let declared_imports = declared_npm_imports_in_hop(report, worklist);
        for (source, reference) in reconcile_python_imports(report, worklist, self.policy.deps) {
            self.out.records.push(skipped_record(
                &source,
                &reference,
                Coverage::CoveredByDeclaration,
            ));
        }
        let policy = self.policy;
        for (source, refs) in worklist {
            refs.retain_mut(|reference| {
                if !policy.wants(reference.kind)
                    || reference.kind != RefKind::Command
                    || !matches!(reference.source.as_str(), "ast-call" | AST_IMPORT)
                {
                    return true;
                }
                let Some(declaration) = npm_import_name(reference)
                    .and_then(|name| declared_imports.get(source.as_str())?.get(&name))
                else {
                    return true;
                };
                if !policy.deps {
                    reference.locator.clone_from(&declaration.locator);
                    reference.pinned_hash.clone_from(&declaration.pinned_hash);
                    reference.context.clone_from(&declaration.context);
                    return true;
                }
                self.out.records.push(skipped_record(
                    source,
                    reference,
                    Coverage::CoveredByDeclaration,
                ));
                false
            });
        }
    }

    /// Drop the references a package inside the artifact already supplies —
    /// a captured workspace member or a vendored `node_modules` copy — and
    /// record where. A pinned one is still fetched, so its pin can be checked
    /// against the bytes; its record notes the local copy.
    fn settle_local_packages(&mut self, report: &AnalysisReport, worklist: &mut [Group]) {
        let local = LocalNpmPackages::from_report(report);
        let by_sha = paths_by_sha(report);
        for (source, refs) in worklist {
            let sources = by_sha.get(source.as_str()).map_or(&[][..], Vec::as_slice);
            refs.retain(|reference| {
                if !self.policy.wants(reference.kind) {
                    return true;
                }
                let workspace = local.workspace_coverage(sources, reference);
                let incomplete = workspace.as_ref().is_some_and(|w| w.incomplete);
                let Some(path) = workspace
                    .map(|w| w.paths)
                    .or_else(|| local.declared_coverage(sources, reference))
                else {
                    return true;
                };
                if reference.pinned_hash.is_some() {
                    self.local_coverage
                        .entry(source.clone())
                        .or_default()
                        .insert(locator(reference).to_owned(), path);
                    return true;
                }
                let mut record = skipped_record(
                    source,
                    reference,
                    Coverage::Supplied {
                        path,
                        pin_verified: None,
                    },
                );
                if incomplete {
                    record.coverage.push(Coverage::Incomplete);
                }
                self.out.records.push(record);
                false
            });
        }
    }

    /// Record every followable reference in `groups` as deferred at `hop`.
    fn defer_groups(&mut self, groups: &[Group], hop: u8, reason: &str) {
        for (sha, refs) in groups {
            for r in refs.iter().filter(|r| self.policy.wants(r.kind)) {
                self.out.records.push(skipped_record(
                    sha,
                    r,
                    Coverage::Pending {
                        reason: reason.to_owned(),
                        hop,
                    },
                ));
            }
        }
    }

    /// Pre-scan a whole hop so the newest version is hop-wide, not
    /// first-group-wins: every fetchable versioned reference bids, and the
    /// running cross-hop maximum only rises.
    pub(super) fn bid_versions(&mut self, worklist: &[Group]) {
        for r in worklist.iter().flat_map(|(_, refs)| refs) {
            if !self.policy.wants(r.kind) {
                continue;
            }
            let Some((key, version)) = versioned_purl(locator(r)) else {
                continue;
            };
            // This coordinate is pinned somewhere; its bare sibling loses.
            self.pinned.insert(key.to_string());
            let newer = self.newest.get(key).is_none_or(|best| {
                lenient_version_cmp(version, best) == std::cmp::Ordering::Greater
            });
            if newer {
                self.newest.insert(key.to_string(), version.to_string());
            }
        }
    }

    /// One hop, in batches. The declaring-file groups of a hop are independent
    /// until their serial merge, but a deep tree yields many small groups — one
    /// per previous-hop payload — and analyzing one group at a time strands most
    /// of a large machine on the tail. So selection and fetching stay serial
    /// in group order (`seen` dedup and budget charges keep their exact
    /// order), gating, registry-record and payload analysis fan out across
    /// the whole batch, and merging replays serially in group order — report
    /// ids, and therefore output, do not depend on batching.
    pub(super) fn hop(
        &mut self,
        report: &mut AnalysisReport,
        worklist: Vec<Group>,
        hop: u8,
    ) -> Vec<Group> {
        let target = BATCH_PAYLOAD_TARGET;
        let mut groups = worklist.into_iter();
        let mut next = Vec::new();
        let mut dropped_old_versions = 0usize;
        let mut exhausted = false;
        while !exhausted && !self.stopped() {
            let mut plans = Vec::new();
            let mut planned = 0usize;
            let mut halted = false;
            // Rounds, because how many payloads a group yields is only known
            // once it is gated: each round selects the groups that could fill
            // the rest of the batch and gates them together.
            while planned < target && !exhausted && !halted {
                let mut picked = Vec::new();
                let mut wanted = planned;
                while wanted < target {
                    // Re-checked per group, not per batch: stopping only at the
                    // batch edge would overrun the cap by a whole batch's fetches.
                    if self.stopped() {
                        halted = true;
                        break;
                    }
                    let Some((source_sha, refs)) = groups.next() else {
                        exhausted = true;
                        break;
                    };
                    let selected = self.select(&source_sha, refs, &mut dropped_old_versions);
                    if !selected.is_empty() {
                        wanted += selected.len();
                        picked.push((source_sha, selected));
                    }
                }
                let gated = self.plan(picked);
                planned += gated.iter().map(|plan| plan.selected.len()).sum::<usize>();
                for plan in gated.iter().filter(|plan| plan.withdrawn > 0) {
                    self.registry_outcomes
                        .entry(plan.source_sha.clone())
                        .or_default()
                        .withdrawn += plan.withdrawn;
                }
                plans.extend(gated);
            }
            if plans.is_empty() {
                continue;
            }
            let corpus = self.precheck_purls(&plans);
            let mut batch: Vec<GroupFetch> = plans
                .into_iter()
                .map(|plan| self.fetch_group(plan, &corpus))
                .collect();
            if let Some(precheck) = &self.precheck {
                check_downloads(&mut batch, |shas| precheck.shas(shas));
            }
            let analyzed = self.analyze_batch(&mut batch);
            for (group, analysis) in batch.into_iter().zip(analyzed) {
                self.merge_group(report, group, analysis, &mut next);
            }
            // Written once the batch is merged, all at once: one at a time
            // inside the merge they were its longest serial stretch.
            use rayon::prelude::*;
            self.out.dependencies.par_extend(
                std::mem::take(&mut self.captured)
                    .into_par_iter()
                    .filter_map(Captured::write),
            );
        }
        let leftovers: Vec<_> = groups.collect();
        self.defer_groups(&leftovers, hop, FETCH_TIMEOUT);
        if dropped_old_versions > 0 {
            tracing::info!(
                skipped = dropped_old_versions,
                "older package versions skipped this hop (newest-version policy)"
            );
        }
        next
    }

    /// Keep only the references the policy follows and this run has not yet
    /// seen. Selection is by [`RefKind`], so a command-mentioned package
    /// (`packages`) is distinct from a declared dependency (`deps`) even though
    /// both are PURLs. How deep a hop may go is decided before this, alike for
    /// every kind (see [`Self::within_depth`]).
    pub(super) fn select(
        &mut self,
        source_sha: &str,
        refs: Vec<Reference>,
        dropped_old: &mut usize,
    ) -> Vec<Reference> {
        let mut selected = Vec::new();
        for r in refs {
            // CI references only under `--follow=ci-actions`.
            let ci = r
                .context
                .as_ref()
                .is_some_and(|c| c.scope == filefacts::DependencyScope::Ci);
            if (ci && !self.policy.ci) || !self.policy.wants(r.kind) {
                continue;
            }
            if let Some(reason) = self.fetch_skip_reason(source_sha, &r) {
                // A downloader the code calls is evidence, so its exclusion is
                // recorded; any other unfetchable reference only logs. So does
                // a downloader whose argument is no real URL (`curl
                // http://file-with-sudo`, `wget https://${HOST}/x`, `curl
                // http://x.example/a`): nothing could ever be fetched, so
                // there is nothing missing to report. A stock placeholder is
                // the exception both ways: its holder could serve anything,
                // so whatever references it, its absence is recorded.
                let stock = reason == STOCK_PLACEHOLDER_URL;
                if stock
                    || (is_explicit_url_fetch(&r)
                        && !matches!(reason, INVALID_URL | URL_TEMPLATE | PLACEHOLDER_URL))
                {
                    let why = if stock {
                        format!("{reason} not fetched")
                    } else {
                        format!("downloader URL excluded by policy ({reason})")
                    };
                    tracing::info!(locator = %locator(&r), source = %r.source, reason, "fetch skipped, recorded");
                    self.out.records.push(skipped_record(
                        source_sha,
                        &r,
                        Coverage::Unavailable { reason: Some(why) },
                    ));
                } else {
                    tracing::debug!(locator = %locator(&r), source = %r.source, reason, "fetch skipped");
                }
                continue;
            }
            if !self.off_host(&r)
                && self.newest_version(source_sha, &r, dropped_old)
                && !self.superseded(&r)
                && self.seen.insert(fetch_work_key(&r))
            {
                selected.push(r);
            }
        }
        selected
    }

    /// Why a reference cannot be fetched at all or — for a discovered URL —
    /// is not worth a round trip; `None` to fetch it. Publisher-controlled
    /// URLs, obvious site/API endpoints, and the exact documentation/update
    /// URLs observed in stock /bin binaries cost a round trip each and are
    /// unlikely to yield a dropper payload. Applied per hop so a payload's own
    /// boilerplate is filtered too, and only to *discovered* references:
    /// `scan url <url>` fetches whatever the operator names (see
    /// `crate::hosts`).
    fn fetch_skip_reason(&self, source_sha: &str, r: &Reference) -> Option<&'static str> {
        let raw = match &r.locator {
            RefLocator::Purl(_) => return None,
            // Resolved against the artifact's own files, never fetched.
            RefLocator::Path(_) => return Some("intra-artifact path"),
            RefLocator::Url(raw) => raw,
            // A locator kind this scan predates names nothing it can fetch.
            _ => return Some("unsupported locator"),
        };
        let Ok(url) = Url::parse(raw) else {
            return Some(INVALID_URL);
        };
        if !valid_discovered_url_host(&url) {
            return Some(INVALID_URL);
        }
        if has_unexpanded_url_placeholder(raw) {
            return Some(URL_TEMPLATE);
        }
        // A file that downloads and runs things may read its own comments for
        // the address, so there a comment is no reason to skip one.
        if r.source == fletch::find::COMMENT_SOURCE
            && !self.high_intent_sources.contains(source_sha)
        {
            return Some(COMMENT_URL);
        }
        match hosts::placeholder(&url) {
            Some(hosts::Placeholder::Reserved) => return Some(PLACEHOLDER_URL),
            Some(hosts::Placeholder::Stock) => return Some(STOCK_PLACEHOLDER_URL),
            None => {}
        }
        if hosts::publisher_controlled(&url) || hosts::discovery_exception(raw, &url) {
            return Some("publisher-controlled or boilerplate URL");
        }
        if r.kind == RefKind::UrlFetch
            // An AST-observed fetch or code load can use an opaque endpoint.
            && !is_explicit_url_fetch(r)
            && !looks_like_dropper_download_url(&url)
            && !(self.high_intent_sources.contains(source_sha)
                && looks_like_raw_text_payload_url(&url))
            && !is_eval_pipeline_url(r)
            && !is_download_to_file_url(r)
            && !is_redirect_destination(r)
            && !self.carriers.contains(raw)
        {
            return Some("URL does not look like a dropper download or eval pipeline");
        }
        None
    }

    /// Relative priority among `UrlFetch` references so explicit downloader
    /// edges and redirect continuations claim `max_url_fetches` slots before
    /// incidental bare string URLs.
    pub(super) fn url_fetch_priority(&self, r: &Reference) -> u8 {
        if r.kind != RefKind::UrlFetch {
            return 0;
        }
        if is_redirect_destination(r) {
            0
        } else if is_eval_pipeline_url(r) || is_download_to_file_url(r) {
            1
        } else if is_browser_reference(r) && *locator(r) != r.evidence {
            // Resolved from a relative URL: the site's own script. One loaded
            // from elsewhere is likelier to have been injected.
            3
        } else if is_explicit_url_fetch(r) || self.carriers.contains(locator(r)) {
            2
        } else {
            3
        }
    }

    /// Record redirect chain URLs and the final destination in `seen` so a
    /// downloaded payload that names its own canonical URL is not refetched.
    fn record_fetched_url_aliases(&mut self, landed: &Landed) {
        if landed.reference.kind != RefKind::UrlFetch || landed.reference.pinned_hash.is_some() {
            return;
        }
        for url in landed
            .record
            .redirects
            .iter()
            .chain(landed.record.final_url.iter())
        {
            self.seen.insert(unpinned_url_work_key(url));
        }
    }

    /// Native-binary dependencies built for another platform are dropped before
    /// they're ever fetched — the host variant is scanned, its linux/windows
    /// siblings never run here. Off unless the policy asks for it
    /// (`serve` audits every platform).
    fn off_host(&self, r: &Reference) -> bool {
        let off_host = self.policy.host_platform_only && off_host_platform(r, self.host);
        if off_host {
            tracing::debug!(
                package = %locator(r),
                host_os = self.host.os,
                host_arch = self.host.arch,
                "dependency pinned to another platform; skipped"
            );
        }
        off_host
    }

    /// Older-version duplicates are not fetched — no registry-record
    /// materialization, no fetch (operator policy). Never silent: each skip
    /// is recorded with the version kept in its place, since the older pin
    /// may be the one actually installed, and the hop logs one count at info.
    fn newest_version(&mut self, source_sha: &str, r: &Reference, dropped_old: &mut usize) -> bool {
        let Some((key, version)) = versioned_purl(locator(r)) else {
            return true;
        };
        let Some(newest) = self
            .newest
            .get(key)
            .filter(|newest| lenient_version_cmp(version, newest) == std::cmp::Ordering::Less)
            .cloned()
        else {
            return true;
        };
        *dropped_old += 1;
        tracing::info!(
            package = %locator(r),
            newest = %newest,
            "older version of an already-kept package; skipped (newest-version policy)"
        );
        self.out.records.push(skipped_record(
            source_sha,
            r,
            Coverage::Unavailable {
                reason: Some(format!("older version not analyzed; {newest} was kept")),
            },
        ));
        false
    }

    /// A lockfile pin supersedes the manifest's versionless sibling: a bare
    /// `pkg:eco/name` is dropped when the same coordinate is pinned elsewhere
    /// in the tree, so the exact installed version is scanned instead of
    /// `dist-tags/latest`.
    fn superseded(&self, r: &Reference) -> bool {
        // Python imports use their own nearest declaration, not a pin in an
        // unrelated package that merely shares the distribution spelling.
        if is_python_import_candidate(r) {
            return false;
        }
        let superseded = superseded_by_pin(r, &self.pinned);
        if superseded {
            tracing::debug!(
                package = %locator(r),
                "versionless dependency superseded by a lockfile-pinned sibling; skipped"
            );
        }
        superseded
    }

    /// Look up each declared dependency's registry metadata first. Every
    /// resolved record is materialized as a `*.registry.json` node so its facts
    /// are trait-matched, and releases older than the age ceiling are dropped
    /// before the expensive fetch+scan of their bytes. Skips are reported, never
    /// silent.
    fn plan(&self, picked: Vec<Group>) -> Vec<GroupPlan> {
        use rayon::prelude::*;
        let bloom = crate::bloom_repo::global();
        let (policy, res, now) = (&self.policy, self.res, self.now);
        let plans: Vec<GroupPlan> = picked
            .into_par_iter()
            .map(|(source_sha, selected)| {
                let (selected, registries, settled) =
                    age_gate(selected, policy, res, now, bloom.as_deref());
                let withdrawn = withdrawn(&selected, &registries, res);
                GroupPlan {
                    source_sha,
                    selected,
                    registries,
                    settled,
                    withdrawn,
                }
            })
            .collect();
        // Reveal the kept (to-fetch) set as pending, so the tree shows the
        // dependencies it will actually scan up front. Aged-out deps are
        // deliberately never announced — for a large npm graph they are the
        // overwhelming majority and only a registry-metadata lookup runs on
        // them, so listing them would bury the handful of live scans.
        if let Reporter::Tree { tree, .. } = &self.reporter {
            for plan in &plans {
                let source = self
                    .manifests
                    .get(&plan.source_sha)
                    .map_or("", String::as_str);
                for r in &plan.selected {
                    tree.add(locator(r), &dep_display_name(r), source);
                }
            }
        }
        plans
    }

    /// Pre-fetch PURL negotiation for a whole batch: hopper may hold a standing
    /// verdict (same rules as the per-sha corpus precheck) for a registry
    /// dependency whose content sha we would otherwise only learn by
    /// downloading it. One batched lookup up front skips the download, the
    /// analysis, and the re-upload for every such PURL; the answer's sha still
    /// records the fetch edge. Anything unanswered fetches exactly as before.
    fn precheck_purls(
        &self,
        plans: &[GroupPlan],
    ) -> HashMap<String, crate::corpus_precheck::PurlHit> {
        let Some(precheck) = &self.precheck else {
            return HashMap::new();
        };
        // The age gate's records name each release and its age.
        let records: HashMap<&str, &Registry> = plans
            .iter()
            .flat_map(|plan| &plan.registries)
            .map(|g| (locator(&g.reference), &g.record))
            .collect();
        let (candidates, mutable) = precheck_keys(
            plans.iter().flat_map(|plan| &plan.selected),
            &records,
            self.now,
        );
        // Hopper is ours; OpenHash is told only public-registry coordinates.
        // The rest are fetched and asked about by digest.
        let candidates = if precheck.is_openhash() {
            let (public, withheld): (Vec<_>, Vec<_>) = candidates
                .into_iter()
                .partition(|(_, release)| crate::remote::public_purl(release));
            if !withheld.is_empty() {
                tracing::debug!(
                    event = "remote.withheld",
                    kind = "purl",
                    reason = "not_public",
                    count = withheld.len()
                );
            }
            public
        } else {
            candidates
        };
        let asked = candidates.len() + mutable.len();
        let mut hits = HashMap::new();
        if !candidates.is_empty() {
            let releases: Vec<String> = candidates.iter().map(|(_, r)| r.clone()).collect();
            let answers = precheck.purls(&releases);
            // Filed under the declared locator, the one a fetch looks up.
            hits.extend(candidates.into_iter().filter_map(|(declared, release)| {
                Some((declared, answers.get(&release)?.clone()))
            }));
        }
        let by_digest = self.precheck_resolved(precheck, &mutable);
        let resolved = by_digest.len();
        hits.extend(by_digest);
        if !hits.is_empty() {
            tracing::info!(
                skipped = hits.len(),
                asked,
                by_digest = resolved,
                "purl precheck: hopper verdicts stand; skipped fetch+analysis+upload"
            );
        }
        hits
    }

    /// The standing verdicts for coordinates that can name other bytes
    /// tomorrow — a mutable release, or a name with no exact version, as an
    /// undeclared import is — asked about by the sha256 their registry lists
    /// for the exact file a fetch would download today: the one identity of
    /// theirs that cannot be repointed. Resolving reads the
    /// registry document the age gate's lookup usually just cached, so it seldom
    /// costs a request, and one it does cost a fetch would have paid anyway. A
    /// coordinate with no listed digest (a git tag, a container tag) is fetched.
    fn precheck_resolved(
        &self,
        precheck: &crate::corpus_precheck::Precheck,
        purls: &[String],
    ) -> HashMap<String, crate::corpus_precheck::PurlHit> {
        use rayon::prelude::*;
        if purls.is_empty() {
            return HashMap::new();
        }
        let resolved: Vec<(&String, String)> = purls
            .par_iter()
            .filter_map(|purl| {
                let sha = registry_digest(purl, &*self.res.net, &self.res.cache);
                tracing::debug!(
                    package = %purl,
                    sha256 = sha.as_deref().unwrap_or("none listed; fetching"),
                    "purl precheck: mutable coordinate resolved to its registry digest"
                );
                Some((purl, sha?))
            })
            .collect();
        let shas: Vec<String> = resolved.iter().map(|(_, sha)| sha.clone()).collect();
        let standings = precheck.shas(&shas);
        resolved
            .into_iter()
            .filter_map(|(purl, sha)| {
                let standing = standings.get(&sha)?.clone();
                standing.skips_analysis().then(|| {
                    (
                        purl.clone(),
                        crate::corpus_precheck::PurlHit { sha, standing },
                    )
                })
            })
            .collect()
    }

    /// Fetch one group's selected references: dependencies and
    /// command-mentioned packages under one cap, opportunistic URLs under their
    /// own smaller one, and none at all for a dependency the corpus answered.
    fn fetch_group(
        &mut self,
        plan: GroupPlan,
        corpus: &HashMap<String, crate::corpus_precheck::PurlHit>,
    ) -> GroupFetch {
        let GroupPlan {
            source_sha,
            selected,
            registries,
            settled,
            withdrawn: _,
        } = plan;
        for (r, why) in &settled {
            self.out.records.push(skipped_record(
                &source_sha,
                r,
                Coverage::Unavailable {
                    reason: Some((*why).to_owned()),
                },
            ));
        }
        if selected.is_empty() {
            // Nothing to fetch; the group still merges its registry records.
            return GroupFetch {
                source_sha,
                registries,
                landed: Vec::new(),
            };
        }
        let mut slots: Vec<Option<(FetchRecord, Standing)>> = vec![None; selected.len()];
        let mut deps = Vec::new();
        let mut urls = Vec::new();
        for (i, r) in selected.iter().enumerate() {
            if r.kind == RefKind::UrlFetch {
                urls.push(keyed(r, i));
            } else if let Some(hit) = corpus.get(locator(r)) {
                slots[i] = Some((
                    corpus_hit_record(r, &source_sha, &hit.sha),
                    hit.standing.clone(),
                ));
            } else {
                deps.push(keyed(r, i));
            }
        }
        // Mark the to-fetch set in flight, then fetch. Dependencies go first
        // and are charged before URLs start, so both budgets hold between the
        // two fletch calls. Sort URLs by fetch intent so explicit downloaders
        // claim budget slots before incidental bare string URLs.
        urls.sort_by_key(|r| self.url_fetch_priority(r));
        self.reporter.fetching(&selected);
        let (dep_records, dep_notice) = self.fetch_class(FetchClass::Deps, &deps, &source_sha);
        let (url_records, url_notice) = self.fetch_class(FetchClass::Urls, &urls, &source_sha);
        pair_records(
            &selected,
            dep_records.into_iter().chain(url_records),
            &mut slots,
        );
        let mut landed: Vec<Landed> = selected
            .into_iter()
            .zip(slots)
            .filter_map(|(reference, slot)| {
                slot.map(|(record, standing)| Landed {
                    reference,
                    record,
                    standing,
                })
            })
            .collect();
        // Authoritative pass over every returned edge: settle each row (the tree
        // finalizes any budget-clipped edge the live callback never saw;
        // re-settling a callback-landed row is idempotent) and print the
        // streamed line.
        for l in &mut landed {
            self.record_fetched_url_aliases(l);
            if let Some(path) = self
                .local_coverage
                .get(&source_sha)
                .and_then(|by_locator| by_locator.get(locator(&l.reference)))
            {
                l.record.coverage.push(Coverage::Supplied {
                    path: path.clone(),
                    pin_verified: pin_verified(&l.reference, &l.record),
                });
            }
            self.reporter.landed(&l.reference, &l.record);
            let notice = if l.reference.kind == RefKind::UrlFetch {
                &url_notice
            } else {
                &dep_notice
            };
            self.reporter.report(&l.record, notice);
        }
        GroupFetch {
            source_sha,
            registries,
            landed,
        }
    }

    /// Fetch one class's references under this root's budget and the
    /// process-wide one: reserve from the total first, refund what went
    /// unspent. Returns the records and the notice a budget-clipped edge shows.
    pub(super) fn fetch_class(
        &mut self,
        class: FetchClass,
        refs: &[Reference],
        source_sha: &str,
    ) -> (Vec<FetchRecord>, String) {
        if refs.is_empty() {
            return (Vec::new(), String::new());
        }
        let (kind, limit) = match class {
            FetchClass::Deps => ("dependency", self.policy.max_file_fetches),
            FetchClass::Urls => ("URL", self.policy.max_url_fetches),
        };
        let want = self.budget.want(class);
        let grant = TOTAL_BUDGET.reserve(want);
        let total_limited = if grant.fetches < want.fetches {
            grant.fetches
        } else {
            usize::MAX
        };
        let notice = fetch_count_budget_notice(kind, limit, total_limited);
        // The callback fires as each download lands (from a pool worker, so
        // it's `Sync`), flipping that row to "analyzing" the moment its bytes
        // arrive rather than when the whole concurrent batch returns.
        let reporter = &self.reporter;
        let on_fetched = |r: &Reference, rec: &FetchRecord| reporter.landed(r, rec);
        let as_client = (class == FetchClass::Urls).then(|| AsClient {
            net: &*self.res.net,
            agents: refs
                .iter()
                .filter_map(|r| Some((locator(r).to_owned(), client_user_agent(r)?)))
                .collect(),
            http_fallback: refs
                .iter()
                .filter(|r| supports_http_fallback(r))
                .map(|r| locator(r).to_owned())
                .collect(),
            malware_blocked: std::sync::Mutex::default(),
            referer: self
                .pages
                .get(source_sha)
                .and_then(|page| page_referer(page)),
        });
        let (url_fetches, net): (UrlFetches, &dyn fletch::fetch::Fetch) = match &as_client {
            Some(client) => (UrlFetches::Include, client),
            None => (UrlFetches::Skip, &*self.res.net),
        };
        // Dispatch at most `remaining_fetches` items per concurrent batch so
        // lower-priority references cannot race ahead of higher-priority ones
        // for a contested cap; cache hits spend no slots and reopen room for
        // the next slice. Once slots hit zero, one final pass serves any
        // remaining cache hits and marks uncached overflow as `BudgetExceeded`.
        let mut records = Vec::with_capacity(refs.len());
        let mut remaining_fetches = grant.fetches;
        let mut remaining_bytes = grant.bytes;
        let mut rest = refs;
        while !rest.is_empty() {
            let take = if remaining_fetches == 0 {
                rest.len()
            } else {
                remaining_fetches.min(rest.len())
            };
            let (chunk, tail) = rest.split_at(take);
            let budget = FetchBudget {
                max_count: remaining_fetches,
                max_bytes: remaining_bytes,
                ..FetchBudget::default()
            };
            let chunk_records = fetch_references(
                chunk,
                Some(source_sha),
                url_fetches,
                net,
                &self.res.cache,
                budget,
                &on_fetched,
            );
            let chunk_spent = live_fetch_usage(&chunk_records);
            remaining_fetches = remaining_fetches.saturating_sub(chunk_spent.fetches);
            remaining_bytes = remaining_bytes.saturating_sub(chunk_spent.bytes);
            records.extend(chunk_records);
            rest = tail;
        }
        if let Some(client) = as_client {
            self.malware_blocked.extend(
                client
                    .malware_blocked
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        }
        for record in &mut records {
            if matches!(record.outcome, Outcome::BudgetExceeded) {
                record.coverage.push(Coverage::BudgetExceeded {
                    notice: notice.clone(),
                    fetches: u64::try_from(grant.fetches).unwrap_or(u64::MAX),
                    bytes: grant.bytes,
                });
            }
        }
        let spent = live_fetch_usage(&records);
        TOTAL_BUDGET.settle(grant, spent);
        self.budget.spend(class, spent);
        (records, notice)
    }

    /// Analyze a batch. Registry records and fetched payloads are both
    /// report-independent, so they fan out together across every group in the
    /// batch — when the pool has headroom; saturated, the batch runs inline on
    /// this blocking thread. A payload analysis dispatched from `par_iter` on a
    /// saturated pool occupies a rayon worker that cleave's nesting throttle
    /// assumes is free (see [`cleave::pool_has_headroom`]); inline, it runs
    /// where the throttle expects. Each `registry_node` is an independent cleave
    /// analysis of one small JSON document, far cheaper than a payload's full
    /// cleave pass. Results align with `batch`.
    fn analyze_batch(&self, batch: &mut [GroupFetch]) -> Vec<GroupAnalysis> {
        let analyzes_bytes = batch
            .iter()
            .flat_map(|g| &g.landed)
            .any(|l| matches!(l.standing, Standing::Analyze) && delivered_bytes(&l.record));
        let payloads = Payloads {
            cache: &self.res.cache,
            opts: &self.opts,
            acache: if analyzes_bytes {
                self.acache.get_or_init(AnalysisCache::open).as_ref()
            } else {
                None
            },
        };
        let fanout = cleave::pool_has_headroom();
        // `Payloads::analyze` calls `cleave::analyze_bytes_owned`, which lazily
        // initializes cleave's process-global YARA `OnceLock`. Warm it once off
        // the rayon pool before fanning out so rayon workers never race into
        // cold YARA init (whose `rules_source_tag` runs `rayon::par_iter` under
        // the `OnceLock`, deadlocking when the winner steals another batch job).
        if fanout && analyzes_bytes && self.opts.yara {
            crate::engine::ensure_yara_engine_warmed(self.opts.third_party_yara);
        }
        let registries_of = |registries: &mut [Gated]| -> Vec<Option<AnalysisReport>> {
            registries
                .iter_mut()
                .map(|gated| {
                    let sub = registry_node(&gated.record, &self.registry_opts);
                    gated.finish_registry_analysis(sub.as_ref());
                    sub
                })
                .collect()
        };
        // Each distinct payload is analyzed once. Files of one batch often
        // reference the same dependency, and analyzed side by side each copy
        // would miss the cache the other has yet to fill: a minutes-long
        // native disassembly, twice. A later copy (group, index) takes the
        // result of the first, which is never itself a copy.
        let twins = twins(batch);
        if !twins.is_empty() {
            tracing::debug!(
                twins = twins.len(),
                "payloads referenced more than once in a batch; each analyzed once"
            );
        }
        let payloads_of = |(g, landed): (usize, &[Landed])| -> Vec<Option<Analyzed>> {
            // Settles each payload row from "analyzing" to its final glyph as
            // its scan finishes.
            let on_analyzed = |i: usize| {
                if let Some(l) = landed.get(i) {
                    self.reporter.analyzed(&l.reference, &l.record);
                }
            };
            let twin = |i: usize| twins.contains_key(&(g, i));
            payloads.analyze_all(landed, fanout, &on_analyzed, &twin)
        };
        // The two branches touch disjoint fields. Registry analysis can now
        // release provider buffers without waiting for the slowest payload;
        // all report grafting still happens later in the original group order.
        let (registries, landed): (Vec<_>, Vec<_>) = batch
            .iter_mut()
            .map(|group| (group.registries.as_mut_slice(), group.landed.as_slice()))
            .unzip();
        let (subs, mut payloads): (Vec<_>, Vec<Vec<_>>) = if fanout {
            use rayon::prelude::*;
            rayon::join(
                || registries.into_par_iter().map(&registries_of).collect(),
                || {
                    landed
                        .into_par_iter()
                        .enumerate()
                        .map(&payloads_of)
                        .collect()
                },
            )
        } else {
            (
                registries.into_iter().map(&registries_of).collect(),
                landed.into_iter().enumerate().map(&payloads_of).collect(),
            )
        };
        for ((g, i), (first_g, first_i)) in twins {
            let analyzed = payloads[first_g][first_i].clone();
            payloads[g][i] = analyzed;
        }
        subs.into_iter()
            .zip(payloads)
            .map(|(registries, payloads)| GroupAnalysis {
                registries,
                payloads,
            })
            .collect()
    }

    /// Merge one group — registry records before payloads, both in
    /// materialization order — because the graft assigns report ids from a
    /// running counter; merging in completion order would make ids (and
    /// therefore output) depend on timing.
    pub(super) fn merge_group(
        &mut self,
        report: &mut AnalysisReport,
        group: GroupFetch,
        analysis: GroupAnalysis,
        next: &mut Vec<Group>,
    ) {
        let GroupFetch {
            source_sha,
            registries,
            mut landed,
        } = group;
        let GroupAnalysis {
            registries: subs,
            payloads,
        } = analysis;
        // Registry findings keyed by locator, captured as each record is merged
        // so the package pass below can pair an artifact with its own registry
        // metadata (see `apply_package_composites`).
        let mut registry_findings: HashMap<String, Vec<Finding>> = HashMap::new();
        let mut unverified_registry_issues: HashMap<String, BTreeSet<String>> = HashMap::new();
        let verified: Vec<bool> = landed
            .iter()
            .zip(&payloads)
            .map(|(l, payload)| self.provides_imported_namespace(l, payload.as_ref()))
            .collect();
        let verified_python: HashSet<&str> = landed
            .iter()
            .zip(&verified)
            .filter(|&(_, &verified)| verified)
            .map(|(l, _)| l.reference.evidence.as_str())
            .collect();
        for (gated, sub) in registries.into_iter().zip(subs) {
            // Registry claims against an unverified name must not convict a
            // Python importer whose distribution identity is still unknown.
            if is_python_import_candidate(&gated.reference)
                && !verified_python.contains(gated.reference.evidence.as_str())
            {
                let issues = sub
                    .as_ref()
                    .map(candidate_static_issues)
                    .unwrap_or_default();
                match gated.skip {
                    None => unverified_registry_issues
                        .entry(gated.reference.evidence)
                        .or_default()
                        .extend(issues),
                    Some(reason) => {
                        self.settle_gated_candidate(&source_sha, &gated, reason, issues)
                    }
                }
                continue;
            }
            self.merge_registry_record(report, &source_sha, gated, sub, &mut registry_findings);
        }
        for ((l, payload), verified) in landed.iter_mut().zip(payloads).zip(verified) {
            let issues = unverified_registry_issues.get(&l.reference.evidence);
            if let Some(payload) = self.settle_payload(l, payload, verified, issues) {
                self.merge_landed(report, &source_sha, l, payload, &registry_findings, next);
            }
        }
        self.out
            .records
            .extend(landed.into_iter().map(|l| l.record));
    }

    /// Whether `l` is a Python import candidate whose fetched bytes provide
    /// the namespace it was imported as. cleave never opens bytes the
    /// known-good filters vouch for, so such a wheel's namespace is read from
    /// its archive index rather than its target-only report: the candidates
    /// most worth trusting must not be the ones reported as unverifiable.
    fn provides_imported_namespace(&self, l: &Landed, payload: Option<&Analyzed>) -> bool {
        if !is_python_import_candidate(&l.reference) || !delivered_bytes(&l.record) {
            return false;
        }
        let Some(sub) = payload.and_then(|payload| payload.sub.as_ref()) else {
            return false;
        };
        if python_candidate_provides_namespace(&l.reference, sub) {
            return true;
        }
        let name = payload_name(&l.record);
        let vouched = l
            .record
            .content_sha256
            .as_deref()
            .zip(self.opts.skip_predicate.as_ref())
            .is_some_and(|(sha, skip)| (skip.0)(sha, Path::new(&name)));
        vouched
            && self
                .res
                .cache
                .load(&l.record.locator)
                .is_some_and(|bytes| python_wheel_provides_namespace(&l.reference, &name, &bytes))
    }

    /// Record on `l`'s edge what became of its analysis, and return the payload
    /// to graft: `None` when there is nothing to graft, or when a Python import
    /// candidate's bytes do not provide the imported namespace (`verified`).
    fn settle_payload(
        &self,
        l: &mut Landed,
        payload: Option<Analyzed>,
        verified: bool,
        registry_issues: Option<&BTreeSet<String>>,
    ) -> Option<Analyzed> {
        if payload.is_none()
            && delivered_bytes(&l.record)
            && matches!(l.standing, Standing::Analyze)
        {
            l.record
                .coverage
                .push(Coverage::Unavailable { reason: None });
        }
        if payload
            .as_ref()
            .and_then(|p| p.sub.as_ref())
            .is_some_and(|sub| {
                !sub.analysis_gaps.is_empty()
                    || sub.files.iter().any(|f| !f.analysis_gaps.is_empty())
            })
        {
            l.record.coverage.push(Coverage::Incomplete);
        }
        mark_peer_candidate(&mut l.record, &l.reference.source);
        if !is_python_import_candidate(&l.reference) {
            return payload;
        }
        annotate_python_import_candidate(
            &mut l.record,
            verified,
            payload.as_ref().and_then(|p| p.sub.as_ref()),
            registry_issues,
        );
        self.reporter.analyzed(&l.reference, &l.record);
        self.reporter.report(&l.record, "");
        payload.filter(|_| verified)
    }

    /// Graft one materialized registry record under its declaring file, keep
    /// its provenance when anything downstream will read it, and report its
    /// skip.
    fn merge_registry_record(
        &mut self,
        report: &mut AnalysisReport,
        source_sha: &str,
        gated: Gated,
        sub: Option<AnalysisReport>,
        registry_findings: &mut HashMap<String, Vec<Finding>>,
    ) {
        let Gated {
            reference,
            record,
            sources,
            provenance,
            skip,
        } = gated;
        if let Some(sub) = sub {
            let retain_provenance = keep_registry_provenance(skip, &sub);
            let findings = sub_findings(&sub);
            // Every registry record we materialized for this file is a
            // reference whose outcome the declarer should carry. Tallied here
            // rather than from the fetch records because the two travel
            // separately: a dependency resolved without a live download still
            // yields a registry document.
            let tally = self
                .registry_outcomes
                .entry(source_sha.to_owned())
                .or_default();
            tally.materialized += 1;
            if findings
                .iter()
                .any(|f| is_registry_security_hold_finding(&f.id))
            {
                tally.security_held += 1;
            }
            // A skipped dependency has no artifact upload and only appears in
            // provenance output when its registry node is notable. Drop its raw
            // provider document when neither applies; lockfiles can contain
            // hundreds of ordinary aged-out records.
            registry_findings
                .entry(locator(&reference).to_owned())
                .or_default()
                .extend(findings);
            if let Some(file_id) = merge_registry(report, &mut self.graft, source_sha, sub)
                && retain_provenance
            {
                // A memo hit kept only the record; its provider documents are
                // recovered from fletch's bounded blob cache now that they are
                // needed, and only now.
                let provenance = provenance.unwrap_or_else(|| {
                    let sources = sources.unwrap_or_else(|| {
                        fletch::registry::lookup_recorded(
                            &reference.locator,
                            &*self.res.net,
                            &self.res.cache,
                        )
                        .1
                    });
                    RegistryProvenance::from_record_sources(record.clone(), &sources)
                });
                self.out.registries.push(DependencyRegistry {
                    locator: locator(&reference).to_owned(),
                    provenance,
                    file_id,
                    // Why the artifact is absent, as provenance output states it.
                    artifact_skip: skip.map(|reason| match reason {
                        SkipReason::Removed => "version removed",
                        SkipReason::AgedOut => "older than fetch age limit",
                        SkipReason::KnownGood => "known-good coordinate",
                    }),
                });
            }
        }
        // The record is materialized either way; only the artifact fetch is
        // skipped. `None` = kept for fetch+scan.
        if let Some(reason) = skip {
            self.report_gate_skip(&reference, &record, reason);
        }
    }

    /// Say why the registry gate kept an artifact from being fetched, in the
    /// log and on the progress view.
    fn report_gate_skip(&self, reference: &Reference, record: &Registry, reason: SkipReason) {
        let package = tracing::field::display(locator(reference));
        // Age-outs are the common, expected case; they stay at debug so
        // `--verbose` can still see them, while removals and known-good skips —
        // the interesting decisions — are surfaced at info.
        match reason {
            SkipReason::AgedOut => tracing::debug!(
                package = %package,
                ecosystem = %record.ecosystem,
                version = %record.version,
                age_days = record.age_days.unwrap_or(0),
                downloads = record.downloads_recent.or(record.downloads_total),
                reason = %reason,
                "registry record materialized; artifact fetch skipped"
            ),
            SkipReason::Removed | SkipReason::KnownGood => tracing::info!(
                package = %package,
                ecosystem = %record.ecosystem,
                version = %record.version,
                age_days = record.age_days.unwrap_or(0),
                downloads = record.downloads_recent.or(record.downloads_total),
                reason = %reason,
                "registry record materialized; artifact fetch skipped"
            ),
        }
        // Settle the skipped row. The tree shows every reason (so no row is left
        // hanging as pending); the stream keeps flooding-averse behaviour,
        // printing only the surfaced removals/known-good skips.
        self.reporter.skipped(reference, record, self.now, reason);
    }

    /// A Python import candidate the registry gate settled without a fetch.
    /// Its record describes a same-named project, not what the import loads,
    /// so it is never grafted onto the importer; a severe claim in it stays
    /// reviewable on the candidate's own edge, which no landed bytes carry.
    fn settle_gated_candidate(
        &mut self,
        source_sha: &str,
        gated: &Gated,
        reason: SkipReason,
        issues: BTreeSet<String>,
    ) {
        self.report_gate_skip(&gated.reference, &gated.record, reason);
        if issues.is_empty() {
            return;
        }
        let mut record = skipped_record(
            source_sha,
            &gated.reference,
            Coverage::Unavailable {
                reason: Some("Python import provider unresolved; candidate not fetched".into()),
            },
        );
        record.coverage.push(Coverage::CandidateFlagged {
            findings: issues.into_iter().collect(),
        });
        self.reporter.report(&record, "");
        self.out.records.push(record);
    }

    /// Fold one analyzed payload into the run: its redirect credit, its
    /// standalone capture, an adopted verdict, and its subtree in the report.
    fn merge_landed(
        &mut self,
        report: &mut AnalysisReport,
        source_sha: &str,
        l: &Landed,
        mut payload: Analyzed,
        registry_findings: &HashMap<String, Vec<Finding>>,
        next: &mut Vec<Group>,
    ) {
        let credit = self
            .redirect_credit
            .get(source_sha)
            .copied()
            .unwrap_or(0)
            .saturating_add(u8::from(is_redirect_destination(&l.reference)));
        let mut documents = payload
            .sub
            .as_ref()
            .map_or_else(Vec::new, |sub| document_shas(&sub.files));
        if !documents.contains(&payload.content_sha) {
            documents.push(payload.content_sha.clone());
        }
        if credit > 0 {
            self.redirect_credit
                .insert(payload.content_sha.clone(), credit.min(MAX_REDIRECT_HOPS));
        }
        // Run registry-aware package composites on the dependency's standalone
        // report before either consumer takes it. This lets the dependency
        // grader see the same finding that the merged parent's embedded-file
        // pass sees, so a suspicious or hostile dependency can be pinned back to
        // its declaring manifest.
        prepare_dependency_report_with(
            &mut payload,
            registry_findings_for_reference(registry_findings, &l.reference),
            &self.opts,
            apply_package_composites,
        );
        // Check each fetched npm package in its own manifest context before
        // it is captured or merged into its parent's report. Only with its
        // bytes in hand: the root's path is a download name, not a file, and
        // read from disk it would resolve against the working directory.
        let ci = if self.policy.ci {
            CiRefs::Include
        } else {
            CiRefs::Skip
        };
        let mut cached_bytes: Option<Option<Vec<u8>>> = None;
        if let Some(sub) = &mut payload.sub
            && let Some(root_path) = sub
                .files
                .first()
                .filter(|f| report_file_type(&f.file_type) == FileType::Npm)
                .map(|f| f.path.clone())
        {
            let bytes = cached_bytes.get_or_insert_with(|| self.res.cache.load(&l.record.locator));
            if let Some(bytes) = bytes.as_deref() {
                let refs =
                    collect_references_from_input(sub, Path::new(&root_path), Some(bytes), ci);
                attribute_undeclared_npm_imports(sub, &refs);
            }
        }
        // Hunt download-intent members of fetched archive payloads too, so a
        // dependency tarball whose member downloads a stage-2 payload feeds the
        // next hop (just as a directly scanned archive does).
        let mut member_hunted = Vec::new();
        if let Some(sub) = &payload.sub {
            self.high_intent_sources
                .extend(high_intent_source_shas(sub));
            if sub.files.len() > 1 && has_download_member_candidates(sub, ci) {
                let bytes =
                    cached_bytes.get_or_insert_with(|| self.res.cache.load(&l.record.locator));
                let source = match bytes.as_deref() {
                    Some(data) => ArchiveSource::Bytes(data),
                    None => ArchiveSource::None,
                };
                hunt_download_members_from(sub, source, ci, &mut member_hunted);
            }
        }
        // Capture the dependency's standalone report before merge_payload
        // consumes the sub-report into the merged tree — only when a consumer
        // (hopper upload, dependency appendix) will read it.
        if self.capture_deps {
            self.captured.extend(Captured::new(&l.record, &payload));
        }
        // A verdict the corpus handed us — from the batch PURL negotiation or
        // the per-sha precheck — is this dependency's evaluation, exactly as if
        // it had been analyzed here.
        if let Some(verdict) = &payload.corpus {
            self.out
                .adopted
                .insert(payload.content_sha.clone(), verdict.clone());
        }
        let mut discovered = merge_payload(report, &mut self.graft, &l.record, payload);
        discovered.extend(member_hunted);
        if l.reference.kind == RefKind::UrlFetch
            && let Some(own) = fetched_url(&l.record)
        {
            // A script runs in the page that loads it; anything else is one.
            let page = if is_browser_script_reference(&l.reference) {
                self.pages.get(source_sha).map_or(own, String::as_str)
            } else {
                own
            }
            .to_owned();
            for (sha, refs) in &mut discovered {
                if documents.contains(sha) {
                    resolve_relative_browser_scripts(refs, own, Some(&page));
                }
            }
            self.ran_in(documents, &page);
        }
        inherit_dependency_context(&l.reference, &mut discovered);
        next.extend(discovered);
    }

    /// Close out the phase: settle the progress view and record, on each file
    /// that declared references, what became of them.
    pub(super) fn finish(mut self, report: &mut AnalysisReport) -> FetchOutcome {
        self.out.shown = self.reporter.finish();
        attribute_reference_outcomes(
            report,
            &self.out.records,
            &self.registry_outcomes,
            &self.malware_blocked,
        );
        self.out
    }
}

/// The package coordinates among `selected` worth asking the corpus about
/// before fetching, split by how they are asked.
///
/// By name, as `(declared, release)`, when the release a fetch would get
/// can never change ([`immutable_coordinate`]). The release is the exact
/// version the age gate's registry record (`records`, by declared locator)
/// names, so a bare name — an undeclared import, `npx foo` — is asked about
/// as the release it stands for today: npm lists no sha256 for a tarball to
/// ask by, but never lets a published version change either.
///
/// By digest, as the declared locator, for every other: a mutable release,
/// or a name whose release is unknown. Its registry's listed sha256 for the
/// file a fetch would download is the one identity that cannot be repointed.
///
/// A URL, or a reference that already pins its digest, is not asked here.
pub(super) fn precheck_keys<'a>(
    selected: impl Iterator<Item = &'a Reference>,
    records: &HashMap<&str, &Registry>,
    now: u64,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut by_name = Vec::new();
    let mut by_digest = Vec::new();
    for r in selected.filter(|r| {
        r.kind != RefKind::UrlFetch
            && matches!(r.locator, RefLocator::Purl(_))
            && r.content_sha256.is_none()
    }) {
        let declared = locator(r).to_owned();
        let record = records.get(declared.as_str());
        let release = record.and_then(|reg| resolved_purl(r, reg));
        let age = record.and_then(|reg| reg.age_secs(now));
        match release {
            Some(release) if immutable_coordinate(&release, age) => {
                by_name.push((declared, release));
            }
            _ if immutable_coordinate(&declared, age) => {
                by_name.push((declared.clone(), declared));
            }
            _ => by_digest.push(declared),
        }
    }
    (by_name, by_digest)
}

/// Resolve downloaded digests before consulting the local analysis cache.
/// A warm report predates any subsequent review. Ask once per distinct digest
/// and leave unanswered payloads on the ordinary cache/analysis path.
pub(super) fn check_downloads(
    batch: &mut [GroupFetch],
    lookup: impl FnOnce(&[String]) -> HashMap<String, Standing>,
) {
    let mut pending = Vec::new();
    let mut shas = HashSet::new();
    for landed in batch.iter_mut().flat_map(|group| &mut group.landed) {
        if matches!(landed.standing, Standing::Analyze)
            && delivered_bytes(&landed.record)
            && let Some(sha) = landed.record.content_sha256.as_mut()
            && crate::digest::is_sha256(sha)
        {
            sha.make_ascii_lowercase();
            shas.insert(sha.as_str());
            pending.push((sha.as_str(), &mut landed.standing));
        }
    }
    if !pending.is_empty() {
        let shas: Vec<_> = shas.into_iter().map(str::to_owned).collect();
        let answers = lookup(&shas);
        for (sha, slot) in pending {
            if let Some(answer) = answers.get(sha) {
                slot.clone_from(answer);
            }
        }
    }
}

/// The later landings of a payload that lands more than once in `batch`,
/// each with where its first landing is, both as (group, index). Two
/// landings are one payload when their analysis is cached under one key
/// ([`payload_key`]).
pub(super) fn twins(batch: &[GroupFetch]) -> HashMap<(usize, usize), (usize, usize)> {
    use std::collections::hash_map::Entry;
    let mut first = HashMap::new();
    let mut twins = HashMap::new();
    for (g, group) in batch.iter().enumerate() {
        for (i, landed) in group.landed.iter().enumerate() {
            let Some(key) = payload_key(landed) else {
                continue;
            };
            match first.entry(key) {
                Entry::Occupied(at) => {
                    twins.insert((g, i), *at.get());
                }
                Entry::Vacant(slot) => {
                    slot.insert((g, i));
                }
            }
        }
    }
    twins
}

/// A copy of `r` whose offset is `index`. fletch drops references it will not
/// fetch and may refine a locator (a versionless PURL becomes the release it
/// resolved to), so neither a record's position nor its locator joins it back
/// to its reference; the offset fletch stamps on every record from its
/// reference does. See [`pair_records`].
pub(super) fn keyed(r: &Reference, index: usize) -> Reference {
    let mut keyed = r.clone();
    keyed.offset = Some(index as u64);
    keyed
}

/// Put each record fletch returned in the slot of the reference it was fetched
/// for — the one whose index [`keyed`] stamped as its offset — and restore the
/// reference's real offset on the record.
pub(super) fn pair_records(
    selected: &[Reference],
    records: impl IntoIterator<Item = FetchRecord>,
    slots: &mut [Option<(FetchRecord, Standing)>],
) {
    for mut record in records {
        let index = record
            .source_offset
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|&i| i < selected.len());
        let Some(i) = index else {
            tracing::error!(locator = %record.locator, "fetch record names no selected reference; dropped");
            continue;
        };
        record.source_offset = selected[i].offset;
        slots[i] = Some((record, Standing::Analyze));
    }
}

/// Record, on each file that declared a reference, what became of the
/// references it declared.
///
/// A resolved payload needs nothing here: `merge_payload` already grafts it
/// into the tree as a child of its declaring file, so its findings are reachable
/// from the declarer. An **unresolved** reference produces no payload and
/// therefore no node, so without this record the most interesting outcome of a
/// follow would be the one thing no trait could see.
///
/// It is worth seeing. A manifest naming a dependency the registry no longer
/// serves is pointing at something that was withdrawn, and packages get
/// withdrawn for reasons: the VS Code marketplace pulls extensions for malware,
/// npm unpublishes for the same. The declaring package is often still installed
/// everywhere, still pointing at it.
///
/// Attributed by `source_sha256`, the edge's declaring endpoint, so the facts
/// land on the manifest that made the claim rather than on the archive root.
/// Emitted as ordinary `references.*` metrics and values, so an ordinary
/// file-scoped trait reads them — no composite scope required.
pub(super) fn attribute_reference_outcomes(
    report: &mut AnalysisReport,
    records: &[FetchRecord],
    registry_outcomes: &BTreeMap<String, RegistryTally>,
    malware_blocked: &HashSet<String>,
) {
    let by_source = tally_by_source(records);
    let mut touched = BTreeMap::new();
    // One pass, two sources. A reference can leave a fetch record, a registry
    // document, or both, and the declarer should carry its outcome either way:
    // reading only the fetch records would attribute nothing to a dependency
    // resolved without a live download.
    for file in &mut report.files {
        let fetched = by_source.get(file.sha256.as_str());
        let registry = registry_outcomes.get(file.sha256.as_str());
        if fetched.is_none() && registry.is_none() {
            continue;
        }
        let registry = registry.copied().unwrap_or_default();
        let hard_unresolved = fetched.map_or(0, |t| {
            file.filefacts.as_ref().map_or(0, |facts| {
                count_unresolved_hard_extensions(
                    &facts.references,
                    &t.unresolved_extension_locators,
                )
            })
        });
        let browser_failures: Vec<_> = fetched
            .zip(file.filefacts.as_ref())
            .into_iter()
            .flat_map(|(tally, facts)| {
                facts.references.iter().filter_map(|reference| {
                    let offset = reference.offset?;
                    (is_browser_script_reference(reference)
                        && tally.failed_url_offsets.contains(&offset))
                    .then(|| filefacts::Span::new(offset, 1))
                })
            })
            .collect();
        let blocked: Vec<_> = records
            .iter()
            .filter(|rec| {
                malware_blocked.contains(&rec.locator)
                    && rec.source_sha256.as_deref() == Some(file.sha256.as_str())
            })
            .filter_map(|rec| rec.source_offset)
            .map(|offset| filefacts::Span::new(offset, 1))
            .collect();
        let metrics = file.filefacts_metrics.get_or_insert_with(Default::default);
        write_reference_metrics(metrics, fetched, registry);
        metrics.insert(MALWARE_BLOCKED_COUNT.to_string(), blocked.len() as f64);
        metrics.insert(
            "references.unavailable_browser_script_count".to_string(),
            browser_failures.len() as f64,
        );
        metrics.insert(
            "references.unresolved_required_extension_count".to_string(),
            hard_unresolved as f64,
        );
        // The pass below covers every file with this sha at once.
        let (failures, blocks): &mut (Vec<_>, Vec<_>) =
            touched.entry(file.sha256.clone()).or_default();
        if failures.is_empty() {
            *failures = browser_failures;
        }
        if blocks.is_empty() {
            *blocks = blocked;
        }
    }

    // Trait evaluation already ran, before the follow phase that produced these
    // facts. Re-run it for just the files whose facts changed, so the rules that
    // read `references.*` get their pass.
    let sources: Vec<_> = touched
        .into_iter()
        .map(|(sha, (browser_failures, blocked))| {
            let mut spans = by_source
                .get(sha.as_str())
                .map(|t| {
                    BTreeMap::from([
                        (
                            "references.unavailable_command_count".to_string(),
                            t.unavailable_command_spans.clone(),
                        ),
                        (
                            "references.unavailable_vsix_url_count".to_string(),
                            t.unavailable_vsix_url_spans.clone(),
                        ),
                    ])
                })
                .unwrap_or_default();
            spans.insert(
                "references.unavailable_browser_script_count".to_string(),
                browser_failures,
            );
            spans.insert(MALWARE_BLOCKED_COUNT.to_string(), blocked);
            (sha, spans)
        })
        .collect();
    let sources: Vec<_> = sources
        .iter()
        .map(|(sha, spans)| (sha.as_str(), spans))
        .collect();
    match cleave::graft_reference_outcomes_batch(report, &sources, &AnalysisOptions::default()) {
        Ok(0) => {}
        Err(error) => tracing::warn!(
            error = format!("{error:#}"),
            "reference-outcome pass failed"
        ),
        Ok(n) => tracing::debug!(
            grafted = n,
            sources = sources.len(),
            "reference-outcome traits fired"
        ),
    }
}

/// How many scripts and frames a file loads that Cloudflare blocks as malware.
const MALWARE_BLOCKED_COUNT: &str = "references.malware_blocked_script_count";

/// What became of the references one file declared, as its fetch records say.
#[derive(Default)]
pub(super) struct SourceTally<'a> {
    declared: u64,
    unresolved: Vec<&'a str>,
    unresolved_extensions: u64,
    unresolved_extension_locators: Vec<&'a str>,
    unavailable_commands: u64,
    unavailable_command_spans: Vec<filefacts::Span>,
    unavailable_vsix_url_spans: Vec<filefacts::Span>,
    failed_url_offsets: HashSet<u64>,
}

/// [`SourceTally`] per declaring sha.
pub(super) fn tally_by_source(records: &[FetchRecord]) -> BTreeMap<&str, SourceTally<'_>> {
    let mut by_source: BTreeMap<&str, SourceTally<'_>> = BTreeMap::new();
    for rec in records {
        let Some(source) = rec.source_sha256.as_deref() else {
            continue;
        };
        let tally = by_source.entry(source).or_default();
        tally.declared += 1;
        // Actual retrieval errors belong to the URL that was tried. Policy
        // refusals, budget skips and stale-cache successes have other outcomes.
        if rec.kind == RefKind::UrlFetch
            && matches!(
                rec.outcome,
                Outcome::Failed(
                    FetchError::Status(_) | FetchError::Timeout | FetchError::Transport(_)
                )
            )
            && let Some(offset) = rec.source_offset
        {
            tally.failed_url_offsets.insert(offset);
        }
        // Only an actual command edge with an explicit absent-artifact HTTP
        // response counts. Unknown resolution, 403, timeouts and docs do not.
        if rec.kind == RefKind::Command
            && matches!(rec.outcome, Outcome::Failed(FetchError::Status(status)) if gone_status(status))
            && artifact_absent(rec)
        {
            tally.unavailable_commands += 1;
            if let Some(offset) = rec.source_offset {
                tally
                    .unavailable_command_spans
                    .push(filefacts::Span::new(offset, 1));
            }
        }
        // An HTTP absence for a concrete VSIX URL is distinct from an
        // unreachable gallery, a transport failure, or an unrelated URL.
        // Require an offset so source-scoped composites can correlate it.
        if rec.kind == RefKind::UrlFetch
            && matches!(rec.outcome, Outcome::Failed(FetchError::Status(status)) if gone_status(status))
            && artifact_absent(rec)
            && Url::parse(&rec.locator).ok().is_some_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.path().to_ascii_lowercase().ends_with(".vsix")
            })
            && let Some(offset) = rec.source_offset
        {
            tally
                .unavailable_vsix_url_spans
                .push(filefacts::Span::new(offset, 1));
        }
        if let Outcome::Unresolved(reason) = rec.outcome {
            tally.unresolved.push(rec.locator.as_str());
            // Only a registry answer that names no release means the
            // extension is absent from its gallery. Unsupported or unsafe
            // coordinates are parser/resolver limits, not marketplace pulls.
            // Editor-bundled extensions do not need gallery releases.
            if reason == fletch::fetch::Unresolved::NoRelease
                && Coordinate::of(&rec.locator).is_some_and(|c| {
                    matches!(c.typ, "vscode" | "openvsx") && !is_bundled_extension(c)
                })
            {
                tally.unresolved_extensions += 1;
                tally
                    .unresolved_extension_locators
                    .push(rec.locator.as_str());
            }
        }
    }
    by_source
}

fn is_bundled_extension(coordinate: Coordinate<'_>) -> bool {
    // These IDs come from the built-in extension manifests in microsoft/vscode.
    // Match individual IDs so an unknown name in the same namespace still
    // requires a gallery lookup.
    coordinate.version.is_none()
        && [
            "vscode/git",
            "vscode/git-base",
            "vscode/github",
            "vscode/github-authentication",
            "vscode/microsoft-authentication",
        ]
        .iter()
        .any(|id| coordinate.path.eq_ignore_ascii_case(id))
}

/// Count unavailable gallery coordinates actually named as hard dependencies.
/// An extension may also appear in extensionPack; the hard relationship still
/// applies. Unresolved fetch records retain the original unversioned locator.
pub(super) fn count_unresolved_hard_extensions(
    references: &[Reference],
    unresolved: &[&str],
) -> usize {
    references
        .iter()
        .filter(|r| r.source == "extensionDependencies")
        .map(locator)
        .filter(|loc| unresolved.iter().any(|u| u.eq_ignore_ascii_case(loc)))
        .collect::<HashSet<_>>()
        .len()
}

/// Write one declaring file's `references.*` metrics.
pub(super) fn write_reference_metrics(
    metrics: &mut BTreeMap<String, f64>,
    fetched: Option<&SourceTally<'_>>,
    registry: RegistryTally,
) {
    let declared = fetched.map_or(0, |t| t.declared).max(registry.materialized);
    let unresolved = fetched.map_or(0, |t| t.unresolved.len() as u64);
    metrics.insert("references.declared_count".to_string(), declared as f64);
    metrics.insert("references.unresolved_count".to_string(), unresolved as f64);
    metrics.insert(
        "references.unavailable_command_count".to_string(),
        fetched.map_or(0, |t| t.unavailable_commands) as f64,
    );
    metrics.insert(
        "references.unavailable_vsix_url_count".to_string(),
        fetched.map_or(0, |t| t.unavailable_vsix_url_spans.len()) as f64,
    );
    metrics.insert(
        "references.security_hold_count".to_string(),
        registry.security_held as f64,
    );
    metrics.insert(
        "references.withdrawn_release_count".to_string(),
        registry.withdrawn as f64,
    );
    metrics.insert(
        "references.unresolved_extension_count".to_string(),
        fetched.map_or(0, |t| t.unresolved_extensions) as f64,
    );
}
