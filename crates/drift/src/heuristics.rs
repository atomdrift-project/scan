//! A deterministic vote based on combinations of newly recorded capabilities.

mod corroboration;
mod shape;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use cleave::types::{FileDiffEntry, FileStatus, TraitChange};
use cleave::{AnalysisReport, Criticality, Unit};
use serde::Serialize;

use crate::{
    MEMBER, ROOT, Verdict,
    patch::{self, DECODED},
    shown_path,
};

/// The strongest behavior combination found by the deterministic heuristic.
#[derive(Debug, Serialize)]
pub struct Heuristic {
    /// Maximum classification this vote can contribute.
    pub verdict: Verdict,
    /// Which combination was found.
    pub reason: Reason,
    /// File containing the behavior, with decoded evidence attributed to its carrier.
    pub path: String,
    /// Measurements or API names identifying the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// A new package hook observed alongside the behavior, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_path: Option<String>,
    /// Gained trait to show first alongside the explanation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// A second gained trait corroborating the vote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supporting_profile: Option<String>,
}

/// The combination of capabilities supporting the vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// A new file contains direct evidence of a new severe objective.
    AddedFileObjective,
    /// An existing source file gains byte-verified severe behavior.
    ChangedFileObjective,
    /// A high-confidence objective new to the release cites multiple locations.
    NewObjective,
    /// Two such objective families share evidence within one view of a file.
    LinkedObjectives,
    /// An unusually large share of the artifact's capabilities is new.
    BehaviorExpansion,
    /// The published package lost most of its contents and its entrypoint.
    StrippedDistribution,
    /// A few changed lines add execution and other capabilities.
    ConcentratedExecution,
    /// A package entrypoint gains platform-specific download, write and launch behavior.
    RuntimeDelivery,
    /// A public module imports a new dependency and exposes a matching API.
    DependencyApi,
    /// A narrow release adds dependency impersonation evidence and more unused dependencies.
    UnusedDependency,
    /// A manifest gains a dependency known to carry the attack for it.
    KnownMalware,
    /// Cargo manifest and lockfile both gain evidence of a hidden lookalike dependency.
    HiddenBuildDependency,
    /// A dependency disguise and a nested package install cite the same hook.
    NestedInstall,
    /// A package runner and new window controls are part of one task.
    PackageTask,
    /// A new credential theft profile cites header fields inside a POST request.
    CredentialPost,
    /// A new file sends credentials in a request and suppresses request failure.
    SuppressedCredentialPost,
    /// A new lifecycle hook pipes a network download into an interpreter.
    DownloadedHook,
    /// A patch adds a script that runs automatically during installation.
    NewInstallHook,
    /// Remote code loading appears alongside concealed access to application state.
    ConcealedScriptLoading,
    /// A backdoor profile shares a location with a new execution trigger.
    TriggeredBackdoor,
    /// Narrow releases introduce a concealed, detached launch.
    ConcealedLaunch,
    /// Native code gains an HTTP client, shell API and string reconstruction.
    NativeShellAndHttp,
    /// The package gains a hook alongside new transformed script execution.
    HookAndTransformedExecution,
    /// Concealed credential access, HTTP, and process launch occur in one carrier.
    ConcealedCredentialAccess,
    /// A new package hook accompanies concealed execution via a system utility.
    ConcealedProxyLaunch,
    /// Mining configuration appears with executable permissions and process launch.
    MinerLaunch,
    /// Hidden content accompanies remote evaluation and persistence.
    HiddenRemoteExecution,
    /// An added decoded script injects remote code and captures browser input.
    ScriptInjectionAndTheft,
    /// Added decoded code rewrites transfers through an obfuscated interceptor.
    ObfuscatedTransferHijack,
    /// Build-time and transformed execution cite the same shell invocation.
    BuildExecution,
    /// Independent sites corroborate a server execution profile.
    GatedExecution,
    /// A new file trigger, backdoor and log masking share evidence.
    MaskedBackdoor,
    /// A less trusted replacement gains raw disk access and wiping.
    DestructiveReplacement,
    /// A build recipe adds a recursive root deletion command.
    DestructiveBuild,
    /// A theft profile shares new evidence with credential access.
    CredentialTheft,
    /// A theft profile shares new evidence with an outbound transfer.
    TheftUpload,
    /// Two credential value profiles cite separate requests to one new host.
    RepeatedCredentialPost,
    /// Concealed credential access, theft and propagation occur together.
    CredentialPropagation,
    /// A new implant profile cites the shell, HTTP and host query imports
    /// alongside independent evidence of string reconstruction.
    NativeImplant,
}

impl Reason {
    /// Short explanation grounded in the observed capability gains.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::AddedFileObjective => "New file adds a high-confidence objective",
            Self::ChangedFileObjective => {
                "Changed source adds evidence of a high-confidence objective"
            }
            Self::NewObjective => "New objective matched at multiple locations",
            Self::LinkedObjectives => "Two new objective families share a match",
            Self::BehaviorExpansion => "At least half of behavior families are new",
            Self::StrippedDistribution => {
                "Published package stripped most files and lost its runtime entrypoint"
            }
            Self::ConcentratedExecution => {
                "New execution and related behavior in at most three lines"
            }
            Self::RuntimeDelivery => "Entrypoint adds downloads, file writes and process launch",
            Self::DependencyApi => "New public API matches a floating pre-1.0 dependency",
            Self::UnusedDependency => "New lookalike dependency and more unused dependencies",
            Self::KnownMalware => "New finding matches known malware",
            Self::HiddenBuildDependency => {
                "Cargo manifest and lockfile gain a hidden lookalike dependency"
            }
            Self::NestedInstall => {
                "Dependency masquerade pattern overlaps a nested package install"
            }
            Self::PackageTask => "Package runner task adds window controls",
            Self::CredentialPost => "New credential theft pattern in HTTP POST headers",
            Self::SuppressedCredentialPost => {
                "New file posts credentials and suppresses request failure"
            }
            Self::DownloadedHook => "New lifecycle hook pipes a download into an interpreter",
            Self::NewInstallHook => "Patch adds an automatic install hook",
            Self::ConcealedScriptLoading => {
                "Obfuscated remote script loading and data theft indicators"
            }
            Self::TriggeredBackdoor => "New file trigger overlaps a backdoor pattern",
            Self::ConcealedProxyLaunch => {
                "New install hook and concealed launch via a system utility"
            }
            Self::MinerLaunch => "New mining configuration, executable mode and process launch",
            Self::HiddenRemoteExecution => {
                "New hidden payload, remote code execution and persistence"
            }
            Self::ScriptInjectionAndTheft => {
                "New hidden script injects remote code and steals input"
            }
            Self::ObfuscatedTransferHijack => "New obfuscated interceptor rewrites transfers",
            Self::BuildExecution => "Build now executes transformed input through a shell",
            Self::GatedExecution => "New web shell execution backed by three distinct source sites",
            Self::MaskedBackdoor => "New file-triggered backdoor with log masking",
            Self::DestructiveReplacement => {
                "Signature trust fell as raw disk access and wiping appeared"
            }
            Self::DestructiveBuild => "Build recipe adds recursive filesystem deletion",
            Self::CredentialTheft => "New credential access and theft patterns share evidence",
            Self::TheftUpload => "New data theft and upload patterns share evidence",
            Self::RepeatedCredentialPost => {
                "Two credential theft patterns in POST headers to the same new host"
            }
            Self::CredentialPropagation => "Concealed credential theft and package propagation",
            Self::NativeImplant => "New HTTP, shell and hostname APIs with concealed strings",
            Self::NativeShellAndHttp => "New HTTP client, shell execution API, and hidden strings",
            Self::ConcealedLaunch => "New concealed, detached process launch",
            Self::HookAndTransformedExecution => {
                "New package execution hook and obfuscated script execution"
            }
            Self::ConcealedCredentialAccess => {
                "New credential access alongside concealed execution and HTTP"
            }
        }
    }
}

const CONCEALED: u16 = 1 << 0;
const CREDENTIALS: u16 = 1 << 1;
const HTTP: u16 = 1 << 2;
const DETACHED: u16 = 1 << 3;
const LAUNCH: u16 = 1 << 4;
const TRANSFORMED: u16 = 1 << 5;
const NATIVE_LAUNCH: u16 = 1 << 6;
const NATIVE_HTTP: u16 = 1 << 7;
const HIDDEN_STRING: u16 = 1 << 8;

fn signal(family: &str, novel: bool) -> u16 {
    match family {
        "objectives/anti-static/obfuscation/obfuscator"
        | "objectives/anti-static/obfuscation/payload"
        | "objectives/anti-static/obfuscation/decoders" => CONCEALED,
        "micro-behaviors/communications/http/client"
        | "micro-behaviors/communications/http/request"
        | "micro-behaviors/communications/http/curl"
        | "micro-behaviors/communications/http/post"
        | "micro-behaviors/communications/http/put" => HTTP,
        "micro-behaviors/process/create/exec"
        | "micro-behaviors/process/create/shell"
        | "micro-behaviors/process/create/subprocess" => LAUNCH,
        "objectives/execution/file-exec/detached" if novel => DETACHED,
        "objectives/execution/script-eval/transformed" if novel => TRANSFORMED,
        "micro-behaviors/process/create/native-symbol" if novel => NATIVE_LAUNCH,
        "micro-behaviors/communications/http/lib" if novel => NATIVE_HTTP,
        "objectives/anti-static/obfuscation/string" if novel => HIDDEN_STRING,
        _ if novel && family.starts_with("objectives/credential-access/") => CREDENTIALS,
        _ => 0,
    }
}

// A composite and its underlying atoms can appear in the same directory.
// Count distinct nonempty sites, never the number of matching trait names.
fn multiple_sites(gain: &TraitChange) -> bool {
    two_sites(gain, |_| true)
}

fn two_sites(gain: &TraitChange, mut include: impl FnMut([u64; 2]) -> bool) -> bool {
    let mut offsets = gain
        .spans
        .iter()
        .copied()
        .filter(|s| s[1] != 0 && include(*s))
        .map(|s| s[0]);
    offsets
        .next()
        .is_some_and(|first| offsets.any(|next| next != first))
}

// Keep candidates borrowed until we know which evidence needs reading.
#[derive(Default)]
struct Objectives<'a> {
    singles: Vec<Objective<'a>>,
    linked: Option<Objective<'a>>,
    thefts: Vec<Objective<'a>>,
}

#[derive(Clone, Copy)]
struct Objective<'a> {
    path: &'a str,
    primary: &'a TraitChange,
    support: Option<&'a TraitChange>,
    requests: Option<[&'a [u64; 2]; 2]>,
}

const CREDENTIAL: &str = "objectives/exfiltration/stealer/credential";

impl<'a> Objectives<'a> {
    // A single request warrants review. Only distinct credential value
    // profiles in disjoint POSTs can trigger a destination check.
    fn credential_posts(
        &mut self,
        path: &'a str,
        gains: &'a [TraitChange],
    ) -> Option<&'a TraitChange> {
        let mut first = None;
        let mut posts: Vec<(&TraitChange, &[u64; 2])> = Vec::new();
        for gain in strong_in(gains, CREDENTIAL) {
            let Some(request) = credential_post(gain, gains) else {
                continue;
            };
            first.get_or_insert(gain);
            if path.contains(DECODED)
                || !gain
                    .id
                    .starts_with("objectives/exfiltration/stealer/credential/value/")
            {
                continue;
            }
            for &(other, prior) in &posts {
                if other.id != gain.id && disjoint(*prior, *request) {
                    self.thefts.push(Objective {
                        path,
                        primary: gain,
                        support: Some(other),
                        requests: Some([prior, request]),
                    });
                }
            }
            posts.push((gain, request));
        }
        first
    }

    fn theft_vote(
        &self,
        compared: &AnalysisReport,
        sources: Option<(&Path, &Path)>,
    ) -> Option<Heuristic> {
        let hit = verified(
            &self.thefts,
            compared,
            Some(sources?),
            Verification::Repeated,
        )?;
        let reason = if hit.requests.is_some() {
            Reason::RepeatedCredentialPost
        } else if hit.support?.id.starts_with("objectives/credential-access/") {
            Reason::CredentialTheft
        } else {
            Reason::TheftUpload
        };
        Some(hit.vote(reason))
    }

    fn review(
        &self,
        compared: &AnalysisReport,
        families: &HashSet<&str>,
        narrow: bool,
        sources: Option<(&Path, &Path)>,
    ) -> Option<Heuristic> {
        if let Some(vote) = shape::stripped_distribution(compared.diff.as_ref()?, families) {
            return Some(vote);
        }
        if narrow && let Some(vote) = shape::assess(compared, families, sources) {
            // Retain the most useful file and profiles for a release-wide shift.
            if vote.reason == Reason::BehaviorExpansion
                && let Some(linked) = self.linked
            {
                return Some(Heuristic {
                    reason: vote.reason,
                    detail: vote.detail,
                    ..linked.vote(Reason::LinkedObjectives)
                });
            }
            return Some(vote);
        }
        self.linked
            .map(|o| o.vote(Reason::LinkedObjectives))
            .or_else(|| {
                verified(&self.singles, compared, sources, Verification::Repeated)
                    .map(|o| o.vote(Reason::NewObjective))
            })
    }

    fn record(
        &mut self,
        path: &'a str,
        gain: &'a TraitChange,
        group: &'a str,
        sites: &mut HashMap<[u64; 2], (&'a str, &'a TraitChange)>,
        gains: &'a [TraitChange],
        novel: &HashSet<&str>,
    ) {
        let mut candidate = Objective {
            path,
            primary: gain,
            support: None,
            requests: None,
        };
        if group.starts_with("objectives/exfiltration/stealer/") && !path.contains(DECODED) {
            self.thefts.extend(
                gains
                    .iter()
                    .filter_map(|other| candidate.theft(other, novel)),
            );
        }
        // A new theft trait can share a family with unrelated baseline code.
        // Only its verified pairing above may use an existing family.
        if !novel.contains(group) {
            return;
        }
        // Template delimiters can match multiple sites in ordinary templates.
        // Require the source-template profile to be supported by distinct atoms.
        if group == "objectives/command-and-control/webshell/source-template"
            && !corroborated_execution(gain, gains)
        {
            return;
        }
        for &span in gain.spans.iter().filter(|s| s[1] > 0) {
            let previous = sites.entry(span).or_insert((group, gain));
            let (family, other) = *previous;
            if family != group
                && candidate
                    .support
                    .is_none_or(|prior| other.conf > prior.conf)
            {
                candidate.support = Some(other);
            }
            if gain.conf > other.conf {
                *previous = (group, gain);
            }
        }
        if candidate.support.is_none() {
            // Collection is often a legitimate application feature. Require
            // another objective at the same site to call its addition suspicious.
            if self.linked.is_none() && !group.starts_with("objectives/collection/") {
                self.singles.push(candidate);
            }
            return;
        }
        if let Some(other) = candidate.support
            && other.conf > gain.conf
        {
            candidate.primary = other;
            candidate.support = Some(gain);
        }
        if self
            .linked
            .as_ref()
            .is_none_or(|old| candidate.primary.conf > old.primary.conf)
        {
            self.linked = Some(candidate);
        }
    }
}

impl<'a> Objective<'a> {
    // The theft profile must contribute a separate site of its own. Two
    // labels for the very same evidence do not corroborate one another.
    fn theft(self, support: &'a TraitChange, novel: &HashSet<&str>) -> Option<Self> {
        if support.crit < Criticality::Notable || support.conf < 0.9 {
            return None;
        }
        let group = family(&support.id);
        if !(group.starts_with("objectives/credential-access/")
            || group.starts_with("objectives/exfiltration/http/")
            || group.starts_with("objectives/exfiltration/cloud/"))
            || !novel.contains(group)
        {
            return None;
        }
        let independent = self.primary.spans.iter().any(|&span| {
            span[1] > 0
                && support
                    .spans
                    .iter()
                    .all(|&other| other[1] == 0 || disjoint(span, other))
        });
        let candidate = Self {
            support: Some(support),
            ..self
        };
        (independent && candidate.two_sites(|_| true)).then_some(candidate)
    }

    // A newly matched composite can cite old code at shifted offsets. For
    // theft, both profiles must cite the same two new, nonempty ranges.
    fn two_sites(self, mut include: impl FnMut([u64; 2]) -> bool) -> bool {
        two_sites(self.primary, |span| {
            self.support.is_none_or(|other| other.spans.contains(&span)) && include(span)
        })
    }

    fn new_sites(self, old: &[u8], new: &[u8]) -> bool {
        if let Some([first, second]) = self.requests {
            let Some(host) = request_host(new, *first) else {
                return false;
            };
            return request_host(new, *second)
                .is_some_and(|other| other.eq_ignore_ascii_case(host))
                && !memchr::memchr2_iter(
                    host[0].to_ascii_uppercase(),
                    host[0].to_ascii_lowercase(),
                    old,
                )
                .any(|at| {
                    old[at..]
                        .get(..host.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(host))
                });
        }
        self.two_sites(|span| new_span(old, new, span))
    }

    fn vote(self, reason: Reason) -> Heuristic {
        Heuristic {
            verdict: if matches!(
                reason,
                Reason::CredentialTheft | Reason::TheftUpload | Reason::RepeatedCredentialPost
            ) || (reason == Reason::ChangedFileObjective
                && self.primary.crit == Criticality::Hostile)
            {
                Verdict::Hostile
            } else {
                Verdict::Suspicious
            },
            reason,
            path: shown_path(
                self.path
                    .split_once(DECODED)
                    .map_or(self.path, |(path, _)| path),
            ),
            detail: None,
            trigger_path: None,
            profile: Some(self.primary.id.clone()),
            supporting_profile: self.support.map(|other| other.id.clone()),
        }
    }
}

fn new_span(old: &[u8], new: &[u8], [start, len]: [u64; 2]) -> bool {
    let (Ok(start), Ok(len)) = (usize::try_from(start), usize::try_from(len)) else {
        return false;
    };
    new.get(start..start.saturating_add(len))
        .is_some_and(|bytes| memchr::memmem::find(old, bytes).is_none())
}

#[derive(Clone, Copy)]
enum Verification {
    Repeated,
    NewSpan,
}

// Reopen only the members that could change the decision. The patch reader
// resolves renamed archive roots and recovers omitted baseline members.
fn verified<'a>(
    candidates: &[Objective<'a>],
    compared: &AnalysisReport,
    sources: Option<(&Path, &Path)>,
    verification: Verification,
) -> Option<Objective<'a>> {
    use patch::Content;
    if candidates.is_empty() {
        return None;
    }
    let Some((old, new)) = sources else {
        return candidates.first().copied();
    };
    let mut by_path = BTreeMap::<_, Vec<_>>::new();
    let mut best = None;
    for &candidate in candidates {
        // A decoded view has no offsets into the carrier. Keep such evidence
        // reviewable, but do not use it to confirm a theft.
        if candidate.path.contains(DECODED) {
            if candidate.support.is_none() {
                best.get_or_insert(candidate);
            }
            continue;
        }
        by_path.entry(candidate.path).or_default().push(candidate);
    }
    if by_path.is_empty() {
        return best;
    }
    let paths: Vec<_> = by_path.keys().map(|path| crate::diff_path(path)).collect();
    let result = patch::visit(
        old,
        new,
        compared,
        (Some(&paths), None),
        |file, _, before, after| {
            let Some(profiles) = file.and_then(|f| by_path.get(f.path.as_str())) else {
                return Ok(());
            };
            let old: &[u8] = match &before {
                Some(Content::Bytes(bytes)) => bytes,
                None => &[],
                _ => return Ok(()),
            };
            if let Some(Content::Bytes(new)) = after {
                for &profile in profiles {
                    let key = |e: Objective<'_>| match verification {
                        Verification::Repeated => (Criticality::Notable, e.primary.conf),
                        Verification::NewSpan => (e.primary.crit, e.primary.conf),
                    };
                    if best.is_some_and(|prior| key(prior) >= key(profile)) {
                        continue;
                    }
                    let confirmed = match verification {
                        Verification::Repeated => profile.new_sites(old, &new),
                        Verification::NewSpan => profile
                            .primary
                            .spans
                            .iter()
                            .any(|&span| span[1] >= 8 && new_span(old, &new, span)),
                    };
                    if confirmed {
                        best = Some(profile);
                    }
                }
            }
            Ok(())
        },
    );
    if let Err(error) = result {
        tracing::debug!(%error, "could not verify new evidence");
    }
    best
}

pub(crate) fn changed_objectives(
    diff: &cleave::DiffReportV1,
) -> impl Iterator<Item = (&str, &TraitChange)> {
    diff.files
        .iter()
        .filter(|file| {
            file.status == FileStatus::Changed
                && !file.path.contains(DECODED)
                && file
                    .file_type
                    .as_deref()
                    .and_then(cleave::FileType::from_label)
                    .is_some_and(|kind| kind.is_source_code())
        })
        .flat_map(|file| {
            file.scopes
                .traits
                .iter()
                .flat_map(|traits| {
                    traits.added.iter().chain(
                        traits
                            .changed
                            .iter()
                            .filter(|change| change.new.crit > change.old.crit)
                            .map(|change| &change.new),
                    )
                })
                .filter(|gain| {
                    gain.crit >= Criticality::Suspicious
                        && gain.conf >= 0.9
                        && (gain.id.starts_with("objectives/exfiltration/")
                            || gain
                                .id
                                .starts_with("objectives/impact/crypto-manipulation/clipboard/"))
                        && gain.spans.iter().any(|span| span[1] >= 8)
                })
                .map(|gain| (file.path.as_str(), gain))
        })
}

fn changed_file_objective(
    compared: &AnalysisReport,
    sources: Option<(&Path, &Path)>,
) -> Option<Heuristic> {
    let sources = sources?;
    let diff = compared.diff.as_ref()?;
    let mut candidates = changed_objectives(diff).peekable();
    candidates.peek()?;
    let removed = removed_by_members(diff);
    let candidates: Vec<_> = candidates
        .filter(|(_, gain)| !removed.contains(gain.id.as_str()))
        .map(|(path, primary)| Objective {
            path,
            primary,
            support: None,
            requests: None,
        })
        .collect();
    verified(&candidates, compared, Some(sources), Verification::NewSpan)
        .map(|hit| hit.vote(Reason::ChangedFileObjective))
}

/// What some file of the release lost. A finding that moved from another file
/// already belonged to the release.
fn removed_by_members(diff: &cleave::DiffReportV1) -> HashSet<&str> {
    diff.files
        .iter()
        .filter(|file| file.path != ROOT)
        .filter_map(|file| file.scopes.traits.as_ref())
        .flat_map(|traits| traits.removed.iter().map(|gain| gain.id.as_str()))
        .collect()
}

/// A finding the release gained names malware already known: a family, or a
/// dependency that carries one. A release can bring its attack in one new
/// dependency and change no code of its own. The match is all there is to
/// cite, so this asks for a review.
fn known_malware(diff: &cleave::DiffReportV1) -> Option<Heuristic> {
    const CARRIERS: [&str; 3] = [
        "objectives/supply-chain/trojanized/hidden-dependency/",
        "objectives/supply-chain/trojanized/library/hidden-dep/",
        "objectives/supply-chain/security-hold/dependency",
    ];
    const FAMILIES: &str = "well-known/malware/";
    let removed = removed_by_members(diff);
    diff.files
        .iter()
        .filter(|file| file.status == FileStatus::Changed)
        .filter_map(|file| Some((file, file.scopes.traits.as_ref()?)))
        .flat_map(|(file, traits)| traits.added.iter().map(move |gain| (file, gain)))
        .filter(|(_, gain)| {
            let named = gain.crit >= Criticality::Suspicious
                && CARRIERS.iter().any(|prefix| gain.id.starts_with(prefix))
                || gain.crit == Criticality::Hostile && gain.id.starts_with(FAMILIES);
            named && gain.conf >= 0.9 && !removed.contains(gain.id.as_str())
        })
        // Name the manifest over the archive that pools its findings.
        .max_by(|(a, x), (b, y)| {
            (a.path != ROOT, x.crit)
                .cmp(&(b.path != ROOT, y.crit))
                .then(x.conf.total_cmp(&y.conf))
        })
        .map(|(file, gain)| Heuristic {
            verdict: Verdict::Suspicious,
            reason: Reason::KnownMalware,
            path: shown_path(&file.path),
            detail: None,
            trigger_path: None,
            profile: Some(gain.id.clone()),
            supporting_profile: None,
        })
}

// Each directory must cite the very same location in the same file.
// The profile has at most eight recorded spans.
fn linked(profile: &TraitChange, gains: &[TraitChange], groups: &[&str]) -> bool {
    profile.spans.iter().any(|span| {
        span[1] > 0
            && groups.iter().all(|group| {
                gains.iter().any(|g| {
                    g.crit >= Criticality::Notable
                        && g.conf >= 0.75
                        && g.spans.contains(span)
                        && family(&g.id) == *group
                })
            })
    })
}

fn strong_in<'a>(
    gains: &'a [TraitChange],
    group: &'static str,
) -> impl Iterator<Item = &'a TraitChange> {
    gains
        .iter()
        .filter(move |g| g.crit >= Criticality::Notable && g.conf >= 0.9 && family(&g.id) == group)
}

fn disjoint([a, len]: [u64; 2], [b, size]: [u64; 2]) -> bool {
    a.saturating_add(len) <= b || b.saturating_add(size) <= a
}

fn encloses([start, len]: [u64; 2], [site, size]: [u64; 2]) -> bool {
    size > 0 && site >= start && site - start <= len && size <= len - (site - start)
}

// Require two shared command sites and a separate task setting. Proximity
// in a bundled file alone says little about which task controls a window.
fn package_task(window: &TraitChange, gains: &[TraitChange]) -> bool {
    strong_in(gains, "micro-behaviors/process/work/task").any(|task| {
        task.spans.iter().any(|&setting| {
            window.spans.iter().any(|&range| encloses(range, setting))
                && strong_in(gains, "micro-behaviors/os/package-manager/run").any(|run| {
                    run.spans
                        .iter()
                        .all(|&range| range[1] == 0 || disjoint(range, setting))
                        && two_sites(task, |site| run.spans.contains(&site))
                })
        })
    })
}

// Individual tokens can be common in the baseline. Require two exact
// header matches inside a single gained request.
fn credential_post<'a>(profile: &TraitChange, gains: &'a [TraitChange]) -> Option<&'a [u64; 2]> {
    strong_in(gains, "micro-behaviors/communications/http/header").find_map(|header| {
        let shared = |site| header.spans.contains(&site);
        if !two_sites(profile, shared) {
            return None;
        }
        strong_in(gains, "micro-behaviors/communications/http/post")
            .flat_map(|post| &post.spans)
            .find(|&&request| two_sites(profile, |site| shared(site) && encloses(request, site)))
    })
}

// Require a single literal destination inside the recorded POST. Avoid
// interpreting dynamic names, userinfo or unrelated URLs elsewhere in a file.
fn request_host(bytes: &[u8], [offset, len]: [u64; 2]) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let request = bytes.get(start..start.checked_add(usize::try_from(len).ok()?)?)?;
    let at = memchr::memmem::find(request, b"http")?;
    let quote = *request.get(at.checked_sub(1)?)?;
    let (url, host) = patch::http_literal(&request[at..])?;
    (matches!(quote, b'\'' | b'"')
        && request.get(at + url.len()) == Some(&quote)
        && memchr::memmem::find(&request[at + 4..], b"http").is_none()
        && !url.contains('@')
        && host.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(host.as_bytes())
}

fn corroborated_execution(profile: &TraitChange, gains: &[TraitChange]) -> bool {
    let mut sites = [0; 3];
    let mut count = 0;
    for atom in gains {
        let [span] = atom.spans.as_slice() else {
            continue;
        };
        if atom.conf >= 0.9
            && atom.crit >= Criticality::Notable
            && family(&atom.id) == family(&profile.id)
            && span[1] > 0
            && profile.spans.contains(span)
            && !sites[..count].contains(&span[0])
        {
            sites[count] = span[0];
            count += 1;
            if count == sites.len() {
                return true;
            }
        }
    }
    false
}

// Keep offsets local to the exact file. A decoded view has a different
// coordinate system even when its capabilities belong to the same carrier.
fn linked_vote(
    file: &FileDiffEntry,
    gains: &[TraitChange],
    profile: &TraitChange,
    group: &str,
    novel: &HashSet<&str>,
) -> Option<(Verdict, Reason)> {
    const RAW: &str = "micro-behaviors/fs/disk/raw";
    const BUILD: &str = "objectives/execution/compile/runtime";
    const SHELL: &str = "micro-behaviors/process/create/shell";
    const MARKER: &str = "objectives/execution/trigger/file-marker";
    const MASK: &str = "objectives/evasion/indicator-removal/logs";
    const INSTALL: &str = "micro-behaviors/os/package-manager/hook-install";
    const SETUP: &str = "micro-behaviors/os/package-manager/dependency-setup";
    const HOOK: &str = "metadata/package/scripts/lifecycle";

    if group == "objectives/execution/interpreter-stdin/pipe"
        && profile.conf >= 0.9
        && corroboration::downloaded_hook(profile, gains, novel)
    {
        return Some((Verdict::Suspicious, Reason::DownloadedHook));
    }
    if !multiple_sites(profile) {
        return None;
    }
    let strong = profile.conf >= 0.9;
    if strong
        && file.status == FileStatus::Added
        && file.path.contains(DECODED)
        && let Some(reason) = corroboration::decoded(profile, group, gains, novel)
    {
        return Some((Verdict::Hostile, reason));
    }
    let reason = match group {
        "objectives/evasion/masquerade/dependency"
            if strong
                && novel.contains(INSTALL)
                && novel.contains(SETUP)
                && linked(profile, gains, &[INSTALL, SETUP, HOOK]) =>
        {
            return Some((Verdict::Suspicious, Reason::NestedInstall));
        }
        "micro-behaviors/ui/window/control" if strong && package_task(profile, gains) => {
            return Some((Verdict::Suspicious, Reason::PackageTask));
        }
        "objectives/command-and-control/webshell/exec"
            if strong && corroborated_execution(profile, gains) =>
        {
            Reason::GatedExecution
        }
        "objectives/impact/destroy/build-recipe"
            if strong
                && novel.contains("objectives/impact/system/directory")
                && novel.contains("micro-behaviors/fs/delete/directory")
                && linked(
                    profile,
                    gains,
                    &[
                        "objectives/impact/system/directory",
                        "micro-behaviors/fs/delete/directory",
                    ],
                ) =>
        {
            Reason::DestructiveBuild
        }
        "objectives/impact/wipe/disk"
            if strong && novel.contains(RAW) && linked(profile, gains, &[RAW]) =>
        {
            let identity = file.identity.as_ref()?;
            if identity.old.as_ref()?.trust <= identity.new.as_ref()?.trust {
                return None;
            }
            Reason::DestructiveReplacement
        }
        "objectives/execution/script-eval/transformed"
            if strong && novel.contains(BUILD) && linked(profile, gains, &[BUILD, SHELL]) =>
        {
            Reason::BuildExecution
        }
        "objectives/supply-chain/trojanized/backdoor" if novel.contains(MARKER) => {
            if strong && novel.contains(MASK) && linked(profile, gains, &[MARKER, MASK]) {
                Reason::MaskedBackdoor
            } else if linked(profile, gains, &[MARKER]) {
                return Some((Verdict::Suspicious, Reason::TriggeredBackdoor));
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some((Verdict::Hostile, reason))
}

fn more_unused_dependencies(file: &FileDiffEntry) -> bool {
    file.scopes.metrics.as_ref().is_some_and(|metrics| {
        metrics.changed.iter().any(|row| {
            row.new.path == "consistency.unused_runtime_deps"
                && matches!((row.old.value.as_f64(), row.new.value.as_f64()),
                    (Some(before), Some(after)) if after > before)
        })
    })
}

#[derive(Default)]
struct Carrier<'a> {
    flags: u16,
    propagation: Option<&'a TraitChange>,
    stealer: Option<&'a TraitChange>,
    remote: bool,
    persistence: bool,
    hidden: Option<&'a TraitChange>,
    executable: bool,
    miner: Option<&'a TraitChange>,
    proxy: Option<&'a TraitChange>,
}

impl<'a> Carrier<'a> {
    fn record(&mut self, gain: &'a TraitChange, group: &str, novel: bool) {
        let slot = match group {
            "micro-behaviors/fs/chmod/executable" => {
                self.executable = true;
                return;
            }
            "objectives/execution/payload/network-script-eval" if multiple_sites(gain) => {
                self.remote = true;
                return;
            }
            _ if !novel || gain.conf < 0.9 => return,
            _ if group.starts_with("objectives/persistence/") => {
                self.persistence = true;
                return;
            }
            "objectives/supply-chain/hidden-payload/worm" => &mut self.propagation,
            "objectives/impact/cryptojacking/miner" => &mut self.miner,
            "objectives/anti-static/obfuscation/steganography" => &mut self.hidden,
            _ if group.starts_with("objectives/exfiltration/stealer/") => &mut self.stealer,
            _ if group.starts_with("objectives/execution/lolbin/") => &mut self.proxy,
            _ => return,
        };
        // Prefer the strongest explanation, retaining the original carrier
        // when a decoded view repeats it at equal confidence.
        if multiple_sites(gain) && slot.is_none_or(|old| old.conf < gain.conf) {
            *slot = Some(gain);
        }
    }

    fn vote(
        &self,
        narrow: bool,
        hook: bool,
        install_profile: bool,
    ) -> Option<(Verdict, Reason, Option<&'a TraitChange>)> {
        let has = |signals| self.flags & signals == signals;
        let theft = has(CONCEALED | LAUNCH | CREDENTIALS | HTTP | DETACHED);
        if theft && self.stealer.is_some() && self.propagation.is_some() {
            return Some((
                Verdict::Hostile,
                Reason::CredentialPropagation,
                self.propagation,
            ));
        }
        if self.hidden.is_some() && self.remote && self.persistence {
            return Some((Verdict::Hostile, Reason::HiddenRemoteExecution, self.hidden));
        }
        if self.miner.is_some() && self.executable && has(LAUNCH) && narrow {
            return Some((Verdict::Hostile, Reason::MinerLaunch, self.miner));
        }
        if hook && self.proxy.is_some() && has(HIDDEN_STRING) {
            let verdict = if install_profile {
                Verdict::Hostile
            } else {
                Verdict::Suspicious
            };
            return Some((verdict, Reason::ConcealedProxyLaunch, self.proxy));
        }
        let reason = if theft {
            Reason::ConcealedCredentialAccess
        } else if has(CONCEALED | LAUNCH | TRANSFORMED) && hook {
            Reason::HookAndTransformedExecution
        } else if self.stealer.is_some() && self.remote && has(CONCEALED) {
            return Some((
                Verdict::Suspicious,
                Reason::ConcealedScriptLoading,
                self.stealer,
            ));
        } else if has(NATIVE_LAUNCH | NATIVE_HTTP | HIDDEN_STRING) {
            Reason::NativeShellAndHttp
        } else if narrow && has(CONCEALED | LAUNCH | DETACHED) {
            Reason::ConcealedLaunch
        } else {
            return None;
        };
        Some((Verdict::Suspicious, reason, None))
    }
}

fn has_members(files: &[FileDiffEntry]) -> bool {
    // A standalone file can have decoded views under <root>!!path##...
    // Only a real member makes the root an aggregate.
    files.iter().any(|file| {
        !file.path.contains(DECODED)
            && file
                .path
                .strip_prefix(ROOT)
                .is_some_and(|rest| rest.starts_with(MEMBER))
    })
}

struct ScanState<'a> {
    archive: bool,
    more_unused: bool,
    new_families: HashSet<&'a str>,
    carriers: BTreeMap<&'a str, Carrier<'a>>,
    trigger: Option<&'a str>,
    install_profile: bool,
    objectives: Objectives<'a>,
    added_file_objective: Option<(&'a str, &'a TraitChange)>,
    best: Option<Heuristic>,
}

fn consider_vote(
    best: &mut Option<Heuristic>,
    verdict: Verdict,
    reason: Reason,
    path: &str,
    profile: Option<&TraitChange>,
    hook: Option<&str>,
) {
    if best
        .as_ref()
        .is_none_or(|vote| (verdict, reason) > (vote.verdict, vote.reason))
    {
        *best = Some(Heuristic {
            verdict,
            reason,
            path: shown_path(path),
            profile: profile.map(|g| g.id.clone()),
            supporting_profile: None,
            detail: None,
            trigger_path: hook.map(shown_path),
        });
    }
}

impl<'a> ScanState<'a> {
    fn scan_file(&mut self, file: &'a FileDiffEntry) {
        if !matches!(file.status, FileStatus::Added | FileStatus::Changed) {
            return;
        }
        let Some(traits) = &file.scopes.traits else {
            return;
        };
        // The wrapper can establish package facts, never co-location of code.
        if file.path == ROOT {
            self.install_profile = traits.added.iter().any(|g| {
                g.crit >= Criticality::Notable
                    && g.conf >= 0.9
                    && g.id
                        .starts_with("objectives/supply-chain/trojanized/package/install-hook/")
            });
            if self.archive {
                return;
            }
        }
        let path = file
            .path
            .split_once(DECODED)
            .map_or(file.path.as_str(), |(path, _)| path);
        let mut local = 0;
        // Raw and decoded views share a carrier, never a coordinate system.
        let mut sites = HashMap::new();
        if self.new_families.contains(CREDENTIAL)
            && let Some(profile) = self.objectives.credential_posts(&file.path, &traits.added)
        {
            consider_vote(
                &mut self.best,
                Verdict::Suspicious,
                Reason::CredentialPost,
                path,
                Some(profile),
                None,
            );
        }
        let carrier = self.carriers.entry(path).or_default();
        for gain in &traits.added {
            // Only the added-file objective below uses higher severity directly.
            if gain.crit < Criticality::Notable || gain.conf < 0.75 {
                continue;
            }
            let group = family(&gain.id);
            let novel = self.new_families.contains(group);
            // A new file can establish an objective with one file-local match.
            // Release-wide novelty excludes an objective already in the baseline.
            if file.status == FileStatus::Added
                && file.path == path
                && novel
                && group.starts_with("objectives/")
                && gain.crit >= Criticality::Suspicious
                && gain.conf >= 0.9
                && gain.spans.iter().any(|span| span[1] > 0)
                && self
                    .added_file_objective
                    .is_none_or(|(_, prior)| (gain.crit, gain.conf) > (prior.crit, prior.conf))
            {
                self.added_file_objective = Some((path, gain));
            }
            if gain.conf >= 0.9
                && ((novel && group.starts_with("objectives/"))
                    || group.starts_with("objectives/exfiltration/stealer/"))
                && multiple_sites(gain)
            {
                self.objectives.record(
                    &file.path,
                    gain,
                    group,
                    &mut sites,
                    &traits.added,
                    &self.new_families,
                );
            }
            if (novel && group == "objectives/execution/trigger/package")
                || (group == "metadata/package/scripts/lifecycle"
                    && gain.conf >= 0.95
                    && gain.spans.iter().any(|s| s[1] > 0))
            {
                self.trigger = Some(self.trigger.map_or(path, |previous| previous.min(path)));
            }
            if self.more_unused
                && novel
                && group == "objectives/supply-chain/impersonation/typosquat"
                && gain.conf >= 0.9
            {
                consider_vote(
                    &mut self.best,
                    Verdict::Suspicious,
                    Reason::UnusedDependency,
                    path,
                    Some(gain),
                    None,
                );
            }
            local |= signal(group, novel);
            carrier.record(gain, group, novel);
            if novel
                && let Some((verdict, reason)) =
                    linked_vote(file, &traits.added, gain, group, &self.new_families)
            {
                consider_vote(&mut self.best, verdict, reason, path, Some(gain), None);
            }
        }
        carrier.flags |= local;
        const NATIVE: u16 = NATIVE_LAUNCH | NATIVE_HTTP | HIDDEN_STRING;
        if local & NATIVE == NATIVE
            && matches!(file.file_type.as_deref(), Some("macho" | "elf" | "pe"))
            && let Some(profile) = native_implant(&traits.added, &self.new_families)
        {
            consider_vote(
                &mut self.best,
                Verdict::Hostile,
                Reason::NativeImplant,
                path,
                Some(profile),
                None,
            );
        }
    }
}

pub(crate) fn assess(
    compared: &AnalysisReport,
    sources: Option<(&Path, &Path)>,
) -> Option<Heuristic> {
    let diff = compared.diff.as_ref()?;
    let families = compared
        .values_tree
        .as_deref()
        .and_then(|values| values.pointer("/delta/behavior_families_added"))
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let new_families: HashSet<_> = families
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();

    let archive = has_members(&diff.files);
    let narrow = matches!(
        diff.release.unit,
        Unit::Patch | Unit::Same | Unit::Prerelease
    );
    if new_families.is_empty() {
        let shape = narrow
            .then(|| shape::assess(compared, &new_families, sources))
            .flatten();
        return changed_file_objective(compared, sources)
            .into_iter()
            .chain(known_malware(diff))
            .chain(shape)
            .max_by_key(|vote| vote.verdict);
    }
    let more_unused = narrow
        && new_families.contains("objectives/supply-chain/impersonation/typosquat")
        && diff
            .files
            .iter()
            .find(|file| file.path == ROOT)
            .is_some_and(more_unused_dependencies);
    let mut state = ScanState {
        archive,
        more_unused,
        new_families,
        carriers: BTreeMap::new(),
        trigger: None,
        install_profile: false,
        objectives: Objectives::default(),
        added_file_objective: None,
        best: None,
    };
    for file in &diff.files {
        state.scan_file(file);
    }
    for (path, evidence) in state.carriers {
        if let Some((verdict, reason, profile)) =
            evidence.vote(narrow, state.trigger.is_some(), state.install_profile)
        {
            let hook = match reason {
                Reason::ConcealedProxyLaunch
                | Reason::HookAndTransformedExecution
                | Reason::CredentialPropagation => state.trigger,
                _ => None,
            };
            consider_vote(&mut state.best, verdict, reason, path, profile, hook);
        }
    }
    if state
        .best
        .as_ref()
        .is_some_and(|v| v.verdict == Verdict::Hostile)
    {
        return state.best;
    }
    let specific = state
        .objectives
        .theft_vote(compared, sources)
        .or(state.best)
        .or_else(|| corroboration::added_credential_post(&diff.files, &state.new_families))
        .or_else(|| {
            state
                .objectives
                .review(compared, &state.new_families, narrow, sources)
        });
    let added = state.added_file_objective.map(|(path, gain)| Heuristic {
        verdict: if gain.crit == Criticality::Hostile {
            Verdict::Hostile
        } else {
            Verdict::Suspicious
        },
        reason: Reason::AddedFileObjective,
        path: shown_path(path),
        profile: Some(gain.id.clone()),
        detail: None,
        trigger_path: None,
        supporting_profile: None,
    });
    added
        .into_iter()
        .chain(changed_file_objective(compared, sources))
        .chain(known_malware(diff))
        .chain(specific)
        .max_by_key(|vote| vote.verdict)
}

// The host query alone is weak. Require one high-confidence composite
// to cite all three gained APIs at their actual locations, plus a separate
// string reconstruction in this file. Never pool these across members.
fn native_implant<'a>(gains: &'a [TraitChange], novel: &HashSet<&str>) -> Option<&'a TraitChange> {
    const QUERY: u16 = 1 << 9;
    const IMPLANT: &str = "objectives/command-and-control/backdoor/implant";
    const HOST: &str = "micro-behaviors/os/sysinfo/hostname";
    if !novel.contains(IMPLANT)
        || !novel.contains(HOST)
        || !gains.iter().any(|g| {
            g.crit >= Criticality::Notable
                && g.conf >= 0.75
                && !g.spans.is_empty()
                && g.id
                    .starts_with("objectives/anti-static/obfuscation/string/reconstruct/")
        })
    {
        return None;
    }
    gains
        .iter()
        .filter(|g| family(&g.id) == IMPLANT && g.crit >= Criticality::Notable && g.conf >= 0.9)
        .find(|profile| {
            let mut cited = 0;
            for gain in gains.iter().filter(|g| g.crit >= Criticality::Notable) {
                let group = family(&gain.id);
                let flag = if group == HOST {
                    QUERY
                } else if gain.conf >= 0.75 {
                    signal(group, true) & (NATIVE_LAUNCH | NATIVE_HTTP)
                } else {
                    0
                };
                if flag != 0
                    && gain
                        .spans
                        .iter()
                        .any(|span| span[1] > 0 && profile.spans.contains(span))
                {
                    cited |= flag;
                }
            }
            cited == NATIVE_LAUNCH | NATIVE_HTTP | QUERY
        })
}

// Cleave records release-wide novelty at four directory levels, including
// baseline members that never appeared in the compact file diff.
fn family(id: &str) -> &str {
    let directory = id.split_once("::").map_or(id, |(directory, _)| directory);
    directory
        .match_indices('/')
        .nth(3)
        .and_then(|(end, _)| directory.get(..end))
        .unwrap_or(directory)
}
