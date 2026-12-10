//! Route policies: which specialist answers for a file type, and how its
//! scores become a verdict at each level.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};

use super::curve::LevelCurve;
use super::load::{BundleConfig, read_json};
use super::verdict::{Classification, Decision, Level, Thresholds, suspicious_ceiling};

/// The ensemble's top-level `config.json`, resolved at one level.
#[derive(Debug, Default)]
pub(super) struct EnsembleConfig {
    /// `cleave file_type → filegroup name` map. A file whose `file_type` is
    /// not a key here consults no filegroup specialist.
    pub(super) filetype_to_filegroup: HashMap<String, String>,
    /// Routes whose absence is fatal at startup. Names: `general`,
    /// `filegroups/<name>`, `filetypes/<name>` (matching the route paths in
    /// `config.json`'s `models[]` array).
    pub(super) required_routes: Vec<String>,
    /// Per-route thresholds at the resolved level. Keyed by route name as
    /// emitted in `levels[].hostile.thresholds`: `"general"`,
    /// `"filegroups/<name>"`, `"filetypes/<name>"`.
    pub(super) route_thresholds: HashMap<String, Thresholds>,
    /// General route's hostile threshold at every level, ascending by level.
    /// Drives the verdict sweep for filetypes with no route policy.
    pub(super) general_grid: Vec<(u16, f64)>,
    /// Largest level present in the `levels[]` grid, or on the level curve.
    /// Caps `suspicious_ceiling(level, grid_max)`.
    pub(super) grid_max: u16,
    /// Continuous levels, when the bundle has them: the verdict then comes
    /// from each file's path coordinate, not a grid sweep.
    pub(super) level_curve: Option<LevelCurve>,
}

impl EnsembleConfig {
    pub(super) fn new(cfg: BundleConfig, level: u16) -> Result<Self> {
        if !cfg.levels.is_empty() || cfg.level_curve.is_some() {
            require_cut_space(cfg.cut_space.as_deref()).context("config.json")?;
            // The default operating point is a property of the model: chosen
            // from its measured recall, so no constant here can stand in for it.
            anyhow::ensure!(
                cfg.default_severity_level.is_some(),
                "config.json: a bundle with levels must name its default_severity_level"
            );
        }
        let level_curve = cfg
            .level_curve
            .as_ref()
            .map(LevelCurve::from_json)
            .transpose()
            .context("config.json level_curve")?;
        let route_thresholds = thresholds_at_level(&cfg.levels, level);
        // General route's hostile threshold per level, ascending. Used by the
        // verdict sweep for filetypes that have no route policy of their own.
        let mut general_grid: Vec<(u16, f64)> = cfg
            .levels
            .iter()
            .filter_map(|entry| {
                // A null cut never fires: drop it, as the route-policy loader does.
                let threshold = (*entry.hostile.thresholds.get("general")?)?;
                Some((entry.level, threshold))
            })
            .collect();
        general_grid.sort_by_key(|&(level, _)| level);
        let grid_max = level_curve.as_ref().map_or_else(
            || cfg.levels.iter().map(|e| e.level).max().unwrap_or(0),
            LevelCurve::max_level,
        );
        Ok(Self {
            filetype_to_filegroup: cfg.filetype_to_group,
            required_routes: cfg.required_routes,
            route_thresholds,
            general_grid,
            grid_max,
            level_curve,
        })
    }
}

/// A route's index in [`RouteNames`]. Assigned at load, so the per-file
/// decision compares integers rather than hashing route names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct RouteId(usize);

impl RouteId {
    /// The general route: always interned first.
    pub(super) const GENERAL: Self = Self(0);
}

/// What a route name names. Route names are the on-disk layout paths:
/// `general`, `filegroups/<name>`, `filetypes/<name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteKind<'a> {
    General,
    Group(&'a str),
    Type(&'a str),
}

impl<'a> RouteKind<'a> {
    pub(super) fn parse(name: &'a str) -> Option<Self> {
        if name == "general" {
            return Some(Self::General);
        }
        if let Some(group) = name.strip_prefix("filegroups/") {
            return Some(Self::Group(group));
        }
        name.strip_prefix("filetypes/").map(Self::Type)
    }
}

/// The wire name of a route: `az` for general, `az/<name>` for a specialist.
pub(super) fn compact_route_name(route: &str) -> String {
    match RouteKind::parse(route) {
        Some(RouteKind::General) => "az".to_string(),
        Some(RouteKind::Group(name) | RouteKind::Type(name)) => format!("az/{name}"),
        None => format!("az/{route}"),
    }
}

/// Every route name the bundle refers to — in `config.json`, in
/// `route_policies.json`, or on disk — interned at load. Index 0 is `general`.
#[derive(Debug)]
pub(super) struct RouteNames {
    pub(super) names: Vec<String>,
    pub(super) ids: HashMap<String, RouteId>,
}

impl Default for RouteNames {
    fn default() -> Self {
        let mut names = Self {
            names: Vec::new(),
            ids: HashMap::new(),
        };
        names.intern("general");
        names
    }
}

impl RouteNames {
    pub(super) fn intern(&mut self, name: &str) -> RouteId {
        if let Some(&id) = self.ids.get(name) {
            return id;
        }
        let id = RouteId(self.names.len());
        self.names.push(name.to_string());
        self.ids.insert(name.to_string(), id);
        id
    }

    pub(super) fn id(&self, name: &str) -> Option<RouteId> {
        self.ids.get(name).copied()
    }

    pub(super) fn name(&self, id: RouteId) -> &str {
        &self.names[id.0]
    }
}

/// Per-filetype route policy loaded from `route_policies.json`.
///
/// `by_filetype` holds the policy resolved at the default level and drives the
/// diagnostic per-route classification (`models[]`). `grid` retains the hostile
/// policy at *every* level so the verdict path can sweep for the lowest
/// false-positive level at which a file fires — that swept level is the envelope
/// level marker (see `sweep_policy_grid` and `Model::decide_swept`).
#[derive(Debug, Default)]
pub(super) struct RoutePolicies {
    pub(super) by_filetype: HashMap<String, RoutePolicy>,
    pub(super) grid: HashMap<String, Vec<LevelPolicy>>,
    /// The level curve's two base decisions, for the filetypes with a grid.
    pub(super) base: HashMap<String, LadderBase>,
}

/// A filetype's base decisions on the ladder path (`super::curve`): the L0
/// entry and the L0..L25 sweep. Either may be absent (it then never fires).
#[derive(Debug, Clone, Default)]
pub(super) struct LadderBase {
    pub(super) l0: Option<PolicySeverity>,
    pub(super) sweep: Option<PolicySeverity>,
}

impl LadderBase {
    fn severities(&self) -> impl Iterator<Item = &PolicySeverity> {
        self.l0.iter().chain(&self.sweep)
    }
}

impl RoutePolicies {
    /// True when `route` is referenced by any policy at any level. Used to
    /// decide whether an on-disk specialist participates in the ensemble — a
    /// route referenced only at non-default levels must still load so the
    /// sweep can evaluate it.
    pub(super) fn contains_route(&self, route: RouteId) -> bool {
        self.grid
            .values()
            .flatten()
            .any(|lp| lp.hostile.references_route(route))
            || self.by_filetype.values().any(|policy| {
                policy.hostile.references_route(route) || policy.suspicious.references_route(route)
            })
            || self
                .base
                .values()
                .flat_map(LadderBase::severities)
                .any(|severity| severity.references_route(route))
    }

    /// The level curve's base decisions for a file type (see
    /// [`lookup_filetype`]); present exactly when [`Self::grid_for`] is.
    pub(super) fn base_for(&self, file_type: &str) -> Option<&LadderBase> {
        lookup_filetype(&self.base, file_type)
    }

    /// A bundle with a level curve must give every filetype with a grid its
    /// base decisions: without them its files would silently take the
    /// general fallback.
    pub(super) fn require_bases(&self) -> Result<()> {
        let mut missing: Vec<&String> = self
            .grid
            .keys()
            .filter(|ft| !self.base.contains_key(*ft))
            .collect();
        missing.sort_unstable();
        anyhow::ensure!(
            missing.is_empty(),
            "route_policies.json has no ladder_base for {missing:?}, but config.json has a level_curve"
        );
        Ok(())
    }

    /// The default-level policy for a file type (see [`lookup_filetype`]).
    pub(super) fn policy_for(&self, file_type: &str) -> Option<&RoutePolicy> {
        lookup_filetype(&self.by_filetype, file_type)
    }

    /// The per-level policy grid for a file type (see [`lookup_filetype`]).
    /// Used by the envelope-level sweep.
    pub(super) fn grid_for(&self, file_type: &str) -> Option<&[LevelPolicy]> {
        lookup_filetype(&self.grid, file_type).map(Vec::as_slice)
    }

    /// All inputs needed by this file type's default policy and level sweep.
    /// A policy can name routes beyond its ordinary filetype/filegroup pair.
    pub(super) fn route_ids_for(&self, file_type: &str) -> Vec<RouteId> {
        let severities = self
            .policy_for(file_type)
            .into_iter()
            .flat_map(|policy| [&policy.hostile, &policy.suspicious])
            .chain(
                self.grid_for(file_type)
                    .into_iter()
                    .flatten()
                    .map(|lp| &lp.hostile),
            )
            .chain(
                self.base_for(file_type)
                    .into_iter()
                    .flat_map(LadderBase::severities),
            );
        let mut routes: Vec<_> = severities
            .flat_map(|severity| {
                severity
                    .thresholds
                    .iter()
                    .chain(severity.conjunctions.iter().flatten())
                    .map(|&(route, _)| route)
                    .chain(
                        severity
                            .blend
                            .iter()
                            .flat_map(|blend| blend.routes.iter().copied()),
                    )
            })
            .collect();
        routes.sort_unstable();
        routes.dedup();
        routes
    }
}

/// Look a cleave file type up in a per-filetype table: as given, then with
/// pure-compression suffixes stripped (`tar.gz` → `tar`; the original
/// spelling goes first so a bundle whose keys still carry the suffix keeps
/// working), then as its container archive (`gem` → `tar`, `whl` → `zip`).
/// Agrees with training's label normalization, and with the specialist
/// fallback in `RouteSet::specialist_keys`, so the resolved policy and the
/// specialists scored agree.
pub(super) fn lookup_filetype<'a, V>(
    table: &'a HashMap<String, V>,
    file_type: &str,
) -> Option<&'a V> {
    if let Some(v) = table.get(file_type) {
        return Some(v);
    }
    let normalized = normalize_archive_filetype(file_type);
    if normalized != file_type
        && let Some(v) = table.get(normalized.as_ref())
    {
        return Some(v);
    }
    let container = container_filetype(file_type)?;
    if container != file_type && container != normalized {
        return table.get(container);
    }
    None
}

/// Pure-compression suffixes — formats with no multi-file container of
/// their own. Stripped from the tail of compound filetype strings (e.g.
/// `tar.gz` → `tar`). Training labels files by the same list, so the two
/// must agree: a suffix one strips and the other keeps routes a file to a
/// specialist that never saw its label.
const PURE_COMPRESSION_SUFFIXES: &[&str] = &["gz", "bz2", "xz", "zst", "z", "lzma"];

/// Strip pure-compression suffixes from a cleave-reported filetype label.
/// `tar.gz` → `tar`, `tar.bz2.xz` → `tar`. Bare compression labels
/// (`gz`, `bz2`, …) are returned unchanged — scan decompresses and
/// re-routes those at extraction time; the wrapper has no route of its
/// own. Borrows when the label is already normalized, the common case.
pub(super) fn normalize_archive_filetype(file_type: &str) -> Cow<'_, str> {
    let trimmed = file_type.trim();
    let mut normalized: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    };
    while let Some((head, tail)) = normalized.rsplit_once('.') {
        if head.is_empty() || !PURE_COMPRESSION_SUFFIXES.contains(&tail) {
            break;
        }
        let head_len = head.len();
        match &mut normalized {
            Cow::Borrowed(s) => *s = s.get(..head_len).unwrap_or(s),
            Cow::Owned(s) => s.truncate(head_len),
        }
    }
    normalized
}

/// The container archive label for a scanned file type, as filefacts defines
/// it: `gem`/`crate`/`python_sdist` → `tar`, `whl`/`jar`/`nupkg` → `zip`, the
/// compressed `tar.*` variants → `tar`. `None` when the type is not
/// archive-backed (source, binaries, bare single-file compression like `gz`).
///
/// This is the specialty-else-container half of routing: a packaged type with
/// no specialist of its own falls back to its container's. filefacts owns the
/// archive→container knowledge — no table is duplicated here. Unlike
/// [`normalize_archive_filetype`] (which only strips compression suffixes, as
/// training does), this also collapses specialty package types onto their
/// container, so it is consulted *after* the exact and compression-stripped
/// lookups, never instead of them.
pub(super) fn container_filetype(file_type: &str) -> Option<&'static str> {
    filefacts::FileType::from_label(file_type.trim())
        .and_then(filefacts::FileType::archive_format)
        .map(filefacts::ArchiveFormat::label)
}

/// Hostile decision policy for one filetype at one severity level. A filetype's
/// grid is kept in ascending `level` order at load time so the sweep can take
/// the first (lowest) firing level.
#[derive(Debug, Clone)]
pub(super) struct LevelPolicy {
    pub(super) level: u16,
    pub(super) hostile: PolicySeverity,
}

#[derive(Debug, Clone)]
pub(super) struct RoutePolicy {
    pub(super) suspicious: PolicySeverity,
    pub(super) hostile: PolicySeverity,
}

#[derive(Debug, Clone)]
pub(super) struct PolicySeverity {
    /// Route → threshold, ordered by route name. Routes absent
    /// from this list do not participate in that severity decision.
    pub(super) thresholds: Vec<(RouteId, f64)>,
    /// Each group fires if every route reaches its threshold.
    pub(super) conjunctions: Vec<Vec<(RouteId, f64)>>,
    /// Learned-blend policy. When set, `thresholds` is empty and this
    /// severity is evaluated as `intercept + sum(w_i * clip(z_i)) >= threshold`
    /// over the named routes' log-odds.
    pub(super) blend: Option<BlendPolicy>,
}

impl PolicySeverity {
    /// The OR-rule threshold for `route`, if it participates.
    pub(super) fn threshold(&self, route: RouteId) -> Option<f64> {
        self.thresholds
            .iter()
            .find(|&&(r, _)| r == route)
            .map(|&(_, t)| t)
    }

    /// True iff this severity could fire on a contribution from `route`.
    /// For OR-rule policies that's "route has a threshold"; for blend policies
    /// it's "route is one of the blend inputs."
    fn references_route(&self, route: RouteId) -> bool {
        self.threshold(route).is_some()
            || self
                .conjunctions
                .iter()
                .flatten()
                .any(|&(id, _)| id == route)
            || self
                .blend
                .as_ref()
                .is_some_and(|blend| blend.routes.contains(&route))
    }

    /// The decision's log-odds margin and its deciding `(probability,
    /// threshold)` pair, for display. The policy fires where the margin is
    /// at least 0, and the policy with every cut shifted by `delta` in
    /// log-odds fires where it is at least `delta` (the level curve).
    ///
    /// An OR takes the largest margin over its routes, a conjunction the
    /// smallest over its own, a blend `z - threshold`. Collimator's
    /// `policy.margin` is the same arithmetic; change both together. A route
    /// with no score never fires. `None` when nothing in the policy has a
    /// score.
    pub(super) fn margin(&self, scores: &[RouteProbability]) -> Option<Deciding> {
        if let Some(blend) = &self.blend {
            return blend.margin(scores);
        }
        let mut best: Option<Deciding> = None;
        for score in scores {
            if let Some(cut) = self.threshold(score.route) {
                let found = Deciding::new(score, cut);
                if best.is_none_or(|b| found.margin > b.margin) {
                    best = Some(found);
                }
            }
        }
        for group in &self.conjunctions {
            if let Some(found) = Self::conjunction_margin(group, scores)
                && best.is_none_or(|b| found.margin > b.margin)
            {
                best = Some(found);
            }
        }
        best
    }

    /// If this severity fires, return the deciding `(probability, threshold)`
    /// pair so callers can build a [`Decision`]. The deciding route is the one
    /// with the largest log-odds margin.
    pub(super) fn fire(&self, scores: &[RouteProbability]) -> Option<(f32, f32)> {
        self.margin(scores)
            .filter(|d| d.margin >= 0.0)
            .map(|d| (d.probability, display(d.cut)))
    }

    /// A conjunction's narrowest margin controls how close it is to failing.
    fn conjunction_margin(
        group: &[(RouteId, f64)],
        scores: &[RouteProbability],
    ) -> Option<Deciding> {
        let mut narrowest: Option<Deciding> = None;
        for &(route, threshold) in group {
            let score = scores.iter().find(|score| score.route == route)?;
            let found = Deciding::new(score, threshold);
            if narrowest.is_none_or(|n| found.margin < n.margin) {
                narrowest = Some(found);
            }
        }
        narrowest
    }
}

/// The score that decides a policy, and how far past its cut it is.
#[derive(Debug, Clone, Copy)]
pub(super) struct Deciding {
    /// `logit - cut`: fires at shift `delta` where this is >= `delta`.
    pub(super) margin: f64,
    /// The deciding score's log-odds (a route's, or a blend's combined `z`).
    pub(super) logit: f64,
    /// `sigmoid(logit)`, for display.
    pub(super) probability: f32,
    /// The cut, in log-odds.
    pub(super) cut: f64,
}

impl Deciding {
    fn new(score: &RouteProbability, cut: f64) -> Self {
        Self {
            margin: distance(score.logit, cut),
            logit: score.logit,
            probability: score.probability,
            cut,
        }
    }
}

/// The general fallback: one cut on every route's score (the largest margin
/// wins), for filetypes without a route policy. `None` without a cut.
pub(super) fn general_margin(cut: Option<f64>, scores: &[RouteProbability]) -> Option<Deciding> {
    let cut = cut?;
    scores
        .iter()
        .map(|score| Deciding::new(score, cut))
        .max_by(|a, b| a.margin.total_cmp(&b.margin))
}

/// `score - cut` in f64 log-odds. A score equal to its cut is exactly 0, also
/// where both are infinite; a NaN score never fires.
pub(super) fn distance(score_logit: f64, cut: f64) -> f64 {
    if score_logit.is_nan() {
        f64::NEG_INFINITY
    } else if score_logit == cut {
        0.0
    } else {
        score_logit - cut
    }
}

/// A log-odds cut as the f32 probability a [`Decision`] displays.
#[expect(
    clippy::cast_possible_truncation,
    reason = "display only; decisions compare f64 log-odds"
)]
pub(super) fn display(cut: f64) -> f32 {
    super::logodds::expit(cut) as f32
}

/// The unit of every cut in `config.json` and `route_policies.json`.
pub(super) const CUT_SPACE: &str = "logit";

/// Refuse policy JSON whose cuts are not log-odds: a probability read as
/// log-odds would fire on nearly every file, silently.
pub(super) fn require_cut_space(found: Option<&str>) -> Result<()> {
    anyhow::ensure!(
        found == Some(CUT_SPACE),
        "cut_space is {found:?}, not {CUT_SPACE:?}: this bundle predates log-odds cuts; \
         use a Scan release from before them, or a newer bundle"
    );
    Ok(())
}

/// Blend inputs are clipped to `[1e-6, 1 - 1e-6]` in probability, as
/// trained: `logit(1 - 1e-6)` in log-odds.
const BLEND_LOGIT_CLIP: f64 = 13.815_509_557_963_774;

#[derive(Debug, Clone)]
pub(super) struct BlendPolicy {
    /// Routes consumed by the blend, in the order their weights are listed.
    /// `weights` pairs with them by index, so they never reorder after load.
    pub(super) routes: Vec<RouteId>,
    pub(super) weights: Vec<f64>,
    pub(super) intercept: f64,
    /// Cut on the combined log-odds `z`.
    pub(super) threshold: f64,
}

impl BlendPolicy {
    /// `z = intercept + sum(w_i * clip(logit_i))` against `threshold`,
    /// with `(sigmoid(z), threshold)` for display. A missing route (no
    /// specialist for this filetype, or one that failed to load) means the
    /// blend cannot be honestly evaluated: `None`.
    pub(super) fn margin(&self, scores: &[RouteProbability]) -> Option<Deciding> {
        let mut z = self.intercept;
        for (route, &weight) in self.routes.iter().zip(&self.weights) {
            let score = scores.iter().find(|s| s.route == *route)?;
            if score.logit.is_nan() {
                return None;
            }
            z += weight * score.logit.clamp(-BLEND_LOGIT_CLIP, BLEND_LOGIT_CLIP);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "display only; the decision compares f64 log-odds"
        )]
        let probability = super::logodds::expit(z) as f32;
        Some(Deciding {
            margin: distance(z, self.threshold),
            logit: z,
            probability,
            cut: self.threshold,
        })
    }
}

#[derive(Debug, serde::Deserialize)]
struct RoutePoliciesJson {
    /// Must be [`CUT_SPACE`].
    cut_space: Option<String>,
    // Ordered: routes are interned as they are read, and their ids order the
    // `models[]` array, which must not change from one process to the next.
    #[serde(default)]
    pub(super) routes: std::collections::BTreeMap<String, RoutePolicyRouteJson>,
}

#[derive(Debug, serde::Deserialize)]
struct RoutePolicyRouteJson {
    pub(super) filetype: String,
    #[serde(default)]
    pub(super) levels: Vec<RoutePolicyLevelJson>,
    /// The level curve's base decisions (`super::curve`).
    pub(super) ladder_base: Option<LadderBaseJson>,
}

#[derive(Debug, serde::Deserialize)]
struct LadderBaseJson {
    l0: RoutePolicyBestJson,
    sweep: RoutePolicyBestJson,
}

#[derive(Debug, serde::Deserialize)]
struct RoutePolicyLevelJson {
    pub(super) level: u16,
    pub(super) hostile: RoutePolicySeverityJson,
    // `suspicious` may be omitted; the loader derives it from `hostile`.
    pub(super) suspicious: Option<RoutePolicySeverityJson>,
}

#[derive(Debug, serde::Deserialize)]
struct RoutePolicySeverityJson {
    pub(super) best: Option<RoutePolicyBestJson>,
}

#[derive(Debug, serde::Deserialize)]
struct RoutePolicyBestJson {
    /// Route -> log-odds cut; null never fires.
    #[serde(default)]
    pub(super) thresholds: HashMap<String, Option<f64>>,
    #[serde(default)]
    pub(super) conjunctions: Vec<HashMap<String, f64>>,
    /// Optional learned-blend variant. When set, `thresholds` is typically
    /// empty and the severity classifies via the blend's combined score.
    pub(super) blend: Option<BlendPolicyJson>,
}

/// Every field a blend is evaluated with is required: a defaulted threshold
/// of 0.0 would pass validation and fire on everything.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BlendPolicyJson {
    pub(super) routes: Vec<String>,
    pub(super) weights: Vec<f64>,
    pub(super) intercept: f64,
    pub(super) threshold: f64,
    /// Only `"logit"` is supported; absent means logit. Another transform is
    /// refused at load rather than misapplied.
    pub(super) transform: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub(super) struct LevelEntryJson {
    pub(super) level: u16,
    pub(super) hostile: SeverityEntryJson,
    // `suspicious` may be omitted; per-route derivation happens in
    // `thresholds_at_level`. An absent block is treated as an empty map,
    // which yields hostile-only routes (the same shape used when only some
    // routes have a suspicious threshold of their own).
    pub(super) suspicious: Option<SeverityEntryJson>,
}

#[derive(Debug, serde::Deserialize)]
pub(super) struct SeverityEntryJson {
    /// Route-name → threshold map for this severity. Route names match the
    /// `models[].route` field: `"general"`, `"filegroups/<name>"`, `"filetypes/<name>"`.
    /// Cuts are log-odds; null never fires.
    #[serde(default)]
    pub(super) thresholds: HashMap<String, Option<f64>>,
}

/// Load the searched per-filetype decision policies, interning every route
/// they name. Optional: an ensemble without `route_policies.json` keeps the
/// original OR semantics.
pub(super) fn load_route_policies(
    model_dir: &Path,
    level: u16,
    names: &mut RouteNames,
) -> Result<RoutePolicies> {
    let path = model_dir.join("route_policies.json");
    let Some(json) = read_json::<RoutePoliciesJson>(&path)? else {
        return Ok(RoutePolicies::default());
    };
    require_cut_space(json.cut_space.as_deref()).with_context(|| path.display().to_string())?;

    let mut by_filetype = HashMap::new();
    let mut grid: HashMap<String, Vec<LevelPolicy>> = HashMap::new();
    let mut base = HashMap::new();
    for route in json.routes.into_values() {
        let context = || format!("{}: filetype {}", path.display(), route.filetype);
        // Retain the hostile policy at every level (ascending) for the verdict
        // sweep. A level with no usable policy (the search found none) is
        // dropped from the grid — the sweep simply can't fire there.
        let mut levels = Vec::new();
        for entry in &route.levels {
            if let Some(hostile) =
                policy_severity_from_json(&entry.hostile, names).with_context(context)?
            {
                levels.push(LevelPolicy {
                    level: entry.level,
                    hostile,
                });
            }
        }
        levels.sort_by_key(|lp| lp.level);

        // The default-level policy drives the diagnostic per-route
        // classification in the `models[]` array. Its suspicious band is
        // derived in level-space via the suspicious-ceiling lookup: the hostile
        // policy at the loosest row within `suspicious_ceiling(level, max)`.
        // An explicit `suspicious` block, when the file has one, wins; the
        // level's own hostile is the final fallback.
        let active = 'active: {
            let Some(entry) = route.levels.iter().find(|entry| entry.level == level) else {
                break 'active None;
            };
            let Some(hostile) =
                policy_severity_from_json(&entry.hostile, names).with_context(context)?
            else {
                break 'active None;
            };
            let explicit = match &entry.suspicious {
                Some(json) => policy_severity_from_json(json, names).with_context(context)?,
                None => None,
            };
            let suspicious = explicit.unwrap_or_else(|| {
                let max = route.levels.iter().map(|e| e.level).max().unwrap_or(level);
                let ceiling = suspicious_ceiling(level, max);
                levels
                    .iter()
                    .rev()
                    .find(|lp| lp.level > level && lp.level <= ceiling)
                    .map_or_else(|| hostile.clone(), |lp| lp.hostile.clone())
            });
            Some(RoutePolicy {
                suspicious,
                hostile,
            })
        };
        if !levels.is_empty() {
            // The base decisions apply exactly where the grid does: a filetype
            // with no usable grid takes the general fallback in both.
            if let Some(json) = &route.ladder_base {
                let ladder = LadderBase {
                    l0: decision_from_json(&json.l0, names).with_context(context)?,
                    sweep: decision_from_json(&json.sweep, names).with_context(context)?,
                };
                base.insert(route.filetype.clone(), ladder);
            }
            grid.insert(route.filetype.clone(), levels);
        }
        if let Some(policy) = active {
            by_filetype.insert(route.filetype, policy);
        }
    }

    tracing::info!(
        path = %path.display(),
        level = level,
        routes = by_filetype.len(),
        grid_routes = grid.len(),
        "loaded route policies",
    );
    Ok(RoutePolicies {
        by_filetype,
        grid,
        base,
    })
}

/// One severity's policy, or `None` when the search found none at this level
/// (no `best`, or no thresholds, conjunctions, or blend).
///
/// Thresholds outside `[0, 1]` are dropped: the policy search writes one ulp above
/// 1.0 for a route that must never fire at a level, and a probability can
/// never reach it, so dropping it decides the same way.
fn policy_severity_from_json(
    json: &RoutePolicySeverityJson,
    names: &mut RouteNames,
) -> Result<Option<PolicySeverity>> {
    json.best
        .as_ref()
        .map_or(Ok(None), |best| decision_from_json(best, names))
}

/// One decision (thresholds, conjunctions or a blend), or `None` when it has
/// none of them.
fn decision_from_json(
    best: &RoutePolicyBestJson,
    names: &mut RouteNames,
) -> Result<Option<PolicySeverity>> {
    let blend = best
        .blend
        .as_ref()
        .map(|blend| blend_policy_from_json(blend, names))
        .transpose()?;
    // Ordered by name so diagnostics that list a policy's routes are stable.
    // A null cut never fires; JSON has no NaN, and a number past f64's range
    // parses as infinite, which would fire always or never: refuse it.
    let mut named: Vec<(&String, f64)> = best
        .thresholds
        .iter()
        .filter_map(|(route, &t)| t.map(|t| (route, t)))
        .collect();
    anyhow::ensure!(
        named.iter().all(|&(_, t)| t.is_finite()),
        "thresholds must be finite log-odds or null"
    );
    named.sort_by(|a, b| a.0.cmp(b.0));
    let thresholds: Vec<(RouteId, f64)> = named
        .into_iter()
        .map(|(route, t)| (names.intern(route), t))
        .collect();
    anyhow::ensure!(
        blend.is_none() || best.conjunctions.is_empty(),
        "a policy cannot combine a learned blend with conjunctions"
    );
    let mut conjunctions = Vec::with_capacity(best.conjunctions.len());
    for group in &best.conjunctions {
        anyhow::ensure!(
            !group.is_empty() && group.values().all(|t| t.is_finite()),
            "conjunction thresholds must be nonempty and finite log-odds"
        );
        let mut terms: Vec<_> = group.iter().collect();
        terms.sort_unstable_by(|a, b| a.0.cmp(b.0));
        conjunctions.push(
            terms
                .into_iter()
                .map(|(name, &cut)| (names.intern(name), cut))
                .collect(),
        );
    }
    if thresholds.is_empty() && conjunctions.is_empty() && blend.is_none() {
        return Ok(None);
    }
    Ok(Some(PolicySeverity {
        thresholds,
        conjunctions,
        blend,
    }))
}

fn blend_policy_from_json(json: &BlendPolicyJson, names: &mut RouteNames) -> Result<BlendPolicy> {
    // Only the logit transform is supported. An unknown transform means the
    // writer is ahead of this deploy binary — refuse rather than misapply.
    if let Some(other) = json.transform.as_deref().filter(|t| *t != "logit") {
        anyhow::bail!("unknown blend transform {other:?}");
    }
    if json.routes.is_empty() || json.routes.len() != json.weights.len() {
        anyhow::bail!(
            "blend needs one weight per route (routes={}, weights={})",
            json.routes.len(),
            json.weights.len(),
        );
    }
    // JSON has no NaN, but a number past f64's range parses as infinite and
    // would turn every blend into a constant.
    if let Some(bad) = json
        .weights
        .iter()
        .chain([&json.intercept, &json.threshold])
        .find(|v| !v.is_finite())
    {
        anyhow::bail!("blend weights, intercept and threshold must be finite (got {bad})");
    }
    Ok(BlendPolicy {
        routes: json.routes.iter().map(|r| names.intern(r)).collect(),
        weights: json.weights.clone(),
        intercept: json.intercept,
        threshold: json.threshold,
    })
}

/// Pull per-route thresholds from `levels[]` at the requested level. Pairs up
/// hostile and suspicious thresholds for each route. When the JSON omits a
/// `suspicious` block, suspicious is derived in level-space by reading the
/// hostile threshold for the same route at the loosest row within
/// `suspicious_ceiling(level, max_grid_level)`.
pub(super) fn thresholds_at_level(
    levels: &[LevelEntryJson],
    level: u16,
) -> HashMap<String, Thresholds> {
    let Some(entry) = levels.iter().find(|e| e.level == level) else {
        if !levels.is_empty() {
            tracing::warn!(
                level = level,
                available = ?levels.iter().map(|e| e.level).collect::<Vec<_>>(),
                "ensemble config has no thresholds for this severity level"
            );
        }
        return HashMap::new();
    };

    let max = levels.iter().map(|e| e.level).max().unwrap_or(level);
    let ceiling = suspicious_ceiling(level, max);
    let loose_hostile = levels
        .iter()
        .filter(|e| e.level > level && e.level <= ceiling)
        .max_by_key(|e| e.level)
        .map(|e| &e.hostile.thresholds);

    let mut out: HashMap<String, Thresholds> = HashMap::new();
    let suspicious_block = entry.suspicious.as_ref();
    for (route, &hostile) in &entry.hostile.thresholds {
        // Thresholds is the diagnostic per-route band and the manual-mode
        // fallback, both f32 probabilities; level decisions read the f64
        // log-odds grid. A null cut never fires (the ladder writes one past a
        // route's reach): hostile-never is the suspicious-only shape below,
        // hostile 1.0.
        let never_hostile = hostile.is_none();
        let hostile = hostile.map_or(1.0, display);
        // Hostile policy is primary. When the JSON carries an explicit
        // `suspicious` block but a specific route is absent from it, that
        // route stays active as hostile-only (suspicious == hostile). When
        // the JSON omits the `suspicious` block entirely, derive the
        // suspicious cutoff from the ceiling row's hostile threshold for the
        // same route (level-space lookup, falls back to hostile-only when
        // the route is missing from the looser row).
        let suspicious = match suspicious_block {
            Some(block) => block
                .thresholds
                .get(route)
                .copied()
                .flatten()
                .map_or(hostile, display),
            None => loose_hostile
                .and_then(|m| m.get(route).copied().flatten())
                .map_or(hostile, |s| display(s).min(hostile)),
        };
        if never_hostile && suspicious >= 1.0 {
            // Never fires at this level in either band.
            continue;
        }
        let t = Thresholds {
            suspicious,
            hostile,
        };
        if t.validate().is_ok() {
            out.insert(route.clone(), t);
        } else {
            // Inverted hostile/suspicious thresholds for a single route.
            // Scan drops the route from this level entirely — meaningful
            // recall loss that should not pass deploy verification silently.
            tracing::error!(
                route = %route, level = level,
                suspicious = t.suspicious, hostile = t.hostile,
                "ignoring invalid thresholds in ensemble config"
            );
        }
    }
    if let Some(block) = suspicious_block {
        for (route, &suspicious) in &block.thresholds {
            let Some(suspicious) = suspicious else {
                continue;
            };
            if out.contains_key(route) {
                continue;
            }
            let suspicious = display(suspicious);
            let t = Thresholds {
                suspicious,
                hostile: 1.0,
            };
            if t.validate().is_ok() {
                out.insert(route.clone(), t);
            } else {
                tracing::error!(
                    route = %route, level = level,
                    suspicious = t.suspicious, hostile = t.hostile,
                    "ignoring invalid suspicious-only thresholds in ensemble config"
                );
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RouteProbability {
    pub(super) route: RouteId,
    /// For display: `sigmoid(logit)` as f32.
    pub(super) probability: f32,
    /// The route's log-odds in f64: what every decision compares.
    pub(super) logit: f64,
}

impl RouteProbability {
    /// A score given as an f32 probability, as tests and fixtures write them.
    #[cfg(test)]
    pub(super) fn from_probability(route: RouteId, probability: f32) -> Self {
        Self {
            route,
            probability,
            logit: super::logodds::logit(f64::from(probability)),
        }
    }

    pub(super) fn from_logit(route: RouteId, logit: f64) -> Self {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "display only; decisions compare the f64 log-odds"
        )]
        let probability = super::logodds::expit(logit) as f32;
        Self {
            route,
            probability,
            logit,
        }
    }
}

/// Run the policy against the route scores and return the deciding [`Decision`]
/// for hostile/suspicious fires. Returns `None` when neither severity fires —
/// the caller picks the Benign fallback (typically general's prob against the
/// model's suspicious cutoff).
pub(super) fn policy_decide(policy: &RoutePolicy, scores: &[RouteProbability]) -> Option<Decision> {
    if let Some((p, t)) = policy.hostile.fire(scores) {
        return Some(Decision {
            class: Classification::Hostile,
            probability: p,
            threshold: t,
            level: Level::Manual,
        });
    }
    if let Some((p, t)) = policy.suspicious.fire(scores) {
        return Some(Decision {
            class: Classification::Suspicious,
            probability: p,
            threshold: t,
            level: Level::Manual,
        });
    }
    None
}

/// Lowest level (pool-adjusted FP scale) at which a filetype's per-level hostile
/// policy fires, with the deciding `(probability, threshold)` at that level.
///
/// `grid` is ascending by level. Hostile thresholds loosen as the level rises,
/// so once a file fires it keeps firing — the minimum firing level is the
/// strictest budget that still flags it. The first firing entry is the minimum
/// even if thresholds are not monotone, since the loader sorts by level.
/// Returns `None` when the file fires at no level (clean).
pub(super) fn sweep_policy_grid(
    grid: &[LevelPolicy],
    scores: &[RouteProbability],
) -> Option<(u16, f32, f32)> {
    // The loader sorts by level. The first firing entry is therefore the
    // minimum even when thresholds are not monotone. Stop before evaluating
    // the remaining policies (including potentially expensive learned blends).
    grid.iter()
        .find_map(|lp| lp.hostile.fire(scores).map(|(p, t)| (lp.level, p, t)))
}

/// Map a file's lowest firing level to a verdict at the active deploy level.
///
/// `fired_level` is the level-independent marker from the grid sweep; `level` is
/// the active `-l`. A file is **hostile** when it fires within the hostile
/// budget (`fired_level <= level`) and **suspicious** when it fires above that
/// budget but within the derived suspicious ceiling. Beyond that ceiling is
/// benign.
pub(crate) fn verdict_for_level(fired_level: u16, level: u16, grid_max: u16) -> Classification {
    if fired_level <= level {
        Classification::Hostile
    } else if fired_level <= suspicious_ceiling(level, grid_max) {
        Classification::Suspicious
    } else {
        Classification::Benign
    }
}

/// Lowest level at which the general/OR fallback fires, for filetypes with no
/// route policy. Mirrors `Model::decide_from_scores`: at each level a file
/// fires if any route's probability crosses that level's general hostile
/// threshold. The highest crossing probability is reported for that level.
pub(super) fn sweep_general_grid(
    grid: &[(u16, f64)],
    scores: &[RouteProbability],
) -> Option<(u16, f32, f32)> {
    let mut best: Option<(u16, f32, f32)> = None;
    for &(level, thr) in grid {
        if let Some(score) = scores
            .iter()
            .filter(|s| distance(s.logit, thr) >= 0.0)
            .max_by(|a, b| a.logit.total_cmp(&b.logit))
            && best.is_none_or(|(bl, _, _)| level < bl)
        {
            best = Some((level, score.probability, display(thr)));
        }
    }
    best
}

pub(super) fn policy_route_class(
    policy: &RoutePolicy,
    route: RouteId,
    logit: f64,
) -> Classification {
    // Per-route classification is well-defined only for OR-rule severities —
    // a learned blend's verdict is a function of all its inputs jointly, so
    // no single route can be labeled Hostile/Suspicious on its own. For
    // blend severities we return Benign here; the final verdict still comes
    // from the policy decision, which evaluates the blend over the full score
    // vector. The diagnostic per-route classification just won't get an
    // individual contribution for blend-driven filetypes.
    let fires = |severity: &PolicySeverity| {
        severity.blend.is_none()
            && severity
                .threshold(route)
                .is_some_and(|t| distance(logit, t) >= 0.0)
    };
    if fires(&policy.hostile) {
        Classification::Hostile
    } else if fires(&policy.suspicious) {
        Classification::Suspicious
    } else {
        Classification::Benign
    }
}
