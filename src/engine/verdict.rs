//! Verdict arithmetic: how decisions outrank each other, where a synthesized
//! verdict sits on the level axis, and the trait floor.

use std::cmp::Ordering;
use std::collections::HashSet;

use cleave::Criticality;
use cleave::types::CompactTrait;

#[cfg(test)]
use super::MemberEvals;
use super::{EmbeddedFile, compact_crit};
use crate::model::{Classification, Decision, Level, Model};

/// Estimated probability (1–99%) that an artifact firing at `level` is hostile,
/// given the bundle's `default_fpr` (the hostile cutoff, `S5`).
///
/// Exact Bayes' rule with 4:1 odds (80%) at the cutoff and linear FPR scaling:
/// `P(hostile | L, Ld) = 4 * Ld / (4 * Ld + L)`, where `Ld = max(default_fpr, 1)`.
/// That places `S0` (`Ld / 32`) at 99%, `S5` (`Ld`) at 80%, and `S10` (`32 * Ld`,
/// the suspicious ceiling) at 11% across every model cutoff.
///
/// Display-only: never written to the wire. Keep in lockstep with Prism's
/// `levelConfidenceFor` and Beamline's `hostileLikelihood`. Nothing reads 100%;
/// a level that never fires reads 0%; manual-threshold mode has no axis and
/// returns `None`.
#[must_use]
pub fn level_confidence_for(level: Level, default_fpr: Option<u16>) -> Option<u8> {
    let n = match level {
        Level::Manual => return None,
        Level::Clean => return Some(0),
        Level::At(n) => f64::from(n),
    };
    let ld = f64::from(
        default_fpr
            .unwrap_or(crate::model::DEFAULT_SEVERITY_LEVEL)
            .max(1),
    );
    let percent = (400.0 * ld) / (4.0 * ld + n);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 1..=99 first"
    )]
    Some(percent.round().clamp(1.0, 99.0) as u8)
}

/// Legacy wrapper for [`level_confidence_for`] when no bundle `default_fpr` is known.
#[must_use]
pub fn level_confidence(level: Level) -> Option<u8> {
    level_confidence_for(level, None)
}

/// Where a hostile verdict lands when the LLM clears it.
///
/// Positioned by how deep ML fired rather than pinned: the level ML reached is
/// the budget for how far one contrary opinion may move it. A file that fired at
/// the loosest hostile rung barely survived the boundary, so a clear pushes it
/// most of the way across the suspicious band; a file that fired near the
/// strictest rung is moved barely past it.
///
/// Geometric, for the same reason as [`interpreted_level`] — the axis is. At the
/// shipped `-l 25` an ML `L1` lands at `L30`, an `L12` at `L135`.
///
/// `L0` has no depth to scale by. Only a trusted benign read moves it, and only
/// with a suspicious but not hostile finding (with none, [`cleared_level`]
/// applies), so it lands a quarter of the way in: `L61` at `-l 25`.
pub(super) fn softened_level(
    ml_level: Level,
    active_level: Option<u16>,
    grid_max: u16,
    cutoff: Option<u16>,
) -> Level {
    let Some(active) = active_level else {
        return Level::Manual;
    };
    let fraction = match ml_level {
        Level::At(lvl) if lvl > 0 && active > 0 => {
            (f64::from(lvl) / f64::from(active)).clamp(0.0, 1.0)
        }
        Level::At(0) => 0.25,
        // ML never placed it: the midpoint.
        _ => 0.5,
    };
    suspicious_band_level(active, grid_max, cutoff, fraction)
}

/// Where a verdict lands when a trusted benign read clears it and cleave found
/// nothing suspicious: just past the suspicious band, as far past its edge as
/// ML's own level, so the order ML put files in survives the clearing. At the
/// shipped `-l 25` an ML `L0` lands at `L801`, an `L25` at `L826`, a
/// suspicious `L500` at `L1301`.
///
/// Measured from the wider of this deploy's band and the reference one, for the
/// reason [`suspicious_band_level`] gives: readers decode `ml.lvl` at their own
/// level, usually the default, and past both edges it reads benign to either.
/// [`Level::Clean`] in manual-threshold mode, or when the grid leaves no room
/// past the band.
pub(super) fn cleared_level(
    ml_level: Level,
    active_level: Option<u16>,
    grid_max: u16,
    cutoff: Option<u16>,
) -> Level {
    use crate::model::{DEFAULT_SEVERITY_LEVEL, suspicious_ceiling};
    let Some(active) = active_level else {
        return Level::Clean;
    };
    let edge = suspicious_ceiling(active, grid_max).max(suspicious_ceiling(
        cutoff.unwrap_or(DEFAULT_SEVERITY_LEVEL),
        grid_max,
    ));
    if edge >= grid_max {
        return Level::Clean;
    }
    let depth = match ml_level {
        Level::At(lvl) => lvl,
        Level::Clean | Level::Manual => 0,
    };
    Level::At(edge.saturating_add(1).saturating_add(depth).min(grid_max))
}

/// The rung `fraction` of the way, geometrically, across the *reference*
/// suspicious band — the one the bundle's recommended budget (`cutoff`)
/// defines — clamped into this deploy's own band.
///
/// A placed level is not measured, yet it travels as `ml.lvl`, and readers
/// decode `lvl` at their own preset, centred on the recommendation. Placing on
/// this deploy's band made the number a function of `-l`: an `-l 0` deploy put
/// an uncorroborated suspicious where a default reader saw hostile, and a loose
/// deploy put it where one saw benign. On the reference band the same verdict
/// lands on the same number at every deploy level whose band contains it, so
/// it decodes as suspicious at the recommendation too. The clamp is what keeps
/// it this deploy's suspicious all the same. Where the two bands do not
/// overlap, the explicit `ml.cls` is the record (see `MlSection::class`).
fn suspicious_band_level(active: u16, grid_max: u16, cutoff: Option<u16>, fraction: f64) -> Level {
    let ceiling = crate::model::suspicious_ceiling(active, grid_max);
    let floor = active.saturating_add(1);
    if floor >= ceiling {
        return Level::At(ceiling);
    }
    Level::At(crate::model::suspicious_level(cutoff, fraction, grid_max).clamp(floor, ceiling))
}

/// Place a synthesized verdict inside its band, the way an interpreted one is
/// placed.
///
/// A verdict that did not come from the model has no measured firing level, but
/// a consumer that reads only the number still has to land in the right band.
/// This produces the level that decodes back to `outcome` under the same rules
/// the model's own verdicts obey — the deploy level for hostile, and a point
/// inside the suspicious band for suspicious, lower when something else
/// corroborates it.
///
/// [`Level::Manual`] in manual-threshold mode, where no calibrated level applies.
#[must_use]
pub fn synthesized_level(model: &Model, outcome: Classification, corroborated: bool) -> Level {
    interpreted_level(
        model.active_level(),
        model.grid_max(),
        model.cutoff(),
        outcome,
        corroborated,
    )
}

/// The level a verdict that did not come from the model is given, so a
/// level-only consumer decodes it back to `outcome` under the model's own rules
/// ([`crate::model::verdict_for_level`]):
/// - **Hostile** → the active deploy level (`-l`), the weakest rung still inside
///   the hostile budget.
/// - **Suspicious** → a point inside the suspicious band, nearer the hostile
///   boundary when something else corroborates it.
/// - **Benign** → [`Level::Clean`].
///
/// `active_level` is `None` in manual-threshold mode (no grid); hostile and
/// suspicious then return [`Level::Manual`], as a genuine ML verdict does there.
pub(super) fn interpreted_level(
    active_level: Option<u16>,
    grid_max: u16,
    cutoff: Option<u16>,
    outcome: Classification,
    corroborated: bool,
) -> Level {
    match (outcome, active_level) {
        (Classification::Benign, _) => Level::Clean,
        (_, None) => Level::Manual,
        (Classification::Hostile, Some(active)) => Level::At(active),
        (Classification::Suspicious, Some(active)) => {
            // Placed *within* the band rather than at its weakest rung.
            //
            // Pinning every interpreted-suspicious verdict to the ceiling put all
            // of them on one number, which threw away the ordering the level axis
            // exists to carry: a sample cleave independently flagged and a sample
            // resting on the LLM's word alone both read as the ceiling.
            //
            // Geometric, because the axis is: presets double the budget and
            // `level_confidence` falls by a fixed step per decade, so a
            // *linear* midpoint of 26..800 (413) sits near the band's weak
            // end. The geometric one lands at 144 (corroborated: 61) at the
            // shipped 25, measured from the bundle's own recommendation
            // ([`crate::model::suspicious_level`]).
            //
            // Corroboration moves it a quarter of the way in instead of half —
            // nearer the hostile boundary, because two detectors agreeing is a
            // stronger claim than one.
            suspicious_band_level(
                active,
                grid_max,
                cutoff,
                if corroborated { 0.25 } else { 0.5 },
            )
        }
    }
}

/// The worst (highest-outranking) member evaluation, or `None` when no member
/// was evaluated. Iteration is id order == report entry order, so ties keep
/// the earliest member.
pub(super) fn worst_member<'a>(evals: impl Iterator<Item = &'a EmbeddedFile>) -> Option<Decision> {
    evals.map(EmbeddedFile::decision).reduce(graver)
}

/// The worst verdict the *model alone* reached across an archive's members.
///
/// A member the trait floor raised contributes the decision the model reached
/// before the floor; every other member's stored verdict is the model's,
/// untouched. `None` means no member was scored at all, which is not the same
/// as every member being clean.
pub(super) fn worst_member_model<'a>(
    evals: impl Iterator<Item = &'a EmbeddedFile>,
) -> Option<Decision> {
    evals
        .map(|member| member.floor.map_or_else(|| member.decision(), |f| f.model))
        .reduce(graver)
}

/// The gravest trait-floor firing anywhere in an archive.
pub(super) fn worst_member_floor<'a>(
    evals: impl Iterator<Item = &'a EmbeddedFile>,
) -> Option<FloorDecision> {
    evals
        .filter_map(|member| member.floor)
        .filter(FloorDecision::raises_model)
        .reduce(FloorDecision::worse_of)
}

/// Confident crit-5 findings the hostile arm needs — the anchor the rest of the
/// arm corroborates.
///
/// One anchor is not enough. A single crit-5 is one witness however many
/// crit-4s sit beside it, and a single-anchor arm marks model-clean legitimate
/// software hostile on one trait that describes its own function — a remote
/// management tool's encoded-command execution, say — while the crit-4s beside
/// it describe that same legitimate behavior from other angles.
///
/// The cost is malware that carries a single hostile trait beside supporting
/// crit-4s: the floor leaves it to the model and to the suspicious arm.
/// Relaxing this trades that recall for false positives on legitimate tools.
const TRAIT_FLOOR_HOSTILE_CRIT5: u32 = 2;

/// Confident severe findings (crit-5 *or* crit-4) the hostile arm needs in
/// total. Rejects the thin pair that family diversity alone admits: a tool
/// signature plus a generic binary-layout anomaly is two findings in two
/// families, but a layout anomaly is not evidence of malice, and such pairs
/// fire on ordinary libraries.
const TRAIT_FLOOR_HOSTILE_SEVERE: u32 = 3;

/// Distinct trait families the hostile arm's severe findings must span.
/// Counting alone treats one behavior described three ways as three independent
/// witnesses: three hook-patching traits in one directory, matching
/// overlapping patterns over the same tokens, are one finding. Corroboration
/// has to come from somewhere else in the tree to be corroboration at all.
///
/// Counted over both severe tiers, so crit-5 and crit-4 families together have
/// to reach it — the same set the arm's `severe()` total draws from.
///
/// Two families is a weak claim when a family is a *kind* of behavior rather
/// than a technique (see [`TRAIT_FLOOR_FAMILY_DEPTH`]): a legitimate
/// automation library fires many confident traits across exactly two kinds of
/// behavior, input synthesis and window manipulation, because they are its
/// entire purpose. Three also keeps the arms consistent: the suspicious arm
/// requires three (see [`TRAIT_FLOOR_SUSPICIOUS_FAMILIES`]), and the hostile
/// arm demanding *less* diversity than the suspicious one would have no
/// principle behind it.
const TRAIT_FLOOR_HOSTILE_FAMILIES: usize = 3;

/// Distinct trait families the suspicious arm's crit-4 findings must span.
/// Subsumes a count — n families need n findings — so this is the arm's only
/// threshold.
///
/// Never below [`TRAIT_FLOOR_HOSTILE_FAMILIES`]: the hostile arm has a
/// confident crit-5 anchoring it, while this arm has nothing but the breadth of
/// its own evidence, so it must be at least as broad to make a claim.
const TRAIT_FLOOR_SUSPICIOUS_FAMILIES: usize = 3;

/// Trait-hierarchy depth that defines a family: `objectives/anti-static` rather
/// than a leaf path or the finer `objectives/anti-static/obfuscation/string`.
/// One definition, used by both arms.
///
/// Two makes a family a *kind* of behavior rather than a technique, so
/// restating one behavior at different depths cannot corroborate itself. A
/// deeper family is too fine to be corroboration: at four
/// (`objectives/evasion/process/hook`), one idea — an encoded
/// decode-and-execute — counts once per subdirectory it is spelled in, and
/// reads as three independent families.
///
/// The cost: genuinely distinct capabilities under one kind of behavior (two
/// backdoor capabilities under `command-and-control/backdoor`) collapse to one
/// family here.
const TRAIT_FLOOR_FAMILY_DEPTH: usize = 2;

/// The family a finding belongs to: the first [`TRAIT_FLOOR_FAMILY_DEPTH`]
/// segments of its hierarchy path. A trait id is `path::leaf`
/// (`objectives/evasion/process/hook/inline::rust-inline-hook-hijack`); an id
/// carrying no path, or a shorter one, is its own family rather than joining a
/// catch-all bucket that would let unrelated traits corroborate each other.
pub(super) fn trait_family(id: &str) -> &str {
    let path = crate::features::trait_path(id);
    path.match_indices('/')
        .nth(TRAIT_FLOOR_FAMILY_DEPTH - 1)
        // `cut` indexes an ASCII '/', so it is a char boundary by construction;
        // `get` keeps that fact from resting on a panic.
        .and_then(|(cut, _)| path.get(..cut))
        .unwrap_or(path)
}

/// Minimum cleave confidence (`c`) for a finding to count toward the trait floor.
/// Low-confidence high-crit findings are exactly the incidental ones that fire on
/// busy benign binaries (e.g. a couple of speculative crit-4s among hundreds of
/// findings), so the floor only acts on evidence cleave is sure about. The
/// cut sits below the confidence cleave gives its definite severe matches and
/// above the speculative ones that system binaries carry.
pub(crate) const TRAIT_FLOOR_MIN_CONFIDENCE: f32 = 0.76;

/// Confidence at which one hostile finding blocks alone. A rule states it only
/// when a false positive is impossible, and cleave's validation asks two kinds
/// of evidence of one that does.
const CERTAIN_CONFIDENCE: f32 = 1.0;

/// Largest file, in bytes, that a certain finding blocks alone. A short script
/// or template gives the model little to read; a larger file gives it enough,
/// and more room for a rule to match by accident. Room to spare over the
/// largest poisoned chat templates seen, which are about 8 KB.
const CERTAIN_MAX_FILE_SIZE: u64 = 16 * 1024;

/// The finding that a manifest asks for a release its registry took down as
/// malware. It blocks alone whatever the file's size: it is the registry's
/// statement, found by following the reference, and not a match in the file. A
/// limit would only tell an attacker how far to pad `package.json`.
const WITHDRAWN_DEPENDENCY: &str =
    "objectives/supply-chain/security-hold/dependency::depends-on-withdrawn-malware";

/// Raw counts for the independent reading, plus the confident findings
/// and families used by the verdict floor.
#[derive(Default)]
struct TraitFloorCounts<'a> {
    raw_hostile: u32,
    raw_suspicious: u32,
    hostile: u32,
    suspicious: u32,
    hostile_confidence: f32,
    suspicious_confidence: f32,
    /// Families across both severe tiers — the hostile arm's diversity test.
    severe_families: HashSet<&'a str>,
    /// Families among the crit-4s alone — the suspicious arm's.
    suspicious_families: HashSet<&'a str>,
}

impl TraitFloorCounts<'_> {
    /// Confident severe findings across both tiers.
    const fn severe(&self) -> u32 {
        self.hostile + self.suspicious
    }
}

/// `well-known/` subtrees that positively identify a sample as a *named piece of
/// software* rather than as a threat. `malware/` and `unwanted/` are pointedly
/// absent: those recognizers identify a sample too, but identifying it as
/// malware is not a reason to hold back.
const KNOWN_SOFTWARE_PREFIXES: [&str; 5] = [
    "well-known/app/",
    "well-known/lib/",
    "well-known/tool/",
    "well-known/game/",
    "well-known/dual-use/",
];

fn trait_floor_counts(findings: &[CompactTrait]) -> TraitFloorCounts<'_> {
    let mut out = TraitFloorCounts::default();
    for f in findings {
        let conf = f.confidence;
        match compact_crit(f) {
            Criticality::Hostile => {
                out.raw_hostile += 1;
                if conf < TRAIT_FLOOR_MIN_CONFIDENCE {
                    continue;
                }
                let family = trait_family(&f.id);
                out.hostile += 1;
                out.hostile_confidence = out.hostile_confidence.max(conf);
                out.severe_families.insert(family);
            }
            Criticality::Suspicious => {
                out.raw_suspicious += 1;
                if conf < TRAIT_FLOOR_MIN_CONFIDENCE {
                    continue;
                }
                let family = trait_family(&f.id);
                out.suspicious += 1;
                out.suspicious_confidence = out.suspicious_confidence.max(conf);
                out.severe_families.insert(family);
                out.suspicious_families.insert(family);
            }
            _ => {}
        }
    }
    out
}

/// Which heuristic rule determined the reading.
///
/// The arms answer different questions — "this is malicious" versus "a
/// human should look" — and they are reached by different evidence, so a
/// consumer that reports or meters the floor wants to tell them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FloorArm {
    /// A certain hostile finding in a small file, or a dependency withdrawn as
    /// malware, which needs no corroboration.
    #[serde(alias = "Reviewed")]
    Certain,
    /// A confident hostile (crit-5) anchor, corroborated across families.
    Crit5,
    /// Confident suspicious (crit-4) traits spanning enough families.
    Crit4,
    /// A single hostile trait or two suspicious traits warrant review.
    Review,
    /// The evaluated findings met no heuristic threshold.
    Clear,
}

impl FloorArm {
    /// Stable identifier for logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certain => "certain",
            Self::Crit5 => "crit5",
            Self::Crit4 => "crit4",
            Self::Review => "review",
            Self::Clear => "clear",
        }
    }
}

/// The heuristic judgment and the model reading it was compared with.
/// Only the original floor rules can raise the final verdict.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FloorDecision {
    /// The heuristics' own class.
    pub class: Classification,
    /// Confidence of the trait evidence that carried it, in `[0, 1]`. This is
    /// cleave's confidence in its own match. Count-only readings use zero.
    pub confidence: f32,
    /// Synthetic level placing the override inside its band, or
    /// [`Level::Manual`] under manual thresholds.
    pub level: Level,
    /// Which arm fired.
    pub arm: FloorArm,
    /// Hostile findings counted by this arm.
    pub hostile: u32,
    /// Suspicious findings counted by this arm.
    pub suspicious: u32,
    /// Trait families the firing arm measured its evidence across.
    pub families: usize,
    /// The model's independent reading.
    pub model: Decision,
}

impl FloorDecision {
    pub(super) fn raises_model(&self) -> bool {
        matches!(
            self.arm,
            FloorArm::Certain | FloorArm::Crit5 | FloorArm::Crit4
        ) && self.class > self.model.class
    }

    /// Confident severe findings across both tiers.
    #[must_use]
    pub const fn severe(&self) -> u32 {
        self.hostile + self.suspicious
    }

    /// The worse of two firings, for summarizing an archive by its members.
    ///
    /// The graver class wins; between two of the same class, the more confident
    /// one does.
    #[must_use]
    pub fn worse_of(self, other: Self) -> Self {
        match self.class.cmp(&other.class) {
            Ordering::Greater => self,
            Ordering::Less => other,
            Ordering::Equal => {
                if other.confidence > self.confidence {
                    other
                } else {
                    self
                }
            }
        }
    }
}

/// Trait floor: raise a model verdict when cleave surfaced high-criticality
/// evidence the model did not act on:
///   - a hostile trait stating `CERTAIN_CONFIDENCE`, in a file of at most
///     `CERTAIN_MAX_FILE_SIZE` bytes, needs nothing beside it → **Hostile**
///   - a hostile (crit-5) trait, corroborated by enough further severe findings
///     to reach `TRAIT_FLOOR_HOSTILE_SEVERE` across
///     `TRAIT_FLOOR_HOSTILE_FAMILIES` trait families → **Hostile**
///   - suspicious (crit-4) traits spanning
///     `TRAIT_FLOOR_SUSPICIOUS_FAMILIES` families → **Suspicious**
///
/// The other two count only confident findings (`c >= TRAIT_FLOOR_MIN_CONFIDENCE`),
/// and measure evidence by the families it comes from, so one behavior
/// spelled several ways cannot corroborate itself.
///
/// This is a backstop for model misses, not a second opinion: every threshold
/// above is deliberately set where a lone mislabeled trait — or a cluster of
/// near-duplicate ones — cannot reach it alone.
///
/// Monotone: the floor fires whenever its class is graver than the model's, so
/// evidence that makes a model-Benign file hostile makes a model-Suspicious one
/// hostile too. It never lowers a model verdict, and `None` here means "the
/// floor had nothing to add", never "benign". Override levels are pinned to the same band
/// boundaries used by ordinary and interpreted verdicts, so a level-only
/// downstream consumer cannot reinterpret the override as another class.
#[must_use]
pub(crate) fn trait_floor(
    findings: &[CompactTrait],
    model: Decision,
    active_level: Option<u16>,
    grid_max: u16,
    cutoff: Option<u16>,
    size: u64,
) -> Option<FloorDecision> {
    let judgment = trait_judgment(findings, model, active_level, grid_max, cutoff, size);
    judgment.raises_model().then_some(judgment)
}

fn trait_judgment(
    findings: &[CompactTrait],
    model: Decision,
    active_level: Option<u16>,
    grid_max: u16,
    cutoff: Option<u16>,
    size: u64,
) -> FloorDecision {
    let counts = trait_floor_counts(findings);
    // Whether cleave confidently recognized this sample as a named application,
    // library, tool or known dual-use utility. A sample cleave can name is one
    // whose hostile traits are far more likely to be describing the program's
    // own advertised function: an automation tool's encoded remote command
    // execution is how it manages hosts, and its own recognizers fire on the
    // same render.
    let known_software = findings.iter().any(|f| {
        f.confidence >= TRAIT_FLOOR_MIN_CONFIDENCE
            && KNOWN_SOFTWARE_PREFIXES
                .iter()
                .any(|prefix| f.id.starts_with(prefix))
    });
    // So recognized software has to clear a higher anchor before the floor will
    // *block* it. Not an exemption — one extra confident crit-5, which a genuine
    // compromise adding its own hostile behavior still reaches, while a lone
    // trait describing the program's own advertised function cannot promote
    // a model-clean sample straight past review. Falling short here drops
    // through to the suspicious arm below, which is where "a human should look"
    // belongs.
    let required_crit5 = if known_software {
        TRAIT_FLOOR_HOSTILE_CRIT5.saturating_add(1)
    } else {
        TRAIT_FLOOR_HOSTILE_CRIT5
    };
    let certain = findings.iter().any(|finding| {
        compact_crit(finding) == Criticality::Hostile
            && (finding.id == WITHDRAWN_DEPENDENCY
                || (finding.confidence >= CERTAIN_CONFIDENCE && size <= CERTAIN_MAX_FILE_SIZE))
    });
    if certain {
        FloorDecision {
            class: Classification::Hostile,
            confidence: CERTAIN_CONFIDENCE,
            level: interpreted_level(
                active_level,
                grid_max,
                cutoff,
                Classification::Hostile,
                true,
            ),
            arm: FloorArm::Certain,
            hostile: counts.hostile,
            suspicious: counts.suspicious,
            families: counts.severe_families.len(),
            model,
        }
    } else if counts.hostile >= required_crit5
        && counts.severe() >= TRAIT_FLOOR_HOSTILE_SEVERE
        && counts.severe_families.len() >= TRAIT_FLOOR_HOSTILE_FAMILIES
    {
        FloorDecision {
            class: Classification::Hostile,
            confidence: counts.hostile_confidence,
            level: interpreted_level(
                active_level,
                grid_max,
                cutoff,
                Classification::Hostile,
                true,
            ),
            arm: FloorArm::Crit5,
            hostile: counts.hostile,
            suspicious: counts.suspicious,
            // The hostile arm's diversity test spans both severe tiers.
            families: counts.severe_families.len(),
            model,
        }
    } else if counts.suspicious_families.len() >= TRAIT_FLOOR_SUSPICIOUS_FAMILIES {
        FloorDecision {
            class: Classification::Suspicious,
            confidence: counts.suspicious_confidence,
            // The crit-4 arm by definition lacked the crit-5 anchor, but a lone
            // confident hostile trait may still be present and is corroboration.
            level: interpreted_level(
                active_level,
                grid_max,
                cutoff,
                Classification::Suspicious,
                counts.hostile > 0,
            ),
            arm: FloorArm::Crit4,
            hostile: counts.hostile,
            suspicious: counts.suspicious,
            // The suspicious arm measures diversity among the crit-4s alone.
            families: counts.suspicious_families.len(),
            model,
        }
    } else {
        // These readings are visible on the sample even without enough
        // corroboration to override the model or affect Drift.
        let review = counts.raw_hostile > 0 || counts.raw_suspicious >= 2;
        FloorDecision {
            class: if review {
                Classification::Suspicious
            } else {
                Classification::Benign
            },
            level: if review {
                interpreted_level(
                    active_level,
                    grid_max,
                    cutoff,
                    Classification::Suspicious,
                    counts.raw_hostile > 0,
                )
            } else {
                Level::Clean
            },
            arm: if review {
                FloorArm::Review
            } else {
                FloorArm::Clear
            },
            hostile: counts.raw_hostile,
            suspicious: counts.raw_suspicious,
            families: 0,
            confidence: 0.0,
            model,
        }
    }
}

/// Report the heuristic judgment even when the model already agreed or
/// scored higher. Only the original floor can change the model's decision.
pub(super) fn apply_trait_floor(
    decision: &mut Decision,
    findings: &[CompactTrait],
    active_level: Option<u16>,
    grid_max: u16,
    cutoff: Option<u16>,
    size: u64,
    label: &str,
) -> FloorDecision {
    let floor = trait_judgment(findings, *decision, active_level, grid_max, cutoff, size);
    if !floor.raises_model() {
        return floor;
    }
    decision.class = floor.class;
    decision.probability = floor.confidence;
    decision.level = floor.level;
    // One static message with the arm as a field, so an aggregator groups the
    // floor's firings together and facets them, rather than needing to know
    // separate messages. Each arm reports the evidence counts.
    tracing::info!(
        path = %label,
        arm = floor.arm.as_str(),
        model_class = %floor.model.class,
        escalated_to = %floor.class,
        confident_hostile = floor.hostile,
        confident_suspicious = floor.suspicious,
        confident_severe = floor.severe(),
        families = floor.families,
        trait_confidence = format!("{:.3}", floor.confidence),
        level = ?floor.level,
        "TRAIT FLOOR: Cleave findings raised the model verdict",
    );
    floor
}

/// Whether `candidate` should replace `current` as the dominant decision: the
/// graver class wins; within a class the tighter level (fires at fewer false
/// positives) wins, and a higher probability breaks what remains.
///
/// Level before probability: probabilities from different routes, or a trait
/// floor's confidence, are not on one scale, while the level is the file's
/// place on the one grid every route shares. An L0 member must keep its
/// container at L0, which is what stops an LLM from softening it.
pub(crate) fn decision_outranks(candidate: &Decision, current: &Decision) -> bool {
    match candidate.class.cmp(&current.class) {
        Ordering::Greater => true,
        Ordering::Equal => match (candidate.level, current.level) {
            (Level::At(c), Level::At(k)) if c != k => c < k,
            (Level::At(_), Level::Clean) => true,
            (Level::Clean, Level::At(_)) => false,
            _ => candidate.probability > current.probability,
        },
        Ordering::Less => false,
    }
}

/// Worst-first order, for sorting: `Less` when `a` outranks `b`, `Equal`
/// when neither outranks the other.
pub(super) fn worst_first(a: &Decision, b: &Decision) -> Ordering {
    if decision_outranks(a, b) {
        Ordering::Less
    } else if decision_outranks(b, a) {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// The graver of two decisions, for folding: a tie keeps `current`, so the
/// earliest of equals wins.
pub(super) fn graver(current: Decision, candidate: Decision) -> Decision {
    if decision_outranks(&candidate, &current) {
        candidate
    } else {
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::pipeline::root_findings;

    fn benign() -> Decision {
        Decision {
            class: Classification::Benign,
            probability: 0.1,
            threshold: 0.65,
            level: Level::Clean,
        }
    }

    /// A file small enough for a certain finding to block alone.
    const SMALL: u64 = CERTAIN_MAX_FILE_SIZE;

    /// One finding, in the family `objectives/<area>/<n>` — distinct `area`
    /// values put findings in distinct families.
    fn finding(area: &str, crit: u8, conf: f32) -> cleave::types::CompactTrait {
        cleave::types::CompactTrait {
            id: format!("objectives/{area}/sub/leaf::trait-{crit}-{conf}"),
            criticality: crit,
            confidence: conf,
            ..cleave::types::CompactTrait::default()
        }
    }

    /// `n` findings at `crit`/`conf`, each in its own family.
    fn spread(crit: u8, conf: f32, n: usize) -> Vec<cleave::types::CompactTrait> {
        (0..n)
            .map(|i| finding(&format!("area{i}"), crit, conf))
            .collect()
    }

    /// `n` findings at `crit`/`conf`, all in one family — the shape a single
    /// behavior described several ways produces.
    fn clustered(crit: u8, conf: f32, n: usize) -> Vec<cleave::types::CompactTrait> {
        (0..n)
            .map(|i| cleave::types::CompactTrait {
                id: format!("objectives/evasion/process/hook/inline::variant-{i}"),
                criticality: crit,
                confidence: conf,
                ..cleave::types::CompactTrait::default()
            })
            .collect()
    }

    #[test]
    fn only_a_certain_hostile_finding_in_a_small_file_blocks_alone() {
        let alone = |crit, conf, size| {
            trait_floor(&spread(crit, conf, 1), benign(), Some(50), 100, None, size)
        };
        let floor = alone(5, 1.0, SMALL).expect("a certain hostile finding blocks alone");
        assert_eq!(floor.class, Classification::Hostile);
        assert_eq!(floor.arm, FloorArm::Certain);
        assert!(alone(5, 0.99, SMALL).is_none(), "0.99 is not certain");
        assert!(alone(5, 1.0, SMALL + 1).is_none(), "the file is too large");
        assert!(alone(4, 1.0, SMALL).is_none(), "suspicious is not hostile");
    }

    #[test]
    fn a_dependency_withdrawn_as_malware_blocks_alone_at_any_size() {
        let floor = |id: &str, crit| {
            let mut findings = spread(crit, 0.97, 1);
            findings[0].id = id.into();
            trait_floor(&findings, benign(), Some(50), 100, None, u64::MAX)
        };
        let blocked = floor(WITHDRAWN_DEPENDENCY, 5).expect("the registry's word is enough");
        assert_eq!(blocked.class, Classification::Hostile);
        assert_eq!(blocked.arm, FloorArm::Certain);
        // Its rule lowers it in a test fixture, and then it is not decisive.
        assert!(floor(WITHDRAWN_DEPENDENCY, 4).is_none());
        // Its neighbors are ordinary findings.
        let sibling =
            "objectives/supply-chain/security-hold/withdrawn::declared-dependency-security-held";
        assert!(floor(sibling, 5).is_none());
    }

    #[test]
    fn family_is_the_first_two_hierarchy_segments() {
        assert_eq!(
            trait_family("objectives/evasion/process/hook/inline::rust-inline-hook-hijack"),
            "objectives/evasion"
        );
        // One behavior spelled several ways shares a family...
        assert_eq!(
            trait_family("objectives/evasion/process/hook/inline::rust-inline-hook-hijack"),
            trait_family("objectives/evasion/process/hook/inline::rust-hook-byte-copy"),
        );
        // ...and so does one behavior restated under sibling techniques, which
        // is what a four-deep family misses: one decode-and-execute counted
        // once per subdirectory it is spelled in, three such counts clearing a
        // diversity test meant to require three independent witnesses.
        assert_eq!(
            trait_family("objectives/anti-static/obfuscation/string/reconstruct::a"),
            trait_family("objectives/anti-static/obfuscation/eval/scripting::b"),
        );
        // Distinct objectives stay distinct.
        assert_ne!(
            trait_family("objectives/evasion/process/hook/inline::a"),
            trait_family("objectives/supply-chain/install-hook/npm::b"),
        );
        // The accepted cost: two genuinely distinct backdoor capabilities
        // share a family, so a verdict resting on that pair
        // alone does not clear the diversity test. See
        // [`TRAIT_FLOOR_FAMILY_DEPTH`].
        assert_eq!(
            trait_family("objectives/command-and-control/backdoor/rat/multi::a"),
            trait_family("objectives/command-and-control/backdoor/tasking/filesystem::b"),
        );
        // A short or path-less id is its own family, never a shared bucket.
        assert_eq!(
            trait_family("micro-behaviors/mem::x"),
            "micro-behaviors/mem"
        );
        assert_eq!(trait_family("bare-id"), "bare-id");
        // The leaf trait id is never part of the family, at any path length —
        // otherwise every trait would be its own family and the diversity test
        // would pass on any cluster of near-duplicates.
        for id in [
            "objectives/evasion/process/hook/inline::rust-inline-hook-hijack",
            "objectives/a/b::leaf",
            "micro-behaviors/mem::x",
            "a::b",
        ] {
            assert!(
                !trait_family(id).contains("::"),
                "family kept the trait id: {id} -> {}",
                trait_family(id)
            );
        }
        // Two traits differing only in their leaf are one family.
        assert_eq!(
            trait_family("objectives/a/b/c/d::one"),
            trait_family("objectives/a/b/c/d::two"),
        );
    }

    #[test]
    fn two_crit5_with_a_third_severe_escalates_to_hostile_band() {
        let mut d = benign();
        let mut ts = spread(5, 0.8, 2);
        ts.push(finding("supply-chain", 4, 0.9));
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(d.class, Classification::Hostile);
        // The probability is the strongest *crit-5*, not the strongest finding.
        assert_eq!(d.probability, 0.8);
        assert_eq!(d.level, Level::At(50));
    }

    #[test]
    fn a_lone_crit5_stays_benign() {
        let mut d = benign();
        // One hostile trait short of certain cannot carry a verdict: nothing
        // corroborates it. This is the shape that graded WannaCry hostile off a
        // single finding — and static-keys benign code with it.
        apply_trait_floor(
            &mut d,
            &spread(5, 0.98, 1),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn a_crit5_with_one_thin_corroborator_stays_benign() {
        let mut d = benign();
        // Two findings in two families still falls short of the severe count:
        // a remote-access signature plus a generic binary-layout anomaly is
        // the shape ordinary libraries carry.
        let ts = vec![
            finding("command-and-control", 5, 0.9),
            finding("binary-anomaly", 4, 0.97),
        ];
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn two_crit5_corroborated_across_families_escalates_to_hostile_band() {
        let mut d = benign();
        // Two anchors plus a further severe finding.
        let mut ts = spread(5, 0.98, 2);
        ts.extend([finding("execution", 4, 0.94)]);
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(d.class, Classification::Hostile);
        assert_eq!(d.probability, 0.98);
        assert_eq!(d.level, Level::At(50));
    }

    #[test]
    fn two_families_do_not_reach_the_hostile_arm() {
        // Enough anchors and enough severe findings, but drawn from only two
        // kinds of behavior — a legitimate automation library whose input
        // synthesis and window manipulation are its whole purpose. Both arms
        // ask for three (see [`TRAIT_FLOOR_HOSTILE_FAMILIES`]).
        let mut d = benign();
        let mut ts = spread(5, 0.98, 2);
        ts.extend([finding("area0", 4, 0.94), finding("area1", 4, 0.92)]);
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_ne!(d.class, Classification::Hostile);

        // A third family is what earns it.
        let mut wider = benign();
        let mut ts = spread(5, 0.98, 2);
        ts.extend([finding("execution", 4, 0.94)]);
        apply_trait_floor(&mut wider, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(wider.class, Classification::Hostile);
    }

    #[test]
    fn a_lone_crit5_beside_crit4s_does_not_reach_the_hostile_arm() {
        // A single crit-5 anchor with two crit-4s beside it: one witness,
        // described three ways. Deliberate — see [`TRAIT_FLOOR_HOSTILE_CRIT5`].
        // It does not go unremarked, only unescalated: the suspicious arm
        // still has it.
        let mut d = benign();
        let mut ts = spread(5, 0.98, 1);
        ts.extend([finding("evasion", 4, 0.8), finding("execution", 4, 0.94)]);
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_ne!(d.class, Classification::Hostile);
    }

    #[test]
    fn recognized_software_needs_one_more_anchor_before_the_hostile_arm() {
        let evidence = || {
            let mut ts = spread(5, 0.98, 2);
            ts.extend([finding("execution", 4, 0.94)]);
            ts
        };
        // Two anchors clear the arm for a sample cleave cannot name...
        let mut unknown = benign();
        apply_trait_floor(
            &mut unknown,
            &evidence(),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(unknown.class, Classification::Hostile);

        // ...and the same evidence does not, once it can: evidence this thin
        // against a named application describes what the application does.
        let mut known = benign();
        let mut with_id = evidence();
        with_id.push(cleave::types::CompactTrait {
            id: "well-known/app/infrastructure/ansible::module-utils-path".to_string(),
            criticality: 1,
            confidence: 0.95,
            ..cleave::types::CompactTrait::default()
        });
        apply_trait_floor(&mut known, &with_id, Some(50), 100, None, SMALL, "test");
        assert_ne!(known.class, Classification::Hostile);

        // Recognizing a sample as *malware* is not recognition that holds back.
        let mut named_malware = benign();
        let mut with_malware_id = evidence();
        with_malware_id.push(cleave::types::CompactTrait {
            id: "well-known/malware/rat/darkglitch::tasking".to_string(),
            criticality: 1,
            confidence: 0.95,
            ..cleave::types::CompactTrait::default()
        });
        apply_trait_floor(
            &mut named_malware,
            &with_malware_id,
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(named_malware.class, Classification::Hostile);
    }

    #[test]
    fn three_crit4_in_two_families_stays_benign() {
        let mut d = benign();
        // Count alone would clear the suspicious arm; breadth does not.
        let ts = vec![
            finding("evasion", 4, 0.9),
            finding("evasion", 4, 0.92),
            finding("execution", 4, 0.88),
        ];
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn two_crit5_without_further_corroboration_stays_benign() {
        let mut d = benign();
        apply_trait_floor(
            &mut d,
            &spread(5, 0.9, 2),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn a_single_family_cluster_cannot_corroborate_itself() {
        let mut d = benign();
        // Three confident crit-5s, all from `objectives/evasion/process` —
        // counts clear, diversity does not. This is the static-keys shape.
        apply_trait_floor(
            &mut d,
            &clustered(5, 0.98, 3),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Benign);
        // Same for the suspicious arm.
        let mut d = benign();
        apply_trait_floor(
            &mut d,
            &clustered(4, 0.93, 4),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn low_confidence_crit5_is_ignored() {
        let mut d = benign();
        // c < 0.76 → not counted, stays benign.
        apply_trait_floor(
            &mut d,
            &spread(5, 0.5, 3),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn three_confident_crit4_across_families_escalates_to_suspicious_band() {
        let mut d = benign();
        apply_trait_floor(
            &mut d,
            &spread(4, 0.9, 3),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Suspicious);
        assert_eq!(d.probability, 0.9);
        // Placed inside the band (51..=100) rather than pinned to its weakest
        // rung — see `interpreted_level`. No crit-5 here, so it sits at the
        // uncorroborated midpoint.
        let Level::At(lvl) = d.level else {
            panic!("a floored verdict carries a level, got {:?}", d.level);
        };
        assert!(lvl > 50 && lvl < 100, "expected inside the band, got {lvl}");
    }

    #[test]
    fn two_confident_crit4_stays_benign() {
        let mut d = benign();
        apply_trait_floor(
            &mut d,
            &spread(4, 0.9, 2),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn a_busy_file_is_not_diluted_out_of_an_escalation() {
        let mut d = benign();
        // Three confident crit-4s in distinct families, among 200 baseline
        // findings. The fraction gate this replaced scored ~0.015 here and
        // stayed benign; activity elsewhere in the file is not evidence about
        // these three.
        let mut ts = spread(4, 0.9, 3);
        ts.extend((0..200).map(|i| finding(&format!("noise{i}"), 0, 0.9)));
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(d.class, Classification::Suspicious);
    }

    #[test]
    fn low_confidence_crit4_does_not_count_toward_the_trio() {
        let mut d = benign();
        // Only one confident crit-4; the other two are below threshold.
        let ts = vec![
            finding("a", 4, 0.9),
            finding("b", 4, 0.5),
            finding("c", 4, 0.6),
        ];
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(d.class, Classification::Benign);
    }

    /// cleave now always writes `conf`, but reports from builds that omitted it
    /// still decode — as 0.0, "no confidence recorded", which is below the 0.76
    /// gate. So unscored crit-5s in an old report never trip the floor.
    #[test]
    fn confidence_omitted_by_an_older_build_decodes_below_threshold() {
        let mut d = benign();
        let ts: Vec<cleave::types::CompactTrait> = serde_json::from_value(serde_json::json!([
            {"id": "objectives/a/b/c::x", "crit": 5},
            {"id": "objectives/d/e/f::y", "crit": 5},
            {"id": "objectives/g/h/i::z", "crit": 4},
        ]))
        .unwrap();
        assert_eq!(
            ts[0].confidence, 0.0,
            "an omitted conf records no confidence"
        );
        apply_trait_floor(&mut d, &ts, Some(50), 100, None, SMALL, "test");
        assert_eq!(d.class, Classification::Benign);
    }

    #[test]
    fn never_lowers_a_non_benign_verdict() {
        let mut d = benign();
        d.class = Classification::Hostile;
        d.level = Level::At(50);
        apply_trait_floor(
            &mut d,
            &spread(4, 0.9, 5),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Hostile);
        assert_eq!(d.level, Level::At(50));
    }

    #[test]
    fn the_reported_floor_names_the_arm_and_its_evidence() {
        // Two anchors plus a further severe finding, across three families.
        let mut ts = spread(5, 0.98, 2);
        ts.extend([finding("execution", 4, 0.94)]);
        let floor = trait_floor(&ts, benign(), Some(50), 100, None, SMALL)
            .expect("corroborated crit-5 evidence must reach the hostile arm");

        assert_eq!(floor.arm, FloorArm::Crit5);
        assert_eq!(floor.class, Classification::Hostile);
        assert_eq!(floor.confidence, 0.98);
        assert_eq!(floor.level, Level::At(50));
        assert_eq!(floor.hostile, 2);
        assert_eq!(floor.suspicious, 1);
        assert_eq!(floor.severe(), 3);
        // The hostile arm's diversity test spans both severe tiers.
        assert_eq!(floor.families, 3);
    }

    #[test]
    fn the_reported_floor_counts_the_suspicious_arms_own_families() {
        let floor = trait_floor(&spread(4, 0.9, 3), benign(), Some(50), 100, None, SMALL)
            .expect("three confident crit-4 families must reach the suspicious arm");

        assert_eq!(floor.arm, FloorArm::Crit4);
        assert_eq!(floor.class, Classification::Suspicious);
        assert_eq!(floor.hostile, 0);
        assert_eq!(floor.suspicious, 3);
        assert_eq!(floor.families, 3);
    }

    #[test]
    fn nothing_to_add_is_reported_as_nothing_not_as_benign() {
        // A caller reading the floor separately from the model must be able to
        // tell "the floor was silent" from "the floor said benign" — it never
        // says benign, and a silent floor must not be read as a clean bill.
        assert!(trait_floor(&spread(4, 0.9, 2), benign(), Some(50), 100, None, SMALL).is_none());
        assert!(trait_floor(&[], benign(), Some(50), 100, None, SMALL).is_none());
    }

    fn model_says(class: Classification) -> Decision {
        Decision { class, ..benign() }
    }

    #[test]
    fn the_floor_declines_a_verdict_the_model_already_reached() {
        for already in [Classification::Suspicious, Classification::Hostile] {
            assert!(
                trait_floor(
                    &spread(4, 0.9, 5),
                    model_says(already),
                    Some(50),
                    100,
                    None,
                    SMALL
                )
                .is_none(),
                "the floor is a backstop for model misses, not a second opinion"
            );
        }
        let mut hostile_evidence = spread(5, 0.98, 2);
        hostile_evidence.push(finding("execution", 4, 0.94));
        assert!(
            trait_floor(
                &hostile_evidence,
                model_says(Classification::Hostile),
                Some(50),
                100,
                None,
                SMALL
            )
            .is_none()
        );
    }

    #[test]
    fn the_floor_is_monotone_in_the_model_verdict() {
        // Evidence that convicts a model-Benign file must convict a
        // model-Suspicious one: a model that leans further toward hostile can
        // never be the way past the hostile arm.
        let mut hostile_evidence = spread(5, 0.98, 2);
        hostile_evidence.push(finding("execution", 4, 0.94));
        for model in [Classification::Benign, Classification::Suspicious] {
            let floor = trait_floor(
                &hostile_evidence,
                model_says(model),
                Some(50),
                100,
                None,
                SMALL,
            )
            .expect("corroborated crit-5 evidence fires the hostile arm");
            assert_eq!(floor.class, Classification::Hostile);
            assert_eq!(floor.model.class, model, "the model's own reading is kept");
        }
    }

    #[test]
    fn sample_judgment_is_independent_of_the_model() {
        for model in [
            Classification::Benign,
            Classification::Suspicious,
            Classification::Hostile,
        ] {
            for (traits, expected) in [
                (Vec::new(), Classification::Benign),
                (spread(4, 0.9, 1), Classification::Benign),
                (clustered(4, 0.7, 2), Classification::Suspicious),
                (spread(5, 0.7, 1), Classification::Suspicious),
                (spread(5, 0.98, 3), Classification::Hostile),
            ] {
                let original = model_says(model);
                let mut d = original;
                let opinion =
                    apply_trait_floor(&mut d, &traits, Some(50), 100, None, SMALL, "test");
                assert_eq!(opinion.class, expected);
                assert_eq!(opinion.model, original);
                if expected == Classification::Hostile && model != expected {
                    assert_eq!(d.class, Classification::Hostile);
                } else {
                    assert_eq!(d, original);
                }
            }
        }
    }

    #[test]
    fn applying_the_floor_agrees_with_reporting_it() {
        // `apply_trait_floor` is the in-place form of `trait_floor`, and scan's
        // own paths take the first while consumers take the second. A drift
        // between them would give two callers two different verdicts on one
        // artifact, so it is pinned across every shape the arms distinguish.
        let mut shapes = vec![
            Vec::new(),
            spread(4, 0.9, 2),
            spread(4, 0.9, 3),
            spread(4, 0.9, 5),
            spread(5, 0.98, 1),
            spread(5, 0.98, 2),
            spread(5, 0.5, 3),
            clustered(5, 0.98, 3),
            clustered(4, 0.93, 4),
        ];
        let mut corroborated = spread(5, 0.98, 2);
        corroborated.extend([finding("execution", 4, 0.94)]);
        shapes.push(corroborated);

        for findings in shapes {
            let mut applied = benign();
            apply_trait_floor(&mut applied, &findings, Some(50), 100, None, SMALL, "test");
            let reported = trait_floor(&findings, benign(), Some(50), 100, None, SMALL);

            match reported {
                Some(floor) => {
                    assert_eq!(applied.class, floor.class);
                    assert_eq!(applied.probability, floor.confidence);
                    assert_eq!(applied.level, floor.level);
                }
                None => {
                    let untouched = benign();
                    assert_eq!(
                        applied.class, untouched.class,
                        "a silent floor changes nothing"
                    );
                    assert_eq!(applied.probability, untouched.probability);
                    assert_eq!(applied.level, untouched.level);
                }
            }
        }
    }

    #[test]
    fn floors_on_the_root_files_own_findings() {
        // `root_findings` is what the classify path passes: a report's findings
        // live on files[0], never at report level.
        let mut d = benign();
        let report: cleave::types::CompactReport = serde_json::from_value(serde_json::json!({
            "files": [{"id": 0, "path": "x", "type": "elf", "sha": "s", "size": 1,
                       "traits": [
                           {"id": "objectives/command-and-control/backdoor/a::t1", "crit": 5, "conf": 0.98},
                           {"id": "objectives/persistence/service/b::t2", "crit": 5, "conf": 0.9},
                           {"id": "objectives/discovery/env-vars/c::t3", "crit": 4, "conf": 0.8}
                       ]}]
        }))
        .unwrap();
        apply_trait_floor(
            &mut d,
            root_findings(&report),
            Some(50),
            100,
            None,
            SMALL,
            "test",
        );
        assert_eq!(d.class, Classification::Hostile);
        assert_eq!(d.probability, 0.98);
        assert_eq!(d.level, Level::At(50));
    }

    #[test]
    fn level_confidence_meets_its_anchors() {
        // Legacy default (25): 99% at L0/S0, 80% at cutoff (L25), 11% at suspicious ceiling (L800).
        let legacy_cases = [
            (Level::Manual, None),
            (Level::Clean, Some(0)),
            (Level::At(0), Some(99)),
            (Level::At(1), Some(99)),
            (Level::At(25), Some(80)),
            (Level::At(500), Some(17)),
            (Level::At(800), Some(11)),
            (Level::At(2500), Some(4)),
            (Level::At(25000), Some(1)),
            (Level::At(u16::MAX), Some(1)),
        ];
        for (level, want) in legacy_cases {
            assert_eq!(level_confidence(level), want, "legacy level {level:?}");
        }
        // Calibrated default (6000): scale-invariant across model cutoffs.
        let calibrated_cases = [
            (Level::At(0), Some(99)),
            (Level::At(188), Some(99)),
            (Level::At(750), Some(97)),
            (Level::At(1500), Some(94)),
            (Level::At(3000), Some(89)),
            (Level::At(6000), Some(80)),
            (Level::At(12000), Some(67)),
            (Level::At(24000), Some(50)),
            (Level::At(u16::MAX), Some(27)),
        ];
        for (level, want) in calibrated_cases {
            assert_eq!(
                level_confidence_for(level, Some(6000)),
                want,
                "v28 level {level:?}"
            );
        }
    }

    /// Confidence never rises as the level loosens, and every placed level
    /// reads within 1..=99.
    #[test]
    fn level_confidence_is_monotone_and_bounded() {
        let mut previous = u8::MAX;
        for n in 0..=u16::MAX {
            let got = level_confidence(Level::At(n)).expect("every placed level has a confidence");
            assert!((1..=99).contains(&got), "level {n} read {got}");
            assert!(got <= previous, "confidence rose at level {n}");
            previous = got;
        }
    }

    /// A clean clearing lands just past the suspicious band, as far past it as
    /// ML's own level, so ML's order survives: at `-l 25` the band ends at L800.
    #[test]
    fn cleared_level_lands_past_the_band_by_ml_level() {
        use crate::model::verdict_for_level;
        for (ml, want) in [
            (Level::At(0), 801),
            (Level::At(12), 813),
            (Level::At(25), 826),
            (Level::At(500), 1301),
            (Level::At(2500), 3301),
            (Level::Clean, 801),
        ] {
            let got = cleared_level(ml, Some(25), 25_000, None);
            assert_eq!(got, Level::At(want), "{ml}");
            assert_eq!(verdict_for_level(want, 25, 25_000), Classification::Benign);
        }
        // A tighter deploy measures from the reference band too, so a default
        // reader decodes it as benign as well.
        assert_eq!(
            cleared_level(Level::At(5), Some(5), 25_000, None),
            Level::At(806)
        );
        // Clamped to the grid; no room past the band, or no grid, is Clean.
        assert_eq!(
            cleared_level(Level::At(20_000), Some(200), 25_000, None),
            Level::At(25_000)
        );
        assert_eq!(
            cleared_level(Level::At(0), Some(800), 25_000, None),
            Level::Clean
        );
        assert_eq!(
            cleared_level(Level::At(3), None, 25_000, None),
            Level::Clean
        );
    }

    /// A cleared hostile is placed by depth; an L0, which has none, a quarter
    /// of the way in.
    #[test]
    fn softened_level_places_an_l0_a_quarter_in() {
        assert_eq!(
            softened_level(Level::At(0), Some(25), 25_000, None),
            Level::At(61)
        );
        assert_eq!(
            softened_level(Level::At(1), Some(25), 25_000, None),
            Level::At(30)
        );
        assert_eq!(
            softened_level(Level::At(12), Some(25), 25_000, None),
            Level::At(135)
        );
        assert_eq!(
            softened_level(Level::Clean, Some(25), 25_000, None),
            Level::At(144)
        );
        assert_eq!(
            softened_level(Level::At(0), None, 25_000, None),
            Level::Manual
        );
    }

    #[test]
    fn interpreted_level_places_a_verdict_inside_its_band() {
        use crate::model::{DEFAULT_SEVERITY_LEVEL, suspicious_ceiling, verdict_for_level};
        use Classification::{Benign, Hostile, Suspicious};

        let grid_max = 30_000;
        let at = |level: Level| match level {
            Level::At(n) => n,
            other => panic!("expected a placed level, got {other:?}"),
        };
        // Deploys whose band holds the reference placements; a deploy far
        // looser than the recommendation is checked below.
        for deploy in [0_u16, 4, 5, 25, 50, 100] {
            let ceiling = suspicious_ceiling(deploy, grid_max);
            // Escalation to hostile lands on the active deploy level: the loosest
            // rung still inside the hostile budget.
            assert_eq!(
                interpreted_level(Some(deploy), grid_max, None, Hostile, true),
                Level::At(deploy)
            );

            // Suspicious lands *within* the band, not on its weakest rung, so two
            // interpreted verdicts of differing strength do not collapse onto
            // one number.
            let alone = at(interpreted_level(
                Some(deploy),
                grid_max,
                None,
                Suspicious,
                false,
            ));
            let corroborated = at(interpreted_level(
                Some(deploy),
                grid_max,
                None,
                Suspicious,
                true,
            ));
            assert!(
                deploy < corroborated && corroborated < alone && alone < ceiling,
                "deploy {deploy}: expected deploy < {corroborated} < {alone} < {ceiling}",
            );

            // The round trip is the load-bearing part: whatever level we synthesize,
            // the model's own classifier must read it back as the class we lifted
            // the sample to, or a `lvl`-only consumer (hopper) sees a different
            // verdict than we published.
            for lvl in [deploy, alone, corroborated] {
                assert_ne!(
                    verdict_for_level(lvl, deploy, grid_max),
                    Benign,
                    "deploy {deploy}: level {lvl} read back as benign",
                );
            }
            assert_eq!(verdict_for_level(alone, deploy, grid_max), Suspicious);
            assert_eq!(
                verdict_for_level(corroborated, deploy, grid_max),
                Suspicious
            );
            // Portability: a placed level is decoded by readers at their own
            // level, usually the default. Whatever deploy wrote it, it must
            // still read as suspicious there, not hostile and not benign.
            for lvl in [alone, corroborated] {
                assert_eq!(
                    verdict_for_level(lvl, DEFAULT_SEVERITY_LEVEL, grid_max),
                    Suspicious,
                    "deploy {deploy}: level {lvl} misreads at the default level",
                );
            }
        }
        // Placement does not move with the deploy level while the band holds it.
        assert_eq!(
            interpreted_level(Some(0), grid_max, None, Suspicious, false),
            interpreted_level(Some(50), grid_max, None, Suspicious, false),
        );
        assert_eq!(
            interpreted_level(Some(25), grid_max, None, Suspicious, false),
            Level::At(144)
        );
        assert_eq!(
            interpreted_level(Some(25), grid_max, None, Suspicious, true),
            Level::At(61)
        );
        // A deploy at 10× the recommendation sits above every reference
        // placement, so both land just past its own hostile line — still
        // suspicious to it and to a reader at the recommendation.
        for corroborated in [false, true] {
            let placed = interpreted_level(Some(250), grid_max, None, Suspicious, corroborated);
            assert_eq!(placed, Level::At(251));
            assert_eq!(verdict_for_level(251, 250, grid_max), Suspicious);
            assert_eq!(
                verdict_for_level(251, DEFAULT_SEVERITY_LEVEL, grid_max),
                Suspicious
            );
        }
        // Measured from the bundle's own recommendation, not the shipped 25:
        // at a cutoff of 3000 the middle of its band, not its bottom edge.
        assert_eq!(
            interpreted_level(Some(3000), 32_767, Some(3000), Suspicious, false),
            Level::At(9916)
        );
        // A grid tighter than the ceiling keeps the placement inside it.
        let tight = at(interpreted_level(Some(25), 2_000, None, Suspicious, false));
        assert!(tight <= suspicious_ceiling(25, 2_000) && tight > 25);
        // A deploy level at or above the ceiling leaves no band to place within.
        assert_eq!(
            interpreted_level(Some(grid_max), grid_max, None, Suspicious, false),
            Level::At(grid_max)
        );
        // Benign is the clean marker regardless of grid (even in manual mode).
        assert_eq!(
            interpreted_level(Some(25), grid_max, None, Benign, false),
            Level::Clean
        );
        assert_eq!(
            interpreted_level(None, 0, None, Benign, false),
            Level::Clean
        );
        // Manual-threshold mode (no grid): no synthetic hostile/suspicious level.
        assert_eq!(
            interpreted_level(None, 0, None, Hostile, true),
            Level::Manual
        );
        assert_eq!(
            interpreted_level(None, 0, None, Suspicious, false),
            Level::Manual
        );
    }

    fn floor(class: Classification, confidence: f32) -> FloorDecision {
        FloorDecision {
            class,
            confidence,
            level: Level::At(50),
            arm: FloorArm::Crit5,
            hostile: 2,
            suspicious: 1,
            families: 3,
            model: benign(),
        }
    }

    fn member(
        id: u64,
        class: Classification,
        prob: f32,
        fired: Option<FloorDecision>,
    ) -> EmbeddedFile {
        EmbeddedFile {
            id,
            sha256: String::new(),
            path: format!("member-{id}"),
            file_type: "js".to_string(),
            classification: class,
            probability: prob,
            threshold: 0.5,
            level: Level::At(25),
            model_scores: Vec::new(),
            skipped_models: Vec::new(),
            formula: String::new(),
            top_findings: Vec::new(),
            floor: fired,
        }
    }

    fn evals(members: Vec<EmbeddedFile>) -> MemberEvals {
        members.into_iter().map(|m| (m.id, m)).collect()
    }

    #[test]
    fn a_floored_member_contributes_the_models_own_reading() {
        // The member's stored verdict is hostile, but the floor put it there:
        // a caller reporting the model separately gets the model's reading of
        // that member, never the floor's work as if the model had done it.
        let table = evals(vec![member(
            1,
            Classification::Hostile,
            0.98,
            Some(floor(Classification::Hostile, 0.98)),
        )]);
        assert_eq!(
            worst_member(table.values()).map(|d| d.class),
            Some(Classification::Hostile)
        );
        assert_eq!(
            worst_member_model(table.values()).map(|d| d.class),
            Some(Classification::Benign),
            "the model graded the floored member benign"
        );
    }

    #[test]
    fn an_unfloored_member_is_the_models_own_reading() {
        let table = evals(vec![member(1, Classification::Hostile, 0.98, None)]);
        assert_eq!(
            worst_member_model(table.values()).map(|d| d.class),
            Some(Classification::Hostile)
        );
    }

    #[test]
    fn the_model_is_read_across_members_the_floor_left_alone() {
        let table = evals(vec![
            member(
                1,
                Classification::Hostile,
                0.99,
                Some(floor(Classification::Hostile, 0.99)),
            ),
            member(2, Classification::Suspicious, 0.70, None),
            member(3, Classification::Benign, 0.01, None),
        ]);
        // The verdict comes from the floored member; the model's own worst
        // reading is the suspicious one it reached unaided.
        assert_eq!(
            worst_member(table.values()).map(|d| d.class),
            Some(Classification::Hostile)
        );
        assert_eq!(
            worst_member_model(table.values()).map(|d| d.class),
            Some(Classification::Suspicious)
        );
    }

    #[test]
    fn the_gravest_firing_wins_and_corroboration_breaks_a_tie() {
        let table = evals(vec![
            member(
                1,
                Classification::Suspicious,
                0.80,
                Some(floor(Classification::Suspicious, 0.80)),
            ),
            member(
                2,
                Classification::Hostile,
                0.90,
                Some(floor(Classification::Hostile, 0.90)),
            ),
            member(
                3,
                Classification::Hostile,
                0.95,
                Some(floor(Classification::Hostile, 0.95)),
            ),
        ]);
        let worst = worst_member_floor(table.values()).expect("three members fired");
        assert_eq!(worst.class, Classification::Hostile);
        assert_eq!(worst.confidence, 0.95);
    }

    #[test]
    fn no_firing_anywhere_reports_nothing_rather_than_benign() {
        // The floor has no way to say benign, so its absence must stay absent.
        let table = evals(vec![member(1, Classification::Benign, 0.01, None)]);
        assert!(worst_member_floor(table.values()).is_none());
    }

    #[test]
    fn worse_of_is_commutative_over_firings() {
        let cases = [
            floor(Classification::Suspicious, 0.80),
            floor(Classification::Suspicious, 0.95),
            floor(Classification::Hostile, 0.80),
            floor(Classification::Hostile, 0.95),
        ];
        for a in cases {
            for b in cases {
                assert_eq!(
                    a.worse_of(b),
                    b.worse_of(a),
                    "a summary must not depend on member ordering"
                );
            }
        }
    }
}
