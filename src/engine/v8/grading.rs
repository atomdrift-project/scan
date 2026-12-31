//! Grade the current artifact by steering its base level upward with
//! corroborating jurors. Never use the old release or the CLI's combined
//! change verdict as another vote. See docs/grading.md.

use super::{Juror, UploadDoc, opinion};
use crate::engine::verdict::decision_outranks;
use crate::interpret::Graded;
use crate::model::{Classification, Decision, Level, Model, suspicious_ceiling};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Upward odds multipliers for corroborating jurors.
///
/// Dividing `fires_at` by `k` multiplies the implied odds `4 * Ld / L` by `k`.
/// `Level::Clean` is anchored at `suspicious_ceiling` (`32 * Ld`), so no single
/// juror can solo-block from `Clean`, while two independent hostile jurors
/// (`>= 36x`) can.
const DRIFT_TRAITS_S: u32 = 2;
const DRIFT_TRAITS_H: u32 = 6;
const DRIFT_HEURISTIC_S: u32 = 2;
const DRIFT_HEURISTIC_H: u32 = 6;
const DRIFT_LLM_S: u32 = 2;
const DRIFT_LLM_H: u32 = 6;
const DRIFT_ML_S: u32 = 2;
const DRIFT_ML_H: u32 = 6;
const CLAMAV_S: u32 = 2;
const CLAMAV_H: u32 = 8;
const FLOOR_CORROBORATE: u32 = 2;
const MANUAL_BLOCK_FACTOR: u32 = 32;

/// Keep the ordinary reading intact. Deferred file LLM passes must blend
/// against it even after the first comparison was posted to Hopper.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Panel {
    // Both None means no comparison. A benign comparison still activates grading.
    #[serde(default)]
    traits: Option<Classification>,
    // Before the two votes were split, `rules` held the stronger of them and
    // was written as `drift_heuristic`.
    #[serde(alias = "rules")]
    heuristic: Option<Classification>,
    pub(super) clamav: Option<Classification>,
    llm: Option<Classification>,
    #[serde(default)]
    llm_uncorroborated: bool,
    #[serde(default)]
    ml: Option<Classification>,
    grid_max: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) enum FileVote {
    Eligible(Classification),
    // Standalone scans can still escalate on an opaque read. For the jury
    // restore the file reading from before that pass, including attribution.
    Excluded(Decision, Juror, Option<String>),
}

impl UploadDoc {
    pub(in crate::engine) fn remember_file_vote(&mut self, graded: &Graded) {
        if let Some(j) = self.files.first().and_then(|f| f.judged.as_ref()) {
            self.file_vote = Some(if graded.readable && !graded.analyzer_directed {
                FileVote::Eligible(graded.grade.classification())
            } else {
                FileVote::Excluded(j.verdict, j.by, j.verdict_in.clone())
            });
        }
    }

    /// Record what cleave's diff rules and the built-in heuristic each say of
    /// one comparison. A fresh pair replaces its previous votes even if some
    /// judges abstain.
    pub(crate) fn record_diff_rules(
        &mut self,
        model: &Model,
        (traits, mut traits_object): (Classification, Value),
        (heuristic, mut heuristic_object): (Classification, Value),
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.level == model.active_level(),
            "drift sensitivity differs from scan"
        );
        traits_object["class"] = traits.as_str().into();
        heuristic_object["class"] = heuristic.as_str().into();
        let opinions = [
            (Juror::DriftTraits, opinion(traits_object)?),
            (Juror::DriftHeuristic, opinion(heuristic_object)?),
        ];
        self.drift.clear();
        self.drift.extend(opinions);
        self.panel.traits = Some(traits);
        self.panel.heuristic = Some(heuristic);
        self.panel.llm = None;
        self.panel.llm_uncorroborated = false;
        self.panel.ml = None;
        Ok(())
    }

    pub(crate) fn record_diff_llm(
        &mut self,
        class: Classification,
        corroborated: bool,
        object: Value,
    ) -> anyhow::Result<()> {
        self.record_diff_opinion(Juror::DriftLlm, class, object)?;
        self.panel.llm = Some(class);
        self.panel.llm_uncorroborated = !corroborated;
        Ok(())
    }

    pub(crate) fn record_diff_ml(
        &mut self,
        class: Classification,
        object: Value,
    ) -> anyhow::Result<()> {
        self.record_diff_opinion(Juror::DriftMl, class, object)?;
        self.panel.ml = Some(class);
        Ok(())
    }

    fn record_diff_opinion(
        &mut self,
        juror: Juror,
        class: Classification,
        mut object: Value,
    ) -> anyhow::Result<()> {
        // The rule votes are recorded first, and name the comparison.
        let Some((Juror::DriftTraits | Juror::DriftHeuristic, raw)) =
            self.drift.first().filter(|_| self.panel.compared())
        else {
            anyhow::bail!("missing drift rules for comparison");
        };
        let rules: Value = serde_json::from_str(raw.get())?;
        anyhow::ensure!(
            ["base", "patch"]
                .iter()
                .all(|key| rules[*key].is_string() && object[*key] == rules[*key]),
            "drift opinions describe different comparisons"
        );
        object["class"] = class.as_str().into();
        let raw = opinion(object)?;
        self.drift.retain(|(existing, _)| *existing != juror);
        self.drift.push((juror, raw));
        Ok(())
    }

    pub(crate) fn artifact_verdict(&self) -> Option<(Decision, Juror, Option<&str>)> {
        let j = self.files.first()?.judged.as_ref()?;
        let ordinary = (j.verdict, j.by, j.verdict_in.as_deref());
        if !self.panel.active() {
            return Some(ordinary);
        }
        let (file, vote) = match &self.file_vote {
            Some(FileVote::Eligible(class)) => (ordinary, Some(*class)),
            Some(FileVote::Excluded(d, by, within)) => ((*d, *by, within.as_deref()), None),
            None => (ordinary, None),
        };
        let Some((class, level, by)) =
            self.panel
                .placement(self.level, file.0, j.ml, j.floor.map(|f| f.class), vote)
        else {
            return Some(file);
        };
        let candidate = Decision {
            class,
            level,
            ..file.0
        };
        Some(if decision_outranks(&candidate, &file.0) {
            (candidate, by, None)
        } else {
            file
        })
    }

    /// The recorded drift votes, and the strongest one's reason, if any.
    pub(crate) fn drift_opinions(&self) -> DriftOpinions {
        let Panel {
            traits,
            heuristic,
            llm,
            ml,
            ..
        } = self.panel;
        let mut votes = [
            (llm, Juror::DriftLlm),
            (traits, Juror::DriftTraits),
            (heuristic, Juror::DriftHeuristic),
        ];
        // Stable, so a tie keeps the order above.
        votes.sort_by_key(|&(class, _)| std::cmp::Reverse(class));
        let reason = votes
            .into_iter()
            .filter(|&(class, _)| class.is_some_and(|c| c != Classification::Benign))
            .find_map(|(_, juror)| {
                let (_, raw) = self.drift.iter().find(|(j, _)| *j == juror)?;
                let object: Value = serde_json::from_str(raw.get()).ok()?;
                let reason = object.get("reason")?.as_str()?;
                (!reason.is_empty()).then(|| reason.to_owned())
            });
        DriftOpinions {
            traits,
            heuristic,
            ml,
            llm,
            reason,
        }
    }
}

/// What each drift juror said of one comparison ([`UploadDoc::drift_opinions`]).
pub(crate) struct DriftOpinions {
    pub(crate) traits: Option<Classification>,
    pub(crate) heuristic: Option<Classification>,
    pub(crate) ml: Option<Classification>,
    pub(crate) llm: Option<Classification>,
    pub(crate) reason: Option<String>,
}

impl Panel {
    pub(super) fn new(grid_max: u16) -> Self {
        Self {
            traits: None,
            heuristic: None,
            llm: None,
            llm_uncorroborated: false,
            ml: None,
            clamav: None,
            grid_max,
        }
    }

    pub(super) fn active(&self) -> bool {
        self.compared() || self.clamav.is_some()
    }

    /// Whether a comparison's rule votes were recorded.
    const fn compared(&self) -> bool {
        self.traits.is_some() || self.heuristic.is_some()
    }

    pub(super) fn clear_drift(&mut self) {
        self.traits = None;
        self.heuristic = None;
        self.llm = None;
        self.llm_uncorroborated = false;
        self.ml = None;
    }

    /// Steer `base` upward using independent corroborating jurors.
    /// Lower levels are stronger within each band.
    fn placement(
        &self,
        active: Option<u16>,
        base: Decision,
        ml: Decision,
        floor: Option<Classification>,
        file_llm: Option<Classification>,
    ) -> Option<(Classification, Level, Juror)> {
        use Classification::{Benign, Hostile, Suspicious};
        let floor = floor.unwrap_or(Benign);
        let file_llm = file_llm.unwrap_or(Benign);
        let diff_llm = self.llm.unwrap_or(Benign);
        let diff_llm_hostile = diff_llm == Hostile && !self.llm_uncorroborated;
        let diff_ml = self.ml.unwrap_or(Benign);
        let traits = self.traits.unwrap_or(Benign);
        let heuristic = self.heuristic.unwrap_or(Benign);
        let clamav = self.clamav.unwrap_or(Benign);

        let traits_k = match traits {
            Hostile => DRIFT_TRAITS_H,
            Suspicious => DRIFT_TRAITS_S,
            Benign => 1,
        };
        let heuristic_k = match heuristic {
            Hostile => DRIFT_HEURISTIC_H,
            Suspicious => DRIFT_HEURISTIC_S,
            Benign => 1,
        };
        let clamav_k = match clamav {
            Hostile => CLAMAV_H,
            Suspicious => CLAMAV_S,
            Benign => 1,
        };
        // Both interpreters read publisher-controlled text: if file_llm already
        // escalated `base`, only apply any incremental strength from diff_llm.
        let diff_llm_k = match (file_llm, diff_llm_hostile) {
            (Suspicious, true) => DRIFT_LLM_H / DRIFT_LLM_S,
            (Benign, true) => DRIFT_LLM_H,
            (Benign, false) if diff_llm != Benign => DRIFT_LLM_S,
            _ => 1,
        };
        // Both models score the artifact's bytes: if whole-artifact `ml` already
        // reached `drift_ml`'s class, add nothing; only apply the incremental
        // lift when isolating changed members unmasked a stronger class.
        let diff_ml_k = match (ml.class, diff_ml) {
            (Benign, Hostile) => DRIFT_ML_H,
            (Suspicious, Hostile) => DRIFT_ML_H / DRIFT_ML_S,
            (Benign, Suspicious) => DRIFT_ML_S,
            _ => 1,
        };
        let panel_alarm = [traits_k, heuristic_k, diff_llm_k, diff_ml_k, clamav_k]
            .into_iter()
            .any(|k| k > 1);
        // Avoid double-counting `floor` when it already lifted `base`.
        let floor_k = match floor {
            Hostile if ml.class == Hostile => FLOOR_CORROBORATE,
            Suspicious if base.class == Benign && panel_alarm => FLOOR_CORROBORATE,
            _ => 1,
        };

        let combined = traits_k * heuristic_k * diff_llm_k * diff_ml_k * clamav_k * floor_k;
        if combined <= 1 {
            return None;
        }
        let by = [
            (floor_k, Juror::Floor),
            (diff_ml_k, Juror::DriftMl),
            (diff_llm_k, Juror::DriftLlm),
            (heuristic_k, Juror::DriftHeuristic),
            // On a tie the diff rule is named, since it cites a trait.
            (traits_k, Juror::DriftTraits),
            (clamav_k, Juror::Clamav),
        ]
        .into_iter()
        .max_by_key(|&(k, _)| k)
        .map(|(_, juror)| juror)?;

        let any_hostile = base.class == Hostile
            || file_llm == Hostile
            || traits == Hostile
            || heuristic == Hostile
            || diff_llm_hostile
            || diff_ml == Hostile
            || clamav == Hostile
            || floor == Hostile;

        let (cut, ceiling, base_level) = match (active, base.level) {
            (Some(cut), Level::At(n)) => {
                let ceiling = suspicious_ceiling(cut, self.grid_max);
                (cut, ceiling, u32::from(n.min(ceiling)))
            }
            (Some(cut), Level::Clean) => {
                let ceiling = suspicious_ceiling(cut, self.grid_max);
                (cut, ceiling, u32::from(ceiling))
            }
            (None, _) | (_, Level::Manual) => {
                let class = if base.class == Hostile
                    || (any_hostile
                        && (base.class == Suspicious || combined >= MANUAL_BLOCK_FACTOR))
                {
                    Hostile
                } else {
                    Suspicious
                };
                return Some((class, Level::Manual, by));
            }
        };
        let mut raw = base_level / combined;
        if !any_hostile {
            raw = raw.max(u32::from(cut.saturating_add(1)));
        }
        let level = u16::try_from(raw)
            .unwrap_or(self.grid_max)
            .min(self.grid_max);
        let class = if any_hostile && level <= cut {
            Hostile
        } else if level <= ceiling {
            Suspicious
        } else {
            Benign
        };
        Some((class, Level::At(level), by))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use Classification::{Benign as B, Hostile as H, Suspicious as S};
    use Level::{At, Clean, Manual};

    fn comparison(heuristic: Classification, llm: Option<Classification>) -> Panel {
        Panel {
            traits: Some(B),
            heuristic: Some(heuristic),
            clamav: None,
            llm,
            llm_uncorroborated: false,
            ml: None,
            grid_max: 32767,
        }
    }

    fn ml(class: Classification, level: Level) -> Decision {
        Decision {
            class,
            level,
            probability: 0.95,
            threshold: 0.9,
        }
    }

    #[test]
    fn steering_scales_from_base_level_and_never_lets_s_only_block() {
        // Lone high-confidence ML H survives untouched when drift is benign.
        assert_eq!(
            comparison(B, None).placement(Some(207), ml(H, At(10)), ml(H, At(10)), None, None),
            None
        );
        // ML H + floor H corroboration halves the level (num2words).
        assert_eq!(
            comparison(B, None).placement(Some(207), ml(H, At(94)), ml(H, At(94)), Some(H), None),
            Some((H, At(47), Juror::Floor))
        );
        // Borderline ML S + drift H crosses into strong H (node-ipc).
        assert_eq!(
            comparison(H, None).placement(Some(207), ml(S, At(257)), ml(S, At(257)), None, None),
            Some((H, At(42), Juror::DriftHeuristic))
        );
        // Mid ML S + drift LLM H crosses into H; weak ML S stays high S.
        assert_eq!(
            comparison(B, Some(H)).placement(
                Some(207),
                ml(S, At(1000)),
                ml(S, At(1000)),
                None,
                None
            ),
            Some((H, At(166), Juror::DriftLlm))
        );
        assert_eq!(
            comparison(B, Some(H)).placement(
                Some(207),
                ml(S, At(3000)),
                ml(S, At(3000)),
                None,
                None
            ),
            Some((S, At(500), Juror::DriftLlm))
        );
        // Clean + lone H lands in S; Clean + two independent H crosses into H.
        assert_eq!(
            comparison(H, None).placement(Some(207), ml(B, Clean), ml(B, Clean), None, None),
            Some((S, At(1104), Juror::DriftHeuristic))
        );
        assert_eq!(
            comparison(H, Some(H)).placement(Some(207), ml(B, Clean), ml(B, Clean), None, None),
            Some((H, At(184), Juror::DriftHeuristic))
        );
        // S-only jurors tighten within S but never cross the hostile cutoff.
        assert_eq!(
            comparison(S, None).placement(Some(207), ml(S, At(310)), ml(S, At(310)), None, None),
            Some((S, At(208), Juror::DriftHeuristic))
        );
        assert_eq!(
            comparison(S, Some(S)).placement(Some(207), ml(B, Clean), ml(B, Clean), None, None),
            Some((S, At(1656), Juror::DriftHeuristic))
        );
    }

    #[test]
    fn diff_rules_and_the_heuristic_each_steer() {
        let place = |traits, heuristic, base| {
            let mut panel = comparison(heuristic, None);
            panel.traits = Some(traits);
            panel.placement(Some(207), base, base, None, None)
        };
        let clean = ml(B, Clean);
        // Either alone has the weight the merged vote had.
        assert_eq!(place(H, B, clean), Some((S, At(1104), Juror::DriftTraits)));
        assert_eq!(
            place(B, H, clean),
            Some((S, At(1104), Juror::DriftHeuristic))
        );
        // Together they multiply, and the rule is named on a tie.
        assert_eq!(place(H, H, clean), Some((H, At(184), Juror::DriftTraits)));
        assert_eq!(
            place(S, H, clean),
            Some((S, At(552), Juror::DriftHeuristic))
        );
        // Two S votes never cross into hostile.
        assert_eq!(place(S, S, clean), Some((S, At(1656), Juror::DriftTraits)));
        assert_eq!(
            place(S, S, ml(S, At(310))),
            Some((S, At(208), Juror::DriftTraits))
        );
        assert_eq!(place(B, B, clean), None);
    }

    #[test]
    fn a_panel_saved_before_the_split_keeps_its_merged_vote() {
        let saved = serde_json::json!({
            "rules": H, "clamav": null, "llm": null, "grid_max": 32767
        });
        let panel: Panel = serde_json::from_value(saved).expect("older panel");
        assert_eq!((panel.traits, panel.heuristic), (None, Some(H)));
        assert_eq!(
            panel.placement(Some(207), ml(B, Clean), ml(B, Clean), None, None),
            Some((S, At(1104), Juror::DriftHeuristic))
        );
    }

    #[test]
    fn llm_votes_do_not_stack_for_injection_resistance() {
        // file_llm=H already lifted Clean to S(1174); diff_llm=H adds nothing.
        assert_eq!(
            comparison(B, Some(H)).placement(
                Some(207),
                ml(S, At(1174)),
                ml(B, Clean),
                None,
                Some(H)
            ),
            None
        );
        // file_llm=S lifted Clean to S(1174); diff_llm=H adds only 3x (stays S).
        assert_eq!(
            comparison(B, Some(H)).placement(
                Some(207),
                ml(S, At(1174)),
                ml(B, Clean),
                None,
                Some(S)
            ),
            Some((S, At(391), Juror::DriftLlm))
        );
    }

    #[test]
    fn drift_ml_steers_incrementally_without_double_counting_file_ml() {
        let with_ml =
            |rules: Classification, llm: Option<Classification>, diff_ml: Classification| {
                let mut panel = comparison(rules, llm);
                panel.ml = Some(diff_ml);
                panel
            };
        // Whole-artifact ML already H: drift_ml=H adds nothing (no double-counting).
        assert_eq!(
            with_ml(B, None, H).placement(Some(207), ml(H, At(50)), ml(H, At(50)), None, None),
            None
        );
        // Whole-artifact ML already S: drift_ml=S adds nothing; drift_ml=H adds 3x.
        assert_eq!(
            with_ml(B, None, S).placement(Some(207), ml(S, At(600)), ml(S, At(600)), None, None),
            None
        );
        assert_eq!(
            with_ml(B, None, H).placement(Some(207), ml(S, At(600)), ml(S, At(600)), None, None),
            Some((H, At(200), Juror::DriftMl))
        );
        // Clean base + lone drift_ml=H lands in S (never solo-blocks).
        assert_eq!(
            with_ml(B, None, H).placement(Some(207), ml(B, Clean), ml(B, Clean), None, None),
            Some((S, At(1104), Juror::DriftMl))
        );
        // Clean base + drift_ml=H corroborated by floor(S) + drift_heuristic(S) + drift_llm(S) crosses into H.
        assert_eq!(
            with_ml(S, Some(S), H).placement(Some(207), ml(B, Clean), ml(B, Clean), Some(S), None),
            Some((H, At(138), Juror::DriftMl))
        );
    }

    #[test]
    fn missing_votes_manual_mode_and_nondefault_sensitivity() {
        let lone = comparison(H, None);
        assert_eq!(
            lone.placement(None, ml(B, Manual), ml(B, Manual), None, None),
            Some((S, Manual, Juror::DriftHeuristic))
        );
        assert_eq!(
            lone.placement(None, ml(S, Manual), ml(S, Manual), None, None),
            Some((H, Manual, Juror::DriftHeuristic))
        );
        assert_eq!(
            comparison(H, Some(H)).placement(None, ml(B, Manual), ml(B, Manual), None, None),
            Some((H, Manual, Juror::DriftHeuristic))
        );
        assert_eq!(
            lone.placement(Some(0), ml(H, At(0)), ml(H, At(0)), None, None),
            Some((H, At(0), Juror::DriftHeuristic))
        );
        assert_eq!(
            lone.placement(Some(21), ml(S, At(310)), ml(S, At(310)), None, None),
            Some((S, At(51), Juror::DriftHeuristic))
        );
        assert_eq!(
            lone.placement(Some(600), ml(B, Clean), ml(B, Clean), None, None),
            Some((S, At(3200), Juror::DriftHeuristic))
        );
        assert_eq!(
            comparison(B, None).placement(Some(207), ml(B, Clean), ml(B, Clean), Some(S), None),
            None
        );
    }

    fn document(reading: Decision) -> UploadDoc {
        let sha = "f".repeat(64);
        let report = serde_json::from_value(serde_json::json!({
            "rev": "r1",
            "files": [{"id": 0, "path": "index.js", "type": "javascript", "sha": sha, "size": 123}]
        }))
        .expect("report");
        let mut doc = crate::engine::fixture_result(&sha, &report)
            .upload
            .expect("upload");
        let j = doc.files[0].judged.as_mut().expect("judged");
        j.ml = reading;
        j.verdict = reading;
        doc.level = Some(207);
        doc
    }

    #[test]
    fn clamav_and_drift_are_order_independent_and_share_the_same_bands() {
        use crate::engine::Scanner;
        use serde_json::json;
        for (class, signature, alone_level, combined_class, combined_level, combined_by) in [
            (
                "suspicious",
                "PUA.Win.Packer-1",
                3312,
                S,
                552,
                Juror::DriftLlm,
            ),
            ("hostile", "Win.Trojan.Agent-1", 828, H, 138, Juror::Clamav),
        ] {
            let mut doc = document(ml(B, Clean));
            doc.files[0].file_type = "pe".into();
            doc.panel = Panel::new(32767);
            let hit = json!({"class":class, "signature":signature});
            let stamp = json!({"base":"before", "patch":"change", "class":"benign"});
            let attach = |doc: &mut UploadDoc| {
                doc.panel.heuristic = Some(B);
                doc.drift.push((
                    Juror::DriftHeuristic,
                    opinion(stamp.clone()).expect("rules"),
                ));
                doc.record_diff_llm(H, true, stamp.clone())
                    .expect("verified grade");
            };
            let mut reverse = doc.clone();
            doc.set_scanner(Scanner::Clamav, hit.clone())
                .expect("scanner");
            assert_eq!(doc.verdict(), Some(ml(S, At(alone_level))));
            attach(&mut doc);
            attach(&mut reverse);
            reverse.set_scanner(Scanner::Clamav, hit).expect("scanner");
            assert_eq!(doc.artifact_verdict(), reverse.artifact_verdict());
            assert_eq!(
                doc.artifact_verdict(),
                Some((ml(combined_class, At(combined_level)), combined_by, None))
            );
            doc.set_scanner(Scanner::Clamav, json!({"outcome":"error"}))
                .expect("failure");
            assert_eq!(
                doc.artifact_verdict(),
                Some((ml(S, At(1104)), Juror::DriftLlm, None))
            );
        }
    }

    #[test]
    fn a_pe_vote_only_counts_once_and_obeys_the_active_grid() {
        use crate::engine::Scanner;
        let mut doc = document(ml(B, Clean));
        doc.files[0].file_type = "pe".into();
        doc.panel = Panel::new(320);
        doc.set_scanner(Scanner::Clamav, serde_json::json!({"class":"suspicious"}))
            .expect("scanner");
        assert_eq!(doc.verdict(), Some(ml(S, At(208))));
        doc.level = None;
        assert_eq!(doc.verdict(), Some(ml(S, Manual)));
        doc.decide(B, Clean, Juror::Ml);
        assert_eq!(doc.verdict(), Some(ml(B, Clean)));
    }

    #[test]
    fn deferred_vote_and_inline_vote_have_the_same_depth() {
        let mut doc = document(ml(H, At(41)));
        let mut inline = doc.clone();
        let apply = |doc: &mut UploadDoc| {
            doc.file_vote = Some(FileVote::Eligible(H));
            doc.blend(|d| {
                assert_eq!(d.level, At(41));
                d.level = At(20);
                true
            });
        };
        apply(&mut inline);
        inline.panel = comparison(H, Some(H));
        doc.panel = inline.panel.clone();
        // Before deferred file_llm: 41 / 36 = 1.
        assert_eq!(doc.verdict(), Some(ml(H, At(1))));
        let bytes = serde_json::to_vec(&doc).expect("save");
        let mut resumed: UploadDoc = serde_json::from_slice(&bytes).expect("resume");
        apply(&mut resumed);
        // After deferred file_llm (which lowered base to 20 and absorbs diff_llm): 20 / 6 = 3.
        assert_eq!(resumed.verdict(), inline.verdict());
        assert_eq!(resumed.verdict(), Some(ml(H, At(3))));
        assert_eq!(resumed.model_decision(), Some(ml(H, At(41))));
    }

    #[test]
    fn an_excluded_escalation_cannot_second_a_drift_vote() {
        use crate::interpret::{LlmGrade, MlVerdict};
        for (readable, analyzer_directed) in [(true, true), (false, false), (true, false)] {
            let mut doc = document(ml(B, Clean));
            doc.remember_file_vote(&Graded {
                grade: LlmGrade::Hostile,
                outcome: S,
                corroborated: false,
                suspicious_finding: false,
                readable,
                analyzer_directed,
                may_soften: false,
                blended: 0.7,
                interpretation: String::new(),
                model: String::new(),
                cached: false,
                before: MlVerdict {
                    class: B,
                    prob: 0.1,
                    lvl: Clean,
                },
            });
            doc.blend(|d| {
                *d = ml(S, At(1174));
                true
            });
            assert_eq!(doc.verdict(), Some(ml(S, At(1174))));
            doc.panel = comparison(B, None);
            let eligible = readable && !analyzer_directed;
            assert_eq!(
                doc.verdict(),
                Some(if eligible {
                    ml(S, At(1174))
                } else {
                    ml(B, Clean)
                })
            );
            doc.panel = comparison(H, None);
            assert_eq!(
                doc.verdict(),
                Some(if eligible {
                    ml(H, At(195))
                } else {
                    ml(S, At(1104))
                })
            );
        }
    }

    #[test]
    fn drift_judges_keep_their_classes_and_share_one_comparison() {
        let mut doc = document(ml(B, Clean));
        doc.panel = comparison(B, None);
        let stamp = serde_json::json!({"base":"before", "patch":"change"});
        doc.drift.push((
            Juror::DriftHeuristic,
            opinion(serde_json::json!({"base":"before", "patch":"change", "class":"benign"}))
                .expect("rules"),
        ));
        doc.record_diff_ml(B, stamp.clone()).expect("model");
        doc.record_diff_llm(H, false, stamp.clone())
            .expect("uncorroborated assessment");
        assert_eq!(doc.verdict(), Some(ml(S, At(3312))));
        doc.record_diff_llm(H, true, stamp)
            .expect("corroborated assessment");
        assert_eq!(doc.verdict(), Some(ml(S, At(1104))));
        assert_eq!(doc.drift.len(), 3);
        for (juror, object) in &doc.drift {
            let object: Value = serde_json::from_str(object.get()).expect("object");
            if *juror == Juror::DriftLlm {
                assert_eq!(object["class"], "hostile");
                assert!(object.get("grade").is_none());
            } else if *juror == Juror::DriftMl {
                assert_eq!(object["class"], "benign");
            }
        }
    }

    #[test]
    fn a_different_patch_or_baseline_cannot_second_an_opinion() {
        let mut doc = document(ml(B, Clean));
        doc.panel = comparison(H, None);
        let stamp = serde_json::json!({"base": "before", "patch": "change", "class":"hostile"});
        doc.drift.push((
            Juror::DriftHeuristic,
            opinion(stamp.clone()).expect("rules"),
        ));
        for key in ["base", "patch"] {
            let mut other = stamp.clone();
            other[key] = "different".into();
            assert!(doc.record_diff_llm(S, false, other).is_err());
            assert_eq!(doc.verdict(), Some(ml(S, At(1104))));
        }
        doc.record_diff_llm(H, true, stamp)
            .expect("matching opinion");
        assert_eq!(doc.verdict(), Some(ml(H, At(184))));
    }
}
