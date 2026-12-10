//! Continuous levels: one path coordinate per file, and one curve from it to
//! a real level (LEVEL_PLAN.md, "Continuous levels in logit space").
//!
//! Collimator's ladder writes the curve into `config.json` as `level_curve`,
//! and each filetype's two base decisions into `route_policies.json` as
//! `ladder_base`. A file's coordinate `t` is the largest log-odds shift of
//! the ladder path at which it is still flagged:
//!
//! - phase 1, the L0 decision shifted by `a`: `t = m0` when `m0 >= a_last`;
//! - phase 2, the L0..L25 sweep shifted by `b`, laid out below phase 1:
//!   `t = a_last - (a_max - min(m25, a_max))`.
//!
//! `m0` and `m25` are the file's margins against the two base decisions. The
//! knots map `t` to a level, linear in `log10(level)`, so every real level is
//! distinct and a file is flagged at `-l L` exactly when its level is at most
//! `L`. Collimator's `ladder.path_coordinate`, `ladder.level_of` and
//! `ladder.t_of` are the same arithmetic; change both together.

use anyhow::{Result, ensure};

use super::policy::{Deciding, LadderBase, RouteProbability, general_margin};

/// The `level_curve.schema` this reader implements.
pub(super) const SCHEMA: &str = "azoth.level_curve.v1";

/// `config.json`'s `level_curve` block. Fields Scan does not evaluate (the
/// fitted tail, saturation counts) are reporting and are ignored here.
#[derive(Debug, serde::Deserialize)]
pub(super) struct LevelCurveJson {
    schema: String,
    a_last: f64,
    a_max: f64,
    l0_t: f64,
    /// `[level, t]` pairs, levels ascending.
    knots: Vec<(f64, f64)>,
    fallback: FallbackJson,
}

/// Base log-odds cuts for filetypes without a route policy: the general
/// route's cut, applied to every route's score, at L0 and at the loosest level
/// up to L25. Null never fires.
#[derive(Debug, serde::Deserialize)]
struct FallbackJson {
    l0: Option<f64>,
    sweep: Option<f64>,
}

#[derive(Debug, Clone)]
pub(super) struct LevelCurve {
    pub(super) a_last: f64,
    a_max: f64,
    l0_t: f64,
    /// `log10(level)` per knot, ascending.
    log_levels: Vec<f64>,
    /// `t` per knot, descending.
    ts: Vec<f64>,
    /// `-t` per knot, ascending: the interpolation axis of [`Self::level_of`].
    neg_ts: Vec<f64>,
    pub(super) fallback_l0: Option<f64>,
    pub(super) fallback_sweep: Option<f64>,
}

impl LevelCurve {
    /// Validate and index a curve. A curve that is not strictly monotone
    /// would map one file to several levels, so it stops the load.
    pub(super) fn from_json(json: &LevelCurveJson) -> Result<Self> {
        ensure!(
            json.schema == SCHEMA,
            "level_curve schema {:?} is not {SCHEMA:?}; this Scan cannot read it",
            json.schema
        );
        ensure!(
            json.a_last.is_finite() && json.a_max.is_finite() && json.l0_t.is_finite(),
            "level_curve a_last, a_max and l0_t must be finite"
        );
        ensure!(
            json.knots.len() >= 2,
            "level_curve needs at least two knots"
        );
        ensure!(
            json.knots
                .iter()
                .all(|&(level, t)| level.is_finite() && level > 0.0 && t.is_finite()),
            "level_curve knots must be finite, with positive levels"
        );
        for (&(l1, t1), &(l2, t2)) in json.knots.iter().zip(&json.knots[1..]) {
            ensure!(
                l2 > l1,
                "level_curve knot levels must be strictly ascending"
            );
            ensure!(
                t2 < t1,
                "level_curve knot coordinates must be strictly descending"
            );
        }
        let (last_level, _) = json.knots[json.knots.len() - 1];
        // Tolerate older bundles whose knots extended to u16::MAX (65535);
        // `level_of` treats anything past MAX_FPR (32767) as unflagged.
        ensure!(
            last_level <= f64::from(u16::MAX),
            "level_curve knots end at L{last_level}, past L{}",
            u16::MAX
        );
        ensure!(
            json.l0_t >= json.knots[0].1,
            "level_curve l0_t must be at least as strict as the first knot"
        );
        for cut in [json.fallback.l0, json.fallback.sweep]
            .into_iter()
            .flatten()
        {
            ensure!(
                cut.is_finite(),
                "level_curve fallback cut {cut} is not finite log-odds"
            );
        }
        let ts: Vec<f64> = json.knots.iter().map(|&(_, t)| t).collect();
        Ok(Self {
            a_last: json.a_last,
            a_max: json.a_max,
            l0_t: json.l0_t,
            log_levels: json.knots.iter().map(|&(level, _)| level.log10()).collect(),
            neg_ts: ts.iter().map(|t| -t).collect(),
            ts,
            fallback_l0: json.fallback.l0,
            fallback_sweep: json.fallback.sweep,
        })
    }

    /// The file's position on the ladder path from its margins against the
    /// L0 decision (`m0`) and the L0..L25 sweep (`m25`).
    pub(super) fn path_coordinate(&self, m0: f64, m25: f64) -> f64 {
        if m0 >= self.a_last {
            m0
        } else {
            self.a_last - (self.a_max - m25.min(self.a_max))
        }
    }

    /// The smallest level that flags a file at `t`: 0 at or past `l0_t`, 1
    /// at or past the first knot, interpolated between knots, `None` (flagged
    /// at no level) past the last.
    pub(super) fn level_of(&self, t: f64) -> Option<f64> {
        if t.is_nan() {
            return None;
        }
        if t >= self.l0_t {
            return Some(0.0);
        }
        if t < self.ts[self.ts.len() - 1] {
            return None;
        }
        let level = 10f64.powf(interp(-t, &self.neg_ts, &self.log_levels));
        (level <= f64::from(super::MAX_FPR)).then_some(level)
    }

    /// The coordinate a level flags from (inverse of [`Self::level_of`]).
    pub(super) fn t_of(&self, level: f64) -> f64 {
        if level <= 0.0 {
            return self.l0_t;
        }
        interp(level.max(1.0).log10(), &self.log_levels, &self.ts)
    }

    /// Where a file sits: its coordinate, real level and deciding score, from
    /// its filetype's base decisions (the general fallback without them).
    /// `None` when it is flagged at no level.
    pub(super) fn locate(
        &self,
        base: Option<&LadderBase>,
        scores: &[RouteProbability],
    ) -> Option<CurvePoint> {
        let (d0, d25) = match base {
            Some(base) => (
                base.l0.as_ref().and_then(|s| s.margin(scores)),
                base.sweep.as_ref().and_then(|s| s.margin(scores)),
            ),
            None => (
                general_margin(self.fallback_l0, scores),
                general_margin(self.fallback_sweep, scores),
            ),
        };
        let m0 = d0.map_or(f64::NEG_INFINITY, |d| d.margin);
        let m25 = d25.map_or(f64::NEG_INFINITY, |d| d.margin);
        let t = self.path_coordinate(m0, m25);
        let deciding = if m0 >= self.a_last { d0 } else { d25 }?;
        Some(CurvePoint {
            t,
            level: self.level_of(t)?,
            deciding,
        })
    }

    /// The loosest level on the curve, as a marker: caps the suspicious band.
    pub(super) fn max_level(&self) -> u16 {
        marker(10f64.powf(self.log_levels[self.log_levels.len() - 1]))
    }
}

/// A file's place on the curve.
#[derive(Debug, Clone, Copy)]
pub(super) struct CurvePoint {
    pub(super) t: f64,
    pub(super) level: f64,
    pub(super) deciding: Deciding,
}

/// A real level's integer marker: its ceiling, so `marker(level) <= L`
/// exactly when `level <= L` for an integer `L`.
pub(super) fn marker(level: f64) -> u16 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 0..=MAX_FPR first"
    )]
    let marker = level.ceil().clamp(0.0, f64::from(super::MAX_FPR)) as u16;
    marker
}

/// Piecewise-linear interpolation of `fp` over ascending `xp`, clamped at
/// both ends: numpy's `interp`, which collimator uses.
fn interp(x: f64, xp: &[f64], fp: &[f64]) -> f64 {
    let n = xp.len();
    if x <= xp[0] {
        return fp[0];
    }
    if x >= xp[n - 1] {
        return fp[n - 1];
    }
    let j = xp.partition_point(|&v| v <= x) - 1;
    let slope = (fp[j + 1] - fp[j]) / (xp[j + 1] - xp[j]);
    // Unfused, as numpy computes it, so the two agree to the last bit.
    slope * (x - xp[j]) + fp[j]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn curve() -> LevelCurve {
        let json = serde_json::from_str(
            r#"{"schema": "azoth.level_curve.v1", "a_last": 0.0, "a_max": 8.0, "l0_t": 9.0,
                "knots": [[1.0, 8.0], [10.0, 5.0], [100.0, 2.0], [1000.0, -1.0]],
                "fallback": {"l0": 9.21, "sweep": null}, "tail": {"u": 1.0}}"#,
        )
        .expect("curve json");
        LevelCurve::from_json(&json).expect("valid curve")
    }

    #[test]
    fn levels_follow_the_knots_and_invert() {
        let c = curve();
        assert_eq!(c.level_of(9.5), Some(0.0));
        assert_eq!(c.level_of(8.5), Some(1.0));
        assert!((c.level_of(5.0).expect("on curve") - 10.0).abs() < 1e-9);
        assert_eq!(c.level_of(-1.5), None);
        assert_eq!(c.level_of(f64::NAN), None);
        for level in [1.0, 3.0, 10.0, 11.0, 12.0, 640.0] {
            let back = c.level_of(c.t_of(level)).expect("on curve");
            assert!((back - level).abs() < 1e-9 * level, "{level} -> {back}");
        }
        // Neighbouring integer levels are distinct cuts.
        assert!(c.t_of(10.0) > c.t_of(11.0) && c.t_of(11.0) > c.t_of(12.0));
    }

    #[test]
    fn path_coordinate_lays_phase_two_below_phase_one() {
        let c = curve();
        assert_eq!(c.path_coordinate(3.0, 9.0), 3.0);
        assert_eq!(c.path_coordinate(-1.0, 2.0), -6.0);
        assert_eq!(c.path_coordinate(-1.0, 20.0), 0.0);
        assert_eq!(
            c.path_coordinate(f64::NEG_INFINITY, f64::NEG_INFINITY),
            f64::NEG_INFINITY
        );
    }

    #[test]
    fn markers_are_ceilings() {
        assert_eq!(marker(0.0), 0);
        assert_eq!(marker(10.0), 10);
        assert_eq!(marker(10.2), 11);
        assert_eq!(marker(1e9), crate::model::MAX_FPR);
        assert_eq!(curve().max_level(), 1000);
    }

    #[test]
    fn a_malformed_curve_is_refused() {
        for (json, why) in [
            (r#""schema": "azoth.level_curve.v2""#, "schema"),
            (r#""knots": [[1.0, 8.0], [10.0, 8.0]]"#, "flat"),
            (r#""knots": [[10.0, 8.0], [1.0, 5.0]]"#, "descending levels"),
            (r#""knots": [[1.0, 8.0], [70000.0, 5.0]]"#, "past u16"),
            (r#""l0_t": 7.0"#, "l0 looser than L1"),
        ] {
            let mut base: serde_json::Value = serde_json::from_str(
                r#"{"schema": "azoth.level_curve.v1", "a_last": 0.0, "a_max": 8.0, "l0_t": 9.0,
                    "knots": [[1.0, 8.0], [10.0, 5.0]], "fallback": {"l0": null, "sweep": null}}"#,
            )
            .expect("base");
            let patch: serde_json::Value =
                serde_json::from_str(&format!("{{{json}}}")).expect("patch");
            for (k, v) in patch.as_object().expect("object") {
                base[k] = v.clone();
            }
            let parsed: LevelCurveJson = serde_json::from_value(base).expect("shape");
            assert!(
                LevelCurve::from_json(&parsed).is_err(),
                "{why} must be refused"
            );
        }
    }
}
