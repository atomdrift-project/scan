//! Scores in log-odds: the precision contract shared with collimator
//! (`collimator/src/collimator/logodds.py`; change both together).
//!
//! A route's score is its raw tree margin `z`, the log-odds of malware.
//! Probabilities near 1 run out of f32 (spacing 6e-8), so decisions compare
//! log-odds in f64 and probabilities are for display. Ensembles keep their
//! probability semantics while staying in log space:
//!
//! - mean: `logit(mean_i sigmoid(z_i))` =
//!   `logsumexp(log sigmoid(z_i)) - logsumexp(log(1 - sigmoid(z_i)))`, exact
//!   for any margin;
//! - median: the middle member's margin; for an even count, the mean formula
//!   over the two middle members (the midpoint of their probabilities).

/// Log-odds of a probability; 0 and 1 map to minus and plus infinity.
pub(super) fn logit(p: f64) -> f64 {
    p.ln() - (-p).ln_1p()
}

/// Probability of a log-odds.
pub(super) fn expit(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    }
}

/// `log(sigmoid(z))` without overflow.
fn log_sigmoid(z: f64) -> f64 {
    -softplus(-z)
}

/// `log(1 + e^x)` without overflow.
fn softplus(x: f64) -> f64 {
    if x > 0.0 {
        x + (-x).exp().ln_1p()
    } else {
        x.exp().ln_1p()
    }
}

fn logsumexp(values: impl Iterator<Item = f64> + Clone) -> f64 {
    let max = values.clone().fold(f64::NEG_INFINITY, f64::max);
    if !max.is_finite() {
        return max;
    }
    max + values.map(|v| (v - max).exp()).sum::<f64>().ln()
}

/// `logit(mean_i sigmoid(z_i))` over the members' margins.
pub(super) fn mean_probability_logit(margins: &[f64]) -> f64 {
    match margins {
        [] => f64::NAN,
        [z] => *z,
        _ => {
            let pos = logsumexp(margins.iter().map(|&z| log_sigmoid(z)));
            let neg = logsumexp(margins.iter().map(|&z| log_sigmoid(-z)));
            pos - neg
        }
    }
}

/// The median member's log-odds; an even count takes the midpoint of the two
/// middle probabilities.
pub(super) fn median_logit(margins: &mut [f64]) -> f64 {
    if margins.is_empty() || margins.iter().any(|z| z.is_nan()) {
        return f64::NAN;
    }
    margins.sort_unstable_by(f64::total_cmp);
    let k = margins.len();
    if k % 2 == 1 {
        margins[k / 2]
    } else {
        mean_probability_logit(&margins[k / 2 - 1..=k / 2])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mean_matches_the_mean_probability_and_survives_saturation() {
        let z = [-3.0, 0.5, 2.0, 7.0];
        let want = logit(z.iter().map(|&v| expit(v)).sum::<f64>() / 4.0);
        assert!((mean_probability_logit(&z) - want).abs() < 1e-12);
        let big = mean_probability_logit(&[40.0, 45.0, 50.0]);
        assert!(big.is_finite() && big > 40.0 && big < 42.0);
        assert!(mean_probability_logit(&[41.0, 46.0, 51.0]) > big);
    }

    #[test]
    fn median_matches_the_probability_median() {
        assert!((median_logit(&mut [5.0, -1.0, 2.0]) - 2.0).abs() < 1e-12);
        let want = logit(f64::midpoint(expit(-1.0), expit(2.0)));
        assert!((median_logit(&mut [5.0, -1.0, 2.0, -4.0]) - want).abs() < 1e-12);
    }

    #[test]
    fn logit_and_expit_round_trip() {
        for p in [1e-9, 0.25, 0.5, 0.999_999] {
            assert!((expit(logit(p)) - p).abs() < 1e-12);
        }
        assert_eq!(logit(1.0), f64::INFINITY);
    }
}
