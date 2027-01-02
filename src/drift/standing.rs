//! Where a release stands against the one before it, and the exit status that
//! says so: one answer for `atomscan drift` and for a scan under `--drift`.
//!
//! The tens say whether it is new and the units how bad it is. No status is
//! one a shell, a signal or a crash can produce, and a run that could not
//! answer exits on a `sysexits.h` code instead.

use std::fmt;

use ::drift::{Report, Ruling};
use fletch::fetch::ResolveError;

use super::{ScanDrift, classification};
use crate::Classification;

/// `sysexits.h`: the command line is wrong.
pub const EX_USAGE: u8 = 64;
/// `sysexits.h`: a file or a release does not exist or cannot be read.
pub const EX_NOINPUT: u8 = 66;
/// `sysexits.h`: the network or a service did not answer.
pub const EX_UNAVAILABLE: u8 = 69;
/// `sysexits.h`: this program failed, or ran without all of its rules.
pub const EX_SOFTWARE: u8 = 70;

/// The worst a comparison leaves to tell, as the exit status that tells it.
/// Ordered: whatever is new outranks whatever was there before.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
)]
#[repr(u8)]
pub enum Standing {
    /// Nothing to report.
    #[default]
    Clean = 0,
    /// A reviewer ruled it legitimate but open to misuse, and the release
    /// added nothing to that.
    KnownDualUse = 11,
    /// Suspicious, as the older release was.
    KnownSuspicious = 12,
    /// Hostile, as the older release was.
    KnownHostile = 13,
    /// Dual-use, and not shown to have been.
    NewDualUse = 21,
    /// Suspicious, and not shown to have been.
    NewSuspicious = 22,
    /// Hostile, and not shown to have been.
    NewHostile = 23,
}

impl Standing {
    /// The exit status.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Whether nothing shows that it was there before.
    #[must_use]
    pub const fn is_new(self) -> bool {
        self.code() >= Self::NewDualUse.code()
    }

    /// How bad it is, whether or not it is new.
    const fn class(self) -> Classification {
        match self {
            Self::Clean => Classification::Benign,
            Self::KnownDualUse | Self::KnownSuspicious | Self::NewDualUse | Self::NewSuspicious => {
                Classification::Suspicious
            }
            Self::KnownHostile | Self::NewHostile => Classification::Hostile,
        }
    }

    /// A finding that no comparison has shown to be old.
    pub(crate) const fn new(class: Classification, dual_use: bool) -> Self {
        match class {
            _ if dual_use => Self::NewDualUse,
            Classification::Benign => Self::Clean,
            Classification::Suspicious => Self::NewSuspicious,
            Classification::Hostile => Self::NewHostile,
        }
    }

    const fn known(class: Classification, dual_use: bool) -> Self {
        match class {
            Classification::Benign => Self::Clean,
            _ if dual_use => Self::KnownDualUse,
            Classification::Suspicious => Self::KnownSuspicious,
            Classification::Hostile => Self::KnownHostile,
        }
    }

    /// Where a comparison leaves a release that `added` this much to what it
    /// `kept`. `was` and `is` say whether a reviewer ruled the older and the
    /// newer bytes dual-use. The older ruling holds for as long as nothing
    /// worse is added.
    fn of(added: Classification, kept: Classification, (was, is): (bool, bool)) -> Self {
        if added > Classification::Benign {
            Self::new(added, is)
        } else if is && !was && kept == Classification::Benign {
            Self::NewDualUse
        } else if is {
            Self::KnownDualUse
        } else {
            Self::known(kept, was)
        }
    }

    /// Where `atomscan drift` leaves the newer release.
    pub(super) fn of_report(report: &Report<'_>) -> Self {
        let dual_use = |score: &::drift::Score| score.ruling == Some(Ruling::DualUse);
        Self::of(
            classification(report.verdict),
            classification(report.existing_verdict),
            (dual_use(&report.old_grade), dual_use(&report.new_grade)),
        )
    }

    /// Where a scan leaves an artifact of `class`, given what `--drift` found.
    /// A class that the comparison does not account for is new: an opinion or
    /// a dependency it did not weigh raised it. `dependencies` is the worst
    /// standing of those, when the older release had them all.
    pub(crate) fn of_scan(
        class: Classification,
        dual_use: bool,
        drift: Option<&ScanDrift>,
    ) -> Self {
        let Some((added, kept, drift)) =
            drift.and_then(|drift| Some((drift.verdict?, drift.existing_verdict?, drift)))
        else {
            return Self::new(class, dual_use);
        };
        let own = Self::of(added, kept, (drift.was_dual_use, dual_use));
        if dual_use || class <= added.max(kept) {
            own
        } else if drift.dependencies.class() >= class {
            own.max(drift.dependencies)
        } else {
            Self::new(class, false)
        }
    }
}

/// Why a comparison could not be made, when the reason decides how the
/// process exits.
#[derive(Debug)]
pub struct Fault {
    code: u8,
    what: String,
}

impl Fault {
    /// A failure that exits with `code`, one of this module's.
    #[must_use]
    pub fn new(code: u8, what: impl Into<String>) -> Self {
        Self {
            code,
            what: what.into(),
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)
    }
}

impl std::error::Error for Fault {}

/// The exit status of a comparison, or of a scan under `--drift`, that failed
/// with `error`. Never one that a finding uses.
#[must_use]
pub fn failure_status(error: &anyhow::Error) -> u8 {
    if let Some(fault) = error.downcast_ref::<Fault>() {
        return fault.code;
    }
    if let Some(fetch) = error.downcast_ref::<crate::fetch::Unretrievable>() {
        return if fetch.gone() {
            EX_NOINPUT
        } else {
            EX_UNAVAILABLE
        };
    }
    // The registry named no such release, or could not be read.
    match error.downcast_ref::<ResolveError>() {
        Some(ResolveError::Unresolved(_)) => return EX_NOINPUT,
        Some(_) => return EX_UNAVAILABLE,
        None => {}
    }
    if error.is::<crate::cli::LlmUnavailable>()
        || error
            .chain()
            .any(<dyn std::error::Error>::is::<reqwest::Error>)
    {
        return EX_UNAVAILABLE;
    }
    let unreadable = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
        )
    };
    if error
        .chain()
        .any(|e| e.downcast_ref::<std::io::Error>().is_some_and(unreadable))
    {
        return EX_NOINPUT;
    }
    EX_SOFTWARE
}

/// The word for a grade that carries a reviewer's ruling.
pub(super) fn ruling(label: crate::hopper::ReviewLabel) -> Option<Ruling> {
    use crate::hopper::ReviewLabel;
    match label {
        ReviewLabel::Good => Some(Ruling::Good),
        ReviewLabel::Bad => Some(Ruling::Bad),
        ReviewLabel::DualUse => Some(Ruling::DualUse),
        ReviewLabel::Unknown => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Classification::{Benign, Hostile, Suspicious};
    use Standing::{
        Clean, KnownDualUse, KnownHostile, KnownSuspicious, NewDualUse, NewHostile, NewSuspicious,
    };

    const NO_RULING: (bool, bool) = (false, false);

    #[test]
    fn what_is_new_outranks_what_was_there() {
        for (added, kept, standing, code) in [
            (Benign, Benign, Clean, 0),
            (Benign, Suspicious, KnownSuspicious, 12),
            (Benign, Hostile, KnownHostile, 13),
            (Suspicious, Benign, NewSuspicious, 22),
            (Suspicious, Hostile, NewSuspicious, 22),
            (Hostile, Benign, NewHostile, 23),
            (Hostile, Hostile, NewHostile, 23),
        ] {
            let found = Standing::of(added, kept, NO_RULING);
            assert_eq!(
                (found, found.code()),
                (standing, code),
                "{added:?} {kept:?}"
            );
        }
        assert!(NewDualUse > KnownHostile && !KnownHostile.is_new() && NewDualUse.is_new());
    }

    /// The ruling is on the older bytes. It stands for the newer ones only
    /// while they add nothing that it did not consider.
    #[test]
    fn a_dual_use_ruling_carries_to_a_release_that_adds_nothing_worse() {
        let was = (true, false);
        assert_eq!(Standing::of(Benign, Hostile, was), KnownDualUse);
        assert_eq!(Standing::of(Benign, Benign, was), Clean);
        assert_eq!(Standing::of(Suspicious, Hostile, was), NewSuspicious);
        assert_eq!(Standing::of(Hostile, Hostile, was), NewHostile);
        // A ruling on the newer bytes themselves settles how bad they are.
        let is = (false, true);
        assert_eq!(Standing::of(Hostile, Benign, is), NewDualUse);
        assert_eq!(Standing::of(Benign, Suspicious, is), KnownDualUse);
        assert_eq!(Standing::of(Benign, Benign, is), NewDualUse);
        assert_eq!(Standing::of(Benign, Benign, (true, true)), KnownDualUse);
    }

    fn drift(verdict: Classification, existing: Classification) -> ScanDrift {
        ScanDrift {
            previous: "pkg:npm/a@1.0.0".into(),
            source: "local".into(),
            verdict: Some(verdict),
            existing_verdict: Some(existing),
            ..ScanDrift::default()
        }
    }

    /// Wherever both can judge a release, `--drift` exits as `drift` does,
    /// whatever the scan's blended class.
    #[test]
    fn a_scan_stands_where_the_comparison_leaves_it() {
        for added in [Benign, Suspicious, Hostile] {
            for kept in [Benign, Suspicious, Hostile] {
                for class in [Benign, Suspicious, Hostile] {
                    if class <= added.max(kept) {
                        assert_eq!(
                            Standing::of_scan(class, false, Some(&drift(added, kept))),
                            Standing::of(added, kept, NO_RULING),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn what_no_comparison_accounts_for_is_new() {
        assert_eq!(Standing::of_scan(Hostile, false, None), NewHostile);
        assert_eq!(Standing::of_scan(Suspicious, true, None), NewDualUse);
        assert_eq!(Standing::of_scan(Benign, false, None), Clean);
        let benign = drift(Benign, Benign);
        assert_eq!(Standing::of_scan(Hostile, false, Some(&benign)), NewHostile);
        let unjudged = ScanDrift {
            verdict: None,
            ..drift(Benign, Hostile)
        };
        assert_eq!(
            Standing::of_scan(Hostile, false, Some(&unjudged)),
            NewHostile
        );
    }

    #[test]
    fn a_dependency_is_known_only_when_its_own_comparison_says_so() {
        let through = |dependencies| ScanDrift {
            dependencies,
            ..drift(Benign, Benign)
        };
        let of =
            |class, dependencies| Standing::of_scan(class, false, Some(&through(dependencies)));
        assert_eq!(of(Hostile, KnownHostile), KnownHostile);
        assert_eq!(of(Hostile, NewHostile), NewHostile);
        assert_eq!(of(Hostile, KnownSuspicious), NewHostile);
        assert_eq!(of(Hostile, Clean), NewHostile);
        // One that did not raise the release is not the release's finding.
        assert_eq!(of(Benign, KnownHostile), Clean);
    }

    #[test]
    fn a_failure_never_exits_as_a_finding() {
        use anyhow::Context as _;
        let usage = anyhow::Error::new(Fault::new(EX_USAGE, "name it")).context("old: x");
        assert_eq!(failure_status(&usage), EX_USAGE);
        let missing = Err::<(), _>(std::io::Error::from(std::io::ErrorKind::NotFound))
            .context("reading x")
            .unwrap_err();
        assert_eq!(failure_status(&missing), EX_NOINPUT);
        assert_eq!(
            failure_status(&anyhow::anyhow!("anything else")),
            EX_SOFTWARE
        );
        let fault = Err::<(), _>(anyhow::anyhow!("timed out"))
            .context(Fault::new(EX_UNAVAILABLE, "no answer"))
            .context("new: x")
            .unwrap_err();
        assert_eq!(failure_status(&fault), EX_UNAVAILABLE);
        for (error, status) in [
            (
                ResolveError::Unresolved(fletch::fetch::Unresolved::NoRelease),
                EX_NOINPUT,
            ),
            (
                ResolveError::Failed(fletch::fetch::FetchError::Timeout),
                EX_UNAVAILABLE,
            ),
        ] {
            let error = anyhow::Error::new(error).context("no way to tell");
            assert_eq!(failure_status(&error), status);
        }
        // Gone from its registry, or a registry that did not answer.
        use fletch::fetch::{FetchError, Outcome};
        for (error, status) in [
            (FetchError::Status(404), EX_NOINPUT),
            (FetchError::Status(503), EX_UNAVAILABLE),
            (FetchError::Timeout, EX_UNAVAILABLE),
        ] {
            let error = anyhow::Error::new(crate::fetch::Unretrievable {
                target: "https://registry.test/a.tgz".into(),
                outcome: Outcome::Failed(error),
            });
            assert_eq!(failure_status(&error.context("old: a")), status);
        }
    }
}
