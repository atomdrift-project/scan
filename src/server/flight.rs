//! Single-flight de-duplication of concurrent identical analyses.
//!
//! Two clients asking about the same artifact should cost one analysis, not
//! two. A router in front may collapse duplicates, but only within one of its
//! own instances, and a client that retries a cut-short stream usually lands
//! on a different one, so the same sha can arrive here several times while
//! the first analysis is still running. Each duplicate would take a
//! slot of its own and push the server toward `429 At capacity` for work it is
//! already doing.
//!
//! The first request for a key *leads*: it runs the analysis in a server-owned
//! task and publishes the outcome. Later requests *follow* — they take no slot
//! and wait for that same outcome. Because the analysis outlives any one
//! request, the leader hanging up does not abandon the followers, and nobody
//! hanging up cancels it: its verdict is filed either way (see
//! [`Attachment`]'s `Drop`).

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::watch;

use super::error::ApiError;
use super::lock;
use crate::analysis::RequestPhase;
use crate::engine::ScanResult;

/// What a flight analyzes.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum Artifact {
    /// Lowercase hex SHA-256 of uploaded bytes.
    ///
    /// The bytes are the identity; the upload filename is not part of it, so
    /// concurrent requests for one artifact share a single analysis and the
    /// first one in decides the answer. cleave does type the file by its
    /// extension, so a follower that named the same bytes differently gets the
    /// leader's framing of them, and a re-analysis under another name may
    /// grade them differently: one that grades them lower than the verdict
    /// held is answered but never filed (see `Leader::file`).
    Sha(String),
    /// A package URL, canonical.
    Purl(String),
    /// An exact fetch URL.
    Url(String),
}

/// What makes two requests the same piece of work: the artifact, and the
/// follow policy it is analyzed under.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct FlightKey {
    pub(super) artifact: Artifact,
    /// The request's follow selection, when it is not the server's own;
    /// `None` keeps requests under the server's policy together.
    pub(super) follow: Option<u8>,
    /// Whether the artifact must be analyzed here, where another request
    /// would take OpenHash's answer: the two do not share a run.
    pub(super) forced: bool,
}

impl FlightKey {
    /// The key for `artifact` analyzed under `requested`, scoped by policy only
    /// when that differs from the server's `configured` one.
    pub(super) fn new(artifact: Artifact, requested: u8, configured: u8) -> Self {
        Self {
            artifact,
            follow: (requested != configured).then_some(requested),
            forced: false,
        }
    }

    /// This key for a request that `forced` its analysis.
    pub(super) fn forced(self, forced: bool) -> Self {
        Self { forced, ..self }
    }

    /// The package this analysis was requested by, when it was requested by
    /// one. Uploads carry a digest and a filename, never a locator.
    pub(super) fn purl(&self) -> Option<&str> {
        match &self.artifact {
            Artifact::Purl(purl) => Some(purl),
            Artifact::Sha(_) | Artifact::Url(_) => None,
        }
    }

    /// The URL this analysis fetched, when it was requested by one.
    pub(super) fn url(&self) -> Option<&str> {
        match &self.artifact {
            Artifact::Url(url) => Some(url),
            Artifact::Sha(_) | Artifact::Purl(_) => None,
        }
    }
}

impl fmt::Display for FlightKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.artifact {
            Artifact::Sha(sha) => write!(f, "sha:{sha}")?,
            Artifact::Purl(purl) => write!(f, "purl:{purl}")?,
            Artifact::Url(url) => write!(f, "url:{url}")?,
        }
        if let Some(follow) = self.follow {
            write!(f, " follow:{follow:04b}")?;
        }
        if self.forced {
            f.write_str(" forced")?;
        }
        Ok(())
    }
}

/// What OpenHash holds for bytes this server fetched and did not analyze.
#[derive(Debug)]
pub(super) struct Known {
    pub(super) sha256: String,
    pub(super) verdict: crate::corpus_precheck::Verdict,
}

/// The finished analysis, shared by every request attached to a flight.
#[derive(Debug)]
pub(super) enum Outcome {
    /// A completed report, which each waiter renders in its own route's shape.
    Report(Box<ScanResult>),
    /// OpenHash's verdict on the bytes fetched, which stood in for a report.
    Known(Box<Known>),
    /// Anything that ends in an error response. `anyhow::Error` is not `Clone`,
    /// so a failure, a timeout, or a panic is turned into its answer once by
    /// the leader, and each waiter renders it in its own route's shape.
    Failed(ApiError),
}

impl Outcome {
    /// The outcome published when a leader's task dies without producing one.
    /// Without it every follower would wait out its own client timeout.
    fn abandoned() -> Self {
        Self::Failed(ApiError {
            message: "analysis did not complete".into(),
            ..ApiError::internal()
        })
    }
}

/// One analysis that concurrent identical requests share.
#[derive(Debug)]
pub(super) struct Flight {
    key: FlightKey,
    /// Raised when the analysis outruns `--analysis-timeout` or the server
    /// shuts down; cleave polls it at its checkpoints and stops. Callers
    /// leaving does *not* raise it — see [`Attachment`]'s `Drop` for why the
    /// work outlives them.
    cancellation: Arc<AtomicBool>,
    /// The run's phase tracker, once the leader has started it. A follower
    /// streaming progress reads the phase here: it does not know the leader's
    /// request, and the run's display name is not its key.
    phase: OnceLock<RequestPhase>,
    /// Holds `None` until the analysis finishes.
    outcome: watch::Sender<Option<Arc<Outcome>>>,
}

impl Flight {
    fn new(key: FlightKey) -> Self {
        let (outcome, _) = watch::channel(None);
        Self {
            key,
            cancellation: Arc::new(AtomicBool::new(false)),
            phase: OnceLock::new(),
            outcome,
        }
    }

    /// Record the phase tracker of the run the leader started.
    pub(super) fn set_phase(&self, phase: RequestPhase) {
        // Only the leader sets it, once.
        let _ = self.phase.set(phase);
    }

    /// The phase the analysis is in, once it has started.
    pub(super) fn phase(&self) -> Option<String> {
        self.phase.get().map(RequestPhase::current)
    }

    /// The key this analysis is shared under.
    pub(super) const fn key(&self) -> &FlightKey {
        &self.key
    }

    /// Cancellation flag for the analysis, polled by cleave at its checkpoints.
    pub(super) fn cancellation(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancellation)
    }

    /// Wait for the analysis to finish.
    pub(super) async fn wait(&self) -> Arc<Outcome> {
        let mut rx = self.outcome.subscribe();
        loop {
            let settled = rx.borrow_and_update().clone();
            if let Some(outcome) = settled {
                return outcome;
            }
            if rx.changed().await.is_err() {
                // The sender lives in this `Flight`, which the caller holds
                // through its attachment, so this is unreachable in practice.
                return Arc::new(Outcome::abandoned());
            }
        }
    }
}

/// Registry of analyses currently in progress.
#[derive(Debug, Default)]
pub(super) struct Flights {
    live: Mutex<HashMap<FlightKey, Arc<Flight>>>,
}

impl Flights {
    /// Attach to the analysis for `key`, starting one if it is not already
    /// running. The returned [`Attachment`] detaches on drop.
    pub(super) fn join(self: &Arc<Self>, key: FlightKey) -> Attachment {
        let mut live = lock(&self.live);
        let (flight, leader) = match live.get(&key) {
            Some(flight) => (Arc::clone(flight), false),
            None => {
                let flight = Arc::new(Flight::new(key.clone()));
                live.insert(key, Arc::clone(&flight));
                (flight, true)
            }
        };
        drop(live);
        Attachment { flight, leader }
    }

    /// Hand the leader the sole right to publish this flight's outcome.
    pub(super) fn publisher(self: &Arc<Self>, flight: &Arc<Flight>) -> Publisher {
        Publisher {
            flights: Arc::clone(self),
            flight: Arc::clone(flight),
            published: false,
        }
    }

    /// Distinct analyses in progress.
    #[cfg(test)]
    fn running(&self) -> usize {
        lock(&self.live).len()
    }

    /// Retire `flight` and wake everyone waiting on it.
    fn finish(&self, flight: &Arc<Flight>, outcome: Outcome) {
        let mut live = lock(&self.live);
        // Only retire our own flight: if it was already retired, a later
        // request may have started a fresh one under the same key.
        if live
            .get(flight.key())
            .is_some_and(|live| Arc::ptr_eq(live, flight))
        {
            live.remove(flight.key());
        }
        drop(live);
        // `send_replace` stores the value even with no receivers attached yet,
        // so a follower that subscribes a moment later still sees it.
        let _ = flight.outcome.send_replace(Some(Arc::new(outcome)));
    }
}

/// One request's claim on a flight.
///
/// Dropping it neither cancels nor retires the flight. An analysis is worth
/// finishing with nobody waiting: its verdict is indexed locally and renewed
/// on hopper, so a caller that hung up — or a proxy that timed out at two
/// minutes on a twenty-minute run — finds the answer waiting rather than
/// starting again from nothing. The watchdog's `--analysis-timeout` is what
/// bounds a runaway. Keeping the flight registered means the caller who
/// reconnects rides the run already minutes in rather than keying a second
/// one. Only [`Flights::finish`] retires a flight, and every flight reaches
/// it: the leader publishes, and a leader that dies without publishing has its
/// outcome published by the [`Publisher`] it dropped.
#[derive(Debug)]
pub(super) struct Attachment {
    flight: Arc<Flight>,
    leader: bool,
}

impl Attachment {
    /// True for the one request that must run the analysis.
    pub(super) const fn leads(&self) -> bool {
        self.leader
    }

    /// The shared analysis this request is attached to.
    pub(super) const fn flight(&self) -> &Arc<Flight> {
        &self.flight
    }
}

/// The leader's sole right to publish a flight's outcome.
///
/// If it is dropped without publishing — the analysis task panicked, or the
/// runtime shut down under it — an internal-error outcome goes out instead, so
/// followers get an answer rather than waiting out their own timeouts.
#[derive(Debug)]
pub(super) struct Publisher {
    flights: Arc<Flights>,
    flight: Arc<Flight>,
    published: bool,
}

impl Publisher {
    /// Publish the analysis outcome to every attached request.
    pub(super) fn publish(mut self, outcome: Outcome) {
        self.flights.finish(&self.flight, outcome);
        self.published = true;
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        if !self.published {
            self.flights.finish(&self.flight, Outcome::abandoned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn key() -> FlightKey {
        FlightKey::new(Artifact::Sha("a".repeat(64)), 0, 0)
    }

    use axum::http::StatusCode;

    fn rendered(status: StatusCode) -> Outcome {
        Outcome::Failed(ApiError::new(status, "test", "x"))
    }

    fn status_of(outcome: &Outcome) -> Option<StatusCode> {
        match outcome {
            Outcome::Failed(e) => Some(e.status),
            Outcome::Report(_) | Outcome::Known(_) => None,
        }
    }

    /// A caller who insists on an analysis must not be handed the answer a
    /// run that may take OpenHash's word came to.
    #[test]
    fn a_forced_request_does_not_join_an_unforced_run() {
        let flights = Arc::new(Flights::default());
        let _unforced = flights.join(key());
        assert!(flights.join(key().forced(true)).leads());
    }

    #[test]
    fn first_request_leads_and_the_rest_follow() {
        let flights = Arc::new(Flights::default());
        let leader = flights.join(key());
        let follower = flights.join(key());
        assert!(leader.leads());
        assert!(!follower.leads());
        assert!(Arc::ptr_eq(leader.flight(), follower.flight()));
        assert_eq!(flights.running(), 1);
    }

    /// The same bytes are one analysis however they were named: the digest is
    /// the whole identity, so a second uploader follows rather than paying for
    /// a duplicate run.
    #[test]
    fn the_same_bytes_under_another_name_share_one_analysis() {
        let flights = Arc::new(Flights::default());
        let zip = flights.join(key());
        let txt = flights.join(FlightKey::new(Artifact::Sha("a".repeat(64)), 0, 0));
        assert!(zip.leads());
        assert!(!txt.leads(), "the same bytes follow the run already going");
        assert_eq!(flights.running(), 1);
    }

    #[test]
    fn a_different_key_is_a_different_flight() {
        let flights = Arc::new(Flights::default());
        let a = flights.join(key());
        let b = flights.join(FlightKey::new(
            Artifact::Purl("pkg:npm/left-pad@1.3.0".into()),
            0,
            0,
        ));
        assert!(a.leads());
        assert!(b.leads());
        assert_eq!(flights.running(), 2);
    }

    #[test]
    fn different_follow_policies_do_not_share_an_analysis() {
        let flights = Arc::new(Flights::default());
        let sha = "a".repeat(64);
        let dependencies = flights.join(FlightKey {
            artifact: Artifact::Sha(sha.clone()),
            follow: Some(0b0100),
            forced: false,
        });
        let none = flights.join(FlightKey {
            artifact: Artifact::Sha(sha),
            follow: Some(0),
            forced: false,
        });
        assert!(dependencies.leads());
        assert!(none.leads());
        assert_eq!(flights.running(), 2);
    }

    #[test]
    fn an_analysis_outlives_every_request_that_was_waiting_on_it() {
        let flights = Arc::new(Flights::default());
        let leader = flights.join(key());
        let follower = flights.join(key());
        let flight = Arc::clone(leader.flight());
        let cancellation = flight.cancellation();

        // The leader hanging up must not stop work the follower still wants.
        drop(leader);
        assert!(!cancellation.load(Ordering::Acquire));
        assert_eq!(flights.running(), 1);

        // Nor does the last one leaving: the verdict is indexed locally and
        // renewed on hopper, so the work is not the connection's to lose. Only
        // the watchdog's --analysis-timeout stops a runaway.
        drop(follower);
        assert!(
            !cancellation.load(Ordering::Acquire),
            "a departed caller must not cancel work that still has somewhere to go",
        );
        assert_eq!(
            flights.running(),
            1,
            "the flight stays reachable, so a caller who comes back rejoins it",
        );
    }

    /// The reconnect guarantee. A proxy that gives up at its own ceiling takes
    /// every attachment down with it, but the analysis is still running — so
    /// the caller coming back must ride that run rather than key a second one
    /// for work already minutes old. Retiring the flight when the count hit
    /// zero left the analysis running but unreachable, which is the worst of
    /// both: still burning a slot, and paid for twice.
    #[test]
    fn a_caller_who_reconnects_rejoins_the_running_analysis() {
        let flights = Arc::new(Flights::default());
        let cut = flights.join(key());
        let flight = Arc::clone(cut.flight());
        drop(cut);

        let back = flights.join(key());
        assert!(!back.leads(), "the reconnect started a second analysis");
        assert!(Arc::ptr_eq(&flight, back.flight()));

        // And it still ends: publishing retires the flight exactly as before,
        // so a flight nobody rejoins cannot linger past its own outcome.
        flights.publisher(&flight).publish(rendered(StatusCode::OK));
        assert_eq!(flights.running(), 0);
        assert!(
            flights.join(key()).leads(),
            "a finished flight was rejoined"
        );
    }

    /// Reattaching is only worth anything if the verdict actually arrives, so
    /// the caller who reconnects is served by the run they rejoined.
    #[tokio::test]
    async fn a_reconnecting_caller_is_served_by_the_run_it_rejoined() {
        let flights = Arc::new(Flights::default());
        let cut = flights.join(key());
        let flight = Arc::clone(cut.flight());
        let publisher = flights.publisher(&flight);
        drop(cut);

        let back = flights.join(key());
        publisher.publish(rendered(StatusCode::OK));
        let outcome = back.flight().wait().await;
        assert_eq!(status_of(&outcome), Some(StatusCode::OK));
    }

    #[test]
    fn a_retired_flight_is_not_rejoined() {
        let flights = Arc::new(Flights::default());
        let first = flights.join(key());
        flights
            .publisher(first.flight())
            .publish(rendered(StatusCode::OK));
        assert_eq!(flights.running(), 0);

        // The next request starts fresh rather than attaching to a finished run.
        let second = flights.join(key());
        assert!(second.leads());
        assert!(!Arc::ptr_eq(first.flight(), second.flight()));

        // Dropping the retired attachment must not disturb the new flight.
        drop(first);
        assert_eq!(flights.running(), 1);
        assert!(!second.flight().cancellation().load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn followers_receive_the_leader_s_outcome() {
        let flights = Arc::new(Flights::default());
        let leader = flights.join(key());
        let follower = flights.join(key());

        flights
            .publisher(leader.flight())
            .publish(rendered(StatusCode::UNSUPPORTED_MEDIA_TYPE));

        for attachment in [&leader, &follower] {
            let outcome = attachment.flight().wait().await;
            assert_eq!(
                status_of(&outcome),
                Some(StatusCode::UNSUPPORTED_MEDIA_TYPE)
            );
        }
    }

    #[tokio::test]
    async fn a_leader_that_dies_still_answers_its_followers() {
        let flights = Arc::new(Flights::default());
        let leader = flights.join(key());
        let follower = flights.join(key());

        // Task died before publishing: the guard speaks for it.
        drop(flights.publisher(leader.flight()));

        let outcome = follower.flight().wait().await;
        assert_eq!(status_of(&outcome), Some(StatusCode::INTERNAL_SERVER_ERROR));
    }

    /// A follower streaming progress reads the leader's phase through the
    /// flight, not by searching the in-flight entries for one named like the
    /// flight's subject: an upload's entry is named by its filename and its
    /// subject is the digest, so that search finds nothing for an upload.
    #[test]
    fn a_follower_reads_the_phase_of_the_run_it_rides() {
        let flights = Arc::new(Flights::default());
        let leader = flights.join(key());
        let follower = flights.join(key());
        assert_eq!(follower.flight().phase(), None, "nothing has started");

        let phase = RequestPhase::with_label("req#7 upload.zip");
        leader.flight().set_phase(phase.clone());
        phase.set("cleave:analyze");
        assert_eq!(follower.flight().phase().as_deref(), Some("cleave:analyze"));
    }

    #[tokio::test]
    async fn a_follower_that_subscribes_late_still_sees_the_outcome() {
        let flights = Arc::new(Flights::default());
        let leader = flights.join(key());
        let follower = flights.join(key());

        flights
            .publisher(leader.flight())
            .publish(rendered(StatusCode::OK));

        // Nobody was awaiting `wait()` when the outcome landed.
        let outcome = follower.flight().wait().await;
        assert_eq!(status_of(&outcome), Some(StatusCode::OK));
    }
}
