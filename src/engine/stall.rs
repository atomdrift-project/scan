//! Notes on the files a scan has been on for a while: which file, at which
//! stage, for how long.
//!
//! A directory scan reports files as they finish, so one that takes minutes
//! shows nothing until it is done, and the scan looks hung on a file nobody
//! can name. cleave keeps the stage of every analysis in flight
//! ([`cleave::in_flight`]); this says it once a second for each file past
//! [`AFTER`], at `info` under this module's target. That is `--verbose`, or
//! `RUST_LOG=scan::engine::stall=info` for the notes alone.
//!
//! The same notes say when the scan is not analyzing at all but waiting on
//! pages it has to read back from disk ([`PageReads`]). A machine short of
//! memory evicts the scanner's own code and tables, and a scan of seconds
//! then takes minutes with nothing else to show why.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// How long a file is analyzed before it is worth a note.
const AFTER: Duration = Duration::from_secs(2);

/// How often a file past [`AFTER`] is noted again.
const EVERY: Duration = Duration::from_secs(1);

/// Most files noted at a time: the longest-running lead, and a pool-wide
/// stall would otherwise print a line per worker each second.
const MOST: usize = 8;

/// Pages read back from disk in one second (major faults) from which the
/// scan is waiting on the disk more than it is analyzing. An uncached scan
/// of 229 MB takes a few hundred in its first second, reading the files, and
/// next to none after; starved of memory it took thousands a second for
/// minutes.
const STARVED_READS: u64 = 100;

/// Seconds in a row at [`STARVED_READS`] before it is said, and between
/// sayings: one busy second is a large file being read for the first time.
const STARVED_FOR: u32 = 3;

/// Notes while held; dropping it stops them.
pub(crate) struct StallNotes {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl StallNotes {
    /// Start noting, or `None` when nothing would show the notes: they cost
    /// a thread, and a scan nobody is watching the log of has no use for one.
    pub(crate) fn start() -> Option<Self> {
        if !tracing::enabled!(tracing::Level::INFO) {
            return None;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("stall-notes".into())
            .spawn(move || {
                let mut reads = PageReads::default();
                loop {
                    // `drop` unparks this thread, so stopping waits for no tick.
                    std::thread::park_timeout(EVERY);
                    if flag.load(Ordering::Relaxed) {
                        break;
                    }
                    note(&cleave::in_flight());
                    if let Some(read) = page_reads().and_then(|total| reads.tick(total)) {
                        tracing::info!("{}", starved(read, memory()));
                    }
                }
            })
            .ok()?;
        Some(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for StallNotes {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            // Notes that panicked have nothing left to say, and the scan must
            // not fail over them.
            let _ = thread.join();
        }
    }
}

/// The scan's page reads from disk, tick by tick.
#[derive(Default)]
struct PageReads {
    /// The process's count at the last tick.
    last: Option<u64>,
    /// Ticks in a row at [`STARVED_READS`] or more.
    run: u32,
}

impl PageReads {
    /// Take the process's count so far, and give the reads since the last
    /// tick when they have been many for long enough to be worth a note.
    fn tick(&mut self, total: u64) -> Option<u64> {
        let read = total.saturating_sub(self.last.replace(total)?);
        if read < STARVED_READS {
            self.run = 0;
            return None;
        }
        self.run += 1;
        self.run.is_multiple_of(STARVED_FOR).then_some(read)
    }
}

/// Pages this process has had to read back from disk so far, where the
/// platform keeps the count in `/proc`.
fn page_reads() -> Option<u64> {
    major_faults(&std::fs::read_to_string("/proc/self/stat").ok()?)
}

/// The major-fault count of a `/proc/<pid>/stat` line: its twelfth field.
/// The second is the command name, which may itself hold spaces and
/// parentheses, so the fields are counted from its last `)`.
fn major_faults(stat: &str) -> Option<u64> {
    let (_, after_name) = stat.rsplit_once(')')?;
    after_name.split_ascii_whitespace().nth(9)?.parse().ok()
}

/// Available and total memory in bytes, when both can be read.
fn memory() -> Option<(u64, u64)> {
    Some((
        cleave::memory_tracker::available_memory()?,
        cleave::memory_tracker::total_memory()?,
    ))
}

/// What to say of `read` pages read from disk in a second: that memory is
/// short when under a tenth of it is available, and only that the disk is
/// what the scan waits on when memory does not explain it.
fn starved(read: u64, memory: Option<(u64, u64)>) -> String {
    const GIB: u64 = 1 << 30;
    match memory {
        Some((available, total)) if available < total / 10 => format!(
            "the machine is short of memory ({} of {} GB available): the scan read {read} pages \
             back from disk in the last second, and is slow until memory is freed",
            available / GIB,
            total / GIB,
        ),
        _ => format!(
            "the scan is waiting on the disk: it read {read} pages from it in the last second"
        ),
    }
}

/// One line per file in flight past [`AFTER`], longest-running first.
fn note(files: &[cleave::InFlight]) {
    // With one file in flight every archive member in hand is its member;
    // with several, a member's breadcrumb does not say whose it is.
    let member = match files {
        [_] => cleave::breadcrumb::snapshot()
            .into_iter()
            .find(|crumb| crumb.analyzer == "member"),
        _ => None,
    };
    for file in files.iter().filter(|file| file.elapsed >= AFTER).take(MOST) {
        let line = line(file);
        match &member {
            Some(member) => tracing::info!(
                "{line}; longest on member {} ({})",
                member.target,
                seconds(member.age)
            ),
            None => tracing::info!("{line}"),
        }
    }
}

/// `still on <path>: <stage> for 3s (9s in all)`.
fn line(file: &cleave::InFlight) -> String {
    format!(
        "still on {}: {} for {} ({} in all)",
        file.label,
        stage(&file.phase),
        seconds(file.phase_elapsed),
        seconds(file.elapsed),
    )
}

/// `3s`: whole seconds, since a note comes once a second.
fn seconds(elapsed: Duration) -> String {
    format!("{}s", elapsed.as_secs())
}

/// A stage as cleave and the classifier name it, in words. One this does not
/// know is shown as named: a new stage must not go unreported.
fn stage(phase: &str) -> Cow<'_, str> {
    let plain = match phase {
        "" => "starting",
        "cleave:memory_gate" => "waiting for memory other files hold",
        "cleave:resources" => "loading rules",
        "cleave:read" => "reading the file",
        "cleave:detect" => "identifying the file type",
        "cleave:cache_lookup" => "looking for a cached analysis",
        "cleave:stng" => "extracting strings",
        "cleave:stng+yara" => "extracting strings and running YARA rules",
        "payloads" => "analyzing decoded payloads",
        "yara" => "running YARA rules",
        "done" | "report" => "preparing the report",
        "fetch+graft" => "fetching what the file refers to",
        "features+model" => "scoring",
        "interpret+render" => "rendering the result",
        "interpret" => "asking the LLM for its opinion",
        _ => "",
    };
    if !plain.is_empty() {
        return Cow::Borrowed(plain);
    }
    match phase.split_once(':') {
        Some((format, "struct+yara")) => {
            Cow::Owned(format!("parsing the {format} and running YARA rules"))
        }
        Some((format, "traits")) => Cow::Owned(format!("matching traits against the {format}")),
        Some(("analyze", kind)) => Cow::Owned(format!("analyzing as {kind}")),
        Some(("archive", kind)) => Cow::Owned(format!("analyzing the members of the {kind}")),
        _ => Cow::Borrowed(phase),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(phase: &str, phase_secs: u64, secs: u64) -> cleave::InFlight {
        cleave::InFlight {
            label: "/samples/big.apk".into(),
            phase: phase.into(),
            phase_elapsed: Duration::from_secs(phase_secs),
            elapsed: Duration::from_secs(secs),
        }
    }

    #[test]
    fn a_note_names_the_file_its_stage_and_both_times() {
        assert_eq!(
            line(&file("archive:zip", 3, 9)),
            "still on /samples/big.apk: analyzing the members of the zip for 3s (9s in all)"
        );
    }

    #[test]
    fn page_reads_are_noted_once_they_last() {
        let mut reads = PageReads::default();
        // The first count is only where the scan stood.
        assert_eq!(reads.tick(5_000), None);
        // One busy second is a file read for the first time.
        assert_eq!(reads.tick(5_900), None);
        assert_eq!(reads.tick(5_910), None);
        // Three in a row are worth saying, and three more saying again.
        assert_eq!(reads.tick(6_500), None);
        assert_eq!(reads.tick(7_000), None);
        assert_eq!(reads.tick(7_400), Some(400));
        assert_eq!(reads.tick(7_800), None);
        assert_eq!(reads.tick(8_200), None);
        assert_eq!(reads.tick(8_300), Some(100));
    }

    #[test]
    fn major_faults_are_read_past_a_command_name_with_parentheses() {
        let stat = "4242 (atom (scan) x) R 1 4242 4242 0 -1 4194304 2164343 0 18682 0 385 29";
        assert_eq!(major_faults(stat), Some(18_682));
        assert_eq!(major_faults("4242 atomscan R 1"), None);
    }

    #[test]
    fn a_starved_scan_is_blamed_on_memory_only_when_memory_is_short() {
        const GIB: u64 = 1 << 30;
        assert_eq!(
            starved(1_800, Some((17 * GIB, 251 * GIB))),
            "the machine is short of memory (17 of 251 GB available): the scan read 1800 pages \
             back from disk in the last second, and is slow until memory is freed"
        );
        let disk = "the scan is waiting on the disk: it read 300 pages from it in the last second";
        assert_eq!(starved(300, Some((178 * GIB, 251 * GIB))), disk);
        assert_eq!(starved(300, None), disk);
    }

    #[test]
    fn stages_read_as_words_and_unknown_ones_as_named() {
        assert_eq!(stage("elf:traits"), "matching traits against the elf");
        assert_eq!(
            stage("pe:struct+yara"),
            "parsing the pe and running YARA rules"
        );
        assert_eq!(stage("analyze:javascript"), "analyzing as javascript");
        assert_eq!(stage("features+model"), "scoring");
        assert_eq!(
            stage("cleave:stng+yara"),
            "extracting strings and running YARA rules"
        );
        assert_eq!(stage(""), "starting");
        assert_eq!(stage("some:new-stage"), "some:new-stage");
    }
}
