//! Holding stderr back while the browser owns the terminal.
//!
//! Many writers print to stderr directly (`eprintln!` from dozens of call
//! sites, the log subscriber, C libraries), and any of them would draw over
//! the browser. Rather than reroute each one, fd 2 itself is pointed at a pipe
//! for the browser's lifetime; the browser drains the pipe into its log and
//! points fd 2 back at the terminal when it closes.

use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};

/// The descriptor every stderr writer uses.
const STDERR_FD: RawFd = 2;

/// fd 2 redirected into a pipe, with the real stderr kept aside.
#[derive(Debug)]
pub(crate) struct StderrCapture {
    /// The terminal (or whatever fd 2 was) before the capture began.
    saved: OwnedFd,
    /// The pipe's read end, non-blocking.
    read: File,
}

/// `Ok` for a libc return value that is not -1, else the OS error.
fn check(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

impl StderrCapture {
    /// Point fd 2 at a new pipe, keeping the current fd 2 to restore later.
    pub(crate) fn start() -> io::Result<Self> {
        let mut ends: [RawFd; 2] = [-1; 2];
        // SAFETY: `ends` is a valid, writable array of two descriptors, which
        // is what pipe(2) fills in.
        check(unsafe { libc::pipe(ends.as_mut_ptr()) })?;
        // SAFETY: pipe(2) just returned these two descriptors and nothing else
        // owns them; each is wrapped exactly once.
        let (read, write) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        for fd in [read.as_raw_fd(), write.as_raw_fd()] {
            // SAFETY: `fd` is an open descriptor owned above; F_SETFD only
            // sets its close-on-exec flag, so child processes never inherit it.
            check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
        }
        // SAFETY: as above; F_GETFL/F_SETFL only read and set the status
        // flags of the read end we own, making reads return WouldBlock.
        unsafe {
            let flags = check(libc::fcntl(read.as_raw_fd(), libc::F_GETFL))?;
            check(libc::fcntl(
                read.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            ))?;
        }
        // SAFETY: fd 2 is open for the life of the process; F_DUPFD_CLOEXEC
        // returns a new descriptor (or -1) that nothing else owns yet.
        let saved = check(unsafe { libc::fcntl(STDERR_FD, libc::F_DUPFD_CLOEXEC, 0) })?;
        // SAFETY: `saved` was just returned by fcntl and is owned only here.
        let saved = unsafe { OwnedFd::from_raw_fd(saved) };
        // SAFETY: both descriptors are open; dup2 atomically makes fd 2 refer
        // to the pipe's write end. `write` itself is closed when dropped below,
        // leaving fd 2 as the only writer.
        check(unsafe { libc::dup2(write.as_raw_fd(), STDERR_FD) })?;
        Ok(Self {
            saved,
            read: File::from(read),
        })
    }

    /// Everything written to stderr since the last drain, without waiting.
    pub(crate) fn drain(&self) -> Vec<u8> {
        let mut held = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match (&self.read).read(&mut buf) {
                Ok(0) => break,
                Ok(n) => held.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // WouldBlock: the pipe is empty for now. Any other error ends
                // this drain; the next one tries again.
                Err(_) => break,
            }
        }
        held
    }

    /// Point fd 2 back where it was. Safe to call more than once.
    pub(crate) fn restore(&self) -> io::Result<()> {
        // SAFETY: `saved` is open (owned by `self`) and fd 2 is open; dup2
        // atomically makes fd 2 refer to the saved descriptor again.
        check(unsafe { libc::dup2(self.saved.as_raw_fd(), STDERR_FD) }).map(|_| ())
    }
}

impl Drop for StderrCapture {
    fn drop(&mut self) {
        // Nowhere left to report a failure to; the terminal is what matters.
        let _ = self.restore();
    }
}

/// fd 2 is process-wide: tests that capture it must not overlap each other.
#[cfg(test)]
pub(crate) static CAPTURE_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    #[test]
    fn captures_and_restores() {
        let _serial = CAPTURE_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let capture = StderrCapture::start().expect("start capture");
        std::io::stderr().write_all(b"probe-123\n").expect("write");
        let held = capture.drain();
        capture.restore().expect("restore");
        assert!(
            held.windows(9).any(|w| w == b"probe-123"),
            "captured: {:?}",
            String::from_utf8_lossy(&held)
        );

        // Once restored, writes reach the real stderr, not the pipe.
        std::io::stderr().write_all(b"after-456\n").expect("write");
        let later = capture.drain();
        assert!(!later.windows(9).any(|w| w == b"after-456"));
        // Restoring twice is harmless.
        capture.restore().expect("restore again");
    }

    /// A writer far outrunning the 64 KiB pipe buffer only waits for the next
    /// drain; it never blocks for good, and nothing is lost.
    #[test]
    fn flood_does_not_deadlock() {
        const TOTAL: usize = 256 * 1024;
        let _serial = CAPTURE_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let capture = StderrCapture::start().expect("start capture");
        let writer = std::thread::spawn(|| {
            let chunk = [b'x'; 1024];
            for _ in 0..TOTAL / chunk.len() {
                std::io::stderr().write_all(&chunk).expect("write");
            }
        });
        let started = Instant::now();
        let mut got = 0;
        while got < TOTAL && started.elapsed() < Duration::from_secs(5) {
            got += capture.drain().iter().filter(|&&b| b == b'x').count();
            std::thread::sleep(Duration::from_millis(1));
        }
        capture.restore().expect("restore");
        writer.join().expect("writer finished");
        assert!(got >= TOTAL, "drained {got} of {TOTAL} bytes");
    }
}
