//! Integration tests for how `sandbox` treats file descriptors.
//!
//! A descriptor is the one thing a caller hands over by number rather than by
//! name, so both directions matter: what the sandbox takes ownership of and
//! closes, and what it leaves open for the command to inherit.

mod common;

use common::{sandbox_bin, stderr, stdout};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// A descriptor number that an option takes ownership of may only be given
/// once: two owners of one descriptor means whichever finishes first closes
/// it, and the other acts on a number that may since have been reused.
//
// [spec:sandbox:req:fd.consumed-once/test]
#[test]
fn a_consumed_descriptor_cannot_be_given_twice() {
    let dir = common::scratch_dir("fdonce");
    let file = dir.join("data");
    std::fs::write(&file, b"contents\n").unwrap();

    let script = format!(
        "exec 9< {} && exec {} --bind /:/ --tmpfs /tmp --file 9:/tmp/a --file 9:/tmp/b -- /bin/true",
        file.display(),
        common::sandbox_bin(),
    );
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .expect("spawn sh");

    assert!(!out.status.success(), "the same fd was accepted twice");
    assert!(
        common::stderr(&out).contains("more than one"),
        "{}",
        common::stderr(&out)
    );

    // One use of the same number is still fine.
    let script = format!(
        "exec 9< {} && exec {} --bind /:/ --tmpfs /tmp --file 9:/tmp/a -- /bin/cat /tmp/a",
        file.display(),
        common::sandbox_bin(),
    );
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .expect("spawn sh");
    assert_eq!(
        common::stdout(&out).trim(),
        "contents",
        "{}",
        common::stderr(&out)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A descriptor the caller left open is a handle on the filesystem the mount
/// namespace was built to replace, so --close-fds closes it -- and leaves the
/// standard streams and the pass-through options alone.
//
// [spec:sandbox:req:fd.inheritance/test]
#[test]
fn close_fds_closes_what_the_caller_left_open() {
    let dir = common::scratch_dir("closefds");
    let file = dir.join("secret");
    std::fs::write(&file, b"secret-contents\n").unwrap();

    let run = |extra: &str| {
        let script = format!(
            "exec 7< {} && exec {} --bind /:/ {extra} -- /bin/sh -c 'cat <&7'",
            file.display(),
            common::sandbox_bin(),
        );
        std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
            .expect("spawn sh")
    };

    // Inherited by default, as with any execve.
    let out = run("");
    assert_eq!(common::stdout(&out).trim(), "secret-contents");

    // Closed on request.
    let out = run("--close-fds");
    assert!(
        !common::stdout(&out).contains("secret-contents"),
        "the descriptor survived --close-fds",
    );

    // And still closed when the sandbox has no /proc to enumerate through, or
    // a fresh one mounted over it. Reading /proc/self/fd to decide what to
    // close would make the control depend on the filesystem the sandbox was
    // told to build, so `--tmpfs /proc` alone was enough to turn it off.
    for masked in ["--close-fds --tmpfs /proc", "--close-fds --unshare pid"] {
        let out = run(masked);
        assert!(
            !common::stdout(&out).contains("secret-contents"),
            "the descriptor survived `{masked}`",
        );
    }

    // The command's own streams are untouched, or nothing above would work.
    let out = std::process::Command::new(common::sandbox_bin())
        .args([
            "--bind",
            "/:/",
            "--close-fds",
            "/bin/sh",
            "-c",
            "echo out; echo err >&2",
        ])
        .output()
        .expect("spawn sandbox");
    assert_eq!(common::stdout(&out).trim(), "out");
    assert_eq!(common::stderr(&out).trim(), "err");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A barrier the caller asked for and that could not be waited on is fatal.
/// Discarding the read result made an unreadable descriptor indistinguishable
/// from a satisfied barrier, so setup ran on as though the caller had said go.
//
// [spec:sandbox:req:sync.barriers-fail-closed/test]
#[test]
fn a_barrier_that_cannot_be_read_stops_the_sandbox() {
    // Write-only: the read the barrier performs fails with EBADF rather than
    // blocking or returning data.
    let script = format!(
        "exec 8>/dev/null && exec {} --bind /:/ --block-fd 8 -- /bin/true",
        common::sandbox_bin(),
    );
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .expect("spawn sh");

    assert!(
        !out.status.success(),
        "a barrier that could not be read was treated as satisfied",
    );
    let err = common::stderr(&out);
    assert!(err.contains("--block-fd"), "{err}");
}

/// Closing the write end still releases the wait, which is how a caller says
/// "go" without writing and has always worked. Errors are the thing that
/// changed, not end-of-file.
//
// [spec:sandbox:req:sync.barriers-fail-closed/test]
#[test]
fn closing_a_barrier_still_releases_it() {
    // A pipe whose write end is closed immediately: the read sees EOF.
    let script = format!(
        "exec {} --bind /:/ --block-fd 8 -- /bin/echo released 8< /dev/null",
        common::sandbox_bin(),
    );
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .expect("spawn sh");

    assert_eq!(
        common::stdout(&out).trim(),
        "released",
        "stderr: {}",
        common::stderr(&out),
    );
}

/// Every program the sandbox runs is recorded, including the ones it only
/// looked for.
///
/// A shell resolving `true` through `$PATH` calls `execve` once per entry and
/// gets ENOENT for all but one, so a record that could not distinguish an
/// attempt from an execution would report a handful of programs that never ran.
/// The notification arrives before the syscall does, so its outcome is not
/// knowable — but whether the file was there is, and that is what separates
/// them.
//
// [spec:sandbox:req:seccomp.exec-log/test]
#[test]
fn every_program_run_in_the_sandbox_is_recorded() {
    let dir = common::scratch_dir("log-exec");
    let log = dir.join("exec.json");
    let file = std::fs::File::create(&log).expect("create the log");

    // The log descriptor is handed over by number, so it is dup2'd into place
    // in the child and its close-on-exec cleared, as the other fd tests do.
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(&file);
    let mut cmd = Command::new(sandbox_bin());
    cmd.args([
        "--bind",
        "/:/:ro",
        "--dev",
        "/dev",
        "--close-fds",
        "--log-exec",
        "9",
    ])
    .args(["/bin/sh", "-c", "/bin/true; /bin/echo ran"])
    .stdin(Stdio::null());
    // SAFETY: the hook only dup2s and clears a flag, both async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 9) < 0 || libc::fcntl(9, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().expect("spawn sandbox");
    drop(file);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "ran");

    let records = std::fs::read_to_string(&log).expect("read the log");

    // The shell itself, and both programs it ran, each found.
    for path in ["/bin/sh", "/bin/true", "/bin/echo"] {
        assert!(
            records
                .lines()
                .any(|l| l.contains(&format!("\"path\": \"{path}\""))
                    && l.contains("\"found\": true")),
            "{path} is missing from the log:\n{records}"
        );
    }

    // Records are one JSON document per line, so a reader gets whole ones as
    // they happen rather than waiting for the sandbox to finish.
    for line in records.lines() {
        assert!(
            line.starts_with('{') && line.ends_with('}'),
            "not a record: {line}"
        );
        assert!(line.contains("\"pid\":"), "no pid: {line}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}
