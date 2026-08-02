//! Integration tests for how `sandbox` treats file descriptors.
//!
//! A descriptor is the one thing a caller hands over by number rather than by
//! name, so both directions matter: what the sandbox takes ownership of and
//! closes, and what it leaves open for the command to inherit.

mod common;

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
