//! Integration tests for `--seccomp-profile root-emulation`.
//!
//! The profile's defining property is that it has no consistency behind it: a
//! call reports success and nothing happened. That is only observable by making
//! the call and then looking, which is what these do.

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

mod common;

use common::{sandbox_bin, stderr, stdout};
use std::process::{Command, Stdio};

/// Run a shell script inside a sandbox with a tmpfs to write into.
fn in_sandbox(extra: &[&str], script: &str) -> std::process::Output {
    let mut cmd = Command::new(sandbox_bin());
    cmd.args(["--bind", "/:/", "--tmpfs", "/tmp"]);
    cmd.args(extra);
    cmd.args(["/bin/sh", "-c", script]);
    cmd.stdin(Stdio::null());
    cmd.output().expect("spawn sandbox")
}

fn sandbox_usable() -> bool {
    Command::new(sandbox_bin())
        .args(["--bind", "/:/", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Without the profile the call fails, which is what makes the sandbox honest
/// and what stops a package manager finishing.
//
// [spec:sandbox:def:seccomp.root-emulation/test]
#[test]
fn without_the_profile_a_privileged_call_fails() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let out = in_sandbox(&[], "touch /tmp/f && chown 65534 /tmp/f");
    assert!(
        !out.status.success(),
        "chown must fail without the profile; stderr: {}",
        stderr(&out),
    );
}

/// With it the call reports success and the ownership is unchanged. Both halves
/// matter: the first is why a build finishes, the second is why this is not a
/// security feature.
//
// [spec:sandbox:def:seccomp.root-emulation/test]
#[test]
fn the_call_succeeds_and_nothing_happens() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let out = in_sandbox(
        &["--seccomp-profile", "root-emulation"],
        "touch /tmp/f && chown 65534 /tmp/f && echo ok; ls -n /tmp/f",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let text = stdout(&out);
    assert!(text.contains("ok"), "chown did not report success: {text}");
    assert!(
        !text.contains(" 65534 "),
        "the ownership actually changed, so this is not the zero-consistency \
         emulation it claims to be: {text}",
    );
}

/// A device node is faked and nothing appears; a FIFO is created for real. The
/// build needs no privilege for the second and may go on to use it, so faking
/// it would cost something the build can act on.
//
// [spec:sandbox:req:seccomp.root-emulation-syscalls/test]
#[test]
fn a_device_node_is_faked_and_a_fifo_is_not() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let out = in_sandbox(
        &["--seccomp-profile", "root-emulation"],
        "mknod /tmp/dev c 1 3 && echo mknod-ok; \
         test -e /tmp/dev && echo dev-exists || echo dev-absent; \
         mkfifo /tmp/fifo && echo fifo-ok; \
         test -p /tmp/fifo && echo fifo-is-a-fifo",
    );

    let text = stdout(&out);
    assert!(text.contains("mknod-ok"), "mknod did not succeed: {text}");
    assert!(
        text.contains("dev-absent"),
        "a device node was actually created: {text}",
    );
    assert!(text.contains("fifo-ok"), "mkfifo failed: {text}");
    assert!(
        text.contains("fifo-is-a-fifo"),
        "the FIFO was faked too, which the build can act on: {text}",
    );
}
