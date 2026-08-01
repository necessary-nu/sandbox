//! Integration tests for `--landlock`.
//!
//! Landlock is what the mount namespace cannot say: the sandbox can still
//! *name* every path it bound, and the ruleset decides what may be done with
//! one. So these tests bind the whole filesystem read-only and then check that
//! access is decided by the rules rather than by the bind.

mod common;

use common::{sandbox_bin, stderr, stdout};
use std::process::{Command, Stdio};

/// The rules a program needs before it can run at all: its own binary, the
/// loader, and the libraries.
const RUNNABLE: [&str; 4] = [
    "/usr:read:exec",
    "/bin:read:exec",
    "/lib:read:exec",
    "/lib64:read:exec",
];

/// Run `cat <path>` in a sandbox carrying `--landlock` rules.
fn read_under_landlock(rules: &[&str], path: &str) -> std::process::Output {
    let mut cmd = Command::new(sandbox_bin());
    cmd.args(["--bind", "/:/"]);
    for rule in rules {
        cmd.args(["--landlock", rule]);
    }
    cmd.args(["/bin/cat", path]);
    cmd.stdin(Stdio::null());
    cmd.output().expect("spawn sandbox")
}

/// Whether Landlock can be exercised here at all.
fn landlock_usable() -> bool {
    if sandbox::landlock::Abi::current().is_none() {
        eprintln!("no Landlock on this kernel; skipping");
        return false;
    }
    Command::new(sandbox_bin())
        .args(["--bind", "/:/", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// A path no rule covers is denied even though the sandbox bound it and can
/// name it perfectly well. That gap is the whole reason this exists.
//
// [spec:sandbox:syn:landlock.path-spec/test]
#[test]
fn a_bound_path_no_rule_covers_is_still_denied() {
    if !landlock_usable() {
        return;
    }

    // Without any rule the bind decides, and /etc is readable.
    let out = read_under_landlock(&[], "/etc/hostname");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).is_empty());

    // With rules, the ruleset decides, and /etc is not among them.
    let out = read_under_landlock(&RUNNABLE, "/etc/hostname");
    assert!(
        !out.status.success(),
        "an ungranted path must not be readable"
    );
    assert!(
        stderr(&out).contains("Permission denied"),
        "stderr: {}",
        stderr(&out),
    );
}

/// What the rules do grant still works, or the restriction would be
/// indistinguishable from a broken sandbox.
//
// [spec:sandbox:syn:landlock.path-spec/test]
#[test]
fn a_granted_hierarchy_is_readable() {
    if !landlock_usable() {
        return;
    }

    let out = read_under_landlock(&RUNNABLE, "/usr/lib/os-release");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("NAME="), "stdout: {}", stdout(&out));
}

/// The ruleset goes on after the root has been replaced and the sandbox has
/// finished building itself; a sandbox that restricted itself earlier could not
/// have completed its own setup.
//
// [spec:sandbox:sem:landlock.apply-order/test]
#[test]
fn the_sandbox_finishes_its_own_setup_before_restricting_itself() {
    if !landlock_usable() {
        return;
    }

    // A tmpfs is mounted, a directory made under it and a file bound into the
    // new root -- all after the point a naive implementation would already have
    // applied a ruleset granting none of it.
    let mut cmd = Command::new(sandbox_bin());
    cmd.args(["--bind", "/:/"]);
    cmd.args(["--tmpfs", "/tmp"]);
    cmd.args(["--dir", "/tmp/made-by-setup"]);
    for rule in RUNNABLE {
        cmd.args(["--landlock", rule]);
    }
    cmd.args(["--landlock", "/tmp:read:write"]);
    cmd.args(["/bin/sh", "-c", "ls -d /tmp/made-by-setup"]);
    cmd.stdin(Stdio::null());

    let out = cmd.output().expect("spawn sandbox");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "/tmp/made-by-setup");
}

/// A specification that is not well-formed is refused while the command line is
/// being read.
//
// [spec:sandbox:syn:landlock.path-spec/test]
#[test]
fn a_malformed_specification_is_refused() {
    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/", "--landlock", "usr:read", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("absolute"),
        "stderr: {}",
        stderr(&out)
    );

    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/", "--landlock", "/usr:sideways", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert_eq!(out.status.code(), Some(1));
    let stderr = stderr(&out);
    assert!(stderr.contains("sideways"), "stderr: {stderr}");
    assert!(
        stderr.contains("read"),
        "the error must name the rights that exist: {stderr}",
    );
}
