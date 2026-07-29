//! Integration tests for the paths that only run as root.
//!
//! Everything in `run.rs` adds `--unshare user`, so until this file existed the
//! privileged branch had never been executed by a test: `acquire_privs` taking
//! its `real_uid == 0` path, the capability set it records there, and the
//! dropping that `--cap-add`/`--cap-drop` drive. That is the capability logic of
//! a sandboxing tool, and its failure mode is not a crash -- it is privileges
//! quietly left in place.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` reports them as
//! ignored rather than as passing. That distinction matters: a skipped test
//! that reports success looks exactly like one that ran, which is how this path
//! stayed uncovered. CI runs the file under `sudo` with `--ignored`, so the
//! ignoring is not the normal outcome.

mod common;

use common::{sandbox_bin, stderr, stdout};
use std::process::{Command, Output, Stdio};

/// Whether this process can exercise the privileged paths at all.
fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Bail out unless running as root.
///
/// These are `#[ignore]`d as well, so a plain `cargo test` reports them as
/// ignored rather than as passing -- a skipped test that reports success is
/// indistinguishable from one that ran, which is how the privileged path went
/// uncovered in the first place. This guard is for the case where someone runs
/// them with `--ignored` but not as root.
macro_rules! require_root {
    () => {
        assert!(
            is_root(),
            "this test needs root; CI runs this file under sudo"
        );
    };
}

/// A root sandbox with a usable `/usr` and a fresh `/proc`. No `--unshare
/// user`: that is the point of this file.
fn base() -> Vec<&'static str> {
    vec![
        "--bind",
        "/usr:/usr:ro",
        "--bind",
        "/etc:/etc:ro",
        "--symlink",
        "usr/bin:/bin",
        "--symlink",
        "usr/lib:/lib",
        "--symlink",
        "usr/lib64:/lib64",
        "--proc",
        "/proc",
    ]
}

fn run(extra: &[&str]) -> Output {
    Command::new(sandbox_bin())
        .args(base())
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .expect("failed to spawn sandbox")
}

/// Read one `/proc/self/status` field from inside the sandbox, as the hex mask
/// the kernel prints.
fn status_mask(extra: &[&str], field: &str) -> u64 {
    let mut args = extra.to_vec();
    let script = format!("grep '^{field}:' /proc/self/status");
    args.extend_from_slice(&["/bin/sh", "-c", &script]);

    let out = run(&args);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let line = stdout(&out);
    let hex = line
        .split_whitespace()
        .next_back()
        .unwrap_or_else(|| panic!("no {field} in {line:?}"));
    u64::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("{field} = {hex:?}: {e}"))
}

/// Capability bit numbers, from `<linux/capability.h>`.
const CAP_NET_ADMIN: u64 = 12;
const CAP_SYS_ADMIN: u64 = 21;

/// The privileged path builds a working sandbox at all. Nothing had run it.
#[test]
#[ignore = "needs root"]
fn a_root_sandbox_runs_without_a_user_namespace() {
    require_root!();

    let out = run(&["/bin/id", "-u"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "0", "the sandbox should still be root");
}

/// As root the sandbox starts with everything, which is what `--cap-drop` then
/// has something to take away.
#[test]
#[ignore = "needs root"]
fn root_keeps_its_capabilities_by_default() {
    require_root!();

    let eff = status_mask(&[], "CapEff");
    assert!(
        eff & (1 << CAP_SYS_ADMIN) != 0 && eff & (1 << CAP_NET_ADMIN) != 0,
        "expected a full capability set, got {eff:#x}"
    );
}

/// `--cap-drop` clears exactly the capability named, and nothing else.
#[test]
#[ignore = "needs root"]
fn cap_drop_removes_one_capability() {
    require_root!();

    let before = status_mask(&[], "CapEff");
    let after = status_mask(&["--cap-drop", "cap_sys_admin"], "CapEff");

    assert_eq!(
        after,
        before & !(1 << CAP_SYS_ADMIN),
        "dropping cap_sys_admin should clear that bit and leave the rest: \
         {before:#x} -> {after:#x}"
    );
}

/// `ALL` empties the set, and `--cap-add` after it puts back exactly what it
/// names -- which is the combination worth having, since it is how a caller
/// asks for a specific privilege rather than all of them.
#[test]
#[ignore = "needs root"]
fn cap_drop_all_then_add_leaves_only_what_was_added() {
    require_root!();

    assert_eq!(
        status_mask(&["--cap-drop", "ALL"], "CapEff"),
        0,
        "dropping ALL should leave no effective capabilities"
    );

    assert_eq!(
        status_mask(
            &["--cap-drop", "ALL", "--cap-add", "cap_net_admin"],
            "CapEff"
        ),
        1 << CAP_NET_ADMIN,
        "only the added capability should remain"
    );
}

/// `PR_SET_NO_NEW_PRIVS` is set for the sandboxed process. Outside a user
/// namespace the bounding set is deliberately left alone, and this is what
/// stops a setuid binary regaining what `--cap-drop` removed -- so it is the
/// assertion that makes the previous test mean something.
#[test]
#[ignore = "needs root"]
fn no_new_privs_is_set_for_the_sandboxed_process() {
    require_root!();

    let out = run(&["/bin/sh", "-c", "grep '^NoNewPrivs:' /proc/self/status"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).split_whitespace().next_back() == Some("1"),
        "NoNewPrivs should be set: {}",
        stdout(&out)
    );
}

/// Asking root for a user namespace takes the other branch of
/// `switch_to_user_with_privs`, which drops the bounding set because the
/// namespace handed it back.
#[test]
#[ignore = "needs root"]
fn a_user_namespace_drops_the_bounding_set() {
    require_root!();

    let outside = status_mask(&["--cap-drop", "ALL"], "CapBnd");
    assert_ne!(
        outside, 0,
        "without a user namespace the bounding set is left alone, by design"
    );

    let inside = status_mask(&["--unshare", "user", "--cap-drop", "ALL"], "CapBnd");
    assert_eq!(
        inside, 0,
        "a new user namespace hands the bounding set back, so it is cleared"
    );
}

/// A uid the sandbox cannot map is refused rather than silently ignored, even
/// for root.
#[test]
#[ignore = "needs root"]
fn changing_uid_still_needs_a_namespace() {
    require_root!();

    let out = run(&["--uid", "1000", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("requires --unshare user or --userns"),
        "stderr: {}",
        stderr(&out)
    );
}
