//! Integration tests for `--limit`.
//!
//! These run a shell inside the sandbox and read the limits back through
//! `ulimit`, which is the same thing the sandboxed program would see. `bash` is
//! used rather than `sh` because `ulimit -u` is a bashism and `dash` rejects it.

mod common;

use common::{sandbox_bin, stderr, stdout};
use std::process::{Command, Stdio};

/// Run `bash -c <script>` inside a sandbox carrying `extra` options.
fn in_sandbox(extra: &[&str], script: &str) -> std::process::Output {
    let mut cmd = Command::new(sandbox_bin());
    cmd.args(["--bind", "/:/"]);
    cmd.args(extra);
    cmd.args(["bash", "-c", script]);
    cmd.stdin(Stdio::null());
    cmd.output().expect("spawn sandbox")
}

/// Whether a sandbox can be created here at all; without that the assertions
/// below would be about nothing.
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

/// The limits reach the sandboxed program, and the size suffix means what it
/// says: `ulimit -v` reports kibibytes, so 2G is 2097152 of them.
//
// [spec:sandbox:syn:limits.spec/test]
#[test]
fn a_specification_reaches_the_sandboxed_program() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let out = in_sandbox(&["--limit", "nproc=64,as=2G"], "ulimit -u; ulimit -v");
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let out_text = stdout(&out);
    let reported: Vec<&str> = out_text.split_whitespace().collect();
    assert_eq!(reported, ["64", "2097152"], "stderr: {}", stderr(&out));
}

/// A limit is applied to the command and not to the sandbox's own setup, which
/// opens more descriptors than a small `nofile` would allow.
//
// [spec:sandbox:sem:limits.apply-order/test]
#[test]
fn a_small_descriptor_limit_does_not_break_the_setup() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let out = in_sandbox(&["--limit", "nofile=16"], "ulimit -n");
    assert!(
        out.status.success(),
        "the setup was held to the command's limit; stderr: {}",
        stderr(&out),
    );
    assert_eq!(stdout(&out).trim(), "16");
}

/// A limit above what the sandbox inherited is refused rather than granted, and
/// the diagnostic says which limit and what the ceiling was.
//
// [spec:sandbox:syn:limits.spec/test]
#[test]
fn raising_a_limit_is_refused_at_the_command_line() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    // Nothing inherits an unlimited process count, so asking for one is a
    // raise on any system this runs on.
    let out = in_sandbox(&["--limit", "nproc=unlimited"], "true");
    assert!(!out.status.success(), "raising a limit must not succeed");
    let stderr = stderr(&out);
    assert!(stderr.contains("nproc"), "stderr: {stderr}");
    assert!(stderr.contains("Refusing to raise"), "stderr: {stderr}");
}

/// A specification the parser cannot read is refused while the command line is
/// being read, naming the field at fault.
//
// [spec:sandbox:syn:limits.spec/test]
#[test]
fn a_malformed_specification_is_refused() {
    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/", "--limit", "nonesuch=1", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert_eq!(out.status.code(), Some(1));
    let stderr = stderr(&out);
    assert!(stderr.contains("nonesuch"), "stderr: {stderr}");
    assert!(
        stderr.contains("nproc"),
        "the error must name the limits that exist: {stderr}",
    );
}
