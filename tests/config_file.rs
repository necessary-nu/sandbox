//! Integration tests for `--config FILE`.
//!
//! The document is spliced where the option appears, exactly as `--args` is, so
//! these check composition by position rather than by any precedence rule:
//! there is none to check.

mod common;

use common::{sandbox_bin, scratch_dir, stderr, stdout};
use std::process::{Command, Stdio};

/// Write a document into a scratch directory and return its path.
fn document(tag: &str, text: &str) -> std::path::PathBuf {
    let dir = scratch_dir(tag);
    let path = dir.join("sandbox.toml");
    std::fs::write(&path, text).expect("write the document");
    path
}

/// Run a sandbox with the given options and script.
fn run(extra: &[&std::ffi::OsStr], script: &str) -> std::process::Output {
    let mut cmd = Command::new(sandbox_bin());
    cmd.args(["--bind", "/:/"]);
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

/// A document drives a real sandbox: the settings and the operations both take
/// effect on the process that ends up running.
//
// [spec:sandbox:req:config-file.splice/test]
#[test]
fn a_document_describes_a_sandbox_that_runs() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let path = document(
        "runs",
        r#"
        [sandbox]
        unshare = ["user", "pid", "uts"]
        hostname = "from-a-file"

        [[op]]
        kind = "tmpfs"
        dst = "/tmp"

        [[op]]
        kind = "setenv"
        name = "MARKER"
        value = "set"
        "#,
    );

    let out = run(
        &["--config".as_ref(), path.as_os_str()],
        "hostname; echo \"$MARKER\"; test -d /tmp && echo tmp-there",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let text = stdout(&out);
    assert!(text.contains("from-a-file"), "{text}");
    assert!(text.contains("set"), "{text}");
    assert!(text.contains("tmp-there"), "{text}");
}

/// The document takes effect where the option appears, so an option written
/// after it comes after its operations and one written before comes before.
/// That is the whole precedence model: there isn't one.
//
// [spec:sandbox:req:config-file.splice/test]
#[test]
fn the_document_composes_by_position() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let path = document(
        "position",
        "[[op]]\nkind = \"setenv\"\nname = \"V\"\nvalue = \"from-file\"\n",
    );

    // The command line's setenv comes after the document's, so it wins.
    let out = run(
        &[
            "--config".as_ref(),
            path.as_os_str(),
            "--setenv".as_ref(),
            "V".as_ref(),
            "from-argv".as_ref(),
        ],
        "echo \"$V\"",
    );
    assert_eq!(stdout(&out).trim(), "from-argv", "stderr: {}", stderr(&out));

    // Written before, the document's comes later and wins instead.
    let out = run(
        &[
            "--setenv".as_ref(),
            "V".as_ref(),
            "from-argv".as_ref(),
            "--config".as_ref(),
            path.as_os_str(),
        ],
        "echo \"$V\"",
    );
    assert_eq!(stdout(&out).trim(), "from-file", "stderr: {}", stderr(&out));
}

/// The document carries no command, so the one on the command line is still the
/// one that runs -- and the terminator `to_args` appends must not be spliced in,
/// or option parsing would end wherever the --config sat.
//
// [spec:sandbox:req:config-file.splice/test]
#[test]
fn options_after_the_document_are_still_read() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let path = document("terminator", "[[op]]\nkind = \"tmpfs\"\ndst = \"/tmp\"\n");

    // --setenv after the document is only reachable if the spliced arguments
    // did not end option parsing.
    let out = run(
        &[
            "--config".as_ref(),
            path.as_os_str(),
            "--setenv".as_ref(),
            "AFTER".as_ref(),
            "yes".as_ref(),
        ],
        "echo \"$AFTER\"",
    );
    assert_eq!(stdout(&out).trim(), "yes", "stderr: {}", stderr(&out));
}

/// The hardening controls take effect from a document, not merely serialise
/// from one. This is the invocation the file exists for: the command line that
/// wants a file is mostly `--landlock` written out a dozen times.
//
// [spec:sandbox:req:config-file.every-other-option/test]
#[test]
fn hardening_controls_take_effect_from_a_document() {
    if !sandbox_usable() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }

    let path = document(
        "hardening",
        r#"
        [sandbox]
        unshare = ["user", "pid"]
        not-a-security-boundary = true

        [sandbox.limits]
        fsize = 1024

        [sandbox.landlock]
        "/usr" = ["read", "exec"]
        "/bin" = ["read", "exec"]
        "/lib" = ["read", "exec"]
        "/lib64" = ["read", "exec"]
        "/tmp" = ["read", "write"]
        "#,
    );

    let out = run(
        &["--config".as_ref(), path.as_os_str()],
        // /tmp is granted and /etc is not, which is the whole ruleset in one
        // line. `not-a-security-boundary` keeps a kernel too old for Landlock
        // from failing the test rather than reporting what it cannot do.
        "echo written > /tmp/marker && cat /tmp/marker; cat /etc/hostname 2>&1 >/dev/null \
         || echo etc-denied",
    );

    let text = stdout(&out);
    assert!(text.contains("written"), "stderr: {}", stderr(&out));
    if stderr(&out).contains("Landlock") {
        eprintln!("kernel cannot apply the ruleset; skipping the denial");
        return;
    }
    assert!(text.contains("etc-denied"), "{text}");
}

/// A document that cannot be read, or cannot be understood, stops the sandbox
/// with the file named.
//
// [spec:sandbox:req:config-file.diagnostics/test]
#[test]
fn a_bad_document_is_reported_against_its_file() {
    let missing = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/:/",
            "--config",
            "/nonexistent-document.toml",
            "true",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr(&missing).contains("/nonexistent-document.toml"),
        "stderr: {}",
        stderr(&missing),
    );

    let path = document("bad", "[sandbox]\nhostnmae = \"typo\"\n");
    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/"])
        .arg("--config")
        .arg(&path)
        .arg("true")
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(text.contains("sandbox.toml"), "{text}");
    assert!(text.contains("hostnmae"), "{text}");
    assert!(text.contains("line 2"), "the position is missing: {text}");
}
