//! Integration tests for how setup destinations are resolved.
//!
//! Setup runs before the sandbox becomes the root, so `/newroot/<dest>` is
//! resolved against the *setup* root -- where `/oldroot` is the host's
//! filesystem. Everything here is about that gap: a destination must land
//! inside the sandbox, and no path written by a caller may reach past it.

mod common;

use common::{sandbox_bin, stderr, stdout};
use std::process::{Command, Stdio};

/// A destination is resolved by prefixing `/newroot`, so `..` is resolved by
/// the kernel afterwards and can walk back out -- to `/oldroot`, where the
/// host's filesystem is reachable for as long as setup runs. Refused before
/// any setup happens, or accepting a configuration document would be enough to
/// have your filesystem written to.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn a_destination_cannot_escape_the_sandbox_being_built() {
    let dir = common::scratch_dir("escape");
    let target = dir.join("made-it");

    // /oldroot names the host during setup; ".." is what reaches it.
    let escape = format!("../oldroot{}", target.display());
    let out = std::process::Command::new(common::sandbox_bin())
        .args(["--bind", "/usr:/usr:ro", "--dir", &escape, "/bin/true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(!out.status.success(), "the escape was accepted");
    assert!(
        !target.exists(),
        "a directory was created on the host at {}",
        target.display(),
    );

    // Absolute and still escaping: the "is it absolute" test alone would pass.
    let escape = format!("/../oldroot{}", target.display());
    let out = std::process::Command::new(common::sandbox_bin())
        .args(["--bind", "/usr:/usr:ro", "--dir", &escape, "/bin/true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(!out.status.success(), "the escape was accepted");
    assert!(
        common::stderr(&out).contains(".."),
        "{}",
        common::stderr(&out)
    );
    assert!(!target.exists(), "a directory was created on the host");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The lexical check above is not the boundary, and this is why. A symlink the
/// sandbox itself creates can point out of it, and a later destination through
/// that symlink is absolute and free of `..` -- so nothing about the path text
/// gives it away. Destinations resolve with the sandbox as the root, which is
/// what makes the escape unexpressible rather than merely detectable.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn a_destination_cannot_escape_through_a_symlink() {
    let dir = common::scratch_dir("escape-link");
    let target = dir.join("made-it");

    let out = Command::new(sandbox_bin())
        .args(["--bind", "/usr:/usr:ro"])
        .arg("--symlink")
        .arg(format!("../oldroot{}:/escape", dir.display()))
        .args(["--dir", "/escape/made-it", "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(!out.status.success(), "the escape was accepted");
    assert!(
        !target.exists(),
        "a directory was created on the host at {}",
        target.display(),
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// And the scoping must not cost what it was not meant to: a destination
/// routed through a symlink that stays inside the sandbox is a legitimate
/// thing to write, and still works.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn a_destination_may_still_follow_a_symlink_inside_the_sandbox() {
    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/usr:/usr:ro",
            "--symlink",
            "usr/bin:/bin",
            "--symlink",
            "usr/lib:/lib",
            "--symlink",
            "usr/lib64:/lib64",
            "--tmpfs",
            "/data",
            "--dir",
            "/data/real",
            "--symlink",
            "data/real:/link",
            "--dir",
            "/link/inner",
            "/bin/sh",
            "-c",
            "ls -d /data/real/inner",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "/data/real/inner");
}
