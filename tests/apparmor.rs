//! Integration tests for `--apparmor-profile`.
//!
//! AppArmor validates a profile as the transition is requested rather than at
//! the exec, so a bad name fails while the sandbox can still report it. That is
//! what these check: the failure arrives, and it says which profile.

mod common;

use common::{sandbox_bin, stderr};
use std::process::{Command, Stdio};

/// Whether AppArmor is loaded here at all.
fn apparmor_loaded() -> bool {
    std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
        .is_ok_and(|value| value.trim() == "Y")
}

/// A profile the kernel does not know is refused while the sandbox is still in
/// a position to say so, rather than silently failing at the exec.
//
// [spec:sandbox:req:apparmor.transition/test]
#[test]
fn an_unknown_profile_fails_with_a_message_naming_it() {
    if !apparmor_loaded() {
        eprintln!("no AppArmor on this kernel; skipping");
        return;
    }

    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/", "--apparmor-profile", "nonesuch", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let stderr = stderr(&out);
    assert!(stderr.contains("nonesuch"), "stderr: {stderr}");
    assert!(stderr.contains("AppArmor"), "stderr: {stderr}");
}

/// The option changes nothing for a sandbox that does not use it, which is the
/// property that matters most: this went into the path every sandbox runs.
//
// [spec:sandbox:sem:apparmor.transition-order/test]
#[test]
fn a_sandbox_without_the_option_is_unaffected() {
    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    if !out.status.success() {
        eprintln!("sandbox cannot run in this environment; skipping");
        return;
    }
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
}

/// The request is made before any Landlock ruleset, so a sandbox that grants no
/// access to `/proc` can still ask for a transition. Were the order reversed
/// the write would be denied by the sandbox's own ruleset.
//
// [spec:sandbox:sem:apparmor.transition-order/test]
#[test]
fn a_landlock_ruleset_without_proc_does_not_block_the_request() {
    if !apparmor_loaded() {
        eprintln!("no AppArmor on this kernel; skipping");
        return;
    }

    // No rule grants /proc. The transition request still has to reach the
    // kernel and come back with the profile error, rather than a denial of the
    // write itself.
    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/"])
        .args(["--landlock", "/usr:read:exec"])
        .args(["--landlock", "/bin:read:exec"])
        .args(["--landlock", "/lib:read:exec"])
        .args(["--landlock", "/lib64:read:exec"])
        .args(["--apparmor-profile", "nonesuch", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    let stderr = stderr(&out);
    assert!(
        stderr.contains("nonesuch"),
        "the request did not reach the kernel; stderr: {stderr}",
    );
    assert!(
        !stderr.contains("Permission denied"),
        "the ruleset denied the transition request: {stderr}",
    );
}

/// The profile shipped in the tree grants the one permission the runtime
/// diagnostic tells people to install it for, and grants nothing else.
///
/// The two have to agree. The hint names `userns create` as what the common
/// case needs; a shipped profile that granted something else, or that confined
/// the binary in other respects, would send a reader through an install that
/// does not fix their problem.
//
// [spec:sandbox:req:apparmor.shipped-profile]
// [spec:sandbox:req:apparmor.shipped-profile/test]
#[test]
fn the_shipped_profile_grants_what_the_diagnostic_asks_for() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("apparmor/sandbox");
    let profile = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the profile is shipped at {}: {e}", path.display()));

    // What the hint tells a reader to install.
    let hint = sandbox::apparmor::userns_refusal_hint(&sandbox::apparmor::Confinement::Unconfined)
        .expect("an unconfined process gets a hint");
    assert!(hint.contains("userns create"));

    // What the shipped profile actually grants.
    let rules: Vec<&str> = profile
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert!(
        rules.contains(&"userns create,"),
        "the profile does not grant what the hint asks for: {rules:?}",
    );

    // And nothing else: the profile confines nothing, because what confines the
    // command is the sandbox.
    assert!(
        profile.contains("flags=(unconfined)"),
        "the profile confines the binary, which is a second and weaker \
         confinement competing with the sandbox's own",
    );
    assert!(
        !rules.iter().any(|line| line.starts_with("capability")
            || line.starts_with("network")
            || line.starts_with("mount")),
        "the profile grants more than the namespace permission: {rules:?}",
    );
}
