//! Helpers shared by the integration test binaries.
//!
//! Each integration test file is its own crate, so this module is compiled
//! separately into each one that declares `mod common;`. That is why the
//! dead-code allow below is needed: every helper is used by at least one test
//! binary, but no binary uses all of them.
//!
//! The alternative -- a copy of these in each test file -- is worse. Duplicated
//! test helpers drift, and once `tool()` means something slightly different in
//! two files the tests using them are no longer testing the same thing.

#![allow(
    dead_code,
    reason = "each helper is used by at least one test binary; no single one uses them all, and this module is compiled into each separately"
)]

use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicU32, Ordering};

/// The compiled `sandbox` binary under test.
pub fn sandbox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sandbox")
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A unique path under the system temp dir (not created).
pub fn scratch_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("sandbox-test-{}-{}-{}", std::process::id(), tag, n))
}

/// A freshly-created unique scratch directory.
pub fn scratch_dir(tag: &str) -> PathBuf {
    let p = scratch_path(tag);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Absolute path to a host tool, resolved through `PATH` at run time.
///
/// The test sandboxes bind the host's `/usr` read-only and point the merged-usr
/// compatibility symlinks at it, so a tool living under `/usr` is reachable
/// inside the sandbox at the same path. Resolving instead of hardcoding keeps
/// these tests working where coreutils lives somewhere other than `/usr/bin`
/// (busybox systems, for instance).
///
/// Panics with an actionable message rather than failing obscurely inside the
/// sandbox if the tool is missing or lives outside `/usr`, since the latter
/// would not be bound into the sandbox at all.
pub fn tool(name: &str) -> String {
    let found = std::env::var_os("PATH")
        .and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|d| d.join(name))
                .find(|c| c.is_file())
        })
        .unwrap_or_else(|| panic!("required test tool {name:?} not found on PATH"));
    let resolved = std::fs::canonicalize(&found)
        .unwrap_or_else(|e| panic!("canonicalize {}: {e}", found.display()));
    assert!(
        resolved.starts_with("/usr"),
        "test tool {name:?} resolved to {} which is outside /usr, so it is not \
         bound into the sandbox; these tests assume a merged-/usr host",
        resolved.display()
    );
    resolved
        .to_str()
        .expect("tool path is not UTF-8")
        .to_owned()
}

/// Absolute path to one of the crate's examples.
///
/// The seccomp helper is an example rather than a binary so that `cargo install`
/// does not put a program whose whole purpose is making deliberately bad
/// syscalls onto someone's `PATH`. Examples get no `CARGO_BIN_EXE_*`, so the
/// path is derived from this test binary's own location: a test lives at
/// `target/<profile>/deps/<name>-<hash>`, beside `target/<profile>/examples/`.
///
/// `cargo test` builds examples, so this resolves during a normal test run.
pub fn example_bin(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("the test binary's own path");
    let profile = exe
        .parent()
        .and_then(std::path::Path::parent)
        .expect("a test binary lives under target/<profile>/deps/");
    let path = profile.join("examples").join(name);
    assert!(
        path.is_file(),
        "{} was not built; `cargo test` builds examples, so something else ran this",
        path.display()
    );
    path
}

/// A command's stdout, with invalid UTF-8 replaced. Tests that care about the
/// exact bytes compare `Output::stdout` directly instead.
pub fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// A command's stderr, with invalid UTF-8 replaced.
pub fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Whether `PR_SET_NO_NEW_PRIVS` is set on this process.
///
/// A one-way latch: a library that set it on its caller could never give it
/// back. Both ways of running a sandbox promise not to, so both test files
/// check it, which is why it lives here.
pub fn no_new_privs() -> i32 {
    // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointers and only reads a flag.
    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) }
}

/// Whether `SIGCHLD` is blocked for this process.
pub fn sigchld_blocked() -> bool {
    // SAFETY: both pointers are to locals of the right type; the zeroed
    // sigset_t is filled in by the query itself.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut set);
        libc::sigismember(&raw const set, libc::SIGCHLD) == 1
    }
}
