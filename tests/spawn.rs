//! Integration tests for [`Config::spawn`], which must run single-threaded.
//!
//! `spawn` forks, and between the fork and the sandboxed program's `execve` the
//! child allocates. That is only sound if the forking process has one thread:
//! otherwise the child inherits locks held by threads that do not exist there,
//! and the first allocation blocks on one forever. It is why `spawn` is
//! `unsafe`, and the caller is the only one who can satisfy it.
//!
//! A `#[test]` cannot. `cargo test` runs the harness on a thread pool, so a
//! test calling `spawn` breaks the contract no matter how it is written --
//! serialising them with a mutex would not help, since the other threads still
//! exist. `--test-threads=1` happens to work, but it makes the whole suite
//! serial to satisfy four tests, and it is a convention nothing enforces: the
//! next person to run plain `cargo test` gets a hang with no explanation.
//!
//! So this target sets `harness = false` and runs them from its own `main`,
//! which is genuinely single-threaded. The precondition holds because of how
//! the binary is built rather than because of how it is invoked, and the rest
//! of the suite is free to run in parallel.
//!
//! Everything here therefore runs in sequence, on the main thread, and nothing
//! in this file may spawn one.

mod common;

use common::{no_new_privs, sigchld_blocked, tool};
use sandbox::config::{Config, Namespaces};
use std::process::Command;

/// The same base sandbox `tests/config.rs` uses: an unprivileged user
/// namespace with a read-only `/usr` and `/etc`, the merged-usr compatibility
/// symlinks and a fresh `/proc`.
fn base_config() -> Config {
    Config::new()
        .unshare(Namespaces::USER)
        .bind_ro("/usr", "/usr")
        .bind_ro("/etc", "/etc")
        .symlink("usr/bin", "/bin")
        .symlink("usr/lib", "/lib")
        .symlink("usr/lib64", "/lib64")
        .symlink("usr/sbin", "/sbin")
        .proc("/proc")
}

/// `spawn` builds a sandbox from inside this test binary, with no `sandbox`
/// executable involved anywhere. This is the claim that the crate is a library
/// rather than a wrapper around a program you have to install separately.
fn spawn_needs_no_sandbox_executable() {
    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 5"]);

    // SAFETY: this binary sets `harness = false` and runs its tests from
    // `main`, so the process has exactly one thread. See the module docs.
    let sandbox = unsafe { cfg.spawn() }.expect("fork");
    assert_ne!(sandbox.pid(), 0);
    assert_eq!(sandbox.wait().expect("wait"), 5);
}

/// The exit status comes back through the fork intact, signals included.
fn spawn_reports_the_sandboxed_program_status() {
    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 0"]);
    // SAFETY: single-threaded; see the module docs.
    assert_eq!(unsafe { cfg.spawn() }.unwrap().wait().unwrap(), 0);

    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 42"]);
    // SAFETY: as above.
    assert_eq!(unsafe { cfg.spawn() }.unwrap().wait().unwrap(), 42);

    // Killed by a signal is 128 + n, as a shell reports it.
    let cfg = base_config().command([tool("sh").as_str(), "-c", "kill -9 $$"]);
    // SAFETY: as above.
    assert_eq!(unsafe { cfg.spawn() }.unwrap().wait().unwrap(), 128 + 9);
}

/// A sandbox that cannot be built reports why on stderr and fails, which
/// surfaces as the status rather than as an error from `spawn` -- by then it is
/// the forked process's failure, not the caller's.
fn spawn_reports_a_failed_setup_through_the_status() {
    let cfg = Config::new()
        .bind_ro("/usr", "/usr")
        .bind_ro("/nonexistent-source-path", "/x")
        .command([tool("sh").as_str(), "-c", "exit 0"]);
    // SAFETY: single-threaded; see the module docs.
    let status = unsafe { cfg.spawn() }.expect("fork").wait().expect("wait");
    assert_ne!(
        status, 0,
        "a sandbox that cannot be built must not report 0"
    );
}

/// The reason the work happens on the far side of a fork: building a sandbox
/// takes over the process that does it, and none of that may happen to a
/// caller.
///
/// Each assertion corresponds to something the sandbox does to its own process
/// during setup -- latching `PR_SET_NO_NEW_PRIVS`, blocking `SIGCHLD`, and
/// reaping every zombie it can find.
fn spawn_leaves_the_callers_process_alone() {
    assert_eq!(no_new_privs(), 0, "test process started with the latch set");
    assert!(
        !sigchld_blocked(),
        "test process started with SIGCHLD blocked"
    );

    // A child of *ours*, which the sandbox must not reap out from under us.
    let mut ours = Command::new(tool("sh"))
        .args(["-c", "exit 23"])
        .spawn()
        .expect("spawn our own child");
    std::thread::sleep(std::time::Duration::from_millis(200));

    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 5"]);
    // SAFETY: single-threaded; see the module docs.
    let status = unsafe { cfg.spawn() }.expect("fork").wait().expect("wait");
    assert_eq!(status, 5, "the sandbox itself should have run");

    assert_eq!(
        no_new_privs(),
        0,
        "spawn latched PR_SET_NO_NEW_PRIVS on the calling process"
    );
    assert!(
        !sigchld_blocked(),
        "spawn left SIGCHLD blocked in the calling process"
    );
    let ours = ours
        .wait()
        .expect("our child's status was reaped by the sandbox");
    assert_eq!(
        ours.code(),
        Some(23),
        "our own child's status did not survive"
    );
}

/// Run every test in sequence, reporting in the shape `cargo test` output
/// already has so the difference is not jarring.
///
/// A failure is caught rather than allowed to unwind out of `main`, so one
/// broken test does not hide the results of the ones after it.
fn main() {
    let tests: [(&str, fn()); 4] = [
        (
            "spawn_needs_no_sandbox_executable",
            spawn_needs_no_sandbox_executable,
        ),
        (
            "spawn_reports_the_sandboxed_program_status",
            spawn_reports_the_sandboxed_program_status,
        ),
        (
            "spawn_reports_a_failed_setup_through_the_status",
            spawn_reports_a_failed_setup_through_the_status,
        ),
        (
            "spawn_leaves_the_callers_process_alone",
            spawn_leaves_the_callers_process_alone,
        ),
    ];

    // `cargo test` passes the libtest arguments through to us. A name filter is
    // the one worth honouring; the rest describe a harness this target does not
    // have, and --test-threads in particular is exactly what it exists to stop
    // mattering.
    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));

    println!("\nrunning {} tests", tests.len());
    let mut failed = 0;
    let mut ran = 0;

    for (name, test) in tests {
        if let Some(f) = &filter
            && !name.contains(f.as_str())
        {
            continue;
        }
        ran += 1;
        print!("test {name} ... ");
        // Nothing else in this process may run concurrently, so the panic
        // message ordering stays readable.
        match std::panic::catch_unwind(test) {
            Ok(()) => println!("ok"),
            Err(_) => {
                println!("FAILED");
                failed += 1;
            }
        }
    }

    let verdict = if failed == 0 { "ok" } else { "FAILED" };
    println!(
        "\ntest result: {verdict}. {} passed; {failed} failed; {} filtered out\n",
        ran - failed,
        tests.len() - ran,
    );

    if failed > 0 {
        std::process::exit(1);
    }
}
