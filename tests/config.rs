//! Integration tests for [`sandbox::config::Config`], the typed front end.
//!
//! The unit tests in `src/config/` pin the exact arguments a `Config`
//! serialises to. These check the other half: that a `Config` actually builds
//! the sandbox it describes.
//!
//! Both ways of running one are covered. `spawn` forks and does the work here,
//! with no `sandbox` executable involved at all -- that is the point of it, and
//! `spawn_needs_no_sandbox_executable` is the test that says so. `to_command`
//! invokes the compiled binary, which is what the rest use, since it also
//! exercises the argument round-trip.

mod common;

use common::{sandbox_bin, scratch_dir, stderr, stdout, tool};
use sandbox::config::{Bind, Config, Namespaces, Tmpfs};
use std::process::{Command, Output, Stdio};

/// Run the sandbox described by `cfg`, with nothing added.
fn run_config(cfg: &Config) -> Output {
    cfg.to_command(sandbox_bin())
        .stdin(Stdio::null())
        .output()
        .expect("failed to spawn sandbox")
}

/// A usable sandbox, built through `Config`: an unprivileged user namespace
/// with a read-only `/usr`, `/etc`, the merged-usr compatibility symlinks and a
/// fresh `/proc`. Equivalent to the `base()` argument list in `run.rs`.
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

/// A config equivalent to the argument-based base must produce a working
/// sandbox, which is the claim that the typed front end is complete enough to
/// be worth having.
#[test]
fn a_config_drives_a_working_sandbox() {
    let cfg = base_config().command([tool("sh").as_str(), "-c", "echo from-config"]);
    let out = run_config(&cfg);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "from-config");
}

/// Each option reaches the behaviour it names, not merely a plausible-looking
/// argument.
#[test]
fn config_options_take_effect() {
    // A read-only bind is really read-only.
    let cfg = base_config()
        .bind(Bind::path("/tmp", "/w").read_only())
        .command([
            tool("sh").as_str(),
            "-c",
            "touch /w/x 2>/dev/null && echo WRITABLE || echo RO-OK",
        ]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "RO-OK");

    // perms= reaches the tmpfs.
    let cfg = base_config().tmpfs(Tmpfs::new("/t").perms(0o700)).command([
        tool("stat").as_str(),
        "-c",
        "%a",
        "/t",
    ]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "700");

    // uid needs the user namespace base_config() already asks for.
    let cfg = base_config().uid(1234).command([tool("id").as_str(), "-u"]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "1234");

    // A pid namespace plus as_pid_1 makes the command pid 1.
    let cfg = base_config().unshare(Namespaces::PID).as_pid_1().command([
        tool("sh").as_str(),
        "-c",
        "echo $$",
    ]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "1");

    // The exit status propagates.
    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 7"]);
    assert_eq!(run_config(&cfg).status.code(), Some(7));
}

/// Ordering is the property `Config` exists to preserve, so it is checked
/// through the sandbox rather than only in the serialised arguments: a tmpfs
/// mounted over a bind hides it, and the reverse does not.
#[test]
fn config_preserves_operation_order() {
    let dir = scratch_dir("cfgorder");
    std::fs::write(dir.join("marker"), b"visible\n").unwrap();

    let show = tool("sh");
    let script = "test -f /x/marker && echo BIND-VISIBLE || echo BIND-HIDDEN";

    // bind then tmpfs: the tmpfs is on top, so the marker is hidden.
    let cfg = base_config()
        .bind_ro(&dir, "/x")
        .tmpfs(Tmpfs::new("/x"))
        .command([show.as_str(), "-c", script]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "BIND-HIDDEN");

    // tmpfs then bind: the bind is on top, so the marker shows.
    let cfg = base_config()
        .tmpfs(Tmpfs::new("/x"))
        .bind_ro(&dir, "/x")
        .command([show.as_str(), "-c", script]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "BIND-VISIBLE");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Whether `PR_SET_NO_NEW_PRIVS` is set on this process. It is a one-way latch,
/// so a library that set it on its caller could never give it back.
fn no_new_privs() -> i32 {
    // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointers and only reads a flag.
    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) }
}

/// Whether `SIGCHLD` is blocked for this process.
fn sigchld_blocked() -> bool {
    // SAFETY: both pointers are to locals of the right type; the zeroed
    // sigset_t is filled in by the query itself.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut set);
        libc::sigismember(&raw const set, libc::SIGCHLD) == 1
    }
}

/// `spawn` builds a sandbox from inside this test binary, with no `sandbox`
/// executable involved anywhere. This is the claim that the crate is a library
/// rather than a wrapper around a program you have to install separately.
#[test]
fn spawn_needs_no_sandbox_executable() {
    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 5"]);

    // SAFETY: the test harness runs each test on its own thread, but nothing
    // here has spawned others, and the forked child only runs sandbox setup.
    let sandbox = unsafe { cfg.spawn() }.expect("fork");
    assert_ne!(sandbox.pid(), 0);
    assert_eq!(sandbox.wait().expect("wait"), 5);
}

/// The exit status comes back through the fork intact, signals included.
#[test]
fn spawn_reports_the_sandboxed_program_status() {
    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 0"]);
    // SAFETY: as above.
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
#[test]
fn spawn_reports_a_failed_setup_through_the_status() {
    // --uid without a user namespace, and a userns explicitly not requested.
    let cfg = Config::new()
        .bind_ro("/usr", "/usr")
        .bind_ro("/nonexistent-source-path", "/x")
        .command([tool("sh").as_str(), "-c", "exit 0"]);
    // SAFETY: as above.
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
/// reaping every zombie it can find. Both entry points are checked, because
/// both make the same promise.
#[test]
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
    // SAFETY: as above.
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

/// The same promise, for the invoke-an-installed-binary path.
#[test]
fn the_callers_process_is_left_alone() {
    let privs_before = no_new_privs();
    let sigchld_before = sigchld_blocked();
    assert_eq!(
        privs_before, 0,
        "test process started with no_new_privs set"
    );
    assert!(!sigchld_before, "test process started with SIGCHLD blocked");

    // A child of *ours*, which the sandbox must not reap out from under us.
    let mut ours = Command::new(tool("sh"))
        .args(["-c", "exit 23"])
        .spawn()
        .expect("spawn our own child");

    // Give it time to become a zombie, so it is exactly the kind of thing the
    // sandbox's own startup reaping would consume.
    std::thread::sleep(std::time::Duration::from_millis(200));

    let cfg = base_config().command([tool("sh").as_str(), "-c", "exit 5"]);
    let status = run_config(&cfg).status;
    assert_eq!(status.code(), Some(5), "the sandbox itself should have run");

    // The latch is untouched, so the caller can still gain privileges on exec.
    assert_eq!(
        no_new_privs(),
        0,
        "the sandbox latched PR_SET_NO_NEW_PRIVS on the calling process"
    );
    // The signal mask is untouched.
    assert!(
        !sigchld_blocked(),
        "the sandbox left SIGCHLD blocked in the calling process"
    );
    // And our child's exit status is still ours to collect.
    let ours = ours
        .wait()
        .expect("our child's status was reaped by someone else");
    assert_eq!(
        ours.code(),
        Some(23),
        "our own child's exit status did not survive"
    );
}

/// Environment operations are ordered too, and the sandbox applies them as it
/// replays them: `clear_env` after a `setenv` discards it, before one keeps it.
#[test]
fn config_preserves_environment_order() {
    let show = tool("sh");
    let script = "printf '%s|%s\\n' \"$A\" \"$B\"";

    let cfg = base_config()
        .setenv("A", "first")
        .clear_env()
        .setenv("B", "second")
        .command([show.as_str(), "-c", script]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "|second");

    let cfg = base_config()
        .clear_env()
        .setenv("A", "first")
        .setenv("B", "second")
        .command([show.as_str(), "-c", script]);
    assert_eq!(stdout(&run_config(&cfg)).trim(), "first|second");
}
