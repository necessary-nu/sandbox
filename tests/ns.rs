//! Integration tests for namespace-specifying behavior.
//!
//! Ported from the shell tests `tests/test-specifying-userns.sh` and
//! `tests/test-specifying-pidns.sh`. These exercise creating fresh user/pid
//! namespaces (`--unshare user`/`--unshare pid`) and joining pre-existing
//! namespaces via an inherited file descriptor (`--userns FD` / `--pidns FD`),
//! asserting that the sandboxed process lands in the expected namespace by
//! comparing `/proc/<pid>/ns/*` identities and pid==1 under a fresh pidns.

use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

const SANDBOX: &str = env!("CARGO_BIN_EXE_sandbox");

/// Read a `/proc/<pid>/ns/<kind>` symlink target as a string, e.g.
/// `"user:[4026531837]"`.
fn read_ns(pid: &str, kind: &str) -> String {
    std::fs::read_link(format!("/proc/{pid}/ns/{kind}"))
        .unwrap_or_else(|e| panic!("readlink /proc/{pid}/ns/{kind}: {e}"))
        .to_string_lossy()
        .into_owned()
}

/// This test process's own namespace of the given kind (the "host" ns).
fn host_ns(kind: &str) -> String {
    read_ns("self", kind)
}

/// Create an anonymous pipe with both ends `O_CLOEXEC`, returning
/// `(read_end, write_end)`.
///
/// `CLOEXEC` matters: the ends we keep in the parent (and the ends we don't
/// deliberately hand to a child) must not leak across `exec` into the
/// sandboxed process. In particular the release pipe's write end must stay out
/// of the sandbox, otherwise the sandbox's `cat` would hold a write end to its
/// own stdin and never observe EOF. Ends we intentionally pass to a child are
/// placed with `dup2`, which clears `CLOEXEC` on the target fd.
fn make_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as RawFd; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(rc, 0, "pipe2() failed: {}", std::io::Error::last_os_error());
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// A long-lived `sandbox` sandbox that holds a set of namespaces open (its
/// sandboxed process blocks on `cat` reading a pipe) so that another `sandbox`
/// invocation can join those namespaces via `/proc/<pid>/ns/*`.
struct Holder {
    child: Child,
    /// Host-visible pid of the sandboxed process (from `--status-fd`).
    sandbox_pid: String,
    /// Write end of the pipe feeding the sandbox's `cat`; closing it sends EOF
    /// so the sandbox exits. Wrapped in `Option` so `Drop` can close it
    /// *before* waiting on the child (struct fields otherwise drop only after
    /// the `Drop::drop` body, which would deadlock the wait).
    release: Option<OwnedFd>,
}

impl Holder {
    /// Spawn a holder sandbox with the given extra sandbox args (before the
    /// command). The sandbox runs `cat`, blocking until released.
    fn spawn(extra_args: &[&str]) -> Holder {
        let (info_r, info_w) = make_pipe();
        let (block_r, block_w) = make_pipe();
        let info_w_raw = info_w.as_raw_fd();

        let mut cmd = Command::new(SANDBOX);
        cmd.args(["--bind", "/", "/", "--status-fd", "42"])
            .args(extra_args)
            .args(["cat"])
            // The sandbox's stdin is the read end of the release pipe; `cat`
            // blocks reading it until we close the write end.
            .stdin(Stdio::from(block_r))
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // Move the info-fd write end onto fd 42 in the child so sandbox's
        // `--status-fd 42` writes the child-pid JSON where we can read it.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(info_w_raw, 42) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd.spawn().expect("spawn holder sandbox");

        // Parent keeps only info_r and block_w.
        drop(info_w);

        let sandbox_pid = read_child_pid(info_r);
        wait_for_uid_map(&sandbox_pid);

        Holder {
            child,
            sandbox_pid,
            release: Some(block_w),
        }
    }

    /// Open `/proc/<sandbox_pid>/ns/<kind>` as an fd suitable for passing to a
    /// joining `sandbox` via `--userns`/`--pidns`.
    fn ns_fd(&self, kind: &str) -> OwnedFd {
        let f = std::fs::File::open(format!("/proc/{}/ns/{kind}", self.sandbox_pid))
            .unwrap_or_else(|e| panic!("open ns fd {kind}: {e}"));
        f.into()
    }

    fn ns_id(&self, kind: &str) -> String {
        read_ns(&self.sandbox_pid, kind)
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        // Close the release pipe first so the sandbox's `cat` sees EOF and
        // exits, THEN reap the holder. Waiting before closing would deadlock.
        self.release.take();
        let _ = self.child.wait();
    }
}

/// Block until the sandboxed process's user namespace has been mapped.
///
/// `--status-fd` reports `child-pid` from the monitor, which writes that JSON
/// *before* the sandboxed child writes its own `uid_map`. A joiner that acts on
/// the pid immediately can therefore `setns()` into a user namespace with no
/// mapping yet, and any subsequent uid-dependent operation fails with EOVERFLOW
/// ("Value too large for defined data type"). Waiting for a non-empty `uid_map`
/// closes that window.
///
/// This is a race in the *test's* handshake, not in the sandbox: the same
/// pattern loses against upstream bubblewrap at the same rate.
///
/// It closes the window for serial runs (0 failures in 40, previously ~1 in
/// 30). Under `cargo test`'s default parallelism these tests still fail about
/// 1 run in 12: the holder is alive but its `uid_map` stays empty for as long
/// as we are willing to wait (a 20s deadline fails at the same rate as 5s), so
/// that is a separate stall rather than the same race — unresolved. Run this
/// suite with `--test-threads=1`.
fn wait_for_uid_map(pid: &str) {
    let path = format!("/proc/{pid}/uid_map");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        // The file exists as soon as the process does, but reads back empty
        // until something writes a mapping into it.
        if matches!(std::fs::read(&path), Ok(m) if !m.is_empty()) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    panic!(
        "timed out waiting for {path} to be populated (pid alive: {}, read: {:?})",
        std::path::Path::new(&format!("/proc/{pid}")).exists(),
        std::fs::read_to_string(&path)
    );
}

/// Read the `child-pid` value from a sandbox `--status-fd` JSON stream.
fn read_child_pid(info_r: OwnedFd) -> String {
    let mut reader = BufReader::new(std::fs::File::from(info_r));
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read info-fd");
        assert_ne!(n, 0, "EOF on info-fd before child-pid seen");
        if let Some(rest) = line.split("child-pid").nth(1) {
            let digits: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(char::is_ascii_digit)
                .collect();
            assert!(!digits.is_empty(), "no digits after child-pid in {line:?}");
            return digits;
        }
    }
}

/// Run a joining `sandbox` that setns()es into the namespaces given as
/// `(flag, fd)` pairs, then runs `readlink /proc/self/ns/<kind>`. Returns the
/// readlink output (the joined namespace identity).
fn join_and_readlink(ns_args: &[(&str, OwnedFd)], extra_args: &[&str], kind: &str) -> String {
    // Assign the ns fds to fixed numbers 11, 12, ... and build the args.
    let mut args: Vec<String> = vec!["--bind".into(), "/".into(), "/".into()];
    for e in extra_args {
        args.push((*e).into());
    }
    let mut dups: Vec<(RawFd, RawFd)> = Vec::new();
    let mut target = 11;
    for (flag, fd) in ns_args {
        args.push((*flag).into());
        args.push(target.to_string());
        dups.push((fd.as_raw_fd(), target));
        target += 1;
    }
    args.push("readlink".into());
    args.push(format!("/proc/self/ns/{kind}"));

    let mut cmd = Command::new(SANDBOX);
    cmd.args(&args);
    unsafe {
        cmd.pre_exec(move || {
            for (src, dst) in &dups {
                if libc::dup2(*src, *dst) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    // The `ns_args` OwnedFds are borrowed by this call and stay open through
    // spawn (which happens inside `output()`), so the child can dup them.
    let out = cmd.output().expect("spawn joiner sandbox");
    assert!(
        out.status.success(),
        "joiner sandbox failed: status={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Fresh user namespace: `--unshare user` puts the sandbox in a new user
/// namespace (distinct inode from the host) with uid/gid mapped to the
/// values passed via `--uid`/`--gid`.
#[test]
fn fresh_user_namespace() {
    let out = Command::new(SANDBOX)
        .args([
            "--bind",
            "/",
            "/",
            "--unshare",
            "user",
            "--uid",
            "0",
            "--gid",
            "0",
            "sh",
            "-c",
            "id -u; id -g; readlink /proc/self/ns/user",
        ])
        .output()
        .expect("spawn sandbox");
    assert!(
        out.status.success(),
        "sandbox failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "unexpected output: {stdout:?}");
    assert_eq!(lines[0], "0", "uid should be mapped to 0");
    assert_eq!(lines[1], "0", "gid should be mapped to 0");
    let sandbox_userns = lines[2];
    assert!(
        sandbox_userns.starts_with("user:["),
        "unexpected userns link: {sandbox_userns:?}"
    );
    assert_ne!(
        sandbox_userns,
        host_ns("user"),
        "sandbox should be in a fresh user namespace"
    );
}

/// Fresh user namespace with a non-zero uid/gid mapping: verifies the
/// requested `--uid`/`--gid` are what the sandbox actually sees.
#[test]
fn fresh_user_namespace_custom_ids() {
    let out = Command::new(SANDBOX)
        .args([
            "--bind",
            "/",
            "/",
            "--unshare",
            "user",
            "--uid",
            "1000",
            "--gid",
            "1000",
            "sh",
            "-c",
            "id -u; id -g",
        ])
        .output()
        .expect("spawn sandbox");
    assert!(
        out.status.success(),
        "sandbox failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, vec!["1000", "1000"], "uid/gid mapping mismatch");
}

/// Fresh pid namespace: `--unshare pid` with `--as-pid-1` puts the sandboxed
/// command as pid 1 in a new pid namespace (distinct inode from the host).
#[test]
fn fresh_pid_namespace() {
    let out = Command::new(SANDBOX)
        .args([
            "--bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--unshare",
            "user",
            "--unshare",
            "pid",
            "--as-pid-1",
            "sh",
            "-c",
            "echo $$; readlink /proc/self/ns/pid",
        ])
        .output()
        .expect("spawn sandbox");
    assert!(
        out.status.success(),
        "sandbox failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "unexpected output: {stdout:?}");
    assert_eq!(lines[0], "1", "sandbox init should be pid 1");
    let sandbox_pidns = lines[1];
    assert!(
        sandbox_pidns.starts_with("pid:["),
        "unexpected pidns link: {sandbox_pidns:?}"
    );
    assert_ne!(
        sandbox_pidns,
        host_ns("pid"),
        "sandbox should be in a fresh pid namespace"
    );
}

/// Join an existing user namespace via `--userns FD`.
///
/// Port of `tests/test-specifying-userns.sh`: a holder sandbox creates a fresh
/// user namespace; a second sandbox joins it via the holder's
/// `/proc/<pid>/ns/user` fd and must land in the *same* user namespace.
#[test]
fn join_user_namespace() {
    let holder = Holder::spawn(&["--unshare", "user"]);
    let holder_userns = holder.ns_id("user");
    assert_ne!(
        holder_userns,
        host_ns("user"),
        "holder should have a fresh user namespace"
    );

    let userns_fd = holder.ns_fd("user");
    let joined = join_and_readlink(&[("--userns", userns_fd)], &[], "user");

    assert_eq!(
        joined, holder_userns,
        "joiner should land in the holder's user namespace"
    );
}

/// Join an existing user + pid namespace via `--userns FD --pidns FD`.
///
/// Port of `tests/test-specifying-pidns.sh`: a holder sandbox creates fresh
/// user and pid namespaces; a second sandbox joins both via the holder's
/// `/proc/<pid>/ns/{user,pid}` fds and must land in the same pid namespace.
#[test]
fn join_pid_namespace() {
    let holder = Holder::spawn(&["--unshare", "user", "--unshare", "pid"]);
    let holder_pidns = holder.ns_id("pid");
    assert_ne!(
        holder_pidns,
        host_ns("pid"),
        "holder should have a fresh pid namespace"
    );

    // Joining a pid namespace requires being in the owning user namespace too,
    // hence both fds are passed, matching the shell test.
    let userns_fd = holder.ns_fd("user");
    let pidns_fd = holder.ns_fd("pid");
    let joined = join_and_readlink(
        &[("--userns", userns_fd), ("--pidns", pidns_fd)],
        &["--proc", "/proc"],
        "pid",
    );

    assert_eq!(
        joined, holder_pidns,
        "joiner should land in the holder's pid namespace"
    );
}
