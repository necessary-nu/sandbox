//! Integration tests for the `bwrap` binary, ported from the upstream
//! behavioral suite `tests/test-run.sh`.
//!
//! Each test spawns the compiled `bwrap` binary (path via
//! `env!("CARGO_BIN_EXE_bwrap")`) with an argument combination and asserts on
//! stdout/stderr/exit status and, where the shell suite does, on filesystem
//! effects observed from inside the sandbox.
//!
//! These tests run *unprivileged*: upstream's `$RUN` relies on a setuid bwrap
//! (which maps to root inside), but here we always add `--unshare-user`. To get
//! a working command environment we leave bwrap's own tmpfs as the sandbox root
//! (which the sandbox user owns and can write to) and bind the host's `/usr`,
//! `/etc` read-only plus the merged-`/usr` compatibility symlinks. This host is
//! a merged-`/usr` system (`/bin -> usr/bin`, etc.), which the base reflects.

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

fn bwrap() -> &'static str {
    env!("CARGO_BIN_EXE_bwrap")
}

/// The base sandbox: an unprivileged user namespace with a working read-only
/// `/usr` (+ merged-usr symlinks), read-only `/etc`, and a fresh `/proc`. The
/// sandbox root itself is bwrap's own writable tmpfs, so `--dir`/`--file`/
/// `--symlink` targets can be created directly at `/`.
fn base() -> Vec<&'static str> {
    vec![
        "--unshare-user",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/etc",
        "/etc",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--symlink",
        "usr/sbin",
        "/sbin",
        "--proc",
        "/proc",
    ]
}

/// Run bwrap with the standard `base()` prefix plus `extra` args. Stdin is
/// `/dev/null`.
fn run(extra: &[&str]) -> Output {
    Command::new(bwrap())
        .args(base())
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .expect("failed to spawn bwrap")
}

/// Run bwrap (base + extra) feeding `data` on the child's stdin (fd 0).
fn run_stdin(extra: &[&str], data: &[u8]) -> Output {
    let mut child = Command::new(bwrap())
        .args(base())
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn bwrap");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(data)
        .expect("write stdin");
    child.wait_with_output().expect("wait bwrap")
}

/// Run bwrap (base + extra) with `data` readable on the given `fd` number
/// inside the child. Used for `--args`/`--file` on non-stdin fds: we write the
/// data to a temp file, then in a `pre_exec` hook `dup2` it onto `fd` (which
/// clears close-on-exec so it survives the exec).
fn run_with_fd(extra: &[&str], fd: i32, data: &[u8]) -> Output {
    let path = scratch_path("argsfd");
    std::fs::write(&path, data).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(&file);

    let mut cmd = Command::new(bwrap());
    cmd.args(base())
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            // Move the data fd onto the requested number. If it already *is*
            // that number, dup2 is a no-op that leaves FD_CLOEXEC set, so we
            // must clear it explicitly or the fd vanishes at exec.
            if raw != fd && libc::dup2(raw, fd) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().expect("failed to spawn bwrap");
    drop(file);
    let _ = std::fs::remove_file(&path);
    out
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A unique path under the system temp dir (not created).
fn scratch_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("bwrap-test-{}-{}-{}", std::process::id(), tag, n))
}

/// A freshly-created unique scratch directory.
fn scratch_dir(tag: &str) -> PathBuf {
    let p = scratch_path(tag);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

// ---------------------------------------------------------------------------
// Basic argument handling / end-to-end
// ---------------------------------------------------------------------------

// Ported from test-run.sh "Help works".
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
#[test]
fn help_works() {
    let out = Command::new(bwrap())
        .arg("--help")
        .output()
        .expect("spawn bwrap --help");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains("usage:"), "help output missing usage: {s}");
}

// Ported from test-run.sh error-handling: an unrecognized option must be
// rejected with a diagnostic, not silently treated as the command.
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn unknown_option_rejected() {
    let out = run(&["--this-is-not-an-option", "true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Unknown option --this-is-not-an-option"),
        "stderr: {}",
        stderr(&out)
    );
}

// End-to-end smoke: a plain read-only-root sandbox runs a command and exits 0.
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn ro_bind_runs_command() {
    let out = run(&["/bin/echo", "hello-sandbox"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "hello-sandbox");
}

// Ported from test-run.sh "we can run with --": everything after `--` is the
// command, and option-looking argv0s are defanged.
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn double_dash_defangs_options() {
    // `--dev-bind` after `--` must be treated as a (nonexistent) command name,
    // not an option, so exec fails rather than mounting anything.
    let out = run(&["--", "--dev-bind", "/dev", "/dev"]);
    assert!(
        !out.status.success(),
        "`--dev-bind` after -- should not have been interpreted as an option"
    );
    // And a normal command after -- runs fine.
    let out = run(&["--", "/bin/echo", "hi"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "hi");
}

// Ported from test-run.sh "we can parse arguments from a fd": `--args FD`
// reads NUL-separated arguments from the given file descriptor.
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn args_from_fd() {
    // NUL-separated argument stream: `--dir DEST`.
    let args_data = b"--dir\0/fromargs/deep\0";
    let out = run_with_fd(
        &["--args", "3", "/usr/bin/test", "-d", "/fromargs/deep"],
        3,
        args_data,
    );
    assert!(
        out.status.success(),
        "args-from-fd failed; stderr: {}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// Mount operations (setup-newroot)
// ---------------------------------------------------------------------------

// --bind exposes a writable host directory; writes inside are visible.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn bind_writable() {
    let dir = scratch_dir("bind");
    std::fs::write(dir.join("hostfile"), b"from-host\n").unwrap();
    let mount = format!("{}", dir.display());
    let out = run(&[
        "--bind",
        &mount,
        "/w",
        "/bin/sh",
        "-c",
        "cat /w/hostfile && echo written > /w/newfile && cat /w/newfile",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "from-host\nwritten\n");
    // The write really landed on the host directory.
    assert_eq!(
        std::fs::read_to_string(dir.join("newfile")).unwrap(),
        "written\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Ported from test-run.sh "error prefixing": binding a nonexistent source
// fails with a `bwrap:`-prefixed "Can't find source path" diagnostic.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn bind_nonexistent_source_errors() {
    let out = run(&["--bind", "/source-enoent", "/dest", "true"]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(
        e.contains("bwrap:") && e.contains("Can't find source path") && e.contains("source-enoent"),
        "stderr: {e}"
    );
}

// --dev-bind can bind real device nodes into the sandbox.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn dev_bind_devices() {
    let out = run(&[
        "--dev-bind",
        "/dev",
        "/dev",
        "/bin/sh",
        "-c",
        "test -c /dev/null && test -c /dev/urandom && echo devok",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "devok");
}

// Ported from test-run.sh "can mount /proc": a fresh procfs is mounted.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn proc_mount() {
    let out = run(&["/usr/bin/test", "-f", "/proc/self/status"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

// Ported from test-run.sh "--symlink works": `--symlink` creates a symlink at
// the destination pointing at the given target.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn symlink_creates_link() {
    let out = run(&[
        "--symlink",
        "/dev/null",
        "/mylink",
        "/usr/bin/readlink",
        "/mylink",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "/dev/null");
}

// Ported from test-run.sh "--symlink doesn't overwrite a conflicting symlink":
// two --symlink ops at the same dest with different targets is an error.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn symlink_conflict_errors() {
    let out = run(&[
        "--symlink",
        "/dev/null",
        "/s",
        "--symlink",
        "/dev/full",
        "/s",
        "true",
    ]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(
        e.contains("Can't make symlink") && e.contains("existing destination is /dev/null"),
        "stderr: {e}"
    );
}

// Ported from test-run.sh "--dir": `--dir` creates a directory (including
// missing parents).
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn dir_creates_nested() {
    let out = run(&["--dir", "/a/b/c", "/usr/bin/test", "-d", "/a/b/c"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

// Ported from test-run.sh "Directories created explicitly have expected
// permissions": `--chmod` sets the mode of a just-created dir.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn chmod_sets_mode() {
    let out = run(&[
        "--dir",
        "/cd",
        "--chmod",
        "1755",
        "/cd",
        "/usr/bin/stat",
        "-c",
        "%a",
        "/cd",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1755");
}

// Ported from test-run.sh "Directories created explicitly...": `--perms`
// applies to the following `--dir`.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn perms_dir_mode() {
    let out = run(&[
        "--perms",
        "1741",
        "--dir",
        "/pd",
        "/usr/bin/stat",
        "-c",
        "%a",
        "/pd",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1741");
}

// Ported from test-run.sh read-only enforcement (the /etc/shadow cases): a
// path mounted with `--ro-bind` cannot be written to from inside.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn ro_bind_is_read_only() {
    // /etc is bound read-only by base(); attempting to create a file fails.
    let out = run(&[
        "/bin/sh",
        "-c",
        "echo x > /etc/bwrap-test-should-fail 2>/proc/self/fd/2",
    ]);
    assert!(
        !out.status.success(),
        "write to --ro-bind path unexpectedly succeeded"
    );
    assert!(
        stderr(&out).contains("Read-only file system"),
        "stderr: {}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// --file / --bind-data (data written via a file descriptor)
// ---------------------------------------------------------------------------

// Ported from test-run.sh "files have expected permissions": `--file FD DEST`
// copies fd contents to DEST with default mode 0666.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn file_from_fd_default_perms() {
    let out = run_stdin(
        &[
            "--file",
            "0",
            "/myfile",
            "/bin/sh",
            "-c",
            "cat /myfile; echo; stat -c %a /myfile",
        ],
        b"file-contents",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "file-contents\n666\n");
}

// Ported from test-run.sh "files have expected permissions": `--perms` before
// `--file` overrides the default mode.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn file_from_fd_custom_perms() {
    let out = run_stdin(
        &[
            "--perms",
            "0640",
            "--file",
            "0",
            "/myfile",
            "/usr/bin/stat",
            "-c",
            "%a",
            "/myfile",
        ],
        b"x",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "640");
}

// Ported from test-run.sh "files have expected permissions": `--bind-data FD
// DEST` bind-mounts fd contents at DEST with default mode 0600.
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn bind_data_default_perms() {
    let out = run_stdin(
        &[
            "--bind-data",
            "0",
            "/mydata",
            "/bin/sh",
            "-c",
            "cat /mydata; echo; stat -c %a /mydata",
        ],
        b"bind-data-contents",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "bind-data-contents\n600\n");
}

// ---------------------------------------------------------------------------
// Namespaces / identity
// ---------------------------------------------------------------------------

// Ported from test-run.sh "can run as pid 1": `--unshare-pid --as-pid-1` makes
// the child PID 1 in its own PID namespace.
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
#[test]
fn unshare_pid_as_pid_1() {
    let out = run(&["--unshare-pid", "--as-pid-1", "/bin/sh", "-c", "echo $$"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1");
}

// Ported from test-specifying-userns / hostname handling: `--unshare-uts
// --hostname NAME` sets the hostname inside the new UTS namespace.
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn unshare_uts_hostname() {
    let out = run(&[
        "--unshare-uts",
        "--hostname",
        "sandboxhost",
        "/bin/hostname",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "sandboxhost");
}

// `--hostname` without `--unshare-uts` is rejected during arg parsing.
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn hostname_requires_unshare_uts() {
    let out = run(&["--hostname", "nope", "true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Specifying --hostname requires --unshare-uts"),
        "stderr: {}",
        stderr(&out)
    );
}

// `--unshare-user --uid N` writes a uid map so the process sees uid N inside.
// [spec:bubblewrap:sem:bubblewrap.write-uid-gid-map-fn/test]
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
#[test]
fn uid_gid_mapping() {
    let out = run(&["--uid", "0", "--gid", "0", "/bin/sh", "-c", "id -u; id -g"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "0\n0\n");

    let out = run(&["--uid", "1000", "/usr/bin/id", "-u"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1000");
}

// ---------------------------------------------------------------------------
// Exit-status propagation
// ---------------------------------------------------------------------------

// Ported from test-run.sh json-status "exit-code" checks: a child that exits
// with status N makes bwrap exit N.
// [spec:bubblewrap:sem:bubblewrap.propagate-exit-status-fn/test]
// [spec:bubblewrap:sem:bubblewrap.report-child-exit-status-fn/test]
#[test]
fn exit_code_propagates() {
    for code in [0, 1, 42, 17] {
        let out = run(&["/bin/sh", "-c", &format!("exit {code}")]);
        assert_eq!(
            out.status.code(),
            Some(code),
            "expected exit {code}, stderr: {}",
            stderr(&out)
        );
    }
}

// A child killed by signal N makes bwrap exit 128+N (bash convention).
// [spec:bubblewrap:sem:bubblewrap.propagate-exit-status-fn/test]
// [spec:bubblewrap:sem:bubblewrap.report-child-exit-status-fn/test]
#[test]
fn killed_by_signal_exit_code() {
    // SIGKILL == 9 -> 137
    let out = run(&["/bin/sh", "-c", "kill -9 $$"]);
    assert_eq!(
        out.status.code(),
        Some(137),
        "expected 128+SIGKILL, stderr: {}",
        stderr(&out)
    );
    // SIGTERM == 15 -> 143
    let out = run(&["/bin/sh", "-c", "kill -TERM $$"]);
    assert_eq!(out.status.code(), Some(143), "stderr: {}", stderr(&out));
}

// Ported from test-run.sh "exec failure doesn't include exit-code": failing to
// exec the command is an error exit (not a normal child exit code).
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
#[test]
fn exec_failure_errors() {
    // "/" is a directory, not an executable.
    let out = run(&["/"]);
    assert!(!out.status.success());
}

// ---------------------------------------------------------------------------
// die-with-parent
// ---------------------------------------------------------------------------

// Ported from test-run.sh "die with parent": smoke-test that the option is
// accepted and the sandbox still runs to completion (both with and without
// --unshare-pid). The full parent-death propagation is exercised by
// die_with_parent_kills_child below.
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
#[test]
fn die_with_parent_accepted() {
    let out = run(&["--die-with-parent", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["--die-with-parent", "--unshare-pid", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

// Ported from test-run.sh "die with parent": when the process that spawned
// bwrap is killed, `--die-with-parent` causes the sandboxed child to die too.
// We start bwrap running `sleep`, kill *bwrap's parent* wrapper, and confirm
// the sandboxed sleep no longer exists.
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
#[test]
fn die_with_parent_kills_child() {
    // Intermediary shell that execs bwrap; killing this shell's process (which
    // becomes bwrap after exec) is the "parent dies" event we simulate by
    // instead killing bwrap directly and confirming the grandchild sleep dies.
    // Marker file lets us find the descendant sleep.
    let marker = scratch_path("dwp");
    let marker_s = format!("{}", marker.display());
    // Run a long sleep inside the sandbox under --die-with-parent.
    let mut child = Command::new(bwrap())
        .args(base())
        .args([
            "--die-with-parent",
            "/bin/sh",
            "-c",
            &format!("echo $$ > {marker_s}.child 2>/dev/null; exec sleep 300"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bwrap sleep");

    // Give the sandbox a moment to start the sleep.
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Count sleep-300 processes attributable to us before/after killing bwrap.
    let count_sleeps = || {
        let o = Command::new("pgrep")
            .args(["-f", "sleep 300"])
            .output()
            .expect("pgrep");
        String::from_utf8_lossy(&o.stdout).lines().count()
    };
    let before = count_sleeps();
    assert!(before >= 1, "sandboxed sleep did not start");

    // Kill bwrap (the parent of the sandbox). die-with-parent must reap sleep.
    let _ = child.kill();
    let _ = child.wait();

    // Poll for the sleep to disappear.
    let mut gone = false;
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if count_sleeps() < before {
            gone = true;
            break;
        }
    }
    let _ = std::fs::remove_file(format!("{marker_s}.child"));
    assert!(
        gone,
        "sandboxed `sleep 300` survived bwrap death despite --die-with-parent"
    );
}

// ---------------------------------------------------------------------------
// Environment / argv0
// ---------------------------------------------------------------------------

// Ported from test-run.sh "environment manipulation": --setenv/--unsetenv/
// --clearenv.
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn environment_manipulation() {
    // --setenv wins over an inherited value.
    let out = Command::new(bwrap())
        .args(base())
        .args([
            "--setenv",
            "FOO",
            "bar",
            "/bin/sh",
            "-c",
            "echo \"$FOO$BAR\"",
        ])
        .env("FOO", "wrong")
        .env("BAR", "baz")
        .stdin(Stdio::null())
        .output()
        .expect("spawn");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "barbaz");

    // --unsetenv removes an inherited value.
    let out = Command::new(bwrap())
        .args(base())
        .args([
            "--unsetenv",
            "FOO",
            "/bin/sh",
            "-c",
            "printf '%s%s' \"$FOO\" \"$BAR\"",
        ])
        .env("FOO", "wrong")
        .env("BAR", "baz")
        .stdin(Stdio::null())
        .output()
        .expect("spawn");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "baz");

    // --clearenv wipes everything (env sets only PWD-ish defaults).
    let out = Command::new(bwrap())
        .args(base())
        .args(["--clearenv", "/usr/bin/env"])
        .env("FOO", "wrong")
        .stdin(Stdio::null())
        .output()
        .expect("spawn");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        !stdout(&out).contains("FOO=wrong"),
        "clearenv leaked FOO: {}",
        stdout(&out)
    );
}

// Ported from test-run.sh "argv0 manipulation": --argv0 overrides argv[0].
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn argv0_manipulation() {
    let out = run(&["/bin/sh", "-c", "echo $0"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "/bin/sh");

    let out = run(&["--argv0", "renamed", "/bin/sh", "-c", "echo $0"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "renamed");
}

// ---------------------------------------------------------------------------
// Diagnostics / logging
// ---------------------------------------------------------------------------

// Ported from test-run.sh "warning logged for redundant --chdir".
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn redundant_chdir_warns() {
    let out = run(&["--chdir", "/", "--chdir", "/", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        combined.contains("bwrap: Only the last --chdir option will take effect"),
        "combined output: {combined}"
    );
}

// Ported from test-run.sh "--level-prefix": messages gain a <N> syslog-level
// prefix.
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
#[test]
fn level_prefix() {
    let out = run(&["--level-prefix", "--chdir", "/", "--chdir", "/", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        combined.contains("<4>bwrap: Only the last --chdir option will take effect"),
        "combined output: {combined}"
    );
}

// Ported from test-run.sh "Accepts --not-a-security-boundary".
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn/test]
// [spec:bubblewrap:sem:bubblewrap.main-fn/test]
#[test]
fn accepts_not_a_security_boundary() {
    let out = run(&["--not-a-security-boundary", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

// ---------------------------------------------------------------------------
// tmpfs / --dev
// ---------------------------------------------------------------------------

// Ported from test-run.sh "tmpfs has expected permissions".
// [spec:bubblewrap:sem:bubblewrap.setup-op-tmpfs-mount-fn/test]
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn tmpfs_permissions() {
    let dir = scratch_dir("tmpfs");
    let m = format!("{}", dir.display());
    let out = run(&[
        "--perms",
        "01777",
        "--tmpfs",
        &m,
        "/usr/bin/stat",
        "-c",
        "%a",
        &m,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1777");
    let _ = std::fs::remove_dir_all(&dir);
}

// Ported from test-run.sh "all expected devices were created".
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn/test]
#[test]
fn dev_creates_expected_devices() {
    let out = run(&[
        "--dev",
        "/dev",
        "/bin/sh",
        "-c",
        "test -c /dev/null && test -c /dev/random && echo ok",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "ok");
}
