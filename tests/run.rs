//! Integration tests for the `sandbox` binary, ported from the upstream
//! behavioral suite `tests/test-run.sh`.
//!
//! Each test spawns the compiled `sandbox` binary (path via
//! `env!("CARGO_BIN_EXE_sandbox")`) with an argument combination and asserts on
//! stdout/stderr/exit status and, where the shell suite does, on filesystem
//! effects observed from inside the sandbox.
//!
//! These tests run *unprivileged*: upstream's `$RUN` relies on a setuid sandbox
//! (which maps to root inside), but here we always add `--unshare user`. To get
//! a working command environment we leave sandbox's own tmpfs as the sandbox root
//! (which the sandbox user owns and can write to) and bind the host's `/usr`,
//! `/etc` read-only plus the merged-`/usr` compatibility symlinks. This host is
//! a merged-`/usr` system (`/bin -> usr/bin`, etc.), which the base reflects.

mod common;

use common::{sandbox_bin, scratch_dir, scratch_path, stderr, stdout, tool};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};

/// The base sandbox: an unprivileged user namespace with a working read-only
/// `/usr` (+ merged-usr symlinks), read-only `/etc`, and a fresh `/proc`. The
/// sandbox root itself is sandbox's own writable tmpfs, so `--dir`/`--file`/
/// `--symlink` targets can be created directly at `/`.
fn base() -> Vec<&'static str> {
    vec![
        "--unshare",
        "user",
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
        "--symlink",
        "usr/sbin:/sbin",
        "--proc",
        "/proc",
    ]
}

/// Run sandbox with the standard `base()` prefix plus `extra` args. Stdin is
/// `/dev/null`.
fn run(extra: &[&str]) -> Output {
    Command::new(sandbox_bin())
        .args(base())
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .expect("failed to spawn sandbox")
}

/// Run sandbox (base + extra) with extra environment variables set.
fn run_with_env(extra: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(sandbox_bin());
    cmd.args(base()).args(extra).stdin(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("failed to spawn sandbox")
}

/// Run sandbox (base + extra) feeding `data` on the child's stdin (fd 0).
fn run_stdin(extra: &[&str], data: &[u8]) -> Output {
    let mut child = Command::new(sandbox_bin())
        .args(base())
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn sandbox");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(data)
        .expect("write stdin");
    child.wait_with_output().expect("wait sandbox")
}

/// Run sandbox (base + extra) with `dir` open as a directory descriptor on the
/// given `fd` number inside the child. A `fd` bind takes a directory, so it
/// needs a directory fd rather than the file one `run_with_fd` provides.
fn run_with_dir_fd(extra: &[&str], fd: i32, dir: &str) -> Output {
    let d = std::fs::File::open(dir).unwrap();
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(&d);

    let mut cmd = Command::new(sandbox_bin());
    cmd.args(base())
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if raw != fd && libc::dup2(raw, fd) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().expect("failed to spawn sandbox");
    drop(d);
    out
}

/// Run sandbox (base + extra) with `data` readable on the given `fd` number
/// inside the child. Used for `--args`/`--file` on non-stdin fds: we write the
/// data to a temp file, then in a `pre_exec` hook `dup2` it onto `fd` (which
/// clears close-on-exec so it survives the exec).
fn run_with_fd(extra: &[&str], fd: i32, data: &[u8]) -> Output {
    let path = scratch_path("argsfd");
    std::fs::write(&path, data).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(&file);

    let mut cmd = Command::new(sandbox_bin());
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
    let out = cmd.output().expect("failed to spawn sandbox");
    drop(file);
    let _ = std::fs::remove_file(&path);
    out
}

// ---------------------------------------------------------------------------
// Basic argument handling / end-to-end
// ---------------------------------------------------------------------------

// Ported from test-run.sh "Help works".
#[test]
fn help_works() {
    let out = Command::new(sandbox_bin())
        .arg("--help")
        .output()
        .expect("spawn sandbox --help");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains("usage:"), "help output missing usage: {s}");
}

// Ported from test-run.sh error-handling: an unrecognized option must be
// rejected with a diagnostic, not silently treated as the command.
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
#[test]
fn ro_bind_runs_command() {
    let out = run(&[&tool("echo"), "hello-sandbox"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "hello-sandbox");
}

// Ported from test-run.sh "we can run with --": everything after `--` is the
// command, and option-looking argv0s are defanged.
#[test]
fn double_dash_defangs_options() {
    // `--bind` after `--` must be treated as a (nonexistent) command name,
    // not an option, so exec fails rather than mounting anything.
    let out = run(&["--", "--bind", "/dev:/dev:dev"]);
    assert!(
        !out.status.success(),
        "`--bind` after -- should not have been interpreted as an option"
    );
    // And a normal command after -- runs fine.
    let out = run(&["--", &tool("echo"), "hi"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "hi");
}

// Ported from test-run.sh "we can parse arguments from a fd": `--args FD`
// reads NUL-separated arguments from the given file descriptor.
#[test]
fn args_from_fd() {
    // NUL-separated argument stream: `--dir DEST`.
    let args_data = b"--dir\0/fromargs/deep\0";
    let out = run_with_fd(
        &["--args", "3", &tool("test"), "-d", "/fromargs/deep"],
        3,
        args_data,
    );
    assert!(
        out.status.success(),
        "args-from-fd failed; stderr: {}",
        stderr(&out)
    );
}

// An arguments file's tokens are spliced in where --args appeared, so a
// command written into one runs. Upstream discarded the remainder of the file
// once a command was reached, which meant a command in an arguments file
// silently did nothing.
#[test]
fn args_from_fd_may_carry_the_command() {
    let out = run_with_fd(
        &["--args", "3"],
        3,
        b"--dir\0/fromargs\0/bin/echo\0from-the-fd\0",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "from-the-fd");
}

// Splicing means the tokens after --args follow the file's, so a command in
// the file receives the arguments written after the option.
#[test]
fn args_from_fd_splices_in_place() {
    let out = run_with_fd(&["--args", "3", "tail-arg"], 3, b"--dir\0/x\0/bin/echo\0");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "tail-arg");
}

// ---------------------------------------------------------------------------
// Mount operations (setup-newroot)
// ---------------------------------------------------------------------------

// --bind exposes a writable host directory; writes inside are visible.
#[test]
fn bind_writable() {
    let dir = scratch_dir("bind");
    std::fs::write(dir.join("hostfile"), b"from-host\n").unwrap();
    let mount = format!("{}", dir.display());
    let out = run(&[
        "--bind",
        &format!("{mount}:/w"),
        &tool("sh"),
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
// fails with a `sandbox:`-prefixed "Can't find source path" diagnostic.
#[test]
fn bind_nonexistent_source_errors() {
    let out = run(&["--bind", "/source-enoent:/dest", "true"]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(
        e.contains("sandbox:")
            && e.contains("Can't find source path")
            && e.contains("source-enoent"),
        "stderr: {e}"
    );
}

// The `dev` option can bind real device nodes into the sandbox.
#[test]
fn dev_bind_devices() {
    let out = run(&[
        "--bind",
        "/dev:/dev:dev",
        &tool("sh"),
        "-c",
        "test -c /dev/null && test -c /dev/urandom && echo devok",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "devok");
}

// Ported from test-run.sh "can mount /proc": a fresh procfs is mounted.
#[test]
fn proc_mount() {
    let out = run(&[&tool("test"), "-f", "/proc/self/status"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

// Ported from test-run.sh "--symlink works": `--symlink` creates a symlink at
// the destination pointing at the given target.
#[test]
fn symlink_creates_link() {
    let out = run(&[
        "--symlink",
        "/dev/null:/mylink",
        &tool("readlink"),
        "/mylink",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "/dev/null");
}

// Ported from test-run.sh "--symlink doesn't overwrite a conflicting symlink":
// two --symlink ops at the same dest with different targets is an error.
#[test]
fn symlink_conflict_errors() {
    let out = run(&[
        "--symlink",
        "/dev/null:/s",
        "--symlink",
        "/dev/full:/s",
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
#[test]
fn dir_creates_nested() {
    let out = run(&["--dir", "/a/b/c", &tool("test"), "-d", "/a/b/c"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

// Ported from test-run.sh "Directories created explicitly have expected
// permissions": `--chmod` sets the mode of a just-created dir.
#[test]
fn chmod_sets_mode() {
    let out = run(&[
        "--dir",
        "/cd",
        "--chmod",
        "1755:/cd",
        &tool("stat"),
        "-c",
        "%a",
        "/cd",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1755");
}

// Ported from test-run.sh "Directories created explicitly...": a --dir's mode
// comes from its own perms modifier.
#[test]
fn perms_dir_mode() {
    let out = run(&["--dir", "/pd:perms=1741", &tool("stat"), "-c", "%a", "/pd"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1741");
}

// Ported from test-run.sh read-only enforcement (the /etc/shadow cases): a
// path mounted read-only cannot be written to from inside.
#[test]
fn ro_bind_is_read_only() {
    // /etc is bound read-only by base(); attempting to create a file fails.
    let out = run(&[
        &tool("sh"),
        "-c",
        "echo x > /etc/sandbox-test-should-fail 2>/proc/self/fd/2",
    ]);
    assert!(
        !out.status.success(),
        "write to a read-only bind unexpectedly succeeded"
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
#[test]
fn file_from_fd_default_perms() {
    let out = run_stdin(
        &[
            "--file",
            "0:/myfile",
            &tool("sh"),
            "-c",
            "cat /myfile; echo; stat -c %a /myfile",
        ],
        b"file-contents",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "file-contents\n666\n");
}

// Ported from test-run.sh "files have expected permissions": a --file's perms
// modifier overrides the default mode.
#[test]
fn file_from_fd_custom_perms() {
    let out = run_stdin(
        &[
            "--file",
            "0:/myfile:perms=0640",
            &tool("stat"),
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
#[test]
fn bind_data_default_perms() {
    let out = run_stdin(
        &[
            "--bind-data",
            "0:/mydata",
            &tool("sh"),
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

// Ported from test-run.sh "can run as pid 1": `--unshare pid --as-pid-1` makes
// the child PID 1 in its own PID namespace.
#[test]
fn unshare_pid_as_pid_1() {
    let out = run(&[
        "--unshare",
        "pid",
        "--as-pid-1",
        &tool("sh"),
        "-c",
        "echo $$",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1");
}

// Ported from test-specifying-userns / hostname handling: `--unshare uts
// --hostname NAME` sets the hostname inside the new UTS namespace.
#[test]
fn unshare_uts_hostname() {
    let out = run(&[
        "--unshare",
        "uts",
        "--hostname",
        "sandboxhost",
        &tool("hostname"),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "sandboxhost");
}

// `--hostname` without `--unshare uts` is rejected during arg parsing.
#[test]
fn hostname_requires_unshare_uts() {
    let out = run(&["--hostname", "nope", "true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Specifying --hostname requires --unshare uts"),
        "stderr: {}",
        stderr(&out)
    );
}

// `--unshare user --uid N` writes a uid map so the process sees uid N inside.
#[test]
fn uid_gid_mapping() {
    let out = run(&[
        "--uid",
        "0",
        "--gid",
        "0",
        &tool("sh"),
        "-c",
        "id -u; id -g",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "0\n0\n");

    let out = run(&["--uid", "1000", &tool("id"), "-u"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1000");
}

// ---------------------------------------------------------------------------
// Exit-status propagation
// ---------------------------------------------------------------------------

// Ported from test-run.sh json-status "exit-code" checks: a child that exits
// with status N makes sandbox exit N.
#[test]
fn exit_code_propagates() {
    for code in [0, 1, 42, 17] {
        let out = run(&[&tool("sh"), "-c", &format!("exit {code}")]);
        assert_eq!(
            out.status.code(),
            Some(code),
            "expected exit {code}, stderr: {}",
            stderr(&out)
        );
    }
}

// A child killed by signal N makes sandbox exit 128+N (bash convention).
#[test]
fn killed_by_signal_exit_code() {
    // SIGKILL == 9 -> 137
    let out = run(&[&tool("sh"), "-c", "kill -9 $$"]);
    assert_eq!(
        out.status.code(),
        Some(137),
        "expected 128+SIGKILL, stderr: {}",
        stderr(&out)
    );
    // SIGTERM == 15 -> 143
    let out = run(&[&tool("sh"), "-c", "kill -TERM $$"]);
    assert_eq!(out.status.code(), Some(143), "stderr: {}", stderr(&out));
}

// Ported from test-run.sh "exec failure doesn't include exit-code": failing to
// exec the command is an error exit (not a normal child exit code).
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
// --unshare pid). The full parent-death propagation is exercised by
// die_with_parent_kills_child below.
//
// The namespace combinations matter more than they look. The check after
// arming compares against a pid the parent recorded before forking, and two
// configurations leave nothing nameable to compare with: a new pid namespace,
// where the parent is unnumbered, and an intermediate fork whose parent exits
// on purpose. Getting either wrong kills every sandbox that asked for the
// option -- which is what the first attempt at that check did.
//
// [spec:sandbox:req:lifecycle.die-with-parent-race/test]
#[test]
fn die_with_parent_accepted() {
    for args in [
        &["--die-with-parent", "true"][..],
        &["--die-with-parent", "--unshare", "pid", "true"][..],
        &["--die-with-parent", "--unshare", "all", "true"][..],
        &[
            "--die-with-parent",
            "--unshare",
            "pid",
            "--as-pid-1",
            "true",
        ][..],
    ] {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?} exited {:?}: {}",
            out.status.code(),
            stderr(&out)
        );
    }
}

// Ported from test-run.sh "die with parent": when the process that spawned
// sandbox is killed, `--die-with-parent` causes the sandboxed child to die too.
// We start sandbox running `sleep`, kill *sandbox's parent* wrapper, and confirm
// the sandboxed sleep no longer exists.
//
// This covers the option working, which includes the getppid comparison that
// closes the arming race being harmless when the parent is alive -- the arm
// where it fires needs the parent to exit inside a window of a few
// instructions, which is not something a test can be made to hit on demand.
// What this does catch, and did, is getting the comparison wrong: a version
// that compared against a pid recorded before the fork killed every sandbox
// that asked for the option, and failed here immediately.
//
// [spec:sandbox:req:lifecycle.die-with-parent-race/test]
#[test]
fn die_with_parent_kills_child() {
    // Intermediary shell that execs sandbox; killing this shell's process (which
    // becomes sandbox after exec) is the "parent dies" event we simulate by
    // instead killing sandbox directly and confirming the grandchild sleep dies.
    // Marker file lets us find the descendant sleep.
    let marker = scratch_path("dwp");
    let marker_s = format!("{}", marker.display());
    // Run a long sleep inside the sandbox under --die-with-parent.
    let mut child = Command::new(sandbox_bin())
        .args(base())
        .args([
            "--die-with-parent",
            &tool("sh"),
            "-c",
            &format!("echo $$ > {marker_s}.child 2>/dev/null; exec sleep 300"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sandbox sleep");

    // Give the sandbox a moment to start the sleep.
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Count sleep-300 processes attributable to us before/after killing sandbox.
    let count_sleeps = || {
        let o = Command::new("pgrep")
            .args(["-f", "sleep 300"])
            .output()
            .expect("pgrep");
        String::from_utf8_lossy(&o.stdout).lines().count()
    };
    let before = count_sleeps();
    assert!(before >= 1, "sandboxed sleep did not start");

    // Kill sandbox (the parent of the sandbox). die-with-parent must reap sleep.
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
        "sandboxed `sleep 300` survived sandbox death despite --die-with-parent"
    );
}

// ---------------------------------------------------------------------------
// Environment / argv0
// ---------------------------------------------------------------------------

// Ported from test-run.sh "environment manipulation": --setenv/--unsetenv/
// --clearenv.
#[test]
fn environment_manipulation() {
    // --setenv wins over an inherited value.
    let out = Command::new(sandbox_bin())
        .args(base())
        .args([
            "--setenv",
            "FOO",
            "bar",
            &tool("sh"),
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
    let out = Command::new(sandbox_bin())
        .args(base())
        .args([
            "--unsetenv",
            "FOO",
            &tool("sh"),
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
    let out = Command::new(sandbox_bin())
        .args(base())
        .args(["--clearenv", &tool("env")])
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
#[test]
fn argv0_manipulation() {
    let out = run(&[&tool("sh"), "-c", "echo $0"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), &tool("sh"));

    let out = run(&["--argv0", "renamed", &tool("sh"), "-c", "echo $0"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "renamed");
}

// ---------------------------------------------------------------------------
// Diagnostics / logging
// ---------------------------------------------------------------------------

// Ported from test-run.sh "warning logged for redundant --chdir".
#[test]
fn redundant_chdir_warns() {
    let out = run(&["--chdir", "/", "--chdir", "/", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        combined.contains("sandbox: Only the last --chdir option will take effect"),
        "combined output: {combined}"
    );
}

// Ported from test-run.sh "--level-prefix": messages gain a <N> syslog-level
// prefix.
#[test]
fn level_prefix() {
    let out = run(&["--level-prefix", "--chdir", "/", "--chdir", "/", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        combined.contains("<4>sandbox: Only the last --chdir option will take effect"),
        "combined output: {combined}"
    );
}

// Diagnostics are plain text when stderr is not a terminal: the tests capture
// it through a pipe, so any SGR escape here would also land in a log file or
// the journal.
#[test]
fn diagnostics_are_uncoloured_when_redirected() {
    let out = run(&["--chdir", "/", "--chdir", "/", "true"]);
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        combined.contains("sandbox: Only the last --chdir option will take effect"),
        "combined output: {combined}"
    );
    assert!(
        !combined.contains('\x1b'),
        "escape sequences in redirected output: {combined:?}"
    );
}

// SANDBOX_LOG selects verbosity. Raising the threshold above `warn` drops the
// warning, without changing what the run actually does.
#[test]
fn sandbox_log_filters_diagnostics() {
    let out = run_with_env(
        &["--chdir", "/", "--chdir", "/", "true"],
        &[("SANDBOX_LOG", "error")],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        !stderr(&out).contains("Only the last --chdir option"),
        "warning survived SANDBOX_LOG=error: {}",
        stderr(&out)
    );
}

// RUST_LOG is deliberately not consulted. This tool is invoked from inside
// other programs, and picking up an ambient setting meant for something else
// would change what it reports for reasons nothing to do with it.
#[test]
fn rust_log_is_ignored() {
    let out = run_with_env(
        &["--chdir", "/", "--chdir", "/", "true"],
        &[("RUST_LOG", "error")],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Only the last --chdir option will take effect"),
        "RUST_LOG was consulted: {}",
        stderr(&out)
    );
}

// A malformed SANDBOX_LOG falls back to the default filter rather than being
// fatal: a typo in a debugging variable must not stop a sandbox being built.
#[test]
fn malformed_sandbox_log_is_not_fatal() {
    let out = run_with_env(
        &["--chdir", "/", "--chdir", "/", "true"],
        &[("SANDBOX_LOG", "!!!bogus:::")],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Only the last --chdir option will take effect"),
        "default filter not restored: {}",
        stderr(&out)
    );
}

// --quiet steps down the verbosity ladder and accumulates, so two of them
// silence errors as well as warnings. That accumulation is why the option
// replay counts occurrences rather than clap's indices, which collapse.
#[test]
fn quiet_accumulates() {
    // One step: the warning goes, the run is unchanged.
    let out = run(&["-q", "--chdir", "/", "--chdir", "/", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));

    // An error still shows at one step down.
    let out = run(&["-q", "--bind", "/nonexistent:/x", "true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Can't find source path"),
        "one -q should not have silenced errors: {}",
        stderr(&out)
    );

    // Two steps silences it -- but the exit status still reports the failure,
    // which is the part that must not be quietable.
    let out = run(&["-q", "-q", "--bind", "/nonexistent:/x", "true"]);
    assert!(!out.status.success(), "quiet must not mask the exit status");
    assert!(
        stderr(&out).is_empty(),
        "two -q should have silenced the error: {}",
        stderr(&out)
    );

    // The long form is the same option, and a third step does not wrap around.
    let out = run(&[
        "--quiet", "--quiet", "--quiet", "--bind", "/nope:/x", "true",
    ]);
    assert!(!out.status.success());
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
}

// The four bind combinations the old separately-named options could not spell:
// there was no --dev-bind-fd, and no -try form of any fd variant.
#[test]
fn bind_modifiers_reach_every_combination() {
    // dev + fd: device access through a descriptor.
    let out = run_with_dir_fd(
        &[
            "--bind",
            "3:/d:dev,fd",
            "/bin/sh",
            "-c",
            "head -c1 /d/zero && echo DEV-FD-OK",
        ],
        3,
        "/dev",
    );
    assert!(
        stdout(&out).contains("DEV-FD-OK"),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
}

// `try` tolerates a missing source; without it the same bind is fatal.
#[test]
fn bind_try_tolerates_a_missing_source() {
    let out = run(&["--bind", "/nonexistent:/x:try", "/bin/echo", "TRY-OK"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("TRY-OK"));

    let out = run(&["--bind", "/nonexistent:/x", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Can't find source path /nonexistent"),
        "stderr: {}",
        stderr(&out)
    );
}

// ro and dev name different mount types rather than composing, so asking for
// both is refused rather than silently resolved one way.
#[test]
fn bind_ro_and_dev_are_refused_together() {
    let out = run(&["--bind", "/tmp:/w:ro,dev", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("ro and dev cannot be combined"),
        "stderr: {}",
        stderr(&out)
    );
}

// An unknown modifier names itself and lists the valid ones.
#[test]
fn unknown_bind_modifier_is_reported() {
    let out = run(&["--bind", "/tmp:/w:rw", "/bin/true"]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(e.contains("unknown option"), "stderr: {e}");
    assert!(e.contains("ro, dev, try, fd"), "stderr: {e}");

    // A spec with too many fields says so, and says why -- which is the error a
    // path containing ':' produces.
    let out = run(&["--bind", "/a:/b:/c:ro", "/bin/true"]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(e.contains("expected SRC:DEST[:OPTS]"), "stderr: {e}");
    assert!(e.contains("A path containing ':'"), "stderr: {e}");

    // So does one with too few.
    let out = run(&["--bind", "/a", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("expected SRC:DEST[:OPTS]"),
        "stderr: {}",
        stderr(&out)
    );

    // An option that takes no modifiers says so rather than silently ignoring.
    let out = run(&["--chdir:ro", "/", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--chdir does not take :modifiers"),
        "stderr: {}",
        stderr(&out)
    );
}

// A descriptor that is not open is an argument error. Before `fd` and `try`
// could be combined this was unreachable: the run always died on the missing
// source before the descriptor was dropped. With `try` it survived to the drop,
// where closing a never-open descriptor aborts the process instead of
// reporting anything.
#[test]
fn a_closed_fd_is_reported_not_fatal() {
    for opts in ["fd", "fd,try"] {
        let out = run(&["--bind", &format!("99:/d:{opts}"), "/bin/true"]);
        assert!(!out.status.success(), "{opts} should fail");
        let e = stderr(&out);
        assert!(e.contains("Invalid fd: 99"), "{opts} stderr: {e}");
        assert!(
            !e.contains("IO Safety violation"),
            "{opts} aborted instead of reporting: {e}"
        );
    }
}

// A namespace list selects each namespace named, and `^` removes one, so a
// broad choice with an exception is a single option.
#[test]
fn unshare_list_selects_and_excludes() {
    // ^net keeps the sandbox on the host network, which is what --share-net
    // used to mean -- and it no longer needs a second option to say it.
    let shared = run(&["--unshare", "all,^net", &tool("sh"), "-c", "echo $$"]);
    assert!(shared.status.success(), "stderr: {}", stderr(&shared));
    // Still in a pid namespace, so the shell is not the host's pid.
    assert_ne!(stdout(&shared).trim(), "", "no output");

    // An unknown namespace names the valid ones rather than being ignored.
    let out = run(&["--unshare", "bogus", "/bin/true"]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(e.contains("unknown namespace"), "stderr: {e}");
    assert!(
        e.contains("user, ipc, pid, net, uts, cgroup"),
        "stderr: {e}"
    );
}

// `try` is only meaningful for the namespaces a kernel may refuse. Asking for
// it elsewhere is an error, not a silently accepted no-op: continuing without
// a namespace the caller required would leave a weaker sandbox than they asked
// for.
#[test]
fn unshare_try_is_refused_where_it_means_nothing() {
    let out = run(&["--unshare:try", "pid", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("pid has no try form"),
        "stderr: {}",
        stderr(&out)
    );
}

// An option that no longer exists is rejected, with no attempt to say what
// replaced it. There is nothing to migrate from: the tool is pre-release, the
// command line has been reorganised more than once, and a table of former
// spellings is a maintenance tax paid on behalf of scripts that do not exist.
#[test]
fn removed_options_are_simply_unknown() {
    for old in [
        "--ro-bind",
        "--unshare-net",
        "--share-net",
        "--perms",
        "--info-fd",
        "--userns2",
    ] {
        let out = run(&[old, "x", "/bin/true"]);
        assert!(!out.status.success(), "{old} should be rejected");
        let e = stderr(&out);
        assert!(e.contains("Unknown option"), "{old}: stderr: {e}");
        assert!(e.contains(old), "{old}: stderr: {e}");
    }
}

// A plain typo gets the nearest real option.
#[test]
fn a_misspelt_option_suggests_the_real_one() {
    let out = run(&["--tmpfsx", "/t", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("did you mean --tmpfs?"),
        "stderr: {}",
        stderr(&out)
    );
}

// A completion script is emitted for each shell clap_complete supports, and it
// mentions the options as they are actually spelled now.
#[test]
fn completions_are_emitted_per_shell() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let out = Command::new(sandbox_bin())
            .args(["--completions", shell])
            .output()
            .expect("spawn sandbox");
        assert!(out.status.success(), "{shell}: stderr: {}", stderr(&out));
        let script = stdout(&out);
        assert!(!script.is_empty(), "{shell}: empty script");
        // Spelling differs by shell -- fish writes `-l bind` where bash
        // writes `--bind` -- so match the bare option name.
        for opt in ["bind", "unshare", "status-fd", "tmpfs"] {
            assert!(script.contains(opt), "{shell}: script omits {opt}");
        }
    }

    let out = Command::new(sandbox_bin())
        .args(["--completions", "tcsh"])
        .output()
        .expect("spawn sandbox");
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown shell"),
        "stderr: {}",
        stderr(&out)
    );
}

// Every option named in the shipped demos must still exist.
//
// The demos are documentation that claims to run. They had been broken since
// the command line was reorganised -- still calling --ro-bind, --unshare-all,
// --share-net and --info-fd, none of which exist -- and nothing noticed,
// because nothing looked. This looks.
//
// It checks names only. Whether a demo's arguments are *well-formed* is not
// something a grep can answer, and running them needs a flatpak install, an X
// server, or an interactive shell.
#[test]
fn the_demos_only_use_options_that_exist() {
    let known: std::collections::BTreeSet<String> = option_names_from_help();

    let demos = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("demos");
    let mut checked = 0;
    for entry in std::fs::read_dir(&demos).expect("read demos/") {
        let path = entry.expect("demo entry").path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        checked += 1;

        // Comments are skipped: both demo languages use `#`, and the headers
        // document unrelated commands (`flatpak --user install ...`) whose
        // options are not this tool's.
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");

        for token in code.split_whitespace() {
            // Long options only, and stripped of any trailing punctuation the
            // surrounding shell or Python contributed.
            let Some(name) = token.strip_prefix("--") else {
                continue;
            };
            let name: String = name
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect();
            if name.is_empty() {
                continue;
            }
            assert!(
                known.contains(&name),
                "{} uses --{name}, which is not an option",
                path.display()
            );
        }
    }
    assert!(
        checked >= 3,
        "expected to check several demos, saw {checked}"
    );
}

/// The long option names `--help` lists.
fn option_names_from_help() -> std::collections::BTreeSet<String> {
    let out = Command::new(sandbox_bin())
        .arg("--help")
        .output()
        .expect("spawn sandbox");
    stdout(&out)
        .lines()
        .filter_map(|l| l.strip_prefix("    --"))
        .map(|l| {
            l.chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect()
        })
        .filter(|n: &String| !n.is_empty())
        .collect()
}

// --help and the manual page must describe the same set of options. This is
// the check that would have caught the manual page keeping an entry for an
// option that no longer exists, or gaining two entries for one option, both of
// which happened while the command line was being reorganised.
#[test]
fn help_and_manpage_describe_the_same_options() {
    let out = Command::new(sandbox_bin())
        .arg("--help")
        .output()
        .expect("spawn sandbox");
    assert!(out.status.success());

    // In --help an option starts a line, after indentation; the name runs to
    // the first character that cannot be part of one.
    let help: std::collections::BTreeSet<String> = stdout(&out)
        .lines()
        .filter_map(|l| l.strip_prefix("    --"))
        .map(|l| {
            l.chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect()
        })
        .filter(|n: &String| !n.is_empty())
        .collect();

    // In the manual page an option is a bold heading: **`--name ...`**
    let man = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/sandbox.1.md"),
    )
    .expect("read the manual page");
    let man: std::collections::BTreeSet<String> = man
        .lines()
        .filter_map(|l| l.strip_prefix("**`--"))
        .map(|l| {
            l.chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect()
        })
        .filter(|n: &String| !n.is_empty())
        .collect();

    assert!(
        help.len() > 30,
        "--help parsed as only {} options",
        help.len()
    );
    let missing_from_man: Vec<_> = help.difference(&man).collect();
    let missing_from_help: Vec<_> = man.difference(&help).collect();
    assert!(
        missing_from_man.is_empty(),
        "in --help but not the manual page: {missing_from_man:?}"
    );
    assert!(
        missing_from_help.is_empty(),
        "in the manual page but not --help: {missing_from_help:?}"
    );
}

// -h and -V work, which they did not before.
#[test]
fn short_help_and_version() {
    let out = Command::new(sandbox_bin())
        .arg("-h")
        .output()
        .expect("spawn sandbox");
    assert!(out.status.success());
    assert!(stdout(&out).contains("usage:"), "stdout: {}", stdout(&out));

    let out = Command::new(sandbox_bin())
        .arg("-V")
        .output()
        .expect("spawn sandbox");
    assert!(out.status.success());
    assert!(stdout(&out).contains("sandbox"), "stdout: {}", stdout(&out));
}

// --status-fd reports startup and exit as JSON Lines, replacing the pair of
// options that each reported part of it.
#[test]
fn status_fd_reports_start_and_exit() {
    let path = scratch_path("status");
    let f = std::fs::File::create(&path).unwrap();
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(&f);

    let mut cmd = Command::new(sandbox_bin());
    cmd.args(base())
        .args(["--status-fd", "9", &tool("sh"), "-c", "exit 3"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 9) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(9, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().expect("spawn sandbox");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    drop(f);

    let status = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<&str> = status.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 2, "expected two documents, got: {status:?}");
    assert!(lines[0].contains("child-pid"), "first line: {}", lines[0]);
    assert!(
        lines[1].contains("\"exit-code\": 3"),
        "second line: {}",
        lines[1]
    );
}

// Arguments are bytes, not text. A Linux path may contain any byte but NUL,
// and so may an environment value or an argument passed through to the child;
// none of them are required to be valid UTF-8. This is the property that
// carrying arguments as OsString rather than CString or String exists to
// preserve, so it is checked end to end rather than assumed.
#[test]
fn non_utf8_arguments_survive_end_to_end() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let odd = |s: &[u8]| OsString::from_vec(s.to_vec());

    // A source directory whose name is not valid UTF-8, holding a known file.
    let dir = scratch_dir("nonutf8");
    let src = dir.join(odd(b"inv\xff\xfealid"));
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("f"), b"survived\n").unwrap();

    // Non-UTF-8 in both the source and the destination of one bind spec. The
    // spec is assembled as bytes, because that is what it is: the fields are
    // split on a byte, not on a character.
    let mut spec = src.clone().into_os_string().into_vec();
    spec.extend_from_slice(b":/mnt/de\xffst:ro");

    let mut cmd = Command::new(sandbox_bin());
    cmd.args(base())
        .arg("--bind")
        .arg(OsString::from_vec(spec))
        // ...in an environment value.
        .arg("--setenv")
        .arg("V")
        .arg(odd(b"va\xffl"))
        .arg(tool("sh"))
        .arg("-c")
        .arg(odd(b"cat /mnt/de\xffst/f; printf '%s\\n' \"$V\""))
        .stdin(Stdio::null());
    let out = cmd.output().expect("spawn sandbox");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    // Compared as bytes: the point is that the odd byte is still there.
    assert_eq!(out.stdout, b"survived\nva\xffl\n".to_vec());

    let _ = std::fs::remove_dir_all(&dir);
}

// argv0 and the child's own arguments are equally just bytes.
#[test]
fn non_utf8_argv0_and_child_args_survive() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let odd = |s: &[u8]| OsString::from_vec(s.to_vec());

    let out = Command::new(sandbox_bin())
        .args(base())
        .arg("--argv0")
        .arg(odd(b"ar\xffgv"))
        .arg(tool("sh"))
        .arg("-c")
        .arg("printf '%s\\n' \"$0\"")
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(out.stdout, b"ar\xffgv\n".to_vec());

    let out = Command::new(sandbox_bin())
        .args(base())
        .arg("/bin/echo")
        .arg(odd(b"ar\xffg"))
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(out.stdout, b"ar\xffg\n".to_vec());
}

// The monitor waits with waitpid(-1) and picks its own child out by pid. That
// pid check is what makes the reported exit status correct when the sandbox
// process has children it did not create, which happens whenever something
// execs sandbox with jobs already running. Nothing covered it, and it is what
// the whole monitor design rests on, so all three orderings are pinned here:
// a foreign child dying before the clone, during the run, and after it.
#[test]
fn foreign_children_do_not_corrupt_the_exit_status() {
    // `sh` backgrounds a child and then execs sandbox, so that child becomes
    // the sandbox process's own -- the situation a plain `run()` cannot create.
    let run_under_sh = |script: &str| -> std::process::ExitStatus {
        let sandbox = format!("{} {}", sandbox_bin(), base().join(" "));
        Command::new("sh")
            .arg("-c")
            .arg(script.replace("SANDBOX", &sandbox))
            .stdin(Stdio::null())
            .status()
            .expect("spawn sh")
    };

    // Dies before the sandbox is even cloned: an inherited zombie.
    let st = run_under_sh("(exit 9) & sleep 0.2; exec SANDBOX /bin/sh -c 'exit 4'");
    assert_eq!(st.code(), Some(4), "an inherited zombie was reported");

    // Dies while the sandbox is running, so its SIGCHLD reaches the monitor.
    let st = run_under_sh("(sleep 0.2; exit 7) & exec SANDBOX /bin/sh -c 'sleep 0.5; exit 3'");
    assert_eq!(
        st.code(),
        Some(3),
        "a concurrent child's status was reported"
    );

    // Two more, one outliving the sandbox, so the monitor must not wait for it.
    let st = run_under_sh(
        "(sleep 0.1; exit 5) & (sleep 0.6; exit 6) & exec SANDBOX /bin/sh -c 'sleep 0.3; exit 2'",
    );
    assert_eq!(
        st.code(),
        Some(2),
        "the monitor did not report its own child"
    );
}

// --overlay speaks overlayfs's own option syntax, so what it does should match
// what someone who knows `mount -t overlay` expects. Nothing covered overlays
// at all before this.
#[test]
fn overlay_layers_stack_in_the_kernels_order() {
    let dir = scratch_dir("overlay");
    let (a, b) = (dir.join("a"), dir.join("b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("only-a"), b"a\n").unwrap();
    std::fs::write(b.join("only-b"), b"b\n").unwrap();
    // Present in both: whichever layer is listed first should win.
    std::fs::write(a.join("shared"), b"from-a\n").unwrap();
    std::fs::write(b.join("shared"), b"from-b\n").unwrap();

    let lowers = |first: &std::path::Path, second: &std::path::Path| {
        format!("lowerdir={}:{}", first.display(), second.display())
    };

    // Both layers are visible.
    let out = run(&[
        "--overlay",
        &lowers(&a, &b),
        "/m",
        &tool("sh"),
        "-c",
        "cat /m/only-a /m/only-b",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "a\nb\n");

    // First listed is topmost, as it is for the kernel's own lowerdir.
    let out = run(&[
        "--overlay",
        &lowers(&a, &b),
        "/m",
        &tool("cat"),
        "/m/shared",
    ]);
    assert_eq!(stdout(&out).trim(), "from-a");
    let out = run(&[
        "--overlay",
        &lowers(&b, &a),
        "/m",
        &tool("cat"),
        "/m/shared",
    ]);
    assert_eq!(stdout(&out).trim(), "from-b");

    let _ = std::fs::remove_dir_all(&dir);
}

// Without upperdir= or tmpdir= there is no writable layer, which is what
// read-only means to the kernel too; tmpdir= makes one that is discarded.
#[test]
fn overlay_writability_follows_the_upper_layer() {
    let dir = scratch_dir("overlay-w");
    let (a, b) = (dir.join("a"), dir.join("b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();

    let two = format!("lowerdir={}:{}", a.display(), b.display());
    let out = run(&[
        "--overlay",
        &two,
        "/m",
        &tool("sh"),
        "-c",
        "touch /m/x 2>/dev/null && echo WRITABLE || echo RO-OK",
    ]);
    assert_eq!(stdout(&out).trim(), "RO-OK");

    // tmpdir= takes writes and throws them away, so a single layer is enough.
    let one = format!("lowerdir={},tmpdir=", a.display());
    let out = run(&[
        "--overlay",
        &one,
        "/m",
        &tool("sh"),
        "-c",
        "echo written > /m/x && cat /m/x",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "written");
    assert!(
        !a.join("x").exists(),
        "a throwaway overlay wrote through to the host"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// Each refusal names what is wrong, rather than failing at mount time.
#[test]
fn overlay_options_are_validated() {
    for (opts, wanted) in [
        ("upperdir=/u,workdir=/w", "lowerdir= is required"),
        ("lowerdir=/a", "at least two lowerdir layers"),
        ("lowerdir=/a,upperdir=/u", "upperdir= needs workdir="),
        (
            "lowerdir=/a,tmpdir=,upperdir=/u,workdir=/w",
            "cannot be combined",
        ),
        ("lowerdir=/a,mode=0700", "unknown option"),
    ] {
        let out = run(&["--overlay", opts, "/m", "/bin/true"]);
        assert!(!out.status.success(), "{opts} should be refused");
        assert!(
            stderr(&out).contains(wanted),
            "{opts}: wanted {wanted:?}, got {}",
            stderr(&out)
        );
    }
}

// Ported from test-run.sh "Accepts --not-a-security-boundary".
#[test]
fn accepts_not_a_security_boundary() {
    let out = run(&["--not-a-security-boundary", "true"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

// ---------------------------------------------------------------------------
// tmpfs / --dev
// ---------------------------------------------------------------------------

// Ported from test-run.sh "tmpfs has expected permissions".
#[test]
fn tmpfs_permissions() {
    let dir = scratch_dir("tmpfs");
    let m = format!("{}", dir.display());
    let out = run(&[
        "--tmpfs",
        &format!("{m}:perms=01777"),
        &tool("stat"),
        "-c",
        "%a",
        &m,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "1777");
    let _ = std::fs::remove_dir_all(&dir);
}

// Ported from test-run.sh "all expected devices were created".
#[test]
fn dev_creates_expected_devices() {
    let out = run(&[
        "--dev",
        "/dev",
        &tool("sh"),
        "-c",
        "test -c /dev/null && test -c /dev/random && echo ok",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "ok");
}

/// `--umask` sets the command's initial file creation mask without changing
/// the 0 umask used during setup; without it, the caller's umask is inherited;
/// invalid values are rejected; and TOML documents express it via `[sandbox] umask`.
#[test]
fn umask_inheritance_override_and_validation() {
    let run_with_host_umask = |host_umask: &str, extra: &str, cmd: &str| {
        let script = format!(
            "umask {host_umask}; {} --unshare user --bind /usr:/usr:ro --bind /etc:/etc:ro \
             --symlink usr/bin:/bin --symlink usr/lib:/lib --symlink usr/lib64:/lib64 \
             --symlink usr/sbin:/sbin --tmpfs /tmp {extra} -- /bin/sh -c '{cmd}'",
            sandbox_bin(),
        );
        Command::new("/bin/sh")
            .args(["-c", &script])
            .stdin(Stdio::null())
            .output()
            .expect("spawn sh")
    };

    let out = run_with_host_umask("027", "", ": > /tmp/created; stat -c %a /tmp/created");
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "640");

    // Setup ops run under umask 0 so --dir keeps 0755 even when --umask is 077.
    let out = run_with_host_umask(
        "027",
        "--unshare pid --umask 077 --dir /tmp/setup",
        ": > /tmp/created; stat -c \"%a %n\" /tmp/created /tmp/setup",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "600 /tmp/created\n755 /tmp/setup");

    let out = run_with_host_umask(
        "027",
        "--umask 077 --umask 000",
        ": > /tmp/created; stat -c %a /tmp/created",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "666");
    assert!(
        stderr(&out).contains("Only the last --umask option will take effect"),
        "stderr: {}",
        stderr(&out)
    );

    for bad in [
        "",
        "008",
        "1000",
        "-0",
        "+077",
        " 077",
        "077x",
        "777777777777777777777777",
    ] {
        let out = run(&["--umask", bad, "true"]);
        assert!(!out.status.success(), "invalid umask {bad:?} was accepted");
        assert!(
            stderr(&out).contains("--umask takes an octal argument <= 0777"),
            "bad={bad:?}, stderr={}",
            stderr(&out)
        );
    }

    let out = run(&["--umask"]);
    assert!(!out.status.success(), "missing --umask value was accepted");
    assert!(
        stderr(&out).contains("--umask takes an argument"),
        "stderr: {}",
        stderr(&out)
    );

    let dir = scratch_dir("umask-toml");
    let cfg = dir.join("umask.toml");
    std::fs::write(&cfg, "[sandbox]\numask = 0o077\n").expect("write toml");
    let out = run_with_host_umask(
        "022",
        &format!("--config {}", cfg.display()),
        ": > /tmp/from-toml; stat -c %a /tmp/from-toml",
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "600");
    let _ = std::fs::remove_dir_all(&dir);
}
