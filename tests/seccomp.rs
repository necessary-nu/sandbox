//! Integration tests for seccomp support, ported from `tests/test-seccomp.py`.
//!
//! The Python original uses the `seccomp` (libseccomp) Python bindings to build
//! BPF programs, exports them to a temporary file, and passes the file
//! descriptor to `sandbox` via `--seccomp FD` / `--seccomp FD`. It then
//! runs the `try_syscall` helper inside the sandbox and asserts that each
//! syscall is either blocked (fails with a specific errno) or allowed (runs and
//! fails with its "natural" errno such as `EFAULT`/`EBADF`).
//!
//! There is no libseccomp dependency here, so the classic BPF (`sock_filter`)
//! programs are assembled by hand instead. That is exactly what sandbox
//! consumes: it reads the raw `struct sock_filter[]` from the fd and hands it
//! to `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)` verbatim -- see
//! `seccomp_program_new` / `seccomp_programs_apply` in `src/core/seccomp.rs`.
//!
//! These tests are only meaningful on `x86_64` (the syscall numbers and audit
//! arch are hard-coded); on other architectures they are skipped.

#![cfg(target_arch = "x86_64")]

mod common;

use common::example_bin;
use sandbox::bpf::{Action, Filter};
use std::io::Write as _;
use std::os::unix::io::RawFd;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Command;

// --- Classic BPF opcodes (not exposed by the libc crate) -------------------
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// --- seccomp return actions (not exposed by the libc crate) ----------------
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

// AUDIT_ARCH_X86_64 == EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;

// Offsets into `struct seccomp_data`.
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

// ECONNREFUSED is used as the "blocked" marker exactly as the Python test does:
// no syscall we exercise legitimately fails with it, so seeing it proves the
// seccomp filter fired.
const ECONNREFUSED: u32 = libc::ECONNREFUSED as u32;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Build a denylist BPF program: allow everything, except return
/// `ERRNO(ECONNREFUSED)` for each syscall number in `blocked`.
///
/// Layout (for N blocked syscalls):
///   [0]         load arch
///   [1]         if arch != `x86_64` -> ALLOW
///   [2]         load nr
///   [3..3+N]    for each blocked nr: if nr == X -> ERRNO
///   [3+N]       ALLOW
///   [3+N+1]     ERRNO(ECONNREFUSED)
fn build_denylist(blocked: &[libc::c_long]) -> Vec<libc::sock_filter> {
    // The jump distances below are u8, so the program has to be short; every
    // denylist these tests build is a handful of syscalls.
    let n = u8::try_from(blocked.len()).expect("denylist fits in a u8 jump distance");
    let mut prog = Vec::new();

    // Load arch, allow anything that is not our audit arch (mirrors the Python
    // test allowing the secondary x86 arch to pass through untouched).
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH_OFFSET));
    // If arch == x86_64 fall through to the nr checks, else jump to ALLOW.
    // From here, ALLOW sits at index (3 + N); this jump is at index 1, so the
    // relative jump-false distance is (3 + N) - (1 + 1) = 1 + N.
    prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 1 + n));

    // Load the syscall number.
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR_OFFSET));

    // One equality test per blocked syscall. Each, on match, jumps forward to
    // the ERRNO instruction which is the very last instruction.
    for (i, &nr) in blocked.iter().enumerate() {
        // This test is at index (3 + i). ERRNO is at index (3 + N + 1).
        // Relative jump-true distance = (3 + N + 1) - (3 + i + 1) = N - i.
        let jt = n - u8::try_from(i).expect("index is within the denylist");
        let nr = u32::try_from(nr).expect("a syscall number is a small positive integer");
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jt, 0));
    }

    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog.push(stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | (ECONNREFUSED & SECCOMP_RET_DATA),
    ));

    prog
}

/// Serialize a BPF program into the raw byte layout sandbox expects: a flat
/// array of `struct sock_filter`, i.e. exactly what libseccomp's `export_bpf`
/// writes.
fn program_bytes(prog: &[libc::sock_filter]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(std::mem::size_of_val(prog));
    for insn in prog {
        bytes.extend_from_slice(&insn.code.to_ne_bytes());
        bytes.push(insn.jt);
        bytes.push(insn.jf);
        bytes.extend_from_slice(&insn.k.to_ne_bytes());
    }
    bytes
}

/// A pipe whose read end is inheritable (no CLOEXEC) so it survives the exec of
/// sandbox, holding the pre-written BPF bytes. Modeled on how the Python test
/// passes a temp-file fd via `pass_fds=`.
struct SeccompPipe {
    read_fd: RawFd,
}

impl SeccompPipe {
    /// Create a pipe, write `bytes` into it, and close the write end so the
    /// reader (sandbox) sees EOF once it has consumed everything.
    fn new(bytes: &[u8]) -> SeccompPipe {
        let mut fds = [0 as RawFd; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 failed: {}", std::io::Error::last_os_error());
        let (read_fd, write_fd) = (fds[0], fds[1]);

        assert!(
            bytes.len() < 60 * 1024,
            "BPF program too large to buffer in a single pipe without a writer thread",
        );

        // Write the whole (small) program, then close the write end.
        let mut w =
            unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(write_fd) };
        w.write_all(bytes).expect("write BPF program to pipe");
        drop(w); // closes write_fd -> reader gets EOF

        // Clear CLOEXEC on the read end so it is inherited across sandbox's exec.
        let flags = unsafe { libc::fcntl(read_fd, libc::F_GETFD) };
        assert!(flags >= 0, "fcntl F_GETFD failed");
        let rc = unsafe { libc::fcntl(read_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
        assert_eq!(rc, 0, "fcntl F_SETFD failed");

        SeccompPipe { read_fd }
    }
}

impl Drop for SeccompPipe {
    fn drop(&mut self) {
        unsafe { libc::close(self.read_fd) };
    }
}

/// Run `try_syscall <syscall>` inside a sandbox sandbox that has `filters`
/// applied, and return the exit code (0..255) of the helper.
///
/// `use_add_fd`: when false, use `--seccomp FD` (single program, exercises the
/// `--seccomp` parse path); when true, use one `--seccomp FD` per filter
/// (exercises stacking and the multi-program apply loop).
fn run_with_seccomp(filters: &[Vec<libc::sock_filter>], syscall: &str) -> i32 {
    let sandbox = env!("CARGO_BIN_EXE_sandbox");
    let try_syscall = example_bin("try_syscall");

    // Keep the pipes alive (and their fds open) until after the child exits.
    let pipes: Vec<SeccompPipe> = filters
        .iter()
        .map(|f| SeccompPipe::new(&program_bytes(f)))
        .collect();

    let mut cmd = Command::new(sandbox);
    cmd.arg("--bind").arg("/:/:ro");

    // --seccomp is repeatable; each occurrence loads one more program.
    for p in &pipes {
        cmd.arg("--seccomp").arg(p.read_fd.to_string());
    }

    cmd.arg(try_syscall).arg(syscall);
    cmd.stdin(std::process::Stdio::null());

    let status = cmd.status().expect("failed to spawn sandbox");
    drop(pipes);

    if let Some(code) = status.code() {
        code
    } else {
        // Killed by a signal (e.g. SIGSYS from a KILL filter): encode as
        // 128 + signal, matching shell convention, so callers can detect it.
        128 + status.signal().unwrap_or(0)
    }
}

// x86_64 syscall numbers we rely on.
const SYS_CHMOD: libc::c_long = libc::SYS_chmod;
const SYS_LISTEN: libc::c_long = libc::SYS_listen;

// Natural errnos when a syscall is *allowed* and runs with our bad arguments.
const EFAULT: i32 = libc::EFAULT;
const EBADF: i32 = libc::EBADF;
const ECONNREFUSED_I: i32 = libc::ECONNREFUSED;
const EPERM_I: i32 = libc::EPERM;

/// Sanity guard: confirm sandbox can create a user namespace here at all. If it
/// cannot, the seccomp assertions below would be meaningless. Returns true when
/// the environment supports running sandbox.
fn sandbox_usable() -> bool {
    Command::new(env!("CARGO_BIN_EXE_sandbox"))
        .args(["--bind", "/:/:ro", "true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

// Baseline: with no seccomp filter, the helper's syscalls run and fail with
// their natural errnos. This does not exercise seccomp application, so it is
// intentionally left unannotated.
#[test]
fn no_seccomp_baseline() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    let sandbox = env!("CARGO_BIN_EXE_sandbox");
    let try_syscall = example_bin("try_syscall");

    let code = |syscall: &str| -> i32 {
        Command::new(sandbox)
            .args(["--bind", "/:/:ro"])
            .args([&try_syscall, std::path::Path::new(syscall)])
            .stdin(std::process::Stdio::null())
            .status()
            .expect("spawn sandbox")
            .code()
            .expect("try_syscall not killed by signal")
    };

    assert_eq!(code("chmod"), EFAULT, "chmod should fail with EFAULT");
    assert_eq!(code("listen"), EBADF, "listen should fail with EBADF");
    assert_eq!(
        code("ioctl TIOCNOTTY"),
        EBADF,
        "ioctl should fail with EBADF"
    );
}

// A single `--seccomp` program that denies chmod (-> ECONNREFUSED) and allows
// everything else. Exercises the single-fd parse path plus reading the program
// (seccomp_program_new) and applying it (seccomp_programs_apply).
#[test]
fn seccomp_denylist_single() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    let denylist = build_denylist(&[SYS_CHMOD]);

    // chmod is on the denylist -> blocked with ECONNREFUSED.
    assert_eq!(
        run_with_seccomp(std::slice::from_ref(&denylist), "chmod"),
        ECONNREFUSED_I,
        "chmod must be blocked by the seccomp denylist",
    );

    // listen is not on the denylist -> allowed, fails naturally with EBADF.
    assert_eq!(
        run_with_seccomp(std::slice::from_ref(&denylist), "listen"),
        EBADF,
        "listen must be allowed through the seccomp denylist",
    );

    // ioctl TIOCNOTTY is not on the denylist -> allowed, EBADF.
    assert_eq!(
        run_with_seccomp(std::slice::from_ref(&denylist), "ioctl TIOCNOTTY"),
        EBADF,
        "ioctl must be allowed through the seccomp denylist",
    );
}

// Two stacked programs added via `--seccomp`: the first denies chmod,
// the second denies listen; each allows everything else. The kernel runs both
// filters and the more restrictive (ERRNO) action wins, so *both* syscalls end
// up blocked. This exercises appending multiple programs and the apply loop
// iterating over more than one program.
#[test]
fn seccomp_stacked_add_fd() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    let deny_chmod = build_denylist(&[SYS_CHMOD]);
    let deny_listen = build_denylist(&[SYS_LISTEN]);
    let filters = [deny_chmod, deny_listen];

    // chmod blocked by the first program.
    assert_eq!(
        run_with_seccomp(&filters, "chmod"),
        ECONNREFUSED_I,
        "chmod must be blocked by the first stacked program",
    );

    // listen blocked by the second program (more restrictive action wins).
    assert_eq!(
        run_with_seccomp(&filters, "listen"),
        ECONNREFUSED_I,
        "listen must be blocked by the second stacked program",
    );

    // ioctl TIOCNOTTY blocked by neither -> allowed, EBADF.
    assert_eq!(
        run_with_seccomp(&filters, "ioctl TIOCNOTTY"),
        EBADF,
        "ioctl must be allowed through both stacked programs",
    );
}

// A program assembled by `sandbox::bpf` rather than by the hand-written
// `build_denylist` above, loaded through the same `--seccomp` path. The unit
// tests walk the instruction sequence; only running one shows that the
// encoding, the branch offsets and the architecture prologue are all right at
// the same time, and that the kernel accepts the result.
//
// [spec:sandbox:req:seccomp.no-libseccomp/test]
#[test]
fn a_generated_filter_is_enforced_by_the_kernel() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    let mut filter = Filter::new(Action::Allow);
    filter.on_syscall(
        u32::try_from(SYS_CHMOD).expect("a syscall number is a small positive integer"),
        Action::Errno(u16::try_from(ECONNREFUSED_I).expect("an errno fits the data field")),
    );
    let prog = filter.build().expect("a two-rule filter encodes");

    assert_eq!(
        run_with_seccomp(std::slice::from_ref(&prog), "chmod"),
        ECONNREFUSED_I,
        "the generated filter must block chmod",
    );
    assert_eq!(
        run_with_seccomp(std::slice::from_ref(&prog), "listen"),
        EBADF,
        "the generated filter must let listen through",
    );
}

// x32 shares x86-64's audit architecture and differs only by a bit in the
// syscall number, so a filter that checks the architecture and then compares
// unmarked numbers matches none of the marked ones -- and every rule in it
// fails open for a caller that sets the bit. Denied outright, before the rules.
//
// [spec:sandbox:req:seccomp.x32/test]
#[cfg(target_arch = "x86_64")]
#[test]
fn an_x32_call_cannot_walk_past_the_filter() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    // The unmarked call is denied by the profile, with the errno it chose.
    let plain = run_with_args(&["--seccomp-profile", "default"], "ptrace");
    assert_eq!(plain, EPERM_I, "the profile must deny ptrace");

    // The marked one is killed rather than reaching a rule that cannot speak
    // to it. Anything else -- the errno, or the ENOSYS a kernel with x32
    // compiled out would return -- would mean the filter never saw it.
    let marked = run_with_args(&["--seccomp-profile", "default"], "x32 ptrace");
    assert_eq!(
        marked,
        128 + libc::SIGSYS,
        "an x32-marked syscall reached the rules instead of being denied",
    );
}

/// Run `try_syscall <syscall>` under a sandbox carrying `extra` options.
fn run_with_args(extra: &[&str], syscall: &str) -> i32 {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandbox"));
    cmd.args(["--bind", "/:/:ro"]);
    cmd.args(extra);
    cmd.arg(example_bin("try_syscall")).arg(syscall);
    cmd.stdin(std::process::Stdio::null());
    let status = cmd.status().expect("spawn sandbox");
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

// The default profile denies terminal injection, including the shape
// CVE-2019-10063 took: an ioctl request whose high word is set still reaches
// the kernel's dispatch as TIOCSTI, because the kernel declares the request
// `unsigned int` and reads only the low word. A filter comparing the full
// 64-bit value would let this through.
//
// [spec:sandbox:req:seccomp.tty-injection/test]
#[test]
fn the_default_profile_denies_terminal_injection() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    // Without a profile the call reaches the kernel and fails on the bad fd.
    assert_eq!(run_with_args(&[], "ioctl TIOCSTI"), EBADF);

    assert_eq!(
        run_with_args(&["--seccomp-profile", "default"], "ioctl TIOCSTI"),
        libc::EPERM,
        "TIOCSTI must be refused by the default profile",
    );
    assert_eq!(
        run_with_args(
            &["--seccomp-profile", "default"],
            "ioctl TIOCSTI CVE-2019-10063",
        ),
        libc::EPERM,
        "a high word must not smuggle TIOCSTI past the filter",
    );
}

// A profile and a caller's own program are both installed; neither replaces the
// other. The kernel evaluates every filter and takes the most restrictive
// result, so the syscalls denied by each are denied together.
//
// [spec:sandbox:req:seccomp.composition+1/test]
#[test]
fn a_profile_and_a_supplied_program_are_both_installed() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    // A pipe is read to EOF by the sandbox that consumes it, so each run needs
    // its own; a reused one hands the next invocation an empty program.
    let with_both = |syscall: &str| -> i32 {
        let pipe = SeccompPipe::new(&program_bytes(&build_denylist(&[SYS_CHMOD])));
        let fd = pipe.read_fd.to_string();
        let code = run_with_args(&["--seccomp-profile", "default", "--seccomp", &fd], syscall);
        drop(pipe);
        code
    };

    // The caller's program is still in force.
    assert_eq!(
        with_both("chmod"),
        ECONNREFUSED_I,
        "the supplied program must not be suppressed by the profile",
    );
    // And so is the profile.
    assert_eq!(
        with_both("ioctl TIOCSTI"),
        libc::EPERM,
        "the profile must not be replaced by the supplied program",
    );
    // Something neither denies still runs.
    assert_eq!(with_both("listen"), EBADF);
}

// The two profiles that exist name disjoint syscalls, so both can be installed
// and each decides the calls the other is silent about. The default's TIOCSTI
// denial and root emulation's faked chown are both in force at once.
//
// [spec:sandbox:req:seccomp.composition+1/test]
#[test]
fn two_profiles_that_do_not_disagree_are_both_installed() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");

    let both: &[&str] = &[
        "--seccomp-profile",
        "default",
        "--seccomp-profile",
        "root-emulation",
    ];

    // From the default profile.
    assert_eq!(
        run_with_args(both, "ioctl TIOCSTI"),
        libc::EPERM,
        "the default profile's denial must survive the other profile",
    );

    // And from root emulation, in the same sandbox.
    let out = Command::new(env!("CARGO_BIN_EXE_sandbox"))
        .args(["--bind", "/:/", "--tmpfs", "/tmp"])
        .args(both)
        .args([
            "/bin/sh",
            "-c",
            "touch /tmp/f && chown 65534 /tmp/f && echo faked",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("faked"),
        "root emulation must survive the default profile; stderr: {}",
        String::from_utf8_lossy(&out.stderr),
    );
}

// A name that is not a profile is rejected while the command line is being
// read, naming what does exist, rather than being ignored.
//
// [spec:sandbox:syn:seccomp.profile-spec/test]
#[test]
fn an_unknown_profile_name_is_refused() {
    let out = Command::new(env!("CARGO_BIN_EXE_sandbox"))
        .args(["--bind", "/:/:ro", "--seccomp-profile", "nonesuch", "true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nonesuch"), "stderr was: {stderr}");
    assert!(
        stderr.contains("default"),
        "the error must name the profiles that exist: {stderr}",
    );
}

// Argument-validation cases from the Python test's test_seccomp_invalid: these
// exercise the arg parser, not seccomp application, so they are not annotated.
#[test]
fn seccomp_invalid_args() {
    assert!(sandbox_usable(), "sandbox cannot run in this environment");
    let sandbox = env!("CARGO_BIN_EXE_sandbox");

    // Negative fd.
    let out = Command::new(sandbox)
        .args(["--bind", "/:/:ro", "--seccomp", "-1", "true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Invalid fd: -1"),
        "stderr was: {}",
        String::from_utf8_lossy(&out.stderr),
    );

    // Non-numeric fd.
    let out = Command::new(sandbox)
        .args(["--bind", "/:/:ro", "--seccomp", "0a", "true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Invalid fd: 0a"),
        "stderr was: {}",
        String::from_utf8_lossy(&out.stderr),
    );

    // Repeating --seccomp is no longer an error: it used to be split across a
    // non-repeatable --seccomp and a repeatable --add-seccomp-fd, which could
    // not be combined with each other.
    let empty = build_denylist(&[]);
    let p_one = SeccompPipe::new(&program_bytes(&empty));
    let p_two = SeccompPipe::new(&program_bytes(&empty));
    let out = Command::new(sandbox)
        .args([
            "--bind",
            "/:/:ro",
            "--seccomp",
            &p_one.read_fd.to_string(),
            "--seccomp",
            &p_two.read_fd.to_string(),
            "true",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert_eq!(
        out.status.code(),
        Some(0),
        "two --seccomp programs must both load; stderr was: {}",
        String::from_utf8_lossy(&out.stderr),
    );
    drop(p_one);
    drop(p_two);
}
