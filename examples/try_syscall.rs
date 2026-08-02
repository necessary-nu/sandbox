//! Try one or more system calls that might have been blocked by a seccomp
//! filter, and report the last value of errno seen.
//!
//! Each syscall that will take one is passed a bad fd or pointer, so it fails
//! with `EBADF` or `EFAULT` without side effects -- what the test wants to know
//! is whether the filter rejected the call before it got that far. Used only by
//! the seccomp regression tests.

use std::ffi::{CStr, c_char, c_int};
use std::process;

/// The size of clone3's parameter (as of 2021).
const SIZEOF_STRUCT_CLONE_ARGS: usize = 88;

/// An invalid pointer that will cause syscalls to fail with EFAULT.
// Must be literally the address 1 (the C `(char *) 1`), not a dangling pointer.
#[allow(clippy::manual_dangling_ptr)]
const WRONG_POINTER: *mut c_char = 1 as *mut c_char;

// Defined locally to mirror the C, which supplies a fallback value of 37 when
// the platform headers do not provide PR_GET_CHILD_SUBREAPER.
const PR_GET_CHILD_SUBREAPER: c_int = 37;

fn errno() -> c_int {
    unsafe { *libc::__errno_location() }
}

fn strerror(errsv: c_int) -> String {
    unsafe {
        CStr::from_ptr(libc::strerror(errsv))
            .to_string_lossy()
            .into_owned()
    }
}

/// Mirror C's `perror(3)`: print `` <s>: <strerror(errno)> `` to stderr.
fn perror(s: &str) {
    eprintln!("{}: {}", s, strerror(errno()));
}

fn main() {
    let mut errsv: c_int = 0;

    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    for arg in &args {
        let arg = arg.as_str();

        if arg == "print-errno-values" {
            println!("EBADF={}", libc::EBADF);
            println!("EFAULT={}", libc::EFAULT);
            println!("ENOENT={}", libc::ENOENT);
            println!("ENOSYS={}", libc::ENOSYS);
            println!("EPERM={}", libc::EPERM);
        } else if arg == "chmod" {
            // If not blocked by seccomp, this will fail with EFAULT
            if unsafe { libc::chmod(WRONG_POINTER, 0o700) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else if arg == "chroot" {
            // If not blocked by seccomp, this will fail with EFAULT
            if unsafe { libc::chroot(WRONG_POINTER) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else if arg == "clone3" {
            // If not blocked by seccomp, this will fail with EFAULT
            if unsafe { libc::syscall(libc::SYS_clone3, WRONG_POINTER, SIZEOF_STRUCT_CLONE_ARGS) }
                != 0
            {
                errsv = errno();
                perror(arg);
            }
        } else if arg == "ioctl TIOCNOTTY" {
            // If not blocked by seccomp, this will fail with EBADF
            if unsafe { libc::ioctl(-1, libc::TIOCNOTTY) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else if arg == "ioctl TIOCSTI" {
            // If not blocked by seccomp, this will fail with EBADF
            if unsafe { libc::ioctl(-1, libc::TIOCSTI, WRONG_POINTER) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else if cfg!(target_pointer_width = "64") && arg == "ioctl TIOCSTI CVE-2019-10063" {
            // The `as u64` cast is redundant where Ioctl is c_ulong but
            // required on ABIs where Ioctl is c_int (e.g. musl).
            #[allow(clippy::unnecessary_cast)]
            let not_tiocsti: u64 = (0x123u64 << 32) | (libc::TIOCSTI as u64);

            // If not blocked by seccomp, this will fail with EBADF
            if unsafe { libc::syscall(libc::SYS_ioctl, -1, not_tiocsti, WRONG_POINTER) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else if arg == "ptrace" {
            // PTRACE_PEEKDATA against pid 0, which is not a tracee: if not
            // blocked by seccomp this fails with ESRCH, so a denial is
            // distinguishable from the call being allowed through.
            if unsafe { libc::syscall(libc::SYS_ptrace, libc::PTRACE_PEEKDATA, 0, 1, 0) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else if cfg!(target_arch = "x86_64") && arg == "x32 ptrace" {
            // The same ptrace an unmarked number would reach, asked for through
            // x32. The kernel reports AUDIT_ARCH_X86_64 for both, so a filter
            // that checks only the architecture and then compares unmarked
            // numbers never matches this, and the call goes through.
            //
            // Where the kernel has x32 compiled out this fails with ENOSYS
            // rather than reaching ptrace -- but seccomp evaluates the call
            // before the kernel gets that far, so a filter that denies it is
            // still the thing the test observes.
            const X32_SYSCALL_BIT: libc::c_long = 0x4000_0000;
            if unsafe {
                libc::syscall(
                    X32_SYSCALL_BIT | libc::SYS_ptrace,
                    libc::PTRACE_PEEKDATA,
                    0,
                    1,
                    0,
                )
            } != 0
            {
                errsv = errno();
                perror(arg);
            }
        } else if arg == "listen" {
            // If not blocked by seccomp, this will fail with EBADF
            if unsafe { libc::listen(-1, 42) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else if arg == "prctl" {
            // If not blocked by seccomp, this will fail with EFAULT
            if unsafe { libc::prctl(PR_GET_CHILD_SUBREAPER, WRONG_POINTER, 0, 0, 0) } != 0 {
                errsv = errno();
                perror(arg);
            }
        } else {
            eprintln!("Unsupported syscall \"{arg}\"");
            errsv = libc::ENOENT;
        }
    }

    process::exit(errsv);
}
