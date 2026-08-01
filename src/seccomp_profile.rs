// The seccomp filters the sandbox can install without being handed one.
//
// `--seccomp FD` is the general mechanism and stays that way: a caller with
// requirements no profile expresses compiles a program and passes it on a
// descriptor. A profile is the floor underneath that, so the common case does
// not need libseccomp and a helper binary before the sandbox can be run at all.
//
// What the default profile denies is not a general hardening list. Each entry
// is either a route out of a namespace sandbox, a way to reach kernel attack
// surface that a sandboxed program has no business reaching, or -- in the case
// of io_uring -- a way to perform syscalls without issuing any.

use crate::bpf::{Action, Filter};
use crate::error::Result;

/// A named filter the sandbox builds for itself.
///
/// A profile is a floor, not a policy language: it names a fixed set of
/// denials, and a caller who needs something else supplies their own program.
///
/// [spec:sandbox:def:seccomp.profile]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Denies the syscalls that are known routes out of a namespace sandbox,
    /// plus `io_uring` and the terminal-injection ioctls.
    Default,
}

/// Every profile that exists, with the name it is selected by.
const PROFILES: [(&str, Profile); 1] = [("default", Profile::Default)];

impl Profile {
    /// The profile called `name`, if there is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Profile> {
        PROFILES
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, profile)| *profile)
    }

    /// The name this profile is selected by.
    ///
    /// # Panics
    ///
    /// Panics if a profile is missing from the table, which cannot happen
    /// without a variant being added and the table left alone.
    #[must_use]
    pub fn name(self) -> &'static str {
        PROFILES
            .iter()
            .find(|(_, candidate)| *candidate == self)
            .map(|(name, _)| *name)
            .expect("every profile is in the table")
    }

    /// The names of every profile that exists, for diagnostics.
    pub fn names() -> impl Iterator<Item = &'static str> {
        PROFILES.iter().map(|(name, _)| *name)
    }

    /// Assemble this profile into a filter program.
    ///
    /// # Errors
    ///
    /// Returns an error if the program is too long to encode, which for a
    /// fixed in-tree profile would be a bug rather than a configuration.
    pub fn build(self) -> Result<Vec<libc::sock_filter>> {
        match self {
            Profile::Default => default_profile(),
        }
    }
}

/// `ENOSYS` says the kernel does not have the facility, which is the answer a
/// caller probing for one already knows how to handle.
//
// [spec:sandbox:sem:seccomp.deny-action+1]
#[allow(
    clippy::cast_possible_truncation,
    reason = "an errno is a small positive integer, and the data field it rides in is 16 bits wide"
)]
const ABSENT: Action = Action::Errno(libc::ENOSYS as u16);

/// `EPERM` for everything else: a denial that reads as a denial in strace and
/// in whatever error the program prints, where a killed process would leave
/// only a signal.
#[allow(
    clippy::cast_possible_truncation,
    reason = "an errno is a small positive integer, and the data field it rides in is 16 bits wide"
)]
const REFUSED: Action = Action::Errno(libc::EPERM as u16);

/// `TIOCSTI` and `TIOCLINUX` from `<asm-generic/ioctls.h>`; the values are the
/// same on every architecture Linux defines them for.
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;

/// Which argument of `ioctl(fd, request, ...)` carries the request.
const IOCTL_REQUEST_ARG: u8 = 1;

/// The syscalls the default profile refuses with `EPERM`.
///
/// `kexec_file_load` is absent from this list where the libc crate has no
/// number for it on the target: a syscall the ABI does not have cannot be
/// called, so there is nothing to deny.
//
// [spec:sandbox:req:seccomp.default-denies]
fn refused_syscalls() -> Vec<libc::c_long> {
    let base = [
        // Reading and writing another process's memory, and the debugger
        // interface that reaches into one the sandbox does not own.
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        // Kernel interfaces whose attack surface is large and whose use from
        // inside a sandbox is not a thing a sandboxed program needs.
        libc::SYS_perf_event_open,
        libc::SYS_bpf,
        // The keyring is not namespaced the way the rest of the sandbox is.
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        // Opens a file from a handle rather than a path, which is to say
        // without passing through the mount namespace the sandbox built.
        libc::SYS_open_by_handle_at,
        // Loading code into the kernel, and replacing it.
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
    ];

    // Written as a cfg-selected slice rather than a conditional push, so that
    // the target which has nothing to add does not end up with a `mut` binding
    // it never uses.
    #[cfg(not(any(target_arch = "s390x", target_arch = "riscv64")))]
    let also: &[libc::c_long] = &[libc::SYS_kexec_file_load];
    #[cfg(any(target_arch = "s390x", target_arch = "riscv64"))]
    let also: &[libc::c_long] = &[];

    base.iter().chain(also.iter()).copied().collect()
}

/// The syscalls the default profile reports as absent.
//
// [spec:sandbox:req:seccomp.io-uring]
fn absent_syscalls() -> Vec<libc::c_long> {
    vec![
        // A ring performs the work of syscalls without issuing any, so its
        // operations are never seen by this filter or any other. Everything
        // else here is advisory while it is reachable.
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        // Handing page faults to a userspace handler, which turns a fault into
        // a scheduling point an attacker chooses.
        libc::SYS_userfaultfd,
    ]
}

/// Assemble the default profile.
//
// [spec:sandbox:req:seccomp.default-denies]
// [spec:sandbox:req:seccomp.io-uring]
// [spec:sandbox:req:seccomp.tty-injection]
fn default_profile() -> Result<Vec<libc::sock_filter>> {
    let mut filter = Filter::new(Action::Allow);

    for nr in absent_syscalls() {
        filter.on_syscall(number(nr), ABSENT);
    }
    for nr in refused_syscalls() {
        filter.on_syscall(number(nr), REFUSED);
    }

    // Both push characters into the controlling terminal's input queue, which
    // is the invoking shell's terminal unless --new-session was given. Only
    // these two requests are denied; `ioctl` itself has to keep working.
    for request in [TIOCSTI, TIOCLINUX] {
        filter.on_syscall_argument(number(libc::SYS_ioctl), IOCTL_REQUEST_ARG, request, REFUSED);
    }

    filter.build()
}

/// A syscall number as `seccomp_data.nr` carries it.
fn number(nr: libc::c_long) -> u32 {
    u32::try_from(nr).expect("a syscall number is a small non-negative integer")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the `seccomp_data` image a call with this number and these
    /// arguments would present, and ask the program what it decides.
    fn decide(prog: &[libc::sock_filter], nr: u32, args: &[u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&crate::bpf::native_audit_arch().to_ne_bytes());
        for (index, arg) in args.iter().enumerate() {
            let at = 16 + 8 * index;
            data[at..at + 8].copy_from_slice(&arg.to_ne_bytes());
        }
        crate::bpf::evaluate(prog, &data)
    }

    fn action_for(nr: libc::c_long, args: &[u64; 6]) -> u32 {
        let prog = Profile::Default
            .build()
            .expect("the default profile builds");
        decide(&prog, number(nr), args)
    }

    /// `io_uring` operations are submitted through a ring rather than issued as
    /// syscalls, so nothing in this filter -- or any other -- ever sees them.
    /// Every other denial here is advisory while a ring can be opened.
    //
    // [spec:sandbox:req:seccomp.io-uring/test]
    #[test]
    fn the_ring_cannot_be_opened() {
        let no_args = [0u64; 6];
        for nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            assert_eq!(
                action_for(nr, &no_args),
                ABSENT.ret_word(),
                "io_uring syscall {nr} was not denied",
            );
        }
    }

    /// Every syscall the specification names is refused.
    //
    // [spec:sandbox:req:seccomp.default-denies/test]
    #[test]
    fn the_routes_out_of_the_sandbox_are_refused() {
        let no_args = [0u64; 6];
        for nr in refused_syscalls() {
            assert_eq!(
                action_for(nr, &no_args),
                REFUSED.ret_word(),
                "syscall {nr} was not refused",
            );
        }
    }

    /// Only the two injecting requests are denied; `ioctl` itself has to keep
    /// working, or the profile is unusable.
    //
    // [spec:sandbox:req:seccomp.tty-injection/test]
    #[test]
    fn only_the_injecting_ioctls_are_denied() {
        let request = |value: u64| {
            let mut args = [0u64; 6];
            args[usize::from(IOCTL_REQUEST_ARG)] = value;
            args
        };

        assert_eq!(
            action_for(libc::SYS_ioctl, &request(u64::from(TIOCSTI))),
            REFUSED.ret_word(),
        );
        assert_eq!(
            action_for(libc::SYS_ioctl, &request(u64::from(TIOCLINUX))),
            REFUSED.ret_word(),
        );
        // TIOCNOTTY, which the sandbox's own tests rely on being able to call.
        assert_eq!(
            action_for(libc::SYS_ioctl, &request(0x5422)),
            Action::Allow.ret_word(),
        );
    }

    /// The kernel takes an ioctl request as `unsigned int`, so it reads only
    /// the low word. A filter that also demanded the high word be zero would
    /// let this through while the kernel went on to do the injection.
    //
    // [spec:sandbox:req:seccomp.tty-injection/test]
    #[test]
    fn a_high_word_does_not_smuggle_the_request_past_the_filter() {
        let mut args = [0u64; 6];
        args[usize::from(IOCTL_REQUEST_ARG)] = 0x1_0000_0000 | u64::from(TIOCSTI);
        assert_eq!(action_for(libc::SYS_ioctl, &args), REFUSED.ret_word());
    }

    /// A probe gets "no such syscall"; everything else gets a refusal. The two
    /// are different answers because callers do different things with them.
    //
    // [spec:sandbox:sem:seccomp.deny-action+1/test]
    #[test]
    fn a_probe_is_told_the_facility_is_absent_and_a_refusal_reads_as_one() {
        let no_args = [0u64; 6];
        assert_eq!(
            action_for(libc::SYS_userfaultfd, &no_args),
            ABSENT.ret_word(),
        );
        assert_eq!(action_for(libc::SYS_ptrace, &no_args), REFUSED.ret_word());
        assert_ne!(ABSENT.ret_word(), REFUSED.ret_word());
    }

    /// Nothing outside the profile's list is touched: it is a floor, not a
    /// policy language, and a syscall it does not name runs.
    //
    // [spec:sandbox:def:seccomp.profile/test]
    #[test]
    fn a_syscall_the_profile_does_not_name_is_allowed() {
        let no_args = [0u64; 6];
        for nr in [libc::SYS_read, libc::SYS_write, libc::SYS_openat] {
            assert_eq!(action_for(nr, &no_args), Action::Allow.ret_word());
        }
    }

    /// A profile is named, and an unknown name is not a profile.
    //
    // [spec:sandbox:def:seccomp.profile/test]
    #[test]
    fn a_profile_is_selected_by_name() {
        assert_eq!(Profile::from_name("default"), Some(Profile::Default));
        assert_eq!(Profile::from_name("nonesuch"), None);
        assert_eq!(Profile::Default.name(), "default");
        assert!(Profile::names().any(|n| n == "default"));
    }
}
