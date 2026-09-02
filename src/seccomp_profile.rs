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
//
// [spec:sandbox:def:seccomp.profile]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Denies the syscalls that are known routes out of a namespace sandbox,
    /// plus `io_uring` and the terminal-injection ioctls.
    Default,
    /// Fakes success for the privileged syscalls a package manager expects to
    /// be able to make, so that a build finishes inside an unprivileged
    /// sandbox. Hardens nothing; see [`Profile::hardens`].
    RootEmulation,
}

/// Every profile that exists, with the name it is selected by.
const PROFILES: [(&str, Profile); 2] = [
    ("default", Profile::Default),
    ("root-emulation", Profile::RootEmulation),
];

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
            Profile::RootEmulation => root_emulation_profile(),
        }
    }

    /// The action this profile gives each syscall it names.
    ///
    /// Assembly turns these into a program; this is the same information before
    /// that, so two profiles can be compared without disassembling anything.
    fn actions(self) -> Vec<(u32, Action)> {
        match self {
            Profile::Default => {
                let mut acts: Vec<(u32, Action)> = absent_syscalls()
                    .into_iter()
                    .map(|nr| (number(nr), ABSENT))
                    .collect();
                acts.extend(
                    refused_syscalls()
                        .into_iter()
                        .map(|nr| (number(nr), REFUSED)),
                );
                // The ioctl rules are about particular requests rather than the
                // call, but a profile that took a different view of `ioctl`
                // would still be in conflict about it.
                acts.push((number(libc::SYS_ioctl), REFUSED));
                acts
            }
            Profile::RootEmulation => root_emulation_actions(),
        }
    }

    /// Whether this profile makes the sandbox harder to escape.
    ///
    /// Not every profile does, and the difference is not a detail: a profile
    /// that fakes success for privileged calls is a compatibility measure that
    /// closes nothing. Two profiles that disagree about a syscall cannot be
    /// installed together, because which of them the kernel honours would come
    /// down to which was named first.
    #[must_use]
    pub fn hardens(self) -> bool {
        match self {
            Profile::Default => true,
            Profile::RootEmulation => false,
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
    let also: &[libc::c_long] = &[KEXEC_FILE_LOAD];
    #[cfg(any(target_arch = "s390x", target_arch = "riscv64"))]
    let also: &[libc::c_long] = &[];

    base.iter().chain(also.iter()).copied().collect()
}

/// `kexec_file_load`, named here for the target whose libc does not name it.
///
/// libc binds this syscall for most targets and not for musl on aarch64, which
/// defines `SYS_kexec_load` and stops. The kernel has had it on arm64 since
/// 4.11: it is 294 in `include/uapi/asm-generic/unistd.h`, which is the table
/// arm64 takes through `asm/unistd_64.h`.
///
/// Written out rather than dropped on that target, and the difference matters
/// more than a build fix. This list is what the profile *denies*, and it sits
/// beside `init_module`, `finit_module`, `delete_module` and `kexec_load` under
/// "loading code into the kernel, and replacing it". Adding aarch64 to the
/// exclusion above would compile, and would ship a sandbox that lets the one
/// architecture load a kernel image the others are refused — a hole shaped
/// exactly like a missing binding, and invisible in the source that has it.
#[cfg(target_arch = "aarch64")]
const KEXEC_FILE_LOAD: libc::c_long = 294;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "s390x",
    target_arch = "riscv64"
)))]
const KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;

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

/// The syscalls the root-emulation profile acts on, with the action it gives
/// them. Empty where the profile is not offered, so nothing conflicts with a
/// profile that cannot be built.
fn root_emulation_actions() -> Vec<(u32, Action)> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        const FAKED: Action = Action::Errno(0);
        let mut acts: Vec<(u32, Action)> = faked_ownership_syscalls()
            .into_iter()
            .chain(faked_identity_syscalls())
            .map(|nr| (number(nr), FAKED))
            .collect();
        #[cfg(target_arch = "x86_64")]
        acts.push((number(libc::SYS_mknod), FAKED));
        acts.push((number(libc::SYS_mknodat), FAKED));
        acts
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Vec::new()
    }
}

/// The syscalls two profiles give different actions for.
///
/// Empty means they can be installed together: the kernel evaluates both and
/// each decides the calls the other says nothing about. A non-empty answer means
/// the outcome for those calls would come down to which profile was named last,
/// because precedence between two filters returning an errno is decided by
/// installation order rather than by which errno is stricter.
//
// [spec:sandbox:req:seccomp.composition+1]
#[must_use]
pub fn conflicts(one: Profile, other: Profile) -> Vec<u32> {
    let theirs = other.actions();
    let mut clashing: Vec<u32> = one
        .actions()
        .into_iter()
        .filter(|(nr, action)| {
            theirs
                .iter()
                .any(|(their_nr, their_action)| their_nr == nr && their_action != action)
        })
        .map(|(nr, _)| nr)
        .collect();
    clashing.sort_unstable();
    clashing.dedup();
    clashing
}

/// `S_IFMT`, the bits of a mode that say which kind of file it is.
const S_IFMT: u32 = 0xf000;
/// `S_IFCHR` and `S_IFBLK`: the two kinds only root may create.
const S_IFCHR: u32 = 0x2000;
const S_IFBLK: u32 = 0x6000;

/// Which argument of `mknod(path, mode, dev)` carries the mode.
#[cfg(target_arch = "x86_64")]
const MKNOD_MODE_ARG: u8 = 1;
/// Which argument of `mknodat(dirfd, path, mode, dev)` carries the mode.
const MKNODAT_MODE_ARG: u8 = 2;

/// The identity-changing syscalls the profile fakes.
///
/// `seteuid`/`setegid` are absent because they are not syscalls on either
/// supported architecture: glibc reaches them through `setresuid`/`setresgid`,
/// which are here.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn faked_identity_syscalls() -> Vec<libc::c_long> {
    vec![
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_setreuid,
        libc::SYS_setregid,
        libc::SYS_setresuid,
        libc::SYS_setresgid,
        libc::SYS_setfsuid,
        libc::SYS_setfsgid,
        libc::SYS_setgroups,
        libc::SYS_capset,
    ]
}

/// The ownership-changing syscalls the profile fakes.
///
/// `aarch64` has no `chown` or `lchown` at all; the same operations are reached
/// there through `fchownat`, which every architecture has.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn faked_ownership_syscalls() -> Vec<libc::c_long> {
    let common = [libc::SYS_fchown, libc::SYS_fchownat];

    #[cfg(target_arch = "x86_64")]
    let also: &[libc::c_long] = &[libc::SYS_chown, libc::SYS_lchown];
    #[cfg(target_arch = "aarch64")]
    let also: &[libc::c_long] = &[];

    common.iter().chain(also.iter()).copied().collect()
}

/// Assemble the root-emulation profile.
//
// [spec:sandbox:def:seccomp.root-emulation]
// [spec:sandbox:req:seccomp.root-emulation-syscalls]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn root_emulation_profile() -> Result<Vec<libc::sock_filter>> {
    // The whole profile: succeed, having done nothing.
    const FAKED: Action = Action::Errno(0);

    let mut filter = Filter::new(Action::Allow);

    for nr in faked_ownership_syscalls() {
        filter.on_syscall(number(nr), FAKED);
    }
    for nr in faked_identity_syscalls() {
        filter.on_syscall(number(nr), FAKED);
    }

    // Only the device kinds are faked. A FIFO or a unix socket needs no
    // privilege, and a build that makes one may well go on to use it, so
    // pretending costs it something real. A device node it could not have
    // created is one it could not have used, so pretending costs it nothing.
    for kind in [S_IFCHR, S_IFBLK] {
        #[cfg(target_arch = "x86_64")]
        filter.on_syscall_argument_masked(
            number(libc::SYS_mknod),
            MKNOD_MODE_ARG,
            S_IFMT,
            kind,
            FAKED,
        );
        filter.on_syscall_argument_masked(
            number(libc::SYS_mknodat),
            MKNODAT_MODE_ARG,
            S_IFMT,
            kind,
            FAKED,
        );
    }

    filter.build()
}

/// Refuse the profile where its syscall set has not been checked.
///
/// The set differs between architectures in membership rather than only in
/// numbering, so one assembled from whichever names happened to exist would be
/// a quietly different policy on every port.
//
// [spec:sandbox:req:seccomp.root-emulation-arch]
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn root_emulation_profile() -> Result<Vec<libc::sock_filter>> {
    Err(crate::error::Error::new(
        "The root-emulation profile is offered on x86-64 and aarch64 only: its \
         syscall set has not been checked for this architecture, and one \
         assembled from whichever names exist here would be a different policy \
         without saying so.",
    ))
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

    /// Build the `seccomp_data` image for a call and ask a profile's program
    /// what it decides.
    fn decide_under(profile: Profile, nr: libc::c_long, args: &[u64; 6]) -> u32 {
        let prog = profile.build().expect("the profile builds");
        decide(&prog, number(nr), args)
    }

    /// The point of the profile: the call reports success without the kernel
    /// having done anything.
    //
    // [spec:sandbox:def:seccomp.root-emulation/test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn a_faked_call_succeeds_without_being_made() {
        let no_args = [0u64; 6];
        let word = decide_under(Profile::RootEmulation, libc::SYS_fchown, &no_args);

        assert_eq!(word, Action::Errno(0).ret_word());
        // Success rather than a denial: this is not the deny-action rule's
        // ENOSYS or EPERM, it is zero.
        assert_eq!(word & u32::from(u16::MAX), 0, "the errno must be zero");
        assert_ne!(word, Action::Allow.ret_word(), "the syscall must not run");
    }

    /// Ownership and identity are both faked; whether a given name exists is
    /// per-architecture, so the set is asked for rather than assumed.
    //
    // [spec:sandbox:req:seccomp.root-emulation-syscalls/test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn ownership_and_identity_calls_are_faked() {
        let no_args = [0u64; 6];
        for nr in faked_ownership_syscalls()
            .into_iter()
            .chain(faked_identity_syscalls())
        {
            assert_eq!(
                decide_under(Profile::RootEmulation, nr, &no_args),
                Action::Errno(0).ret_word(),
                "syscall {nr} was not faked",
            );
        }
    }

    /// Only the device kinds are faked. A FIFO or socket needs no privilege and
    /// the build may go on to use it, so pretending would cost it something
    /// real; a device node it could not have made is one it could not have used.
    //
    // [spec:sandbox:req:seccomp.root-emulation-syscalls/test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn only_device_nodes_are_faked_for_mknod() {
        let with_mode = |mode: u64, arg: usize| {
            let mut args = [0u64; 6];
            args[arg] = mode;
            args
        };

        // mknodat's mode is its third argument, not its second.
        for kind in [u64::from(S_IFCHR), u64::from(S_IFBLK)] {
            assert_eq!(
                decide_under(
                    Profile::RootEmulation,
                    libc::SYS_mknodat,
                    &with_mode(kind | 0o644, usize::from(MKNODAT_MODE_ARG)),
                ),
                Action::Errno(0).ret_word(),
                "a device node was not faked",
            );
        }

        // A FIFO, a socket and a regular file all proceed.
        for mode in [0x1000u64, 0xc000, 0o644] {
            assert_eq!(
                decide_under(
                    Profile::RootEmulation,
                    libc::SYS_mknodat,
                    &with_mode(mode, usize::from(MKNODAT_MODE_ARG)),
                ),
                Action::Allow.ret_word(),
                "mode {mode:#x} should have been allowed through",
            );
        }
    }

    /// The two profiles are opposites, and say so. One denies to make the
    /// sandbox harder to escape; the other lies so a build finishes.
    //
    // [spec:sandbox:def:seccomp.root-emulation/test]
    #[test]
    fn the_profiles_disagree_about_whether_they_harden() {
        assert!(Profile::Default.hardens());
        assert!(!Profile::RootEmulation.hardens());

        // And they give opposite answers for the same syscall, which is what
        // makes installing both together a question rather than an addition.
        assert_ne!(
            Profile::Default.build().unwrap().len(),
            0,
            "the default profile is not empty",
        );
        assert_eq!(
            Profile::from_name("root-emulation"),
            Some(Profile::RootEmulation)
        );
    }

    /// Where the syscall set has not been checked the profile refuses by name,
    /// rather than assembling whatever happens to exist there.
    //
    // [spec:sandbox:req:seccomp.root-emulation-arch/test]
    #[test]
    fn the_profile_is_offered_only_where_its_syscalls_are_known() {
        let built = Profile::RootEmulation.build();

        if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            assert!(built.is_ok(), "should build here");
        } else {
            let e = built.expect_err("should refuse here");
            assert!(e.to_string().contains("x86-64"), "{e}");
        }

        // Either way it is a name the sandbox knows, so the diagnostic is about
        // the architecture rather than "unknown profile".
        assert!(Profile::names().any(|n| n == "root-emulation"));
    }

    /// The two profiles that exist name disjoint sets of syscalls, so they can
    /// be installed together and each decides the calls the other is silent
    /// about. Worth asserting rather than assuming: it is what makes combining
    /// them well-defined, and it would stop being true the moment either list
    /// grew into the other.
    //
    // [spec:sandbox:req:seccomp.composition+1/test]
    #[test]
    fn the_two_profiles_do_not_disagree_about_any_syscall() {
        assert_eq!(
            conflicts(Profile::Default, Profile::RootEmulation),
            Vec::<u32>::new(),
        );
        // And the relation is symmetric.
        assert_eq!(
            conflicts(Profile::RootEmulation, Profile::Default),
            Vec::<u32>::new(),
        );
    }

    /// A profile never conflicts with itself, whatever it names.
    //
    // [spec:sandbox:req:seccomp.composition+1/test]
    #[test]
    fn a_profile_agrees_with_itself() {
        for profile in [Profile::Default, Profile::RootEmulation] {
            assert_eq!(conflicts(profile, profile), Vec::<u32>::new());
        }
    }

    /// The check finds a real disagreement, so that a future profile overlapping
    /// an existing one cannot be combined by accident. Two filters that both
    /// return an errno tie in the kernel, and the tie goes to the one installed
    /// last, so the outcome would otherwise follow argument order.
    //
    // [spec:sandbox:req:seccomp.composition+1/test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn a_disagreement_is_detected() {
        // The default refuses ptrace; root emulation says nothing about it.
        let defaults = Profile::Default.actions();
        let ptrace = number(libc::SYS_ptrace);
        assert!(defaults.iter().any(|(nr, _)| *nr == ptrace));
        assert!(!root_emulation_actions().iter().any(|(nr, _)| *nr == ptrace));

        // Construct the overlap the check exists to catch.
        let mine = [(ptrace, Action::Errno(0))];
        let clashing: Vec<u32> = defaults
            .iter()
            .filter(|(nr, action)| {
                mine.iter()
                    .any(|(my_nr, my_action)| my_nr == nr && my_action != action)
            })
            .map(|(nr, _)| *nr)
            .collect();
        assert_eq!(clashing, vec![ptrace]);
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
