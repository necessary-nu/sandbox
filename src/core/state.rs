// The sandbox's mutable state: the C file-scope globals gathered into one owned
// `State`, the namespace table, and the owned forms of the C linked lists —
// setup ops (with their type and flag words), lock files, and seccomp programs.

use std::ffi::{CStr, OsString};
use std::os::fd::{AsFd, BorrowedFd, IntoRawFd, OwnedFd, RawFd};
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// NsInfo
// ---------------------------------------------------------------------------
// The C code pairs each namespace with a pointer to the matching opt_unshare_*
// global; here that decision is computed on demand from `State` (see
// `ns_do_unshare`), so NsInfo only needs the name and the discovered id.
pub(super) struct NsInfo {
    pub(super) name: &'static CStr,
    /// The namespace's inode number, as `/proc/self/ns/*` reports it.
    ///
    /// `u64` rather than `libc::ino_t`, which is 32 bits on some targets: this
    /// is only ever compared and reported, never handed back to libc, and the
    /// stat wrapper widens it to 64 bits on every target anyway.
    pub(super) id: u64,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
// The original's file-scope mutable globals, gathered into one owned
// struct that is threaded through the code by reference. Option flags are set
// once during argument parsing and read widely; the setup-ops / lock-files /
// seccomp-programs linked lists become owned `Vec`s. C's `char *` values are
// owned `PathBuf`s where they name a path and owned `OsString`s otherwise, with
// C's `NULL` spelled `None`.
// Many of the fields below are independent on/off command-line options, so
// they are the plain flags the C globals were rather than a set of enums or a
// bitflags type.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent --option; grouping them would only obscure which flag is which"
)]
pub(super) struct State {
    // The pid this process expects `getppid()` to return, for
    // `--die-with-parent`. Recorded by a parent before it forks, so the child
    // inherits a value that cannot be stale; the launcher, which no fork of
    // ours created, can only read it at startup. See handle_die_with_parent.
    pub(super) expected_parent: libc::pid_t,
    // Kept to avoid getuid(), since the uid/gid changes at runtime.
    pub(super) real_uid: libc::uid_t,
    pub(super) real_gid: libc::gid_t,
    pub(super) overflow_uid: libc::uid_t,
    pub(super) overflow_gid: libc::gid_t,
    pub(super) argv0: Option<PathBuf>,
    pub(super) host_tty_dev: Option<PathBuf>,
    // Our own handle on /proc, opened once before the clone and closed (by
    // dropping it) right before the exec. `None` until it is opened.
    pub(super) proc_fd: Option<OwnedFd>,
    pub(super) opt_exec_label: Option<OsString>,
    pub(super) opt_file_label: Option<OsString>,
    pub(super) opt_as_pid_1: bool,

    pub(super) opt_argv0: Option<OsString>,
    pub(super) opt_chdir_path: Option<PathBuf>,
    pub(super) opt_umask: Option<u32>,
    pub(super) opt_assert_userns_disabled: bool,
    pub(super) opt_disable_userns: bool,
    pub(super) opt_unshare_user: bool,
    pub(super) opt_unshare_user_try: bool,
    pub(super) opt_unshare_pid: bool,
    pub(super) opt_unshare_ipc: bool,
    pub(super) opt_unshare_net: bool,
    pub(super) opt_unshare_uts: bool,
    pub(super) opt_unshare_cgroup: bool,
    pub(super) opt_unshare_cgroup_try: bool,
    pub(super) opt_needs_devpts: bool,
    pub(super) opt_new_session: bool,
    pub(super) opt_die_with_parent: bool,
    pub(super) opt_sandbox_uid: libc::uid_t,
    pub(super) opt_sandbox_gid: libc::gid_t,
    // The descriptors named by number on the command line stay `RawFd`: they
    // are not ours to close on a whim. Some of them have to survive to (and
    // past) the exec, some are handed to the sandboxed process, all of them are
    // compared against the -1 "not given" sentinel, and the fd *number* is part
    // of the interface the caller asked for.
    /// Close descriptors the caller left open, before the command runs.
    //
    // [spec:sandbox:req:fd.inheritance]
    pub(super) opt_close_fds: bool,
    pub(super) opt_sync_fds: Vec<RawFd>,
    pub(super) opt_block_fd: RawFd,
    pub(super) opt_userns_block_fd: RawFd,
    pub(super) opt_status_fd: RawFd,
    /// --log-exec: where to write one record per program executed.
    pub(super) opt_log_exec_fd: RawFd,
    /// The seccomp listener the records come from, held by the launcher for as
    /// long as the sandbox runs. Nothing inside the sandbox has a copy.
    pub(super) exec_listener: Option<OwnedFd>,
    pub(super) opt_sandbox_hostname: Option<OsString>,
    // Owns the NUL-separated argument stream last read by `--args FD`; the
    // arguments themselves are copied out of it, so it only has to outlive the
    // read (C kept the buffer allocated for the process lifetime).
    pub(super) opt_args_data: Vec<u8>,
    pub(super) opt_userns_fd: RawFd,
    pub(super) opt_userns_after_setup_fd: RawFd,
    pub(super) opt_pidns_fd: RawFd,
    pub(super) opt_tmp_overlay_count: usize,
    pub(super) opt_not_a_security_boundary: bool,
    /// The built-in seccomp profiles named so far, kept so that a later one
    /// can be checked against them for disagreement.
    pub(super) seccomp_profiles: Vec<crate::seccomp_profile::Profile>,
    /// The `AppArmor` profile `--apparmor-profile` asked the command to
    /// transition into at exec.
    pub(super) opt_apparmor_profile: Option<OsString>,
    /// Landlock path rules, as `--landlock` gave them.
    pub(super) landlock_paths: Vec<(std::path::PathBuf, crate::landlock::FsAccess)>,
    /// Landlock TCP port rules, as `--landlock-tcp` gave them.
    pub(super) landlock_ports: Vec<(u16, crate::landlock::NetAccess)>,
    /// Rlimits named by --limit, applied just before the command is executed.
    pub(super) limits: Vec<crate::limits::Request>,
    /// The process cap from --limit nproc=N, which the cgroup holds where it
    /// can and `RLIMIT_NPROC` where it cannot.
    pub(super) process_limit: Option<u64>,
    /// The cgroup made for this sandbox. Held by whoever created it so that
    /// dropping it removes the directory once the sandbox has gone.
    pub(super) sandbox_cgroup: Option<crate::cgroup::Cgroup>,

    // Set if --cap-add or --cap-drop were used
    pub(super) opt_cap_add_or_drop_used: bool,
    // The capability set we'll target, used if above is true
    pub(super) requested_caps: [u32; 2],

    // The handle onto the diagnostics formatter, so that --level-prefix can
    // reach it from the option replay. State is what the parser is threaded
    // through; nothing else here is read by the logging path.
    pub(super) diagnostics: crate::log::Diagnostics,

    pub(super) ns_infos: [NsInfo; 6],
    pub(super) ops: Vec<SetupOp>,
    /// Descriptor numbers already handed to an option that closes them.
    ///
    /// Consuming one twice would build two `OwnedFd` values over a single
    /// descriptor, so the second attempt is refused rather than left to
    /// whichever drop happens first.
    //
    // [spec:sandbox:req:fd.consumed-once]
    pub(super) consumed_fds: std::collections::HashSet<std::os::fd::RawFd>,
    pub(super) lock_files: Vec<LockFile>,
    pub(super) seccomp_programs: Vec<SeccompProgram>,
}

impl State {
    pub(super) fn new(diagnostics: crate::log::Diagnostics) -> State {
        State {
            diagnostics,
            real_uid: 0,
            real_gid: 0,
            overflow_uid: 0,
            overflow_gid: 0,
            argv0: None,
            host_tty_dev: None,
            proc_fd: None,
            opt_exec_label: None,
            opt_file_label: None,
            opt_as_pid_1: false,

            opt_argv0: None,
            opt_chdir_path: None,
            opt_umask: None,
            opt_assert_userns_disabled: false,
            opt_disable_userns: false,
            opt_unshare_user: false,
            opt_unshare_user_try: false,
            opt_unshare_pid: false,
            opt_unshare_ipc: false,
            opt_unshare_net: false,
            opt_unshare_uts: false,
            opt_unshare_cgroup: false,
            opt_unshare_cgroup_try: false,
            opt_needs_devpts: false,
            opt_new_session: false,
            opt_die_with_parent: false,
            // As early as this process can ask. Nothing recorded it for us:
            // whoever ran the sandbox did not cooperate in being watched.
            // SAFETY: getppid() takes no arguments and cannot fail.
            expected_parent: unsafe { libc::getppid() },
            opt_sandbox_uid: libc::uid_t::MAX, // (uid_t) -1
            opt_sandbox_gid: libc::gid_t::MAX, // (gid_t) -1
            opt_close_fds: false,
            opt_sync_fds: Vec::new(),
            opt_block_fd: -1,
            opt_userns_block_fd: -1,
            opt_status_fd: -1,
            opt_log_exec_fd: -1,
            exec_listener: None,
            opt_sandbox_hostname: None,
            opt_args_data: Vec::new(),
            opt_userns_fd: -1,
            opt_userns_after_setup_fd: -1,
            opt_pidns_fd: -1,
            opt_tmp_overlay_count: 0,
            opt_not_a_security_boundary: false,
            seccomp_profiles: Vec::new(),
            opt_apparmor_profile: None,
            landlock_paths: Vec::new(),
            landlock_ports: Vec::new(),
            limits: Vec::new(),
            process_limit: None,
            sandbox_cgroup: None,

            opt_cap_add_or_drop_used: false,
            requested_caps: [0, 0],

            // The order here is load-bearing: ns_do_unshare() maps each slot to
            // the matching opt_unshare_* flag by index.
            ns_infos: [
                NsInfo {
                    name: c"cgroup",
                    id: 0,
                },
                NsInfo {
                    name: c"ipc",
                    id: 0,
                },
                NsInfo {
                    name: c"mnt",
                    id: 0,
                },
                NsInfo {
                    name: c"net",
                    id: 0,
                },
                NsInfo {
                    name: c"pid",
                    id: 0,
                },
                NsInfo {
                    name: c"uts",
                    id: 0,
                },
            ],
            ops: Vec::new(),
            consumed_fds: std::collections::HashSet::new(),
            lock_files: Vec::new(),
            seccomp_programs: Vec::new(),
        }
    }

    // Our /proc handle, which every caller only borrows. It is opened before
    // any of them runs (open_proc_fd), so a missing one is a bug here, not a
    // runtime condition.
    pub(super) fn proc_fd(&self) -> BorrowedFd<'_> {
        match &self.proc_fd {
            Some(fd) => fd.as_fd(),
            None => unreachable!("proc_fd used before open_proc_fd()"),
        }
    }

    // Release every descriptor `State` owns *without* closing it, returning the
    // /proc fd's number.
    //
    // This is what a process about to close its descriptors *by number* (see
    // close_extra_fds) has to do first: that walk closes fds this struct still
    // owns, so dropping `State` afterwards would close them a second time — by
    // then possibly hitting an unrelated descriptor that reused the number.
    // Leaking the numbers here hands them to the walk, which is exactly what
    // the C code did by only ever having the numbers in the first place.
    pub(super) fn release_owned_fds(&mut self) -> RawFd {
        for op in &mut self.ops {
            if let Some(fd) = op.fd.take() {
                let _ = fd.into_raw_fd();
            }
        }
        for lock_file in &mut self.lock_files {
            if let Some(fd) = lock_file.fd.take() {
                let _ = fd.into_raw_fd();
            }
        }
        match self.proc_fd.take() {
            Some(fd) => fd.into_raw_fd(),
            None => -1,
        }
    }

    // Whether the namespace in ns_infos[idx] should be recorded. `None` means
    // "always read it" (the C code left do_unshare NULL for the mnt namespace).
    pub(super) fn ns_do_unshare(&self, idx: usize) -> Option<bool> {
        match idx {
            0 => Some(self.opt_unshare_cgroup),
            1 => Some(self.opt_unshare_ipc),
            2 => None, // mnt: always read
            3 => Some(self.opt_unshare_net),
            4 => Some(self.opt_unshare_pid),
            5 => Some(self.opt_unshare_uts),
            _ => unreachable!(),
        }
    }
}

// ---------------------------------------------------------------------------
// SetupOpType / SetupOpFlag / SetupOp
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub(super) enum SetupOpType {
    BindMount,
    RoBindMount,
    DevBindMount,
    OverlayMount,
    TmpOverlayMount,
    RoOverlayMount,
    OverlaySrc,
    MountProc,
    MountDev,
    MountTmpfs,
    MountMqueue,
    MakeDir,
    MakeFile,
    MakeBindFile,
    MakeRoBindFile,
    MakeSymlink,
    RemountRoNoRecursive,
    SetHostname,
    Chmod,
}

bitflags::bitflags! {
    /// Flags on a setup operation.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) struct SetupOpFlags: u32 {
        const NO_CREATE_DEST = 1 << 0;
        const ALLOW_NOTEXIST = 1 << 1;
    }
}

// The C linked list becomes `State::ops`; ops are referred to by their index in
// that Vec (which grows only during argument parsing), so the `next` link is
// gone.
pub(super) struct SetupOp {
    pub(super) kind: SetupOpType,
    // A path, except for SetHostname, where the C code reused `dest` to carry
    // the requested hostname.
    pub(super) source: Option<PathBuf>,
    pub(super) dest: Option<PathBuf>,
    // The fd given by --bind-fd / --file / --bind-data and friends: taken over
    // from the command line, owned until the op that consumes it closes it (or
    // close_ops_fd does, before the exec).
    pub(super) fd: Option<OwnedFd>,
    // What the source resolved to when the ops were resolved, held open so that
    // everything afterwards names the object rather than walking the path
    // again. Set by resolve_symlinks_in_ops for the ops that have a source to
    // pin; `None` for the rest, and for a --bind-try whose source is absent.
    pub(super) source_fd: Option<OwnedFd>,
    pub(super) flags: SetupOpFlags,
    pub(super) perms: u32,
    pub(super) size: usize, // number of bytes, zero means unset/default
}

// Appends a fresh op to `state.ops` and returns its index.
pub(super) fn setup_op_new(st: &mut State, kind: SetupOpType) -> usize {
    st.ops.push(SetupOp {
        kind,
        source: None,
        dest: None,
        fd: None,
        source_fd: None,
        flags: SetupOpFlags::empty(),
        perms: 0,
        size: 0,
    });
    st.ops.len() - 1
}

// ---------------------------------------------------------------------------
// LockFile
// ---------------------------------------------------------------------------
// The C linked list becomes `State::lock_files`.
pub(super) struct LockFile {
    pub(super) path: PathBuf,
    // Held open by pid 1 for as long as the lock has to be held; `None` until
    // do_init() opens it.
    pub(super) fd: Option<OwnedFd>,
}

pub(super) fn lock_file_new(st: &mut State, path: PathBuf) {
    st.lock_files.push(LockFile { path, fd: None });
}

// ---------------------------------------------------------------------------
// SeccompProgram
// ---------------------------------------------------------------------------
// The C linked list becomes `State::seccomp_programs`.
#[repr(C)]
pub(super) struct SeccompProgram {
    pub(super) program: libc::sock_fprog,
    // Owns the instructions that program.filter points into; the heap
    // allocation is stable even when the outer Vec reallocates. Held as
    // `sock_filter` rather than bytes so the pointer handed to the kernel is
    // correctly aligned without a cast.
    pub(super) data: Vec<libc::sock_filter>,
}
