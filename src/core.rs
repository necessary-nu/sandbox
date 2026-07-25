// The sandbox implementation. Links the
// shared library modules (utils, bind_mount, network) and carries the sandbox
// setup, argument parsing, and child-monitoring logic.
//
// Syscalls go through `rustix` where it can express them exactly; the raw
// `clone`, seccomp, and capability calls stay on `libc` because their flag
// words and status ints have no faithful typed equivalent. The C control flow,
// mount flags, and ordering are mirrored exactly — the ordering of capability
// drops, uid/gid map writes, and the pivot_root sequences is load-bearing.
//
// Arguments are parsed by a `clap` front end over an arity table, with a
// pre-pass that splices `--args` fd streams; matched options are replayed in
// command-line order so the sequential mount-op semantics are preserved. C's
// file-scope globals are gathered into an owned `State` threaded by
// `&`/`&mut`; filesystem paths are carried as owned `PathBuf`s (`rustix`
// takes them directly, and Linux paths are arbitrary bytes rather than text),
// the remaining C `char *` values as owned `CString`s (they feed syscalls that
// need NUL-terminated bytes), `NULL` becoming `None`.
//
// File descriptors are `RawFd`, counts and sizes `usize`, flag sets the
// `bitflags` types, and exit codes `i32`. The `c_*` types survive only where a
// value really crosses into libc: errno, wait(2) status words, the `#[repr(C)]`
// capability/seccomp structs, and the `clone`/`prctl` flag words.
//
// `unsafe fn` is kept only where a caller has a contract to uphold — ownership
// of a raw fd, a dlsym'd symbol's ABI, the process it has to run in, or a
// pointer handed to the kernel that must stay alive; each such function
// documents it under `# Safety`. Everything else, `run` included, is a
// safe function with the FFI calls contained in `unsafe {}` blocks. Numbers
// come off the command line through the `c_strtol`/`c_strtoul` helpers, which
// reproduce what C's `strtol`/`strtoul` would have accepted.

use crate::{bind_mount, network, utils};

use bind_mount::BindMountResult::Success;
use bind_mount::{bind_mount, die_with_bind_result, BindOptions};
use network::loopback_setup;
use utils::{
    copy_file_data, create_file, create_pid_socketpair, cstr_to_path, die, die_with_error,
    die_with_mount_error, ensure_dir, ensure_file, fork_intermediate_child, get_file_mode,
    get_newroot_path, get_oldroot_path, load_file_at, load_file_data, mkdir_with_parents,
    path_append, path_bytes, path_child, path_to_cstring, pivot_root, raw_clone,
    read_pid_from_socket, readlink_malloc, send_pid_on_socket, warn, write_file_at, write_to_fd,
    xasprintf, BWRAP_LEVEL_PREFIX,
};

use std::ffi::{c_char, c_int, c_short, c_ulong, c_ushort, c_void, CStr, CString};
use std::mem;
use std::os::fd::{IntoRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process;
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

use rustix::fd::BorrowedFd;
use rustix::fs::{
    access, chmod, fstat, lstat, mkdir, stat, statat, symlink, unlink, Access, AtFlags, Mode,
};
use rustix::io::Errno;
use rustix::mount::{
    mount, mount_change, unmount, MountFlags, MountPropagationFlags, UnmountFlags,
};
use rustix::thread::{move_into_link_name_space, unshare_unsafe, LinkNameSpaceType, UnshareFlags};

// ---------------------------------------------------------------------------
// errno helpers (utils keeps its own private ones)
// ---------------------------------------------------------------------------
fn errno() -> c_int {
    unsafe { *libc::__errno_location() }
}

fn set_errno(e: c_int) {
    unsafe { *libc::__errno_location() = e }
}

// Bridge a rustix error back into the C-style errno that the surrounding code
// (and errno()/die_with_error()/die_with_mount_error()) reads. This keeps the
// error contract identical when a syscall goes through rustix instead of libc.
fn set_errno_from(e: Errno) {
    set_errno(e.raw_os_error());
}

// Retry a syscall returning an int on EINTR (mirrors TEMP_FAILURE_RETRY).
fn tfr_int(mut f: impl FnMut() -> c_int) -> c_int {
    loop {
        let r = f();
        if r == -1 && errno() == libc::EINTR {
            continue;
        }
        return r;
    }
}

fn tfr_ssize(mut f: impl FnMut() -> libc::ssize_t) -> libc::ssize_t {
    loop {
        let r = f();
        if r == -1 && errno() == libc::EINTR {
            continue;
        }
        return r;
    }
}

// Local constants not present in the libc crate.
// Reported by --version; taken from Cargo.toml so the two cannot drift.
const PACKAGE_STRING: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"));
// _LINUX_CAPABILITY_VERSION_3 from <linux/capability.h>.
const _LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
// CAP_LAST_CAP from <sys/capability.h>; a compile-time value in the C build.
const CAP_LAST_CAP: c_ulong = 40;
// EXIT_SUCCESS / EXIT_FAILURE from <stdlib.h>.
const EXIT_SUCCESS: i32 = 0;
const EXIT_FAILURE: i32 = 1;
// We limit the size of a tmpfs to half the architecture's address space.
const MAX_TMPFS_BYTES: usize = usize::MAX >> 1;

#[inline]
fn cap_to_mask_0(x: c_ulong) -> u32 {
    1u32 << (x & 31)
}

#[inline]
fn cap_to_mask_1(x: c_ulong) -> u32 {
    cap_to_mask_0(x.wrapping_sub(32))
}

// ---------------------------------------------------------------------------
// Capability syscalls (glibc wrappers, not exposed by the libc crate) and
// cap_from_name (from libcap, loaded lazily via dlopen since -lcap is not
// linkable in this build).
// ---------------------------------------------------------------------------
// struct __user_cap_header_struct from <linux/capability.h>.
#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: c_int,
}

// struct __user_cap_data_struct from <linux/capability.h>.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

extern "C" {
    fn capget(hdr: *mut CapUserHeader, data: *mut CapUserData) -> c_int;
    fn capset(hdr: *const CapUserHeader, data: *const CapUserData) -> c_int;
}

// cap_from_name(const char *, cap_value_t *) -> int; cap_value_t is int.
type CapFromNameFn = unsafe extern "C" fn(*const c_char, *mut c_int) -> c_int;

/// # Safety
///
/// The libcap symbol is resolved with `dlsym` and called through a hand-written
/// signature: the caller asserts that the `cap_from_name` found at runtime has
/// the `int cap_from_name(const char *, cap_value_t *)` ABI assumed here. On
/// success `*cap` is set to the parsed capability value.
unsafe fn cap_from_name(name: &CStr, cap: &mut c_int) -> c_int {
    // Lazily dlopen libcap once (since -lcap is not linkable in this build) and
    // cache the resolved symbol (or its absence) for the process lifetime. The
    // cached value stands in for the C helper's `tried`/`func` file statics.
    static FN: OnceLock<Option<CapFromNameFn>> = OnceLock::new();

    let f = FN.get_or_init(|| unsafe {
        let libcap = libc::dlopen(c"libcap.so.2".as_ptr(), libc::RTLD_NOW);
        if !libcap.is_null() {
            let sym = libc::dlsym(libcap, c"cap_from_name".as_ptr());
            if !sym.is_null() {
                return Some(mem::transmute::<*mut c_void, CapFromNameFn>(sym));
            }
        }
        None
    });

    match f {
        Some(f) => f(name.as_ptr(), cap),
        None => -1,
    }
}

// Whether a --cap-add/--cap-drop argument is the special name "ALL". The C code
// used strcasecmp(); this tool never calls setlocale(), so this is ASCII folding.
fn cap_name_is_all(name: &CStr) -> bool {
    name.to_bytes().eq_ignore_ascii_case(b"ALL")
}

// ---------------------------------------------------------------------------
// NsInfo
// ---------------------------------------------------------------------------
// The C code pairs each namespace with a pointer to the matching opt_unshare_*
// global; here that decision is computed on demand from `State` (see
// `ns_do_unshare`), so NsInfo only needs the name and the discovered id.
struct NsInfo {
    name: &'static CStr,
    id: libc::ino_t,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
// The original's file-scope mutable globals, gathered into one owned
// struct that is threaded through the code by reference. Option flags are set
// once during argument parsing and read widely; the setup-ops / lock-files /
// seccomp-programs linked lists become owned `Vec`s. C's `char *` values are
// owned `PathBuf`s where they name a path and owned `CString`s otherwise, with
// C's `NULL` spelled `None`.
struct State {
    // Kept to avoid getuid(), since the uid/gid changes at runtime.
    real_uid: libc::uid_t,
    real_gid: libc::gid_t,
    overflow_uid: libc::uid_t,
    overflow_gid: libc::gid_t,
    argv0: Option<PathBuf>,
    host_tty_dev: Option<PathBuf>,
    proc_fd: RawFd,
    opt_exec_label: Option<CString>,
    opt_file_label: Option<CString>,
    opt_as_pid_1: bool,

    opt_argv0: Option<CString>,
    opt_chdir_path: Option<PathBuf>,
    opt_assert_userns_disabled: bool,
    opt_disable_userns: bool,
    opt_unshare_user: bool,
    opt_unshare_user_try: bool,
    opt_unshare_pid: bool,
    opt_unshare_ipc: bool,
    opt_unshare_net: bool,
    opt_unshare_uts: bool,
    opt_unshare_cgroup: bool,
    opt_unshare_cgroup_try: bool,
    opt_needs_devpts: bool,
    opt_new_session: bool,
    opt_die_with_parent: bool,
    opt_sandbox_uid: libc::uid_t,
    opt_sandbox_gid: libc::gid_t,
    opt_sync_fd: RawFd,
    opt_block_fd: RawFd,
    opt_userns_block_fd: RawFd,
    opt_info_fd: RawFd,
    opt_json_status_fd: RawFd,
    opt_seccomp_fd: RawFd,
    opt_sandbox_hostname: Option<CString>,
    // Owns the NUL-separated argument stream last read by `--args FD`; the
    // arguments themselves are copied out of it, so it only has to outlive the
    // read (C kept the buffer allocated for the process lifetime).
    opt_args_data: Vec<u8>,
    opt_userns_fd: RawFd,
    opt_userns2_fd: RawFd,
    opt_pidns_fd: RawFd,
    opt_tmp_overlay_count: usize,
    // The pending `--perms` modifier: `None` until one is given, cleared again
    // by the option that consumes it (C used a -1 sentinel).
    next_perms: Option<u32>,
    next_size_arg: usize,
    next_overlay_src_count: usize,
    opt_not_a_security_boundary: bool,

    // Set if --cap-add or --cap-drop were used
    opt_cap_add_or_drop_used: bool,
    // The capability set we'll target, used if above is true
    requested_caps: [u32; 2],

    ns_infos: [NsInfo; 6],
    ops: Vec<SetupOp>,
    lock_files: Vec<LockFile>,
    seccomp_programs: Vec<SeccompProgram>,
}

impl State {
    fn new() -> State {
        State {
            real_uid: 0,
            real_gid: 0,
            overflow_uid: 0,
            overflow_gid: 0,
            argv0: None,
            host_tty_dev: None,
            proc_fd: -1,
            opt_exec_label: None,
            opt_file_label: None,
            opt_as_pid_1: false,

            opt_argv0: None,
            opt_chdir_path: None,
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
            opt_sandbox_uid: libc::uid_t::MAX, // (uid_t) -1
            opt_sandbox_gid: libc::gid_t::MAX, // (gid_t) -1
            opt_sync_fd: -1,
            opt_block_fd: -1,
            opt_userns_block_fd: -1,
            opt_info_fd: -1,
            opt_json_status_fd: -1,
            opt_seccomp_fd: -1,
            opt_sandbox_hostname: None,
            opt_args_data: Vec::new(),
            opt_userns_fd: -1,
            opt_userns2_fd: -1,
            opt_pidns_fd: -1,
            opt_tmp_overlay_count: 0,
            next_perms: None,
            next_size_arg: 0,
            next_overlay_src_count: 0,
            opt_not_a_security_boundary: false,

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
            lock_files: Vec::new(),
            seccomp_programs: Vec::new(),
        }
    }

    // Whether the namespace in ns_infos[idx] should be recorded. `None` means
    // "always read it" (the C code left do_unshare NULL for the mnt namespace).
    fn ns_do_unshare(&self, idx: usize) -> Option<bool> {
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
enum SetupOpType {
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
use SetupOpType::*;

bitflags::bitflags! {
    /// Flags on a setup operation.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct SetupOpFlags: u32 {
        const NO_CREATE_DEST = 1 << 0;
        const ALLOW_NOTEXIST = 1 << 1;
    }
}

// The C linked list becomes `State::ops`; ops are referred to by their index in
// that Vec (which grows only during argument parsing), so the `next` link is
// gone.
struct SetupOp {
    kind: SetupOpType,
    // A path, except for SetHostname, where the C code reused `dest` to carry
    // the requested hostname.
    source: Option<PathBuf>,
    dest: Option<PathBuf>,
    fd: RawFd,
    flags: SetupOpFlags,
    perms: u32,
    size: usize, // number of bytes, zero means unset/default
}

// Appends a fresh op to `state.ops` and returns its index.
fn setup_op_new(st: &mut State, kind: SetupOpType) -> usize {
    st.ops.push(SetupOp {
        kind,
        source: None,
        dest: None,
        fd: -1,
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
struct LockFile {
    path: PathBuf,
    fd: RawFd,
}

fn lock_file_new(st: &mut State, path: PathBuf) {
    st.lock_files.push(LockFile { path, fd: 0 });
}

// ---------------------------------------------------------------------------
// SeccompProgram
// ---------------------------------------------------------------------------
// The C linked list becomes `State::seccomp_programs`.
#[repr(C)]
struct SeccompProgram {
    program: libc::sock_fprog,
    // Owns the BPF buffer that program.filter points into (C leaks it via
    // steal_pointer; here it lives as long as the node). The buffer's heap
    // allocation is stable even when the outer Vec reallocates.
    _data: Vec<u8>,
}

/// # Safety
///
/// Takes ownership of the raw file descriptor in `*fd`: it is read to EOF and
/// closed, and `*fd` is set to -1. The caller must pass a descriptor it owns
/// and must not use it afterwards.
unsafe fn seccomp_program_new(st: &mut State, fd: &mut RawFd) {
    // load_file_data returns the buffer with an added trailing NUL; the C `len`
    // out-param is the byte count without that terminator.
    let data = load_file_data(*fd);

    let data = match data {
        Some(d) => d,
        None => die_with_error("Can't read seccomp data"),
    };
    let len = data.len() - 1;

    libc::close(*fd);
    *fd = -1;

    if len % 8 != 0 {
        die("Invalid seccomp data, must be multiple of 8");
    }

    st.seccomp_programs.push(SeccompProgram {
        program: libc::sock_fprog {
            len: 0,
            filter: ptr::null_mut(),
        },
        _data: data,
    });
    let idx = st.seccomp_programs.len() - 1;
    let filter = st.seccomp_programs[idx]._data.as_ptr() as *mut libc::sock_filter;
    st.seccomp_programs[idx].program.len = (len / 8) as c_ushort;
    st.seccomp_programs[idx].program.filter = filter;
}

/// # Safety
///
/// Hands each program's `sock_fprog` — which holds a raw pointer into the
/// `SeccompProgram`'s BPF buffer — to `prctl(PR_SET_SECCOMP)`, so `st` must
/// still own those buffers. Installing a filter irreversibly restricts the
/// calling process, so this must only be called at the point in the setup
/// sequence where no further syscalls of ours may be denied.
unsafe fn seccomp_programs_apply(st: &State) {
    for program in &st.seccomp_programs {
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as c_ulong,
            &program.program as *const libc::sock_fprog,
        ) != 0
        {
            if errno() == libc::EINVAL {
                die("Unable to set up system call filtering as requested: \
                     prctl(PR_SET_SECCOMP) reported EINVAL. \
                     (Hint: this requires a kernel configured with \
                     CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER.)");
            }

            die_with_error("prctl(PR_SET_SECCOMP)");
        }
    }
}

// ---------------------------------------------------------------------------
// usage
// ---------------------------------------------------------------------------
fn usage(st: &State, ecode: i32, use_stdout: bool) -> ! {
    let a0 = match &st.argv0 {
        None => "sandbox".to_string(),
        Some(argv0) => argv0.display().to_string(),
    };

    let header = format!("usage: {a0} [OPTIONS...] [--] COMMAND [ARGS...]\n\n");
    let body = "\
    --help                       Print this help\n\
    --version                    Print version\n\
    --args FD                    Parse NUL-separated args from FD\n\
    --argv0 VALUE                Set argv[0] to the value VALUE before running the program\n\
    --level-prefix               Prepend e.g. <3> to diagnostic messages\n\
    --unshare-all                Unshare every namespace we support by default\n\
    --share-net                  Retain the network namespace (can only combine with --unshare-all)\n\
    --unshare-user               Create new user namespace (may be automatically implied if not root)\n\
    --unshare-user-try           Create new user namespace if possible else continue by skipping it\n\
    --unshare-ipc                Create new ipc namespace\n\
    --unshare-pid                Create new pid namespace\n\
    --unshare-net                Create new network namespace\n\
    --unshare-uts                Create new uts namespace\n\
    --unshare-cgroup             Create new cgroup namespace\n\
    --unshare-cgroup-try         Create new cgroup namespace if possible else continue by skipping it\n\
    --userns FD                  Use this user namespace (cannot combine with --unshare-user)\n\
    --userns2 FD                 After setup switch to this user namespace, only useful with --userns\n\
    --disable-userns             Disable further use of user namespaces inside sandbox\n\
    --assert-userns-disabled     Fail unless further use of user namespace inside sandbox is disabled\n\
    --pidns FD                   Use this pid namespace (as parent namespace if using --unshare-pid)\n\
    --uid UID                    Custom uid in the sandbox (requires --unshare-user or --userns)\n\
    --gid GID                    Custom gid in the sandbox (requires --unshare-user or --userns)\n\
    --hostname NAME              Custom hostname in the sandbox (requires --unshare-uts)\n\
    --chdir DIR                  Change directory to DIR\n\
    --clearenv                   Unset all environment variables\n\
    --setenv VAR VALUE           Set an environment variable\n\
    --unsetenv VAR               Unset an environment variable\n\
    --lock-file DEST             Take a lock on DEST while sandbox is running\n\
    --sync-fd FD                 Keep this fd open while sandbox is running\n\
    --bind SRC DEST              Bind mount the host path SRC on DEST\n\
    --bind-try SRC DEST          Equal to --bind but ignores non-existent SRC\n\
    --dev-bind SRC DEST          Bind mount the host path SRC on DEST, allowing device access\n\
    --dev-bind-try SRC DEST      Equal to --dev-bind but ignores non-existent SRC\n\
    --ro-bind SRC DEST           Bind mount the host path SRC readonly on DEST\n\
    --ro-bind-try SRC DEST       Equal to --ro-bind but ignores non-existent SRC\n\
    --bind-fd FD DEST            Bind open directory or path fd on DEST\n\
    --ro-bind-fd FD DEST         Bind open directory or path fd read-only on DEST\n\
    --remount-ro DEST            Remount DEST as readonly; does not recursively remount\n\
    --overlay-src SRC            Read files from SRC in the following overlay\n\
    --overlay RWSRC WORKDIR DEST Mount overlayfs on DEST, with RWSRC as the host path for writes and\n\
                                 WORKDIR an empty directory on the same filesystem as RWSRC\n\
    --tmp-overlay DEST           Mount overlayfs on DEST, with writes going to an invisible tmpfs\n\
    --ro-overlay DEST            Mount overlayfs read-only on DEST\n\
    --exec-label LABEL           Exec label for the sandbox\n\
    --file-label LABEL           File label for temporary sandbox content\n\
    --proc DEST                  Mount new procfs on DEST\n\
    --dev DEST                   Mount new dev on DEST\n\
    --tmpfs DEST                 Mount new tmpfs on DEST\n\
    --mqueue DEST                Mount new mqueue on DEST\n\
    --dir DEST                   Create dir at DEST\n\
    --file FD DEST               Copy from FD to destination DEST\n\
    --bind-data FD DEST          Copy from FD to file which is bind-mounted on DEST\n\
    --ro-bind-data FD DEST       Copy from FD to file which is readonly bind-mounted on DEST\n\
    --symlink SRC DEST           Create symlink at DEST with target SRC\n\
    --seccomp FD                 Load and use seccomp rules from FD (not repeatable)\n\
    --add-seccomp-fd FD          Load and use seccomp rules from FD (repeatable)\n\
    --block-fd FD                Block on FD until some data to read is available\n\
    --userns-block-fd FD         Block on FD until the user namespace is ready\n\
    --info-fd FD                 Write information about the running container to FD\n\
    --json-status-fd FD          Write container status to FD as multiple JSON documents\n\
    --new-session                Create a new terminal session\n\
    --die-with-parent            Kills with SIGKILL child process (COMMAND) when sandbox or its parent dies.\n\
    --as-pid-1                   Do not install a reaper process with PID=1\n\
    --cap-add CAP                Add cap CAP when running as privileged user\n\
    --cap-drop CAP                Drop cap CAP when running as privileged user\n\
    --perms OCTAL                Set permissions of next argument (--bind-data, --file, etc.)\n\
    --size BYTES                 Set size of next argument (only for --tmpfs)\n\
    --chmod OCTAL PATH           Change permissions of PATH (must already exist)\n\
    --not-a-security-boundary    Do not fail hard when some sandbox setup steps fail;\n\
                                 use only when the sandbox is not a security boundary\n";

    if use_stdout {
        print!("{header}{body}");
    } else {
        eprint!("{header}{body}");
    }
    process::exit(ecode);
}

// If --die-with-parent was specified, use PDEATHSIG to ensure SIGKILL is sent
// to the current process when our parent dies.
fn handle_die_with_parent(st: &State) {
    // SAFETY: prctl(PR_SET_PDEATHSIG) takes no pointers; it only arms a signal
    // for the calling process.
    if st.opt_die_with_parent
        && unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0
    {
        die_with_error("prctl");
    }
}

fn block_sigchild() {
    // SAFETY: all pointers below are to locals of the right type; the zeroed
    // sigset_t is immediately initialised by sigemptyset().
    unsafe {
        let mut mask: libc::sigset_t = mem::zeroed();
        let mut status: c_int = 0;

        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGCHLD);

        if libc::sigprocmask(libc::SIG_BLOCK, &mask, ptr::null_mut()) == -1 {
            die_with_error("sigprocmask");
        }

        // Reap any outstanding zombies that we may have inherited
        while libc::waitpid(-1, &mut status, libc::WNOHANG) > 0 {}
    }
}

fn unblock_sigchild() {
    // SAFETY: as in block_sigchild().
    unsafe {
        let mut mask: libc::sigset_t = mem::zeroed();

        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGCHLD);

        if libc::sigprocmask(libc::SIG_UNBLOCK, &mask, ptr::null_mut()) == -1 {
            die_with_error("sigprocmask");
        }
    }
}

// Closes all fd:s except 0,1,2 and the passed in array of extra fds
/// # Safety
///
/// Closes `fd`, which this process may not own; the caller must guarantee that
/// no live wrapper (or later code) still uses the descriptors it hands over.
/// `extra_fds` is a -1-terminated exemption list, as in C.
unsafe fn close_extra_fds(extra_fds: &[RawFd], fd: RawFd) {
    for &keep in extra_fds {
        if keep == -1 {
            break;
        }
        if fd == keep {
            return;
        }
    }

    if fd <= 2 {
        return;
    }

    libc::close(fd);
}

// `status` is a wait(2) status word, so it stays `c_int` for the W* macros.
fn propagate_exit_status(status: c_int) -> i32 {
    if libc::WIFEXITED(status) {
        return libc::WEXITSTATUS(status);
    }

    // The process died of a signal, we can't really report that, but we can at
    // least be bash-compatible: 128+n if terminated by signal n.
    if libc::WIFSIGNALED(status) {
        return 128 + libc::WTERMSIG(status);
    }

    // Weird?
    255
}

fn dump_info(fd: RawFd, output: &CStr, exit_on_error: bool) {
    let bytes = output.to_bytes();
    if !write_to_fd(fd, bytes) && exit_on_error {
        die_with_error("Write to info_fd");
    }
}

/// # Safety
///
/// Reads from `setup_finished_fd` and closes both it and `st.opt_json_status_fd`
/// on the way out; the caller must own those descriptors and not use them
/// afterwards.
unsafe fn report_child_exit_status(st: &mut State, exitc: i32, setup_finished_fd: RawFd) {
    let mut data = [0u8; 2];
    if st.opt_json_status_fd == -1 || setup_finished_fd == -1 {
        return;
    }

    let s = tfr_ssize(|| libc::read(setup_finished_fd, data.as_mut_ptr() as *mut c_void, 2));
    if s == -1 && errno() != libc::EAGAIN {
        die_with_error("read eventfd");
    }
    if s != 1 {
        // Is 0 if pipe closed before exec, is 2 if closed after exec.
        return;
    }

    let output = xasprintf(&format!("{{ \"exit-code\": {exitc} }}\n"));
    dump_info(st.opt_json_status_fd, &output, false);
    libc::close(st.opt_json_status_fd);
    st.opt_json_status_fd = -1;
    libc::close(setup_finished_fd);
}

// This stays around for as long as the initial process in the app does and when
// that exits it exits, propagating the exit status.
/// # Safety
///
/// Must run in the monitor process, after the sandbox has been cloned off: it
/// closes every descriptor that is not `event_fd`, `setup_finished_fd` or
/// `st.opt_json_status_fd` (see close_extra_fds), then takes ownership of those
/// three. The caller must not use any of its descriptors afterwards.
unsafe fn monitor_child(
    st: &mut State,
    event_fd: RawFd,
    child_pid: libc::pid_t,
    setup_finished_fd: RawFd,
) -> i32 {
    let mut val: u64 = 0;
    let mut mask: libc::sigset_t = mem::zeroed();
    let mut fds: [libc::pollfd; 2] = mem::zeroed();

    let mut fdsi: libc::signalfd_siginfo = mem::zeroed();
    let mut dont_close: [RawFd; 4] = [-1, -1, -1, -1];
    let mut j: usize = 0;
    let exitc;
    // A wait(2) status word filled in by waitpid().
    let mut died_status: c_int = 0;

    // Close all extra fds in the monitoring process. Any passed in fds have been
    // passed on to the child anyway.
    if event_fd != -1 {
        dont_close[j] = event_fd;
        j += 1;
    }
    if st.opt_json_status_fd != -1 {
        dont_close[j] = st.opt_json_status_fd;
        j += 1;
    }
    if setup_finished_fd != -1 {
        dont_close[j] = setup_finished_fd;
        j += 1;
    }
    assert!(j < dont_close.len());
    let mut cb = |fd: RawFd| close_extra_fds(&dont_close, fd);
    utils::fdwalk(st.proc_fd, &mut cb);

    libc::sigemptyset(&mut mask);
    libc::sigaddset(&mut mask, libc::SIGCHLD);

    let signal_fd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
    if signal_fd == -1 {
        die_with_error("Can't create signalfd");
    }

    let num_fds = if event_fd != -1 { 2 } else { 1 };
    fds[0].fd = signal_fd;
    fds[0].events = libc::POLLIN;
    if event_fd != -1 {
        fds[1].fd = event_fd;
        fds[1].events = libc::POLLIN;
    }

    loop {
        fds[0].revents = 0;
        fds[1].revents = 0;
        let res = libc::poll(fds.as_mut_ptr(), num_fds as libc::nfds_t, -1);
        if res == -1 && errno() != libc::EINTR {
            die_with_error("poll");
        }

        // Always read from the eventfd first, if pid 2 died then pid 1 often
        // dies too, and we could race, reporting that first and we'd lose the
        // real exit status.
        if event_fd != -1 {
            let s = libc::read(event_fd, &mut val as *mut u64 as *mut c_void, 8);
            if s == -1 && errno() != libc::EINTR && errno() != libc::EAGAIN {
                die_with_error("read eventfd");
            } else if s == 8 {
                exitc = val as i32 - 1;
                report_child_exit_status(st, exitc, setup_finished_fd);
                return exitc;
            }
        }

        // We need to read the signal_fd, or it will keep polling as read,
        // however we ignore the details as we get them from waitpid below.
        let s = libc::read(
            signal_fd,
            &mut fdsi as *mut libc::signalfd_siginfo as *mut c_void,
            mem::size_of::<libc::signalfd_siginfo>(),
        );
        if s == -1 && errno() != libc::EINTR && errno() != libc::EAGAIN {
            die_with_error("read signalfd");
        }

        // We may actually get several sigchld compressed into one SIGCHLD, so
        // we have to handle all of them.
        loop {
            let died_pid = libc::waitpid(-1, &mut died_status, libc::WNOHANG);
            if died_pid <= 0 {
                break;
            }
            // We may be getting sigchild from other children too. Ignore them.
            if died_pid == child_pid {
                let exitc = propagate_exit_status(died_status);
                report_child_exit_status(st, exitc, setup_finished_fd);
                return exitc;
            }
        }
    }
}

// This is pid 1 in the app sandbox. It reaps zombies and reports the initial
// process's exit status to the monitor.
/// # Safety
///
/// Must run as pid 1 of the sandbox's pid namespace: it reaps every child of
/// the process and reports the initial child's status on `event_fd`, which it
/// takes ownership of (as it does the lock-file descriptors it opens).
unsafe fn do_init(st: &mut State, event_fd: RawFd, initial_pid: libc::pid_t) -> i32 {
    let mut initial_exit_status = 1;

    let mut k = 0;
    while k < st.lock_files.len() {
        let path = path_to_cstring(&st.lock_files[k].path);
        let fd = tfr_int(|| libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC));
        if fd == -1 {
            die_with_error(&format!(
                "Unable to open lock file {}",
                st.lock_files[k].path.display()
            ));
        }

        let l = libc::flock {
            l_type: libc::F_RDLCK as c_short,
            l_whence: libc::SEEK_SET as c_short,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };

        if tfr_int(|| libc::fcntl(fd, libc::F_SETLK, &l)) < 0 {
            die_with_error(&format!(
                "Unable to lock file {}",
                st.lock_files[k].path.display()
            ));
        }

        // Keep fd open to hang on to lock
        st.lock_files[k].fd = fd;

        k += 1;
    }

    // Optionally bind our lifecycle to that of the caller
    handle_die_with_parent(st);

    seccomp_programs_apply(st);

    loop {
        let mut status: c_int = 0;
        let child = tfr_int(|| libc::wait(&mut status));
        if child == initial_pid {
            initial_exit_status = propagate_exit_status(status);

            if event_fd != -1 {
                let val: u64 = initial_exit_status as u64 + 1;
                let _res = tfr_int(|| {
                    libc::write(event_fd, &val as *const u64 as *const c_void, 8) as c_int
                });
                // Ignore res, if e.g. the parent died and closed event_fd we
                // don't want to error out here.
            }
        }

        if child == -1 && errno() != libc::EINTR {
            if errno() != libc::ECHILD {
                die_with_error("init wait()");
            }
            break;
        }
    }

    // Close FDs.
    let mut k = 0;
    while k < st.lock_files.len() {
        if st.lock_files[k].fd >= 0 {
            libc::close(st.lock_files[k].fd);
            st.lock_files[k].fd = -1;
        }
        k += 1;
    }

    initial_exit_status
}

fn drop_all_caps(st: &State, keep_requested_caps: bool) {
    let hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data: [CapUserData; 2] = [CapUserData::default(); 2];

    if keep_requested_caps {
        // Avoid calling capset() unless we need to; systemd-nspawn is known to
        // install a seccomp policy denying capset().
        if !st.opt_cap_add_or_drop_used && st.real_uid == 0 {
            return;
        }
        data[0].effective = st.requested_caps[0];
        data[0].permitted = st.requested_caps[0];
        data[0].inheritable = st.requested_caps[0];
        data[1].effective = st.requested_caps[1];
        data[1].permitted = st.requested_caps[1];
        data[1].inheritable = st.requested_caps[1];
    }

    // SAFETY: capset() only reads the header and the two-element data array,
    // both of which are locals of the layout the kernel expects (version 3).
    if unsafe { capset(&hdr, data.as_ptr()) } < 0 {
        // We still try to drop privileges for the init process unconditionally.
        // Since due to the systemd seccomp filter that will fail, ignore it.
        if errno() == libc::EPERM && st.real_uid == 0 {
        } else {
            die_with_error("capset failed");
        }
    }
}

fn has_caps() -> bool {
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data: [CapUserData; 2] = [CapUserData::default(); 2];

    // SAFETY: capget() fills in the two-element data array we pass, which has
    // exactly the layout version 3 of the interface expects.
    if unsafe { capget(&mut hdr, data.as_mut_ptr()) } < 0 {
        die_with_error("capget failed");
    }

    data[0].permitted != 0 || data[1].permitted != 0
}

// Most of the code here is used both to add caps to the ambient capabilities
// and drop caps from the bounding set.
fn prctl_caps(caps: &[u32; 2], do_cap_bounding: bool, do_set_ambient: bool) {
    // We ignore both EINVAL and EPERM, as we are actually relying on
    // PR_SET_NO_NEW_PRIVS to ensure the right capabilities are available.
    let mut cap: c_ulong = 0;
    while cap <= CAP_LAST_CAP {
        let mut keep = false;
        if cap < 32 {
            if cap_to_mask_0(cap) & caps[0] != 0 {
                keep = true;
            }
        } else if cap_to_mask_1(cap) & caps[1] != 0 {
            keep = true;
        }

        if keep && do_set_ambient {
            // SAFETY: this prctl() form takes only integer arguments.
            let res = unsafe {
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_RAISE as c_ulong,
                    cap,
                    0,
                    0,
                )
            };
            if res == -1 && !(errno() == libc::EINVAL || errno() == libc::EPERM) {
                die_with_error(&format!("Adding ambient capability {cap}"));
            }
        }

        if !keep && do_cap_bounding {
            // SAFETY: this prctl() form takes only integer arguments.
            let res = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
            if res == -1 && !(errno() == libc::EINVAL || errno() == libc::EPERM) {
                die_with_error(&format!("Dropping capability {cap} from bounds"));
            }
        }

        cap += 1;
    }
}

fn drop_cap_bounding_set(st: &State, drop_all: bool) {
    if !drop_all {
        prctl_caps(&st.requested_caps, true, false);
    } else {
        let no_caps: [u32; 2] = [0, 0];
        prctl_caps(&no_caps, true, false);
    }
}

fn set_ambient_capabilities(st: &State) {
    prctl_caps(&st.requested_caps, false, true);
}

fn acquire_privs(st: &mut State) {
    let euid = rustix::process::geteuid().as_raw();

    // Are we setuid ?
    if st.real_uid != euid {
        // Historically we supported this, but now we only do user namespaces
        die("setuid use of this sandbox is not supported");
    } else if st.real_uid != 0 && has_caps() {
        // We have some capabilities in the non-setuid case, which should not
        // happen. Probably caused by the binary being setcap instead of setuid.
        die("Unexpected capabilities but not setuid, old file caps config?");
    } else if st.real_uid == 0 {
        // If our uid is 0, default to inheriting all caps; the caller can drop
        // them via --cap-drop. This needs to happen before --cap-drop parsing.
        let mut hdr = CapUserHeader {
            version: _LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data: [CapUserData; 2] = [CapUserData::default(); 2];

        // SAFETY: as in has_caps().
        if unsafe { capget(&mut hdr, data.as_mut_ptr()) } < 0 {
            die_with_error("capget (for uid == 0) failed");
        }

        st.requested_caps[0] = data[0].effective;
        st.requested_caps[1] = data[1].effective;
    }

    // Else, we try unprivileged user namespaces
}

// This is called once we're inside the namespace
fn switch_to_user_with_privs(st: &State) {
    // If we're in a new user namespace, we got back the bounding set, clear it.
    if st.opt_unshare_user || st.opt_userns_fd != -1 {
        drop_cap_bounding_set(st, false);
    }

    // If we switched to a new user namespace it may allow other uids/gids.
    if st.opt_userns_fd != -1 {
        // SAFETY: setuid()/setgid() take an id by value and change only this
        // (single-threaded) process's credentials.
        if st.opt_sandbox_uid != st.real_uid && unsafe { libc::setuid(st.opt_sandbox_uid) } < 0 {
            die_with_error(&format!("unable to switch to uid {}", st.opt_sandbox_uid));
        }

        if st.opt_sandbox_gid != st.real_gid && unsafe { libc::setgid(st.opt_sandbox_gid) } < 0 {
            die_with_error(&format!("unable to switch to gid {}", st.opt_sandbox_gid));
        }
    }
}

// Call setuid() and use capset() to adjust capabilities
fn drop_privs(st: &State, keep_requested_caps: bool) {
    drop_all_caps(st, keep_requested_caps);

    // We don't have any privs now, so mark us dumpable which makes /proc/self be
    // owned by the user instead of root.
    // SAFETY: this prctl() form takes only integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
        die_with_error("can't set dumpable");
    }
}

// Kept as a wide parameter list because it mirrors the C function's signature
// one-for-one, and the ordering of its writes is security-critical.
#[allow(clippy::too_many_arguments)]
fn write_uid_gid_map(
    st: &State,
    sandbox_uid: libc::uid_t,
    parent_uid: libc::uid_t,
    sandbox_gid: libc::uid_t,
    parent_gid: libc::uid_t,
    pid: libc::pid_t,
    deny_groups: bool,
    map_root: bool,
) {
    let dir: PathBuf = if pid == -1 {
        PathBuf::from("self")
    } else {
        PathBuf::from(format!("{pid}"))
    };

    // SAFETY: st.proc_fd is the process's own /proc handle and `dir_c` is a
    // NUL-terminated local.
    let dir_c = path_to_cstring(&dir);
    let dir_fd = unsafe { libc::openat(st.proc_fd, dir_c.as_ptr(), libc::O_PATH) };
    if dir_fd < 0 {
        die_with_error(&format!("open /proc/{} failed", dir.display()));
    }

    let overflow_uid = st.overflow_uid;
    let overflow_gid = st.overflow_gid;

    let uid_map: CString = if map_root && parent_uid != 0 && sandbox_uid != 0 {
        CString::new(format!(
            "0 {overflow_uid} 1\n{sandbox_uid} {parent_uid} 1\n"
        ))
        .unwrap()
    } else {
        CString::new(format!("{sandbox_uid} {parent_uid} 1\n")).unwrap()
    };

    let gid_map: CString = if map_root && parent_gid != 0 && sandbox_gid != 0 {
        CString::new(format!(
            "0 {overflow_gid} 1\n{sandbox_gid} {parent_gid} 1\n"
        ))
        .unwrap()
    } else {
        CString::new(format!("{sandbox_gid} {parent_gid} 1\n")).unwrap()
    };

    if !write_file_at(dir_fd, Path::new("uid_map"), Some(&uid_map)) {
        die_with_error("setting up uid map");
    }

    if deny_groups && !write_file_at(dir_fd, Path::new("setgroups"), Some(c"deny\n")) {
        // If /proc/[pid]/setgroups does not exist, assume we are running a linux
        // kernel < 3.19, i.e. we live with CVE-2014-8989 in older kernels.
        if errno() != libc::ENOENT {
            die_with_error("error writing to setgroups");
        }
    }

    if !write_file_at(dir_fd, Path::new("gid_map"), Some(&gid_map)) {
        die_with_error("setting up gid map");
    }

    // SAFETY: dir_fd was opened just above and is not used again.
    unsafe { libc::close(dir_fd) };
}

fn setup_op_bind_mount(st: &State, options: BindOptions, src: &Path, dest: &Path) {
    let mut failing_path: Option<PathBuf> = None;

    // We always bind directories recursively, otherwise this would let us
    // access files that are otherwise covered on the host.
    let bind_result = bind_mount(
        st.proc_fd,
        Some(src),
        dest,
        BindOptions::RECURSIVE | options,
        Some(&mut failing_path),
    );

    if bind_result != Success {
        die_with_bind_result(
            bind_result,
            errno(),
            failing_path.as_deref(),
            &format!("Can't bind mount {} on {}", src.display(), dest.display()),
        );
    }

    assert!(failing_path.is_none()); // otherwise we would have died
}

// Format a mode the way C's `%#o` does: octal with a leading `0`, and just
// "0" for zero. Rust's `{:#o}` would emit an `0o` prefix, which the kernel
// tmpfs option parser rejects.
fn octal_hash(v: u32) -> String {
    if v == 0 {
        "0".to_string()
    } else {
        format!("0{v:o}")
    }
}

fn setup_op_tmpfs_mount(st: &State, perms: u32, size: usize, dest: &Path) {
    // This check should be unnecessary but better be safe than sorry.
    if size > MAX_TMPFS_BYTES {
        die_with_error(&format!(
            "Specified tmpfs size too large ({size} > {MAX_TMPFS_BYTES})"
        ));
    }

    let mode: CString = if size != 0 {
        CString::new(format!("mode={},size={size}", octal_hash(perms))).unwrap()
    } else {
        CString::new(format!("mode={}", octal_hash(perms))).unwrap()
    };

    let opt_label = utils::label_mount(Some(&mode), opt_file_label_opt(st));
    if let Err(e) = mount(
        c"tmpfs",
        dest,
        c"tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        opt_label.as_deref(),
    ) {
        set_errno_from(e);
        die_with_mount_error(&format!("Can't mount tmpfs on {}", dest.display()));
    }
}

// Helper: opt_file_label as Option<&CStr>.
fn opt_file_label_opt(st: &State) -> Option<&CStr> {
    st.opt_file_label.as_deref()
}

// Helper: opt_exec_label as Option<&CStr>.
fn opt_exec_label_opt(st: &State) -> Option<&CStr> {
    st.opt_exec_label.as_deref()
}

// A local StringBuilder-equivalent for overlay option assembly. utils's
// StringBuilder has private fields and no accessor for the built bytes, so we
// build into a Vec<u8> here and reproduce strappend_escape_for_mount_options.
fn sb_append(sb: &mut Vec<u8>, s: &[u8]) {
    sb.extend_from_slice(s);
}

fn sb_append_escape_for_mount_options(sb: &mut Vec<u8>, s: &[u8]) {
    for &c in s {
        if matches!(c, b'\\' | b',' | b':') {
            sb.push(b'\\');
        }
        sb.push(c);
    }
}

fn setup_newroot(st: &mut State, unshare_pid: bool) {
    let mut tmp_overlay_idx = 0;

    let mut i = 0usize;
    while i < st.ops.len() {
        // The op's own source/dest (as given on the command line); `source` and
        // `dest` below are the corresponding paths under /oldroot and /newroot.
        // Copied out so the op can be mutated while they are in use.
        let op_source = st.ops[i].source.clone();
        let op_dest = st.ops[i].dest.clone();
        let mut source: Option<PathBuf> = None;
        let mut dest: Option<PathBuf> = None;
        let mut source_mode: u32 = 0;

        if let Some(op_source) = op_source.as_deref() {
            if st.ops[i].kind != MakeSymlink {
                let s = get_oldroot_path(op_source);
                let Some(mode) = get_file_mode(&s) else {
                    if st.ops[i].flags.contains(SetupOpFlags::ALLOW_NOTEXIST)
                        && errno() == libc::ENOENT
                    {
                        i += 1;
                        continue; // Ignore and move on
                    }
                    die_with_error(&format!("Can't get type of source {}", op_source.display()));
                };
                source_mode = mode;
                source = Some(s);
            }
        }

        if let Some(op_dest) = op_dest.as_deref() {
            if !st.ops[i].flags.contains(SetupOpFlags::NO_CREATE_DEST) {
                let mut parent_mode: libc::mode_t = 0o755;

                // If we're creating a file that is inaccessible by the owning
                // group, try to achieve least-astonishment by creating parents
                // also inaccessible by that group. `perms` defaults to 0, so an
                // op that never set one takes both branches -- as it did in C,
                // where the `perms >= 0` guard was likewise always true.
                if (st.ops[i].perms & 0o070) == 0 {
                    parent_mode &= !0o050;
                }

                // The same, but for users other than the owner and group.
                if (st.ops[i].perms & 0o007) == 0 {
                    parent_mode &= !0o005;
                }

                let d = get_newroot_path(op_dest);
                if !mkdir_with_parents(&d, parent_mode, false) {
                    die_with_error(&format!("Can't mkdir parents for {}", op_dest.display()));
                }
                dest = Some(d);
            }
        }

        match st.ops[i].kind {
            RoBindMount | DevBindMount | BindMount => {
                let dest = dest.as_ref().unwrap();
                let source = source.as_ref().unwrap();
                if source_mode == libc::S_IFDIR {
                    if !ensure_dir(dest, 0o755) {
                        die_with_error(&format!(
                            "Can't mkdir {}",
                            op_dest.as_ref().unwrap().display()
                        ));
                    }
                } else if !ensure_file(dest, 0o444) {
                    die_with_error(&format!(
                        "Can't create file at {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                let mut bind_flags = BindOptions::empty();

                if st.opt_not_a_security_boundary {
                    bind_flags |= BindOptions::FAIL_OPEN;
                }

                if st.ops[i].kind == RoBindMount {
                    bind_flags |= BindOptions::READONLY;
                }

                if st.ops[i].kind == DevBindMount {
                    bind_flags |= BindOptions::DEVICES;
                }

                setup_op_bind_mount(st, bind_flags, source, dest);

                if st.ops[i].fd >= 0 {
                    // Detect a TOCTOU race for --bind-fd via fstat/lstat compare.
                    // SAFETY: the fd is owned by the op and still open here.
                    let fd_st = match fstat(unsafe { BorrowedFd::borrow_raw(st.ops[i].fd) }) {
                        Ok(s) => s,
                        Err(e) => {
                            set_errno_from(e);
                            die_with_error(&format!("Can't stat fd {}", st.ops[i].fd));
                        }
                    };
                    let mount_st = match lstat(dest) {
                        Ok(s) => s,
                        Err(e) => {
                            set_errno_from(e);
                            die_with_error(&format!("Can't stat mount at {}", dest.display()));
                        }
                    };

                    if fd_st.st_ino != mount_st.st_ino || fd_st.st_dev != mount_st.st_dev {
                        die_with_error("Race condition binding dirfd");
                    }

                    // SAFETY: the fd is owned by the op and is cleared below.
                    unsafe { libc::close(st.ops[i].fd) };
                    st.ops[i].fd = -1;
                }
            }

            OverlayMount | RoOverlayMount | TmpOverlayMount => {
                let dest = dest.as_ref().unwrap();
                let mut sb: Vec<u8> = Vec::new();
                let mut multi_src = false;

                if !ensure_dir(dest, 0o755) {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                if let Some(op_source) = op_source.as_deref() {
                    sb_append(&mut sb, b"upperdir=/oldroot");
                    sb_append_escape_for_mount_options(&mut sb, path_bytes(op_source));
                    sb_append(&mut sb, b",workdir=/oldroot");
                    i += 1;
                    // The workdir lives in the OverlaySrc op that follows.
                    let workdir = st.ops[i].source.as_deref().unwrap();
                    sb_append_escape_for_mount_options(&mut sb, path_bytes(workdir));
                    sb_append(&mut sb, b",");
                } else if st.ops[i].kind == TmpOverlayMount {
                    sb_append(
                        &mut sb,
                        format!(
                            "upperdir=/tmp-overlay-upper-{0},workdir=/tmp-overlay-work-{0},",
                            tmp_overlay_idx
                        )
                        .as_bytes(),
                    );
                    tmp_overlay_idx += 1;
                }

                sb_append(&mut sb, b"lowerdir=/oldroot");
                while i + 1 < st.ops.len() && st.ops[i + 1].kind == OverlaySrc {
                    i += 1;
                    if multi_src {
                        sb_append(&mut sb, b":/oldroot");
                    }
                    let src = st.ops[i].source.as_deref().unwrap();
                    sb_append_escape_for_mount_options(&mut sb, path_bytes(src));
                    multi_src = true;
                }

                sb_append(&mut sb, b",userxattr");

                let data = CString::new(sb.clone()).unwrap();
                if let Err(e) = mount(
                    c"overlay",
                    dest,
                    c"overlay",
                    MountFlags::from_bits_retain(libc::MS_MGC_VAL as u32)
                        | MountFlags::NOSUID
                        | MountFlags::NODEV,
                    Some(data.as_c_str()),
                ) {
                    set_errno_from(e);
                    // The standard ELOOP message is not helpful here.
                    let opts = String::from_utf8_lossy(&sb);
                    if errno() == libc::ELOOP {
                        die(&format!(
                            "Can't make overlay mount on {} with options {}: \
                             Overlay directories may not overlap",
                            dest.display(),
                            opts
                        ));
                    }
                    die_with_mount_error(&format!(
                        "Can't make overlay mount on {} with options {}",
                        dest.display(),
                        opts
                    ));
                }
            }

            RemountRoNoRecursive => {
                let dest = dest.as_ref().unwrap();
                let mut failing_path: Option<PathBuf> = None;

                let bind_result = bind_mount(
                    st.proc_fd,
                    None,
                    dest,
                    BindOptions::READONLY,
                    Some(&mut failing_path),
                );

                if bind_result != Success {
                    die_with_bind_result(
                        bind_result,
                        errno(),
                        failing_path.as_deref(),
                        &format!("Can't remount readonly on {}", dest.display()),
                    );
                }

                assert!(failing_path.is_none()); // otherwise we would have died
            }

            MountProc => {
                let dest = dest.as_ref().unwrap();
                if !ensure_dir(dest, 0o755) {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                if unshare_pid || st.opt_pidns_fd != -1 {
                    // Our own procfs
                    if let Err(e) = mount(
                        c"proc",
                        dest,
                        c"proc",
                        MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
                        None::<&CStr>,
                    ) {
                        set_errno_from(e);
                        die_with_mount_error(&format!("Can't mount proc on {}", dest.display()));
                    }
                } else {
                    // Use system procfs, as we share pid namespace anyway
                    setup_op_bind_mount(st, BindOptions::empty(), Path::new("oldroot/proc"), dest);
                }

                // Cover weird old subdirs of /proc that could be problematic.
                let cover_proc_dirs: [&[u8]; 4] = [b"sys", b"sysrq-trigger", b"irq", b"bus"];
                for name in cover_proc_dirs {
                    let subdir = path_child(dest, name);
                    if let Err(e) = access(&subdir, Access::WRITE_OK) {
                        set_errno_from(e);
                        // The file is already read-only or doesn't exist.
                        if errno() == libc::EACCES
                            || errno() == libc::ENOENT
                            || errno() == libc::EROFS
                        {
                            continue;
                        }

                        die_with_error(&format!("Can't access {}", subdir.display()));
                    }

                    setup_op_bind_mount(st, BindOptions::READONLY, &subdir, &subdir);
                }
            }

            MountDev => {
                let dest = dest.as_ref().unwrap();
                if !ensure_dir(dest, 0o755) {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                setup_op_tmpfs_mount(st, 0o755, 0, dest);

                let devnodes: [&[u8]; 6] =
                    [b"null", b"zero", b"full", b"random", b"urandom", b"tty"];
                for node in devnodes {
                    let node_dest = path_child(dest, node);
                    let node_src = path_child(Path::new("/oldroot/dev"), node);
                    if !create_file(&node_dest, 0o444, None) {
                        die_with_error(&format!(
                            "Can't create file {}/{}",
                            op_dest.as_ref().unwrap().display(),
                            String::from_utf8_lossy(node)
                        ));
                    }
                    setup_op_bind_mount(st, BindOptions::DEVICES, &node_src, &node_dest);
                }

                let stdionodes: [&[u8]; 3] = [b"stdin", b"stdout", b"stderr"];
                for (fd_num, node) in stdionodes.iter().enumerate() {
                    let target = PathBuf::from(format!("/proc/self/fd/{fd_num}"));
                    let node_dest = path_child(dest, node);
                    if let Err(e) = symlink(&target, &node_dest) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create symlink {}/{}",
                            op_dest.as_ref().unwrap().display(),
                            String::from_utf8_lossy(node)
                        ));
                    }
                }

                // /dev/fd and /dev/core - legacy, but both nspawn and docker do these
                {
                    let dev_fd = path_append(dest, b"/fd");
                    if let Err(e) = symlink(Path::new("/proc/self/fd"), &dev_fd) {
                        set_errno_from(e);
                        die_with_error(&format!("Can't create symlink {}", dev_fd.display()));
                    }
                }
                {
                    let dev_core = path_append(dest, b"/core");
                    if let Err(e) = symlink(Path::new("/proc/kcore"), &dev_core) {
                        set_errno_from(e);
                        die_with_error(&format!("Can't create symlink {}", dev_core.display()));
                    }
                }

                {
                    let pts = path_append(dest, b"/pts");
                    let ptmx = path_append(dest, b"/ptmx");
                    let shm = path_append(dest, b"/shm");

                    if let Err(e) = mkdir(&shm, Mode::from_bits_retain(0o755)) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create {}/shm",
                            op_dest.as_ref().unwrap().display()
                        ));
                    }

                    if let Err(e) = mkdir(&pts, Mode::from_bits_retain(0o755)) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create {}/devpts",
                            op_dest.as_ref().unwrap().display()
                        ));
                    }

                    if let Err(e) = mount(
                        c"devpts",
                        &pts,
                        c"devpts",
                        MountFlags::NOSUID | MountFlags::NOEXEC,
                        Some(c"newinstance,ptmxmode=0666,mode=620"),
                    ) {
                        set_errno_from(e);
                        die_with_mount_error(&format!("Can't mount devpts on {}", pts.display()));
                    }

                    if let Err(e) = symlink(Path::new("pts/ptmx"), &ptmx) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't make symlink at {}/ptmx",
                            op_dest.as_ref().unwrap().display()
                        ));
                    }
                }

                // If stdout is a tty, create a /dev/console pointing to it.
                let host_tty_dev = st
                    .host_tty_dev
                    .as_deref()
                    .filter(|tty| !path_bytes(tty).is_empty());
                if let Some(host_tty_dev) = host_tty_dev {
                    let src_tty_dev = path_append(Path::new("/oldroot"), path_bytes(host_tty_dev));
                    let dest_console = path_append(dest, b"/console");

                    if !create_file(&dest_console, 0o444, None) {
                        die_with_error(&format!(
                            "creating {}/console",
                            op_dest.as_ref().unwrap().display()
                        ));
                    }

                    setup_op_bind_mount(st, BindOptions::DEVICES, &src_tty_dev, &dest_console);
                }
            }

            MountTmpfs => {
                let dest = dest.as_ref().unwrap();
                assert!(st.ops[i].perms <= 0o7777);

                if !ensure_dir(dest, 0o755) {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                setup_op_tmpfs_mount(st, st.ops[i].perms, st.ops[i].size, dest);
            }

            MountMqueue => {
                let dest = dest.as_ref().unwrap();
                if !ensure_dir(dest, 0o755) {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                if let Err(e) = mount(
                    c"mqueue",
                    dest,
                    c"mqueue",
                    MountFlags::empty(),
                    None::<&CStr>,
                ) {
                    set_errno_from(e);
                    die_with_mount_error(&format!("Can't mount mqueue on {}", dest.display()));
                }
            }

            MakeDir => {
                let dest = dest.as_ref().unwrap();
                assert!(st.ops[i].perms <= 0o7777);

                if !ensure_dir(dest, st.ops[i].perms as libc::mode_t) {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }
            }

            Chmod => {
                let op_dest = op_dest.as_ref().unwrap();
                // We used NO_CREATE_DEST so we have to use get_newroot_path().
                assert!(dest.is_none());
                let d = get_newroot_path(op_dest);
                assert!(st.ops[i].perms <= 0o7777);

                if let Err(e) = chmod(&d, Mode::from_bits_retain(st.ops[i].perms)) {
                    set_errno_from(e);
                    die_with_error(&format!(
                        "Can't chmod {} {}",
                        octal_hash(st.ops[i].perms),
                        op_dest.display()
                    ));
                }
            }

            MakeFile => {
                let dest = dest.as_ref().unwrap();
                assert!(st.ops[i].perms <= 0o7777);

                // SAFETY: `dest_c` is a NUL-terminated local holding the path.
                let dest_c = path_to_cstring(dest);
                let dest_fd =
                    unsafe { libc::creat(dest_c.as_ptr(), st.ops[i].perms as libc::mode_t) };
                if dest_fd == -1 {
                    die_with_error(&format!(
                        "Can't create file {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                if !copy_file_data(st.ops[i].fd, dest_fd) {
                    die_with_error(&format!(
                        "Can't write data to file {}",
                        op_dest.as_ref().unwrap().display()
                    ));
                }

                // SAFETY: both descriptors are owned here and not used again.
                unsafe { libc::close(st.ops[i].fd) };
                st.ops[i].fd = -1;
                unsafe { libc::close(dest_fd) };
            }

            MakeBindFile | MakeRoBindFile => {
                let dest = dest.as_ref().unwrap();
                let op_dest = op_dest.as_ref().unwrap();
                let mut tempfile = *b"/bindfileXXXXXX\0";

                assert!(st.ops[i].perms <= 0o7777);

                // SAFETY: mkstemp() rewrites the trailing XXXXXX of the local
                // NUL-terminated template in place.
                let dest_fd = unsafe { libc::mkstemp(tempfile.as_mut_ptr() as *mut c_char) };
                if dest_fd == -1 {
                    die_with_error(&format!("Can't create tmpfile for {}", op_dest.display()));
                }

                // SAFETY: dest_fd was just opened by mkstemp().
                if unsafe { libc::fchmod(dest_fd, st.ops[i].perms as libc::mode_t) } != 0 {
                    die_with_error(&format!(
                        "Can't set mode {} on file to be used for {}",
                        octal_hash(st.ops[i].perms),
                        op_dest.display()
                    ));
                }

                if !copy_file_data(st.ops[i].fd, dest_fd) {
                    die_with_error(&format!("Can't write data to file {}", op_dest.display()));
                }

                // SAFETY: both descriptors are owned here and not used again.
                unsafe { libc::close(st.ops[i].fd) };
                st.ops[i].fd = -1;
                unsafe { libc::close(dest_fd) };

                if !ensure_file(dest, 0o444) {
                    die_with_error(&format!("Can't create file at {}", op_dest.display()));
                }

                // mkstemp() left the generated name in the template buffer.
                let tempfile = cstr_to_path(CStr::from_bytes_until_nul(&tempfile).unwrap());
                setup_op_bind_mount(
                    st,
                    if st.ops[i].kind == MakeRoBindFile {
                        BindOptions::READONLY
                    } else {
                        BindOptions::empty()
                    },
                    tempfile,
                    dest,
                );

                // Remove the file so the app can't get to it in any other way.
                let _ = unlink(tempfile);
            }

            MakeSymlink => {
                // source is guaranteed by the constructor
                let op_source = op_source.as_ref().unwrap();
                let op_dest = op_dest.as_ref().unwrap();
                let dest = dest.as_ref().unwrap();
                if let Err(e) = symlink(op_source, dest) {
                    set_errno_from(e);
                    if errno() == libc::EEXIST {
                        let existing = readlink_malloc(dest);
                        let existing = match existing {
                            None => {
                                if errno() == libc::EINVAL {
                                    die(&format!(
                                        "Can't make symlink at {}: destination exists and is not a symlink",
                                        op_dest.display()
                                    ));
                                } else {
                                    die_with_error(&format!(
                                        "Can't make symlink at {}: destination exists, and cannot read symlink target",
                                        op_dest.display()
                                    ));
                                }
                            }
                            Some(e) => e,
                        };

                        // A byte comparison: Path's own PartialEq compares
                        // components, which would also match paths that merely
                        // differ in their separators.
                        if path_bytes(&existing) == path_bytes(op_source) {
                            i += 1;
                            continue;
                        }

                        die(&format!(
                            "Can't make symlink at {}: existing destination is {}",
                            op_dest.display(),
                            existing.display()
                        ));
                    }
                    die_with_error(&format!("Can't make symlink at {}", op_dest.display()));
                }
            }

            SetHostname => {
                // dest is guaranteed by the constructor
                let Some(op_dest) = op_dest.as_ref() else {
                    die("Hostname argument is NULL");
                };
                if let Err(e) = rustix::system::sethostname(path_bytes(op_dest)) {
                    set_errno_from(e);
                    die_with_error(&format!("Can't set hostname to {}", op_dest.display()));
                }
            }

            OverlaySrc => {
                // handled by OverlayMount
                die(&format!("Unexpected type {}", st.ops[i].kind as i32));
            }
        }

        i += 1;
    }
}

// Do not leak file descriptors already used by setup_newroot(st, )
fn close_ops_fd(st: &mut State) {
    let mut i = 0usize;
    while i < st.ops.len() {
        if st.ops[i].fd != -1 {
            // SAFETY: the descriptor is owned by the op and is cleared below.
            unsafe { libc::close(st.ops[i].fd) };
            st.ops[i].fd = -1;
        }
        i += 1;
    }
}

// We need to resolve relative symlinks in the sandbox before we chroot.
fn resolve_symlinks_in_ops(st: &mut State) {
    let mut i = 0usize;
    while i < st.ops.len() {
        match st.ops[i].kind {
            RoBindMount | DevBindMount | BindMount | OverlaySrc | OverlayMount => {
                let old_source = st.ops[i].source.clone().unwrap();
                // canonicalize() is realpath(path, NULL) underneath, so the
                // resolution and the errno it leaves behind are the same; it
                // just owns the buffer instead of handing us one to free.
                match std::fs::canonicalize(&old_source) {
                    Err(e) => {
                        set_errno(e.raw_os_error().unwrap_or(0));
                        // On failure the source is left as it was.
                        if !(st.ops[i].flags.contains(SetupOpFlags::ALLOW_NOTEXIST)
                            && errno() == libc::ENOENT)
                        {
                            die_with_error(&format!(
                                "Can't find source path {}",
                                old_source.display()
                            ));
                        }
                    }
                    Ok(resolved) => st.ops[i].source = Some(resolved),
                }
            }
            _ => {}
        }
        i += 1;
    }
}

fn print_version_and_exit() -> ! {
    println!("{PACKAGE_STRING}");
    process::exit(0);
}

// Kept as a faithful port of the C helper; the clap front end applies the same
// test by option name (see apply_matches), so nothing calls this.
#[allow(dead_code)]
fn is_modifier_option(option: &CStr) -> bool {
    option == c"--perms" || option == c"--size"
}

fn warn_only_last_option(name: &str) {
    warn(&format!("Only the last {name} option will take effect"));
}

fn make_setup_overlay_src_ops(st: &mut State, pending: &mut Vec<PathBuf>) {
    // OverlaySrc ops hold data for OverlayMount/TmpOverlayMount/RoOverlayMount
    // ops. The C code read the preceding --overlay-src values by walking argv
    // backwards (nearest first); here they were pushed to `pending` in the order
    // they appeared, so popping reproduces that nearest-first (reverse) order.
    while let Some(src) = pending.pop() {
        let op = setup_op_new(st, OverlaySrc);
        st.ops[op].source = Some(src);
    }
    st.next_overlay_src_count = 0;
}

// ---------------------------------------------------------------------------
// C-compatible integer parsing
// ---------------------------------------------------------------------------
// The option parser accepts exactly what the C one did, so these mirror what
// `strtol`/`strtoul` consume rather than what `str::parse` does: leading ASCII
// whitespace, an optional sign, an optional base prefix, then digits, stopping
// at the first character that does not fit. Each returns the number of bytes
// consumed (C's `endptr - nptr`, zero when no conversion happened) so callers
// can apply the same "the whole string had to be digits" check.

// Scan the numeric prefix of `bytes`, returning (negative, digits, base,
// consumed). `digits` is empty and `consumed` is zero when no conversion is
// possible, matching strtol() leaving `endptr` at the start of the string.
fn scan_c_int(bytes: &[u8], base: u32) -> (bool, &[u8], u32, usize) {
    let mut i = 0;
    while matches!(
        bytes.get(i),
        Some(b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
    ) {
        i += 1;
    }

    let mut negative = false;
    if matches!(bytes.get(i), Some(b'+' | b'-')) {
        negative = bytes[i] == b'-';
        i += 1;
    }

    // Base 0 and base 16 take an optional "0x" prefix; base 0 otherwise infers
    // octal from a leading "0" and decimal from anything else. A "0x" that is
    // not followed by a hex digit is not a prefix: C converts just the "0" and
    // stops at the "x".
    let mut base = base;
    if (base == 0 || base == 16)
        && bytes.get(i) == Some(&b'0')
        && matches!(bytes.get(i + 1), Some(b'x' | b'X'))
        && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
    {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if bytes.get(i) == Some(&b'0') { 8 } else { 10 };
    }

    let start = i;
    while bytes.get(i).is_some_and(|b| (*b as char).is_digit(base)) {
        i += 1;
    }

    if i == start {
        return (negative, &bytes[..0], base, 0);
    }
    (negative, &bytes[start..i], base, i)
}

// Accumulate scanned digits, reporting C's ERANGE as an overflow flag.
fn accumulate_digits(digits: &[u8], base: u32) -> (u64, bool) {
    let mut acc: u64 = 0;
    let mut overflow = false;
    for b in digits {
        let d = u64::from((*b as char).to_digit(base).unwrap());
        match acc
            .checked_mul(u64::from(base))
            .and_then(|a| a.checked_add(d))
        {
            Some(a) => acc = a,
            None => overflow = true,
        }
    }
    (acc, overflow)
}

// `strtol()`: value saturated at the i64 (C `long`) bounds on overflow, plus
// the number of bytes consumed.
fn c_strtol(bytes: &[u8], base: u32) -> (i64, usize) {
    let (negative, digits, base, consumed) = scan_c_int(bytes, base);
    let (acc, overflow) = accumulate_digits(digits, base);
    let limit = if negative {
        1u64 << 63
    } else {
        i64::MAX as u64
    };
    let v = if overflow || acc > limit {
        if negative {
            i64::MIN
        } else {
            i64::MAX
        }
    } else if negative {
        (acc as i64).wrapping_neg()
    } else {
        acc as i64
    };
    (v, consumed)
}

// `strtoul()`/`strtoull()`: value (wrapped for a leading "-", saturated at
// u64::MAX on overflow, as C does), bytes consumed, and whether it overflowed.
fn c_strtoul(bytes: &[u8], base: u32) -> (u64, usize, bool) {
    let (negative, digits, base, consumed) = scan_c_int(bytes, base);
    let (acc, overflow) = accumulate_digits(digits, base);
    let v = if overflow {
        u64::MAX
    } else if negative {
        acc.wrapping_neg()
    } else {
        acc
    };
    (v, consumed, overflow)
}

// Parse an fd/number argument like the C helper pattern; the flag is false if
// the string is empty or was not fully consumed.
fn strtol_full(s: &CStr, base: u32) -> (i64, bool) {
    let bytes = s.to_bytes();
    let (v, consumed) = c_strtol(bytes, base);
    let valid = !bytes.is_empty() && consumed == bytes.len();
    (v, valid)
}

// As strtol_full(), for the unsigned parsers: (value, fully consumed, ERANGE).
fn strtoul_full(s: &CStr, base: u32) -> (u64, bool, bool) {
    let bytes = s.to_bytes();
    let (v, consumed, overflow) = c_strtoul(bytes, base);
    let valid = !bytes.is_empty() && consumed == bytes.len();
    (v, valid, overflow)
}

// ---------------------------------------------------------------------------
// clap front end
// ---------------------------------------------------------------------------
// The argument grammar is described declaratively via a small option table that
// is the single source of truth for both the `clap` Command (which owns option
// definitions, value grouping, and `--`/command handling) and the `--args`
// expansion pre-pass (which `clap` cannot model). Because the sandbox's options
// are order-sensitive and stateful, the matched options are then walked in
// left-to-right (index) order to build `State.ops`/flags exactly as the
// hand-written parser did.

// One row of the option table. `arity` is the number of values the option
// consumes; `short_err` is the exact diagnostic the C parser printed when too
// few values remained on the command line (preserved verbatim).
struct OptSpec {
    name: &'static str, // long name without the leading "--"
    arity: u8,
    short_err: &'static str,
}

const OPTS: &[OptSpec] = &[
    // Flags (arity 0).
    OptSpec { name: "level-prefix", arity: 0, short_err: "" },
    OptSpec { name: "unshare-all", arity: 0, short_err: "" },
    OptSpec { name: "unshare-user", arity: 0, short_err: "" },
    OptSpec { name: "unshare-user-try", arity: 0, short_err: "" },
    OptSpec { name: "unshare-ipc", arity: 0, short_err: "" },
    OptSpec { name: "unshare-pid", arity: 0, short_err: "" },
    OptSpec { name: "unshare-net", arity: 0, short_err: "" },
    OptSpec { name: "unshare-uts", arity: 0, short_err: "" },
    OptSpec { name: "unshare-cgroup", arity: 0, short_err: "" },
    OptSpec { name: "unshare-cgroup-try", arity: 0, short_err: "" },
    OptSpec { name: "share-net", arity: 0, short_err: "" },
    OptSpec { name: "disable-userns", arity: 0, short_err: "" },
    OptSpec { name: "assert-userns-disabled", arity: 0, short_err: "" },
    OptSpec { name: "clearenv", arity: 0, short_err: "" },
    OptSpec { name: "new-session", arity: 0, short_err: "" },
    OptSpec { name: "die-with-parent", arity: 0, short_err: "" },
    OptSpec { name: "as-pid-1", arity: 0, short_err: "" },
    OptSpec { name: "not-a-security-boundary", arity: 0, short_err: "" },
    // Single-value options.
    OptSpec { name: "argv0", arity: 1, short_err: "--argv0 takes one argument" },
    OptSpec { name: "chdir", arity: 1, short_err: "--chdir takes one argument" },
    OptSpec { name: "remount-ro", arity: 1, short_err: "--remount-ro takes one argument" },
    OptSpec {
        name: "overlay-src",
        arity: 1,
        // No value at all means the trailing --overlay-src cannot be followed by
        // a mount; the C parser reported this via its end-of-parse check.
        short_err: "--overlay-src must be followed by another --overlay-src or one of --overlay, --tmp-overlay, or --ro-overlay",
    },
    OptSpec { name: "tmp-overlay", arity: 1, short_err: "--tmp-overlay takes an argument" },
    OptSpec { name: "ro-overlay", arity: 1, short_err: "--ro-overlay takes an argument" },
    OptSpec { name: "proc", arity: 1, short_err: "--proc takes an argument" },
    OptSpec { name: "exec-label", arity: 1, short_err: "--exec-label takes an argument" },
    OptSpec { name: "file-label", arity: 1, short_err: "--file-label takes an argument" },
    OptSpec { name: "dev", arity: 1, short_err: "--dev takes an argument" },
    OptSpec { name: "tmpfs", arity: 1, short_err: "--tmpfs takes an argument" },
    OptSpec { name: "mqueue", arity: 1, short_err: "--mqueue takes an argument" },
    OptSpec { name: "dir", arity: 1, short_err: "--dir takes an argument" },
    OptSpec { name: "lock-file", arity: 1, short_err: "--lock-file takes an argument" },
    OptSpec { name: "sync-fd", arity: 1, short_err: "--sync-fd takes an argument" },
    OptSpec { name: "block-fd", arity: 1, short_err: "--block-fd takes an argument" },
    OptSpec { name: "userns-block-fd", arity: 1, short_err: "--userns-block-fd takes an argument" },
    OptSpec { name: "info-fd", arity: 1, short_err: "--info-fd takes an argument" },
    OptSpec { name: "json-status-fd", arity: 1, short_err: "--json-status-fd takes an argument" },
    OptSpec { name: "seccomp", arity: 1, short_err: "--seccomp takes an argument" },
    OptSpec { name: "add-seccomp-fd", arity: 1, short_err: "--add-seccomp-fd takes an argument" },
    OptSpec { name: "userns", arity: 1, short_err: "--userns takes an argument" },
    OptSpec { name: "userns2", arity: 1, short_err: "--userns2 takes an argument" },
    OptSpec { name: "pidns", arity: 1, short_err: "--pidns takes an argument" },
    OptSpec { name: "unsetenv", arity: 1, short_err: "--unsetenv takes an argument" },
    OptSpec { name: "uid", arity: 1, short_err: "--uid takes an argument" },
    OptSpec { name: "gid", arity: 1, short_err: "--gid takes an argument" },
    OptSpec { name: "hostname", arity: 1, short_err: "--hostname takes an argument" },
    OptSpec { name: "cap-add", arity: 1, short_err: "--cap-add takes an argument" },
    OptSpec { name: "cap-drop", arity: 1, short_err: "--cap-drop takes an argument" },
    OptSpec { name: "perms", arity: 1, short_err: "--perms takes an argument" },
    OptSpec { name: "size", arity: 1, short_err: "--size takes an argument" },
    // Two-value options.
    OptSpec { name: "bind", arity: 2, short_err: "--bind takes two arguments" },
    OptSpec { name: "bind-try", arity: 2, short_err: "--bind-try takes two arguments" },
    OptSpec { name: "ro-bind", arity: 2, short_err: "--ro-bind takes two arguments" },
    OptSpec { name: "ro-bind-try", arity: 2, short_err: "--ro-bind-try takes two arguments" },
    OptSpec { name: "dev-bind", arity: 2, short_err: "--dev-bind takes two arguments" },
    OptSpec { name: "dev-bind-try", arity: 2, short_err: "--dev-bind-try takes two arguments" },
    OptSpec { name: "bind-fd", arity: 2, short_err: "--bind-fd takes two arguments" },
    OptSpec { name: "ro-bind-fd", arity: 2, short_err: "--bind-fd takes two arguments" },
    OptSpec { name: "file", arity: 2, short_err: "--file takes two arguments" },
    OptSpec { name: "bind-data", arity: 2, short_err: "--bind-data takes two arguments" },
    OptSpec { name: "ro-bind-data", arity: 2, short_err: "--ro-bind-data takes two arguments" },
    OptSpec { name: "symlink", arity: 2, short_err: "--symlink takes two arguments" },
    OptSpec { name: "setenv", arity: 2, short_err: "--setenv takes two arguments" },
    OptSpec { name: "chmod", arity: 2, short_err: "--chmod takes two arguments" },
    // Three-value options.
    OptSpec { name: "overlay", arity: 3, short_err: "--overlay takes three arguments" },
];

// The identifier clap uses for the trailing COMMAND [ARGS...] positional.
const COMMAND_ID: &str = "__command__";

fn opt_spec(name: &CStr) -> Option<&'static OptSpec> {
    let bytes = name.to_bytes();
    let stripped = bytes.strip_prefix(b"--")?;
    OPTS.iter().find(|o| o.name.as_bytes() == stripped)
}

// Build the clap Command from the option table. clap owns option definitions,
// value arity/grouping, `--` handling, unknown-option rejection, and collection
// of the trailing command. `--help`/`--version` are handled by the expansion
// pre-pass (in strict left-to-right order, like the C parser), so they are not
// registered here.
fn build_command() -> clap::Command {
    let mut cmd = clap::Command::new("sandbox")
        .no_binary_name(true)
        .disable_help_flag(true)
        .disable_version_flag(true);

    for o in OPTS {
        let arg = clap::Arg::new(o.name).long(o.name);
        let arg = if o.arity == 0 {
            arg.action(clap::ArgAction::Count)
        } else {
            arg.action(clap::ArgAction::Append)
                .num_args(o.arity as usize)
                // The C parser consumes the next N tokens verbatim regardless of
                // their spelling, so option-looking values must be accepted too.
                .allow_hyphen_values(true)
                .value_parser(clap::value_parser!(std::ffi::OsString))
        };
        cmd = cmd.arg(arg);
    }

    cmd.arg(
        clap::Arg::new(COMMAND_ID)
            .num_args(0..)
            .trailing_var_arg(true)
            .value_parser(clap::value_parser!(std::ffi::OsString)),
    )
}

// Parse an fd argument exactly like the C parser (base-10, fully consumed,
// non-negative), dying with the same diagnostic otherwise.
fn parse_fd_arg(c: &CStr) -> RawFd {
    let (v, ok) = strtol_full(c, 10);
    let fd = v as RawFd;
    if !ok || fd < 0 {
        die(&format!("Invalid fd: {}", c.to_string_lossy()));
    }
    fd
}

// Expansion pre-pass: walk the raw argv left-to-right (arity-aware, mirroring
// the C recursion) and splice in NUL-separated arguments read from any `--args
// FD`, producing one flat token stream that is then handed to clap. This is the
// one construct clap cannot model, so it stays sequential. `--help`/`--version`
// are honoured here (in order), unknown options and too-few-values are rejected
// here with the C parser's exact diagnostics, and the command boundary (`--` or
// the first bare word) is where the remaining tokens are copied verbatim.
//
// Matching the C parser bug-for-bug: the command boundary is only honoured at
// the top level. When it is reached inside an `--args` fd (in_file), the C code
// discarded that fd's remainder (it recursed with a throwaway argv/argc and
// then just advanced past the fd), so the command must live on the original
// argv, not inside an fd.
fn expand_args(
    st: &mut State,
    argv: &[CString],
    in_file: bool,
    total_parsed_argc: &mut usize,
    out: &mut Vec<CString>,
) {
    // I can't imagine a case where someone wants more than this.
    const MAX_ARGS: usize = 9000;

    if *total_parsed_argc > MAX_ARGS {
        die(&format!("Exceeded maximum number of arguments {MAX_ARGS}"));
    }

    let argc = argv.len();
    let mut i = 0usize;
    while i < argc {
        let a = argv[i].as_c_str();
        let remaining = argc - i;

        if a == c"--help" {
            usage(st, EXIT_SUCCESS, true);
        } else if a == c"--version" {
            print_version_and_exit();
        } else if a == c"--args" {
            if in_file {
                die("--args not supported in arguments file");
            }

            if remaining < 2 {
                die("--args takes an argument");
            }

            let (the_fd_l, ok) = strtol_full(&argv[i + 1], 10);
            let the_fd = the_fd_l as RawFd;
            if !ok || the_fd < 0 {
                die(&format!("Invalid fd: {}", argv[i + 1].to_string_lossy()));
            }

            // st.opt_args_data owns the raw stream the arguments are cut from.
            let data = load_file_data(the_fd);
            let data = match data {
                Some(d) => d,
                None => die_with_error("Can't read --args data"),
            };
            // load_file_data always adds a nul terminator; `data_len` is the
            // byte count without it.
            let data_len = data.len() - 1;
            st.opt_args_data = data;
            // SAFETY: the fd came from the command line and we take it over,
            // exactly as the C code did.
            unsafe { libc::close(the_fd) };

            // Cut the stream into NUL-separated arguments the way the C loop
            // did: a token runs to the next NUL, and a final unterminated
            // token is still an argument (the added terminator ends it), but a
            // trailing NUL does not start an empty one.
            let mut data_argv: Vec<CString> = Vec::new();
            let data = &st.opt_args_data[..data_len];
            let mut p = 0usize;
            while p < data_len {
                *total_parsed_argc += 1;
                if *total_parsed_argc > MAX_ARGS {
                    die(&format!("Exceeded maximum number of arguments {MAX_ARGS}"));
                }
                let end = data[p..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(data_len, |k| p + k);
                data_argv.push(CString::new(&data[p..end]).unwrap());
                p = end + 1;
            }

            expand_args(st, &data_argv, true, total_parsed_argc, out);

            i += 2;
            continue;
        } else if a == c"--" {
            // End of options. At the top level everything after `--` is the
            // command (clap strips the leading `--`). Inside an arguments file
            // the C parser discarded the remainder instead of running it.
            if !in_file {
                out.extend_from_slice(&argv[i..]);
            }
            return;
        } else if let Some(spec) = opt_spec(a) {
            // A known option: emit it together with its value tokens, grabbed by
            // count (verbatim, exactly like the C parser).
            if remaining - 1 < spec.arity as usize {
                die(spec.short_err);
            }
            out.extend_from_slice(&argv[i..=i + spec.arity as usize]);
            i += 1 + spec.arity as usize;
            continue;
        } else if a.to_bytes().first() == Some(&b'-') {
            die(&format!("Unknown option {}", a.to_string_lossy()));
        } else {
            // A bare word: the command starts here. Inside an arguments file the
            // C parser discarded it instead.
            if !in_file {
                out.extend_from_slice(&argv[i..]);
            }
            return;
        }
    }
}

// Apply one matched option occurrence, reproducing the side effects (and the
// exact ordering-sensitive diagnostics) of the corresponding branch of the C
// parser. `vals` holds the option's values as owned CStrings; `pending` carries
// the not-yet-consumed --overlay-src sources.
fn process_option(st: &mut State, name: &str, vals: &[CString], pending: &mut Vec<PathBuf>) {
    // An option value that names a path. The value was built by
    // CString::new() when the arguments were collected, so a path with an
    // interior NUL has already been rejected there, as in C.
    let path = |i: usize| -> PathBuf { cstr_to_path(&vals[i]).to_owned() };

    match name {
        "level-prefix" => {
            BWRAP_LEVEL_PREFIX.store(true, Ordering::Relaxed);
        }
        "unshare-all" => {
            // Keep in order with the older (legacy) --unshare arguments; use the
            // --try variants of user and cgroup.
            st.opt_unshare_user_try = true;
            st.opt_unshare_ipc = true;
            st.opt_unshare_pid = true;
            st.opt_unshare_uts = true;
            st.opt_unshare_cgroup_try = true;
            st.opt_unshare_net = true;
        }
        "unshare-user" => st.opt_unshare_user = true,
        "unshare-user-try" => st.opt_unshare_user_try = true,
        "unshare-ipc" => st.opt_unshare_ipc = true,
        "unshare-pid" => st.opt_unshare_pid = true,
        "unshare-net" => st.opt_unshare_net = true,
        "unshare-uts" => st.opt_unshare_uts = true,
        "unshare-cgroup" => st.opt_unshare_cgroup = true,
        "unshare-cgroup-try" => st.opt_unshare_cgroup_try = true,
        "share-net" => st.opt_unshare_net = false,
        "disable-userns" => st.opt_disable_userns = true,
        "assert-userns-disabled" => st.opt_assert_userns_disabled = true,
        "clearenv" => utils::xclearenv(),
        "new-session" => st.opt_new_session = true,
        "die-with-parent" => st.opt_die_with_parent = true,
        "as-pid-1" => st.opt_as_pid_1 = true,
        "not-a-security-boundary" => st.opt_not_a_security_boundary = true,

        "argv0" => {
            if st.opt_argv0.is_some() {
                die("--argv0 used multiple times");
            }
            st.opt_argv0 = Some(vals[0].clone());
        }
        "chdir" => {
            if st.opt_chdir_path.is_some() {
                warn_only_last_option("--chdir");
            }
            st.opt_chdir_path = Some(path(0));
        }
        "remount-ro" => {
            let op = setup_op_new(st, RemountRoNoRecursive);
            st.ops[op].dest = Some(path(0));
        }
        "bind" | "bind-try" => {
            let op = setup_op_new(st, BindMount);
            st.ops[op].source = Some(path(0));
            st.ops[op].dest = Some(path(1));
            if name == "bind-try" {
                st.ops[op].flags = SetupOpFlags::ALLOW_NOTEXIST;
            }
        }
        "ro-bind" | "ro-bind-try" => {
            let op = setup_op_new(st, RoBindMount);
            st.ops[op].source = Some(path(0));
            st.ops[op].dest = Some(path(1));
            if name == "ro-bind-try" {
                st.ops[op].flags = SetupOpFlags::ALLOW_NOTEXIST;
            }
        }
        "dev-bind" | "dev-bind-try" => {
            let op = setup_op_new(st, DevBindMount);
            st.ops[op].source = Some(path(0));
            st.ops[op].dest = Some(path(1));
            if name == "dev-bind-try" {
                st.ops[op].flags = SetupOpFlags::ALLOW_NOTEXIST;
            }
        }
        "bind-fd" | "ro-bind-fd" => {
            let src_fd = parse_fd_arg(&vals[0]);
            let op = if name == "ro-bind-fd" {
                setup_op_new(st, RoBindMount)
            } else {
                setup_op_new(st, BindMount)
            };
            st.ops[op].source = Some(PathBuf::from(format!("/proc/self/fd/{src_fd}")));
            st.ops[op].fd = src_fd;
            st.ops[op].dest = Some(path(1));
        }
        "overlay-src" => {
            st.next_overlay_src_count += 1;
            pending.push(path(0));
        }
        "overlay" => {
            if st.next_overlay_src_count < 1 {
                die("--overlay requires at least one --overlay-src");
            }
            let op = setup_op_new(st, OverlayMount);
            st.ops[op].source = Some(path(0));
            let workdir_op = setup_op_new(st, OverlaySrc);
            st.ops[workdir_op].source = Some(path(1));
            st.ops[op].dest = Some(path(2));
            make_setup_overlay_src_ops(st, pending);
        }
        "tmp-overlay" => {
            if st.next_overlay_src_count < 1 {
                die("--tmp-overlay requires at least one --overlay-src");
            }
            let op = setup_op_new(st, TmpOverlayMount);
            st.ops[op].dest = Some(path(0));
            make_setup_overlay_src_ops(st, pending);
            st.opt_tmp_overlay_count += 1;
        }
        "ro-overlay" => {
            if st.next_overlay_src_count < 2 {
                die("--ro-overlay requires at least two --overlay-src");
            }
            let op = setup_op_new(st, RoOverlayMount);
            st.ops[op].dest = Some(path(0));
            make_setup_overlay_src_ops(st, pending);
        }
        "proc" => {
            let op = setup_op_new(st, MountProc);
            st.ops[op].dest = Some(path(0));
        }
        "exec-label" => {
            if st.opt_exec_label.is_some() {
                warn_only_last_option("--exec-label");
            }
            st.opt_exec_label = Some(vals[0].clone());
            utils::die_unless_label_valid(&vals[0]);
        }
        "file-label" => {
            if st.opt_file_label.is_some() {
                warn_only_last_option("--file-label");
            }
            st.opt_file_label = Some(vals[0].clone());
            utils::die_unless_label_valid(&vals[0]);
            if !utils::label_create_file(Some(&vals[0])) {
                die_with_error("--file-label setup failed");
            }
        }
        "dev" => {
            let op = setup_op_new(st, MountDev);
            st.ops[op].dest = Some(path(0));
            st.opt_needs_devpts = true;
        }
        "tmpfs" => {
            let op = setup_op_new(st, MountTmpfs);
            st.ops[op].dest = Some(path(0));

            // We historically hard-coded the mode of a tmpfs as 0755.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o755);

            // If unset, st.next_size_arg is zero, which yields the default size.
            st.ops[op].size = st.next_size_arg;
            st.next_size_arg = 0;
        }
        "mqueue" => {
            let op = setup_op_new(st, MountMqueue);
            st.ops[op].dest = Some(path(0));
        }
        "dir" => {
            let op = setup_op_new(st, MakeDir);
            st.ops[op].dest = Some(path(0));

            // We historically hard-coded the mode of a --dir as 0755.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o755);
        }
        "file" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeFile);
            st.ops[op].fd = file_fd;
            st.ops[op].dest = Some(path(1));

            // We historically hard-coded the mode of a --file as 0666.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o666);
        }
        "bind-data" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeBindFile);
            st.ops[op].fd = file_fd;
            st.ops[op].dest = Some(path(1));

            // Consistent with previous behaviour: mkstemp() gives 0600.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o600);
        }
        "ro-bind-data" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeRoBindFile);
            st.ops[op].fd = file_fd;
            st.ops[op].dest = Some(path(1));

            st.ops[op].perms = st.next_perms.take().unwrap_or(0o600);
        }
        "symlink" => {
            let op = setup_op_new(st, MakeSymlink);
            st.ops[op].source = Some(path(0));
            st.ops[op].dest = Some(path(1));
        }
        "lock-file" => {
            lock_file_new(st, path(0));
        }
        "sync-fd" => {
            if st.opt_sync_fd != -1 {
                warn_only_last_option("--sync-fd");
            }
            st.opt_sync_fd = parse_fd_arg(&vals[0]);
        }
        "block-fd" => {
            if st.opt_block_fd != -1 {
                warn_only_last_option("--block-fd");
            }
            st.opt_block_fd = parse_fd_arg(&vals[0]);
        }
        "userns-block-fd" => {
            if st.opt_userns_block_fd != -1 {
                warn_only_last_option("--userns-block-fd");
            }
            st.opt_userns_block_fd = parse_fd_arg(&vals[0]);
        }
        "info-fd" => {
            if st.opt_info_fd != -1 {
                warn_only_last_option("--info-fd");
            }
            st.opt_info_fd = parse_fd_arg(&vals[0]);
        }
        "json-status-fd" => {
            if st.opt_json_status_fd != -1 {
                warn_only_last_option("--json-status-fd");
            }
            st.opt_json_status_fd = parse_fd_arg(&vals[0]);
        }
        "seccomp" => {
            if !st.seccomp_programs.is_empty() {
                die("--seccomp cannot be combined with --add-seccomp-fd");
            }
            if st.opt_seccomp_fd != -1 {
                warn_only_last_option("--seccomp");
            }
            st.opt_seccomp_fd = parse_fd_arg(&vals[0]);
        }
        "add-seccomp-fd" => {
            if st.opt_seccomp_fd != -1 {
                die("--add-seccomp-fd cannot be combined with --seccomp");
            }
            let mut the_fd = parse_fd_arg(&vals[0]);
            // SAFETY: takes ownership of fd, which came from the command line
            // and is not used here afterwards.
            unsafe { seccomp_program_new(st, &mut the_fd) };
        }
        "userns" => {
            if st.opt_userns_fd != -1 {
                warn_only_last_option("--userns");
            }
            st.opt_userns_fd = parse_fd_arg(&vals[0]);
        }
        "userns2" => {
            if st.opt_userns2_fd != -1 {
                warn_only_last_option("--userns2");
            }
            st.opt_userns2_fd = parse_fd_arg(&vals[0]);
        }
        "pidns" => {
            if st.opt_pidns_fd != -1 {
                warn_only_last_option("--pidns");
            }
            st.opt_pidns_fd = parse_fd_arg(&vals[0]);
        }
        "setenv" => {
            utils::xsetenv(&vals[0], &vals[1], true);
        }
        "unsetenv" => {
            utils::xunsetenv(&vals[0]);
        }
        "uid" => {
            if st.opt_sandbox_uid != libc::uid_t::MAX {
                warn_only_last_option("--uid");
            }
            let (the_uid_l, ok) = strtol_full(&vals[0], 10);
            let the_uid = the_uid_l as i32;
            if !ok || the_uid < 0 {
                die(&format!("Invalid uid: {}", vals[0].to_string_lossy()));
            }
            st.opt_sandbox_uid = the_uid as libc::uid_t;
        }
        "gid" => {
            if st.opt_sandbox_gid != libc::gid_t::MAX {
                warn_only_last_option("--gid");
            }
            let (the_gid_l, ok) = strtol_full(&vals[0], 10);
            let the_gid = the_gid_l as i32;
            if !ok || the_gid < 0 {
                die(&format!("Invalid gid: {}", vals[0].to_string_lossy()));
            }
            st.opt_sandbox_gid = the_gid as libc::gid_t;
        }
        "hostname" => {
            if st.opt_sandbox_hostname.is_some() {
                warn_only_last_option("--hostname");
            }
            let op = setup_op_new(st, SetHostname);
            st.ops[op].dest = Some(path(0));
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.opt_sandbox_hostname = Some(vals[0].clone());
        }
        "cap-add" => {
            st.opt_cap_add_or_drop_used = true;
            if cap_name_is_all(&vals[0]) {
                st.requested_caps[0] = 0xFFFFFFFF;
                st.requested_caps[1] = 0xFFFFFFFF;
            } else {
                let mut cap: c_int = 0;
                // SAFETY: see cap_from_name(); the libcap symbol resolved at
                // runtime is assumed to have the documented signature.
                if unsafe { cap_from_name(&vals[0], &mut cap) } < 0 {
                    die(&format!("unknown cap: {}", vals[0].to_string_lossy()));
                }
                if cap < 32 {
                    st.requested_caps[0] |= cap_to_mask_0(cap as c_ulong);
                } else {
                    st.requested_caps[1] |= cap_to_mask_1(cap as c_ulong);
                }
            }
        }
        "cap-drop" => {
            st.opt_cap_add_or_drop_used = true;
            if cap_name_is_all(&vals[0]) {
                st.requested_caps[0] = 0;
                st.requested_caps[1] = 0;
            } else {
                let mut cap: c_int = 0;
                // SAFETY: as in --cap-add above.
                if unsafe { cap_from_name(&vals[0], &mut cap) } < 0 {
                    die(&format!("unknown cap: {}", vals[0].to_string_lossy()));
                }
                if cap < 32 {
                    st.requested_caps[0] &= !cap_to_mask_0(cap as c_ulong);
                } else {
                    st.requested_caps[1] &= !cap_to_mask_1(cap as c_ulong);
                }
            }
        }
        "perms" => {
            if st.next_perms.is_some() {
                die("--perms given twice for the same action");
            }
            let (perms, ok, _) = strtoul_full(&vals[0], 8);
            if !ok || perms > 0o7777 {
                die("--perms takes an octal argument <= 07777");
            }
            st.next_perms = Some(perms as u32);
        }
        "size" => {
            if st.next_size_arg != 0 {
                die("--size given twice for the same action");
            }
            // `overflow` stands in for the ERANGE the C code read out of errno.
            let (size, ok, overflow) = strtoul_full(&vals[0], 0);
            // isdigit: also guards against negative numbers or preceding spaces.
            if overflow
                || !vals[0].to_bytes().first().is_some_and(u8::is_ascii_digit)
                || !ok
                || size == 0
            {
                die("--size takes a non-zero number of bytes");
            }
            if size as usize > MAX_TMPFS_BYTES {
                die(&format!(
                    "--size (for tmpfs) is limited to {MAX_TMPFS_BYTES}"
                ));
            }
            st.next_size_arg = size as usize;
        }
        "chmod" => {
            let (perms, ok, _) = strtoul_full(&vals[0], 8);
            if !ok || perms > 0o7777 {
                die("--chmod takes an octal argument <= 07777");
            }
            let op = setup_op_new(st, Chmod);
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.ops[op].perms = perms as u32;
            st.ops[op].dest = Some(path(1));
        }
        _ => unreachable!("unhandled option {name}"),
    }
}

// One matched option occurrence, positioned by its clap value index so the
// whole set can be replayed in exact left-to-right order.
struct OptEvent {
    idx: usize,
    name: &'static str,
    vals: Vec<CString>,
}

// Walk the matched options in index order, rebuilding State.ops / flags exactly
// as the C parser did (including the modifier/overlay-src adjacency checks that
// ran after each option), and return the collected command as an owned vector.
fn apply_matches(st: &mut State, m: &clap::ArgMatches) -> Vec<CString> {
    let mut events: Vec<OptEvent> = Vec::new();

    for o in OPTS {
        if o.arity == 0 {
            // A flag carries no values. `indices_of` reports a (bogus) index even
            // for absent Count flags, so presence must be tested via the count.
            // clap also collapses repeated occurrences of the same flag to a
            // single index; since every flag's effect is idempotent this only
            // affects the (untested) adjacency diagnostics.
            if m.get_count(o.name) == 0 {
                continue;
            }
            let idxs: Vec<usize> = m
                .indices_of(o.name)
                .map(|i| i.collect())
                .unwrap_or_default();
            for &ix in &idxs {
                events.push(OptEvent {
                    idx: ix,
                    name: o.name,
                    vals: Vec::new(),
                });
            }
        } else {
            let Some(vals_iter) = m.get_many::<std::ffi::OsString>(o.name) else {
                continue;
            };
            let vals: Vec<CString> = vals_iter
                .map(|v| CString::new(v.as_bytes()).unwrap())
                .collect();
            let idxs: Vec<usize> = m
                .indices_of(o.name)
                .map(|i| i.collect())
                .unwrap_or_default();
            let a = o.arity as usize;
            for (k, chunk) in vals.chunks(a).enumerate() {
                events.push(OptEvent {
                    idx: idxs[k * a],
                    name: o.name,
                    vals: chunk.to_vec(),
                });
            }
        }
    }

    events.sort_by_key(|e| e.idx);

    let mut pending_overlay_src: Vec<PathBuf> = Vec::new();

    for ev in &events {
        process_option(st, ev.name, &ev.vals, &mut pending_overlay_src);

        // If --perms was set but the current action didn't consume it, --perms
        // wasn't suitable for this action.
        let is_modifier = ev.name == "perms" || ev.name == "size";
        if !is_modifier && st.next_perms.is_some() {
            die("--perms must be followed by an option that creates a file");
        }

        // Similarly for --size.
        if !is_modifier && st.next_size_arg != 0 {
            die("--size must be followed by --tmpfs");
        }

        // Similarly for --overlay-src.
        if ev.name != "overlay-src" && st.next_overlay_src_count > 0 {
            die("--overlay-src must be followed by another --overlay-src or one of --overlay, --tmp-overlay, or --ro-overlay");
        }
    }

    // Collect the trailing COMMAND [ARGS...].
    let mut cmd: Vec<CString> = Vec::new();
    if let Some(vals) = m.get_many::<std::ffi::OsString>(COMMAND_ID) {
        for v in vals {
            cmd.push(CString::new(v.as_bytes()).unwrap());
        }
    }
    cmd
}

// Translate a clap parse failure into the C parser's diagnostics. Unknown
// options and too-few-values are already rejected by expand_args, so in
// practice this only guards against unexpected clap errors.
fn die_from_clap_error(e: &clap::Error) -> ! {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    if e.kind() == ErrorKind::UnknownArgument {
        if let Some(ContextValue::String(s)) = e.get(ContextKind::InvalidArg) {
            die(&format!("Unknown option {s}"));
        }
    }

    die(&e.to_string());
}

// Returns the trailing COMMAND [ARGS...], which the C code left behind in
// *argvp / *argcp.
fn parse_args(st: &mut State, args: &[CString]) -> Vec<CString> {
    // Pre-pass: splice in any --args FD streams (the one construct clap cannot
    // model) to obtain a single flat token stream.
    let mut total_parsed_argc = args.len();
    let mut flat: Vec<CString> = Vec::new();
    expand_args(st, args, false, &mut total_parsed_argc, &mut flat);

    // Hand the flat stream to clap for option definitions, value grouping,
    // `--`/command handling, and validation.
    let os_args: Vec<std::ffi::OsString> = flat
        .iter()
        .map(|c| std::ffi::OsStr::from_bytes(c.to_bytes()).to_owned())
        .collect();

    let matches = match build_command().try_get_matches_from(&os_args) {
        Ok(m) => m,
        Err(e) => die_from_clap_error(&e),
    };

    // Replay the matched options in order, then the trailing check the C parser
    // ran once parsing finished.
    let cmd = apply_matches(st, &matches);

    if st.next_overlay_src_count > 0 {
        die("--overlay-src must be followed by another --overlay-src or one of --overlay, --tmp-overlay, or --ro-overlay");
    }

    cmd
}

fn read_overflowids(st: &mut State) {
    let uid_data = load_file_at(libc::AT_FDCWD, Path::new("/proc/sys/kernel/overflowuid"));
    let uid_data = match uid_data {
        Some(d) => d,
        None => die_with_error("Can't read /proc/sys/kernel/overflowuid"),
    };

    // As C's strtol(): the numeric prefix, ignoring the trailing newline, and 0
    // for anything unparseable (which the check below rejects).
    st.overflow_uid = c_strtol(&uid_data, 10).0 as libc::uid_t;
    if st.overflow_uid == 0 {
        die("Can't parse /proc/sys/kernel/overflowuid");
    }

    let gid_data = load_file_at(libc::AT_FDCWD, Path::new("/proc/sys/kernel/overflowgid"));
    let gid_data = match gid_data {
        Some(d) => d,
        None => die_with_error("Can't read /proc/sys/kernel/overflowgid"),
    };

    // As above.
    st.overflow_gid = c_strtol(&gid_data, 10).0 as libc::gid_t;
    if st.overflow_gid == 0 {
        die("Can't parse /proc/sys/kernel/overflowgid");
    }
}

fn namespace_ids_read(st: &mut State, pid: libc::pid_t) {
    let dir = PathBuf::from(format!("{pid}/ns"));
    // SAFETY: st.proc_fd is the process's own /proc handle and `dir_c` is a
    // NUL-terminated local.
    let dir_c = path_to_cstring(&dir);
    let ns_fd = tfr_int(|| unsafe { libc::openat(st.proc_fd, dir_c.as_ptr(), libc::O_PATH) });

    if ns_fd < 0 {
        die_with_error(&format!("open /proc/{}/ns failed", dir.display()));
    }

    for idx in 0..st.ns_infos.len() {
        // if we don't unshare this ns, ignore it
        if st.ns_do_unshare(idx) == Some(false) {
            continue;
        }

        let name = st.ns_infos[idx].name;
        // SAFETY: ns_fd was opened above and stays open for the whole loop.
        let stat_buf = statat(
            unsafe { BorrowedFd::borrow_raw(ns_fd) },
            name,
            AtFlags::empty(),
        );

        // if we can't get the information, ignore it
        let stat_buf = match stat_buf {
            Ok(s) => s,
            Err(_) => continue,
        };

        st.ns_infos[idx].id = stat_buf.st_ino;
    }

    // SAFETY: ns_fd was opened above and is not used again.
    unsafe { libc::close(ns_fd) };
}

fn namespace_ids_write(st: &State, fd: RawFd, in_json: bool) {
    for info in st.ns_infos.iter() {
        let nsid = info.id;

        // if we don't have the information, we don't write it
        if nsid == 0 {
            continue;
        }

        let indent = if in_json { " " } else { "\n    " };
        let output = xasprintf(&format!(
            ",{}\"{}-namespace\": {}",
            indent,
            info.name.to_string_lossy(),
            nsid
        ));

        dump_info(fd, &output, true);
    }
}

/// The first things `run` does, before anything can have observed us: answer
/// `--version`, and reset SIGCHLD to SIG_DFL so that signalfd works in the
/// monitor even if our parent had set SIGCHLD to SIG_IGN.
fn early_init(argv: &[CString]) {
    // Handle --version early, before touching privileges.
    if argv.len() == 2 && argv[1].as_c_str() == c"--version" {
        print_version_and_exit();
    }

    // Reset SIGCHLD to SIG_DFL so signalfd works properly even if the parent
    // process had set SIGCHLD to SIG_IGN.
    // SAFETY: sigaction is an all-zeroes-valid POD; the struct outlives the
    // call and the kernel does not retain it.
    unsafe {
        let mut sa: libc::sigaction = mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGCHLD, &sa, ptr::null_mut());
    }
}

/// Take the (optional) privileges we need, pin PR_SET_NO_NEW_PRIVS, and record
/// who we are: real uid/gid, the overflow ids, argv[0], and the host tty.
fn acquire_privs_and_identity(st: &mut State, argv: &[CString]) {
    st.real_uid = rustix::process::getuid().as_raw();
    st.real_gid = rustix::process::getgid().as_raw();

    // Get the (optional) privileges we need
    acquire_privs(st);

    // Never gain any more privs during exec
    // SAFETY: PR_SET_NO_NEW_PRIVS takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        die_with_error("prctl(PR_SET_NO_NEW_PRIVS) failed");
    }

    // The initial code runs with high permissions, so take lots of care.
    read_overflowids(st);

    st.argv0 = argv.first().map(|a| cstr_to_path(a).to_owned());

    // SAFETY: ttyname() returns a pointer to a static buffer (or NULL); it is
    // copied out before anything else can overwrite it.
    unsafe {
        if libc::isatty(1) != 0 {
            let tty = libc::ttyname(1);
            if !tty.is_null() {
                st.host_tty_dev = Some(cstr_to_path(CStr::from_ptr(tty)).to_owned());
            }
        }
    }
}

/// Reject the incompatible user-namespace option combinations, then DWIM
/// `--unshare-user` for a non-root caller.
fn validate_userns_opts(st: &mut State) {
    if st.opt_userns_block_fd != -1 && !st.opt_unshare_user {
        die("--userns-block-fd requires --unshare-user");
    }

    if st.opt_userns_block_fd != -1 && st.opt_info_fd == -1 {
        die("--userns-block-fd requires --info-fd");
    }

    if st.opt_userns_fd != -1 && st.opt_unshare_user {
        die("--userns is not compatible with --unshare-user");
    }

    if st.opt_userns_fd != -1 && st.opt_unshare_user_try {
        die("--userns is not compatible with --unshare-user-try");
    }

    if st.opt_disable_userns && !st.opt_unshare_user {
        die("--disable-userns requires --unshare-user");
    }

    if st.opt_disable_userns && st.opt_userns_block_fd != -1 {
        die("--disable-userns is not compatible with --userns-block-fd");
    }

    // We have to do this if we're not root, so let's just DWIM
    if rustix::process::getuid().as_raw() != 0 && st.opt_userns_fd == -1 {
        st.opt_unshare_user = true;
    }
}

/// `--unshare-user-try`: turn on `--unshare-user` unless this kernel has user
/// namespaces switched off.
fn probe_unshare_user_try(st: &mut State) {
    if st.opt_unshare_user_try && stat(Path::new("/proc/self/ns/user")).is_ok() {
        let mut disabled = false;

        // RHEL7 has a kernel module parameter that lets you enable user ns
        if stat(Path::new("/sys/module/user_namespace/parameters/enable")).is_ok() {
            let enable = load_file_at(
                libc::AT_FDCWD,
                Path::new("/sys/module/user_namespace/parameters/enable"),
            );
            if let Some(enable) = enable {
                if enable.first() == Some(&b'N') {
                    disabled = true;
                }
            }
        }

        // Check for max_user_namespaces
        if stat(Path::new("/proc/sys/user/max_user_namespaces")).is_ok() {
            let max_user_ns = load_file_at(
                libc::AT_FDCWD,
                Path::new("/proc/sys/user/max_user_namespaces"),
            );
            if let Some(max_user_ns) = max_user_ns {
                // C compares the NUL-terminated string to "0\n".
                if CStr::from_bytes_until_nul(&max_user_ns)
                    .map(|c| c == c"0\n")
                    .unwrap_or(false)
                {
                    disabled = true;
                }
            }
        }

        if !disabled {
            st.opt_unshare_user = true;
        }
    }
}

/// Default the sandbox uid/gid to the real ones and reject the remaining
/// option combinations that need a namespace we are not creating.
fn validate_opts_and_defaults(st: &mut State, cmd: &[CString]) {
    if cmd.is_empty() {
        usage(st, EXIT_FAILURE, false);
    }

    if st.opt_sandbox_uid == libc::uid_t::MAX {
        st.opt_sandbox_uid = st.real_uid;
    }
    if st.opt_sandbox_gid == libc::gid_t::MAX {
        st.opt_sandbox_gid = st.real_gid;
    }

    if !st.opt_unshare_user && st.opt_userns_fd == -1 && st.opt_sandbox_uid != st.real_uid {
        die("Specifying --uid requires --unshare-user or --userns");
    }

    if !st.opt_unshare_user && st.opt_userns_fd == -1 && st.opt_sandbox_gid != st.real_gid {
        die("Specifying --gid requires --unshare-user or --userns");
    }

    if !st.opt_unshare_uts && st.opt_sandbox_hostname.is_some() {
        die("Specifying --hostname requires --unshare-uts");
    }

    if st.opt_as_pid_1 && !st.opt_unshare_pid {
        die("Specifying --as-pid-1 requires --unshare-pid");
    }

    if st.opt_as_pid_1 && !st.lock_files.is_empty() {
        die("Specifying --as-pid-1 and --lock-file is not permitted");
    }
}

fn open_proc_fd(st: &mut State) {
    // Keep an fd to /proc open for the pivot_root dance, etc.
    // SAFETY: the path is a NUL-terminated literal.
    st.proc_fd = tfr_int(|| unsafe { libc::open(c"/proc".as_ptr(), libc::O_PATH) });
    if st.proc_fd == -1 {
        die_with_error("Can't open /proc");
    }
}

/// The eventfd used to hand the sandbox's exit status back from `do_init`;
/// -1 when we are not running our own init.
fn create_event_fd(st: &State) -> RawFd {
    let mut event_fd: RawFd = -1;

    if st.opt_unshare_pid && !st.opt_as_pid_1 {
        // SAFETY: eventfd() takes no pointers.
        event_fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if event_fd == -1 {
            die_with_error("eventfd()");
        }
    }

    event_fd
}

/// Build the clone(2) flag word for the sandbox process.
fn build_clone_flags(st: &mut State) -> c_int {
    // The clone(2) flag word: it is built from the `libc::CLONE_*` constants and
    // handed straight to the kernel, so it keeps their `c_int` type.
    let mut clone_flags: c_int;

    clone_flags = (libc::SIGCHLD | libc::CLONE_NEWNS) as c_int;
    if st.opt_unshare_user {
        clone_flags |= libc::CLONE_NEWUSER;
    }
    if st.opt_unshare_pid && st.opt_pidns_fd == -1 {
        clone_flags |= libc::CLONE_NEWPID;
    }
    if st.opt_unshare_net {
        clone_flags |= libc::CLONE_NEWNET;
    }
    if st.opt_unshare_ipc {
        clone_flags |= libc::CLONE_NEWIPC;
    }
    if st.opt_unshare_uts {
        clone_flags |= libc::CLONE_NEWUTS;
    }
    if st.opt_unshare_cgroup {
        if let Err(e) = stat(Path::new("/proc/self/ns/cgroup")) {
            if e == Errno::NOENT {
                die("Cannot create new cgroup namespace because the kernel does not support it");
            } else {
                set_errno_from(e);
                die_with_error("stat on /proc/self/ns/cgroup failed");
            }
        }
        clone_flags |= libc::CLONE_NEWCGROUP;
    }
    if st.opt_unshare_cgroup_try {
        st.opt_unshare_cgroup = stat(Path::new("/proc/self/ns/cgroup")).is_ok();
        if st.opt_unshare_cgroup {
            clone_flags |= libc::CLONE_NEWCGROUP;
        }
    }

    clone_flags
}

/// The eventfd the sandbox child blocks on until the parent has written the
/// uid/gid maps, plus the pipe that reports whether pre-exec setup finished
/// (left as `[-1, -1]` without --json-status-fd).
fn create_sync_fds(st: &State) -> (RawFd, [RawFd; 2]) {
    let mut setup_finished_pipe: [RawFd; 2] = [-1, -1];

    // SAFETY: eventfd() takes no pointers.
    let child_wait_fd: RawFd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    if child_wait_fd == -1 {
        die_with_error("eventfd()");
    }

    // Track whether pre-exec setup finished if we're reporting process exit
    if st.opt_json_status_fd != -1 {
        match rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC) {
            Ok((r, w)) => {
                setup_finished_pipe[0] = r.into_raw_fd();
                setup_finished_pipe[1] = w.into_raw_fd();
            }
            Err(e) => {
                set_errno_from(e);
                die_with_error("pipe2()");
            }
        }
    }

    (child_wait_fd, setup_finished_pipe)
}

fn join_userns_before_clone(st: &State) {
    // Switch to the custom user ns before the clone.
    if st.opt_userns_fd != -1 {
        // SAFETY: opt_userns_fd was handed to us by --userns and stays open.
        let userns_fd = unsafe { BorrowedFd::borrow_raw(st.opt_userns_fd) };
        if let Err(e) = move_into_link_name_space(userns_fd, Some(LinkNameSpaceType::User)) {
            if e == Errno::INVAL {
                die("Joining the specified user namespace failed, it might not be a descendant of the current user namespace.");
            }
            set_errno_from(e);
            die_with_error("Joining specified user namespace failed");
        }
    }
}

/// The socketpair used to pass the real pid down through the intermediate pids
/// created for --pidns; both ends are -1 without --pidns.
fn prepare_intermediate_pids(st: &State) -> [RawFd; 2] {
    let mut intermediate_pids_sockets: [RawFd; 2] = [-1, -1];

    // Set up code to pass the real pid down through intermediate pids.
    if st.opt_pidns_fd != -1 {
        // Mark us as a subreaper, so we can get exit status from grandchildren.
        // SAFETY: PR_SET_CHILD_SUBREAPER takes no pointers.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        create_pid_socketpair(&mut intermediate_pids_sockets);
    }

    intermediate_pids_sockets
}

/// The clone(2) that creates the sandbox process. Returns in both processes:
/// the child pid in the parent, 0 in the sandbox.
fn clone_sandbox_process(st: &State, clone_flags: c_int) -> libc::pid_t {
    // SAFETY: a clone() with a NULL child stack, i.e. a fork(): the child
    // returns from it on its own stack. Both branches are handled below.
    let pid_raw = unsafe { raw_clone(clone_flags as libc::c_ulong, ptr::null_mut()) };
    if pid_raw == -1 {
        if st.opt_unshare_user {
            if errno() == libc::EINVAL {
                die("Creating new namespace failed, likely because the kernel does not support user namespaces.");
            } else if errno() == libc::EPERM {
                die("No permissions to create a new namespace, likely because the kernel does not allow non-privileged user namespaces. On e.g. debian this can be enabled with 'sysctl kernel.unprivileged_userns_clone=1'.");
            }
        }

        if errno() == libc::ENOSPC {
            die("Creating new namespace failed: nesting depth or /proc/sys/user/max_*_namespaces exceeded (ENOSPC)");
        }

        die_with_error("Creating new namespace failed");
    }

    pid_raw
}

/// The parent side of the clone: outside the sandbox, privileged (initially).
/// It reads the namespace ids, drops its privileges, reports the child pid,
/// releases the child, and monitors it to completion.
fn run_monitor_parent(
    st: &mut State,
    pid: libc::pid_t,
    intermediate_pids_sockets: &[RawFd; 2],
    child_wait_fd: RawFd,
    event_fd: RawFd,
    setup_finished_pipe: &[RawFd; 2],
) -> i32 {
    let mut pid = pid;

    if intermediate_pids_sockets[0] != -1 {
        // SAFETY: this process owns both ends of the socketpair and uses
        // neither after closing it.
        unsafe {
            libc::close(intermediate_pids_sockets[1]);
            pid = read_pid_from_socket(intermediate_pids_sockets[0]);
            libc::close(intermediate_pids_sockets[0]);
        }
    }

    // Discover namespace ids before we drop privileges
    namespace_ids_read(st, pid);

    if st.opt_userns2_fd != -1 {
        // SAFETY: opt_userns2_fd was handed to us by --userns2 and stays open.
        let userns2_fd = unsafe { BorrowedFd::borrow_raw(st.opt_userns2_fd) };
        if let Err(e) = move_into_link_name_space(userns2_fd, Some(LinkNameSpaceType::User)) {
            set_errno_from(e);
            die_with_error("Setting userns2 failed");
        }
    }

    // We don't need any privileges in the launcher, drop them immediately.
    drop_privs(st, false);

    // Optionally bind our lifecycle to that of the parent
    handle_die_with_parent(st);

    if st.opt_info_fd != -1 {
        let output = xasprintf(&format!("{{\n    \"child-pid\": {pid}"));
        dump_info(st.opt_info_fd, &output, true);
        namespace_ids_write(st, st.opt_info_fd, false);
        dump_info(st.opt_info_fd, c"\n}\n", true);
        // SAFETY: opt_info_fd is ours and is not used again.
        unsafe { libc::close(st.opt_info_fd) };
    }
    if st.opt_json_status_fd != -1 {
        let output = xasprintf(&format!("{{ \"child-pid\": {pid}"));
        dump_info(st.opt_json_status_fd, &output, true);
        namespace_ids_write(st, st.opt_json_status_fd, true);
        dump_info(st.opt_json_status_fd, c" }\n", true);
    }

    if st.opt_userns_block_fd != -1 {
        let mut b = [0u8; 1];
        // SAFETY: the read lands in `b`, which is big enough; the fd is
        // ours and is not used after the close.
        unsafe {
            let _ =
                tfr_ssize(|| libc::read(st.opt_userns_block_fd, b.as_mut_ptr() as *mut c_void, 1));
            libc::close(st.opt_userns_block_fd);
        }
    }

    // Let child run now that the uid maps are set up
    let val: u64 = 1;
    // SAFETY: the eventfd write reads 8 bytes out of `val`; the fd is ours
    // and is not used after the close.
    unsafe {
        let _res =
            tfr_int(|| libc::write(child_wait_fd, &val as *const u64 as *const c_void, 8) as c_int);
        libc::close(child_wait_fd);
    }

    // SAFETY: this is the monitor process; the descriptors handed over are
    // ours and are not touched again (we return its status directly).
    unsafe { monitor_child(st, event_fd, pid, setup_finished_pipe[0]) }
}

/// --pidns: join the passed-in pid namespace and fork the intermediate children
/// needed to actually land in it, then message the real pid to the monitor.
fn join_pidns_and_fork(st: &State, intermediate_pids_sockets: &[RawFd; 2]) {
    if st.opt_pidns_fd != -1 {
        // SAFETY: opt_pidns_fd was handed to us by --pidns and stays open.
        let pidns_fd = unsafe { BorrowedFd::borrow_raw(st.opt_pidns_fd) };
        if let Err(e) = move_into_link_name_space(pidns_fd, Some(LinkNameSpaceType::ProcessID)) {
            set_errno_from(e);
            die_with_error("Setting pidns failed");
        }

        // fork to get the passed in pid ns
        fork_intermediate_child();

        // We might both have --pidns *and* --unshare-pid.
        if st.opt_unshare_pid {
            // SAFETY: unsharing the pid ns only affects children forked after
            // this point, and one is forked right below.
            if let Err(e) = unsafe { unshare_unsafe(UnshareFlags::NEWPID) } {
                set_errno_from(e);
                die_with_error("unshare pid ns");
            }

            // fork to get the new pid ns
            fork_intermediate_child();
        }

        // Message the actual pid to the monitor.
        // SAFETY: both ends are ours and neither is used after its close.
        unsafe {
            libc::close(intermediate_pids_sockets[0]);
            send_pid_on_socket(intermediate_pids_sockets[1]);
            libc::close(intermediate_pids_sockets[1]);
        }
    }
}

/// The sandbox side, straight after the clone: wait for the parent to init the
/// uid/gid maps and drop caps, then drop to the user uid keeping the permitted
/// caps, so that the rest of the setup runs as the user (e.g. fuse).
fn sandbox_wait_and_switch_user(st: &State, child_wait_fd: RawFd) {
    // SAFETY: the sandbox side owns these copies of the descriptors and does
    // not use them again.
    unsafe {
        if st.opt_info_fd != -1 {
            libc::close(st.opt_info_fd);
        }

        if st.opt_json_status_fd != -1 {
            libc::close(st.opt_json_status_fd);
        }
    }

    // Wait for the parent to init uid/gid maps and drop caps
    let mut wval: u64 = 0;
    // SAFETY: the eventfd read lands in the 8 bytes of `wval`; the fd is ours
    // and is not used after the close.
    unsafe {
        let _res = libc::read(child_wait_fd, &mut wval as *mut u64 as *mut c_void, 8);
        libc::close(child_wait_fd);
    }

    // At this point we can completely drop root uid, but retain the required
    // permitted caps. This allows full setup as the user uid (e.g. fuse).
    switch_to_user_with_privs(st);

    if st.opt_unshare_net {
        loopback_setup(); // Will exit if unsuccessful
    }
}

/// In the unprivileged case the uid/gid maps have to be written in the child,
/// because we have no caps in the parent. Returns the ids we ended up with,
/// which are 0/0 rather than the sandbox ids when devpts needs a mapped root.
fn write_child_uid_gid_map(st: &State) -> (libc::uid_t, libc::gid_t) {
    let mut ns_uid = st.opt_sandbox_uid;
    let mut ns_gid = st.opt_sandbox_gid;
    if st.opt_unshare_user && st.opt_userns_block_fd == -1 {
        // In the unprivileged case we have to write the uid/gid maps in the
        // child, because we have no caps in the parent.
        if st.opt_needs_devpts {
            // We need to first map the real uid/gid to 0, otherwise we can't
            // mount the devpts filesystem because root is not mapped.
            ns_uid = 0;
            ns_gid = 0;
        }

        write_uid_gid_map(
            st,
            ns_uid,
            st.real_uid,
            ns_gid,
            st.real_gid,
            -1,
            true,
            false,
        );
    }

    (ns_uid, ns_gid)
}

/// Everything from taking the sandbox uid up to and including the first
/// pivot_root: the tmpfs that becomes the new /, its newroot and oldroot
/// directories, and the --tmp-overlay upper/work dirs. Returns the umask we
/// replaced and the cwd we inherited from the host.
fn setup_base_tmpfs(st: &mut State, base_path: &Path) -> (libc::mode_t, Option<PathBuf>) {
    // SAFETY: umask() takes no pointers.
    let old_umask: libc::mode_t = unsafe { libc::umask(0) };

    // Need to do this before the chroot, but after we're the real uid
    resolve_symlinks_in_ops(st);

    // Mark everything as slave, so that we still receive mounts from the real
    // root, but don't propagate mounts to the real root.
    if let Err(e) = mount_change(
        Path::new("/"),
        MountPropagationFlags::SILENT
            | MountPropagationFlags::DOWNSTREAM
            | MountPropagationFlags::REC,
    ) {
        set_errno_from(e);
        die_with_mount_error("Failed to make / slave");
    }

    // Create a tmpfs which we will use as / in the namespace
    if let Err(e) = mount(
        c"tmpfs",
        base_path,
        c"tmpfs",
        MountFlags::NODEV | MountFlags::NOSUID,
        None::<&CStr>,
    ) {
        set_errno_from(e);
        die_with_mount_error("Failed to mount tmpfs");
    }

    // The C used get_current_dir_name(); a failure there yielded NULL, which is
    // None here, and the "no old cwd" path below. (glibc's get_current_dir_name()
    // hands back $PWD when it names this directory, so a cwd reached through a
    // symlink was reported by its symlinked path; getcwd() always reports the
    // resolved one. Only the chdir target inside the sandbox differs, and the
    // resolved path is the one the mounts were set up against.)
    let old_cwd: Option<PathBuf> = std::env::current_dir().ok();

    // Chdir to the new root tmpfs mount.
    if let Err(e) = rustix::process::chdir(base_path) {
        set_errno_from(e);
        die_with_error("chdir base_path");
    }

    // Create $base_path/newroot and $base_path/oldroot.
    if let Err(e) = mkdir(Path::new("newroot"), Mode::from_bits_retain(0o755)) {
        set_errno_from(e);
        die_with_error("Creating newroot failed");
    }

    // Left on libc: this bind carries MS_SILENT | MS_MGC_VAL alongside
    // MS_BIND | MS_REC. rustix's mount_bind_recursive() hardcodes exactly
    // MS_BIND | MS_REC and offers no way to add the extra bits, and the generic
    // rustix::mount::mount() cannot express the NULL filesystemtype a bind uses.
    // Keeping it on libc preserves the exact flag word.
    // SAFETY: the paths are NUL-terminated literals; a bind takes no fs type
    // or data.
    if unsafe {
        libc::mount(
            c"newroot".as_ptr(),
            c"newroot".as_ptr(),
            ptr::null(),
            libc::MS_SILENT | libc::MS_MGC_VAL | libc::MS_BIND | libc::MS_REC,
            ptr::null(),
        )
    } < 0
    {
        die_with_mount_error("setting up newroot bind");
    }

    if let Err(e) = mkdir(Path::new("oldroot"), Mode::from_bits_retain(0o755)) {
        set_errno_from(e);
        die_with_error("Creating oldroot failed");
    }

    let mut i: usize = 0;
    while i < st.opt_tmp_overlay_count {
        let dirname = PathBuf::from(format!("tmp-overlay-upper-{i}"));
        if let Err(e) = mkdir(&dirname, Mode::from_bits_retain(0o755)) {
            set_errno_from(e);
            die_with_error("Creating --tmp-overlay upperdir failed");
        }
        let dirname = PathBuf::from(format!("tmp-overlay-work-{i}"));
        if let Err(e) = mkdir(&dirname, Mode::from_bits_retain(0o755)) {
            set_errno_from(e);
            die_with_error("Creating --tmp-overlay workdir failed");
        }
        i += 1;
    }

    // SAFETY: both paths are NUL-terminated and name directories that exist.
    if unsafe { pivot_root(base_path, Path::new("oldroot")) } != 0 {
        die_with_error("pivot_root");
    }

    if let Err(e) = rustix::process::chdir(Path::new("/")) {
        set_errno_from(e);
        die_with_error("chdir / (base path)");
    }

    (old_umask, old_cwd)
}

/// The second pivot_root: detach the old root and make /newroot the real root.
fn pivot_into_newroot() {
    // The old root better be rprivate or we send unmount events to the parent.
    // This is a propagation change (MS_PRIVATE), for which the kernel ignores
    // the source argument, so rustix's mount_change() (which passes NULL source)
    // is exactly equivalent; the SILENT | REC | PRIVATE flag word is preserved.
    if let Err(e) = mount_change(
        Path::new("oldroot"),
        MountPropagationFlags::SILENT | MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    ) {
        set_errno_from(e);
        die_with_mount_error("Failed to make old root rprivate");
    }

    if let Err(e) = unmount(Path::new("oldroot"), UnmountFlags::DETACH) {
        set_errno_from(e);
        die_with_error("unmount old root");
    }

    // Second pivot: make /newroot the real root and get rid of /oldroot.
    {
        // SAFETY: the path is a NUL-terminated literal.
        let oldrootfd =
            tfr_int(|| unsafe { libc::open(c"/".as_ptr(), libc::O_DIRECTORY | libc::O_RDONLY) });
        if oldrootfd < 0 {
            die_with_error("can't open /");
        }
        if let Err(e) = rustix::process::chdir(Path::new("/newroot")) {
            set_errno_from(e);
            die_with_error("chdir /newroot");
        }
        // put_old may be the same directory as new_root; the kernel only checks
        // that old_root is accessible from new_root.
        // SAFETY: both paths are NUL-terminated literals.
        if unsafe { pivot_root(Path::new("."), Path::new(".")) } != 0 {
            die_with_error("pivot_root(/newroot)");
        }
        // SAFETY: oldrootfd was opened just above and is still open.
        if let Err(e) = rustix::process::fchdir(unsafe { BorrowedFd::borrow_raw(oldrootfd) }) {
            set_errno_from(e);
            die_with_error("fchdir to oldroot");
        }
        if let Err(e) = unmount(Path::new("."), UnmountFlags::DETACH) {
            set_errno_from(e);
            die_with_error("umount old root");
        }
        if let Err(e) = rustix::process::chdir(Path::new("/")) {
            set_errno_from(e);
            die_with_error("chdir /");
        }
        // SAFETY: oldrootfd is ours and is not used again.
        unsafe { libc::close(oldrootfd) };
    }
}

/// Join --userns2 if asked, create the second-level user namespace inside the
/// first one when the ids still have to change (or --disable-userns was
/// requested), and verify that further user namespaces are really blocked.
fn setup_nested_userns(st: &State, ns_uid: libc::uid_t, ns_gid: libc::gid_t) {
    if st.opt_userns2_fd != -1 {
        // SAFETY: opt_userns2_fd was handed to us by --userns2 and stays open.
        let userns2_fd = unsafe { BorrowedFd::borrow_raw(st.opt_userns2_fd) };
        if let Err(e) = move_into_link_name_space(userns2_fd, Some(LinkNameSpaceType::User)) {
            set_errno_from(e);
            die_with_error("Setting userns2 failed");
        }
    }

    if st.opt_unshare_user
        && st.opt_userns_block_fd == -1
        && (ns_uid != st.opt_sandbox_uid || ns_gid != st.opt_sandbox_gid || st.opt_disable_userns)
    {
        // Here we create a second level userns inside the first one.
        if st.opt_disable_userns {
            // SAFETY: proc_fd is this process's own /proc handle and the
            // relative path is a NUL-terminated literal.
            let sysctl_fd = tfr_int(|| unsafe {
                libc::openat(
                    st.proc_fd,
                    c"sys/user/max_user_namespaces".as_ptr(),
                    libc::O_WRONLY,
                )
            });

            if sysctl_fd < 0 {
                die_with_error("cannot open /proc/sys/user/max_user_namespaces");
            }

            if !write_to_fd(sysctl_fd, b"1") {
                die_with_error("sysctl user.max_user_namespaces = 1");
            }
            // SAFETY: sysctl_fd is ours and is not used again.
            unsafe { libc::close(sysctl_fd) };
        }

        // SAFETY: this is the sandbox process, which does its remaining setup
        // inside the new user namespace by design.
        if let Err(e) = unsafe { unshare_unsafe(UnshareFlags::NEWUSER) } {
            set_errno_from(e);
            die_with_error("unshare user ns");
        }

        // We're in a new user namespace, we got back the bounding set, clear it.
        drop_cap_bounding_set(st, false);

        write_uid_gid_map(
            st,
            st.opt_sandbox_uid,
            ns_uid,
            st.opt_sandbox_gid,
            ns_gid,
            -1,
            false,
            false,
        );
    }

    if st.opt_disable_userns || st.opt_assert_userns_disabled {
        // Verify that we can't make a new userns again
        // SAFETY: this is expected to fail; if it does succeed we die below
        // rather than continue in the namespace it made.
        if unsafe { unshare_unsafe(UnshareFlags::NEWUSER) }.is_ok() {
            die("creation of new user namespaces was not disabled as requested");
        }
    }
}

/// Block on --block-fd if given, then take ownership of the --seccomp program.
fn wait_block_fd_and_load_seccomp(st: &mut State) {
    if st.opt_block_fd != -1 {
        let mut b = [0u8; 1];
        // SAFETY: the read lands in `b`, which is big enough; the fd is ours
        // and is not used after the close.
        unsafe {
            let _ = tfr_ssize(|| libc::read(st.opt_block_fd, b.as_mut_ptr() as *mut c_void, 1));
            libc::close(st.opt_block_fd);
        }
    }

    if st.opt_seccomp_fd != -1 {
        assert!(st.seccomp_programs.is_empty());
        // takes ownership of fd
        let mut fd = st.opt_seccomp_fd;
        // SAFETY: --seccomp handed us this fd; it is consumed here and the
        // -1 it leaves behind is stored back, so nothing else uses it.
        unsafe { seccomp_program_new(st, &mut fd) };
        st.opt_seccomp_fd = fd;
    }
}

/// Restore the umask, chdir into the sandbox's working directory (and export
/// it as $PWD), then optionally start a new session and set the exec label.
fn restore_umask_and_enter_cwd(
    st: &State,
    old_umask: libc::mode_t,
    old_cwd: Option<PathBuf>,
    cmd: &[CString],
) {
    // SAFETY: umask() takes no pointers.
    unsafe { libc::umask(old_umask) };

    let mut new_cwd: PathBuf = PathBuf::from("/");
    if let Some(chdir_path) = &st.opt_chdir_path {
        if let Err(e) = rustix::process::chdir(chdir_path) {
            set_errno_from(e);
            die_with_error(&format!("Can't chdir to {}", chdir_path.display()));
        }
        new_cwd = chdir_path.clone();
    } else if old_cwd
        .as_deref()
        .is_some_and(|c| rustix::process::chdir(c).is_ok())
    {
        // If the old cwd is mapped in the sandbox, go there
        new_cwd = old_cwd.unwrap();
    } else {
        // If the old cwd is not mapped, go to home
        // SAFETY: getenv() returns a pointer into the environment block (or
        // NULL); it is copied out before anything can modify the environment.
        unsafe {
            let home = libc::getenv(c"HOME".as_ptr());
            if !home.is_null() {
                let home = cstr_to_path(CStr::from_ptr(home)).to_owned();
                if rustix::process::chdir(&home).is_ok() {
                    new_cwd = home;
                }
            }
        }
    }
    // PWD is an environment variable, so it goes to setenv() as C bytes.
    utils::xsetenv(c"PWD", &path_to_cstring(&new_cwd), true);

    // SAFETY: setsid() takes no pointers.
    if st.opt_new_session && unsafe { libc::setsid() } == -1 {
        die_with_error("setsid");
    }

    if !utils::label_exec(opt_exec_label_opt(st)) {
        die_with_error(&format!("label_exec {}", cmd[0].to_string_lossy()));
    }
}

/// Fork off the process that stays behind as pid 1 of the sandbox, to reap
/// zombies and to own sync_fd / lock_files. Returns the sandbox's exit status
/// in that process, and `None` in the one that goes on to exec the command.
fn maybe_fork_pid1(st: &mut State, event_fd: RawFd) -> Option<i32> {
    if !st.opt_as_pid_1 && (st.opt_unshare_pid || !st.lock_files.is_empty() || st.opt_sync_fd != -1)
    {
        // We have to have a pid 1 in the pid namespace to reap zombies, or
        // to own sync_fd / lock_files.
        // SAFETY: a plain fork(); both branches are handled below and the
        // child only runs async-signal-safe work before its own exec/exit.
        let pid1 = unsafe { libc::fork() };
        if pid1 == -1 {
            die_with_error("Can't fork for pid 1");
        }

        if pid1 != 0 {
            drop_all_caps(st, false);

            // Close fds in pid 1, except stdio and optionally event_fd and
            // st.opt_sync_fd.
            let mut dont_close: [RawFd; 3] = [-1, -1, -1];
            let mut j = 0;
            if event_fd != -1 {
                dont_close[j] = event_fd;
                j += 1;
            }
            if st.opt_sync_fd != -1 {
                dont_close[j] = st.opt_sync_fd;
                j += 1;
            }
            dont_close[j] = -1;
            // SAFETY: this is the pid-1 process; every descriptor it closes
            // is a copy it owns and does not use again.
            let mut cb = |fd: RawFd| unsafe { close_extra_fds(&dont_close, fd) };
            utils::fdwalk(st.proc_fd, &mut cb);

            // SAFETY: we are pid 1 of the sandbox's pid namespace here, and
            // event_fd is ours (we return its result directly).
            return Some(unsafe { do_init(st, event_fd, pid1) });
        }
    }

    None
}

/// The tail of the sandbox setup: close what must not leak, apply the seccomp
/// filters, and exec the command. Only returns if execvp() somehow does.
fn exec_sandbox_command(st: &State, cmd: &[CString], setup_finished_pipe: &[RawFd; 2]) -> i32 {
    // SAFETY: both descriptors are ours and neither is used again.
    unsafe {
        if st.proc_fd != -1 {
            libc::close(st.proc_fd);
        }

        // If we are using --as-pid-1 leak the sync fd into the sandbox.
        if !st.opt_as_pid_1 && st.opt_sync_fd != -1 {
            libc::close(st.opt_sync_fd);
        }
    }

    // We want sigchild in the child
    unblock_sigchild();

    // Optionally bind our lifecycle
    handle_die_with_parent(st);

    set_ambient_capabilities(st);

    // Should be the last thing before execve() so filters don't need to handle
    // anything above.
    // SAFETY: `st` still owns the BPF buffers the sock_fprogs point at, and
    // this is the last thing we do before execvp().
    unsafe { seccomp_programs_apply(st) };

    if setup_finished_pipe[1] != -1 {
        let data: u8 = 0;
        let _res = write_to_fd(setup_finished_pipe[1], std::slice::from_ref(&data));
    }

    // Hand the command to execve() as a NUL-terminated C argv, the way the C
    // code passed on the tail of its own argv.
    let mut cmd_argv: Vec<*const c_char> = cmd.iter().map(|c| c.as_ptr()).collect();
    cmd_argv.push(ptr::null());

    let exec_path: *const c_char = cmd_argv[0];
    if let Some(opt_argv0) = &st.opt_argv0 {
        cmd_argv[0] = opt_argv0.as_ptr();
    }

    // SAFETY: `cmd_argv` is NULL-terminated and every pointer in it (plus
    // `exec_path`) borrows a live CString in `cmd`/`st.opt_argv0`.
    if unsafe { libc::execvp(exec_path, cmd_argv.as_ptr()) } == -1 {
        if setup_finished_pipe[1] != -1 {
            let saved_errno = errno();
            let data: u8 = 0;
            let _res = write_to_fd(setup_finished_pipe[1], std::slice::from_ref(&data));
            set_errno(saved_errno);
        }
        die_with_error(&format!("execvp {}", cmd[0].to_string_lossy()));
    }

    0
}

/// The sandbox entry point. `argv` is the process argument vector, `argv[0]`
/// included, as a C `main()` would have received it.
pub fn run(argv: &[CString]) -> i32 {
    let mut state = State::new();
    let st = &mut state;

    early_init(argv);

    acquire_privs_and_identity(st, argv);

    // Everything after argv[0] is what the option parser sees.
    let args: &[CString] = argv.get(1..).unwrap_or_default();

    if args.is_empty() {
        usage(st, EXIT_FAILURE, false);
    }

    // The command left over after the options, as C left it in *argvp/*argcp.
    let cmd = parse_args(st, args);

    // suck the args into a variable to control their lifecycle
    st.opt_args_data = Vec::new();

    validate_userns_opts(st);

    probe_unshare_user_try(st);

    validate_opts_and_defaults(st, &cmd);

    open_proc_fd(st);

    // We need *some* mountpoint where we can mount the root tmpfs.
    let base_path: &Path = Path::new("/tmp");

    let event_fd: RawFd = create_event_fd(st);

    // We block sigchild here so that we can use signalfd in the monitor.
    block_sigchild();

    let clone_flags: c_int = build_clone_flags(st);

    let (child_wait_fd, setup_finished_pipe) = create_sync_fds(st);

    join_userns_before_clone(st);

    let intermediate_pids_sockets: [RawFd; 2] = prepare_intermediate_pids(st);

    let pid = clone_sandbox_process(st, clone_flags);

    // In C, ns_uid/ns_gid are assigned here and again in the child branch
    // below; the assignment here is dead in the parent branch (which returns
    // via monitor_child) so the binding is deferred to the child branch.
    if pid != 0 {
        // Parent, outside sandbox, privileged (initially)
        return run_monitor_parent(
            st,
            pid,
            &intermediate_pids_sockets,
            child_wait_fd,
            event_fd,
            &setup_finished_pipe,
        );
    }

    join_pidns_and_fork(st, &intermediate_pids_sockets);

    // Child, in sandbox, privileged in the parent or in the user namespace.

    sandbox_wait_and_switch_user(st, child_wait_fd);

    let (ns_uid, ns_gid) = write_child_uid_gid_map(st);

    let (old_umask, old_cwd) = setup_base_tmpfs(st, base_path);

    let unshare_pid = st.opt_unshare_pid;
    setup_newroot(st, unshare_pid);

    close_ops_fd(st);

    pivot_into_newroot();

    setup_nested_userns(st, ns_uid, ns_gid);

    // All privileged ops are done now, so drop caps we don't need
    drop_privs(st, true);

    wait_block_fd_and_load_seccomp(st);

    restore_umask_and_enter_cwd(st, old_umask, old_cwd, &cmd);

    if let Some(rc) = maybe_fork_pid1(st, event_fd) {
        return rc;
    }

    exec_sandbox_command(st, &cmd, &setup_finished_pipe)
}
