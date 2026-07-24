// The `bwrap` binary — literal port of bubblewrap.c. Links the shared library
// modules (utils, bind_mount, network) and carries the sandbox setup, argument
// parsing, and child-monitoring logic. Syscalls go through raw `libc` in
// `unsafe`, mirroring the C control flow, flags, and ordering exactly. C's
// file-scope globals are gathered into an owned `State` struct that is threaded
// through the code by `&`/`&mut` reference; C `char *` values are carried as
// raw `*const c_char` pointers (leaked owned CStrings), mirroring the C pointer
// graph faithfully.

#![allow(dead_code)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::missing_transmute_annotations)]
// The C code assigns ns_uid/ns_gid right after clone() and again in the child
// branch; the first assignment is dead in the parent branch. Preserved as-is.
#![allow(unused_assignments)]

use bubblewrap::{bind_mount, network, utils};

use bind_mount::BindMountResult::Success;
use bind_mount::{bind_mount, die_with_bind_result, BindOptions};
use network::loopback_setup;
use utils::{
    copy_file_data, create_file, create_pid_socketpair, die, die_with_error, die_with_mount_error,
    ensure_dir, ensure_file, fork_intermediate_child, get_file_mode, get_newroot_path,
    get_oldroot_path, load_file_at, load_file_data, mkdir_with_parents, pivot_root, raw_clone,
    read_pid_from_socket, readlink_malloc, send_pid_on_socket, strconcat, strconcat3, warn,
    write_file_at, write_to_fd, xasprintf, BWRAP_LEVEL_PREFIX,
};

use std::ffi::{c_char, c_int, c_short, c_ulong, c_ushort, c_void, CStr, CString};
use std::mem;
use std::os::fd::IntoRawFd;
use std::os::unix::ffi::OsStrExt;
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

// Interpret a raw C string pointer as a &CStr.
unsafe fn cstr<'a>(p: *const c_char) -> &'a CStr {
    CStr::from_ptr(p)
}

// Leak an owned CString, returning a stable *const c_char (mirrors the C code's
// habit of keeping strings allocated for the process lifetime).
fn leak_cstring(s: CString) -> *const c_char {
    s.into_raw() as *const c_char
}

// Local constants not present in the libc crate.
// PACKAGE_STRING comes from meson (project 'bubblewrap' version '0.12.0').
const PACKAGE_STRING: &str = "bubblewrap 0.12.0";
// _LINUX_CAPABILITY_VERSION_3 from <linux/capability.h>.
const _LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
// CAP_LAST_CAP from <sys/capability.h>; a compile-time value in the C build.
const CAP_LAST_CAP: c_ulong = 40;
// EXIT_SUCCESS / EXIT_FAILURE from <stdlib.h>.
const EXIT_SUCCESS: c_int = 0;
const EXIT_FAILURE: c_int = 1;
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
#[repr(C)]
struct cap_user_header {
    version: u32,
    pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct cap_user_data {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

extern "C" {
    fn capget(hdr: *mut cap_user_header, data: *mut cap_user_data) -> c_int;
    fn capset(hdr: *const cap_user_header, data: *const cap_user_data) -> c_int;
    // GNU extension not exposed by the libc crate; returns a malloc'd string.
    fn get_current_dir_name() -> *mut c_char;
}

// cap_from_name(const char *, cap_value_t *) -> int; cap_value_t is int.
type CapFromNameFn = unsafe extern "C" fn(*const c_char, *mut c_int) -> c_int;

unsafe fn cap_from_name(name: *const c_char, cap: *mut c_int) -> c_int {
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
        Some(f) => f(name, cap),
        None => -1,
    }
}

// ---------------------------------------------------------------------------
// NsInfo
// ---------------------------------------------------------------------------
// [spec:bubblewrap:def:bubblewrap.ns-info]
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
// All of bubblewrap.c's file-scope mutable globals, gathered into one owned
// struct that is threaded through the code by reference. Option flags are set
// once during argument parsing and read widely; the setup-ops / lock-files /
// seccomp-programs linked lists become owned `Vec`s. `char *` values are kept
// as raw `*const c_char` pointers (leaked owned strings), matching the C code.
struct State {
    // Kept to avoid getuid(), since the uid/gid changes at runtime.
    real_uid: libc::uid_t,
    real_gid: libc::gid_t,
    overflow_uid: libc::uid_t,
    overflow_gid: libc::gid_t,
    argv0: *const c_char,
    host_tty_dev: *const c_char,
    proc_fd: c_int,
    opt_exec_label: *const c_char,
    opt_file_label: *const c_char,
    opt_as_pid_1: bool,

    opt_argv0: *const c_char,
    opt_chdir_path: *const c_char,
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
    opt_sync_fd: c_int,
    opt_block_fd: c_int,
    opt_userns_block_fd: c_int,
    opt_info_fd: c_int,
    opt_json_status_fd: c_int,
    opt_seccomp_fd: c_int,
    opt_sandbox_hostname: *const c_char,
    opt_args_data: *mut c_char, // owned (leaked)
    opt_userns_fd: c_int,
    opt_userns2_fd: c_int,
    opt_pidns_fd: c_int,
    opt_tmp_overlay_count: c_int,
    next_perms: c_int,
    next_size_arg: libc::size_t,
    next_overlay_src_count: c_int,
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
            argv0: ptr::null(),
            host_tty_dev: ptr::null(),
            proc_fd: -1,
            opt_exec_label: ptr::null(),
            opt_file_label: ptr::null(),
            opt_as_pid_1: false,

            opt_argv0: ptr::null(),
            opt_chdir_path: ptr::null(),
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
            opt_sandbox_hostname: ptr::null(),
            opt_args_data: ptr::null_mut(),
            opt_userns_fd: -1,
            opt_userns2_fd: -1,
            opt_pidns_fd: -1,
            opt_tmp_overlay_count: 0,
            next_perms: -1,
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
// [spec:bubblewrap:def:bubblewrap.setup-op-type]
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

// [spec:bubblewrap:def:bubblewrap.setup-op-flag]
bitflags::bitflags! {
    /// Flags on a setup operation.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct SetupOpFlags: c_int {
        const NO_CREATE_DEST = 1 << 0;
        const ALLOW_NOTEXIST = 1 << 1;
    }
}

// [spec:bubblewrap:def:bubblewrap.setup-op]
// The C linked list becomes `State::ops`; ops are referred to by their index in
// that Vec (which grows only during argument parsing), so the `next` link is
// gone.
#[repr(C)]
struct SetupOp {
    typ: SetupOpType,
    source: *const c_char,
    dest: *const c_char,
    fd: c_int,
    flags: SetupOpFlags,
    perms: c_int,
    size: libc::size_t, // number of bytes, zero means unset/default
}

// [spec:bubblewrap:def:bubblewrap.setup-op-new-fn]
// [spec:bubblewrap:sem:bubblewrap.setup-op-new-fn]
// Appends a fresh op to `state.ops` and returns its index.
fn setup_op_new(st: &mut State, typ: SetupOpType) -> usize {
    st.ops.push(SetupOp {
        typ,
        source: ptr::null(),
        dest: ptr::null(),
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
// [spec:bubblewrap:def:bubblewrap.lock-file]
// The C linked list becomes `State::lock_files`.
#[repr(C)]
struct LockFile {
    path: *const c_char,
    fd: c_int,
}

// [spec:bubblewrap:def:bubblewrap.lock-file-new-fn]
// [spec:bubblewrap:sem:bubblewrap.lock-file-new-fn]
fn lock_file_new(st: &mut State, path: *const c_char) {
    st.lock_files.push(LockFile { path, fd: 0 });
}

// ---------------------------------------------------------------------------
// SeccompProgram
// ---------------------------------------------------------------------------
// [spec:bubblewrap:def:bubblewrap.seccomp-program]
// The C linked list becomes `State::seccomp_programs`.
#[repr(C)]
struct SeccompProgram {
    program: libc::sock_fprog,
    // Owns the BPF buffer that program.filter points into (C leaks it via
    // steal_pointer; here it lives as long as the node). The buffer's heap
    // allocation is stable even when the outer Vec reallocates.
    _data: Vec<u8>,
}

// [spec:bubblewrap:def:bubblewrap.seccomp-program-new-fn]
// [spec:bubblewrap:sem:bubblewrap.seccomp-program-new-fn]
unsafe fn seccomp_program_new(st: &mut State, fd: *mut c_int) {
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

// [spec:bubblewrap:def:bubblewrap.seccomp-programs-apply-fn]
// [spec:bubblewrap:sem:bubblewrap.seccomp-programs-apply-fn]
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
// [spec:bubblewrap:def:bubblewrap.usage-fn]
// [spec:bubblewrap:sem:bubblewrap.usage-fn]
unsafe fn usage(st: &State, ecode: c_int, use_stdout: bool) -> ! {
    let a0 = if st.argv0.is_null() {
        "bwrap".to_string()
    } else {
        cstr(st.argv0).to_string_lossy().into_owned()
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
    --die-with-parent            Kills with SIGKILL child process (COMMAND) when bwrap or bwrap's parent dies.\n\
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
// [spec:bubblewrap:def:bubblewrap.handle-die-with-parent-fn]
// [spec:bubblewrap:sem:bubblewrap.handle-die-with-parent-fn]
unsafe fn handle_die_with_parent(st: &State) {
    if st.opt_die_with_parent && libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
        die_with_error("prctl");
    }
}

// [spec:bubblewrap:def:bubblewrap.block-sigchild-fn]
// [spec:bubblewrap:sem:bubblewrap.block-sigchild-fn]
unsafe fn block_sigchild() {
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

// [spec:bubblewrap:def:bubblewrap.unblock-sigchild-fn]
// [spec:bubblewrap:sem:bubblewrap.unblock-sigchild-fn]
unsafe fn unblock_sigchild() {
    let mut mask: libc::sigset_t = mem::zeroed();

    libc::sigemptyset(&mut mask);
    libc::sigaddset(&mut mask, libc::SIGCHLD);

    if libc::sigprocmask(libc::SIG_UNBLOCK, &mask, ptr::null_mut()) == -1 {
        die_with_error("sigprocmask");
    }
}

// Closes all fd:s except 0,1,2 and the passed in array of extra fds
// [spec:bubblewrap:def:bubblewrap.close-extra-fds-fn]
// [spec:bubblewrap:sem:bubblewrap.close-extra-fds-fn]
unsafe fn close_extra_fds(data: *mut c_void, fd: c_int) -> c_int {
    let extra_fds = data as *mut c_int;
    let mut i = 0isize;

    while *extra_fds.offset(i) != -1 {
        if fd == *extra_fds.offset(i) {
            return 0;
        }
        i += 1;
    }

    if fd <= 2 {
        return 0;
    }

    libc::close(fd);
    0
}

// [spec:bubblewrap:def:bubblewrap.propagate-exit-status-fn]
// [spec:bubblewrap:sem:bubblewrap.propagate-exit-status-fn]
fn propagate_exit_status(status: c_int) -> c_int {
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

// [spec:bubblewrap:def:bubblewrap.dump-info-fn]
// [spec:bubblewrap:sem:bubblewrap.dump-info-fn]
unsafe fn dump_info(fd: c_int, output: &CStr, exit_on_error: bool) {
    let bytes = output.to_bytes();
    if write_to_fd(fd, bytes) != 0 && exit_on_error {
        die_with_error("Write to info_fd");
    }
}

// [spec:bubblewrap:def:bubblewrap.report-child-exit-status-fn]
// [spec:bubblewrap:sem:bubblewrap.report-child-exit-status-fn]
unsafe fn report_child_exit_status(st: &mut State, exitc: c_int, setup_finished_fd: c_int) {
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
// [spec:bubblewrap:def:bubblewrap.monitor-child-fn]
// [spec:bubblewrap:sem:bubblewrap.monitor-child-fn]
unsafe fn monitor_child(
    st: &mut State,
    event_fd: c_int,
    child_pid: libc::pid_t,
    setup_finished_fd: c_int,
) -> c_int {
    let mut val: u64 = 0;
    let mut mask: libc::sigset_t = mem::zeroed();
    let mut fds: [libc::pollfd; 2] = mem::zeroed();

    let mut fdsi: libc::signalfd_siginfo = mem::zeroed();
    let mut dont_close: [c_int; 4] = [-1, -1, -1, -1];
    let mut j: usize = 0;
    let exitc;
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
    let mut cb =
        |fd: c_int| -> c_int { close_extra_fds(dont_close.as_mut_ptr() as *mut c_void, fd) };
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
                exitc = val as c_int - 1;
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
// [spec:bubblewrap:def:bubblewrap.do-init-fn]
// [spec:bubblewrap:sem:bubblewrap.do-init-fn]
unsafe fn do_init(st: &mut State, event_fd: c_int, initial_pid: libc::pid_t) -> c_int {
    let mut initial_exit_status = 1;

    let mut k = 0;
    while k < st.lock_files.len() {
        let path = st.lock_files[k].path;
        let fd = tfr_int(|| libc::open(path, libc::O_RDONLY | libc::O_CLOEXEC));
        if fd == -1 {
            die_with_error(&format!(
                "Unable to open lock file {}",
                cstr(path).to_string_lossy()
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
                cstr(path).to_string_lossy()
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

// [spec:bubblewrap:def:bubblewrap.drop-all-caps-fn]
// [spec:bubblewrap:sem:bubblewrap.drop-all-caps-fn]
unsafe fn drop_all_caps(st: &State, keep_requested_caps: bool) {
    let hdr = cap_user_header {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data: [cap_user_data; 2] = [cap_user_data::default(); 2];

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

    if capset(&hdr, data.as_ptr()) < 0 {
        // We still try to drop privileges for the init process unconditionally.
        // Since due to the systemd seccomp filter that will fail, ignore it.
        if errno() == libc::EPERM && st.real_uid == 0 {
        } else {
            die_with_error("capset failed");
        }
    }
}

// [spec:bubblewrap:def:bubblewrap.has-caps-fn]
// [spec:bubblewrap:sem:bubblewrap.has-caps-fn]
unsafe fn has_caps() -> bool {
    let mut hdr = cap_user_header {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data: [cap_user_data; 2] = [cap_user_data::default(); 2];

    if capget(&mut hdr, data.as_mut_ptr()) < 0 {
        die_with_error("capget failed");
    }

    data[0].permitted != 0 || data[1].permitted != 0
}

// Most of the code here is used both to add caps to the ambient capabilities
// and drop caps from the bounding set.
// [spec:bubblewrap:def:bubblewrap.prctl-caps-fn]
// [spec:bubblewrap:sem:bubblewrap.prctl-caps-fn]
unsafe fn prctl_caps(caps: *const u32, do_cap_bounding: bool, do_set_ambient: bool) {
    // We ignore both EINVAL and EPERM, as we are actually relying on
    // PR_SET_NO_NEW_PRIVS to ensure the right capabilities are available.
    let mut cap: c_ulong = 0;
    while cap <= CAP_LAST_CAP {
        let mut keep = false;
        if cap < 32 {
            if cap_to_mask_0(cap) & *caps.add(0) != 0 {
                keep = true;
            }
        } else if cap_to_mask_1(cap) & *caps.add(1) != 0 {
            keep = true;
        }

        if keep && do_set_ambient {
            let res = libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_RAISE as c_ulong,
                cap,
                0,
                0,
            );
            if res == -1 && !(errno() == libc::EINVAL || errno() == libc::EPERM) {
                die_with_error(&format!("Adding ambient capability {cap}"));
            }
        }

        if !keep && do_cap_bounding {
            let res = libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
            if res == -1 && !(errno() == libc::EINVAL || errno() == libc::EPERM) {
                die_with_error(&format!("Dropping capability {cap} from bounds"));
            }
        }

        cap += 1;
    }
}

// [spec:bubblewrap:def:bubblewrap.drop-cap-bounding-set-fn]
// [spec:bubblewrap:sem:bubblewrap.drop-cap-bounding-set-fn]
unsafe fn drop_cap_bounding_set(st: &State, drop_all: bool) {
    if !drop_all {
        prctl_caps(st.requested_caps.as_ptr(), true, false);
    } else {
        let no_caps: [u32; 2] = [0, 0];
        prctl_caps(no_caps.as_ptr(), true, false);
    }
}

// [spec:bubblewrap:def:bubblewrap.set-ambient-capabilities-fn]
// [spec:bubblewrap:sem:bubblewrap.set-ambient-capabilities-fn]
unsafe fn set_ambient_capabilities(st: &State) {
    prctl_caps(st.requested_caps.as_ptr(), false, true);
}

// [spec:bubblewrap:def:bubblewrap.acquire-privs-fn]
// [spec:bubblewrap:sem:bubblewrap.acquire-privs-fn]
unsafe fn acquire_privs(st: &mut State) {
    let euid = rustix::process::geteuid().as_raw();

    // Are we setuid ?
    if st.real_uid != euid {
        // Historically we supported this, but now we only do user namespaces
        die("setuid use of bubblewrap is not supported");
    } else if st.real_uid != 0 && has_caps() {
        // We have some capabilities in the non-setuid case, which should not
        // happen. Probably caused by the binary being setcap instead of setuid.
        die("Unexpected capabilities but not setuid, old file caps config?");
    } else if st.real_uid == 0 {
        // If our uid is 0, default to inheriting all caps; the caller can drop
        // them via --cap-drop. This needs to happen before --cap-drop parsing.
        let mut hdr = cap_user_header {
            version: _LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data: [cap_user_data; 2] = [cap_user_data::default(); 2];

        if capget(&mut hdr, data.as_mut_ptr()) < 0 {
            die_with_error("capget (for uid == 0) failed");
        }

        st.requested_caps[0] = data[0].effective;
        st.requested_caps[1] = data[1].effective;
    }

    // Else, we try unprivileged user namespaces
}

// This is called once we're inside the namespace
// [spec:bubblewrap:def:bubblewrap.switch-to-user-with-privs-fn]
// [spec:bubblewrap:sem:bubblewrap.switch-to-user-with-privs-fn]
unsafe fn switch_to_user_with_privs(st: &State) {
    // If we're in a new user namespace, we got back the bounding set, clear it.
    if st.opt_unshare_user || st.opt_userns_fd != -1 {
        drop_cap_bounding_set(st, false);
    }

    // If we switched to a new user namespace it may allow other uids/gids.
    if st.opt_userns_fd != -1 {
        if st.opt_sandbox_uid != st.real_uid && libc::setuid(st.opt_sandbox_uid) < 0 {
            die_with_error(&format!("unable to switch to uid {}", st.opt_sandbox_uid));
        }

        if st.opt_sandbox_gid != st.real_gid && libc::setgid(st.opt_sandbox_gid) < 0 {
            die_with_error(&format!("unable to switch to gid {}", st.opt_sandbox_gid));
        }
    }
}

// Call setuid() and use capset() to adjust capabilities
// [spec:bubblewrap:def:bubblewrap.drop-privs-fn]
// [spec:bubblewrap:sem:bubblewrap.drop-privs-fn]
unsafe fn drop_privs(st: &State, keep_requested_caps: bool) {
    drop_all_caps(st, keep_requested_caps);

    // We don't have any privs now, so mark us dumpable which makes /proc/self be
    // owned by the user instead of root.
    if libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) != 0 {
        die_with_error("can't set dumpable");
    }
}

// [spec:bubblewrap:def:bubblewrap.write-uid-gid-map-fn]
// [spec:bubblewrap:sem:bubblewrap.write-uid-gid-map-fn]
unsafe fn write_uid_gid_map(
    st: &State,
    sandbox_uid: libc::uid_t,
    parent_uid: libc::uid_t,
    sandbox_gid: libc::uid_t,
    parent_gid: libc::uid_t,
    pid: libc::pid_t,
    deny_groups: bool,
    map_root: bool,
) {
    let dir: CString = if pid == -1 {
        CString::new("self").unwrap()
    } else {
        CString::new(format!("{pid}")).unwrap()
    };

    let dir_fd = libc::openat(st.proc_fd, dir.as_ptr(), libc::O_PATH);
    if dir_fd < 0 {
        die_with_error(&format!("open /proc/{} failed", dir.to_string_lossy()));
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

    if write_file_at(dir_fd, c"uid_map", Some(&uid_map)) != 0 {
        die_with_error("setting up uid map");
    }

    if deny_groups && write_file_at(dir_fd, c"setgroups", Some(c"deny\n")) != 0 {
        // If /proc/[pid]/setgroups does not exist, assume we are running a linux
        // kernel < 3.19, i.e. we live with CVE-2014-8989 in older kernels.
        if errno() != libc::ENOENT {
            die_with_error("error writing to setgroups");
        }
    }

    if write_file_at(dir_fd, c"gid_map", Some(&gid_map)) != 0 {
        die_with_error("setting up gid map");
    }

    libc::close(dir_fd);
}

// [spec:bubblewrap:def:bubblewrap.setup-op-bind-mount-fn]
// [spec:bubblewrap:sem:bubblewrap.setup-op-bind-mount-fn]
unsafe fn setup_op_bind_mount(
    st: &State,
    options: BindOptions,
    src: *const c_char,
    dest: *const c_char,
) {
    let mut failing_path: Option<CString> = None;

    // We always bind directories recursively, otherwise this would let us
    // access files that are otherwise covered on the host.
    let bind_result = bind_mount(
        st.proc_fd,
        Some(cstr(src)),
        cstr(dest),
        BindOptions::RECURSIVE | options,
        Some(&mut failing_path),
    );

    if bind_result != Success {
        die_with_bind_result(
            bind_result,
            errno(),
            failing_path.as_deref(),
            &format!(
                "Can't bind mount {} on {}",
                cstr(src).to_string_lossy(),
                cstr(dest).to_string_lossy()
            ),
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

// [spec:bubblewrap:def:bubblewrap.setup-op-tmpfs-mount-fn]
// [spec:bubblewrap:sem:bubblewrap.setup-op-tmpfs-mount-fn]
unsafe fn setup_op_tmpfs_mount(st: &State, perms: u32, size: libc::size_t, dest: *const c_char) {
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
        cstr(dest),
        c"tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        opt_label.as_deref(),
    ) {
        set_errno_from(e);
        die_with_mount_error(&format!(
            "Can't mount tmpfs on {}",
            cstr(dest).to_string_lossy()
        ));
    }
}

// Helper: opt_file_label as Option<&CStr>.
unsafe fn opt_file_label_opt(st: &State) -> Option<&CStr> {
    if st.opt_file_label.is_null() {
        None
    } else {
        Some(cstr(st.opt_file_label))
    }
}

// Helper: opt_exec_label as Option<&CStr>.
unsafe fn opt_exec_label_opt(st: &State) -> Option<&CStr> {
    if st.opt_exec_label.is_null() {
        None
    } else {
        Some(cstr(st.opt_exec_label))
    }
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

// [spec:bubblewrap:def:bubblewrap.setup-newroot-fn]
// [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn]
unsafe fn setup_newroot(st: &mut State, unshare_pid: bool) {
    let mut tmp_overlay_idx = 0;

    let mut i = 0usize;
    while i < st.ops.len() {
        let mut source: Option<CString> = None;
        let mut dest: Option<CString> = None;
        let mut source_mode: c_int = 0;

        if !st.ops[i].source.is_null() && st.ops[i].typ != MakeSymlink {
            let s = get_oldroot_path(cstr(st.ops[i].source));
            source_mode = get_file_mode(&s);
            if source_mode < 0 {
                if st.ops[i].flags.contains(SetupOpFlags::ALLOW_NOTEXIST) && errno() == libc::ENOENT
                {
                    i += 1;
                    continue; // Ignore and move on
                }
                die_with_error(&format!(
                    "Can't get type of source {}",
                    cstr(st.ops[i].source).to_string_lossy()
                ));
            }
            source = Some(s);
        }

        if !st.ops[i].dest.is_null() && !st.ops[i].flags.contains(SetupOpFlags::NO_CREATE_DEST) {
            let mut parent_mode: libc::mode_t = 0o755;

            // If we're creating a file that is inaccessible by the owning group,
            // try to achieve least-astonishment by creating parents also
            // inaccessible by that group.
            if st.ops[i].perms >= 0 && (st.ops[i].perms & 0o070) == 0 {
                parent_mode &= !0o050;
            }

            // The same, but for users other than the owner and group.
            if st.ops[i].perms >= 0 && (st.ops[i].perms & 0o007) == 0 {
                parent_mode &= !0o005;
            }

            let d = get_newroot_path(cstr(st.ops[i].dest));
            if mkdir_with_parents(&d, parent_mode, false) != 0 {
                die_with_error(&format!(
                    "Can't mkdir parents for {}",
                    cstr(st.ops[i].dest).to_string_lossy()
                ));
            }
            dest = Some(d);
        }

        match st.ops[i].typ {
            RoBindMount | DevBindMount | BindMount => {
                let dest = dest.as_ref().unwrap();
                let source = source.as_ref().unwrap();
                if source_mode == libc::S_IFDIR as c_int {
                    if ensure_dir(dest, 0o755) != 0 {
                        die_with_error(&format!(
                            "Can't mkdir {}",
                            cstr(st.ops[i].dest).to_string_lossy()
                        ));
                    }
                } else if ensure_file(dest, 0o444) != 0 {
                    die_with_error(&format!(
                        "Can't create file at {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                let mut bind_flags = BindOptions::empty();

                if st.opt_not_a_security_boundary {
                    bind_flags |= BindOptions::FAIL_OPEN;
                }

                if st.ops[i].typ == RoBindMount {
                    bind_flags |= BindOptions::READONLY;
                }

                if st.ops[i].typ == DevBindMount {
                    bind_flags |= BindOptions::DEVICES;
                }

                setup_op_bind_mount(st, bind_flags, source.as_ptr(), dest.as_ptr());

                if st.ops[i].fd >= 0 {
                    // Detect a TOCTOU race for --bind-fd via fstat/lstat compare.
                    let fd_st = match fstat(BorrowedFd::borrow_raw(st.ops[i].fd)) {
                        Ok(s) => s,
                        Err(e) => {
                            set_errno_from(e);
                            die_with_error(&format!("Can't stat fd {}", st.ops[i].fd));
                        }
                    };
                    let mount_st = match lstat(dest.as_c_str()) {
                        Ok(s) => s,
                        Err(e) => {
                            set_errno_from(e);
                            die_with_error(&format!(
                                "Can't stat mount at {}",
                                dest.to_string_lossy()
                            ));
                        }
                    };

                    if fd_st.st_ino != mount_st.st_ino || fd_st.st_dev != mount_st.st_dev {
                        die_with_error("Race condition binding dirfd");
                    }

                    libc::close(st.ops[i].fd);
                    st.ops[i].fd = -1;
                }
            }

            OverlayMount | RoOverlayMount | TmpOverlayMount => {
                let dest = dest.as_ref().unwrap();
                let mut sb: Vec<u8> = Vec::new();
                let mut multi_src = false;

                if ensure_dir(dest, 0o755) != 0 {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                if !st.ops[i].source.is_null() {
                    sb_append(&mut sb, b"upperdir=/oldroot");
                    sb_append_escape_for_mount_options(&mut sb, cstr(st.ops[i].source).to_bytes());
                    sb_append(&mut sb, b",workdir=/oldroot");
                    i += 1;
                    sb_append_escape_for_mount_options(&mut sb, cstr(st.ops[i].source).to_bytes());
                    sb_append(&mut sb, b",");
                } else if st.ops[i].typ == TmpOverlayMount {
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
                while i + 1 < st.ops.len() && st.ops[i + 1].typ == OverlaySrc {
                    i += 1;
                    if multi_src {
                        sb_append(&mut sb, b":/oldroot");
                    }
                    sb_append_escape_for_mount_options(&mut sb, cstr(st.ops[i].source).to_bytes());
                    multi_src = true;
                }

                sb_append(&mut sb, b",userxattr");

                let data = CString::new(sb.clone()).unwrap();
                if let Err(e) = mount(
                    c"overlay",
                    dest.as_c_str(),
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
                            dest.to_string_lossy(),
                            opts
                        ));
                    }
                    die_with_mount_error(&format!(
                        "Can't make overlay mount on {} with options {}",
                        dest.to_string_lossy(),
                        opts
                    ));
                }
            }

            RemountRoNoRecursive => {
                let dest = dest.as_ref().unwrap();
                let mut failing_path: Option<CString> = None;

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
                        &format!("Can't remount readonly on {}", dest.to_string_lossy()),
                    );
                }

                assert!(failing_path.is_none()); // otherwise we would have died
            }

            MountProc => {
                let dest = dest.as_ref().unwrap();
                if ensure_dir(dest, 0o755) != 0 {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                if unshare_pid || st.opt_pidns_fd != -1 {
                    // Our own procfs
                    if let Err(e) = mount(
                        c"proc",
                        dest.as_c_str(),
                        c"proc",
                        MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
                        None::<&CStr>,
                    ) {
                        set_errno_from(e);
                        die_with_mount_error(&format!(
                            "Can't mount proc on {}",
                            dest.to_string_lossy()
                        ));
                    }
                } else {
                    // Use system procfs, as we share pid namespace anyway
                    setup_op_bind_mount(
                        st,
                        BindOptions::empty(),
                        c"oldroot/proc".as_ptr(),
                        dest.as_ptr(),
                    );
                }

                // Cover weird old subdirs of /proc that could be problematic.
                let cover_proc_dirs: [&CStr; 4] = [c"sys", c"sysrq-trigger", c"irq", c"bus"];
                for name in cover_proc_dirs {
                    let subdir = strconcat3(Some(dest), Some(c"/"), Some(name));
                    if let Err(e) = access(subdir.as_c_str(), Access::WRITE_OK) {
                        set_errno_from(e);
                        // The file is already read-only or doesn't exist.
                        if errno() == libc::EACCES
                            || errno() == libc::ENOENT
                            || errno() == libc::EROFS
                        {
                            continue;
                        }

                        die_with_error(&format!("Can't access {}", subdir.to_string_lossy()));
                    }

                    setup_op_bind_mount(
                        st,
                        BindOptions::READONLY,
                        subdir.as_ptr(),
                        subdir.as_ptr(),
                    );
                }
            }

            MountDev => {
                let dest = dest.as_ref().unwrap();
                if ensure_dir(dest, 0o755) != 0 {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                setup_op_tmpfs_mount(st, 0o755, 0, dest.as_ptr());

                let devnodes: [&CStr; 6] =
                    [c"null", c"zero", c"full", c"random", c"urandom", c"tty"];
                for node in devnodes {
                    let node_dest = strconcat3(Some(dest), Some(c"/"), Some(node));
                    let node_src = strconcat(Some(c"/oldroot/dev/"), Some(node));
                    if create_file(&node_dest, 0o444, None) != 0 {
                        die_with_error(&format!(
                            "Can't create file {}/{}",
                            cstr(st.ops[i].dest).to_string_lossy(),
                            node.to_string_lossy()
                        ));
                    }
                    setup_op_bind_mount(
                        st,
                        BindOptions::DEVICES,
                        node_src.as_ptr(),
                        node_dest.as_ptr(),
                    );
                }

                let stdionodes: [&CStr; 3] = [c"stdin", c"stdout", c"stderr"];
                for (i, node) in stdionodes.iter().enumerate() {
                    let target = xasprintf(&format!("/proc/self/fd/{i}"));
                    let node_dest = strconcat3(Some(dest), Some(c"/"), Some(node));
                    if let Err(e) = symlink(target.as_c_str(), node_dest.as_c_str()) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create symlink {}/{}",
                            cstr(st.ops[i].dest).to_string_lossy(),
                            node.to_string_lossy()
                        ));
                    }
                }

                // /dev/fd and /dev/core - legacy, but both nspawn and docker do these
                {
                    let dev_fd = strconcat(Some(dest), Some(c"/fd"));
                    if let Err(e) = symlink(c"/proc/self/fd", dev_fd.as_c_str()) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create symlink {}",
                            dev_fd.to_string_lossy()
                        ));
                    }
                }
                {
                    let dev_core = strconcat(Some(dest), Some(c"/core"));
                    if let Err(e) = symlink(c"/proc/kcore", dev_core.as_c_str()) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create symlink {}",
                            dev_core.to_string_lossy()
                        ));
                    }
                }

                {
                    let pts = strconcat(Some(dest), Some(c"/pts"));
                    let ptmx = strconcat(Some(dest), Some(c"/ptmx"));
                    let shm = strconcat(Some(dest), Some(c"/shm"));

                    if let Err(e) = mkdir(shm.as_c_str(), Mode::from_bits_retain(0o755)) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create {}/shm",
                            cstr(st.ops[i].dest).to_string_lossy()
                        ));
                    }

                    if let Err(e) = mkdir(pts.as_c_str(), Mode::from_bits_retain(0o755)) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't create {}/devpts",
                            cstr(st.ops[i].dest).to_string_lossy()
                        ));
                    }

                    if let Err(e) = mount(
                        c"devpts",
                        pts.as_c_str(),
                        c"devpts",
                        MountFlags::NOSUID | MountFlags::NOEXEC,
                        Some(c"newinstance,ptmxmode=0666,mode=620"),
                    ) {
                        set_errno_from(e);
                        die_with_mount_error(&format!(
                            "Can't mount devpts on {}",
                            pts.to_string_lossy()
                        ));
                    }

                    if let Err(e) = symlink(c"pts/ptmx", ptmx.as_c_str()) {
                        set_errno_from(e);
                        die_with_error(&format!(
                            "Can't make symlink at {}/ptmx",
                            cstr(st.ops[i].dest).to_string_lossy()
                        ));
                    }
                }

                // If stdout is a tty, create a /dev/console pointing to it.
                if !st.host_tty_dev.is_null() && *st.host_tty_dev != 0 {
                    let src_tty_dev = strconcat(Some(c"/oldroot"), Some(cstr(st.host_tty_dev)));
                    let dest_console = strconcat(Some(dest), Some(c"/console"));

                    if create_file(&dest_console, 0o444, None) != 0 {
                        die_with_error(&format!(
                            "creating {}/console",
                            cstr(st.ops[i].dest).to_string_lossy()
                        ));
                    }

                    setup_op_bind_mount(
                        st,
                        BindOptions::DEVICES,
                        src_tty_dev.as_ptr(),
                        dest_console.as_ptr(),
                    );
                }
            }

            MountTmpfs => {
                let dest = dest.as_ref().unwrap();
                assert!(st.ops[i].perms >= 0);
                assert!(st.ops[i].perms <= 0o7777);

                if ensure_dir(dest, 0o755) != 0 {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                setup_op_tmpfs_mount(st, st.ops[i].perms as u32, st.ops[i].size, dest.as_ptr());
            }

            MountMqueue => {
                let dest = dest.as_ref().unwrap();
                if ensure_dir(dest, 0o755) != 0 {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                if let Err(e) = mount(
                    c"mqueue",
                    dest.as_c_str(),
                    c"mqueue",
                    MountFlags::empty(),
                    None::<&CStr>,
                ) {
                    set_errno_from(e);
                    die_with_mount_error(&format!(
                        "Can't mount mqueue on {}",
                        dest.to_string_lossy()
                    ));
                }
            }

            MakeDir => {
                let dest = dest.as_ref().unwrap();
                assert!(st.ops[i].perms >= 0);
                assert!(st.ops[i].perms <= 0o7777);

                if ensure_dir(dest, st.ops[i].perms as libc::mode_t) != 0 {
                    die_with_error(&format!(
                        "Can't mkdir {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }
            }

            Chmod => {
                assert!(!st.ops[i].dest.is_null());
                // We used NO_CREATE_DEST so we have to use get_newroot_path().
                assert!(dest.is_none());
                let d = get_newroot_path(cstr(st.ops[i].dest));
                assert!(st.ops[i].perms >= 0);
                assert!(st.ops[i].perms <= 0o7777);

                if let Err(e) = chmod(d.as_c_str(), Mode::from_bits_retain(st.ops[i].perms as u32))
                {
                    set_errno_from(e);
                    die_with_error(&format!(
                        "Can't chmod {} {}",
                        octal_hash(st.ops[i].perms as u32),
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }
            }

            MakeFile => {
                let dest = dest.as_ref().unwrap();
                assert!(st.ops[i].perms >= 0);
                assert!(st.ops[i].perms <= 0o7777);

                let dest_fd = libc::creat(dest.as_ptr(), st.ops[i].perms as libc::mode_t);
                if dest_fd == -1 {
                    die_with_error(&format!(
                        "Can't create file {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                if copy_file_data(st.ops[i].fd, dest_fd) != 0 {
                    die_with_error(&format!(
                        "Can't write data to file {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                libc::close(st.ops[i].fd);
                st.ops[i].fd = -1;
                libc::close(dest_fd);
            }

            MakeBindFile | MakeRoBindFile => {
                let dest = dest.as_ref().unwrap();
                let mut tempfile = *b"/bindfileXXXXXX\0";

                assert!(st.ops[i].perms >= 0);
                assert!(st.ops[i].perms <= 0o7777);

                let dest_fd = libc::mkstemp(tempfile.as_mut_ptr() as *mut c_char);
                if dest_fd == -1 {
                    die_with_error(&format!(
                        "Can't create tmpfile for {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                if libc::fchmod(dest_fd, st.ops[i].perms as libc::mode_t) != 0 {
                    die_with_error(&format!(
                        "Can't set mode {} on file to be used for {}",
                        octal_hash(st.ops[i].perms as u32),
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                if copy_file_data(st.ops[i].fd, dest_fd) != 0 {
                    die_with_error(&format!(
                        "Can't write data to file {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                libc::close(st.ops[i].fd);
                st.ops[i].fd = -1;
                libc::close(dest_fd);

                if ensure_file(dest, 0o444) != 0 {
                    die_with_error(&format!(
                        "Can't create file at {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }

                setup_op_bind_mount(
                    st,
                    if st.ops[i].typ == MakeRoBindFile {
                        BindOptions::READONLY
                    } else {
                        BindOptions::empty()
                    },
                    tempfile.as_ptr() as *const c_char,
                    dest.as_ptr(),
                );

                // Remove the file so the app can't get to it in any other way.
                let _ = unlink(CStr::from_bytes_until_nul(&tempfile).unwrap());
            }

            MakeSymlink => {
                assert!(!st.ops[i].source.is_null()); // guaranteed by the constructor
                let dest = dest.as_ref().unwrap();
                if let Err(e) = symlink(cstr(st.ops[i].source), dest.as_c_str()) {
                    set_errno_from(e);
                    if errno() == libc::EEXIST {
                        let existing = readlink_malloc(dest);
                        let existing = match existing {
                            None => {
                                if errno() == libc::EINVAL {
                                    die(&format!(
                                        "Can't make symlink at {}: destination exists and is not a symlink",
                                        cstr(st.ops[i].dest).to_string_lossy()
                                    ));
                                } else {
                                    die_with_error(&format!(
                                        "Can't make symlink at {}: destination exists, and cannot read symlink target",
                                        cstr(st.ops[i].dest).to_string_lossy()
                                    ));
                                }
                            }
                            Some(e) => e,
                        };

                        if existing.as_bytes() == cstr(st.ops[i].source).to_bytes() {
                            i += 1;
                            continue;
                        }

                        die(&format!(
                            "Can't make symlink at {}: existing destination is {}",
                            cstr(st.ops[i].dest).to_string_lossy(),
                            existing.to_string_lossy()
                        ));
                    }
                    die_with_error(&format!(
                        "Can't make symlink at {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }
            }

            SetHostname => {
                assert!(!st.ops[i].dest.is_null()); // guaranteed by the constructor
                if st.ops[i].dest.is_null() {
                    die("Hostname argument is NULL");
                }
                if let Err(e) = rustix::system::sethostname(cstr(st.ops[i].dest).to_bytes()) {
                    set_errno_from(e);
                    die_with_error(&format!(
                        "Can't set hostname to {}",
                        cstr(st.ops[i].dest).to_string_lossy()
                    ));
                }
            }

            OverlaySrc => {
                // handled by OverlayMount
                die(&format!("Unexpected type {}", st.ops[i].typ as c_int));
            }
        }

        i += 1;
    }
}

// Do not leak file descriptors already used by setup_newroot(st, )
// [spec:bubblewrap:def:bubblewrap.close-ops-fd-fn]
// [spec:bubblewrap:sem:bubblewrap.close-ops-fd-fn]
unsafe fn close_ops_fd(st: &mut State) {
    let mut i = 0usize;
    while i < st.ops.len() {
        if st.ops[i].fd != -1 {
            libc::close(st.ops[i].fd);
            st.ops[i].fd = -1;
        }
        i += 1;
    }
}

// We need to resolve relative symlinks in the sandbox before we chroot.
// [spec:bubblewrap:def:bubblewrap.resolve-symlinks-in-ops-fn]
// [spec:bubblewrap:sem:bubblewrap.resolve-symlinks-in-ops-fn]
unsafe fn resolve_symlinks_in_ops(st: &mut State) {
    let mut i = 0usize;
    while i < st.ops.len() {
        match st.ops[i].typ {
            RoBindMount | DevBindMount | BindMount | OverlaySrc | OverlayMount => {
                let old_source = st.ops[i].source;
                st.ops[i].source = libc::realpath(old_source, ptr::null_mut());
                if st.ops[i].source.is_null() {
                    if st.ops[i].flags.contains(SetupOpFlags::ALLOW_NOTEXIST)
                        && errno() == libc::ENOENT
                    {
                        st.ops[i].source = old_source;
                    } else {
                        die_with_error(&format!(
                            "Can't find source path {}",
                            cstr(old_source).to_string_lossy()
                        ));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}

// [spec:bubblewrap:def:bubblewrap.print-version-and-exit-fn]
// [spec:bubblewrap:sem:bubblewrap.print-version-and-exit-fn]
fn print_version_and_exit() -> ! {
    println!("{PACKAGE_STRING}");
    process::exit(0);
}

// [spec:bubblewrap:def:bubblewrap.is-modifier-option-fn]
// [spec:bubblewrap:sem:bubblewrap.is-modifier-option-fn]
unsafe fn is_modifier_option(option: *const c_char) -> c_int {
    (cstr(option) == c"--perms" || cstr(option) == c"--size") as c_int
}

// [spec:bubblewrap:def:bubblewrap.warn-only-last-option-fn]
// [spec:bubblewrap:sem:bubblewrap.warn-only-last-option-fn]
fn warn_only_last_option(name: &str) {
    warn(&format!("Only the last {name} option will take effect"));
}

// [spec:bubblewrap:def:bubblewrap.make-setup-overlay-src-ops-fn]
// [spec:bubblewrap:sem:bubblewrap.make-setup-overlay-src-ops-fn]
unsafe fn make_setup_overlay_src_ops(st: &mut State, pending: &mut Vec<*const c_char>) {
    // OverlaySrc ops hold data for OverlayMount/TmpOverlayMount/RoOverlayMount
    // ops. The C code read the preceding --overlay-src values by walking argv
    // backwards (nearest first); here they were pushed to `pending` in the order
    // they appeared, so popping reproduces that nearest-first (reverse) order.
    while let Some(src) = pending.pop() {
        let op = setup_op_new(st, OverlaySrc);
        st.ops[op].source = src;
    }
    st.next_overlay_src_count = 0;
}

// Parse an fd/number argument like the C helper pattern; returns None if the
// string is empty or not fully consumed.
unsafe fn strtol_full(s: *const c_char, base: c_int) -> (libc::c_long, bool) {
    let mut endptr: *mut c_char = ptr::null_mut();
    let v = libc::strtol(s, &mut endptr, base);
    let valid = *s != 0 && *endptr == 0;
    (v, valid)
}

// ---------------------------------------------------------------------------
// clap front end
// ---------------------------------------------------------------------------
// The argument grammar is described declaratively via a small option table that
// is the single source of truth for both the `clap` Command (which owns option
// definitions, value grouping, and `--`/command handling) and the `--args`
// expansion pre-pass (which `clap` cannot model). Because bubblewrap's options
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
    let mut cmd = clap::Command::new("bwrap")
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

// Turn an owned CString value into a stable *const c_char (leaked for the
// process lifetime, as the C code kept argv strings around).
fn leak_value(c: &CStr) -> *const c_char {
    leak_cstring(CString::new(c.to_bytes()).unwrap())
}

// Parse an fd argument exactly like the C parser (base-10, fully consumed,
// non-negative), dying with the same diagnostic otherwise.
unsafe fn parse_fd_arg(c: &CStr) -> c_int {
    let (v, ok) = strtol_full(c.as_ptr(), 10);
    let fd = v as c_int;
    if !ok || fd < 0 {
        die(&format!("Invalid fd: {}", c.to_string_lossy()));
    }
    fd
}

// [spec:bubblewrap:def:bubblewrap.parse-args-recurse-fn]
// [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn]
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
unsafe fn expand_args(
    st: &mut State,
    argc: c_int,
    argv: *const *const c_char,
    in_file: bool,
    total_parsed_argc: &mut c_int,
    out: &mut Vec<*const c_char>,
) {
    // I can't imagine a case where someone wants more than this.
    const MAX_ARGS: c_int = 9000;

    if *total_parsed_argc > MAX_ARGS {
        die(&format!("Exceeded maximum number of arguments {MAX_ARGS}"));
    }

    let mut i: c_int = 0;
    while i < argc {
        let arg = *argv.offset(i as isize);
        let a = cstr(arg);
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

            let (the_fd_l, ok) = strtol_full(*argv.offset((i + 1) as isize), 10);
            let the_fd = the_fd_l as c_int;
            if !ok || the_fd < 0 {
                die(&format!(
                    "Invalid fd: {}",
                    cstr(*argv.offset((i + 1) as isize)).to_string_lossy()
                ));
            }

            // st.opt_args_data is a recursive argv array we must keep allocated
            // until exit time.
            let data = load_file_data(the_fd);
            let data = match data {
                Some(d) => d,
                None => die_with_error("Can't read --args data"),
            };
            let data_len = data.len() - 1;
            st.opt_args_data = Vec::leak(data).as_mut_ptr() as *mut c_char;
            libc::close(the_fd);

            let data_start = st.opt_args_data;
            let data_end = data_start.add(data_len);
            let mut data_argc = 0;

            let mut p = data_start;
            while !p.is_null() && p < data_end {
                data_argc += 1;
                *total_parsed_argc += 1;
                if *total_parsed_argc > MAX_ARGS {
                    die(&format!("Exceeded maximum number of arguments {MAX_ARGS}"));
                }
                let rem = data_end.offset_from(p) as usize;
                let found = libc::memchr(p as *const c_void, 0, rem);
                p = if found.is_null() {
                    ptr::null_mut()
                } else {
                    (found as *mut c_char).add(1)
                };
            }

            let mut data_argv: Vec<*const c_char> = vec![ptr::null(); (data_argc + 1) as usize];

            let mut k = 0usize;
            let mut p = data_start;
            while !p.is_null() && p < data_end {
                // load_file_data always adds a nul terminator.
                data_argv[k] = p;
                k += 1;
                let rem = data_end.offset_from(p) as usize;
                let found = libc::memchr(p as *const c_void, 0, rem);
                p = if found.is_null() {
                    ptr::null_mut()
                } else {
                    (found as *mut c_char).add(1)
                };
            }

            expand_args(
                st,
                data_argc,
                data_argv.as_ptr(),
                true,
                total_parsed_argc,
                out,
            );
            drop(data_argv);

            i += 2;
            continue;
        } else if a == c"--" {
            // End of options. At the top level everything after `--` is the
            // command (clap strips the leading `--`). Inside an arguments file
            // the C parser discarded the remainder instead of running it.
            if !in_file {
                let mut j = i;
                while j < argc {
                    out.push(*argv.offset(j as isize));
                    j += 1;
                }
            }
            return;
        } else if let Some(spec) = opt_spec(a) {
            // A known option: emit it together with its value tokens, grabbed by
            // count (verbatim, exactly like the C parser).
            if remaining - 1 < spec.arity as c_int {
                die(spec.short_err);
            }
            let mut j: c_int = 0;
            while j <= spec.arity as c_int {
                out.push(*argv.offset((i + j) as isize));
                j += 1;
            }
            i += 1 + spec.arity as c_int;
            continue;
        } else if *arg == b'-' as c_char {
            die(&format!("Unknown option {}", a.to_string_lossy()));
        } else {
            // A bare word: the command starts here. Inside an arguments file the
            // C parser discarded it instead.
            if !in_file {
                let mut j = i;
                while j < argc {
                    out.push(*argv.offset(j as isize));
                    j += 1;
                }
            }
            return;
        }
    }
}

// Apply one matched option occurrence, reproducing the side effects (and the
// exact ordering-sensitive diagnostics) of the corresponding branch of the C
// parser. `vals` holds the option's values as owned CStrings; `pending` carries
// the not-yet-consumed --overlay-src sources.
unsafe fn process_option(
    st: &mut State,
    name: &str,
    vals: &[CString],
    pending: &mut Vec<*const c_char>,
) {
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
            if !st.opt_argv0.is_null() {
                die("--argv0 used multiple times");
            }
            st.opt_argv0 = leak_value(&vals[0]);
        }
        "chdir" => {
            if !st.opt_chdir_path.is_null() {
                warn_only_last_option("--chdir");
            }
            st.opt_chdir_path = leak_value(&vals[0]);
        }
        "remount-ro" => {
            let op = setup_op_new(st, RemountRoNoRecursive);
            st.ops[op].dest = leak_value(&vals[0]);
        }
        "bind" | "bind-try" => {
            let op = setup_op_new(st, BindMount);
            st.ops[op].source = leak_value(&vals[0]);
            st.ops[op].dest = leak_value(&vals[1]);
            if name == "bind-try" {
                st.ops[op].flags = SetupOpFlags::ALLOW_NOTEXIST;
            }
        }
        "ro-bind" | "ro-bind-try" => {
            let op = setup_op_new(st, RoBindMount);
            st.ops[op].source = leak_value(&vals[0]);
            st.ops[op].dest = leak_value(&vals[1]);
            if name == "ro-bind-try" {
                st.ops[op].flags = SetupOpFlags::ALLOW_NOTEXIST;
            }
        }
        "dev-bind" | "dev-bind-try" => {
            let op = setup_op_new(st, DevBindMount);
            st.ops[op].source = leak_value(&vals[0]);
            st.ops[op].dest = leak_value(&vals[1]);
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
            st.ops[op].source = leak_cstring(xasprintf(&format!("/proc/self/fd/{src_fd}")));
            st.ops[op].fd = src_fd;
            st.ops[op].dest = leak_value(&vals[1]);
        }
        "overlay-src" => {
            st.next_overlay_src_count += 1;
            pending.push(leak_value(&vals[0]));
        }
        "overlay" => {
            if st.next_overlay_src_count < 1 {
                die("--overlay requires at least one --overlay-src");
            }
            let op = setup_op_new(st, OverlayMount);
            st.ops[op].source = leak_value(&vals[0]);
            let workdir_op = setup_op_new(st, OverlaySrc);
            st.ops[workdir_op].source = leak_value(&vals[1]);
            st.ops[op].dest = leak_value(&vals[2]);
            make_setup_overlay_src_ops(st, pending);
        }
        "tmp-overlay" => {
            if st.next_overlay_src_count < 1 {
                die("--tmp-overlay requires at least one --overlay-src");
            }
            let op = setup_op_new(st, TmpOverlayMount);
            st.ops[op].dest = leak_value(&vals[0]);
            make_setup_overlay_src_ops(st, pending);
            st.opt_tmp_overlay_count += 1;
        }
        "ro-overlay" => {
            if st.next_overlay_src_count < 2 {
                die("--ro-overlay requires at least two --overlay-src");
            }
            let op = setup_op_new(st, RoOverlayMount);
            st.ops[op].dest = leak_value(&vals[0]);
            make_setup_overlay_src_ops(st, pending);
        }
        "proc" => {
            let op = setup_op_new(st, MountProc);
            st.ops[op].dest = leak_value(&vals[0]);
        }
        "exec-label" => {
            if !st.opt_exec_label.is_null() {
                warn_only_last_option("--exec-label");
            }
            st.opt_exec_label = leak_value(&vals[0]);
            utils::die_unless_label_valid(cstr(st.opt_exec_label));
        }
        "file-label" => {
            if !st.opt_file_label.is_null() {
                warn_only_last_option("--file-label");
            }
            st.opt_file_label = leak_value(&vals[0]);
            utils::die_unless_label_valid(cstr(st.opt_file_label));
            if utils::label_create_file(Some(cstr(st.opt_file_label))) != 0 {
                die_with_error("--file-label setup failed");
            }
        }
        "dev" => {
            let op = setup_op_new(st, MountDev);
            st.ops[op].dest = leak_value(&vals[0]);
            st.opt_needs_devpts = true;
        }
        "tmpfs" => {
            let op = setup_op_new(st, MountTmpfs);
            st.ops[op].dest = leak_value(&vals[0]);

            // We historically hard-coded the mode of a tmpfs as 0755.
            if st.next_perms >= 0 {
                st.ops[op].perms = st.next_perms;
            } else {
                st.ops[op].perms = 0o755;
            }
            st.next_perms = -1;

            // If unset, st.next_size_arg is zero, which yields the default size.
            st.ops[op].size = st.next_size_arg;
            st.next_size_arg = 0;
        }
        "mqueue" => {
            let op = setup_op_new(st, MountMqueue);
            st.ops[op].dest = leak_value(&vals[0]);
        }
        "dir" => {
            let op = setup_op_new(st, MakeDir);
            st.ops[op].dest = leak_value(&vals[0]);

            // We historically hard-coded the mode of a --dir as 0755.
            if st.next_perms >= 0 {
                st.ops[op].perms = st.next_perms;
            } else {
                st.ops[op].perms = 0o755;
            }
            st.next_perms = -1;
        }
        "file" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeFile);
            st.ops[op].fd = file_fd;
            st.ops[op].dest = leak_value(&vals[1]);

            // We historically hard-coded the mode of a --file as 0666.
            if st.next_perms >= 0 {
                st.ops[op].perms = st.next_perms;
            } else {
                st.ops[op].perms = 0o666;
            }
            st.next_perms = -1;
        }
        "bind-data" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeBindFile);
            st.ops[op].fd = file_fd;
            st.ops[op].dest = leak_value(&vals[1]);

            // Consistent with previous behaviour: mkstemp() gives 0600.
            if st.next_perms >= 0 {
                st.ops[op].perms = st.next_perms;
            } else {
                st.ops[op].perms = 0o600;
            }
            st.next_perms = -1;
        }
        "ro-bind-data" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeRoBindFile);
            st.ops[op].fd = file_fd;
            st.ops[op].dest = leak_value(&vals[1]);

            if st.next_perms >= 0 {
                st.ops[op].perms = st.next_perms;
            } else {
                st.ops[op].perms = 0o600;
            }
            st.next_perms = -1;
        }
        "symlink" => {
            let op = setup_op_new(st, MakeSymlink);
            st.ops[op].source = leak_value(&vals[0]);
            st.ops[op].dest = leak_value(&vals[1]);
        }
        "lock-file" => {
            lock_file_new(st, leak_value(&vals[0]));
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
            // takes ownership of fd
            seccomp_program_new(st, &mut the_fd);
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
            utils::xsetenv(&vals[0], &vals[1], 1);
        }
        "unsetenv" => {
            utils::xunsetenv(&vals[0]);
        }
        "uid" => {
            if st.opt_sandbox_uid != libc::uid_t::MAX {
                warn_only_last_option("--uid");
            }
            let (the_uid_l, ok) = strtol_full(vals[0].as_ptr(), 10);
            let the_uid = the_uid_l as c_int;
            if !ok || the_uid < 0 {
                die(&format!("Invalid uid: {}", vals[0].to_string_lossy()));
            }
            st.opt_sandbox_uid = the_uid as libc::uid_t;
        }
        "gid" => {
            if st.opt_sandbox_gid != libc::gid_t::MAX {
                warn_only_last_option("--gid");
            }
            let (the_gid_l, ok) = strtol_full(vals[0].as_ptr(), 10);
            let the_gid = the_gid_l as c_int;
            if !ok || the_gid < 0 {
                die(&format!("Invalid gid: {}", vals[0].to_string_lossy()));
            }
            st.opt_sandbox_gid = the_gid as libc::gid_t;
        }
        "hostname" => {
            if !st.opt_sandbox_hostname.is_null() {
                warn_only_last_option("--hostname");
            }
            let op = setup_op_new(st, SetHostname);
            let dest = leak_value(&vals[0]);
            st.ops[op].dest = dest;
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.opt_sandbox_hostname = dest;
        }
        "cap-add" => {
            st.opt_cap_add_or_drop_used = true;
            if libc::strcasecmp(vals[0].as_ptr(), c"ALL".as_ptr()) == 0 {
                st.requested_caps[0] = 0xFFFFFFFF;
                st.requested_caps[1] = 0xFFFFFFFF;
            } else {
                let mut cap: c_int = 0;
                if cap_from_name(vals[0].as_ptr(), &mut cap) < 0 {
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
            if libc::strcasecmp(vals[0].as_ptr(), c"ALL".as_ptr()) == 0 {
                st.requested_caps[0] = 0;
                st.requested_caps[1] = 0;
            } else {
                let mut cap: c_int = 0;
                if cap_from_name(vals[0].as_ptr(), &mut cap) < 0 {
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
            if st.next_perms != -1 {
                die("--perms given twice for the same action");
            }
            let mut endptr: *mut c_char = ptr::null_mut();
            let perms = libc::strtoul(vals[0].as_ptr(), &mut endptr, 8);
            if *vals[0].as_ptr() == 0 || endptr.is_null() || *endptr != 0 || perms > 0o7777 {
                die("--perms takes an octal argument <= 07777");
            }
            st.next_perms = perms as c_int;
        }
        "size" => {
            if st.next_size_arg != 0 {
                die("--size given twice for the same action");
            }
            set_errno(0); // reset errno so we can detect ERANGE from strtoull
            let mut endptr: *mut c_char = ptr::null_mut();
            let size = libc::strtoull(vals[0].as_ptr(), &mut endptr, 0);
            // isdigit: also guards against negative numbers or preceding spaces.
            if errno() != 0
                || libc::isdigit(*vals[0].as_ptr() as c_int) == 0
                || endptr.is_null()
                || *endptr != 0
                || size == 0
            {
                die("--size takes a non-zero number of bytes");
            }
            if size as usize > MAX_TMPFS_BYTES {
                die(&format!(
                    "--size (for tmpfs) is limited to {MAX_TMPFS_BYTES}"
                ));
            }
            st.next_size_arg = size as libc::size_t;
        }
        "chmod" => {
            let mut endptr: *mut c_char = ptr::null_mut();
            let perms = libc::strtoul(vals[0].as_ptr(), &mut endptr, 8);
            if *vals[0].as_ptr() == 0 || endptr.is_null() || *endptr != 0 || perms > 0o7777 {
                die("--chmod takes an octal argument <= 07777");
            }
            let op = setup_op_new(st, Chmod);
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.ops[op].perms = perms as c_int;
            st.ops[op].dest = leak_value(&vals[1]);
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
unsafe fn apply_matches(st: &mut State, m: &clap::ArgMatches) -> Vec<CString> {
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

    let mut pending_overlay_src: Vec<*const c_char> = Vec::new();

    for ev in &events {
        process_option(st, ev.name, &ev.vals, &mut pending_overlay_src);

        // If --perms was set but the current action didn't consume it, --perms
        // wasn't suitable for this action.
        let is_modifier = ev.name == "perms" || ev.name == "size";
        if !is_modifier && st.next_perms >= 0 {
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
unsafe fn die_from_clap_error(e: &clap::Error) -> ! {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    if e.kind() == ErrorKind::UnknownArgument {
        if let Some(ContextValue::String(s)) = e.get(ContextKind::InvalidArg) {
            die(&format!("Unknown option {s}"));
        }
    }

    die(&e.to_string());
}

// [spec:bubblewrap:def:bubblewrap.parse-args-fn]
// [spec:bubblewrap:sem:bubblewrap.parse-args-fn]
unsafe fn parse_args(st: &mut State, argcp: *mut c_int, argvp: *mut *mut *const c_char) {
    let argc = *argcp;
    let argv = *argvp;

    // Pre-pass: splice in any --args FD streams (the one construct clap cannot
    // model) to obtain a single flat token stream.
    let mut total_parsed_argc = argc;
    let mut flat: Vec<*const c_char> = Vec::new();
    expand_args(
        st,
        argc,
        argv as *const *const c_char,
        false,
        &mut total_parsed_argc,
        &mut flat,
    );

    // Hand the flat stream to clap for option definitions, value grouping,
    // `--`/command handling, and validation.
    let os_args: Vec<std::ffi::OsString> = flat
        .iter()
        .map(|&p| std::ffi::OsStr::from_bytes(cstr(p).to_bytes()).to_owned())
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

    // Publish the command as a leaked, NUL-terminated C argv, matching the way
    // the C code left *argvp pointing at the remaining command.
    let mut cmd_ptrs: Vec<*const c_char> = cmd.iter().map(|c| leak_value(c)).collect();
    let cmd_argc = cmd_ptrs.len() as c_int;
    cmd_ptrs.push(ptr::null());
    let leaked: &mut [*const c_char] = cmd_ptrs.leak();

    *argcp = cmd_argc;
    *argvp = leaked.as_mut_ptr();
}

// [spec:bubblewrap:def:bubblewrap.read-overflowids-fn]
// [spec:bubblewrap:sem:bubblewrap.read-overflowids-fn]
unsafe fn read_overflowids(st: &mut State) {
    let uid_data = load_file_at(libc::AT_FDCWD, c"/proc/sys/kernel/overflowuid");
    let uid_data = match uid_data {
        Some(d) => d,
        None => die_with_error("Can't read /proc/sys/kernel/overflowuid"),
    };

    st.overflow_uid =
        libc::strtol(uid_data.as_ptr() as *const c_char, ptr::null_mut(), 10) as libc::uid_t;
    if st.overflow_uid == 0 {
        die("Can't parse /proc/sys/kernel/overflowuid");
    }

    let gid_data = load_file_at(libc::AT_FDCWD, c"/proc/sys/kernel/overflowgid");
    let gid_data = match gid_data {
        Some(d) => d,
        None => die_with_error("Can't read /proc/sys/kernel/overflowgid"),
    };

    st.overflow_gid =
        libc::strtol(gid_data.as_ptr() as *const c_char, ptr::null_mut(), 10) as libc::gid_t;
    if st.overflow_gid == 0 {
        die("Can't parse /proc/sys/kernel/overflowgid");
    }
}

// [spec:bubblewrap:def:bubblewrap.namespace-ids-read-fn]
// [spec:bubblewrap:sem:bubblewrap.namespace-ids-read-fn]
unsafe fn namespace_ids_read(st: &mut State, pid: libc::pid_t) {
    let dir = xasprintf(&format!("{pid}/ns"));
    let ns_fd = tfr_int(|| libc::openat(st.proc_fd, dir.as_ptr(), libc::O_PATH));

    if ns_fd < 0 {
        die_with_error(&format!("open /proc/{}/ns failed", dir.to_string_lossy()));
    }

    for idx in 0..st.ns_infos.len() {
        // if we don't unshare this ns, ignore it
        if st.ns_do_unshare(idx) == Some(false) {
            continue;
        }

        let name = st.ns_infos[idx].name;
        let stat_buf = statat(BorrowedFd::borrow_raw(ns_fd), name, AtFlags::empty());

        // if we can't get the information, ignore it
        let stat_buf = match stat_buf {
            Ok(s) => s,
            Err(_) => continue,
        };

        st.ns_infos[idx].id = stat_buf.st_ino;
    }

    libc::close(ns_fd);
}

// [spec:bubblewrap:def:bubblewrap.namespace-ids-write-fn]
// [spec:bubblewrap:sem:bubblewrap.namespace-ids-write-fn]
unsafe fn namespace_ids_write(st: &State, fd: c_int, in_json: bool) {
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

// [spec:bubblewrap:def:bubblewrap.main-fn]
// [spec:bubblewrap:sem:bubblewrap.main-fn]
unsafe fn bwrap_main(mut argc: c_int, mut argv: *mut *const c_char) -> c_int {
    let mut clone_flags: c_int;

    let mut event_fd: c_int = -1;

    let mut setup_finished_pipe: [c_int; 2] = [-1, -1];
    let mut new_cwd: *const c_char;
    let mut ns_uid: libc::uid_t;
    let mut ns_gid: libc::gid_t;
    let mut intermediate_pids_sockets: [c_int; 2] = [-1, -1];

    let mut i: c_int;

    let mut state = State::new();
    let st = &mut state;

    // Handle --version early, before touching privileges.
    if argc == 2 && cstr(*argv.offset(1)) == c"--version" {
        print_version_and_exit();
    }

    // Reset SIGCHLD to SIG_DFL so signalfd works properly even if the parent
    // process had set SIGCHLD to SIG_IGN.
    let mut sa: libc::sigaction = mem::zeroed();
    libc::sigemptyset(&mut sa.sa_mask);
    sa.sa_sigaction = libc::SIG_DFL;
    libc::sigaction(libc::SIGCHLD, &sa, ptr::null_mut());

    st.real_uid = rustix::process::getuid().as_raw();
    st.real_gid = rustix::process::getgid().as_raw();

    // Get the (optional) privileges we need
    acquire_privs(st);

    // Never gain any more privs during exec
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
        die_with_error("prctl(PR_SET_NO_NEW_PRIVS) failed");
    }

    // The initial code runs with high permissions, so take lots of care.
    read_overflowids(st);

    st.argv0 = *argv;

    if libc::isatty(1) != 0 {
        st.host_tty_dev = libc::ttyname(1);
    }

    argv = argv.add(1);
    argc -= 1;

    if argc <= 0 {
        usage(st, EXIT_FAILURE, false);
    }

    parse_args(st, &mut argc, &mut argv);

    // suck the args into a variable to control their lifecycle (leaked already)
    st.opt_args_data = ptr::null_mut();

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

    if st.opt_unshare_user_try && stat(c"/proc/self/ns/user").is_ok() {
        let mut disabled = false;

        // RHEL7 has a kernel module parameter that lets you enable user ns
        if stat(c"/sys/module/user_namespace/parameters/enable").is_ok() {
            let enable = load_file_at(
                libc::AT_FDCWD,
                c"/sys/module/user_namespace/parameters/enable",
            );
            if let Some(enable) = enable {
                if enable.first() == Some(&b'N') {
                    disabled = true;
                }
            }
        }

        // Check for max_user_namespaces
        if stat(c"/proc/sys/user/max_user_namespaces").is_ok() {
            let max_user_ns = load_file_at(libc::AT_FDCWD, c"/proc/sys/user/max_user_namespaces");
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

    if argc <= 0 {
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

    if !st.opt_unshare_uts && !st.opt_sandbox_hostname.is_null() {
        die("Specifying --hostname requires --unshare-uts");
    }

    if st.opt_as_pid_1 && !st.opt_unshare_pid {
        die("Specifying --as-pid-1 requires --unshare-pid");
    }

    if st.opt_as_pid_1 && !st.lock_files.is_empty() {
        die("Specifying --as-pid-1 and --lock-file is not permitted");
    }

    // Keep an fd to /proc open for the pivot_root dance, etc.
    st.proc_fd = tfr_int(|| libc::open(c"/proc".as_ptr(), libc::O_PATH));
    if st.proc_fd == -1 {
        die_with_error("Can't open /proc");
    }

    // We need *some* mountpoint where we can mount the root tmpfs.
    let base_path: *const c_char = c"/tmp".as_ptr();

    if st.opt_unshare_pid && !st.opt_as_pid_1 {
        event_fd = libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK);
        if event_fd == -1 {
            die_with_error("eventfd()");
        }
    }

    // We block sigchild here so that we can use signalfd in the monitor.
    block_sigchild();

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
        if let Err(e) = stat(c"/proc/self/ns/cgroup") {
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
        st.opt_unshare_cgroup = stat(c"/proc/self/ns/cgroup").is_ok();
        if st.opt_unshare_cgroup {
            clone_flags |= libc::CLONE_NEWCGROUP;
        }
    }

    let child_wait_fd: c_int = libc::eventfd(0, libc::EFD_CLOEXEC);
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

    // Switch to the custom user ns before the clone.
    if st.opt_userns_fd != -1 {
        if let Err(e) = move_into_link_name_space(
            BorrowedFd::borrow_raw(st.opt_userns_fd),
            Some(LinkNameSpaceType::User),
        ) {
            if e == Errno::INVAL {
                die("Joining the specified user namespace failed, it might not be a descendant of the current user namespace.");
            }
            set_errno_from(e);
            die_with_error("Joining specified user namespace failed");
        }
    }

    // Set up code to pass the real pid down through intermediate pids.
    if st.opt_pidns_fd != -1 {
        // Mark us as a subreaper, so we can get exit status from grandchildren.
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        create_pid_socketpair(&mut intermediate_pids_sockets);
    }

    let pid_raw = raw_clone(clone_flags as libc::c_ulong, ptr::null_mut());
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
    let pid = pid_raw;

    ns_uid = st.opt_sandbox_uid;
    ns_gid = st.opt_sandbox_gid;

    if pid != 0 {
        // Parent, outside sandbox, privileged (initially)
        let mut pid = pid;

        if intermediate_pids_sockets[0] != -1 {
            libc::close(intermediate_pids_sockets[1]);
            pid = read_pid_from_socket(intermediate_pids_sockets[0]);
            libc::close(intermediate_pids_sockets[0]);
        }

        // Discover namespace ids before we drop privileges
        namespace_ids_read(st, pid);

        if st.opt_userns2_fd != -1 {
            if let Err(e) = move_into_link_name_space(
                BorrowedFd::borrow_raw(st.opt_userns2_fd),
                Some(LinkNameSpaceType::User),
            ) {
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
            libc::close(st.opt_info_fd);
        }
        if st.opt_json_status_fd != -1 {
            let output = xasprintf(&format!("{{ \"child-pid\": {pid}"));
            dump_info(st.opt_json_status_fd, &output, true);
            namespace_ids_write(st, st.opt_json_status_fd, true);
            dump_info(st.opt_json_status_fd, c" }\n", true);
        }

        if st.opt_userns_block_fd != -1 {
            let mut b = [0u8; 1];
            let _ =
                tfr_ssize(|| libc::read(st.opt_userns_block_fd, b.as_mut_ptr() as *mut c_void, 1));
            libc::close(st.opt_userns_block_fd);
        }

        // Let child run now that the uid maps are set up
        let val: u64 = 1;
        let _res =
            tfr_int(|| libc::write(child_wait_fd, &val as *const u64 as *const c_void, 8) as c_int);
        libc::close(child_wait_fd);

        return monitor_child(st, event_fd, pid, setup_finished_pipe[0]);
    }

    if st.opt_pidns_fd != -1 {
        if let Err(e) = move_into_link_name_space(
            BorrowedFd::borrow_raw(st.opt_pidns_fd),
            Some(LinkNameSpaceType::ProcessID),
        ) {
            set_errno_from(e);
            die_with_error("Setting pidns failed");
        }

        // fork to get the passed in pid ns
        fork_intermediate_child();

        // We might both have --pidns *and* --unshare-pid.
        if st.opt_unshare_pid {
            if let Err(e) = unshare_unsafe(UnshareFlags::NEWPID) {
                set_errno_from(e);
                die_with_error("unshare pid ns");
            }

            // fork to get the new pid ns
            fork_intermediate_child();
        }

        // Message the actual pid to the monitor.
        libc::close(intermediate_pids_sockets[0]);
        send_pid_on_socket(intermediate_pids_sockets[1]);
        libc::close(intermediate_pids_sockets[1]);
    }

    // Child, in sandbox, privileged in the parent or in the user namespace.

    if st.opt_info_fd != -1 {
        libc::close(st.opt_info_fd);
    }

    if st.opt_json_status_fd != -1 {
        libc::close(st.opt_json_status_fd);
    }

    // Wait for the parent to init uid/gid maps and drop caps
    let mut wval: u64 = 0;
    let _res = libc::read(child_wait_fd, &mut wval as *mut u64 as *mut c_void, 8);
    libc::close(child_wait_fd);

    // At this point we can completely drop root uid, but retain the required
    // permitted caps. This allows full setup as the user uid (e.g. fuse).
    switch_to_user_with_privs(st);

    if st.opt_unshare_net {
        loopback_setup(); // Will exit if unsuccessful
    }

    ns_uid = st.opt_sandbox_uid;
    ns_gid = st.opt_sandbox_gid;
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

    let old_umask: libc::mode_t = libc::umask(0);

    // Need to do this before the chroot, but after we're the real uid
    resolve_symlinks_in_ops(st);

    // Mark everything as slave, so that we still receive mounts from the real
    // root, but don't propagate mounts to the real root.
    if let Err(e) = mount_change(
        c"/",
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
        cstr(base_path),
        c"tmpfs",
        MountFlags::NODEV | MountFlags::NOSUID,
        None::<&CStr>,
    ) {
        set_errno_from(e);
        die_with_mount_error("Failed to mount tmpfs");
    }

    let old_cwd: *mut c_char = get_current_dir_name();

    // Chdir to the new root tmpfs mount.
    if let Err(e) = rustix::process::chdir(cstr(base_path)) {
        set_errno_from(e);
        die_with_error("chdir base_path");
    }

    // Create $base_path/newroot and $base_path/oldroot.
    if let Err(e) = mkdir(c"newroot", Mode::from_bits_retain(0o755)) {
        set_errno_from(e);
        die_with_error("Creating newroot failed");
    }

    // Left on libc: this bind carries MS_SILENT | MS_MGC_VAL alongside
    // MS_BIND | MS_REC. rustix's mount_bind_recursive() hardcodes exactly
    // MS_BIND | MS_REC and offers no way to add the extra bits, and the generic
    // rustix::mount::mount() cannot express the NULL filesystemtype a bind uses.
    // Keeping it on libc preserves the exact flag word.
    if libc::mount(
        c"newroot".as_ptr(),
        c"newroot".as_ptr(),
        ptr::null(),
        libc::MS_SILENT | libc::MS_MGC_VAL | libc::MS_BIND | libc::MS_REC,
        ptr::null(),
    ) < 0
    {
        die_with_mount_error("setting up newroot bind");
    }

    if let Err(e) = mkdir(c"oldroot", Mode::from_bits_retain(0o755)) {
        set_errno_from(e);
        die_with_error("Creating oldroot failed");
    }

    i = 0;
    while i < st.opt_tmp_overlay_count {
        let dirname = xasprintf(&format!("tmp-overlay-upper-{i}"));
        if let Err(e) = mkdir(dirname.as_c_str(), Mode::from_bits_retain(0o755)) {
            set_errno_from(e);
            die_with_error("Creating --tmp-overlay upperdir failed");
        }
        let dirname = xasprintf(&format!("tmp-overlay-work-{i}"));
        if let Err(e) = mkdir(dirname.as_c_str(), Mode::from_bits_retain(0o755)) {
            set_errno_from(e);
            die_with_error("Creating --tmp-overlay workdir failed");
        }
        i += 1;
    }

    if pivot_root(cstr(base_path), c"oldroot") != 0 {
        die_with_error("pivot_root");
    }

    if let Err(e) = rustix::process::chdir(c"/") {
        set_errno_from(e);
        die_with_error("chdir / (base path)");
    }

    let unshare_pid = st.opt_unshare_pid;
    setup_newroot(st, unshare_pid);

    close_ops_fd(st);

    // The old root better be rprivate or we send unmount events to the parent.
    // This is a propagation change (MS_PRIVATE), for which the kernel ignores
    // the source argument, so rustix's mount_change() (which passes NULL source)
    // is exactly equivalent; the SILENT | REC | PRIVATE flag word is preserved.
    if let Err(e) = mount_change(
        c"oldroot",
        MountPropagationFlags::SILENT | MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    ) {
        set_errno_from(e);
        die_with_mount_error("Failed to make old root rprivate");
    }

    if let Err(e) = unmount(c"oldroot", UnmountFlags::DETACH) {
        set_errno_from(e);
        die_with_error("unmount old root");
    }

    // Second pivot: make /newroot the real root and get rid of /oldroot.
    {
        let oldrootfd = tfr_int(|| libc::open(c"/".as_ptr(), libc::O_DIRECTORY | libc::O_RDONLY));
        if oldrootfd < 0 {
            die_with_error("can't open /");
        }
        if let Err(e) = rustix::process::chdir(c"/newroot") {
            set_errno_from(e);
            die_with_error("chdir /newroot");
        }
        // put_old may be the same directory as new_root; the kernel only checks
        // that old_root is accessible from new_root.
        if pivot_root(c".", c".") != 0 {
            die_with_error("pivot_root(/newroot)");
        }
        if let Err(e) = rustix::process::fchdir(BorrowedFd::borrow_raw(oldrootfd)) {
            set_errno_from(e);
            die_with_error("fchdir to oldroot");
        }
        if let Err(e) = unmount(c".", UnmountFlags::DETACH) {
            set_errno_from(e);
            die_with_error("umount old root");
        }
        if let Err(e) = rustix::process::chdir(c"/") {
            set_errno_from(e);
            die_with_error("chdir /");
        }
        libc::close(oldrootfd);
    }

    if st.opt_userns2_fd != -1 {
        if let Err(e) = move_into_link_name_space(
            BorrowedFd::borrow_raw(st.opt_userns2_fd),
            Some(LinkNameSpaceType::User),
        ) {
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
            let sysctl_fd = tfr_int(|| {
                libc::openat(
                    st.proc_fd,
                    c"sys/user/max_user_namespaces".as_ptr(),
                    libc::O_WRONLY,
                )
            });

            if sysctl_fd < 0 {
                die_with_error("cannot open /proc/sys/user/max_user_namespaces");
            }

            if write_to_fd(sysctl_fd, b"1") < 0 {
                die_with_error("sysctl user.max_user_namespaces = 1");
            }
            libc::close(sysctl_fd);
        }

        if let Err(e) = unshare_unsafe(UnshareFlags::NEWUSER) {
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
        if unshare_unsafe(UnshareFlags::NEWUSER).is_ok() {
            die("creation of new user namespaces was not disabled as requested");
        }
    }

    // All privileged ops are done now, so drop caps we don't need
    drop_privs(st, true);

    if st.opt_block_fd != -1 {
        let mut b = [0u8; 1];
        let _ = tfr_ssize(|| libc::read(st.opt_block_fd, b.as_mut_ptr() as *mut c_void, 1));
        libc::close(st.opt_block_fd);
    }

    if st.opt_seccomp_fd != -1 {
        assert!(st.seccomp_programs.is_empty());
        // takes ownership of fd
        let mut fd = st.opt_seccomp_fd;
        seccomp_program_new(st, &mut fd);
        st.opt_seccomp_fd = fd;
    }

    libc::umask(old_umask);

    new_cwd = c"/".as_ptr();
    if !st.opt_chdir_path.is_null() {
        if let Err(e) = rustix::process::chdir(cstr(st.opt_chdir_path)) {
            set_errno_from(e);
            die_with_error(&format!(
                "Can't chdir to {}",
                cstr(st.opt_chdir_path).to_string_lossy()
            ));
        }
        new_cwd = st.opt_chdir_path;
    } else if !old_cwd.is_null() && rustix::process::chdir(cstr(old_cwd)).is_ok() {
        // If the old cwd is mapped in the sandbox, go there
        new_cwd = old_cwd;
    } else {
        // If the old cwd is not mapped, go to home
        let home = libc::getenv(c"HOME".as_ptr());
        if !home.is_null() && rustix::process::chdir(cstr(home)).is_ok() {
            new_cwd = home;
        }
    }
    utils::xsetenv(c"PWD", cstr(new_cwd), 1);
    if !old_cwd.is_null() {
        libc::free(old_cwd as *mut c_void);
    }

    if st.opt_new_session && libc::setsid() == -1 {
        die_with_error("setsid");
    }

    if utils::label_exec(opt_exec_label_opt(st)) == -1 {
        die_with_error(&format!("label_exec {}", cstr(*argv).to_string_lossy()));
    }

    if !st.opt_as_pid_1 && (st.opt_unshare_pid || !st.lock_files.is_empty() || st.opt_sync_fd != -1)
    {
        // We have to have a pid 1 in the pid namespace to reap zombies, or
        // to own sync_fd / lock_files.
        let pid1 = libc::fork();
        if pid1 == -1 {
            die_with_error("Can't fork for pid 1");
        }

        if pid1 != 0 {
            drop_all_caps(st, false);

            // Close fds in pid 1, except stdio and optionally event_fd and
            // st.opt_sync_fd.
            let mut dont_close: [c_int; 3] = [-1, -1, -1];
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
            let mut cb = |fd: c_int| -> c_int {
                close_extra_fds(dont_close.as_mut_ptr() as *mut c_void, fd)
            };
            utils::fdwalk(st.proc_fd, &mut cb);

            return do_init(st, event_fd, pid1);
        }
    }

    if st.proc_fd != -1 {
        libc::close(st.proc_fd);
    }

    // If we are using --as-pid-1 leak the sync fd into the sandbox.
    if !st.opt_as_pid_1 && st.opt_sync_fd != -1 {
        libc::close(st.opt_sync_fd);
    }

    // We want sigchild in the child
    unblock_sigchild();

    // Optionally bind our lifecycle
    handle_die_with_parent(st);

    set_ambient_capabilities(st);

    // Should be the last thing before execve() so filters don't need to handle
    // anything above.
    seccomp_programs_apply(st);

    if setup_finished_pipe[1] != -1 {
        let data: u8 = 0;
        let _res = write_to_fd(setup_finished_pipe[1], std::slice::from_ref(&data));
    }

    let exec_path: *const c_char = *argv;
    if !st.opt_argv0.is_null() {
        *argv = st.opt_argv0;
    }

    if libc::execvp(exec_path, argv as *const *const c_char) == -1 {
        if setup_finished_pipe[1] != -1 {
            let saved_errno = errno();
            let data: u8 = 0;
            let _res = write_to_fd(setup_finished_pipe[1], std::slice::from_ref(&data));
            set_errno(saved_errno);
        }
        die_with_error(&format!("execvp {}", cstr(exec_path).to_string_lossy()));
    }

    0
}

fn main() {
    // Build a C-style argv (leaked so the pointers stay valid for the process
    // lifetime, mirroring the way argv is handed to a C main()).
    let args: Vec<CString> = std::env::args_os()
        .map(|a| CString::new(a.as_bytes()).unwrap())
        .collect();
    let mut ptrs: Vec<*const c_char> = args.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(ptr::null());
    let argc = args.len() as c_int;
    let argv = ptrs.as_mut_ptr();
    mem::forget(args);
    mem::forget(ptrs);

    let code = unsafe { bwrap_main(argc, argv) };
    process::exit(code);
}
