// The process lifecycle: signal and fd plumbing, the monitor and pid-1 loops,
// the overflow/namespace id helpers, and the phases of `run` — from argument
// parsing through the clone, the namespace setup, and the final exec.

use crate::{network, utils};
use network::loopback_setup;
use utils::{
    create_pid_socketpair, cstr_to_path, die, die_with_error, die_with_mount_error,
    fork_intermediate_child, load_file_at, path_to_cstring, pivot_root, raw_clone,
    read_pid_from_socket, send_pid_on_socket, write_to_fd, xasprintf,
};

use std::ffi::{c_char, c_int, c_short, c_void, CStr, CString};
use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::ptr;

use rustix::fs::{mkdir, stat, statat, AtFlags, Mode};
use rustix::io::Errno;
use rustix::mount::{
    mount, mount_change, unmount, MountFlags, MountPropagationFlags, UnmountFlags,
};
use rustix::thread::{move_into_link_name_space, unshare_unsafe, LinkNameSpaceType, UnshareFlags};

use super::args::{c_strtol, parse_args, print_version_and_exit, usage};
use super::caps::{
    acquire_privs, drop_all_caps, drop_cap_bounding_set, drop_privs, set_ambient_capabilities,
    switch_to_user_with_privs, write_uid_gid_map,
};
use super::mount::{close_ops_fd, opt_exec_label_opt, resolve_symlinks_in_ops, setup_newroot};
use super::seccomp::{seccomp_program_new, seccomp_programs_apply};
use super::state::State;
use super::{tfr_int, tfr_ssize, EXIT_FAILURE};

// If --die-with-parent was specified, use PDEATHSIG to ensure SIGKILL is sent
// to the current process when our parent dies.
fn handle_die_with_parent(st: &State) {
    // SAFETY: prctl(PR_SET_PDEATHSIG) takes no pointers; it only arms a signal
    // for the calling process.
    if st.opt_die_with_parent
        && unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0
    {
        die_with_error("prctl", io::Error::last_os_error());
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
            die_with_error("sigprocmask", io::Error::last_os_error());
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
            die_with_error("sigprocmask", io::Error::last_os_error());
        }
    }
}

// Closes all fd:s except 0,1,2 and the passed in array of extra fds. This is
// the one place that inherently deals in descriptor *numbers*: it is handed
// every fd of the process by fdwalk(), most of which nothing here owns, so it
// stays on `RawFd`.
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

// `fd` is one of the descriptors named on the command line (--info-fd,
// --json-status-fd), which stay `RawFd`; it is only borrowed for the write.
fn dump_info(fd: RawFd, output: &CStr, exit_on_error: bool) {
    let bytes = output.to_bytes();
    // SAFETY: the caller keeps the descriptor open across the call and the
    // borrow does not escape it.
    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    if let Err(e) = write_to_fd(fd, bytes) {
        if exit_on_error {
            die_with_error("Write to info_fd", e);
        }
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
    if s == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EAGAIN) {
            die_with_error("read eventfd", err);
        }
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
    // The walk closes descriptors *by number*, including ones `State` still
    // owns here (the /proc handle, any --bind-fd / --file fds). Hand their
    // numbers over to it first, so that dropping `State` later cannot close
    // them a second time.
    let proc_fd = st.release_owned_fds();
    let mut cb = |fd: RawFd| close_extra_fds(&dont_close, fd);
    // SAFETY: `proc_fd` is the number just released; it is still open (this
    // walk is what closes it) and the borrow does not escape the call.
    utils::fdwalk(BorrowedFd::borrow_raw(proc_fd), &mut cb);

    libc::sigemptyset(&mut mask);
    libc::sigaddset(&mut mask, libc::SIGCHLD);

    let signal_fd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
    if signal_fd == -1 {
        die_with_error("Can't create signalfd", io::Error::last_os_error());
    }
    // SAFETY: signalfd() just handed us this descriptor, and it is created
    // after the mass close above, so nothing else can be closing it by number.
    let signal_fd = OwnedFd::from_raw_fd(signal_fd);

    let num_fds = if event_fd != -1 { 2 } else { 1 };
    fds[0].fd = signal_fd.as_raw_fd();
    fds[0].events = libc::POLLIN;
    if event_fd != -1 {
        fds[1].fd = event_fd;
        fds[1].events = libc::POLLIN;
    }

    loop {
        fds[0].revents = 0;
        fds[1].revents = 0;
        let res = libc::poll(fds.as_mut_ptr(), num_fds as libc::nfds_t, -1);
        if res == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                die_with_error("poll", err);
            }
        }

        // Always read from the eventfd first, if pid 2 died then pid 1 often
        // dies too, and we could race, reporting that first and we'd lose the
        // real exit status.
        if event_fd != -1 {
            let s = libc::read(event_fd, &mut val as *mut u64 as *mut c_void, 8);
            if s == -1 {
                let err = io::Error::last_os_error();
                if !matches!(err.raw_os_error(), Some(libc::EINTR) | Some(libc::EAGAIN)) {
                    die_with_error("read eventfd", err);
                }
            } else if s == 8 {
                exitc = val as i32 - 1;
                report_child_exit_status(st, exitc, setup_finished_fd);
                return exitc;
            }
        }

        // We need to read the signal_fd, or it will keep polling as read,
        // however we ignore the details as we get them from waitpid below.
        let s = libc::read(
            signal_fd.as_raw_fd(),
            &mut fdsi as *mut libc::signalfd_siginfo as *mut c_void,
            mem::size_of::<libc::signalfd_siginfo>(),
        );
        if s == -1 {
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::EINTR) | Some(libc::EAGAIN)) {
                die_with_error("read signalfd", err);
            }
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
            die_with_error(
                &format!(
                    "Unable to open lock file {}",
                    st.lock_files[k].path.display()
                ),
                io::Error::last_os_error(),
            );
        }
        // SAFETY: open() just handed us this descriptor, so we own it; the
        // lock file below keeps it (and therefore the lock) until this
        // function drops it.
        let fd = OwnedFd::from_raw_fd(fd);

        let l = libc::flock {
            l_type: libc::F_RDLCK as c_short,
            l_whence: libc::SEEK_SET as c_short,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };

        if tfr_int(|| libc::fcntl(fd.as_raw_fd(), libc::F_SETLK, &l)) < 0 {
            die_with_error(
                &format!("Unable to lock file {}", st.lock_files[k].path.display()),
                io::Error::last_os_error(),
            );
        }

        // Keep fd open to hang on to lock
        st.lock_files[k].fd = Some(fd);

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

        if child == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                if err.raw_os_error() != Some(libc::ECHILD) {
                    die_with_error("init wait()", err);
                }
                break;
            }
        }
    }

    // Close FDs (dropping each descriptor closes it).
    let mut k = 0;
    while k < st.lock_files.len() {
        st.lock_files[k].fd = None;
        k += 1;
    }

    initial_exit_status
}

fn read_overflowids(st: &mut State) {
    let uid_data = load_file_at(rustix::fs::CWD, Path::new("/proc/sys/kernel/overflowuid"))
        .unwrap_or_else(|e| die_with_error("Can't read /proc/sys/kernel/overflowuid", e));

    // As C's strtol(): the numeric prefix, ignoring the trailing newline, and 0
    // for anything unparseable (which the check below rejects).
    st.overflow_uid = c_strtol(&uid_data, 10).0 as libc::uid_t;
    if st.overflow_uid == 0 {
        die("Can't parse /proc/sys/kernel/overflowuid");
    }

    let gid_data = load_file_at(rustix::fs::CWD, Path::new("/proc/sys/kernel/overflowgid"))
        .unwrap_or_else(|e| die_with_error("Can't read /proc/sys/kernel/overflowgid", e));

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
    let ns_fd =
        tfr_int(|| unsafe { libc::openat(st.proc_fd().as_raw_fd(), dir_c.as_ptr(), libc::O_PATH) });

    if ns_fd < 0 {
        die_with_error(
            &format!("open /proc/{}/ns failed", dir.display()),
            io::Error::last_os_error(),
        );
    }
    // SAFETY: openat() just handed us this descriptor, so we own it; it is
    // closed by dropping it at the end of this function.
    let ns_fd = unsafe { OwnedFd::from_raw_fd(ns_fd) };

    for idx in 0..st.ns_infos.len() {
        // if we don't unshare this ns, ignore it
        if st.ns_do_unshare(idx) == Some(false) {
            continue;
        }

        let name = st.ns_infos[idx].name;
        let stat_buf = statat(ns_fd.as_fd(), name, AtFlags::empty());

        // if we can't get the information, ignore it
        let stat_buf = match stat_buf {
            Ok(s) => s,
            Err(_) => continue,
        };

        st.ns_infos[idx].id = stat_buf.st_ino;
    }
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
        die_with_error(
            "prctl(PR_SET_NO_NEW_PRIVS) failed",
            io::Error::last_os_error(),
        );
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
                rustix::fs::CWD,
                Path::new("/sys/module/user_namespace/parameters/enable"),
            );
            if let Ok(enable) = enable {
                if enable.first() == Some(&b'N') {
                    disabled = true;
                }
            }
        }

        // Check for max_user_namespaces
        if stat(Path::new("/proc/sys/user/max_user_namespaces")).is_ok() {
            let max_user_ns = load_file_at(
                rustix::fs::CWD,
                Path::new("/proc/sys/user/max_user_namespaces"),
            );
            if let Ok(max_user_ns) = max_user_ns {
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
    let proc_fd = tfr_int(|| unsafe { libc::open(c"/proc".as_ptr(), libc::O_PATH) });
    if proc_fd == -1 {
        die_with_error("Can't open /proc", io::Error::last_os_error());
    }
    // SAFETY: open() just handed us this descriptor, so `State` owns it from
    // here on; it is closed before the exec (or handed to the mass close in
    // the monitor / pid 1 processes, see State::release_owned_fds()).
    st.proc_fd = Some(unsafe { OwnedFd::from_raw_fd(proc_fd) });
}

/// The eventfd used to hand the sandbox's exit status back from `do_init`;
/// -1 when we are not running our own init.
///
/// Deliberately a `RawFd`: it is created before the clone and then lives in
/// both processes at once, where each side names it *by number* in its
/// close_extra_fds() exemption list, and no side ever closes it (the monitor
/// exits with it open; in the sandbox it is closed by O_CLOEXEC at the exec).
/// There is no single owner for a `Drop` to belong to.
fn create_event_fd(st: &State) -> RawFd {
    let mut event_fd: RawFd = -1;

    if st.opt_unshare_pid && !st.opt_as_pid_1 {
        // SAFETY: eventfd() takes no pointers.
        event_fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if event_fd == -1 {
            die_with_error("eventfd()", io::Error::last_os_error());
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
                die_with_error("stat on /proc/self/ns/cgroup failed", e);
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
fn create_sync_fds(st: &State) -> (OwnedFd, [RawFd; 2]) {
    let mut setup_finished_pipe: [RawFd; 2] = [-1, -1];

    // SAFETY: eventfd() takes no pointers.
    let child_wait_fd: RawFd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    if child_wait_fd == -1 {
        die_with_error("eventfd()", io::Error::last_os_error());
    }
    // SAFETY: eventfd() just handed us this descriptor. Each side of the clone
    // below owns its own copy and closes it explicitly once the handshake is
    // done, so it is safe to own here.
    let child_wait_fd = unsafe { OwnedFd::from_raw_fd(child_wait_fd) };

    // Track whether pre-exec setup finished if we're reporting process exit.
    //
    // Both ends stay raw. The write end has to survive all the way into
    // execvp() (it is what tells the monitor that setup got that far), and the
    // read end is closed either by report_child_exit_status() -- but only on
    // the path where it read a byte -- or by the monitor's close-by-number
    // walk. Neither lifetime is one an `OwnedFd` could express.
    if st.opt_json_status_fd != -1 {
        match rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC) {
            Ok((r, w)) => {
                setup_finished_pipe[0] = r.into_raw_fd();
                setup_finished_pipe[1] = w.into_raw_fd();
            }
            Err(e) => die_with_error("pipe2()", e),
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
            die_with_error("Joining specified user namespace failed", e);
        }
    }
}

/// The socketpair used to pass the real pid down through the intermediate pids
/// created for --pidns; both ends are -1 without --pidns.
fn prepare_intermediate_pids(st: &State) -> Option<(OwnedFd, OwnedFd)> {
    // Set up code to pass the real pid down through intermediate pids.
    if st.opt_pidns_fd == -1 {
        return None;
    }

    // Mark us as a subreaper, so we can get exit status from grandchildren.
    // SAFETY: PR_SET_CHILD_SUBREAPER takes no pointers.
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };

    // Both ends are created before the clone, so each side gets its own copy
    // and closes it (by dropping it) as soon as the handshake is done.
    Some(create_pid_socketpair())
}

/// The clone(2) that creates the sandbox process. Returns in both processes:
/// the child pid in the parent, 0 in the sandbox.
fn clone_sandbox_process(st: &State, clone_flags: c_int) -> libc::pid_t {
    // SAFETY: a clone() with a NULL child stack, i.e. a fork(): the child
    // returns from it on its own stack. Both branches are handled below.
    let pid_raw = unsafe { raw_clone(clone_flags as libc::c_ulong, ptr::null_mut()) };
    if pid_raw == -1 {
        let err = io::Error::last_os_error();
        if st.opt_unshare_user {
            if err.raw_os_error() == Some(libc::EINVAL) {
                die("Creating new namespace failed, likely because the kernel does not support user namespaces.");
            } else if err.raw_os_error() == Some(libc::EPERM) {
                die("No permissions to create a new namespace, likely because the kernel does not allow non-privileged user namespaces. On e.g. debian this can be enabled with 'sysctl kernel.unprivileged_userns_clone=1'.");
            }
        }

        if err.raw_os_error() == Some(libc::ENOSPC) {
            die("Creating new namespace failed: nesting depth or /proc/sys/user/max_*_namespaces exceeded (ENOSPC)");
        }

        die_with_error("Creating new namespace failed", err);
    }

    pid_raw
}

/// The parent side of the clone: outside the sandbox, privileged (initially).
/// It reads the namespace ids, drops its privileges, reports the child pid,
/// releases the child, and monitors it to completion.
fn run_monitor_parent(
    st: &mut State,
    pid: libc::pid_t,
    intermediate_pids_sockets: Option<(OwnedFd, OwnedFd)>,
    child_wait_fd: OwnedFd,
    event_fd: RawFd,
    setup_finished_pipe: &[RawFd; 2],
) -> i32 {
    let mut pid = pid;

    if let Some((sock0, sock1)) = intermediate_pids_sockets {
        // This process owns its copy of both ends; dropping one closes it,
        // in the same order as the C closes.
        drop(sock1);
        pid = read_pid_from_socket(sock0.as_fd());
        drop(sock0);
    }

    // Discover namespace ids before we drop privileges
    namespace_ids_read(st, pid);

    if st.opt_userns2_fd != -1 {
        // SAFETY: opt_userns2_fd was handed to us by --userns2 and stays open.
        let userns2_fd = unsafe { BorrowedFd::borrow_raw(st.opt_userns2_fd) };
        if let Err(e) = move_into_link_name_space(userns2_fd, Some(LinkNameSpaceType::User)) {
            die_with_error("Setting userns2 failed", e);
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
    // SAFETY: the eventfd write reads 8 bytes out of `val`.
    unsafe {
        let _res = tfr_int(|| {
            libc::write(
                child_wait_fd.as_raw_fd(),
                &val as *const u64 as *const c_void,
                8,
            ) as c_int
        });
    }
    // Closes it, before the mass close in monitor_child() runs.
    drop(child_wait_fd);

    // SAFETY: this is the monitor process; the descriptors handed over are
    // ours and are not touched again (we return its status directly).
    unsafe { monitor_child(st, event_fd, pid, setup_finished_pipe[0]) }
}

/// --pidns: join the passed-in pid namespace and fork the intermediate children
/// needed to actually land in it, then message the real pid to the monitor.
fn join_pidns_and_fork(st: &State, intermediate_pids_sockets: Option<(OwnedFd, OwnedFd)>) {
    if st.opt_pidns_fd != -1 {
        // SAFETY: opt_pidns_fd was handed to us by --pidns and stays open.
        let pidns_fd = unsafe { BorrowedFd::borrow_raw(st.opt_pidns_fd) };
        if let Err(e) = move_into_link_name_space(pidns_fd, Some(LinkNameSpaceType::ProcessID)) {
            die_with_error("Setting pidns failed", e);
        }

        // fork to get the passed in pid ns
        fork_intermediate_child();

        // We might both have --pidns *and* --unshare-pid.
        if st.opt_unshare_pid {
            // SAFETY: unsharing the pid ns only affects children forked after
            // this point, and one is forked right below.
            if let Err(e) = unsafe { unshare_unsafe(UnshareFlags::NEWPID) } {
                die_with_error("unshare pid ns", e);
            }

            // fork to get the new pid ns
            fork_intermediate_child();
        }

        // Message the actual pid to the monitor. This process owns its copy of
        // both ends; dropping one closes it, in the same order as the C
        // closes. (The pair exists exactly when --pidns was given.)
        if let Some((sock0, sock1)) = intermediate_pids_sockets {
            drop(sock0);
            send_pid_on_socket(sock1.as_fd());
            drop(sock1);
        }
    }
}

/// The sandbox side, straight after the clone: wait for the parent to init the
/// uid/gid maps and drop caps, then drop to the user uid keeping the permitted
/// caps, so that the rest of the setup runs as the user (e.g. fuse).
fn sandbox_wait_and_switch_user(st: &State, child_wait_fd: OwnedFd) {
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
    // SAFETY: the eventfd read lands in the 8 bytes of `wval`.
    unsafe {
        let _res = libc::read(
            child_wait_fd.as_raw_fd(),
            &mut wval as *mut u64 as *mut c_void,
            8,
        );
    }
    // Closes it, as the C did right after the read.
    drop(child_wait_fd);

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
        die_with_mount_error("Failed to make / slave", e);
    }

    // Create a tmpfs which we will use as / in the namespace
    if let Err(e) = mount(
        c"tmpfs",
        base_path,
        c"tmpfs",
        MountFlags::NODEV | MountFlags::NOSUID,
        None::<&CStr>,
    ) {
        die_with_mount_error("Failed to mount tmpfs", e);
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
        die_with_error("chdir base_path", e);
    }

    // Create $base_path/newroot and $base_path/oldroot.
    if let Err(e) = mkdir(Path::new("newroot"), Mode::from_bits_retain(0o755)) {
        die_with_error("Creating newroot failed", e);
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
        die_with_mount_error("setting up newroot bind", io::Error::last_os_error());
    }

    if let Err(e) = mkdir(Path::new("oldroot"), Mode::from_bits_retain(0o755)) {
        die_with_error("Creating oldroot failed", e);
    }

    let mut i: usize = 0;
    while i < st.opt_tmp_overlay_count {
        let dirname = PathBuf::from(format!("tmp-overlay-upper-{i}"));
        if let Err(e) = mkdir(&dirname, Mode::from_bits_retain(0o755)) {
            die_with_error("Creating --tmp-overlay upperdir failed", e);
        }
        let dirname = PathBuf::from(format!("tmp-overlay-work-{i}"));
        if let Err(e) = mkdir(&dirname, Mode::from_bits_retain(0o755)) {
            die_with_error("Creating --tmp-overlay workdir failed", e);
        }
        i += 1;
    }

    // SAFETY: both paths are NUL-terminated and name directories that exist.
    if unsafe { pivot_root(base_path, Path::new("oldroot")) } != 0 {
        die_with_error("pivot_root", io::Error::last_os_error());
    }

    if let Err(e) = rustix::process::chdir(Path::new("/")) {
        die_with_error("chdir / (base path)", e);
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
        die_with_mount_error("Failed to make old root rprivate", e);
    }

    if let Err(e) = unmount(Path::new("oldroot"), UnmountFlags::DETACH) {
        die_with_error("unmount old root", e);
    }

    // Second pivot: make /newroot the real root and get rid of /oldroot.
    {
        // SAFETY: the path is a NUL-terminated literal.
        let oldrootfd =
            tfr_int(|| unsafe { libc::open(c"/".as_ptr(), libc::O_DIRECTORY | libc::O_RDONLY) });
        if oldrootfd < 0 {
            die_with_error("can't open /", io::Error::last_os_error());
        }
        // SAFETY: open() just handed us this descriptor, so we own it; it is
        // closed by dropping it at the end of this block.
        let oldrootfd = unsafe { OwnedFd::from_raw_fd(oldrootfd) };
        if let Err(e) = rustix::process::chdir(Path::new("/newroot")) {
            die_with_error("chdir /newroot", e);
        }
        // put_old may be the same directory as new_root; the kernel only checks
        // that old_root is accessible from new_root.
        // SAFETY: both paths are NUL-terminated literals.
        if unsafe { pivot_root(Path::new("."), Path::new(".")) } != 0 {
            die_with_error("pivot_root(/newroot)", io::Error::last_os_error());
        }
        if let Err(e) = rustix::process::fchdir(oldrootfd.as_fd()) {
            die_with_error("fchdir to oldroot", e);
        }
        if let Err(e) = unmount(Path::new("."), UnmountFlags::DETACH) {
            die_with_error("umount old root", e);
        }
        if let Err(e) = rustix::process::chdir(Path::new("/")) {
            die_with_error("chdir /", e);
        }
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
            die_with_error("Setting userns2 failed", e);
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
                    st.proc_fd().as_raw_fd(),
                    c"sys/user/max_user_namespaces".as_ptr(),
                    libc::O_WRONLY,
                )
            });

            if sysctl_fd < 0 {
                die_with_error(
                    "cannot open /proc/sys/user/max_user_namespaces",
                    io::Error::last_os_error(),
                );
            }
            // SAFETY: openat() just handed us this descriptor, so we own it;
            // it is closed by dropping it below.
            let sysctl_fd = unsafe { OwnedFd::from_raw_fd(sysctl_fd) };

            write_to_fd(sysctl_fd.as_fd(), b"1")
                .unwrap_or_else(|e| die_with_error("sysctl user.max_user_namespaces = 1", e));
            drop(sysctl_fd);
        }

        // SAFETY: this is the sandbox process, which does its remaining setup
        // inside the new user namespace by design.
        if let Err(e) = unsafe { unshare_unsafe(UnshareFlags::NEWUSER) } {
            die_with_error("unshare user ns", e);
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
        // seccomp_program_new() takes ownership of the fd: it reads it to EOF
        // and closes it. The -1 goes back into `State` first, so the option
        // field cannot name a descriptor we no longer have.
        // SAFETY: --seccomp named this descriptor for us to consume, and
        // nothing else in this process refers to it afterwards.
        let fd = unsafe { OwnedFd::from_raw_fd(st.opt_seccomp_fd) };
        st.opt_seccomp_fd = -1;
        seccomp_program_new(st, fd);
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
            die_with_error(&format!("Can't chdir to {}", chdir_path.display()), e);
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
        die_with_error("setsid", io::Error::last_os_error());
    }

    if !utils::label_exec(opt_exec_label_opt(st)) {
        die_with_error(
            &format!("label_exec {}", cmd[0].to_string_lossy()),
            io::Error::last_os_error(),
        );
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
            die_with_error("Can't fork for pid 1", io::Error::last_os_error());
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
            // As in monitor_child(): the walk closes descriptors by number,
            // so release the ones `State` still owns before it runs.
            let proc_fd = st.release_owned_fds();
            // SAFETY: this is the pid-1 process; every descriptor it closes
            // is a copy it owns and does not use again. `proc_fd` is the
            // number just released, still open until the walk closes it.
            let mut cb = |fd: RawFd| unsafe { close_extra_fds(&dont_close, fd) };
            utils::fdwalk(unsafe { BorrowedFd::borrow_raw(proc_fd) }, &mut cb);

            // SAFETY: we are pid 1 of the sandbox's pid namespace here, and
            // event_fd is ours (we return its result directly).
            return Some(unsafe { do_init(st, event_fd, pid1) });
        }
    }

    None
}

/// The tail of the sandbox setup: close what must not leak, apply the seccomp
/// filters, and exec the command. Only returns if execvp() somehow does.
fn exec_sandbox_command(st: &mut State, cmd: &[CString], setup_finished_pipe: &[RawFd; 2]) -> i32 {
    // Dropping our /proc handle closes it.
    st.proc_fd = None;

    // If we are using --as-pid-1 leak the sync fd into the sandbox. Otherwise
    // close it here: --sync-fd is a descriptor the caller passed by number, so
    // it is not ours to own, only to close at exactly this point.
    // SAFETY: the descriptor is not used again in this process.
    unsafe {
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
        // SAFETY: the write end is open until the exec replaces us; the borrow
        // does not escape the call.
        let fd = unsafe { BorrowedFd::borrow_raw(setup_finished_pipe[1]) };
        let _res = write_to_fd(fd, std::slice::from_ref(&data));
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
        // Captured before the write below, which would clobber errno.
        let err = io::Error::last_os_error();
        if setup_finished_pipe[1] != -1 {
            let data: u8 = 0;
            // SAFETY: as above; execvp() failed, so the fd is still open.
            let fd = unsafe { BorrowedFd::borrow_raw(setup_finished_pipe[1]) };
            let _res = write_to_fd(fd, std::slice::from_ref(&data));
        }
        die_with_error(&format!("execvp {}", cmd[0].to_string_lossy()), err);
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

    let intermediate_pids_sockets = prepare_intermediate_pids(st);

    let pid = clone_sandbox_process(st, clone_flags);

    // In C, ns_uid/ns_gid are assigned here and again in the child branch
    // below; the assignment here is dead in the parent branch (which returns
    // via monitor_child) so the binding is deferred to the child branch.
    if pid != 0 {
        // Parent, outside sandbox, privileged (initially)
        return run_monitor_parent(
            st,
            pid,
            intermediate_pids_sockets,
            child_wait_fd,
            event_fd,
            &setup_finished_pipe,
        );
    }

    join_pidns_and_fork(st, intermediate_pids_sockets);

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
