// The process lifecycle: signal and fd plumbing, the monitor and pid-1 loops,
// the overflow/namespace id helpers, and the phases of `run` — from argument
// parsing through the clone, the namespace setup, and the final exec.

use crate::error::{Error, Result as SetupResult};
use crate::{network, utils};
use network::loopback_setup;
use utils::{
    create_pid_socketpair, cstr_to_path, die, die_with_error, die_with_mount_error,
    fork_intermediate_child, load_file_at, pivot_root, raw_clone, read_pid_from_socket,
    send_pid_on_socket, write_to_fd,
};

use std::ffi::{CStr, CString, OsStr, OsString, c_char, c_int};
use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use rustix::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, fcntl_lock, mkdir, open, openat, stat, statat,
};
use rustix::io::{Errno, retry_on_intr};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_change, unmount,
};
use rustix::process::{WaitOptions, WaitStatus, umask, wait};
use rustix::termios::{isatty, ttyname};
use rustix::thread::{LinkNameSpaceType, UnshareFlags, move_into_link_name_space, unshare_unsafe};

use super::EXIT_FAILURE;
use super::args::{c_strtol, parse_args, print_version_and_exit, usage};
use super::caps::{
    acquire_privs, drop_all_caps, drop_cap_bounding_set, drop_privs, set_ambient_capabilities,
    switch_to_user_with_privs, write_uid_gid_map,
};
use super::mount::{close_ops_fd, opt_exec_label_opt, resolve_symlinks_in_ops, setup_newroot};
use super::seccomp::seccomp_programs_apply;
use super::state::State;
use crate::apparmor::{self, Confinement};
use crate::cgroup::{self, Hierarchy, ProcessLimit};
use crate::hardening::{self, Enforcement};
use crate::landlock::{self, FsAccess, NetAccess, Ruleset};
use crate::limits;

/// Arm `PR_SET_PDEATHSIG` for `--die-with-parent`, and close the window in
/// which arming it is too late.
///
/// The signal is delivered when the parent dies *after* the prctl. A parent
/// that exits between the fork and this call is already gone, nothing is
/// pending, and the process it was supposed to take with it runs on -- which
/// for a sandbox means outliving the thing that was meant to bound it.
///
/// So the parent is read before arming and again after. If it changed, the
/// death happened in the window and the signal will never come, so this does
/// what the signal would have done. Checking afterwards is what makes it work:
/// a parent that dies before the second read has already been reparented by
/// then, and one that dies after it has the signal armed.
///
/// This is called from three processes with three different parents -- the
/// launcher's is whoever ran `sandbox`, the sandbox's is the monitor -- so the
/// comparison is against what *this* process saw a moment ago rather than
/// against any recorded pid. An attempt to record one before the fork instead
/// got the relationship wrong for two of the three, and killed every sandbox
/// that asked for the option.
//
// [spec:sandbox:req:lifecycle.die-with-parent-race]
fn handle_die_with_parent(st: &State) {
    if !st.opt_die_with_parent {
        return;
    }

    // SAFETY: prctl(PR_SET_PDEATHSIG) takes no pointers; it only arms a signal
    // for the calling process.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        die_with_error("prctl", io::Error::last_os_error());
    }

    // Against the pid recorded before this process was forked, not against one
    // read a moment ago. A parent that died before any read of getppid() would
    // leave two reads agreeing on the reaper, which is alive and effectively
    // immortal: the signal is armed, the sandbox reports success, and nothing
    // will ever fire it. A recorded pid cannot go stale that way.
    //
    // SAFETY: getppid() takes no arguments and cannot fail.
    if unsafe { libc::getppid() } != st.expected_parent {
        // Not `die`: this is not a failure to report but the requested
        // behaviour arriving by another route, and a diagnostic would only
        // puzzle a caller who asked for exactly this.
        //
        // SAFETY: _exit takes no pointers and does not return.
        unsafe { libc::_exit(128 + libc::SIGKILL) };
    }
}

fn block_sigchild() -> SetupResult<()> {
    // SAFETY: all pointers below are to locals of the right type; the zeroed
    // sigset_t is immediately initialised by sigemptyset().
    unsafe {
        let mut mask: libc::sigset_t = mem::zeroed();

        libc::sigemptyset(&raw mut mask);
        libc::sigaddset(&raw mut mask, libc::SIGCHLD);

        if libc::sigprocmask(libc::SIG_BLOCK, &raw const mask, ptr::null_mut()) == -1 {
            return Err(Error::with_source(
                "sigprocmask",
                io::Error::last_os_error(),
            ));
        }
    }

    // Reap any outstanding zombies that we may have inherited. `wait` is
    // waitpid(-1, ...), and the C loop ran while it reported a reaped child
    // (a 0 return, i.e. `Ok(None)` here, and an error both ended it).
    //
    // This is process-global and destructive: it consumes the exit status of
    // *every* zombie the process has, not just ones this sandbox created. That
    // is right for a binary, which owns its process and inherits zombies only
    // from whatever it replaced -- but it is why the sandbox cannot be built
    // inside a caller's process, where it would silently swallow the statuses
    // of children that caller is still waiting on.
    //
    // It is not what makes the reported exit status correct. `monitor_child`
    // matches the pid it is waiting for and ignores every other child, which is
    // what handles foreign children arriving before, during or after the run.
    while matches!(wait(WaitOptions::NOHANG), Ok(Some(_))) {}

    Ok(())
}

fn unblock_sigchild() {
    // SAFETY: as in block_sigchild().
    unsafe {
        let mut mask: libc::sigset_t = mem::zeroed();

        libc::sigemptyset(&raw mut mask);
        libc::sigaddset(&raw mut mask, libc::SIGCHLD);

        if libc::sigprocmask(libc::SIG_UNBLOCK, &raw const mask, ptr::null_mut()) == -1 {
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

    // SAFETY: closing `fd` is precisely what the caller's contract permits.
    unsafe { libc::close(fd) };
}

// The wait(2) status word, as the typed `WaitStatus` the wait helpers return.
// `exit_status()` / `terminating_signal()` are WIFEXITED + WEXITSTATUS and
// WIFSIGNALED + WTERMSIG.
fn propagate_exit_status(status: WaitStatus) -> i32 {
    if let Some(code) = status.exit_status() {
        return code;
    }

    // The process died of a signal, we can't really report that, but we can at
    // least be bash-compatible: 128+n if terminated by signal n.
    if let Some(signal) = status.terminating_signal() {
        return 128 + signal;
    }

    // Weird?
    255
}

// `fd` is one of the descriptors named on the command line (--info-fd,
// --json-status-fd), which stay `RawFd`; it is only borrowed for the write.
fn dump_info(fd: RawFd, output: &str, exit_on_error: bool) {
    let bytes = output.as_bytes();
    // SAFETY: the caller keeps the descriptor open across the call and the
    // borrow does not escape it.
    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    if let Err(e) = write_to_fd(fd, bytes)
        && exit_on_error
    {
        die_with_error("Write to info_fd", e);
    }
}

/// # Safety
///
/// Reads from `setup_finished_fd` and closes both it and `st.opt_status_fd`
/// on the way out; the caller must own those descriptors and not use them
/// afterwards.
unsafe fn report_child_exit_status(st: &mut State, exitc: i32, setup_finished_fd: RawFd) {
    let mut data = [0u8; 2];
    if st.opt_status_fd == -1 || setup_finished_fd == -1 {
        return;
    }

    // SAFETY: the caller keeps this descriptor open across the call, and the
    // borrow does not escape it.
    let fd = unsafe { BorrowedFd::borrow_raw(setup_finished_fd) };
    let s = match retry_on_intr(|| rustix::io::read(fd, &mut data)) {
        Ok(n) => Some(n),
        // A would-block read reported no byte, as the C's -1 did.
        Err(Errno::AGAIN) => None,
        Err(e) => die_with_error("read eventfd", e),
    };
    if s != Some(1) {
        // Is 0 if pipe closed before exec, is 2 if closed after exec.
        return;
    }

    let output = format!("{{ \"exit-code\": {exitc} }}\n");
    dump_info(st.opt_status_fd, &output, false);
    // SAFETY: the caller owns both descriptors and does not use them after this
    // call, as the contract above requires.
    unsafe { libc::close(st.opt_status_fd) };
    st.opt_status_fd = -1;
    unsafe { libc::close(setup_finished_fd) };
}

// This stays around for as long as the initial process in the app does and when
// that exits it exits, propagating the exit status.
/// # Safety
///
/// Must run in the monitor process, after the sandbox has been cloned off: it
/// closes every descriptor that is not `event_fd`, `setup_finished_fd` or
/// `st.opt_status_fd` (see `close_extra_fds`), then takes ownership of those
/// three. The caller must not use any of its descriptors afterwards.
unsafe fn monitor_child(
    st: &mut State,
    event_fd: RawFd,
    child_pid: libc::pid_t,
    setup_finished_fd: RawFd,
) -> i32 {
    // SAFETY: `sigset_t` is a plain bit set, for which all-zero is the empty
    // set `sigemptyset` writes below anyway.
    let mut mask: libc::sigset_t = unsafe { mem::zeroed() };

    let mut dont_close: [RawFd; 6] = [-1, -1, -1, -1, -1, -1];
    let mut j: usize = 0;

    // Close all extra fds in the monitoring process. Any passed in fds have been
    // passed on to the child anyway.
    if event_fd != -1 {
        dont_close[j] = event_fd;
        j += 1;
    }
    if st.opt_status_fd != -1 {
        dont_close[j] = st.opt_status_fd;
        j += 1;
    }
    if setup_finished_fd != -1 {
        dont_close[j] = setup_finished_fd;
        j += 1;
    }
    // The listener and the descriptor its records go to. Closing either would
    // not merely lose the log: with the listener gone every execve in the
    // sandbox fails, because a filter that answers USER_NOTIF with nobody
    // listening denies the call.
    let exec_listener = st.exec_listener.take();
    if let Some(listener) = &exec_listener {
        dont_close[j] = listener.as_raw_fd();
        j += 1;
    }
    if st.opt_log_exec_fd != -1 {
        dont_close[j] = st.opt_log_exec_fd;
        j += 1;
    }
    assert!(j < dont_close.len());
    // The walk closes descriptors *by number*, including ones `State` still
    // owns here (the /proc handle, any bind-from-fd / --file fds). Hand their
    // numbers over to it first, so that dropping `State` later cannot close
    // them a second time.
    let proc_fd = st.release_owned_fds();
    // SAFETY: every descriptor fdwalk() hands over is one this process is done
    // with, which is what `close_extra_fds` requires.
    let mut cb = |fd: RawFd| unsafe { close_extra_fds(&dont_close, fd) };
    // SAFETY: `proc_fd` is the number just released; it is still open (this
    // walk is what closes it) and the borrow does not escape the call.
    utils::fdwalk(unsafe { BorrowedFd::borrow_raw(proc_fd) }, &mut cb);

    // SAFETY: `mask` is a live, correctly-typed `sigset_t` for the whole call.
    unsafe {
        libc::sigemptyset(&raw mut mask);
        libc::sigaddset(&raw mut mask, libc::SIGCHLD);
    }

    // SAFETY: `mask` is initialised above and read only for the duration.
    let signal_fd =
        unsafe { libc::signalfd(-1, &raw const mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
    if signal_fd == -1 {
        die_with_error("Can't create signalfd", io::Error::last_os_error());
    }
    // SAFETY: signalfd() just handed us this descriptor, and it is created
    // after the mass close above, so nothing else can be closing it by number.
    let signal_fd = unsafe { OwnedFd::from_raw_fd(signal_fd) };

    // The C built a two-element pollfd array and passed a length of 1 or 2;
    // here the descriptors are the elements of the slice that is polled. The
    // -1 "no eventfd" sentinel becomes `None`, as it is not a descriptor a
    // `BorrowedFd` may hold.
    let event_fd_borrowed = if event_fd == -1 {
        None
    } else {
        // SAFETY: the caller owns `event_fd` and it is exempt from the mass
        // close above, so it stays open for the rest of this function.
        Some(unsafe { BorrowedFd::borrow_raw(event_fd) })
    };
    let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(3);
    fds.push(PollFd::from_borrowed_fd(signal_fd.as_fd(), PollFlags::IN));
    if let Some(fd) = event_fd_borrowed {
        fds.push(PollFd::from_borrowed_fd(fd, PollFlags::IN));
    }
    let listener_at = exec_listener.as_ref().map(|listener| {
        fds.push(PollFd::from_borrowed_fd(listener.as_fd(), PollFlags::IN));
        fds.len() - 1
    });

    loop {
        // No timeout, as the C's -1. The revents the kernel fills in are never
        // read (both descriptors are read unconditionally below), which is why
        // the C zeroed them and then ignored them too. rustix issues this as
        // ppoll(2) with a NULL timeout and a NULL sigmask, which is what the
        // kernel makes of poll(fds, n, -1) anyway; no signal is unblocked for
        // the duration, so the wait is the same one.
        if let Err(e) = poll(&mut fds, None)
            && e != Errno::INTR
        {
            die_with_error("poll", e);
        }

        // A notification is a process stopped mid-execve, so it is answered
        // before anything else here: an exit read first would return from this
        // function with the sandbox still holding a syscall open. Receiving
        // blocks, so it is done only when poll has said there is something to
        // receive -- this is the one descriptor here whose revents are read.
        //
        // [spec:sandbox:req:seccomp.exec-log]
        if let (Some(listener), Some(at)) = (&exec_listener, listener_at)
            && fds[at].revents().contains(PollFlags::IN)
        {
            crate::exec_log::record_one(listener.as_fd(), st.opt_log_exec_fd);
        }

        // Always read from the eventfd first, if pid 2 died then pid 1 often
        // dies too, and we could race, reporting that first and we'd lose the
        // real exit status.
        if let Some(fd) = event_fd_borrowed {
            let mut val = [0u8; 8];
            match rustix::io::read(fd, &mut val) {
                // Only a full 8-byte read carries a status.
                Ok(8) => {
                    // do_init() writes the initial child's exit status plus
                    // one, which is a small positive number; the C stored it
                    // in an int, which for that range is the same value.
                    let val = i32::try_from(u64::from_ne_bytes(val)).unwrap_or(i32::MAX);
                    let exitc = val - 1;
                    // SAFETY: this is the last use of those descriptors — the
                    // function returns straight after.
                    unsafe { report_child_exit_status(st, exitc, setup_finished_fd) };
                    return exitc;
                }
                Ok(_) | Err(Errno::INTR | Errno::AGAIN) => {}
                Err(e) => die_with_error("read eventfd", e),
            }
        }

        // We need to read the signal_fd, or it will keep polling as read,
        // however we ignore the details as we get them from waitpid below.
        // Only the length read matters, so a buffer the size of the struct
        // stands in for it.
        let mut fdsi = [0u8; mem::size_of::<libc::signalfd_siginfo>()];
        match rustix::io::read(signal_fd.as_fd(), &mut fdsi) {
            Ok(_) | Err(Errno::INTR | Errno::AGAIN) => {}
            Err(e) => die_with_error("read signalfd", e),
        }

        // We may actually get several sigchld compressed into one SIGCHLD, so
        // we have to handle all of them.
        // `wait` is waitpid(-1, ...); as in the C, both a 0 return (nothing to
        // reap, i.e. `Ok(None)`) and an error end the inner loop.
        while let Ok(Some((died_pid, died_status))) = wait(WaitOptions::NOHANG) {
            // We may be getting sigchild from other children too. Ignore them.
            if died_pid.as_raw_nonzero().get() == child_pid {
                let exitc = propagate_exit_status(died_status);
                // SAFETY: as above — the function returns straight after.
                unsafe { report_child_exit_status(st, exitc, setup_finished_fd) };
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
        // open() hands back the descriptor owned; the lock below keeps it (and
        // therefore the lock) until this function drops it.
        let fd = retry_on_intr(|| {
            open(
                &st.lock_files[k].path,
                OFlags::RDONLY | OFlags::NOCTTY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
        .unwrap_or_else(|e| {
            die_with_error(
                &format!(
                    "Unable to open lock file {}",
                    st.lock_files[k].path.display()
                ),
                e,
            )
        });

        // fcntl(fd, F_SETLK, { F_RDLCK, SEEK_SET, 0, 0, 0 }): a non-blocking
        // shared lock on the whole file, which is exactly this operation
        // (rustix always writes SEEK_SET / l_start 0 / l_len 0 too).
        if let Err(e) =
            retry_on_intr(|| fcntl_lock(fd.as_fd(), FlockOperation::NonBlockingLockShared))
        {
            die_with_error(
                &format!("Unable to lock file {}", st.lock_files[k].path.display()),
                e,
            );
        }

        // Keep fd open to hang on to lock
        st.lock_files[k].fd = Some(fd);

        k += 1;
    }

    // Optionally bind our lifecycle to that of the caller
    handle_die_with_parent(st);

    // SAFETY: `st` owns the BPF buffers, and this is the point in the setup
    // sequence past which none of our own syscalls may be denied.
    unsafe { seccomp_programs_apply(st) };

    loop {
        // `wait` is waitpid(-1, ...) with no options; the EINTR the C loop
        // absorbed by falling through to the next iteration is retried here.
        match retry_on_intr(|| wait(WaitOptions::empty())) {
            Ok(Some((child, status))) => {
                if child.as_raw_nonzero().get() == initial_pid {
                    initial_exit_status = propagate_exit_status(status);

                    if event_fd != -1 {
                        // propagate_exit_status() only ever yields a
                        // non-negative status, so this is the same number.
                        let val: u64 = u64::from(initial_exit_status.cast_unsigned()) + 1;
                        // SAFETY: this function owns `event_fd`; the borrow
                        // does not escape the write.
                        let fd = unsafe { BorrowedFd::borrow_raw(event_fd) };
                        let _res = retry_on_intr(|| rustix::io::write(fd, &val.to_ne_bytes()));
                        // Ignore res, if e.g. the parent died and closed event_fd we
                        // don't want to error out here.
                    }
                }
            }
            // Without WNOHANG the kernel only returns once a child has changed
            // state, so this cannot happen; the C's `child == 0` looped too.
            Ok(None) => {}
            Err(Errno::CHILD) => break,
            Err(e) => die_with_error("init wait()", e),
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
    // for anything unparseable (which the check below rejects). A value outside
    // the range of a uid_t is likewise not an id: the C truncated it into one.
    st.overflow_uid = u32::try_from(c_strtol(&uid_data, 10).0).unwrap_or(0);
    if st.overflow_uid == 0 {
        die("Can't parse /proc/sys/kernel/overflowuid");
    }

    let gid_data = load_file_at(rustix::fs::CWD, Path::new("/proc/sys/kernel/overflowgid"))
        .unwrap_or_else(|e| die_with_error("Can't read /proc/sys/kernel/overflowgid", e));

    // As above.
    st.overflow_gid = u32::try_from(c_strtol(&gid_data, 10).0).unwrap_or(0);
    if st.overflow_gid == 0 {
        die("Can't parse /proc/sys/kernel/overflowgid");
    }
}

fn namespace_ids_read(st: &mut State, pid: libc::pid_t) {
    let dir = PathBuf::from(format!("{pid}/ns"));
    // Relative to the process's own /proc handle. The descriptor comes back
    // owned and is closed by dropping it at the end of this function.
    let ns_fd = retry_on_intr(|| {
        openat(
            st.proc_fd(),
            &dir,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })
    .unwrap_or_else(|e| die_with_error(&format!("open /proc/{}/ns failed", dir.display()), e));

    for idx in 0..st.ns_infos.len() {
        // if we don't unshare this ns, ignore it
        if st.ns_do_unshare(idx) == Some(false) {
            continue;
        }

        let name = st.ns_infos[idx].name;
        let stat_buf = statat(ns_fd.as_fd(), name, AtFlags::empty());

        // if we can't get the information, ignore it
        let Ok(stat_buf) = stat_buf else { continue };

        st.ns_infos[idx].id = stat_buf.st_ino;
    }
}

fn namespace_ids_write(st: &State, fd: RawFd, in_json: bool) {
    for info in &st.ns_infos {
        let nsid = info.id;

        // if we don't have the information, we don't write it
        if nsid == 0 {
            continue;
        }

        let indent = if in_json { " " } else { "\n    " };
        let output = format!(
            ",{}\"{}-namespace\": {}",
            indent,
            info.name.to_string_lossy(),
            nsid
        );

        dump_info(fd, &output, true);
    }
}

/// The first things `run` does, before anything can have observed us: answer
/// `--version`, and reset SIGCHLD to `SIG_DFL` so that signalfd works in the
/// monitor even if our parent had set SIGCHLD to `SIG_IGN`.
fn early_init(argv: &[OsString]) {
    // Handle --version early, before touching privileges.
    if argv.len() == 2 && argv[1] == "--version" {
        print_version_and_exit();
    }

    // Reset SIGCHLD to SIG_DFL so signalfd works properly even if the parent
    // process had set SIGCHLD to SIG_IGN.
    // SAFETY: sigaction is an all-zeroes-valid POD; the struct outlives the
    // call and the kernel does not retain it.
    unsafe {
        let mut sa: libc::sigaction = mem::zeroed();
        libc::sigemptyset(&raw mut sa.sa_mask);
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGCHLD, &raw const sa, ptr::null_mut());
    }
}

/// Take the (optional) privileges we need, pin `PR_SET_NO_NEW_PRIVS`, and record
/// who we are: real uid/gid, the overflow ids, argv[0], and the host tty.
fn acquire_privs_and_identity(st: &mut State, argv: &[OsString]) -> SetupResult<()> {
    st.real_uid = rustix::process::getuid().as_raw();
    st.real_gid = rustix::process::getgid().as_raw();

    // Get the (optional) privileges we need
    acquire_privs(st);

    // Never gain any more privs during exec. Deliberately here, before the
    // clone, and not moved later to spare a caller's process: the window
    // between holding privileges and being unable to gain more is zero, and
    // widening it to make this friendlier to embed would be a poor trade.
    // SAFETY: PR_SET_NO_NEW_PRIVS takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        return Err(Error::with_source(
            "prctl(PR_SET_NO_NEW_PRIVS) failed",
            io::Error::last_os_error(),
        ));
    }

    // The initial code runs with high permissions, so take lots of care.
    read_overflowids(st);

    st.argv0 = argv.first().map(PathBuf::from);

    // isatty(1) / ttyname(1), on stdout. A ttyname() that fails (the C's NULL)
    // simply leaves us without a host tty, as it did there — and that is the
    // conservative direction: without one, /dev/console is left unbound rather
    // than bound to a guess. rustix reads the name out of /proc/self/fd, which
    // is where glibc looks first; only glibc's fallback scan of /dev (for a
    // host with no /proc) is not reproduced.
    let stdout = rustix::stdio::stdout();
    if isatty(stdout)
        && let Ok(tty) = ttyname(stdout, Vec::new())
    {
        st.host_tty_dev = Some(cstr_to_path(&tty).to_owned());
    }

    Ok(())
}

/// Reject the incompatible user-namespace option combinations, then DWIM
/// `--unshare user` for a non-root caller.
fn validate_userns_opts(st: &mut State) -> SetupResult<()> {
    if st.opt_userns_block_fd != -1 && !st.opt_unshare_user {
        return Err(Error::new("--userns-block-fd requires --unshare user"));
    }

    if st.opt_userns_block_fd != -1 && st.opt_status_fd == -1 {
        return Err(Error::new("--userns-block-fd requires --status-fd"));
    }

    if st.opt_userns_fd != -1 && st.opt_unshare_user {
        return Err(Error::new("--userns is not compatible with --unshare user"));
    }

    if st.opt_userns_fd != -1 && st.opt_unshare_user_try {
        return Err(Error::new(
            "--userns is not compatible with --unshare:try user",
        ));
    }

    if st.opt_disable_userns && !st.opt_unshare_user {
        return Err(Error::new("--disable-userns requires --unshare user"));
    }

    if st.opt_disable_userns && st.opt_userns_block_fd != -1 {
        return Err(Error::new(
            "--disable-userns is not compatible with --userns-block-fd",
        ));
    }

    // We have to do this if we're not root, so let's just DWIM
    if rustix::process::getuid().as_raw() != 0 && st.opt_userns_fd == -1 {
        st.opt_unshare_user = true;
    }

    Ok(())
}

/// `--unshare:try user`: turn on `--unshare user` unless this kernel has user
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
            if let Ok(enable) = enable
                && enable.first() == Some(&b'N')
            {
                disabled = true;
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
                if CStr::from_bytes_until_nul(&max_user_ns).is_ok_and(|c| c == c"0\n") {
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
fn validate_opts_and_defaults(st: &mut State, cmd: &[OsString]) -> SetupResult<()> {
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
        return Err(Error::new(
            "Specifying --uid requires --unshare user or --userns",
        ));
    }

    if !st.opt_unshare_user && st.opt_userns_fd == -1 && st.opt_sandbox_gid != st.real_gid {
        return Err(Error::new(
            "Specifying --gid requires --unshare user or --userns",
        ));
    }

    if !st.opt_unshare_uts && st.opt_sandbox_hostname.is_some() {
        return Err(Error::new("Specifying --hostname requires --unshare uts"));
    }

    if st.opt_as_pid_1 && !st.opt_unshare_pid {
        return Err(Error::new("Specifying --as-pid-1 requires --unshare pid"));
    }

    if st.opt_as_pid_1 && !st.lock_files.is_empty() {
        return Err(Error::new(
            "Specifying --as-pid-1 and --lock-file is not permitted",
        ));
    }

    Ok(())
}

fn open_proc_fd(st: &mut State) -> SetupResult<()> {
    // Keep an fd to /proc open for the pivot_root dance, etc. `State` owns the
    // descriptor from here on; it is closed before the exec (or handed to the
    // mass close in the monitor / pid 1 processes, see release_owned_fds()).
    let proc_fd = retry_on_intr(|| open(c"/proc", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()))
        .map_err(|e| Error::with_source("Can't open /proc", e))?;
    st.proc_fd = Some(proc_fd);
    Ok(())
}

/// The eventfd used to hand the sandbox's exit status back from `do_init`;
/// -1 when we are not running our own init.
///
/// Deliberately a `RawFd`: it is created before the clone and then lives in
/// both processes at once, where each side names it *by number* in its
/// `close_extra_fds()` exemption list, and no side ever closes it (the monitor
/// exits with it open; in the sandbox it is closed by `O_CLOEXEC` at the exec).
/// There is no single owner for a `Drop` to belong to.
fn create_event_fd(st: &State) -> SetupResult<RawFd> {
    let mut event_fd: RawFd = -1;

    if st.opt_unshare_pid && !st.opt_as_pid_1 {
        // Released to a bare number straight away: see the note above.
        event_fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .map_err(|e| Error::with_source("eventfd()", e))?
            .into_raw_fd();
    }

    Ok(event_fd)
}

/// Build the clone(2) flag word for the sandbox process.
fn build_clone_flags(st: &mut State) -> SetupResult<c_int> {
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
                return Err(Error::new(
                    "Cannot create new cgroup namespace because the kernel does not support it",
                ));
            }
            return Err(Error::with_source("stat on /proc/self/ns/cgroup failed", e));
        }
        clone_flags |= libc::CLONE_NEWCGROUP;
    }
    if st.opt_unshare_cgroup_try {
        st.opt_unshare_cgroup = stat(Path::new("/proc/self/ns/cgroup")).is_ok();
        if st.opt_unshare_cgroup {
            clone_flags |= libc::CLONE_NEWCGROUP;
        }
    }

    Ok(clone_flags)
}

/// The eventfd the sandbox child blocks on until the parent has written the
/// uid/gid maps, plus the pipe that reports whether pre-exec setup finished
/// (left as `[-1, -1]` without --json-status-fd).
fn create_sync_fds(st: &State) -> SetupResult<(OwnedFd, [RawFd; 2])> {
    let mut setup_finished_pipe: [RawFd; 2] = [-1, -1];

    // Each side of the clone below owns its own copy of this descriptor and
    // closes it explicitly once the handshake is done, so it is owned here.
    let child_wait_fd =
        eventfd(0, EventfdFlags::CLOEXEC).map_err(|e| Error::with_source("eventfd()", e))?;

    // Track whether pre-exec setup finished if we're reporting process exit.
    //
    // Both ends stay raw. The write end has to survive all the way into
    // execvp() (it is what tells the monitor that setup got that far), and the
    // read end is closed either by report_child_exit_status() -- but only on
    // the path where it read a byte -- or by the monitor's close-by-number
    // walk. Neither lifetime is one an `OwnedFd` could express.
    if st.opt_status_fd != -1 {
        match rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC) {
            Ok((r, w)) => {
                setup_finished_pipe[0] = r.into_raw_fd();
                setup_finished_pipe[1] = w.into_raw_fd();
            }
            Err(e) => return Err(Error::with_source("pipe2()", e)),
        }
    }

    Ok((child_wait_fd, setup_finished_pipe))
}

fn join_userns_before_clone(st: &State) -> SetupResult<()> {
    // Switch to the custom user ns before the clone.
    if st.opt_userns_fd != -1 {
        // SAFETY: opt_userns_fd was handed to us by --userns and stays open.
        let userns_fd = unsafe { BorrowedFd::borrow_raw(st.opt_userns_fd) };
        if let Err(e) = move_into_link_name_space(userns_fd, Some(LinkNameSpaceType::User)) {
            if e == Errno::INVAL {
                return Err(Error::new(
                    "Joining the specified user namespace failed, it might not be a descendant of the current user namespace.",
                ));
            }
            return Err(Error::with_source(
                "Joining specified user namespace failed",
                e,
            ));
        }
    }

    Ok(())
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
fn clone_sandbox_process(st: &State, clone_flags: c_int) -> SetupResult<libc::pid_t> {
    // SAFETY: a clone() with a NULL child stack, i.e. a fork(): the child
    // returns from it on its own stack. Both branches are handled below.
    // The flag word is built from the CLONE_* constants, all of which are
    // positive, so widening it to the unsigned type clone(2) takes is exact.
    let pid_raw = unsafe {
        raw_clone(
            libc::c_ulong::from(clone_flags.cast_unsigned()),
            ptr::null_mut(),
        )
    };
    if pid_raw == -1 {
        let err = io::Error::last_os_error();
        if st.opt_unshare_user {
            if err.raw_os_error() == Some(libc::EINVAL) {
                return Err(Error::new(
                    "Creating new namespace failed, likely because the kernel does not support user namespaces.",
                ));
            } else if err.raw_os_error() == Some(libc::EPERM) {
                return Err(Error::new(
                    "No permissions to create a new namespace, likely because the kernel does not allow non-privileged user namespaces. On e.g. debian this can be enabled with 'sysctl kernel.unprivileged_userns_clone=1'.",
                ));
            }
        }

        if err.raw_os_error() == Some(libc::ENOSPC) {
            return Err(Error::new(
                "Creating new namespace failed: nesting depth or /proc/sys/user/max_*_namespaces exceeded (ENOSPC)",
            ));
        }

        // EPERM here is the shape a restriction on unprivileged user
        // namespaces takes, and the bare errno says nothing a reader can act
        // on. What can be added is what this process can see of its own
        // confinement -- never an assertion about the cause, which is not
        // readable from here.
        //
        // [spec:sandbox:req:apparmor.userns-diagnostic+1]
        if err.raw_os_error() == Some(libc::EPERM)
            && let Some(hint) = apparmor::userns_refusal_hint(&Confinement::current())
        {
            return Err(Error::new(format!(
                "Creating new namespace failed: {}. {hint}",
                utils::error_message(&err),
            )));
        }

        return Err(Error::with_source("Creating new namespace failed", err));
    }

    Ok(pid_raw)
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
    setup_finished_pipe: [RawFd; 2],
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

    if st.opt_userns_after_setup_fd != -1 {
        // SAFETY: opt_userns_after_setup_fd was handed to us by --userns2 and stays open.
        let userns2_fd = unsafe { BorrowedFd::borrow_raw(st.opt_userns_after_setup_fd) };
        if let Err(e) = move_into_link_name_space(userns2_fd, Some(LinkNameSpaceType::User)) {
            die_with_error("Setting userns2 failed", e);
        }
    }

    // We don't need any privileges in the launcher, drop them immediately.
    drop_privs(st, false);

    // Optionally bind our lifecycle to that of the parent
    handle_die_with_parent(st);

    if st.opt_status_fd != -1 {
        let output = format!("{{ \"child-pid\": {pid}");
        dump_info(st.opt_status_fd, &output, true);
        namespace_ids_write(st, st.opt_status_fd, true);
        dump_info(st.opt_status_fd, " }\n", true);
    }

    if st.opt_userns_block_fd != -1 {
        wait_on_barrier(st.opt_userns_block_fd, "--userns-block-fd");
    }

    // Let child run now that the uid maps are set up
    let val: u64 = 1;
    let _res = retry_on_intr(|| rustix::io::write(child_wait_fd.as_fd(), &val.to_ne_bytes()));
    // Closes it, before the mass close in monitor_child() runs.
    drop(child_wait_fd);

    // SAFETY: this is the monitor process; the descriptors handed over are
    // ours and are not touched again (we return its status directly).
    unsafe { monitor_child(st, event_fd, pid, setup_finished_pipe[0]) }
}

/// --pidns: join the passed-in pid namespace and fork the intermediate children
/// needed to actually land in it, then message the real pid to the monitor.
/// Give up on naming the parent, where a fork left nothing nameable behind.
///
/// Two cases reach here, and neither is a shortcut. An intermediate fork's
/// parent exits on purpose, so the kernel has already reparented this process
/// to a reaper; and a fork into a new pid namespace leaves the parent
/// unnumbered there, which is why `getppid()` answers 0 in it.
///
/// `--die-with-parent` cannot mean what it says in either -- `PR_SET_PDEATHSIG`
/// watches the immediate parent, and after a reparenting the monitor is no
/// longer that -- so the check is pointed at whatever the kernel produced
/// rather than firing on it. This is what the option has always done in these
/// configurations; the difference is that it now says so.
//
// [spec:sandbox:req:lifecycle.die-with-parent-race]
fn forget_expected_parent(st: &mut State) {
    // SAFETY: getppid() takes no arguments and cannot fail.
    st.expected_parent = unsafe { libc::getppid() };
}

fn join_pidns_and_fork(st: &mut State, intermediate_pids_sockets: Option<(OwnedFd, OwnedFd)>) {
    if st.opt_pidns_fd != -1 {
        // SAFETY: opt_pidns_fd was handed to us by --pidns and stays open.
        let pidns_fd = unsafe { BorrowedFd::borrow_raw(st.opt_pidns_fd) };
        if let Err(e) = move_into_link_name_space(pidns_fd, Some(LinkNameSpaceType::ProcessID)) {
            die_with_error("Setting pidns failed", e);
        }

        // fork to get the passed in pid ns
        fork_intermediate_child();
        forget_expected_parent(st);

        // We might both have --pidns *and* --unshare pid.
        if st.opt_unshare_pid {
            // SAFETY: unsharing the pid ns only affects children forked after
            // this point, and one is forked right below.
            if let Err(e) = unsafe { unshare_unsafe(UnshareFlags::NEWPID) } {
                die_with_error("unshare pid ns", e);
            }

            // fork to get the new pid ns
            fork_intermediate_child();
            forget_expected_parent(st);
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
        if st.opt_status_fd != -1 {
            libc::close(st.opt_status_fd);
        }
    }

    // Wait for the parent to init uid/gid maps and drop caps.
    //
    // This one is not a caller's barrier but our own handshake, over an
    // eventfd that carries exactly eight bytes. Anything else -- an error, or
    // a short read -- means the parent did not signal, and carrying on would
    // set the sandbox up as though credentials had been established when they
    // have not.
    //
    // [spec:sandbox:req:sync.barriers-fail-closed]
    let mut wval = [0u8; 8];
    match retry_on_intr(|| rustix::io::read(child_wait_fd.as_fd(), &mut wval)) {
        Ok(8) => {}
        Ok(short) => die(&format!(
            "Unexpected short read of {short} bytes waiting for the parent to \
             set up the uid and gid maps"
        )),
        Err(e) => die_with_error(
            "Can't wait for the parent to set up the uid and gid maps",
            io::Error::from(e),
        ),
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
#[allow(
    clippy::similar_names,
    reason = "`ns_uid`/`ns_gid` name the two halves of the same namespace mapping; anything more distinct would read worse"
)]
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
/// `pivot_root`: the tmpfs that becomes the new /, its newroot and oldroot
/// directories, and the --tmp-overlay upper/work dirs. Returns the umask we
/// replaced and the cwd we inherited from the host.
fn setup_base_tmpfs(st: &mut State, base_path: &Path) -> (Mode, Option<PathBuf>) {
    let old_umask: Mode = umask(Mode::empty());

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

    // Bind-mount proc onto /proc so /proc/self/fd/N paths work for fd-based
    // mount(2) calls while the setup root tmpfs is active.
    if let Err(e) = mkdir(Path::new("proc"), Mode::from_bits_retain(0o755)) {
        die_with_error("Creating proc failed", e);
    }
    if let Err(e) = mount(
        Path::new("oldroot/proc"),
        Path::new("proc"),
        c"",
        MountFlags::SILENT | MountFlags::BIND | MountFlags::REC,
        None::<&CStr>,
    ) {
        die_with_mount_error("mounting proc", e);
    }

    (old_umask, old_cwd)
}

/// The second `pivot_root`: detach the old root and make /newroot the real root.
fn pivot_into_newroot() {
    // Detach the setup /proc bind before detaching oldroot; make it rprivate
    // first so unmount events cannot propagate back to the host.
    if let Err(e) = mount_change(
        Path::new("proc"),
        MountPropagationFlags::SILENT | MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    ) {
        die_with_mount_error("Failed to make setup proc rprivate", e);
    }

    if let Err(e) = unmount(Path::new("proc"), UnmountFlags::DETACH) {
        die_with_error("unmount setup proc", e);
    }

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
        // Owned, and so closed by dropping it at the end of this block.
        let oldrootfd = retry_on_intr(|| {
            open(
                c"/",
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
        .unwrap_or_else(|e| die_with_error("can't open /", e));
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
#[allow(
    clippy::similar_names,
    reason = "`ns_uid`/`ns_gid` name the two halves of the same namespace mapping; anything more distinct would read worse"
)]
fn setup_nested_userns(st: &State, ns_uid: libc::uid_t, ns_gid: libc::gid_t) {
    if st.opt_userns_after_setup_fd != -1 {
        // SAFETY: opt_userns_after_setup_fd was handed to us by --userns2 and stays open.
        let userns2_fd = unsafe { BorrowedFd::borrow_raw(st.opt_userns_after_setup_fd) };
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
            // Relative to this process's own /proc handle. Owned, and so
            // closed by dropping it below.
            let sysctl_fd = retry_on_intr(|| {
                openat(
                    st.proc_fd(),
                    c"sys/user/max_user_namespaces",
                    OFlags::WRONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
            })
            .unwrap_or_else(|e| {
                die_with_error("cannot open /proc/sys/user/max_user_namespaces", e)
            });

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

/// Wait on a descriptor the caller gave us as a barrier, and die if waiting
/// itself failed.
///
/// End-of-file releases the wait: both `--block-fd` and `--userns-block-fd` are
/// documented as waiting until data is available, and a caller closing the
/// write end rather than writing to it is an established way to say "go". An
/// *error* is a different thing, and used to be indistinguishable from either:
/// the read result was discarded, so a descriptor that could not be read left
/// setup running on as though the barrier had been satisfied. For
/// `--userns-block-fd` that means continuing as though `newuidmap` had finished
/// when nothing was ever heard from it.
//
// [spec:sandbox:req:sync.barriers-fail-closed]
fn wait_on_barrier(fd: RawFd, option: &str) {
    let mut b = [0u8; 1];
    // SAFETY: the fd is ours and stays open across the read; the borrow does
    // not outlive it, and the close below is the only other use.
    let result = unsafe {
        let borrowed = BorrowedFd::borrow_raw(fd);
        retry_on_intr(|| rustix::io::read(borrowed, &mut b))
    };

    if let Err(e) = result {
        die_with_error(&format!("Can't wait on {option}"), io::Error::from(e));
    }

    // SAFETY: the descriptor is ours, was open for the read above, and is not
    // referred to again.
    unsafe {
        libc::close(fd);
    }
}

/// Block on --block-fd if given, then take ownership of the --seccomp program.
fn wait_block_fd_and_load_seccomp(st: &mut State) {
    if st.opt_block_fd != -1 {
        wait_on_barrier(st.opt_block_fd, "--block-fd");
    }
}

/// Restore the umask (or apply `--umask`), chdir into the sandbox's working
/// directory (and export it as $PWD), then optionally start a new session and
/// set the exec label.
//
// [spec:sandbox:req:lifecycle.umask]
fn restore_umask_and_enter_cwd(
    st: &State,
    old_umask: Mode,
    old_cwd: Option<PathBuf>,
    cmd: &[OsString],
) {
    let target_umask = st
        .opt_umask
        .map_or(old_umask, |mask| Mode::from_bits_retain(mask as _));
    umask(target_umask);

    let mut new_cwd: PathBuf = PathBuf::from("/");
    if let Some(chdir_path) = &st.opt_chdir_path {
        if let Err(e) = rustix::process::chdir(chdir_path) {
            die_with_error(&format!("Can't chdir to {}", chdir_path.display()), e);
        }
        new_cwd.clone_from(chdir_path);
    } else if old_cwd
        .as_deref()
        .is_some_and(|c| rustix::process::chdir(c).is_ok())
    {
        // If the old cwd is mapped in the sandbox, go there
        new_cwd = old_cwd.unwrap();
    } else {
        // If the old cwd is not mapped, go to home. An unset $HOME (the C's
        // NULL getenv()) leaves new_cwd at "/".
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            if rustix::process::chdir(&home).is_ok() {
                new_cwd = home;
            }
        }
    }
    // PWD is an environment variable, so it goes to setenv() as C bytes.
    utils::xsetenv(OsStr::new("PWD"), new_cwd.as_os_str(), true);

    if st.opt_new_session
        && let Err(e) = rustix::process::setsid()
    {
        die_with_error("setsid", e);
    }

    if let Err(e) = utils::label_exec(opt_exec_label_opt(st)) {
        die_with_error(&format!("label_exec {}", cmd[0].to_string_lossy()), e);
    }
}

/// Fork off the process that stays behind as pid 1 of the sandbox, to reap
/// zombies and to own `sync_fd` / `lock_files`. Returns the sandbox's exit status
/// in that process, and `None` in the one that goes on to exec the command.
// [spec:sandbox:req:fd.multiple-sync-fd]
fn maybe_fork_pid1(st: &mut State, event_fd: RawFd) -> Option<i32> {
    if !st.opt_as_pid_1
        && (st.opt_unshare_pid || !st.lock_files.is_empty() || !st.opt_sync_fds.is_empty())
    {
        // We have to have a pid 1 in the pid namespace to reap zombies, or
        // to own sync_fds / lock_files.
        // As at the clone: recorded before the fork, assigned only in the
        // child, so that the process staying behind as pid 1 keeps expecting
        // the parent it actually has.
        // SAFETY: getpid() takes no arguments and cannot fail.
        let pid1_pid = unsafe { libc::getpid() };
        // SAFETY: a plain fork(); both branches are handled below and the
        // child only runs async-signal-safe work before its own exec/exit.
        let pid1 = unsafe { libc::fork() };
        if pid1 == -1 {
            die_with_error("Can't fork for pid 1", io::Error::last_os_error());
        }

        if pid1 != 0 {
            drop_all_caps(st, false);

            // Close fds in pid 1, except stdio, event_fd, and all --sync-fd
            // descriptors.
            let mut dont_close: Vec<RawFd> = Vec::with_capacity(st.opt_sync_fds.len() + 2);
            if event_fd != -1 {
                dont_close.push(event_fd);
            }
            dont_close.extend_from_slice(&st.opt_sync_fds);
            dont_close.push(-1);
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

        // The child, whose parent is the process just left behind as pid 1.
        st.expected_parent = pid1_pid;
    }

    None
}

/// Make the cgroup the sandbox will run in.
///
/// Done before the clone, while `/sys/fs/cgroup` is still the host's and this
/// process still has the credentials to write it. This process deliberately
/// stays outside the cgroup it just made: a cgroup holding processes cannot be
/// removed, so whoever is to remove it afterwards must not be in it.
///
/// A cgroup that cannot be had is not a control that went missing — `--limit
/// nproc` also sets `RLIMIT_NPROC`, which still holds — so this reports which
/// of the two ended up carrying the limit rather than refusing to continue.
//
// [spec:sandbox:sem:limits.apply-order]
fn prepare_sandbox_cgroup(st: &mut State) {
    let Some(max) = st.process_limit else {
        return;
    };

    let hierarchy = match Hierarchy::current() {
        Ok(hierarchy) => hierarchy,
        Err(e) => {
            utils::warn(&format!(
                "Limiting processes with RLIMIT_NPROC rather than the cgroup pids \
                 controller: {e}. RLIMIT_NPROC is counted per uid, so a sandbox \
                 mapping more than one uid is not held to it."
            ));
            return;
        }
    };

    let name = format!("sandbox-{}", std::process::id());
    if let ProcessLimit::Cgroup(cgroup) = cgroup::limit_processes(&hierarchy, &name, max) {
        st.sandbox_cgroup = Some(cgroup);
    }
}

/// Move the sandbox into the cgroup made for it.
///
/// This runs in the sandboxed process, after the clone and before the root is
/// replaced: the cgroup is named by a path under `/sys/fs/cgroup`, which
/// `pivot_root` is about to put out of reach.
//
// [spec:sandbox:sem:limits.apply-order]
fn join_sandbox_cgroup(st: &mut State) {
    let Some(cgroup) = &st.sandbox_cgroup else {
        return;
    };

    let Err(e) = cgroup.admit(std::process::id()) else {
        return;
    };

    // Not fatal, and for the same reason the cgroup being unavailable in the
    // first place is not: `--limit nproc` also sets RLIMIT_NPROC, so a limit
    // still holds. The kernel refuses this where the cgroup the sandbox was
    // started in both holds processes and distributes resources, which is the
    // ordinary shape of a shell's own scope.
    utils::warn(&format!(
        "Limiting processes with RLIMIT_NPROC rather than the cgroup pids \
         controller: can't join {}: {e}. RLIMIT_NPROC is counted per uid, so a \
         sandbox mapping more than one uid is not held to it.",
        cgroup.path().display(),
    ));

    // Dropping it removes the directory that was made and not used.
    st.sandbox_cgroup = None;
}

/// Apply the rlimits named by `--limit`.
///
/// Last thing before the filters and the exec, so that nothing in the setup is
/// held to a limit meant for the command.
//
// [spec:sandbox:sem:limits.apply-order]
fn apply_resource_limits(st: &State) {
    if let Err(e) = limits::apply(&st.limits) {
        die(&e.to_string());
    }
}

/// Ask for the `AppArmor` profile transition `--apparmor-profile` named.
///
/// Ahead of the Landlock ruleset, because the request is a write to a file
/// under `/proc/self/attr` and a ruleset that was never asked to grant `/proc`
/// would deny it. Asking first costs nothing: the request does nothing until
/// the exec.
//
// [spec:sandbox:sem:apparmor.transition-order]
// [spec:sandbox:req:apparmor.transition]
fn request_apparmor_transition(st: &State) {
    let Some(profile) = &st.opt_apparmor_profile else {
        return;
    };

    // A profile asked for on a kernel without AppArmor is a control that was
    // requested and cannot be applied. Going ahead silently would leave the
    // caller believing the command was confined when it was not.
    if !Confinement::current().is_enabled()
        && let Err(e) = hardening::not_applied(
            Enforcement::from_flag(st.opt_not_a_security_boundary),
            "the AppArmor profile transition",
            "AppArmor is not loaded in the running kernel",
        )
    {
        die(&e.to_string());
    }

    if Confinement::current().is_enabled()
        && let Err(e) = apparmor::transition_on_exec(profile)
    {
        // Two quite different failures arrive here wearing the same disguise,
        // and neither errno says what to do about it. A transition is requested
        // by *writing* to /proc/self/attr, so a sandbox whose /proc is a
        // read-only bind cannot make one whatever profile was named -- which is
        // reported as "Read-only file system" and reads like a problem with the
        // profile.
        let hint = match e.raw_os_error() {
            Some(libc::EROFS) => {
                ". A transition is requested by writing to /proc/self/attr, so the sandbox \
                 needs a writable /proc: add --proc /proc"
            }
            Some(libc::ENOENT) => {
                ". No profile of that name is loaded, and the sandbox does not load one"
            }
            _ => "",
        };
        die_with_error(
            &format!(
                "Can't request an AppArmor transition to {}{hint}",
                profile.to_string_lossy(),
            ),
            e,
        );
    }
}

/// Build and apply the Landlock ruleset.
///
/// This is the last thing before the seccomp filters and the exec, and it is
/// last for two reasons. Landlock cannot be relaxed once applied, so anything
/// the sandbox still had to do would be done under the command's restrictions;
/// and the paths in the rules are the ones the command sees, which only exist
/// once the new root is in place. It goes ahead of the filters rather than
/// after them so that a filter cannot deny the syscall that installs it.
//
// [spec:sandbox:sem:landlock.apply-order]
fn apply_landlock(st: &State) {
    if st.landlock_paths.is_empty() && st.landlock_ports.is_empty() {
        return;
    }

    let enforcement = Enforcement::from_flag(st.opt_not_a_security_boundary);

    let Some(abi) = landlock::Abi::current() else {
        if let Err(e) = landlock::unavailable(enforcement) {
            die(&e.to_string());
        }
        return;
    };

    // What the command line asked for in total, so that a right the kernel
    // cannot express is reported once rather than once per rule.
    let wanted_fs = st
        .landlock_paths
        .iter()
        .fold(FsAccess::empty(), |all, (_, rights)| all | *rights);
    let wanted_net = st
        .landlock_ports
        .iter()
        .fold(NetAccess::empty(), |all, (_, rights)| all | *rights);

    let enforceable = landlock::narrow_to(abi, wanted_fs, wanted_net, enforcement)
        .unwrap_or_else(|e| die(&e.to_string()));

    let ruleset = Ruleset::create(abi, enforceable.net).unwrap_or_else(|e| die(&e.to_string()));

    for (path, rights) in &st.landlock_paths {
        ruleset
            .allow_path(path, rights.intersection(abi.fs_rights()))
            .unwrap_or_else(|e| die(&e.to_string()));
    }
    for (port, rights) in &st.landlock_ports {
        ruleset
            .allow_port(*port, rights.intersection(abi.net_rights()))
            .unwrap_or_else(|e| die(&e.to_string()));
    }

    ruleset.enforce().unwrap_or_else(|e| die(&e.to_string()));
}

/// The tail of the sandbox setup: close what must not leak, apply the seccomp
/// `close_range(2)`. Syscall 436 on every architecture, having been added after
/// the per-architecture tables diverged. Neither libc's Linux bindings nor
/// rustix expose it, so it is declared here as the Landlock calls are.
const SYS_CLOSE_RANGE: libc::c_long = 436;

/// Close every descriptor in `first..=last`, inclusive.
fn close_range(first: u32, last: u32) -> io::Result<()> {
    // SAFETY: close_range takes three integers and reads no memory.
    let r = unsafe { libc::syscall(SYS_CLOSE_RANGE, first, last, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Ask, before anything is built, whether the controls the caller named can be
/// provided at all.
///
/// Each of these is applied at the last possible moment -- Landlock and the
/// `AppArmor` transition once the sandbox exists, `--close-fds` just before the
/// exec -- which is right, because that is when they have to take effect. It is
/// the wrong place to discover they are impossible. A doomed run otherwise
/// builds every namespace and mount first and refuses at the end, having
/// reported a child pid and a mount namespace on the way; for a caller invoking
/// this once per package that is the cost of the whole sandbox, paid to be told
/// no.
///
/// A late refusal can also arrive in a context that distorts it. A missing
/// `AppArmor` profile reported itself as "Read-only file system", because by
/// then the transition is writing to `/proc/self/attr` inside a sandbox whose
/// root is a read-only bind: the message described the sandbox rather than the
/// problem.
///
/// Everything here is a pure query -- nothing is created, nothing is enabled --
/// and a check that cannot tell says nothing rather than guessing.
//
// [spec:sandbox:req:hardening.preflight]
fn preflight(st: &State) -> SetupResult<()> {
    // Under --not-a-security-boundary none of these is fatal, and the sites
    // that apply them already say so when they step over one. There is nothing
    // to fail fast about, and repeating the warning here would only say
    // everything twice.
    if st.opt_not_a_security_boundary {
        return Ok(());
    }

    if (!st.landlock_paths.is_empty() || !st.landlock_ports.is_empty())
        && landlock::Abi::current().is_none()
    {
        landlock::unavailable(Enforcement::Required).map_err(|e| Error::new(e.to_string()))?;
    }

    if st.opt_close_fds {
        // A range no descriptor can be in, so this closes nothing and asks only
        // whether the syscall is there.
        if let Err(e) = close_range(u32::MAX, u32::MAX)
            && e.raw_os_error() == Some(libc::ENOSYS)
        {
            return Err(Error::new(
                "--close-fds needs close_range(2), which arrived in Linux 5.9",
            ));
        }
    }

    if let Some(profile) = &st.opt_apparmor_profile
        && let Some(why) = apparmor::transition_refusal(profile)
    {
        return Err(Error::new(format!(
            "Can't transition into the AppArmor profile {}: {why}",
            profile.to_string_lossy()
        )));
    }

    Ok(())
}

/// Close descriptors the caller left open, so the command does not inherit
/// them.
///
/// A descriptor is a handle on a file, and `openat` from a directory one does
/// not consult the mount table the sandbox just built -- so an inherited
/// descriptor is a way around the isolation, not merely an untidy environment.
///
/// Kept: standard streams, the descriptors the caller explicitly asked to have
/// passed through, and the pipe that tells the monitor setup finished.
///
/// Done with `close_range` over the gaps between those, rather than by reading
/// `/proc/self/fd`. By this point the sandbox has built whatever filesystem it
/// was told to, which may have no `/proc` at all or a fresh tmpfs where one
/// was: enumerating what to close through a directory the sandbox itself
/// replaced makes the control depend on the very thing it is meant to be
/// independent of, and `--tmpfs /proc` was enough to turn it off. `close_range`
/// asks the kernel and cannot be misdirected.
///
/// Not the default. The options that pass a descriptor through exist because
/// callers need it, and a caller who needed one closed here has no way to say
/// so afterwards; changing the default would break them silently, which is the
/// failure this is about.
//
// [spec:sandbox:req:fd.inheritance]
fn close_inherited_fds(st: &State, setup_finished_pipe: [RawFd; 2]) {
    if !st.opt_close_fds {
        return;
    }

    // Everything above the standard streams that has to survive, in order and
    // without duplicates, so that what gets closed is the gaps between them.
    let mut keep: Vec<u32> = [
        st.opt_block_fd,
        st.opt_userns_block_fd,
        st.opt_status_fd,
        setup_finished_pipe[0],
        setup_finished_pipe[1],
    ]
    .into_iter()
    .chain(st.opt_sync_fds.iter().copied())
    .filter(|fd| *fd > 2)
    .filter_map(|fd| u32::try_from(fd).ok())
    .collect();
    keep.sort_unstable();
    keep.dedup();

    let mut first = 3u32;
    let mut result = Ok(());
    for kept in keep {
        if kept > first {
            result = result.and(close_range(first, kept - 1));
        }
        first = kept.saturating_add(1);
    }
    result = result.and(close_range(first, u32::MAX));

    // A control the caller asked for and that did not happen is fatal, like
    // every other one. Warning and carrying on would leave the command holding
    // exactly the descriptors this was asked to take away while the sandbox
    // reported success, which is the shape of failure the hardening chapter
    // exists to rule out -- and which the first version of this function had.
    //
    // [spec:sandbox:req:hardening.no-silent-degradation]
    if let Err(e) = result {
        let enforcement = Enforcement::from_flag(st.opt_not_a_security_boundary);
        // ENOSYS is worth naming rather than passing through as "Function not
        // implemented", which sends the reader looking for a bug in the
        // sandbox rather than at their kernel version.
        let reason = if e.raw_os_error() == Some(libc::ENOSYS) {
            "the kernel has no close_range(2), which arrived in Linux 5.9".to_owned()
        } else {
            format!("close_range failed: {e}")
        };
        if let Err(e) = hardening::not_applied(enforcement, "--close-fds", &reason) {
            die(&e.to_string());
        }
    }
}

/// filters, and exec the command. Only returns if `execvp()` somehow does.
fn exec_sandbox_command(st: &mut State, cmd: &[OsString], setup_finished_pipe: &[RawFd; 2]) -> i32 {
    // Dropping our /proc handle closes it.
    st.proc_fd = None;

    // If we are using --as-pid-1 leak the sync fds into the sandbox. Otherwise
    // close them here: pid 1 holds its copies open for the sandbox's lifetime.
    // SAFETY: these descriptors are not used again in this process.
    if !st.opt_as_pid_1 {
        for &fd in &st.opt_sync_fds {
            unsafe {
                libc::close(fd);
            }
        }
    }

    // We want sigchild in the child
    unblock_sigchild();

    // Optionally bind our lifecycle
    handle_die_with_parent(st);

    set_ambient_capabilities(st);

    apply_resource_limits(st);

    close_inherited_fds(st, *setup_finished_pipe);

    request_apparmor_transition(st);

    apply_landlock(st);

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

    // The one place a C string is actually required. Arguments are carried as
    // OsString everywhere else, because that is what the kernel handed us and
    // what it will take back; execve is the boundary where they need a NUL, so
    // the conversion happens here and nowhere else.
    //
    // An argument cannot contain an interior NUL -- the kernel delivered argv
    // as NUL-terminated strings, and an --args stream is cut on NUL -- so the
    // conversion cannot fail.
    let owned: Vec<CString> = cmd
        .iter()
        .map(|a| CString::new(a.as_bytes()).expect("an argument cannot contain an interior NUL"))
        .collect();
    let argv0 = st
        .opt_argv0
        .as_ref()
        .map(|a| CString::new(a.as_bytes()).expect("an argument cannot contain an interior NUL"));

    let mut cmd_argv: Vec<*const c_char> = owned.iter().map(|c| c.as_ptr()).collect();
    cmd_argv.push(ptr::null());

    let exec_path: *const c_char = cmd_argv[0];
    if let Some(argv0) = &argv0 {
        cmd_argv[0] = argv0.as_ptr();
    }

    // SAFETY: `cmd_argv` is NULL-terminated and every pointer in it (plus
    // `exec_path`) borrows a CString in `owned`/`argv0`, both live until the
    // exec replaces this image.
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
#[must_use]
#[allow(
    clippy::similar_names,
    reason = "`argv` is the C argument vector by its conventional name, and `ns_uid`/`ns_gid` name the two halves of one namespace mapping"
)]
pub fn run(argv: &[OsString]) -> i32 {
    // Before anything can be reported. --level-prefix and --verbose/--quiet
    // reach the installed subscriber through these handles, which State carries
    // to the option replay -- the options may arrive over an --args descriptor,
    // so there is no earlier moment at which they are known.
    let diagnostics = crate::log::init();

    // The single place a setup failure is turned into a diagnostic and an exit
    // status. Everything before the clone returns an error instead of ending
    // the process, so a caller driving this in-process can be told what went
    // wrong; everything after it runs in the sandboxed child, where stopping is
    // the only correct answer and `die` still applies.
    match run_sandbox(argv, diagnostics) {
        Ok(code) => code,
        Err(e) => {
            tracing::error!("{e}");
            1
        }
    }
}

#[allow(
    clippy::similar_names,
    reason = "`argv` is the C argument vector by its conventional name, and `ns_uid`/`ns_gid` name the two halves of one namespace mapping"
)]
fn run_sandbox(argv: &[OsString], diagnostics: crate::log::Diagnostics) -> SetupResult<i32> {
    let mut state = State::new(diagnostics);
    let st = &mut state;

    early_init(argv);

    acquire_privs_and_identity(st, argv)?;

    // Everything after argv[0] is what the option parser sees.
    let args: &[OsString] = argv.get(1..).unwrap_or_default();

    if args.is_empty() {
        usage(st, EXIT_FAILURE, false);
    }

    // The command left over after the options, as C left it in *argvp/*argcp.
    let cmd = parse_args(st, args)?;

    // suck the args into a variable to control their lifecycle
    st.opt_args_data = Vec::new();

    validate_userns_opts(st)?;

    probe_unshare_user_try(st);

    validate_opts_and_defaults(st, &cmd)?;

    open_proc_fd(st)?;

    // We need *some* mountpoint where we can mount the root tmpfs.
    let base_path: &Path = Path::new("/tmp");

    let event_fd: RawFd = create_event_fd(st)?;

    // We block sigchild here so that we can use signalfd in the monitor.
    block_sigchild()?;

    let clone_flags: c_int = build_clone_flags(st)?;

    let (child_wait_fd, setup_finished_pipe) = create_sync_fds(st)?;

    join_userns_before_clone(st)?;

    let intermediate_pids_sockets = prepare_intermediate_pids(st);

    preflight(st)?;

    prepare_sandbox_cgroup(st);

    // The boundary. Everything above returns errors for the caller to handle;
    // everything below runs in the sandboxed child, where a half-built sandbox
    // must never reach execve, so failures there end the process.
    // Installed here, in the launcher, and before the clone: seccomp filters
    // are inherited, so one filter covers the sandbox and everything it forks,
    // while the listener stays in the process outside. Nothing inside the
    // sandbox ever holds the descriptor that supervises it, and no descriptor
    // has to be passed anywhere.
    //
    // [spec:sandbox:req:seccomp.exec-log]
    if st.opt_log_exec_fd != -1 {
        st.exec_listener = Some(crate::exec_log::install()?);
    }

    // Recorded before the clone so the sandbox side inherits it; assigned only
    // on that side, because writing it here would overwrite the launcher's own
    // expectation with its own pid and make it kill itself at the first check.
    // SAFETY: getpid() takes no arguments and cannot fail.
    let launcher_pid = unsafe { libc::getpid() };
    let pid = clone_sandbox_process(st, clone_flags)?;

    // In C, ns_uid/ns_gid are assigned here and again in the child branch
    // below; the assignment here is dead in the parent branch (which returns
    // via monitor_child) so the binding is deferred to the child branch.
    if pid != 0 {
        // Parent, outside sandbox, privileged (initially)
        return Ok(run_monitor_parent(
            st,
            pid,
            intermediate_pids_sockets,
            child_wait_fd,
            event_fd,
            setup_finished_pipe,
        ));
    }

    if clone_flags & libc::CLONE_NEWPID as c_int == 0 {
        st.expected_parent = launcher_pid;
    } else {
        // A new pid namespace makes the recorded pid meaningless rather than
        // wrong: the launcher is not numbered in the namespace the sandbox side
        // now lives in, and `getppid()` there answers 0 for exactly that
        // reason. Nothing nameable to expect, so nothing to compare.
        forget_expected_parent(st);
    }

    join_pidns_and_fork(st, intermediate_pids_sockets);

    // Child, in sandbox, privileged in the parent or in the user namespace.

    sandbox_wait_and_switch_user(st, child_wait_fd);

    join_sandbox_cgroup(st);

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
        return Ok(rc);
    }

    Ok(exec_sandbox_command(st, &cmd, &setup_finished_pipe))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The preflight's `close_range` probe must close nothing.
    ///
    /// It runs on every invocation that asks for `--close-fds`, before the
    /// sandbox exists, and its whole purpose is to ask whether the syscall is
    /// there. A range that could contain a live descriptor would make the
    /// question destroy the thing it was asked about — and it would do so in the
    /// launcher, taking the caller's descriptors with it.
    //
    // [spec:sandbox:req:hardening.preflight/test]
    #[test]
    fn the_close_range_probe_closes_nothing() {
        let file = std::fs::File::open("/proc/self/status").expect("open something to lose");

        match close_range(u32::MAX, u32::MAX) {
            Ok(()) => {}
            // A kernel without the syscall, which is the answer being sought.
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::ENOSYS), "{e}"),
        }

        let mut byte = [0u8; 1];
        assert!(
            rustix::io::read(file.as_fd(), &mut byte).is_ok(),
            "the probe closed a live descriptor"
        );
    }
}
