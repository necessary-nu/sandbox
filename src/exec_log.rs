//! Recording every program the sandbox executes.
//!
//! A seccomp filter that answers `SECCOMP_RET_USER_NOTIF` for `execve` and
//! `execveat` turns each one into a message on a descriptor, which something
//! outside the sandbox reads, records, and then tells the kernel to carry on
//! with. The sandboxed program is not modified, not traced, and cannot opt out.
//!
//! The filter is installed by the *launcher*, before it clones the sandbox.
//! Seccomp filters are inherited, so the sandbox and everything it forks are
//! covered by one filter whose listener never leaves the process outside — no
//! descriptor is passed anywhere and nothing inside the sandbox holds the thing
//! that supervises it. The launcher never calls `execve` itself, so it cannot
//! notify itself and wait for an answer it is the one who owes.
//!
//! **This is a record, not a boundary, and the difference is not academic.**
//! What gets logged is the path the caller passed, read out of its memory; a
//! process with a second thread can rewrite that memory after the read and
//! before the kernel resolves it, so a program that wants to be logged as
//! something other than what it ran can be. That is inherent to inspecting
//! arguments rather than outcomes, and is the same reason
//! `SECCOMP_USER_NOTIF_FLAG_CONTINUE` may not be used to make security
//! decisions. For seeing which toolchain a build actually reached for it is
//! exactly right; for deciding whether to trust a build it is not evidence.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;

use crate::bpf::{Action, Filter};
use crate::error::Result;
use crate::utils;

/// `SECCOMP_SET_MODE_FILTER`, which `prctl(PR_SET_SECCOMP)` cannot express
/// because it has no way to hand a descriptor back.
const SET_MODE_FILTER: libc::c_uint = 1;

/// `SECCOMP_FILTER_FLAG_NEW_LISTENER`: the flag that makes the call return a
/// descriptor rather than nothing.
const FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: let the syscall run as it would have.
const RESP_CONTINUE: u32 = 1;

// The three ioctls a listener answers, spelled out because the libc crate does
// not carry them. `_IOC(dir, '!', nr, size)`, as <linux/seccomp.h> builds them.
// `libc::Ioctl` and not a fixed width: the request argument is `c_ulong` on
// glibc and `c_int` on musl, so a constant typed either way compiles on one
// libc and not the other. The alias is the type the call actually takes.
//
// Written as a `u32` bit pattern and cast, because the encoding puts the
// direction in the top two bits and `0xc000_0000` is not a positive `i32`.
// The cast is the same thirty-two bits either way: zero-extended where the
// request is unsigned and wide, negative where it is a signed int, and the
// kernel reads the bits.
const NOTIF_RECV: libc::Ioctl = 0xc050_2100_u32 as libc::Ioctl;
const NOTIF_SEND: libc::Ioctl = 0xc018_2101_u32 as libc::Ioctl;
const NOTIF_ID_VALID: libc::Ioctl = 0x4008_2102_u32 as libc::Ioctl;

/// `struct seccomp_data`, the 64 bytes a filter sees.
#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

/// `struct seccomp_notif`, what `NOTIF_RECV` fills in.
#[repr(C)]
#[derive(Clone, Copy)]
struct Notif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

/// `struct seccomp_notif_resp`, what `NOTIF_SEND` takes.
#[repr(C)]
#[derive(Clone, Copy)]
struct NotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

/// The filter: notify on the two ways to execute a program, allow everything
/// else.
///
/// `execveat` is not an alternative spelling of `execve` that only exotic
/// programs use -- it is what `fexecve` is built on, and a filter that watched
/// only `execve` would report a build as having run nothing at all.
//
// [spec:sandbox:req:seccomp.exec-log]
fn filter() -> Result<Vec<libc::sock_filter>> {
    let mut filter = Filter::new(Action::Allow);
    filter.on_syscall(exec_nr(libc::SYS_execve), Action::Notify);
    filter.on_syscall(exec_nr(libc::SYS_execveat), Action::Notify);
    filter.build()
}

/// A syscall number as the filter wants it.
fn exec_nr(nr: libc::c_long) -> u32 {
    u32::try_from(nr).expect("a syscall number is small and positive")
}

/// Install the filter and keep the listener.
///
/// `PR_SET_NO_NEW_PRIVS` first, because an unprivileged process may not install
/// a filter without it. It is irreversible, and harmless here for the same
/// reason the listener is safe here: this process does not go on to execute
/// anything.
///
/// # Errors
///
/// Returns the error from `prctl` or from `seccomp(2)`. `ENOSYS` or `EINVAL`
/// from the latter is a kernel without user notification, which arrived in
/// Linux 5.0.
///
/// # Panics
///
/// If the assembled filter does not fit a `sock_fprog`, or the kernel returns a
/// descriptor number that is not one. Neither is reachable: the filter is four
/// instructions and a descriptor is an `int`.
//
// [spec:sandbox:req:seccomp.exec-log]
pub fn install() -> Result<OwnedFd> {
    let program = filter()?;
    let prog = libc::sock_fprog {
        len: u16::try_from(program.len()).expect("the filter is far shorter than 65535"),
        filter: program.as_ptr().cast_mut(),
    };

    // SAFETY: prctl(PR_SET_NO_NEW_PRIVS) takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(crate::error::Error::with_source(
            "prctl(PR_SET_NO_NEW_PRIVS) for --log-exec",
            io::Error::last_os_error(),
        ));
    }

    // SAFETY: `prog` points at `program`, which outlives the call; the kernel
    // copies the filter rather than retaining the pointer.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::c_ulong::from(SET_MODE_FILTER),
            FLAG_NEW_LISTENER,
            &raw const prog,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        let hint = match e.raw_os_error() {
            Some(libc::ENOSYS | libc::EINVAL) => {
                " (--log-exec needs seccomp user notification, which arrived in Linux 5.0)"
            }
            _ => "",
        };
        return Err(crate::error::Error::with_source(
            format!("seccomp(SECCOMP_SET_MODE_FILTER, NEW_LISTENER){hint}"),
            e,
        ));
    }

    let fd = RawFd::try_from(fd).expect("a descriptor number fits an int");
    // SAFETY: the descriptor was just created by this call and is not held
    // anywhere else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    Ok(fd)
}

/// Take the one notification the listener is holding, record it, and let it
/// proceed.
///
/// **Called only when `poll` has said the listener is readable.** Receiving is
/// what the interface offers and it blocks; `O_NONBLOCK` does not change that
/// -- measured, on 6.12: the flag is accepted, reads back as set, and
/// `SECCOMP_IOCTL_NOTIF_RECV` waits regardless. So readiness is asked of `poll`,
/// which the listener does support, and exactly one notification is taken per
/// answer. Several pending ones are handled across successive turns of the
/// monitor's loop, which reports the descriptor readable until they are gone.
///
/// A notification is a process stopped in the middle of `execve`, so everything
/// here is careful to finish: a monitor that got stuck holding one would hang
/// the sandbox, not just lose a record.
//
// [spec:sandbox:req:seccomp.exec-log]
pub fn record_one(listener: BorrowedFd<'_>, out: RawFd) {
    {
        // The kernel requires the structure zeroed before each receive.
        let mut notif: Notif = unsafe { std::mem::zeroed() };
        // SAFETY: `notif` is a live, correctly-sized seccomp_notif.
        let rc = unsafe { libc::ioctl(listener.as_raw_fd(), NOTIF_RECV, &raw mut notif) };
        if rc != 0 {
            // ENOENT: the target died between the kernel queueing this and us
            // asking for it. Nothing to record and nothing to answer.
            return;
        }

        let path = read_target_path(&notif);

        // Ask whether the notification is still live *after* reading the
        // target's memory. Without this the pid may have been recycled and the
        // bytes read belong to some other process entirely.
        let mut id = notif.id;
        // SAFETY: `id` is a live u64 for the duration of the call.
        let live = unsafe { libc::ioctl(listener.as_raw_fd(), NOTIF_ID_VALID, &raw mut id) } == 0;

        if live && out != -1 {
            let found = path.as_deref().is_some_and(|p| exists_for(notif.pid, p));
            record(out, notif.pid, path.as_deref(), found);
        }

        let resp = NotifResp {
            id: notif.id,
            val: 0,
            error: 0,
            flags: RESP_CONTINUE,
        };
        // SAFETY: `resp` is a live, correctly-sized seccomp_notif_resp.
        let sent = unsafe { libc::ioctl(listener.as_raw_fd(), NOTIF_SEND, &raw const resp) };
        if sent != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            // A kernel that has user notification but not CONTINUE, which
            // arrived in 5.5. Nothing else answers EINVAL here, and carrying on
            // would leave this process and every one after it stopped inside
            // execve forever -- a hang rather than a missing record, so it is
            // said plainly instead.
            utils::die(
                "--log-exec: this kernel cannot be told to continue a notified syscall \
                 (SECCOMP_USER_NOTIF_FLAG_CONTINUE arrived in Linux 5.5)",
            );
        }
    }
}

/// The path the notified syscall was given, read out of the process that made
/// it.
///
/// `execveat` puts its path in the second argument, after the directory
/// descriptor, and with `AT_EMPTY_PATH` puts it nowhere at all -- the file is
/// the descriptor, which `/proc/<pid>/fd` names.
fn read_target_path(notif: &Notif) -> Option<OsString> {
    let execveat = i64::from(notif.data.nr) == libc::SYS_execveat;
    let at = if execveat {
        notif.data.args[1]
    } else {
        notif.data.args[0]
    };

    let read = read_c_string(notif.pid, at);
    match read {
        Some(path) if !path.is_empty() => Some(path),
        // An empty path with a descriptor is fexecve: ask /proc what the
        // descriptor is, which is a resolved answer rather than a requested one.
        _ if execveat => {
            let dirfd = notif.data.args[0].cast_signed();
            utils::readlink_malloc(std::path::Path::new(&format!(
                "/proc/{}/fd/{dirfd}",
                notif.pid
            )))
            .ok()
            .map(std::path::PathBuf::into_os_string)
        }
        _ => None,
    }
}

/// Whether the file the target named is there, asked from the target's own root.
///
/// A program looking for `cc` calls `execve` once per `$PATH` entry and gets
/// `ENOENT` for all but one, so most records are attempts rather than
/// executions. The notification arrives *before* the syscall runs, so its
/// outcome is not knowable here -- but whether the file exists is, and it
/// separates the eight probes from the one that ran.
///
/// Resolved through `/proc/<pid>/root` and `/proc/<pid>/cwd` because the path is
/// the sandbox's, not this process's: the same name means different files on
/// the two sides of the mount namespace, and the sandbox's is the one that was
/// meant.
fn exists_for(pid: u32, path: &std::ffi::OsStr) -> bool {
    let path = std::path::Path::new(path);
    let base = if path.is_absolute() {
        format!("/proc/{pid}/root")
    } else {
        format!("/proc/{pid}/cwd")
    };
    let mut full = std::path::PathBuf::from(base);
    full.push(path.strip_prefix("/").unwrap_or(path));
    std::fs::metadata(full).is_ok()
}

/// Read a NUL-terminated string out of another process's memory.
fn read_c_string(pid: u32, at: u64) -> Option<OsString> {
    let mem = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `buf` is a live, owned allocation of the length passed.
    let n = unsafe {
        libc::pread(
            mem.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            i64::try_from(at).ok()?,
        )
    };
    let n = usize::try_from(n).ok()?;
    buf.truncate(n);
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    buf.truncate(end);
    Some(OsString::from_vec(buf))
}

/// Write one record.
///
/// A line of JSON per execution, so that a caller reading this with a pipe gets
/// whole records as they happen rather than having to wait for the sandbox to
/// finish and parse a document.
fn record(out: RawFd, pid: u32, path: Option<&std::ffi::OsStr>, found: bool) {
    let mut line = format!("{{ \"pid\": {pid}, \"found\": {found}, \"path\": ");
    match path {
        Some(path) => {
            line.push('"');
            escape_json_into(
                &mut line,
                crate::path::path_bytes(std::path::Path::new(path)),
            );
            line.push('"');
        }
        // Unreadable rather than absent: the process was gone before its own
        // path could be read. Saying null is honest; omitting the record would
        // lose the fact that something ran.
        None => line.push_str("null"),
    }
    line.push_str(" }\n");

    // SAFETY: `out` is the caller's descriptor, which stays open for the
    // lifetime of the sandbox; the slice is a live local.
    let _ = unsafe { libc::write(out, line.as_ptr().cast::<libc::c_void>(), line.len()) };
}

/// Escape bytes into a JSON string body.
///
/// A path is bytes, not text: anything that is not valid UTF-8 is written as
/// escapes rather than replaced, so a record round-trips to the same bytes.
fn escape_json_into(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{b:04x}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The filter notifies on both ways to execute a program and allows the
    /// rest. A filter that watched only `execve` would report a build that used
    /// `fexecve` as having run nothing.
    //
    // [spec:sandbox:req:seccomp.exec-log/test]
    #[test]
    fn both_exec_syscalls_are_notified_and_nothing_else_is() {
        let prog = filter().expect("the filter assembles");
        let notify = Action::Notify.ret_word();

        for nr in [libc::SYS_execve, libc::SYS_execveat] {
            let data = seccomp_data(exec_nr(nr));
            assert_eq!(crate::bpf::evaluate(&prog, &data), notify, "nr {nr}");
        }

        // Everything a build otherwise does runs untouched.
        for nr in [libc::SYS_openat, libc::SYS_read, libc::SYS_write] {
            let data = seccomp_data(exec_nr(nr));
            assert_eq!(
                crate::bpf::evaluate(&prog, &data),
                libc::SECCOMP_RET_ALLOW,
                "nr {nr}"
            );
        }
    }

    /// Paths are bytes. A record has to survive one that is not text, and one
    /// containing the characters that would otherwise end the string.
    //
    // [spec:sandbox:req:seccomp.exec-log/test]
    #[test]
    fn a_record_escapes_what_would_break_it() {
        let mut out = String::new();
        escape_json_into(&mut out, b"/usr/bin/cc1");
        assert_eq!(out, "/usr/bin/cc1");

        let mut out = String::new();
        escape_json_into(&mut out, b"/tmp/a\"b\\c\nd");
        assert_eq!(out, "/tmp/a\\\"b\\\\c\\nd");

        // Not UTF-8, and not replaced with anything that loses the bytes.
        let mut out = String::new();
        escape_json_into(&mut out, b"/tmp/\xff\xfe");
        assert_eq!(out, "/tmp/\\u00ff\\u00fe");
    }

    fn seccomp_data(nr: u32) -> [u8; 64] {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&crate::bpf::native_audit_arch().to_ne_bytes());
        data
    }
}
