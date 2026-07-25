// Low-level helpers: logging, fatal-error reporting, allocation wrappers,
// path/string utilities, file I/O, and raw syscall wrappers. Syscalls go
// through `rustix` where a safe wrapper exists and through `libc` otherwise;
// filesystem paths are `&Path` / `PathBuf` (which `rustix` accepts directly),
// other C `char *` values map to `&CStr` / `CString`, and the `die*` family
// maps to `-> !` functions that exit the process.
//
// File descriptors are typed: a helper that only *uses* a descriptor takes a
// `BorrowedFd<'_>` (the caller owns it and keeps it open across the call), and
// one that hands a descriptor back returns an `OwnedFd`, which closes it on
// drop. `RawFd` survives only where a descriptor is genuinely a bare number:
// the `fdwalk` callback, which is handed every open descriptor of the process
// by number so that the caller can close ones it does not own.
//
// Fallible helpers return `io::Result`: a failing syscall hands its
// `rustix::io::Errno` straight back to the caller (as an `io::Error`) instead
// of leaving it in the C global, and the `die_with_*` family takes the error it
// is to report as an argument.
//
// `c_int` survives only where a value really is handed to (or comes back from)
// libc: the raw `pivot_root` status.
//
// The environment is read and written through `std::env`; only `clearenv` stays
// on libc, as std has no equivalent (see `xclearenv`).

use std::env;
use std::ffi::{c_int, c_void, CStr, CString, OsStr};
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{Dir, Mode, OFlags};
use rustix::io::retry_on_intr;
use rustix::net::{
    recvmsg, sendmsg, socketpair, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage,
    RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    UCred,
};

/// An OS error rendered the way C's `strerror` rendered it: the bare message,
/// with none of the ` (os error N)` suffix that `io::Error`'s `Display` appends.
/// This tool's diagnostics (which the test suite matches on) must read exactly
/// "Invalid argument", not "Invalid argument (os error 22)".
pub fn error_message(err: &io::Error) -> String {
    let text = err.to_string();
    // Only an OS error carries the suffix, and it is always the tail of the
    // rendering; anything else (an `ErrorKind`-only error) is left alone.
    if err.raw_os_error().is_some() && text.ends_with(')') {
        if let Some(cut) = text.rfind(" (os error ") {
            return text[..cut].to_owned();
        }
    }
    text
}

// Path helpers live in `crate::path`; re-exported so callers can keep
// reaching for them through `utils`.
pub use crate::path::{
    cstr_to_path, get_newroot_path, get_oldroot_path, has_path_prefix, path_append, path_bytes,
    path_child, path_equal, path_from_bytes, path_from_vec, path_to_cstring,
};

pub static BWRAP_LEVEL_PREFIX: AtomicBool = AtomicBool::new(false);

fn log_message(severity: i32, message: &str, detail: Option<&str>) {
    let mut line = String::new();
    if BWRAP_LEVEL_PREFIX.load(Ordering::Relaxed) {
        line.push_str(&format!("<{severity}>"));
    }
    line.push_str("sandbox: ");
    line.push_str(message);
    if let Some(detail) = detail {
        line.push_str(&format!(": {detail}"));
    }
    line.push('\n');
    eprint!("{line}");
}

pub fn log(severity: i32, message: &str) {
    log_message(severity, message, None);
}

pub fn warn(message: &str) {
    log(libc::LOG_WARNING, message);
}

// The error to report is passed in rather than read out of a global; `Into` so
// that a caller can hand over either an `io::Error` or a `rustix::io::Errno`.
pub fn die_with_error(message: &str, err: impl Into<io::Error>) -> ! {
    let err = err.into();
    log_message(libc::LOG_ERR, message, Some(&error_message(&err)));
    process::exit(1);
}

pub fn die_with_mount_error(message: &str, err: impl Into<io::Error>) -> ! {
    let err = err.into();
    log_message(libc::LOG_ERR, message, Some(&mount_error_message(&err)));
    process::exit(1);
}

pub fn die(message: &str) -> ! {
    log_message(libc::LOG_ERR, message, None);
    process::exit(1);
}

pub fn die_unless_label_valid(_label: &CStr) {
    // Built without SELINUX support.
    die("labeling not supported on this system");
}

pub fn die_oom() -> ! {
    eprintln!("Out of memory");
    process::exit(1);
}

// Fork, return in child, exiting the previous parent.
pub fn fork_intermediate_child() {
    // SAFETY: `fork` has no safe wrapper in std. It is unsafe in general
    // because the child may only run async-signal-safe code, which holds here:
    // the child returns immediately and the parent only calls `exit`.
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        die_with_error("Can't fork for --pidns", io::Error::last_os_error());
    }

    // The parent process is not needed.
    if pid != 0 {
        process::exit(0);
    }
}

pub fn xstrdup(str: &CStr) -> CString {
    CString::from(str)
}

// ---------------------------------------------------------------------------
// Path <-> bytes bridges
// ---------------------------------------------------------------------------
// A Linux path is an arbitrary sequence of non-NUL bytes, not text, so paths
// only ever cross between `Path` and raw bytes through `OsStr`/`OsString`.
// Going via `str`/`String` (or `to_string_lossy`) would corrupt a path that is
// not valid UTF-8, so it is never done.

pub fn has_prefix(str: &CStr, prefix: &CStr) -> bool {
    str.to_bytes().starts_with(prefix.to_bytes())
}

pub fn xclearenv() {
    // SAFETY: `clearenv` has no std equivalent (iterating `env::vars` and
    // removing each is a different operation, and would not report failure),
    // and the environment is not concurrently mutated here. Mutating the
    // environment is inherently racy against other threads reading it, which
    // is why std's own `set_var`/`remove_var` are being made `unsafe` too;
    // The sandbox is single-threaded at these call sites.
    if unsafe { libc::clearenv() } != 0 {
        die_with_error("clearenv failed", io::Error::last_os_error());
    }
}

// The two conditions under which setenv(3)/unsetenv(3) fail with EINVAL: an
// empty name, or one containing '='. (A `&CStr` can hold neither a NULL nor an
// embedded NUL, so those C failure modes cannot arise here.) `env::set_var` and
// `env::remove_var` *panic* on exactly these names instead of reporting the
// failure the C code checks for, so they are rejected before the call and
// reported the way C did.
fn env_name_is_valid(name: &CStr) -> bool {
    let bytes = name.to_bytes();
    !bytes.is_empty() && !bytes.contains(&b'=')
}

pub fn xsetenv(name: &CStr, value: &CStr, overwrite: bool) {
    if !env_name_is_valid(name) {
        die("setenv failed");
    }

    let name = OsStr::from_bytes(name.to_bytes());

    // `env::set_var` always overwrites, so `overwrite == 0` becomes the
    // "leave any existing value alone" check setenv(3) does for us.
    if !overwrite && env::var_os(name).is_some() {
        return;
    }

    env::set_var(name, OsStr::from_bytes(value.to_bytes()));
}

pub fn xunsetenv(name: &CStr) {
    if !env_name_is_valid(name) {
        die("unsetenv failed");
    }

    env::remove_var(OsStr::from_bytes(name.to_bytes()));
}

pub fn strconcat(s1: Option<&CStr>, s2: Option<&CStr>) -> CString {
    let mut res: Vec<u8> = Vec::new();
    if let Some(s1) = s1 {
        res.extend_from_slice(s1.to_bytes());
    }
    if let Some(s2) = s2 {
        res.extend_from_slice(s2.to_bytes());
    }
    CString::new(res).unwrap()
}

pub fn strconcat3(s1: Option<&CStr>, s2: Option<&CStr>, s3: Option<&CStr>) -> CString {
    let mut res: Vec<u8> = Vec::new();
    if let Some(s1) = s1 {
        res.extend_from_slice(s1.to_bytes());
    }
    if let Some(s2) = s2 {
        res.extend_from_slice(s2.to_bytes());
    }
    if let Some(s3) = s3 {
        res.extend_from_slice(s3.to_bytes());
    }
    CString::new(res).unwrap()
}

// C's varargs xasprintf: callers pre-format and pass the result; die_oom on an
// embedded NUL (the C path can't produce one).
pub fn xasprintf(formatted: &str) -> CString {
    match CString::new(formatted) {
        Ok(s) => s,
        Err(_) => die_oom(),
    }
}

// Invoke `cb` for every open descriptor of the process. The C helper let the
// callback abort the walk by returning non-zero and propagated that value out;
// no caller ever did, so the callback simply returns nothing.
pub fn fdwalk(proc_fd: BorrowedFd<'_>, cb: &mut dyn FnMut(RawFd)) {
    let dfd = match retry_on_intr(|| {
        rustix::fs::openat(
            proc_fd,
            c"self/fd",
            OFlags::DIRECTORY
                | OFlags::RDONLY
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC
                | OFlags::NOCTTY,
            Mode::empty(),
        )
    }) {
        Ok(fd) => fd,
        Err(_) => return,
    };

    // The directory fd is consumed by `Dir`; remember its raw value so we can
    // skip it during iteration (mirroring the C `dirfd(d)` check).
    let dirfd_raw = dfd.as_raw_fd();
    if let Ok(mut dir) = Dir::new(dfd) {
        while let Some(entry) = dir.read() {
            let entry = match entry {
                Ok(e) => e,
                // readdir() returning an error is treated like end-of-directory.
                Err(_) => break,
            };
            let name = entry.file_name().to_bytes();

            if name.first() == Some(&b'.') {
                continue;
            }

            // The C code uses strtol() and requires the whole name to be a
            // decimal number with no trailing garbage and no overflow.
            let l: i64 = match std::str::from_utf8(name).ok().and_then(|s| s.parse().ok()) {
                Some(v) => v,
                None => continue,
            };

            let fd = l as RawFd;

            if fd as i64 != l {
                continue;
            }

            if fd == dirfd_raw {
                continue;
            }

            cb(fd);
        }

        return;
    }

    // Left on libc: rustix exposes no _SC_OPEN_MAX. The nearest equivalent,
    // getrlimit(RLIMIT_NOFILE), is what glibc derives this from, but not by a
    // relation this code can restate: glibc truncates `rlim_cur` to `int`
    // (so RLIM_INFINITY comes back as -1, i.e. "walk nothing"), while rustix
    // models the same limit as `Option<u64>`. Rather than guess at the
    // conversion for this fallback walk, the query stays as it was.
    // SAFETY: `sysconf` is a pure query; it takes a plain int and touches no
    // caller memory.
    let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) } as RawFd;

    let mut fd = 0;
    while fd < open_max {
        cb(fd);
        fd += 1;
    }
}

// Fails with ENOSPC on a short write.
pub fn write_to_fd(fd: BorrowedFd<'_>, content: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    let mut len = content.len();

    while len > 0 {
        match rustix::io::write(fd, &content[off..]) {
            Ok(0) => {
                // Unexpected short write, should not happen when writing to a file.
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            Ok(n) => {
                len -= n;
                off += n;
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }

    Ok(())
}

// Fails with ENOSPC on a short write.
pub fn write_file_at(dfd: BorrowedFd<'_>, path: &Path, content: Option<&CStr>) -> io::Result<()> {
    let fd = retry_on_intr(|| {
        rustix::fs::openat(dfd, path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
    })?;

    // The descriptor is closed by dropping it on the way out, on both paths.
    match content {
        Some(content) => write_to_fd(fd.as_fd(), content.to_bytes()),
        None => Ok(()),
    }
}

// Fails with ENOSPC on a short write.
pub fn create_file(path: &Path, mode: libc::mode_t, content: Option<&CStr>) -> io::Result<()> {
    // creat(path, mode) == open(path, O_WRONLY | O_CREAT | O_TRUNC, mode).
    let fd = retry_on_intr(|| {
        rustix::fs::open(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
            Mode::from_bits_retain(mode as _),
        )
    })?;

    match content {
        Some(content) => write_to_fd(fd.as_fd(), content.to_bytes()),
        None => Ok(()),
    }
}

pub fn ensure_file(path: &Path, mode: libc::mode_t) -> io::Result<()> {
    // We check this ahead of time, otherwise the create file will fail in the
    // read-only case with EROFS instead of EEXIST. Any non-directory is an
    // acceptable mount point; a dangling symlink shows up as S_ISLNK.
    if let Ok(buf) = rustix::fs::stat(path) {
        if (buf.st_mode & libc::S_IFMT) != libc::S_IFDIR
            && (buf.st_mode & libc::S_IFMT) != libc::S_IFLNK
        {
            return Ok(());
        }
    }

    match create_file(path, mode, None) {
        // Someone else won the race; the file we wanted is there either way.
        Err(e) if e.raw_os_error() != Some(libc::EEXIST) => Err(e),
        _ => Ok(()),
    }
}

const BUFSIZE: usize = 8192;

// Fails with ENOSPC on a short write.
pub fn copy_file_data(sfd: BorrowedFd<'_>, dfd: BorrowedFd<'_>) -> io::Result<()> {
    let mut buffer = [0u8; BUFSIZE];

    loop {
        let bytes_read = match rustix::io::read(sfd, &mut buffer) {
            Ok(n) => n,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        };

        if bytes_read == 0 {
            break;
        }

        write_to_fd(dfd, &buffer[..bytes_read])?;
    }

    Ok(())
}

// Fails with ENOSPC on a short write.
pub fn copy_file(src_path: &Path, dst_path: &Path, mode: libc::mode_t) -> io::Result<()> {
    let sfd = retry_on_intr(|| {
        rustix::fs::open(src_path, OFlags::CLOEXEC | OFlags::RDONLY, Mode::empty())
    })?;

    // creat(path, mode) == open(path, O_WRONLY | O_CREAT | O_TRUNC, mode).
    let dfd = retry_on_intr(|| {
        rustix::fs::open(
            dst_path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
            Mode::from_bits_retain(mode as _),
        )
    })?;

    copy_file_data(sfd.as_fd(), dfd.as_fd())
}

// Always ensures a terminating zero.
pub fn load_file_data(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    let mut data: Vec<u8> = Vec::new();
    let mut data_read: libc::ssize_t = 0;
    let mut data_len: libc::ssize_t = 4080;
    data.resize(data_len as usize, 0);

    loop {
        if data_len == data_read + 1 {
            if data_len > libc::ssize_t::MAX / 2 {
                return Err(io::Error::from_raw_os_error(libc::EFBIG));
            }

            data_len *= 2;
            data.resize(data_len as usize, 0);
        }

        let start = data_read as usize;
        let count = (data_len - data_read - 1) as usize;
        let res = retry_on_intr(|| rustix::io::read(fd, &mut data[start..start + count]))?
            as libc::ssize_t;

        data_read += res;

        if res == 0 {
            break;
        }
    }

    data[data_read as usize] = 0;
    data.truncate(data_read as usize + 1);

    Ok(data)
}

// Always ensures a terminating zero.
pub fn load_file_at(dfd: BorrowedFd<'_>, path: &Path) -> io::Result<Vec<u8>> {
    let fd = retry_on_intr(|| {
        rustix::fs::openat(dfd, path, OFlags::CLOEXEC | OFlags::RDONLY, Mode::empty())
    })?;

    load_file_data(fd.as_fd())
}

// The file-type bits (S_IFMT) of `pathname`.
pub fn get_file_mode(pathname: &Path) -> io::Result<u32> {
    let buf = rustix::fs::stat(pathname)?;

    Ok((buf.st_mode & libc::S_IFMT) as u32)
}

pub fn ensure_dir(path: &Path, mode: libc::mode_t) -> io::Result<()> {
    // We check this ahead of time, otherwise the mkdir call can fail in the
    // read-only case with EROFS instead of EEXIST on some filesystems (such as
    // NFS). We follow symlinks: it's OK if path is a symlink to a directory.
    if let Ok(buf) = rustix::fs::stat(path) {
        if (buf.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }

        return Ok(());
    }

    match rustix::fs::mkdir(path, Mode::from_bits_retain(mode as _)) {
        // Someone else won the race; the directory we wanted is there either way.
        Err(e) if e != rustix::io::Errno::EXIST => Err(e.into()),
        _ => Ok(()),
    }
}

pub fn mkdir_with_parents(
    pathname: &Path,
    mode: libc::mode_t,
    create_last: bool,
) -> io::Result<()> {
    // The C code worked on a mutable copy of the path, NUL-terminating it at
    // the separator it had reached and handing that prefix to ensure_dir();
    // here the prefix is simply a subslice of the path's bytes.
    let fn_ = path_bytes(pathname);
    if fn_.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }

    let mut p = 0usize;
    while p < fn_.len() && fn_[p] == b'/' {
        p += 1;
    }

    loop {
        while p < fn_.len() && fn_[p] != b'/' {
            p += 1;
        }

        let at_end = p >= fn_.len();

        if !create_last && at_end {
            break;
        }

        let elem = path_from_bytes(&fn_[..p]);
        ensure_dir(elem, mode)?;

        if !at_end {
            p += 1;
            while p < fn_.len() && fn_[p] == b'/' {
                p += 1;
            }
        } else {
            break;
        }
    }

    Ok(())
}

// Send a ucred with current pid/uid/gid over a socket, read back with
// read_pid_from_socket(); the kernel translates it between namespaces.
pub fn send_pid_on_socket(sockfd: BorrowedFd<'_>) {
    let buf = [0u8; 1];
    let iov = [IoSlice::new(&buf)];

    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut cmsg_buf = SendAncillaryBuffer::new(&mut space);
    let cred = UCred {
        pid: rustix::process::getpid(),
        uid: rustix::process::geteuid(),
        gid: rustix::process::getegid(),
    };
    cmsg_buf.push(SendAncillaryMessage::ScmCredentials(cred));

    retry_on_intr(|| sendmsg(sockfd, &iov, &mut cmsg_buf, SendFlags::empty()))
        .unwrap_or_else(|e| die_with_error("Can't send pid", e));
}

// Both ends are returned owned: the caller closes each by dropping it.
pub fn create_pid_socketpair() -> (OwnedFd, OwnedFd) {
    let (sock0, sock1) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap_or_else(|e| die_with_error("Can't create intermediate pids socket", e));

    rustix::net::sockopt::set_socket_passcred(sock0.as_fd(), true)
        .unwrap_or_else(|e| die_with_error("Can't set SO_PASSCRED", e));

    (sock0, sock1)
}

pub fn read_pid_from_socket(sockfd: BorrowedFd<'_>) -> libc::pid_t {
    let mut recv_buf = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut recv_buf)];

    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut cmsg_buf = RecvAncillaryBuffer::new(&mut space);

    retry_on_intr(|| recvmsg(sockfd, &mut iov, &mut cmsg_buf, RecvFlags::empty()))
        .unwrap_or_else(|e| die_with_error("Can't read pid from socket", e));

    // No ancillary data at all corresponds to the C `msg_controllen == 0` case.
    let mut saw_any = false;
    for msg in cmsg_buf.drain() {
        saw_any = true;
        if let RecvAncillaryMessage::ScmCredentials(cred) = msg {
            return cred.pid.as_raw_pid();
        }
    }

    if !saw_any {
        die("Unexpected short read from pid socket");
    }

    die("No pid returned on socket");
}

pub fn readlink_malloc(pathname: &Path) -> io::Result<PathBuf> {
    // rustix::fs::readlink grows its buffer internally and returns a NUL-
    // terminated CString of the link target (never containing an interior NUL).
    let target = rustix::fs::readlink(pathname, Vec::new())?;
    Ok(path_from_vec(target.into_bytes()))
}

/// Invoke `clone(2)` directly, bypassing glibc's wrapper (and therefore its
/// pthread/TLS bookkeeping), exactly as the C code does.
///
/// # Safety
///
/// `clone` is a raw syscall and cannot be made safe:
///
/// - `child_stack` must either be null (the child shares the caller's stack,
///   only valid when the caller blocks until the child execs or exits) or point
///   to the top of a suitably aligned, writable region that stays valid for the
///   whole lifetime of the child.
/// - `flags` must be a valid combination for the requested sharing; sharing the
///   address space or file descriptor table (e.g. `CLONE_VM`) makes the child
///   alias the parent's memory, so the caller is responsible for any resulting
///   data races.
/// - Because glibc's internal state (TLS, the pthread cache, malloc arenas) is
///   not updated, the child may only run async-signal-safe code until it execs
///   or exits.
///
/// Returns the raw `clone(2)` result: the child pid in the parent, 0 in the
/// child, or -1 with errno set.
pub unsafe fn raw_clone(flags: libc::c_ulong, child_stack: *mut c_void) -> libc::pid_t {
    // On s390 and cris the order of the first and second arguments of the raw
    // clone() system call is reversed.
    #[cfg(target_arch = "s390x")]
    {
        libc::syscall(libc::SYS_clone, child_stack, flags) as libc::pid_t
    }
    #[cfg(not(target_arch = "s390x"))]
    {
        libc::syscall(libc::SYS_clone, flags, child_stack) as libc::pid_t
    }
}

/// Invoke `pivot_root(2)` directly; glibc provides no wrapper for it.
///
/// # Safety
///
/// The arguments themselves are checked by the kernel, but the call replaces
/// the mount root of the calling mount namespace, which invalidates every path
/// the process (and the Rust runtime) may still be holding — including the
/// paths behind already-open descriptors that later code resolves via
/// `/proc/self/fd`. The caller must have unshared its mount namespace and must
/// be prepared for all absolute paths to change meaning on return.
///
/// Returns the raw syscall status: 0 on success, -1 with errno set on failure.
pub unsafe fn pivot_root(new_root: &Path, put_old: &Path) -> c_int {
    // The raw syscall needs NUL-terminated bytes; both locals outlive the call.
    let new_root = path_to_cstring(new_root);
    let put_old = path_to_cstring(put_old);
    libc::syscall(libc::SYS_pivot_root, new_root.as_ptr(), put_old.as_ptr()) as c_int
}

pub fn label_mount(opt: Option<&CStr>, _mount_label: Option<&CStr>) -> Option<CString> {
    // Built without SELINUX support.
    opt.map(CString::from)
}

pub fn label_create_file(_file_label: Option<&CStr>) -> bool {
    // Built without SELINUX support.
    true
}

pub fn label_exec(_exec_label: Option<&CStr>) -> bool {
    // Built without SELINUX support.
    true
}

// Like error_message(), but specialized for a failed mount(2) call.
pub fn mount_error_message(err: &io::Error) -> String {
    if err.raw_os_error() == Some(libc::ENOSPC) {
        // "No space left on device" misleads users into thinking there is
        // some sort of disk-space problem, but mount(2) uses that errno
        // value to mean something more like "limit exceeded".
        return "Limit exceeded (ENOSPC). (Hint: Check that /proc/sys/fs/mount-max \
                is sufficient, typically 100000)"
            .to_string();
    }

    error_message(err)
}

// The C struct carries an explicit `size` (capacity) alongside `str` and
// `offset`, and every append does its own overflow-checked capacity
// arithmetic. `Vec` owns the capacity, so only the buffer and the write
// position remain.
#[derive(Default)]
pub struct StringBuilder {
    // Accumulated bytes followed by a NUL terminator, preserving the C
    // invariant that `str` is always a valid C string. Empty before the first
    // append, mirroring the C `{0}` initializer's NULL `str`.
    str: Vec<u8>,
    // Write position: the number of accumulated bytes, i.e. the index of the
    // terminating NUL.
    offset: usize,
}

impl StringBuilder {
    // Append raw bytes, keeping the terminator at the end of the buffer.
    fn append(&mut self, bytes: &[u8]) {
        self.str.truncate(self.offset);
        self.str.extend_from_slice(bytes);
        self.offset = self.str.len();
        self.str.push(0);
    }
}

pub fn strappend(dest: &mut StringBuilder, src: &CStr) {
    dest.append(src.to_bytes());
}

// C's varargs strappendf: callers pre-format and pass the result.
pub fn strappendf(dest: &mut StringBuilder, formatted: &str) {
    let src = CString::new(formatted).unwrap_or_else(|e| die_with_error("vsnprintf", e));
    strappend(dest, &src);
}

pub fn strappend_escape_for_mount_options(dest: &mut StringBuilder, src: &CStr) {
    // The C loop carries an `unescaped` flag: on hitting one of the three
    // special bytes it emits a backslash, clears the flag and *reprocesses the
    // same source byte*, which then falls through to the default arm (emitting
    // the byte verbatim) and sets the flag again. The flag is therefore true at
    // the start of every source byte, so the net effect — and the only
    // observable one — is exactly one backslash before each '\', ',' and ':',
    // with every other byte copied verbatim.
    let mut escaped = Vec::with_capacity(src.to_bytes().len());
    for &c in src.to_bytes() {
        if matches!(c, b'\\' | b',' | b':') {
            escaped.push(b'\\');
        }
        escaped.push(c);
    }
    dest.append(&escaped);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper to build a `&CStr` argument from a string literal.
    fn cs(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    // Helper to build a `&Path` argument from a string literal.
    fn p(s: &str) -> &Path {
        Path::new(s)
    }

    // Read the accumulated bytes of a StringBuilder (excluding the trailing
    // NUL). In-file test module has access to the private fields.
    fn content(sb: &StringBuilder) -> &[u8] {
        &sb.str[..sb.offset]
    }

    #[test]
    fn test_strconcat() {
        let a = cs("aaa");
        let b = cs("bbb");
        assert_eq!(strconcat(Some(&a), Some(&b)).to_bytes(), b"aaabbb");
        assert_eq!(strconcat(Some(&a), None).to_bytes(), b"aaa");
        assert_eq!(strconcat(None, Some(&b)).to_bytes(), b"bbb");
        assert_eq!(strconcat(None, None).to_bytes(), b"");
    }

    #[test]
    fn test_strconcat3() {
        let a = cs("aaa");
        let b = cs("bbb");
        let c = cs("ccc");
        assert_eq!(
            strconcat3(Some(&a), Some(&b), Some(&c)).to_bytes(),
            b"aaabbbccc"
        );
        assert_eq!(strconcat3(Some(&a), None, Some(&c)).to_bytes(), b"aaaccc");
        assert_eq!(strconcat3(None, None, None).to_bytes(), b"");
    }

    #[test]
    fn test_has_prefix() {
        assert!(has_prefix(&cs("foo"), &cs("foo")));
        assert!(has_prefix(&cs("foobar"), &cs("foo")));
        assert!(!has_prefix(&cs("foobar"), &cs("fool")));
        assert!(!has_prefix(&cs("foo"), &cs("fool")));
        assert!(has_prefix(&cs("foo"), &cs("")));
        assert!(has_prefix(&cs(""), &cs("")));
        assert!(!has_prefix(&cs(""), &cs("no")));
        assert!(!has_prefix(&cs("yes"), &cs("no")));
    }

    #[test]
    fn test_has_path_prefix() {
        let cases: &[(&str, &str, bool)] = &[
            ("/run/host/usr", "/run/host", true),
            ("/run/host/usr", "/run/host/", true),
            ("/run/host", "/run/host", true),
            ("////run///host////usr", "//run//host", true),
            ("////run///host////usr", "//run//host////", true),
            ("/run/hostage", "/run/host", false),
            // Any number of leading slashes is ignored, even zero.
            ("foo/bar", "/foo", true),
            ("/foo/bar", "foo", true),
        ];
        for &(str, prefix, expected) in cases {
            assert_eq!(
                has_path_prefix(p(str), p(prefix)),
                expected,
                "has_path_prefix({str:?}, {prefix:?})"
            );
        }
    }

    #[test]
    fn test_path_equal() {
        assert!(path_equal(p("/a/b"), p("/a/b")));
        assert!(path_equal(p("/a/b"), p("/a//b")));
        assert!(path_equal(p("///a///b///"), p("/a/b")));
        assert!(path_equal(p("a/b"), p("a/b")));
        assert!(!path_equal(p("/a/b"), p("/a/c")));
        assert!(!path_equal(p("/a/b"), p("/a/b/c")));
        assert!(!path_equal(p("/a/bc"), p("/a/b")));
    }

    #[test]
    fn test_mount_error_message() {
        // ENOSPC gets the special "limit exceeded" wording.
        let enospc = mount_error_message(&io::Error::from_raw_os_error(libc::ENOSPC));
        assert!(enospc.contains("Limit exceeded (ENOSPC)"));
        assert!(enospc.contains("mount-max"));

        // Any other errno falls through to the plain rendering.
        let einval = io::Error::from_raw_os_error(libc::EINVAL);
        assert_eq!(mount_error_message(&einval), error_message(&einval));

        // Which is the bare strerror() text: no " (os error N)" suffix, which
        // is what `io::Error`'s own Display would have appended.
        assert_eq!(error_message(&einval), "Invalid argument");
        assert!(einval.to_string().contains("(os error 22)"));
        assert_eq!(
            error_message(&io::Error::from_raw_os_error(libc::ENOENT)),
            "No such file or directory"
        );
    }

    #[test]
    fn test_string_builder() {
        let mut sb = StringBuilder::default();

        strappend(&mut sb, &cs("aaa"));
        assert_eq!(content(&sb), b"aaa");
        strappend(&mut sb, &cs("bbb"));
        assert_eq!(content(&sb), b"aaabbb");
        // C test uses strappendf(&sb, "c%dc%s", 9, "x"); callers pre-format.
        strappendf(&mut sb, &format!("c{}c{}", 9, "x"));
        assert_eq!(content(&sb), b"aaabbbc9cx");
        strappend_escape_for_mount_options(&mut sb, &cs("/path :,\\"));
        assert_eq!(content(&sb), b"aaabbbc9cx/path \\:\\,\\\\");
        strappend(&mut sb, &cs("zzz"));
        assert_eq!(content(&sb), b"aaabbbc9cx/path \\:\\,\\\\zzz");
    }

    #[test]
    fn test_string_builder_escape_plain() {
        // Nothing to escape: content is passed through unchanged.
        let mut sb = StringBuilder::default();
        strappend_escape_for_mount_options(&mut sb, &cs("aaa"));
        assert_eq!(content(&sb), b"aaa");
    }

    #[test]
    fn test_string_builder_escape_growth() {
        // A 64-byte input exercises buffer growth in the escape path.
        let mut sb = StringBuilder::default();
        let input = "a".repeat(64);
        strappend_escape_for_mount_options(&mut sb, &cs(&input));
        assert_eq!(content(&sb), input.as_bytes());
    }
}
