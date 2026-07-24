// Low-level helpers: logging, fatal-error reporting, allocation wrappers,
// path/string utilities, file I/O, and raw syscall wrappers. Syscalls go
// through `libc` in `unsafe` blocks mirroring the C control flow; C `char *`
// values map to `&CStr` / `CString`, and the `die*` family maps to `-> !`
// functions that exit the process.

use std::ffi::{c_int, c_void, CStr, CString};
use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fd::{AsRawFd, BorrowedFd, IntoRawFd};
use rustix::fs::{Dir, Mode, OFlags};
use rustix::io::retry_on_intr;
use rustix::net::{
    recvmsg, sendmsg, socketpair, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage,
    RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    UCred,
};

fn errno() -> c_int {
    unsafe { *libc::__errno_location() }
}

fn set_errno(e: c_int) {
    unsafe { *libc::__errno_location() = e }
}

fn strerror(errsv: c_int) -> String {
    unsafe {
        CStr::from_ptr(libc::strerror(errsv))
            .to_string_lossy()
            .into_owned()
    }
}

// Bridge a rustix error back into the C-style errno that the surrounding code
// (and errno()/die_with_error()) reads. The linux_raw backend does not touch
// the libc errno, so we set it explicitly to preserve the -1/errno contract.
fn set_errno_from(e: rustix::io::Errno) {
    set_errno(e.raw_os_error());
}

pub static BWRAP_LEVEL_PREFIX: AtomicBool = AtomicBool::new(false);

// [spec:bubblewrap:def:utils.bwrap-logv-fn]
// [spec:bubblewrap:sem:utils.bwrap-logv-fn]
fn bwrap_logv(severity: c_int, message: &str, detail: Option<&str>) {
    let mut line = String::new();
    if BWRAP_LEVEL_PREFIX.load(Ordering::Relaxed) {
        line.push_str(&format!("<{severity}>"));
    }
    line.push_str("bwrap: ");
    line.push_str(message);
    if let Some(detail) = detail {
        line.push_str(&format!(": {detail}"));
    }
    line.push('\n');
    eprint!("{line}");
}

// [spec:bubblewrap:def:utils.bwrap-log-fn]
// [spec:bubblewrap:sem:utils.bwrap-log-fn]
pub fn bwrap_log(severity: c_int, message: &str) {
    bwrap_logv(severity, message, None);
}

pub fn warn(message: &str) {
    bwrap_log(libc::LOG_WARNING, message);
}

// [spec:bubblewrap:def:utils.die-with-error-fn]
// [spec:bubblewrap:sem:utils.die-with-error-fn]
pub fn die_with_error(message: &str) -> ! {
    let errsv = errno();
    bwrap_logv(libc::LOG_ERR, message, Some(&strerror(errsv)));
    process::exit(1);
}

// [spec:bubblewrap:def:utils.die-with-mount-error-fn]
// [spec:bubblewrap:sem:utils.die-with-mount-error-fn]
pub fn die_with_mount_error(message: &str) -> ! {
    let errsv = errno();
    bwrap_logv(libc::LOG_ERR, message, Some(&mount_strerror(errsv)));
    process::exit(1);
}

// [spec:bubblewrap:def:utils.die-fn]
// [spec:bubblewrap:sem:utils.die-fn]
pub fn die(message: &str) -> ! {
    bwrap_logv(libc::LOG_ERR, message, None);
    process::exit(1);
}

// [spec:bubblewrap:def:utils.die-unless-label-valid-fn]
// [spec:bubblewrap:sem:utils.die-unless-label-valid-fn]
pub fn die_unless_label_valid(_label: &CStr) {
    // Built without SELINUX support.
    die("labeling not supported on this system");
}

// [spec:bubblewrap:def:utils.die-oom-fn]
// [spec:bubblewrap:sem:utils.die-oom-fn]
pub fn die_oom() -> ! {
    eprintln!("Out of memory");
    process::exit(1);
}

// Fork, return in child, exiting the previous parent.
// [spec:bubblewrap:def:utils.fork-intermediate-child-fn]
// [spec:bubblewrap:sem:utils.fork-intermediate-child-fn]
pub fn fork_intermediate_child() {
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        die_with_error("Can't fork for --pidns");
    }

    // The parent process is not needed.
    if pid != 0 {
        process::exit(0);
    }
}

// [spec:bubblewrap:def:utils.xstrdup-fn]
// [spec:bubblewrap:sem:utils.xstrdup-fn]
pub fn xstrdup(str: &CStr) -> CString {
    CString::from(str)
}

// Compares if str has a specific path prefix. This differs from a regular
// prefix in two ways. First of all there may be multiple slashes separating
// the path elements, and secondly, if a prefix is matched that has to be an
// entire path element. For instance /a/prefix matches /a/prefix/foo/bar, but
// not /a/prefixfoo/bar.
// [spec:bubblewrap:def:utils.has-path-prefix-fn]
// [spec:bubblewrap:sem:utils.has-path-prefix-fn]
pub fn has_path_prefix(str: &CStr, prefix: &CStr) -> bool {
    let str = str.to_bytes();
    let prefix = prefix.to_bytes();
    let mut s = 0;
    let mut p = 0;
    let sb = |i: usize| -> u8 {
        if i < str.len() {
            str[i]
        } else {
            0
        }
    };
    let pb = |i: usize| -> u8 {
        if i < prefix.len() {
            prefix[i]
        } else {
            0
        }
    };
    loop {
        // Skip consecutive slashes to reach next path element.
        while sb(s) == b'/' {
            s += 1;
        }
        while pb(p) == b'/' {
            p += 1;
        }

        // No more prefix path elements? Done!
        if pb(p) == 0 {
            return true;
        }

        // Compare path element.
        while pb(p) != 0 && pb(p) != b'/' {
            if sb(s) != pb(p) {
                return false;
            }
            s += 1;
            p += 1;
        }

        // Matched prefix path element, must be entire str path element.
        if sb(s) != b'/' && sb(s) != 0 {
            return false;
        }
    }
}

// [spec:bubblewrap:def:utils.path-equal-fn]
// [spec:bubblewrap:sem:utils.path-equal-fn]
pub fn path_equal(path1: &CStr, path2: &CStr) -> bool {
    let path1 = path1.to_bytes();
    let path2 = path2.to_bytes();
    let mut a = 0;
    let mut b = 0;
    let ab = |i: usize| -> u8 {
        if i < path1.len() {
            path1[i]
        } else {
            0
        }
    };
    let bb = |i: usize| -> u8 {
        if i < path2.len() {
            path2[i]
        } else {
            0
        }
    };
    loop {
        // Skip consecutive slashes to reach next path element.
        while ab(a) == b'/' {
            a += 1;
        }
        while bb(b) == b'/' {
            b += 1;
        }

        // No more path elements? Done!
        if ab(a) == 0 || bb(b) == 0 {
            return ab(a) == 0 && bb(b) == 0;
        }

        // Compare path element.
        while ab(a) != 0 && ab(a) != b'/' {
            if ab(a) != bb(b) {
                return false;
            }
            a += 1;
            b += 1;
        }

        // Matched path1 path element, must be entire path element.
        if bb(b) != b'/' && bb(b) != 0 {
            return false;
        }
    }
}

// [spec:bubblewrap:def:utils.has-prefix-fn]
// [spec:bubblewrap:sem:utils.has-prefix-fn]
pub fn has_prefix(str: &CStr, prefix: &CStr) -> bool {
    str.to_bytes().starts_with(prefix.to_bytes())
}

// [spec:bubblewrap:def:utils.xclearenv-fn]
// [spec:bubblewrap:sem:utils.xclearenv-fn]
pub fn xclearenv() {
    if unsafe { libc::clearenv() } != 0 {
        die_with_error("clearenv failed");
    }
}

// [spec:bubblewrap:def:utils.xsetenv-fn]
// [spec:bubblewrap:sem:utils.xsetenv-fn]
pub fn xsetenv(name: &CStr, value: &CStr, overwrite: c_int) {
    if unsafe { libc::setenv(name.as_ptr(), value.as_ptr(), overwrite) } != 0 {
        die("setenv failed");
    }
}

// [spec:bubblewrap:def:utils.xunsetenv-fn]
// [spec:bubblewrap:sem:utils.xunsetenv-fn]
pub fn xunsetenv(name: &CStr) {
    if unsafe { libc::unsetenv(name.as_ptr()) } != 0 {
        die("unsetenv failed");
    }
}

// [spec:bubblewrap:def:utils.strconcat-fn]
// [spec:bubblewrap:sem:utils.strconcat-fn]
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

// [spec:bubblewrap:def:utils.strconcat3-fn]
// [spec:bubblewrap:sem:utils.strconcat3-fn]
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
// [spec:bubblewrap:def:utils.xasprintf-fn]
// [spec:bubblewrap:sem:utils.xasprintf-fn]
pub fn xasprintf(formatted: &str) -> CString {
    match CString::new(formatted) {
        Ok(s) => s,
        Err(_) => die_oom(),
    }
}

// [spec:bubblewrap:def:utils.fdwalk-fn]
// [spec:bubblewrap:sem:utils.fdwalk-fn]
pub fn fdwalk(proc_fd: c_int, cb: &mut dyn FnMut(c_int) -> c_int) -> c_int {
    let mut res = 0;

    let proc = unsafe { BorrowedFd::borrow_raw(proc_fd) };
    let dfd = match retry_on_intr(|| {
        rustix::fs::openat(
            proc,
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
        Err(_) => return res,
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

            let fd = l as c_int;

            if fd as i64 != l {
                continue;
            }

            if fd == dirfd_raw {
                continue;
            }

            res = cb(fd);
            if res != 0 {
                break;
            }
        }

        return res;
    }

    let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) } as c_int;

    let mut fd = 0;
    while fd < open_max {
        res = cb(fd);
        if res != 0 {
            break;
        }
        fd += 1;
    }

    res
}

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.write-to-fd-fn]
// [spec:bubblewrap:sem:utils.write-to-fd-fn]
pub fn write_to_fd(fd: c_int, content: &[u8]) -> c_int {
    let mut off = 0usize;
    let mut len = content.len();

    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    while len > 0 {
        match rustix::io::write(fd, &content[off..]) {
            Ok(0) => {
                // Unexpected short write, should not happen when writing to a file.
                set_errno(libc::ENOSPC);
                return -1;
            }
            Ok(n) => {
                len -= n;
                off += n;
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => {
                set_errno_from(e);
                return -1;
            }
        }
    }

    0
}

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.write-file-at-fn]
// [spec:bubblewrap:sem:utils.write-file-at-fn]
pub fn write_file_at(dfd: c_int, path: &CStr, content: Option<&CStr>) -> c_int {
    let dirfd = unsafe { BorrowedFd::borrow_raw(dfd) };
    let fd = match retry_on_intr(|| {
        rustix::fs::openat(dirfd, path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
    }) {
        Ok(fd) => fd,
        Err(e) => {
            set_errno_from(e);
            return -1;
        }
    };

    let mut res = 0;
    if let Some(content) = content {
        res = write_to_fd(fd.as_raw_fd(), content.to_bytes());
    }

    // Preserve the errno from the write across the (rustix) close on drop.
    let errsv = errno();
    drop(fd);
    set_errno(errsv);

    res
}

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.create-file-fn]
// [spec:bubblewrap:sem:utils.create-file-fn]
pub fn create_file(path: &CStr, mode: libc::mode_t, content: Option<&CStr>) -> c_int {
    // creat(path, mode) == open(path, O_WRONLY | O_CREAT | O_TRUNC, mode).
    let fd = match retry_on_intr(|| {
        rustix::fs::open(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
            Mode::from_bits_retain(mode as _),
        )
    }) {
        Ok(fd) => fd,
        Err(e) => {
            set_errno_from(e);
            return -1;
        }
    };

    let mut res = 0;
    if let Some(content) = content {
        res = write_to_fd(fd.as_raw_fd(), content.to_bytes());
    }

    let errsv = errno();
    drop(fd);
    set_errno(errsv);

    res
}

// [spec:bubblewrap:def:utils.ensure-file-fn]
// [spec:bubblewrap:sem:utils.ensure-file-fn]
pub fn ensure_file(path: &CStr, mode: libc::mode_t) -> c_int {
    // We check this ahead of time, otherwise the create file will fail in the
    // read-only case with EROFS instead of EEXIST. Any non-directory is an
    // acceptable mount point; a dangling symlink shows up as S_ISLNK.
    if let Ok(buf) = rustix::fs::stat(path) {
        if (buf.st_mode & libc::S_IFMT) != libc::S_IFDIR
            && (buf.st_mode & libc::S_IFMT) != libc::S_IFLNK
        {
            return 0;
        }
    }

    if create_file(path, mode, None) != 0 && errno() != libc::EEXIST {
        return -1;
    }

    0
}

const BUFSIZE: usize = 8192;

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.copy-file-data-fn]
// [spec:bubblewrap:sem:utils.copy-file-data-fn]
pub fn copy_file_data(sfd: c_int, dfd: c_int) -> c_int {
    let mut buffer = [0u8; BUFSIZE];

    let src = unsafe { BorrowedFd::borrow_raw(sfd) };
    loop {
        let bytes_read = match rustix::io::read(src, &mut buffer) {
            Ok(n) => n,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => {
                set_errno_from(e);
                return -1;
            }
        };

        if bytes_read == 0 {
            break;
        }

        if write_to_fd(dfd, &buffer[..bytes_read]) != 0 {
            return -1;
        }
    }

    0
}

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.copy-file-fn]
// [spec:bubblewrap:sem:utils.copy-file-fn]
pub fn copy_file(src_path: &CStr, dst_path: &CStr, mode: libc::mode_t) -> c_int {
    let sfd = match retry_on_intr(|| {
        rustix::fs::open(src_path, OFlags::CLOEXEC | OFlags::RDONLY, Mode::empty())
    }) {
        Ok(fd) => fd,
        Err(e) => {
            set_errno_from(e);
            return -1;
        }
    };

    // creat(path, mode) == open(path, O_WRONLY | O_CREAT | O_TRUNC, mode).
    let dfd = match retry_on_intr(|| {
        rustix::fs::open(
            dst_path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
            Mode::from_bits_retain(mode as _),
        )
    }) {
        Ok(fd) => fd,
        Err(e) => {
            set_errno_from(e);
            drop(sfd);
            return -1;
        }
    };

    let res = copy_file_data(sfd.as_raw_fd(), dfd.as_raw_fd());

    let errsv = errno();
    drop(sfd);
    drop(dfd);
    set_errno(errsv);

    res
}

// Sets errno on error (== None), always ensures terminating zero.
// [spec:bubblewrap:def:utils.load-file-data-fn]
// [spec:bubblewrap:sem:utils.load-file-data-fn]
pub fn load_file_data(fd: c_int) -> Option<Vec<u8>> {
    let mut data: Vec<u8> = Vec::new();
    let mut data_read: libc::ssize_t = 0;
    let mut data_len: libc::ssize_t = 4080;
    data.resize(data_len as usize, 0);

    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    loop {
        if data_len == data_read + 1 {
            if data_len > libc::ssize_t::MAX / 2 {
                set_errno(libc::EFBIG);
                return None;
            }

            data_len *= 2;
            data.resize(data_len as usize, 0);
        }

        let start = data_read as usize;
        let count = (data_len - data_read - 1) as usize;
        let res = match retry_on_intr(|| rustix::io::read(fd, &mut data[start..start + count])) {
            Ok(n) => n as libc::ssize_t,
            Err(e) => {
                set_errno_from(e);
                return None;
            }
        };

        data_read += res;

        if res == 0 {
            break;
        }
    }

    data[data_read as usize] = 0;
    data.truncate(data_read as usize + 1);

    Some(data)
}

// Sets errno on error (== None), always ensures terminating zero.
// [spec:bubblewrap:def:utils.load-file-at-fn]
// [spec:bubblewrap:sem:utils.load-file-at-fn]
pub fn load_file_at(dfd: c_int, path: &CStr) -> Option<Vec<u8>> {
    let dirfd = unsafe { BorrowedFd::borrow_raw(dfd) };
    let fd = match retry_on_intr(|| {
        rustix::fs::openat(dirfd, path, OFlags::CLOEXEC | OFlags::RDONLY, Mode::empty())
    }) {
        Ok(fd) => fd,
        Err(e) => {
            set_errno_from(e);
            return None;
        }
    };

    let data = load_file_data(fd.as_raw_fd());

    let errsv = errno();
    drop(fd);
    set_errno(errsv);

    data
}

// Sets errno on error (< 0).
// [spec:bubblewrap:def:utils.get-file-mode-fn]
// [spec:bubblewrap:sem:utils.get-file-mode-fn]
pub fn get_file_mode(pathname: &CStr) -> c_int {
    let buf = match rustix::fs::stat(pathname) {
        Ok(buf) => buf,
        Err(e) => {
            set_errno_from(e);
            return -1;
        }
    };

    (buf.st_mode & libc::S_IFMT) as c_int
}

// [spec:bubblewrap:def:utils.ensure-dir-fn]
// [spec:bubblewrap:sem:utils.ensure-dir-fn]
pub fn ensure_dir(path: &CStr, mode: libc::mode_t) -> c_int {
    // We check this ahead of time, otherwise the mkdir call can fail in the
    // read-only case with EROFS instead of EEXIST on some filesystems (such as
    // NFS). We follow symlinks: it's OK if path is a symlink to a directory.
    if let Ok(buf) = rustix::fs::stat(path) {
        if (buf.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            set_errno(libc::ENOTDIR);
            return -1;
        }

        return 0;
    }

    if let Err(e) = rustix::fs::mkdir(path, Mode::from_bits_retain(mode as _)) {
        set_errno_from(e);
        if e != rustix::io::Errno::EXIST {
            return -1;
        }
    }

    0
}

// Sets errno on error (!= 0).
// [spec:bubblewrap:def:utils.mkdir-with-parents-fn]
// [spec:bubblewrap:sem:utils.mkdir-with-parents-fn]
pub fn mkdir_with_parents(pathname: &CStr, mode: libc::mode_t, create_last: bool) -> c_int {
    if pathname.to_bytes().is_empty() {
        set_errno(libc::EINVAL);
        return -1;
    }

    // Mutable working copy of the path bytes (excluding the NUL terminator).
    let mut fn_: Vec<u8> = pathname.to_bytes().to_vec();

    let mut p = 0usize;
    while p < fn_.len() && fn_[p] == b'/' {
        p += 1;
    }

    loop {
        while p < fn_.len() && fn_[p] != b'/' {
            p += 1;
        }

        let at_end = p >= fn_.len();
        let saved = if at_end { 0 } else { fn_[p] };
        if !at_end {
            fn_[p] = 0;
        }

        if !create_last && at_end {
            break;
        }

        let elem = CStr::from_bytes_until_nul(&{
            let mut b = fn_.clone();
            b.push(0);
            b
        })
        .unwrap()
        .to_owned();
        if ensure_dir(&elem, mode) != 0 {
            return -1;
        }

        if !at_end {
            fn_[p] = saved;
            p += 1;
            while p < fn_.len() && fn_[p] == b'/' {
                p += 1;
            }
        } else {
            break;
        }
    }

    0
}

// Send a ucred with current pid/uid/gid over a socket, read back with
// read_pid_from_socket(); the kernel translates it between namespaces.
// [spec:bubblewrap:def:utils.send-pid-on-socket-fn]
// [spec:bubblewrap:sem:utils.send-pid-on-socket-fn]
pub fn send_pid_on_socket(sockfd: c_int) {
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

    let sockfd = unsafe { BorrowedFd::borrow_raw(sockfd) };
    if let Err(e) = retry_on_intr(|| sendmsg(sockfd, &iov, &mut cmsg_buf, SendFlags::empty())) {
        set_errno_from(e);
        die_with_error("Can't send pid");
    }
}

// [spec:bubblewrap:def:utils.create-pid-socketpair-fn]
// [spec:bubblewrap:sem:utils.create-pid-socketpair-fn]
pub fn create_pid_socketpair(sockets: &mut [c_int; 2]) {
    let (sock0, sock1) = match socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            set_errno_from(e);
            die_with_error("Can't create intermediate pids socket");
        }
    };

    // Keep raw int fds (the C contract); ownership is intentionally leaked so
    // the fds stay open for the caller.
    sockets[0] = sock0.into_raw_fd();
    sockets[1] = sock1.into_raw_fd();

    let sock0 = unsafe { BorrowedFd::borrow_raw(sockets[0]) };
    if let Err(e) = rustix::net::sockopt::set_socket_passcred(sock0, true) {
        set_errno_from(e);
        die_with_error("Can't set SO_PASSCRED");
    }
}

// [spec:bubblewrap:def:utils.read-pid-from-socket-fn]
// [spec:bubblewrap:sem:utils.read-pid-from-socket-fn]
pub fn read_pid_from_socket(sockfd: c_int) -> c_int {
    let mut recv_buf = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut recv_buf)];

    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut cmsg_buf = RecvAncillaryBuffer::new(&mut space);

    let fd = unsafe { BorrowedFd::borrow_raw(sockfd) };
    if let Err(e) = retry_on_intr(|| recvmsg(fd, &mut iov, &mut cmsg_buf, RecvFlags::empty())) {
        set_errno_from(e);
        die_with_error("Can't read pid from socket");
    }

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

// Sets errno on error (== None), always ensures terminating zero.
// [spec:bubblewrap:def:utils.readlink-malloc-fn]
// [spec:bubblewrap:sem:utils.readlink-malloc-fn]
pub fn readlink_malloc(pathname: &CStr) -> Option<CString> {
    // rustix::fs::readlink grows its buffer internally and returns a NUL-
    // terminated CString of the link target (never containing an interior NUL).
    match rustix::fs::readlink(pathname, Vec::new()) {
        Ok(target) => Some(target),
        Err(e) => {
            set_errno_from(e);
            None
        }
    }
}

// [spec:bubblewrap:def:utils.get-oldroot-path-fn]
// [spec:bubblewrap:sem:utils.get-oldroot-path-fn]
pub fn get_oldroot_path(path: &CStr) -> CString {
    let path = path.to_bytes();
    let mut i = 0;
    while i < path.len() && path[i] == b'/' {
        i += 1;
    }
    let tail = CString::new(&path[i..]).unwrap();
    strconcat(Some(c"/oldroot/"), Some(&tail))
}

// [spec:bubblewrap:def:utils.get-newroot-path-fn]
// [spec:bubblewrap:sem:utils.get-newroot-path-fn]
pub fn get_newroot_path(path: &CStr) -> CString {
    let path = path.to_bytes();
    let mut i = 0;
    while i < path.len() && path[i] == b'/' {
        i += 1;
    }
    let tail = CString::new(&path[i..]).unwrap();
    strconcat(Some(c"/newroot/"), Some(&tail))
}

// [spec:bubblewrap:def:utils.raw-clone-fn]
// [spec:bubblewrap:sem:utils.raw-clone-fn]
pub unsafe fn raw_clone(flags: libc::c_ulong, child_stack: *mut c_void) -> c_int {
    // On s390 and cris the order of the first and second arguments of the raw
    // clone() system call is reversed.
    #[cfg(target_arch = "s390x")]
    {
        libc::syscall(libc::SYS_clone, child_stack, flags) as c_int
    }
    #[cfg(not(target_arch = "s390x"))]
    {
        libc::syscall(libc::SYS_clone, flags, child_stack) as c_int
    }
}

// [spec:bubblewrap:def:utils.pivot-root-fn]
// [spec:bubblewrap:sem:utils.pivot-root-fn]
pub unsafe fn pivot_root(new_root: &CStr, put_old: &CStr) -> c_int {
    libc::syscall(libc::SYS_pivot_root, new_root.as_ptr(), put_old.as_ptr()) as c_int
}

// [spec:bubblewrap:def:utils.label-mount-fn]
// [spec:bubblewrap:sem:utils.label-mount-fn]
pub fn label_mount(opt: Option<&CStr>, _mount_label: Option<&CStr>) -> Option<CString> {
    // Built without SELINUX support.
    opt.map(CString::from)
}

// [spec:bubblewrap:def:utils.label-create-file-fn]
// [spec:bubblewrap:sem:utils.label-create-file-fn]
pub fn label_create_file(_file_label: Option<&CStr>) -> c_int {
    // Built without SELINUX support.
    0
}

// [spec:bubblewrap:def:utils.label-exec-fn]
// [spec:bubblewrap:sem:utils.label-exec-fn]
pub fn label_exec(_exec_label: Option<&CStr>) -> c_int {
    // Built without SELINUX support.
    0
}

// Like strerror(), but specialized for a failed mount(2) call.
// [spec:bubblewrap:def:utils.mount-strerror-fn]
// [spec:bubblewrap:sem:utils.mount-strerror-fn]
pub fn mount_strerror(errsv: c_int) -> String {
    match errsv {
        libc::ENOSPC => {
            // "No space left on device" misleads users into thinking there is
            // some sort of disk-space problem, but mount(2) uses that errno
            // value to mean something more like "limit exceeded".
            "Limit exceeded (ENOSPC). (Hint: Check that /proc/sys/fs/mount-max \
             is sufficient, typically 100000)"
                .to_string()
        }
        _ => strerror(errsv),
    }
}

// Return a + b if it would not overflow. Die with an "out of memory" error if
// it would.
// [spec:bubblewrap:def:utils.xadd-fn]
// [spec:bubblewrap:sem:utils.xadd-fn]
fn xadd(a: usize, b: usize) -> usize {
    match a.checked_add(b) {
        Some(result) => result,
        None => die_oom(),
    }
}

// Return a * b if it would not overflow. Die with an "out of memory" error if
// it would.
// [spec:bubblewrap:def:utils.xmul-fn]
// [spec:bubblewrap:sem:utils.xmul-fn]
fn xmul(a: usize, b: usize) -> usize {
    match a.checked_mul(b) {
        Some(result) => result,
        None => die_oom(),
    }
}

// [spec:bubblewrap:def:utils.string-builder]
#[derive(Default)]
pub struct StringBuilder {
    str: Vec<u8>,
    size: usize,
    offset: usize,
}

// [spec:bubblewrap:def:utils.strappend-fn]
// [spec:bubblewrap:sem:utils.strappend-fn]
pub fn strappend(dest: &mut StringBuilder, src: &CStr) {
    let src = src.to_bytes();
    let len = src.len();
    let new_offset = xadd(dest.offset, len);

    if new_offset >= dest.size {
        dest.size = xmul(xadd(new_offset, 1), 2);
        dest.str.resize(dest.size, 0);
    }

    // Preserves the invariant that dest.str is always null-terminated, even
    // though the offset is positioned at the null byte for the next write.
    dest.str[dest.offset..dest.offset + len].copy_from_slice(src);
    dest.str[dest.offset + len] = 0;
    dest.offset = new_offset;
}

// C's varargs strappendf: callers pre-format and pass the result.
// [spec:bubblewrap:def:utils.strappendf-fn]
// [spec:bubblewrap:sem:utils.strappendf-fn]
pub fn strappendf(dest: &mut StringBuilder, formatted: &str) {
    let src = CString::new(formatted).unwrap_or_else(|_| die_with_error("vsnprintf"));
    strappend(dest, &src);
}

// [spec:bubblewrap:def:utils.strappend-escape-for-mount-options-fn]
// [spec:bubblewrap:sem:utils.strappend-escape-for-mount-options-fn]
pub fn strappend_escape_for_mount_options(dest: &mut StringBuilder, src: &CStr) {
    let src = src.to_bytes();
    let mut i = 0usize;
    let mut unescaped = true;

    loop {
        if dest.offset == dest.size {
            dest.size = std::cmp::max(64, xmul(dest.size, 2));
            dest.str.resize(dest.size, 0);
        }
        let c = if i < src.len() { src[i] } else { 0 };
        match c {
            0 => {
                dest.str[dest.offset] = 0;
                return;
            }
            b'\\' | b',' | b':' if unescaped => {
                dest.str[dest.offset] = b'\\';
                dest.offset += 1;
                unescaped = false;
                continue;
            }
            _ => {
                dest.str[dest.offset] = c;
                dest.offset += 1;
                unescaped = true;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper to build a `&CStr` argument from a string literal.
    fn cs(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    // Read the accumulated bytes of a StringBuilder (excluding the trailing
    // NUL). In-file test module has access to the private fields.
    fn content(sb: &StringBuilder) -> &[u8] {
        &sb.str[..sb.offset]
    }

    // [spec:bubblewrap:sem:utils.strconcat-fn/test]
    #[test]
    fn test_strconcat() {
        let a = cs("aaa");
        let b = cs("bbb");
        assert_eq!(strconcat(Some(&a), Some(&b)).to_bytes(), b"aaabbb");
        assert_eq!(strconcat(Some(&a), None).to_bytes(), b"aaa");
        assert_eq!(strconcat(None, Some(&b)).to_bytes(), b"bbb");
        assert_eq!(strconcat(None, None).to_bytes(), b"");
    }

    // [spec:bubblewrap:sem:utils.strconcat3-fn/test]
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

    // [spec:bubblewrap:sem:utils.has-prefix-fn/test]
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

    // [spec:bubblewrap:sem:utils.has-path-prefix-fn/test]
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
                has_path_prefix(&cs(str), &cs(prefix)),
                expected,
                "has_path_prefix({str:?}, {prefix:?})"
            );
        }
    }

    // [spec:bubblewrap:sem:utils.path-equal-fn/test]
    #[test]
    fn test_path_equal() {
        assert!(path_equal(&cs("/a/b"), &cs("/a/b")));
        assert!(path_equal(&cs("/a/b"), &cs("/a//b")));
        assert!(path_equal(&cs("///a///b///"), &cs("/a/b")));
        assert!(path_equal(&cs("a/b"), &cs("a/b")));
        assert!(!path_equal(&cs("/a/b"), &cs("/a/c")));
        assert!(!path_equal(&cs("/a/b"), &cs("/a/b/c")));
        assert!(!path_equal(&cs("/a/bc"), &cs("/a/b")));
    }

    // [spec:bubblewrap:sem:utils.mount-strerror-fn/test]
    #[test]
    fn test_mount_strerror() {
        // ENOSPC gets the special "limit exceeded" wording.
        let enospc = mount_strerror(libc::ENOSPC);
        assert!(enospc.contains("Limit exceeded (ENOSPC)"));
        assert!(enospc.contains("mount-max"));
        // Any other errno falls through to strerror.
        assert_eq!(mount_strerror(libc::EINVAL), strerror(libc::EINVAL));
    }

    // [spec:bubblewrap:sem:utils.xadd-fn/test]
    #[test]
    fn test_xadd() {
        assert_eq!(xadd(0, 0), 0);
        assert_eq!(xadd(2, 3), 5);
        assert_eq!(xadd(usize::MAX - 1, 1), usize::MAX);
    }

    // [spec:bubblewrap:sem:utils.xmul-fn/test]
    #[test]
    fn test_xmul() {
        assert_eq!(xmul(0, 5), 0);
        assert_eq!(xmul(6, 7), 42);
        assert_eq!(xmul(usize::MAX, 1), usize::MAX);
    }

    // [spec:bubblewrap:sem:utils.strappend-fn/test]
    // [spec:bubblewrap:sem:utils.strappendf-fn/test]
    // [spec:bubblewrap:sem:utils.strappend-escape-for-mount-options-fn/test]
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

    // [spec:bubblewrap:sem:utils.strappend-escape-for-mount-options-fn/test]
    #[test]
    fn test_string_builder_escape_plain() {
        // Nothing to escape: content is passed through unchanged.
        let mut sb = StringBuilder::default();
        strappend_escape_for_mount_options(&mut sb, &cs("aaa"));
        assert_eq!(content(&sb), b"aaa");
    }

    // [spec:bubblewrap:sem:utils.strappend-escape-for-mount-options-fn/test]
    #[test]
    fn test_string_builder_escape_growth() {
        // A 64-byte input exercises buffer growth in the escape path.
        let mut sb = StringBuilder::default();
        let input = "a".repeat(64);
        strappend_escape_for_mount_options(&mut sb, &cs(&input));
        assert_eq!(content(&sb), input.as_bytes());
    }
}
