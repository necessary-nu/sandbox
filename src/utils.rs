// Low-level helpers: logging, fatal-error reporting, allocation wrappers,
// path/string utilities, file I/O, and raw syscall wrappers. Syscalls go
// through `libc` in `unsafe` blocks mirroring the C control flow; C `char *`
// values map to `&CStr` / `CString`, and the `die*` family maps to `-> !`
// functions that exit the process.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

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

// [spec:bubblewrap:def:utils.xmalloc-fn]
// [spec:bubblewrap:sem:utils.xmalloc-fn]
pub unsafe fn xmalloc(size: usize) -> *mut c_void {
    let res = libc::malloc(size);
    if res.is_null() {
        die_oom();
    }
    res
}

// [spec:bubblewrap:def:utils.xcalloc-fn]
// [spec:bubblewrap:sem:utils.xcalloc-fn]
pub unsafe fn xcalloc(nmemb: usize, size: usize) -> *mut c_void {
    let res = libc::calloc(nmemb, size);
    if res.is_null() {
        die_oom();
    }
    res
}

// [spec:bubblewrap:def:utils.xrealloc-fn]
// [spec:bubblewrap:sem:utils.xrealloc-fn]
pub unsafe fn xrealloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    assert!(size != 0);
    let res = libc::realloc(ptr, size);
    if res.is_null() {
        die_oom();
    }
    res
}

// [spec:bubblewrap:def:utils.xstrdup-fn]
// [spec:bubblewrap:sem:utils.xstrdup-fn]
pub fn xstrdup(str: &CStr) -> CString {
    CString::from(str)
}

// [spec:bubblewrap:def:utils.strfreev-fn]
// [spec:bubblewrap:sem:utils.strfreev-fn]
pub unsafe fn strfreev(str_array: *mut *mut c_char) {
    if !str_array.is_null() {
        let mut i = 0isize;
        while !(*str_array.offset(i)).is_null() {
            libc::free(*str_array.offset(i) as *mut c_void);
            i += 1;
        }
        libc::free(str_array as *mut c_void);
    }
}

// C `__attribute__((cleanup))` handlers and the pointer-stealing helper. Rust
// ownership and `Drop` supersede these; they are ported literally here so the
// symbol set stays complete, and are replaced during idiomatization.
// [spec:bubblewrap:def:utils.cleanup-freep-fn]
// [spec:bubblewrap:sem:utils.cleanup-freep-fn]
pub unsafe fn cleanup_freep(p: *mut c_void) {
    let pp = p as *mut *mut c_void;
    if !(*pp).is_null() {
        libc::free(*pp);
    }
}

// [spec:bubblewrap:def:utils.cleanup-strvp-fn]
// [spec:bubblewrap:sem:utils.cleanup-strvp-fn]
pub unsafe fn cleanup_strvp(p: *mut c_void) {
    let pp = p as *mut *mut *mut c_char;
    strfreev(*pp);
}

// [spec:bubblewrap:def:utils.cleanup-fdp-fn]
// [spec:bubblewrap:sem:utils.cleanup-fdp-fn]
pub unsafe fn cleanup_fdp(fdp: *mut c_int) {
    assert!(!fdp.is_null());

    let fd = *fdp;
    if fd != -1 {
        libc::close(fd);
    }
}

// [spec:bubblewrap:def:utils.steal-pointer-fn]
// [spec:bubblewrap:sem:utils.steal-pointer-fn]
pub unsafe fn steal_pointer(pp: *mut c_void) -> *mut c_void {
    let ptr = pp as *mut *mut c_void;
    let ref_ = *ptr;
    *ptr = std::ptr::null_mut();
    ref_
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

    let self_fd = c"self/fd";
    let dfd = tfr_int(|| unsafe {
        libc::openat(
            proc_fd,
            self_fd.as_ptr(),
            libc::O_DIRECTORY
                | libc::O_RDONLY
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC
                | libc::O_NOCTTY,
        )
    });
    if dfd == -1 {
        return res;
    }

    let d = unsafe { libc::fdopendir(dfd) };
    if !d.is_null() {
        loop {
            let de = unsafe { libc::readdir(d) };
            if de.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr((*de).d_name.as_ptr()) };
            let name = name.to_bytes();

            if name.first() == Some(&b'.') {
                continue;
            }

            set_errno(0);
            let mut end: *mut c_char = std::ptr::null_mut();
            let l = unsafe { libc::strtol((*de).d_name.as_ptr(), &mut end, 10) };
            if errno() != 0 || end.is_null() || unsafe { *end } != 0 {
                continue;
            }

            let fd = l as c_int;

            if fd as libc::c_long != l {
                continue;
            }

            if fd == unsafe { libc::dirfd(d) } {
                continue;
            }

            res = cb(fd);
            if res != 0 {
                break;
            }
        }

        unsafe { libc::closedir(d) };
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

    while len > 0 {
        let res = unsafe { libc::write(fd, content[off..].as_ptr() as *const c_void, len) };
        if res < 0 && errno() == libc::EINTR {
            continue;
        }
        if res <= 0 {
            if res == 0 {
                // Unexpected short write, should not happen when writing to a file.
                set_errno(libc::ENOSPC);
            }
            return -1;
        }
        len -= res as usize;
        off += res as usize;
    }

    0
}

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.write-file-at-fn]
// [spec:bubblewrap:sem:utils.write-file-at-fn]
pub fn write_file_at(dfd: c_int, path: &CStr, content: Option<&CStr>) -> c_int {
    let fd =
        tfr_int(|| unsafe { libc::openat(dfd, path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC, 0) });
    if fd == -1 {
        return -1;
    }

    let mut res = 0;
    if let Some(content) = content {
        res = write_to_fd(fd, content.to_bytes());
    }

    let errsv = errno();
    unsafe { libc::close(fd) };
    set_errno(errsv);

    res
}

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.create-file-fn]
// [spec:bubblewrap:sem:utils.create-file-fn]
pub fn create_file(path: &CStr, mode: libc::mode_t, content: Option<&CStr>) -> c_int {
    let fd = tfr_int(|| unsafe { libc::creat(path.as_ptr(), mode) });
    if fd == -1 {
        return -1;
    }

    let mut res = 0;
    if let Some(content) = content {
        res = write_to_fd(fd, content.to_bytes());
    }

    let errsv = errno();
    unsafe { libc::close(fd) };
    set_errno(errsv);

    res
}

// [spec:bubblewrap:def:utils.ensure-file-fn]
// [spec:bubblewrap:sem:utils.ensure-file-fn]
pub fn ensure_file(path: &CStr, mode: libc::mode_t) -> c_int {
    let mut buf: libc::stat = unsafe { std::mem::zeroed() };

    // We check this ahead of time, otherwise the create file will fail in the
    // read-only case with EROFS instead of EEXIST. Any non-directory is an
    // acceptable mount point; a dangling symlink shows up as S_ISLNK.
    if unsafe { libc::stat(path.as_ptr(), &mut buf) } == 0
        && (buf.st_mode & libc::S_IFMT) != libc::S_IFDIR
        && (buf.st_mode & libc::S_IFMT) != libc::S_IFLNK
    {
        return 0;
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

    loop {
        let bytes_read = unsafe { libc::read(sfd, buffer.as_mut_ptr() as *mut c_void, BUFSIZE) };
        if bytes_read == -1 {
            if errno() == libc::EINTR {
                continue;
            }
            return -1;
        }

        if bytes_read == 0 {
            break;
        }

        if write_to_fd(dfd, &buffer[..bytes_read as usize]) != 0 {
            return -1;
        }
    }

    0
}

// Sets errno on error (!= 0), ENOSPC on short write.
// [spec:bubblewrap:def:utils.copy-file-fn]
// [spec:bubblewrap:sem:utils.copy-file-fn]
pub fn copy_file(src_path: &CStr, dst_path: &CStr, mode: libc::mode_t) -> c_int {
    let sfd =
        tfr_int(|| unsafe { libc::open(src_path.as_ptr(), libc::O_CLOEXEC | libc::O_RDONLY) });
    if sfd == -1 {
        return -1;
    }

    let dfd = tfr_int(|| unsafe { libc::creat(dst_path.as_ptr(), mode) });
    if dfd == -1 {
        let errsv = errno();
        unsafe { libc::close(sfd) };
        set_errno(errsv);
        return -1;
    }

    let res = copy_file_data(sfd, dfd);

    let errsv = errno();
    unsafe { libc::close(sfd) };
    unsafe { libc::close(dfd) };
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

    loop {
        if data_len == data_read + 1 {
            if data_len > libc::ssize_t::MAX / 2 {
                set_errno(libc::EFBIG);
                return None;
            }

            data_len *= 2;
            data.resize(data_len as usize, 0);
        }

        let res = tfr_ssize(|| unsafe {
            libc::read(
                fd,
                data[data_read as usize..].as_mut_ptr() as *mut c_void,
                (data_len - data_read - 1) as usize,
            )
        });

        if res < 0 {
            return None;
        }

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
    let fd =
        tfr_int(|| unsafe { libc::openat(dfd, path.as_ptr(), libc::O_CLOEXEC | libc::O_RDONLY) });
    if fd == -1 {
        return None;
    }

    let data = load_file_data(fd);

    let errsv = errno();
    unsafe { libc::close(fd) };
    set_errno(errsv);

    data
}

// Sets errno on error (< 0).
// [spec:bubblewrap:def:utils.get-file-mode-fn]
// [spec:bubblewrap:sem:utils.get-file-mode-fn]
pub fn get_file_mode(pathname: &CStr) -> c_int {
    let mut buf: libc::stat = unsafe { std::mem::zeroed() };

    if unsafe { libc::stat(pathname.as_ptr(), &mut buf) } != 0 {
        return -1;
    }

    (buf.st_mode & libc::S_IFMT) as c_int
}

// [spec:bubblewrap:def:utils.ensure-dir-fn]
// [spec:bubblewrap:sem:utils.ensure-dir-fn]
pub fn ensure_dir(path: &CStr, mode: libc::mode_t) -> c_int {
    let mut buf: libc::stat = unsafe { std::mem::zeroed() };

    // We check this ahead of time, otherwise the mkdir call can fail in the
    // read-only case with EROFS instead of EEXIST on some filesystems (such as
    // NFS). We follow symlinks: it's OK if path is a symlink to a directory.
    if unsafe { libc::stat(path.as_ptr(), &mut buf) } == 0 {
        if (buf.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            set_errno(libc::ENOTDIR);
            return -1;
        }

        return 0;
    }

    if unsafe { libc::mkdir(path.as_ptr(), mode) } == -1 && errno() != libc::EEXIST {
        return -1;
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
    let mut buf = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let control_len_snd = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::ucred>() as u32) };
    let mut control_buf_snd = vec![0u8; control_len_snd as usize];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control_buf_snd.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = control_len_snd as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_CREDENTIALS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as _;

        let cred = libc::ucred {
            pid: libc::getpid(),
            uid: libc::geteuid(),
            gid: libc::getegid(),
        };
        std::ptr::copy_nonoverlapping(
            &cred as *const libc::ucred as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::ucred>(),
        );

        if tfr_ssize(|| libc::sendmsg(sockfd, &msg, 0)) < 0 {
            die_with_error("Can't send pid");
        }
    }
}

// [spec:bubblewrap:def:utils.create-pid-socketpair-fn]
// [spec:bubblewrap:sem:utils.create-pid-socketpair-fn]
pub fn create_pid_socketpair(sockets: &mut [c_int; 2]) {
    let enable: c_int = 1;

    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sockets.as_mut_ptr(),
        )
    } != 0
    {
        die_with_error("Can't create intermediate pids socket");
    }

    if unsafe {
        libc::setsockopt(
            sockets[0],
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            &enable as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as libc::socklen_t,
        )
    } < 0
    {
        die_with_error("Can't set SO_PASSCRED");
    }
}

// [spec:bubblewrap:def:utils.read-pid-from-socket-fn]
// [spec:bubblewrap:sem:utils.read-pid-from-socket-fn]
pub fn read_pid_from_socket(sockfd: c_int) -> c_int {
    let mut recv_buf = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: recv_buf.as_mut_ptr() as *mut c_void,
        iov_len: recv_buf.len(),
    };
    let control_len_rcv = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::ucred>() as u32) };
    let mut control_buf_rcv = vec![0u8; control_len_rcv as usize];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control_buf_rcv.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = control_len_rcv as _;

    unsafe {
        if tfr_ssize(|| libc::recvmsg(sockfd, &mut msg, 0)) < 0 {
            die_with_error("Can't read pid from socket");
        }

        if msg.msg_controllen == 0 {
            die("Unexpected short read from pid socket");
        }

        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let payload_len = (*cmsg).cmsg_len as u32 - libc::CMSG_LEN(0);
            if (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_CREDENTIALS
                && payload_len == std::mem::size_of::<libc::ucred>() as u32
            {
                let mut cred: libc::ucred = std::mem::zeroed();
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    &mut cred as *mut libc::ucred as *mut u8,
                    std::mem::size_of::<libc::ucred>(),
                );
                return cred.pid;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    die("No pid returned on socket");
}

// Sets errno on error (== None), always ensures terminating zero.
// [spec:bubblewrap:def:utils.readlink-malloc-fn]
// [spec:bubblewrap:sem:utils.readlink-malloc-fn]
pub fn readlink_malloc(pathname: &CStr) -> Option<CString> {
    let mut size: usize = 50;
    let mut value: Vec<u8> = Vec::new();

    loop {
        if size > usize::MAX / 2 {
            die("Symbolic link target pathname too long");
        }
        size *= 2;
        value.resize(size, 0);
        let n = unsafe {
            libc::readlink(
                pathname.as_ptr(),
                value.as_mut_ptr() as *mut c_char,
                size - 1,
            )
        };
        if n < 0 {
            return None;
        }
        if size - 2 >= n as usize {
            value[n as usize] = 0;
            value.truncate(n as usize);
            return Some(CString::new(value).unwrap());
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
