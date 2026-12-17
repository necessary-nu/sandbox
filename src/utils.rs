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
use std::ffi::{CString, OsStr, c_int, c_void};
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process;

use rustix::fs::{Dir, Mode, OFlags, ResolveFlags};
use rustix::io::retry_on_intr;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, UCred, recvmsg, sendmsg, socketpair,
};

/// An OS error rendered the way C's `strerror` rendered it: the bare message,
/// with none of the ` (os error N)` suffix that `io::Error`'s `Display` appends.
/// This tool's diagnostics (which the test suite matches on) must read exactly
/// "Invalid argument", not "Invalid argument (os error 22)".
#[must_use]
pub fn error_message(err: &io::Error) -> String {
    let text = err.to_string();
    // Only an OS error carries the suffix, and it is always the tail of the
    // rendering; anything else (an `ErrorKind`-only error) is left alone.
    if err.raw_os_error().is_some()
        && text.ends_with(')')
        && let Some(cut) = text.rfind(" (os error ")
    {
        return text[..cut].to_owned();
    }
    text
}

// Path helpers live in `crate::path`; re-exported so callers can keep
// reaching for them through `utils`.
pub use crate::path::{
    cstr_to_path, get_newroot_path, get_oldroot_path, has_path_prefix, path_append, path_bytes,
    path_child, path_equal, path_from_bytes, path_from_vec, path_to_cstring,
};

/// Write a warning to stderr and carry on.
pub fn warn(message: &str) {
    tracing::warn!("{message}");
}

/// Report `message` along with the error that caused it, and exit 1.
///
/// The error is passed in rather than read out of a global, and is taken by
/// `Into` so a caller can hand over either an `io::Error` or a
/// `rustix::io::Errno`.
pub fn die_with_error(message: &str, err: impl Into<io::Error>) -> ! {
    let err = err.into();
    tracing::error!("{message}: {}", error_message(&err));
    process::exit(1);
}

/// Like [`die_with_error`], but phrases the errno the way a failed `mount(2)`
/// means it -- notably `ENOSPC`, which there means "limit exceeded" rather than
/// "no space left on device".
pub fn die_with_mount_error(message: &str, err: impl Into<io::Error>) -> ! {
    let err = err.into();
    tracing::error!("{message}: {}", mount_error_message(&err));
    process::exit(1);
}

/// Report `message` and exit 1.
///
/// Used for a setup step that must not be allowed to half-succeed: there is no
/// error to report, the condition itself is fatal.
pub fn die(message: &str) -> ! {
    tracing::error!("{message}");
    process::exit(1);
}

/// Reject a label the kernel would not accept, and reject any label at all on
/// a system without `SELinux` — silently ignoring one would leave the caller
/// believing the sandbox was labelled when it was not.
pub fn die_unless_label_valid(label: &OsStr) {
    if !crate::selinux::is_enabled() {
        die("labeling not supported on this system");
    }
    if let Err(e) = crate::selinux::context_is_valid(label) {
        die_with_error(&format!("invalid label {}", label.to_string_lossy()), e);
    }
}

/// Report an allocation failure and exit 1.
///
/// Written straight to stderr rather than through `tracing`: formatting and
/// dispatching an event allocates, which is the one thing that has just been
/// shown not to work.
pub fn die_oom() -> ! {
    eprintln!("Out of memory");
    process::exit(1);
}

/// Fork, returning only in the child; the parent exits.
///
/// Used to reparent the sandbox so that the process that eventually calls
/// `unshare(CLONE_NEWPID)` is not the one holding the caller's process group.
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

// ---------------------------------------------------------------------------
// Path <-> bytes bridges
// ---------------------------------------------------------------------------
// A Linux path is an arbitrary sequence of non-NUL bytes, not text, so paths
// only ever cross between `Path` and raw bytes through `OsStr`/`OsString`.
// Going via `str`/`String` (or `to_string_lossy`) would corrupt a path that is
// not valid UTF-8, so it is never done.

/// Whether `str` begins with `prefix`, compared as bytes.
///
/// Empty the environment, exiting on failure.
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
fn env_name_is_valid(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty() && !bytes.contains(&b'=')
}

/// Set an environment variable, exiting on failure.
///
/// With `overwrite` false an existing value is left alone, as `setenv(3)` does.
/// An empty name, or one containing `=`, is the `EINVAL` case and is fatal.
pub fn xsetenv(name: &OsStr, value: &OsStr, overwrite: bool) {
    if !env_name_is_valid(name) {
        die("setenv failed");
    }

    // `env::set_var` always overwrites, so `overwrite == 0` becomes the
    // "leave any existing value alone" check setenv(3) does for us.
    if !overwrite && env::var_os(name).is_some() {
        return;
    }

    // SAFETY: the sandbox is single-threaded throughout — it has to be, as
    // unshare(CLONE_NEWUSER) fails in a multi-threaded process — so no other
    // thread can be reading the environment concurrently.
    unsafe { env::set_var(name, value) };
}

/// Remove an environment variable, exiting on failure.
///
/// An empty name, or one containing `=`, is the `EINVAL` case and is fatal.
pub fn xunsetenv(name: &OsStr) {
    if !env_name_is_valid(name) {
        die("unsetenv failed");
    }

    // SAFETY: as in `xsetenv` — single-threaded, so nothing else is touching
    // the environment.
    unsafe { env::remove_var(name) };
}

/// # Panics
///
/// # Panics
///
/// Turn an already-formatted string into a `CString`, exiting if it cannot be.
///
/// Invoke `cb` once for every open descriptor of this process.
///
/// The C helper let the callback abort the walk by returning non-zero and
/// propagated that value out; no caller ever did, so the callback returns
/// nothing here.
pub fn fdwalk(proc_fd: BorrowedFd<'_>, cb: &mut dyn FnMut(RawFd)) {
    let Ok(dfd) = retry_on_intr(|| {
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
    }) else {
        return;
    };

    // The directory fd is consumed by `Dir`; remember its raw value so we can
    // skip it during iteration (mirroring the C `dirfd(d)` check).
    let dirfd_raw = dfd.as_raw_fd();
    if let Ok(mut dir) = Dir::new(dfd) {
        while let Some(entry) = dir.read() {
            // readdir() returning an error is treated like end-of-directory.
            let Ok(entry) = entry else { break };
            let name = entry.file_name().to_bytes();

            if name.first() == Some(&b'.') {
                continue;
            }

            // The C code uses strtol() and requires the whole name to be a
            // decimal number with no trailing garbage and no overflow.
            let Some(l) = std::str::from_utf8(name)
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
            else {
                continue;
            };

            // ...and then requires it to fit an int, as the C `(int) l != l`
            // check did: a number that large is not a descriptor.
            let Ok(fd) = RawFd::try_from(l) else {
                continue;
            };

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
    let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    // glibc already clamps this limit to INT_MAX (and reports "no limit known"
    // as -1), so the conversion never actually saturates; the C code stored the
    // same value in an int.
    let open_max = RawFd::try_from(open_max).unwrap_or(RawFd::MAX);

    let mut fd = 0;
    while fd < open_max {
        cb(fd);
        fd += 1;
    }
}

/// Write all of `content` to `fd`.
///
/// # Errors
///
/// Returns the `write(2)` error, or `ENOSPC` if a write reported zero bytes
/// written, which is not expected when writing to a file.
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
            // EINTR: retry the write.
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }

    Ok(())
}

/// Open `path` relative to `dfd` and write `content` to it, if any.
///
/// # Errors
///
/// Returns the `openat(2)` error, or the write error from [`write_to_fd`]
/// (including `ENOSPC` on a short write).
pub fn write_file_at(dfd: BorrowedFd<'_>, path: &Path, content: Option<&[u8]>) -> io::Result<()> {
    let fd = retry_on_intr(|| {
        rustix::fs::openat(dfd, path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
    })?;

    // The descriptor is closed by dropping it on the way out, on both paths.
    match content {
        Some(content) => write_to_fd(fd.as_fd(), content),
        None => Ok(()),
    }
}

/// Create (or truncate) `path` with `mode` and write `content` to it, if any.
///
/// # Errors
///
/// Returns the `open(2)` error, or the write error from [`write_to_fd`]
/// (including `ENOSPC` on a short write).
pub fn create_file(path: &Path, mode: libc::mode_t, content: Option<&[u8]>) -> io::Result<()> {
    let fd = retry_on_intr(|| {
        rustix::fs::open(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
            Mode::from_bits_retain(mode as _),
        )
    })?;

    match content {
        Some(content) => write_to_fd(fd.as_fd(), content),
        None => Ok(()),
    }
}

/// Make sure a non-directory exists at `path`, creating it with `mode` if not.
///
/// # Errors
///
/// Returns the error from creating the file, except `EEXIST`: another process
/// creating it first is not a failure.
pub fn ensure_file(path: &Path, mode: libc::mode_t) -> io::Result<()> {
    // We check this ahead of time, otherwise the create file will fail in the
    // read-only case with EROFS instead of EEXIST. Any non-directory is an
    // acceptable mount point; a dangling symlink shows up as S_ISLNK.
    if let Ok(buf) = rustix::fs::stat(path)
        && (buf.st_mode & libc::S_IFMT) != libc::S_IFDIR
        && (buf.st_mode & libc::S_IFMT) != libc::S_IFLNK
    {
        return Ok(());
    }

    match create_file(path, mode, None) {
        // Someone else won the race; the file we wanted is there either way.
        Err(e) if e.raw_os_error() != Some(libc::EEXIST) => Err(e),
        _ => Ok(()),
    }
}

const BUFSIZE: usize = 8192;

/// Copy the contents of `sfd` to `dfd` until end of file.
///
/// # Errors
///
/// Returns the `read(2)` error, or the write error from [`write_to_fd`]
/// (including `ENOSPC` on a short write).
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

/// Copy `src_path` to a newly created `dst_path` with `mode`.
///
/// # Errors
///
/// Returns the error from opening either file, or the copy error from
/// [`copy_file_data`] (including `ENOSPC` on a short write).
pub fn copy_file(src_path: &Path, dst_path: &Path, mode: libc::mode_t) -> io::Result<()> {
    let sfd = retry_on_intr(|| {
        rustix::fs::open(src_path, OFlags::CLOEXEC | OFlags::RDONLY, Mode::empty())
    })?;

    let dfd = retry_on_intr(|| {
        rustix::fs::open(
            dst_path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
            Mode::from_bits_retain(mode as _),
        )
    })?;

    copy_file_data(sfd.as_fd(), dfd.as_fd())
}

/// Read `fd` to end of file. The returned bytes always end in a NUL.
///
/// # Errors
///
/// Returns the `read(2)` error, or `EFBIG` if the contents would need a buffer
/// larger than half of `SSIZE_MAX`.
pub fn load_file_data(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    // The C carried these as ssize_t; both are counts of bytes already read or
    // allocated and so never go negative, but the EFBIG ceiling stays exactly
    // where C put it, at SSIZE_MAX / 2.
    const MAX_LEN: usize = libc::ssize_t::MAX.cast_unsigned() / 2;

    let mut data: Vec<u8> = Vec::new();
    let mut data_read: usize = 0;
    let mut data_len: usize = 4080;
    data.resize(data_len, 0);

    loop {
        if data_len == data_read + 1 {
            if data_len > MAX_LEN {
                return Err(io::Error::from_raw_os_error(libc::EFBIG));
            }

            data_len *= 2;
            data.resize(data_len, 0);
        }

        let start = data_read;
        let count = data_len - data_read - 1;
        let res = retry_on_intr(|| rustix::io::read(fd, &mut data[start..start + count]))?;

        data_read += res;

        if res == 0 {
            break;
        }
    }

    data[data_read] = 0;
    data.truncate(data_read + 1);

    Ok(data)
}

/// Read the file at `path` relative to `dfd`. The returned bytes always end in
/// a NUL.
///
/// # Errors
///
/// Returns the `openat(2)` error, or the read error from [`load_file_data`].
pub fn load_file_at(dfd: BorrowedFd<'_>, path: &Path) -> io::Result<Vec<u8>> {
    let fd = retry_on_intr(|| {
        rustix::fs::openat(dfd, path, OFlags::CLOEXEC | OFlags::RDONLY, Mode::empty())
    })?;

    load_file_data(fd.as_fd())
}

/// The file-type bits (`S_IFMT`) of `pathname`.
///
/// # Errors
///
/// Returns the `stat(2)` error.
pub fn get_file_mode(pathname: &Path) -> io::Result<u32> {
    let buf = rustix::fs::stat(pathname)?;

    Ok((buf.st_mode & libc::S_IFMT) as u32)
}

/// Make sure a directory exists at `path`, creating it with `mode` if not.
///
/// # Errors
///
/// Returns `ENOTDIR` if `path` exists and is not a directory, or the `mkdir(2)`
/// error, except `EEXIST`: another process creating it first is not a failure.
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

/// Create every directory along `rel` beneath `root`, resolving as though
/// `root` were `/`.
///
/// The counterpart to [`resolve_in_root`] for the side that has to create what
/// it names. Each prefix is resolved scoped before the next component is made
/// under it, so a symlink met on the way is followed only where it leads back
/// inside the sandbox.
///
/// # Errors
///
/// Returns the error from resolving or creating any component.
// [spec:sandbox:req:mount.destination-pinned]
pub fn mkdir_with_parents_in_root(
    root: BorrowedFd<'_>,
    rel: &Path,
    mode: libc::mode_t,
    create_last: bool,
) -> io::Result<OwnedFd> {
    use std::path::Component;

    let names: Vec<&std::ffi::OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();

    let mut cur: OwnedFd = retry_on_intr(|| {
        rustix::fs::openat(
            root,
            c".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })?;

    let make = if create_last {
        names.len()
    } else {
        names.len().saturating_sub(1)
    };

    let mut prefix = PathBuf::new();
    for (i, name) in names.iter().enumerate() {
        if i >= make {
            break;
        }
        prefix.push(name);

        // Probe before creating so an existing parent on a read-only mount
        // does not fail with EROFS from mkdirat; resolve against `root` so
        // an absolute symlink inside the sandbox stays rooted at `/newroot`.
        cur = match resolve_in_root(root, &prefix, OFlags::PATH | OFlags::DIRECTORY) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                match retry_on_intr(|| {
                    rustix::fs::mkdirat(cur.as_fd(), *name, Mode::from_bits_truncate(mode))
                }) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                resolve_in_root(root, &prefix, OFlags::PATH | OFlags::DIRECTORY)?
            }
            Err(e) => return Err(e),
        };
    }

    Ok(cur)
}

/// Resolve `rel` with `root` as the resolution root, creating nothing.
///
/// This is the primitive the whole destination side rests on. Setup runs before
/// the sandbox becomes the root, so a path under `/newroot` is resolved by the
/// kernel against the *setup* process's root -- where `/oldroot` is the host's
/// filesystem. A symlink inside the sandbox pointing at `/oldroot/...`, or
/// climbing out with `..`, therefore redirects the operation onto the host, and
/// no amount of inspecting the path text catches it: the path can be absolute,
/// contain no `..`, and still land outside.
///
/// `RESOLVE_IN_ROOT` makes the kernel resolve as though `root` were `/`, which
/// is both the safe reading and the obviously correct one -- a symlink to
/// `/etc` inside a sandbox means the sandbox's `/etc`, exactly as it would
/// under `chroot`. Escapes stop being something to detect and become something
/// that cannot be expressed.
///
/// # Errors
///
/// Returns the error from `openat2`, or from the fallback walk below.
// [spec:sandbox:req:mount.destination-pinned]
pub fn resolve_in_root(root: BorrowedFd<'_>, rel: &Path, oflags: OFlags) -> io::Result<OwnedFd> {
    // A leading slash would be resolved against `root` anyway under IN_ROOT,
    // but openat2 rejects an absolute path with a dirfd, so it goes first.
    let rel = strip_leading_slashes(rel);

    // NO_MAGICLINKS prevents jumping out of `root` through /proc/self/fd/N or
    // similar procfs magic links once /proc is mounted inside the sandbox.
    match retry_on_intr(|| {
        rustix::fs::openat2(
            root,
            rel,
            oflags | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        )
    }) {
        Ok(fd) => Ok(fd),
        // openat2 arrived in Linux 5.6. Older kernels get the conservative
        // reading rather than a weaker one: see `resolve_without_symlinks`.
        Err(e) if e == rustix::io::Errno::NOSYS => resolve_without_symlinks(root, rel, oflags),
        Err(e) => Err(e.into()),
    }
}

/// What [`resolve_in_root`] does on a kernel without `openat2`: walk the
/// components, refusing to traverse a symlink at all.
///
/// Stricter than `RESOLVE_IN_ROOT`, which follows a symlink that stays inside
/// the sandbox. That costs a destination routed through a symlink the sandbox
/// itself created, which is rare, and it costs it loudly -- rather than costing
/// the guarantee, which is what following symlinks unscoped would do. The
/// alternative to being strict here is being wrong here.
fn resolve_without_symlinks(
    root: BorrowedFd<'_>,
    rel: &Path,
    oflags: OFlags,
) -> io::Result<OwnedFd> {
    use std::path::Component;

    let mut cur: OwnedFd = retry_on_intr(|| {
        rustix::fs::openat(
            root,
            c".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })?;

    let mut components: Vec<&std::ffi::OsStr> = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(name) => components.push(name),
            // `..` is clamped at the root, as IN_ROOT clamps it.
            Component::ParentDir => {
                components.pop();
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }

    for (i, name) in components.iter().enumerate() {
        let last = i + 1 == components.len();
        let flags = if last {
            oflags | OFlags::NOFOLLOW | OFlags::CLOEXEC
        } else {
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
        };
        cur = retry_on_intr(|| rustix::fs::openat(cur.as_fd(), *name, flags, Mode::empty()))?;
    }

    Ok(cur)
}

/// Drop any leading `/` so a path can be used with a directory descriptor.
fn strip_leading_slashes(path: &Path) -> &Path {
    let bytes = path_bytes(path);
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b'/' {
        i += 1;
    }
    if i == bytes.len() {
        Path::new(".")
    } else if i == 0 {
        path
    } else {
        path_from_bytes(&bytes[i..])
    }
}

/// Send this process's pid over a socket, to be read with
/// [`read_pid_from_socket`].
///
/// The pid travels as an `SCM_CREDENTIALS` ancillary message, so the kernel
/// translates it into the receiver's pid namespace -- which is the whole point:
/// it is how a process outside the new pid namespace learns the pid inside it.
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

/// Create the socket pair used to pass a pid across a namespace boundary.
///
/// `SO_PASSCRED` is set on the receiving end so the credentials arrive. Both
/// ends are returned owned: the caller closes each by dropping it.
#[must_use]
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

/// Read a pid sent by [`send_pid_on_socket`], as translated into this
/// process's pid namespace.
#[must_use]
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

/// The target of the symbolic link at `pathname`.
///
/// # Errors
///
/// Returns the `readlink(2)` error.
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
#[allow(
    clippy::cast_possible_truncation,
    reason = "FFI boundary: syscall(2) returns a c_long that here holds a pid_t-sized value (a pid, 0, or -1), exactly as the C cast assumed"
)]
pub unsafe fn raw_clone(flags: libc::c_ulong, child_stack: *mut c_void) -> libc::pid_t {
    // On s390 and cris the order of the first and second arguments of the raw
    // clone() system call is reversed.
    // SAFETY: the caller upholds the contract documented above; the syscall
    // itself only reads `child_stack` as an address the kernel hands to the
    // child, and validates `flags`.
    #[cfg(target_arch = "s390x")]
    {
        unsafe { libc::syscall(libc::SYS_clone, child_stack, flags) as libc::pid_t }
    }
    #[cfg(not(target_arch = "s390x"))]
    {
        unsafe { libc::syscall(libc::SYS_clone, flags, child_stack) as libc::pid_t }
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
#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    reason = "FFI boundary: syscall(2) returns a c_long that here holds only 0 or -1, exactly as the C cast assumed"
)]
pub unsafe fn pivot_root(new_root: &Path, put_old: &Path) -> c_int {
    // The raw syscall needs NUL-terminated bytes; both locals outlive the call.
    let new_root = path_to_cstring(new_root);
    let put_old = path_to_cstring(put_old);
    // SAFETY: both pointers are NUL-terminated and outlive the call; the effect
    // on the caller's mount namespace is the caller's contract, documented
    // above.
    unsafe { libc::syscall(libc::SYS_pivot_root, new_root.as_ptr(), put_old.as_ptr()) as c_int }
}

/// Mount options with the file label applied, if one was requested.
#[must_use]
pub fn label_mount(opt: Option<&OsStr>, mount_label: Option<&OsStr>) -> Option<CString> {
    crate::selinux::mount_options_with_label(opt, mount_label)
}

/// Label files this process creates from here on. A no-op when no label was
/// requested or `SELinux` is not enabled.
///
/// # Errors
///
/// Returns the error from writing `/proc/self/attr/fscreate`.
pub fn label_create_file(file_label: Option<&OsStr>) -> io::Result<()> {
    match file_label {
        Some(label) if crate::selinux::is_enabled() => crate::selinux::set_fscreate_context(label),
        _ => Ok(()),
    }
}

/// Set the context the sandboxed command will transition to on exec. A no-op
/// when no label was requested or `SELinux` is not enabled.
///
/// # Errors
///
/// Returns the error from writing `/proc/self/attr/exec`.
pub fn label_exec(exec_label: Option<&OsStr>) -> io::Result<()> {
    match exec_label {
        Some(label) if crate::selinux::is_enabled() => crate::selinux::set_exec_context(label),
        _ => Ok(()),
    }
}

/// Describe an error from `mount(2)`, which overloads some errno values.
///
/// Like `error_message`, except that `ENOSPC` is spelled out as a limit having
/// been exceeded rather than as "no space left on device", which sends people
/// looking for a full disk that is not the problem.
#[must_use]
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

#[cfg(test)]
mod tests {
    use super::*;

    // Helper to build a `&CStr` argument from a string literal.

    // Helper to build a `&Path` argument from a string literal.
    fn p(s: &str) -> &Path {
        Path::new(s)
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

    // [spec:sandbox:req:mount.destination-pinned/test]
    #[test]
    fn resolve_in_root_blocks_magic_links() -> Result<(), String> {
        struct Observed {
            nested_dir_exists: bool,
            magic_link_err: Option<i32>,
            empty_rel_ok: bool,
        }

        fn produce() -> Observed {
            let base = env::temp_dir().join(format!("sandbox-resolve-in-root-{}", process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(base.join("data/real")).expect("create data/real");
            std::fs::create_dir_all(base.join("sub")).expect("create sub");
            std::os::unix::fs::symlink("/data/real", base.join("sub/link"))
                .expect("create absolute symlink");

            let root_fd = rustix::fs::open(
                &base,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("open temp root");

            let _parent = mkdir_with_parents_in_root(
                root_fd.as_fd(),
                Path::new("sub/link/inner/leaf"),
                0o755,
                false,
            )
            .expect("create parents through root-relative symlink");
            let nested_dir_exists = base.join("data/real/inner").is_dir();

            let empty_rel_ok =
                resolve_in_root(root_fd.as_fd(), Path::new(""), OFlags::PATH).is_ok();

            let slash_fd = rustix::fs::open(
                Path::new("/"),
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("open /");
            let magic_link_err =
                resolve_in_root(slash_fd.as_fd(), Path::new("proc/self/fd/0"), OFlags::PATH)
                    .err()
                    .and_then(|e| e.raw_os_error());

            let _ = std::fs::remove_dir_all(&base);
            Observed {
                nested_dir_exists,
                magic_link_err,
                empty_rel_ok,
            }
        }

        fn verify(
            Observed {
                nested_dir_exists,
                magic_link_err,
                empty_rel_ok,
            }: Observed,
        ) -> Result<(), String> {
            if !nested_dir_exists {
                return Err(
                    "intermediate absolute symlink did not resolve against sandbox root".to_owned(),
                );
            }
            if !empty_rel_ok {
                return Err("empty relative path did not resolve to root".to_owned());
            }
            if magic_link_err != Some(libc::ELOOP) {
                return Err(format!(
                    "expected ELOOP for /proc/self/fd/0 magic link, got {magic_link_err:?}"
                ));
            }
            Ok(())
        }

        verify(produce())
    }
}
