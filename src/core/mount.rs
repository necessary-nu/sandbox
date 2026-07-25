// The mount machinery: the bind/tmpfs helpers used by the setup ops, the
// overlay option assembly, and `setup_newroot`, which walks `State::ops` and
// builds the sandbox filesystem.

use crate::{bind_mount, utils};
use bind_mount::BindMountResult::Success;
use bind_mount::{bind_mount, die_with_bind_result, BindOptions};
use utils::{
    copy_file_data, create_file, cstr_to_path, die, die_with_error, die_with_mount_error,
    ensure_dir, ensure_file, get_file_mode, get_newroot_path, get_oldroot_path, mkdir_with_parents,
    path_append, path_bytes, path_child, path_to_cstring, readlink_malloc,
};

use std::ffi::{c_char, CStr, CString};
use std::path::{Path, PathBuf};

use rustix::fd::BorrowedFd;
use rustix::fs::{access, chmod, fstat, lstat, mkdir, symlink, unlink, Access, Mode};
use rustix::mount::{mount, MountFlags};

use super::state::SetupOpType::*;
use super::state::{SetupOpFlags, State};
use super::{errno, set_errno, set_errno_from, MAX_TMPFS_BYTES};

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
pub(super) fn opt_exec_label_opt(st: &State) -> Option<&CStr> {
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

pub(super) fn setup_newroot(st: &mut State, unshare_pid: bool) {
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
pub(super) fn close_ops_fd(st: &mut State) {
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
pub(super) fn resolve_symlinks_in_ops(st: &mut State) {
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
