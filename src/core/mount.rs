// The mount machinery: the bind/tmpfs helpers used by the setup ops, the
// overlay option assembly, and `setup_newroot`, which walks `State::ops` and
// builds the sandbox filesystem.

use crate::{bind_mount, utils};
use bind_mount::{BindOptions, bind_mount_fd, die_with_bind_result};
use utils::{
    copy_file_data, cstr_to_path, die, die_with_error, die_with_mount_error, path_append,
    path_bytes, path_child, path_from_vec, readlink_malloc,
};

use std::ffi::{CStr, CString, OsStr, c_char};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{
    Access, AtFlags, Mode, OFlags, accessat, chmod, fchmod, fstat, mkdirat, open, openat,
    readlinkat, symlinkat, unlink,
};
use rustix::io::{Errno, retry_on_intr};
use rustix::mount::{MountFlags, mount};

use super::MAX_TMPFS_BYTES;
use super::state::SetupOpType::{
    BindMount, Chmod, DevBindMount, MakeBindFile, MakeDir, MakeFile, MakeRoBindFile, MakeSymlink,
    MountDev, MountMqueue, MountProc, MountTmpfs, OverlayMount, OverlaySrc, RemountRoNoRecursive,
    RoBindMount, RoOverlayMount, SetHostname, TmpOverlayMount,
};
use super::state::{SetupOpFlags, SetupOpType, State};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NodeType {
    None,
    Dir,
    File,
    Existing,
}

fn op_type_is_mount(kind: SetupOpType) -> bool {
    matches!(
        kind,
        BindMount
            | RoBindMount
            | DevBindMount
            | OverlayMount
            | TmpOverlayMount
            | RoOverlayMount
            | OverlaySrc
            | MountProc
            | MountDev
            | MountTmpfs
            | MountMqueue
            | RemountRoNoRecursive
            | MakeBindFile
            | MakeRoBindFile
    )
}

fn dest_node_type(kind: SetupOpType, source_mode: u32) -> NodeType {
    match kind {
        MakeSymlink | SetHostname => NodeType::None,
        RemountRoNoRecursive | Chmod => NodeType::Existing,
        MakeFile | MakeBindFile | MakeRoBindFile => NodeType::File,
        BindMount | RoBindMount | DevBindMount => {
            if source_mode == libc::S_IFDIR {
                NodeType::Dir
            } else {
                NodeType::File
            }
        }
        OverlayMount | RoOverlayMount | TmpOverlayMount | OverlaySrc | MountProc | MountDev
        | MountTmpfs | MountMqueue | MakeDir => NodeType::Dir,
    }
}

/// Bind `src_fd` onto `dest_fd`, reporting `shown` in diagnostics if the kernel
/// refuses.
///
/// Both endpoints are pinned descriptors passed through `/proc/self/fd/N`, so
/// neither path is walked again and `shown` supplies the caller-facing names.
fn setup_op_bind_mount_fd(
    st: &State,
    options: BindOptions,
    src_fd: Option<BorrowedFd<'_>>,
    dest_fd: BorrowedFd<'_>,
    shown: (&Path, &Path),
) {
    let mut failing_path: Option<PathBuf> = None;

    // We always bind directories recursively, otherwise this would let us
    // access files that are otherwise covered on the host.
    let bind_result = bind_mount_fd(
        st.proc_fd(),
        src_fd,
        dest_fd,
        BindOptions::RECURSIVE | options,
        Some(&mut failing_path),
    );

    if let Err(e) = bind_result {
        die_with_bind_result(
            &e,
            failing_path.as_deref(),
            &format!(
                "Can't bind mount {} on {}",
                shown.0.display(),
                shown.1.display()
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

fn setup_op_tmpfs_mount(
    st: &State,
    perms: u32,
    size: usize,
    op_dest: &Path,
    dest_fd: BorrowedFd<'_>,
) {
    // This check should be unnecessary but better be safe than sorry.
    if size > MAX_TMPFS_BYTES {
        die(&format!(
            "Specified tmpfs size too large ({size} > {MAX_TMPFS_BYTES})"
        ));
    }

    // Generated ASCII; label_mount turns the assembled string into the C string
    // mount(2) wants.
    let mode = if size != 0 {
        format!("mode={},size={size}", octal_hash(perms))
    } else {
        format!("mode={}", octal_hash(perms))
    };

    let dest = path_through_fd(dest_fd.as_raw_fd());
    let opt_label = utils::label_mount(Some(OsStr::new(&mode)), opt_file_label_opt(st));
    if let Err(e) = mount(
        c"tmpfs",
        &dest,
        c"tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        opt_label.as_deref(),
    ) {
        die_with_mount_error(&format!("Can't mount tmpfs on {}", op_dest.display()), e);
    }
}

// Helper: opt_file_label as Option<&OsStr>.
fn opt_file_label_opt(st: &State) -> Option<&OsStr> {
    st.opt_file_label.as_deref()
}

// Helper: opt_exec_label as Option<&OsStr>.
pub(super) fn opt_exec_label_opt(st: &State) -> Option<&OsStr> {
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

/// Ensure a destination node of `node_type` exists under `parent_fd` at `name`
/// and return an `O_NOFOLLOW | O_CLOEXEC` descriptor to it.
///
/// The returned descriptor is `O_PATH` unless `return_writable` is set (for
/// `--file`), in which case it is a writable `O_NOCTTY` descriptor opened with
/// `O_CREAT | O_TRUNC | O_NOFOLLOW`.
//
// [spec:sandbox:req:mount.destination-pinned]
fn ensure_node_at(
    parent_fd: BorrowedFd<'_>,
    name: &OsStr,
    node_type: NodeType,
    perms: libc::mode_t,
    return_writable: bool,
) -> io::Result<OwnedFd> {
    assert_ne!(node_type, NodeType::None);

    let open_path_nofollow = || {
        retry_on_intr(|| {
            openat(
                parent_fd,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
    };

    match node_type {
        NodeType::None => unreachable!("caller checks node_type != None"),
        NodeType::Existing => open_path_nofollow().map_err(Into::into),
        NodeType::Dir => match open_path_nofollow() {
            Ok(fd) => Ok(fd),
            Err(Errno::NOENT) => {
                match retry_on_intr(|| mkdirat(parent_fd, name, Mode::from_bits_truncate(perms))) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                open_path_nofollow().map_err(Into::into)
            }
            Err(e) => Err(e.into()),
        },
        NodeType::File if return_writable => retry_on_intr(|| {
            openat(
                parent_fd,
                name,
                OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::TRUNC
                    | OFlags::NOFOLLOW
                    | OFlags::NOCTTY
                    | OFlags::CLOEXEC,
                Mode::from_bits_truncate(perms),
            )
        })
        .map_err(Into::into),
        NodeType::File => match open_path_nofollow() {
            Ok(fd) => Ok(fd),
            Err(Errno::NOENT) => {
                match retry_on_intr(|| {
                    openat(
                        parent_fd,
                        name,
                        OFlags::WRONLY
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::NOCTTY
                            | OFlags::CLOEXEC,
                        Mode::from_bits_truncate(perms),
                    )
                }) {
                    Ok(_) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                open_path_nofollow().map_err(Into::into)
            }
            Err(e) => Err(e.into()),
        },
    }
}

/// Reopen `op_dest` under `/newroot` after mounting over it, so subsequent
/// operations see the newly mounted root rather than the covered mountpoint.
fn reopen_newroot_fd(op_dest: &Path) -> OwnedFd {
    let newroot = newroot_fd();
    let rel = op_dest.strip_prefix("/").unwrap_or(op_dest);
    utils::resolve_in_root(newroot.as_fd(), rel, OFlags::PATH | OFlags::NOFOLLOW)
        .unwrap_or_else(|e| die_with_error(&format!("Can't reopen {}", op_dest.display()), e))
}

// --- Per-op handlers -------------------------------------------------------
// One function per SetupOpType arm of the `setup_newroot` dispatch. Each takes
// the pinned descriptors opened for the op plus `op_dest`/`op_source` for
// diagnostics.

fn setup_op_bind(
    st: &mut State,
    i: usize,
    op_source: &Path,
    op_dest: &Path,
    dest_fd: BorrowedFd<'_>,
) {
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

    let source_fd = st.ops[i]
        .source_fd
        .as_ref()
        .expect("caller skipped unpinned --bind-try")
        .as_fd();
    setup_op_bind_mount_fd(
        st,
        bind_flags,
        Some(source_fd),
        dest_fd,
        (op_source, op_dest),
    );

    // Taken out of the op here so it is closed by dropping it at the end of
    // this block. Reopen the mount target so fstat inspects the mounted inode
    // rather than the covered mountpoint.
    if let Some(op_fd) = st.ops[i].fd.take() {
        let mounted_fd = reopen_newroot_fd(op_dest);
        let fd_st = fstat(op_fd.as_fd())
            .unwrap_or_else(|e| die_with_error(&format!("Can't stat fd {}", op_fd.as_raw_fd()), e));
        let mount_st = fstat(mounted_fd.as_fd()).unwrap_or_else(|e| {
            die_with_error(&format!("Can't stat mount at {}", op_dest.display()), e)
        });

        if fd_st.st_ino != mount_st.st_ino || fd_st.st_dev != mount_st.st_dev {
            die("Race condition binding dirfd");
        }
    }
}

// Consumes the trailing OverlaySrc ops, so it advances the loop index `i`.
fn setup_op_overlay(
    st: &State,
    i: &mut usize,
    tmp_overlay_idx: &mut i32,
    op_source: Option<&Path>,
    op_dest: &Path,
    dest_fd: BorrowedFd<'_>,
) {
    let mut sb: Vec<u8> = Vec::new();
    let mut multi_src = false;

    // Each layer is named by the descriptor it was pinned to, for the reason
    // every other source is: the kernel resolves these option paths itself,
    // whenever it gets to them, and a name would be resolved afresh there.
    if let Some(op_source) = op_source {
        sb_append(&mut sb, b"upperdir=");
        sb_append_escape_for_mount_options(
            &mut sb,
            path_bytes(&overlay_layer_path(st, *i, op_source)),
        );
        sb_append(&mut sb, b",workdir=");
        *i += 1;
        // The workdir lives in the OverlaySrc op that follows.
        let workdir = st.ops[*i].source.as_deref().unwrap();
        sb_append_escape_for_mount_options(
            &mut sb,
            path_bytes(&overlay_layer_path(st, *i, workdir)),
        );
        sb_append(&mut sb, b",");
    } else if st.ops[*i].kind == TmpOverlayMount {
        sb_append(
            &mut sb,
            format!(
                "upperdir=/tmp-overlay-upper-{tmp_overlay_idx},workdir=/tmp-overlay-work-{tmp_overlay_idx},"
            )
            .as_bytes(),
        );
        *tmp_overlay_idx += 1;
    }

    sb_append(&mut sb, b"lowerdir=");
    while *i + 1 < st.ops.len() && st.ops[*i + 1].kind == OverlaySrc {
        *i += 1;
        if multi_src {
            sb_append(&mut sb, b":");
        }
        let src = st.ops[*i].source.as_deref().unwrap();
        sb_append_escape_for_mount_options(&mut sb, path_bytes(&overlay_layer_path(st, *i, src)));
        multi_src = true;
    }

    sb_append(&mut sb, b",userxattr");

    let dest = path_through_fd(dest_fd.as_raw_fd());
    let data = CString::new(sb.clone()).unwrap();
    if let Err(e) = mount(
        c"overlay",
        &dest,
        c"overlay",
        // MS_MGC_VAL is the historical mount(2) magic word (0xC0ED0000). The
        // width of `MountFlags` follows the target, so the conversion infers
        // its destination rather than naming one.
        MountFlags::from_bits_retain(
            libc::MS_MGC_VAL
                .try_into()
                .expect("MS_MGC_VAL fits the target's mount flag word"),
        ) | MountFlags::NOSUID
            | MountFlags::NODEV,
        Some(data.as_c_str()),
    ) {
        // The standard ELOOP message is not helpful here.
        let opts = String::from_utf8_lossy(&sb);
        if e == Errno::LOOP {
            die(&format!(
                "Can't make overlay mount on {} with options {}: \
                 Overlay directories may not overlap",
                op_dest.display(),
                opts
            ));
        }
        die_with_mount_error(
            &format!(
                "Can't make overlay mount on {} with options {}",
                op_dest.display(),
                opts
            ),
            e,
        );
    }
}

fn setup_op_remount_ro(st: &State, op_dest: &Path, dest_fd: BorrowedFd<'_>) {
    let mut failing_path: Option<PathBuf> = None;

    let bind_result = bind_mount_fd(
        st.proc_fd(),
        None,
        dest_fd,
        BindOptions::READONLY,
        Some(&mut failing_path),
    );

    if let Err(e) = bind_result {
        die_with_bind_result(
            &e,
            failing_path.as_deref(),
            &format!("Can't remount readonly on {}", op_dest.display()),
        );
    }

    assert!(failing_path.is_none()); // otherwise we would have died
}

fn setup_op_proc(st: &State, unshare_pid: bool, op_dest: &Path, dest_fd: BorrowedFd<'_>) {
    let dest = path_through_fd(dest_fd.as_raw_fd());
    if unshare_pid || st.opt_pidns_fd != -1 {
        // Our own procfs
        if let Err(e) = mount(
            c"proc",
            &dest,
            c"proc",
            MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
            None::<&CStr>,
        ) {
            die_with_mount_error(&format!("Can't mount proc on {}", op_dest.display()), e);
        }
    } else {
        // Use system procfs, as we share pid namespace anyway
        let host_proc_fd = retry_on_intr(|| {
            open(
                c"/oldroot/proc",
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
        .unwrap_or_else(|e| die_with_error("Can't open /proc", e));
        setup_op_bind_mount_fd(
            st,
            BindOptions::empty(),
            Some(host_proc_fd.as_fd()),
            dest_fd,
            (Path::new("/proc"), op_dest),
        );
    }

    let mounted_fd = reopen_newroot_fd(op_dest);

    // Cover weird old subdirs of /proc that could be problematic.
    let cover_proc_dirs: [&CStr; 4] = [c"sys", c"sysrq-trigger", c"irq", c"bus"];
    for name in cover_proc_dirs {
        let shown = path_child(op_dest, name.to_bytes());
        if let Err(e) = accessat(mounted_fd.as_fd(), name, Access::WRITE_OK, AtFlags::empty()) {
            // The file is already read-only or doesn't exist.
            if matches!(e, Errno::ACCESS | Errno::NOENT | Errno::ROFS) {
                continue;
            }

            die_with_error(&format!("Can't access {}", shown.display()), e);
        }

        let subdir_fd = retry_on_intr(|| {
            openat(
                mounted_fd.as_fd(),
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
        .unwrap_or_else(|e| die_with_error(&format!("Can't open {}", shown.display()), e));

        setup_op_bind_mount_fd(
            st,
            BindOptions::READONLY,
            Some(subdir_fd.as_fd()),
            subdir_fd.as_fd(),
            (&shown, &shown),
        );
    }
}

fn setup_dev_pts(op_dest: &Path, mounted_fd: BorrowedFd<'_>) {
    if let Err(e) = mkdirat(mounted_fd, c"shm", Mode::from_bits_retain(0o755)) {
        die_with_error(&format!("Can't create {}/shm", op_dest.display()), e);
    }

    if let Err(e) = mkdirat(mounted_fd, c"pts", Mode::from_bits_retain(0o755)) {
        die_with_error(&format!("Can't create {}/devpts", op_dest.display()), e);
    }

    let pts_fd = retry_on_intr(|| {
        openat(
            mounted_fd,
            c"pts",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })
    .unwrap_or_else(|e| die_with_error(&format!("Can't open {}/pts", op_dest.display()), e));
    let pts_path = path_through_fd(pts_fd.as_raw_fd());

    if let Err(e) = mount(
        c"devpts",
        &pts_path,
        c"devpts",
        MountFlags::NOSUID | MountFlags::NOEXEC,
        Some(c"newinstance,ptmxmode=0666,mode=620"),
    ) {
        die_with_mount_error(
            &format!("Can't mount devpts on {}/pts", op_dest.display()),
            e,
        );
    }

    if let Err(e) = symlinkat(Path::new("pts/ptmx"), mounted_fd, c"ptmx") {
        die_with_error(
            &format!("Can't make symlink at {}/ptmx", op_dest.display()),
            e,
        );
    }
}

fn setup_op_dev(st: &State, op_dest: &Path, dest_fd: BorrowedFd<'_>) {
    setup_op_tmpfs_mount(st, 0o755, 0, op_dest, dest_fd);

    let mounted_fd = reopen_newroot_fd(op_dest);

    let devnodes: [&CStr; 6] = [c"null", c"zero", c"full", c"random", c"urandom", c"tty"];
    for node in devnodes {
        let node_bytes = node.to_bytes();
        let node_src = path_child(Path::new("/oldroot/dev"), node_bytes);
        let shown_src = path_child(Path::new("/dev"), node_bytes);
        let shown_dest = path_child(op_dest, node_bytes);
        let node_fd = ensure_node_at(
            mounted_fd.as_fd(),
            OsStr::from_bytes(node_bytes),
            NodeType::File,
            0o444,
            false,
        )
        .unwrap_or_else(|e| {
            die_with_error(&format!("Can't create file {}", shown_dest.display()), e)
        });
        let node_src_fd =
            retry_on_intr(|| open(&node_src, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()))
                .unwrap_or_else(|e| {
                    die_with_error(&format!("Can't open source {}", shown_src.display()), e)
                });
        setup_op_bind_mount_fd(
            st,
            BindOptions::DEVICES,
            Some(node_src_fd.as_fd()),
            node_fd.as_fd(),
            (&shown_src, &shown_dest),
        );
    }

    let stdionodes: [&CStr; 3] = [c"stdin", c"stdout", c"stderr"];
    for (fd_num, node) in stdionodes.iter().enumerate() {
        let target = PathBuf::from(format!("/proc/self/fd/{fd_num}"));
        if let Err(e) = symlinkat(&target, mounted_fd.as_fd(), *node) {
            die_with_error(
                &format!(
                    "Can't create symlink {}/{}",
                    op_dest.display(),
                    node.to_string_lossy()
                ),
                e,
            );
        }
    }

    // /dev/fd and /dev/core - legacy, but both nspawn and docker do these
    if let Err(e) = symlinkat(Path::new("/proc/self/fd"), mounted_fd.as_fd(), c"fd") {
        die_with_error(&format!("Can't create symlink {}/fd", op_dest.display()), e);
    }
    if let Err(e) = symlinkat(Path::new("/proc/kcore"), mounted_fd.as_fd(), c"core") {
        die_with_error(
            &format!("Can't create symlink {}/core", op_dest.display()),
            e,
        );
    }

    setup_dev_pts(op_dest, mounted_fd.as_fd());

    // If stdout is a tty, create a /dev/console pointing to it.
    let host_tty_dev = st
        .host_tty_dev
        .as_deref()
        .filter(|tty| !path_bytes(tty).is_empty());
    if let Some(host_tty_dev) = host_tty_dev {
        let src_tty_dev = path_append(Path::new("/oldroot"), path_bytes(host_tty_dev));
        let console_fd = ensure_node_at(
            mounted_fd.as_fd(),
            OsStr::new("console"),
            NodeType::File,
            0o444,
            false,
        )
        .unwrap_or_else(|e| die_with_error(&format!("creating {}/console", op_dest.display()), e));
        let src_tty_fd =
            retry_on_intr(|| open(&src_tty_dev, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()))
                .unwrap_or_else(|e| {
                    die_with_error(&format!("Can't open source {}", host_tty_dev.display()), e)
                });

        setup_op_bind_mount_fd(
            st,
            BindOptions::DEVICES,
            Some(src_tty_fd.as_fd()),
            console_fd.as_fd(),
            (host_tty_dev, &path_append(op_dest, b"/console")),
        );
    }
}

fn setup_op_tmpfs(st: &State, perms: u32, size: usize, op_dest: &Path, dest_fd: BorrowedFd<'_>) {
    assert!(perms <= 0o7777);

    setup_op_tmpfs_mount(st, perms, size, op_dest, dest_fd);
}

fn setup_op_mqueue(op_dest: &Path, dest_fd: BorrowedFd<'_>) {
    let dest = path_through_fd(dest_fd.as_raw_fd());
    if let Err(e) = mount(
        c"mqueue",
        &dest,
        c"mqueue",
        MountFlags::empty(),
        None::<&CStr>,
    ) {
        die_with_mount_error(&format!("Can't mount mqueue on {}", op_dest.display()), e);
    }
}

fn setup_op_chmod(perms: u32, op_dest: &Path) {
    // NO_CREATE_DEST, so there is no prepared destination to use -- but the
    // path still has to be resolved with the sandbox as the root, or chmod
    // follows a final symlink out of it.
    //
    // [spec:sandbox:req:mount.destination-stays-inside]
    let resolved = existing_dest_in_root(op_dest);
    let dest = path_through_fd(resolved.as_raw_fd());
    assert!(perms <= 0o7777);

    if let Err(e) = chmod(&dest, Mode::from_bits_retain(perms)) {
        die_with_error(
            &format!("Can't chmod {} {}", octal_hash(perms), op_dest.display()),
            e,
        );
    }
}

fn setup_op_make_file(st: &mut State, i: usize, op_dest: &Path, dest_fd: BorrowedFd<'_>) {
    assert!(st.ops[i].perms <= 0o7777);

    let src_fd = st.ops[i].fd.take().expect("--file op without an fd");
    copy_file_data(src_fd.as_fd(), dest_fd).unwrap_or_else(|e| {
        die_with_error(
            &format!("Can't write data to file {}", op_dest.display()),
            e,
        )
    });
}

fn setup_op_make_bind_file(st: &mut State, i: usize, op_dest: &Path, dest_fd: BorrowedFd<'_>) {
    let mut tempfile = *b"/bindfileXXXXXX\0";

    assert!(st.ops[i].perms <= 0o7777);

    // SAFETY: mkostemp() rewrites the trailing XXXXXX of the local
    // NUL-terminated template in place.
    let tmp_fd = unsafe { libc::mkostemp(tempfile.as_mut_ptr().cast::<c_char>(), libc::O_CLOEXEC) };
    if tmp_fd == -1 {
        die_with_error(
            &format!("Can't create tmpfile for {}", op_dest.display()),
            io::Error::last_os_error(),
        );
    }
    // SAFETY: mkostemp() just handed us this descriptor, so we own it; it is
    // closed by dropping it below.
    let tmp_fd = unsafe { OwnedFd::from_raw_fd(tmp_fd) };

    if let Err(e) = fchmod(tmp_fd.as_fd(), Mode::from_bits_retain(st.ops[i].perms)) {
        die_with_error(
            &format!(
                "Can't set mode {} on file to be used for {}",
                octal_hash(st.ops[i].perms),
                op_dest.display()
            ),
            e,
        );
    }

    let src_fd = st.ops[i].fd.take().expect("--bind-data op without an fd");
    copy_file_data(src_fd.as_fd(), tmp_fd.as_fd()).unwrap_or_else(|e| {
        die_with_error(
            &format!("Can't write data to file {}", op_dest.display()),
            e,
        )
    });
    drop(src_fd);

    // mkostemp() left the generated name in the template buffer.
    let tempfile = cstr_to_path(CStr::from_bytes_until_nul(&tempfile).unwrap());
    setup_op_bind_mount_fd(
        st,
        if st.ops[i].kind == MakeRoBindFile {
            BindOptions::READONLY
        } else {
            BindOptions::empty()
        },
        Some(tmp_fd.as_fd()),
        dest_fd,
        (tempfile, op_dest),
    );
    drop(tmp_fd);

    // Remove the file so the app can't get to it in any other way.
    let _ = unlink(tempfile);
}

fn setup_op_make_symlink(
    parent_fd: BorrowedFd<'_>,
    last_name: &OsStr,
    op_source: &Path,
    op_dest: &Path,
) {
    if let Err(e) = symlinkat(op_source, parent_fd, last_name) {
        if e == Errno::EXIST {
            let existing = match readlinkat(parent_fd, last_name, Vec::new()) {
                Err(Errno::INVAL) => {
                    die(&format!(
                        "Can't make symlink at {}: destination exists and is not a symlink",
                        op_dest.display()
                    ));
                }
                Err(e) => {
                    die_with_error(
                        &format!(
                            "Can't make symlink at {}: destination exists, and cannot read symlink target",
                            op_dest.display()
                        ),
                        e,
                    );
                }
                Ok(existing) => path_from_vec(existing.into_bytes()),
            };

            // A byte comparison: Path's own PartialEq compares
            // components, which would also match paths that merely
            // differ in their separators.
            if path_bytes(&existing) == path_bytes(op_source) {
                // The symlink is already the one we wanted: move on.
                return;
            }

            die(&format!(
                "Can't make symlink at {}: existing destination is {}",
                op_dest.display(),
                existing.display()
            ));
        }
        die_with_error(&format!("Can't make symlink at {}", op_dest.display()), e);
    }
}

fn setup_op_set_hostname(op_dest: Option<&Path>) {
    // dest is guaranteed by the constructor
    let Some(op_dest) = op_dest else {
        die("Hostname argument is NULL");
    };
    if let Err(e) = rustix::system::sethostname(path_bytes(op_dest)) {
        die_with_error(&format!("Can't set hostname to {}", op_dest.display()), e);
    }
}

fn setup_op_overlay_src(kind: SetupOpType) -> ! {
    // handled by OverlayMount
    die(&format!("Unexpected type {}", kind as i32));
}

// Compute the mode for newly created parent directories of an op's destination.
#[allow(
    clippy::verbose_bit_mask,
    reason = "the two tests below mask the group and other permission bits; spelling one of them as trailing_zeros() would hide that symmetry"
)]
fn dest_parent_mode(perms: u32) -> libc::mode_t {
    let mut parent_mode: libc::mode_t = 0o755;

    // If we're creating a file that is inaccessible by the owning
    // group, try to achieve least-astonishment by creating parents
    // also inaccessible by that group.
    if (perms & 0o070) == 0 {
        parent_mode &= !0o050;
    }

    // The same, but for users other than the owner and group.
    if (perms & 0o007) == 0 {
        parent_mode &= !0o005;
    }

    parent_mode
}

/// Open `/newroot` fresh for each operation so mounts placed onto `/` itself
/// are visible to subsequent resolutions.
//
// [spec:sandbox:req:mount.destination-stays-inside]
fn newroot_fd() -> OwnedFd {
    retry_on_intr(|| {
        open(
            Path::new("/newroot"),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })
    .unwrap_or_else(|e| die_with_error("Can't open /newroot", io::Error::from(e)))
}

/// Name what `fd` refers to as a path through `/proc/self/fd`, which is
/// bind-mounted from the host's procfs for the duration of setup.
fn path_through_fd(fd: RawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{fd}"))
}

/// An overlay layer's path: the descriptor it was pinned to, named through
/// `/proc`.
///
/// A layer must be pinned. No overlay source tolerates absence, so one that
/// could not be opened died when the sources were resolved and never reached
/// here -- unlike a `--bind-try`, which [`setup_newroot`] skips.
//
// [spec:sandbox:req:mount.source-pinned]
fn overlay_layer_path(st: &State, i: usize, op_source: &Path) -> PathBuf {
    let fd = st.ops[i].source_fd.as_ref().unwrap_or_else(|| {
        die(&format!(
            "Overlay layer {} was never resolved",
            op_source.display()
        ))
    });
    path_through_fd(fd.as_raw_fd())
}

/// The type of the object a source was pinned to.
///
/// `fstat`, not `stat`: the descriptor is the source now, and asking a path
/// again is the thing being avoided. It cannot answer `ENOENT` -- the
/// descriptor holds the object open whether or not the name still leads there.
//
// [spec:sandbox:req:mount.source-pinned]
fn pinned_source_mode(st: &State, i: usize, op_source: &Path) -> u32 {
    let fd = st.ops[i]
        .source_fd
        .as_ref()
        .expect("the caller skipped the op when there was no pin");
    let buf = fstat(fd.as_fd()).unwrap_or_else(|e| {
        die_with_error(
            &format!("Can't get type of source {}", op_source.display()),
            e,
        )
    });
    (buf.st_mode & libc::S_IFMT) as u32
}

/// Resolve an existing destination inside `/newroot` without creating it.
///
/// Used by `--chmod`, which carries `NO_CREATE_DEST` and legitimately follows
/// symlinks that stay inside the sandbox while refusing any escape out of it.
//
// [spec:sandbox:req:mount.destination-stays-inside]
fn existing_dest_in_root(op_dest: &Path) -> OwnedFd {
    let newroot = newroot_fd();
    let rel = op_dest.strip_prefix("/").unwrap_or(op_dest);
    utils::resolve_in_root(newroot.as_fd(), rel, OFlags::PATH)
        .unwrap_or_else(|e| die_with_error(&format!("Can't resolve {}", op_dest.display()), e))
}

/// Resolve (and create) the parent directories of `op_dest` under `/newroot`,
/// then open or create the final destination node with `O_NOFOLLOW | O_CLOEXEC`.
//
// [spec:sandbox:req:mount.destination-pinned]
fn prepare_dest(
    kind: SetupOpType,
    perms: u32,
    source_mode: u32,
    op_dest: &Path,
) -> (OwnedFd, std::ffi::OsString, Option<OwnedFd>) {
    let newroot = newroot_fd();
    let rel = op_dest.strip_prefix("/").unwrap_or(op_dest);
    let parent_mode = dest_parent_mode(perms);
    let parent_fd = utils::mkdir_with_parents_in_root(newroot.as_fd(), rel, parent_mode, false)
        .unwrap_or_else(|e| {
            die_with_error(&format!("Can't mkdir parents for {}", op_dest.display()), e)
        });
    let last_name = rel
        .file_name()
        .map_or_else(|| std::ffi::OsString::from("."), OsStr::to_owned);

    let dest_type = dest_node_type(kind, source_mode);
    if dest_type == NodeType::None {
        return (parent_fd, last_name, None);
    }

    let return_writable = kind == MakeFile;
    let node_perms: libc::mode_t = match kind {
        MakeDir | MakeFile => perms as libc::mode_t,
        _ if dest_type == NodeType::Dir => 0o755,
        _ => 0o444,
    };

    let dest_fd = ensure_node_at(
        parent_fd.as_fd(),
        &last_name,
        dest_type,
        node_perms,
        return_writable,
    )
    .unwrap_or_else(|e| die_with_error(&format!("Can't create file {}", op_dest.display()), e));

    let dest_mode = (fstat(dest_fd.as_fd())
        .unwrap_or_else(|e| {
            die_with_error(&format!("Can't get type of dest {}", op_dest.display()), e)
        })
        .st_mode
        & libc::S_IFMT) as u32;

    // Mount syscalls always follow symlinks, so a symlink target would let an
    // untrusted subtree redirect a later mount to an arbitrary location.
    if op_type_is_mount(kind) && dest_mode == libc::S_IFLNK {
        die(&format!(
            "Can't mount on symlink destination {}",
            op_dest.display()
        ));
    }
    if dest_type == NodeType::Dir && dest_mode != libc::S_IFDIR {
        die(&format!(
            "Destination is not a directory {}",
            op_dest.display()
        ));
    }
    if dest_type == NodeType::File && dest_mode == libc::S_IFDIR {
        die(&format!("Destination is not a file {}", op_dest.display()));
    }

    (parent_fd, last_name, Some(dest_fd))
}

// Walk the ops in order and build the sandbox filesystem out of them.
//
// [spec:sandbox:req:mount.source-pinned]
// [spec:sandbox:req:mount.destination-pinned]
pub(super) fn setup_newroot(st: &mut State, unshare_pid: bool) {
    let mut tmp_overlay_idx: i32 = 0;

    let mut i = 0usize;
    while i < st.ops.len() {
        let kind = st.ops[i].kind;
        let perms = st.ops[i].perms;
        let size = st.ops[i].size;
        let flags = st.ops[i].flags;
        let op_source = st.ops[i].source.clone();
        let op_dest = st.ops[i].dest.clone();
        let mut source_mode: u32 = 0;

        if let Some(op_source) = op_source.as_deref()
            && kind != MakeSymlink
        {
            // A source is named by the descriptor it was pinned to. No pin
            // means a --bind-try whose source was not there when the sources
            // were resolved: whether a source exists belongs to that one
            // resolution, and looking again would answer a question already
            // asked -- about a path, which is what this avoids. So the op is
            // skipped, destination and all.
            if st.ops[i].source_fd.is_none() {
                i += 1;
                continue;
            }
            source_mode = pinned_source_mode(st, i, op_source);
        }

        let prepared = op_dest
            .as_deref()
            .filter(|_| !flags.contains(SetupOpFlags::NO_CREATE_DEST))
            .map(|d| prepare_dest(kind, perms, source_mode, d));
        let dest_fd = || prepared.as_ref().unwrap().2.as_ref().unwrap().as_fd();

        match kind {
            RoBindMount | DevBindMount | BindMount => setup_op_bind(
                st,
                i,
                op_source.as_deref().unwrap(),
                op_dest.as_deref().unwrap(),
                dest_fd(),
            ),
            OverlayMount | RoOverlayMount | TmpOverlayMount => setup_op_overlay(
                st,
                &mut i,
                &mut tmp_overlay_idx,
                op_source.as_deref(),
                op_dest.as_deref().unwrap(),
                dest_fd(),
            ),
            RemountRoNoRecursive => setup_op_remount_ro(st, op_dest.as_deref().unwrap(), dest_fd()),
            MountProc => setup_op_proc(st, unshare_pid, op_dest.as_deref().unwrap(), dest_fd()),
            MountDev => setup_op_dev(st, op_dest.as_deref().unwrap(), dest_fd()),
            MountTmpfs => setup_op_tmpfs(st, perms, size, op_dest.as_deref().unwrap(), dest_fd()),
            MountMqueue => setup_op_mqueue(op_dest.as_deref().unwrap(), dest_fd()),
            MakeDir => assert!(perms <= 0o7777),
            Chmod => {
                assert!(prepared.is_none());
                setup_op_chmod(perms, op_dest.as_deref().unwrap());
            }
            MakeFile => setup_op_make_file(st, i, op_dest.as_deref().unwrap(), dest_fd()),
            MakeBindFile | MakeRoBindFile => {
                setup_op_make_bind_file(st, i, op_dest.as_deref().unwrap(), dest_fd());
            }
            MakeSymlink => {
                let (parent_fd, last_name, _) = prepared.as_ref().unwrap();
                setup_op_make_symlink(
                    parent_fd.as_fd(),
                    last_name,
                    op_source.as_deref().unwrap(),
                    op_dest.as_deref().unwrap(),
                );
            }
            SetHostname => setup_op_set_hostname(op_dest.as_deref()),
            OverlaySrc => setup_op_overlay_src(kind),
        }

        i += 1;
    }
}

// Do not leak file descriptors already used by setup_newroot(st, )
pub(super) fn close_ops_fd(st: &mut State) {
    let mut i = 0usize;
    while i < st.ops.len() {
        // Dropping the op's descriptors closes them. The pinned source is done
        // with too: every mount that named it has been made.
        st.ops[i].fd = None;
        st.ops[i].source_fd = None;
        i += 1;
    }
}

/// Resolve every source once, here, and hold on to what each one resolved to.
///
/// Runs in the sandbox's own mount namespace, before the chroot, and while the
/// sources are still reachable by the names the caller gave them.
///
/// Descriptor-sourced binds are the one shape that cannot be pinned in one
/// step, and the reason is not a shortcut: a mount source has to live in the
/// namespace doing the mounting, and the caller's descriptor was opened before
/// this process unshared its own. Measured, not reasoned -- `mount(2)` returns
/// `EINVAL` for such a descriptor whether it is used directly or reopened
/// through `/proc/self/fd`, because either way it carries the mount it was
/// opened against. Naming it and opening the name is the only way across, so
/// that is one resolution the sandbox cannot avoid; it is what the stat compare
/// at the end of [`setup_op_bind`] is there to catch.
//
// [spec:sandbox:req:mount.source-pinned]
pub(super) fn resolve_symlinks_in_ops(st: &mut State) {
    let mut i = 0usize;
    while i < st.ops.len() {
        match st.ops[i].kind {
            RoBindMount | DevBindMount | BindMount | OverlaySrc | OverlayMount => {
                let old_source = st.ops[i].source.clone().unwrap();
                match pin_source(&old_source, st.ops[i].fd.is_some()) {
                    Err(e) => {
                        // On failure the source is left as it was, unpinned:
                        // setup skips the op when the stat of its source fails
                        // for the same reason.
                        if !(st.ops[i].flags.contains(SetupOpFlags::ALLOW_NOTEXIST)
                            && e.raw_os_error() == Some(libc::ENOENT))
                        {
                            die_with_error(
                                &format!("Can't find source path {}", old_source.display()),
                                e,
                            );
                        }
                    }
                    Ok((resolved, fd)) => {
                        st.ops[i].source = Some(resolved);
                        st.ops[i].source_fd = Some(fd);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// Open a source, and read back the path it turned out to be.
///
/// `O_PATH` because a source is not being read here, only named, and because
/// the alternative opens whatever it names: a fifo source would block waiting
/// for a writer, and a device source would be opened as a device.
///
/// The path comes back *from the descriptor* rather than from a second walk, so
/// what gets reported and what got pinned cannot disagree. This replaces a
/// `canonicalize()` that produced only a path, leaving it to be resolved again
/// by the mount and by everything else that came after it.
///
/// `from_fd` reverses the two steps for the one source that has to be named:
/// there the caller's descriptor is what exists and a path in this namespace is
/// what is needed. `canonicalize()` is `realpath(path, NULL)` underneath, so it
/// reads that name exactly as the C did -- including refusing a source that has
/// since been unlinked, which `/proc` would otherwise report with a
/// `" (deleted)"` suffix.
///
/// `/proc` is this process's own here: `pivot_root` has not happened yet, so
/// none of this goes through `/oldroot`.
fn pin_source(source: &Path, from_fd: bool) -> io::Result<(PathBuf, OwnedFd)> {
    let open_path =
        |p: &Path| retry_on_intr(|| open(p, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()));

    if from_fd {
        let named = std::fs::canonicalize(source)?;
        let fd = open_path(&named)?;
        return Ok((named, fd));
    }

    let fd = open_path(source)?;
    let resolved = readlink_malloc(Path::new(&format!("/proc/self/fd/{}", fd.as_raw_fd())))?;
    Ok((resolved, fd))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mount-option escaping. The kernel parses these option strings with `,`
    /// as the separator and `:` as the `lowerdir` separator, so a path
    /// containing either would otherwise be misread as extra options; `\` has
    /// to be escaped for the escape itself to be unambiguous.
    ///
    /// Escaping wrong here would let a crafted path inject mount options, so
    /// these cases are pinned rather than left to inspection.
    #[test]
    fn escape_for_mount_options() {
        let esc = |s: &str| {
            let mut out = Vec::new();
            sb_append_escape_for_mount_options(&mut out, s.as_bytes());
            out
        };

        // The three special bytes each gain exactly one backslash.
        assert_eq!(esc("/path :,\\"), b"/path \\:\\,\\\\");
        // Anything else is passed through untouched.
        assert_eq!(esc("aaa"), b"aaa");
        assert_eq!(esc(""), b"");
        // A long run needs no special handling.
        let long = "a".repeat(64);
        assert_eq!(esc(&long), long.as_bytes());
        // Consecutive specials each get their own backslash.
        assert_eq!(esc(",,"), b"\\,\\,");
        assert_eq!(esc("\\\\"), b"\\\\\\\\");
    }

    /// Appending is plain concatenation — it must not escape.
    #[test]
    fn append_does_not_escape() {
        let mut out = Vec::new();
        sb_append(&mut out, b"a,b");
        sb_append(&mut out, b":c");
        assert_eq!(out, b"a,b:c");
    }

    #[test]
    fn dest_node_types_and_mount_classification() {
        assert!(op_type_is_mount(BindMount));
        assert!(op_type_is_mount(RoBindMount));
        assert!(op_type_is_mount(DevBindMount));
        assert!(op_type_is_mount(MountTmpfs));
        assert!(op_type_is_mount(MountProc));
        assert!(op_type_is_mount(MountDev));
        assert!(op_type_is_mount(MountMqueue));
        assert!(op_type_is_mount(RemountRoNoRecursive));
        assert!(op_type_is_mount(MakeBindFile));
        assert!(op_type_is_mount(MakeRoBindFile));
        assert!(op_type_is_mount(OverlayMount));
        assert!(!op_type_is_mount(MakeDir));
        assert!(!op_type_is_mount(MakeFile));
        assert!(!op_type_is_mount(MakeSymlink));
        assert!(!op_type_is_mount(Chmod));
        assert!(!op_type_is_mount(SetHostname));

        assert_eq!(dest_node_type(BindMount, libc::S_IFDIR), NodeType::Dir);
        assert_eq!(dest_node_type(BindMount, libc::S_IFREG), NodeType::File);
        assert_eq!(dest_node_type(BindMount, libc::S_IFSOCK), NodeType::File);
        assert_eq!(dest_node_type(MakeFile, 0), NodeType::File);
        assert_eq!(dest_node_type(MakeDir, 0), NodeType::Dir);
        assert_eq!(dest_node_type(RemountRoNoRecursive, 0), NodeType::Existing);
        assert_eq!(dest_node_type(MakeSymlink, 0), NodeType::None);
        assert_eq!(dest_node_type(SetHostname, 0), NodeType::None);
    }

    #[test]
    fn dest_parent_mode_mirrors_group_and_other_visibility() {
        assert_eq!(dest_parent_mode(0o755), 0o755);
        assert_eq!(dest_parent_mode(0o750), 0o750);
        assert_eq!(dest_parent_mode(0o700), 0o700);
        assert_eq!(dest_parent_mode(0o705), 0o705);
        assert_eq!(dest_parent_mode(0), 0o700);
    }
}
