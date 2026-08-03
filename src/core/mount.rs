// The mount machinery: the bind/tmpfs helpers used by the setup ops, the
// overlay option assembly, and `setup_newroot`, which walks `State::ops` and
// builds the sandbox filesystem.

use crate::{bind_mount, utils};
use bind_mount::{BindOptions, bind_mount, die_with_bind_result};
use utils::{
    copy_file_data, create_file, cstr_to_path, die, die_with_error, die_with_mount_error,
    ensure_dir, ensure_file, get_newroot_path, path_append, path_bytes, path_child,
    readlink_malloc,
};

use std::ffi::{CStr, CString, OsStr, c_char};
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use rustix::fs::{
    Access, Mode, OFlags, access, chmod, fchmod, fstat, lstat, mkdir, open, symlink, unlink,
};
use rustix::mount::{MountFlags, mount};

use super::MAX_TMPFS_BYTES;
use super::state::SetupOpType::{
    BindMount, Chmod, DevBindMount, MakeBindFile, MakeDir, MakeFile, MakeRoBindFile, MakeSymlink,
    MountDev, MountMqueue, MountProc, MountTmpfs, OverlayMount, OverlaySrc, RemountRoNoRecursive,
    RoBindMount, RoOverlayMount, SetHostname, TmpOverlayMount,
};
use super::state::{SetupOpFlags, SetupOpType, State};

/// `src` and `dest` are what the kernel is given, `shown` the pair of names to
/// put in a message if it refuses.
///
/// They are not the same thing any more. A source is named by the descriptor it
/// was pinned to and a destination by the one it resolved to inside the
/// sandbox, so both arrive here as `/proc/self/fd/N` paths, which name the right
/// files and tell a reader nothing.
fn setup_op_bind_mount(
    st: &State,
    options: BindOptions,
    src: &Path,
    dest: &Path,
    shown: (&Path, &Path),
) {
    let mut failing_path: Option<PathBuf> = None;

    // We always bind directories recursively, otherwise this would let us
    // access files that are otherwise covered on the host.
    let bind_result = bind_mount(
        st.proc_fd(),
        Some(src),
        dest,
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

fn setup_op_tmpfs_mount(st: &State, perms: u32, size: usize, op_dest: &Path, dest: &Path) {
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

    let opt_label = utils::label_mount(Some(OsStr::new(&mode)), opt_file_label_opt(st));
    if let Err(e) = mount(
        c"tmpfs",
        dest,
        c"tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        opt_label.as_deref(),
    ) {
        die_with_mount_error(&format!("Can't mount tmpfs on {}", op_dest.display()), e);
    }
}

// Helper: opt_file_label as Option<&CStr>.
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

// --- Per-op handlers -------------------------------------------------------
// One function per SetupOpType arm of the `setup_newroot` dispatch. Each takes
// the loop-computed paths (`dest`/`source` under /newroot and /oldroot, and the
// op's own `op_dest`/`op_source` for messages) plus whatever fields of the op it
// reads.

fn setup_op_bind(
    st: &mut State,
    i: usize,
    source_mode: u32,
    op_source: &Path,
    op_dest: &Path,
    source: &Path,
    dest: &Path,
) {
    if source_mode == libc::S_IFDIR {
        ensure_dir(dest, 0o755)
            .unwrap_or_else(|e| die_with_error(&format!("Can't mkdir {}", op_dest.display()), e));
    } else {
        ensure_file(dest, 0o444).unwrap_or_else(|e| {
            die_with_error(&format!("Can't create file at {}", op_dest.display()), e)
        });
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

    setup_op_bind_mount(st, bind_flags, source, dest, (op_source, op_dest));

    // Taken out of the op here, so that it is closed by dropping it at the end
    // of this block -- where the C code closed it -- and cleared either way.
    if let Some(op_fd) = st.ops[i].fd.take() {
        // Detect a TOCTOU race for a descriptor-sourced bind via fstat/lstat compare.
        let fd_st = fstat(op_fd.as_fd())
            .unwrap_or_else(|e| die_with_error(&format!("Can't stat fd {}", op_fd.as_raw_fd()), e));
        let mount_st = lstat(dest).unwrap_or_else(|e| {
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
    dest: &Path,
) {
    let mut sb: Vec<u8> = Vec::new();
    let mut multi_src = false;

    ensure_dir(dest, 0o755)
        .unwrap_or_else(|e| die_with_error(&format!("Can't mkdir {}", op_dest.display()), e));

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

    let data = CString::new(sb.clone()).unwrap();
    if let Err(e) = mount(
        c"overlay",
        dest,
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
        if e == rustix::io::Errno::LOOP {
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

fn setup_op_remount_ro(st: &State, op_dest: &Path, dest: &Path) {
    let mut failing_path: Option<PathBuf> = None;

    let bind_result = bind_mount(
        st.proc_fd(),
        None,
        dest,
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

fn setup_op_proc(st: &State, unshare_pid: bool, op_dest: &Path, dest: &Path) {
    ensure_dir(dest, 0o755)
        .unwrap_or_else(|e| die_with_error(&format!("Can't mkdir {}", op_dest.display()), e));

    if unshare_pid || st.opt_pidns_fd != -1 {
        // Our own procfs
        if let Err(e) = mount(
            c"proc",
            dest,
            c"proc",
            MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
            None::<&CStr>,
        ) {
            die_with_mount_error(&format!("Can't mount proc on {}", op_dest.display()), e);
        }
    } else {
        // Use system procfs, as we share pid namespace anyway
        setup_op_bind_mount(
            st,
            BindOptions::empty(),
            Path::new("oldroot/proc"),
            dest,
            (Path::new("/proc"), op_dest),
        );
    }

    // Cover weird old subdirs of /proc that could be problematic.
    let cover_proc_dirs: [&[u8]; 4] = [b"sys", b"sysrq-trigger", b"irq", b"bus"];
    for name in cover_proc_dirs {
        let subdir = path_child(dest, name);
        let shown = path_child(op_dest, name);
        if let Err(e) = access(&subdir, Access::WRITE_OK) {
            // The file is already read-only or doesn't exist.
            if matches!(
                e,
                rustix::io::Errno::ACCESS | rustix::io::Errno::NOENT | rustix::io::Errno::ROFS
            ) {
                continue;
            }

            die_with_error(&format!("Can't access {}", shown.display()), e);
        }

        setup_op_bind_mount(
            st,
            BindOptions::READONLY,
            &subdir,
            &subdir,
            (&shown, &shown),
        );
    }
}

fn setup_op_dev(st: &State, op_dest: &Path, dest: &Path) {
    ensure_dir(dest, 0o755)
        .unwrap_or_else(|e| die_with_error(&format!("Can't mkdir {}", op_dest.display()), e));

    setup_op_tmpfs_mount(st, 0o755, 0, op_dest, dest);

    let devnodes: [&[u8]; 6] = [b"null", b"zero", b"full", b"random", b"urandom", b"tty"];
    for node in devnodes {
        let node_dest = path_child(dest, node);
        let node_src = path_child(Path::new("/oldroot/dev"), node);
        let shown_src = path_child(Path::new("/dev"), node);
        let shown_dest = path_child(op_dest, node);
        create_file(&node_dest, 0o444, None).unwrap_or_else(|e| {
            die_with_error(
                &format!(
                    "Can't create file {}/{}",
                    op_dest.display(),
                    String::from_utf8_lossy(node)
                ),
                e,
            )
        });
        setup_op_bind_mount(
            st,
            BindOptions::DEVICES,
            &node_src,
            &node_dest,
            (&shown_src, &shown_dest),
        );
    }

    let stdionodes: [&[u8]; 3] = [b"stdin", b"stdout", b"stderr"];
    for (fd_num, node) in stdionodes.iter().enumerate() {
        let target = PathBuf::from(format!("/proc/self/fd/{fd_num}"));
        let node_dest = path_child(dest, node);
        if let Err(e) = symlink(&target, &node_dest) {
            die_with_error(
                &format!(
                    "Can't create symlink {}/{}",
                    op_dest.display(),
                    String::from_utf8_lossy(node)
                ),
                e,
            );
        }
    }

    // /dev/fd and /dev/core - legacy, but both nspawn and docker do these
    {
        let dev_fd = path_append(dest, b"/fd");
        if let Err(e) = symlink(Path::new("/proc/self/fd"), &dev_fd) {
            die_with_error(&format!("Can't create symlink {}", dev_fd.display()), e);
        }
    }
    {
        let dev_core = path_append(dest, b"/core");
        if let Err(e) = symlink(Path::new("/proc/kcore"), &dev_core) {
            die_with_error(&format!("Can't create symlink {}", dev_core.display()), e);
        }
    }

    {
        let pts = path_append(dest, b"/pts");
        let ptmx = path_append(dest, b"/ptmx");
        let shm = path_append(dest, b"/shm");

        if let Err(e) = mkdir(&shm, Mode::from_bits_retain(0o755)) {
            die_with_error(&format!("Can't create {}/shm", op_dest.display()), e);
        }

        if let Err(e) = mkdir(&pts, Mode::from_bits_retain(0o755)) {
            die_with_error(&format!("Can't create {}/devpts", op_dest.display()), e);
        }

        if let Err(e) = mount(
            c"devpts",
            &pts,
            c"devpts",
            MountFlags::NOSUID | MountFlags::NOEXEC,
            Some(c"newinstance,ptmxmode=0666,mode=620"),
        ) {
            die_with_mount_error(&format!("Can't mount devpts on {}", pts.display()), e);
        }

        if let Err(e) = symlink(Path::new("pts/ptmx"), &ptmx) {
            die_with_error(
                &format!("Can't make symlink at {}/ptmx", op_dest.display()),
                e,
            );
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

        create_file(&dest_console, 0o444, None).unwrap_or_else(|e| {
            die_with_error(&format!("creating {}/console", op_dest.display()), e)
        });

        setup_op_bind_mount(
            st,
            BindOptions::DEVICES,
            &src_tty_dev,
            &dest_console,
            (host_tty_dev, &path_append(op_dest, b"/console")),
        );
    }
}

fn setup_op_tmpfs(st: &State, perms: u32, size: usize, op_dest: &Path, dest: &Path) {
    assert!(perms <= 0o7777);

    ensure_dir(dest, 0o755)
        .unwrap_or_else(|e| die_with_error(&format!("Can't mkdir {}", op_dest.display()), e));

    setup_op_tmpfs_mount(st, perms, size, op_dest, dest);
}

fn setup_op_mqueue(op_dest: &Path, dest: &Path) {
    ensure_dir(dest, 0o755)
        .unwrap_or_else(|e| die_with_error(&format!("Can't mkdir {}", op_dest.display()), e));

    if let Err(e) = mount(
        c"mqueue",
        dest,
        c"mqueue",
        MountFlags::empty(),
        None::<&CStr>,
    ) {
        die_with_mount_error(&format!("Can't mount mqueue on {}", op_dest.display()), e);
    }
}

fn setup_op_make_dir(perms: u32, op_dest: &Path, dest: &Path) {
    assert!(perms <= 0o7777);

    ensure_dir(dest, perms as libc::mode_t)
        .unwrap_or_else(|e| die_with_error(&format!("Can't mkdir {}", op_dest.display()), e));
}

fn setup_op_chmod(perms: u32, op_dest: &Path, dest: Option<&Path>) {
    // NO_CREATE_DEST, so there is no prepared destination to use -- but the
    // path still has to be resolved with the sandbox as the root, or chmod
    // follows a final symlink out of it.
    //
    // [spec:sandbox:req:mount.destination-stays-inside]
    assert!(dest.is_none());
    let d = existing_dest_in_root(op_dest);
    assert!(perms <= 0o7777);

    if let Err(e) = chmod(&d, Mode::from_bits_retain(perms)) {
        die_with_error(
            &format!("Can't chmod {} {}", octal_hash(perms), op_dest.display()),
            e,
        );
    }
}

fn setup_op_make_file(st: &mut State, i: usize, op_dest: &Path, dest: &Path) {
    assert!(st.ops[i].perms <= 0o7777);

    // creat(path, mode) == open(path, O_WRONLY | O_CREAT | O_TRUNC, mode). The
    // descriptor comes back owned and is closed by dropping it at the end of
    // this function.
    let dest_fd = rustix::fs::open(
        dest,
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
        Mode::from_bits_retain(st.ops[i].perms),
    )
    .unwrap_or_else(|e| die_with_error(&format!("Can't create file {}", op_dest.display()), e));

    let src_fd = st.ops[i].fd.take().expect("--file op without an fd");
    copy_file_data(src_fd.as_fd(), dest_fd.as_fd()).unwrap_or_else(|e| {
        die_with_error(
            &format!("Can't write data to file {}", op_dest.display()),
            e,
        )
    });
}

fn setup_op_make_bind_file(st: &mut State, i: usize, op_dest: &Path, dest: &Path) {
    let mut tempfile = *b"/bindfileXXXXXX\0";

    assert!(st.ops[i].perms <= 0o7777);

    // SAFETY: mkstemp() rewrites the trailing XXXXXX of the local
    // NUL-terminated template in place.
    let dest_fd = unsafe { libc::mkstemp(tempfile.as_mut_ptr().cast::<c_char>()) };
    if dest_fd == -1 {
        die_with_error(
            &format!("Can't create tmpfile for {}", op_dest.display()),
            io::Error::last_os_error(),
        );
    }
    // SAFETY: mkstemp() just handed us this descriptor, so we own it; it is
    // closed by dropping it below.
    let dest_fd = unsafe { OwnedFd::from_raw_fd(dest_fd) };

    if let Err(e) = fchmod(dest_fd.as_fd(), Mode::from_bits_retain(st.ops[i].perms)) {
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
    copy_file_data(src_fd.as_fd(), dest_fd.as_fd()).unwrap_or_else(|e| {
        die_with_error(
            &format!("Can't write data to file {}", op_dest.display()),
            e,
        )
    });

    // Both descriptors have served their purpose; close them before the bind,
    // as the C code did.
    drop(src_fd);
    drop(dest_fd);

    ensure_file(dest, 0o444).unwrap_or_else(|e| {
        die_with_error(&format!("Can't create file at {}", op_dest.display()), e)
    });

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
        (tempfile, op_dest),
    );

    // Remove the file so the app can't get to it in any other way.
    let _ = unlink(tempfile);
}

fn setup_op_make_symlink(op_source: &Path, op_dest: &Path, dest: &Path) {
    if let Err(e) = symlink(op_source, dest) {
        if e == rustix::io::Errno::EXIST {
            let existing = match readlink_malloc(dest) {
                Err(e) => {
                    if e.raw_os_error() == Some(libc::EINVAL) {
                        die(&format!(
                            "Can't make symlink at {}: destination exists and is not a symlink",
                            op_dest.display()
                        ));
                    } else {
                        die_with_error(
                            &format!(
                                "Can't make symlink at {}: destination exists, and cannot read symlink target",
                                op_dest.display()
                            ),
                            e,
                        );
                    }
                }
                Ok(existing) => existing,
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

// Create the parent directories of the op's destination under /newroot.
#[allow(
    clippy::verbose_bit_mask,
    reason = "the two tests below mask the group and other permission bits; spelling one of them as trailing_zeros() would hide that symmetry"
)]
fn create_dest_parents(st: &State, i: usize, op_dest: &Path) -> PathBuf {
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

    dest_path_in_root(st, op_dest, parent_mode)
}

/// The path an op should act on for its destination, with everything above the
/// last component already resolved as though the sandbox were the root.
///
/// Setup runs before the sandbox becomes the root, so `/newroot/<dest>` is
/// resolved by the kernel against the *setup* root -- where `/oldroot` is the
/// host. A symlink inside the sandbox pointing outside it therefore redirects
/// the operation onto the host, and the path can be absolute and free of `..`
/// while doing so, which is why inspecting the text does not help.
///
/// So the parents are created and resolved scoped, and what comes back names
/// the resolved directory by descriptor with a single component after it. The
/// kernel has nothing left to traverse: the one name that remains cannot climb
/// anywhere, and everything before it was resolved with the sandbox as the
/// root.
//
// [spec:sandbox:req:mount.destination-stays-inside]
fn newroot_fd() -> OwnedFd {
    rustix::io::retry_on_intr(|| {
        open(
            Path::new("/newroot"),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })
    .unwrap_or_else(|e| die_with_error("Can't open /newroot", io::Error::from(e)))
}

/// Name what `fd` refers to as a path, through this process's own `/proc`.
///
/// During setup that is the host's, mounted under `/oldroot` -- the sandbox may
/// have been told to put something else at `/proc`, or nothing, and this must
/// not depend on which.
///
/// The path names the descriptor, so it is worth only as much as the
/// descriptor's remaining lifetime. A source is named by a descriptor the op
/// holds until `close_ops_fd`; a destination is named by one that is leaked
/// deliberately at the call site with `into_raw_fd`, because nothing survives
/// there to hold it and setup ends in `execve`.
fn path_through_fd(fd: RawFd) -> PathBuf {
    PathBuf::from(format!("/oldroot/proc/self/fd/{fd}"))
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

/// The path an op should act on for a destination that must already exist,
/// resolved with the sandbox as the root and creating nothing.
///
/// `--chmod` is the one operation in this shape. It carries `NO_CREATE_DEST`,
/// which used to mean it skipped destination handling altogether and rebuilt
/// `/newroot/<dest>` as an ordinary pathname -- so `chmod` followed a final
/// symlink wherever it led, including out of the sandbox and onto the host.
/// Not creating the destination is not a reason to resolve it unsafely.
//
// [spec:sandbox:req:mount.destination-stays-inside]
fn existing_dest_in_root(op_dest: &Path) -> PathBuf {
    let newroot = newroot_fd();
    let rel = op_dest.strip_prefix("/").unwrap_or(op_dest);
    let resolved = utils::resolve_in_root(newroot.as_fd(), rel, OFlags::PATH)
        .unwrap_or_else(|e| die_with_error(&format!("Can't resolve {}", op_dest.display()), e));
    path_through_fd(resolved.into_raw_fd())
}

fn dest_path_in_root(st: &State, op_dest: &Path, parent_mode: libc::mode_t) -> PathBuf {
    let newroot = newroot_fd();
    let rel = op_dest.strip_prefix("/").unwrap_or(op_dest);
    let parent = utils::mkdir_with_parents_in_root(newroot.as_fd(), rel, parent_mode, false)
        .unwrap_or_else(|e| {
            die_with_error(&format!("Can't mkdir parents for {}", op_dest.display()), e)
        });

    let Some(last) = rel.file_name() else {
        // The destination is the sandbox root itself, which has no last
        // component to resolve and no parent to escape through.
        return get_newroot_path(op_dest);
    };

    let mut path = path_through_fd(parent.into_raw_fd());
    path.push(last);
    let _ = st;
    path
}

// Walk the ops in order and build the sandbox filesystem out of them.
//
// [spec:sandbox:req:mount.source-pinned]
pub(super) fn setup_newroot(st: &mut State, unshare_pid: bool) {
    let mut tmp_overlay_idx: i32 = 0;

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

        if let Some(op_source) = op_source.as_deref()
            && st.ops[i].kind != MakeSymlink
        {
            // A source is named by the descriptor it was pinned to. No pin
            // means a --bind-try whose source was not there when the sources
            // were resolved: whether a source exists belongs to that one
            // resolution, and looking again would answer a question already
            // asked -- about a path, which is what this avoids. So the op is
            // skipped, destination and all.
            let Some(s) = st.ops[i]
                .source_fd
                .as_ref()
                .map(|fd| path_through_fd(fd.as_raw_fd()))
            else {
                i += 1;
                continue; // Ignore and move on
            };
            source_mode = pinned_source_mode(st, i, op_source);
            source = Some(s);
        }

        if let Some(op_dest) = op_dest.as_deref()
            && !st.ops[i].flags.contains(SetupOpFlags::NO_CREATE_DEST)
        {
            dest = Some(create_dest_parents(st, i, op_dest));
        }

        match st.ops[i].kind {
            RoBindMount | DevBindMount | BindMount => setup_op_bind(
                st,
                i,
                source_mode,
                op_source.as_deref().unwrap(),
                op_dest.as_deref().unwrap(),
                source.as_deref().unwrap(),
                dest.as_deref().unwrap(),
            ),

            OverlayMount | RoOverlayMount | TmpOverlayMount => setup_op_overlay(
                st,
                &mut i,
                &mut tmp_overlay_idx,
                op_source.as_deref(),
                op_dest.as_deref().unwrap(),
                dest.as_deref().unwrap(),
            ),

            RemountRoNoRecursive => {
                setup_op_remount_ro(st, op_dest.as_deref().unwrap(), dest.as_deref().unwrap());
            }

            MountProc => setup_op_proc(
                st,
                unshare_pid,
                op_dest.as_deref().unwrap(),
                dest.as_deref().unwrap(),
            ),

            MountDev => setup_op_dev(st, op_dest.as_deref().unwrap(), dest.as_deref().unwrap()),

            MountTmpfs => setup_op_tmpfs(
                st,
                st.ops[i].perms,
                st.ops[i].size,
                op_dest.as_deref().unwrap(),
                dest.as_deref().unwrap(),
            ),

            MountMqueue => setup_op_mqueue(op_dest.as_deref().unwrap(), dest.as_deref().unwrap()),

            MakeDir => setup_op_make_dir(
                st.ops[i].perms,
                op_dest.as_deref().unwrap(),
                dest.as_deref().unwrap(),
            ),

            Chmod => setup_op_chmod(
                st.ops[i].perms,
                op_dest.as_deref().unwrap(),
                dest.as_deref(),
            ),

            MakeFile => {
                setup_op_make_file(st, i, op_dest.as_deref().unwrap(), dest.as_deref().unwrap());
            }

            MakeBindFile | MakeRoBindFile => setup_op_make_bind_file(
                st,
                i,
                op_dest.as_deref().unwrap(),
                dest.as_deref().unwrap(),
            ),

            MakeSymlink => setup_op_make_symlink(
                // source is guaranteed by the constructor
                op_source.as_deref().unwrap(),
                op_dest.as_deref().unwrap(),
                dest.as_deref().unwrap(),
            ),

            SetHostname => setup_op_set_hostname(op_dest.as_deref()),

            OverlaySrc => setup_op_overlay_src(st.ops[i].kind),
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
    let open_path = |p: &Path| {
        rustix::io::retry_on_intr(|| open(p, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()))
    };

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
}
