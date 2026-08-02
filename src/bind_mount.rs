// Port of bind-mount.c: /proc/self/mountinfo parsing and recursive bind-mount
// application. Syscalls go through `rustix` (and, for `realpath`, `std::fs`)
// so the control flow needs no raw pointers; paths are `&Path` / `PathBuf`,
// which `rustix` accepts directly, and the remaining C `char *` values (the
// mount option strings) map to `&CStr` / `CString`. The C code walks
// the mountinfo buffer and builds a tree of `MountInfoLine` nodes via
// `first_child` / `next_sibling` pointers; the tree is ported using indices
// into an owned `Vec<MountInfoLine>` (the buffer is allocated once and never
// resized, so index handles reproduce the C pointer graph faithfully).
//
// File descriptors are borrowed (`BorrowedFd<'_>`) where a caller only lends
// one for the duration of a call and owned (`OwnedFd`) where this module opens
// one itself; line/mount counts are `usize`, and `c_ulong` carries the
// `mount(2)` flag words built from the `libc::MS_*` constants.
//
// A failed bind reports both *which* step failed (`BindMountResult`) and the
// error that step returned, together as a `BindMountError`; nothing is left
// behind in a global for the caller to pick up.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_ulong};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::process;

use rustix::fs::{Mode, OFlags};
use rustix::io::retry_on_intr;
use rustix::mount::{MountFlags, mount};

use crate::utils::{
    die, die_with_error, error_message, get_oldroot_path, has_path_prefix, load_file_at,
    mount_error_message, path_bytes, path_equal, path_from_bytes, readlink_malloc, warn,
};

bitflags::bitflags! {
    /// Options controlling a bind mount. Callers combine flags; `bind_mount`
    /// tests individual bits.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct BindOptions: u32 {
        /// Mount read-only (`MS_RDONLY`).
        const READONLY = 1 << 0;
        /// Allow device nodes to be opened (omit `MS_NODEV`).
        const DEVICES = 1 << 2;
        /// Bind the whole subtree, not just the top mount (`MS_REC`).
        const RECURSIVE = 1 << 3;
        /// Report a failure to open the destination instead of exiting.
        const FAIL_OPEN = 1 << 4;
    }
}

/// Which step of a bind mount failed.
///
/// A bind mount is several syscalls, and the one that failed determines what
/// the errno means -- so it is reported alongside the errno rather than folded
/// into it. [`die_with_bind_result`] turns the pair into a message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub enum BindMountResult {
    /// The mount was set up as asked.
    Success = 0,
    /// The initial `mount(2)` failed.
    ErrorMount,
    /// The destination could not be resolved to a real path.
    ErrorRealpathDest,
    /// The destination could not be reopened after being resolved.
    ErrorReopenDest,
    /// `/proc/self/fd/N` for the destination could not be read back.
    ErrorReadlinkDestProcFd,
    /// The destination was not found in `/proc/self/mountinfo`.
    ErrorFindDestMount,
    /// Applying the requested flags to the destination failed.
    ErrorRemountDest,
    /// Applying the requested flags to a submount of the destination failed.
    ErrorRemountSubmount,
}

use BindMountResult::{
    ErrorFindDestMount, ErrorMount, ErrorReadlinkDestProcFd, ErrorRealpathDest, ErrorRemountDest,
    ErrorRemountSubmount, ErrorReopenDest, Success,
};

/// A failed bind mount: the step that failed, plus the error it reported.
pub struct BindMountError {
    /// The step that failed.
    pub res: BindMountResult,
    /// The errno that step failed with.
    pub err: io::Error,
}

fn skip_token(line: &[u8], mut i: usize, eat_whitespace: bool) -> usize {
    // The C relied on every field being terminated by a space or newline. A
    // line lacking either ran off the end of the buffer; here the scan stops at
    // the end of the slice instead.
    while i < line.len() && line[i] != b' ' && line[i] != b'\n' {
        i += 1;
    }

    if eat_whitespace && i < line.len() && line[i] == b' ' {
        i += 1;
    }

    i
}

fn unescape_inline(escaped: &mut [u8], start: usize) -> usize {
    let res = start;

    let mut end = start;
    while end < escaped.len() && escaped[end] != 0 {
        end += 1;
    }

    let mut unescaped = start;
    let mut e = start;
    while e < end {
        // A backslash introduces a three-digit octal escape. The C read those
        // three bytes unconditionally, running past the terminator on a
        // truncated sequence; a sequence that would not fit is instead copied
        // through literally.
        if escaped[e] == b'\\' && e + 3 < end {
            // The C did this arithmetic in `int` and stored the low 8 bits; a
            // digit is only ever '0'..'7' here, and doing it in `u8` keeps the
            // same low 8 bits for anything else the kernel might emit.
            let d1 = escaped[e + 1].wrapping_sub(b'0');
            let d2 = escaped[e + 2].wrapping_sub(b'0');
            let d3 = escaped[e + 3].wrapping_sub(b'0');
            escaped[unescaped] = (d1 << 6) | (d2 << 3) | d3;
            unescaped += 1;
            e += 4;
        } else {
            escaped[unescaped] = escaped[e];
            unescaped += 1;
            e += 1;
        }
    }
    // Unescaping only ever shortens, so this re-terminates in place. It can sit
    // at the very end of an unterminated buffer, in which case there is nothing
    // to terminate.
    if unescaped < escaped.len() {
        escaped[unescaped] = 0;
    }
    res
}

fn match_token(token: &[u8], str_: &[u8]) -> bool {
    // `token` is the C `[token, token_end)` range; `str_` is the C
    // NUL-terminated name (without its NUL). Reading past the end of `str_`
    // yields the terminating 0 byte.
    let mut i = 0usize;
    loop {
        if i == token.len() {
            // token == token_end: return *str == 0
            return i == str_.len();
        }
        let sc = if i < str_.len() { str_[i] } else { 0 };
        if token[i] != sc {
            return false;
        }
        i += 1;
    }
}

// The result is a `mount(2)` flag word, so it keeps the `c_ulong` type of the
// `libc::MS_*` constants it is built from and is later handed to the kernel.
fn decode_mountoptions(options: &CStr) -> c_ulong {
    let options = options.to_bytes();
    // The C table is terminated by a { 0, NULL } sentinel; here the sentinel is
    // simply the end of the array.
    let flags_data: [(c_ulong, &[u8]); 8] = [
        (0, b"rw"),
        (libc::MS_RDONLY, b"ro"),
        (libc::MS_NOSUID, b"nosuid"),
        (libc::MS_NODEV, b"nodev"),
        (libc::MS_NOEXEC, b"noexec"),
        (libc::MS_NOATIME, b"noatime"),
        (libc::MS_NODIRATIME, b"nodiratime"),
        (libc::MS_RELATIME, b"relatime"),
    ];

    let mut flags: c_ulong = 0;

    let mut token = 0usize;
    loop {
        // end_token = strchr (token, ',') or token + strlen (token)
        let mut end_token = token;
        while end_token < options.len() && options[end_token] != b',' {
            end_token += 1;
        }

        for (flag, name) in &flags_data {
            if match_token(&options[token..end_token], name) {
                flags |= *flag;
                break;
            }
        }

        // if (*end_token != 0) token = end_token + 1; else token = NULL;
        if end_token < options.len() && options[end_token] == b',' {
            token = end_token + 1;
        } else {
            break;
        }
    }

    flags
}

struct MountInfo {
    mountpoint: Option<PathBuf>,
    options: c_ulong,
}

// A NULL-mountpoint sentinel entry is kept as the final element (its
// `mountpoint` is `None`) to mirror the C array terminator.
type MountTab = Vec<MountInfo>;

struct MountInfoLine {
    mountpoint: PathBuf,
    options: CString,
    covered: bool,
    id: usize,
    parent_id: usize,
    first_child: Option<usize>,
    next_sibling: Option<usize>,
}

fn count_lines(data: &[u8]) -> usize {
    let mut count = 0usize;
    let mut p = 0usize;

    while p < data.len() && data[p] != 0 {
        if data[p] == b'\n' {
            count += 1;
        }
        p += 1;
    }

    // If missing final newline, add one
    if p > 0 && data[p - 1] != b'\n' {
        count += 1;
    }

    count
}

fn count_mounts(lines: &[MountInfoLine], line: usize) -> usize {
    let mut res = 0usize;

    if !lines[line].covered {
        res += 1;
    }

    let mut child = lines[line].first_child;
    while let Some(c) = child {
        res += count_mounts(lines, c);
        child = lines[c].next_sibling;
    }

    res
}

fn collect_mounts(info: &mut MountTab, lines: &[MountInfoLine], line: usize) {
    // The C version writes into a pre-sized array and returns the pointer just
    // past the last entry written; here entries are pushed onto `info` and the
    // caller checks the final length against count_mounts().
    if !lines[line].covered {
        info.push(MountInfo {
            mountpoint: Some(lines[line].mountpoint.clone()),
            options: decode_mountoptions(&lines[line].options),
        });
    }

    let mut child = lines[line].first_child;
    while let Some(c) = child {
        collect_mounts(info, lines, c);
        child = lines[c].next_sibling;
    }
}

// Mimics `sscanf (line, "%d %d %u:%u %n", &id, &parent_id, &maj, &min,
// &consumed)`. Returns (rc, id, parent_id, consumed), where `rc` is the number
// of successful conversions (as sscanf would return) and `consumed` is the
// absolute index into `data` just past the trailing whitespace (the position
// the C `%n` records, relative to the start of the line, added to the line
// pointer).
fn parse_mountinfo_prefix(data: &[u8], start: usize) -> (usize, i32, i32, usize) {
    // The C `%d` stores an `int`, so a number too large for one is not a
    // conversion this parser can report as successful.
    fn parse_signed(data: &[u8], mut i: usize) -> Option<(i32, usize)> {
        let mut neg = false;
        if data[i] == b'+' || data[i] == b'-' {
            neg = data[i] == b'-';
            i += 1;
        }
        let ds = i;
        let mut val: i64 = 0;
        while data[i].is_ascii_digit() {
            // A run of digits long enough to overflow is likewise not a number
            // `%d` could have stored.
            val = val
                .checked_mul(10)?
                .checked_add(i64::from(data[i] - b'0'))?;
            i += 1;
        }
        if i == ds {
            return None;
        }
        let val = i32::try_from(if neg { -val } else { val }).ok()?;
        Some((val, i))
    }

    fn parse_unsigned(data: &[u8], mut i: usize) -> Option<(u64, usize)> {
        let ds = i;
        let mut val: u64 = 0;
        while data[i].is_ascii_digit() {
            val = val
                .checked_mul(10)?
                .checked_add(u64::from(data[i] - b'0'))?;
            i += 1;
        }
        if i == ds {
            return None;
        }
        Some((val, i))
    }

    let is_space =
        |c: u8| c == b' ' || c == b'\t' || c == b'\n' || c == 0x0b || c == 0x0c || c == b'\r';

    let mut i = start;
    let mut rc = 0usize;
    let mut id: i32 = 0;
    let mut parent_id: i32 = 0;

    // %d (id)
    while is_space(data[i]) {
        i += 1;
    }
    match parse_signed(data, i) {
        Some((v, ni)) => {
            id = v;
            i = ni;
            rc += 1;
        }
        None => return (rc, id, parent_id, i),
    }

    // %d (parent_id)
    while is_space(data[i]) {
        i += 1;
    }
    match parse_signed(data, i) {
        Some((v, ni)) => {
            parent_id = v;
            i = ni;
            rc += 1;
        }
        None => return (rc, id, parent_id, i),
    }

    // %u (maj)
    while is_space(data[i]) {
        i += 1;
    }
    match parse_unsigned(data, i) {
        Some((_, ni)) => {
            i = ni;
            rc += 1;
        }
        None => return (rc, id, parent_id, i),
    }

    // ':' literal
    if data[i] != b':' {
        return (rc, id, parent_id, i);
    }
    i += 1;

    // %u (min)
    match parse_unsigned(data, i) {
        Some((_, ni)) => {
            i = ni;
            rc += 1;
        }
        None => return (rc, id, parent_id, i),
    }

    // trailing ' ' then %n
    while is_space(data[i]) {
        i += 1;
    }
    let consumed = i;

    (rc, id, parent_id, consumed)
}

// The NUL-terminated bytes starting at `start` (the C string the buffer holds
// at that offset), as a byte range.
fn extract_bytes(data: &[u8], start: usize) -> &[u8] {
    let mut e = start;
    while e < data.len() && data[e] != 0 {
        e += 1;
    }
    &data[start..e]
}

fn extract_cstring(data: &[u8], start: usize) -> CString {
    CString::new(extract_bytes(data, start)).unwrap()
}

fn extract_path(data: &[u8], start: usize) -> PathBuf {
    path_from_bytes(extract_bytes(data, start)).to_owned()
}

// Everything the mountinfo buffer yields: one node per line, and the index of
// the line describing the root mount, if it is there at all.
struct MountInfoLines {
    lines: Vec<MountInfoLine>,
    root: Option<usize>,
}

// Splits the buffer into lines, NUL-terminating each in place as the C did, and
// parses every one into a `MountInfoLine`.
fn parse_mountinfo_lines(mountinfo: &mut [u8], root_mount: &Path) -> MountInfoLines {
    let n_lines = count_lines(mountinfo);
    let mut lines: Vec<MountInfoLine> = Vec::with_capacity(n_lines);

    let mut line = 0usize;
    let mut i = 0usize;
    let mut root: Option<usize> = None;
    while line < mountinfo.len() && mountinfo[line] != 0 {
        assert!(i < n_lines);

        // end = strchr (line, '\n')
        let mut end = line;
        while end < mountinfo.len() && mountinfo[end] != 0 && mountinfo[end] != b'\n' {
            end += 1;
        }
        let next_line;
        if end < mountinfo.len() && mountinfo[end] == b'\n' {
            mountinfo[end] = 0;
            next_line = end + 1;
        } else {
            next_line = end; // line + strlen (line), i.e. the NUL
        }

        let (rc, id, parent_id, consumed) = parse_mountinfo_prefix(mountinfo, line);
        if rc != 4 {
            die("Can't parse mountinfo line");
        }
        // Both ids index the lookup table the caller builds. The kernel only
        // ever emits non-negative ones, and a negative id is a line this parser
        // cannot use (the C indexed its table with it regardless).
        let (Ok(id), Ok(parent_id)) = (usize::try_from(id), usize::try_from(parent_id)) else {
            die("Can't parse mountinfo line");
        };
        let mut rest = consumed;

        rest = skip_token(mountinfo, rest, true); // mountroot
        let mountpoint = rest;
        rest = skip_token(mountinfo, rest, false); // mountpoint
        let mountpoint_end = rest;
        rest += 1;
        let options = rest;
        rest = skip_token(mountinfo, rest, false); // vfs options
        let options_end = rest;

        mountinfo[mountpoint_end] = 0;
        let mp_start = unescape_inline(mountinfo, mountpoint);
        let mp = extract_path(mountinfo, mp_start);

        mountinfo[options_end] = 0;
        let opt = extract_cstring(mountinfo, options);

        let is_root = path_equal(&mp, root_mount);

        lines.push(MountInfoLine {
            mountpoint: mp,
            options: opt,
            covered: false,
            id,
            parent_id,
            first_child: None,
            next_sibling: None,
        });
        if is_root {
            root = Some(i);
        }

        i += 1;
        line = next_line;
    }
    assert_eq!(i, n_lines);

    MountInfoLines { lines, root }
}

fn parse_mountinfo(proc_fd: BorrowedFd<'_>, root_mount: &Path) -> MountTab {
    let mut mountinfo = load_file_at(proc_fd, Path::new("self/mountinfo"))
        .unwrap_or_else(|e| die_with_error("Can't open /proc/self/mountinfo", e));

    let MountInfoLines { mut lines, root } = parse_mountinfo_lines(&mut mountinfo, root_mount);

    let Some(root) = root else {
        return vec![MountInfo {
            mountpoint: None,
            options: 0,
        }];
    };

    // Keyed by mount id rather than indexed by it. The ids are the kernel's and
    // it does not promise them dense: a namespace that has mounted and
    // unmounted enough leaves a sparse range, and a table sized by the largest
    // allocates for every number in between, however few mounts there are.
    //
    // [spec:sandbox:req:mount.table-by-id]
    let by_id: HashMap<usize, usize> = lines
        .iter()
        .enumerate()
        .map(|(idx, l)| (l.id, idx))
        .collect();

    let n = lines.len();
    for this in 0..n {
        // to_sibling: None => parent.first_child, Some(k) => lines[k].next_sibling
        let mut covered = false;

        if !has_path_prefix(&lines[this].mountpoint, root_mount) {
            continue;
        }

        let Some(&parent) = by_id.get(&lines[this].parent_id) else {
            continue;
        };

        // A byte comparison, as the C strcmp() was: Path's own PartialEq
        // compares components, which would also match two mountpoints that
        // merely differ in their separators.
        if path_bytes(&lines[parent].mountpoint) == path_bytes(&lines[this].mountpoint) {
            lines[parent].covered = true;
        }

        let mut to_sibling: Option<usize> = None;
        let mut sibling = lines[parent].first_child;
        while let Some(sib) = sibling {
            // If this mountpoint is a path prefix of the sibling,
            // say this->mp=/foo/bar and sibling->mp=/foo, then it is
            // covered by the sibling, and we drop it.
            if has_path_prefix(&lines[this].mountpoint, &lines[sib].mountpoint) {
                covered = true;
                break;
            }

            // If the sibling is a path prefix of this mount point,
            // say this->mp=/foo and sibling->mp=/foo/bar, then the sibling
            // is covered, and we drop it.
            if has_path_prefix(&lines[sib].mountpoint, &lines[this].mountpoint) {
                let ns = lines[sib].next_sibling;
                match to_sibling {
                    None => lines[parent].first_child = ns,
                    Some(k) => lines[k].next_sibling = ns,
                }
            } else {
                to_sibling = Some(sib);
            }
            sibling = lines[sib].next_sibling;
        }

        if covered {
            continue;
        }

        match to_sibling {
            None => lines[parent].first_child = Some(this),
            Some(k) => lines[k].next_sibling = Some(this),
        }
    }

    let n_mounts = count_mounts(&lines, root);
    let mut mount_tab: MountTab = Vec::with_capacity(n_mounts + 1);

    collect_mounts(&mut mount_tab, &lines, root);
    assert_eq!(mount_tab.len(), n_mounts);
    mount_tab.push(MountInfo {
        mountpoint: None,
        options: 0,
    });

    mount_tab
}

// The flag word a `mount(2)` remount is issued with. The `MS_*` constants are
// `c_ulong`, and every bit that can appear here comes from that fixed set of
// constants. The width of `MountFlags` itself follows the target -- 32 bits on
// most, 64 on s390x and powerpc64 -- so the conversion is left to infer its
// destination rather than naming one that is only right on some machines.
fn remount_flags(new_flags: c_ulong) -> MountFlags {
    let flags = libc::MS_SILENT | libc::MS_BIND | libc::MS_REMOUNT | new_flags;
    MountFlags::from_bits_retain(
        flags
            .try_into()
            .expect("MS_* flags fit the target's mount flag word"),
    )
}

// Apply the flags to the submounts of a recursive bind mount. A bind mount does
// not apply them itself, so each mount below the destination is remounted in
// turn. Note: this does not apply the flags to mounts which are later
// propagated into this namespace.
fn bind_mount_submounts(
    mount_tab: &MountTab,
    options: BindOptions,
    mut failing_path: Option<&mut Option<PathBuf>>,
) -> Result<(), BindMountError> {
    let readonly = options.contains(BindOptions::READONLY);
    let devices = options.contains(BindOptions::DEVICES);

    let mut i = 1usize;
    while mount_tab[i].mountpoint.is_some() {
        let current_flags = mount_tab[i].options;
        let new_flags = current_flags
            | (if devices { 0 } else { libc::MS_NODEV })
            | libc::MS_NOSUID
            | (if readonly { libc::MS_RDONLY } else { 0 });
        if new_flags != current_flags {
            let mp = mount_tab[i].mountpoint.as_deref().unwrap();
            if let Err(e) = mount(c"none", mp, c"", remount_flags(new_flags), None) {
                let err = io::Error::from(e);
                // If we can't read the mountpoint we can't remount it, but that should
                // be safe to ignore because its not something the user can access.
                if err.raw_os_error() != Some(libc::EACCES) {
                    // And if we don't need a security boundary, we can also
                    // ignore other remount errors for submounts.
                    if options.contains(BindOptions::FAIL_OPEN) {
                        warn(&format!(
                            "Can't remount {} submount ({}), ignoring error",
                            mp.display(),
                            error_message(&err)
                        ));
                        i += 1;
                        continue;
                    }

                    if let Some(fp) = failing_path.as_deref_mut() {
                        *fp = Some(mp.to_owned());
                    }

                    return Err(BindMountError {
                        res: ErrorRemountSubmount,
                        err,
                    });
                }
            }
        }
        i += 1;
    }

    Ok(())
}

/// Bind `src` onto `dest` (or, with no `src`, adjust an existing mount at
/// `dest`) with the flags `options` asks for.
///
/// On failure, `failing_path` (if given) receives the path the failing step was
/// working on.
///
/// # Errors
///
/// Returns the step that failed together with the error it reported: the bind
/// `mount(2)` itself, resolving or reopening the destination, reading it back
/// through `/proc/self/fd`, finding it in the mount table, or remounting it (or
/// one of its submounts) with the requested flags.
///
/// # Panics
///
/// Panics if the mount table entry found for the destination is not the
/// destination after all, or if `/proc/self/mountinfo` reports flags that do not
/// fit the kernel's 32-bit `mount(2)` flag word. Neither is something the kernel
/// can produce.
pub fn bind_mount(
    proc_fd: BorrowedFd<'_>,
    src: Option<&Path>,
    dest: &Path,
    options: BindOptions,
    mut failing_path: Option<&mut Option<PathBuf>>,
) -> Result<(), BindMountError> {
    let readonly = options.contains(BindOptions::READONLY);
    let devices = options.contains(BindOptions::DEVICES);
    let recursive = options.contains(BindOptions::RECURSIVE);

    if let Some(src) = src {
        let flags = MountFlags::SILENT
            | MountFlags::BIND
            | if recursive {
                MountFlags::REC
            } else {
                MountFlags::empty()
            };
        // The filesystem type is ignored by the kernel for bind mounts.
        if let Err(e) = mount(src, dest, c"", flags, None) {
            return Err(BindMountError {
                res: ErrorMount,
                err: e.into(),
            });
        }
    }

    // The mount operation will resolve any symlinks in the destination
    // path, so to find it in the mount table we need to do that too.
    //
    // `std::fs::canonicalize` is a safe wrapper around exactly this C call —
    // `realpath (path, NULL)` followed by `free` — so symlink resolution and
    // the error cases are identical, and the malloc'd buffer is owned for us.
    let resolved_dest = match std::fs::canonicalize(dest) {
        Ok(p) => p,
        Err(err) => {
            return Err(BindMountError {
                res: ErrorRealpathDest,
                err,
            });
        }
    };

    let dest_fd_owned = match retry_on_intr(|| {
        rustix::fs::open(
            &resolved_dest,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
    }) {
        Ok(fd) => fd,
        Err(e) => {
            if let Some(fp) = failing_path.as_deref_mut() {
                *fp = Some(resolved_dest);
            }
            return Err(BindMountError {
                res: ErrorReopenDest,
                err: e.into(),
            });
        }
    };
    // The descriptor's *number* names the /proc/self/fd/N path read below, so
    // it is spelled out here; the owning handle stays alive until the end of
    // the function, which keeps that path valid.
    let dest_fd = dest_fd_owned.as_raw_fd();

    // If we are in a case-insensitive filesystem, mountinfo might contain a
    // different case combination of the path we requested to mount.
    // This is due to the fact that the kernel, as of the beginning of 2021,
    // populates mountinfo with whatever case combination first appeared in the
    // dcache; kernel developers plan to change this in future so that it
    // reflects the on-disk encoding instead.
    // To avoid throwing an error when this happens, we use readlink() result
    // instead of the provided @root_mount, so that we can compare the mountinfo
    // entries with the same case combination that the kernel is expected to
    // use.
    let dest_proc = PathBuf::from(format!("/proc/self/fd/{dest_fd}"));
    let oldroot_dest_proc = get_oldroot_path(&dest_proc);
    let kernel_case_combination = match readlink_malloc(&oldroot_dest_proc) {
        Ok(k) => k,
        Err(err) => {
            if let Some(fp) = failing_path.as_deref_mut() {
                *fp = Some(resolved_dest);
            }
            return Err(BindMountError {
                res: ErrorReadlinkDestProcFd,
                err,
            });
        }
    };

    let mount_tab = parse_mountinfo(proc_fd, &kernel_case_combination);
    if mount_tab[0].mountpoint.is_none() {
        if let Some(fp) = failing_path.as_deref_mut() {
            *fp = Some(kernel_case_combination);
        }

        return Err(BindMountError {
            res: ErrorFindDestMount,
            err: io::Error::from_raw_os_error(libc::EINVAL),
        });
    }

    assert!(path_equal(
        mount_tab[0].mountpoint.as_deref().unwrap(),
        &kernel_case_combination
    ));
    let current_flags = mount_tab[0].options;
    let new_flags = current_flags
        | (if devices { 0 } else { libc::MS_NODEV })
        | libc::MS_NOSUID
        | (if readonly { libc::MS_RDONLY } else { 0 });
    if new_flags != current_flags
        && let Err(e) = mount(c"none", &resolved_dest, c"", remount_flags(new_flags), None)
    {
        if let Some(fp) = failing_path.as_deref_mut() {
            *fp = Some(resolved_dest);
        }

        return Err(BindMountError {
            res: ErrorRemountDest,
            err: e.into(),
        });
    }

    if recursive {
        bind_mount_submounts(&mount_tab, options, failing_path)?;
    }

    Ok(())
}

/// Return a string describing which step of the bind mount failed.
/// If `want_errno_p` is non-None, *`want_errno_p` is used to indicate whether
/// it would make sense to also print the error that step reported.
#[must_use]
pub fn bind_mount_result_to_string(
    res: BindMountResult,
    failing_path: Option<&Path>,
    want_errno_p: Option<&mut bool>,
) -> String {
    let mut want_errno = true;

    // glibc's printf renders a NULL "%s" argument as "(null)".
    let fp = failing_path.map_or_else(|| "(null)".to_string(), |p| p.display().to_string());

    let string: String = match res {
        ErrorMount => "Unable to mount source on destination".to_string(),

        ErrorRealpathDest => "realpath(destination)".to_string(),

        ErrorReopenDest => format!("open(\"{fp}\", O_PATH)"),

        ErrorReadlinkDestProcFd => format!("readlink(/proc/self/fd/N) for \"{fp}\""),

        ErrorFindDestMount => {
            let s = format!("Unable to find \"{fp}\" in mount table");
            want_errno = false;
            s
        }

        ErrorRemountDest => {
            format!("Unable to remount destination \"{fp}\" with correct flags")
        }

        ErrorRemountSubmount => {
            format!("Unable to apply mount flags: remount \"{fp}\"")
        }

        Success => "Success".to_string(),
        // The C `default` case ("(unknown/invalid BindMountResult)") handles
        // out-of-range enum values; the Rust enum is exhaustive so it cannot be
        // reached.
    };

    if let Some(p) = want_errno_p {
        *p = want_errno;
    }

    string
}

/// Report a failed bind mount and exit 1.
///
/// The message names the step that failed and, where the errno is informative,
/// what it means for that particular step. `failing_path` is the path the step
/// was working on, when one is known. C's varargs prefix is pre-formatted by
/// the caller and passed as `message`, matching the `die`-family house style.
pub fn die_with_bind_result(e: &BindMountError, failing_path: Option<&Path>, message: &str) -> ! {
    let res = e.res;
    let mut out = String::from(message);

    let mut want_errno = true;
    let message = bind_mount_result_to_string(res, failing_path, Some(&mut want_errno));
    out.push_str(": ");
    out.push_str(&message);
    // message is leaked in C, but we're exiting unsuccessfully anyway, so ignore

    if want_errno {
        let detail = match res {
            ErrorMount | ErrorRemountDest | ErrorRemountSubmount => mount_error_message(&e.err),

            ErrorRealpathDest
            | ErrorReopenDest
            | ErrorReadlinkDestProcFd
            | ErrorFindDestMount
            | Success => error_message(&e.err),
        };
        out.push_str(": ");
        out.push_str(&detail);
    }

    tracing::error!("{out}");
    process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Read the NUL-terminated bytes starting at `start` (excluding the NUL),
    // used to inspect buffers mutated in place by unescape_inline.
    fn cstr_at(buf: &[u8], start: usize) -> &[u8] {
        let mut e = start;
        while e < buf.len() && buf[e] != 0 {
            e += 1;
        }
        &buf[start..e]
    }

    /// Mount ids are the kernel's and are not dense. Keyed rather than indexed,
    /// the table costs what the mounts cost; indexed, it cost what the largest
    /// id happened to be.
    //
    // [spec:sandbox:req:mount.table-by-id/test]
    #[test]
    fn sparse_mount_ids_are_looked_up_not_indexed() {
        // Three mounts with ids far apart, as a long-lived namespace produces.
        // The parent links are what the lookup resolves, so the tree still has
        // to come out right.
        let text = "\
900001 900000 0:1 / / rw - tmpfs tmpfs rw
900050 900001 0:2 / /usr ro - tmpfs tmpfs ro
999999 900001 0:3 / /tmp rw - tmpfs tmpfs rw
";
        let mut buf = text.as_bytes().to_vec();
        let MountInfoLines { lines, root } = parse_mountinfo_lines(&mut buf, Path::new("/"));

        assert_eq!(lines.len(), 3);
        assert_eq!(root, Some(0), "the root mount was not found");

        // The ids are recorded as given, not renumbered into a dense range.
        let ids: Vec<usize> = lines.iter().map(|l| l.id).collect();
        assert_eq!(ids, [900_001, 900_050, 999_999]);

        // And a parent id resolves to the right line through the map.
        let by_id: HashMap<usize, usize> = lines
            .iter()
            .enumerate()
            .map(|(idx, l)| (l.id, idx))
            .collect();
        assert_eq!(by_id.get(&lines[1].parent_id), Some(&0));
        assert_eq!(by_id.get(&lines[2].parent_id), Some(&0));
        // The root's own parent is outside this namespace's table.
        assert_eq!(by_id.get(&lines[0].parent_id), None);
    }

    #[test]
    fn test_decode_mountoptions() {
        let d = |s: &str| decode_mountoptions(&CString::new(s).unwrap());

        // "rw" maps to no flags.
        assert_eq!(d("rw"), 0);
        // A single known token.
        assert_eq!(d("ro"), libc::MS_RDONLY);
        assert_eq!(d("nosuid"), libc::MS_NOSUID);
        // Several tokens OR together; "rw" contributes 0.
        assert_eq!(d("rw,nosuid,ro"), libc::MS_NOSUID | libc::MS_RDONLY);
        assert_eq!(
            d("ro,nosuid,nodev,noexec,noatime,nodiratime,relatime"),
            libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC
                | libc::MS_NOATIME
                | libc::MS_NODIRATIME
                | libc::MS_RELATIME
        );
        // Matching is exact: neither a prefix nor a superstring of a name
        // matches.
        assert_eq!(d("r"), 0);
        assert_eq!(d("root"), 0);
        // Flags are only ever OR-ed in, so a trailing "rw" (0) cannot clear a
        // previously set MS_RDONLY.
        assert_eq!(d("ro,rw"), libc::MS_RDONLY);
        // Unknown tokens contribute nothing.
        assert_eq!(d("foobar"), 0);
        // An empty options string yields no flags.
        assert_eq!(d(""), 0);
    }

    #[test]
    fn test_match_token() {
        // Exact match of the whole token range against the name.
        assert!(match_token(b"ro", b"ro"));
        // Token shorter than the name.
        assert!(!match_token(b"r", b"ro"));
        // Token longer than the name.
        assert!(!match_token(b"root", b"ro"));
        // Mismatch within the token.
        assert!(!match_token(b"rx", b"ro"));
        // Two empty inputs match.
        assert!(match_token(b"", b""));
        // Empty token against a non-empty name does not match.
        assert!(!match_token(b"", b"ro"));
    }

    #[test]
    fn test_skip_token() {
        // Stops at the first space; without eat_whitespace the index is the
        // space itself.
        assert_eq!(skip_token(b"abc def", 0, false), 3);
        // With eat_whitespace the trailing space is consumed too.
        assert_eq!(skip_token(b"abc def", 0, true), 4);
        // A newline terminator is never eaten, even with eat_whitespace.
        assert_eq!(skip_token(b"abc\ndef", 0, true), 3);
        // Scanning can start mid-buffer.
        assert_eq!(skip_token(b"abc def\n", 4, false), 7);
    }

    #[test]
    fn test_count_lines() {
        // Trailing newline: each '\n' counts once.
        assert_eq!(count_lines(b"a\nb\n\0"), 2);
        // Missing final newline: the last unterminated line still counts.
        assert_eq!(count_lines(b"a\nb\0"), 2);
        // Single line without a newline.
        assert_eq!(count_lines(b"abc\0"), 1);
        // Empty buffer.
        assert_eq!(count_lines(b"\0"), 0);
    }

    #[test]
    fn test_unescape_inline() {
        // Octal escape \040 decodes to a space.
        let mut buf = b"\\040\0".to_vec();
        let start = unescape_inline(&mut buf, 0);
        assert_eq!(start, 0);
        assert_eq!(cstr_at(&buf, 0), b" ");

        // No escapes: the content passes through unchanged.
        let mut buf = b"abc\0".to_vec();
        unescape_inline(&mut buf, 0);
        assert_eq!(cstr_at(&buf, 0), b"abc");

        // An escape surrounded by literal bytes.
        let mut buf = b"a\\040b\0".to_vec();
        unescape_inline(&mut buf, 0);
        assert_eq!(cstr_at(&buf, 0), b"a b");

        // A nonzero start offset leaves the prefix untouched.
        let mut buf = b"xy\\040\0".to_vec();
        let start = unescape_inline(&mut buf, 2);
        assert_eq!(start, 2);
        assert_eq!(cstr_at(&buf, 2), b" ");
        assert_eq!(&buf[0..2], b"xy");
    }

    #[test]
    fn test_bind_mount_result_to_string() {
        let fp = PathBuf::from("/some/path");
        let s = |res, path: Option<&Path>| bind_mount_result_to_string(res, path, None);

        // One message per enum variant.
        assert_eq!(s(Success, None), "Success");
        assert_eq!(s(ErrorMount, None), "Unable to mount source on destination");
        assert_eq!(s(ErrorRealpathDest, None), "realpath(destination)");
        assert_eq!(
            s(ErrorReopenDest, Some(&fp)),
            "open(\"/some/path\", O_PATH)"
        );
        assert_eq!(
            s(ErrorReadlinkDestProcFd, Some(&fp)),
            "readlink(/proc/self/fd/N) for \"/some/path\""
        );
        assert_eq!(
            s(ErrorFindDestMount, Some(&fp)),
            "Unable to find \"/some/path\" in mount table"
        );
        assert_eq!(
            s(ErrorRemountDest, Some(&fp)),
            "Unable to remount destination \"/some/path\" with correct flags"
        );
        assert_eq!(
            s(ErrorRemountSubmount, Some(&fp)),
            "Unable to apply mount flags: remount \"/some/path\""
        );

        // A None failing_path renders as "(null)".
        assert_eq!(s(ErrorReopenDest, None), "open(\"(null)\", O_PATH)");

        // want_errno_p is set true for variants whose errno is meaningful...
        let mut want = false;
        // Called for the out-param; the rendered string is checked above.
        let _ = bind_mount_result_to_string(ErrorMount, None, Some(&mut want));
        assert!(want);
        // ...and false for FIND_DEST_MOUNT, which sets EINVAL itself.
        let mut want = true;
        let _ = bind_mount_result_to_string(ErrorFindDestMount, Some(&fp), Some(&mut want));
        assert!(!want);
    }
}

/// Malformed-input regression tests.
///
/// The C parser assumed every buffer was NUL-terminated and every mountinfo
/// field ended in a space or newline. Those assumptions read past the buffer in
/// C and panicked here; these pin the bounded behavior.
#[cfg(test)]
mod malformed_input_tests {
    use super::*;

    #[test]
    fn skip_token_stops_at_end_without_delimiter() {
        assert_eq!(skip_token(b"abcdef", 0, false), 6);
        assert_eq!(skip_token(b"abcdef", 0, true), 6);
        assert_eq!(skip_token(b"", 0, false), 0);
        // A delimiter still terminates the scan normally.
        assert_eq!(skip_token(b"ab cd", 0, false), 2);
        assert_eq!(skip_token(b"ab cd", 0, true), 3);
    }

    #[test]
    fn unescape_inline_tolerates_truncated_escape() {
        // A trailing backslash has no room for its three octal digits, so it is
        // copied through literally rather than reading past the terminator.
        let mut buf: Vec<u8> = b"a\\\0".to_vec();
        unescape_inline(&mut buf, 0);
        assert_eq!(&buf[..1], b"a");

        // Partially-truncated escape, likewise literal.
        let mut buf: Vec<u8> = b"x\\04\0".to_vec();
        unescape_inline(&mut buf, 0);
        assert_eq!(buf[0], b'x');

        // A complete escape still decodes: \040 is a space.
        let mut buf: Vec<u8> = b"a\\040b\0".to_vec();
        unescape_inline(&mut buf, 0);
        let end = buf.iter().position(|&c| c == 0).unwrap();
        assert_eq!(&buf[..end], b"a b");
    }

    #[test]
    fn unescape_inline_tolerates_unterminated_buffer() {
        // No NUL anywhere: the scan stops at the slice end and there is no
        // terminator slot to write.
        let mut buf: Vec<u8> = b"abc".to_vec();
        unescape_inline(&mut buf, 0);
        assert_eq!(&buf[..], b"abc");
    }

    #[test]
    fn count_lines_tolerates_unterminated_buffer() {
        assert_eq!(count_lines(b"a\nb\n"), 2);
        // Missing final newline still counts the last line.
        assert_eq!(count_lines(b"a\nb"), 2);
        // No NUL and no newline.
        assert_eq!(count_lines(b"abc"), 1);
        assert_eq!(count_lines(b""), 0);
    }
}
