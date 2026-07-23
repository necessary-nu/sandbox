// Port of bind-mount.c: /proc/self/mountinfo parsing and recursive bind-mount
// application. Syscalls go through `libc` in `unsafe` blocks mirroring the C
// control flow; C `char *` values map to `&CStr` / `CString`. The C code walks
// the mountinfo buffer and builds a tree of `MountInfoLine` nodes via
// `first_child` / `next_sibling` pointers; the tree is ported using indices
// into an owned `Vec<MountInfoLine>` (the buffer is allocated once and never
// resized, so index handles reproduce the C pointer graph faithfully).

#![allow(non_camel_case_types)]
#![allow(non_upper_case_globals)]

use std::ffi::{c_int, c_uint, c_ulong, c_void, CStr, CString};
use std::process;
use std::sync::atomic::Ordering;

use crate::utils::{
    die, die_with_error, get_oldroot_path, has_path_prefix, load_file_at, mount_strerror,
    path_equal, readlink_malloc, warn, xasprintf, xstrdup, BWRAP_LEVEL_PREFIX,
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

// [spec:bubblewrap:def:bind-mount.bind-option-t]
// C's `typedef enum` is used as a bitmask (callers OR the values together and
// `bind_mount` tests individual bits), so it is ported as an integer type with
// named bit constants rather than a Rust `enum`, which cannot hold combined
// values.
pub type bind_option_t = c_int;
pub const BIND_READONLY: bind_option_t = 1 << 0;
pub const BIND_DEVICES: bind_option_t = 1 << 2;
pub const BIND_RECURSIVE: bind_option_t = 1 << 3;
pub const BIND_FAIL_OPEN: bind_option_t = 1 << 4;

// [spec:bubblewrap:def:bind-mount.bind-mount-result]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub enum bind_mount_result {
    BIND_MOUNT_SUCCESS = 0,
    BIND_MOUNT_ERROR_MOUNT,
    BIND_MOUNT_ERROR_REALPATH_DEST,
    BIND_MOUNT_ERROR_REOPEN_DEST,
    BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD,
    BIND_MOUNT_ERROR_FIND_DEST_MOUNT,
    BIND_MOUNT_ERROR_REMOUNT_DEST,
    BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT,
}

use bind_mount_result::*;

// [spec:bubblewrap:def:bind-mount.skip-token-fn]
// [spec:bubblewrap:sem:bind-mount.skip-token-fn]
fn skip_token(line: &[u8], mut i: usize, eat_whitespace: bool) -> usize {
    while line[i] != b' ' && line[i] != b'\n' {
        i += 1;
    }

    if eat_whitespace && line[i] == b' ' {
        i += 1;
    }

    i
}

// [spec:bubblewrap:def:bind-mount.unescape-inline-fn]
// [spec:bubblewrap:sem:bind-mount.unescape-inline-fn]
#[allow(clippy::identity_op)]
fn unescape_inline(escaped: &mut [u8], start: usize) -> usize {
    let res = start;

    let mut end = start;
    while escaped[end] != 0 {
        end += 1;
    }

    let mut unescaped = start;
    let mut e = start;
    while e < end {
        if escaped[e] == b'\\' {
            escaped[unescaped] = (((escaped[e + 1] as i32 - b'0' as i32) << 6)
                | ((escaped[e + 2] as i32 - b'0' as i32) << 3)
                | ((escaped[e + 3] as i32 - b'0' as i32) << 0))
                as u8;
            unescaped += 1;
            e += 4;
        } else {
            escaped[unescaped] = escaped[e];
            unescaped += 1;
            e += 1;
        }
    }
    escaped[unescaped] = 0;
    res
}

// [spec:bubblewrap:def:bind-mount.match-token-fn]
// [spec:bubblewrap:sem:bind-mount.match-token-fn]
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

// [spec:bubblewrap:def:bind-mount.decode-mountoptions-fn]
// [spec:bubblewrap:sem:bind-mount.decode-mountoptions-fn]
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

        for (flag, name) in flags_data.iter() {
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

// [spec:bubblewrap:def:bind-mount.mount-info]
struct MountInfo {
    mountpoint: Option<CString>,
    options: c_ulong,
}

// [spec:bubblewrap:def:bind-mount.mount-tab]
// A NULL-mountpoint sentinel entry is kept as the final element (its
// `mountpoint` is `None`) to mirror the C array terminator.
type MountTab = Vec<MountInfo>;

// [spec:bubblewrap:def:bind-mount.mount-tab-free-fn]
// [spec:bubblewrap:sem:bind-mount.mount-tab-free-fn]
fn mount_tab_free(tab: MountTab) {
    // A MountTab owns its MountInfo entries (each with an owned mountpoint
    // CString); dropping the Vec frees them, matching the C free() loop.
    drop(tab);
}

// [spec:bubblewrap:def:bind-mount.cleanup-mount-tabp-fn]
// [spec:bubblewrap:sem:bind-mount.cleanup-mount-tabp-fn]
fn cleanup_mount_tabp(p: Option<MountTab>) {
    // Scope-exit handler; in Rust ownership/Drop covers this. A present table
    // is freed via mount_tab_free; a None is left untouched.
    if let Some(tab) = p {
        mount_tab_free(tab);
    }
}

// [spec:bubblewrap:def:bind-mount.mount-info-line]
struct MountInfoLine {
    mountpoint: CString,
    options: CString,
    covered: bool,
    id: c_int,
    parent_id: c_int,
    first_child: Option<usize>,
    next_sibling: Option<usize>,
}

// [spec:bubblewrap:def:bind-mount.count-lines-fn]
// [spec:bubblewrap:sem:bind-mount.count-lines-fn]
fn count_lines(data: &[u8]) -> c_uint {
    let mut count: c_uint = 0;
    let mut p = 0usize;

    while data[p] != 0 {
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

// [spec:bubblewrap:def:bind-mount.count-mounts-fn]
// [spec:bubblewrap:sem:bind-mount.count-mounts-fn]
fn count_mounts(lines: &[MountInfoLine], line: usize) -> c_int {
    let mut res = 0;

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

// [spec:bubblewrap:def:bind-mount.collect-mounts-fn]
// [spec:bubblewrap:sem:bind-mount.collect-mounts-fn]
fn collect_mounts(info: &mut MountTab, lines: &[MountInfoLine], line: usize) {
    // The C version writes into a pre-sized array and returns the pointer just
    // past the last entry written; here entries are pushed onto `info` and the
    // caller checks the final length against count_mounts().
    if !lines[line].covered {
        info.push(MountInfo {
            mountpoint: Some(xstrdup(&lines[line].mountpoint)),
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
fn parse_mountinfo_prefix(data: &[u8], start: usize) -> (c_int, c_int, c_int, usize) {
    let is_space =
        |c: u8| c == b' ' || c == b'\t' || c == b'\n' || c == 0x0b || c == 0x0c || c == b'\r';

    fn parse_signed(data: &[u8], mut i: usize) -> Option<(i64, usize)> {
        let mut neg = false;
        if data[i] == b'+' || data[i] == b'-' {
            neg = data[i] == b'-';
            i += 1;
        }
        let ds = i;
        let mut val: i64 = 0;
        while data[i].is_ascii_digit() {
            val = val * 10 + (data[i] - b'0') as i64;
            i += 1;
        }
        if i == ds {
            return None;
        }
        Some((if neg { -val } else { val }, i))
    }

    fn parse_unsigned(data: &[u8], mut i: usize) -> Option<(u64, usize)> {
        let ds = i;
        let mut val: u64 = 0;
        while data[i].is_ascii_digit() {
            val = val * 10 + (data[i] - b'0') as u64;
            i += 1;
        }
        if i == ds {
            return None;
        }
        Some((val, i))
    }

    let mut i = start;
    let mut rc = 0;
    let mut id: c_int = 0;
    let mut parent_id: c_int = 0;

    // %d (id)
    while is_space(data[i]) {
        i += 1;
    }
    match parse_signed(data, i) {
        Some((v, ni)) => {
            id = v as c_int;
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
            parent_id = v as c_int;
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

fn extract_cstring(data: &[u8], start: usize) -> CString {
    let mut e = start;
    while data[e] != 0 {
        e += 1;
    }
    CString::new(&data[start..e]).unwrap()
}

// [spec:bubblewrap:def:bind-mount.parse-mountinfo-fn]
// [spec:bubblewrap:sem:bind-mount.parse-mountinfo-fn]
fn parse_mountinfo(proc_fd: c_int, root_mount: &CStr) -> MountTab {
    let mut mountinfo = match load_file_at(proc_fd, c"self/mountinfo") {
        Some(m) => m,
        None => die_with_error("Can't open /proc/self/mountinfo"),
    };

    let n_lines = count_lines(&mountinfo);
    let mut lines: Vec<MountInfoLine> = Vec::with_capacity(n_lines as usize);

    let mut max_id: c_int = 0;
    let mut line = 0usize;
    let mut i = 0usize;
    let mut root: isize = -1;
    while mountinfo[line] != 0 {
        assert!(i < n_lines as usize);

        // end = strchr (line, '\n')
        let mut end = line;
        while mountinfo[end] != 0 && mountinfo[end] != b'\n' {
            end += 1;
        }
        let next_line;
        if mountinfo[end] == b'\n' {
            mountinfo[end] = 0;
            next_line = end + 1;
        } else {
            next_line = end; // line + strlen (line), i.e. the NUL
        }

        let (rc, id, parent_id, consumed) = parse_mountinfo_prefix(&mountinfo, line);
        if rc != 4 {
            die("Can't parse mountinfo line");
        }
        let mut rest = consumed;

        rest = skip_token(&mountinfo, rest, true); // mountroot
        let mountpoint = rest;
        rest = skip_token(&mountinfo, rest, false); // mountpoint
        let mountpoint_end = rest;
        rest += 1;
        let options = rest;
        rest = skip_token(&mountinfo, rest, false); // vfs options
        let options_end = rest;

        mountinfo[mountpoint_end] = 0;
        let mp_start = unescape_inline(&mut mountinfo, mountpoint);
        let mp = extract_cstring(&mountinfo, mp_start);

        mountinfo[options_end] = 0;
        let opt = extract_cstring(&mountinfo, options);

        if id > max_id {
            max_id = id;
        }
        if parent_id > max_id {
            max_id = parent_id;
        }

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
            root = i as isize;
        }

        i += 1;
        line = next_line;
    }
    assert!(i == n_lines as usize);

    if root == -1 {
        return vec![MountInfo {
            mountpoint: None,
            options: 0,
        }];
    }

    let mut by_id: Vec<Option<usize>> = vec![None; (max_id + 1) as usize];
    for (idx, l) in lines.iter().enumerate() {
        by_id[l.id as usize] = Some(idx);
    }

    let n = lines.len();
    for this in 0..n {
        // to_sibling: None => parent.first_child, Some(k) => lines[k].next_sibling
        let mut covered = false;

        if !has_path_prefix(&lines[this].mountpoint, root_mount) {
            continue;
        }

        let parent = match by_id[lines[this].parent_id as usize] {
            None => continue,
            Some(p) => p,
        };

        if lines[parent].mountpoint == lines[this].mountpoint {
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

    let n_mounts = count_mounts(&lines, root as usize);
    let mut mount_tab: MountTab = Vec::with_capacity(n_mounts as usize + 1);

    collect_mounts(&mut mount_tab, &lines, root as usize);
    assert!(mount_tab.len() == n_mounts as usize);
    mount_tab.push(MountInfo {
        mountpoint: None,
        options: 0,
    });

    mount_tab
}

// [spec:bubblewrap:def:bind-mount.bind-mount-fn]
// [spec:bubblewrap:sem:bind-mount.bind-mount-fn]
pub fn bind_mount(
    proc_fd: c_int,
    src: Option<&CStr>,
    dest: &CStr,
    options: bind_option_t,
    mut failing_path: Option<&mut Option<CString>>,
) -> bind_mount_result {
    let readonly = (options & BIND_READONLY) != 0;
    let devices = (options & BIND_DEVICES) != 0;
    let recursive = (options & BIND_RECURSIVE) != 0;

    if let Some(src) = src {
        if unsafe {
            libc::mount(
                src.as_ptr(),
                dest.as_ptr(),
                std::ptr::null(),
                libc::MS_SILENT | libc::MS_BIND | (if recursive { libc::MS_REC } else { 0 }),
                std::ptr::null(),
            )
        } != 0
        {
            return BIND_MOUNT_ERROR_MOUNT;
        }
    }

    // The mount operation will resolve any symlinks in the destination
    // path, so to find it in the mount table we need to do that too.
    let resolved_dest_ptr = unsafe { libc::realpath(dest.as_ptr(), std::ptr::null_mut()) };
    if resolved_dest_ptr.is_null() {
        return BIND_MOUNT_ERROR_REALPATH_DEST;
    }
    let resolved_dest = unsafe { CStr::from_ptr(resolved_dest_ptr).to_owned() };
    unsafe { libc::free(resolved_dest_ptr as *mut c_void) };

    let dest_fd = loop {
        let fd = unsafe { libc::open(resolved_dest.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd == -1 && errno() == libc::EINTR {
            continue;
        }
        break fd;
    };
    if dest_fd < 0 {
        if let Some(fp) = failing_path.as_deref_mut() {
            *fp = Some(resolved_dest);
        }
        return BIND_MOUNT_ERROR_REOPEN_DEST;
    }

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
    let dest_proc = xasprintf(&format!("/proc/self/fd/{dest_fd}"));
    let oldroot_dest_proc = get_oldroot_path(&dest_proc);
    let kernel_case_combination = match readlink_malloc(&oldroot_dest_proc) {
        Some(k) => k,
        None => {
            if let Some(fp) = failing_path.as_deref_mut() {
                *fp = Some(resolved_dest);
            }
            return BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD;
        }
    };

    let mount_tab = parse_mountinfo(proc_fd, &kernel_case_combination);
    if mount_tab[0].mountpoint.is_none() {
        if let Some(fp) = failing_path.as_deref_mut() {
            *fp = Some(kernel_case_combination);
        }

        set_errno(libc::EINVAL);
        return BIND_MOUNT_ERROR_FIND_DEST_MOUNT;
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
        && unsafe {
            libc::mount(
                c"none".as_ptr(),
                resolved_dest.as_ptr(),
                std::ptr::null(),
                libc::MS_SILENT | libc::MS_BIND | libc::MS_REMOUNT | new_flags,
                std::ptr::null(),
            )
        } != 0
    {
        if let Some(fp) = failing_path.as_deref_mut() {
            *fp = Some(resolved_dest);
        }

        return BIND_MOUNT_ERROR_REMOUNT_DEST;
    }

    // We need to work around the fact that a bind mount does not apply the flags, so we need to manually
    // apply the flags to all submounts in the recursive case.
    // Note: This does not apply the flags to mounts which are later propagated into this namespace.
    if recursive {
        let mut i = 1usize;
        while mount_tab[i].mountpoint.is_some() {
            let current_flags = mount_tab[i].options;
            let new_flags = current_flags
                | (if devices { 0 } else { libc::MS_NODEV })
                | libc::MS_NOSUID
                | (if readonly { libc::MS_RDONLY } else { 0 });
            if new_flags != current_flags {
                let mp = mount_tab[i].mountpoint.as_deref().unwrap();
                if unsafe {
                    libc::mount(
                        c"none".as_ptr(),
                        mp.as_ptr(),
                        std::ptr::null(),
                        libc::MS_SILENT | libc::MS_BIND | libc::MS_REMOUNT | new_flags,
                        std::ptr::null(),
                    )
                } != 0
                {
                    let saved = errno();
                    // If we can't read the mountpoint we can't remount it, but that should
                    // be safe to ignore because its not something the user can access.
                    if saved != libc::EACCES {
                        // And if we don't need a security boundary, we can also
                        // ignore other remount errors for submounts.
                        if (options & BIND_FAIL_OPEN) != 0 {
                            warn(&format!(
                                "Can't remount {} submount ({}), ignoring error",
                                mp.to_string_lossy(),
                                strerror(saved)
                            ));
                            i += 1;
                            continue;
                        }

                        if let Some(fp) = failing_path.as_deref_mut() {
                            *fp = Some(xstrdup(mp));
                        }

                        return BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT;
                    }
                }
            }
            i += 1;
        }
    }

    BIND_MOUNT_SUCCESS
}

/// Return a string representing bind_mount_result, like strerror().
/// If want_errno_p is non-None, *want_errno_p is used to indicate whether
/// it would make sense to print strerror(saved_errno).
// [spec:bubblewrap:def:bind-mount.bind-mount-result-to-string-fn]
// [spec:bubblewrap:sem:bind-mount.bind-mount-result-to-string-fn]
pub fn bind_mount_result_to_string(
    res: bind_mount_result,
    failing_path: Option<&CStr>,
    want_errno_p: Option<&mut bool>,
) -> CString {
    let mut want_errno = true;

    // glibc's printf renders a NULL "%s" argument as "(null)".
    let fp = failing_path
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_else(|| "(null)".to_string());

    let string: CString = match res {
        BIND_MOUNT_ERROR_MOUNT => xstrdup(c"Unable to mount source on destination"),

        BIND_MOUNT_ERROR_REALPATH_DEST => xstrdup(c"realpath(destination)"),

        BIND_MOUNT_ERROR_REOPEN_DEST => xasprintf(&format!("open(\"{fp}\", O_PATH)")),

        BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD => {
            xasprintf(&format!("readlink(/proc/self/fd/N) for \"{fp}\""))
        }

        BIND_MOUNT_ERROR_FIND_DEST_MOUNT => {
            let s = xasprintf(&format!("Unable to find \"{fp}\" in mount table"));
            want_errno = false;
            s
        }

        BIND_MOUNT_ERROR_REMOUNT_DEST => xasprintf(&format!(
            "Unable to remount destination \"{fp}\" with correct flags"
        )),

        BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT => {
            xasprintf(&format!("Unable to apply mount flags: remount \"{fp}\""))
        }

        BIND_MOUNT_SUCCESS => xstrdup(c"Success"),
        // The C `default` case ("(unknown/invalid bind_mount_result)") handles
        // out-of-range enum values; the Rust enum is exhaustive so it cannot be
        // reached.
    };

    if let Some(p) = want_errno_p {
        *p = want_errno;
    }

    string
}

// [spec:bubblewrap:def:bind-mount.die-with-bind-result-fn]
// [spec:bubblewrap:sem:bind-mount.die-with-bind-result-fn]
// C's varargs prefix (`format`/`...`) is pre-formatted by the caller and passed
// as `message`, matching the `die`-family house style.
pub fn die_with_bind_result(
    res: bind_mount_result,
    saved_errno: c_int,
    failing_path: Option<&CStr>,
    message: &str,
) -> ! {
    let mut out = String::new();

    if BWRAP_LEVEL_PREFIX.load(Ordering::Relaxed) {
        out.push_str(&format!("<{}>", libc::LOG_ERR));
    }

    out.push_str("bwrap: ");

    out.push_str(message);

    let mut want_errno = true;
    let message = bind_mount_result_to_string(res, failing_path, Some(&mut want_errno));
    out.push_str(&format!(": {}", message.to_string_lossy()));
    // message is leaked in C, but we're exiting unsuccessfully anyway, so ignore

    if want_errno {
        match res {
            BIND_MOUNT_ERROR_MOUNT
            | BIND_MOUNT_ERROR_REMOUNT_DEST
            | BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT => {
                out.push_str(&format!(": {}", mount_strerror(saved_errno)));
            }

            BIND_MOUNT_ERROR_REALPATH_DEST
            | BIND_MOUNT_ERROR_REOPEN_DEST
            | BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD
            | BIND_MOUNT_ERROR_FIND_DEST_MOUNT
            | BIND_MOUNT_SUCCESS => {
                out.push_str(&format!(": {}", strerror(saved_errno)));
            }
        }
    }

    out.push('\n');
    eprint!("{out}");
    process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Read the NUL-terminated bytes starting at `start` (excluding the NUL),
    // used to inspect buffers mutated in place by unescape_inline.
    fn cstr_at(buf: &[u8], start: usize) -> &[u8] {
        let mut e = start;
        while buf[e] != 0 {
            e += 1;
        }
        &buf[start..e]
    }

    // [spec:bubblewrap:sem:bind-mount.decode-mountoptions-fn/test]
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

    // [spec:bubblewrap:sem:bind-mount.match-token-fn/test]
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

    // [spec:bubblewrap:sem:bind-mount.skip-token-fn/test]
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

    // [spec:bubblewrap:sem:bind-mount.count-lines-fn/test]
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

    // [spec:bubblewrap:sem:bind-mount.unescape-inline-fn/test]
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

    // [spec:bubblewrap:sem:bind-mount.bind-mount-result-to-string-fn/test]
    #[test]
    fn test_bind_mount_result_to_string() {
        let fp = CString::new("/some/path").unwrap();
        let s = |res, path: Option<&CStr>| {
            bind_mount_result_to_string(res, path, None)
                .to_string_lossy()
                .into_owned()
        };

        // One message per enum variant.
        assert_eq!(s(BIND_MOUNT_SUCCESS, None), "Success");
        assert_eq!(
            s(BIND_MOUNT_ERROR_MOUNT, None),
            "Unable to mount source on destination"
        );
        assert_eq!(
            s(BIND_MOUNT_ERROR_REALPATH_DEST, None),
            "realpath(destination)"
        );
        assert_eq!(
            s(BIND_MOUNT_ERROR_REOPEN_DEST, Some(&fp)),
            "open(\"/some/path\", O_PATH)"
        );
        assert_eq!(
            s(BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD, Some(&fp)),
            "readlink(/proc/self/fd/N) for \"/some/path\""
        );
        assert_eq!(
            s(BIND_MOUNT_ERROR_FIND_DEST_MOUNT, Some(&fp)),
            "Unable to find \"/some/path\" in mount table"
        );
        assert_eq!(
            s(BIND_MOUNT_ERROR_REMOUNT_DEST, Some(&fp)),
            "Unable to remount destination \"/some/path\" with correct flags"
        );
        assert_eq!(
            s(BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT, Some(&fp)),
            "Unable to apply mount flags: remount \"/some/path\""
        );

        // A None failing_path renders as "(null)".
        assert_eq!(
            s(BIND_MOUNT_ERROR_REOPEN_DEST, None),
            "open(\"(null)\", O_PATH)"
        );

        // want_errno_p is set true for variants whose errno is meaningful...
        let mut want = false;
        bind_mount_result_to_string(BIND_MOUNT_ERROR_MOUNT, None, Some(&mut want));
        assert!(want);
        // ...and false for FIND_DEST_MOUNT, which sets EINVAL itself.
        let mut want = true;
        bind_mount_result_to_string(BIND_MOUNT_ERROR_FIND_DEST_MOUNT, Some(&fp), Some(&mut want));
        assert!(!want);
    }
}
