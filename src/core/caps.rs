// Capabilities: the `capget`/`capset` syscall wrappers and the lazily dlopen'd
// `cap_from_name`, plus the privilege sequence built on them — acquiring the
// caps the sandbox needs, dropping the bounding set and the ambient set,
// switching user, and writing the uid/gid maps.

use crate::utils;
use utils::{die, die_with_error, write_file_at};

use std::ffi::{c_char, c_int, c_ulong, c_void, CStr, CString};
use std::io;
use std::mem;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rustix::fs::{openat, Mode, OFlags};

use super::state::State;

// _LINUX_CAPABILITY_VERSION_3 from <linux/capability.h>.
const _LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
// CAP_LAST_CAP from <sys/capability.h>; a compile-time value in the C build.
const CAP_LAST_CAP: c_ulong = 40;

#[inline]
pub(super) fn cap_to_mask_0(x: c_ulong) -> u32 {
    1u32 << (x & 31)
}

#[inline]
pub(super) fn cap_to_mask_1(x: c_ulong) -> u32 {
    cap_to_mask_0(x.wrapping_sub(32))
}

// ---------------------------------------------------------------------------
// Capability syscalls (glibc wrappers, not exposed by the libc crate) and
// cap_from_name (from libcap, loaded lazily via dlopen since -lcap is not
// linkable in this build).
// ---------------------------------------------------------------------------
// struct __user_cap_header_struct from <linux/capability.h>.
#[repr(C)]
struct CapUserHeader {
    pub(super) version: u32,
    pub(super) pid: c_int,
}

// struct __user_cap_data_struct from <linux/capability.h>.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    pub(super) permitted: u32,
    inheritable: u32,
}

extern "C" {
    fn capget(hdr: *mut CapUserHeader, data: *mut CapUserData) -> c_int;
    fn capset(hdr: *const CapUserHeader, data: *const CapUserData) -> c_int;
}

// cap_from_name(const char *, cap_value_t *) -> int; cap_value_t is int.
type CapFromNameFn = unsafe extern "C" fn(*const c_char, *mut c_int) -> c_int;

/// # Safety
///
/// The libcap symbol is resolved with `dlsym` and called through a hand-written
/// signature: the caller asserts that the `cap_from_name` found at runtime has
/// the `int cap_from_name(const char *, cap_value_t *)` ABI assumed here. On
/// success `*cap` is set to the parsed capability value.
pub(super) unsafe fn cap_from_name(name: &CStr, cap: &mut c_int) -> c_int {
    // Lazily dlopen libcap once (since -lcap is not linkable in this build) and
    // cache the resolved symbol (or its absence) for the process lifetime. The
    // cached value stands in for the C helper's `tried`/`func` file statics.
    static FN: OnceLock<Option<CapFromNameFn>> = OnceLock::new();

    let f = FN.get_or_init(|| unsafe {
        let libcap = libc::dlopen(c"libcap.so.2".as_ptr(), libc::RTLD_NOW);
        if !libcap.is_null() {
            let sym = libc::dlsym(libcap, c"cap_from_name".as_ptr());
            if !sym.is_null() {
                return Some(mem::transmute::<*mut c_void, CapFromNameFn>(sym));
            }
        }
        None
    });

    match f {
        Some(f) => f(name.as_ptr(), cap),
        None => -1,
    }
}

// Whether a --cap-add/--cap-drop argument is the special name "ALL". The C code
// used strcasecmp(); this tool never calls setlocale(), so this is ASCII folding.
pub(super) fn cap_name_is_all(name: &CStr) -> bool {
    name.to_bytes().eq_ignore_ascii_case(b"ALL")
}

pub(super) fn drop_all_caps(st: &State, keep_requested_caps: bool) {
    let hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data: [CapUserData; 2] = [CapUserData::default(); 2];

    if keep_requested_caps {
        // Avoid calling capset() unless we need to; systemd-nspawn is known to
        // install a seccomp policy denying capset().
        if !st.opt_cap_add_or_drop_used && st.real_uid == 0 {
            return;
        }
        data[0].effective = st.requested_caps[0];
        data[0].permitted = st.requested_caps[0];
        data[0].inheritable = st.requested_caps[0];
        data[1].effective = st.requested_caps[1];
        data[1].permitted = st.requested_caps[1];
        data[1].inheritable = st.requested_caps[1];
    }

    // SAFETY: capset() only reads the header and the two-element data array,
    // both of which are locals of the layout the kernel expects (version 3).
    if unsafe { capset(&hdr, data.as_ptr()) } < 0 {
        let err = io::Error::last_os_error();
        // We still try to drop privileges for the init process unconditionally.
        // Since due to the systemd seccomp filter that will fail, ignore it.
        if err.raw_os_error() == Some(libc::EPERM) && st.real_uid == 0 {
        } else {
            die_with_error("capset failed", err);
        }
    }
}

fn has_caps() -> bool {
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data: [CapUserData; 2] = [CapUserData::default(); 2];

    // SAFETY: capget() fills in the two-element data array we pass, which has
    // exactly the layout version 3 of the interface expects.
    if unsafe { capget(&mut hdr, data.as_mut_ptr()) } < 0 {
        die_with_error("capget failed", io::Error::last_os_error());
    }

    data[0].permitted != 0 || data[1].permitted != 0
}

// Most of the code here is used both to add caps to the ambient capabilities
// and drop caps from the bounding set.
fn prctl_caps(caps: &[u32; 2], do_cap_bounding: bool, do_set_ambient: bool) {
    // We ignore both EINVAL and EPERM, as we are actually relying on
    // PR_SET_NO_NEW_PRIVS to ensure the right capabilities are available.
    let mut cap: c_ulong = 0;
    while cap <= CAP_LAST_CAP {
        let mut keep = false;
        if cap < 32 {
            if cap_to_mask_0(cap) & caps[0] != 0 {
                keep = true;
            }
        } else if cap_to_mask_1(cap) & caps[1] != 0 {
            keep = true;
        }

        if keep && do_set_ambient {
            // SAFETY: this prctl() form takes only integer arguments.
            let res = unsafe {
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_RAISE as c_ulong,
                    cap,
                    0,
                    0,
                )
            };
            if res == -1 {
                let err = io::Error::last_os_error();
                if !matches!(err.raw_os_error(), Some(libc::EINVAL) | Some(libc::EPERM)) {
                    die_with_error(&format!("Adding ambient capability {cap}"), err);
                }
            }
        }

        if !keep && do_cap_bounding {
            // SAFETY: this prctl() form takes only integer arguments.
            let res = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
            if res == -1 {
                let err = io::Error::last_os_error();
                if !matches!(err.raw_os_error(), Some(libc::EINVAL) | Some(libc::EPERM)) {
                    die_with_error(&format!("Dropping capability {cap} from bounds"), err);
                }
            }
        }

        cap += 1;
    }
}

pub(super) fn drop_cap_bounding_set(st: &State, drop_all: bool) {
    if !drop_all {
        prctl_caps(&st.requested_caps, true, false);
    } else {
        let no_caps: [u32; 2] = [0, 0];
        prctl_caps(&no_caps, true, false);
    }
}

pub(super) fn set_ambient_capabilities(st: &State) {
    prctl_caps(&st.requested_caps, false, true);
}

pub(super) fn acquire_privs(st: &mut State) {
    let euid = rustix::process::geteuid().as_raw();

    // Are we setuid ?
    if st.real_uid != euid {
        // Historically we supported this, but now we only do user namespaces
        die("setuid use of this sandbox is not supported");
    } else if st.real_uid != 0 && has_caps() {
        // We have some capabilities in the non-setuid case, which should not
        // happen. Probably caused by the binary being setcap instead of setuid.
        die("Unexpected capabilities but not setuid, old file caps config?");
    } else if st.real_uid == 0 {
        // If our uid is 0, default to inheriting all caps; the caller can drop
        // them via --cap-drop. This needs to happen before --cap-drop parsing.
        let mut hdr = CapUserHeader {
            version: _LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data: [CapUserData; 2] = [CapUserData::default(); 2];

        // SAFETY: as in has_caps().
        if unsafe { capget(&mut hdr, data.as_mut_ptr()) } < 0 {
            die_with_error("capget (for uid == 0) failed", io::Error::last_os_error());
        }

        st.requested_caps[0] = data[0].effective;
        st.requested_caps[1] = data[1].effective;
    }

    // Else, we try unprivileged user namespaces
}

// This is called once we're inside the namespace
pub(super) fn switch_to_user_with_privs(st: &State) {
    // If we're in a new user namespace, we got back the bounding set, clear it.
    if st.opt_unshare_user || st.opt_userns_fd != -1 {
        drop_cap_bounding_set(st, false);
    }

    // If we switched to a new user namespace it may allow other uids/gids.
    if st.opt_userns_fd != -1 {
        // Left on libc: rustix deliberately does not wrap setuid()/setgid()
        // (they are in its `not_implemented` list). Its `set_thread_uid` /
        // `set_thread_gid` are the raw kernel calls, which change only the
        // calling *thread*'s credentials; glibc's setuid()/setgid() broadcast
        // the change to the whole process. Credential changes in a sandbox are
        // not a place to swap one for the other.
        // SAFETY: setuid()/setgid() take an id by value and change only this
        // process's credentials.
        if st.opt_sandbox_uid != st.real_uid && unsafe { libc::setuid(st.opt_sandbox_uid) } < 0 {
            die_with_error(
                &format!("unable to switch to uid {}", st.opt_sandbox_uid),
                io::Error::last_os_error(),
            );
        }

        if st.opt_sandbox_gid != st.real_gid && unsafe { libc::setgid(st.opt_sandbox_gid) } < 0 {
            die_with_error(
                &format!("unable to switch to gid {}", st.opt_sandbox_gid),
                io::Error::last_os_error(),
            );
        }
    }
}

// Call setuid() and use capset() to adjust capabilities
pub(super) fn drop_privs(st: &State, keep_requested_caps: bool) {
    drop_all_caps(st, keep_requested_caps);

    // We don't have any privs now, so mark us dumpable which makes /proc/self be
    // owned by the user instead of root.
    // SAFETY: this prctl() form takes only integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
        die_with_error("can't set dumpable", io::Error::last_os_error());
    }
}

// Kept as a wide parameter list because it mirrors the C function's signature
// one-for-one, and the ordering of its writes is security-critical.
#[allow(clippy::too_many_arguments)]
pub(super) fn write_uid_gid_map(
    st: &State,
    sandbox_uid: libc::uid_t,
    parent_uid: libc::uid_t,
    sandbox_gid: libc::uid_t,
    parent_gid: libc::uid_t,
    pid: libc::pid_t,
    deny_groups: bool,
    map_root: bool,
) {
    let dir: PathBuf = if pid == -1 {
        PathBuf::from("self")
    } else {
        PathBuf::from(format!("{pid}"))
    };

    // Relative to the process's own /proc handle. The descriptor comes back
    // owned, so it is closed on every path out of this function.
    let dir_fd = openat(st.proc_fd(), &dir, OFlags::PATH, Mode::empty())
        .unwrap_or_else(|e| die_with_error(&format!("open /proc/{} failed", dir.display()), e));

    let overflow_uid = st.overflow_uid;
    let overflow_gid = st.overflow_gid;

    let uid_map: CString = if map_root && parent_uid != 0 && sandbox_uid != 0 {
        CString::new(format!(
            "0 {overflow_uid} 1\n{sandbox_uid} {parent_uid} 1\n"
        ))
        .unwrap()
    } else {
        CString::new(format!("{sandbox_uid} {parent_uid} 1\n")).unwrap()
    };

    let gid_map: CString = if map_root && parent_gid != 0 && sandbox_gid != 0 {
        CString::new(format!(
            "0 {overflow_gid} 1\n{sandbox_gid} {parent_gid} 1\n"
        ))
        .unwrap()
    } else {
        CString::new(format!("{sandbox_gid} {parent_gid} 1\n")).unwrap()
    };

    write_file_at(dir_fd.as_fd(), Path::new("uid_map"), Some(&uid_map))
        .unwrap_or_else(|e| die_with_error("setting up uid map", e));

    if deny_groups {
        if let Err(e) = write_file_at(dir_fd.as_fd(), Path::new("setgroups"), Some(c"deny\n")) {
            // If /proc/[pid]/setgroups does not exist, assume we are running a linux
            // kernel < 3.19, i.e. we live with CVE-2014-8989 in older kernels.
            if e.raw_os_error() != Some(libc::ENOENT) {
                die_with_error("error writing to setgroups", e);
            }
        }
    }

    write_file_at(dir_fd.as_fd(), Path::new("gid_map"), Some(&gid_map))
        .unwrap_or_else(|e| die_with_error("setting up gid map", e));
}
