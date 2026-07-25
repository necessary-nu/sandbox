// Seccomp: reading a BPF program off an fd into `State`, and installing the
// collected programs with `prctl(PR_SET_SECCOMP)`.

use crate::utils;
use utils::{die, die_with_error, load_file_data};

use std::ffi::{c_ulong, c_ushort};
use std::os::fd::RawFd;
use std::ptr;

use super::errno;
use super::state::{SeccompProgram, State};

/// # Safety
///
/// Takes ownership of the raw file descriptor in `*fd`: it is read to EOF and
/// closed, and `*fd` is set to -1. The caller must pass a descriptor it owns
/// and must not use it afterwards.
pub(super) unsafe fn seccomp_program_new(st: &mut State, fd: &mut RawFd) {
    // load_file_data returns the buffer with an added trailing NUL; the C `len`
    // out-param is the byte count without that terminator.
    let data = load_file_data(*fd);

    let data = match data {
        Some(d) => d,
        None => die_with_error("Can't read seccomp data"),
    };
    let len = data.len() - 1;

    libc::close(*fd);
    *fd = -1;

    if len % 8 != 0 {
        die("Invalid seccomp data, must be multiple of 8");
    }

    st.seccomp_programs.push(SeccompProgram {
        program: libc::sock_fprog {
            len: 0,
            filter: ptr::null_mut(),
        },
        _data: data,
    });
    let idx = st.seccomp_programs.len() - 1;
    let filter = st.seccomp_programs[idx]._data.as_ptr() as *mut libc::sock_filter;
    st.seccomp_programs[idx].program.len = (len / 8) as c_ushort;
    st.seccomp_programs[idx].program.filter = filter;
}

/// # Safety
///
/// Hands each program's `sock_fprog` — which holds a raw pointer into the
/// `SeccompProgram`'s BPF buffer — to `prctl(PR_SET_SECCOMP)`, so `st` must
/// still own those buffers. Installing a filter irreversibly restricts the
/// calling process, so this must only be called at the point in the setup
/// sequence where no further syscalls of ours may be denied.
pub(super) unsafe fn seccomp_programs_apply(st: &State) {
    for program in &st.seccomp_programs {
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as c_ulong,
            &program.program as *const libc::sock_fprog,
        ) != 0
        {
            if errno() == libc::EINVAL {
                die("Unable to set up system call filtering as requested: \
                     prctl(PR_SET_SECCOMP) reported EINVAL. \
                     (Hint: this requires a kernel configured with \
                     CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER.)");
            }

            die_with_error("prctl(PR_SET_SECCOMP)");
        }
    }
}
