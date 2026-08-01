// Seccomp: reading a BPF program off an fd into `State`, and installing the
// collected programs with `prctl(PR_SET_SECCOMP)`.

use crate::utils;
use utils::{die, die_with_error, load_file_data};

use std::ffi::{c_ulong, c_ushort};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::ptr;

use super::state::{SeccompProgram, State};

/// Wire size of one classic-BPF instruction: `struct sock_filter` is
/// `{ u16 code; u8 jt; u8 jf; u32 k; }`.
const BPF_INSN_SIZE: usize = 8;

const _: () = {
    assert!(BPF_INSN_SIZE == std::mem::size_of::<libc::sock_filter>());
};

// Takes the descriptor by value: it is read to EOF and then closed by dropping
// it, so the caller cannot use it afterwards.
pub(super) fn seccomp_program_new(st: &mut State, fd: OwnedFd) {
    // load_file_data returns the buffer with an added trailing NUL; the C `len`
    // out-param is the byte count without that terminator.
    let data =
        load_file_data(fd.as_fd()).unwrap_or_else(|e| die_with_error("Can't read seccomp data", e));
    let len = data.len() - 1;

    drop(fd);

    if !len.is_multiple_of(BPF_INSN_SIZE) {
        die("Invalid seccomp data, must be multiple of 8");
    }

    // Decode the instructions rather than reinterpreting the byte buffer as
    // `sock_filter`: `Vec<u8>` guarantees only 1-byte alignment, and
    // `sock_filter` needs 4, so casting the pointer would rely on the
    // allocator happening to over-align. Collecting into `Vec<sock_filter>`
    // gets the alignment by construction, and spelling out the wire layout
    // documents what the kernel is being handed.
    let filters: Vec<libc::sock_filter> = data[..len]
        .chunks_exact(BPF_INSN_SIZE)
        .map(|insn| libc::sock_filter {
            code: u16::from_ne_bytes([insn[0], insn[1]]),
            jt: insn[2],
            jf: insn[3],
            k: u32::from_ne_bytes([insn[4], insn[5], insn[6], insn[7]]),
        })
        .collect();

    seccomp_program_add(st, filters);
}

// Take on an assembled program, wherever it came from. A profile the sandbox
// built for itself is installed by exactly this route, so a profile and a
// caller's `--seccomp` program end up as two entries of one list and the kernel
// applies both.
//
// The `sock_fprog` points into the `SeccompProgram`'s own buffer, so it is
// filled in after the push, once the vector will not move again.
pub(super) fn seccomp_program_add(st: &mut State, filters: Vec<libc::sock_filter>) {
    st.seccomp_programs.push(SeccompProgram {
        program: libc::sock_fprog {
            len: 0,
            filter: ptr::null_mut(),
        },
        data: filters,
    });
    let idx = st.seccomp_programs.len() - 1;
    let count = st.seccomp_programs[idx].data.len();
    let filter = st.seccomp_programs[idx].data.as_mut_ptr();
    st.seccomp_programs[idx].program.len =
        c_ushort::try_from(count).unwrap_or_else(|_| die("seccomp program too long"));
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
        // SAFETY: `st` still owns the BPF buffer `program.program.filter`
        // points at, as the caller's contract requires.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                c_ulong::from(libc::SECCOMP_MODE_FILTER),
                &raw const program.program,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                die("Unable to set up system call filtering as requested: \
                     prctl(PR_SET_SECCOMP) reported EINVAL. \
                     (Hint: this requires a kernel configured with \
                     CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER.)");
            }

            die_with_error("prctl(PR_SET_SECCOMP)", err);
        }
    }
}
