// The sandbox implementation, split across the submodules below. Links the
// shared library modules (utils, bind_mount, network) and carries the sandbox
// setup, argument parsing, and child-monitoring logic.
//
// Syscalls go through `rustix` where it can express them exactly. What stays on
// `libc` stays because nothing else expresses it: the raw `clone` and
// `pivot_root` syscalls, `fork`/`execvp`, the signal machinery (`sigaction`,
// `sigprocmask`, `signalfd`), `prctl` (seccomp, caps, NO_NEW_PRIVS, PDEATHSIG,
// CHILD_SUBREAPER), the capability calls, the newroot bind whose exact flag
// word rustix's typed mount API cannot carry, `setuid`/`setgid` (rustix offers
// only the per-thread kernel calls), and the closes of descriptors named on the
// command line, which are numbers rather than owned handles. The C control
// flow, mount flags, and ordering are mirrored exactly — the ordering of
// capability drops, uid/gid map writes, and the pivot_root sequences is
// load-bearing.
//
// Arguments are parsed by a `clap` front end over an arity table, with a
// pre-pass that splices `--args` fd streams; matched options are replayed in
// command-line order so the sequential mount-op semantics are preserved. C's
// file-scope globals are gathered into an owned `State` threaded by
// `&`/`&mut`; filesystem paths are carried as owned `PathBuf`s (`rustix`
// takes them directly, and Linux paths are arbitrary bytes rather than text),
// the remaining C `char *` values as owned `CString`s (they feed syscalls that
// need NUL-terminated bytes), `NULL` becoming `None`.
//
// File descriptors are owned (`OwnedFd`, closed by `Drop`) wherever there is
// one owner: our /proc handle, the fds a setup op takes over from the command
// line, pid 1's lock files, and the descriptors opened and closed inside a
// single function. A helper that only *uses* a descriptor borrows it
// (`BorrowedFd<'_>`). `RawFd` is kept, deliberately, where a descriptor really
// is a bare number: the fds named on the command line (they are inherited
// across the exec, handed to the sandboxed process, or compared against the -1
// "not given" sentinel), the close-by-number walk in `close_extra_fds` and its
// exemption lists, and the descriptors that live in both processes after the
// clone with no single owner (the exit-status eventfd, the setup-finished
// pipe). Counts and sizes are `usize`, flag sets the `bitflags` types, and exit
// codes `i32`. A wait(2) status word is the typed `rustix::process::
// WaitStatus`. The `c_*` types survive only where a value really crosses into
// libc: errno, the `#[repr(C)]` capability/seccomp structs, and the
// `clone`/`prctl` flag words.
//
// `unsafe fn` is kept only where a caller has a contract to uphold — ownership
// of a raw fd, a dlsym'd symbol's ABI, the process it has to run in, or a
// pointer handed to the kernel that must stay alive; each such function
// documents it under `# Safety`. Everything else, `run` included, is a
// safe function with the FFI calls contained in `unsafe {}` blocks. Numbers
// come off the command line through the `c_strtol`/`c_strtoul` helpers, which
// reproduce what C's `strtol`/`strtoul` would have accepted.
//
// Failures are carried as `io::Result` / `io::Error` and handed to the
// `die_with_*` family explicitly; the only errno left is what a raw libc call
// sets, read back through `io::Error::last_os_error()` at the call itself.
//
// The EINTR retry that C wrote as TEMP_FAILURE_RETRY is `rustix::io::
// retry_on_intr` at the call sites that need it.
//
// This module itself holds only the pieces every submodule shares: the handful
// of C constants.

mod args;
mod caps;
mod lifecycle;
mod mount;
mod seccomp;
mod state;

pub use lifecycle::run;

// Local constants not present in the libc crate.
// Reported by --version; taken from Cargo.toml so the two cannot drift.
const PACKAGE_STRING: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"));

// EXIT_SUCCESS / EXIT_FAILURE from <stdlib.h>.
const EXIT_SUCCESS: i32 = 0;
const EXIT_FAILURE: i32 = 1;

// We limit the size of a tmpfs to half the architecture's address space.
const MAX_TMPFS_BYTES: usize = usize::MAX >> 1;
