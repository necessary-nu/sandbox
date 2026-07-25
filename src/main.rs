//! The `sandbox` binary: a thin entry point that collects the process arguments
//! and hands control to [`sandbox::core::run`], where the real work happens.

// Kept clean under clippy's pedantic set, as the library is.
#![warn(clippy::pedantic)]

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

fn main() -> ExitCode {
    // The sandbox wants the arguments as NUL-terminated bytes: they end up in
    // execvp() and in paths handed to the kernel. The kernel hands us argv as
    // NUL-terminated strings, so no element can contain an interior NUL.
    let argv: Vec<CString> = std::env::args_os()
        .map(|a| CString::new(a.as_bytes()).expect("argv elements cannot contain an interior NUL"))
        .collect();

    // `run` reports either the child's wait(2) exit status or 128+signal, both
    // of which fit a byte -- and only the low byte survives exit(2) regardless.
    let code = sandbox::core::run(&argv);
    ExitCode::from(u8::try_from(code).expect("exit status is a wait(2) code or 128+signal"))
}
