//! The `sandbox` binary: a thin entry point that collects the process arguments
//! and hands control to [`sandbox::core::run`], where the real work happens.

// Kept clean under clippy's pedantic set, as the library is.
#![warn(clippy::pedantic)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Arguments stay as the OS handed them over. They are not text -- a path
    // may be any sequence of bytes but NUL -- and they are not C strings
    // either; the one place a NUL terminator is needed is the execve at the far
    // end, which adds it there.
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();

    // `run` reports either the child's wait(2) exit status or 128+signal, both
    // of which fit a byte -- and only the low byte survives exit(2) regardless.
    let code = sandbox::core::run(&argv);
    ExitCode::from(u8::try_from(code).expect("exit status is a wait(2) code or 128+signal"))
}
