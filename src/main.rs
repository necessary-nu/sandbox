// The `sandbox` binary. A thin entry point: it collects the process arguments and
// hands control to the sandbox implementation, which lives in the shared
// library (`sandbox::core`).

// Kept clean under clippy's pedantic set, as the library is.
#![warn(clippy::pedantic)]

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::process;

fn main() {
    // The sandbox wants the arguments as NUL-terminated bytes: they end up in
    // execvp() and in paths handed to the kernel.
    let argv: Vec<CString> = std::env::args_os()
        .map(|a| CString::new(a.as_bytes()).unwrap())
        .collect();

    let code = sandbox::core::run(&argv);
    process::exit(code);
}
