// The `bwrap` binary. A thin entry point: it collects the process arguments and
// hands control to the sandbox implementation, which lives in the shared
// library (`bubblewrap::sandbox`, a literal port of bubblewrap.c).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::process;

fn main() {
    // The sandbox wants the arguments as NUL-terminated bytes: they end up in
    // execvp() and in paths handed to the kernel.
    let argv: Vec<CString> = std::env::args_os()
        .map(|a| CString::new(a.as_bytes()).unwrap())
        .collect();

    let code = bubblewrap::sandbox::bwrap_main(&argv);
    process::exit(code);
}
