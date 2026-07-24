// The `bwrap` binary. A thin entry point: it builds a C-style argv and hands
// control to the sandbox implementation, which lives in the shared library
// (`bubblewrap::sandbox`, a literal port of bubblewrap.c).

use std::ffi::{c_char, c_int, CString};
use std::mem;
use std::os::unix::ffi::OsStrExt;
use std::process;
use std::ptr;

fn main() {
    // Build a C-style argv (leaked so the pointers stay valid for the process
    // lifetime, mirroring the way argv is handed to a C main()).
    let args: Vec<CString> = std::env::args_os()
        .map(|a| CString::new(a.as_bytes()).unwrap())
        .collect();
    let mut ptrs: Vec<*const c_char> = args.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(ptr::null());
    let argc = args.len() as c_int;
    let argv = ptrs.as_mut_ptr();
    mem::forget(args);
    mem::forget(ptrs);

    let code = unsafe { bubblewrap::sandbox::bwrap_main(argc, argv) };
    process::exit(code);
}
