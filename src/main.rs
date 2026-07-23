// Rust port of bubblewrap. Syscalls go through raw `libc` in `unsafe`
// blocks, mirroring the C control flow; memory and strings use owned Rust
// types. Modules mirror the original translation units.
#![allow(dead_code)]

mod utils;

fn main() {}
