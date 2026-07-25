// Shared library for the sandbox: the `sandbox` binary and the test helper
// binaries all link against these modules.

// This crate is kept clean under clippy's pedantic set: casts in particular are
// expected to be checked conversions (or to carry a comment saying why the
// value cannot lose data), not bare `as`.
#![warn(clippy::pedantic)]

pub mod bind_mount;
pub mod core;
pub mod network;
pub mod path;
pub mod selinux;
pub mod utils;
