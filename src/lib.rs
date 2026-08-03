//! Sandbox construction on Linux, from the pieces the kernel provides:
//! namespaces, bind mounts, `pivot_root(2)`, capabilities and seccomp.
//!
//! This is the implementation behind the `sandbox` binary. The whole of it is
//! reachable through [`core::run`], which takes an argument vector and returns
//! the exit status to report; the remaining modules are the layers it is built
//! from, exposed because the test binaries link against them.
//!
//! Nothing here is a general-purpose sandboxing API. The functions manipulate
//! the calling process -- its mount namespace, its credentials, its capability
//! sets -- and several of them terminate it on failure rather than returning an
//! error, which is the right behaviour for a setup step that must not be
//! allowed to half-succeed.

// This crate is kept clean under clippy's pedantic set: casts in particular are
// expected to be checked conversions (or to carry a comment saying why the
// value cannot lose data), not bare `as`.
#![warn(clippy::pedantic)]
#![warn(missing_docs)]

/// `AppArmor`: detecting it, transitioning into a profile, and explaining a
/// user namespace it refused.
pub mod apparmor;
/// Bind mounts, and the `/proc/self/mountinfo` parsing needed to apply mount
/// flags to a subtree.
pub mod bind_mount;
/// Classic BPF assembly, for building the seccomp filters a profile installs.
pub mod bpf;
/// Cgroup v2 placement, which limits what the sandbox may consume in a way
/// that cannot be evaded from inside it.
pub mod cgroup;
// config and error carry their own `//!` documentation. An outer `///` here
// would be merged with it and then resolved in *this* module's scope, where the
// types those docs link to are not in scope.
pub mod config;
/// Argument parsing and the sandbox lifecycle: everything between the command
/// line and the sandboxed process.
pub mod core;
pub mod error;
pub mod exec_log;
/// What the sandbox does about a hardening control it was asked for and cannot
/// apply.
pub mod hardening;
/// Landlock: restrictions that travel with the process rather than with the
/// mount table.
pub mod landlock;
/// Resource limits, which bound what the sandbox may consume rather than what
/// it may reach.
pub mod limits;
/// Diagnostics: the `tracing` subscriber that renders everything the sandbox
/// writes to stderr.
pub mod log;
/// Bringing up loopback and configuring interfaces inside a network namespace,
/// over rtnetlink.
pub mod network;
/// Path handling at the byte level, for paths the kernel accepts but UTF-8 does
/// not describe.
pub mod path;
/// Built-in seccomp profiles: the filters the sandbox installs without being
/// handed a program.
pub mod seccomp_profile;
/// `SELinux` labelling, implemented directly against selinuxfs and
/// `/proc/self/attr`.
pub mod selinux;
/// Fatal-error reporting, file and descriptor helpers, and the small syscall
/// wrappers shared across the crate.
pub mod utils;
