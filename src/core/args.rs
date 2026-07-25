// The command line: usage/version output, the C-compatible `strtol`/`strtoul`
// helpers, the option table, and the `clap` front end — the `--args` expansion
// pre-pass and the in-order replay of matched options into `State`.

use crate::utils;
use utils::{cstr_to_path, die, die_with_error, load_file_data, warn};

use std::ffi::{c_ulong, CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process;

use super::caps::{cap_from_name, cap_name_is_all, cap_to_mask_0, cap_to_mask_1};
use super::seccomp::seccomp_program_new;
use super::state::SetupOpType::{
    BindMount, Chmod, DevBindMount, MakeBindFile, MakeDir, MakeFile, MakeRoBindFile, MakeSymlink,
    MountDev, MountMqueue, MountProc, MountTmpfs, OverlayMount, OverlaySrc, RemountRoNoRecursive,
    RoBindMount, RoOverlayMount, SetHostname, TmpOverlayMount,
};
use super::state::{lock_file_new, setup_op_new, SetupOpFlags, State};
use super::{EXIT_SUCCESS, MAX_TMPFS_BYTES, PACKAGE_STRING};

// ---------------------------------------------------------------------------
// usage
// ---------------------------------------------------------------------------
pub(super) fn usage(st: &State, ecode: i32, use_stdout: bool) -> ! {
    let a0 = match &st.argv0 {
        None => "sandbox".to_string(),
        Some(argv0) => argv0.display().to_string(),
    };

    let header = format!("usage: {a0} [OPTIONS...] [--] COMMAND [ARGS...]\n\n");
    let body = "\
    --help                       Print this help\n\
    --version                    Print version\n\
    --args FD                    Parse NUL-separated args from FD\n\
    --argv0 VALUE                Set argv[0] to the value VALUE before running the program\n\
    --level-prefix               Prepend e.g. <3> to diagnostic messages\n\
    --unshare-all                Unshare every namespace we support by default\n\
    --share-net                  Retain the network namespace (can only combine with --unshare-all)\n\
    --unshare-user               Create new user namespace (may be automatically implied if not root)\n\
    --unshare-user-try           Create new user namespace if possible else continue by skipping it\n\
    --unshare-ipc                Create new ipc namespace\n\
    --unshare-pid                Create new pid namespace\n\
    --unshare-net                Create new network namespace\n\
    --unshare-uts                Create new uts namespace\n\
    --unshare-cgroup             Create new cgroup namespace\n\
    --unshare-cgroup-try         Create new cgroup namespace if possible else continue by skipping it\n\
    --userns FD                  Use this user namespace (cannot combine with --unshare-user)\n\
    --userns2 FD                 After setup switch to this user namespace, only useful with --userns\n\
    --disable-userns             Disable further use of user namespaces inside sandbox\n\
    --assert-userns-disabled     Fail unless further use of user namespace inside sandbox is disabled\n\
    --pidns FD                   Use this pid namespace (as parent namespace if using --unshare-pid)\n\
    --uid UID                    Custom uid in the sandbox (requires --unshare-user or --userns)\n\
    --gid GID                    Custom gid in the sandbox (requires --unshare-user or --userns)\n\
    --hostname NAME              Custom hostname in the sandbox (requires --unshare-uts)\n\
    --chdir DIR                  Change directory to DIR\n\
    --clearenv                   Unset all environment variables\n\
    --setenv VAR VALUE           Set an environment variable\n\
    --unsetenv VAR               Unset an environment variable\n\
    --lock-file DEST             Take a lock on DEST while sandbox is running\n\
    --sync-fd FD                 Keep this fd open while sandbox is running\n\
    --bind[:OPTS] SRC DEST       Bind mount the host path SRC on DEST. OPTS is a comma-\n\
                                 separated list of:\n\
                                   ro    mount read-only\n\
                                   dev   allow device access (cannot combine with ro)\n\
                                   try   ignore a non-existent SRC\n\
                                   fd    SRC is an open directory or path fd, not a path\n\
                                 e.g. --bind:ro,try /etc /etc  or  --bind:fd 3 /data\n\
    --remount-ro DEST            Remount DEST as readonly; does not recursively remount\n\
    --overlay-src SRC            Read files from SRC in the following overlay\n\
    --overlay RWSRC WORKDIR DEST Mount overlayfs on DEST, with RWSRC as the host path for writes and\n\
                                 WORKDIR an empty directory on the same filesystem as RWSRC\n\
    --tmp-overlay DEST           Mount overlayfs on DEST, with writes going to an invisible tmpfs\n\
    --ro-overlay DEST            Mount overlayfs read-only on DEST\n\
    --exec-label LABEL           Exec label for the sandbox (requires SELinux)\n\
    --file-label LABEL           File label for temporary sandbox content (requires SELinux)\n\
    --proc DEST                  Mount new procfs on DEST\n\
    --dev DEST                   Mount new dev on DEST\n\
    --tmpfs DEST                 Mount new tmpfs on DEST\n\
    --mqueue DEST                Mount new mqueue on DEST\n\
    --dir DEST                   Create dir at DEST\n\
    --file FD DEST               Copy from FD to destination DEST\n\
    --bind-data FD DEST          Copy from FD to file which is bind-mounted on DEST\n\
    --ro-bind-data FD DEST       Copy from FD to file which is readonly bind-mounted on DEST\n\
    --symlink SRC DEST           Create symlink at DEST with target SRC\n\
    --seccomp FD                 Load and use seccomp rules from FD (not repeatable)\n\
    --add-seccomp-fd FD          Load and use seccomp rules from FD (repeatable)\n\
    --block-fd FD                Block on FD until some data to read is available\n\
    --userns-block-fd FD         Block on FD until the user namespace is ready\n\
    --info-fd FD                 Write information about the running container to FD\n\
    --json-status-fd FD          Write container status to FD as multiple JSON documents\n\
    --new-session                Create a new terminal session\n\
    --die-with-parent            Kills with SIGKILL child process (COMMAND) when sandbox or its parent dies.\n\
    --as-pid-1                   Do not install a reaper process with PID=1\n\
    --cap-add CAP                Add cap CAP when running as privileged user\n\
    --cap-drop CAP                Drop cap CAP when running as privileged user\n\
    --perms OCTAL                Set permissions of next argument (--bind-data, --file, etc.)\n\
    --size BYTES                 Set size of next argument (only for --tmpfs)\n\
    --chmod OCTAL PATH           Change permissions of PATH (must already exist)\n\
    --not-a-security-boundary    Do not fail hard when some sandbox setup steps fail;\n\
                                 use only when the sandbox is not a security boundary\n";

    if use_stdout {
        print!("{header}{body}");
    } else {
        eprint!("{header}{body}");
    }
    process::exit(ecode);
}

pub(super) fn print_version_and_exit() -> ! {
    println!("{PACKAGE_STRING}");
    process::exit(0);
}

fn warn_only_last_option(name: &str) {
    warn(&format!("Only the last {name} option will take effect"));
}

fn make_setup_overlay_src_ops(st: &mut State, pending: &mut Vec<PathBuf>) {
    // OverlaySrc ops hold data for OverlayMount/TmpOverlayMount/RoOverlayMount
    // ops. The C code read the preceding --overlay-src values by walking argv
    // backwards (nearest first); here they were pushed to `pending` in the order
    // they appeared, so popping reproduces that nearest-first (reverse) order.
    while let Some(src) = pending.pop() {
        let op = setup_op_new(st, OverlaySrc);
        st.ops[op].source = Some(src);
    }
    st.next_overlay_src_count = 0;
}

// ---------------------------------------------------------------------------
// C-compatible integer parsing
// ---------------------------------------------------------------------------
// The option parser accepts exactly what the C one did, so these mirror what
// `strtol`/`strtoul` consume rather than what `str::parse` does: leading ASCII
// whitespace, an optional sign, an optional base prefix, then digits, stopping
// at the first character that does not fit. Each returns the number of bytes
// consumed (C's `endptr - nptr`, zero when no conversion happened) so callers
// can apply the same "the whole string had to be digits" check.

// Scan the numeric prefix of `bytes`, returning (negative, digits, base,
// consumed). `digits` is empty and `consumed` is zero when no conversion is
// possible, matching strtol() leaving `endptr` at the start of the string.
fn scan_c_int(bytes: &[u8], base: u32) -> (bool, &[u8], u32, usize) {
    let mut i = 0;
    while matches!(
        bytes.get(i),
        Some(b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
    ) {
        i += 1;
    }

    let mut negative = false;
    if matches!(bytes.get(i), Some(b'+' | b'-')) {
        negative = bytes[i] == b'-';
        i += 1;
    }

    // Base 0 and base 16 take an optional "0x" prefix; base 0 otherwise infers
    // octal from a leading "0" and decimal from anything else. A "0x" that is
    // not followed by a hex digit is not a prefix: C converts just the "0" and
    // stops at the "x".
    let mut base = base;
    if (base == 0 || base == 16)
        && bytes.get(i) == Some(&b'0')
        && matches!(bytes.get(i + 1), Some(b'x' | b'X'))
        && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
    {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if bytes.get(i) == Some(&b'0') { 8 } else { 10 };
    }

    let start = i;
    while bytes.get(i).is_some_and(|b| (*b as char).is_digit(base)) {
        i += 1;
    }

    if i == start {
        return (negative, &bytes[..0], base, 0);
    }
    (negative, &bytes[start..i], base, i)
}

// Accumulate scanned digits, reporting C's ERANGE as an overflow flag.
fn accumulate_digits(digits: &[u8], base: u32) -> (u64, bool) {
    let mut acc: u64 = 0;
    let mut overflow = false;
    for b in digits {
        let d = u64::from((*b as char).to_digit(base).unwrap());
        match acc
            .checked_mul(u64::from(base))
            .and_then(|a| a.checked_add(d))
        {
            Some(a) => acc = a,
            None => overflow = true,
        }
    }
    (acc, overflow)
}

// `strtol()`: value saturated at the i64 (C `long`) bounds on overflow, plus
// the number of bytes consumed.
pub(super) fn c_strtol(bytes: &[u8], base: u32) -> (i64, usize) {
    let (negative, digits, base, consumed) = scan_c_int(bytes, base);
    let (acc, overflow) = accumulate_digits(digits, base);
    let limit = if negative {
        1u64 << 63
    } else {
        i64::MAX as u64
    };
    // `acc` is at most `limit` here: 2^63 for a negative number, whose
    // reinterpretation is i64::MIN and negates to itself, and i64::MAX
    // otherwise, so neither reinterpretation loses anything.
    let v = if overflow || acc > limit {
        if negative {
            i64::MIN
        } else {
            i64::MAX
        }
    } else if negative {
        acc.cast_signed().wrapping_neg()
    } else {
        acc.cast_signed()
    };
    (v, consumed)
}

// `strtoul()`/`strtoull()`: value (wrapped for a leading "-", saturated at
// u64::MAX on overflow, as C does), bytes consumed, and whether it overflowed.
pub(super) fn c_strtoul(bytes: &[u8], base: u32) -> (u64, usize, bool) {
    let (negative, digits, base, consumed) = scan_c_int(bytes, base);
    let (acc, overflow) = accumulate_digits(digits, base);
    let v = if overflow {
        u64::MAX
    } else if negative {
        acc.wrapping_neg()
    } else {
        acc
    };
    (v, consumed, overflow)
}

// Parse an fd/number argument like the C helper pattern; the flag is false if
// the string is empty or was not fully consumed.
/// A parsed value narrowed to `i32`, or `None` if it does not fit.
///
/// The C assigned strtol's `long` straight into an `int` and then tested the
/// result for negativity, so a value at or above 2^32 wrapped past the test:
/// `--uid 4294967296` became uid 0 rather than being rejected. Range-checking
/// before the cast keeps the accepted set the same (`0..=i32::MAX`) while
/// refusing what used to wrap.
fn narrow_to_i32(v: i64) -> Option<i32> {
    i32::try_from(v).ok().filter(|&v| v >= 0)
}

fn strtol_full(s: &CStr, base: u32) -> (i64, bool) {
    let bytes = s.to_bytes();
    let (v, consumed) = c_strtol(bytes, base);
    let valid = !bytes.is_empty() && consumed == bytes.len();
    (v, valid)
}

// As strtol_full(), for the unsigned parsers: (value, fully consumed, ERANGE).
fn strtoul_full(s: &CStr, base: u32) -> (u64, bool, bool) {
    let bytes = s.to_bytes();
    let (v, consumed, overflow) = c_strtoul(bytes, base);
    let valid = !bytes.is_empty() && consumed == bytes.len();
    (v, valid, overflow)
}

// ---------------------------------------------------------------------------
// clap front end
// ---------------------------------------------------------------------------
// The argument grammar is described declaratively via a small option table that
// is the single source of truth for both the `clap` Command (which owns option
// definitions, value grouping, and `--`/command handling) and the `--args`
// expansion pre-pass (which `clap` cannot model). Because the sandbox's options
// are order-sensitive and stateful, the matched options are then walked in
// left-to-right (index) order to build `State.ops`/flags exactly as the
// hand-written parser did.

// One row of the option table. `arity` is the number of values the option
// consumes; `short_err` is the exact diagnostic the C parser printed when too
// few values remained on the command line (preserved verbatim).
struct OptSpec {
    pub(super) name: &'static str, // long name without the leading "--"
    pub(super) arity: u8,
    short_err: &'static str,
    // The `--name:opt,opt` suffixes this option accepts. Empty for an option
    // that takes none. The suffix lives in the option name, never in a value,
    // so no path is ever parsed for separators and nothing needs escaping.
    modifiers: &'static [&'static str],
}

impl OptSpec {
    // How many values clap groups per occurrence. An option that accepts
    // modifiers carries the (possibly empty) list as a leading value, injected
    // by split_modifier_suffixes, so it is one wider than its declared arity.
    const fn value_count(&self) -> usize {
        self.arity as usize + if self.modifiers.is_empty() { 0 } else { 1 }
    }
}

// The modifiers --bind accepts. Every combination is meaningful and every
// combination is reachable, which was not true of the eight separately named
// options these replace (there was no way to spell a device-capable bind from a
// file descriptor, or a tolerant one).
const BIND_MODIFIERS: &[&str] = &["ro", "dev", "try", "fd"];

const OPTS: &[OptSpec] = &[
    // Flags (arity 0).
    OptSpec { name: "level-prefix", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-all", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-user", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-user-try", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-ipc", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-pid", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-net", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-uts", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-cgroup", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "unshare-cgroup-try", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "share-net", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "disable-userns", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "assert-userns-disabled", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "clearenv", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "new-session", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "die-with-parent", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "as-pid-1", arity: 0, short_err: "", modifiers: &[] },
    OptSpec { name: "not-a-security-boundary", arity: 0, short_err: "", modifiers: &[] },
    // Single-value options.
    OptSpec { name: "argv0", arity: 1, short_err: "--argv0 takes one argument", modifiers: &[] },
    OptSpec { name: "chdir", arity: 1, short_err: "--chdir takes one argument", modifiers: &[] },
    OptSpec { name: "remount-ro", arity: 1, short_err: "--remount-ro takes one argument", modifiers: &[] },
    OptSpec {
        name: "overlay-src",
        arity: 1,
        // No value at all means the trailing --overlay-src cannot be followed by
        // a mount; the C parser reported this via its end-of-parse check.
        short_err: "--overlay-src must be followed by another --overlay-src or one of --overlay, --tmp-overlay, or --ro-overlay",
        modifiers: &[],
    },
    OptSpec { name: "tmp-overlay", arity: 1, short_err: "--tmp-overlay takes an argument", modifiers: &[] },
    OptSpec { name: "ro-overlay", arity: 1, short_err: "--ro-overlay takes an argument", modifiers: &[] },
    OptSpec { name: "proc", arity: 1, short_err: "--proc takes an argument", modifiers: &[] },
    OptSpec { name: "exec-label", arity: 1, short_err: "--exec-label takes an argument", modifiers: &[] },
    OptSpec { name: "file-label", arity: 1, short_err: "--file-label takes an argument", modifiers: &[] },
    OptSpec { name: "dev", arity: 1, short_err: "--dev takes an argument", modifiers: &[] },
    OptSpec { name: "tmpfs", arity: 1, short_err: "--tmpfs takes an argument", modifiers: &[] },
    OptSpec { name: "mqueue", arity: 1, short_err: "--mqueue takes an argument", modifiers: &[] },
    OptSpec { name: "dir", arity: 1, short_err: "--dir takes an argument", modifiers: &[] },
    OptSpec { name: "lock-file", arity: 1, short_err: "--lock-file takes an argument", modifiers: &[] },
    OptSpec { name: "sync-fd", arity: 1, short_err: "--sync-fd takes an argument", modifiers: &[] },
    OptSpec { name: "block-fd", arity: 1, short_err: "--block-fd takes an argument", modifiers: &[] },
    OptSpec { name: "userns-block-fd", arity: 1, short_err: "--userns-block-fd takes an argument", modifiers: &[] },
    OptSpec { name: "info-fd", arity: 1, short_err: "--info-fd takes an argument", modifiers: &[] },
    OptSpec { name: "json-status-fd", arity: 1, short_err: "--json-status-fd takes an argument", modifiers: &[] },
    OptSpec { name: "seccomp", arity: 1, short_err: "--seccomp takes an argument", modifiers: &[] },
    OptSpec { name: "add-seccomp-fd", arity: 1, short_err: "--add-seccomp-fd takes an argument", modifiers: &[] },
    OptSpec { name: "userns", arity: 1, short_err: "--userns takes an argument", modifiers: &[] },
    OptSpec { name: "userns2", arity: 1, short_err: "--userns2 takes an argument", modifiers: &[] },
    OptSpec { name: "pidns", arity: 1, short_err: "--pidns takes an argument", modifiers: &[] },
    OptSpec { name: "unsetenv", arity: 1, short_err: "--unsetenv takes an argument", modifiers: &[] },
    OptSpec { name: "uid", arity: 1, short_err: "--uid takes an argument", modifiers: &[] },
    OptSpec { name: "gid", arity: 1, short_err: "--gid takes an argument", modifiers: &[] },
    OptSpec { name: "hostname", arity: 1, short_err: "--hostname takes an argument", modifiers: &[] },
    OptSpec { name: "cap-add", arity: 1, short_err: "--cap-add takes an argument", modifiers: &[] },
    OptSpec { name: "cap-drop", arity: 1, short_err: "--cap-drop takes an argument", modifiers: &[] },
    OptSpec { name: "perms", arity: 1, short_err: "--perms takes an argument", modifiers: &[] },
    OptSpec { name: "size", arity: 1, short_err: "--size takes an argument", modifiers: &[] },
    // Two-value options.
    OptSpec {
        name: "bind",
        arity: 2,
        short_err: "--bind takes two arguments",
        modifiers: BIND_MODIFIERS,
    },
    OptSpec { name: "file", arity: 2, short_err: "--file takes two arguments", modifiers: &[] },
    OptSpec { name: "bind-data", arity: 2, short_err: "--bind-data takes two arguments", modifiers: &[] },
    OptSpec { name: "ro-bind-data", arity: 2, short_err: "--ro-bind-data takes two arguments", modifiers: &[] },
    OptSpec { name: "symlink", arity: 2, short_err: "--symlink takes two arguments", modifiers: &[] },
    OptSpec { name: "setenv", arity: 2, short_err: "--setenv takes two arguments", modifiers: &[] },
    OptSpec { name: "chmod", arity: 2, short_err: "--chmod takes two arguments", modifiers: &[] },
    // Three-value options.
    OptSpec { name: "overlay", arity: 3, short_err: "--overlay takes three arguments", modifiers: &[] },
];

// The identifier clap uses for the trailing COMMAND [ARGS...] positional.
const COMMAND_ID: &str = "__command__";

fn opt_spec(name: &CStr) -> Option<&'static OptSpec> {
    let bytes = name.to_bytes();
    let stripped = bytes.strip_prefix(b"--")?;
    OPTS.iter()
        .find(|o| o.name.as_bytes() == option_stem(stripped))
}

// The option name with any `:modifiers` suffix removed. Recognising the option
// has to happen on the stem, because --args expansion walks the token stream by
// arity before the suffixes are lifted out.
fn option_stem(name: &[u8]) -> &[u8] {
    match name.iter().position(|&b| b == b':') {
        Some(k) => &name[..k],
        None => name,
    }
}

// Build the clap Command from the option table. clap owns option definitions,
// value arity/grouping, `--` handling, unknown-option rejection, and collection
// of the trailing command. `--help`/`--version` are handled by the expansion
// pre-pass (in strict left-to-right order, like the C parser), so they are not
// registered here.
fn build_command() -> clap::Command {
    let mut cmd = clap::Command::new("sandbox")
        .no_binary_name(true)
        .disable_help_flag(true)
        .disable_version_flag(true);

    for o in OPTS {
        let arg = clap::Arg::new(o.name).long(o.name);
        let arg = if o.arity == 0 {
            arg.action(clap::ArgAction::Count)
        } else {
            arg.action(clap::ArgAction::Append)
                .num_args(o.value_count())
                // The C parser consumes the next N tokens verbatim regardless of
                // their spelling, so option-looking values must be accepted too.
                .allow_hyphen_values(true)
                .value_parser(clap::value_parser!(std::ffi::OsString))
        };
        cmd = cmd.arg(arg);
    }

    cmd.arg(
        clap::Arg::new(COMMAND_ID)
            .num_args(0..)
            .trailing_var_arg(true)
            .value_parser(clap::value_parser!(std::ffi::OsString)),
    )
}

// Parse an fd argument exactly like the C parser (base-10, fully consumed,
// non-negative), dying with the same diagnostic otherwise.
fn parse_fd_arg(c: &CStr) -> RawFd {
    let (v, ok) = strtol_full(c, 10);
    let fd = narrow_to_i32(v).unwrap_or(-1);
    if !ok || fd < 0 {
        die(&format!("Invalid fd: {}", c.to_string_lossy()));
    }
    fd
}

// Take over a descriptor named by number on the command line, so that it is
// closed when the option that consumes it is done with it (--bind:fd, --file,
// --bind-data, --ro-bind-data, --add-seccomp-fd). The options whose fds have to
// outlive us -- the ones the sandboxed process inherits across the exec, such
// as --sync-fd, --info-fd or --block-fd -- keep their bare `RawFd` instead.
fn take_fd_arg(fd: RawFd) -> OwnedFd {
    // Check the descriptor is actually open before taking ownership of it.
    // Closing a descriptor that was never open is an I/O safety violation
    // rather than a recoverable error, so an OwnedFd built over a bad number
    // aborts the process when it is dropped -- with a runtime message, not a
    // diagnostic. A number the caller got wrong deserves the same complaint as
    // any other bad argument.
    //
    // SAFETY: borrowed only for the check, and not held past it.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    if rustix::io::fcntl_getfd(borrowed).is_err() {
        die(&format!("Invalid fd: {fd}"));
    }

    // SAFETY: the caller passed this descriptor for the option to consume,
    // it is open (just checked), and nothing else in this process refers to it
    // afterwards. This mirrors the C code, which likewise closed it once the
    // option was done with it.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

// Expansion pre-pass: walk the raw argv left-to-right (arity-aware, mirroring
// the C recursion) and splice in NUL-separated arguments read from any `--args
// FD`, producing one flat token stream that is then handed to clap. This is the
// one construct clap cannot model, so it stays sequential. `--help`/`--version`
// are honoured here (in order), unknown options and too-few-values are rejected
// here with the C parser's exact diagnostics, and the command boundary (`--` or
// the first bare word) is where the remaining tokens are copied verbatim.
//
// Matching the C parser bug-for-bug: the command boundary is only honoured at
// the top level. When it is reached inside an `--args` fd (in_file), the C code
// discarded that fd's remainder (it recursed with a throwaway argv/argc and
// then just advanced past the fd), so the command must live on the original
// argv, not inside an fd.
#[allow(
    clippy::similar_names,
    reason = "`argv`/`argc` are the C argument vector and its length, under the names the ported code uses throughout"
)]
fn expand_args(
    st: &mut State,
    argv: &[CString],
    in_file: bool,
    total_parsed_argc: &mut usize,
    out: &mut Vec<CString>,
) {
    // I can't imagine a case where someone wants more than this.
    const MAX_ARGS: usize = 9000;

    if *total_parsed_argc > MAX_ARGS {
        die(&format!("Exceeded maximum number of arguments {MAX_ARGS}"));
    }

    let argc = argv.len();
    let mut i = 0usize;
    while i < argc {
        let a = argv[i].as_c_str();
        let remaining = argc - i;

        if a == c"--help" {
            usage(st, EXIT_SUCCESS, true);
        } else if a == c"--version" {
            print_version_and_exit();
        } else if a == c"--args" {
            if in_file {
                die("--args not supported in arguments file");
            }

            if remaining < 2 {
                die("--args takes an argument");
            }

            let (the_fd_l, ok) = strtol_full(&argv[i + 1], 10);
            let the_fd = narrow_to_i32(the_fd_l).unwrap_or(-1);
            if !ok || the_fd < 0 {
                die(&format!("Invalid fd: {}", argv[i + 1].to_string_lossy()));
            }

            // The fd came from the command line and we take it over, exactly
            // as the C code did: reading it to EOF and closing it.
            let the_fd = take_fd_arg(the_fd);

            // st.opt_args_data owns the raw stream the arguments are cut from.
            let data = load_file_data(the_fd.as_fd())
                .unwrap_or_else(|e| die_with_error("Can't read --args data", e));
            // load_file_data always adds a nul terminator; `data_len` is the
            // byte count without it.
            let data_len = data.len() - 1;
            st.opt_args_data = data;
            drop(the_fd);

            // Cut the stream into NUL-separated arguments the way the C loop
            // did: a token runs to the next NUL, and a final unterminated
            // token is still an argument (the added terminator ends it), but a
            // trailing NUL does not start an empty one.
            let mut data_argv: Vec<CString> = Vec::new();
            let data = &st.opt_args_data[..data_len];
            let mut p = 0usize;
            while p < data_len {
                *total_parsed_argc += 1;
                if *total_parsed_argc > MAX_ARGS {
                    die(&format!("Exceeded maximum number of arguments {MAX_ARGS}"));
                }
                let end = data[p..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(data_len, |k| p + k);
                data_argv.push(CString::new(&data[p..end]).unwrap());
                p = end + 1;
            }

            expand_args(st, &data_argv, true, total_parsed_argc, out);

            i += 2;
        } else if a == c"--" {
            // End of options. At the top level everything after `--` is the
            // command (clap strips the leading `--`). Inside an arguments file
            // the C parser discarded the remainder instead of running it.
            if !in_file {
                out.extend_from_slice(&argv[i..]);
            }
            return;
        } else if let Some(spec) = opt_spec(a) {
            // A known option: emit it together with its value tokens, grabbed by
            // count (verbatim, exactly like the C parser).
            if remaining - 1 < spec.arity as usize {
                die(spec.short_err);
            }
            out.extend_from_slice(&argv[i..=i + spec.arity as usize]);
            i += 1 + spec.arity as usize;
        } else if a.to_bytes().first() == Some(&b'-') {
            die(&format!("Unknown option {}", a.to_string_lossy()));
        } else {
            // A bare word: the command starts here. Inside an arguments file the
            // C parser discarded it instead.
            if !in_file {
                out.extend_from_slice(&argv[i..]);
            }
            return;
        }
    }
}

// Apply one matched option occurrence, reproducing the side effects (and the
// exact ordering-sensitive diagnostics) of the corresponding branch of the C
// parser. `vals` holds the option's values as owned CStrings; `pending` carries
// the not-yet-consumed --overlay-src sources.
fn process_option(st: &mut State, name: &str, vals: &[CString], pending: &mut Vec<PathBuf>) {
    // Dispatch is split by category: each handler matches only the option names
    // it owns and reports whether it consumed the option. The categories are
    // disjoint, so the order of the probes below is immaterial.
    if try_flag_opt(st, name) {
        return;
    }
    if try_mount_opt(st, name, vals, pending) {
        return;
    }
    if try_fs_opt(st, name, vals) {
        return;
    }
    if try_env_opt(name, vals) {
        return;
    }
    if try_fd_opt(st, name, vals) {
        return;
    }
    if try_id_opt(st, name, vals) {
        return;
    }

    unreachable!("unhandled option {name}")
}

// Valueless options that only flip a flag on State: the namespace/unshare
// switches plus the standalone behaviour toggles.
fn try_flag_opt(st: &mut State, name: &str) -> bool {
    match name {
        "level-prefix" => {
            st.level_prefix.enable();
        }
        "unshare-all" => {
            // Keep in order with the older (legacy) --unshare arguments; use the
            // --try variants of user and cgroup.
            st.opt_unshare_user_try = true;
            st.opt_unshare_ipc = true;
            st.opt_unshare_pid = true;
            st.opt_unshare_uts = true;
            st.opt_unshare_cgroup_try = true;
            st.opt_unshare_net = true;
        }
        "unshare-user" => st.opt_unshare_user = true,
        "unshare-user-try" => st.opt_unshare_user_try = true,
        "unshare-ipc" => st.opt_unshare_ipc = true,
        "unshare-pid" => st.opt_unshare_pid = true,
        "unshare-net" => st.opt_unshare_net = true,
        "unshare-uts" => st.opt_unshare_uts = true,
        "unshare-cgroup" => st.opt_unshare_cgroup = true,
        "unshare-cgroup-try" => st.opt_unshare_cgroup_try = true,
        "share-net" => st.opt_unshare_net = false,
        "disable-userns" => st.opt_disable_userns = true,
        "assert-userns-disabled" => st.opt_assert_userns_disabled = true,
        "new-session" => st.opt_new_session = true,
        "die-with-parent" => st.opt_die_with_parent = true,
        "as-pid-1" => st.opt_as_pid_1 = true,
        "not-a-security-boundary" => st.opt_not_a_security_boundary = true,
        _ => return false,
    }
    true
}

// Options that queue a bind, overlay or link setup op.
bitflags::bitflags! {
    // The modifiers on a --bind, as parsed from `--bind:ro,dev,try,fd`.
    //
    // The vocabulary is validated during the pre-pass, so anything reaching
    // here is a name this option defines.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    struct BindMods: u8 {
        // Mount read-only.
        const RO = 1 << 0;
        // Allow device nodes under the mount to be opened.
        const DEV = 1 << 1;
        // Ignore a non-existent source instead of failing.
        const TRY = 1 << 2;
        // The source is a descriptor number, not a path.
        const FD = 1 << 3;
    }
}

impl BindMods {
    fn parse(val: &CStr) -> BindMods {
        let mut mods = BindMods::empty();
        for m in val.to_bytes().split(|&b| b == b',') {
            mods |= match m {
                b"ro" => BindMods::RO,
                b"dev" => BindMods::DEV,
                b"try" => BindMods::TRY,
                b"fd" => BindMods::FD,
                // Empty is the plain form, `--bind` with no suffix at all.
                b"" => BindMods::empty(),
                other => unreachable!("unvalidated bind modifier {other:?}"),
            };
        }
        mods
    }

    // `dev` and `ro` name different mount types rather than composing, because
    // that is how the setup ops are shaped: a device-capable mount is writable
    // by construction. Asking for both is contradictory, so it is refused
    // rather than silently resolved one way.
    fn op_type(self) -> super::state::SetupOpType {
        match (self.contains(BindMods::RO), self.contains(BindMods::DEV)) {
            (true, true) => die("--bind: ro and dev cannot be combined"),
            (true, false) => RoBindMount,
            (false, true) => DevBindMount,
            (false, false) => BindMount,
        }
    }
}

fn try_mount_opt(st: &mut State, name: &str, vals: &[CString], pending: &mut Vec<PathBuf>) -> bool {
    // An option value that names a path. The value was built by CString::new()
    // when the arguments were collected, so a path with an interior NUL has
    // already been rejected there, as in C.
    let path = |i: usize| -> PathBuf { cstr_to_path(&vals[i]).to_owned() };

    match name {
        "remount-ro" => {
            let op = setup_op_new(st, RemountRoNoRecursive);
            st.ops[op].dest = Some(path(0));
        }
        "bind" => {
            // vals[0] is the modifier list; the two paths follow it.
            let mods = BindMods::parse(&vals[0]);

            let op = setup_op_new(st, mods.op_type());
            if mods.contains(BindMods::FD) {
                let src_fd = parse_fd_arg(&vals[1]);
                // The op's source path names the descriptor by number, so the
                // fd has to stay open until the bind is done; the op owns it
                // until then.
                st.ops[op].source = Some(PathBuf::from(format!("/proc/self/fd/{src_fd}")));
                st.ops[op].fd = Some(take_fd_arg(src_fd));
            } else {
                st.ops[op].source = Some(path(1));
            }
            st.ops[op].dest = Some(path(2));
            if mods.contains(BindMods::TRY) {
                st.ops[op].flags = SetupOpFlags::ALLOW_NOTEXIST;
            }
        }
        "overlay-src" => {
            st.next_overlay_src_count += 1;
            pending.push(path(0));
        }
        "overlay" => {
            if st.next_overlay_src_count < 1 {
                die("--overlay requires at least one --overlay-src");
            }
            let op = setup_op_new(st, OverlayMount);
            st.ops[op].source = Some(path(0));
            let workdir_op = setup_op_new(st, OverlaySrc);
            st.ops[workdir_op].source = Some(path(1));
            st.ops[op].dest = Some(path(2));
            make_setup_overlay_src_ops(st, pending);
        }
        "tmp-overlay" => {
            if st.next_overlay_src_count < 1 {
                die("--tmp-overlay requires at least one --overlay-src");
            }
            let op = setup_op_new(st, TmpOverlayMount);
            st.ops[op].dest = Some(path(0));
            make_setup_overlay_src_ops(st, pending);
            st.opt_tmp_overlay_count += 1;
        }
        "ro-overlay" => {
            if st.next_overlay_src_count < 2 {
                die("--ro-overlay requires at least two --overlay-src");
            }
            let op = setup_op_new(st, RoOverlayMount);
            st.ops[op].dest = Some(path(0));
            make_setup_overlay_src_ops(st, pending);
        }
        "symlink" => {
            let op = setup_op_new(st, MakeSymlink);
            st.ops[op].source = Some(path(0));
            st.ops[op].dest = Some(path(1));
        }
        "lock-file" => {
            lock_file_new(st, path(0));
        }
        _ => return false,
    }
    true
}

// Options that populate the sandbox filesystem (mounted kernel filesystems,
// created directories and files) plus the --perms/--size modifiers and --chmod
// that go with them.
fn try_fs_opt(st: &mut State, name: &str, vals: &[CString]) -> bool {
    // An option value that names a path. The value was built by CString::new()
    // when the arguments were collected, so a path with an interior NUL has
    // already been rejected there, as in C.
    let path = |i: usize| -> PathBuf { cstr_to_path(&vals[i]).to_owned() };

    match name {
        "proc" => {
            let op = setup_op_new(st, MountProc);
            st.ops[op].dest = Some(path(0));
        }
        "dev" => {
            let op = setup_op_new(st, MountDev);
            st.ops[op].dest = Some(path(0));
            st.opt_needs_devpts = true;
        }
        "tmpfs" => {
            let op = setup_op_new(st, MountTmpfs);
            st.ops[op].dest = Some(path(0));

            // We historically hard-coded the mode of a tmpfs as 0755.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o755);

            // If unset, st.next_size_arg is zero, which yields the default size.
            st.ops[op].size = st.next_size_arg;
            st.next_size_arg = 0;
        }
        "mqueue" => {
            let op = setup_op_new(st, MountMqueue);
            st.ops[op].dest = Some(path(0));
        }
        "dir" => {
            let op = setup_op_new(st, MakeDir);
            st.ops[op].dest = Some(path(0));

            // We historically hard-coded the mode of a --dir as 0755.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o755);
        }
        "file" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeFile);
            st.ops[op].fd = Some(take_fd_arg(file_fd));
            st.ops[op].dest = Some(path(1));

            // We historically hard-coded the mode of a --file as 0666.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o666);
        }
        "bind-data" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeBindFile);
            st.ops[op].fd = Some(take_fd_arg(file_fd));
            st.ops[op].dest = Some(path(1));

            // Consistent with previous behaviour: mkstemp() gives 0600.
            st.ops[op].perms = st.next_perms.take().unwrap_or(0o600);
        }
        "ro-bind-data" => {
            let file_fd = parse_fd_arg(&vals[0]);
            let op = setup_op_new(st, MakeRoBindFile);
            st.ops[op].fd = Some(take_fd_arg(file_fd));
            st.ops[op].dest = Some(path(1));

            st.ops[op].perms = st.next_perms.take().unwrap_or(0o600);
        }
        "perms" => {
            if st.next_perms.is_some() {
                die("--perms given twice for the same action");
            }
            let (perms, ok, _) = strtoul_full(&vals[0], 8);
            if !ok || perms > 0o7777 {
                die("--perms takes an octal argument <= 07777");
            }
            st.next_perms = Some(u32::try_from(perms).expect("bounded by 07777 above"));
        }
        "size" => set_next_size(st, &vals[0]),
        "chmod" => {
            let (perms, ok, _) = strtoul_full(&vals[0], 8);
            if !ok || perms > 0o7777 {
                die("--chmod takes an octal argument <= 07777");
            }
            let op = setup_op_new(st, Chmod);
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.ops[op].perms = u32::try_from(perms).expect("bounded by 07777 above");
            st.ops[op].dest = Some(path(1));
        }
        _ => return false,
    }
    true
}

// --size: the tmpfs size modifier, with the C parser's validation.
fn set_next_size(st: &mut State, val: &CStr) {
    if st.next_size_arg != 0 {
        die("--size given twice for the same action");
    }
    // `overflow` stands in for the ERANGE the C code read out of errno.
    let (size, ok, overflow) = strtoul_full(val, 0);
    // isdigit: also guards against negative numbers or preceding spaces.
    if overflow || !val.to_bytes().first().is_some_and(u8::is_ascii_digit) || !ok || size == 0 {
        die("--size takes a non-zero number of bytes");
    }
    // The C held this in a size_t; a value too large for one is over the limit
    // anyway, so saturating leaves the accepted set unchanged.
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    if size > MAX_TMPFS_BYTES {
        die(&format!(
            "--size (for tmpfs) is limited to {MAX_TMPFS_BYTES}"
        ));
    }
    st.next_size_arg = size;
}

// Options acting on the environment of the sandboxed process.
fn try_env_opt(name: &str, vals: &[CString]) -> bool {
    match name {
        "clearenv" => utils::xclearenv(),
        "setenv" => {
            utils::xsetenv(&vals[0], &vals[1], true);
        }
        "unsetenv" => {
            utils::xunsetenv(&vals[0]);
        }
        _ => return false,
    }
    true
}

// Options whose argument is a file descriptor.
fn try_fd_opt(st: &mut State, name: &str, vals: &[CString]) -> bool {
    match name {
        "sync-fd" => {
            if st.opt_sync_fd != -1 {
                warn_only_last_option("--sync-fd");
            }
            st.opt_sync_fd = parse_fd_arg(&vals[0]);
        }
        "block-fd" => {
            if st.opt_block_fd != -1 {
                warn_only_last_option("--block-fd");
            }
            st.opt_block_fd = parse_fd_arg(&vals[0]);
        }
        "userns-block-fd" => {
            if st.opt_userns_block_fd != -1 {
                warn_only_last_option("--userns-block-fd");
            }
            st.opt_userns_block_fd = parse_fd_arg(&vals[0]);
        }
        "info-fd" => {
            if st.opt_info_fd != -1 {
                warn_only_last_option("--info-fd");
            }
            st.opt_info_fd = parse_fd_arg(&vals[0]);
        }
        "json-status-fd" => {
            if st.opt_json_status_fd != -1 {
                warn_only_last_option("--json-status-fd");
            }
            st.opt_json_status_fd = parse_fd_arg(&vals[0]);
        }
        "seccomp" => {
            if !st.seccomp_programs.is_empty() {
                die("--seccomp cannot be combined with --add-seccomp-fd");
            }
            if st.opt_seccomp_fd != -1 {
                warn_only_last_option("--seccomp");
            }
            st.opt_seccomp_fd = parse_fd_arg(&vals[0]);
        }
        "add-seccomp-fd" => {
            if st.opt_seccomp_fd != -1 {
                die("--add-seccomp-fd cannot be combined with --seccomp");
            }
            // seccomp_program_new() reads the fd to EOF and closes it.
            let the_fd = take_fd_arg(parse_fd_arg(&vals[0]));
            seccomp_program_new(st, the_fd);
        }
        "userns" => {
            if st.opt_userns_fd != -1 {
                warn_only_last_option("--userns");
            }
            st.opt_userns_fd = parse_fd_arg(&vals[0]);
        }
        "userns2" => {
            if st.opt_userns2_fd != -1 {
                warn_only_last_option("--userns2");
            }
            st.opt_userns2_fd = parse_fd_arg(&vals[0]);
        }
        "pidns" => {
            if st.opt_pidns_fd != -1 {
                warn_only_last_option("--pidns");
            }
            st.opt_pidns_fd = parse_fd_arg(&vals[0]);
        }
        _ => return false,
    }
    true
}

// Options describing the identity the sandboxed process runs with: credentials,
// capabilities, security labels, and the process' own name/cwd/hostname.
fn try_id_opt(st: &mut State, name: &str, vals: &[CString]) -> bool {
    let path = |i: usize| -> PathBuf { cstr_to_path(&vals[i]).to_owned() };

    match name {
        "argv0" => {
            if st.opt_argv0.is_some() {
                die("--argv0 used multiple times");
            }
            st.opt_argv0 = Some(vals[0].clone());
        }
        "chdir" => {
            if st.opt_chdir_path.is_some() {
                warn_only_last_option("--chdir");
            }
            st.opt_chdir_path = Some(path(0));
        }
        "exec-label" => {
            if st.opt_exec_label.is_some() {
                warn_only_last_option("--exec-label");
            }
            st.opt_exec_label = Some(vals[0].clone());
            utils::die_unless_label_valid(&vals[0]);
        }
        "file-label" => {
            if st.opt_file_label.is_some() {
                warn_only_last_option("--file-label");
            }
            st.opt_file_label = Some(vals[0].clone());
            utils::die_unless_label_valid(&vals[0]);
            if let Err(e) = utils::label_create_file(Some(&vals[0])) {
                die_with_error("--file-label setup failed", e);
            }
        }
        "uid" => set_sandbox_uid(st, &vals[0]),
        "gid" => set_sandbox_gid(st, &vals[0]),
        "hostname" => {
            if st.opt_sandbox_hostname.is_some() {
                warn_only_last_option("--hostname");
            }
            let op = setup_op_new(st, SetHostname);
            st.ops[op].dest = Some(path(0));
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.opt_sandbox_hostname = Some(vals[0].clone());
        }
        "cap-add" => apply_cap_add(st, &vals[0]),
        "cap-drop" => apply_cap_drop(st, &vals[0]),
        _ => return false,
    }
    true
}

fn set_sandbox_uid(st: &mut State, val: &CStr) {
    if st.opt_sandbox_uid != libc::uid_t::MAX {
        warn_only_last_option("--uid");
    }
    let (the_uid_l, ok) = strtol_full(val, 10);
    let the_uid = narrow_to_i32(the_uid_l).unwrap_or(-1);
    if !ok || the_uid < 0 {
        die(&format!("Invalid uid: {}", val.to_string_lossy()));
    }
    // Non-negative by the test above, so this is the same number.
    st.opt_sandbox_uid = the_uid.cast_unsigned();
}

fn set_sandbox_gid(st: &mut State, val: &CStr) {
    if st.opt_sandbox_gid != libc::gid_t::MAX {
        warn_only_last_option("--gid");
    }
    let (the_gid_l, ok) = strtol_full(val, 10);
    let the_gid = narrow_to_i32(the_gid_l).unwrap_or(-1);
    if !ok || the_gid < 0 {
        die(&format!("Invalid gid: {}", val.to_string_lossy()));
    }
    // Non-negative by the test above, so this is the same number.
    st.opt_sandbox_gid = the_gid.cast_unsigned();
}

// The capability number named by --cap-add/--cap-drop, or None for "ALL".
fn cap_number(val: &CStr) -> Option<u32> {
    if cap_name_is_all(val) {
        return None;
    }
    match cap_from_name(val) {
        Some(cap) => Some(cap),
        None => die(&format!("unknown cap: {}", val.to_string_lossy())),
    }
}

fn apply_cap_add(st: &mut State, val: &CStr) {
    st.opt_cap_add_or_drop_used = true;
    match cap_number(val) {
        None => {
            st.requested_caps[0] = 0xFFFF_FFFF;
            st.requested_caps[1] = 0xFFFF_FFFF;
        }
        Some(cap) if cap < 32 => st.requested_caps[0] |= cap_to_mask_0(c_ulong::from(cap)),
        Some(cap) => st.requested_caps[1] |= cap_to_mask_1(c_ulong::from(cap)),
    }
}

fn apply_cap_drop(st: &mut State, val: &CStr) {
    st.opt_cap_add_or_drop_used = true;
    match cap_number(val) {
        None => {
            st.requested_caps[0] = 0;
            st.requested_caps[1] = 0;
        }
        Some(cap) if cap < 32 => st.requested_caps[0] &= !cap_to_mask_0(c_ulong::from(cap)),
        Some(cap) => st.requested_caps[1] &= !cap_to_mask_1(c_ulong::from(cap)),
    }
}

// One matched option occurrence, positioned by its clap value index so the
// whole set can be replayed in exact left-to-right order.
struct OptEvent {
    pub(super) idx: usize,
    pub(super) name: &'static str,
    vals: Vec<CString>,
}

// Walk the matched options in index order, rebuilding State.ops / flags exactly
// as the C parser did (including the modifier/overlay-src adjacency checks that
// ran after each option), and return the collected command as an owned vector.
fn apply_matches(st: &mut State, m: &clap::ArgMatches) -> Vec<CString> {
    let mut events: Vec<OptEvent> = Vec::new();

    for o in OPTS {
        if o.arity == 0 {
            // A flag carries no values. `indices_of` reports a (bogus) index even
            // for absent Count flags, so presence must be tested via the count.
            // clap also collapses repeated occurrences of the same flag to a
            // single index; since every flag's effect is idempotent this only
            // affects the (untested) adjacency diagnostics.
            if m.get_count(o.name) == 0 {
                continue;
            }
            let idxs: Vec<usize> = m
                .indices_of(o.name)
                .map(std::iter::Iterator::collect)
                .unwrap_or_default();
            for &ix in &idxs {
                events.push(OptEvent {
                    idx: ix,
                    name: o.name,
                    vals: Vec::new(),
                });
            }
        } else {
            let Some(vals_iter) = m.get_many::<std::ffi::OsString>(o.name) else {
                continue;
            };
            let vals: Vec<CString> = vals_iter
                .map(|v| CString::new(v.as_bytes()).unwrap())
                .collect();
            let idxs: Vec<usize> = m
                .indices_of(o.name)
                .map(std::iter::Iterator::collect)
                .unwrap_or_default();
            let a = o.value_count();
            for (k, chunk) in vals.chunks(a).enumerate() {
                events.push(OptEvent {
                    idx: idxs[k * a],
                    name: o.name,
                    vals: chunk.to_vec(),
                });
            }
        }
    }

    events.sort_by_key(|e| e.idx);

    let mut pending_overlay_src: Vec<PathBuf> = Vec::new();

    for ev in &events {
        process_option(st, ev.name, &ev.vals, &mut pending_overlay_src);

        // If --perms was set but the current action didn't consume it, --perms
        // wasn't suitable for this action.
        let is_modifier = ev.name == "perms" || ev.name == "size";
        if !is_modifier && st.next_perms.is_some() {
            die("--perms must be followed by an option that creates a file");
        }

        // Similarly for --size.
        if !is_modifier && st.next_size_arg != 0 {
            die("--size must be followed by --tmpfs");
        }

        // Similarly for --overlay-src.
        if ev.name != "overlay-src" && st.next_overlay_src_count > 0 {
            die("--overlay-src must be followed by another --overlay-src or one of --overlay, --tmp-overlay, or --ro-overlay");
        }
    }

    // Collect the trailing COMMAND [ARGS...].
    let mut cmd: Vec<CString> = Vec::new();
    if let Some(vals) = m.get_many::<std::ffi::OsString>(COMMAND_ID) {
        for v in vals {
            cmd.push(CString::new(v.as_bytes()).unwrap());
        }
    }
    cmd
}

// Translate a clap parse failure into the C parser's diagnostics. Unknown
// options and too-few-values are already rejected by expand_args, so in
// practice this only guards against unexpected clap errors.
fn die_from_clap_error(e: &clap::Error) -> ! {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    if e.kind() == ErrorKind::UnknownArgument {
        if let Some(ContextValue::String(s)) = e.get(ContextKind::InvalidArg) {
            die(&format!("Unknown option {s}"));
        }
    }

    die(&e.to_string());
}

// Returns the trailing COMMAND [ARGS...], which the C code left behind in
// *argvp / *argcp.
// Split a `--name:opt,opt` suffix off the option name, so clap sees a plain
// `--name` whose first value is the modifier list.
//
// The suffix rides on the option name rather than on a value, which is what
// makes it safe: option names are a closed vocabulary, while a value may be any
// path, and a path may contain any byte but NUL. Nothing here ever looks for a
// separator inside a path, so no path needs quoting or escaping -- by the
// caller, by a script, or by whatever wrote an --args stream.
//
// An option that accepts modifiers always ends up carrying the list, so a bare
// `--name` gains an empty one. That keeps its arity fixed, which is what lets
// clap group the values that follow.
//
// The walk has to know each option's arity, because a *value* may look exactly
// like an option: `--setenv X --bind:ro` sets X to the literal string
// "--bind:ro", and rewriting it there would corrupt it.
fn split_modifier_suffixes(flat: &[CString]) -> Vec<CString> {
    let mut out: Vec<CString> = Vec::with_capacity(flat.len());
    let mut i = 0;

    while i < flat.len() {
        let tok = flat[i].to_bytes();

        // `--` ends the options, and the first bare token is the command; from
        // either point on, every remaining token belongs to the child.
        if tok == b"--" || !tok.starts_with(b"--") {
            out.extend_from_slice(&flat[i..]);
            return out;
        }

        let body = &tok[2..];
        let stem = option_stem(body);
        let suffix = (stem.len() < body.len()).then(|| &body[stem.len() + 1..]);

        let Some(spec) = OPTS.iter().find(|o| o.name.as_bytes() == stem) else {
            // Unknown: pass it through for clap to report, and carry on rather
            // than guessing how many values it would have taken.
            out.push(flat[i].clone());
            i += 1;
            continue;
        };

        if spec.modifiers.is_empty() {
            if suffix.is_some() {
                die(&format!("--{} does not take :modifiers", spec.name));
            }
            out.push(flat[i].clone());
        } else {
            let suffix = suffix.unwrap_or(b"");
            check_modifiers(spec, suffix);
            out.push(CString::new(format!("--{}", spec.name)).expect("option names are NUL-free"));
            out.push(CString::new(suffix).expect("an argv element cannot contain a NUL"));
        }

        // Copy this option's values through untouched: they may be paths, and a
        // path is never inspected here.
        i += 1;
        let values = usize::from(spec.arity).min(flat.len() - i);
        out.extend_from_slice(&flat[i..i + values]);
        i += values;
    }

    out
}

// Reject a modifier the option does not define, naming the ones it does. An
// empty list is valid and means the plain form of the option.
fn check_modifiers(spec: &OptSpec, suffix: &[u8]) {
    if suffix.is_empty() {
        return;
    }
    for m in suffix.split(|&b| b == b',') {
        let m = String::from_utf8_lossy(m);
        if !spec.modifiers.contains(&m.as_ref()) {
            die(&format!(
                "--{}: unknown modifier {:?}; valid modifiers are {}",
                spec.name,
                m,
                spec.modifiers.join(", ")
            ));
        }
    }
}

pub(super) fn parse_args(st: &mut State, args: &[CString]) -> Vec<CString> {
    // Pre-pass: splice in any --args FD streams (the one construct clap cannot
    // model) to obtain a single flat token stream.
    let mut total_parsed_argc = args.len();
    let mut flat: Vec<CString> = Vec::new();
    expand_args(st, args, false, &mut total_parsed_argc, &mut flat);

    // Second pre-pass: lift `--name:opt,opt` suffixes into values. It runs
    // after --args expansion so an option that arrived over the fd is treated
    // exactly like one typed on the command line.
    let flat = split_modifier_suffixes(&flat);

    // Hand the flat stream to clap for option definitions, value grouping,
    // `--`/command handling, and validation.
    let os_args: Vec<std::ffi::OsString> = flat
        .iter()
        .map(|c| std::ffi::OsStr::from_bytes(c.to_bytes()).to_owned())
        .collect();

    let matches = match build_command().try_get_matches_from(&os_args) {
        Ok(m) => m,
        Err(e) => die_from_clap_error(&e),
    };

    // Replay the matched options in order, then the trailing check the C parser
    // ran once parsing finished.
    let cmd = apply_matches(st, &matches);

    if st.next_overlay_src_count > 0 {
        die("--overlay-src must be followed by another --overlay-src or one of --overlay, --tmp-overlay, or --ro-overlay");
    }

    cmd
}

#[cfg(test)]
mod modifier_tests {
    use super::*;

    fn toks(v: &[&str]) -> Vec<CString> {
        v.iter().map(|s| CString::new(*s).unwrap()).collect()
    }

    fn strs(v: &[CString]) -> Vec<String> {
        v.iter().map(|c| c.to_string_lossy().into_owned()).collect()
    }

    /// A suffix becomes a leading value, and a bare occurrence gets an empty
    /// one, so every occurrence of the option is the same width.
    #[test]
    fn suffix_becomes_a_leading_value() {
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&[
                "--bind:ro,try",
                "/a",
                "/b"
            ]))),
            ["--bind", "ro,try", "/a", "/b"]
        );
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&["--bind", "/a", "/b"]))),
            ["--bind", "", "/a", "/b"]
        );
    }

    /// The reason the suffix rides on the option name: a *value* may be any
    /// path, and a path may look exactly like an option. Rewriting one would
    /// silently corrupt it.
    #[test]
    fn values_that_look_like_options_are_untouched() {
        // --setenv takes two values; neither is an option however it is spelt.
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&[
                "--setenv",
                "X",
                "--bind:ro",
                "--bind",
                "/a",
                "/b"
            ]))),
            ["--setenv", "X", "--bind:ro", "--bind", "", "/a", "/b"]
        );

        // A path that is literally an option name, as a bind source.
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&[
                "--bind:ro",
                "--bind:dev",
                "/b"
            ]))),
            ["--bind", "ro", "--bind:dev", "/b"]
        );
    }

    /// Everything after `--`, and everything from the command onwards, belongs
    /// to the child and is never rewritten.
    #[test]
    fn the_command_is_never_rewritten() {
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&[
                "--bind:ro",
                "/a",
                "/b",
                "--",
                "prog",
                "--bind:dev"
            ]))),
            ["--bind", "ro", "/a", "/b", "--", "prog", "--bind:dev"]
        );
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&[
                "--bind:ro",
                "/a",
                "/b",
                "prog",
                "--bind:dev"
            ]))),
            ["--bind", "ro", "/a", "/b", "prog", "--bind:dev"]
        );
    }

    /// Every combination parses, including the four the old separately-named
    /// options had no spelling for.
    #[test]
    fn every_combination_parses() {
        let m = |s: &str| BindMods::parse(&CString::new(s).unwrap());

        assert_eq!(m(""), BindMods::empty());
        assert_eq!(m("ro"), BindMods::RO);
        assert_eq!(m("dev"), BindMods::DEV);
        assert_eq!(m("try"), BindMods::TRY);
        assert_eq!(m("fd"), BindMods::FD);

        // Previously unspellable: a device-capable bind from a descriptor, and
        // a tolerant one.
        assert_eq!(m("dev,fd"), BindMods::DEV | BindMods::FD);
        assert_eq!(m("fd,try"), BindMods::FD | BindMods::TRY);

        // Order is not significant.
        assert_eq!(m("ro,try"), m("try,ro"));
    }
}

#[cfg(test)]
mod narrowing_tests {
    use super::*;

    /// The C assigned strtol's `long` into an `int` and then tested for
    /// negativity, so anything at or above 2^32 wrapped past the test — most
    /// visibly `--uid 4294967296`, which became uid 0 instead of an error.
    /// (Upstream bubblewrap still behaves that way.)
    #[test]
    fn out_of_range_values_do_not_wrap() {
        // In range, boundaries included.
        assert_eq!(narrow_to_i32(0), Some(0));
        assert_eq!(narrow_to_i32(1000), Some(1000));
        assert_eq!(narrow_to_i32(i64::from(i32::MAX)), Some(i32::MAX));

        // Negative: rejected before, rejected now.
        assert_eq!(narrow_to_i32(-1), None);

        // Just past i32: wraps negative, so the `< 0` test already caught
        // this one — it must keep erroring.
        assert_eq!(narrow_to_i32(i64::from(i32::MAX) + 1), None);

        // The wrapping cases. 2^32 landed on 0 and sailed through.
        assert_eq!(narrow_to_i32(4_294_967_296), None);
        assert_eq!(narrow_to_i32(4_294_967_297), None);
        assert_eq!(narrow_to_i32(8_589_934_592), None);
        assert_eq!(narrow_to_i32(i64::MAX), None);
    }
}
