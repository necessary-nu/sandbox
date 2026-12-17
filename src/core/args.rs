// The command line: usage/version output, the C-compatible `strtol`/`strtoul`
// helpers, the option table, and the `clap` front end — the `--args` expansion
// pre-pass and the in-order replay of matched options into `State`.

use crate::error::{Error, Result};
use crate::utils;
use utils::{load_file_data, warn};

use std::ffi::{OsStr, OsString, c_ulong};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::process;

use super::caps::{cap_from_name, cap_name_is_all, cap_to_mask_0, cap_to_mask_1};
use super::seccomp::{seccomp_program_add, seccomp_program_new};
use super::state::SetupOpType::{
    BindMount, Chmod, DevBindMount, MakeBindFile, MakeDir, MakeFile, MakeRoBindFile, MakeSymlink,
    MountDev, MountMqueue, MountProc, MountTmpfs, OverlayMount, OverlaySrc, RemountRoNoRecursive,
    RoBindMount, RoOverlayMount, SetHostname, TmpOverlayMount,
};
use super::state::{SetupOpFlags, State, lock_file_new, setup_op_new};
use super::{EXIT_SUCCESS, MAX_TMPFS_BYTES, PACKAGE_STRING};
use crate::seccomp_profile::Profile;

// ---------------------------------------------------------------------------
// usage
// ---------------------------------------------------------------------------
// One entry per line of the option list. A single string literal cannot
// carry this: a `\`-continuation strips the next line's leading whitespace,
// which silently flattened every continuation line to column zero.
const USAGE_BODY: &[&str] = &[
    "    --help                       Print this help",
    "    --version                    Print version",
    "    --completions SHELL          Print a completion script for SHELL (bash, zsh, fish,",
    "                                 elvish or powershell) and exit",
    "    --args FD                    Parse NUL-separated args from FD",
    "    --config FILE                Read a sandbox description from a TOML file",
    "    --argv0 VALUE                Set argv[0] to the value VALUE before running the program",
    "    --level-prefix               Prepend e.g. <3> to diagnostic messages",
    "    --verbose, -v                Report more; repeat for more still. Steps up from",
    "                                 the default of warnings and errors",
    "    --quiet, -q                  Report less; repeat to silence entirely",
    "    --unshare[:try] LIST         Create new namespaces. LIST is a comma-separated list of",
    "                                 user, ipc, pid, net, uts, cgroup -- or all for every one",
    "                                 of them. Prefix a name with ^ to exclude it, e.g.",
    "                                 --unshare all,^net keeps the network namespace.",
    "                                 :try continues without the namespace if the kernel",
    "                                 refuses it; only user and cgroup can fail that way.",
    "    --userns FD                  Use this user namespace (cannot combine with --unshare user)",
    "    --userns:after-setup FD      Switch to this user namespace once setup has finished;",
    "                                 only useful alongside --userns",
    "    --disable-userns             Disable further use of user namespaces inside sandbox",
    "    --assert-userns-disabled     Fail unless further use of user namespace inside sandbox is disabled",
    "    --pidns FD                   Use this pid namespace (as parent namespace if using --unshare pid)",
    "    --uid UID                    Custom uid in the sandbox (requires --unshare user or --userns)",
    "    --gid GID                    Custom gid in the sandbox (requires --unshare user or --userns)",
    "    --hostname NAME              Custom hostname in the sandbox (requires --unshare uts)",
    "    --chdir DIR                  Change directory to DIR",
    "    --umask OCTAL                Set the initial umask of the sandboxed command (0000..=0777)",
    "    --clearenv                   Unset all environment variables",
    "    --setenv VAR VALUE           Set an environment variable",
    "    --unsetenv VAR               Unset an environment variable",
    "    --lock-file DEST             Take a lock on DEST while sandbox is running",
    "    --sync-fd FD                 Keep this fd open while sandbox is running (repeatable)",
    "    --bind SRC:DEST[:OPTS]       Bind mount the host path SRC on DEST. OPTS is a comma-",
    "                                 separated list of:",
    "                                   ro    mount read-only",
    "                                   dev   allow device access (cannot combine with ro)",
    "                                   try   ignore a non-existent SRC",
    "                                   fd    SRC is an open directory or path fd, not a path",
    "                                 e.g. --bind /etc:/etc:ro,try  or  --bind 3:/data:fd",
    "                                 A path containing ':' cannot be written here.",
    "    --remount-ro DEST            Remount DEST as readonly; does not recursively remount",
    "    --overlay OPTIONS DEST       Mount an overlayfs on DEST, as `mount -t overlay -o`",
    "                                 takes it. OPTIONS is a comma-separated list of:",
    "                                   lowerdir=A:B    the read-only layers, first is topmost",
    "                                   upperdir=DIR    where writes go (needs workdir=)",
    "                                   workdir=DIR     empty scratch dir, same filesystem",
    "                                   tmpdir=         writes go to a dir the sandbox makes",
    "                                                   itself, and are discarded on exit",
    "                                 With no upperdir= or tmpdir= the mount is read-only,",
    "                                 which the kernel requires two lowerdir layers for.",
    "                                 e.g. --overlay lowerdir=/a:/b /merged",
    "    --exec-label LABEL           Exec label for the sandbox (requires SELinux)",
    "    --file-label LABEL           File label for temporary sandbox content (requires SELinux)",
    "    --proc DEST                  Mount new procfs on DEST",
    "    --dev DEST                   Mount new dev on DEST",
    "    --tmpfs DEST[:OPTS]          Mount new tmpfs on DEST; OPTS may set perms=OCTAL, size=BYTES",
    "    --mqueue DEST                Mount new mqueue on DEST",
    "    --dir DEST[:OPTS]            Create dir at DEST; OPTS may set perms=OCTAL",
    "    --file FD:DEST[:OPTS]        Copy from FD to destination DEST; OPTS may set perms=OCTAL",
    "    --bind-data FD:DEST[:OPTS]   Copy from FD to a file bind-mounted on DEST; OPTS may",
    "                                 include ro and perms=OCTAL",
    "    --symlink TARGET:LINK        Create a symlink at LINK pointing at TARGET",
    "    --seccomp FD                 Load and use seccomp rules from FD (repeatable)",
    "    --seccomp-profile NAME       Install a built-in seccomp profile (repeatable)",
    "    --limit SPEC                 Set resource limits, e.g. nproc=64,as=2G (repeatable)",
    "    --apparmor-profile NAME      Transition the command into an AppArmor profile",
    "    --landlock SPEC              Grant Landlock rights, e.g. /usr:read:exec (repeatable)",
    "    --landlock-tcp SPEC          Grant TCP rights by port, e.g. 443:connect (repeatable)",
    "    --block-fd FD                Block on FD until some data to read is available",
    "    --userns-block-fd FD         Block on FD until the user namespace is ready",
    "    --status-fd FD               Write container status to FD as JSON Lines: one document",
    "                                 when the sandbox starts, one when it exits",
    "    --log-exec FD                Write one JSON Lines record to FD per program executed",
    "    --close-fds                  Close descriptors the caller left open, before exec",
    "    --new-session                Create a new terminal session",
    "    --die-with-parent            Kills with SIGKILL child process (COMMAND) when sandbox or its parent dies.",
    "    --as-pid-1                   Do not install a reaper process with PID=1",
    "    --cap-add CAP                Add cap CAP when running as privileged user",
    "    --cap-drop CAP               Drop cap CAP when running as privileged user",
    "    --chmod MODE:PATH            Change permissions of PATH (must already exist)",
    "    --not-a-security-boundary    Do not fail hard when some sandbox setup steps fail;",
    "                                 use only when the sandbox is not a security boundary",
];

pub(super) fn usage(st: &State, ecode: i32, use_stdout: bool) -> ! {
    let a0 = match &st.argv0 {
        None => "sandbox".to_string(),
        Some(argv0) => argv0.display().to_string(),
    };

    let header = format!("usage: {a0} [OPTIONS...] [--] COMMAND [ARGS...]\n\n");
    let mut body = String::new();
    for line in USAGE_BODY {
        body.push_str(line);
        body.push('\n');
    }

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
        if negative { i64::MIN } else { i64::MAX }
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

// A numeric option value. Taken as bytes because that is what an argument is:
// there is no reason to require valid UTF-8, and no reason to require a NUL
// terminator either -- the parse simply fails on any byte that is not a digit.
fn strtol_full(s: &OsStr, base: u32) -> (i64, bool) {
    let bytes = s.as_bytes();
    let (v, consumed) = c_strtol(bytes, base);
    let valid = !bytes.is_empty() && consumed == bytes.len();
    (v, valid)
}

// As strtol_full(), for the unsigned parsers: (value, fully consumed, ERANGE).
fn strtoul_full(s: &OsStr, base: u32) -> (u64, bool, bool) {
    let bytes = s.as_bytes();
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

// The options field of the other specifications. A name ending in `=` takes a
// value.
const TMPFS_OPTIONS: &[&str] = &["perms=", "size="];
const PERMS_ONLY: &[&str] = &["perms="];
const BIND_DATA_OPTIONS: &[&str] = &["ro", "perms="];

// A `SRC:DEST[:OPTS]` specification, in the shape docker's -v popularised.
//
// The colon separates operands *inside one argument*, which means a path
// containing a colon cannot be written here. That is a deliberate trade: the
// syntax is the most widely recognised way to spell a mount, and paths with
// colons in them are rare enough that requiring the fields to be unambiguous is
// the better bargain. Most such paths produce the wrong number of fields and
// are rejected below with a message that says why; a path whose colons happen
// to land on field boundaries is genuinely ambiguous and would be read wrongly,
// which is the residual cost.
struct Spec<'a> {
    /// The `:`-separated fields, in order.
    fields: Vec<&'a [u8]>,
    /// The option this came from, for diagnostics.
    option: &'static str,
    /// The shape to quote when the fields do not fit.
    shape: &'static str,
}

impl<'a> Spec<'a> {
    /// Split a value into fields, requiring between `min` and `max` of them.
    fn split(
        val: &'a OsStr,
        option: &'static str,
        shape: &'static str,
        min: usize,
        max: usize,
    ) -> Result<Spec<'a>> {
        let fields: Vec<&[u8]> = val.as_bytes().split(|&b| b == b':').collect();

        if fields.len() < min || fields.len() > max {
            return Err(Error::new(format!(
                "--{option}: expected {shape}, got {} colon-separated field(s) in {:?}. \
                 A path containing ':' cannot be written here.",
                fields.len(),
                val.to_string_lossy()
            )));
        }
        Ok(Spec {
            fields,
            option,
            shape,
        })
    }

    /// A field that must name something, i.e. must not be empty.
    fn required(&self, i: usize, what: &str) -> Result<&'a OsStr> {
        let field = self.fields.get(i).copied().unwrap_or_default();
        if field.is_empty() {
            return Err(Error::new(format!(
                "--{}: the {what} is empty; expected {}",
                self.option, self.shape
            )));
        }
        Ok(OsStr::from_bytes(field))
    }

    /// The trailing options field, checked against the names this option
    /// accepts. Empty when it was not given.
    fn opts(&self, i: usize, vocab: &[&str]) -> Result<Mods<'a>> {
        let field = self.fields.get(i).copied().unwrap_or_default();
        check_vocab(field, vocab, self.option, "option")?;
        Ok(Mods(OsStr::from_bytes(field)))
    }
}

const OPTS: &[OptSpec] = &[
    // Flags (arity 0).
    OptSpec {
        name: "level-prefix",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "verbose",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "quiet",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "unshare",
        arity: 1,
        short_err: "--unshare takes a namespace list",
        modifiers: &["try"],
    },
    OptSpec {
        name: "disable-userns",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "assert-userns-disabled",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "clearenv",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "close-fds",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "new-session",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "die-with-parent",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "as-pid-1",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    OptSpec {
        name: "not-a-security-boundary",
        arity: 0,
        short_err: "",
        modifiers: &[],
    },
    // Single-value options.
    OptSpec {
        name: "argv0",
        arity: 1,
        short_err: "--argv0 takes one argument",
        modifiers: &[],
    },
    OptSpec {
        name: "chdir",
        arity: 1,
        short_err: "--chdir takes one argument",
        modifiers: &[],
    },
    OptSpec {
        name: "umask",
        arity: 1,
        short_err: "--umask takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "remount-ro",
        arity: 1,
        short_err: "--remount-ro takes one argument",
        modifiers: &[],
    },
    OptSpec {
        name: "proc",
        arity: 1,
        short_err: "--proc takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "exec-label",
        arity: 1,
        short_err: "--exec-label takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "file-label",
        arity: 1,
        short_err: "--file-label takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "dev",
        arity: 1,
        short_err: "--dev takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "tmpfs",
        arity: 1,
        short_err: "--tmpfs takes a DEST[:OPTS] specification",
        modifiers: &[],
    },
    OptSpec {
        name: "mqueue",
        arity: 1,
        short_err: "--mqueue takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "dir",
        arity: 1,
        short_err: "--dir takes a DEST[:OPTS] specification",
        modifiers: &[],
    },
    OptSpec {
        name: "lock-file",
        arity: 1,
        short_err: "--lock-file takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "sync-fd",
        arity: 1,
        short_err: "--sync-fd takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "block-fd",
        arity: 1,
        short_err: "--block-fd takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "userns-block-fd",
        arity: 1,
        short_err: "--userns-block-fd takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "status-fd",
        arity: 1,
        short_err: "--status-fd takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "log-exec",
        arity: 1,
        short_err: "--log-exec takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "seccomp",
        arity: 1,
        short_err: "--seccomp takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "apparmor-profile",
        arity: 1,
        short_err: "--apparmor-profile takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "landlock",
        arity: 1,
        short_err: "--landlock takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "landlock-tcp",
        arity: 1,
        short_err: "--landlock-tcp takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "limit",
        arity: 1,
        short_err: "--limit takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "seccomp-profile",
        arity: 1,
        short_err: "--seccomp-profile takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "userns",
        arity: 1,
        short_err: "--userns takes an argument",
        modifiers: &["after-setup"],
    },
    OptSpec {
        name: "pidns",
        arity: 1,
        short_err: "--pidns takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "unsetenv",
        arity: 1,
        short_err: "--unsetenv takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "uid",
        arity: 1,
        short_err: "--uid takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "gid",
        arity: 1,
        short_err: "--gid takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "hostname",
        arity: 1,
        short_err: "--hostname takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "cap-add",
        arity: 1,
        short_err: "--cap-add takes an argument",
        modifiers: &[],
    },
    OptSpec {
        name: "cap-drop",
        arity: 1,
        short_err: "--cap-drop takes an argument",
        modifiers: &[],
    },
    // Two-value options.
    OptSpec {
        name: "bind",
        arity: 1,
        short_err: "--bind takes a SRC:DEST[:OPTS] specification",
        modifiers: &[],
    },
    OptSpec {
        name: "file",
        arity: 1,
        short_err: "--file takes an FD:DEST[:OPTS] specification",
        modifiers: &[],
    },
    OptSpec {
        name: "bind-data",
        arity: 1,
        short_err: "--bind-data takes an FD:DEST[:OPTS] specification",
        modifiers: &[],
    },
    OptSpec {
        name: "symlink",
        arity: 1,
        short_err: "--symlink takes a TARGET:LINK specification",
        modifiers: &[],
    },
    OptSpec {
        name: "setenv",
        arity: 2,
        short_err: "--setenv takes two arguments",
        modifiers: &[],
    },
    OptSpec {
        name: "chmod",
        arity: 1,
        short_err: "--chmod takes a MODE:PATH specification",
        modifiers: &[],
    },
    // Three-value options.
    OptSpec {
        name: "overlay",
        arity: 2,
        short_err: "--overlay takes OPTIONS and a destination",
        modifiers: &[],
    },
];

// The identifier clap uses for the trailing COMMAND [ARGS...] positional.
const COMMAND_ID: &str = "__command__";

fn opt_spec(name: &OsStr) -> Option<&'static OptSpec> {
    let bytes = name.as_bytes();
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
                .value_parser(clap::value_parser!(OsString))
        };
        cmd = cmd.arg(arg);
    }

    cmd.arg(
        clap::Arg::new(COMMAND_ID)
            .num_args(0..)
            .trailing_var_arg(true)
            .value_parser(clap::value_parser!(OsString)),
    )
}

// Parse an fd argument exactly like the C parser (base-10, fully consumed,
// non-negative), dying with the same diagnostic otherwise.
fn parse_fd_arg(c: &OsStr) -> Result<RawFd> {
    let (v, ok) = strtol_full(c, 10);
    let fd = narrow_to_i32(v).unwrap_or(-1);
    if !ok || fd < 0 {
        return Err(Error::new(format!("Invalid fd: {}", c.to_string_lossy())));
    }
    Ok(fd)
}

// Take over a descriptor named by number on the command line, so that it is
// closed when the option that consumes it is done with it (a bind with `fd`,
// --file,
// --bind-data, --ro-bind-data, --add-seccomp-fd). The options whose fds have to
// outlive us -- the ones the sandboxed process inherits across the exec, such
// as --sync-fd, --info-fd or --block-fd -- keep their bare `RawFd` instead.
fn take_fd_arg(st: &mut State, fd: RawFd) -> Result<OwnedFd> {
    // A number may only be consumed once. Taking it twice builds two `OwnedFd`
    // values over one descriptor, which is unsound however it happens to
    // behave: whichever drops first closes it, and the other is left owning a
    // number that either fails or -- worse, once the runtime has reused it --
    // succeeds against something unrelated.
    //
    // [spec:sandbox:req:fd.consumed-once]
    if !st.consumed_fds.insert(fd) {
        return Err(Error::new(format!(
            "fd {fd} is given to more than one option that consumes it; each \
             such option closes the descriptor when it is done, so a number \
             can only be handed over once",
        )));
    }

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
        return Err(Error::new(format!("Invalid fd: {fd}")));
    }

    // SAFETY: the caller passed this descriptor for the option to consume,
    // it is open (just checked), and nothing else in this process refers to it
    // afterwards. This mirrors the C code, which likewise closed it once the
    // option was done with it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

// Expansion pre-pass: walk the raw argv left-to-right (arity-aware, mirroring
// the C recursion) and splice in NUL-separated arguments read from any `--args
// FD`, producing one flat token stream that is then handed to clap. This is the
// one construct clap cannot model, so it stays sequential. `--help`/`--version`
// are honoured here (in order), unknown options and too-few-values are rejected
// here with the C parser's exact diagnostics, and the command boundary (`--` or
// the first bare word) is where the remaining tokens are copied verbatim.

// "Unknown option --foo", plus the closest real option name when there is an
// obviously intended one. A typo in a sandbox's arguments is worth catching
// early: the difference between --unshare and a misspelling of it is the
// difference between a sandbox and no sandbox.
fn unknown_option_message(given: &OsStr) -> String {
    let given = given.to_string_lossy();
    let stem = given.trim_start_matches('-');
    // Compare against the stem, so --unshare:nonsense is measured as "unshare".
    let stem = stem.split(':').next().unwrap_or(stem);

    let best = OPTS
        .iter()
        .map(|o| (edit_distance(stem, o.name), o.name))
        // A third of the name may differ before the guess stops being useful.
        .filter(|&(d, name)| d * 3 <= name.len().max(stem.len()))
        .min_by_key(|&(d, _)| d);

    match best {
        Some((_, name)) => format!("Unknown option {given} (did you mean --{name}?)"),
        None => format!("Unknown option {given}"),
    }
}

// Levenshtein distance, two rows at a time. The inputs are option names, so
// they are short and this is not worth doing more cleverly.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];

    for (i, ca) in a.chars().enumerate() {
        cur[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let substitute = prev[j] + usize::from(ca != cb);
            cur[j + 1] = substitute.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

// Emit a completion script for `shell` on stdout and exit.
//
// Handled here rather than through the option table because it produces output
// and stops, like --help and --version: there is no sandbox to build.
//
// The script completes option names. It cannot complete a `:modifier` suffix,
// since clap is only told the stem -- the suffixes are lifted out before it
// sees them -- so `--unshare:` completes as far as `--unshare` and no further.
fn print_completions_and_exit(shell: &OsStr) -> Result<()> {
    use clap_complete::Shell;

    let name = shell.to_string_lossy();
    let Ok(shell) = name.parse::<Shell>() else {
        return Err(Error::new(format!(
            "--completions: unknown shell {name:?}; known shells are bash, elvish, fish, powershell, zsh"
        )));
    };

    let mut cmd = build_command().name("sandbox").no_binary_name(false);
    clap_complete::generate(shell, &mut cmd, "sandbox", &mut std::io::stdout());
    process::exit(0);
}

/// The arguments a configuration document stands for.
///
/// The document is turned into a `Config` and thence into the arguments the
/// parser reads, so nothing here interprets an option: this is the same vector
/// the caller could have typed.
//
// [spec:sandbox:req:config-file.splice]
fn config_file_args(path: &std::path::Path) -> Result<Vec<OsString>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::with_source(format!("Can't read {}", path.display()), e))?;

    let mut produced = crate::config::Document::parse(&text, path)?
        .into_config()?
        .to_args()?;

    // `to_args` ends with the `--` that separates options from a command. A
    // document has no command, and splicing that terminator in would end option
    // parsing wherever the --config happened to sit.
    if produced.last().is_some_and(|last| last == "--") {
        produced.pop();
    }

    Ok(produced)
}

// Flatten the token stream: an `--args FD` is replaced by the tokens read from
// that descriptor, in place, so an option is treated the same wherever it was
// written. `in_file` marks the recursive call, which exists only to reject a
// nested --args.
#[allow(
    clippy::similar_names,
    reason = "`argv`/`argc` are the C argument vector and its length, under the names the ported code uses throughout"
)]
fn expand_args(
    st: &mut State,
    argv: &[OsString],
    in_file: bool,
    total_parsed_argc: &mut usize,
    out: &mut Vec<OsString>,
) -> Result<()> {
    // I can't imagine a case where someone wants more than this.
    const MAX_ARGS: usize = 9000;

    if *total_parsed_argc > MAX_ARGS {
        return Err(Error::new(format!(
            "Exceeded maximum number of arguments {MAX_ARGS}"
        )));
    }

    let argc = argv.len();
    let mut i = 0usize;
    while i < argc {
        let a = argv[i].as_os_str();
        let remaining = argc - i;

        if a == "--help" || a == "-h" {
            usage(st, EXIT_SUCCESS, true);
        } else if a == "-v" || a == "-q" {
            // The only short options with a long twin. Rewritten here rather
            // than registered separately, so there is one spelling below this
            // point. They are not bundled: -vv is not -v -v, because bundling
            // would have to guess at every other short-looking token too.
            let long = if a == "-v" { "--verbose" } else { "--quiet" };
            out.push(OsString::from(long));
            i += 1;
        } else if a == "--version" || a == "-V" {
            print_version_and_exit();
        } else if a == "--completions" {
            if remaining < 2 {
                return Err(Error::new("--completions takes a shell name"));
            }
            print_completions_and_exit(&argv[i + 1])?;
        } else if a == "--args" {
            if in_file {
                return Err(Error::new("--args not supported in arguments file"));
            }

            if remaining < 2 {
                return Err(Error::new("--args takes an argument"));
            }

            let (the_fd_l, ok) = strtol_full(&argv[i + 1], 10);
            let the_fd = narrow_to_i32(the_fd_l).unwrap_or(-1);
            if !ok || the_fd < 0 {
                return Err(Error::new(format!(
                    "Invalid fd: {}",
                    argv[i + 1].to_string_lossy()
                )));
            }

            // The fd came from the command line and we take it over, exactly
            // as the C code did: reading it to EOF and closing it.
            let the_fd = take_fd_arg(st, the_fd)?;

            // st.opt_args_data owns the raw stream the arguments are cut from.
            let data = load_file_data(the_fd.as_fd())
                .map_err(|e| Error::with_source("Can't read --args data", e))?;
            // load_file_data always adds a nul terminator; `data_len` is the
            // byte count without it.
            let data_len = data.len() - 1;
            st.opt_args_data = data;
            drop(the_fd);

            // Cut the stream into NUL-separated arguments the way the C loop
            // did: a token runs to the next NUL, and a final unterminated
            // token is still an argument (the added terminator ends it), but a
            // trailing NUL does not start an empty one.
            let mut data_argv: Vec<OsString> = Vec::new();
            let data = &st.opt_args_data[..data_len];
            let mut p = 0usize;
            while p < data_len {
                *total_parsed_argc += 1;
                if *total_parsed_argc > MAX_ARGS {
                    return Err(Error::new(format!(
                        "Exceeded maximum number of arguments {MAX_ARGS}"
                    )));
                }
                let end = data[p..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(data_len, |k| p + k);
                data_argv.push(OsStr::from_bytes(&data[p..end]).to_owned());
                p = end + 1;
            }

            expand_args(st, &data_argv, true, total_parsed_argc, out)?;

            i += 2;
        } else if a == "--config" {
            if remaining < 2 {
                return Err(Error::new("--config takes an argument"));
            }

            // Spliced here, exactly as --args is, so a document and the options
            // around it compose in the order they are written and there is no
            // precedence model to invent.
            //
            // [spec:sandbox:req:config-file.splice]
            let produced = config_file_args(std::path::Path::new(&argv[i + 1]))?;

            *total_parsed_argc += produced.len();
            if *total_parsed_argc > MAX_ARGS {
                return Err(Error::new(format!(
                    "Exceeded maximum number of arguments {MAX_ARGS}"
                )));
            }

            expand_args(st, &produced, true, total_parsed_argc, out)?;

            i += 2;
        } else if a == "--" {
            // End of options: everything after `--` is the command (clap
            // strips the leading `--`). An arguments file's remainder is
            // spliced in at the point --args appeared, like every other token
            // it contributes. Upstream discarded it, so a command written into
            // an arguments file silently did nothing.
            out.extend_from_slice(&argv[i..]);
            return Ok(());
        } else if let Some(spec) = opt_spec(a) {
            // A known option: emit it together with its value tokens, grabbed by
            // count (verbatim, exactly like the C parser).
            if remaining - 1 < spec.arity as usize {
                return Err(Error::new(spec.short_err));
            }
            out.extend_from_slice(&argv[i..=i + spec.arity as usize]);
            i += 1 + spec.arity as usize;
        } else if a.as_bytes().first() == Some(&b'-') {
            return Err(Error::new(unknown_option_message(a)));
        } else {
            // A bare word: the command starts here, whether it came from the
            // command line or from an arguments file.
            out.extend_from_slice(&argv[i..]);
            return Ok(());
        }
    }

    Ok(())
}

// Apply one matched option occurrence, reproducing the side effects (and the
// exact ordering-sensitive diagnostics) of the corresponding branch of the C
// parser. `vals` holds the option's values as owned `OsString`s.
fn process_option(st: &mut State, name: &str, vals: &[OsString]) -> Result<()> {
    // Dispatch is split by category: each handler matches only the option names
    // it owns and reports whether it consumed the option. The categories are
    // disjoint, so the order of the probes below is immaterial.
    if try_flag_opt(st, name) {
        return Ok(());
    }
    if try_unshare_opt(st, name, vals)? {
        return Ok(());
    }
    if try_mount_opt(st, name, vals)? {
        return Ok(());
    }
    if try_fs_opt(st, name, vals)? {
        return Ok(());
    }
    if try_env_opt(name, vals) {
        return Ok(());
    }
    if try_fd_opt(st, name, vals)? {
        return Ok(());
    }
    if try_id_opt(st, name, vals)? {
        return Ok(());
    }

    unreachable!("unhandled option {name}")
}

// Valueless options that only flip a flag on State: the namespace/unshare
// switches plus the standalone behaviour toggles.
// The namespaces --unshare knows, and the State flag each one sets. `try`
// marks the two the kernel may refuse for reasons outside the caller's control
// (an unprivileged user namespace may be forbidden outright; cgroup namespaces
// predate some running kernels), which are the two that have a best-effort
// form.
const NAMESPACES: &[&str] = &["user", "ipc", "pid", "net", "uts", "cgroup"];

fn try_unshare_opt(st: &mut State, name: &str, vals: &[OsString]) -> Result<bool> {
    if name != "unshare" {
        return Ok(false);
    }

    let best_effort = Mods(&vals[0]).has("try");

    for entry in vals[1].as_bytes().split(|&b| b == b',') {
        // A leading ^ removes a namespace, so a broad selection can be narrowed
        // in one option: `--unshare all,^net` keeps the network namespace.
        let (remove, ns) = match entry.strip_prefix(b"^".as_slice()) {
            Some(rest) => (true, rest),
            None => (false, entry),
        };
        let ns = String::from_utf8_lossy(ns).into_owned();

        if ns == "all" {
            if remove {
                return Err(Error::new(
                    "--unshare: ^all is not meaningful; list what you want instead",
                ));
            }
            // The same set, with the same tolerance, that --unshare all meant.
            for ns in NAMESPACES {
                set_unshare(st, ns, true, ns == &"user" || ns == &"cgroup")?;
            }
            continue;
        }

        if !NAMESPACES.contains(&ns.as_str()) {
            return Err(Error::new(format!(
                "--unshare: unknown namespace {ns:?}; valid namespaces are {} (or all)",
                NAMESPACES.join(", ")
            )));
        }
        if remove && best_effort {
            return Err(Error::new(
                "--unshare: ^ and try cannot be combined for the same namespace",
            ));
        }
        set_unshare(st, &ns, !remove, best_effort)?;
    }

    Ok(true)
}

// Select or deselect one namespace. `best_effort` asks for the tolerant form,
// which only user and cgroup have: unsharing any of the others either works or
// is a failure worth reporting, and quietly continuing without one would leave
// a sandbox weaker than asked for.
fn set_unshare(st: &mut State, ns: &str, on: bool, best_effort: bool) -> Result<()> {
    if best_effort && !matches!(ns, "user" | "cgroup") {
        return Err(Error::new(format!(
            "--unshare: {ns} has no try form; only user and cgroup may fail for reasons outside your control"
        )));
    }
    match (ns, best_effort) {
        ("user", false) => st.opt_unshare_user = on,
        ("user", true) => st.opt_unshare_user_try = on,
        ("cgroup", false) => st.opt_unshare_cgroup = on,
        ("cgroup", true) => st.opt_unshare_cgroup_try = on,
        ("ipc", _) => st.opt_unshare_ipc = on,
        ("pid", _) => st.opt_unshare_pid = on,
        ("net", _) => st.opt_unshare_net = on,
        ("uts", _) => st.opt_unshare_uts = on,
        _ => unreachable!("unvalidated namespace {ns}"),
    }
    Ok(())
}

fn try_flag_opt(st: &mut State, name: &str) -> bool {
    match name {
        "level-prefix" => {
            st.diagnostics.level_prefix.enable();
        }
        // Each occurrence is a step, so -v -v is two. They take effect from the
        // next message onwards, like --level-prefix.
        "verbose" => st.diagnostics.verbosity.louder(),
        "quiet" => st.diagnostics.verbosity.quieter(),
        "disable-userns" => st.opt_disable_userns = true,
        "assert-userns-disabled" => st.opt_assert_userns_disabled = true,
        "close-fds" => st.opt_close_fds = true,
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
    // The options of a bind spec, as parsed from the `ro,dev,try,fd` field.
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
    /// The options field of a bind spec.
    ///
    /// `Spec::opts` has already checked the field against `BIND_MODIFIERS`, so
    /// anything arriving here is a name this option defines.
    fn parse(mods: Mods<'_>) -> BindMods {
        let mut out = BindMods::empty();
        for m in mods.entries() {
            out |= match m {
                b"ro" => BindMods::RO,
                b"dev" => BindMods::DEV,
                b"try" => BindMods::TRY,
                b"fd" => BindMods::FD,
                other => unreachable!("unvalidated bind option {other:?}"),
            };
        }
        out
    }

    // `dev` and `ro` name different mount types rather than composing, because
    // that is how the setup ops are shaped: a device-capable mount is writable
    // by construction. Asking for both is contradictory, so it is refused
    // rather than silently resolved one way.
    fn op_type(self) -> Result<super::state::SetupOpType> {
        match (self.contains(BindMods::RO), self.contains(BindMods::DEV)) {
            (true, true) => Err(Error::new("--bind: ro and dev cannot be combined")),
            (true, false) => Ok(RoBindMount),
            (false, true) => Ok(DevBindMount),
            (false, false) => Ok(BindMount),
        }
    }
}

fn try_mount_opt(st: &mut State, name: &str, vals: &[OsString]) -> Result<bool> {
    // An option value that names a path. The value was built by CString::new()
    // when the arguments were collected, so a path with an interior NUL has
    // already been rejected there, as in C.
    let path = |i: usize| -> PathBuf { PathBuf::from(&vals[i]) };

    match name {
        "remount-ro" => {
            let op = setup_op_new(st, RemountRoNoRecursive);
            st.ops[op].dest = Some(path(0));
        }
        "bind" => {
            let spec = Spec::split(&vals[0], "bind", "SRC:DEST[:OPTS]", 2, 3)?;
            let source = spec.required(0, "source")?;
            let dest = spec.required(1, "destination")?;
            let mods = BindMods::parse(spec.opts(2, BIND_MODIFIERS)?);

            let op = setup_op_new(st, mods.op_type()?);
            if mods.contains(BindMods::FD) {
                let src_fd = parse_fd_arg(source)?;
                // The op's source path names the descriptor by number, so the
                // fd has to stay open until the bind is done; the op owns it
                // until then.
                st.ops[op].source = Some(PathBuf::from(format!("/proc/self/fd/{src_fd}")));
                let taken = take_fd_arg(st, src_fd)?;
                st.ops[op].fd = Some(taken);
            } else {
                st.ops[op].source = Some(PathBuf::from(source));
            }
            st.ops[op].dest = Some(PathBuf::from(dest));
            if mods.contains(BindMods::TRY) {
                st.ops[op].flags = SetupOpFlags::ALLOW_NOTEXIST;
            }
        }
        "overlay" => {
            let spec = parse_overlay_options(&vals[0])?;

            let kind = if spec.upperdir.is_some() {
                OverlayMount
            } else if spec.throwaway {
                TmpOverlayMount
            } else {
                RoOverlayMount
            };
            let op = setup_op_new(st, kind);
            st.ops[op].dest = Some(PathBuf::from(&vals[1]));

            // A writable overlay carries its upper layer on the mount op and
            // its workdir on the first OverlaySrc that follows; the lower
            // layers are the OverlaySrc ops after that. setup_newroot reads
            // them back in exactly that order.
            if let Some(upperdir) = spec.upperdir {
                st.ops[op].source = Some(upperdir);
                let workdir_op = setup_op_new(st, OverlaySrc);
                st.ops[workdir_op].source = spec.workdir;
            }
            if kind == TmpOverlayMount {
                st.opt_tmp_overlay_count += 1;
            }

            // In the order given, which is the order the kernel takes them:
            // the first layer is the topmost.
            for lower in spec.lowerdirs {
                let src_op = setup_op_new(st, OverlaySrc);
                st.ops[src_op].source = Some(lower);
            }
        }
        "symlink" => {
            let spec = Spec::split(&vals[0], "symlink", "TARGET:LINK", 2, 2)?;
            let op = setup_op_new(st, MakeSymlink);
            st.ops[op].source = Some(PathBuf::from(spec.required(0, "target")?));
            st.ops[op].dest = Some(PathBuf::from(spec.required(1, "link")?));
        }
        "lock-file" => {
            lock_file_new(st, path(0));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

// Options that populate the sandbox filesystem (mounted kernel filesystems,
// created directories and files) plus the --perms/--size modifiers and --chmod
// that go with them.
fn try_fs_opt(st: &mut State, name: &str, vals: &[OsString]) -> Result<bool> {
    // An option value that names a path. The value was built by CString::new()
    // when the arguments were collected, so a path with an interior NUL has
    // already been rejected there, as in C.
    let path = |i: usize| -> PathBuf { PathBuf::from(&vals[i]) };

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
            let spec = Spec::split(&vals[0], "tmpfs", "DEST[:OPTS]", 1, 2)?;
            let mods = spec.opts(1, TMPFS_OPTIONS)?;

            let op = setup_op_new(st, MountTmpfs);
            st.ops[op].dest = Some(PathBuf::from(spec.required(0, "destination")?));
            // 0755 is the mode a tmpfs has had here since before it was
            // configurable.
            st.ops[op].perms = mods_perms("tmpfs", mods, 0o755)?;
            // Zero means "no size given", which yields the kernel default.
            st.ops[op].size = mods_size(mods)?;
        }
        "mqueue" => {
            let op = setup_op_new(st, MountMqueue);
            st.ops[op].dest = Some(path(0));
        }
        "dir" => {
            let spec = Spec::split(&vals[0], "dir", "DEST[:OPTS]", 1, 2)?;
            let mods = spec.opts(1, PERMS_ONLY)?;

            let op = setup_op_new(st, MakeDir);
            st.ops[op].dest = Some(PathBuf::from(spec.required(0, "destination")?));
            st.ops[op].perms = mods_perms("dir", mods, 0o755)?;
        }
        "file" => {
            let spec = Spec::split(&vals[0], "file", "FD:DEST[:OPTS]", 2, 3)?;
            let mods = spec.opts(2, PERMS_ONLY)?;
            let file_fd = parse_fd_arg(spec.required(0, "descriptor")?)?;

            let op = setup_op_new(st, MakeFile);
            let taken = take_fd_arg(st, file_fd)?;
            st.ops[op].fd = Some(taken);
            st.ops[op].dest = Some(PathBuf::from(spec.required(1, "destination")?));
            st.ops[op].perms = mods_perms("file", mods, 0o666)?;
        }
        "bind-data" => {
            let spec = Spec::split(&vals[0], "bind-data", "FD:DEST[:OPTS]", 2, 3)?;
            let mods = spec.opts(2, BIND_DATA_OPTIONS)?;
            let file_fd = parse_fd_arg(spec.required(0, "descriptor")?)?;

            // ro selects a different op, as it does for --bind.
            let kind = if mods.has("ro") {
                MakeRoBindFile
            } else {
                MakeBindFile
            };
            let op = setup_op_new(st, kind);
            let taken = take_fd_arg(st, file_fd)?;
            st.ops[op].fd = Some(taken);
            st.ops[op].dest = Some(PathBuf::from(spec.required(1, "destination")?));
            // mkstemp() gives 0600, which is what this has always created.
            st.ops[op].perms = mods_perms("bind-data", mods, 0o600)?;
        }
        "chmod" => {
            let spec = Spec::split(&vals[0], "chmod", "MODE:PATH", 2, 2)?;
            let (perms, ok, _) = strtoul_full(spec.required(0, "mode")?, 8);
            if !ok || perms > 0o7777 {
                return Err(Error::new("--chmod: MODE is octal and at most 07777"));
            }
            let op = setup_op_new(st, Chmod);
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.ops[op].perms = u32::try_from(perms).expect("bounded by 07777 above");
            st.ops[op].dest = Some(PathBuf::from(spec.required(1, "path")?));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

// --size: the tmpfs size modifier, with the C parser's validation.
// The overlay described by an option string, in overlayfs's own vocabulary.
//
// `--overlay OPTIONS DEST` mirrors `mount -t overlay -o OPTIONS DEST`, so the
// names are the kernel's: `lowerdir`, `upperdir`, `workdir`. That includes the
// variable-length layer list, which the kernel already spells with colons --
// `lowerdir=/a:/b:/c` -- so nothing had to be invented for it.
#[derive(Debug)]
struct OverlaySpec {
    /// The read-only layers, in the order the kernel takes them: first is the
    /// topmost.
    lowerdirs: Vec<PathBuf>,
    /// The writable layer, when one was named.
    upperdir: Option<PathBuf>,
    /// overlayfs's scratch directory, which must accompany `upperdir`.
    workdir: Option<PathBuf>,
    /// `tmpdir=` with nothing after it: writes go to a directory the sandbox
    /// makes on its own root, so they are discarded when it exits and nothing
    /// on the host is touched.
    throwaway: bool,
}

// Split on a separator the kernel treats as one, honouring `\` escapes.
//
// The kernel's option parser lets `\` escape the next byte, which is how a path
// containing `,` or `:` is written. Splitting has to respect that or such a
// path would be torn in half.
//
// Escapes are *preserved*, not resolved: the option string is split twice, on
// `,` and then on `:`, and a `\:` must still be an escape when the second split
// runs. Resolving it in the first pass would leave a bare `:` for the second to
// split on -- silently turning one layer into two, which is a wrong mount
// rather than an error. `unescape` is applied once, to each leaf value.
fn split_escaped(bytes: &[u8], sep: u8) -> Vec<Vec<u8>> {
    let mut out = vec![Vec::new()];
    let mut escaped = false;
    for &b in bytes {
        let part = out.last_mut().expect("always one part");
        if escaped {
            part.push(b);
            escaped = false;
        } else if b == b'\\' {
            part.push(b);
            escaped = true;
        } else if b == sep {
            out.push(Vec::new());
        } else {
            part.push(b);
        }
    }
    out
}

// Resolve `\X` to `X`, once the splitting is done.
//
// Returns an `OsString` because every caller is turning a leaf of the option
// string back into a path, and a path is bytes.
fn unescape(bytes: &[u8]) -> OsString {
    let mut out = Vec::with_capacity(bytes.len());
    let mut escaped = false;
    for &b in bytes {
        if !escaped && b == b'\\' {
            escaped = true;
        } else {
            out.push(b);
            escaped = false;
        }
    }
    OsString::from_vec(out)
}

// Parse `lowerdir=...,upperdir=...,workdir=...` into the overlay it describes.
fn parse_overlay_options(val: &OsStr) -> Result<OverlaySpec> {
    let mut spec = OverlaySpec {
        lowerdirs: Vec::new(),
        upperdir: None,
        workdir: None,
        throwaway: false,
    };
    let mut seen_lowerdir = false;

    for part in split_escaped(val.as_bytes(), b',') {
        if part.is_empty() {
            continue;
        }
        let Some(eq) = part.iter().position(|&b| b == b'=') else {
            return Err(Error::new(format!(
                "--overlay: {:?} is not a KEY=VALUE option; expected lowerdir=, upperdir=, workdir= or tmpdir=",
                String::from_utf8_lossy(&part)
            )));
        };
        let (key, value) = (&part[..eq], &part[eq + 1..]);
        let path = || PathBuf::from(unescape(value));

        match key {
            b"lowerdir" => {
                seen_lowerdir = true;
                for lower in split_escaped(value, b':') {
                    if lower.is_empty() {
                        return Err(Error::new(
                            "--overlay: lowerdir has an empty layer; layers are separated by ':'",
                        ));
                    }
                    spec.lowerdirs.push(PathBuf::from(unescape(&lower)));
                }
            }
            b"upperdir" => spec.upperdir = Some(path()),
            b"workdir" => spec.workdir = Some(path()),
            b"tmpdir" if value.is_empty() => spec.throwaway = true,
            b"tmpdir" => {
                return Err(Error::new(
                    "--overlay: tmpdir=DIR is not implemented yet; use tmpdir= for a throwaway \
                     overlay, or upperdir= with workdir=",
                ));
            }
            other => {
                return Err(Error::new(format!(
                    "--overlay: unknown option {:?}; valid options are lowerdir=, upperdir=, workdir=, tmpdir=",
                    String::from_utf8_lossy(other)
                )));
            }
        }
    }

    if !seen_lowerdir || spec.lowerdirs.is_empty() {
        return Err(Error::new("--overlay: lowerdir= is required"));
    }
    if spec.throwaway && (spec.upperdir.is_some() || spec.workdir.is_some()) {
        return Err(Error::new(
            "--overlay: tmpdir= makes its own writable layer, so it cannot be combined with \
             upperdir= or workdir=",
        ));
    }
    match (spec.upperdir.is_some(), spec.workdir.is_some()) {
        (true, false) => {
            return Err(Error::new(
                "--overlay: upperdir= needs workdir=, an empty directory on the same filesystem",
            ));
        }
        (false, true) => {
            return Err(Error::new(
                "--overlay: workdir= is only used with upperdir=",
            ));
        }
        _ => {}
    }
    // A read-only overlay has no writable layer, and the kernel requires two
    // lower layers before it will make one.
    if !spec.throwaway && spec.upperdir.is_none() && spec.lowerdirs.len() < 2 {
        return Err(Error::new(
            "--overlay: a read-only overlay needs at least two lowerdir layers; add upperdir= or \
             tmpdir= to make it writable",
        ));
    }
    Ok(spec)
}

// A tmpfs size from a `size=` modifier. Zero means none was given, which
// leaves the kernel default in place.
fn mods_size(mods: Mods<'_>) -> Result<usize> {
    let Some(val) = mods.value("size") else {
        return Ok(0);
    };
    let val = OsStr::from_bytes(val);

    // `overflow` stands in for the ERANGE the C code read out of errno.
    let (size, ok, overflow) = strtoul_full(val, 0);
    // isdigit: also guards against negative numbers or preceding spaces.
    if overflow || !val.as_bytes().first().is_some_and(u8::is_ascii_digit) || !ok || size == 0 {
        return Err(Error::new("--tmpfs: size takes a non-zero number of bytes"));
    }
    // The C held this in a size_t; a value too large for one is over the limit
    // anyway, so saturating leaves the accepted set unchanged.
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    if size > MAX_TMPFS_BYTES {
        return Err(Error::new(format!(
            "--tmpfs: size is limited to {MAX_TMPFS_BYTES}"
        )));
    }
    Ok(size)
}

// Options acting on the environment of the sandboxed process.
fn try_env_opt(name: &str, vals: &[OsString]) -> bool {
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

/// Options naming a descriptor the sandbox only *borrows*.
///
/// It reads or writes through the number and never closes it, so the caller
/// keeps ownership -- which is what separates these from the consuming options
/// in `try_fd_opt` below, where handing the same number to two of them is
/// refused. These are also the descriptors `--close-fds` leaves alone, for the
/// same reason: they exist precisely so that something survives into the
/// sandbox.
// [spec:sandbox:req:fd.multiple-sync-fd]
fn try_borrowed_fd_opt(st: &mut State, name: &str, vals: &[OsString]) -> Result<bool> {
    if name == "sync-fd" {
        st.opt_sync_fds.push(parse_fd_arg(&vals[0])?);
        return Ok(true);
    }

    let (slot, option) = match name {
        "block-fd" => (&mut st.opt_block_fd, "--block-fd"),
        "userns-block-fd" => (&mut st.opt_userns_block_fd, "--userns-block-fd"),
        "status-fd" => (&mut st.opt_status_fd, "--status-fd"),
        "log-exec" => (&mut st.opt_log_exec_fd, "--log-exec"),
        _ => return Ok(false),
    };

    if *slot != -1 {
        warn_only_last_option(option);
    }
    *slot = parse_fd_arg(&vals[0])?;
    Ok(true)
}

// Options whose argument is a file descriptor.
fn try_fd_opt(st: &mut State, name: &str, vals: &[OsString]) -> Result<bool> {
    if try_borrowed_fd_opt(st, name, vals)? {
        return Ok(true);
    }

    match name {
        "seccomp" => {
            // Repeatable: every program given is loaded, and the kernel applies
            // them in turn. seccomp_program_new() reads the fd to EOF and
            // closes it.
            let the_fd = take_fd_arg(st, parse_fd_arg(&vals[0])?)?;
            seccomp_program_new(st, the_fd);
        }
        "apparmor-profile" => {
            st.opt_apparmor_profile = Some(vals[0].clone());
        }
        "landlock" => {
            st.landlock_paths
                .push(crate::landlock::parse_path_spec(&vals[0])?);
        }
        "landlock-tcp" => {
            st.landlock_ports
                .push(crate::landlock::parse_port_spec(&vals[0])?);
        }
        "limit" => {
            // Repeatable, and later fields win over earlier ones only in the
            // sense that both are applied in order -- as with every other
            // operand option here, the command line is a sequence of
            // operations rather than a set of settings.
            let requests = crate::limits::parse(&vals[0])?;
            for request in &requests {
                // nproc names the one limit with two mechanisms behind it, so
                // it is remembered separately as well as being set as a plain
                // rlimit.
                if request.limit == crate::limits::Limit::Processes {
                    st.process_limit = request.value;
                }
            }
            st.limits.extend(requests);
        }
        "seccomp-profile" => {
            // A profile is assembled here and joins the list `--seccomp`
            // programs go into, so both are installed and the kernel takes the
            // most restrictive answer. Selecting a profile never replaces a
            // caller's program, and a caller's program never suppresses a
            // profile.
            //
            // [spec:sandbox:req:seccomp.composition+1]
            // [spec:sandbox:syn:seccomp.profile-spec]
            let name = vals[0].to_str().unwrap_or_default();
            let profile = Profile::from_name(name).ok_or_else(|| {
                let known: Vec<&str> = Profile::names().collect();
                Error::new(format!(
                    "Unknown seccomp profile {name:?}; known profiles are {}",
                    known.join(", "),
                ))
            })?;
            // Two profiles that give different actions for one syscall tie in
            // the kernel, and the tie goes to whichever was installed last. That
            // would make the outcome for those calls a matter of which option
            // was typed first, so the combination is refused rather than
            // silently resolved.
            for selected in &st.seccomp_profiles {
                let clashing = crate::seccomp_profile::conflicts(*selected, profile);
                if !clashing.is_empty() {
                    let listed: Vec<String> = clashing.iter().map(ToString::to_string).collect();
                    return Err(Error::new(format!(
                        "--seccomp-profile: {} and {} give different actions for \
                         syscall(s) {}; which one the kernel honoured would depend \
                         on the order they were named, so they cannot be combined",
                        selected.name(),
                        profile.name(),
                        listed.join(", "),
                    )));
                }
            }
            st.seccomp_profiles.push(profile);

            let filters = profile.build()?;
            seccomp_program_add(st, filters);
        }
        "userns" => {
            // :after-setup names the namespace to switch into once setup has
            // finished, rather than the one to join before it.
            if Mods(&vals[0]).has("after-setup") {
                if st.opt_userns_after_setup_fd != -1 {
                    warn_only_last_option("--userns:after-setup");
                }
                st.opt_userns_after_setup_fd = parse_fd_arg(&vals[1])?;
                return Ok(true);
            }
            if st.opt_userns_fd != -1 {
                warn_only_last_option("--userns");
            }
            st.opt_userns_fd = parse_fd_arg(&vals[1])?;
        }
        "pidns" => {
            if st.opt_pidns_fd != -1 {
                warn_only_last_option("--pidns");
            }
            st.opt_pidns_fd = parse_fd_arg(&vals[0])?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

// Options describing the identity the sandboxed process runs with: credentials,
// capabilities, security labels, and the process' own name/cwd/hostname.
fn try_id_opt(st: &mut State, name: &str, vals: &[OsString]) -> Result<bool> {
    let path = |i: usize| -> PathBuf { PathBuf::from(&vals[i]) };

    match name {
        "argv0" => {
            if st.opt_argv0.is_some() {
                return Err(Error::new("--argv0 used multiple times"));
            }
            st.opt_argv0 = Some(vals[0].clone());
        }
        "chdir" => {
            if st.opt_chdir_path.is_some() {
                warn_only_last_option("--chdir");
            }
            st.opt_chdir_path = Some(path(0));
        }
        // [spec:sandbox:req:lifecycle.umask]
        "umask" => {
            let val = &vals[0];
            let bytes = val.as_bytes();
            let (mask, ok, overflow) = strtoul_full(val, 8);
            if overflow
                || !bytes.first().is_some_and(|b| (b'0'..=b'7').contains(b))
                || !ok
                || mask > 0o777
            {
                return Err(Error::new("--umask takes an octal argument <= 0777"));
            }
            if st.opt_umask.is_some() {
                warn_only_last_option("--umask");
            }
            st.opt_umask = Some(u32::try_from(mask).expect("bounded by 0777 above"));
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
                return Err(Error::with_source("--file-label setup failed", e));
            }
        }
        "uid" => set_sandbox_uid(st, &vals[0])?,
        "gid" => set_sandbox_gid(st, &vals[0])?,
        "hostname" => {
            if st.opt_sandbox_hostname.is_some() {
                warn_only_last_option("--hostname");
            }
            let op = setup_op_new(st, SetHostname);
            st.ops[op].dest = Some(path(0));
            st.ops[op].flags = SetupOpFlags::NO_CREATE_DEST;
            st.opt_sandbox_hostname = Some(vals[0].clone());
        }
        "cap-add" => apply_cap_add(st, &vals[0])?,
        "cap-drop" => apply_cap_drop(st, &vals[0])?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn set_sandbox_uid(st: &mut State, val: &OsStr) -> Result<()> {
    if st.opt_sandbox_uid != libc::uid_t::MAX {
        warn_only_last_option("--uid");
    }
    let (the_uid_l, ok) = strtol_full(val, 10);
    let the_uid = narrow_to_i32(the_uid_l).unwrap_or(-1);
    if !ok || the_uid < 0 {
        return Err(Error::new(format!(
            "Invalid uid: {}",
            val.to_string_lossy()
        )));
    }
    // Non-negative by the test above, so this is the same number.
    st.opt_sandbox_uid = the_uid.cast_unsigned();
    Ok(())
}

fn set_sandbox_gid(st: &mut State, val: &OsStr) -> Result<()> {
    if st.opt_sandbox_gid != libc::gid_t::MAX {
        warn_only_last_option("--gid");
    }
    let (the_gid_l, ok) = strtol_full(val, 10);
    let the_gid = narrow_to_i32(the_gid_l).unwrap_or(-1);
    if !ok || the_gid < 0 {
        return Err(Error::new(format!(
            "Invalid gid: {}",
            val.to_string_lossy()
        )));
    }
    // Non-negative by the test above, so this is the same number.
    st.opt_sandbox_gid = the_gid.cast_unsigned();
    Ok(())
}

// The capability number named by --cap-add/--cap-drop, or None for "ALL".
fn cap_number(val: &OsStr) -> Result<Option<u32>> {
    if cap_name_is_all(val) {
        return Ok(None);
    }
    match cap_from_name(val) {
        Some(cap) => Ok(Some(cap)),
        None => Err(Error::new(format!(
            "unknown cap: {}",
            val.to_string_lossy()
        ))),
    }
}

fn apply_cap_add(st: &mut State, val: &OsStr) -> Result<()> {
    st.opt_cap_add_or_drop_used = true;
    match cap_number(val)? {
        None => {
            st.requested_caps[0] = 0xFFFF_FFFF;
            st.requested_caps[1] = 0xFFFF_FFFF;
        }
        Some(cap) if cap < 32 => st.requested_caps[0] |= cap_to_mask_0(c_ulong::from(cap)),
        Some(cap) => st.requested_caps[1] |= cap_to_mask_1(c_ulong::from(cap)),
    }
    Ok(())
}

fn apply_cap_drop(st: &mut State, val: &OsStr) -> Result<()> {
    st.opt_cap_add_or_drop_used = true;
    match cap_number(val)? {
        None => {
            st.requested_caps[0] = 0;
            st.requested_caps[1] = 0;
        }
        Some(cap) if cap < 32 => st.requested_caps[0] &= !cap_to_mask_0(c_ulong::from(cap)),
        Some(cap) => st.requested_caps[1] &= !cap_to_mask_1(c_ulong::from(cap)),
    }
    Ok(())
}

// One matched option occurrence, positioned by its clap value index so the
// whole set can be replayed in exact left-to-right order.
struct OptEvent {
    pub(super) idx: usize,
    pub(super) name: &'static str,
    vals: Vec<OsString>,
}

// Walk the matched options in index order, rebuilding State.ops / flags exactly
// as the C parser did (including the modifier/overlay-src adjacency checks that
// ran after each option), and return the collected command as an owned vector.
fn apply_matches(st: &mut State, m: &clap::ArgMatches) -> Result<Vec<OsString>> {
    let mut events: Vec<OptEvent> = Vec::new();

    for o in OPTS {
        if o.arity == 0 {
            // A flag carries no values. `indices_of` reports a (bogus) index
            // even for absent Count flags, so presence is tested via the count.
            let count = m.get_count(o.name);
            if count == 0 {
                continue;
            }

            // One event per *occurrence*, from the count rather than from the
            // indices. clap collapses repeated occurrences of one flag to a
            // single index, so replaying the indices would apply --verbose or
            // --quiet once however many times they were given -- fine while
            // every flag was idempotent, wrong as soon as one accumulates.
            //
            // Where clap reports fewer indices than occurrences, the extra
            // events reuse the first: they are the same flag repeated, so any
            // position among them gives the same result.
            let idxs: Vec<usize> = m
                .indices_of(o.name)
                .map(std::iter::Iterator::collect)
                .unwrap_or_default();
            let first = idxs.first().copied().unwrap_or(0);
            for k in 0..count as usize {
                events.push(OptEvent {
                    idx: idxs.get(k).copied().unwrap_or(first),
                    name: o.name,
                    vals: Vec::new(),
                });
            }
        } else {
            let Some(vals_iter) = m.get_many::<OsString>(o.name) else {
                continue;
            };
            let vals: Vec<OsString> = vals_iter.cloned().collect();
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

    for ev in &events {
        process_option(st, ev.name, &ev.vals)?;
    }

    // Collect the trailing COMMAND [ARGS...].
    let mut cmd: Vec<OsString> = Vec::new();
    if let Some(vals) = m.get_many::<OsString>(COMMAND_ID) {
        cmd.extend(vals.cloned());
    }
    Ok(cmd)
}

// Translate a clap parse failure into the C parser's diagnostics. Unknown
// options and too-few-values are already rejected by expand_args, so in
// practice this only guards against unexpected clap errors.
fn clap_error_to_error(e: &clap::Error) -> Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    if e.kind() == ErrorKind::UnknownArgument
        && let Some(ContextValue::String(s)) = e.get(ContextKind::InvalidArg)
    {
        return Error::new(format!("Unknown option {s}"));
    }

    Error::new(e.to_string())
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
// like an option: `--setenv X --unshare:try` sets X to the literal string
// "--unshare:try", and rewriting it there would corrupt it.
fn split_modifier_suffixes(flat: &[OsString]) -> Result<Vec<OsString>> {
    let mut out: Vec<OsString> = Vec::with_capacity(flat.len());
    let mut i = 0;

    while i < flat.len() {
        let tok = flat[i].as_bytes();

        // `--` ends the options, and the first bare token is the command; from
        // either point on, every remaining token belongs to the child.
        if tok == b"--" || !tok.starts_with(b"--") {
            out.extend_from_slice(&flat[i..]);
            return Ok(out);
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
                return Err(Error::new(format!(
                    "--{} does not take :modifiers",
                    spec.name
                )));
            }
            out.push(flat[i].clone());
        } else {
            let suffix = suffix.unwrap_or(b"");
            check_modifiers(spec, suffix)?;
            out.push(OsString::from(format!("--{}", spec.name)));
            out.push(OsStr::from_bytes(suffix).to_owned());
        }

        // Copy this option's values through untouched: they may be paths, and a
        // path is never inspected here.
        i += 1;
        let values = usize::from(spec.arity).min(flat.len() - i);
        out.extend_from_slice(&flat[i..i + values]);
        i += values;
    }

    Ok(out)
}

// Reject a modifier the option does not define, naming the ones it does. An
// empty list is valid and means the plain form of the option.
//
// A vocabulary entry ending in `=` takes a value (`perms=0700`); one without
// stands alone (`ro`). Spelling either as the other is rejected, so a missing
// value is caught here rather than becoming a confusing failure later.
fn check_modifiers(spec: &OptSpec, suffix: &[u8]) -> Result<()> {
    check_vocab(suffix, spec.modifiers, spec.name, "modifier")
}

// Check a comma-separated list against the names it may contain.
//
// Shared by the two places a list appears: as a `:suffix` on an option name,
// and as the trailing options field of a value specification. A name ending in
// `=` takes a value, one without stands alone, and spelling either as the other
// is reported rather than ignored -- so a missing value is caught here instead
// of becoming a confusing failure further on.
fn check_vocab(list: &[u8], vocab: &[&str], option: &str, what: &str) -> Result<()> {
    if list.is_empty() {
        return Ok(());
    }
    for m in list.split(|&b| b == b',') {
        let (key, has_value) = match m.iter().position(|&b| b == b'=') {
            Some(k) => (&m[..k], true),
            None => (m, false),
        };
        let key = String::from_utf8_lossy(key);

        let takes_value = vocab.contains(&format!("{key}=").as_str());
        let stands_alone = vocab.contains(&key.as_ref());

        if !takes_value && !stands_alone {
            return Err(Error::new(format!(
                "--{option}: unknown {what} {key:?}; valid {what}s are {}",
                vocab.join(", ")
            )));
        }
        if takes_value && !has_value {
            return Err(Error::new(format!(
                "--{option}: {what} {key} takes a value, as {key}=VALUE"
            )));
        }
        if stands_alone && has_value {
            return Err(Error::new(format!(
                "--{option}: {what} {key} takes no value"
            )));
        }
    }
    Ok(())
}

// A parsed `:modifier` list. The lists are a handful of entries at most, so
// each lookup rescans rather than building a map.
#[derive(Clone, Copy)]
struct Mods<'a>(&'a OsStr);

impl<'a> Mods<'a> {
    // An empty entry is skipped, so a bare option -- whose injected list is the
    // empty string -- simply yields nothing.
    fn entries(self) -> impl Iterator<Item = &'a [u8]> {
        self.0
            .as_bytes()
            .split(|&b| b == b',')
            .filter(|m| !m.is_empty())
    }

    // Whether a standalone modifier was given.
    fn has(self, name: &str) -> bool {
        self.entries().any(|m| m == name.as_bytes())
    }

    // The value of a `key=value` modifier, if it was given.
    fn value(self, key: &str) -> Option<&'a [u8]> {
        let prefix = format!("{key}=");
        self.entries()
            .find(|m| m.starts_with(prefix.as_bytes()))
            .map(|m| &m[prefix.len()..])
    }
}

// An octal mode from a `perms=` modifier, or the option's historical default.
fn mods_perms(spec_name: &str, mods: Mods<'_>, default: u32) -> Result<u32> {
    let Some(val) = mods.value("perms") else {
        return Ok(default);
    };
    let (perms, ok, _) = strtoul_full(OsStr::from_bytes(val), 8);
    if !ok || perms > 0o7777 {
        return Err(Error::new(format!(
            "--{spec_name}: perms takes an octal value <= 07777"
        )));
    }
    Ok(u32::try_from(perms).expect("bounded by 07777 above"))
}

pub(super) fn parse_args(st: &mut State, args: &[OsString]) -> Result<Vec<OsString>> {
    // Pre-pass: splice in any --args FD streams (the one construct clap cannot
    // model) to obtain a single flat token stream.
    let mut total_parsed_argc = args.len();
    let mut flat: Vec<OsString> = Vec::new();
    expand_args(st, args, false, &mut total_parsed_argc, &mut flat)?;

    // Second pre-pass: lift `--name:opt,opt` suffixes into values. It runs
    // after --args expansion so an option that arrived over the fd is treated
    // exactly like one typed on the command line.
    let flat = split_modifier_suffixes(&flat)?;

    // Hand the flat stream to clap for option definitions, value grouping,
    // `--`/command handling, and validation.
    let matches = build_command()
        .try_get_matches_from(&flat)
        .map_err(|e| clap_error_to_error(&e))?;

    // Replay the matched options in order, then the trailing check the C parser
    // ran once parsing finished.
    let cmd = apply_matches(st, &matches)?;

    check_destinations(st)?;

    Ok(cmd)
}

/// Refuse any setup destination that does not stay inside the sandbox.
///
/// Destinations are resolved by prefixing `/newroot`, so `..` components are
/// resolved by the kernel afterwards and can walk back out -- `/oldroot` in
/// particular, where the host's filesystem is reachable for as long as setup
/// runs. A `--dir ../oldroot/etc/cron.d` creates that directory on the host,
/// outside any sandbox, before the command starts.
///
/// On the command line that is only a way to do what the caller could do
/// anyway. It matters because it is not only the command line: a configuration
/// document is meant to be something you can read and accept without deciding
/// what it will run, and a `..` destination makes accepting one enough to have
/// your filesystem written to. So this is checked once, here, where every way
/// of describing a sandbox has already converged on the same option stream.
///
/// This is an early diagnostic, not the boundary. The boundary is that
/// destinations resolve with the sandbox as the root -- see `dest_path_in_root`
/// -- because a symlink the sandbox itself creates defeats any check made on
/// the text of a path. What this catches is the obvious mistake, before setup
/// starts and with a message about the thing the caller wrote.
///
/// A destination is a place inside the sandbox, so requiring it to be absolute
/// and free of `..` costs nothing that has a use. Symlink *targets* are not
/// destinations and are left alone: `--symlink usr/bin /bin` is relative on
/// purpose, and it is interpreted inside the sandbox by the kernel, not here.
//
// [spec:sandbox:req:mount.destination-stays-inside]
fn check_destinations(st: &State) -> Result<()> {
    for op in &st.ops {
        // SetHostname reuses `dest` to carry a name rather than a path, as
        // `SetupOp`'s own field comment records. A hostname is not a place.
        if op.kind == SetHostname {
            continue;
        }
        let Some(dest) = &op.dest else { continue };

        if !dest.is_absolute() {
            return Err(Error::new(format!(
                "{} is not an absolute path: a destination names a place inside the \
                 sandbox, which always begins at /",
                dest.display(),
            )));
        }
        if dest
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(Error::new(format!(
                "{} contains '..': a destination is resolved inside the sandbox being \
                 built, and '..' can walk back out of it",
                dest.display(),
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    fn parse(opts: &str) -> Result<OverlaySpec> {
        parse_overlay_options(OsStr::new(opts))
    }

    fn lowers(opts: &str) -> Vec<String> {
        parse(opts)
            .unwrap()
            .lowerdirs
            .iter()
            .map(|p| p.display().to_string())
            .collect()
    }

    /// The kernel's own spelling: a colon-separated layer list, in the order it
    /// takes them.
    #[test]
    fn layers_keep_the_order_they_were_written() {
        assert_eq!(lowers("lowerdir=/a:/b:/c"), ["/a", "/b", "/c"]);
        assert_eq!(lowers("lowerdir=/a,tmpdir="), ["/a"]);
    }

    /// The option string is split twice, on `,` and then on `:`. An escape has
    /// to survive the first split to still be an escape for the second --
    /// otherwise one layer silently becomes two, which is a wrong mount rather
    /// than an error. This failed exactly that way before the split was made to
    /// preserve escapes.
    #[test]
    fn an_escaped_separator_survives_both_splits() {
        // `tmpdir=` appears where a single layer would otherwise fail the
        // read-only two-layer rule; what is checked here is the layer list.
        assert_eq!(lowers(r"lowerdir=/a\:b,tmpdir="), ["/a:b"]);
        assert_eq!(lowers(r"lowerdir=/a\:b:/c"), ["/a:b", "/c"]);
        assert_eq!(lowers(r"lowerdir=/x\,y,tmpdir="), ["/x,y"]);
        // A backslash of its own is written doubled, as the kernel expects.
        assert_eq!(lowers(r"lowerdir=/a\\b,tmpdir="), [r"/a\b"]);
        // Unescaped, the same bytes are separators.
        assert_eq!(lowers("lowerdir=/a:b"), ["/a", "b"]);
    }

    #[test]
    fn the_writable_layer_decides_the_kind() {
        let ro = parse("lowerdir=/a:/b").unwrap();
        assert!(ro.upperdir.is_none() && !ro.throwaway);

        let tmp = parse("lowerdir=/a,tmpdir=").unwrap();
        assert!(tmp.throwaway && tmp.upperdir.is_none());

        let rw = parse("lowerdir=/a,upperdir=/u,workdir=/w").unwrap();
        assert_eq!(rw.upperdir.unwrap().display().to_string(), "/u");
        assert_eq!(rw.workdir.unwrap().display().to_string(), "/w");
    }

    /// Each of these is a combination the kernel or the sandbox cannot honour,
    /// and each says which.
    #[test]
    fn contradictory_or_incomplete_options_are_refused() {
        for (opts, wanted) in [
            ("upperdir=/u,workdir=/w", "lowerdir= is required"),
            ("lowerdir=/a", "at least two lowerdir layers"),
            ("lowerdir=/a,upperdir=/u", "upperdir= needs workdir="),
            (
                "lowerdir=/a,workdir=/w",
                "workdir= is only used with upperdir=",
            ),
            (
                "lowerdir=/a,tmpdir=,upperdir=/u,workdir=/w",
                "cannot be combined",
            ),
            ("lowerdir=/a,mode=0700", "unknown option"),
            ("lowerdir=/a,nonsense", "not a KEY=VALUE option"),
            ("lowerdir=/a::/b", "empty layer"),
        ] {
            let e = parse(opts).expect_err(&format!("{opts} should be refused"));
            let msg = e.to_string();
            assert!(
                msg.contains(wanted),
                "{opts}: wanted {wanted:?}, got {msg:?}"
            );
        }
    }
}

#[cfg(test)]
mod modifier_tests {
    use super::*;

    fn toks(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn strs(v: &[OsString]) -> Vec<String> {
        v.iter().map(|c| c.to_string_lossy().into_owned()).collect()
    }

    /// A suffix becomes a leading value, and a bare occurrence gets an empty
    /// one, so every occurrence of the option is the same width.
    ///
    /// `--unshare` is the example because the name-suffix mechanism is now for
    /// options whose modifier picks a *variant* rather than describing paths;
    /// the ones that take a path spec carry their options inside the value.
    #[test]
    fn suffix_becomes_a_leading_value() {
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&["--unshare:try", "user"])).unwrap()),
            ["--unshare", "try", "user"]
        );
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&["--unshare", "user"])).unwrap()),
            ["--unshare", "", "user"]
        );
    }

    /// The reason the suffix rides on the option name: a *value* may be any
    /// path, and a path may look exactly like an option. Rewriting one would
    /// silently corrupt it.
    #[test]
    fn values_that_look_like_options_are_untouched() {
        // --setenv takes two values; neither is an option however it is spelt.
        assert_eq!(
            strs(
                &split_modifier_suffixes(&toks(&[
                    "--setenv",
                    "X",
                    "--unshare:try",
                    "--unshare",
                    "user"
                ]))
                .unwrap()
            ),
            ["--setenv", "X", "--unshare:try", "--unshare", "", "user"]
        );

        // A bind spec is one value, so nothing inside it is touched however it
        // is spelt -- including a source that looks like an option.
        assert_eq!(
            strs(&split_modifier_suffixes(&toks(&["--bind", "--unshare:try:/b"])).unwrap()),
            ["--bind", "--unshare:try:/b"]
        );
    }

    /// Everything after `--`, and everything from the command onwards, belongs
    /// to the child and is never rewritten.
    #[test]
    fn the_command_is_never_rewritten() {
        assert_eq!(
            strs(
                &split_modifier_suffixes(&toks(&[
                    "--unshare:try",
                    "user",
                    "--",
                    "prog",
                    "--unshare:try"
                ]))
                .unwrap()
            ),
            ["--unshare", "try", "user", "--", "prog", "--unshare:try"]
        );
        assert_eq!(
            strs(
                &split_modifier_suffixes(&toks(&[
                    "--unshare:try",
                    "user",
                    "prog",
                    "--unshare:try"
                ]))
                .unwrap()
            ),
            ["--unshare", "try", "user", "prog", "--unshare:try"]
        );
    }

    /// Every combination parses, including the four the old separately-named
    /// options had no spelling for.
    #[test]
    fn every_combination_parses() {
        let m = |s: &str| BindMods::parse(Mods(OsStr::new(s)));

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Each borrowed-descriptor option writes its own field.
    ///
    /// They are handled by one function that picks a slot by name, so a
    /// mistyped arm would send two options to the same field — and the failure
    /// would be silent in the worst way: a sandbox that waits on the wrong
    /// descriptor, or writes its status where its exec log should go.
    //
    // [spec:sandbox:req:fd.consumed-once/test]
    #[test]
    fn each_borrowed_descriptor_option_has_its_own_slot() {
        /// An option's name, and how to read the field it should have written.
        type Slot = (&'static str, fn(&State) -> RawFd);

        let mut st = State::new(crate::log::init());
        let named: [Slot; 5] = [
            ("sync-fd", |st| {
                st.opt_sync_fds.first().copied().unwrap_or(-1)
            }),
            ("block-fd", |st| st.opt_block_fd),
            ("userns-block-fd", |st| st.opt_userns_block_fd),
            ("status-fd", |st| st.opt_status_fd),
            ("log-exec", |st| st.opt_log_exec_fd),
        ];

        // A distinct number for each, so a slot written twice is visible.
        for (n, (name, _)) in named.iter().enumerate() {
            let fd = OsString::from((10 + n).to_string());
            assert!(
                try_borrowed_fd_opt(&mut st, name, &[fd]).expect("a plain number parses"),
                "--{name} was not handled here"
            );
        }

        for (n, (name, read)) in named.iter().enumerate() {
            assert_eq!(
                read(&st),
                RawFd::try_from(10 + n).unwrap(),
                "--{name} landed in the wrong field"
            );
        }

        // Repeating --sync-fd appends rather than overwriting.
        assert!(try_borrowed_fd_opt(&mut st, "sync-fd", &[OsString::from("20")]).unwrap());
        assert_eq!(st.opt_sync_fds, vec![10, 20]);

        // A name this does not own is left for the caller to handle.
        assert!(!try_borrowed_fd_opt(&mut st, "seccomp", &[OsString::from("3")]).unwrap());
    }
}
