//! The value types a [`Config`] is built from: the namespace set, the bind
//! options, and one entry per kind of setup step.
//!
//! These are separated from the builder so that each file holds one thing --
//! here, what a sandbox is made of; in the parent, how a sandbox is assembled
//! and spelled as arguments.
//!
//! [`Config`]: super::Config

use std::ffi::OsString;
use std::os::fd::RawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

bitflags::bitflags! {
    /// The namespaces a sandbox is asked to create.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct Namespaces: u8 {
        /// A new user namespace. Implied for a caller that is not root.
        const USER = 1 << 0;
        /// A new IPC namespace.
        const IPC = 1 << 1;
        /// A new PID namespace.
        const PID = 1 << 2;
        /// A new network namespace, leaving only loopback.
        const NET = 1 << 3;
        /// A new UTS namespace, which is what makes a hostname settable.
        const UTS = 1 << 4;
        /// A new cgroup namespace.
        const CGROUP = 1 << 5;
    }
}

impl Namespaces {
    /// The namespace names, in the order the command line lists them.
    const NAMES: [(Namespaces, &'static str); 6] = [
        (Namespaces::USER, "user"),
        (Namespaces::IPC, "ipc"),
        (Namespaces::PID, "pid"),
        (Namespaces::NET, "net"),
        (Namespaces::UTS, "uts"),
        (Namespaces::CGROUP, "cgroup"),
    ];

    /// The comma-separated list this set spells on the command line.
    ///
    /// Always the explicit names, never the `all` shorthand. `all` additionally
    /// means "best effort for user and cgroup", so emitting it for a caller who
    /// asked for every namespace would quietly weaken two of them into
    /// something the kernel may decline.
    pub(super) fn to_list(self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let names: Vec<&str> = Namespaces::NAMES
            .iter()
            .filter(|(bit, _)| self.contains(*bit))
            .map(|(_, name)| *name)
            .collect();
        Some(names.join(","))
    }
}

bitflags::bitflags! {
    /// How a bind mount should behave.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct BindOpts: u8 {
        /// Mount read-only. Cannot be combined with [`BindOpts::DEVICES`].
        const READ_ONLY = 1 << 0;
        /// Allow device nodes under the mount to be opened. Cannot be combined
        /// with [`BindOpts::READ_ONLY`]: a device-capable mount is writable by
        /// construction.
        const DEVICES = 1 << 1;
        /// Skip the mount if the source does not exist, rather than failing.
        const TOLERATE_MISSING = 1 << 2;
    }
}

bitflags::bitflags! {
    /// The Landlock filesystem rights a path may be granted.
    ///
    /// These are the four named bundles the command line spells, not the
    /// kernel's sixteen individual bits: `read` is "read a file and list a
    /// directory", and a caller asking for that is describing what a program
    /// does with a directory rather than assembling it out of parts. What each
    /// bundle expands to is defined once, in [`crate::landlock`], and reached
    /// from here only by spelling the name.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct Rights: u8 {
        /// Read files and list directories.
        const READ = 1 << 0;
        /// Create, write, truncate and remove.
        const WRITE = 1 << 1;
        /// Execute a file.
        const EXEC = 1 << 2;
        /// Make device nodes and issue device ioctls.
        const DEV = 1 << 3;
    }

    /// The Landlock TCP rights a port may be granted.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct TcpRights: u8 {
        /// Bind a socket to the port.
        const BIND = 1 << 0;
        /// Connect a socket to the port.
        const CONNECT = 1 << 1;
    }
}

impl Rights {
    /// The name each right spells, in the order `--landlock` documents them.
    pub(super) const NAMES: [(Rights, &'static str); 4] = [
        (Rights::READ, "read"),
        (Rights::WRITE, "write"),
        (Rights::EXEC, "exec"),
        (Rights::DEV, "dev"),
    ];
}

impl TcpRights {
    /// The name each right spells.
    pub(super) const NAMES: [(TcpRights, &'static str); 2] =
        [(TcpRights::BIND, "bind"), (TcpRights::CONNECT, "connect")];
}

/// Look one right up by the name it spells, listing the known names on a miss.
///
/// Shared by both right sets, which differ only in their table.
pub(super) fn right_by_name<R: Copy>(names: &[(R, &'static str)], name: &str) -> Result<R, String> {
    names
        .iter()
        .find(|(_, candidate)| *candidate == name)
        .map(|(right, _)| *right)
        .ok_or_else(|| {
            let known: Vec<&str> = names.iter().map(|(_, n)| *n).collect();
            format!(
                "unknown access right {name:?}; known rights are {}",
                known.join(", ")
            )
        })
}

/// The `PATH:right:right` specification a Landlock rule spells.
///
/// Assembled as bytes rather than through `format!`, because a path may be any
/// sequence of bytes but NUL and is not required to be UTF-8.
pub(super) fn landlock_spec(path: &Path, rights: Rights) -> OsString {
    let mut spec: Vec<u8> = path.as_os_str().as_bytes().to_vec();
    for (bit, name) in Rights::NAMES {
        if rights.contains(bit) {
            spec.push(b':');
            spec.extend_from_slice(name.as_bytes());
        }
    }
    OsString::from_vec(spec)
}

/// The `PORT:right:right` specification a Landlock TCP rule spells.
pub(super) fn landlock_tcp_spec(port: u16, rights: TcpRights) -> OsString {
    let mut spec = port.to_string();
    for (bit, name) in TcpRights::NAMES {
        if rights.contains(bit) {
            spec.push(':');
            spec.push_str(name);
        }
    }
    OsString::from(spec)
}

/// Where a bind mount's contents come from.
#[derive(Clone, Debug)]
pub(super) enum Source {
    /// A path on the host.
    Path(PathBuf),
    /// An already-open directory or `O_PATH` descriptor, by number.
    Fd(RawFd),
}

/// A bind mount.
#[derive(Clone, Debug)]
pub struct Bind {
    pub(super) source: Source,
    pub(super) dest: PathBuf,
    pub(super) opts: BindOpts,
}

impl Bind {
    /// Bind the host path `src` on `dest`, writable.
    pub fn path(src: impl AsRef<Path>, dest: impl AsRef<Path>) -> Bind {
        Bind {
            source: Source::Path(src.as_ref().to_owned()),
            dest: dest.as_ref().to_owned(),
            opts: BindOpts::empty(),
        }
    }

    /// Bind whatever the already-open descriptor `fd` refers to on `dest`.
    ///
    /// The descriptor is consumed by the sandbox once the mount is set up. It
    /// must be open, and not close-on-exec, when the arguments are used.
    pub fn fd(fd: RawFd, dest: impl AsRef<Path>) -> Bind {
        Bind {
            source: Source::Fd(fd),
            dest: dest.as_ref().to_owned(),
            opts: BindOpts::empty(),
        }
    }

    /// Mount read-only.
    #[must_use]
    pub fn read_only(mut self) -> Bind {
        self.opts |= BindOpts::READ_ONLY;
        self
    }

    /// Allow device nodes under the mount to be opened.
    #[must_use]
    pub fn devices(mut self) -> Bind {
        self.opts |= BindOpts::DEVICES;
        self
    }

    /// Skip the mount if the source does not exist.
    #[must_use]
    pub fn tolerate_missing(mut self) -> Bind {
        self.opts |= BindOpts::TOLERATE_MISSING;
        self
    }

    /// The `SRC:DEST[:OPTS]` specification this bind spells.
    ///
    /// Assembled as bytes rather than through `format!`, because both paths may
    /// be any sequence of bytes but NUL and neither is required to be UTF-8.
    pub(super) fn to_spec(&self) -> OsString {
        let mut parts: Vec<&str> = Vec::new();
        if self.opts.contains(BindOpts::READ_ONLY) {
            parts.push("ro");
        }
        if self.opts.contains(BindOpts::DEVICES) {
            parts.push("dev");
        }
        if self.opts.contains(BindOpts::TOLERATE_MISSING) {
            parts.push("try");
        }
        if matches!(self.source, Source::Fd(_)) {
            parts.push("fd");
        }

        let mut spec: Vec<u8> = match &self.source {
            Source::Path(p) => p.as_os_str().as_bytes().to_vec(),
            Source::Fd(fd) => fd.to_string().into_bytes(),
        };
        spec.push(b':');
        spec.extend_from_slice(self.dest.as_os_str().as_bytes());
        if !parts.is_empty() {
            spec.push(b':');
            spec.extend_from_slice(parts.join(",").as_bytes());
        }
        OsString::from_vec(spec)
    }
}

/// A tmpfs mount.
#[derive(Clone, Debug)]
pub struct Tmpfs {
    pub(super) dest: PathBuf,
    pub(super) perms: Option<u32>,
    pub(super) size: Option<u64>,
}

impl Tmpfs {
    /// A tmpfs at `dest`, with the default mode and size.
    pub fn new(dest: impl AsRef<Path>) -> Tmpfs {
        Tmpfs {
            dest: dest.as_ref().to_owned(),
            perms: None,
            size: None,
        }
    }

    /// Set the mode of the mount point.
    #[must_use]
    pub fn perms(mut self, mode: u32) -> Tmpfs {
        self.perms = Some(mode);
        self
    }

    /// Set the maximum size in bytes.
    #[must_use]
    pub fn size(mut self, bytes: u64) -> Tmpfs {
        self.size = Some(bytes);
        self
    }
}

/// Which flavour of overlay to mount.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Overlay {
    /// Writes go to `rwsrc`, using `workdir` as overlayfs scratch space.
    Writable,
    /// Writes go to an invisible tmpfs and are discarded.
    Tmp,
    /// Read-only: no writable layer at all, which the kernel requires at
    /// least two lower layers for.
    ReadOnly,
}

/// One step of the sandbox, in the order it is applied.
#[derive(Clone, Debug)]
pub(super) enum Op {
    Bind(Bind),
    RemountRo(PathBuf),
    Tmpfs(Tmpfs),
    Dir {
        dest: PathBuf,
        perms: Option<u32>,
    },
    File {
        fd: RawFd,
        dest: PathBuf,
        perms: Option<u32>,
    },
    BindData {
        fd: RawFd,
        dest: PathBuf,
        read_only: bool,
        perms: Option<u32>,
    },
    Symlink {
        target: PathBuf,
        dest: PathBuf,
    },
    Proc(PathBuf),
    Dev(PathBuf),
    Mqueue(PathBuf),
    Chmod {
        mode: u32,
        path: PathBuf,
    },
    Overlay {
        kind: Overlay,
        srcs: Vec<PathBuf>,
        rwsrc: Option<PathBuf>,
        workdir: Option<PathBuf>,
        dest: PathBuf,
    },
    SetEnv {
        name: OsString,
        value: OsString,
    },
    UnsetEnv(OsString),
    ClearEnv,
}
