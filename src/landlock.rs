// Landlock: the restrictions that travel with the process rather than with the
// mount table.
//
// The mount namespace decides which files the sandbox can *name*. A Landlock
// ruleset decides what may be *done* with a file once named, by whatever route
// the name arrived -- a descriptor passed in over a unix socket, a path reached
// through /proc/<pid>/root. Neither of those passes through the mount table the
// sandbox built, and neither is constrained by it.
//
// The interface is versioned, and the version has to be asked for rather than
// assumed. Each ABI adds access rights, and naming a right the running kernel
// does not know makes ruleset creation fail outright rather than ignoring it.
// A binary built against 6.12 headers and run on 5.15 must therefore ask what
// it is talking to and compute its mask from the answer.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use bitflags::bitflags;
use rustix::fs::{Mode, OFlags, open};

use crate::error::{Error, Result};
use crate::hardening::{self, Enforcement};

/// `LANDLOCK_CREATE_RULESET_VERSION` from <linux/landlock.h>: ask for the ABI
/// version rather than creating anything.
const CREATE_RULESET_VERSION: u32 = 1;

bitflags! {
    /// What may be done with a file the sandbox can name.
    ///
    /// The values are the `LANDLOCK_ACCESS_FS_*` bits, which are kernel ABI.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FsAccess: u64 {
        /// Execute a file.
        const EXECUTE = 1 << 0;
        /// Open a file for writing.
        const WRITE_FILE = 1 << 1;
        /// Open a file for reading.
        const READ_FILE = 1 << 2;
        /// List a directory.
        const READ_DIR = 1 << 3;
        /// Remove a directory.
        const REMOVE_DIR = 1 << 4;
        /// Unlink a file.
        const REMOVE_FILE = 1 << 5;
        /// Create a character device.
        const MAKE_CHAR = 1 << 6;
        /// Create a directory.
        const MAKE_DIR = 1 << 7;
        /// Create a regular file.
        const MAKE_REG = 1 << 8;
        /// Create a unix socket.
        const MAKE_SOCK = 1 << 9;
        /// Create a named pipe.
        const MAKE_FIFO = 1 << 10;
        /// Create a block device.
        const MAKE_BLOCK = 1 << 11;
        /// Create a symbolic link.
        const MAKE_SYM = 1 << 12;
        /// Link or rename across directories. Added in ABI v2.
        const REFER = 1 << 13;
        /// Truncate a file. Added in ABI v3.
        const TRUNCATE = 1 << 14;
        /// Issue an ioctl on a device. Added in ABI v5.
        const IOCTL_DEV = 1 << 15;
    }

    /// What may be done with a TCP socket.
    ///
    /// The values are the `LANDLOCK_ACCESS_NET_*` bits, added in ABI v4.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NetAccess: u64 {
        /// Bind a TCP socket to a port.
        const BIND_TCP = 1 << 0;
        /// Connect a TCP socket to a port.
        const CONNECT_TCP = 1 << 1;
    }
}

/// The rights that have existed since the first ABI.
const FS_V1: FsAccess = FsAccess::EXECUTE
    .union(FsAccess::WRITE_FILE)
    .union(FsAccess::READ_FILE)
    .union(FsAccess::READ_DIR)
    .union(FsAccess::REMOVE_DIR)
    .union(FsAccess::REMOVE_FILE)
    .union(FsAccess::MAKE_CHAR)
    .union(FsAccess::MAKE_DIR)
    .union(FsAccess::MAKE_REG)
    .union(FsAccess::MAKE_SOCK)
    .union(FsAccess::MAKE_FIFO)
    .union(FsAccess::MAKE_BLOCK)
    .union(FsAccess::MAKE_SYM);

/// The Landlock interface version the running kernel implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Abi(u32);

/// The highest Landlock ABI this build knows the rights of.
///
/// Bump it with the rights, never on its own: it is what decides whether a
/// kernel is newer than this build, and saying "we know v9" without knowing
/// v9's rights would silence the very warning that matters.
const HIGHEST_KNOWN_ABI: u32 = 6;

impl Abi {
    /// Ask the running kernel which ABI it implements.
    ///
    /// `None` means Landlock is not available at all: either the kernel
    /// predates it or the LSM is not enabled in the running configuration.
    /// Both are the same answer to the only question being asked here.
    //
    // [spec:sandbox:req:landlock.abi-negotiation]
    #[must_use]
    pub fn current() -> Option<Abi> {
        // SAFETY: a null attribute pointer with a zero size is precisely what
        // LANDLOCK_CREATE_RULESET_VERSION requires; the kernel reads no memory
        // through it and creates nothing.
        let version = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                CREATE_RULESET_VERSION,
            )
        };

        u32::try_from(version).ok().filter(|v| *v > 0).map(Abi)
    }

    /// Which version this is.
    #[must_use]
    pub fn number(self) -> u32 {
        self.0
    }

    /// The filesystem rights this ABI knows about.
    ///
    /// A ruleset naming any right outside this set fails to be created, so
    /// this is the mask a ruleset may declare as handled.
    #[must_use]
    pub fn fs_rights(self) -> FsAccess {
        let mut rights = FS_V1;
        if self.0 >= 2 {
            rights |= FsAccess::REFER;
        }
        if self.0 >= 3 {
            rights |= FsAccess::TRUNCATE;
        }
        if self.0 >= 5 {
            rights |= FsAccess::IOCTL_DEV;
        }
        rights
    }

    /// The network rights this ABI knows about, which is none before v4.
    #[must_use]
    pub fn net_rights(self) -> NetAccess {
        if self.0 >= 4 {
            NetAccess::all()
        } else {
            NetAccess::empty()
        }
    }
}

/// What the running kernel will actually enforce out of what was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enforceable {
    /// The filesystem rights the ruleset may handle.
    pub fs: FsAccess,
    /// The network rights the ruleset may handle.
    pub net: NetAccess,
}

/// Narrow a request to what `abi` can express, or refuse.
///
/// Under [`Enforcement::Required`] anything the kernel cannot express is a
/// hardening control that was asked for and not applied. Under
/// [`Enforcement::BestEffort`] the rights that had to be dropped are named and
/// the rest go ahead: wanting as much as the kernel offers is a legitimate
/// thing to want, and not being able to tell what you got is not.
///
/// # Errors
///
/// Returns an error under [`Enforcement::Required`] when any requested right is
/// outside what `abi` knows.
//
// [spec:sandbox:req:landlock.abi-degradation]
pub fn narrow_to(
    abi: Abi,
    fs: FsAccess,
    net: NetAccess,
    enforcement: Enforcement,
) -> Result<Enforceable> {
    // A kernel newer than this build enforces only the rights this build knows
    // to ask for. Landlock denies what a ruleset declares as *handled*, so a
    // right added after this was compiled is not restricted at all -- on
    // exactly the kernels a reader would assume are better protected. Nothing
    // else reports this: the ruleset is created, every requested right is
    // granted, and the sandbox looks entirely successful.
    //
    // A warning rather than a refusal. Running on a newer kernel is normal and
    // the restrictions asked for are all in force; what is missing is whatever
    // was invented since, which the caller did not ask for and cannot name.
    //
    // [spec:sandbox:req:landlock.newer-abi-reported]
    if abi.number() > HIGHEST_KNOWN_ABI {
        crate::utils::warn(&format!(
            "The kernel's Landlock ABI is v{}, newer than the v{HIGHEST_KNOWN_ABI} \
             this build knows. Everything asked for is enforced, but any access \
             right added after v{HIGHEST_KNOWN_ABI} is not restricted, because a \
             ruleset only denies the rights it declares as handled.",
            abi.number(),
        ));
    }

    let dropped_fs = fs.difference(abi.fs_rights());
    let dropped_net = net.difference(abi.net_rights());

    if !dropped_fs.is_empty() || !dropped_net.is_empty() {
        hardening::not_applied(
            enforcement,
            "the requested Landlock restrictions",
            &format!(
                "the running kernel's Landlock ABI is v{}, which does not know {}",
                abi.number(),
                describe_dropped(dropped_fs, dropped_net),
            ),
        )?;
    }

    Ok(Enforceable {
        fs: fs.intersection(abi.fs_rights()),
        net: net.intersection(abi.net_rights()),
    })
}

/// Name the rights that had to be dropped, so a reader can tell which of their
/// restrictions is not in force.
fn describe_dropped(fs: FsAccess, net: NetAccess) -> String {
    let mut named: Vec<&str> = Vec::new();
    for (right, name) in [
        (FsAccess::REFER, "refer"),
        (FsAccess::TRUNCATE, "truncate"),
        (FsAccess::IOCTL_DEV, "ioctl_dev"),
    ] {
        if fs.contains(right) {
            named.push(name);
        }
    }
    for (right, name) in [
        (NetAccess::BIND_TCP, "bind_tcp"),
        (NetAccess::CONNECT_TCP, "connect_tcp"),
    ] {
        if net.contains(right) {
            named.push(name);
        }
    }

    if named.is_empty() {
        // Every named right is accounted for above, so this is only reachable
        // if a right is added to the flags without being added to the table.
        return "some of the requested access rights".to_owned();
    }
    named.join(", ")
}

/// Landlock is not available on this kernel at all.
///
/// # Errors
///
/// Returns an error under [`Enforcement::Required`].
pub fn unavailable(enforcement: Enforcement) -> Result<()> {
    hardening::not_applied(
        enforcement,
        "Landlock",
        "the running kernel does not implement it, or the LSM is not enabled",
    )
}

/// The rights each name on the command line stands for.
///
/// Named bundles rather than the sixteen individual bits: a caller writing
/// `/usr:read:exec` is describing what a program does with a directory, and
/// enumerating `read_file`, `read_dir` and the rest by hand is a way to get it
/// subtly wrong rather than a way to get it exactly right.
const NAMED_RIGHTS: [(&str, FsAccess); 4] = [
    ("read", FsAccess::READ_FILE.union(FsAccess::READ_DIR)),
    (
        "write",
        FsAccess::WRITE_FILE
            .union(FsAccess::TRUNCATE)
            .union(FsAccess::MAKE_REG)
            .union(FsAccess::MAKE_DIR)
            .union(FsAccess::MAKE_SYM)
            .union(FsAccess::MAKE_FIFO)
            .union(FsAccess::MAKE_SOCK)
            .union(FsAccess::REMOVE_FILE)
            .union(FsAccess::REMOVE_DIR),
    ),
    ("exec", FsAccess::EXECUTE),
    (
        "dev",
        FsAccess::MAKE_CHAR
            .union(FsAccess::MAKE_BLOCK)
            .union(FsAccess::IOCTL_DEV),
    ),
];

/// The network rights each name on the command line stands for.
const NAMED_NET_RIGHTS: [(&str, NetAccess); 2] = [
    ("bind", NetAccess::BIND_TCP),
    ("connect", NetAccess::CONNECT_TCP),
];

/// Parse `PATH:right:right`, as in `/usr:read:exec`.
///
/// A path is absolute, because a rule is about the filesystem the sandbox
/// built rather than about wherever the command happens to start. An empty
/// right list is well-formed and grants nothing, which is how a path is named
/// without being made reachable.
///
/// # Errors
///
/// Returns an error if the path is relative or empty, or if a right is not one
/// the sandbox knows.
//
// [spec:sandbox:syn:landlock.path-spec]
pub fn parse_path_spec(spec: &OsStr) -> Result<(PathBuf, FsAccess)> {
    // The path is bytes and the rights are text, so the split happens on bytes
    // and only the tail is required to be UTF-8. A path Linux accepts and UTF-8
    // does not is still a path.
    let bytes = spec.as_bytes();
    let mut fields = bytes.split(|b| *b == b':');
    let path = PathBuf::from(OsStr::from_bytes(fields.next().unwrap_or_default()));

    if path.as_os_str().is_empty() {
        return Err(Error::new("--landlock: the specification has no path"));
    }
    if !path.is_absolute() {
        return Err(Error::new(format!(
            "--landlock: {} is not an absolute path",
            path.display(),
        )));
    }

    let mut rights = FsAccess::empty();
    for field in fields.filter(|f| !f.is_empty()) {
        let name = std::str::from_utf8(field).unwrap_or("");
        let granted = NAMED_RIGHTS
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, right)| *right)
            .ok_or_else(|| {
                let known: Vec<&str> = NAMED_RIGHTS.iter().map(|(n, _)| *n).collect();
                Error::new(format!(
                    "--landlock: unknown access right {name:?}; known rights are {}",
                    known.join(", "),
                ))
            })?;
        rights |= granted;
    }

    Ok((path, rights))
}

/// Parse `PORT:right:right`, as in `443:connect`.
///
/// # Errors
///
/// Returns an error if the port is not a number in range, or if a right is not
/// one the sandbox knows.
//
// [spec:sandbox:syn:landlock.path-spec]
pub fn parse_port_spec(spec: &OsStr) -> Result<(u16, NetAccess)> {
    let spec = std::str::from_utf8(spec.as_bytes())
        .map_err(|_| Error::new("--landlock-tcp takes PORT:right:right"))?;
    let mut fields = spec.split(':');

    let port: u16 = fields
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(|_| Error::new("--landlock-tcp: the port is not a number in 0-65535"))?;

    let mut rights = NetAccess::empty();
    for name in fields.filter(|f| !f.is_empty()) {
        let granted = NAMED_NET_RIGHTS
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, right)| *right)
            .ok_or_else(|| {
                let known: Vec<&str> = NAMED_NET_RIGHTS.iter().map(|(n, _)| *n).collect();
                Error::new(format!(
                    "--landlock-tcp: unknown access right {name:?}; known rights are {}",
                    known.join(", "),
                ))
            })?;
        rights |= granted;
    }

    Ok((port, rights))
}

/// `LANDLOCK_RULE_PATH_BENEATH` from <linux/landlock.h>.
const RULE_PATH_BENEATH: u32 = 1;

/// `LANDLOCK_RULE_NET_PORT`, which arrived with the network rights in ABI v4.
const RULE_NET_PORT: u32 = 2;

/// `struct landlock_ruleset_attr`.
///
/// The kernel matches the size it is handed against the sizes it knows, so the
/// length passed alongside decides which fields it reads. Declaring the whole
/// struct and passing a shorter length is how a newer build talks to an older
/// kernel.
#[repr(C)]
#[derive(Default)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// How much of [`RulesetAttr`] the kernel behind `abi` knows about.
fn attr_size(abi: Abi) -> usize {
    match abi.number() {
        // Only `handled_access_fs` existed before the network rights.
        1..=3 => size_of::<u64>(),
        // `handled_access_net` arrived with v4; `scoped` with v6.
        4..=5 => 2 * size_of::<u64>(),
        _ => 3 * size_of::<u64>(),
    }
}

/// `struct landlock_net_port_attr`. The port is a `u64` even though a TCP port
/// is sixteen bits, because the field is sized for whatever a future protocol
/// needs rather than for this one.
#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// `struct landlock_path_beneath_attr`, which the kernel declares packed.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// A set of access rights and the paths they are granted over.
///
/// Deny-by-default over the rights it handles: a right named in the handled set
/// on a path no rule covers is denied, and a right the ruleset does not handle
/// is unaffected. That is why the handled set is every right the ABI defines
/// rather than only the ones some rule grants — a right left unhandled is a
/// right left permitted everywhere.
//
// [spec:sandbox:def:landlock.ruleset]
#[derive(Debug)]
pub struct Ruleset {
    fd: OwnedFd,
}

impl Ruleset {
    /// Create a ruleset handling every right `abi` defines, of the kinds asked
    /// for.
    ///
    /// `net` is handled only when the caller wants network restrictions:
    /// handling those rights while granting no port would deny every bind and
    /// connect the sandbox makes.
    ///
    /// # Errors
    ///
    /// Returns an error if the kernel refuses to create the ruleset, which for
    /// a mask computed from its own reported ABI would mean the two disagree.
    pub fn create(abi: Abi, net: NetAccess) -> Result<Ruleset> {
        let attr = RulesetAttr {
            handled_access_fs: abi.fs_rights().bits(),
            handled_access_net: net.bits(),
            scoped: 0,
        };

        // SAFETY: the attribute is a live local of the layout the kernel
        // expects, and the length says how much of it to read.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                attr_size(abi),
                0u32,
            )
        };

        let fd = i32::try_from(fd).unwrap_or(-1);
        if fd < 0 {
            return Err(Error::with_source(
                "Can't create a Landlock ruleset",
                io::Error::last_os_error(),
            ));
        }

        // SAFETY: the descriptor was just returned by the kernel and is not
        // held anywhere else.
        Ok(Ruleset {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    /// Grant `rights` over the hierarchy rooted at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist -- which can only mean the
    /// caller described a filesystem the sandbox did not build -- or if the
    /// kernel refuses the rule.
    //
    // [spec:sandbox:req:landlock.fs-rights]
    pub fn allow_path(&self, path: &Path, rights: FsAccess) -> Result<()> {
        // O_PATH is enough to name a directory for Landlock and does not need
        // read permission on it, which a rule granting only execute would not
        // have.
        let parent = open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
            .map_err(|e| Error::with_source(format!("Can't open {}", path.display()), e))?;

        let attr = PathBeneathAttr {
            allowed_access: rights.bits(),
            parent_fd: parent.as_raw_fd(),
        };

        // SAFETY: the attribute is a live local of the packed layout the kernel
        // expects, and `parent` outlives the call.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                RULE_PATH_BENEATH,
                &raw const attr,
                0u32,
            )
        };

        if rc != 0 {
            return Err(Error::with_source(
                format!("Can't grant Landlock access to {}", path.display()),
                io::Error::last_os_error(),
            ));
        }

        Ok(())
    }

    /// Grant `rights` over TCP port `port`.
    ///
    /// The grant is by port and nothing else. Landlock has no address matching,
    /// so this says nothing about which host may be reached on that port, and
    /// a caller needing that wants a network namespace and a filtering proxy.
    ///
    /// # Errors
    ///
    /// Returns an error if the kernel refuses the rule, which for a ruleset
    /// that does not handle any network right is what happens.
    //
    // [spec:sandbox:req:landlock.net-ports]
    pub fn allow_port(&self, port: u16, rights: NetAccess) -> Result<()> {
        let attr = NetPortAttr {
            allowed_access: rights.bits(),
            port: u64::from(port),
        };

        // SAFETY: the attribute is a live local of the layout the kernel
        // expects for a net-port rule.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                RULE_NET_PORT,
                &raw const attr,
                0u32,
            )
        };

        if rc != 0 {
            return Err(Error::with_source(
                format!("Can't grant Landlock access to TCP port {port}"),
                io::Error::last_os_error(),
            ));
        }

        Ok(())
    }

    /// Apply the ruleset to the calling process, which cannot be undone.
    ///
    /// # Errors
    ///
    /// Returns an error if the kernel refuses, the usual cause being that
    /// `PR_SET_NO_NEW_PRIVS` has not been set.
    pub fn enforce(self) -> Result<()> {
        // SAFETY: the descriptor is owned by this value and valid for the call.
        let rc =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), 0u32) };
        if rc != 0 {
            return Err(Error::with_source(
                "Can't apply the Landlock ruleset",
                io::Error::last_os_error(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// A kernel newer than this build enforces only the rights this build knows
    /// to ask for -- everything invented since is unhandled, and Landlock only
    /// denies what a ruleset handles. Nothing else reports it: the ruleset is
    /// created and every requested right is granted, so the sandbox looks
    /// entirely successful.
    //
    // [spec:sandbox:req:landlock.newer-abi-reported/test]
    #[test]
    fn a_kernel_newer_than_this_build_is_reported() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("no panic held the lock").write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl MakeWriter<'_> for Capture {
            type Writer = Capture;
            fn make_writer(&self) -> Capture {
                self.clone()
            }
        }

        let captured = |body: &dyn Fn()| {
            let capture = Capture(Arc::new(Mutex::new(Vec::new())));
            let subscriber = tracing_subscriber::fmt()
                .with_writer(capture.clone())
                .with_ansi(false)
                .finish();
            tracing::subscriber::with_default(subscriber, body);
            let written = capture.0.lock().expect("no panic held the lock").clone();
            String::from_utf8(written).expect("diagnostics are UTF-8")
        };

        // Newer than this build knows: warned about, and still enforced.
        let newer = Abi(HIGHEST_KNOWN_ABI + 3);
        let out = captured(&|| {
            let got = narrow_to(
                newer,
                FsAccess::READ_FILE,
                NetAccess::empty(),
                Enforcement::Required,
            )
            .expect("a newer kernel still enforces what was asked for");
            assert!(got.fs.contains(FsAccess::READ_FILE));
        });
        assert!(out.contains(&format!("v{}", newer.number())), "{out}");
        assert!(out.contains("not restricted"), "{out}");

        // The highest known version is not newer than itself.
        let known = Abi(HIGHEST_KNOWN_ABI);
        let out = captured(&|| {
            let _ = narrow_to(
                known,
                FsAccess::READ_FILE,
                NetAccess::empty(),
                Enforcement::Required,
            );
        });
        assert!(!out.contains("newer than"), "{out}");
    }

    use super::*;

    /// The mask is computed from the negotiated version, not from what this
    /// crate was compiled knowing. A kernel that does not know a right refuses
    /// to create the ruleset at all rather than ignoring the bit, so guessing
    /// high costs the whole restriction.
    //
    // [spec:sandbox:req:landlock.abi-negotiation/test]
    #[test]
    fn the_rights_mask_follows_the_negotiated_version() {
        assert_eq!(Abi(1).fs_rights(), FS_V1);
        assert!(!Abi(1).fs_rights().contains(FsAccess::REFER));

        assert!(Abi(2).fs_rights().contains(FsAccess::REFER));
        assert!(!Abi(2).fs_rights().contains(FsAccess::TRUNCATE));

        assert!(Abi(3).fs_rights().contains(FsAccess::TRUNCATE));
        assert!(!Abi(3).fs_rights().contains(FsAccess::IOCTL_DEV));

        assert!(Abi(5).fs_rights().contains(FsAccess::IOCTL_DEV));

        // A kernel newer than anything this knows about offers at least what
        // the newest known one does.
        assert!(Abi(99).fs_rights().contains(FsAccess::IOCTL_DEV));
    }

    /// Network rights arrived in v4, and asking for them of an older kernel is
    /// asking for something it has no concept of.
    //
    // [spec:sandbox:req:landlock.abi-negotiation/test]
    #[test]
    fn network_rights_do_not_exist_before_the_fourth_abi() {
        assert!(Abi(3).net_rights().is_empty());
        assert!(Abi(4).net_rights().contains(NetAccess::BIND_TCP));
        assert!(Abi(4).net_rights().contains(NetAccess::CONNECT_TCP));
    }

    /// What the kernel cannot express is a control that was asked for and not
    /// applied, which by default stops the sandbox.
    //
    // [spec:sandbox:req:landlock.abi-degradation/test]
    #[test]
    fn a_right_the_kernel_cannot_express_is_fatal_by_default() {
        let e = narrow_to(
            Abi(1),
            FsAccess::READ_FILE | FsAccess::TRUNCATE,
            NetAccess::empty(),
            Enforcement::Required,
        )
        .unwrap_err();

        let rendered = e.to_string();
        assert!(rendered.contains("v1"), "{rendered}");
        assert!(
            rendered.contains("truncate"),
            "the reason must name the right that was lost: {rendered}",
        );
    }

    /// Asking for TCP port restrictions of a kernel with no network rights is
    /// the case this exists for: nothing about the sandbox would look wrong.
    //
    // [spec:sandbox:req:landlock.abi-degradation/test]
    #[test]
    fn losing_the_network_restriction_is_reported_by_name() {
        let e = narrow_to(
            Abi(3),
            FsAccess::READ_FILE,
            NetAccess::CONNECT_TCP,
            Enforcement::Required,
        )
        .unwrap_err();
        assert!(e.to_string().contains("connect_tcp"), "{e}");
    }

    /// Best effort keeps what the kernel does know, having said what it does
    /// not.
    //
    // [spec:sandbox:req:landlock.abi-degradation/test]
    #[test]
    fn best_effort_keeps_what_the_kernel_understands() {
        let enforceable = narrow_to(
            Abi(1),
            FsAccess::READ_FILE | FsAccess::TRUNCATE,
            NetAccess::CONNECT_TCP,
            Enforcement::BestEffort,
        )
        .expect("best effort does not fail");

        assert_eq!(enforceable.fs, FsAccess::READ_FILE);
        assert!(enforceable.net.is_empty());
    }

    /// A request the kernel can meet in full is not a degradation.
    //
    // [spec:sandbox:req:landlock.abi-degradation/test]
    #[test]
    fn a_request_within_the_abi_passes_through_untouched() {
        let enforceable = narrow_to(
            Abi(4),
            FsAccess::READ_FILE | FsAccess::WRITE_FILE,
            NetAccess::CONNECT_TCP,
            Enforcement::Required,
        )
        .expect("nothing had to be dropped");

        assert_eq!(enforceable.fs, FsAccess::READ_FILE | FsAccess::WRITE_FILE);
        assert_eq!(enforceable.net, NetAccess::CONNECT_TCP);
    }

    /// The length handed alongside the attribute is what tells an older kernel
    /// how much of it to read; getting it wrong is a refused ruleset rather
    /// than a truncated one.
    //
    // [spec:sandbox:def:landlock.ruleset/test]
    #[test]
    fn the_attribute_length_matches_what_each_abi_knows() {
        assert_eq!(attr_size(Abi(1)), 8);
        assert_eq!(attr_size(Abi(3)), 8);
        assert_eq!(attr_size(Abi(4)), 16);
        assert_eq!(attr_size(Abi(5)), 16);
        assert_eq!(attr_size(Abi(6)), 24);
        assert_eq!(attr_size(Abi(99)), 24);
    }

    /// The packed layout is kernel ABI: an aligned `u64` followed by an `i32`
    /// would be 16 bytes and the kernel would read the wrong field.
    //
    // [spec:sandbox:def:landlock.ruleset/test]
    #[test]
    fn the_path_rule_attribute_is_packed() {
        assert_eq!(size_of::<PathBeneathAttr>(), 12);
    }

    /// A ruleset the kernel accepts, built from the mask it itself reported.
    //
    // [spec:sandbox:req:landlock.fs-rights/test]
    #[test]
    fn a_ruleset_is_created_from_the_kernels_own_mask() {
        let Some(abi) = Abi::current() else {
            eprintln!("no Landlock on this kernel; skipping");
            return;
        };
        let ruleset =
            Ruleset::create(abi, NetAccess::empty()).expect("the kernel accepts its own mask");
        ruleset
            .allow_path(Path::new("/usr"), FsAccess::READ_FILE | FsAccess::READ_DIR)
            .expect("granting read over an existing directory");
    }

    /// A rule naming a path that is not there can only mean the caller
    /// described a filesystem the sandbox did not build.
    //
    // [spec:sandbox:req:landlock.fs-rights/test]
    #[test]
    fn a_rule_on_a_missing_path_is_an_error() {
        let Some(abi) = Abi::current() else {
            eprintln!("no Landlock on this kernel; skipping");
            return;
        };
        let ruleset = Ruleset::create(abi, NetAccess::empty()).expect("ruleset");
        let e = ruleset
            .allow_path(
                Path::new("/nonexistent-path-for-landlock"),
                FsAccess::READ_FILE,
            )
            .unwrap_err();
        assert!(
            e.to_string().contains("nonexistent-path-for-landlock"),
            "{e}"
        );
    }

    /// Run `body` in a forked child and return its exit code.
    ///
    /// Enforcement cannot be undone, so it cannot be done in the test process
    /// without restricting every test that runs afterwards.
    fn in_a_child(body: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child only calls async-signal-safe code -- raw syscalls
        // and `_exit` -- which is what forking from a threaded harness allows.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let code = body();
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        let reaped = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(reaped, pid, "the child was not reaped");
        libc::WEXITSTATUS(status)
    }

    /// The point of the whole thing: a right the ruleset handles, on a path no
    /// rule covers, is denied -- and this holds for a descriptor obtained by
    /// any route, which is what the mount namespace cannot say.
    //
    // [spec:sandbox:req:landlock.fs-rights/test]
    #[test]
    fn a_path_no_rule_covers_is_denied() {
        let Some(abi) = Abi::current() else {
            eprintln!("no Landlock on this kernel; skipping");
            return;
        };

        let ruleset = Ruleset::create(abi, NetAccess::empty()).expect("ruleset");
        ruleset
            .allow_path(Path::new("/usr"), FsAccess::READ_FILE | FsAccess::READ_DIR)
            .expect("grant read over /usr");

        let code = in_a_child(move || {
            // Landlock refuses to restrict a process that could still gain
            // privileges; the sandbox sets this long before it gets here.
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return 10;
            }
            if ruleset.enforce().is_err() {
                return 11;
            }
            // Granted: under /usr.
            let granted = unsafe { libc::open(c"/usr/bin".as_ptr(), libc::O_RDONLY) };
            if granted < 0 {
                return 12;
            }
            // Not granted: /etc is outside every rule.
            let denied = unsafe { libc::open(c"/etc/hostname".as_ptr(), libc::O_RDONLY) };
            if denied >= 0 {
                return 13;
            }
            0
        });

        assert_eq!(
            code, 0,
            "child reported {code} (10 no_new_privs, 11 enforce, 12 granted path denied, \
             13 ungranted path allowed)",
        );
    }

    /// A port the ruleset handles but no rule grants is denied, and one that is
    /// granted gets through to the network stack -- which is what tells the two
    /// apart, since an allowed connection to nothing is refused by the peer
    /// rather than by Landlock.
    //
    // [spec:sandbox:req:landlock.net-ports/test]
    #[test]
    fn a_port_no_rule_covers_is_denied() {
        let Some(abi) = Abi::current() else {
            eprintln!("no Landlock on this kernel; skipping");
            return;
        };
        if abi.net_rights().is_empty() {
            eprintln!("Landlock v{} has no network rights; skipping", abi.number());
            return;
        }

        let ruleset = Ruleset::create(abi, NetAccess::CONNECT_TCP).expect("ruleset");
        ruleset
            .allow_port(443, NetAccess::CONNECT_TCP)
            .expect("grant connect on 443");

        let code = in_a_child(move || {
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return 10;
            }
            if ruleset.enforce().is_err() {
                return 11;
            }

            // Nothing is listening on either port, so a permitted connection
            // fails with ECONNREFUSED and a denied one with EACCES. The errno
            // is the whole assertion.
            let errno_for = |port: u16| -> i32 {
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                if fd < 0 {
                    return -1;
                }
                let addr = libc::sockaddr_in {
                    sin_family: libc::sa_family_t::try_from(libc::AF_INET)
                        .expect("AF_INET fits an address family"),
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                    },
                    sin_zero: [0; 8],
                };
                let rc = unsafe {
                    libc::connect(
                        fd,
                        std::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
                        libc::socklen_t::try_from(size_of::<libc::sockaddr_in>())
                            .expect("a sockaddr length fits"),
                    )
                };
                let errno = if rc == 0 {
                    0
                } else {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                };
                unsafe { libc::close(fd) };
                errno
            };

            if errno_for(80) != libc::EACCES {
                return 12;
            }
            if errno_for(443) == libc::EACCES {
                return 13;
            }
            0
        });

        assert_eq!(
            code, 0,
            "child reported {code} (10 no_new_privs, 11 enforce, 12 ungranted port not denied, \
             13 granted port denied)",
        );
    }

    /// A specification is a path and the rights it grants, and the path stays
    /// bytes because a path Linux accepts and UTF-8 does not is still a path.
    //
    // [spec:sandbox:syn:landlock.path-spec/test]
    #[test]
    fn a_path_specification_is_a_path_and_its_rights() {
        let (path, rights) = parse_path_spec(OsStr::new("/usr:read:exec")).unwrap();
        assert_eq!(path, Path::new("/usr"));
        assert!(rights.contains(FsAccess::READ_FILE));
        assert!(rights.contains(FsAccess::READ_DIR));
        assert!(rights.contains(FsAccess::EXECUTE));
        assert!(!rights.contains(FsAccess::WRITE_FILE));

        // No rights is well-formed and grants nothing.
        let (path, rights) = parse_path_spec(OsStr::new("/opt")).unwrap();
        assert_eq!(path, Path::new("/opt"));
        assert!(rights.is_empty());
    }

    /// A relative path would be about wherever the command happens to start
    /// rather than about the filesystem the sandbox built.
    //
    // [spec:sandbox:syn:landlock.path-spec/test]
    #[test]
    fn a_specification_that_is_not_well_formed_is_refused() {
        let e = parse_path_spec(OsStr::new("usr:read"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("absolute"), "{e}");

        let e = parse_path_spec(OsStr::new(":read"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("no path"), "{e}");

        let e = parse_path_spec(OsStr::new("/usr:sideways"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("sideways") && e.contains("read"), "{e}");
    }

    /// A port specification names a port and what may be done with it.
    //
    // [spec:sandbox:syn:landlock.path-spec/test]
    #[test]
    fn a_port_specification_names_a_port_and_its_rights() {
        assert_eq!(
            parse_port_spec(OsStr::new("443:connect")).unwrap(),
            (443, NetAccess::CONNECT_TCP),
        );
        assert_eq!(
            parse_port_spec(OsStr::new("8080:bind:connect")).unwrap(),
            (8080, NetAccess::BIND_TCP | NetAccess::CONNECT_TCP),
        );

        let e = parse_port_spec(OsStr::new("70000:bind"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("0-65535"), "{e}");
    }

    /// Whatever the running kernel answers, it answers consistently, and a
    /// version it reports is one whose rights this can describe.
    //
    // [spec:sandbox:req:landlock.abi-negotiation/test]
    #[test]
    fn the_running_kernel_is_asked_rather_than_assumed() {
        match Abi::current() {
            Some(abi) => {
                assert!(abi.number() >= 1, "a reported ABI starts at 1");
                assert!(!abi.fs_rights().is_empty());
                assert_eq!(Abi::current(), Some(abi), "the answer is stable");
            }
            // A kernel without Landlock is a valid environment to run the
            // tests in, and is exactly what `unavailable` is for.
            None => assert!(unavailable(Enforcement::Required).is_err()),
        }
    }
}
