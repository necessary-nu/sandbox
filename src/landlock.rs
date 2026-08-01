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

use bitflags::bitflags;

use crate::error::Result;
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

#[cfg(test)]
mod tests {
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
