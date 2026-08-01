// AppArmor, the LSM this tool had nothing for.
//
// The sandbox already labels itself for SELinux, implemented against selinuxfs
// and `/proc/self/attr` rather than through libselinux. AppArmor is reached the
// same way and for the same reason: the interface is a file, so there is no
// library to link and no symbol to resolve at runtime.
//
// What cannot be reached at all is the question that matters most. Some
// distributions restrict unprivileged user namespaces to processes AppArmor
// confines, and the sysctls governing that are readable only by root while this
// runs unprivileged -- and are named differently on Ubuntu and Debian besides.
// So nothing here predicts whether a namespace can be created. The sandbox
// tries, and this module supplies what is needed to explain a refusal
// afterwards without overstating what it knows.

use std::fs;

/// Where the kernel says whether `AppArmor` is loaded. Readable without
/// securityfs being mounted, which `/sys/kernel/security/lsm` is not.
const ENABLED: &str = "/sys/module/apparmor/parameters/enabled";

/// Where a process's own confinement is readable.
const CURRENT: &str = "/proc/self/attr/apparmor/current";

/// What the sandbox can see of `AppArmor`.
///
/// Deliberately says nothing about user namespaces: that is not a property any
/// unprivileged process can read.
//
// [spec:sandbox:def:apparmor.confinement]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confinement {
    /// The LSM is not loaded in the running kernel.
    Absent,
    /// Loaded, and this process runs under no profile.
    Unconfined,
    /// Loaded, and this process runs under the named profile.
    Confined(String),
}

impl Confinement {
    /// Ask the running kernel.
    ///
    /// Both files are absent or unreadable on a kernel without `AppArmor`, and
    /// either way the answer is the same one.
    //
    // [spec:sandbox:req:apparmor.detect-at-runtime]
    #[must_use]
    pub fn current() -> Confinement {
        if !fs::read_to_string(ENABLED).is_ok_and(|value| value.trim() == "Y") {
            return Confinement::Absent;
        }

        match fs::read_to_string(CURRENT)
            .ok()
            .as_deref()
            .and_then(profile_in)
        {
            Some(name) => Confinement::Confined(name.to_owned()),
            None => Confinement::Unconfined,
        }
    }

    /// Whether `AppArmor` is loaded at all.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        *self != Confinement::Absent
    }
}

/// The profile named by the contents of an `AppArmor` attribute file.
///
/// The file holds either `unconfined` or a profile name followed by the mode it
/// is enforced in, as in `firefox (enforce)`. Some kernels terminate the value
/// with a NUL rather than a newline, so both are trimmed.
fn profile_in(contents: &str) -> Option<&str> {
    let value = contents.trim_end_matches('\0').trim();
    // The mode is not part of the name, and a profile in complain mode is still
    // the profile the process is under.
    let name = value.split(" (").next().unwrap_or(value);

    if name.is_empty() || name == "unconfined" {
        None
    } else {
        Some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The attribute file carries the enforcement mode alongside the name, and
    /// the name is the part that identifies the profile.
    //
    // [spec:sandbox:def:apparmor.confinement/test]
    #[test]
    fn a_profile_name_is_read_without_its_mode() {
        assert_eq!(profile_in("firefox (enforce)\n"), Some("firefox"));
        assert_eq!(profile_in("firefox (complain)\n"), Some("firefox"));
        // A path-shaped profile name, which is the usual form for a binary.
        assert_eq!(
            profile_in("/usr/bin/sandbox (enforce)\n"),
            Some("/usr/bin/sandbox"),
        );
        // Some kernels NUL-terminate the value instead.
        assert_eq!(profile_in("firefox (enforce)\0"), Some("firefox"));
    }

    /// `unconfined` is the kernel saying there is no profile, not the name of
    /// one.
    //
    // [spec:sandbox:def:apparmor.confinement/test]
    #[test]
    fn unconfined_is_not_a_profile() {
        assert_eq!(profile_in("unconfined\n"), None);
        assert_eq!(profile_in("unconfined\0"), None);
        assert_eq!(profile_in(""), None);
        assert_eq!(profile_in("\n"), None);
    }

    /// Whatever the running kernel reports, it reports consistently, and the
    /// three states are exclusive.
    //
    // [spec:sandbox:req:apparmor.detect-at-runtime/test]
    #[test]
    fn the_running_kernel_is_asked_rather_than_assumed() {
        let seen = Confinement::current();
        assert_eq!(seen, Confinement::current(), "the answer is stable");

        match &seen {
            Confinement::Absent => assert!(!seen.is_enabled()),
            Confinement::Unconfined => assert!(seen.is_enabled()),
            Confinement::Confined(name) => {
                assert!(seen.is_enabled());
                assert!(!name.is_empty(), "a profile has a name");
                assert_ne!(name, "unconfined");
            }
        }
    }
}
