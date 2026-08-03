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

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;

/// Where the kernel says whether `AppArmor` is loaded. Readable without
/// securityfs being mounted, which `/sys/kernel/security/lsm` is not.
const ENABLED: &str = "/sys/module/apparmor/parameters/enabled";

/// Where a process's own confinement is readable.
const CURRENT: &str = "/proc/self/attr/apparmor/current";

/// Where a transition is requested.
const EXEC: &str = "/proc/self/attr/apparmor/exec";

/// Every profile the kernel has loaded, one per line as `name (mode)`.
const PROFILES: &str = "/sys/kernel/security/apparmor/profiles";

/// Ask the kernel to transition into `profile` at the next `execve`.
///
/// The value is written in one `write(2)`, as the attribute files require. Two
/// things differ from the `SELinux` equivalent alongside it: the value carries a
/// command word, and it carries no trailing NUL -- `exec <profile>` is what
/// libapparmor writes, and the terminator the `SELinux` interface wants is not
/// wanted here.
///
/// The kernel validates the profile as the write happens rather than at the
/// exec, so a profile it does not know is refused here with `ENOENT` instead of
/// failing later where nothing would be left to report it.
///
/// The write requires a single-threaded process and fails with `EACCES`
/// otherwise, because the credential it changes belongs to the process and not
/// to the thread asking. The sandbox is single-threaded throughout, for the
/// same reason it has to be to unshare a user namespace at all.
///
/// # Errors
///
/// Returns the error from opening or writing the attribute file.
//
// [spec:sandbox:req:apparmor.transition]
pub fn transition_on_exec(profile: &OsStr) -> io::Result<()> {
    // A profile name arrives as a command-line argument, which is bytes.
    let mut buf = b"exec ".to_vec();
    buf.extend_from_slice(profile.as_bytes());

    let mut file = fs::OpenOptions::new().write(true).open(EXEC)?;
    let written = file.write(&buf)?;
    if written != buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write requesting an AppArmor transition",
        ));
    }
    Ok(())
}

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

/// Why a transition into `name` cannot work, where that is knowable before the
/// sandbox is built.
///
/// `None` means "nothing here rules it out", which is not the same as "it will
/// work". The profile listing is root-readable on most systems, so an
/// unreadable one is a question this cannot answer rather than a profile that
/// is not there -- and refusing on that would turn a working configuration into
/// an error for anyone not running as root. The transition itself remains the
/// thing that decides; this only catches the cases it would decide badly, late,
/// and from inside a sandbox that distorts the reason.
//
// [spec:sandbox:req:hardening.preflight]
#[must_use]
pub fn transition_refusal(name: &OsStr) -> Option<String> {
    if !Confinement::current().is_enabled() {
        return Some("AppArmor is not loaded in the running kernel".to_owned());
    }

    let listing = fs::read_to_string(PROFILES).ok()?;
    let wanted = name.to_string_lossy();

    (!profile_listed(&listing, &wanted)).then(|| {
        format!("no AppArmor profile named {wanted} is loaded; the sandbox will not load one")
    })
}

/// Whether `name` appears in a profile listing.
///
/// Each line is `name (mode)`, and a profile name may itself contain spaces and
/// parentheses -- they are paths, and a path may contain any byte but NUL -- so
/// the mode is taken from the *end* rather than the name from the beginning.
fn profile_listed(listing: &str, name: &str) -> bool {
    listing
        .lines()
        .filter_map(|line| line.trim_end().rsplit_once(" ("))
        .any(|(listed, _)| listed == name)
}

/// What can truthfully be said about an `EPERM` refusal to create a user
/// namespace.
///
/// `None` where `AppArmor` is not loaded, because then there is nothing to add
/// and the bare errno stands on its own.
///
/// Every message stops short of naming a cause. The sysctl that would settle it
/// is root-readable only, so the most this can honestly report is that the
/// ingredients of the common case are present and what that case needs.
//
// [spec:sandbox:req:apparmor.userns-diagnostic+1]
#[must_use]
pub fn userns_refusal_hint(confinement: &Confinement) -> Option<String> {
    match confinement {
        // Nothing about AppArmor is relevant, so nothing about it is said.
        Confinement::Absent => None,

        Confinement::Unconfined => Some(
            "AppArmor is loaded and this process is unconfined. Where a system \
             restricts unprivileged user namespaces to confined processes \
             (kernel.apparmor_restrict_unprivileged_userns on Ubuntu, \
             kernel.unprivileged_userns_apparmor_policy on Debian), that is the \
             usual cause, and an AppArmor profile for this binary granting \
             `userns create` is what resolves it. Those sysctls are readable \
             only by root, so this has not been confirmed."
                .to_owned(),
        ),

        // The case shipping a profile of our own creates: confined, but by a
        // profile that may not grant the one permission the sandbox needs.
        Confinement::Confined(profile) => Some(format!(
            "AppArmor is loaded and this process is confined by the profile \
             `{profile}`. A profile that does not grant `userns create` refuses \
             exactly this, which is the usual cause. Whether that is what \
             happened cannot be read from here."
        )),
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
mod preflight_tests {
    use super::profile_listed;

    /// A profile is found by its name, and a name is whatever precedes the
    /// mode. Profile names are paths, so one may contain the very characters
    /// that separate the columns -- reading the name from the left would find
    /// the wrong profile, or none.
    //
    // [spec:sandbox:req:hardening.preflight/test]
    #[test]
    fn a_profile_is_recognised_by_the_name_before_its_mode() {
        let listing = "/usr/bin/man (enforce)\nsandbox (enforce)\nlibreoffice (complain)\n";
        assert!(profile_listed(listing, "sandbox"));
        assert!(profile_listed(listing, "/usr/bin/man"));
        assert!(!profile_listed(listing, "no-such-profile"));

        // Substrings are not matches, in either direction.
        assert!(!profile_listed(listing, "sand"));
        assert!(!profile_listed(listing, "sandbox-extra"));

        // A name with the separator in it: the mode is still the last field.
        let odd = "/opt/a (b) c (enforce)\n";
        assert!(profile_listed(odd, "/opt/a (b) c"));

        // Nothing loaded is not the same as a malformed line being a match.
        assert!(!profile_listed("", "sandbox"));
        assert!(!profile_listed(
            "garbage-with-no-mode\n",
            "garbage-with-no-mode"
        ));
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

    /// The message names what to do and stops short of naming a cause, because
    /// the sysctl that would establish one is root-readable only. Asserting it
    /// would send a reader after a profile when the fault lay elsewhere.
    //
    // [spec:sandbox:req:apparmor.userns-diagnostic+1/test]
    #[test]
    fn the_hint_says_what_to_do_without_claiming_why() {
        let hint = userns_refusal_hint(&Confinement::Unconfined).expect("a hint");
        assert!(hint.contains("userns create"), "{hint}");
        assert!(hint.contains("unconfined"), "{hint}");
        assert!(
            hint.contains("not been confirmed"),
            "the hint must disclaim what it cannot know: {hint}",
        );
        // The claim it must never make.
        assert!(
            !hint.contains("AppArmor is blocking") && !hint.contains("caused by AppArmor"),
            "the hint asserts a cause it cannot establish: {hint}",
        );
    }

    /// Shipping a profile makes users confined, so the confined case cannot be
    /// the one without a hint. It names the profile, since which one is
    /// confining you is the thing you need in order to fix it.
    //
    // [spec:sandbox:req:apparmor.userns-diagnostic+1/test]
    #[test]
    fn a_confined_process_is_told_which_profile_confines_it() {
        let confined = Confinement::Confined("/usr/bin/sandbox".to_owned());
        let hint = userns_refusal_hint(&confined).expect("a hint");
        assert!(hint.contains("/usr/bin/sandbox"), "{hint}");
        assert!(hint.contains("userns create"), "{hint}");
        assert!(hint.contains("cannot be read from here"), "{hint}");
    }

    /// With no `AppArmor` there is nothing truthful to add, and the bare errno is
    /// better than a paragraph about an LSM that is not loaded.
    //
    // [spec:sandbox:req:apparmor.userns-diagnostic+1/test]
    #[test]
    fn nothing_is_said_where_apparmor_is_not_loaded() {
        assert_eq!(userns_refusal_hint(&Confinement::Absent), None);
    }

    /// The kernel checks the profile as the write happens, so a name it does
    /// not know fails here rather than at the exec, where there would be
    /// nothing left to report it.
    ///
    /// Forked because the write is refused outright in a multi-threaded
    /// process, and a test harness is one. That is not a limitation of the
    /// sandbox, which is single-threaded wherever this runs.
    //
    // [spec:sandbox:req:apparmor.transition/test]
    #[test]
    fn an_unknown_profile_is_refused_when_it_is_requested() {
        if !Confinement::current().is_enabled() {
            eprintln!("no AppArmor on this kernel; skipping");
            return;
        }

        // SAFETY: the child only makes raw syscalls and `_exit`, which is what
        // forking from a threaded harness allows.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            let code = match transition_on_exec(OsStr::new("definitely-not-a-real-profile")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
                // Anything else, including success, is reported distinctly so
                // the assertion below can say which happened.
                Err(_) => 1,
                Ok(()) => 2,
            };
            unsafe { libc::_exit(code) };
        }

        let mut status = 0;
        let reaped = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(reaped, pid, "the child was not reaped");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "child reported {} (1 wrong errno, 2 the profile was accepted)",
            libc::WEXITSTATUS(status),
        );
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
