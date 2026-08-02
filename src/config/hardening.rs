//! The hardening controls a [`Config`] can ask for: Landlock, resource limits,
//! seccomp profiles and an `AppArmor` transition.
//!
//! Kept apart from the rest of the builder because they are the one group whose
//! absence is invisible. A mount that does not happen is noticed by the command;
//! a Landlock ruleset that was never asked for is not noticed by anything.
//!
//! Nothing here decides what a right or a limit means. Each control spells the
//! same specification its command-line option takes and the ordinary parser
//! reads it, which is what keeps a `Config`, a document and a command line from
//! drifting into three readings of the same option.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use super::spec::{self, Rights, TcpRights};
use super::{Config, push_val};
use crate::limits;
use crate::seccomp_profile::Profile;

impl Config {
    /// Grant `rights` beneath `path` in the sandbox's Landlock ruleset.
    ///
    /// Naming any path at all turns Landlock on, and Landlock denies everything
    /// not granted: a sandbox with one rule can reach that path and nothing
    /// else. Rules are a set, so the order they are added in does not matter.
    ///
    /// The ruleset is applied at the last moment before the command runs, after
    /// the mount namespace is built and capabilities are dropped.
    #[must_use]
    pub fn landlock(mut self, path: impl AsRef<Path>, rights: Rights) -> Config {
        self.landlock.push((path.as_ref().to_owned(), rights));
        self
    }

    /// Grant `rights` on TCP `port`, which no network namespace can express.
    ///
    /// As with paths, naming one port restricts every other.
    #[must_use]
    pub fn landlock_tcp(mut self, port: u16, rights: TcpRights) -> Config {
        self.landlock_tcp.push((port, rights));
        self
    }

    /// Set a resource limit. Repeatable, once per resource.
    ///
    /// `value` is the soft limit, or `None` for no limit at all. A limit is
    /// never raised above what the sandbox inherited, so `None` is only
    /// accepted where nothing was inherited either.
    #[must_use]
    pub fn limit(mut self, limit: limits::Limit, value: Option<u64>) -> Config {
        self.limits.push(limits::Request { limit, value });
        self
    }

    /// Install a built-in seccomp profile. Repeatable, and composes with any
    /// program given to [`Config::seccomp_fd`].
    #[must_use]
    pub fn seccomp_profile(mut self, profile: Profile) -> Config {
        self.seccomp_profiles.push(profile);
        self
    }

    /// Transition the command into a named `AppArmor` profile on `execve`.
    #[must_use]
    pub fn apparmor_profile(mut self, name: impl AsRef<OsStr>) -> Config {
        self.apparmor_profile = Some(name.as_ref().to_owned());
        self
    }

    /// Spell the hardening controls as the arguments the parser reads.
    //
    // [spec:sandbox:req:hardening.expressible-in-config]
    pub(super) fn push_hardening(&self, out: &mut Vec<OsString>) {
        for (path, rights) in &self.landlock {
            out.push(OsString::from("--landlock"));
            out.push(spec::landlock_spec(path, *rights));
        }
        for (port, rights) in &self.landlock_tcp {
            out.push(OsString::from("--landlock-tcp"));
            out.push(spec::landlock_tcp_spec(*port, *rights));
        }
        if !self.limits.is_empty() {
            push_val(out, "--limit", limits::spec(&self.limits));
        }
        for profile in &self.seccomp_profiles {
            push_val(out, "--seccomp-profile", profile.name());
        }
        if let Some(name) = &self.apparmor_profile {
            push_val(out, "--apparmor-profile", name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(cfg: &Config) -> Vec<String> {
        cfg.to_args()
            .expect("the paths in these tests are expressible")
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    /// Every hardening control is askable here, not only on the command line.
    /// One missing would be absent from the Rust API and from every document,
    /// and absent in the way that is hardest to notice: the sandbox starts,
    /// reports success, and is not hardened.
    //
    // [spec:sandbox:req:hardening.expressible-in-config/test]
    #[test]
    fn every_hardening_control_can_be_asked_for() {
        let config = Config::new()
            .landlock("/usr", Rights::READ | Rights::EXEC)
            .landlock_tcp(443, TcpRights::CONNECT)
            .limit(limits::Limit::Processes, Some(64))
            .limit(limits::Limit::CoreDumpSize, None)
            .seccomp_profile(Profile::Default)
            .apparmor_profile("sandbox");

        assert_eq!(
            args(&config),
            [
                "--landlock",
                "/usr:read:exec",
                "--landlock-tcp",
                "443:connect",
                "--limit",
                "nproc=64,core=unlimited",
                "--seccomp-profile",
                "default",
                "--apparmor-profile",
                "sandbox",
                "--",
            ]
        );
    }

    /// The rights are spelled here and expanded in the Landlock module, so the
    /// only thing shared between the two is the name. That the parser accepts
    /// every name this emits is what keeps them from drifting apart: a right
    /// renamed on one side and not the other would otherwise produce arguments
    /// the sandbox refuses.
    //
    // [spec:sandbox:req:hardening.expressible-in-config/test]
    #[test]
    fn every_right_this_emits_is_one_the_parser_reads() {
        for (bit, name) in Rights::NAMES {
            let spec = spec::landlock_spec(Path::new("/x"), bit);
            let (path, parsed) =
                crate::landlock::parse_path_spec(&spec).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(path, Path::new("/x"));
            assert!(!parsed.is_empty(), "{name} granted nothing");
        }

        for (bit, name) in TcpRights::NAMES {
            let spec = spec::landlock_tcp_spec(443, bit);
            let (port, parsed) =
                crate::landlock::parse_port_spec(&spec).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(port, 443);
            assert!(!parsed.is_empty(), "{name} granted nothing");
        }

        // And what limits::spec writes is what limits::parse reads back.
        let requests = [
            limits::Request {
                limit: limits::Limit::AddressSpace,
                value: Some(1024 * 1024 * 1024),
            },
            limits::Request {
                limit: limits::Limit::CoreDumpSize,
                value: None,
            },
        ];
        let text = OsString::from(limits::spec(&requests));
        assert_eq!(limits::parse(&text).unwrap(), requests);
    }
}
