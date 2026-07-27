//! A typed description of a sandbox, and its translation to an argument vector.
//!
//! This is the second way to describe a sandbox. The first is the command line,
//! and the two meet here: a [`Config`] serialises to exactly the arguments the
//! parser reads, so anything expressible one way is expressible the other, and
//! the parser stays the single implementation of what those arguments mean.
//!
//! Two properties are deliberate.
//!
//! **Order is preserved.** Filesystem operations apply in the order they are
//! given -- binding over a path and then mounting a tmpfs on it is not the same
//! as the reverse -- and so do the environment operations, where `clearenv`
//! after a `setenv` discards it and before one does not. Those are held as an
//! ordered list, not as fields. Settings that genuinely are order-independent
//! (uid, hostname, the namespace selection) are held as fields.
//!
//! **[`Config::to_args`] is pure.** It performs no syscalls, opens nothing, and
//! consumes nothing. A config can be built, inspected and serialised without
//! touching the system. Options that name a descriptor take the number and
//! leave it entirely to the caller: nothing here duplicates, closes or checks
//! it, and it must still be open -- and not close-on-exec -- when the arguments
//! are eventually used.

use std::ffi::{OsStr, OsString};
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

mod spec;

pub use spec::{Bind, BindOpts, Namespaces, Overlay, Tmpfs};
use spec::{Op, Source};

/// A sandbox, described.
///
/// Build one with the methods below and turn it into arguments with
/// [`Config::to_args`]. See the module documentation for what is ordered and
/// what is not.
#[derive(Clone, Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is an independent switch with its own builder method; folding them into flags would make the public API worse to use, not better"
)]
pub struct Config {
    ops: Vec<Op>,
    unshare: Namespaces,
    unshare_try: Namespaces,
    uid: Option<u32>,
    gid: Option<u32>,
    hostname: Option<OsString>,
    chdir: Option<PathBuf>,
    argv0: Option<OsString>,
    new_session: bool,
    die_with_parent: bool,
    as_pid_1: bool,
    not_a_security_boundary: bool,
    disable_userns: bool,
    assert_userns_disabled: bool,
    level_prefix: bool,
    cap_add: Vec<OsString>,
    cap_drop: Vec<OsString>,
    seccomp_fds: Vec<RawFd>,
    userns_fd: Option<RawFd>,
    userns_after_setup_fd: Option<RawFd>,
    pidns_fd: Option<RawFd>,
    sync_fd: Option<RawFd>,
    block_fd: Option<RawFd>,
    userns_block_fd: Option<RawFd>,
    status_fd: Option<RawFd>,
    lock_files: Vec<PathBuf>,
    exec_label: Option<OsString>,
    file_label: Option<OsString>,
    command: Vec<OsString>,
}

impl Config {
    /// An empty sandbox: no namespaces, no mounts, no command.
    #[must_use]
    pub fn new() -> Config {
        Config::default()
    }

    // -- ordered operations --------------------------------------------------

    /// Add a bind mount.
    #[must_use]
    pub fn bind(mut self, bind: Bind) -> Config {
        self.ops.push(Op::Bind(bind));
        self
    }

    /// Bind the host path `src` on `dest`, writable. Shorthand for
    /// `bind(Bind::path(src, dest))`.
    #[must_use]
    pub fn bind_rw(self, src: impl AsRef<Path>, dest: impl AsRef<Path>) -> Config {
        self.bind(Bind::path(src, dest))
    }

    /// Bind the host path `src` on `dest`, read-only.
    #[must_use]
    pub fn bind_ro(self, src: impl AsRef<Path>, dest: impl AsRef<Path>) -> Config {
        self.bind(Bind::path(src, dest).read_only())
    }

    /// Remount `dest` read-only, without recursing into submounts.
    #[must_use]
    pub fn remount_ro(mut self, dest: impl AsRef<Path>) -> Config {
        self.ops.push(Op::RemountRo(dest.as_ref().to_owned()));
        self
    }

    /// Mount a tmpfs.
    #[must_use]
    pub fn tmpfs(mut self, tmpfs: Tmpfs) -> Config {
        self.ops.push(Op::Tmpfs(tmpfs));
        self
    }

    /// Create a directory, with the default mode.
    #[must_use]
    pub fn dir(mut self, dest: impl AsRef<Path>) -> Config {
        self.ops.push(Op::Dir {
            dest: dest.as_ref().to_owned(),
            perms: None,
        });
        self
    }

    /// Create a directory with an explicit mode.
    #[must_use]
    pub fn dir_with_perms(mut self, dest: impl AsRef<Path>, mode: u32) -> Config {
        self.ops.push(Op::Dir {
            dest: dest.as_ref().to_owned(),
            perms: Some(mode),
        });
        self
    }

    /// Copy the contents of `fd` to a new file at `dest`.
    #[must_use]
    pub fn file(mut self, fd: RawFd, dest: impl AsRef<Path>, perms: Option<u32>) -> Config {
        self.ops.push(Op::File {
            fd,
            dest: dest.as_ref().to_owned(),
            perms,
        });
        self
    }

    /// Copy the contents of `fd` to a file bind-mounted on `dest`.
    #[must_use]
    pub fn bind_data(
        mut self,
        fd: RawFd,
        dest: impl AsRef<Path>,
        read_only: bool,
        perms: Option<u32>,
    ) -> Config {
        self.ops.push(Op::BindData {
            fd,
            dest: dest.as_ref().to_owned(),
            read_only,
            perms,
        });
        self
    }

    /// Create a symbolic link at `dest` pointing at `target`.
    #[must_use]
    pub fn symlink(mut self, target: impl AsRef<Path>, dest: impl AsRef<Path>) -> Config {
        self.ops.push(Op::Symlink {
            target: target.as_ref().to_owned(),
            dest: dest.as_ref().to_owned(),
        });
        self
    }

    /// Mount a fresh procfs.
    #[must_use]
    pub fn proc(mut self, dest: impl AsRef<Path>) -> Config {
        self.ops.push(Op::Proc(dest.as_ref().to_owned()));
        self
    }

    /// Mount a minimal `/dev`.
    #[must_use]
    pub fn dev(mut self, dest: impl AsRef<Path>) -> Config {
        self.ops.push(Op::Dev(dest.as_ref().to_owned()));
        self
    }

    /// Mount a fresh mqueue.
    #[must_use]
    pub fn mqueue(mut self, dest: impl AsRef<Path>) -> Config {
        self.ops.push(Op::Mqueue(dest.as_ref().to_owned()));
        self
    }

    /// Change the mode of a path that already exists.
    #[must_use]
    pub fn chmod(mut self, mode: u32, path: impl AsRef<Path>) -> Config {
        self.ops.push(Op::Chmod {
            mode,
            path: path.as_ref().to_owned(),
        });
        self
    }

    /// Mount an overlay of `srcs` on `dest`.
    ///
    /// [`Overlay::Writable`] needs `rwsrc` and `workdir`; the other kinds
    /// ignore them. [`Overlay::ReadOnly`] needs at least two sources.
    #[must_use]
    pub fn overlay(
        mut self,
        kind: Overlay,
        srcs: impl IntoIterator<Item = PathBuf>,
        rwsrc: Option<PathBuf>,
        workdir: Option<PathBuf>,
        dest: impl AsRef<Path>,
    ) -> Config {
        self.ops.push(Op::Overlay {
            kind,
            srcs: srcs.into_iter().collect(),
            rwsrc,
            workdir,
            dest: dest.as_ref().to_owned(),
        });
        self
    }

    /// Set an environment variable for the sandboxed process.
    #[must_use]
    pub fn setenv(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Config {
        self.ops.push(Op::SetEnv {
            name: name.as_ref().to_owned(),
            value: value.as_ref().to_owned(),
        });
        self
    }

    /// Remove an environment variable.
    #[must_use]
    pub fn unsetenv(mut self, name: impl AsRef<OsStr>) -> Config {
        self.ops.push(Op::UnsetEnv(name.as_ref().to_owned()));
        self
    }

    /// Empty the environment.
    ///
    /// Ordered with respect to [`Config::setenv`] and [`Config::unsetenv`]: a
    /// `clear_env` after a `setenv` discards it, and before one keeps it.
    #[must_use]
    pub fn clear_env(mut self) -> Config {
        self.ops.push(Op::ClearEnv);
        self
    }

    // -- order-independent settings ------------------------------------------

    /// Create these namespaces, failing if the kernel refuses any of them.
    #[must_use]
    pub fn unshare(mut self, ns: Namespaces) -> Config {
        self.unshare |= ns;
        self
    }

    /// Create these namespaces if possible, continuing without any the kernel
    /// refuses.
    ///
    /// Only [`Namespaces::USER`] and [`Namespaces::CGROUP`] can be requested
    /// this way; the sandbox rejects the rest, because unsharing them either
    /// works or is a failure worth reporting, and quietly continuing would
    /// leave a weaker sandbox than asked for.
    #[must_use]
    pub fn unshare_if_possible(mut self, ns: Namespaces) -> Config {
        self.unshare_try |= ns;
        self
    }

    /// The uid inside the sandbox. Needs a user namespace.
    #[must_use]
    pub fn uid(mut self, uid: u32) -> Config {
        self.uid = Some(uid);
        self
    }

    /// The gid inside the sandbox. Needs a user namespace.
    #[must_use]
    pub fn gid(mut self, gid: u32) -> Config {
        self.gid = Some(gid);
        self
    }

    /// The hostname inside the sandbox. Needs a UTS namespace.
    #[must_use]
    pub fn hostname(mut self, name: impl AsRef<OsStr>) -> Config {
        self.hostname = Some(name.as_ref().to_owned());
        self
    }

    /// The working directory the sandboxed process starts in.
    #[must_use]
    pub fn chdir(mut self, dir: impl AsRef<Path>) -> Config {
        self.chdir = Some(dir.as_ref().to_owned());
        self
    }

    /// Override `argv[0]` of the sandboxed process.
    #[must_use]
    pub fn argv0(mut self, argv0: impl AsRef<OsStr>) -> Config {
        self.argv0 = Some(argv0.as_ref().to_owned());
        self
    }

    /// Put the sandbox in a new terminal session, disconnecting it from the
    /// controlling terminal.
    #[must_use]
    pub fn new_session(mut self) -> Config {
        self.new_session = true;
        self
    }

    /// `SIGKILL` the sandboxed process when this process dies.
    #[must_use]
    pub fn die_with_parent(mut self) -> Config {
        self.die_with_parent = true;
        self
    }

    /// Run the command as pid 1 rather than installing a reaper. Needs a pid
    /// namespace.
    #[must_use]
    pub fn as_pid_1(mut self) -> Config {
        self.as_pid_1 = true;
        self
    }

    /// Continue past setup steps that fail. Only for a sandbox that is not
    /// meant to be a security boundary.
    #[must_use]
    pub fn not_a_security_boundary(mut self) -> Config {
        self.not_a_security_boundary = true;
        self
    }

    /// Forbid further use of user namespaces inside the sandbox.
    #[must_use]
    pub fn disable_userns(mut self) -> Config {
        self.disable_userns = true;
        self
    }

    /// Fail unless user namespaces are already unusable inside the sandbox.
    #[must_use]
    pub fn assert_userns_disabled(mut self) -> Config {
        self.assert_userns_disabled = true;
        self
    }

    /// Prefix the sandbox's own diagnostics with a syslog severity.
    #[must_use]
    pub fn level_prefix(mut self) -> Config {
        self.level_prefix = true;
        self
    }

    /// Keep a capability when running as a privileged user.
    #[must_use]
    pub fn cap_add(mut self, cap: impl AsRef<OsStr>) -> Config {
        self.cap_add.push(cap.as_ref().to_owned());
        self
    }

    /// Drop a capability when running as a privileged user.
    #[must_use]
    pub fn cap_drop(mut self, cap: impl AsRef<OsStr>) -> Config {
        self.cap_drop.push(cap.as_ref().to_owned());
        self
    }

    /// Load a compiled cBPF seccomp program from `fd`. Repeatable.
    #[must_use]
    pub fn seccomp_fd(mut self, fd: RawFd) -> Config {
        self.seccomp_fds.push(fd);
        self
    }

    /// Join an existing user namespace instead of creating one.
    #[must_use]
    pub fn userns_fd(mut self, fd: RawFd) -> Config {
        self.userns_fd = Some(fd);
        self
    }

    /// Switch to this user namespace once setup has finished.
    #[must_use]
    pub fn userns_after_setup_fd(mut self, fd: RawFd) -> Config {
        self.userns_after_setup_fd = Some(fd);
        self
    }

    /// Use an existing pid namespace.
    #[must_use]
    pub fn pidns_fd(mut self, fd: RawFd) -> Config {
        self.pidns_fd = Some(fd);
        self
    }

    /// Hold this descriptor open for the lifetime of the sandbox.
    #[must_use]
    pub fn sync_fd(mut self, fd: RawFd) -> Config {
        self.sync_fd = Some(fd);
        self
    }

    /// Block until this descriptor has data before starting the sandbox.
    #[must_use]
    pub fn block_fd(mut self, fd: RawFd) -> Config {
        self.block_fd = Some(fd);
        self
    }

    /// Wait on this descriptor for an external process to set up the user
    /// namespace. Requires [`Config::status_fd`].
    #[must_use]
    pub fn userns_block_fd(mut self, fd: RawFd) -> Config {
        self.userns_block_fd = Some(fd);
        self
    }

    /// Report the sandbox's status to this descriptor as JSON Lines.
    #[must_use]
    pub fn status_fd(mut self, fd: RawFd) -> Config {
        self.status_fd = Some(fd);
        self
    }

    /// Hold a lock on this path for the lifetime of the sandbox.
    #[must_use]
    pub fn lock_file(mut self, path: impl AsRef<Path>) -> Config {
        self.lock_files.push(path.as_ref().to_owned());
        self
    }

    /// The `SELinux` label to exec the sandboxed process under.
    #[must_use]
    pub fn exec_label(mut self, label: impl AsRef<OsStr>) -> Config {
        self.exec_label = Some(label.as_ref().to_owned());
        self
    }

    /// The `SELinux` label for files the sandbox creates.
    #[must_use]
    pub fn file_label(mut self, label: impl AsRef<OsStr>) -> Config {
        self.file_label = Some(label.as_ref().to_owned());
        self
    }

    /// The command to run inside the sandbox, and its arguments.
    #[must_use]
    pub fn command<I, S>(mut self, command: I) -> Config
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command = command.into_iter().map(|a| a.as_ref().to_owned()).collect();
        self
    }

    // -- serialisation -------------------------------------------------------

    /// The arguments that describe this sandbox, as the parser reads them.
    ///
    /// `argv[0]` is not included: this is the option vector, starting at the
    /// first option. Nothing here touches the system -- no descriptor is
    /// opened, duplicated or examined.
    #[must_use]
    pub fn to_args(&self) -> Vec<OsString> {
        let mut out: Vec<OsString> = Vec::new();
        self.push_settings(&mut out);
        self.push_ops(&mut out);

        // Always terminate the options, so a command whose name begins with a
        // dash is still a command.
        out.push(OsString::from("--"));
        out.extend(self.command.iter().cloned());
        out
    }

    /// A [`Command`] that builds this sandbox, using the sandbox binary at
    /// `program`.
    ///
    /// The sandbox runs in its own process, and has to. Building one takes over
    /// the process that does it: that process becomes the monitor and reaper
    /// for everything inside the sandbox, blocks until the sandboxed program
    /// exits, reaps whatever zombies it finds along the way, blocks `SIGCHLD`,
    /// and latches `PR_SET_NO_NEW_PRIVS`, which cannot be undone. None of that
    /// is something a library may do to its caller, so this hands the job to a
    /// separate process rather than borrowing yours.
    ///
    /// `program` is the path to the `sandbox` executable. There is no default:
    /// `/proc/self/exe` is only correct when the calling program *is* `sandbox`,
    /// which is the one case that does not need this method, so guessing would
    /// be wrong exactly where it matters.
    ///
    /// The returned `Command` is ordinary and unconfigured beyond its
    /// arguments. Redirect its streams, set its environment and run it with
    /// [`spawn`], [`output`] or [`status`] as usual -- the sandbox inherits
    /// whatever stdio the `Command` is given, and passes it on to the program
    /// inside.
    ///
    /// Arguments are passed on the command line, so they are subject to
    /// `ARG_MAX` and visible in `ps`. A caller wanting neither can write
    /// [`to_args`] NUL-separated into a descriptor of its own and invoke
    /// `--args` against that instead; this method deliberately does not do so
    /// behind your back, since it would mean opening and owning a descriptor
    /// you did not ask for.
    ///
    /// [`spawn`]: Command::spawn
    /// [`output`]: Command::output
    /// [`status`]: Command::status
    /// [`to_args`]: Config::to_args
    #[must_use]
    pub fn to_command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut cmd = Command::new(program);
        cmd.args(self.to_args());
        cmd
    }

    /// The order-independent settings. Emitted first purely for readability.
    fn push_settings(&self, out: &mut Vec<OsString>) {
        let mut flag = |name: &str, on: bool| {
            if on {
                out.push(OsString::from(name));
            }
        };
        flag("--level-prefix", self.level_prefix);
        flag("--new-session", self.new_session);
        flag("--die-with-parent", self.die_with_parent);
        flag("--as-pid-1", self.as_pid_1);
        flag("--not-a-security-boundary", self.not_a_security_boundary);
        flag("--disable-userns", self.disable_userns);
        flag("--assert-userns-disabled", self.assert_userns_disabled);

        if let Some(list) = self.unshare.to_list() {
            push_val(out, "--unshare", list);
        }
        if let Some(list) = self.unshare_try.to_list() {
            push_val(out, "--unshare:try", list);
        }

        if let Some(uid) = self.uid {
            push_val(out, "--uid", uid.to_string());
        }
        if let Some(gid) = self.gid {
            push_val(out, "--gid", gid.to_string());
        }
        if let Some(name) = &self.hostname {
            push_val(out, "--hostname", name);
        }
        if let Some(dir) = &self.chdir {
            push_val(out, "--chdir", dir);
        }
        if let Some(argv0) = &self.argv0 {
            push_val(out, "--argv0", argv0);
        }
        if let Some(label) = &self.exec_label {
            push_val(out, "--exec-label", label);
        }
        if let Some(label) = &self.file_label {
            push_val(out, "--file-label", label);
        }

        for cap in &self.cap_add {
            push_val(out, "--cap-add", cap);
        }
        for cap in &self.cap_drop {
            push_val(out, "--cap-drop", cap);
        }
        for path in &self.lock_files {
            push_val(out, "--lock-file", path);
        }
        for fd in &self.seccomp_fds {
            push_val(out, "--seccomp", fd.to_string());
        }

        for (name, fd) in [
            ("--userns", self.userns_fd),
            ("--userns:after-setup", self.userns_after_setup_fd),
            ("--pidns", self.pidns_fd),
            ("--sync-fd", self.sync_fd),
            ("--block-fd", self.block_fd),
            ("--userns-block-fd", self.userns_block_fd),
            ("--status-fd", self.status_fd),
        ] {
            if let Some(fd) = fd {
                push_val(out, name, fd.to_string());
            }
        }
    }

    /// The ordered operations, in the order they were added.
    fn push_ops(&self, out: &mut Vec<OsString>) {
        for op in &self.ops {
            match op {
                Op::Bind(bind) => {
                    out.push(OsString::from(format!("--bind{}", bind.suffix())));
                    match &bind.source {
                        Source::Path(p) => out.push(p.clone().into_os_string()),
                        Source::Fd(fd) => out.push(OsString::from(fd.to_string())),
                    }
                    out.push(bind.dest.clone().into_os_string());
                }
                Op::RemountRo(dest) => push_val(out, "--remount-ro", dest),
                Op::Tmpfs(tmpfs) => {
                    let mut mods: Vec<String> = Vec::new();
                    if let Some(mode) = tmpfs.perms {
                        mods.push(format!("perms={}", octal(mode)));
                    }
                    if let Some(size) = tmpfs.size {
                        mods.push(format!("size={size}"));
                    }
                    out.push(OsString::from(format!("--tmpfs{}", suffix(&mods))));
                    out.push(tmpfs.dest.clone().into_os_string());
                }
                Op::Dir { dest, perms } => {
                    let mods = perms.map_or_else(Vec::new, |m| vec![format!("perms={}", octal(m))]);
                    out.push(OsString::from(format!("--dir{}", suffix(&mods))));
                    out.push(dest.clone().into_os_string());
                }
                Op::File { fd, dest, perms } => {
                    let mods = perms.map_or_else(Vec::new, |m| vec![format!("perms={}", octal(m))]);
                    out.push(OsString::from(format!("--file{}", suffix(&mods))));
                    out.push(OsString::from(fd.to_string()));
                    out.push(dest.clone().into_os_string());
                }
                Op::BindData {
                    fd,
                    dest,
                    read_only,
                    perms,
                } => {
                    let mut mods: Vec<String> = Vec::new();
                    if *read_only {
                        mods.push("ro".to_string());
                    }
                    if let Some(mode) = perms {
                        mods.push(format!("perms={}", octal(*mode)));
                    }
                    out.push(OsString::from(format!("--bind-data{}", suffix(&mods))));
                    out.push(OsString::from(fd.to_string()));
                    out.push(dest.clone().into_os_string());
                }
                Op::Symlink { target, dest } => {
                    out.push(OsString::from("--symlink"));
                    out.push(target.clone().into_os_string());
                    out.push(dest.clone().into_os_string());
                }
                Op::Proc(dest) => push_val(out, "--proc", dest),
                Op::Dev(dest) => push_val(out, "--dev", dest),
                Op::Mqueue(dest) => push_val(out, "--mqueue", dest),
                Op::Chmod { mode, path } => {
                    out.push(OsString::from("--chmod"));
                    out.push(OsString::from(octal(*mode)));
                    out.push(path.clone().into_os_string());
                }
                Op::Overlay {
                    kind,
                    srcs,
                    rwsrc,
                    workdir,
                    dest,
                } => {
                    // The sources have to immediately precede the mount that
                    // consumes them, which is what makes overlays an ordered op
                    // rather than a set of fields.
                    for src in srcs {
                        push_val(out, "--overlay-src", src);
                    }
                    match kind {
                        Overlay::Writable => {
                            out.push(OsString::from("--overlay"));
                            if let Some(rwsrc) = rwsrc {
                                out.push(rwsrc.clone().into_os_string());
                            }
                            if let Some(workdir) = workdir {
                                out.push(workdir.clone().into_os_string());
                            }
                            out.push(dest.clone().into_os_string());
                        }
                        Overlay::Tmp => push_val(out, "--tmp-overlay", dest),
                        Overlay::ReadOnly => push_val(out, "--ro-overlay", dest),
                    }
                }
                Op::SetEnv { name, value } => {
                    out.push(OsString::from("--setenv"));
                    out.push(name.clone());
                    out.push(value.clone());
                }
                Op::UnsetEnv(name) => push_val(out, "--unsetenv", name),
                Op::ClearEnv => out.push(OsString::from("--clearenv")),
            }
        }
    }
}

/// `--name VALUE`.
fn push_val(out: &mut Vec<OsString>, name: &str, value: impl AsRef<OsStr>) {
    out.push(OsString::from(name));
    out.push(value.as_ref().to_owned());
}

/// A `:a,b` suffix, or nothing when there are no modifiers.
fn suffix(mods: &[String]) -> String {
    if mods.is_empty() {
        String::new()
    } else {
        format!(":{}", mods.join(","))
    }
}

/// A mode as the parser reads it: octal, with a leading zero for the common
/// three-digit case so it is unmistakable.
fn octal(mode: u32) -> String {
    format!("{mode:04o}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(cfg: &Config) -> Vec<String> {
        cfg.to_args()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn an_empty_config_is_just_the_terminator() {
        assert_eq!(args(&Config::new()), ["--"]);
    }

    #[test]
    fn bind_modifiers_become_a_suffix() {
        assert_eq!(
            args(&Config::new().bind_rw("/a", "/b")),
            ["--bind", "/a", "/b", "--"]
        );
        assert_eq!(
            args(&Config::new().bind_ro("/a", "/b")),
            ["--bind:ro", "/a", "/b", "--"]
        );
        assert_eq!(
            args(&Config::new().bind(Bind::path("/a", "/b").devices().tolerate_missing())),
            ["--bind:dev,try", "/a", "/b", "--"]
        );
        // A descriptor source adds `fd` and emits the number in place of a path.
        assert_eq!(
            args(&Config::new().bind(Bind::fd(3, "/data").read_only())),
            ["--bind:ro,fd", "3", "/data", "--"]
        );
    }

    #[test]
    fn tmpfs_and_dir_modifiers_are_key_values() {
        assert_eq!(
            args(&Config::new().tmpfs(Tmpfs::new("/t"))),
            ["--tmpfs", "/t", "--"]
        );
        assert_eq!(
            args(&Config::new().tmpfs(Tmpfs::new("/t").perms(0o700).size(131_072))),
            ["--tmpfs:perms=0700,size=131072", "/t", "--"]
        );
        assert_eq!(
            args(&Config::new().dir_with_perms("/d", 0o750)),
            ["--dir:perms=0750", "/d", "--"]
        );
    }

    /// The namespace list is always spelled out. `all` additionally means "best
    /// effort for user and cgroup", so emitting it for a caller who asked for
    /// everything would quietly weaken two of them.
    #[test]
    fn namespaces_are_never_abbreviated_to_all() {
        assert_eq!(
            args(&Config::new().unshare(Namespaces::all())),
            ["--unshare", "user,ipc,pid,net,uts,cgroup", "--"]
        );
        assert_eq!(
            args(&Config::new().unshare(Namespaces::all() - Namespaces::NET)),
            ["--unshare", "user,ipc,pid,uts,cgroup", "--"]
        );
        // The two sets are independent options.
        assert_eq!(
            args(
                &Config::new()
                    .unshare(Namespaces::PID)
                    .unshare_if_possible(Namespaces::USER | Namespaces::CGROUP)
            ),
            ["--unshare", "pid", "--unshare:try", "user,cgroup", "--"]
        );
    }

    /// Environment operations are ordered with respect to each other, because
    /// the sandbox applies them in the order given.
    #[test]
    fn environment_operations_keep_their_order() {
        assert_eq!(
            args(&Config::new().setenv("A", "1").clear_env().setenv("B", "2")),
            [
                "--setenv",
                "A",
                "1",
                "--clearenv",
                "--setenv",
                "B",
                "2",
                "--"
            ]
        );
        assert_eq!(
            args(&Config::new().clear_env().setenv("A", "1")),
            ["--clearenv", "--setenv", "A", "1", "--"]
        );
    }

    /// Filesystem operations keep their order too: binding over a path and then
    /// mounting a tmpfs on it is not the same as the reverse.
    #[test]
    fn filesystem_operations_keep_their_order() {
        assert_eq!(
            args(&Config::new().bind_ro("/a", "/x").tmpfs(Tmpfs::new("/x"))),
            ["--bind:ro", "/a", "/x", "--tmpfs", "/x", "--"]
        );
        assert_eq!(
            args(&Config::new().tmpfs(Tmpfs::new("/x")).bind_ro("/a", "/x")),
            ["--tmpfs", "/x", "--bind:ro", "/a", "/x", "--"]
        );
    }

    /// An overlay's sources must immediately precede the mount that consumes
    /// them, which is why they travel with it.
    #[test]
    fn overlay_sources_precede_their_mount() {
        let cfg = Config::new().overlay(
            Overlay::ReadOnly,
            [PathBuf::from("/lower"), PathBuf::from("/upper")],
            None,
            None,
            "/merged",
        );
        assert_eq!(
            args(&cfg),
            [
                "--overlay-src",
                "/lower",
                "--overlay-src",
                "/upper",
                "--ro-overlay",
                "/merged",
                "--"
            ]
        );
    }

    #[test]
    fn the_command_follows_the_terminator() {
        let cfg = Config::new()
            .bind_ro("/usr", "/usr")
            .command(["/bin/sh", "-c", "echo hi"]);
        assert_eq!(
            args(&cfg),
            [
                "--bind:ro",
                "/usr",
                "/usr",
                "--",
                "/bin/sh",
                "-c",
                "echo hi"
            ]
        );
    }

    /// A command whose name starts with a dash is still a command, which is
    /// what the unconditional terminator is for.
    #[test]
    fn a_dash_leading_command_survives() {
        let cfg = Config::new().command(["-weird-name", "--not-an-option"]);
        assert_eq!(args(&cfg), ["--", "-weird-name", "--not-an-option"]);
    }

    /// Arguments are bytes. A path that is not valid UTF-8 has to survive
    /// serialisation untouched.
    #[test]
    fn non_utf8_paths_survive() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let odd = PathBuf::from(OsString::from_vec(b"/inv\xffalid".to_vec()));
        let cfg = Config::new().bind_ro(&odd, &odd);
        let out = cfg.to_args();
        assert_eq!(out[1].as_bytes(), b"/inv\xffalid");
        assert_eq!(out[2].as_bytes(), b"/inv\xffalid");
    }

    #[test]
    fn descriptor_options_emit_their_number() {
        let cfg = Config::new()
            .seccomp_fd(4)
            .seccomp_fd(5)
            .status_fd(9)
            .userns_fd(3)
            .userns_after_setup_fd(7);
        let a = args(&cfg);
        assert!(a.windows(2).any(|w| w == ["--seccomp", "4"]));
        assert!(a.windows(2).any(|w| w == ["--seccomp", "5"]));
        assert!(a.windows(2).any(|w| w == ["--status-fd", "9"]));
        assert!(a.windows(2).any(|w| w == ["--userns", "3"]));
        assert!(a.windows(2).any(|w| w == ["--userns:after-setup", "7"]));
    }
}
