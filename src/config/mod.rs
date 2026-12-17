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
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;

mod document;
mod hardening;
mod paths;
mod spawn;
mod spec;

pub use document::Document;
pub use spawn::Sandbox;
use spec::Op;
pub use spec::{Bind, BindOpts, Namespaces, Overlay, Rights, TcpRights, Tmpfs};

use crate::error::Result;
use crate::limits;
use crate::seccomp_profile::Profile;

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
    umask: Option<u32>,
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
    landlock: Vec<(PathBuf, Rights)>,
    landlock_tcp: Vec<(u16, TcpRights)>,
    limits: Vec<limits::Request>,
    seccomp_profiles: Vec<Profile>,
    apparmor_profile: Option<OsString>,
    seccomp_fds: Vec<RawFd>,
    userns_fd: Option<RawFd>,
    userns_after_setup_fd: Option<RawFd>,
    pidns_fd: Option<RawFd>,
    sync_fds: Vec<RawFd>,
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
    /// `srcs` are the read-only layers, in the kernel's order: the first is
    /// the topmost, so a path present in more than one is read from the
    /// earliest listed.
    ///
    /// [`Overlay::Writable`] needs `rwsrc` and `workdir`; the other kinds
    /// ignore them. [`Overlay::ReadOnly`] needs at least two sources, which is
    /// the kernel's requirement for an overlay with no writable layer.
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

    /// The initial file creation mask (octal `0o000..=0o777`) of the sandboxed
    /// command. Does not affect permissions of paths created during setup.
    //
    // [spec:sandbox:req:lifecycle.umask]
    #[must_use]
    pub fn umask(mut self, mask: u32) -> Config {
        self.umask = Some(mask);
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

    // -- descriptors ---------------------------------------------------------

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

    /// Hold this descriptor open for the lifetime of the sandbox. Repeatable.
    //
    // [spec:sandbox:req:fd.multiple-sync-fd]
    #[must_use]
    pub fn sync_fd(mut self, fd: RawFd) -> Config {
        self.sync_fds.push(fd);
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
    ///
    /// # Errors
    ///
    /// Returns an error for a path this option syntax cannot express: one
    /// containing `:`, which is a field separator here and has no escape. The
    /// command line refuses such a path too, so this keeps a `Config` from
    /// expressing something the parser cannot read back the same way.
    pub fn to_args(&self) -> Result<Vec<OsString>> {
        self.check_expressible()?;

        let mut out: Vec<OsString> = Vec::new();
        self.push_settings(&mut out);
        self.push_ops(&mut out);

        // Always terminate the options, so a command whose name begins with a
        // dash is still a command.
        out.push(OsString::from("--"));
        out.extend(self.command.iter().cloned());
        Ok(out)
    }

    /// A [`Command`] that runs this sandbox by invoking a separately installed
    /// `sandbox` executable at `program`.
    ///
    /// This is for driving an installed binary, not for embedding. To build a
    /// sandbox from inside your own program -- no executable, no command line,
    /// no version coupling between the two -- use [`Config::spawn`].
    ///
    /// `program` has no default. `/proc/self/exe` is only correct when the
    /// calling program *is* `sandbox`, so guessing would be wrong exactly where
    /// it matters.
    ///
    /// The returned `Command` is ordinary and unconfigured beyond its
    /// arguments. Redirect its streams, set its environment and run it with
    /// [`spawn`], [`output`] or [`status`] as usual.
    ///
    /// Arguments go on the command line, so they are subject to `ARG_MAX` and
    /// visible in `ps`. [`Config::spawn`] has neither problem, since it never
    /// serialises anything to a command line at all.
    ///
    /// [`spawn`]: Command::spawn
    /// [`output`]: Command::output
    /// [`status`]: Command::status
    ///
    /// # Errors
    ///
    /// As [`Config::to_args`].
    pub fn to_command(&self, program: impl AsRef<OsStr>) -> Result<Command> {
        let mut cmd = Command::new(program);
        cmd.args(self.to_args()?);
        Ok(cmd)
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
        if let Some(mask) = self.umask {
            push_val(out, "--umask", octal(mask));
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

        self.push_hardening(out);
        for fd in &self.seccomp_fds {
            push_val(out, "--seccomp", fd.to_string());
        }
        for fd in &self.sync_fds {
            push_val(out, "--sync-fd", fd.to_string());
        }

        for (name, fd) in [
            ("--userns", self.userns_fd),
            ("--userns:after-setup", self.userns_after_setup_fd),
            ("--pidns", self.pidns_fd),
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
                    out.push(OsString::from("--bind"));
                    out.push(bind.to_spec());
                }
                Op::RemountRo(dest) => push_val(out, "--remount-ro", dest),
                Op::Tmpfs(tmpfs) => {
                    let mut opts: Vec<String> = Vec::new();
                    if let Some(mode) = tmpfs.perms {
                        opts.push(format!("perms={}", octal(mode)));
                    }
                    if let Some(size) = tmpfs.size {
                        opts.push(format!("size={size}"));
                    }
                    out.push(OsString::from("--tmpfs"));
                    out.push(spec(&[tmpfs.dest.as_os_str()], &opts));
                }
                Op::Dir { dest, perms } => {
                    let opts = perms.map_or_else(Vec::new, |m| vec![format!("perms={}", octal(m))]);
                    out.push(OsString::from("--dir"));
                    out.push(spec(&[dest.as_os_str()], &opts));
                }
                Op::File { fd, dest, perms } => {
                    let opts = perms.map_or_else(Vec::new, |m| vec![format!("perms={}", octal(m))]);
                    out.push(OsString::from("--file"));
                    out.push(spec(
                        &[OsStr::new(&fd.to_string()), dest.as_os_str()],
                        &opts,
                    ));
                }
                Op::BindData {
                    fd,
                    dest,
                    read_only,
                    perms,
                } => {
                    let mut opts: Vec<String> = Vec::new();
                    if *read_only {
                        opts.push("ro".to_string());
                    }
                    if let Some(mode) = perms {
                        opts.push(format!("perms={}", octal(*mode)));
                    }
                    out.push(OsString::from("--bind-data"));
                    out.push(spec(
                        &[OsStr::new(&fd.to_string()), dest.as_os_str()],
                        &opts,
                    ));
                }
                Op::Symlink { target, dest } => {
                    out.push(OsString::from("--symlink"));
                    out.push(spec(&[target.as_os_str(), dest.as_os_str()], &[]));
                }
                Op::Proc(dest) => push_val(out, "--proc", dest),
                Op::Dev(dest) => push_val(out, "--dev", dest),
                Op::Mqueue(dest) => push_val(out, "--mqueue", dest),
                Op::Chmod { mode, path } => {
                    out.push(OsString::from("--chmod"));
                    out.push(spec(&[OsStr::new(&octal(*mode)), path.as_os_str()], &[]));
                }
                Op::Overlay {
                    kind,
                    srcs,
                    rwsrc,
                    workdir,
                    dest,
                } => {
                    out.push(OsString::from("--overlay"));
                    out.push(overlay_options(
                        *kind,
                        srcs,
                        rwsrc.as_ref(),
                        workdir.as_ref(),
                    ));
                    out.push(dest.clone().into_os_string());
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

/// overlayfs's own option string, as `mount -t overlay -o` takes it.
///
/// The layer list lives inside `lowerdir=`, which is where the kernel already
/// put it -- nothing here had to invent a way to write a variable-length list.
fn overlay_options(
    kind: Overlay,
    srcs: &[PathBuf],
    rwsrc: Option<&PathBuf>,
    workdir: Option<&PathBuf>,
) -> OsString {
    let mut opts: Vec<u8> = b"lowerdir=".to_vec();
    for (i, src) in srcs.iter().enumerate() {
        if i > 0 {
            opts.push(b':');
        }
        escape_mount_option(&mut opts, src.as_os_str().as_bytes());
    }
    match kind {
        Overlay::Writable => {
            if let Some(rwsrc) = rwsrc {
                opts.extend_from_slice(b",upperdir=");
                escape_mount_option(&mut opts, rwsrc.as_os_str().as_bytes());
            }
            if let Some(workdir) = workdir {
                opts.extend_from_slice(b",workdir=");
                escape_mount_option(&mut opts, workdir.as_os_str().as_bytes());
            }
        }
        // Writes go to a directory the sandbox makes on its own root, so they
        // are discarded when it exits.
        Overlay::Tmp => opts.extend_from_slice(b",tmpdir="),
        // No writable layer at all is what read-only means to the kernel too.
        Overlay::ReadOnly => {}
    }
    OsString::from_vec(opts)
}

/// Append a path to an overlayfs option string, escaping the bytes the kernel's
/// option parser treats as structure.
///
/// `,` separates options and `:` separates `lowerdir` layers, so a path
/// containing either would be read as more options than were meant. `\` has to
/// be escaped for the escape itself to be unambiguous.
fn escape_mount_option(out: &mut Vec<u8>, path: &[u8]) {
    for &b in path {
        if matches!(b, b'\\' | b',' | b':') {
            out.push(b'\\');
        }
        out.push(b);
    }
}

/// A `FIELD:FIELD[:OPTS]` specification.
///
/// Joined as bytes, because the fields are paths: any sequence of bytes but
/// NUL, and not required to be UTF-8. The options field is omitted when empty
/// rather than left as a trailing colon.
fn spec(fields: &[&OsStr], opts: &[String]) -> OsString {
    let mut out: Vec<u8> = Vec::new();
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.extend_from_slice(field.as_bytes());
    }
    if !opts.is_empty() {
        out.push(b':');
        out.extend_from_slice(opts.join(",").as_bytes());
    }
    OsString::from_vec(out)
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
            .expect("the paths in these tests are expressible")
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn an_empty_config_is_just_the_terminator() {
        assert_eq!(args(&Config::new()), ["--"]);
    }

    /// A bind is one `SRC:DEST[:OPTS]` argument, in the shape docker's -v
    /// popularised.
    #[test]
    fn a_bind_is_one_spec() {
        assert_eq!(
            args(&Config::new().bind_rw("/a", "/b")),
            ["--bind", "/a:/b", "--"]
        );
        assert_eq!(
            args(&Config::new().bind_ro("/a", "/b")),
            ["--bind", "/a:/b:ro", "--"]
        );
        assert_eq!(
            args(&Config::new().bind(Bind::path("/a", "/b").devices().tolerate_missing())),
            ["--bind", "/a:/b:dev,try", "--"]
        );
        // A descriptor source adds `fd` and takes the number in place of a path.
        assert_eq!(
            args(&Config::new().bind(Bind::fd(3, "/data").read_only())),
            ["--bind", "3:/data:ro,fd", "--"]
        );
    }

    /// Every operand-bearing option takes one colon-separated specification,
    /// with the options as a trailing field. Omitted entirely when empty, so
    /// there is no dangling colon.
    #[test]
    fn operands_are_one_specification() {
        assert_eq!(
            args(&Config::new().tmpfs(Tmpfs::new("/t"))),
            ["--tmpfs", "/t", "--"]
        );
        assert_eq!(
            args(&Config::new().tmpfs(Tmpfs::new("/t").perms(0o700).size(131_072))),
            ["--tmpfs", "/t:perms=0700,size=131072", "--"]
        );
        assert_eq!(
            args(&Config::new().dir_with_perms("/d", 0o750)),
            ["--dir", "/d:perms=0750", "--"]
        );
        assert_eq!(
            args(&Config::new().file(3, "/f", Some(0o600))),
            ["--file", "3:/f:perms=0600", "--"]
        );
        assert_eq!(
            args(&Config::new().bind_data(4, "/d", true, None)),
            ["--bind-data", "4:/d:ro", "--"]
        );
        assert_eq!(
            args(&Config::new().symlink("usr/bin", "/bin")),
            ["--symlink", "usr/bin:/bin", "--"]
        );
        assert_eq!(
            args(&Config::new().chmod(0o700, "/p")),
            ["--chmod", "0700:/p", "--"]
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
            ["--bind", "/a:/x:ro", "--tmpfs", "/x", "--"]
        );
        assert_eq!(
            args(&Config::new().tmpfs(Tmpfs::new("/x")).bind_ro("/a", "/x")),
            ["--tmpfs", "/x", "--bind", "/a:/x:ro", "--"]
        );
    }

    /// An overlay is one option string in the kernel's own vocabulary, with the
    /// layer list inside `lowerdir=` where the kernel already put it.
    #[test]
    fn an_overlay_speaks_the_kernels_option_syntax() {
        let ro = Config::new().overlay(
            Overlay::ReadOnly,
            [PathBuf::from("/lower"), PathBuf::from("/upper")],
            None,
            None,
            "/merged",
        );
        assert_eq!(
            args(&ro),
            ["--overlay", "lowerdir=/lower:/upper", "/merged", "--"]
        );

        // A writable overlay names its upper and work directories, as
        // `mount -o upperdir=,workdir=` does.
        let rw = Config::new().overlay(
            Overlay::Writable,
            [PathBuf::from("/lower")],
            Some(PathBuf::from("/rw")),
            Some(PathBuf::from("/work")),
            "/merged",
        );
        assert_eq!(
            args(&rw),
            [
                "--overlay",
                "lowerdir=/lower,upperdir=/rw,workdir=/work",
                "/merged",
                "--"
            ]
        );

        // A throwaway upper has no kernel spelling, so it has ours.
        let tmp = Config::new().overlay(
            Overlay::Tmp,
            [PathBuf::from("/lower")],
            None,
            None,
            "/merged",
        );
        assert_eq!(
            args(&tmp),
            ["--overlay", "lowerdir=/lower,tmpdir=", "/merged", "--"]
        );
    }

    /// A path containing an option separator is escaped on the way out, so the
    /// kernel reads one layer rather than two.
    #[test]
    fn overlay_paths_are_escaped() {
        let odd = Config::new().overlay(
            Overlay::Tmp,
            [PathBuf::from("/co:lon"), PathBuf::from("/com,ma")],
            None,
            None,
            "/merged",
        );
        assert_eq!(
            args(&odd),
            [
                "--overlay",
                r"lowerdir=/co\:lon:/com\,ma,tmpdir=",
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
            ["--bind", "/usr:/usr:ro", "--", "/bin/sh", "-c", "echo hi"]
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
        let out = cfg
            .to_args()
            .expect("a non-UTF-8 path is still expressible");
        // The spec is bytes joined on a byte, so both odd paths survive inside
        // the one argument. Invalid UTF-8 is not the same as inexpressible:
        // only a colon is refused, and this path has none.
        assert_eq!(out[1].as_bytes(), b"/inv\xffalid:/inv\xffalid:ro");
    }

    #[test]
    fn descriptor_options_emit_their_number() {
        let cfg = Config::new()
            .seccomp_fd(4)
            .seccomp_fd(5)
            .sync_fd(6)
            .sync_fd(8)
            .status_fd(9)
            .userns_fd(3)
            .userns_after_setup_fd(7);
        let a = args(&cfg);
        assert!(a.windows(2).any(|w| w == ["--seccomp", "4"]));
        assert!(a.windows(2).any(|w| w == ["--seccomp", "5"]));
        assert!(a.windows(2).any(|w| w == ["--sync-fd", "6"]));
        assert!(a.windows(2).any(|w| w == ["--sync-fd", "8"]));
        assert!(a.windows(2).any(|w| w == ["--status-fd", "9"]));
        assert!(a.windows(2).any(|w| w == ["--userns", "3"]));
        assert!(a.windows(2).any(|w| w == ["--userns:after-setup", "7"]));
    }
}
