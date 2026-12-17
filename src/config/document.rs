//! Reading a sandbox description from a TOML document.
//!
//! This is the third way to describe a sandbox, after the command line and
//! [`Config`], and it is deliberately not a third reading of what the options
//! mean. A document becomes a [`Config`], which becomes the argument vector the
//! ordinary parser reads, so there is one implementation of every option's
//! meaning and a document cannot express anything the command line cannot.
//!
//! Two things a document may not contain, and both exclusions are the same
//! shape of reason. A descriptor number belongs to the process that opened it
//! and means something different on every invocation, so a file naming one
//! describes nothing durable. The command is excluded so that handing someone a
//! configuration file is not the same as handing them a program.
//!
//! Paths here are `String`, and so UTF-8, because TOML is. The command line
//! still takes the arbitrary bytes Linux allows in a path; a document simply
//! cannot describe such a sandbox, which is within its remit of expressing no
//! more than the command line does.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use super::Config;
use super::spec::{Bind, BindOpts, Overlay, Rights, TcpRights, Tmpfs, right_by_name};
use crate::error::{Error, Result};
use crate::limits;
use crate::seccomp_profile::Profile;

/// A sandbox description read from a file.
//
// [spec:sandbox:def:config-file.document]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Document {
    /// Settings that are not order-sensitive.
    #[serde(default)]
    sandbox: Settings,
    /// The filesystem and environment operations, in the order they apply.
    #[serde(default)]
    op: Vec<Operation>,
    /// Where the document was read from, carried so that a fault found after
    /// parsing can still say which file it was in.
    #[serde(skip)]
    source: PathBuf,
}

/// The order-independent settings, from the `[sandbox]` table.
///
/// A table rather than bare top-level keys because TOML requires those to
/// precede every table: with settings at the top level, moving an operation
/// above them would break the document.
//
// [spec:sandbox:syn:config-file.schema]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
#[allow(
    clippy::struct_excessive_bools,
    reason = "these mirror the independent switches of Config, one key per switch; a document is read by people, and folding them into a flag list would make it worse to write"
)]
struct Settings {
    #[serde(default)]
    unshare: Vec<String>,
    #[serde(default)]
    unshare_try: Vec<String>,
    uid: Option<u32>,
    gid: Option<u32>,
    hostname: Option<String>,
    chdir: Option<PathBuf>,
    umask: Option<u32>,
    argv0: Option<String>,
    #[serde(default)]
    new_session: bool,
    #[serde(default)]
    die_with_parent: bool,
    #[serde(default)]
    as_pid_1: bool,
    #[serde(default)]
    not_a_security_boundary: bool,
    #[serde(default)]
    disable_userns: bool,
    #[serde(default)]
    assert_userns_disabled: bool,
    #[serde(default)]
    level_prefix: bool,
    #[serde(default)]
    cap_add: Vec<String>,
    #[serde(default)]
    cap_drop: Vec<String>,
    #[serde(default)]
    lock_file: Vec<PathBuf>,
    exec_label: Option<String>,
    file_label: Option<String>,

    // The hardening controls. These are what a long command line is mostly
    // made of, so they are written as tables and lists rather than as the
    // colon-separated specifications their command-line forms take.
    //
    // [spec:sandbox:syn:config-file.hardening-shape]
    /// Landlock filesystem rules, keyed by the path they are beneath. A map
    /// because a ruleset is a set: order between rules carries nothing, and
    /// naming one path twice is a mistake TOML refuses on the document's
    /// behalf. Sorted, so the arguments a document produces are the same every
    /// time it is read.
    #[serde(default)]
    landlock: BTreeMap<String, Vec<String>>,
    /// Landlock TCP rules, keyed by port.
    #[serde(default)]
    landlock_tcp: BTreeMap<String, Vec<String>>,
    /// Resource limits, keyed by the name `ulimit` uses. A count is a number
    /// and a size may be either a number or a string carrying a `K`, `M` or
    /// `G` suffix.
    #[serde(default)]
    limits: BTreeMap<String, LimitValue>,
    #[serde(default)]
    seccomp_profiles: Vec<String>,
    apparmor_profile: Option<String>,
}

/// A limit's value, as either of the two things it is natural to write.
///
/// `nproc = 64` and `as = "1G"` are both what someone reaches for, and the
/// suffix is only expressible in a string, TOML having no syntax for it.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LimitValue {
    Count(u64),
    Text(String),
}

impl std::fmt::Display for LimitValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LimitValue::Count(n) => write!(f, "{n}"),
            LimitValue::Text(s) => write!(f, "{s}"),
        }
    }
}

/// One filesystem or environment operation.
///
/// A single tagged array rather than an array per kind: order between kinds is
/// semantic, and per-kind arrays would preserve it only within a kind.
//
// [spec:sandbox:syn:config-file.schema]
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields, rename_all = "kebab-case")]
enum Operation {
    Bind {
        src: PathBuf,
        dst: PathBuf,
        #[serde(default)]
        opts: Vec<String>,
    },
    RemountRo {
        dst: PathBuf,
    },
    Tmpfs {
        dst: PathBuf,
        size: Option<u64>,
        perms: Option<u32>,
    },
    Dir {
        dst: PathBuf,
        perms: Option<u32>,
    },
    Symlink {
        target: PathBuf,
        dst: PathBuf,
    },
    Proc {
        dst: PathBuf,
    },
    Dev {
        dst: PathBuf,
    },
    Mqueue {
        dst: PathBuf,
    },
    Chmod {
        mode: u32,
        path: PathBuf,
    },
    Overlay {
        #[serde(default)]
        lower: Vec<PathBuf>,
        upper: Option<PathBuf>,
        workdir: Option<PathBuf>,
        dst: PathBuf,
        #[serde(default)]
        tmp: bool,
    },
    Setenv {
        name: String,
        value: String,
    },
    Unsetenv {
        name: String,
    },
    Clearenv,

    // Recognised so that naming one is refused with a reason rather than as an
    // unknown kind. Both take a descriptor, which a file cannot carry.
    //
    // [spec:sandbox:req:config-file.no-descriptors-or-command]
    File {},
    BindData {},
}

impl Document {
    /// Read a document from the text of `path`.
    ///
    /// # Errors
    ///
    /// Returns an error naming the file and the position in it of anything
    /// malformed, unknown, or not allowed in a document.
    //
    // [spec:sandbox:req:config-file.diagnostics]    parse faults, with a position
    pub fn parse(text: &str, path: &std::path::Path) -> Result<Document> {
        // The toml crate's rendering already carries the line, the column and a
        // caret into the source; prefixing the path is what makes it findable
        // when several documents are in play.
        let mut document: Document =
            toml::from_str(text).map_err(|e| Error::new(format!("{}: {e}", path.display())))?;
        path.clone_into(&mut document.source);
        Ok(document)
    }
}

impl Operation {
    /// The `kind` this operation was written as, for diagnostics.
    fn kind(&self) -> &'static str {
        match self {
            Operation::Bind { .. } => "bind",
            Operation::RemountRo { .. } => "remount-ro",
            Operation::Tmpfs { .. } => "tmpfs",
            Operation::Dir { .. } => "dir",
            Operation::Symlink { .. } => "symlink",
            Operation::Proc { .. } => "proc",
            Operation::Dev { .. } => "dev",
            Operation::Mqueue { .. } => "mqueue",
            Operation::Chmod { .. } => "chmod",
            Operation::Overlay { .. } => "overlay",
            Operation::Setenv { .. } => "setenv",
            Operation::Unsetenv { .. } => "unsetenv",
            Operation::Clearenv => "clearenv",
            Operation::File {} => "file",
            Operation::BindData {} => "bind-data",
        }
    }
}

impl Document {
    /// Turn the document into the sandbox it describes.
    ///
    /// Operations are applied in document order, which is the whole reason they
    /// are an array: binding over a path and then mounting a tmpfs on it is not
    /// the same sandbox as the reverse.
    ///
    /// # Errors
    ///
    /// Returns an error for a value the schema admits but the sandbox does not:
    /// an unknown namespace or bind option, an overlay without the layers its
    /// kind needs, or an operation naming a descriptor.
    //
    // [spec:sandbox:req:config-file.single-implementation]
    // [spec:sandbox:req:config-file.order-preserved]
    pub fn into_config(self) -> Result<Config> {
        let mut config = Config::new();
        let source = self.source;
        let settings = self.sandbox;
        let at = |message: &Error| Error::new(format!("{}: {message}", source.display()));

        // Ahead of the rest only because it borrows where the rest consumes:
        // these are separate fields of a `Config`, not ordered operations, so
        // the arguments they produce are the same either way.
        config = hardening(config, &settings, &source)?;

        if !settings.unshare.is_empty() {
            config = config.unshare(namespaces(&settings.unshare, "unshare").map_err(|e| at(&e))?);
        }
        if !settings.unshare_try.is_empty() {
            config = config.unshare_if_possible(
                namespaces(&settings.unshare_try, "unshare-try").map_err(|e| at(&e))?,
            );
        }
        if let Some(uid) = settings.uid {
            config = config.uid(uid);
        }
        if let Some(gid) = settings.gid {
            config = config.gid(gid);
        }
        if let Some(name) = settings.hostname {
            config = config.hostname(name);
        }
        if let Some(dir) = settings.chdir {
            config = config.chdir(dir);
        }
        if let Some(mask) = settings.umask {
            if mask > 0o777 {
                return Err(at(&Error::new("umask: value must be at most 0o777")));
            }
            config = config.umask(mask);
        }
        if let Some(argv0) = settings.argv0 {
            config = config.argv0(argv0);
        }
        if settings.new_session {
            config = config.new_session();
        }
        if settings.die_with_parent {
            config = config.die_with_parent();
        }
        if settings.as_pid_1 {
            config = config.as_pid_1();
        }
        if settings.not_a_security_boundary {
            config = config.not_a_security_boundary();
        }
        if settings.disable_userns {
            config = config.disable_userns();
        }
        if settings.assert_userns_disabled {
            config = config.assert_userns_disabled();
        }
        if settings.level_prefix {
            config = config.level_prefix();
        }
        for cap in settings.cap_add {
            config = config.cap_add(cap);
        }
        for cap in settings.cap_drop {
            config = config.cap_drop(cap);
        }
        for path in settings.lock_file {
            config = config.lock_file(path);
        }
        if let Some(label) = settings.exec_label {
            config = config.exec_label(label);
        }
        if let Some(label) = settings.file_label {
            config = config.file_label(label);
        }

        // A fault found here has no line to point at -- the parse succeeded and
        // the spans went with it -- so the operation's position in the array is
        // what stands in for one. It is what a reader counts to find it.
        //
        // [spec:sandbox:req:config-file.diagnostics]    faults found after parsing
        for (index, op) in self.op.into_iter().enumerate() {
            let kind = op.kind();
            config = apply(config, op).map_err(|e| {
                Error::new(format!(
                    "{}: operation {index} ({kind}): {e}",
                    source.display(),
                ))
            })?;
        }

        Ok(config)
    }
}

/// Ask for the hardening controls the document names.
///
/// Each value goes to the parser the corresponding option already uses, so a
/// document cannot mean anything by a right, a profile or a size suffix that
/// the command line does not.
//
// [spec:sandbox:syn:config-file.hardening-shape]
// [spec:sandbox:req:config-file.every-other-option]
fn hardening(mut config: Config, settings: &Settings, source: &std::path::Path) -> Result<Config> {
    for (path, names) in &settings.landlock {
        let at = |e: String| Error::new(format!("{}: landlock.{path:?}: {e}", source.display()));
        if !std::path::Path::new(path).is_absolute() {
            return Err(at("a rule names an absolute path".to_owned()));
        }
        let mut rights = Rights::empty();
        for name in names {
            rights |= right_by_name(&Rights::NAMES, name).map_err(at)?;
        }
        config = config.landlock(path, rights);
    }

    for (port, names) in &settings.landlock_tcp {
        let at =
            |e: String| Error::new(format!("{}: landlock-tcp.{port:?}: {e}", source.display()));
        let number: u16 = port
            .parse()
            .map_err(|_| at("not a port number in 0-65535".to_owned()))?;
        let mut rights = TcpRights::empty();
        for name in names {
            rights |= right_by_name(&TcpRights::NAMES, name).map_err(at)?;
        }
        config = config.landlock_tcp(number, rights);
    }

    for (name, value) in &settings.limits {
        // Built back into the field `--limit` takes and handed to its parser,
        // which is what makes `"1G"` here the same number of bytes as `1G`
        // there.
        let field = std::ffi::OsString::from(format!("{name}={value}"));
        let requests = limits::parse(&field)
            .map_err(|e| Error::new(format!("{}: limits.{name}: {e}", source.display())))?;
        for request in requests {
            config = config.limit(request.limit, request.value);
        }
    }

    for name in &settings.seccomp_profiles {
        let profile = Profile::from_name(name).ok_or_else(|| {
            let known: Vec<&str> = Profile::names().collect();
            Error::new(format!(
                "{}: seccomp-profiles: {name:?} is not a profile; known profiles are {}",
                source.display(),
                known.join(", "),
            ))
        })?;
        config = config.seccomp_profile(profile);
    }

    if let Some(name) = &settings.apparmor_profile {
        config = config.apparmor_profile(name);
    }

    Ok(config)
}

/// Add one operation to the sandbox being built.
fn apply(config: Config, op: Operation) -> Result<Config> {
    Ok(match op {
        Operation::Bind { src, dst, opts } => {
            let mut bind = Bind::path(src, dst);
            let opts = bind_opts(&opts)?;
            if opts.contains(BindOpts::READ_ONLY) {
                bind = bind.read_only();
            }
            if opts.contains(BindOpts::DEVICES) {
                bind = bind.devices();
            }
            if opts.contains(BindOpts::TOLERATE_MISSING) {
                bind = bind.tolerate_missing();
            }
            config.bind(bind)
        }
        Operation::RemountRo { dst } => config.remount_ro(dst),
        Operation::Tmpfs { dst, size, perms } => {
            let mut tmpfs = Tmpfs::new(dst);
            if let Some(size) = size {
                tmpfs = tmpfs.size(size);
            }
            if let Some(perms) = perms {
                tmpfs = tmpfs.perms(perms);
            }
            config.tmpfs(tmpfs)
        }
        Operation::Dir { dst, perms } => match perms {
            Some(mode) => config.dir_with_perms(dst, mode),
            None => config.dir(dst),
        },
        Operation::Symlink { target, dst } => config.symlink(target, dst),
        Operation::Proc { dst } => config.proc(dst),
        Operation::Dev { dst } => config.dev(dst),
        Operation::Mqueue { dst } => config.mqueue(dst),
        Operation::Chmod { mode, path } => config.chmod(mode, path),
        Operation::Overlay {
            lower,
            upper,
            workdir,
            dst,
            tmp,
        } => {
            // Which overlay this is follows from the layers given, so the
            // document does not carry a redundant kind that could disagree
            // with them.
            let kind = if tmp {
                Overlay::Tmp
            } else if upper.is_some() {
                Overlay::Writable
            } else {
                Overlay::ReadOnly
            };

            if kind == Overlay::Writable && workdir.is_none() {
                return Err(Error::new(
                    "overlay: `upper` needs `workdir`, an empty directory on the same filesystem",
                ));
            }
            if kind == Overlay::ReadOnly && lower.len() < 2 {
                return Err(Error::new(
                    "overlay: a read-only overlay needs at least two `lower` layers, \
                     which is the kernel's requirement for one with no writable layer",
                ));
            }
            config.overlay(kind, lower, upper, workdir, dst)
        }
        Operation::Setenv { name, value } => config.setenv(name, value),
        Operation::Unsetenv { name } => config.unsetenv(name),
        Operation::Clearenv => config.clear_env(),

        // [spec:sandbox:req:config-file.no-descriptors-or-command]
        Operation::File {} | Operation::BindData {} => {
            return Err(Error::new(
                "a configuration file cannot name a file descriptor: a descriptor \
                 number belongs to the process that opened it, so `file` and \
                 `bind-data` stay on the command line",
            ));
        }
    })
}

/// Turn a list of option names into the namespace set they select.
fn namespaces(names: &[String], field: &str) -> Result<super::spec::Namespaces> {
    use super::spec::Namespaces;

    let mut set = Namespaces::empty();
    for name in names {
        let one = match name.as_str() {
            "user" => Namespaces::USER,
            "ipc" => Namespaces::IPC,
            "pid" => Namespaces::PID,
            "net" => Namespaces::NET,
            "uts" => Namespaces::UTS,
            "cgroup" => Namespaces::CGROUP,
            "all" => Namespaces::all(),
            other => {
                return Err(Error::new(format!(
                    "{field}: {other:?} is not a namespace; \
                     known namespaces are user, ipc, pid, net, uts, cgroup, all",
                )));
            }
        };
        set |= one;
    }
    Ok(set)
}

/// Turn a list of bind option names into the flags they select.
fn bind_opts(names: &[String]) -> Result<BindOpts> {
    let mut opts = BindOpts::empty();
    for name in names {
        let one = match name.as_str() {
            "ro" => BindOpts::READ_ONLY,
            "dev" => BindOpts::DEVICES,
            "try" => BindOpts::TOLERATE_MISSING,
            other => {
                return Err(Error::new(format!(
                    "bind: {other:?} is not a bind option; known options are ro, dev, try",
                )));
            }
        };
        opts |= one;
    }
    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn parse(text: &str) -> Result<Document> {
        Document::parse(text, Path::new("test.toml"))
    }

    fn args_of(text: &str) -> Vec<String> {
        parse(text)
            .expect("the document parses")
            .into_config()
            .expect("the document describes a sandbox")
            .to_args()
            .expect("the paths in these tests are expressible")
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    /// The reason operations are one tagged array. Binding over a path and then
    /// mounting a tmpfs on it is not the same sandbox as the reverse, and a
    /// table per kind would preserve order only within a kind.
    //
    // [spec:sandbox:req:config-file.order-preserved/test]
    #[test]
    fn operations_keep_the_order_the_document_gives_them() {
        let bind_first = args_of(
            r#"
            [[op]]
            kind = "bind"
            src = "/a"
            dst = "/a"

            [[op]]
            kind = "tmpfs"
            dst = "/a"
            "#,
        );
        let tmpfs_first = args_of(
            r#"
            [[op]]
            kind = "tmpfs"
            dst = "/a"

            [[op]]
            kind = "bind"
            src = "/a"
            dst = "/a"
            "#,
        );

        assert_ne!(bind_first, tmpfs_first, "the order was lost");
        assert!(
            bind_first.iter().position(|a| a == "--bind")
                < bind_first.iter().position(|a| a == "--tmpfs"),
        );
        assert!(
            tmpfs_first.iter().position(|a| a == "--tmpfs")
                < tmpfs_first.iter().position(|a| a == "--bind"),
        );
    }

    /// Environment operations are ordered against each other and against the
    /// filesystem ones, in the same array: `clearenv` after a `setenv` discards
    /// it, and before one does not.
    //
    // [spec:sandbox:req:config-file.order-preserved/test]
    #[test]
    fn environment_operations_are_ordered_with_the_rest() {
        let args = args_of(
            r#"
            [[op]]
            kind = "setenv"
            name = "A"
            value = "1"

            [[op]]
            kind = "clearenv"

            [[op]]
            kind = "setenv"
            name = "B"
            value = "2"
            "#,
        );

        // `--setenv` carries its name and value as separate arguments.
        let clear = args.iter().position(|a| a == "--clearenv").unwrap();
        let first = args.iter().position(|a| a == "A").unwrap();
        let second = args.iter().position(|a| a == "B").unwrap();
        assert!(first < clear && clear < second, "{args:?}");
    }

    /// A document goes out through the same arguments the parser reads, so it
    /// cannot mean anything by an option that the command line does not.
    //
    // [spec:sandbox:req:config-file.single-implementation/test]
    #[test]
    fn a_document_becomes_the_arguments_the_parser_reads() {
        let args = args_of(
            r#"
            [sandbox]
            unshare = ["user", "pid"]
            hostname = "example"
            uid = 1000

            [[op]]
            kind = "bind"
            src = "/usr"
            dst = "/usr"
            opts = ["ro"]
            "#,
        );

        assert!(args.contains(&"--hostname".to_owned()));
        assert!(args.contains(&"example".to_owned()));
        assert!(args.contains(&"--uid".to_owned()));
        assert!(args.contains(&"1000".to_owned()));
        // The bind carries its options in the docker-style specification the
        // parser already reads, rather than in a shape of this module's own.
        assert!(args.iter().any(|a| a == "/usr:/usr:ro"), "{args:?}");
    }

    /// A misspelled key in a file describing a sandbox is a restriction that
    /// silently is not there, so it is refused rather than ignored.
    //
    // [spec:sandbox:syn:config-file.schema/test]
    #[test]
    fn an_unknown_key_is_refused() {
        let e = parse("[sandbox]\nhostnmae = \"typo\"\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("test.toml"), "{e}");
        assert!(e.contains("hostnmae"), "{e}");

        let e = parse("[[op]]\nkind = \"bind\"\nsrc = \"/a\"\ndst = \"/a\"\nreadonly = true\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("readonly"), "{e}");
    }

    /// A descriptor number belongs to the process that opened it, so an
    /// operation naming one is refused with that reason rather than as an
    /// unknown kind.
    //
    // [spec:sandbox:req:config-file.no-descriptors-or-command/test]
    #[test]
    fn an_operation_naming_a_descriptor_is_refused() {
        let document = parse("[[op]]\nkind = \"file\"\n").expect("the kind is recognised");
        let e = document.into_config().unwrap_err().to_string();
        assert!(e.contains("descriptor"), "{e}");
        assert!(e.contains("command line"), "{e}");
    }

    /// There is no key for the command, so naming one is an unknown key. A
    /// document that chose what ran would make handing someone a file the same
    /// as handing them a program.
    //
    // [spec:sandbox:req:config-file.no-descriptors-or-command/test]
    #[test]
    fn a_document_cannot_name_the_command() {
        for text in [
            "[sandbox]\ncommand = [\"sh\"]\n",
            "[sandbox]\nargv = [\"sh\"]\n",
            "command = [\"sh\"]\n",
        ] {
            assert!(parse(text).is_err(), "accepted a command: {text}");
        }
    }

    /// The overlay kind follows from the layers given, so a document cannot
    /// name a kind that disagrees with them -- but it can still omit what the
    /// kind needs, and that is caught.
    //
    // [spec:sandbox:syn:config-file.schema/test]
    #[test]
    fn an_overlay_must_carry_the_layers_its_kind_needs() {
        let e =
            parse("[[op]]\nkind = \"overlay\"\nlower = [\"/a\"]\nupper = \"/b\"\ndst = \"/m\"\n")
                .unwrap()
                .into_config()
                .unwrap_err()
                .to_string();
        assert!(e.contains("workdir"), "{e}");

        let e = parse("[[op]]\nkind = \"overlay\"\nlower = [\"/a\"]\ndst = \"/m\"\n")
            .unwrap()
            .into_config()
            .unwrap_err()
            .to_string();
        assert!(e.contains("two"), "{e}");
    }

    /// A fault found after parsing has no line to point at, so the operation's
    /// position stands in for one -- and the file is still named, because a
    /// diagnostic that does not say which document is one you cannot act on.
    //
    // [spec:sandbox:req:config-file.diagnostics/test]
    #[test]
    fn a_semantic_fault_names_the_file_and_which_operation() {
        let document = Document::parse(
            r#"
            [[op]]
            kind = "bind"
            src = "/a"
            dst = "/a"

            [[op]]
            kind = "overlay"
            lower = ["/a"]
            upper = "/b"
            dst = "/m"
            "#,
            Path::new("/etc/sandbox/web.toml"),
        )
        .expect("the document parses");

        let e = document.into_config().unwrap_err().to_string();
        assert!(e.contains("/etc/sandbox/web.toml"), "{e}");
        assert!(e.contains("operation 1"), "the position is missing: {e}");
        assert!(e.contains("overlay"), "{e}");
        assert!(e.contains("workdir"), "the reason is missing: {e}");
    }

    /// A fault in the settings names the file and the key, there being no
    /// operation to count to.
    //
    // [spec:sandbox:req:config-file.diagnostics/test]
    #[test]
    fn a_settings_fault_names_the_file_and_the_key() {
        let e = Document::parse("[sandbox]\nunshare = [\"nope\"]\n", Path::new("web.toml"))
            .unwrap()
            .into_config()
            .unwrap_err()
            .to_string();

        assert!(e.contains("web.toml"), "{e}");
        assert!(e.contains("unshare"), "{e}");
        assert!(e.contains("nope"), "{e}");
    }

    /// A parse error carries the line and column the toml crate found, under
    /// the name of the file it was in.
    //
    // [spec:sandbox:req:config-file.diagnostics/test]
    #[test]
    fn a_parse_error_carries_a_position() {
        let e = Document::parse("[sandbox\n", Path::new("web.toml"))
            .unwrap_err()
            .to_string();

        assert!(e.contains("web.toml"), "{e}");
        assert!(e.contains("line 1"), "the position is missing: {e}");
    }

    /// The hardening controls are what a command line long enough to want a
    /// file is mostly made of, so a document that cannot express them replaces
    /// nothing.
    //
    // [spec:sandbox:req:config-file.every-other-option/test]
    // [spec:sandbox:syn:config-file.hardening-shape/test]
    #[test]
    fn a_document_can_express_every_hardening_control() {
        let args = args_of(
            r#"
            [sandbox]
            seccomp-profiles = ["default", "root-emulation"]
            apparmor-profile = "sandbox"

            [sandbox.limits]
            nproc = 64
            as = "1G"

            [sandbox.landlock]
            "/usr" = ["read", "exec"]
            "/tmp" = ["read", "write"]

            [sandbox.landlock-tcp]
            443 = ["connect"]
            "#,
        );

        assert!(args.iter().any(|a| a == "/usr:read:exec"), "{args:?}");
        assert!(args.iter().any(|a| a == "/tmp:read:write"), "{args:?}");
        assert!(args.iter().any(|a| a == "443:connect"), "{args:?}");
        // The suffix is expanded by the same parser --limit uses, so a
        // document cannot mean a different number of bytes by "1G".
        assert!(
            args.iter().any(|a| a == "as=1073741824,nproc=64"),
            "{args:?}",
        );
        assert_eq!(
            args.iter().filter(|a| *a == "--seccomp-profile").count(),
            2,
            "{args:?}",
        );
        assert!(args.iter().any(|a| a == "root-emulation"), "{args:?}");
        assert!(args.iter().any(|a| a == "--apparmor-profile"), "{args:?}");
    }

    /// A map keyed by path is deterministic in a way an array would not be:
    /// the same document produces the same arguments however TOML happened to
    /// order it, and a path named twice is refused before it gets here.
    //
    // [spec:sandbox:syn:config-file.hardening-shape/test]
    #[test]
    fn landlock_rules_are_a_set() {
        let one = args_of("[sandbox.landlock]\n\"/b\" = [\"read\"]\n\"/a\" = [\"read\"]\n");
        let other = args_of("[sandbox.landlock]\n\"/a\" = [\"read\"]\n\"/b\" = [\"read\"]\n");
        assert_eq!(one, other);

        let e = parse("[sandbox.landlock]\n\"/a\" = [\"read\"]\n\"/a\" = [\"exec\"]\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("/a"), "a path named twice was accepted: {e}");
    }

    /// A fault in a hardening control names the file and the key it was under,
    /// the same as any other.
    //
    // [spec:sandbox:req:config-file.diagnostics/test]
    #[test]
    fn a_hardening_fault_names_the_file_and_the_key() {
        let cases = [
            (
                "[sandbox.landlock]\n\"/a\" = [\"reed\"]\n",
                "landlock",
                "reed",
            ),
            (
                "[sandbox.landlock]\n\"rel\" = [\"read\"]\n",
                "landlock",
                "absolute",
            ),
            (
                "[sandbox.landlock-tcp]\n99999 = [\"bind\"]\n",
                "landlock-tcp",
                "99999",
            ),
            (
                "[sandbox.limits]\nnproc = \"1G\"\n",
                "limits.nproc",
                "suffix",
            ),
            (
                "[sandbox.limits]\nnprock = 1\n",
                "limits.nprock",
                "unknown limit",
            ),
            (
                "[sandbox]\nseccomp-profiles = [\"defualt\"]\n",
                "seccomp-profiles",
                "defualt",
            ),
        ];

        for (text, key, reason) in cases {
            let e = Document::parse(text, Path::new("web.toml"))
                .expect("the document parses")
                .into_config()
                .unwrap_err()
                .to_string();
            assert!(e.contains("web.toml"), "{text}: {e}");
            assert!(e.contains(key), "the key {key} is missing: {e}");
            assert!(e.contains(reason), "the reason {reason} is missing: {e}");
        }
    }

    /// An empty document is a sandbox with nothing asked of it, not an error.
    //
    // [spec:sandbox:def:config-file.document/test]
    #[test]
    fn an_empty_document_is_an_empty_sandbox() {
        // Just the terminator that separates options from the command, which
        // every argument vector carries.
        let config = parse("").unwrap().into_config().unwrap();
        let args = config.to_args().expect("an empty sandbox is expressible");
        assert_eq!(args, vec!["--"], "{args:?}");
    }

    // [spec:sandbox:req:lifecycle.umask/test]
    #[test]
    fn a_document_can_set_and_validate_umask() -> std::result::Result<(), String> {
        struct Observed {
            valid_args: Vec<String>,
            invalid_err: Option<String>,
        }

        fn produce() -> Observed {
            let valid_args = args_of("[sandbox]\numask = 0o077\n");
            let invalid_err = Document::parse("[sandbox]\numask = 0o1000\n", Path::new("web.toml"))
                .expect("the document parses")
                .into_config()
                .err()
                .map(|e| e.to_string());
            Observed {
                valid_args,
                invalid_err,
            }
        }

        fn verify(
            Observed {
                valid_args,
                invalid_err,
            }: Observed,
        ) -> std::result::Result<(), String> {
            if !valid_args.windows(2).any(|w| w == ["--umask", "0077"]) {
                return Err(format!("missing --umask 0077 in {valid_args:?}"));
            }
            match invalid_err {
                Some(err) if err.contains("web.toml") && err.contains("0o777") => Ok(()),
                other => Err(format!("unexpected invalid-umask result: {other:?}")),
            }
        }

        verify(produce())
    }
}
