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

use std::path::PathBuf;

use serde::Deserialize;

use super::Config;
use super::spec::{Bind, BindOpts, Overlay, Tmpfs};
use crate::error::{Error, Result};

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

    /// An empty document is a sandbox with nothing asked of it, not an error.
    //
    // [spec:sandbox:def:config-file.document/test]
    #[test]
    fn an_empty_document_is_an_empty_sandbox() {
        // Just the terminator that separates options from the command, which
        // every argument vector carries.
        let config = parse("").unwrap().into_config().unwrap();
        assert_eq!(config.to_args(), vec!["--"], "{:?}", config.to_args());
    }
}
