//! Which paths this option syntax can carry, and which it cannot.
//!
//! Binds, mounts and Landlock rules are written as colon-separated
//! specifications, and the parser has no escape for those fields. A path
//! containing a colon therefore does not survive the round trip -- and it does
//! not fail loudly on the way back, it means something else. Refusing it here
//! keeps a [`Config`] from expressing what the command line cannot.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::Config;
use super::spec::{Op, Source};
use crate::error::{Error, Result};

impl Config {
    /// Refuse a path that would change meaning on the way through the option
    /// syntax.
    ///
    /// Binds, mounts and Landlock rules are colon-separated specifications with
    /// no escape, so a path containing `:` does not survive the round trip: the
    /// parser reads the tail as an option or a right, and applies it. That is
    /// not a failure to mount something -- it is a different sandbox than the
    /// caller described. `--bind /tmp:/mnt:ro` gives a read-only `/mnt`, and a
    /// Landlock path ending `:write` grants writing.
    ///
    /// Refused rather than escaped, because there is nothing to escape into:
    /// the parser has no escape syntax for these fields, so a `Config` that
    /// accepted such a path would be expressing something the command line
    /// cannot. Overlay layers are exempt -- the kernel's own option syntax
    /// takes backslash escapes and [`escape_mount_option`] writes them.
    //
    // [spec:sandbox:req:config.paths-round-trip]
    pub(super) fn check_expressible(&self) -> Result<()> {
        let check = |what: &str, path: &Path| -> Result<()> {
            if path.as_os_str().as_bytes().contains(&b':') {
                return Err(Error::new(format!(
                    "{what} {} contains ':', which separates the fields of a \
                     specification and cannot be escaped: the parser would read \
                     the part after it as an option rather than as part of the \
                     path",
                    path.display(),
                )));
            }
            Ok(())
        };

        for op in &self.ops {
            match op {
                Op::Bind(bind) => {
                    if let Source::Path(src) = &bind.source {
                        check("bind source", src)?;
                    }
                    check("bind destination", &bind.dest)?;
                }
                Op::RemountRo(dest)
                | Op::Proc(dest)
                | Op::Dev(dest)
                | Op::Mqueue(dest)
                | Op::Dir { dest, .. }
                | Op::File { dest, .. }
                | Op::BindData { dest, .. } => check("destination", dest)?,
                Op::Tmpfs(tmpfs) => check("tmpfs destination", &tmpfs.dest)?,
                Op::Symlink { target, dest } => {
                    check("symlink target", target)?;
                    check("symlink destination", dest)?;
                }
                Op::Chmod { path, .. } => check("chmod path", path)?,
                // Overlay layers are escaped on the way out and unescaped on
                // the way in, so a colon in one survives; the environment
                // operations carry no path at all.
                Op::Overlay { .. } | Op::SetEnv { .. } | Op::UnsetEnv(_) | Op::ClearEnv => {}
            }
        }

        for (path, _) in &self.landlock {
            check("Landlock path", path)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Overlay, Rights, Tmpfs};
    use std::ffi::OsStr;
    use std::path::PathBuf;

    /// A colon is the field separator, so a path containing one does not come
    /// back the same: the parser reads the tail as an option and applies it.
    /// Refused, because the alternative is a different sandbox than the caller
    /// described, reported as success.
    //
    // [spec:sandbox:req:config.paths-round-trip/test]
    #[test]
    fn a_path_that_would_change_meaning_is_refused() {
        // The dangerous direction: the tail is a real option, so nothing else
        // would notice.
        let e = Config::new()
            .bind_rw("/src", "/dest:dev")
            .to_args()
            .unwrap_err()
            .to_string();
        assert!(e.contains("/dest:dev"), "{e}");
        assert!(e.contains("':'"), "{e}");

        // Sources, and the other operand-bearing kinds, are checked too.
        assert!(Config::new().bind_rw("/sr:c", "/dest").to_args().is_err());
        assert!(Config::new().tmpfs(Tmpfs::new("/a:b")).to_args().is_err());
        assert!(Config::new().dir("/a:b").to_args().is_err());
        assert!(Config::new().symlink("/t:x", "/l").to_args().is_err());
        assert!(Config::new().chmod(0o700, "/a:b").to_args().is_err());
        assert!(Config::new().proc("/a:b").to_args().is_err());
        assert!(
            Config::new()
                .landlock("/usr:read:write", Rights::READ)
                .to_args()
                .is_err(),
        );

        // An ordinary path is unaffected.
        assert!(Config::new().bind_rw("/src", "/dest").to_args().is_ok());
    }

    /// Overlay layers are the exception: the kernel's option syntax takes
    /// backslash escapes, this writes them and the parser reads them back, so
    /// a colon there survives rather than being refused.
    //
    // [spec:sandbox:req:config.paths-round-trip/test]
    #[test]
    fn an_overlay_layer_may_contain_a_colon() {
        let cfg = Config::new().overlay(
            Overlay::ReadOnly,
            vec![PathBuf::from("/a:b"), PathBuf::from("/c")],
            None,
            None,
            "/m",
        );
        let out = cfg.to_args().expect("an overlay layer escapes its colons");
        let joined = out.join(OsStr::new(" "));
        assert!(
            joined.to_string_lossy().contains("/a\\:b"),
            "{}",
            joined.to_string_lossy(),
        );
    }

    // [spec:sandbox:req:fd.multiple-sync-fd/test]
    #[test]
    fn multiple_sync_fds_serialise_in_order() -> std::result::Result<(), String> {
        struct Observed {
            args: Vec<String>,
        }

        fn produce() -> Observed {
            let cfg = Config::new().sync_fd(6).sync_fd(8);
            let args = cfg
                .to_args()
                .expect("sync_fd config is expressible")
                .into_iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            Observed { args }
        }

        fn verify(Observed { args }: Observed) -> std::result::Result<(), String> {
            let expected = vec![
                "--sync-fd".to_owned(),
                "6".to_owned(),
                "--sync-fd".to_owned(),
                "8".to_owned(),
                "--".to_owned(),
            ];
            if args != expected {
                return Err(format!("expected {expected:?}, got {args:?}"));
            }
            Ok(())
        }

        verify(produce())
    }
}
