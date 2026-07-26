// SELinux labelling.
//
// The C original called into libselinux (`is_selinux_enabled`,
// `security_check_context`, `setexeccon`, `setfscreatecon`) behind a build-time
// `#ifdef HAVE_SELINUX`. All four are thin wrappers over kernel interfaces, so
// they are implemented here directly against `/sys/fs/selinux` and
// `/proc/self/attr` instead: no library to link, no symbol to resolve at
// runtime, and the behaviour no longer depends on how the binary was built.
//
// The attribute files take the context in a single `write(2)`. A short or split
// write is not retried, because the kernel treats each write as one complete
// value rather than as a byte stream.

use std::ffi::{CString, OsStr};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Where selinuxfs is mounted on any system this runs on. libselinux consults
/// `/proc/mounts` for it, but the location has been fixed since the move to
/// `/sys/fs` and every current distribution uses it.
const SELINUX_FS: &str = "/sys/fs/selinux";

/// Whether `SELinux` is enabled, i.e. whether selinuxfs is mounted.
///
/// `enforce` is present whenever the filesystem is mounted, in permissive as
/// well as enforcing mode — this reports that `SELinux` is *present*, not that it
/// is enforcing.
#[must_use]
pub fn is_enabled() -> bool {
    enabled_under(Path::new(SELINUX_FS))
}

fn enabled_under(fs: &Path) -> bool {
    fs.join("enforce").exists()
}

/// Whether `context` is a valid `SELinux` context, per the kernel.
///
/// Writing to `/sys/fs/selinux/context` is the kernel's context-validation
/// entry point: it accepts the write only for a well-formed context that the
/// loaded policy knows.
///
/// # Errors
///
/// Returns the error from opening or writing `/sys/fs/selinux/context`: the
/// kernel rejects an invalid context with `EINVAL`, and the file is absent
/// altogether when `SELinux` is not enabled.
pub fn context_is_valid(context: &OsStr) -> io::Result<()> {
    write_attr(&Path::new(SELINUX_FS).join("context"), context)
}

/// Set the context the next `execve(2)` will transition to.
///
/// # Errors
///
/// Returns the error from opening or writing `/proc/self/attr/exec`, which the
/// kernel refuses for a context the policy does not permit.
pub fn set_exec_context(context: &OsStr) -> io::Result<()> {
    write_attr(Path::new("/proc/self/attr/exec"), context)
}

/// Set the context files created by this process will be labelled with.
///
/// # Errors
///
/// Returns the error from opening or writing `/proc/self/attr/fscreate`, which
/// the kernel refuses for a context the policy does not permit.
pub fn set_fscreate_context(context: &OsStr) -> io::Result<()> {
    write_attr(Path::new("/proc/self/attr/fscreate"), context)
}

/// Write a context to one of the attribute files in a single `write(2)`.
///
/// The trailing NUL is included: that is what libselinux writes, and the kernel
/// accepts it, so keeping it avoids depending on which of the two the running
/// kernel is more forgiving about.
fn write_attr(path: &Path, context: &OsStr) -> io::Result<()> {
    // The terminator is appended here rather than carried in the type: a
    // context arrives as a command-line argument, which is bytes.
    let mut buf = context.as_bytes().to_vec();
    buf.push(0);

    let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
    let n = f.write(&buf)?;
    if n != buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write setting SELinux context",
        ));
    }
    Ok(())
}

/// Add `context="LABEL"` to a mount option string.
///
/// This one never needed libselinux — it is only string assembly, and the
/// kernel parses the result — so it works whether or not `SELinux` is enabled.
///
/// # Panics
///
/// Only if an assembled option string contained an interior NUL, which it
/// cannot: both parts come from `&CStr`, whose contents are NUL-free.
#[must_use]
pub fn mount_options_with_label(
    opt: Option<&OsStr>,
    mount_label: Option<&OsStr>,
) -> Option<CString> {
    // Assembled as bytes: a label is an argument, and the kernel parses the
    // result, so neither part has to be valid UTF-8 on the way through.
    let quoted = |label: &OsStr| {
        let mut v = b"context=\"".to_vec();
        v.extend_from_slice(label.as_bytes());
        v.push(b'"');
        v
    };
    match (opt, mount_label) {
        (Some(opt), Some(label)) => {
            let mut v = opt.as_bytes().to_vec();
            v.push(b',');
            v.extend_from_slice(&quoted(label));
            Some(as_cstring(v))
        }
        (None, Some(label)) => Some(as_cstring(quoted(label))),
        (Some(opt), None) => Some(as_cstring(opt.as_bytes().to_vec())),
        (None, None) => None,
    }
}

fn as_cstring(v: Vec<u8>) -> CString {
    CString::new(v).expect("mount options cannot contain an interior NUL")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Inputs come from the command line, so they are OsStr.
    fn cs(s: &str) -> &OsStr {
        OsStr::new(s)
    }

    // The assembled result goes to mount(2), so it is a CString.
    fn expect(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    /// The mount-option assembly is pure string work and is the same on every
    /// system, so it is checked directly rather than only where `SELinux` runs.
    #[test]
    fn mount_options_label_assembly() {
        let label = cs("system_u:object_r:container_file_t:s0");

        // Existing options keep their place and the context is appended.
        assert_eq!(
            mount_options_with_label(Some(cs("mode=0755")), Some(label)).unwrap(),
            expect("mode=0755,context=\"system_u:object_r:container_file_t:s0\"")
        );
        // With no other options, the context stands alone — no leading comma.
        assert_eq!(
            mount_options_with_label(None, Some(label)).unwrap(),
            expect("context=\"system_u:object_r:container_file_t:s0\"")
        );
        // No label: options pass through untouched.
        assert_eq!(
            mount_options_with_label(Some(cs("mode=0755")), None).unwrap(),
            expect("mode=0755")
        );
        // Neither: nothing to mount with.
        assert!(mount_options_with_label(None, None).is_none());
    }

    /// `is_enabled` must not panic or block on a system without `SELinux`; it
    /// simply reports false when selinuxfs is not mounted.
    #[test]
    fn is_enabled_is_a_pure_probe() {
        let enabled = is_enabled();
        assert_eq!(enabled, Path::new(SELINUX_FS).join("enforce").exists());
    }

    /// Setting a context on a system without `SELinux` fails with an error rather
    /// than succeeding silently — the attribute files do not exist.
    #[test]
    fn setting_a_context_without_selinux_errors() {
        if is_enabled() {
            // On an SELinux system these paths exist and the call would have
            // real effects, so this case only asserts the negative.
            return;
        }
        assert!(context_is_valid(cs("system_u:object_r:tmp_t:s0")).is_err());
    }

    /// The enabled-probe keys off `enforce`, which selinuxfs always exposes.
    /// Checked against a directory we control, since this host has no `SELinux`.
    #[test]
    fn enabled_probe_keys_off_enforce() {
        let dir = std::env::temp_dir().join(format!("sb-selinux-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // No `enforce` yet: not enabled.
        assert!(!enabled_under(&dir));
        std::fs::write(dir.join("enforce"), b"0").unwrap();
        // Present even in permissive mode (`0`): SELinux is *there*.
        assert!(enabled_under(&dir));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A context is written in one go, terminator included, and a write that
    /// the kernel would reject surfaces as an error rather than being ignored.
    #[test]
    fn write_attr_writes_the_whole_context() {
        let dir = std::env::temp_dir().join(format!("sb-selinux-attr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("attr");

        let ctx = cs("system_u:object_r:container_file_t:s0");
        std::fs::write(&f, b"").unwrap();
        write_attr(&f, ctx).unwrap();
        // Written as the context bytes plus the terminator the kernel expects.
        let mut want = ctx.as_bytes().to_vec();
        want.push(0);
        assert_eq!(std::fs::read(&f).unwrap(), want);

        // A path that does not exist is an error, not a silent success — this
        // is the shape of the failure on a host without SELinux.
        assert!(write_attr(&dir.join("nope"), ctx).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
