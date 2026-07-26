//! The error type for everything that happens before the sandbox is cloned.
//!
//! The split matters, and it is not arbitrary. Setting up a sandbox has two
//! phases with genuinely different failure semantics:
//!
//! * **Before the clone** -- reading the command line, validating it, opening
//!   the descriptors the setup will need. A failure here is the caller's to
//!   handle: nothing has been built yet, and a program driving this as a
//!   library needs to hear about it rather than be terminated. Those paths
//!   return [`Error`].
//!
//! * **After the clone** -- mounting the new root, dropping capabilities,
//!   applying seccomp. Those run in the sandboxed child, where a half-finished
//!   setup must never be allowed to proceed to `execve`. They still terminate
//!   the process, which is the only correct response: a `Result` can be
//!   ignored, an exit cannot.
//!
//! [`Error`] renders exactly as the old fatal messages did, so a caller reading
//! stderr sees no difference.

use std::fmt;
use std::io;

/// What went wrong while setting up, before the sandbox was created.
///
/// Carries the message describing the step that failed and, where the failure
/// came from a syscall, the error it reported.
#[derive(Debug)]
pub struct Error {
    message: String,
    source: Option<io::Error>,
    kind: Kind,
}

/// How the error's cause should be described, which differs by the syscall that
/// produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// No underlying error, or one described the ordinary way.
    Plain,
    /// From `mount(2)`, which overloads some errno values -- notably `ENOSPC`,
    /// which there means a limit was exceeded rather than a full disk.
    Mount,
}

impl Error {
    /// An error with no underlying cause: the condition itself is the failure.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Error {
        Error {
            message: message.into(),
            source: None,
            kind: Kind::Plain,
        }
    }

    /// An error caused by a failed syscall.
    #[must_use]
    pub fn with_source(message: impl Into<String>, source: impl Into<io::Error>) -> Error {
        Error {
            message: message.into(),
            source: Some(source.into()),
            kind: Kind::Plain,
        }
    }

    /// An error from `mount(2)`, whose errno is described in the terms that
    /// call means them.
    #[must_use]
    pub fn from_mount(message: impl Into<String>, source: impl Into<io::Error>) -> Error {
        Error {
            message: message.into(),
            source: Some(source.into()),
            kind: Kind::Mount,
        }
    }

    /// The underlying error, if this came from a failed syscall.
    #[must_use]
    pub fn source_error(&self) -> Option<&io::Error> {
        self.source.as_ref()
    }
}

impl fmt::Display for Error {
    /// Renders as `message` or `message: cause`, matching the fatal
    /// diagnostics this replaced, so existing output is unchanged.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(source) = &self.source {
            let described = match self.kind {
                Kind::Plain => crate::utils::error_message(source),
                Kind::Mount => crate::utils::mount_error_message(source),
            };
            write!(f, ": {described}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        // Keep the original errno where there was one, so a caller can still
        // match on it; otherwise this is a rejected argument.
        let kind = e
            .source
            .as_ref()
            .map_or(io::ErrorKind::InvalidInput, io::Error::kind);
        io::Error::new(kind, e.to_string())
    }
}

/// The result of a setup step that runs before the sandbox is cloned.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_like_the_fatal_message_it_replaced() {
        assert_eq!(Error::new("Invalid uid: 12").to_string(), "Invalid uid: 12");

        let e = Error::with_source(
            "Can't find source path /nope",
            io::Error::from_raw_os_error(libc::ENOENT),
        );
        assert_eq!(
            e.to_string(),
            "Can't find source path /nope: No such file or directory"
        );
    }

    /// mount(2) means something different by ENOSPC than the ordinary reading,
    /// and the error has to say so or it sends people hunting a full disk.
    #[test]
    fn mount_errors_are_described_as_mount_means_them() {
        let e = Error::from_mount(
            "Can't mount tmpfs",
            io::Error::from_raw_os_error(libc::ENOSPC),
        );
        let rendered = e.to_string();
        assert!(
            !rendered.contains("No space left"),
            "misleading rendering: {rendered}"
        );
        assert!(rendered.starts_with("Can't mount tmpfs: "), "{rendered}");
    }

    /// The errno survives conversion, so a caller can still match on it rather
    /// than parsing the message.
    #[test]
    fn converting_to_io_error_keeps_the_errno() {
        let e = Error::with_source("open failed", io::Error::from_raw_os_error(libc::EACCES));
        let io: io::Error = e.into();
        assert_eq!(io.kind(), io::ErrorKind::PermissionDenied);

        // With no syscall behind it, a rejected argument is invalid input.
        let io: io::Error = Error::new("Invalid uid: 12").into();
        assert_eq!(io.kind(), io::ErrorKind::InvalidInput);
    }
}
