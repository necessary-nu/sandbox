// What the sandbox does when a control it was asked for cannot be applied.
//
// Landlock rulesets, seccomp filters and resource limits differ from mounting a
// directory in one way that decides this whole question: when they work,
// nothing observable happens. A failed bind mount announces itself the moment
// the sandboxed program looks for the file. A Landlock ruleset that was never
// installed looks exactly like one that was, right up until the moment it
// would have mattered.
//
// So the answer cannot be to carry on and let the program notice. It will not
// notice. A caller who wrote the option is entitled to assume the restriction
// is in force, and a sandbox that is quietly weaker than its own command line
// is worse than no sandbox, because it is one they will trust.
//
// `--not-a-security-boundary` is the caller saying they are using this to
// arrange a filesystem view rather than to contain anything. That is a real
// use, and for it a missing control is worth a warning rather than an exit.

use crate::error::{Error, Result};
use crate::utils;

/// Whether the sandbox is being relied on as a security boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// The sandbox is a boundary: a control that cannot be applied is fatal.
    Required,
    /// `--not-a-security-boundary` was given, so a control that cannot be
    /// applied is reported and stepped over.
    BestEffort,
}

impl Enforcement {
    /// What `--not-a-security-boundary` selects.
    #[must_use]
    pub fn from_flag(not_a_security_boundary: bool) -> Enforcement {
        if not_a_security_boundary {
            Enforcement::BestEffort
        } else {
            Enforcement::Required
        }
    }
}

/// Report that `control` was asked for and could not be applied, `reason`
/// saying what stopped it.
///
/// `control` names the thing the caller asked for as they would recognise it
/// ("Landlock TCP port restrictions", "the cgroup process limit"), and
/// `reason` says what the sandbox found ("the kernel's Landlock ABI is v1;
/// port rules need v4").
///
/// # Errors
///
/// Returns an error under [`Enforcement::Required`], which is the default: the
/// caller is expected to report it and exit without running the command. Under
/// [`Enforcement::BestEffort`] the situation is warned about and `Ok` returned.
//
// [spec:sandbox:req:hardening.no-silent-degradation]
pub fn not_applied(enforcement: Enforcement, control: &str, reason: &str) -> Result<()> {
    match enforcement {
        Enforcement::Required => Err(Error::new(format!("Can't apply {control}: {reason}"))),
        Enforcement::BestEffort => {
            // Naming the option is the point: it tells the reader why this was
            // survivable, and it is the one thing that distinguishes this line
            // from the error the same situation would otherwise have produced.
            utils::warn(&format!(
                "{control} was requested but has not been applied: {reason}. \
                 Continuing because --not-a-security-boundary was given; the \
                 sandbox is weaker than the command line describes."
            ));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    // Shared with landlock's tests, which need the same thing and would
    // otherwise grow a second copy that drifts.
    /// A writer the test can still read after the subscriber has dropped it.
    ///
    /// `Arc<Mutex<Vec<u8>>>` is not itself a `MakeWriter`: the blanket impl for
    /// `Arc<W>` wants `&W` to be a writer, which a `Mutex` is not.
    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("no panic held the lock").write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Capture {
        type Writer = Capture;

        fn make_writer(&self) -> Capture {
            self.clone()
        }
    }

    /// Run `body` with diagnostics captured, and return what was written.
    fn captured(body: impl FnOnce()) -> String {
        let capture = Capture(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, body);
        let written = capture.0.lock().expect("no panic held the lock").clone();
        String::from_utf8(written).expect("diagnostics are UTF-8")
    }

    /// The default is that a control which could not be applied stops the
    /// sandbox, because the program it would have contained cannot tell.
    //
    // [spec:sandbox:req:hardening.no-silent-degradation/test]
    #[test]
    fn a_control_that_could_not_be_applied_is_fatal_by_default() {
        let e = not_applied(
            Enforcement::Required,
            "Landlock TCP port restrictions",
            "the kernel's Landlock ABI is v1 and port rules need v4",
        )
        .unwrap_err();

        let rendered = e.to_string();
        assert!(
            rendered.contains("Landlock TCP port restrictions"),
            "{rendered}"
        );
        assert!(rendered.contains("ABI is v1"), "{rendered}");
    }

    /// `--not-a-security-boundary` makes it survivable, but never silent.
    //
    // [spec:sandbox:req:hardening.no-silent-degradation/test]
    #[test]
    fn best_effort_warns_rather_than_failing() {
        let mut result = None;
        let output = captured(|| {
            result = Some(not_applied(
                Enforcement::BestEffort,
                "the cgroup process limit",
                "no delegated cgroup subtree is writable",
            ));
        });

        assert!(result.expect("the call ran").is_ok());
        assert!(output.contains("the cgroup process limit"), "{output}");
        assert!(
            output.contains("no delegated cgroup subtree is writable"),
            "{output}",
        );
        assert!(
            output.contains("--not-a-security-boundary"),
            "the warning must say why it was survivable: {output}",
        );
    }

    /// The fatal path reports through its error rather than also warning, so
    /// the same situation is not described twice.
    //
    // [spec:sandbox:req:hardening.no-silent-degradation/test]
    #[test]
    fn the_fatal_path_does_not_also_warn() {
        let output = captured(|| {
            let _ = not_applied(Enforcement::Required, "a control", "a reason");
        });
        assert!(output.is_empty(), "unexpected diagnostics: {output}");
    }

    /// The flag is the only thing that decides this, and its absence means the
    /// strict reading.
    //
    // [spec:sandbox:req:hardening.no-silent-degradation/test]
    #[test]
    fn the_strict_reading_is_what_you_get_without_the_flag() {
        assert_eq!(Enforcement::from_flag(false), Enforcement::Required);
        assert_eq!(Enforcement::from_flag(true), Enforcement::BestEffort);
    }
}
