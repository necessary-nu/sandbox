//! Diagnostics: everything the sandbox writes to stderr on its own behalf.
//!
//! Events are emitted with the `tracing` macros and rendered by the subscriber
//! installed here. Nothing about the output format is decided at the point a
//! message is written, which is what lets `--level-prefix` change every
//! message's shape without any of the ~200 `die`/`warn` call sites knowing it
//! exists: the flag lives in the formatter, and the subscriber owns that.
//!
//! The format deliberately does not look like `tracing`'s default. These are a
//! command-line tool's diagnostics, so they are a bare `sandbox: message` --
//! no timestamp, no target, no level name -- optionally preceded by the syslog
//! severity in angle brackets for a reader that classifies lines by it, such as
//! the systemd journal. On a terminal the `sandbox:` tag is coloured by
//! severity; when stderr is redirected it is not, so a captured log is plain
//! text.
//!
//! Verbosity is `RUST_LOG`, which defaults to `warn` -- the warnings and errors
//! this crate emits today, and nothing else.

use std::fmt;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::EnvFilter;

/// Whether diagnostics carry a syslog level prefix, e.g. `<3>` for an error.
///
/// A handle onto one bit of the installed formatter's state. [`enable`] takes
/// effect from the next message onwards, which is what `--level-prefix` means:
/// anything reported while the command line was still being read predates the
/// option and is not retroactively prefixed.
///
/// [`enable`]: LevelPrefix::enable
#[derive(Clone, Debug)]
pub struct LevelPrefix(Arc<AtomicBool>);

impl LevelPrefix {
    /// Start prefixing messages with their syslog severity.
    pub fn enable(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn enabled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

impl Default for LevelPrefix {
    fn default() -> Self {
        LevelPrefix(Arc::new(AtomicBool::new(false)))
    }
}

/// The syslog severity that stands for a tracing level, as used by the `<N>`
/// prefix. Only `ERROR` and `WARN` are emitted today; the rest are mapped for
/// completeness rather than left to a catch-all that would mislabel them.
fn syslog_severity(level: Level) -> i32 {
    match level {
        Level::ERROR => libc::LOG_ERR,
        Level::WARN => libc::LOG_WARNING,
        Level::INFO => libc::LOG_INFO,
        Level::DEBUG | Level::TRACE => libc::LOG_DEBUG,
    }
}

/// The SGR colour a severity is shown in on a terminal. Errors red, warnings
/// yellow; anything more detailed is incidental and stays the default colour so
/// it does not compete with the two levels that matter.
fn severity_colour(level: Level) -> Option<&'static str> {
    match level {
        Level::ERROR => Some("\x1b[31m"),
        Level::WARN => Some("\x1b[33m"),
        Level::INFO | Level::DEBUG | Level::TRACE => None,
    }
}

const SGR_RESET: &str = "\x1b[0m";

/// Renders an event as the one line of stderr a user actually sees.
struct SandboxFormat {
    level_prefix: LevelPrefix,
    /// Whether to colour the tag. Decided once, from whether stderr is a
    /// terminal; a custom event format renders the whole line itself, so the
    /// builder's `with_ansi` does not reach this.
    ansi: bool,
}

impl<S, N> FormatEvent<S, N> for SandboxFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let level = *event.metadata().level();

        // The angle-bracket prefix is for a machine, so it is never coloured
        // even when the rest of the line is.
        if self.level_prefix.enabled() {
            write!(writer, "<{}>", syslog_severity(level))?;
        }

        // Only the tag is coloured. The message keeps the terminal's default
        // colour, so a path or an errno in it reads the way it was written.
        match severity_colour(level).filter(|_| self.ansi) {
            Some(colour) => write!(writer, "{colour}sandbox:{SGR_RESET} ")?,
            None => writer.write_str("sandbox: ")?,
        }

        // Every event in this crate carries its whole text as the message
        // field, so this writes the message and nothing else.
        ctx.field_format().format_fields(writer.by_ref(), event)?;

        writeln!(writer)
    }
}

/// Install the diagnostics subscriber, returning the handle to the one
/// formatting choice the command line can still change.
///
/// Called once, before anything can be reported. Installing a subscriber can
/// only fail if one is already installed -- which happens when a unit test in
/// this crate has already called `init` -- and the existing one is just as
/// usable, so the failure is ignored rather than being made fatal.
#[must_use]
pub fn init() -> LevelPrefix {
    let level_prefix = LevelPrefix::default();

    let _ = tracing_subscriber::fmt()
        .event_format(SandboxFormat {
            level_prefix: level_prefix.clone(),
            // Colour is for a person reading a terminal. Redirected stderr is
            // something else reading it -- a log file, a pipe, the journal --
            // and escape sequences there are corruption, not decoration.
            ansi: std::io::stderr().is_terminal(),
        })
        .with_writer(std::io::stderr)
        .with_env_filter(env_filter())
        .try_init();

    level_prefix
}

/// The verbosity filter: `RUST_LOG` if it is set and well-formed, otherwise
/// warnings and errors.
///
/// A malformed `RUST_LOG` falls back to the default rather than being fatal --
/// a typo in a debugging environment variable is no reason to refuse to build
/// a sandbox.
fn env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_match_syslog() {
        // The values a `<N>` prefix is read as; pinned against <syslog.h> so a
        // reader classifying lines by severity sees what it expects.
        assert_eq!(syslog_severity(Level::ERROR), 3);
        assert_eq!(syslog_severity(Level::WARN), 4);
        assert_eq!(syslog_severity(Level::INFO), 6);
        assert_eq!(syslog_severity(Level::DEBUG), 7);
        assert_eq!(syslog_severity(Level::TRACE), 7);
    }

    #[test]
    fn only_the_two_reported_levels_are_coloured() {
        // Errors and warnings are what this crate emits and what a person
        // scanning a terminal needs to tell apart; anything more detailed is
        // debugging output and stays the default colour.
        assert_eq!(severity_colour(Level::ERROR), Some("\x1b[31m"));
        assert_eq!(severity_colour(Level::WARN), Some("\x1b[33m"));
        assert_eq!(severity_colour(Level::INFO), None);
        assert_eq!(severity_colour(Level::DEBUG), None);
        assert_eq!(severity_colour(Level::TRACE), None);
    }

    #[test]
    fn level_prefix_starts_disabled_and_is_shared() {
        let handle = LevelPrefix::default();
        assert!(!handle.enabled(), "messages are unprefixed by default");

        // The formatter holds a clone; enabling through one handle has to be
        // visible through the other, or --level-prefix would do nothing.
        let held_by_formatter = handle.clone();
        handle.enable();
        assert!(held_by_formatter.enabled());
    }
}
