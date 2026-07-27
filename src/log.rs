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
//! Verbosity defaults to `warn`, and is set by `--verbose`/`--quiet` or by the
//! `SANDBOX_LOG` environment variable. Deliberately not `RUST_LOG`: this is a
//! tool other programs invoke, and picking up an ambient setting meant for
//! something else would change what it reports for reasons nothing to do with
//! it.

use std::fmt;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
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

/// The environment variable that sets verbosity when no flag does.
pub const ENV_VAR: &str = "SANDBOX_LOG";

/// The verbosity ladder, quietest first. `--quiet` steps down it and
/// `--verbose` steps up.
const LADDER: [&str; 6] = ["off", "error", "warn", "info", "debug", "trace"];

/// Where the ladder starts: warnings and errors, and nothing else.
const DEFAULT_VERBOSITY: u8 = 2;

/// How much the sandbox reports.
///
/// A handle onto the installed filter. `--verbose` and `--quiet` move along a
/// fixed ladder from `warn`, so they compose (`-vv` is two steps up) and each
/// occurrence takes effect from the next message onwards.
///
/// A flag overrides [`ENV_VAR`] entirely rather than combining with it: an
/// explicit argument beating the environment is the ordinary expectation, and
/// stepping a `SANDBOX_LOG` of `sandbox::core=debug` "one louder" has no
/// meaning to work out.
#[derive(Clone)]
pub struct Verbosity {
    level: Arc<AtomicU8>,
    reload: Arc<ReloadHandle>,
}

/// The handle that swaps the live filter, named once so the type does not have
/// to be spelled out at every use.
type ReloadHandle = tracing_subscriber::reload::Handle<EnvFilter, tracing_subscriber::Registry>;

impl fmt::Debug for Verbosity {
    /// The reload handle is not `Debug`, and the level is the only part worth
    /// showing anyway.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Verbosity")
            .field(&LADDER[self.step() as usize])
            .finish()
    }
}

impl Verbosity {
    /// Report one level more.
    pub fn louder(&self) {
        self.step_by(1);
    }

    /// Report one level less.
    pub fn quieter(&self) {
        self.step_by(-1);
    }

    fn step(&self) -> u8 {
        self.level.load(Ordering::Relaxed)
    }

    /// Move along the ladder, stopping at either end rather than wrapping: a
    /// stray extra `-q` should silence, not turn the noise back on.
    fn step_by(&self, delta: i8) {
        let last = u8::try_from(LADDER.len() - 1).expect("the ladder is six long");
        let step = self.step().saturating_add_signed(delta).min(last);
        self.level.store(step, Ordering::Relaxed);
        let _ = self.reload.reload(EnvFilter::new(LADDER[step as usize]));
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

/// The parts of the installed subscriber the command line can still change.
///
/// Both are handles onto the live subscriber rather than settings applied at
/// startup, because the options that change them are read *after* the
/// subscriber is installed -- and may arrive over an `--args` descriptor, so
/// there is no earlier moment at which they are all known.
#[derive(Clone, Debug)]
pub struct Diagnostics {
    /// Whether messages carry a `<N>` syslog severity.
    pub level_prefix: LevelPrefix,
    /// How much is reported.
    pub verbosity: Verbosity,
}

/// Install the diagnostics subscriber.
///
/// Called once, before anything can be reported. Installing a subscriber can
/// only fail if one is already installed -- which happens when a unit test in
/// this crate has already called `init` -- and the existing one is just as
/// usable, so the failure is ignored rather than being made fatal.
#[must_use]
pub fn init() -> Diagnostics {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let level_prefix = LevelPrefix::default();
    let (filter, reload) = tracing_subscriber::reload::Layer::new(env_filter());

    let fmt_layer = tracing_subscriber::fmt::layer()
        .event_format(SandboxFormat {
            level_prefix: level_prefix.clone(),
            // Colour is for a person reading a terminal. Redirected stderr is
            // something else reading it -- a log file, a pipe, the journal --
            // and escape sequences there are corruption, not decoration.
            ansi: std::io::stderr().is_terminal(),
        })
        .with_writer(std::io::stderr);

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .try_init();

    Diagnostics {
        level_prefix,
        verbosity: Verbosity {
            level: Arc::new(AtomicU8::new(DEFAULT_VERBOSITY)),
            reload: Arc::new(reload),
        },
    }
}

/// The verbosity filter: `SANDBOX_LOG` if it is set and well-formed, otherwise
/// warnings and errors.
///
/// Deliberately not `RUST_LOG`. This is a sandboxing tool, often invoked from
/// inside other programs; picking up an ambient `RUST_LOG` set for something
/// else would change what it reports for reasons nothing to do with it.
///
/// A malformed value falls back to the default rather than being fatal -- a
/// typo in a debugging environment variable is no reason to refuse to build a
/// sandbox.
fn env_filter() -> EnvFilter {
    EnvFilter::try_from_env(ENV_VAR)
        .unwrap_or_else(|_| EnvFilter::new(LADDER[DEFAULT_VERBOSITY as usize]))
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
