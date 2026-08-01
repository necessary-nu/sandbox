// Resource limits, the `setrlimit` half of them.
//
// Namespaces and mount views bound what a sandbox can *reach*. Neither bounds
// what it can *consume*: a sandbox with no filesystem and no network can still
// exhaust the process table, and nothing else in this crate stands in its way.
//
// Limits are checked against what the process inherited before any of them is
// applied. That check needs `getrlimit`, whose answer is the same either side
// of the clone -- limits are inherited across `clone` and `execve` alike -- so
// a request can be rejected while the caller still has a `Result` to receive,
// rather than after the sandbox is half-built.
//
// Values are `Option<u64>` throughout, following `rustix::process::Rlimit`,
// where `None` is `RLIM_INFINITY`. That representation orders backwards from
// what infinity means, so every comparison here is written out rather than
// derived.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use crate::error::{Error, Result};

/// A resource limit the sandbox can set.
// [spec:sandbox:def:limits.rlimit-set]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// Processes and threads for the sandbox's real uid (`RLIMIT_NPROC`).
    Processes,
    /// Open file descriptors (`RLIMIT_NOFILE`).
    OpenFiles,
    /// Total address space (`RLIMIT_AS`).
    AddressSpace,
    /// Size of a core dump the kernel will write (`RLIMIT_CORE`).
    CoreDumpSize,
    /// Size of a file the sandbox may create (`RLIMIT_FSIZE`).
    FileSize,
}

impl Limit {
    /// The `RLIMIT_*` resource this names.
    fn resource(self) -> Resource {
        match self {
            Limit::Processes => Resource::Nproc,
            Limit::OpenFiles => Resource::Nofile,
            Limit::AddressSpace => Resource::As,
            Limit::CoreDumpSize => Resource::Core,
            Limit::FileSize => Resource::Fsize,
        }
    }

    /// The limit this name selects.
    fn from_name(name: &str) -> Option<Limit> {
        ALL_LIMITS.into_iter().find(|limit| limit.name() == name)
    }

    /// How the limit is named in diagnostics: the short form `ulimit` and
    /// `/proc/self/limits` readers already know.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Limit::Processes => "nproc",
            Limit::OpenFiles => "nofile",
            Limit::AddressSpace => "as",
            Limit::CoreDumpSize => "core",
            Limit::FileSize => "fsize",
        }
    }
}

/// A limit the caller asked for.
///
/// A limit with no `Request` is left exactly as it was inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// Which resource to limit.
    pub limit: Limit,
    /// The soft value to set, or `None` for no limit at all.
    pub value: Option<u64>,
}

/// Whether a limit is counted in bytes, and so accepts a size suffix.
fn is_size(limit: Limit) -> bool {
    match limit {
        Limit::AddressSpace | Limit::CoreDumpSize | Limit::FileSize => true,
        Limit::Processes | Limit::OpenFiles => false,
    }
}

/// Parse a limit specification: `nproc=64,as=2G,core=unlimited`.
///
/// Names are the short forms `ulimit` and `/proc/self/limits` use. A
/// byte-valued limit takes a `K`, `M` or `G` suffix, each a multiple of 1024 of
/// the one before it; a count-valued one does not, because a thousand and
/// twenty-four processes is not a thing anybody means to ask for. Any limit may
/// be `unlimited`, which is only accepted where the process inherited no limit
/// of its own.
///
/// # Errors
///
/// Returns an error naming the field at fault: an unknown limit, a value that
/// is not a number, a suffix on a limit that is not a size, or a size that
/// overflows.
//
// [spec:sandbox:syn:limits.spec]
pub fn parse(spec: &OsStr) -> Result<Vec<Request>> {
    // A limit specification is names and numbers, so it is text; a path would
    // not be, which is why the rest of this crate keeps paths as bytes.
    let spec = std::str::from_utf8(spec.as_bytes())
        .map_err(|_| Error::new("--limit takes a list of name=value fields"))?;

    let mut requests = Vec::new();
    for field in spec.split(',').filter(|f| !f.is_empty()) {
        let (name, value) = field
            .split_once('=')
            .ok_or_else(|| Error::new(format!("--limit: {field:?} is not name=value")))?;

        let limit = Limit::from_name(name).ok_or_else(|| {
            let known: Vec<&str> = ALL_LIMITS.iter().map(|l| l.name()).collect();
            Error::new(format!(
                "--limit: unknown limit {name:?}; known limits are {}",
                known.join(", "),
            ))
        })?;

        requests.push(Request {
            limit,
            value: parse_value(limit, value)?,
        });
    }

    Ok(requests)
}

/// Spell a set of requests as the specification [`parse`] reads.
///
/// Sizes are written out in full rather than with a suffix. A suffix would be
/// shorter and would sometimes be a lie: `1073741825` has no `G` form, and
/// rounding it to one would quietly hand back a different limit than was asked
/// for. This is the inverse of [`parse`] and is kept beside it so the two
/// cannot drift.
#[must_use]
pub fn spec(requests: &[Request]) -> String {
    let fields: Vec<String> = requests
        .iter()
        .map(|request| match request.value {
            Some(value) => format!("{}={value}", request.limit.name()),
            None => format!("{}=unlimited", request.limit.name()),
        })
        .collect();
    fields.join(",")
}

/// Parse one limit's value, `None` being no limit at all.
fn parse_value(limit: Limit, value: &str) -> Result<Option<u64>> {
    if value == "unlimited" {
        return Ok(None);
    }

    let (digits, scale) = match value.as_bytes().last() {
        Some(b'K' | b'k') => (&value[..value.len() - 1], 1024),
        Some(b'M' | b'm') => (&value[..value.len() - 1], 1024 * 1024),
        Some(b'G' | b'g') => (&value[..value.len() - 1], 1024 * 1024 * 1024),
        _ => (value, 1),
    };

    if scale != 1 && !is_size(limit) {
        return Err(Error::new(format!(
            "--limit: {} is a count, not a size, so {value:?} may not carry a suffix",
            limit.name(),
        )));
    }

    let number: u64 = digits
        .parse()
        .map_err(|_| Error::new(format!("--limit: {value:?} is not a number")))?;

    number
        .checked_mul(scale)
        .ok_or_else(|| Error::new(format!("--limit: {value:?} is too large")))
        .map(Some)
}

/// Every limit that can be named, in the order they are listed to the caller.
const ALL_LIMITS: [Limit; 5] = [
    Limit::Processes,
    Limit::OpenFiles,
    Limit::AddressSpace,
    Limit::CoreDumpSize,
    Limit::FileSize,
];

/// Set every requested limit on the calling process.
///
/// Both the soft and the hard limit are brought down to the requested value,
/// so that the sandboxed process cannot put back what was taken away: raising
/// a soft limit up to the hard limit needs no privilege, whereas lowering a
/// hard limit cannot be undone.
///
/// Nothing is applied unless every request is accepted. A rejected request
/// must not leave the process holding some of the limits it asked for and not
/// the others, because the caller is free to report the error and carry on.
///
/// # Errors
///
/// Returns an error if a request would raise a limit above the soft limit the
/// process inherited, or if `setrlimit` itself fails.
pub fn apply(requests: &[Request]) -> Result<()> {
    let planned = requests
        .iter()
        .map(|request| {
            let resource = request.limit.resource();
            Ok((resource, narrowed(request, getrlimit(resource))?))
        })
        .collect::<Result<Vec<_>>>()?;

    for (resource, limit) in planned {
        setrlimit(resource, limit)
            .map_err(|e| Error::with_source(format!("Can't set rlimit {resource:?}"), e))?;
    }

    Ok(())
}

/// The limit to set for `request`, given what the process inherited.
// [spec:sandbox:req:limits.lower-only]
fn narrowed(request: &Request, inherited: Rlimit) -> Result<Rlimit> {
    if raises(request.value, inherited.current) {
        return Err(Error::new(format!(
            "Refusing to raise {} to {}: inherited soft limit is {}",
            request.limit.name(),
            describe(request.value),
            describe(inherited.current),
        )));
    }

    Ok(Rlimit {
        current: request.value,
        maximum: lower_of(request.value, inherited.maximum),
    })
}

/// Whether `requested` is above `inherited`.
///
/// `None` is `RLIM_INFINITY`, which is above every finite value -- the reverse
/// of how `Option`'s own ordering treats it, so the cases are spelled out.
fn raises(requested: Option<u64>, inherited: Option<u64>) -> bool {
    match (requested, inherited) {
        // Nothing is above no limit at all.
        (_, None) => false,
        // No limit at all is above every limit there is.
        (None, Some(_)) => true,
        (Some(requested), Some(inherited)) => requested > inherited,
    }
}

/// The smaller of two limits, `None` again being infinity.
fn lower_of(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (None, other) | (other, None) => other,
        (Some(a), Some(b)) => Some(a.min(b)),
    }
}

/// A limit as a diagnostic reads it.
fn describe(limit: Option<u64>) -> String {
    match limit {
        None => "unlimited".to_owned(),
        Some(value) => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPROC: Limit = Limit::Processes;

    fn inherited(current: Option<u64>, maximum: Option<u64>) -> Rlimit {
        Rlimit { current, maximum }
    }

    fn request(value: Option<u64>) -> Request {
        Request {
            limit: NPROC,
            value,
        }
    }

    /// Every `RLIMIT_*` the specification names has a variant, and no two
    /// variants name the same resource.
    // [spec:sandbox:def:limits.rlimit-set/test]
    #[test]
    fn the_named_resources_are_all_reachable() {
        let all = [
            Limit::Processes,
            Limit::OpenFiles,
            Limit::AddressSpace,
            Limit::CoreDumpSize,
            Limit::FileSize,
        ];

        let mut seen: Vec<Resource> = all.iter().map(|l| l.resource()).collect();
        let before = seen.len();
        seen.sort_by_key(|r| *r as u32);
        seen.dedup_by_key(|r| *r as u32);
        assert_eq!(seen.len(), before, "two variants share one resource");

        let mut names: Vec<&str> = all.iter().map(|l| l.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before, "two variants share one name");
    }

    // [spec:sandbox:req:limits.lower-only/test]
    #[test]
    fn lowering_a_limit_is_accepted() {
        let planned = narrowed(&request(Some(64)), inherited(Some(1024), Some(4096))).unwrap();
        assert_eq!(planned.current, Some(64));
    }

    /// The hard limit comes down with the soft one, so the sandboxed process
    /// cannot raise the soft limit back to what it was.
    // [spec:sandbox:req:limits.lower-only/test]
    #[test]
    fn the_hard_limit_follows_the_soft_one_down() {
        let planned = narrowed(&request(Some(64)), inherited(Some(1024), Some(4096))).unwrap();
        assert_eq!(planned.maximum, Some(64));

        // An inherited hard limit below the request still wins: this only ever
        // narrows.
        let planned = narrowed(&request(Some(64)), inherited(Some(1024), Some(32))).unwrap();
        assert_eq!(planned.maximum, Some(32));
    }

    // [spec:sandbox:req:limits.lower-only/test]
    #[test]
    fn raising_a_limit_is_refused() {
        let e = narrowed(&request(Some(4096)), inherited(Some(1024), Some(8192))).unwrap_err();
        let rendered = e.to_string();
        assert!(rendered.contains("nproc"), "{rendered}");
        assert!(rendered.contains("4096"), "{rendered}");
        assert!(rendered.contains("1024"), "{rendered}");
    }

    /// The hard limit is not the ceiling the check uses. A process whose soft
    /// limit sits below its hard limit could raise it itself, but the sandbox
    /// doing so on its behalf hands the sandboxed command more than the caller
    /// was running with.
    // [spec:sandbox:req:limits.lower-only/test]
    #[test]
    fn raising_towards_the_inherited_hard_limit_is_still_refused() {
        assert!(narrowed(&request(Some(2048)), inherited(Some(1024), Some(8192))).is_err());
    }

    /// Asking for no limit is asking for infinity, which is a raise against
    /// any finite inherited limit however large.
    // [spec:sandbox:req:limits.lower-only/test]
    #[test]
    fn requesting_unlimited_is_refused_against_a_finite_limit() {
        let e = narrowed(&request(None), inherited(Some(u64::MAX), None)).unwrap_err();
        assert!(e.to_string().contains("unlimited"), "{e}");
    }

    /// A process that inherited no limit can be asked for any value, including
    /// no limit -- that is not a raise, it changes nothing.
    // [spec:sandbox:req:limits.lower-only/test]
    #[test]
    fn an_unlimited_inherited_limit_accepts_anything() {
        assert!(narrowed(&request(None), inherited(None, None)).is_ok());
        let planned = narrowed(&request(Some(1)), inherited(None, None)).unwrap();
        assert_eq!(planned.current, Some(1));
        assert_eq!(planned.maximum, Some(1));
    }

    /// Setting a limit to exactly what was inherited is not a raise.
    // [spec:sandbox:req:limits.lower-only/test]
    #[test]
    fn setting_a_limit_to_its_current_value_is_accepted() {
        let planned = narrowed(&request(Some(1024)), inherited(Some(1024), Some(4096))).unwrap();
        assert_eq!(planned.current, Some(1024));
    }

    /// The suffixes mean what they do everywhere else, and a count does not
    /// take one -- a thousand and twenty-four processes is not a request
    /// anybody means to make.
    //
    // [spec:sandbox:syn:limits.spec/test]
    #[test]
    fn a_specification_reads_names_numbers_and_suffixes() {
        let parsed = parse(OsStr::new("nproc=64,as=2G,core=unlimited")).unwrap();
        assert_eq!(
            parsed,
            vec![
                Request {
                    limit: Limit::Processes,
                    value: Some(64)
                },
                Request {
                    limit: Limit::AddressSpace,
                    value: Some(2 * 1024 * 1024 * 1024)
                },
                Request {
                    limit: Limit::CoreDumpSize,
                    value: None
                },
            ],
        );

        assert_eq!(
            parse(OsStr::new("fsize=512K")).unwrap()[0].value,
            Some(512 * 1024),
        );
    }

    /// Every way a specification can be wrong names the field at fault.
    //
    // [spec:sandbox:syn:limits.spec/test]
    #[test]
    fn a_malformed_specification_says_which_field_is_wrong() {
        let e = parse(OsStr::new("nonesuch=1")).unwrap_err().to_string();
        assert!(e.contains("nonesuch") && e.contains("nproc"), "{e}");

        let e = parse(OsStr::new("nproc")).unwrap_err().to_string();
        assert!(e.contains("name=value"), "{e}");

        let e = parse(OsStr::new("nproc=64M")).unwrap_err().to_string();
        assert!(e.contains("count, not a size"), "{e}");

        let e = parse(OsStr::new("as=lots")).unwrap_err().to_string();
        assert!(e.contains("not a number"), "{e}");

        // 2^34 gibibytes is 2^64 bytes, which the multiplication cannot hold.
        let e = parse(OsStr::new("as=17179869184G"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("too large"), "{e}");
    }

    /// `Option`'s derived ordering puts `None` first, which would read
    /// infinity as the smallest value there is.
    #[test]
    fn infinity_does_not_compare_as_the_option_ordering_would() {
        assert!(raises(None, Some(0)));
        assert!(!raises(Some(u64::MAX), None));
        assert_eq!(lower_of(None, Some(7)), Some(7));
        assert_eq!(lower_of(None, None), None);
    }
}
