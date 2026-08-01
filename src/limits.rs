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

    /// How the limit is named in diagnostics: the short form `ulimit` and
    /// `/proc/self/limits` readers already know.
    fn name(self) -> &'static str {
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
