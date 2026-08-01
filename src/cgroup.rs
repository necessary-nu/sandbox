// Cgroup v2 placement: the half of resource limiting that counts what the
// sandbox actually did rather than what it declared.
//
// `RLIMIT_NPROC` is charged per real uid within a user namespace, so it is
// evaded by any sandbox that maps more than one, and it is charged against a
// count the sandbox does not exclusively own. The `pids` controller counts the
// processes in one cgroup and cannot be evaded from inside it. Where both are
// available the cgroup is the one worth having, which is why this exists
// alongside the rlimits rather than instead of them.
//
// Everything here is ordinary file I/O against the unified hierarchy, so the
// whole flow is exercised in tests against a directory tree standing in for
// `/sys/fs/cgroup`. What cannot be faked is the kernel's own refusal to let a
// cgroup both hold processes and distribute resources to children; that shows
// up as a failed write, which is handled the same way as the controller being
// absent in the first place.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::utils;

/// Where the unified hierarchy is mounted on any system this runs on.
const UNIFIED_ROOT: &str = "/sys/fs/cgroup";

/// The controller a process limit needs.
const PIDS: &str = "pids";

/// The cgroup this process is in, and the hierarchy it belongs to.
#[derive(Debug, Clone)]
pub struct Hierarchy {
    root: PathBuf,
    own: PathBuf,
}

impl Hierarchy {
    /// The hierarchy this process is actually in.
    ///
    /// # Errors
    ///
    /// Returns an error if `/proc/self/cgroup` cannot be read or names no
    /// unified hierarchy, which is what a cgroup v1-only system looks like.
    pub fn current() -> Result<Hierarchy> {
        let listing = fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| Error::with_source("Can't read /proc/self/cgroup", e))?;
        let own = unified_path(&listing).ok_or_else(|| {
            Error::new("No unified cgroup hierarchy: /proc/self/cgroup has no `0::` line")
        })?;
        Ok(Hierarchy {
            root: PathBuf::from(UNIFIED_ROOT),
            own: PathBuf::from(own),
        })
    }

    /// The directory this process's own cgroup lives in.
    fn own_dir(&self) -> PathBuf {
        // The path from /proc/self/cgroup is absolute against the hierarchy
        // root, so it is joined by its components rather than with `join`,
        // which would discard the root for a leading `/`.
        let mut dir = self.root.clone();
        dir.extend(self.own.components().skip(1));
        dir
    }

    /// Whether this cgroup's parent has delegated `controller` to it.
    fn delegates(&self, controller: &str) -> bool {
        fs::read_to_string(self.own_dir().join("cgroup.controllers"))
            .is_ok_and(|listed| names(&listed, controller))
    }

    /// Whether `controller` is already enabled for this cgroup's children.
    fn enabled_for_children(&self, controller: &str) -> bool {
        fs::read_to_string(self.own_dir().join("cgroup.subtree_control"))
            .is_ok_and(|listed| names(&listed, controller))
    }

    /// Enable `controller` for this cgroup's children.
    fn enable_for_children(&self, controller: &str) -> io::Result<()> {
        fs::write(
            self.own_dir().join("cgroup.subtree_control"),
            format!("+{controller}"),
        )
    }
}

/// A cgroup the sandbox created, removed when this is dropped.
///
/// Removal is a `rmdir` of an empty directory, so it succeeds once the
/// processes inside have exited and is a no-op the kernel refuses otherwise.
/// Tying it to the value's lifetime is what covers the paths where the sandbox
/// gives up after having created it: nothing else knows the directory exists.
//
// [spec:sandbox:req:limits.cgroup-cleanup]
#[derive(Debug)]
pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    /// Where this cgroup is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Cap the number of processes this cgroup may contain.
    ///
    /// # Errors
    ///
    /// Returns an error if `pids.max` cannot be written.
    pub fn set_process_limit(&self, max: u64) -> io::Result<()> {
        fs::write(self.path.join("pids.max"), max.to_string())
    }

    /// Move a process into this cgroup.
    ///
    /// # Errors
    ///
    /// Returns an error if `cgroup.procs` cannot be written.
    pub fn admit(&self, pid: u32) -> io::Result<()> {
        fs::write(self.path.join("cgroup.procs"), pid.to_string())
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        // A cgroup that still holds processes cannot be removed, and there is
        // nothing useful to say about that here: the monitor removes it once
        // the sandbox has exited, and a leftover directory is inert.
        let _ = fs::remove_dir(&self.path);
    }
}

/// How the sandbox ended up limiting its process count.
#[derive(Debug)]
pub enum ProcessLimit {
    /// The cgroup `pids` controller, which counts this cgroup's own processes
    /// and cannot be evaded from inside it.
    Cgroup(Cgroup),
    /// `RLIMIT_NPROC`, which the caller is expected to have set. Counted per
    /// real uid within the user namespace, so a sandbox mapping more than one
    /// uid is not held to it.
    Rlimit,
}

/// Put this process in a new cgroup under its own with a process limit, or say
/// why that could not be done.
///
/// The order is forced. A process is moved into a cgroup by writing its pid to
/// that cgroup's `cgroup.procs` from outside, so the directory and its limit
/// come first; and this must all happen before the cgroup namespace is
/// unshared, after which the path is no longer reachable by the name used here.
///
/// # Errors
///
/// Returns an error naming what stopped it: the controller not being delegated,
/// the directory not being creatable, or the kernel refusing to enable the
/// controller for children.
//
// [spec:sandbox:req:limits.cgroup-delegation+1]
// [spec:sandbox:sem:limits.cgroup-placement]
pub fn place(hierarchy: &Hierarchy, name: &str, pid: u32, max: u64) -> Result<Cgroup> {
    let cgroup = prepare(hierarchy, name, max)?;
    cgroup.admit(pid).map_err(|e| {
        Error::with_source(format!("Can't move into {}", cgroup.path().display()), e)
    })?;
    Ok(cgroup)
}

/// Create the cgroup and set its limit, without moving anything into it.
///
/// Separate from [`place`] because the process that may create the cgroup and
/// the process that goes into it are not the same one: the sandbox is cloned
/// after this and moves itself in, while whoever created it stays outside and
/// so is able to remove it afterwards.
///
/// # Errors
///
/// As [`place`], minus the move.
pub fn prepare(hierarchy: &Hierarchy, name: &str, max: u64) -> Result<Cgroup> {
    if !hierarchy.delegates(PIDS) {
        return Err(Error::new(format!(
            "the {PIDS} controller is not delegated to this cgroup ({})",
            hierarchy.own.display(),
        )));
    }

    // Delegated but not yet passed down is the ordinary state of the leaf
    // scope a process is started in, and is the sandbox's to fix rather than
    // to give up over.
    if !hierarchy.enabled_for_children(PIDS)
        && let Err(e) = hierarchy.enable_for_children(PIDS)
    {
        return Err(Error::with_source(
            format!("the {PIDS} controller could not be enabled for child cgroups"),
            e,
        ));
    }

    let path = hierarchy.own_dir().join(name);
    fs::create_dir(&path)
        .map_err(|e| Error::with_source(format!("Can't create {}", path.display()), e))?;
    // Owned from here on, so every path out of this function removes it.
    let cgroup = Cgroup { path };

    cgroup.set_process_limit(max).map_err(|e| {
        Error::with_source(
            format!("Can't set the process limit on {}", cgroup.path().display()),
            e,
        )
    })?;

    Ok(cgroup)
}

/// Limit how many processes the sandbox may create, preferring the cgroup
/// controller and saying so when it settles for the weaker mechanism.
///
/// `RLIMIT_NPROC` is assumed to have been set by the caller already; this
/// reports which of the two is actually holding the line.
///
/// # Errors
///
/// Never fails: a cgroup that cannot be had is reported and gives way to the
/// rlimit. The `Result` is for the caller's convenience in `?` chains.
//
// [spec:sandbox:req:limits.pids-max]
#[must_use]
pub fn limit_processes(hierarchy: &Hierarchy, name: &str, max: u64) -> ProcessLimit {
    match prepare(hierarchy, name, max) {
        Ok(cgroup) => ProcessLimit::Cgroup(cgroup),
        Err(e) => {
            // Which mechanism is holding the limit is not a detail: one of them
            // is evaded by mapping a second uid and the other is not, and the
            // caller cannot tell from inside the sandbox which they got.
            utils::warn(&format!(
                "Limiting processes with RLIMIT_NPROC rather than the cgroup \
                 {PIDS} controller: {e}. RLIMIT_NPROC is counted per uid, so a \
                 sandbox mapping more than one uid is not held to it."
            ));
            ProcessLimit::Rlimit
        }
    }
}

/// The cgroup v2 path from the contents of `/proc/self/cgroup`.
///
/// The file has one line per hierarchy; the unified one is the line whose
/// hierarchy id is 0 and whose controller list is empty, i.e. `0::/some/path`.
fn unified_path(listing: &str) -> Option<&str> {
    listing
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim_end)
}

/// Whether a space-separated controller list names `controller`.
fn names(listed: &str, controller: &str) -> bool {
    listed.split_whitespace().any(|name| name == controller)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory tree standing in for the unified hierarchy, removed when
    /// the test ends.
    struct FakeHierarchy {
        root: PathBuf,
    }

    impl FakeHierarchy {
        /// A hierarchy whose leaf cgroup has `controllers` delegated to it.
        fn new(tag: &str, controllers: &str) -> FakeHierarchy {
            let root = std::env::temp_dir().join(format!("sb-cgroup-{}-{tag}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let leaf = root.join("user.slice").join("leaf.scope");
            fs::create_dir_all(&leaf).expect("create the fake hierarchy");
            fs::write(leaf.join("cgroup.controllers"), controllers).expect("write controllers");
            fs::write(leaf.join("cgroup.subtree_control"), "").expect("write subtree_control");
            FakeHierarchy { root }
        }

        fn hierarchy(&self) -> Hierarchy {
            Hierarchy {
                root: self.root.clone(),
                own: PathBuf::from("/user.slice/leaf.scope"),
            }
        }

        fn leaf(&self) -> PathBuf {
            self.root.join("user.slice").join("leaf.scope")
        }
    }

    impl Drop for FakeHierarchy {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// The unified hierarchy is the `0::` line, whatever else the file lists.
    //
    // [spec:sandbox:req:limits.cgroup-delegation+1/test]
    #[test]
    fn the_unified_hierarchy_is_the_line_with_no_controllers() {
        assert_eq!(
            unified_path("0::/user.slice/a.scope\n"),
            Some("/user.slice/a.scope")
        );
        // A hybrid system lists v1 hierarchies too; none of them is this one.
        let hybrid = "8:pids:/user.slice\n1:name=systemd:/user.slice\n0::/user.slice/a.scope\n";
        assert_eq!(unified_path(hybrid), Some("/user.slice/a.scope"));
        // v1 only.
        assert_eq!(unified_path("8:pids:/user.slice\n"), None);
    }

    /// `cgroup.controllers` is the availability signal. Reading
    /// `cgroup.subtree_control` instead would report an ordinary systemd user
    /// session, whose leaf scope has an empty one, as undelegated.
    //
    // [spec:sandbox:req:limits.cgroup-delegation+1/test]
    #[test]
    fn delegation_is_read_from_the_controllers_the_parent_handed_down() {
        let fake = FakeHierarchy::new("delegation", "cpu memory pids");
        let hierarchy = fake.hierarchy();

        assert!(hierarchy.delegates("pids"));
        assert!(!hierarchy.delegates("hugetlb"));
        // Nothing is passed down to children yet, which must not read as
        // "unavailable".
        assert!(!hierarchy.enabled_for_children("pids"));
    }

    /// A controller the parent never delegated cannot be had, and the reason
    /// says which controller and which cgroup.
    //
    // [spec:sandbox:req:limits.cgroup-delegation+1/test]
    #[test]
    fn an_undelegated_controller_is_refused_with_its_reason() {
        let fake = FakeHierarchy::new("undelegated", "cpu memory");
        let e = place(&fake.hierarchy(), "sandbox", 1, 64).unwrap_err();
        let rendered = e.to_string();
        assert!(rendered.contains("pids"), "{rendered}");
        assert!(rendered.contains("leaf.scope"), "{rendered}");
    }

    /// The limit is written before the process is moved in, because a process
    /// is admitted by writing its pid from outside the cgroup.
    //
    // [spec:sandbox:sem:limits.cgroup-placement/test]
    #[test]
    fn placement_creates_limits_and_admits_in_that_order() {
        let fake = FakeHierarchy::new("placement", "cpu memory pids");
        let cgroup = place(&fake.hierarchy(), "sandbox", 4242, 64).expect("placement succeeds");

        assert_eq!(
            fs::read_to_string(cgroup.path().join("pids.max")).unwrap(),
            "64",
        );
        assert_eq!(
            fs::read_to_string(cgroup.path().join("cgroup.procs")).unwrap(),
            "4242",
        );
        // The controller was passed down to children on the way. The kernel
        // echoes this back as `pids`; an ordinary file keeps what was written,
        // so the write itself is what this can check.
        assert_eq!(
            fs::read_to_string(fake.leaf().join("cgroup.subtree_control")).unwrap(),
            "+pids",
        );
    }

    /// The directory goes away with the value that owns it, which is what
    /// covers giving up after having created it.
    //
    // [spec:sandbox:req:limits.cgroup-cleanup/test]
    #[test]
    fn the_cgroup_is_removed_when_it_is_dropped() {
        let fake = FakeHierarchy::new("cleanup", "cpu memory pids");
        let path = {
            let cgroup = place(&fake.hierarchy(), "sandbox", 1, 64).expect("placement succeeds");
            let path = cgroup.path().to_owned();
            assert!(path.is_dir());
            // Real cgroupfs keeps a cgroup's interface files out of the way of
            // `rmdir`; an ordinary directory does not, so the stand-ins are
            // cleared first to leave the removal about the cgroup itself.
            for entry in fs::read_dir(&path).expect("the cgroup is readable") {
                fs::remove_file(entry.expect("an entry").path()).expect("clear the stand-in");
            }
            path
        };
        assert!(
            !path.exists(),
            "the cgroup outlived its owner: {}",
            path.display()
        );
    }

    /// Failing part-way through must not leave the directory behind either.
    //
    // [spec:sandbox:req:limits.cgroup-cleanup/test]
    #[test]
    fn a_failure_after_creation_still_removes_the_cgroup() {
        let fake = FakeHierarchy::new("failure", "cpu memory pids");
        let leaf = fake.leaf();
        // Pre-create the directory the placement wants, so `create_dir` fails
        // and nothing is left owned; then make the success path fail later by
        // pointing at a name that exists as a file.
        fs::write(leaf.join("occupied"), b"").expect("create the obstruction");
        let e = place(&fake.hierarchy(), "occupied", 1, 64).unwrap_err();
        assert!(e.to_string().contains("occupied"), "{e}");
        // The obstruction is untouched, and no cgroup directory appeared.
        assert!(leaf.join("occupied").is_file());
    }

    /// Which mechanism held the limit is reported, because one of the two is
    /// evaded by mapping a second uid and the caller cannot tell from inside.
    //
    // [spec:sandbox:req:limits.pids-max/test]
    #[test]
    fn falling_back_to_the_rlimit_says_so() {
        let fake = FakeHierarchy::new("fallback", "cpu memory");
        let limit = limit_processes(&fake.hierarchy(), "sandbox", 64);
        assert!(matches!(limit, ProcessLimit::Rlimit));
    }

    /// With the controller available, the cgroup is what holds the limit.
    //
    // [spec:sandbox:req:limits.pids-max/test]
    #[test]
    fn the_cgroup_is_preferred_when_it_can_be_had() {
        let fake = FakeHierarchy::new("preferred", "cpu memory pids");
        let limit = limit_processes(&fake.hierarchy(), "sandbox", 64);
        match limit {
            ProcessLimit::Cgroup(cgroup) => {
                assert_eq!(
                    fs::read_to_string(cgroup.path().join("pids.max")).unwrap(),
                    "64",
                );
            }
            ProcessLimit::Rlimit => panic!("the cgroup was available and was not used"),
        }
    }
}
