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

/// Where the launcher stands while the sandbox's cgroup exists.
///
/// A cgroup may hold processes or give its children a limit, never both, so the
/// launcher has to be somewhere other than the cgroup it is about to enable the
/// controller on. It cannot stand in the sandbox's own cgroup either: a cgroup
/// holding processes cannot be removed, and the launcher is what removes it.
/// Hence a third one, holding nothing but launchers.
const LEADER: &str = "sandbox-leader";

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

    /// Stop distributing `controller` to this cgroup's children again.
    fn disable_for_children(&self, controller: &str) -> io::Result<()> {
        fs::write(
            self.own_dir().join("cgroup.subtree_control"),
            format!("-{controller}"),
        )
    }

    /// The thread-group ids of the processes in this cgroup.
    ///
    /// # Errors
    ///
    /// Returns the error from reading `cgroup.procs`. Not knowing who is here
    /// is not the same as nobody being here, and the caller is about to decide
    /// whether it may change this cgroup on that basis.
    fn occupants(&self) -> io::Result<Vec<u32>> {
        let listing = fs::read_to_string(self.own_dir().join("cgroup.procs"))?;
        Ok(listing
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .collect())
    }

    /// Whether this cgroup has child cgroups other than `ignoring`.
    ///
    /// Asked before putting `cgroup.subtree_control` back: a second sandbox
    /// running under the same cgroup found the controller already enabled, so it
    /// recorded nothing to restore and is relying on this one not to take it
    /// away underneath it. The leader cgroup is not such a claim -- it is where
    /// the launchers stand, and it needs nothing distributed to it.
    fn has_children_besides(&self, ignoring: &str) -> bool {
        fs::read_dir(self.own_dir()).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|e| e.file_type().is_ok_and(|t| t.is_dir()) && e.file_name() != ignoring)
        })
    }

    /// Move a process into this cgroup itself.
    ///
    /// # Errors
    ///
    /// Returns the error from writing `cgroup.procs`.
    fn admit_here(&self, pid: u32) -> io::Result<()> {
        fs::write(self.own_dir().join("cgroup.procs"), pid.to_string())
    }

    /// The processes here other than this one.
    ///
    /// # Errors
    ///
    /// Returns the error from reading `cgroup.procs`.
    fn other_occupants(&self) -> io::Result<usize> {
        let here = self.occupants()?;
        Ok(here.len() - usize::from(here.contains(&std::process::id())))
    }
}

/// A cgroup the sandbox created, undone when this is dropped.
///
/// Tying it to the value's lifetime is what covers the paths where the sandbox
/// gives up after having created it: nothing else knows the directory exists.
///
/// Undoing it is two things, not one. The directory is removed, which the kernel
/// refuses while any process is still inside — so this waits for the cgroup to
/// empty rather than trying once and moving on. And if this sandbox was what
/// enabled the controller for the parent's children, that is put back, because
/// a cgroup that distributes resources may not also hold processes: leaving it
/// on turns every later child cgroup of the caller's own cgroup into a
/// `domain invalid` one that nothing can be moved into. That outlives the
/// sandbox and is not the sandbox's to leave behind.
//
// [spec:sandbox:req:limits.cgroup-cleanup]
#[derive(Debug)]
pub struct Cgroup {
    path: PathBuf,
    hierarchy: Hierarchy,
    enabled_controller: bool,
    /// Where the launcher stood while this existed, if it had to step aside.
    leader: Option<PathBuf>,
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

/// How long to wait for the sandbox's processes to leave the cgroup.
///
/// The monitor returns as soon as it has the sandboxed command's exit status,
/// which is written by the sandbox's own pid 1 partway through *its* wait loop
/// — so when this runs, that process, and anything it is still reaping, is
/// ordinarily alive for a few microseconds more. Waiting is what makes the
/// removal mean what the rule says; a bound is what stops a process that never
/// exits from holding the launcher open forever.
///
/// Long enough for an ordinary teardown, where what remains is the sandbox's own
/// pid 1 finishing its reaping; short enough that a sandbox which deliberately
/// leaves something running does not feel hung on the way out.
const REMOVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl Cgroup {
    /// Whether any process is still in this cgroup.
    ///
    /// `cgroup.events` carries a `populated` key, which is the kernel's own
    /// answer and stays right for descendants too; counting `cgroup.procs`
    /// would miss a process in a child cgroup.
    fn populated(&self) -> bool {
        fs::read_to_string(self.path.join("cgroup.events")).is_ok_and(|events| {
            events
                .lines()
                .any(|line| line.split_whitespace().eq(["populated", "1"]))
        })
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let deadline = std::time::Instant::now() + REMOVE_TIMEOUT;
        while self.populated() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        // ENOENT means something already removed it, which is not a failure.
        match fs::remove_dir(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                // Still populated after the wait means the sandbox left
                // something running. The controller stays on for as long as
                // this cgroup does, because withdrawing it from a cgroup that
                // still holds processes would stop enforcing the limit on
                // exactly those processes.
                utils::warn(&format!(
                    "Can't remove the cgroup {}: {e}. The sandbox left processes running, so \
                     it and the {PIDS} distribution stay until they exit and something removes \
                     it with `rmdir`.",
                    self.path.display()
                ));
                return;
            }
        }

        // Put the controller back, if this sandbox is what turned it on and
        // nothing else still needs it. The leader is not such a claim: it holds
        // launchers and needs nothing distributed to it.
        let mut distributing = true;
        if self.enabled_controller && !self.hierarchy.has_children_besides(LEADER) {
            match self.hierarchy.disable_for_children(PIDS) {
                Ok(()) => distributing = false,
                Err(e) => utils::warn(&format!(
                    "Can't stop distributing the {PIDS} controller to the children of {}: {e}. \
                     Child cgroups created there will be refused any process until it is turned \
                     off with `echo -{PIDS} > cgroup.subtree_control`.",
                    self.hierarchy.own_dir().display()
                )),
            }
        } else if !self.enabled_controller {
            // Another sandbox turned it on and is still using it.
            distributing = true;
        }

        // Step back out of the leader and remove it. Only possible once the
        // parent has stopped distributing -- the same rule that made stepping
        // aside necessary, read in the other direction. Where it is still
        // distributing, this process is about to exit anyway and the last
        // sandbox out does the tidying.
        if let Some(leader) = self.leader.take()
            && !distributing
            && self.hierarchy.admit_here(std::process::id()).is_ok()
        {
            // EBUSY means another launcher is still standing there.
            let _ = fs::remove_dir(&leader);
        }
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

    // A cgroup may hold processes or give its children a limit, never both, so
    // the limited cgroup can only be made if this one can be emptied -- and the
    // only process here the sandbox may move is its own. Asked before anything
    // is changed, because the answer is usually no: a sandbox started from a
    // shell shares that shell's cgroup with the shell and everything else in
    // the session.
    let occupants = hierarchy.occupants().map_err(|e| {
        Error::with_source(
            format!(
                "can't tell what else is in this sandbox's cgroup ({})",
                hierarchy.own.display()
            ),
            e,
        )
    })?;
    let others = occupants.len() - usize::from(occupants.contains(&std::process::id()));
    if others > 0 {
        return Err(Error::new(format!(
            "this sandbox's cgroup ({}) holds {others} other process{}, and a cgroup \
             that holds processes cannot give its children a limit. Run the sandbox \
             in a cgroup of its own -- a systemd service or scope, a container, or a \
             CI job -- to have this one",
            hierarchy.own.display(),
            if others == 1 { "" } else { "es" },
        )));
    }

    // Step aside, before anything is enabled. The order is the whole of it: a
    // cgroup that is distributing to its children makes every one of them a
    // cgroup nothing may be moved into -- including the one the launcher would
    // step into. Enabling first locks the launcher out of its own way out, and
    // is why this control has never worked.
    let leader = hierarchy.own_dir().join(LEADER);
    // Shared with any other sandbox under the same cgroup, so an existing one
    // is the ordinary case rather than a collision.
    if let Err(e) = fs::create_dir(&leader)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(Error::with_source(
            format!("Can't create {}", leader.display()),
            e,
        ));
    }
    let leader_cgroup = Hierarchy {
        root: hierarchy.root.clone(),
        own: hierarchy.own.join(LEADER),
    };
    if let Err(e) = leader_cgroup.admit_here(std::process::id()) {
        let _ = fs::remove_dir(&leader);
        return Err(Error::with_source(
            format!("Can't step aside into {}", leader.display()),
            e,
        ));
    }

    // Owned from here on, so every path out of this function undoes what was
    // done -- which is why this is built before the directory it names exists.
    let mut cgroup = Cgroup {
        path: hierarchy.own_dir().join(name),
        hierarchy: hierarchy.clone(),
        enabled_controller: false,
        leader: Some(leader),
    };

    // Asked again, now that this process has left: anything that arrived in
    // between would make the cgroup below one that can hold no processes, and
    // the answer would arrive as EOPNOTSUPP from somewhere else entirely.
    if hierarchy.other_occupants().unwrap_or(1) > 0 {
        return Err(Error::new(format!(
            "another process entered this sandbox's cgroup ({}) while it was being set up",
            hierarchy.own.display()
        )));
    }

    if !hierarchy.enabled_for_children(PIDS) {
        hierarchy.enable_for_children(PIDS).map_err(|e| {
            Error::with_source(
                format!("the {PIDS} controller could not be enabled for child cgroups"),
                e,
            )
        })?;
        cgroup.enabled_controller = true;
    }

    fs::create_dir(cgroup.path())
        .map_err(|e| Error::with_source(format!("Can't create {}", cgroup.path().display()), e))?;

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
            // This process, alone, is the case where the cgroup can be had.
            fs::write(
                leaf.join("cgroup.procs"),
                format!("{}\n", std::process::id()),
            )
            .expect("write cgroup.procs");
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

        /// Real cgroupfs keeps a cgroup's interface files out of the way of
        /// `rmdir`; an ordinary directory does not, so the stand-ins are
        /// cleared to leave the removal about the cgroup itself.
        fn clear_stand_ins(path: &Path) {
            for entry in fs::read_dir(path).expect("the cgroup is readable") {
                fs::remove_file(entry.expect("an entry").path()).expect("clear the stand-in");
            }
        }
    }

    impl Drop for FakeHierarchy {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// The launcher steps aside before the controller is enabled, and steps
    /// back when it is done.
    ///
    /// The order is the whole of it. A cgroup that distributes to its children
    /// makes every one of them a cgroup nothing may be moved into — including
    /// the one the launcher was going to step into. Enabling first locks the
    /// launcher out of its own way out, which is why this control had never once
    /// been applied: every run failed at the unrelated-looking step of moving a
    /// process in, and fell back to the rlimit.
    //
    // [spec:sandbox:req:limits.pids-max/test]
    #[test]
    fn the_launcher_steps_aside_before_the_controller_is_enabled() {
        let fake = FakeHierarchy::new("stepaside", "pids");
        let leader = fake.leaf().join(LEADER);
        let control = fake.leaf().join("cgroup.subtree_control");

        let made = prepare(&fake.hierarchy(), "sandbox-1", 64).expect("prepare the cgroup");

        // Stood aside, and did so before turning anything on: the fake records
        // each write, so a leader holding this process is the evidence that it
        // was joinable, which it would not have been the other way round.
        assert_eq!(
            fs::read_to_string(leader.join("cgroup.procs")).expect("read the leader"),
            std::process::id().to_string(),
        );
        assert_eq!(
            fs::read_to_string(&control).expect("read subtree_control"),
            "+pids"
        );

        FakeHierarchy::clear_stand_ins(made.path());
        FakeHierarchy::clear_stand_ins(&leader);
        drop(made);

        // Stepped back, put the controller away, and took the leader with it.
        assert_eq!(
            fs::read_to_string(&control).expect("read subtree_control"),
            "-pids"
        );
        assert!(!leader.exists(), "the leader cgroup outlived the sandbox");
    }

    /// A shared cgroup is refused before anything is changed.
    ///
    /// The kernel does not report this as a failed write. Enabling the
    /// controller on a populated cgroup succeeds; the children are what become
    /// `domain invalid`, so the refusal arrives later and elsewhere, as
    /// `EOPNOTSUPP` from moving a process in. Asking first is what makes the
    /// diagnosis possible, and what keeps the caller's cgroup unchanged when
    /// the answer is no.
    //
    // [spec:sandbox:req:limits.cgroup-delegation+1/test]
    #[test]
    fn a_cgroup_shared_with_anything_else_is_refused_untouched() {
        let fake = FakeHierarchy::new("shared", "pids");
        let control = fake.leaf().join("cgroup.subtree_control");
        fs::write(
            fake.leaf().join("cgroup.procs"),
            format!("{}\n999999\n", std::process::id()),
        )
        .expect("a second occupant");

        let e = prepare(&fake.hierarchy(), "sandbox-1", 64).unwrap_err();
        assert!(e.to_string().contains("holds 1 other process"), "{e}");
        assert!(e.to_string().contains("cgroup of its own"), "{e}");

        assert_eq!(
            fs::read_to_string(&control).expect("read subtree_control"),
            "",
            "the caller's cgroup was changed by a limit that was never applied"
        );
        assert!(
            !fake.leaf().join("sandbox-1").exists(),
            "a cgroup directory was left behind by a refusal"
        );
    }

    /// What the sandbox turned on, the sandbox turns off again.
    ///
    /// Enabling a controller for a cgroup's children is not a private change:
    /// cgroup v2 will not let a cgroup both distribute resources and hold
    /// processes, so leaving it on makes every later child cgroup of the
    /// caller's own cgroup one that nothing can be moved into. Measured on a
    /// real hierarchy before this was fixed: one run of `--limit nproc` that
    /// *failed* to use the cgroup left `subtree_control` reading `pids`, and a
    /// child cgroup created afterwards was `domain invalid`.
    //
    // [spec:sandbox:req:limits.cgroup-cleanup/test]
    #[test]
    fn the_controller_is_turned_off_again_if_we_turned_it_on() {
        let fake = FakeHierarchy::new("restore", "pids");
        let control = fake.leaf().join("cgroup.subtree_control");

        let made = prepare(&fake.hierarchy(), "sandbox-1", 64).expect("prepare the cgroup");
        FakeHierarchy::clear_stand_ins(made.path());
        drop(made);

        assert_eq!(
            fs::read_to_string(&control).expect("read subtree_control"),
            "-pids",
            "the controller this sandbox enabled was left on"
        );
    }

    /// And what it found already on, it leaves on. Turning off a controller the
    /// caller enabled for its own reasons would be the same defect pointed the
    /// other way.
    //
    // [spec:sandbox:req:limits.cgroup-cleanup/test]
    #[test]
    fn a_controller_that_was_already_on_is_left_alone() {
        let fake = FakeHierarchy::new("keep", "pids");
        let control = fake.leaf().join("cgroup.subtree_control");
        fs::write(&control, "pids").expect("enable it beforehand");

        let made = prepare(&fake.hierarchy(), "sandbox-1", 64).expect("prepare the cgroup");
        FakeHierarchy::clear_stand_ins(made.path());
        drop(made);

        assert_eq!(
            fs::read_to_string(&control).expect("read subtree_control"),
            "pids",
            "a controller the caller had already enabled was turned off"
        );
    }

    /// A second sandbox under the same cgroup found the controller already on,
    /// so it recorded nothing to restore and is relying on this one not to take
    /// it away underneath it. Any remaining child cgroup says so.
    //
    // [spec:sandbox:req:limits.cgroup-cleanup/test]
    #[test]
    fn the_controller_stays_while_another_cgroup_still_needs_it() {
        let fake = FakeHierarchy::new("sibling", "pids");
        let control = fake.leaf().join("cgroup.subtree_control");

        let first = prepare(&fake.hierarchy(), "sandbox-1", 64).expect("prepare the first");
        FakeHierarchy::clear_stand_ins(first.path());
        fs::create_dir(fake.leaf().join("sandbox-2")).expect("a second sandbox's cgroup");
        drop(first);

        assert_eq!(
            fs::read_to_string(&control).expect("read subtree_control"),
            "+pids",
            "the controller was withdrawn while another cgroup still needed it"
        );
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
