# Resource limits

Namespaces and Landlock bound what a sandboxed process may *reach*. Neither
bounds what it may *consume*. A sandbox with no filesystem access and no
network can still exhaust the process table, and nothing described elsewhere in
this specification stands in its way.

Two mechanisms cover this, and they are not interchangeable. `setrlimit`
applies to the process and its descendants, needs no privilege to lower, and
works everywhere. Cgroup v2 controllers apply to a subtree, hold across
`execve` and `setuid`, and count what the process actually did rather than what
it declared — but they need a writable, delegated cgroup, which not every
system provides.

## Rlimits

> [spec:sandbox:def:limits.rlimit-set]
> The sandbox sets `setrlimit` values on request, over at least `RLIMIT_NPROC`,
> `RLIMIT_NOFILE`, `RLIMIT_AS`, `RLIMIT_CORE`, and `RLIMIT_FSIZE`. A limit that
> the caller does not name is left as inherited.

> [spec:sandbox:req:limits.lower-only]
> The sandbox MUST refuse to raise a limit above the soft limit it inherited,
> even when it holds the capability that would permit it.
>
> The sandbox may be entered holding privileges the sandboxed command must not
> have, and it exists to narrow what that command can do. Raising a limit on
> the caller's behalf is the one operation in this file that hands the sandbox
> more resource than the invoking process had, which is the opposite of the
> tool's purpose.

## Process count

> [spec:sandbox:req:limits.pids-max]
> The sandbox MUST provide a limit on the number of processes the sandbox may
> create, via the cgroup v2 `pids` controller where one is available and via
> `RLIMIT_NPROC` otherwise, and MUST report which of the two it applied.
>
> These are not equivalent and the difference is worth surfacing. `RLIMIT_NPROC`
> counts processes per real uid within a user namespace, so it is evaded by any
> sandbox configuration that maps more than one uid, and it is charged against
> a count the sandbox does not exclusively own. `pids.max` counts the cgroup's
> own processes and cannot be evaded from inside it.
>
> To make the cgroup, the launcher MUST first move itself into a sibling cgroup,
> and MUST do so before enabling the controller.
>
> The order is not a detail; it is why this had never once worked. A cgroup may
> hold processes or give its children a limit, never both — so the launcher's own
> cgroup has to be empty before the controller is enabled on it, and the launcher
> is in it. Enabling first does not fail: it makes every child of that cgroup a
> `domain invalid` one that no process may enter, *including the sibling the
> launcher was about to step into*. The launcher locks itself out of its own way
> out, and the only sign is an `EOPNOTSUPP` later, from the unrelated-looking
> step of moving the sandbox in. Measured before this rule: every invocation on
> every host fell back to `RLIMIT_NPROC`. After it: `pids.max=16`,
> `pids.current=15`, and the sandboxed shell refused its 17th fork.
>
> A sibling rather than the sandbox's own cgroup, because a cgroup holding
> processes cannot be removed and the launcher is what removes it. One sibling
> serves every launcher under the same parent, and the last one out takes it
> with it.
>
> Undoing it is the same rule read backwards: the controller has to be
> withdrawn before the launcher can step back, because a cgroup that is
> distributing may not hold processes either.

## Cgroups

> [spec:sandbox:req:limits.cgroup-delegation+1]
> Before applying any cgroup limit the sandbox MUST determine that the
> controller it needs is listed in its own cgroup's `cgroup.controllers`, and
> that it can create a subdirectory there. When it cannot, the requested limit
> has not been applied, and
> `[spec:sandbox:req:hardening.no-silent-degradation]` governs what happens
> next.
>
> `cgroup.controllers` is the availability signal, not `cgroup.subtree_control`.
> The former lists what this cgroup's parent has delegated *to* it; the latter
> lists what it has in turn enabled *for its children*, and is routinely empty
> in the leaf scope a process is started in. Reading the second would report
> every ordinary systemd user session as undelegated.
>
> The sandbox MUST also determine that no process other than itself is in that
> cgroup, and MUST refuse before changing anything when one is.
>
> This is the restriction the paragraph below used to describe as a write that
> "can fail": a cgroup may hold processes or give its children a limit, never
> both. It does not surface as a failed write. Enabling the controller on a
> populated cgroup *succeeds*, and it is the children that are then born
> `domain invalid`, so the failure arrives later, at the unrelated-looking step
> of moving a process in, as `EOPNOTSUPP`. Treating that as "the kernel said no
> to something we tried" hid what it means, which is that the sandbox is sharing
> a cgroup and can never have this limit there.
>
> A sandbox started from a shell shares that shell's cgroup with the shell and
> with everything else in the session, so this is the ordinary case rather than
> the exceptional one — measured here at six other processes in an interactive
> session. The only process in that cgroup the sandbox may move is its own, so
> the cgroup cannot be emptied and the answer cannot change. Saying so, and
> naming what would give a different answer — a systemd service or scope, a
> container, a CI job — is worth more than reporting the errno of whichever
> step happened to fail.
>
> Asking first is also what keeps the refusal free of side effects. Enabling the
> controller and then discovering the limit is unreachable leaves the caller's
> cgroup distributing `pids` to children that cannot hold processes, which is a
> change to the host made by a control that did nothing; see
> `[spec:sandbox:req:limits.cgroup-cleanup]`.
>
> Where the controller is delegated but not yet enabled for children, the
> sandbox MUST enable it by writing to `cgroup.subtree_control` rather than
> treating it as unavailable.
>
> Unprivileged cgroup manipulation depends on a delegated subtree. A systemd
> user session provides one; a container, a cron job, or an init system that
> does not delegate may not. Probing is the only way to know.

> [spec:sandbox:sem:limits.cgroup-placement]
> The sandbox creates a cgroup nested under its own, writes the requested
> limits into it, and moves itself into it before unsharing the cgroup
> namespace.
>
> The order is forced: a process can only be moved into a cgroup by writing its
> pid to `cgroup.procs` from outside, and unsharing the cgroup namespace first
> would make the new cgroup's path unreachable by the name the sandbox knows.

> [spec:sandbox:req:limits.cgroup-cleanup]
> The cgroup the sandbox created MUST be removed once the sandboxed processes
> have exited, including on the paths where the sandbox exits because of a
> failure after creating it. Anything the sandbox turned on to create it MUST be
> turned off again.
>
> An abandoned cgroup directory cannot be removed by anything that does not
> know it existed, and one per invocation accumulates for the lifetime of the
> session.
>
> **"Once they have exited" is the whole of the first sentence, and the first
> implementation removed it earlier than that.** The monitor returns as soon as
> it has the sandboxed command's exit status — which the sandbox's own pid 1
> writes to an eventfd partway through *its* wait loop, before it has finished
> reaping and exited. So the removal ran while the cgroup still held processes,
> the kernel refused it with `EBUSY`, and the refusal went into a discarded
> result. Removal therefore waits for the cgroup to report itself unpopulated,
> bounded so that a process which never exits cannot hold the launcher open, and
> says so if it gives up.
>
> The second sentence is the one that damaged the host. Creating the cgroup
> needs the `pids` controller distributed to the parent's children, which the
> sandbox enables when it is not already on — and never turned off again. cgroup
> v2 does not let a cgroup both distribute resources and hold processes, so
> leaving it on makes every later child cgroup of the caller's own cgroup a
> `domain invalid` one that no process can be moved into. Measured on a real
> hierarchy: `subtree_control` empty and child cgroups working before a run;
> `pids` and `domain invalid` after a single run that *failed* to use the cgroup
> at all and fell back to `RLIMIT_NPROC`. A hardening control that cannot be
> applied must not leave the host worse than it found it.
>
> Turned off only where this sandbox turned it on, and only where no child
> cgroup remains: a second sandbox under the same parent found the controller
> already enabled, recorded nothing to restore, and is relying on the first not
> to withdraw it.

## Surface

> [spec:sandbox:syn:limits.spec]
> Limits are written as docker-style specifications, consistent with the other
> operand options. A size-valued limit accepts the `K`/`M`/`G` suffixes, and a
> limit accepts `unlimited` where the underlying mechanism has an infinite
> value.

> [spec:sandbox:sem:limits.apply-order]
> Rlimits are set, and the sandbox is placed in its cgroup, before the
> sandboxed command is executed and before any Landlock ruleset is applied.
>
> Both operations read and write paths under `/sys/fs/cgroup` that the
> sandboxed command has no reason to reach, so they must complete while the
> sandbox still can.
