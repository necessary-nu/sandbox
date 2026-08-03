# Synchronisation barriers

Several options hand the sandbox a descriptor and ask it to wait: `--block-fd`
until data arrives, `--userns-block-fd` until an external `newuidmap` has
finished. There is one more that no option names — the handshake between the
monitor and the sandboxed child over the credentials it must not run without.

## Waiting that fails is not waiting that succeeded

> [spec:sandbox:req:sync.barriers-fail-closed]
> A read on a synchronisation descriptor that fails MUST be fatal. A read that
> returns fewer bytes than the protocol defines MUST be fatal where the
> protocol is the sandbox's own.
>
> End-of-file is not a failure on a caller's barrier: both `--block-fd` and
> `--userns-block-fd` are documented as waiting until data is available, and a
> caller who closes the write end rather than writing to it is saying "go" in a
> way that has always worked. That stays.
>
> An error is a different thing, and discarding the result made the two
> indistinguishable. A descriptor that could not be read left setup running on
> as though the barrier had been satisfied — for `--userns-block-fd`, carrying
> on as though `newuidmap` had finished when nothing was ever heard from it.
> The caller asked for a barrier; if there cannot be one, there is nothing to
> proceed with.
>
> The internal handshake is stricter because it can be: it is an eventfd
> carrying exactly eight bytes between two processes of this program, so
> anything other than eight bytes means the parent did not signal, and the
> child would otherwise set up a sandbox as though credentials had been
> established.

## Dying with the parent means dying with the parent

> [spec:sandbox:req:lifecycle.die-with-parent-race]
> `--die-with-parent` MUST also handle a parent that exited before the signal
> was armed.
>
> `PR_SET_PDEATHSIG` delivers on a death *after* the prctl. A parent that exits
> between the fork and the call is already gone, nothing is pending, and the
> process it was meant to take with it runs on — which for a sandbox means
> outliving the thing that was supposed to bound its lifetime. That is a small
> window, and the one that opens under load, which is when it matters.
>
> After arming, the process MUST compare `getppid()` against the pid its parent
> recorded before forking it, and MUST treat a mismatch as the death the signal
> will now never report.
>
> **Reading `getppid()` before arming and comparing it against a read after is
> not enough, and the first version of this rule required exactly that.** Move
> the parent's death to before the first read: the process has already been
> reparented, so both reads return the reaper, the two agree, and the check
> passes — with the signal armed against a process that is alive and effectively
> immortal. That form detects only a death landing in the few instructions
> between the two reads and misses every earlier one, which is the larger part of
> the window and the part that opens under load. Measured, with a parent killed
> while the sandbox is still setting up: missed in 25 runs out of 25, and caught
> in 22 of 25 once the expectation is recorded rather than read.
>
> A recorded pid cannot go stale, because the parent writes it before the fork
> and the child inherits it through the fork's copy of memory. It MUST be held in
> a local across the fork and assigned only on the child's side. A process that
> writes it into shared state before forking overwrites its own expectation with
> its own pid and kills itself at its next check — which is what happened on the
> first attempt at this rule, caught immediately by `die_with_parent_kills_child`.
>
> Two configurations leave no nameable parent, and the check MUST be pointed at
> the current `getppid()` in both rather than firing on it. An intermediate
> fork's parent exits by design, so the kernel has already reparented the child;
> and a fork into a new pid namespace leaves the parent unnumbered there, which
> is why `getppid()` answers 0 in it. In neither can `PR_SET_PDEATHSIG` mean what
> the option says, because it watches the immediate parent and the monitor is no
> longer that. This is what the option has always done in those configurations;
> what is new is that the code says so instead of comparing two zeroes and
> calling it a check.
>
> The launcher is the one process no fork of ours created, so its expectation can
> only be read, at the earliest instruction available. A caller that dies before
> the sandbox's first instruction is undetectable by anything the sandbox can
> do.
