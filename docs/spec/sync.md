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
> The parent MUST be read before arming and again after, and a change MUST be
> treated as the death that the signal will now never report.
>
> Checking after arming is what makes it work: a parent that dies before the
> second read has already been reparented by then, and one that dies after it
> has the signal armed. The remaining sliver — a parent already gone before the
> first read — cannot be closed this way, and is not what the window is about.
>
> The comparison is against what *this* process saw a moment ago, not against a
> pid recorded before the fork. This is armed in three processes with three
> different parents: the launcher's is whoever ran `sandbox`, the sandbox's is
> the monitor. Recording one pid before the fork got the relationship wrong for
> two of the three and killed every sandbox that asked for the option, which the
> existing `die_with_parent_kills_child` test caught immediately.
