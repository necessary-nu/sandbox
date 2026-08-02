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
