# The Config API

`Config` is the second of the three ways to describe a sandbox. It serialises
to the argument vector the parser reads, so what it can express and what the
command line can express have to be the same set — in both directions.

## A path must survive the round trip

> [spec:sandbox:req:config.paths-round-trip]
> A `Config` MUST refuse to serialise a path the option syntax cannot carry
> back unchanged. A path containing `:` MUST be refused, because binds, mounts
> and Landlock rules are written as colon-separated specifications with no
> escape.
>
> This is not about failing to mount something. `--bind /tmp:/mnt:ro` is read
> as `/mnt` with the `ro` option, so a caller who names a destination whose
> last component happens to end in `:ro` gets a read-only mount somewhere else
> — and one ending `:dev` gets device nodes. A Landlock path ending `:write`
> grants writing. The sandbox that results is not the one described, and
> nothing reports a difference.
>
> Escaping would be the other answer and is not available: the parser has no
> escape syntax for these fields, so a `Config` that escaped would be
> expressing what the command line cannot. Overlay layers are the exception in
> both directions — the kernel's own option syntax takes backslash escapes, the
> serialiser writes them and the parser reads them, so a colon there survives.
>
> Refusal belongs at serialisation rather than in the builders. A builder that
> could fail would make every call site handle an error that almost never
> happens, and the check has to run over the finished set anyway.
