# Setup destinations

Every setup operation names a place to act on: where to mount, what directory
to create, where a symlink goes. Those places are resolved inside the sandbox
being built, which is not yet a sandbox — during setup the host's filesystem is
still reachable, and has to be, because that is where the sources come from.

## A destination is inside the sandbox

> [spec:sandbox:req:mount.destination-stays-inside]
> A setup destination MUST be an absolute path containing no `..` component.
> One that is not MUST be refused before any setup runs.
>
> Destinations are resolved by prefixing `/newroot`, so the kernel resolves any
> `..` afterwards and it can walk back out. `/oldroot` is the reachable target
> that matters: the host's filesystem is mounted there for as long as setup
> lasts, so `--dir ../oldroot/etc/cron.d` creates that directory on the host,
> outside any sandbox, before the command starts. A bind can likewise be
> mounted over a host path rather than over a path in the sandbox.
>
> On the command line this only lets a caller do what they could already do
> directly, which is why it is easy to dismiss. It is not only the command
> line. A configuration document is meant to be a thing you can read, review
> and accept without deciding what will run — and a `..` destination makes
> accepting one enough to have your filesystem written to. The same is true of
> any argument vector assembled from a less-trusted source.
>
> The check costs nothing, because a destination is by definition a place
> inside the sandbox and such a place is always absolute. Symlink *targets* are
> not destinations and are unaffected: `--symlink usr/bin /bin` is relative on
> purpose, and it is resolved by the kernel inside the finished sandbox rather
> than by the sandbox during setup.
>
> Refusing is not the same as resolving. Normalising `..` away would silently
> accept a document written to escape and quietly do something else instead,
> which is worse than declining to run it.

## The mount table is keyed by id, not indexed by it

> [spec:sandbox:req:mount.table-by-id]
> The lookup from mount id to parsed line MUST be keyed by the id. It MUST NOT
> be an array indexed by it.
>
> Mount ids are the kernel's, and it does not promise them dense. A namespace
> that has mounted and unmounted enough has a sparse range, and an array sized
> by the largest id allocates a slot for every number in between, however few
> mounts there are. That is proportional to the ids rather than to the work,
> which is the wrong thing to be proportional to even when it is small.
>
> The cost was bounded — one pointer per id, in a namespace the caller already
> controls — and this is the rule for it anyway, because "bounded" was a
> property of the ids the kernel happened to hand out rather than anything this
> code arranged.
