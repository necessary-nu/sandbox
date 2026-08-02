# Setup destinations

Every setup operation names a place to act on: where to mount, what directory
to create, where a symlink goes. Those places are resolved inside the sandbox
being built, which is not yet a sandbox — during setup the host's filesystem is
still reachable, and has to be, because that is where the sources come from.

## A destination is inside the sandbox

> [spec:sandbox:req:mount.destination-stays-inside]
> A setup destination MUST be resolved with the sandbox's root as the
> resolution root. It MUST additionally be an absolute path containing no `..`
> component, refused before any setup runs.
>
> The order of those two sentences is the wrong way round for how it was built
> and the right way round for what matters. Scoped resolution is the boundary;
> the lexical check is an early diagnostic for an obvious mistake, and was for a
> while mistaken for the boundary itself.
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
>
> **A path check cannot be the boundary, and treating it as one was wrong.**
> The first version of this rule required only the lexical property, and a
> symlink defeated it: `--symlink ../oldroot/<host path> /escape` followed by
> `--dir /escape/made-it` creates the directory on the host. The second
> destination is absolute and free of `..`, so there is nothing in the text to
> catch. Nor is it about `--symlink` specifically — a bind of any directory
> containing a crafted symlink does the same thing without it.
>
> So destinations resolve with the sandbox as the root, via
> `openat2(RESOLVE_IN_ROOT)`: parents are created and resolved scoped, and what
> the operation is handed names the resolved directory by descriptor with one
> component after it, leaving the kernel nothing to traverse. This is not only
> the safe reading but the expected one — a symlink to `/etc` inside a sandbox
> should mean the sandbox's `/etc`, exactly as it would under `chroot`. Escape
> stops being something to detect and becomes something that cannot be said.
>
> A symlink that stays inside the sandbox is still followed, because that is a
> legitimate thing to route a destination through and scoping it costs nothing.
>
> Where `openat2` is absent — before Linux 5.6 — the walk refuses to traverse
> any symlink and says so. That loses a destination routed through a
> sandbox-created symlink, loudly, rather than losing the guarantee; it does not
> make 5.6 a minimum, because the reduced behaviour is still correct.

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
