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

## A source is resolved once

> [spec:sandbox:req:mount.source-pinned]
> A bind or overlay source MUST be resolved once, before setup, and every
> operation on it afterwards MUST name the object it resolved to rather than
> the path that named it.
>
> Sources are the other half of setup, and the half that reaches the host: a
> destination is a place inside the sandbox, a source is a place outside it.
> They were resolved with `realpath()` before setup and then carried on as
> text, so every use afterwards was a fresh walk of the same path — the stat
> that decides whether the destination should be a directory or a file, the
> mount itself, each layer named in an overlay's option string — with nothing
> tying any of those walks to the one that came before.
>
> A party who can replace a component of a source path between two of those
> walks decides what gets mounted. Demonstrated by exchanging a directory and a
> regular file at the source's name while sandboxes start: 27 runs in 60 created
> the destination as one of the two and mounted the other onto it, which is that
> window seen from the outside. On an ordinary host the writer of a source
> directory is the trusted party, which is why this is Low; a source under
> `/tmp`, under a home directory, or anywhere else a sandboxed workload can
> reach is where it is not.
>
> So a source is opened once, with `O_PATH`, in the mount namespace the mounts
> will happen in, and everything after that names `/proc/self/fd/N`. `O_PATH`
> because the file is not being read, only named: an ordinary open of a fifo
> source would block waiting for a writer and of a socket would fail outright,
> and neither has anything to do with binding it. The canonical path is read
> back from that descriptor rather than resolved a second time, so what a
> message names and what was pinned cannot disagree.
>
> Whether a source *exists* is part of that one resolution and not a question to
> ask again. `--bind-try` is the only option whose source may be absent, and the
> first version of this rule let an absent source fall back to being named by
> path — so a source that appeared between the resolution and the stat was taken
> by name and mounted by name, which is precisely the window being closed, left
> open for the one option whose source is expected to come and go. A source that
> was not there when the sources were resolved is absent for the whole run, and
> the operation is skipped without creating a destination.
>
> A source given as a descriptor is the exception, and not by choice. A mount
> source has to belong to the mount namespace doing the mounting, and the
> caller's descriptor was opened before the sandbox unshared its own —
> `mount(2)` answers `EINVAL` for it whether it is used directly or reopened
> through `/proc/self/fd`, because either way it carries the mount it was opened
> against. Such a source has to be named and opened again, which is one
> resolution that cannot be removed. It is what the stat compare after the mount
> has always been for; the difference is that the compare was previously racing
> a third walk of the path, and now decides between the caller's descriptor and
> what was actually mounted.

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

## Final destination nodes are pinned, and magic links are blocked

> [spec:sandbox:req:mount.destination-pinned]
> Scoped resolution under the sandbox root MUST pass `RESOLVE_NO_MAGICLINKS`
> alongside `RESOLVE_IN_ROOT` (falling back to refusing every symlink where
> `openat2(2)` is absent), and intermediate parent lookups MUST resolve against
> the sandbox root rather than the previous parent directory.
>
> Setup operations that mount onto or create a destination MUST open the final
> component relative to its pinned parent with `O_NOFOLLOW | O_CLOEXEC` (using
> `O_PATH` for mount targets and directories, and `O_NOCTTY` for writable file
> opens), act through that descriptor rather than re-walking a path, and MUST
> refuse any mount operation whose final destination is a symbolic link
> (`S_IFLNK`).
>
> Scoping only the parent directory leaves two escape routes open. First,
> `RESOLVE_IN_ROOT` without `RESOLVE_NO_MAGICLINKS` still traverses procfs
> magic links such as `/proc/self/fd/N`, which jump directly to a descriptor
> outside `/newroot` once `/proc` is mounted in the sandbox. Second, handing
> `<parent-fd>/<last>` to `mount(2)`, `stat(2)`, or `open(2)` lets the kernel
> follow a final symlink `<last>` against the setup root — where `/oldroot` is
> still the host — or redirect a mount onto another sensitive path inside the
> sandbox.
>
> Pinning the final component with `O_NOFOLLOW` closes that window and removes
> the per-operation descriptor leak from leaving parent descriptors open across
> setup.

## Bind-mount flags use `mount_setattr` when available

> [spec:sandbox:req:mount.setattr-recursive]
> Applying mount flags (`MOUNT_ATTR_NOSUID`, `MOUNT_ATTR_NODEV`, and
> `MOUNT_ATTR_RDONLY`) to a bind mount MUST use `mount_setattr(2)` with
> `AT_EMPTY_PATH` (and `AT_RECURSIVE` for recursive bind mounts) on the
> destination mount when the running kernel supports the syscall.
>
> The `/proc/self/mountinfo` parser and per-submount `mount(MS_REMOUNT)`
> fallback MUST be entered only when `mount_setattr(2)` fails with `ENOSYS`.
> Any other error (such as `EPERM` or `EBUSY`) MUST be reported as a mount
> failure and MUST NOT disable `mount_setattr` for later operations.
>
> Applying flags recursively in one kernel call avoids time-of-check/time-of-use
> races against concurrent mount-table changes and avoids O(N) remount syscalls
> when binding subtrees with many submounts, while preserving the `ENOSYS`
> fallback for kernels older than Linux 5.12.
