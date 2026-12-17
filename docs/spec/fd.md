# File descriptors

Several options name a descriptor by number. The number is the caller's, and
what it refers to is settled entirely by the process that opened it — which is
why a configuration document may not name one at all.

## A consumed descriptor is consumed once

> [spec:sandbox:req:fd.consumed-once]
> A descriptor number given to an option that closes it MUST NOT be given to
> another such option. The second use MUST be refused before either takes
> ownership.
>
> These options take ownership: the descriptor is closed once the option is
> done with it. Handing the same number to two of them creates two owners of
> one descriptor, and whichever finishes first closes it. The other is then
> holding a number that either fails — the visible case — or, once the runtime
> has opened something else onto it, succeeds against a file nobody named.
>
> That second outcome is why this is refused rather than left to fail on its
> own. A double close is a defect regardless of what it happens to do on the
> day, and the failure it produces when it is visible is a diagnostic about the
> wrong thing.

## What the sandboxed command inherits

> [spec:sandbox:req:fd.inheritance]
> Descriptors the caller leaves open, other than those the sandbox consumes or
> is told to pass through, are inherited by the sandboxed command, and this MUST
> be documented rather than silently relied upon. `--close-fds` MUST be
> available to close them.
>
> This follows from `execve` and is true of every program, but it matters more
> here: a directory descriptor inherited into the sandbox is a handle on the
> filesystem the mount namespace was built to replace, and `openat` from it does
> not consult the mount table the sandbox constructed. The isolation the rest of
> the tool provides can be undone by a descriptor nobody meant to pass.
>
> Closing them is not the default. A caller who needs one to survive has no way
> to say so after the fact, and the options that do pass descriptors through —
> `--sync-fd`, `--block-fd`, `--userns-block-fd`, `--status-fd` — exist because
> that need is real. Changing the default would break those callers silently,
> which is the failure mode this rule is about.
>
> Closing MUST NOT be decided by reading `/proc/self/fd`, and a failure to close
> MUST be fatal under `[spec:sandbox:req:hardening.no-silent-degradation]` like
> any other hardening control.
>
> Both halves of that were learned the hard way. The first implementation
> enumerated descriptors through `/proc/self/fd` and warned-and-continued when
> it could not read it — so `--tmpfs /proc`, an ordinary thing to write, turned
> the control off while the sandbox reported success. A control that decides
> what to close by consulting the filesystem the sandbox was just told to build
> is a control the sandbox's own configuration can disable. `close_range(2)`
> asks the kernel and cannot be misdirected.

## Multiple sync descriptors

> [spec:sandbox:req:fd.multiple-sync-fd]
> `--sync-fd` MUST be repeatable. Every descriptor given MUST be kept open for
> the lifetime of the sandbox (in pid 1 when a reaper runs, or inherited by the
> sandboxed command under `--as-pid-1`), MUST be exempted from `--close-fds`,
> and MUST be closed in the sandboxed child when pid 1 holds it.
>
> The `Config` API MUST allow supplying multiple sync descriptors and emit each
> one as `--sync-fd FD`.
>
> Multiple external supervisors (for example a D-Bus proxy and a Wayland
> security context) each need their own pipe end to observe when the sandbox
> exits; overwriting an earlier `--sync-fd` leaves earlier watchers unable to
> detect exit reliably.
