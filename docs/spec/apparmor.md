# AppArmor

The sandbox already labels itself for `SELinux`, directly against selinuxfs and
`/proc/self/attr` rather than through libselinux. AppArmor is the other major
LSM and gets none of that, which is backwards for the distributions this is most
used on: a Debian or Ubuntu system has AppArmor loaded and no selinuxfs at all,
so the labelling the tool does ship is inert exactly where it would matter.

There is also a harder problem than parity. Some distributions restrict
unprivileged user namespaces to processes AppArmor confines. On such a system
this tool cannot create the namespace it is built around, and the failure
arrives as a bare `EPERM` that says nothing about why.

## What is observed

> [spec:sandbox:def:apparmor.confinement]
> The sandbox observes three things about AppArmor: whether the LSM is loaded,
> which profile confines the calling process (or that none does), and what
> happened when it tried to create a user namespace.
>
> The first two are readable by any process, from
> `/sys/module/apparmor/parameters/enabled` and
> `/proc/self/attr/apparmor/current`. The third is not a property that can be
> read at all, which is the subject of the next rule.

> [spec:sandbox:req:apparmor.detect-at-runtime]
> Everything the sandbox concludes about AppArmor MUST come from the running
> kernel, never from the distribution it was built on or packaged for.
>
> Whether unprivileged user namespaces are restricted MUST be discovered by
> attempting the operation rather than by reading a sysctl, because the sysctls
> governing it are readable only by root while the sandbox runs unprivileged.
> They are also named differently by different distributions —
> `kernel.apparmor_restrict_unprivileged_userns` on Ubuntu,
> `kernel.unprivileged_userns_apparmor_policy` and
> `kernel.apparmor_restrict_unprivileged_unconfined` on Debian — so there is no
> single name to probe even where one could be read.

## Explaining a refusal

> [spec:sandbox:req:apparmor.userns-diagnostic+1]
> When creating a user namespace fails with `EPERM` and AppArmor is loaded, the
> sandbox MUST report what it can see of its own confinement and name what would
> change the outcome. It MUST NOT state that AppArmor was the cause.
>
> The message differs by confinement, because the remedy does. An unconfined
> process is told that a profile granting `userns create` is what the common
> case needs. A confined one is told which profile confines it, and that the
> refusal follows when that profile does not grant `userns create` — which is
> the situation shipping a profile of our own creates, so it cannot be the
> uncovered case.
>
> That distinction is the whole value of the message. The sandbox cannot read
> the sysctl that would settle it, so a diagnostic asserting AppArmor was
> responsible would be a guess dressed as a finding, and would send a reader
> hunting for a profile when the real cause was something else. What it can say
> truthfully is that every ingredient of the common case is present, and what to
> do about that case.
>
> A bare "Operation not permitted" is indistinguishable from a dozen other
> causes, and the one action that fixes the common one is not guessable from it.
> The `ENOSPC` branch alongside this already takes the same view of namespace
> exhaustion.

## Transitioning

> [spec:sandbox:req:apparmor.transition]
> The sandbox supports transitioning the sandboxed command into a named AppArmor
> profile, by writing `exec <profile>` to `/proc/self/attr/apparmor/exec`. No
> libapparmor is linked, for the same reason no libselinux is: the interface is
> a file.
>
> Requesting a transition where AppArmor is not loaded is a hardening control
> that was asked for and could not be applied, and
> `[spec:sandbox:req:hardening.no-silent-degradation]` governs it. Ignoring the
> request would leave the caller believing the command was confined when it was
> not, which is the same reason a `SELinux` label is refused on a system without
> `SELinux`.

> [spec:sandbox:sem:apparmor.transition-order]
> The transition is requested before any Landlock ruleset is applied, and takes
> effect at `execve`.
>
> The order is forced by what the request is: a write to a file under
> `/proc/self/attr`. A Landlock ruleset that did not grant write access to
> `/proc` would deny it, and the ruleset exists precisely so that a caller need
> not grant `/proc`. Asking first costs nothing, because the request does
> nothing until the exec.

## The profile

> [spec:sandbox:req:apparmor.shipped-profile]
> The repository ships an AppArmor profile for the binary granting `userns
> create` and nothing further, together with what installing it requires.
>
> A profile is the only thing that makes the tool work at all on a distribution
> that restricts unprivileged user namespaces, so leaving each packager to
> invent one means the tool is broken by default on those systems.
>
> It grants nothing beyond the namespace permission because a profile that
> confined the binary loosely in other respects would be a way around AppArmor
> rather than a way to work with it. What confines the sandboxed command is the
> sandbox, not this.
