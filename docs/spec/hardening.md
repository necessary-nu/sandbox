# Hardening controls

The sandbox is built from three kinds of thing: a filesystem view (mounts), a
set of credentials (user namespace, capabilities), and a set of restrictions
that travel with the process itself. This file states what is common to the
third kind — Landlock rulesets, seccomp filters, and resource limits — so that
each of those specifications does not have to restate it.

## Failure is not degradation

> [spec:sandbox:req:hardening.no-silent-degradation]
> A hardening control that the caller asked for and that the sandbox cannot
> apply MUST be fatal: the sandbox MUST report the reason and exit non-zero
> without executing the command.
>
> When `--not-a-security-boundary` is in effect the sandbox MUST instead warn
> and continue, matching how that option already relaxes non-fatal setup
> failures elsewhere.
>
> The distinction matters because these controls have no observable effect
> when they work. A caller who asks for a Landlock ruleset the running kernel
> is too old to honour, or a cgroup limit on a system with no delegated
> subtree, has no way to notice from inside the sandbox that the restriction
> is absent. Silently continuing hands them a sandbox that is weaker than the
> command line describes, which is worse than no sandbox at all: it is a
> sandbox they will trust.
