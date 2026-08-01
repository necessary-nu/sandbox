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

## Askable everywhere a sandbox can be described

> [spec:sandbox:req:hardening.expressible-in-config]
> Every hardening control MUST be expressible through `Config`, and
> `Config::to_args` MUST emit what was asked for. A control reachable only by
> writing a command line is not finished.
>
> The command line is one of three ways to describe a sandbox, and the other two
> both go through `Config`: the Rust API directly, and a configuration document
> by construction. A control added to the parser alone is therefore absent from
> both, and absent in the way that is hardest to notice — the sandbox still
> starts, still reports success, and simply is not hardened.
>
> This is the reverse of the direction that is already specified. That a
> `Config` cannot express more than the command line keeps the parser the single
> reading of an option; that the command line cannot express more than a
> `Config` is what keeps the option reachable at all.
