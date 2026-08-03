# Hardening controls

The sandbox is built from three kinds of thing: a filesystem view (mounts), a
set of credentials (user namespace, capabilities), and a set of restrictions
that travel with the process itself. This file states what is common to the
third kind — Landlock rulesets, seccomp filters, and resource limits — so that
each of those specifications does not have to restate it.

## Failure is not degradation

> [spec:sandbox:req:hardening.preflight]
> A control the caller named that the running kernel cannot provide MUST be
> refused before the sandbox is built, wherever that is knowable by asking.
>
> "There is no minimum kernel version" holds only because each control says so
> when it cannot be had. It says nothing about *when*, and most of them said it
> last: Landlock and the `AppArmor` transition are applied once the sandbox
> exists, `--close-fds` just before the exec. That placement is right — it is
> when they must take effect — and it is the wrong place to find out they are
> impossible. Measured: a run naming a profile that could not work reported a
> child pid and a mount namespace on its status descriptor, built every
> namespace and mount, and refused at the end. A caller invoking the sandbox once
> per package pays for the whole thing to be told no.
>
> A late refusal can also arrive somewhere that distorts it. That same run said
> "Read-only file system", because a transition is requested by *writing* to
> `/proc/self/attr` and the sandbox's `/proc` was a read-only bind — so the
> message described the sandbox rather than the request, and the profile named
> was never the problem.
>
> The checks MUST be pure queries: Landlock's ABI version, a `close_range` over a
> range no descriptor can occupy, the loaded profile listing. Nothing is created
> and nothing is enabled, so a preflight that runs on every invocation costs
> nothing and cannot itself be the thing that fails.
>
> A check that cannot answer MUST say nothing. The profile listing is
> root-readable on an ordinary system, so an unreadable one is a question this
> cannot settle rather than a profile that is absent; refusing on it would turn
> working configurations into errors for every unprivileged caller. The late
> application remains the thing that decides.
>
> Under `--not-a-security-boundary` there is nothing to fail fast about, since
> none of these is fatal, and the sites that step over a control already report
> it. The preflight MUST stay quiet there rather than reporting everything twice.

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
