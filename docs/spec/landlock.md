# Landlock

Landlock is a kernel LSM that an unprivileged process may use to restrict
itself. It is the complement of what the mount namespace does: mounts decide
which files the sandbox can *name*, and a Landlock ruleset decides what may be
*done* with a file once named, whatever route the name arrived by. A descriptor
passed in over a unix socket, or a path reached through `/proc/<pid>/root`, is
outside what the mount namespace constrains and inside what Landlock does.

Landlock also restricts TCP bind and connect by port, which the network
namespace cannot express: `--unshare net` yields loopback and nothing else,
so "outbound 443 only" has until now had no formulation in this tool.

## The ruleset

> [spec:sandbox:def:landlock.ruleset]
> A *ruleset* is the set of access rights the sandboxed process retains, plus
> the path hierarchies and port numbers those rights are granted over. It is
> created before the sandboxed command is executed and cannot be widened
> afterwards.
>
> A ruleset is deny-by-default over the rights it handles: an access right
> named in the ruleset's handled set, on a path not covered by any rule, is
> denied. An access right the ruleset does not handle at all is unaffected,
> which is why the handled set and the granted rules must be chosen together.

## ABI negotiation

> [spec:sandbox:req:landlock.abi-negotiation]
> The sandbox MUST determine the Landlock ABI version supported by the running
> kernel at runtime, by calling `landlock_create_ruleset` with a NULL attribute
> pointer and `LANDLOCK_CREATE_RULESET_VERSION`. It MUST NOT infer the
> available rights from the kernel headers it was compiled against.
>
> Access rights are added in successive ABI versions, and a right the running
> kernel does not know causes ruleset creation to fail rather than being
> ignored. A binary built on a newer kernel and run on an older one must
> therefore compute its handled-rights mask from the negotiated version.

> [spec:sandbox:req:landlock.abi-degradation]
> When the negotiated ABI cannot express a restriction the caller requested,
> the sandbox MUST treat this as a failure to apply a hardening control, per
> `[spec:sandbox:req:hardening.no-silent-degradation]`.
>
> A caller who wants the restriction applied as far as the kernel allows MUST
> be able to say so explicitly, and the sandbox MUST then report which rights
> were dropped. Best-effort enforcement is a legitimate thing to want; being
> unable to tell whether you got it is not.

> [spec:sandbox:req:landlock.newer-abi-reported]
> A running kernel whose Landlock ABI is newer than the highest this build
> knows MUST be reported.
>
> A ruleset denies only the rights it declares as *handled*, and a build can
> only declare the rights whose bits it was compiled knowing. So on a kernel
> newer than the build, any access right invented since is unhandled, and
> therefore unrestricted — on exactly the kernels a reader would assume are
> better protected than the old ones this specification spends its time
> worrying about.
>
> Nothing else says so. Every right the caller asked for is granted, the
> ruleset is created, and the sandbox reports success; the gap is in what
> nobody asked for because nobody knew to.
>
> A warning, not a refusal, and this is the one place that direction is right.
> Running on a newer kernel is the normal case and everything requested is in
> force. Refusing would make a security tool stop working as its dependencies
> improve, which teaches people to pin old kernels.

## Filesystem rights

> [spec:sandbox:req:landlock.fs-rights]
> A filesystem rule grants a set of access rights over a path hierarchy. The
> sandbox MUST support at least read, write, and execute rights, and MUST
> handle every filesystem right the negotiated ABI defines, so that rights the
> caller did not grant are denied rather than left unhandled.
>
> Rights are granted over the hierarchy rooted at the path, following how
> Landlock itself scopes a path rule. A rule on a path that does not exist MUST
> be an error, since it can only mean the caller has described a filesystem
> layout the sandbox did not build.

## Network rights

> [spec:sandbox:req:landlock.net-ports]
> The sandbox MUST support restricting TCP bind and TCP connect to an explicit
> set of port numbers, when the negotiated ABI provides those rights.
>
> The restriction is by port, not by address: Landlock provides no address
> matching, and the sandbox MUST NOT imply otherwise in its diagnostics or
> documentation. A caller who needs address-level control needs a network
> namespace and a filtering proxy, not this.

## Application

> [spec:sandbox:sem:landlock.apply-order]
> The ruleset is applied at the last possible moment before `execve`: after the
> mount namespace is fully constructed, after `pivot_root`, and after
> capabilities have been dropped.
>
> Applying it earlier would restrict the sandbox's own setup — which reads and
> writes paths the sandboxed command has no rights over — and Landlock cannot
> be relaxed once applied. `PR_SET_NO_NEW_PRIVS` is already set well before
> this point, which `landlock_restrict_self` requires.

> [spec:sandbox:syn:landlock.path-spec]
> A filesystem rule is written as a docker-style specification, consistent with
> `--bind` and the other operand options: a path followed by colon-separated
> rights.
>
> A rule is well-formed when the path is absolute and every right names one the
> sandbox knows. An empty right list is well-formed and grants nothing, which
> is how a path is placed under the ruleset's deny-by-default without being
> made accessible.
