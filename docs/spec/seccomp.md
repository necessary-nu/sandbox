# Seccomp profiles

`--seccomp FD` takes a compiled cBPF program from a descriptor. That is the
right primitive and it stays, but it is the whole of what the tool offers, and
it means every caller who wants syscall filtering must link libseccomp and
build a program before they can invoke the sandbox at all. The manual page
recommends blocking the `TIOCSTI` ioctl and then provides no way to do it.

A *profile* is a filter the sandbox can build for itself, named on the command
line, so that the common case needs no external toolchain.

## What a profile is

> [spec:sandbox:def:seccomp.profile]
> A *profile* is a named syscall filter built into the sandbox. Selecting a
> profile installs the same kind of filter `--seccomp` installs; the difference
> is only in where the program came from.
>
> A profile is a floor, not a policy language. Callers with requirements the
> named profiles do not express continue to compile their own program and pass
> it on a descriptor.

## Building the filter

> [spec:sandbox:req:seccomp.no-libseccomp]
> The sandbox MUST build profile filter programs itself, without a runtime or
> link-time dependency on libseccomp.
>
> Taking that dependency to emit a fixed, in-tree deny-list would trade a
> few hundred lines of cBPF assembly for a shared library on the load path of
> a setuid-capable security tool, and would put a second copy of the syscall
> tables into the build.

> [spec:sandbox:req:seccomp.filter-arch-check]
> A generated filter MUST load `seccomp_data.arch` and compare it against the
> architecture it was generated for before it examines `seccomp_data.nr`, and
> MUST deny any call whose architecture does not match.
>
> Syscall numbers are per-architecture. On a kernel that can execute more than
> one personality — x86-64 with i386 and x32 compiled in is the usual case — a
> filter that matches on `nr` alone denies the numbers it was written for while
> allowing whatever those numbers mean in the other ABI. This is the classic
> way a filter is bypassed, and it is silent.

> [spec:sandbox:req:seccomp.x32]
> On x86-64 a generated filter MUST additionally deny any call whose
> `seccomp_data.nr` has `__X32_SYSCALL_BIT` (`0x40000000`) set, before any rule
> is consulted.
>
> The architecture check does not separate x32 from x86-64, because there is
> nothing there to separate: `syscall_get_arch` reports `AUDIT_ARCH_X86_64` for
> both, and only the syscall number differs. A filter that checks the audit
> field and then compares unmarked numbers therefore matches none of the marked
> ones — so *every* rule in it fails open for a caller that simply sets the bit,
> whatever the rule was for. It is not a weakness in a particular deny-list; it
> is the deny-list not being consulted.
>
> Denial is the same termination a foreign architecture gets, and for the same
> reason rather than as a policy choice: the filter's rules are written in
> native syscall numbers, so about a marked number it has nothing true to say.
> An errno would imply it had considered the call.
>
> This is what [`spec:sandbox:req:seccomp.filter-arch-check`] is for and does
> not achieve on its own — which is why it is stated separately rather than
> read into that rule. Nothing about comparing the audit field implies this
> check exists, and the first version of this filter compared the field and
> stopped there.

## The default profile

> [spec:sandbox:req:seccomp.default-denies]
> The `default` profile MUST deny the syscalls that are known routes out of a
> namespace sandbox or into the kernel's attack surface: `ptrace`,
> `process_vm_readv`/`process_vm_writev`, `perf_event_open`, `bpf`, `keyctl`,
> `add_key`, `request_key`, `open_by_handle_at`, the kernel module operations,
> `kexec_load`/`kexec_file_load`, and `userfaultfd`.

> [spec:sandbox:req:seccomp.io-uring]
> The `default` profile MUST deny `io_uring_setup`, `io_uring_enter`, and
> `io_uring_register`.
>
> io_uring submits operations rather than issuing syscalls, and those
> operations are not evaluated by seccomp filters. A ring opened before or
> after a filter is installed can perform the work of syscalls the filter
> denies. Any filter that leaves io_uring reachable is advisory, so this
> denial is a precondition for the rest of the profile meaning anything.

> [spec:sandbox:req:seccomp.tty-injection]
> The `default` profile MUST deny the `TIOCSTI` and `TIOCLINUX` ioctl requests.
>
> Both push characters into the controlling terminal's input queue. Where the
> sandbox shares a terminal with the invoking shell — which is the normal case,
> since `--new-session` is not the default — they let the sandboxed process
> type commands into that shell as though the user had. Newer kernels expose
> the `dev.tty.legacy_tiocsti` sysctl for this, but it is system-wide and not
> something a sandbox may assume.

> [spec:sandbox:sem:seccomp.deny-action+1]
> A syscall a profile denies fails with `ENOSYS` when it names a facility
> callers routinely probe for and fall back from — `io_uring_setup` and
> `userfaultfd` among them — and with `EPERM` otherwise. Denying a syscall
> named by a profile never terminates the process.
>
> `ENOSYS` is what a kernel without the facility returns, so a library that
> probes gets the answer it already knows how to handle. `EPERM` for the rest
> keeps the failure legible in strace and in error messages, where a killed
> process leaves only a signal.
>
> The architecture mismatch of
> `[spec:sandbox:req:seccomp.filter-arch-check]` is not one of these denials
> and is not bound by this rule. A syscall arriving from a personality the
> filter was not built for is not a program meeting a policy it can adapt to;
> it is the one shape a filter bypass takes, and there is no fallback path to
> keep legible.

## Recording what ran

> [spec:sandbox:req:seccomp.exec-log]
> `--log-exec` MUST record every `execve` and `execveat` made anywhere in the
> sandbox, on a descriptor the caller supplies, and MUST NOT depend on the
> sandboxed program cooperating.
>
> A filter answering `SECCOMP_RET_USER_NOTIF` turns each execution into a
> message. The filter is installed by the *launcher*, before it clones the
> sandbox: filters are inherited, so one covers the sandbox and everything it
> forks, and the listener stays in the process outside. Nothing inside the
> sandbox holds the descriptor that supervises it, and none has to be passed
> across. The launcher never executes anything itself, so it cannot notify
> itself and then wait for the answer it owes.
>
> `execveat` is not an exotic spelling of `execve`. It is what `fexecve` is
> built on, and a filter watching only `execve` would report a build that used
> it as having run nothing at all.
>
> Receiving MUST be driven by `poll`, one notification per readiness. The
> interface offers no other way: `SECCOMP_IOCTL_NOTIF_RECV` blocks, and
> `O_NONBLOCK` does not change that — measured on 6.12, the flag is accepted,
> reads back as set, and the receive waits regardless. A monitor stuck in that
> receive would hang the sandbox rather than merely lose a record, because every
> notification is a process stopped in the middle of `execve`.
>
> A record MUST say whether the named file was there. A program looking for `cc`
> calls `execve` once per `$PATH` entry and gets `ENOENT` for all but one, so
> most records are attempts rather than executions; eleven records for what was
> three executions, in the first run of this. The notification arrives before the
> syscall runs so its outcome is not knowable, but existence is, and it is asked
> through `/proc/<pid>/root` because the path is the sandbox's rather than the
> launcher's.
>
> **This is a record and MUST NOT be described as a boundary.** What is logged
> is the path the caller passed, read out of its memory; a process with a second
> thread can rewrite that memory between the read and the kernel's resolution.
> That is inherent to inspecting arguments rather than outcomes, and is why
> `SECCOMP_USER_NOTIF_FLAG_CONTINUE` may not carry a security decision. For
> seeing which toolchain a build reached for it is exactly right; for deciding
> whether to trust a build it is not evidence. What the sandbox *withholds*
> is the enforcement; this is only the account of what happened.

## Composition and selection

> [spec:sandbox:req:seccomp.composition+1]
> A profile and any programs supplied with `--seccomp` MUST all be installed.
> Selecting a profile MUST NOT replace a caller-supplied program, and supplying
> a program MUST NOT suppress a selected profile.
>
> The sandbox MUST refuse a command line naming two built-in profiles that give
> different actions for the same syscall.
>
> "The kernel takes the most restrictive result" is true only across action
> classes. Precedence is decided on the action alone, and the data an errno
> rides in is masked out of that comparison, so two filters that both return an
> errno tie — and the tie goes to the most recently installed. Measured, not
> reasoned: installing a filter returning `EPERM` and then one returning
> `ERRNO(0)` for the same syscall yields `0`, and reversing the two yields
> `EPERM`.
>
> That is harmless while every profile denies something, since any denial is a
> narrowing. It stops being harmless the moment a profile's action is a faked
> success, because then the outcome turns on which option was typed first. A
> security property must not be decided by argument order, so the combination is
> refused instead.

> [spec:sandbox:syn:seccomp.profile-spec]
> A profile is selected by name. A name the sandbox does not know MUST be
> rejected at argument-parsing time, naming the profiles that exist, rather
> than being ignored or treated as a request for no filtering.


## Root emulation

> [spec:sandbox:def:seccomp.root-emulation]
> The `root-emulation` profile intercepts privileged syscalls and returns
> success without performing them, so that tooling which assumes it is root —
> distribution package managers above all — runs to completion inside an
> unprivileged sandbox instead of failing at the first `chown(2)`.
>
> It is not a hardening profile and must not be described as one. It removes no
> capability and closes no attack surface; it tells the process a lie. Its value
> is that a build finishes, and nothing about a sandbox using it is safer than
> the same sandbox without it.
>
> The lie carries no state and so no consistency. A process that sets a file's
> owner and reads it back sees the original owner; one that creates a device
> node and looks for it finds nothing there. This is a deliberate choice rather
> than an unfinished one — the consistent alternatives need a userspace helper,
> a daemon or on-disk state, and the tooling this serves turns out not to check.

> [spec:sandbox:req:seccomp.root-emulation-syscalls]
> The profile MUST fake success for the syscalls that change file ownership and
> those that change user, group or capability identity. It MUST fake success for
> device-node creation only, allowing `mknod`/`mknodat` to proceed for every
> other file type.
>
> A device node is told from an ordinary file by masking the mode argument with
> `S_IFMT` and comparing against `S_IFCHR` and `S_IFBLK`. The mode is a different
> argument for the two calls — the second for `mknod`, the third for `mknodat` —
> so the rules are not interchangeable.
>
> Faking every `mknod` would deny the sandboxed build its FIFOs and sockets,
> which are unprivileged and which it may well go on to use. Faking only the
> device cases costs it nothing it can act on: a device node it could not have
> created is one it could not have used.

> [spec:sandbox:req:seccomp.root-emulation-arch]
> The profile is offered on `x86-64` and `aarch64`, and MUST be refused by name
> on any other architecture rather than installed in a reduced form.
>
> The syscall set differs per architecture in membership and not only in
> numbering: `aarch64` has no `chown`, `lchown` or `mknod` at all, reaching the
> same operations through `fchownat` and `mknodat`. A filter assembled from
> whichever of those names happened to exist would be a different policy on
> every port, and silently so. Refusing where the set has not been checked is
> the honest failure.

> [spec:sandbox:req:seccomp.argument-mask]
> A filter rule MAY test a syscall argument under a bitmask, comparing
> `argument & mask` rather than the argument itself.
>
> Masking is what makes a rule about a field within an argument expressible at
> all. The alternative for the device-node test would be a rule per encodable
> mode value, which is sixteen thousand of them and would not fit a filter.
