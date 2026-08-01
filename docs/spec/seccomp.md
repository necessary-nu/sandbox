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

## Composition and selection

> [spec:sandbox:req:seccomp.composition]
> A profile and any programs supplied with `--seccomp` MUST all be installed.
> Selecting a profile MUST NOT replace a caller-supplied program, and supplying
> a program MUST NOT suppress a selected profile.
>
> The kernel evaluates every installed filter and takes the most restrictive
> result, so installing both can only narrow what is permitted. Treating the
> two as alternatives would mean a caller adding their own filter silently
> loses the profile's protections.

> [spec:sandbox:syn:seccomp.profile-spec]
> A profile is selected by name. A name the sandbox does not know MUST be
> rejected at argument-parsing time, naming the profiles that exist, rather
> than being ignored or treated as a request for no filtering.
