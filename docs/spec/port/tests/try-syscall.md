# tests/try-syscall.c

> [spec:bubblewrap:def:try-syscall.main-fn]
> int main (int argc, char **argv)

> [spec:bubblewrap:sem:try-syscall.main-fn]
> Command-line helper that attempts one or more system calls that a
> seccomp filter might have blocked, and reports the last errno seen.
> The intent: for each named syscall, deliberately pass a bad file
> descriptor or a bad pointer so that, if the syscall is NOT blocked by
> seccomp, it fails harmlessly with EBADF or EFAULT (no side effects);
> whereas a blocking seccomp filter typically makes it fail with a
> different errno (commonly EPERM or ENOSYS) or kills the process. The
> caller inspects the exit code / stderr to distinguish these cases.
>
> Define an integer `errsv` initialized to 0; this is the value that
> will ultimately be returned from main (the process exit status).
>
> Iterate over the command-line arguments argv[1..argc-1] in order. For
> each argument `arg`, do an exact string comparison against the known
> command names below and perform the matching action. Multiple
> arguments may be given and are processed sequentially in one run.
>
> Several constants are used. WRONG_POINTER is the invalid pointer
> value `(char *) 1`, chosen to make syscalls that dereference it fail
> with EFAULT. PR_GET_CHILD_SUBREAPER is 37 (used if the platform does
> not already define it). SIZEOF_STRUCT_CLONE_ARGS is 88. For the
> clone3 case a syscall number `__NR_clone3` is needed: if the platform
> does not already define it, compute it as `MISSING_SYSCALL_BASE + 435`,
> where MISSING_SYSCALL_BASE is an ABI-dependent offset added to
> recently-added syscall numbers: 4000 on MIPS o32, 5000 on MIPS n64,
> 6000 on MIPS n32, 1024 on ia64, 110 on alpha, 0x40000000 on x86_64
> x32 (__ILP32__), and 0 on all other ABIs.
>
> Argument handling, case by case:
>
> "print-errno-values": print the numeric values of the relevant errno
> constants to stdout, one per line, in this exact format and order:
> `EBADF=<n>`, `EFAULT=<n>`, `ENOENT=<n>`, `ENOSYS=<n>`, `EPERM=<n>`
> (each followed by a newline). This does not alter errsv.
>
> "chmod": call chmod(WRONG_POINTER, 0700). Expected to fail with
> EFAULT when unblocked.
>
> "chroot": call chroot(WRONG_POINTER). Expected to fail with EFAULT
> when unblocked.
>
> "clone3": invoke the raw syscall clone3 as
> `syscall(__NR_clone3, WRONG_POINTER, SIZEOF_STRUCT_CLONE_ARGS)`.
> Expected to fail with EFAULT when unblocked.
>
> "ioctl TIOCNOTTY": call ioctl(-1, TIOCNOTTY) (no third argument).
> Expected to fail with EBADF (bad fd) when unblocked.
>
> "ioctl TIOCSTI": call ioctl(-1, TIOCSTI, WRONG_POINTER). Expected to
> fail with EBADF when unblocked.
>
> "ioctl TIOCSTI CVE-2019-10063": only available on 64-bit builds
> (__LP64__). Compute `not_TIOCSTI = (0x123UL << 32) | (unsigned long)
> TIOCSTI`, i.e. the TIOCSTI request number with garbage in its high 32
> bits, then invoke the raw syscall
> `syscall(__NR_ioctl, -1, not_TIOCSTI, WRONG_POINTER)`. This probes
> whether a seccomp filter that only checks the low 32 bits of the ioctl
> request can be bypassed. Expected to fail with EBADF when unblocked.
> On non-LP64 builds this argument is not recognized and falls through
> to the unsupported-argument handling below.
>
> "listen": call listen(-1, 42). Expected to fail with EBADF when
> unblocked.
>
> "prctl": call prctl(PR_GET_CHILD_SUBREAPER, WRONG_POINTER, 0, 0, 0).
> Expected to fail with EFAULT when unblocked.
>
> For every syscall case above (all cases except "print-errno-values"),
> the call is made inside an `if (... != 0)` check: if the syscall
> returns a non-zero (failure) result, set `errsv = errno` (capturing
> the current errno) and then call `perror(arg)`, which prints to stderr
> the argument name followed by ": " and the human-readable message for
> the current errno, plus a newline. If the syscall unexpectedly
> succeeds (returns 0), errsv is left unchanged and nothing is printed.
>
> Unrecognized argument (any `arg` not matching a case above, including
> the CVE case on non-LP64 builds): print to stderr the message
> `Unsupported syscall "<arg>"` followed by a newline, and set
> `errsv = ENOENT`.
>
> After all arguments are processed, return `errsv` from main. Thus the
> process exit status is the errno of the last failed syscall (or the
> last unsupported argument), or 0 if no failure occurred. Note that
> because errsv is overwritten by each failing case, only the last
> failure's errno survives into the exit status.

