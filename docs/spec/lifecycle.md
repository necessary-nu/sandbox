# Process lifecycle

Options that shape the process state handed to `execve` once sandbox setup is
complete.

## Initial file creation mask

> [spec:sandbox:req:lifecycle.umask]
> `--umask OCTAL` MUST accept an octal file creation mask from `0000` through
> `0777` (rejecting empty strings, signs, whitespace, non-octal digits, and
> values above `0777`) and apply it to the sandboxed command before `execve`
> without changing the `0` umask used during filesystem setup.
>
> When `--umask` is not given, the sandboxed command MUST inherit the caller's
> umask. When repeated, the last value takes effect with a warning.
>
> Because `--umask` names neither a file descriptor nor a command, `Config` and
> TOML configuration documents (`[sandbox] umask`) MUST be able to express it.
>
> Without an explicit umask override, the host process's umask leaks into the
> sandboxed command, making reproducible builds and image creation depend on
> ambient caller state.
