sandbox
=======

`sandbox` is an unprivileged, low-level sandboxing tool for Linux. It uses
[user namespaces](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
so that an ordinary, unprivileged user can construct a container-like
environment for a single command.

It works by creating a new, completely empty mount namespace where the root is
on a tmpfs that is invisible from the host, and which is automatically cleaned
up when the last process exits. You then use command-line options to build up
the root filesystem, the process environment, and the command to run inside the
namespace.

It is a *toolkit for constructing* sandboxes, not a ready-made sandbox with a
security policy of its own. The level of isolation between the sandboxed
process and the host is entirely determined by the arguments you pass. Whatever
constructs those arguments — a wrapper script, or a larger framework — is
responsible for defining the security model. See `SECURITY.md`.

Building
--------

Requires a Rust toolchain (edition 2021) and Linux.

```sh
cargo build --release
```

The binary is written to `target/release/sandbox`. There is no install step
beyond copying that binary somewhere on your `PATH`. There is no setuid mode:
the binary refuses to run if it has been made setuid, so the host must have
unprivileged user namespaces enabled (or you must run as root).

Usage
-----

```sh
sandbox [OPTION...] [--] COMMAND [ARG...]
```

A small example that runs a shell command in a namespace reusing the host's
`/usr`, with fresh `/proc` and `/dev`, no network, and a detached terminal
session:

```sh
sandbox \
    --ro-bind /usr /usr \
    --symlink usr/lib /lib \
    --symlink usr/lib64 /lib64 \
    --symlink usr/bin /bin \
    --proc /proc \
    --dev /dev \
    --unshare-all \
    --new-session \
    --die-with-parent \
    /bin/echo "hello from the sandbox"
```

Note that the symlinks above are what a merged-`/usr` host expects; on a
different layout you will need different ones. There is a fuller
[demo script](./demos/sandbox-shell.sh) that sets up `/tmp`, `/var`, stub
`passwd`/`group` files and an interactive shell.

The full option reference is in [docs/sandbox.1.md](./docs/sandbox.1.md), and
`sandbox --help` lists every option.

Shell completions for bash and zsh live in [completions/](./completions);
install them the way your distribution expects (there is no automatic
installation).

Tests
-----

```sh
cargo test -- --test-threads=1
```

Use `--test-threads=1`. Two of the tests in `tests/ns.rs`
(`join_user_namespace` and `join_pid_namespace`) start a namespace-holder
process and then have a second `sandbox` join it; that handshake has a race
inherited from the original C test suite and can fail intermittently when the
tests run in parallel. Single-threaded, the suite passes.

The tests need unprivileged user namespaces to be available on the host.

Limitations
-----------

The level of protection is determined by the arguments, so some things need
particular care:

- If you are not filtering out `TIOCSTI` ioctls with a seccomp filter,
  `--new-session` is needed to protect against out-of-sandbox command
  execution (see
  [CVE-2017-5226](https://github.com/flatpak/flatpak/security/advisories/GHSA-7gfv-rvfx-h87x)).

- Everything mounted into the sandbox can potentially be used to escalate
  privileges. For example, if you bind a D-Bus socket into the sandbox, it can
  be used to execute commands via systemd.

- Some applications deploy their own sandboxing mechanisms, and those can be
  broken by the constraints imposed here. For example, a web browser that
  configures its child processes via seccomp cannot do so if the `seccomp`
  syscall is filtered out, or if the rules it wants to load live in a file that
  is not visible inside the sandbox.

Licence and attribution
-----------------------

This project began as a Rust port of
[bubblewrap](https://github.com/containers/bubblewrap) by Alexander Larsson,
Colin Walters and the containers project, and is distributed under the same
terms: LGPL-2.0-or-later. See `COPYING` for the full text.

Bubblewrap in turn inherited code from
[xdg-app-helper](https://cgit.freedesktop.org/xdg-app/xdg-app/tree/common/xdg-app-helper.c?id=4c3bf179e2e4a2a298cd1db1d045adaf3f564532),
which distantly derives from linux-user-chroot.
