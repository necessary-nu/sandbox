# sandbox(1)

## Name

sandbox — container setup utility

## Synopsis

```
sandbox [OPTION...] [--] [COMMAND [ARG...]]
```

## Description

`sandbox` is an unprivileged low-level sandboxing tool. You are unlikely to
use it directly from the command line, although that is possible.

It works by creating a new, completely empty, filesystem namespace where the
root is on a tmpfs that is invisible from the host, and which will be
automatically cleaned up when the last process exits. You can then use
command-line options to construct the root filesystem and process environment
for the command to run in the namespace.

By default, `sandbox` creates a new mount namespace for the sandbox.
Optionally it also sets up new user, ipc, pid, network and uts namespaces (but
note the user namespace is required if `sandbox` is not run as root). The
application in the sandbox can be made to run with a different UID and GID.

If needed (e.g. when using a PID namespace) `sandbox` runs a minimal pid 1
process in the sandbox that is responsible for reaping zombies. It also detects
when the initial application process (pid 2) dies and reports its exit status
back to the original spawner. The pid 1 process exits to clean up the sandbox
when there are no other processes in the sandbox left.

`sandbox` is a tool for *constructing* sandbox environments; it is not a
complete, ready-made sandbox with a specific security policy. The level of
protection between the sandboxed processes and the host system is entirely
determined by the arguments passed to it. Whatever program constructs those
arguments is responsible for defining its own security model.

## Options

When options are used multiple times, the last option wins, unless otherwise
specified.

### General options

**`--help`**, **`-h`**

Print help and exit.

**`--version`**, **`-V`**

Print version and exit.

**`--completions SHELL`**

Print a shell completion script for SHELL on standard output and exit. SHELL
is one of `bash`, `zsh`, `fish`, `elvish` or `powershell`.

The script completes option names. It does not complete a `:modifier` suffix,
so `--unshare` completes but `--unshare:try` must be typed out. The
fields of a value, such as a `--bind` specification, are not completed either.

**`--args FD`**

Parse NUL-separated arguments from the given file descriptor. This option can
be used multiple times to parse arguments from multiple sources.

The arguments read from FD are spliced in where `--args` appeared, exactly as
if they had been written there, so a file may end with the command to run.
Anything written after `--args` on the command line follows the file's
arguments. An arguments file may not itself contain `--args`.

**`--config FILE`**

Read a sandbox description from a TOML file. The document's settings and
operations take effect where `--config` appears, exactly as though they had been
written at that point on the command line, which is what `--args` already does.

There is therefore no precedence between a document and the options around it:
they compose in the order they are written. An option written after the
`--config` comes after the document's operations, and one written before comes
before.

Operations are a single array of tables, each carrying a `kind`, because their
order is part of what they mean:

    [sandbox]
    unshare = ["user", "pid", "net"]
    hostname = "example"

    [[op]]
    kind = "bind"
    src = "/usr"
    dst = "/usr"
    opts = ["ro"]

    [[op]]
    kind = "tmpfs"
    dst = "/tmp"

The hardening controls are written as tables and lists rather than as the
colon-separated specifications their command-line forms take, since a dozen
repetitions of `--landlock` is the command line a document exists to replace:

    [sandbox]
    seccomp-profiles = ["default", "root-emulation"]
    apparmor-profile = "sandbox"

    [sandbox.limits]
    nproc = 64
    as = "1G"
    core = 0

    [sandbox.landlock]
    "/usr" = ["read", "exec"]
    "/tmp" = ["read", "write"]

    [sandbox.landlock-tcp]
    443 = ["connect"]

A Landlock path is a key rather than a field because a ruleset is a set: the
order of the rules carries nothing, and naming the same path twice is a mistake
TOML refuses. A limit is a number, or a string when it carries a `K`, `M` or `G`
suffix, or `"unlimited"`. Values reach the same parsers the options do, so a
document cannot mean anything by a right, a profile or a suffix that the
command line does not.

A document cannot name a file descriptor or the command to run. A descriptor
number belongs to the process that opened it and means something different on
every invocation, so `--file`, `--bind-data` and the descriptor options stay on
the command line. The command is excluded so that handing someone a
configuration file is not the same as handing them a program.

An unknown key is an error rather than being ignored, since a misspelled key in
a file describing a sandbox is a restriction that silently is not there. Paths
in a document are UTF-8, TOML being UTF-8; the command line still accepts the
arbitrary bytes Linux allows in a path.

`examples/sandbox.toml` in the source distribution is a commented document
showing every key.

**`--argv0 VALUE`**

Set `argv[0]` to the value VALUE before running the program.

**`--level-prefix`**

Prefix each line of diagnostic output with a numeric severity level enclosed
in angle brackets. The severity levels used are based on the constants used
by syslog(3): for example, `<4>` indicates a warning, because `LOG_WARNING`
has numeric value 4. Numbers smaller than 4 indicate fatal errors, and
numbers larger than 4 indicate informational messages. These prefixes can be
parsed by tools compatible with `logger --prio-prefix` (see logger(1)) or
`systemd-cat --level-prefix=1` (see systemd-cat(1)).

**`--verbose`**, **`-v`**

Report more. `sandbox` reports warnings and errors by default; each `--verbose`
steps one level further, through informational, debug and trace output.

Repeat it for more: `-v -v` is two steps. The short form is not bundled, so
`-vv` is not the same as `-v -v`.

**`--quiet`**, **`-q`**

Report less. Each `--quiet` steps one level down: the first silences warnings,
the second silences errors too, and further ones do nothing rather than
wrapping around.

This only affects what is *reported*. A sandbox that could not be built still
fails, and the exit status still says so.

**Environment: `SANDBOX_LOG`**

Sets the verbosity when no `--verbose` or `--quiet` is given, using the syntax
of the `tracing` crate's `EnvFilter` -- a level name such as `debug`, or a
per-target filter such as `sandbox::core=debug`. A `--verbose` or `--quiet` on
the command line overrides it entirely.

`RUST_LOG` is deliberately **not** consulted. `sandbox` is frequently invoked
from inside other programs, and picking up an ambient setting meant for one of
them would change what it reports for reasons nothing to do with it.

A malformed value falls back to the default rather than being fatal: a typo in
a debugging variable should not stop a sandbox being built.

### Options related to kernel namespaces

**`--unshare[:try] LIST`**

Create new namespaces. LIST is a comma-separated list of namespace names:

`user`
: A new user namespace. May be implied automatically when not running as root.

`ipc`
: A new IPC namespace.

`pid`
: A new PID namespace.

`net`
: A new network namespace.

`uts`
: A new UTS namespace, which is what makes `--hostname` possible.

`cgroup`
: A new cgroup namespace.

`all`
: Every namespace above. User and cgroup are requested in their best-effort
  form, since those are the two a kernel may refuse.

Prefixing a name with `^` removes it from the selection, so one option can
express a broad choice with an exception: `--unshare all,^net` creates every
namespace except the network one, leaving the sandbox on the host network.

The `try` modifier continues without a namespace the kernel refuses, rather
than failing. Only `user` and `cgroup` accept it: unsharing any of the others
either works or is a failure worth reporting, and quietly continuing without
one would leave a sandbox weaker than the caller asked for. Asking for `try`
on a namespace that has no best-effort form is an error rather than a no-op.

Selections accumulate across occurrences and within one list, left to right,
so `--unshare all --unshare ^net` and `--unshare all,^net` mean the same thing.

**`--userns FD`**

Use an existing user namespace instead of creating a new one. The namespace
must fulfil the permission requirements for `setns()`, which generally means
that it must be a descendant of the currently active user namespace, owned by
the same user.

**`--userns:after-setup FD`**

After setting up the new namespace, switch into the specified namespace. For
this to work the specified namespace must be a descendant of the user
namespace used for the setup, so this is only useful in combination with
`--userns`. This is useful because `sandbox` itself sometimes creates nested
user namespaces (to work around some kernel issues), and `--userns:after-setup` can be
used to enter these.

**`--disable-userns`**

Prevent the process in the sandbox from creating further user namespaces, so
that it cannot rearrange the filesystem namespace or do other more complex
namespace modification. This is currently implemented by setting the
`user.max_user_namespaces` sysctl to 1, and then entering a nested user
namespace which is unable to raise that limit in the outer namespace. This
option requires `--unshare user`.

**`--assert-userns-disabled`**

Confirm that the process in the sandbox has been prevented from creating
further user namespaces, but without taking any particular action to prevent
that. For example, this can be combined with `--userns` to check that the
given user namespace has already been set up to prevent the creation of
further user namespaces.

**`--pidns FD`**

Use an existing pid namespace instead of creating one. This is often used
with `--userns`, because the pid namespace must be owned by the same user
namespace that `sandbox` uses.

Note that this can be combined with `--unshare pid`, and in that case it
means that the sandbox will be in its own pid namespace, which is a child of
the passed-in one.

**`--uid UID`**

Use a custom user id in the sandbox (requires `--unshare user` or
`--userns`).

**`--gid GID`**

Use a custom group id in the sandbox (requires `--unshare user` or
`--userns`).

**`--hostname NAME`**

Use a custom hostname in the sandbox (requires `--unshare uts`).

### Options about environment setup

**`--chdir DIR`**

Change directory to DIR.

**`--umask OCTAL`**

Set the initial file creation mask of the sandboxed command to an octal value
from `0000` through `0777`. By default, the command inherits the caller's
umask. Does not affect paths created during sandbox setup (use `perms=OCTAL` on
those options instead).

**`--setenv VAR VALUE`**

Set an environment variable.

**`--unsetenv VAR`**

Unset an environment variable.

**`--clearenv`**

Unset all environment variables, except for `PWD` and any that are
subsequently set by `--setenv`.

### Options for monitoring the sandbox from the outside

**`--lock-file DEST`**

Take a lock on DEST while the sandbox is running. This option can be used
multiple times to take locks on multiple files.

**`--sync-fd FD`**

Keep this file descriptor open while the sandbox is running. This option can be
used multiple times to keep multiple sync descriptors open.

### Filesystem related options

These are all operations that modify the filesystem directly, or mount things
in the filesystem. They are applied in the order they are given as arguments.

Any missing parent directories that are required to create a specified
destination are automatically created as needed. Their permissions are normally
set to 0755 (rwxr-xr-x). However, if the operation sets a `perms=` modifier
that zeroes the group or other permissions, newly-created parent directories
have the corresponding permission zeroed too.

Several of these options take a `:OPTS` modifier list, described with each
option. A modifier belongs to the single occurrence it is written on, so
`--tmpfs /a --tmpfs /b:perms=0700` mounts `/a` with the default mode and `/b`
with 0700, whatever order they appear in.

**`--bind SRC:DEST[:OPTS]`**

Bind mount the host path SRC on DEST, given as one colon-separated
specification in the shape docker's `-v` popularised.

OPTS is a comma-separated list of options, in any order. They may be freely
combined, with the one exception noted below:

`ro`
: Mount read-only.

`dev`
: Allow device nodes under the mount to be opened. Cannot be combined with
  `ro`: a device-capable mount is writable by construction, so asking for both
  is contradictory and is refused rather than silently resolved one way.

`try`
: Ignore a non-existent SRC instead of failing.

`fd`
: SRC is an already-open file descriptor (a directory fd, or an `O_PATH` fd)
  given as a number, rather than a path. The descriptor is taken over by this
  option and closed once the bind mount has been set up.

Examples:

    --bind /home:/home                   writable
    --bind /usr:/usr:ro                  read-only
    --bind /dev:/dev:dev                 device nodes usable
    --bind /etc/hosts:/etc/hosts:ro,try  read-only, skipped if absent
    --bind 3:/data:fd                    from a descriptor

**A path containing `:` cannot be written here.** The colon separates the
fields of the specification, so there is no way to tell such a path from a
field boundary. Most of the time the wrong number of fields results and the
option is rejected with a message saying so; a path whose colons happen to fall
on boundaries would be read wrongly instead. This is the same trade docker
makes, and the syntax is worth it.

**`--remount-ro DEST`**

Remount the path DEST as readonly. It works only on the specified mount
point, without changing any other mount point under the specified path.

**`--overlay OPTIONS DEST`**

Mount an overlayfs on DEST, in the shape `mount -t overlay -o OPTIONS DEST`
takes it. OPTIONS is a comma-separated list using overlayfs's own option
names, so anything you already know about mounting an overlay applies here.

`lowerdir=DIR[:DIR...]`
: The read-only layers, colon-separated. Required. The layers are stacked in
  the order given, with the **first** at the top: where a path exists in more
  than one layer, it is read from the earliest one listed. This is the
  kernel's own ordering.

`upperdir=DIR`
: The writable layer. All writes go here, and reads come preferentially from
  here before any lower layer. Requires `workdir=`.

`workdir=DIR`
: An empty directory on the same filesystem as `upperdir`, used internally by
  the kernel. Required with `upperdir=`, and meaningless without it.

`tmpdir=`
: Writes go to a directory the sandbox creates on the tmpfs hosting its own
  root, reachable from neither the host nor the sandboxed process, and
  discarded when the sandbox exits. This one is not a kernel option: overlayfs
  has no notion of a throwaway upper layer, so the empty value is what asks
  for one.

With neither `upperdir=` nor `tmpdir=`, the mount is read-only -- which is
what an overlay with no upper layer means to the kernel too. The kernel
requires at least two `lowerdir` layers in that case.

Examples:

    --overlay lowerdir=/a:/b                     /merged   read-only
    --overlay lowerdir=/a,tmpdir=                /merged   writes discarded
    --overlay lowerdir=/a,upperdir=/u,workdir=/w /merged   writes to /u

A path containing `,` or `:` is written with a `\` before it, as the kernel's
option parser expects; `\` itself is doubled. The options and the destination
are separate arguments, so the destination needs no escaping.

Read-only overlays, and more than one lower layer, require Linux 4.0 or later.

Due to limitations of overlayfs, no host directory given here may be an
ancestor of another, after resolving symlinks. Depending on version, the Linux
kernel may or may not enforce this, but if not then overlayfs's behaviour is
undefined. For more information see the Overlay Filesystem documentation in
the Linux kernel at
<https://www.kernel.org/doc/Documentation/filesystems/overlayfs.txt>.

**`--proc DEST`**

Mount procfs on DEST.

**`--dev DEST`**

Mount new devtmpfs on DEST.

**`--tmpfs DEST[:OPTS]`**

Mount new tmpfs on DEST. OPTS may include:

`perms=OCTAL`
: The mode of the tmpfs. Defaults to 0755.

`size=BYTES`
: The size of the tmpfs in bytes. Defaults to the kernel's own default.

For example, `--tmpfs /s:perms=0700,size=10485760` applies both.

**`--mqueue DEST`**

Mount new mqueue on DEST.

**`--dir DEST[:OPTS]`**

Create a directory at DEST. If the directory already exists, its permissions
are unmodified, ignoring `perms=` (use `--chmod` if the permissions of an
existing directory need to be changed).

`perms=OCTAL`
: The mode of a newly-created directory. Defaults to 0755.

**`--file FD:DEST[:OPTS]`**

Copy from the file descriptor FD to DEST.

`perms=OCTAL`
: The mode of the new file. Defaults to 0666 (note that this is not the same
  default as `--bind-data`).

**`--bind-data FD:DEST[:OPTS]`**

Copy from the file descriptor FD to a file which is bind-mounted on DEST.

`ro`
: Bind the file read-only.

`perms=OCTAL`
: The mode of the new file. Defaults to 0600 (note that this is not the same
  default as `--file`).

**`--symlink TARGET:LINK`**

Create a symlink at LINK pointing at TARGET. It is not considered to be an
error if LINK already exists as a symbolic link and its target is exactly
TARGET.

**`--chmod MODE:PATH`**

Set the permissions of PATH, which must already exist, to the octal MODE.

### Lockdown options

**`--apparmor-profile NAME`**

Transition the sandboxed command into the named AppArmor profile at `execve`.
The request is written to `/proc/self/attr/apparmor/exec`; no libapparmor is
linked, for the same reason no libselinux is.

The kernel validates the profile as the request is made rather than at the exec,
so a name it does not know fails immediately, while `sandbox` is still in a
position to report it.

Requesting a transition on a system where AppArmor is not loaded is an error,
unless `--not-a-security-boundary` was given. Ignoring the request would leave
the caller believing the command was confined when it was not, which is how
`--exec-label` treats a system without `SELinux`.

Note that this is the profile the *command* runs under. It is unrelated to the
profile `sandbox` itself may need in order to create a user namespace at all --
see the note on unprivileged user namespaces below.

**`--landlock SPEC`**

Grant Landlock access rights over a path hierarchy. SPEC is an absolute path
followed by colon-separated rights, as in `/usr:read:exec`. The rights are:

`read`
: Open files for reading, and list directories.

`write`
: Open files for writing, create and remove files, directories, symlinks, FIFOs
and sockets, and truncate.

`exec`
: Execute files.

`dev`
: Create device nodes and issue ioctls on devices.

A specification with no rights, as in `/opt`, is well-formed and grants nothing.

Landlock is the complement of the mount namespace rather than more of it: the
mounts decide which files the sandbox can *name*, and the ruleset decides what
may be done with one once named, by whatever route the name arrived. A
descriptor passed in over a unix socket, or a path reached through
`/proc/<pid>/root`, does not pass through the mount table and is not
constrained by it.

The ruleset is deny-by-default over every right the running kernel's Landlock
implementation defines, so a hierarchy no rule covers is denied even where the
sandbox bound it. Giving any `--landlock` rule therefore means enumerating
everything the command needs, including the loader and the libraries.

The Landlock ABI is negotiated with the running kernel. Where it cannot express
a requested right -- TCP ports need ABI 4, `truncate` needs 3 -- `sandbox` names
the rights it had to drop and refuses to continue, unless
`--not-a-security-boundary` was given, in which case it warns and enforces what
it can.

This option can be used multiple times.

**`--landlock-tcp SPEC`**

Grant Landlock access rights over a TCP port. SPEC is a port number followed by
colon-separated rights, `bind` and `connect`, as in `443:connect`.

This restricts by port and by nothing else: Landlock has no address matching, so
a rule says nothing about which host may be reached on that port. A caller
needing address-level control wants a network namespace and a filtering proxy.

Unlike the filesystem rights, the network rights are handled only when at least
one `--landlock-tcp` rule is given, since a ruleset handling them while granting
no port would deny every bind and connect the command makes.

This option can be used multiple times.

**`--limit SPEC`**

Set resource limits for the sandboxed command. SPEC is a comma-separated list
of `name=value` fields:

`nproc`
: Processes and threads (`RLIMIT_NPROC`).

`nofile`
: Open file descriptors (`RLIMIT_NOFILE`).

`as`
: Total address space (`RLIMIT_AS`).

`core`
: Size of a core dump (`RLIMIT_CORE`).

`fsize`
: Size of a file the sandbox may create (`RLIMIT_FSIZE`).

A byte-valued limit -- `as`, `core`, `fsize` -- accepts a `K`, `M` or `G`
suffix, each 1024 times the one before it. Any limit may be `unlimited`. A limit
the caller does not name is left as inherited.

A limit may only be lowered. Asking for one above the soft limit the sandbox
inherited is an error, even where the sandbox holds the privilege that would
permit it: raising one would hand the sandboxed command more resource than the
invoking process had. Both the soft and the hard limit are set, so the command
cannot raise back what was taken away.

`nproc` additionally places the sandbox in a cgroup v2 `pids` subtree where one
can be had, because `RLIMIT_NPROC` is counted per uid within the user namespace
and so is evaded by a sandbox that maps more than one.

A cgroup can be had only where `sandbox` has one to itself. cgroup v2 lets a
cgroup hold processes or give its children a limit, never both, and the only
process in its own cgroup that `sandbox` may move is itself -- so a sandbox
started from a shell, sharing that shell's cgroup with the shell and everything
else in the session, cannot have one. Running it as a systemd service or scope,
in a container, or as a CI job gives it a cgroup of its own and with it the
stronger limit.

Where it can, `sandbox` moves its own launcher process into a `sandbox-leader`
cgroup alongside the sandbox's, because the cgroup it was started in has to be
empty before it can carry a limit for its children. Both are removed when the
sandbox exits. A sandbox that leaves processes running keeps its cgroup, and
says so.

Where the cgroup cannot be had, `sandbox` says which of the reasons applies and
the rlimit carries the limit alone.

This option can be used multiple times.

**`--log-exec FD`**

Write a record to *FD* for every program executed anywhere in the sandbox, one
line of JSON each:

    { "pid": 4213, "found": true, "path": "/usr/libexec/gcc/x86_64-linux-gnu/14/cc1" }

`found` says whether that file was there when the call was made. A program
looking for `cc` calls `execve` once per `$PATH` entry and gets `ENOENT` for all
but one, so most records are attempts rather than executions; `found` is what
separates them. It cannot say whether the execution *succeeded*, because the
record is made before the syscall runs.

The records come from a seccomp filter answering `SECCOMP_RET_USER_NOTIF`, held
by the process outside the sandbox. Nothing inside is modified or traced and
nothing can opt out of it.

*FD* is inherited by the sandboxed command like any other descriptor unless
`--close-fds` is given, and a command that can write to it can forge records.
Pass `--close-fds` if the log is meant to be an account of the build rather than
something the build participates in.

This records what a program *asked* to run, read out of its memory, not what the
kernel resolved. A process with a second thread can rewrite that memory in
between. For seeing which toolchain a build reached for -- whether a recipe that
claims `clang` is running `cc1` and `collect2` -- that is exactly right; as
evidence against a build that is trying to deceive you, it is not. Withholding
is what constrains a build; this only says what it did.

**`--seccomp-profile NAME`**

Install a seccomp filter the sandbox builds for itself, selected by name. The
only profile at present is `default`, which denies the syscalls that are known
routes out of a namespace sandbox (`ptrace`, `process_vm_readv`/`_writev`,
`perf_event_open`, `bpf`, `keyctl`, `add_key`, `request_key`,
`open_by_handle_at`, the kernel module operations, `kexec_load`, and
`kexec_file_load`), reports `io_uring` and `userfaultfd` as absent, and refuses
the `TIOCSTI` and `TIOCLINUX` ioctls that would otherwise let the sandboxed
process type into the terminal it shares with the invoking shell.

`io_uring` is denied because its operations are submitted through a ring rather
than issued as syscalls, so no seccomp filter sees them; a ring left reachable
makes every other denial advisory.

The `root-emulation` profile is the opposite of a hardening profile and is
documented here only because it is selected the same way. It intercepts the
privileged system calls a distribution package manager expects to be able to
make -- those that change file ownership or user, group and capability identity,
plus device-node creation -- and returns success without performing them, so
that a build runs to completion inside an unprivileged sandbox. It closes
nothing and removes no capability; it tells the process a lie.

The lie has no consistency behind it. A process that changes a file's owner and
reads it back sees the original owner, and a device node it "creates" is not
there afterwards. Only device nodes are faked for `mknod`: a FIFO or a unix
socket needs no privilege, and a build that makes one may go on to use it.

`root-emulation` is offered on x86-64 and aarch64 and refused elsewhere, because
the syscall set differs between architectures in which calls exist at all --
aarch64 has no `chown` or `mknod`, reaching the same operations through
`fchownat` and `mknodat`.

A profile does not replace a program given with `--seccomp`, and a program does
not suppress a profile: every filter is installed, and the kernel takes the most
restrictive result of all of them. An unknown profile name is an error.

Two built-in profiles that give different actions for the same system call
cannot be combined, and naming both is an error. The kernel decides precedence
on the action alone -- the errno a filter returns is masked out of that
comparison -- so two filters that both return an errno tie, and the tie goes to
whichever was installed last. Combining `default` with `root-emulation` would
therefore be settled by which one was typed first, and a security property must
not depend on argument order.

This option can be used multiple times.

**`--seccomp FD`**

Load and use seccomp rules from FD. The rules need to be in the form of a
compiled cBPF program, as generated by `seccomp_export_bpf`.

This option can be repeated, in which case all the programs are loaded in the
order given. Note that the kernel evaluates them in reverse order, so the last
program on the command line is evaluated first. All of them, except possibly
the last, must allow use of the `PR_SET_SECCOMP` prctl.

**`--exec-label LABEL`**

Exec label for the sandbox: the SELinux context the sandboxed command
transitions to on exec. Requires SELinux to be enabled on the host; without it
the option fails with "labeling not supported on this system" rather than
silently doing nothing.

**`--file-label LABEL`**

File label for temporary sandbox content. On an SELinux system you can
specify the SELinux context for the sandbox content.

**`--block-fd FD`**

Block the sandbox on reading from FD until some data is available.

**`--userns-block-fd FD`**

Do not initialize the user namespace but wait on FD until it is ready. This
allows external processes (like `newuidmap`/`newgidmap`) to set up the user
namespace before it is used by the sandbox process.

**`--status-fd FD`**

Write the sandbox's status to FD as JSON Lines: one JSON object per line.

Once `sandbox` has started the child process inside the sandbox, it writes an
object with a `child-pid` member, whose value is the process ID of the child
in the pid namespace `sandbox` was run from. Where they are available, the
namespace IDs are included in that same object.

When the child exits, `sandbox` writes an object with an `exit-code` member
and closes FD. The value is the exit status of the child in the usual shell
encoding: n if it exited normally with status n, or 128+n if it was killed by
signal n.

Members may be added to these objects in future versions, and further objects
may appear before or after them, so a reader must ignore members and objects
it does not understand.

**`--close-fds`**

Close file descriptors the caller left open, immediately before running the
command. The standard streams are kept, as are the descriptors named by
`--sync-fd`, `--block-fd`, `--userns-block-fd` and `--status-fd`.

Without this, descriptors that are open and not close-on-exec are inherited by
the sandboxed command, as they are by any program you `exec`. That matters more
here than elsewhere: a directory descriptor is a handle on the filesystem the
mount namespace was built to replace, and `openat` from it does not consult the
mount table the sandbox constructed. A descriptor nobody meant to pass can
therefore undo the isolation the rest of the options provide.

It is not the default because the options above exist precisely so that some
descriptors do survive, and a caller relying on one has no way to say so after
the fact.

The descriptors are closed with `close_range(2)` rather than by reading
`/proc/self/fd`, so it does not matter what the sandbox has mounted at `/proc`
or whether it has one at all. That syscall arrived in Linux 5.9; on an older
kernel this option says so and the sandbox stops, rather than running the
command with the descriptors still open.

**`--new-session`**

Create a new terminal session for the sandbox (calls `setsid()`). This
disconnects the sandbox from the controlling terminal, which means the
sandbox can't for instance inject input into the terminal.

Note: in a general sandbox, if you don't use `--new-session`, it is
recommended to use seccomp to disallow the `TIOCSTI` ioctl, otherwise the
application can feed keyboard input to the terminal, which can e.g. lead to
out-of-sandbox command execution (see CVE-2017-5226).

**`--die-with-parent`**

Ensure the child process (COMMAND) dies when `sandbox`'s parent dies. Kills
(SIGKILL) all sandbox processes in sequence from parent to child, including
the COMMAND process, when `sandbox` or `sandbox`'s parent dies. See prctl(2),
`PR_SET_PDEATHSIG`.

**`--as-pid-1`**

Do not create a process with PID=1 in the sandbox to reap child processes.

**`--cap-add CAP`**

Add the specified capability CAP, e.g. `CAP_DAC_READ_SEARCH`, when running as
a privileged user. It accepts the special value `ALL` to add all the
permitted caps.

**`--cap-drop CAP`**

Drop the specified capability when running as a privileged user. It accepts
the special value `ALL` to drop all the caps.

By default no caps are left in the sandboxed process. The `--cap-add` and
`--cap-drop` options are processed in the order they are specified on the
command line, so be careful about that order.

## UNPRIVILEGED USER NAMESPACES AND APPARMOR

Some distributions restrict unprivileged user namespaces to processes AppArmor
confines. Ubuntu 23.10 and later do this by default, through
`kernel.apparmor_restrict_unprivileged_userns`; Debian carries the related
`kernel.unprivileged_userns_apparmor_policy` and
`kernel.apparmor_restrict_unprivileged_unconfined`. On such a system an
unconfined `sandbox` cannot create the user namespace it is built around, and
the attempt fails with `EPERM`.

The fix is to install the AppArmor profile shipped in `apparmor/sandbox`, which
grants the binary `userns create` and confines nothing else:

    sudo install -m 644 apparmor/sandbox /etc/apparmor.d/sandbox
    sudo apparmor_parser -r /etc/apparmor.d/sandbox

Adjust the attachment path in the profile if the binary is not at
`/usr/bin/sandbox` or `/usr/local/bin/sandbox`.

When namespace creation fails with `EPERM`, `sandbox` reports what it can see of
its own AppArmor confinement alongside the error. It does not claim AppArmor was
the cause: the sysctls that would establish that are readable only by root, so
the message names the likely case and says it has not been confirmed.

**`--not-a-security-boundary`**

Declare that this invocation is not intended to create a security boundary
between the sandbox and the host system. When this option is given, certain
non-fatal sandbox setup failures (such as a subdirectory remount failing
because an automounter did not respond in time) will produce a warning and
will be skipped, rather than causing `sandbox` to exit with an error.

This option is intended for callers that use `sandbox` to adjust the
filesystem layout for a process, but do not rely on it to create a security
boundary.

Other operations that are fundamental to establishing the sandbox (creating
namespaces, `pivot_root`, dropping capabilities) will still cause a hard
failure regardless of this option.

## Environment

**`HOME`**

Used as the cwd in the sandbox if `--chdir` has not been explicitly specified
and the current cwd is not present inside the sandbox. The `--setenv` option
can be used to override the value that is used here.

## Kernel requirements

There is no single minimum kernel version. The base sandbox — namespaces,
mounts, `pivot_root`, seccomp — has needed nothing newer than Linux 3.19 for a
decade. What varies is the optional hardening, and rather than declare a floor
that would be wrong for most invocations, each control asks the running kernel
what it can do and says what it got:

| Feature | Needs | If absent |
|---|---|---|
| `--unshare cgroup` | 4.6 | Refused, or skipped with `--unshare:try` |
| `--limit nproc` via `pids.max` | cgroup v2, delegated, and a cgroup holding nothing else | Falls back to `RLIMIT_NPROC`, with a warning saying which |
| `--close-fds` | 5.9 (`close_range`) | Refused, naming the version |
| `--landlock`, `--landlock-tcp` | 5.13; ABI v4 for ports | Refused, naming the rights that were lost |
| `--apparmor-profile` | `AppArmor` enabled and the profile loaded | Refused, naming which |
| `--log-exec` | 5.0 (seccomp user notification), 5.5 to continue a notified call | Refused, naming the version |
| A destination routed through a symlink | 5.6 (`openat2`) | Stricter: no symlink in a destination is traversed at all |
| Atomic recursive bind-mount flags | 5.12 (`mount_setattr`) | Falls back to `/proc/self/mountinfo` remounting on `ENOSYS` |

The last row is not a control anyone asks for, and is listed because it is the
one place where the base sandbox behaves differently on an older kernel.
Destinations are resolved with the sandbox as the resolution root; where
`openat2` is missing, the walk refuses every symlink rather than following one
unscoped, so what is lost is a destination routed through a symlink the sandbox
created, and it is lost loudly. That is why it sets no floor.

A control the caller asked for and the kernel cannot provide is fatal, because
these have no observable effect when they work and a sandbox quietly missing
one is a sandbox you would trust. `--not-a-security-boundary` turns each of
those refusals into a warning.

Where it can be settled by asking, the refusal happens before the sandbox is
built rather than at the moment the control would have been applied: Landlock's
ABI version, `close_range`, and whether `AppArmor` is loaded are all pure
queries. A caller running `sandbox` once per build is told no in the first
millisecond instead of after every namespace and mount has been made. Whether a
*named* profile is loaded is only readable as root, so unprivileged callers
still learn that at transition time.

A Landlock ABI *newer* than this build knows is warned about rather than
refused: everything asked for is enforced, but a right added to Landlock since
this was compiled is not restricted, because a ruleset only denies the rights it
declares as handled.

## Exit status

The `sandbox` command returns the exit status of the initial application
process (pid 2 in the sandbox).

## History

This tool began as a Rust port of
[bubblewrap](https://github.com/containers/bubblewrap) (Alexander Larsson,
Colin Walters, and the containers project), from which this manual page is
derived. It is distributed under the LGPL-2.0-or-later.
