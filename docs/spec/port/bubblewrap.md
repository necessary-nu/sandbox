# bubblewrap.c

> [spec:bubblewrap:def:bubblewrap.acquire-privs-fn]
> static void acquire_privs (void)

> [spec:bubblewrap:sem:bubblewrap.acquire-privs-fn]
> Determine and record the privileges bubblewrap starts with, and reject
> unsupported configurations. Read `euid = geteuid()`.
>
> If `real_uid != euid` (we are running setuid): `die("setuid use of
> bubblewrap is not supported")` — the legacy setuid mode is gone; only
> user namespaces are supported.
>
> Else if `real_uid != 0` and `has_caps()` returns true: `die("Unexpected
> capabilities but not setuid, old file caps config?")` — a non-root
> process must not already hold capabilities; that indicates a
> setcap-installed binary, which is no longer supported.
>
> Else if `real_uid == 0`: default to inheriting all currently-effective
> capabilities so a privileged caller (e.g. rpm-ostree) can selectively
> drop them later via `--cap-drop`. Do this by `capget()` with a
> `_LINUX_CAPABILITY_VERSION_3` header into a two-element data array (die
> on failure), then store `data[0].effective` into `requested_caps[0]`
> and `data[1].effective` into `requested_caps[1]`. This must happen
> before argument parsing so `--cap-drop` can subtract from it.
>
> Otherwise (unprivileged, non-setuid, no caps): do nothing; the program
> will rely on unprivileged user namespaces.

> [spec:bubblewrap:def:bubblewrap.block-sigchild-fn]
> static void block_sigchild (void)

> [spec:bubblewrap:sem:bubblewrap.block-sigchild-fn]
> Block SIGCHLD so it can later be consumed through a signalfd in the
> monitor. Build an empty `sigset_t`, add SIGCHLD, and call
> `sigprocmask(SIG_BLOCK, &mask, NULL)`; die with error on -1.
>
> Then reap any zombie children inherited from before bubblewrap started:
> loop `waitpid(-1, &status, WNOHANG)` while it returns a value > 0.

> [spec:bubblewrap:def:bubblewrap.close-extra-fds-fn]
> static int close_extra_fds (void *data, int fd)

> [spec:bubblewrap:sem:bubblewrap.close-extra-fds-fn]
> Callback for `fdwalk`, invoked once per open file descriptor. `data` is
> an `int *` array of file descriptors to keep, terminated by a -1
> sentinel. If `fd` matches any entry in that array, return 0 without
> closing it. If `fd <= 2` (stdin/stdout/stderr), return 0 without
> closing. Otherwise `close(fd)`. Always return 0.

> [spec:bubblewrap:def:bubblewrap.close-ops-fd-fn]
> static void close_ops_fd (void)

> [spec:bubblewrap:sem:bubblewrap.close-ops-fd-fn]
> Walk the global `ops` linked list; for every op whose `fd != -1`,
> `close(fd)` and set `fd = -1`. Used to avoid leaking file descriptors
> that were consumed during `setup_newroot()`.

> [spec:bubblewrap:def:bubblewrap.do-init-fn]
> static int do_init (int event_fd, pid_t initial_pid)

> [spec:bubblewrap:sem:bubblewrap.do-init-fn]
> This is the body of PID 1 inside the sandbox's PID namespace: it holds
> lock files, applies seccomp, and reaps children until none remain,
> propagating the initial child's exit status to the monitor.
>
> First, acquire every requested lock file. For each `LockFile` in the
> global `lock_files` list: `open(lock->path, O_RDONLY | O_CLOEXEC)`
> (retrying on EINTR), die on failure; take a read lock with
> `fcntl(fd, F_SETLK, &l)` where `l` is `{ l_type = F_RDLCK, l_whence =
> SEEK_SET, l_start = 0, l_len = 0 }` (i.e. lock the whole file), die on
> failure; keep the fd open in `lock->fd` to hold the lock.
>
> Then call `handle_die_with_parent()` to optionally set PDEATHSIG, and
> `seccomp_programs_apply()` to install any seccomp filters.
>
> Enter the reaper loop: `initial_exit_status` starts at 1. Loop forever
> calling `child = wait(&status)` (retry on EINTR). When `child ==
> initial_pid`, set `initial_exit_status = propagate_exit_status(status)`;
> and if `event_fd != -1`, write the 8-byte value `initial_exit_status +
> 1` to `event_fd` (ignoring the write result, since the monitor may have
> closed it). If `wait` returns -1 with `errno != EINTR`: if `errno !=
> ECHILD` die with error; otherwise (ECHILD = no children left) break out
> of the loop.
>
> After the loop, close all held lock fds (those `>= 0`), setting each to
> -1. Return `initial_exit_status`.

> [spec:bubblewrap:def:bubblewrap.drop-all-caps-fn]
> static void drop_all_caps (bool keep_requested_caps)

> [spec:bubblewrap:sem:bubblewrap.drop-all-caps-fn]
> Drop process capabilities via `capset` with a
> `_LINUX_CAPABILITY_VERSION_3` header and a two-element data array
> initialised to all zeroes.
>
> If `keep_requested_caps` is true: as an optimization to avoid tripping
> seccomp policies (systemd-nspawn is known to deny `capset`), if
> `!opt_cap_add_or_drop_used && real_uid == 0`, return immediately without
> calling capset. Otherwise set, for both array elements, the
> `effective`, `permitted`, and `inheritable` fields to the corresponding
> `requested_caps[0]` / `requested_caps[1]`.
>
> Call `capset(&hdr, data)`. On failure: if `errno == EPERM && real_uid ==
> 0`, ignore and return (the init process tries unconditionally and may be
> blocked by systemd's seccomp filter); otherwise die with error "capset
> failed".

> [spec:bubblewrap:def:bubblewrap.drop-cap-bounding-set-fn]
> static void drop_cap_bounding_set (bool drop_all)

> [spec:bubblewrap:sem:bubblewrap.drop-cap-bounding-set-fn]
> Drop capabilities from the bounding set. If `drop_all` is false, call
> `prctl_caps(requested_caps, do_cap_bounding=true, do_set_ambient=false)`
> so that all bounding-set caps not present in `requested_caps` are
> dropped. If `drop_all` is true, build a local zero array `{0, 0}` and
> call `prctl_caps(no_caps, true, false)` to drop every bounding-set cap.

> [spec:bubblewrap:def:bubblewrap.drop-privs-fn]
> static void drop_privs (bool keep_requested_caps)

> [spec:bubblewrap:sem:bubblewrap.drop-privs-fn]
> Call `drop_all_caps(keep_requested_caps)` to shed capabilities, then set
> the process dumpable via `prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)`; die with
> error on nonzero return. Marking dumpable makes `/proc/self` owned by
> the user rather than root now that we hold no privileges.

> [spec:bubblewrap:def:bubblewrap.dump-info-fn]
> static void dump_info (int fd, const char *output, bool exit_on_error)

> [spec:bubblewrap:sem:bubblewrap.dump-info-fn]
> Write the NUL-terminated string `output` to `fd`. Compute `len =
> strlen(output)` and call `write_to_fd(fd, output, len)`. If that returns
> nonzero (error) and `exit_on_error` is true, die with error "Write to
> info_fd"; otherwise the error is ignored.

> [spec:bubblewrap:def:bubblewrap.handle-die-with-parent-fn]
> static void handle_die_with_parent (void)

> [spec:bubblewrap:sem:bubblewrap.handle-die-with-parent-fn]
> If `opt_die_with_parent` is set, call `prctl(PR_SET_PDEATHSIG, SIGKILL,
> 0, 0, 0)` so the current process is killed with SIGKILL when its parent
> dies; die with error "prctl" on nonzero return. If the option is unset,
> do nothing.

> [spec:bubblewrap:def:bubblewrap.has-caps-fn]
> static bool has_caps (void)

> [spec:bubblewrap:sem:bubblewrap.has-caps-fn]
> Query whether the process currently holds any permitted capabilities.
> Call `capget` with a `_LINUX_CAPABILITY_VERSION_3` header into a
> two-element data array (die with error on failure). Return true if
> `data[0].permitted != 0` or `data[1].permitted != 0`, false otherwise.

> [spec:bubblewrap:def:bubblewrap.is-modifier-option-fn]
> static int is_modifier_option (const char *option)

> [spec:bubblewrap:sem:bubblewrap.is-modifier-option-fn]
> Return true (nonzero) if `option` is a per-action modifier that
> configures the following option rather than performing an action by
> itself: i.e. `strcmp(option, "--perms") == 0` or `strcmp(option,
> "--size") == 0`. Return false otherwise.

> [spec:bubblewrap:def:bubblewrap.lock-file]
> struct _LockFile {
>   const char *path;
>   int fd;
>   LockFile *next;
> }

> [spec:bubblewrap:def:bubblewrap.lock-file-new-fn]
> static LockFile * lock_file_new (const char *path)

> [spec:bubblewrap:sem:bubblewrap.lock-file-new-fn]
> Append a new zero-initialised `LockFile` to the global `lock_files`
> singly-linked list (updating head/tail), set its `path` field to the
> passed `path` pointer, and return the new node. `fd` remains 0/unset
> until `do_init` opens and locks the file.

> [spec:bubblewrap:def:bubblewrap.main-fn]
> int main (int argc, char **argv)

> [spec:bubblewrap:sem:bubblewrap.main-fn]
> Program entry point. Sets up privileges, parses arguments, clones a new
> set of namespaces, configures the sandbox root, drops privileges, and
> execs the target command. Ordering below is security-critical.
>
> Early version shortcut: if `argc == 2` and `argv[1]` is "--version",
> call `print_version_and_exit()` before touching any privileges (so it
> works in constrained build environments).
>
> Reset the SIGCHLD disposition to `SIG_DFL` via `sigaction` (a parent may
> have set SIG_IGN, which would break signalfd). Read `real_uid =
> getuid()` and `real_gid = getgid()` into globals. Call
> `acquire_privs()`. Call `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` and die
> on failure — this is what makes capability handling safe. Call
> `read_overflowids()`.
>
> Set `argv0 = argv[0]`. If `isatty(1)`, record `host_tty_dev =
> ttyname(1)`. Advance past argv[0] (`argv++; argc--`). If `argc <= 0`,
> call `usage(EXIT_FAILURE, stderr)`. Call `parse_args(&argc, &argv)`.
> Move `opt_args_data` into a locally-owned `args_data` (for lifetime
> management) and null `opt_args_data`.
>
> Validate option combinations, each a fatal `die` on violation:
> `--userns-block-fd` requires `--unshare-user`; `--userns-block-fd`
> requires `--info-fd`; `--userns` is incompatible with `--unshare-user`;
> `--userns` is incompatible with `--unshare-user-try`; `--disable-userns`
> requires `--unshare-user`; `--disable-userns` is incompatible with
> `--userns-block-fd`.
>
> If `getuid() != 0` and `opt_userns_fd == -1`, force `opt_unshare_user =
> true` (unprivileged users must use a user namespace). If
> `opt_unshare_user_try` and `/proc/self/ns/user` exists (`stat` ok),
> decide whether user namespaces are actually usable: read
> `/sys/module/user_namespace/parameters/enable` (a leading 'N' means
> disabled) and `/proc/sys/user/max_user_namespaces` (value "0\n" means
> disabled); if not disabled, set `opt_unshare_user = true`.
>
> If `argc <= 0`, `usage(EXIT_FAILURE, stderr)`. Default sandbox ids: if
> `opt_sandbox_uid == (uid_t)-1` set it to `real_uid`; likewise
> `opt_sandbox_gid` to `real_gid`. More validation: `--uid` (sandbox_uid
> != real_uid) requires `--unshare-user` or `--userns`; same for `--gid`;
> `--hostname` requires `--unshare-uts`; `--as-pid-1` requires
> `--unshare-pid`; `--as-pid-1` may not be combined with any `--lock-file`.
>
> Open `/proc` with `O_PATH` (retry EINTR) into the global `proc_fd`; die
> on failure. Set `base_path = "/tmp"` as the mount point for the root
> tmpfs (chosen because it reliably exists, is not an attacker-controlled
> symlink, and disappears from the sandbox view after pivot_root).
>
> If `opt_unshare_pid && !opt_as_pid_1`, create `event_fd = eventfd(0,
> EFD_CLOEXEC | EFD_NONBLOCK)` (die on -1) used to relay the sandbox exit
> status from PID 1 to the monitor. Call `block_sigchild()`.
>
> Build `clone_flags = SIGCHLD | CLONE_NEWNS`. Add `CLONE_NEWUSER` if
> `opt_unshare_user`; `CLONE_NEWPID` if `opt_unshare_pid && opt_pidns_fd
> == -1`; `CLONE_NEWNET` if `opt_unshare_net`; `CLONE_NEWIPC` if
> `opt_unshare_ipc`; `CLONE_NEWUTS` if `opt_unshare_uts`. If
> `opt_unshare_cgroup`, `stat("/proc/self/ns/cgroup")` first (die "kernel
> does not support it" on ENOENT, die with error otherwise) then add
> `CLONE_NEWCGROUP`. If `opt_unshare_cgroup_try`, set `opt_unshare_cgroup`
> to whether that stat succeeds and add `CLONE_NEWCGROUP` if so.
>
> Create `child_wait_fd = eventfd(0, EFD_CLOEXEC)` (die on -1) used to
> hold the sandbox child until the parent has written its uid/gid maps. If
> `opt_json_status_fd != -1`, create `setup_finished_pipe` via `pipe2(...,
> O_CLOEXEC)` (die on -1) to detect whether pre-exec setup completed.
>
> If `opt_userns_fd != -1`, `setns(opt_userns_fd, CLONE_NEWUSER)` before
> the clone to gain privileges in that namespace (die; on EINVAL give the
> "not a descendant" message). If `opt_pidns_fd != -1`, mark this process
> a subreaper via `prctl(PR_SET_CHILD_SUBREAPER, 1, ...)` and call
> `create_pid_socketpair(intermediate_pids_sockets)` to relay the real pid
> up past intermediate forks.
>
> Call `pid = raw_clone(clone_flags, NULL)`. On -1, die with a tailored
> message: for `opt_unshare_user`, EINVAL means "kernel lacks user
> namespaces" and EPERM means "unprivileged user namespaces disallowed"
> (with the sysctl hint); ENOSPC means namespace nesting/limit exceeded;
> otherwise a generic message. Initialise `ns_uid = opt_sandbox_uid` and
> `ns_gid = opt_sandbox_gid`.
>
> PARENT branch (`pid != 0`, outside the sandbox, initially privileged):
> if `intermediate_pids_sockets[0] != -1`, close its write end, read the
> real sandbox `pid` from the socket, close the read end. Call
> `namespace_ids_read(pid)` while still privileged. If `opt_userns2_fd !=
> -1`, `setns(opt_userns2_fd, CLONE_NEWUSER)` (die). Call
> `drop_privs(false)` (drop all caps in the launcher). Call
> `handle_die_with_parent()`. If `opt_info_fd != -1`, write a JSON object:
> `{\n    "child-pid": <pid>`, then `namespace_ids_write(opt_info_fd,
> in_json=false)`, then `\n}\n`, then close it. If `opt_json_status_fd !=
> -1`, write `{ "child-pid": <pid>`, then
> `namespace_ids_write(opt_json_status_fd, in_json=true)`, then ` }\n`. If
> `opt_userns_block_fd != -1`, read one byte from it then close it (blocks
> until an external process finishes userns setup). Write the 8-byte value
> `1` to `child_wait_fd` (ignore result) to release the child and close
> `child_wait_fd`. Return `monitor_child(event_fd, pid,
> setup_finished_pipe[0])`.
>
> CHILD branch (`pid == 0`, inside sandbox, privileged in parent or in the
> new user namespace): if `opt_pidns_fd != -1`, `setns(opt_pidns_fd,
> CLONE_NEWPID)` (die), then `fork_intermediate_child()` to enter that pid
> namespace; if also `opt_unshare_pid`, `unshare(CLONE_NEWPID)` (die) and
> `fork_intermediate_child()` again for the nested pid namespace; then
> close socket[0], `send_pid_on_socket(socket[1])` to report the real pid
> upward, close socket[1].
>
> Close `opt_info_fd` and `opt_json_status_fd` if open (they belong to the
> parent). Read 8 bytes from `child_wait_fd` then close it — this blocks
> until the parent has written uid/gid maps and dropped caps. Call
> `switch_to_user_with_privs()` to drop the real uid while retaining
> permitted caps (so setup works on e.g. fuse mounts). If
> `opt_unshare_net`, call `loopback_setup()` (exits on failure).
>
> Recompute `ns_uid = opt_sandbox_uid`, `ns_gid = opt_sandbox_gid`. If
> `opt_unshare_user && opt_userns_block_fd == -1` (unprivileged case, no
> caps in parent), write the maps from the child: if `opt_needs_devpts`,
> temporarily set `ns_uid = ns_gid = 0` (root must be mapped to mount
> devpts; a second-level namespace remaps to the real target later). Call
> `write_uid_gid_map(ns_uid, real_uid, ns_gid, real_gid, pid=-1,
> deny_groups=true, map_root=false)`.
>
> Set `old_umask = umask(0)`. Call `resolve_symlinks_in_ops()` (must be
> after switching to the real uid but before chroot). Make the mount tree
> a slave: `mount(NULL, "/", NULL, MS_SILENT | MS_SLAVE | MS_REC, NULL)`
> (die) — receive mounts from the real root but never propagate outward.
> Mount the root tmpfs: `mount("tmpfs", base_path, "tmpfs", MS_NODEV |
> MS_NOSUID, NULL)` (die). Record `old_cwd = get_current_dir_name()` and
> `chdir(base_path)`.
>
> Build the nested root: `mkdir("newroot", 0755)` (die); bind it onto
> itself `mount("newroot", "newroot", NULL, MS_SILENT | MS_MGC_VAL |
> MS_BIND | MS_REC, NULL)` (die); `mkdir("oldroot", 0755)` (die). For each
> `i` in `0 .. opt_tmp_overlay_count`, create `tmp-overlay-upper-<i>` and
> `tmp-overlay-work-<i>` directories (0755, die on failure) for the
> `--tmp-overlay` mounts.
>
> First pivot: `pivot_root(base_path, "oldroot")` (die), then `chdir("/")`.
> Now the old root is at `/oldroot` and the new tmpfs is `/`. Call
> `setup_newroot(opt_unshare_pid)` to process all setup ops into
> `/newroot`. Call `close_ops_fd()`.
>
> Make the old root private and detach it: `mount("oldroot", "oldroot",
> NULL, MS_SILENT | MS_REC | MS_PRIVATE, NULL)` (die), then
> `umount2("oldroot", MNT_DETACH)` (die).
>
> Second pivot to make `/newroot` the real root: open `/` as `oldrootfd`
> (`O_DIRECTORY | O_RDONLY`, die), `chdir("/newroot")`, `pivot_root(".",
> ".")` (die; new_root and put_old the same dir is permitted),
> `fchdir(oldrootfd)`, `umount2(".", MNT_DETACH)`, `chdir("/")`.
>
> If `opt_userns2_fd != -1`, `setns(opt_userns2_fd, CLONE_NEWUSER)` (die).
>
> Second-level user namespace: if `opt_unshare_user && opt_userns_block_fd
> == -1` and (`ns_uid != opt_sandbox_uid` || `ns_gid != opt_sandbox_gid`
> || `opt_disable_userns`): if `opt_disable_userns`, open
> `proc_fd/sys/user/max_user_namespaces` `O_WRONLY` and write "1" so the
> sandbox cannot create further user namespaces (die on failure); then
> `unshare(CLONE_NEWUSER)` (die); call `drop_cap_bounding_set(false)`
> (the new userns restores the bounding set, so clear it again); write the
> final maps `write_uid_gid_map(opt_sandbox_uid, ns_uid, opt_sandbox_gid,
> ns_gid, -1, deny_groups=false, map_root=false)`.
>
> If `opt_disable_userns || opt_assert_userns_disabled`: verify by
> `unshare(CLONE_NEWUSER)` and die if it unexpectedly succeeds (returns 0).
>
> Call `drop_privs(true)` — all privileged operations are done, keep only
> requested caps. If `opt_block_fd != -1`, read one byte then close it. If
> `opt_seccomp_fd != -1`, assert no programs yet and
> `seccomp_program_new(&opt_seccomp_fd)` (takes ownership). Restore
> `umask(old_umask)`.
>
> Choose the working directory `new_cwd` (default "/"): if
> `opt_chdir_path`, `chdir` there (die) and use it; else if
> `chdir(old_cwd)` succeeds use `old_cwd`; else if `$HOME` is set and
> `chdir($HOME)` succeeds use it. `xsetenv("PWD", new_cwd, 1)` and free
> `old_cwd`. If `opt_new_session`, `setsid()` (die on -1). Call
> `label_exec(opt_exec_label)` (die on -1).
>
> Install the reaper if needed: if `!opt_as_pid_1 && (opt_unshare_pid ||
> lock_files != NULL || opt_sync_fd != -1)`, `fork()` (die on -1). In the
> parent of that fork (which is sandbox PID 1): `drop_all_caps(false)`,
> close all fds except stdio, `event_fd`, and `opt_sync_fd` (via `fdwalk`
> with `close_extra_fds`), and `return do_init(event_fd, pid)`.
>
> Final exec path (the sandboxed command): close `proc_fd`. If
> `!opt_as_pid_1` and `opt_sync_fd != -1`, close `opt_sync_fd`. Call
> `unblock_sigchild()`, `handle_die_with_parent()`,
> `set_ambient_capabilities()`, and `seccomp_programs_apply()` (last so
> filters need not allow the setup syscalls above). If
> `setup_finished_pipe[1] != -1`, write one byte to it to signal setup
> completed. Set `exec_path = argv[0]`; if `opt_argv0` is set, overwrite
> `argv[0] = opt_argv0`. `execvp(exec_path, argv)`; on failure, write one
> byte to `setup_finished_pipe[1]` (preserving errno) and die with error.

> [spec:bubblewrap:def:bubblewrap.make-setup-overlay-src-ops-fn]
> static void make_setup_overlay_src_ops (const char *const *const argv)

> [spec:bubblewrap:sem:bubblewrap.make-setup-overlay-src-ops-fn]
> Emit `SETUP_OVERLAY_SRC` ops for the `--overlay-src` arguments that
> preceded the current `--overlay` / `--tmp-overlay` / `--ro-overlay`
> option, in top-to-bottom order (the order overlayfs expects lowerdirs).
> `argv` points at the overlay option's own argv slot.
>
> For `i` from 1 to `next_overlay_src_count` inclusive: create a new
> `SETUP_OVERLAY_SRC` op via `setup_op_new` and set its `source` to
> `argv[1 - 2*i]`. Because each `--overlay-src SRC` occupies two argv
> slots, `argv[-1]`, `argv[-3]`, ... walk backward over the preceding
> `--overlay-src` source arguments. These ops are appended after the
> owning `*_OVERLAY_MOUNT` op and are consumed specially by
> `setup_newroot`.
>
> Finally reset `next_overlay_src_count = 0`.

> [spec:bubblewrap:def:bubblewrap.monitor-child-fn]
> static int monitor_child (int event_fd, pid_t child_pid, int setup_finished_fd)

> [spec:bubblewrap:sem:bubblewrap.monitor-child-fn]
> Runs in the launcher (outside the sandbox). Waits for the sandbox's
> initial process to exit and returns its exit code, also detecting
> failures of sandbox PID 1.
>
> First close all extra fds in the monitor: build a keep-list
> `dont_close` (initialised to four -1 slots) containing whichever of
> `event_fd`, `opt_json_status_fd`, and `setup_finished_fd` are not -1,
> assert the count fits, and call `fdwalk(proc_fd, close_extra_fds,
> dont_close)`.
>
> Create a signalfd for SIGCHLD: build a sigset containing SIGCHLD and
> `signal_fd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK)` (die on
> -1). Set up a pollfd array: `fds[0]` = signal_fd/POLLIN; if `event_fd !=
> -1` also `fds[1]` = event_fd/POLLIN and `num_fds = 2`, else `num_fds =
> 1`.
>
> Loop: clear revents and `poll(fds, num_fds, -1)`; die on error unless
> EINTR. Always check the eventfd first (if `event_fd != -1`): `read(8
> bytes)`; on -1 die unless errno is EINTR/EAGAIN; if exactly 8 bytes
> read, the value is `exit_status + 1`, so compute `exitc = (int)val - 1`,
> call `report_child_exit_status(exitc, setup_finished_fd)`, and return
> `exitc`. (The eventfd is read first because when PID 2 dies PID 1 often
> dies too, and reading the signalfd first could lose the real status.)
>
> Then drain the signalfd: `read(signal_fd, &fdsi, ...)` (die unless
> EINTR/EAGAIN); the contents are ignored — SIGCHLD is only an edge
> trigger. Reap children in a loop: `waitpid(-1, &died_status, WNOHANG)`
> while > 0; if a reaped `died_pid == child_pid`, compute `exitc =
> propagate_exit_status(died_status)`, call `report_child_exit_status`,
> and return `exitc`. Other pids are ignored. (Unreachable `die("Should
> not be reached")` follows the loop.)

> [spec:bubblewrap:def:bubblewrap.namespace-ids-read-fn]
> static void namespace_ids_read (pid_t pid)

> [spec:bubblewrap:sem:bubblewrap.namespace-ids-read-fn]
> Read the inode numbers identifying the sandbox's namespaces, for later
> reporting via `--info-fd`/`--json-status-fd`. Build `dir = "<pid>/ns"`
> and open it relative to `proc_fd` with `O_PATH` (retry EINTR) into
> `ns_fd`; die with error on failure.
>
> Iterate the `ns_infos` table (entries: cgroup, ipc, mnt, net, pid, uts,
> terminated by a NULL name). For each entry: if it has a `do_unshare`
> pointer and `*do_unshare == false`, skip it (we didn't create that
> namespace). Otherwise `fstatat(ns_fd, info->name, &st, 0)`; if that
> fails, skip silently; otherwise store `info->id = st.st_ino`. Note the
> mnt entry has a NULL `do_unshare` so it is always read.

> [spec:bubblewrap:def:bubblewrap.namespace-ids-write-fn]
> static void namespace_ids_write (int fd, bool in_json)

> [spec:bubblewrap:sem:bubblewrap.namespace-ids-write-fn]
> Emit the namespace inode numbers gathered by `namespace_ids_read` to
> `fd`. Iterate the `ns_infos` table. For each entry, take `nsid =
> info->id`; if it is 0 (never recorded), skip it. Choose `indent` = " "
> when `in_json` is true, else "\n    ". Format the string `,<indent>"<
> name>-namespace": <nsid>` (leading comma continues a surrounding JSON
> object; the number is printed as `%ju`) and call `dump_info(fd, output,
> exit_on_error=true)`.

> [spec:bubblewrap:def:bubblewrap.ns-info]
> struct _NsInfo {
>   const char *name;
>   bool *do_unshare;
>   ino_t id;
> }

> [spec:bubblewrap:def:bubblewrap.parse-args-fn]
> static void parse_args (int *argcp, const char ***argvp)

> [spec:bubblewrap:sem:bubblewrap.parse-args-fn]
> Top-level argument parsing wrapper. Initialise a counter
> `total_parsed_argc = *argcp` (guards against argument-count explosion
> across recursive `--args` files) and call `parse_args_recurse(argcp,
> argvp, in_file=false, &total_parsed_argc)`. After it returns, if
> `next_overlay_src_count > 0`, die "--overlay-src must be followed by
> another --overlay-src or one of --overlay, --tmp-overlay, or
> --ro-overlay" (catches trailing `--overlay-src` with no consumer).

> [spec:bubblewrap:def:bubblewrap.parse-args-recurse-fn]
> static void parse_args_recurse (int *argcp, const char ***argvp, bool in_file, int *total_parsed_argc_p)

> [spec:bubblewrap:sem:bubblewrap.parse-args-recurse-fn]
> The main option parser. Consumes options from `argv`/`argc`, building
> the global `ops` list and setting `opt_*` globals, and stops at the
> first non-option (the command) or after `--`. `in_file` is true when
> parsing a NUL-separated `--args` file. `*total_parsed_argc_p` counts all
> arguments ever parsed (including those from nested `--args` files);
> `MAX_ARGS = 9000` is the hard cap and exceeding it is fatal (hardening
> against huge/poisoned-NUL argument lists). Check the cap on entry.
>
> Loop while `argc > 0`, with `arg = argv[0]`. Most fd/number arguments
> are parsed with `strtol`/`strtoul`/`strtoull` and validated as: nonempty
> string, fully consumed (`endptr[0] == 0`), and non-negative; invalid
> values die with "Invalid fd" (or the option-specific message). Options
> that "warn only last" call `warn_only_last_option(name)` if the target
> global was already set. Each option below advances `argv`/`argc` past
> its consumed arguments (the trailing `argv++; argc--` at loop end
> consumes the option word itself).
>
> Cases:
> - `--help`: `usage(EXIT_SUCCESS, stdout)`.
> - `--version`: `print_version_and_exit()`.
> - `--args FD`: fatal if `in_file` (no nesting via file). Parse FD;
>   `load_file_data(fd)` into `opt_args_data` (kept alive until exit; die
>   if NULL), close FD. Split the buffer on NUL bytes into a `data_argv`
>   array, incrementing `*total_parsed_argc_p` per entry and dying if it
>   exceeds MAX_ARGS. Recurse `parse_args_recurse(&data_argc,
>   &data_argv_copy, in_file=true, total)`.
> - `--argv0 VALUE`: die if `opt_argv0` already set; store `opt_argv0`.
> - `--level-prefix`: set `bwrap_level_prefix = true`.
> - `--unshare-all`: set `opt_unshare_user_try`, `opt_unshare_ipc`,
>   `opt_unshare_pid`, `opt_unshare_uts`, `opt_unshare_cgroup_try`,
>   `opt_unshare_net` all true (the `_try` variants for user and cgroup so
>   older kernels still work).
> - `--unshare-user` / `--unshare-user-try` / `--unshare-ipc` /
>   `--unshare-pid` / `--unshare-net` / `--unshare-uts` /
>   `--unshare-cgroup` / `--unshare-cgroup-try`: set the matching bool.
> - `--share-net`: set `opt_unshare_net = false` (only meaningful to undo
>   `--unshare-all`).
> - `--chdir DIR`: warn-only-last; store `opt_chdir_path`.
> - `--disable-userns`: `opt_disable_userns = true`.
> - `--assert-userns-disabled`: `opt_assert_userns_disabled = true`.
> - `--remount-ro DEST`: new `SETUP_REMOUNT_RO_NO_RECURSIVE` op, dest set.
> - `--bind` / `--bind-try` (2 args): new `SETUP_BIND_MOUNT`, source and
>   dest; `-try` sets `flags = ALLOW_NOTEXIST`.
> - `--ro-bind` / `--ro-bind-try` (2 args): `SETUP_RO_BIND_MOUNT`,
>   likewise with ALLOW_NOTEXIST for `-try`.
> - `--dev-bind` / `--dev-bind-try` (2 args): `SETUP_DEV_BIND_MOUNT`,
>   likewise.
> - `--bind-fd` / `--ro-bind-fd` (FD DEST): parse FD; op is
>   `SETUP_RO_BIND_MOUNT` for the ro variant else `SETUP_BIND_MOUNT`;
>   `op->source = "/proc/self/fd/<fd>"`, `op->fd = fd`, dest set.
> - `--overlay-src SRC`: increment `next_overlay_src_count`, consume the
>   SRC arg (the op is created later by the consuming overlay option).
> - `--overlay RWSRC WORKDIR DEST` (3 args): die if
>   `next_overlay_src_count < 1`. New `SETUP_OVERLAY_MOUNT` with `source =
>   RWSRC`; a `SETUP_OVERLAY_SRC` op with `source = WORKDIR`; `op->dest =
>   DEST`; then `make_setup_overlay_src_ops(argv)`.
> - `--tmp-overlay DEST`: die if `next_overlay_src_count < 1`. New
>   `SETUP_TMP_OVERLAY_MOUNT` dest; `make_setup_overlay_src_ops(argv)`;
>   increment `opt_tmp_overlay_count`.
> - `--ro-overlay DEST`: die if `next_overlay_src_count < 2`. New
>   `SETUP_RO_OVERLAY_MOUNT` dest; `make_setup_overlay_src_ops(argv)`.
> - `--proc DEST`: new `SETUP_MOUNT_PROC` dest.
> - `--exec-label LABEL`: warn-only-last; store `opt_exec_label`;
>   `die_unless_label_valid`.
> - `--file-label LABEL`: warn-only-last; store `opt_file_label`;
>   `die_unless_label_valid`; `label_create_file` (die on failure).
> - `--dev DEST`: new `SETUP_MOUNT_DEV` dest; set `opt_needs_devpts =
>   true`.
> - `--tmpfs DEST`: new `SETUP_MOUNT_TMPFS` dest; `op->perms = next_perms`
>   if `>= 0` else default `0755`, then reset `next_perms = -1`; `op->size
>   = next_size_arg` (0 means default), then reset `next_size_arg = 0`.
> - `--mqueue DEST`: new `SETUP_MOUNT_MQUEUE` dest.
> - `--dir DEST`: new `SETUP_MAKE_DIR` dest; perms = `next_perms` if `>= 0`
>   else `0755`; reset `next_perms`.
> - `--file FD DEST`: parse FD; new `SETUP_MAKE_FILE`, `op->fd = fd`, dest;
>   perms = `next_perms` if `>= 0` else `0666`; reset.
> - `--bind-data FD DEST`: parse FD; new `SETUP_MAKE_BIND_FILE`; perms =
>   `next_perms` if `>= 0` else `0600`; reset.
> - `--ro-bind-data FD DEST`: parse FD; new `SETUP_MAKE_RO_BIND_FILE`;
>   perms = `next_perms` if `>= 0` else `0600`; reset.
> - `--symlink SRC DEST` (2 args): new `SETUP_MAKE_SYMLINK`, source and
>   dest.
> - `--lock-file DEST`: `lock_file_new(DEST)`.
> - `--sync-fd FD`: warn-only-last; store `opt_sync_fd`.
> - `--block-fd FD`: warn-only-last; store `opt_block_fd`.
> - `--userns-block-fd FD`: warn-only-last; store `opt_userns_block_fd`.
> - `--info-fd FD`: warn-only-last; store `opt_info_fd`.
> - `--json-status-fd FD`: warn-only-last; store `opt_json_status_fd`.
> - `--seccomp FD`: die if any `--add-seccomp-fd` already used
>   (`seccomp_programs != NULL`); warn-only-last; store `opt_seccomp_fd`.
> - `--add-seccomp-fd FD`: die if `--seccomp` already used (`opt_seccomp_fd
>   != -1`); `seccomp_program_new(&fd)` (takes ownership, appends).
> - `--userns FD`: warn-only-last; store `opt_userns_fd`.
> - `--userns2 FD`: warn-only-last; store `opt_userns2_fd`.
> - `--pidns FD`: warn-only-last; store `opt_pidns_fd`.
> - `--clearenv`: `xclearenv()`.
> - `--setenv VAR VALUE` (2 args): `xsetenv(VAR, VALUE, 1)`.
> - `--unsetenv VAR`: `xunsetenv(VAR)`.
> - `--uid UID`: warn-only-last; parse decimal; store `opt_sandbox_uid`.
> - `--gid GID`: warn-only-last; parse decimal; store `opt_sandbox_gid`.
> - `--hostname NAME`: warn-only-last; new `SETUP_SET_HOSTNAME` with `dest
>   = NAME` and `flags = NO_CREATE_DEST`; store `opt_sandbox_hostname`.
> - `--new-session`: `opt_new_session = true`.
> - `--die-with-parent`: `opt_die_with_parent = true`.
> - `--as-pid-1`: `opt_as_pid_1 = true`.
> - `--cap-add CAP`: set `opt_cap_add_or_drop_used = true`; if CAP is "ALL"
>   (case-insensitive) set `requested_caps[0] = requested_caps[1] =
>   0xFFFFFFFF`; else `cap_from_name` (die "unknown cap" on failure) and OR
>   the cap's bit into `requested_caps[0]` (cap < 32) or `requested_caps[1]`
>   (cap - 32).
> - `--cap-drop CAP`: set `opt_cap_add_or_drop_used = true`; "ALL" clears
>   both words to 0; else clear the cap's bit from the appropriate word.
> - `--perms OCTAL`: die if `next_perms != -1` (given twice); parse base-8;
>   die unless nonempty, fully consumed, and `<= 07777`; store `next_perms`.
> - `--size BYTES`: die if `next_size_arg != 0` (given twice); reset errno,
>   parse base-0 `strtoull`; die unless no ERANGE, first char is a digit
>   (also rejects negatives/spaces), fully consumed, nonzero; die if `>
>   MAX_TMPFS_BYTES`; store `next_size_arg`.
> - `--chmod OCTAL PATH` (2 args): parse base-8 octal (`<= 07777`, else
>   die); new `SETUP_CHMOD` op with `flags = NO_CREATE_DEST`, `perms`, and
>   `dest = PATH`.
> - `--not-a-security-boundary`: `opt_not_a_security_boundary = true`.
> - `--`: consume it and `break` out of the loop (rest is the command).
> - any other arg starting with `-`: die "Unknown option".
> - any other arg: `break` (it is the command name).
>
> After handling each option (i.e. for cases that did not break), enforce
> modifier-consumption rules: if `!is_modifier_option(arg)` and `next_perms
> >= 0`, die "--perms must be followed by an option that creates a file";
> if `!is_modifier_option(arg)` and `next_size_arg != 0`, die "--size must
> be followed by --tmpfs"; if `arg` is not `--overlay-src` and
> `next_overlay_src_count > 0`, die the "--overlay-src must be followed
> by..." message. Then `argv++; argc--`.
>
> On exit, write the remaining `argc`/`argv` back through `*argcp` /
> `*argvp` so the caller sees the command and its arguments.

> [spec:bubblewrap:def:bubblewrap.prctl-caps-fn]
> static void prctl_caps (uint32_t *caps, bool do_cap_bounding, bool do_set_ambient)

> [spec:bubblewrap:sem:bubblewrap.prctl-caps-fn]
> Shared helper to add ambient capabilities and/or drop bounding-set
> capabilities based on the bitmask `caps` (two 32-bit words: word 0 for
> caps 0..31, word 1 for caps 32..63).
>
> Iterate `cap` from 0 to `CAP_LAST_CAP` inclusive. Determine `keep`: for
> `cap < 32`, true if `CAP_TO_MASK_0(cap) & caps[0]`; otherwise true if
> `CAP_TO_MASK_1(cap) & caps[1]` (`CAP_TO_MASK_0(x) = 1L << (x & 31)`,
> `CAP_TO_MASK_1(x) = CAP_TO_MASK_0(x - 32)`).
>
> If `keep` and `do_set_ambient` (and PR_CAP_AMBIENT is available): call
> `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)`; if it returns
> -1, die with error only when errno is neither EINVAL nor EPERM (both are
> tolerated, since correctness relies on PR_SET_NO_NEW_PRIVS and old
> kernels may spuriously fail).
>
> If `!keep` and `do_cap_bounding`: call `prctl(PR_CAPBSET_DROP, cap, 0, 0,
> 0)`; if -1, die with error only when errno is neither EINVAL nor EPERM.

> [spec:bubblewrap:def:bubblewrap.print-version-and-exit-fn]
> static void __attribute__ ((noreturn)) print_version_and_exit (void)

> [spec:bubblewrap:sem:bubblewrap.print-version-and-exit-fn]
> Print `PACKAGE_STRING` (the compile-time package name and version)
> followed by a newline to stdout, then `exit(0)`. Never returns.

> [spec:bubblewrap:def:bubblewrap.propagate-exit-status-fn]
> static int propagate_exit_status (int status)

> [spec:bubblewrap:sem:bubblewrap.propagate-exit-status-fn]
> Convert a `waitpid` status into a shell-style exit code. If
> `WIFEXITED(status)`, return `WEXITSTATUS(status)`. Else if
> `WIFSIGNALED(status)`, return `128 + WTERMSIG(status)` (bash
> convention for signal termination). Otherwise return 255.

> [spec:bubblewrap:def:bubblewrap.read-overflowids-fn]
> static void read_overflowids (void)

> [spec:bubblewrap:sem:bubblewrap.read-overflowids-fn]
> Read the kernel's overflow uid/gid, used when writing uid/gid maps that
> need a placeholder id. Load `/proc/sys/kernel/overflowuid` (die with
> error if unreadable), parse it as a base-10 integer into the global
> `overflow_uid`, and die "Can't parse ..." if the result is 0. Do the
> same for `/proc/sys/kernel/overflowgid` into `overflow_gid`.

> [spec:bubblewrap:def:bubblewrap.report-child-exit-status-fn]
> static void report_child_exit_status (int exitc, int setup_finished_fd)

> [spec:bubblewrap:sem:bubblewrap.report-child-exit-status-fn]
> Emit the final exit code as JSON on `--json-status-fd`, but only if
> setup actually finished (to avoid reporting spurious exits during setup
> failure). Return immediately if `opt_json_status_fd == -1` or
> `setup_finished_fd == -1`.
>
> Read up to 2 bytes from `setup_finished_fd` (via TEMP_FAILURE_RETRY). If
> the read returns -1 with errno other than EAGAIN, die with error. If the
> number of bytes read is not exactly 1, return without reporting (0 bytes
> = pipe closed before exec, 2 bytes = closed after exec; only the single
> byte written just before a successful execve indicates the reportable
> case). Otherwise format `{ "exit-code": <exitc> }\n`, `dump_info` it to
> `opt_json_status_fd` (exit_on_error=false), close that fd and set it to
> -1, and close `setup_finished_fd`.

> [spec:bubblewrap:def:bubblewrap.resolve-symlinks-in-ops-fn]
> static void resolve_symlinks_in_ops (void)

> [spec:bubblewrap:sem:bubblewrap.resolve-symlinks-in-ops-fn]
> Canonicalise the source paths of bind/overlay ops before the chroot, so
> that absolute symlinks resolve against the real root (and after
> switching to the real uid so fuse paths work). Iterate the global `ops`
> list; for ops of type `SETUP_RO_BIND_MOUNT`, `SETUP_DEV_BIND_MOUNT`,
> `SETUP_BIND_MOUNT`, `SETUP_OVERLAY_SRC`, or `SETUP_OVERLAY_MOUNT`: save
> `old_source = op->source`, set `op->source = realpath(old_source,
> NULL)`. If realpath returns NULL: if `op->flags & ALLOW_NOTEXIST` and
> `errno == ENOENT`, restore `op->source = old_source` (leave unresolved);
> otherwise die with error "Can't find source path". All other op types
> are left unchanged.

> [spec:bubblewrap:def:bubblewrap.seccomp-program]
> struct _SeccompProgram {
>   struct sock_fprog program;
>   SeccompProgram *next;
> }

> [spec:bubblewrap:def:bubblewrap.seccomp-program-new-fn]
> static SeccompProgram * seccomp_program_new (int *fd)

> [spec:bubblewrap:sem:bubblewrap.seccomp-program-new-fn]
> Load a compiled seccomp BPF program from a file descriptor and append it
> to the global `seccomp_programs` list. Append a new node. Read the whole
> fd via `load_file_data(*fd, &len)`; die with error "Can't read seccomp
> data" if NULL. Close `*fd` and set `*fd = -1` (takes ownership). If `len
> % 8 != 0`, die "Invalid seccomp data, must be multiple of 8" (each
> `struct sock_filter` is 8 bytes). Set `program.len = len / 8` and
> `program.filter` to the loaded buffer (ownership transferred via
> steal_pointer). Return the node.

> [spec:bubblewrap:def:bubblewrap.seccomp-programs-apply-fn]
> static void seccomp_programs_apply (void)

> [spec:bubblewrap:sem:bubblewrap.seccomp-programs-apply-fn]
> Install every loaded seccomp filter. Iterate the global
> `seccomp_programs` list; for each, call `prctl(PR_SET_SECCOMP,
> SECCOMP_MODE_FILTER, &program->program)`. On nonzero return: if `errno
> == EINVAL`, die with the message hinting that the kernel needs
> CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER; otherwise die with error
> "prctl(PR_SET_SECCOMP)". Filters are applied in list order.

> [spec:bubblewrap:def:bubblewrap.set-ambient-capabilities-fn]
> static void set_ambient_capabilities (void)

> [spec:bubblewrap:sem:bubblewrap.set-ambient-capabilities-fn]
> Raise the requested capabilities into the ambient set so they survive
> the upcoming `execve`. Call `prctl_caps(requested_caps,
> do_cap_bounding=false, do_set_ambient=true)`.

> [spec:bubblewrap:def:bubblewrap.setup-newroot-fn]
> static void setup_newroot (bool unshare_pid)

> [spec:bubblewrap:sem:bubblewrap.setup-newroot-fn]
> Process the global `ops` list to build the new sandbox root, running
> after the first pivot_root (so the old root is at `/oldroot`, target
> paths under `/newroot`). `unshare_pid` selects fresh vs shared procfs.
> Keeps a running `tmp_overlay_idx`, starting at 0, matching the upper/work
> dirs created in main.
>
> For each op, common prologue:
> - If `op->source` is set and the type is not `SETUP_MAKE_SYMLINK`:
>   compute `source = get_oldroot_path(op->source)` and `source_mode =
>   get_file_mode(source)`. If `source_mode < 0`: if `op->flags &
>   ALLOW_NOTEXIST` and `errno == ENOENT`, `continue` (skip this op);
>   else die "Can't get type of source".
> - If `op->dest` is set and `!(op->flags & NO_CREATE_DEST)`: compute a
>   `parent_mode` starting at 0755. If `op->perms >= 0` and its group bits
>   `(perms & 0070) == 0`, clear the group access bits (`& ~0050`) from
>   parent_mode; if `op->perms >= 0` and its other bits `(perms & 0007) ==
>   0`, clear the other access bits (`& ~0005`) — so inaccessible files get
>   inaccessible parents (least astonishment). Compute `dest =
>   get_newroot_path(op->dest)` and `mkdir_with_parents(dest, parent_mode,
>   create_last=false)`; die on failure.
>
> Then dispatch on `op->type`:
> - `SETUP_RO_BIND_MOUNT` / `SETUP_DEV_BIND_MOUNT` / `SETUP_BIND_MOUNT`:
>   if `source_mode == S_IFDIR`, `ensure_dir(dest, 0755)` (die), else
>   `ensure_file(dest, 0444)` (die). Build `bind_flags`: add
>   `BIND_FAIL_OPEN` if `opt_not_a_security_boundary`; `BIND_READONLY` for
>   the RO type; `BIND_DEVICES` for the DEV type. Call
>   `setup_op_bind_mount(bind_flags, source, dest)`. If `op->fd >= 0`
>   (from `--bind-fd`), detect a TOCTOU race: `fstat(op->fd, &fd_st)` and
>   `lstat(dest, &mount_st)` (die on failure of either); if the inode or
>   device differ, die "Race condition binding dirfd"; then close `op->fd`
>   and set it to -1.
> - `SETUP_OVERLAY_MOUNT` / `SETUP_RO_OVERLAY_MOUNT` /
>   `SETUP_TMP_OVERLAY_MOUNT`: `ensure_dir(dest, 0755)` (die). Build an
>   overlayfs options string in a StringBuilder. If `op->source != NULL`
>   (a writable `--overlay` with RWSRC): append
>   `upperdir=/oldroot<escaped source>`, then `,workdir=/oldroot`, advance
>   `op = op->next` (the WORKDIR `SETUP_OVERLAY_SRC`) and append its
>   escaped source, then a comma. Else if `SETUP_TMP_OVERLAY_MOUNT`: append
>   `upperdir=/tmp-overlay-upper-<idx>,workdir=/tmp-overlay-work-<idx>,`
>   using `tmp_overlay_idx++`. Then append `lowerdir=/oldroot`, and while
>   `op->next` is a `SETUP_OVERLAY_SRC`: advance `op = op->next`, prepend
>   `:/oldroot` for the second and subsequent sources, and append the
>   escaped source. Append `,userxattr`. Call `mount("overlay", dest,
>   "overlay", MS_MGC_VAL | MS_NOSUID | MS_NODEV, options)`. On failure: if
>   `errno == ELOOP`, die "Overlay directories may not overlap"; else
>   die_with_mount_error. Free the builder.
> - `SETUP_REMOUNT_RO_NO_RECURSIVE`: call `bind_mount(proc_fd, NULL, dest,
>   BIND_READONLY, &failing_path)`; die_with_bind_result on failure.
> - `SETUP_MOUNT_PROC`: `ensure_dir(dest, 0755)` (die). If `unshare_pid ||
>   opt_pidns_fd != -1`, mount a fresh procfs: `mount("proc", dest, "proc",
>   MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL)` (die); else bind the host's
>   procfs via `setup_op_bind_mount(0, "oldroot/proc", dest)`. Then, to
>   protect dangerous subdirs, for each of {"sys", "sysrq-trigger", "irq",
>   "bus"}: form `dest/<name>`, `access(subdir, W_OK)`; if `< 0` and errno
>   is EACCES/ENOENT/EROFS `continue`, else die; otherwise cover it with
>   `setup_op_bind_mount(BIND_READONLY, subdir, subdir)`.
> - `SETUP_MOUNT_DEV`: `ensure_dir(dest, 0755)` (die), then
>   `setup_op_tmpfs_mount(0755, 0, dest)`. For each device in {"null",
>   "zero", "full", "random", "urandom", "tty"}: `create_file(dest/<node>,
>   0444, NULL)` (die), then `setup_op_bind_mount(BIND_DEVICES,
>   "/oldroot/dev/<node>", dest/<node>)`. For stdio names {"stdin",
>   "stdout", "stderr"} at index i: `symlink("/proc/self/fd/<i>",
>   dest/<name>)` (die). Create `symlink("/proc/self/fd", dest/fd)` and
>   `symlink("/proc/kcore", dest/core)` (die). Create the pts/shm setup:
>   `mkdir(dest/shm, 0755)` (die), `mkdir(dest/pts, 0755)` (die),
>   `mount("devpts", dest/pts, "devpts", MS_NOSUID | MS_NOEXEC,
>   "newinstance,ptmxmode=0666,mode=620")` (die), `symlink("pts/ptmx",
>   dest/ptmx)` (die). If `host_tty_dev` is non-NULL and non-empty, expose
>   the outer tty as /dev/console: `create_file(dest/console, 0444, NULL)`
>   (die) and `setup_op_bind_mount(BIND_DEVICES, "/oldroot<host_tty_dev>",
>   dest/console)`.
> - `SETUP_MOUNT_TMPFS`: assert dest set and `0 <= op->perms <= 07777`;
>   `ensure_dir(dest, 0755)` (die); `setup_op_tmpfs_mount(op->perms,
>   op->size, dest)`.
> - `SETUP_MOUNT_MQUEUE`: `ensure_dir(dest, 0755)` (die);
>   `mount("mqueue", dest, "mqueue", 0, NULL)` (die).
> - `SETUP_MAKE_DIR`: assert dest and perms range; `ensure_dir(dest,
>   op->perms)` (die).
> - `SETUP_CHMOD`: assert `op->dest` set and `dest == NULL` (this op used
>   NO_CREATE_DEST); compute `dest = get_newroot_path(op->dest)`; assert
>   perms range; `chmod(dest, op->perms)` (die).
> - `SETUP_MAKE_FILE`: assert dest and perms range; `creat(dest,
>   op->perms)` into `dest_fd` (die); `copy_file_data(op->fd, dest_fd)`
>   (die); close `op->fd`, set -1.
> - `SETUP_MAKE_BIND_FILE` / `SETUP_MAKE_RO_BIND_FILE`: assert dest and
>   perms range; `mkstemp("/bindfileXXXXXX")` into `dest_fd` (die);
>   `fchmod(dest_fd, op->perms)` (die); `copy_file_data(op->fd, dest_fd)`
>   (die); close `op->fd`, set -1; `ensure_file(dest, 0444)` (die);
>   `setup_op_bind_mount(BIND_READONLY for the RO type else 0, tempfile,
>   dest)`; `unlink(tempfile)` so it is unreachable outside the mount.
> - `SETUP_MAKE_SYMLINK`: assert `op->source` set; `symlink(op->source,
>   dest)`. On EEXIST, `readlink` the dest: if that fails, die
>   ("destination exists and is not a symlink" for EINVAL, else "cannot
>   read symlink target"); if the existing target equals `op->source`,
>   treat as success (break); else die "existing destination is <target>".
>   Any other symlink error dies.
> - `SETUP_SET_HOSTNAME`: assert `op->dest` set (also guard NULL with a
>   die); `sethostname(op->dest, strlen(op->dest))` (die).
> - `SETUP_OVERLAY_SRC` / default: die "Unexpected type" (overlay-src ops
>   are consumed within the overlay-mount cases and never reached here).

> [spec:bubblewrap:def:bubblewrap.setup-op]
> struct _SetupOp {
>   SetupOpType type;
>   const char *source;
>   const char *dest;
>   int fd;
>   SetupOpFlag flags;
>   int perms;
>   size_t size;
>   SetupOp *next;
> }

> [spec:bubblewrap:def:bubblewrap.setup-op-bind-mount-fn]
> static void setup_op_bind_mount (bind_option_t options, const char *src, const char *dest)

> [spec:bubblewrap:sem:bubblewrap.setup-op-bind-mount-fn]
> Perform a bind mount from `src` to `dest`, always recursively. Call
> `bind_mount(proc_fd, src, dest, BIND_RECURSIVE | options,
> &failing_path)`. Recursive binding is mandatory so that submounts on the
> host cannot leak otherwise-covered files into the sandbox. If the result
> is not `BIND_MOUNT_SUCCESS`, `die_with_bind_result(bind_result, errno,
> failing_path, "Can't bind mount %s on %s", src, dest)`. Otherwise assert
> `failing_path == NULL`.

> [spec:bubblewrap:def:bubblewrap.setup-op-flag]
> typedef enum

> [spec:bubblewrap:def:bubblewrap.setup-op-new-fn]
> static SetupOp * setup_op_new (SetupOpType type)

> [spec:bubblewrap:sem:bubblewrap.setup-op-new-fn]
> Append a new zero-initialised `SetupOp` to the global `ops` singly-
> linked list (updating head/tail pointers). Set its `type` to the
> argument, `fd = -1`, and `flags = 0`. Return the new op. (All other
> fields — source, dest, perms, size — start zeroed and are filled in by
> the caller.)

> [spec:bubblewrap:def:bubblewrap.setup-op-tmpfs-mount-fn]
> static void setup_op_tmpfs_mount (uint32_t perms, size_t size, const char *dest)

> [spec:bubblewrap:sem:bubblewrap.setup-op-tmpfs-mount-fn]
> Mount a tmpfs at `dest` with the given mode and optional size. If `size
> > MAX_TMPFS_BYTES` (`SIZE_MAX >> 1`), die (defensive re-check of the
> `--size` validation). Build the mount-options string: `mode=<perms as
> %#o>,size=<size>` when `size != 0`, otherwise just `mode=<perms as
> %#o>`. Pass it through `label_mount(mode, opt_file_label)` to apply any
> SELinux file label, then `mount("tmpfs", dest, "tmpfs", MS_NOSUID |
> MS_NODEV, opt)`; die_with_mount_error on failure.

> [spec:bubblewrap:def:bubblewrap.setup-op-type]
> typedef enum

> [spec:bubblewrap:def:bubblewrap.switch-to-user-with-privs-fn]
> static void switch_to_user_with_privs (void)

> [spec:bubblewrap:sem:bubblewrap.switch-to-user-with-privs-fn]
> Called from inside the sandbox once the namespaces exist. If we created
> or joined a user namespace (`opt_unshare_user || opt_userns_fd != -1`),
> the kernel restored the full bounding set, so call
> `drop_cap_bounding_set(false)` to trim it back to the requested caps.
> Additionally, if a user namespace fd was joined (`opt_userns_fd != -1`),
> switch to the sandbox ids: if `opt_sandbox_uid != real_uid`,
> `setuid(opt_sandbox_uid)` (die on failure); if `opt_sandbox_gid !=
> real_gid`, `setgid(opt_sandbox_gid)` (die on failure). (For the
> `--unshare-user` case the id mapping is handled via uid/gid maps
> instead.)

> [spec:bubblewrap:def:bubblewrap.unblock-sigchild-fn]
> static void unblock_sigchild (void)

> [spec:bubblewrap:sem:bubblewrap.unblock-sigchild-fn]
> Undo `block_sigchild` before exec so the sandboxed program starts with
> SIGCHLD unblocked. Build a sigset containing only SIGCHLD and call
> `sigprocmask(SIG_UNBLOCK, &mask, NULL)`; die with error on -1.

> [spec:bubblewrap:def:bubblewrap.usage-fn]
> static void usage (int ecode, FILE *out)

> [spec:bubblewrap:sem:bubblewrap.usage-fn]
> Print program usage to the stream `out` and exit. First print the line
> `usage: <argv0 or "bwrap"> [OPTIONS...] [--] COMMAND [ARGS...]` followed
> by a blank line, then a fixed multi-line help block documenting every
> supported option (--help, --version, --args, --argv0, --level-prefix,
> the --unshare-*/--share-net family, --userns/--userns2/--pidns,
> --disable-userns/--assert-userns-disabled, --uid/--gid/--hostname,
> --chdir, environment options, the bind/overlay/mount/make/symlink
> operation options, --seccomp/--add-seccomp-fd, the various *-fd options,
> --new-session, --die-with-parent, --as-pid-1, --cap-add/--cap-drop,
> --perms/--size/--chmod, and --not-a-security-boundary, each with a short
> description). Then `exit(ecode)`.

> [spec:bubblewrap:def:bubblewrap.warn-only-last-option-fn]
> static void warn_only_last_option (const char *name)

> [spec:bubblewrap:sem:bubblewrap.warn-only-last-option-fn]
> Emit a diagnostic (via `warn`) reading "Only the last <name> option will
> take effect", used when a single-valued option is supplied more than
> once. Does not exit.

> [spec:bubblewrap:def:bubblewrap.write-uid-gid-map-fn]
> static void write_uid_gid_map (uid_t sandbox_uid, uid_t parent_uid, uid_t sandbox_gid, uid_t parent_gid, pid_t pid, bool deny_groups, bool map_root)

> [spec:bubblewrap:sem:bubblewrap.write-uid-gid-map-fn]
> Write the uid_map, setgroups, and gid_map for a user namespace via
> `/proc/<pid>/`. Select the proc subdirectory name: "self" if `pid ==
> -1`, otherwise the decimal `pid`. Open it relative to `proc_fd` with
> `O_PATH` into `dir_fd`; die with error on failure.
>
> Build the uid map string: if `map_root` and `parent_uid != 0` and
> `sandbox_uid != 0`, use two lines mapping the overflow uid and the
> sandbox uid — `"0 <overflow_uid> 1\n<sandbox_uid> <parent_uid> 1\n"`;
> otherwise a single line `"<sandbox_uid> <parent_uid> 1\n"`. Build the
> gid map string analogously with `map_root`, `parent_gid`, `sandbox_gid`,
> and `overflow_gid`.
>
> Write the uid map: `write_file_at(dir_fd, "uid_map", uid_map)`; die with
> error on nonzero. If `deny_groups`, write "deny\n" to `setgroups`:
> `write_file_at(dir_fd, "setgroups", "deny\n")`; on failure, ignore only
> `ENOENT` (kernel < 3.19 lacks the file, leaving CVE-2014-8989 present),
> else die. Finally write the gid map: `write_file_at(dir_fd, "gid_map",
> gid_map)`; die on nonzero. Order matters: setgroups must be denied
> before gid_map is written.
