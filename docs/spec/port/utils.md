# utils.c, utils.h

> [spec:bubblewrap:def:utils.bwrap-log-fn]
> void bwrap_log (int severity, const char *format, ...)

> [spec:bubblewrap:sem:utils.bwrap-log-fn]
> Public varargs logging entry point. Captures the variadic arguments
> into a va_list, then calls bwrap_logv(severity, format, args, NULL)
> to do the actual formatting and writing (detail=NULL means no
> trailing ": <detail>" suffix). Cleans up the va_list and returns.
> Does not exit; used e.g. by the warn() macro which passes
> severity=LOG_WARNING.

> [spec:bubblewrap:def:utils.bwrap-logv-fn]
> __attribute__((format(printf, 2, 0))) static void bwrap_logv (int severity, const char *format, va_list args, const char *detail)

> [spec:bubblewrap:sem:utils.bwrap-logv-fn]
> Internal helper that writes one log line to stderr. Steps, in order,
> all to stderr:
>
> 1. If the global flag bwrap_level_prefix is true, print "<%d>" with
> the severity value (a syslog-style level prefix, e.g. "<3>").
> 2. Print the literal prefix "bwrap: ".
> 3. Print the caller's printf-style message via vfprintf(stderr,
> format, args) consuming the va_list.
> 4. If detail is non-NULL, print ": " followed by the detail string
> (used to append strerror text).
> 5. Print a trailing newline "\n".
>
> Performs no flushing beyond stdio defaults, does not exit, and does
> not modify errno intentionally.

> [spec:bubblewrap:def:utils.cleanup-fdp-fn]
> static inline void cleanup_fdp (int *fdp)

> [spec:bubblewrap:sem:utils.cleanup-fdp-fn]
> Scope-cleanup handler for the cleanup_fd attribute, run when a
> cleanup_fd int variable goes out of scope. asserts fdp is non-NULL.
> Reads fd = *fdp; if fd != -1, calls close(fd), ignoring its return
> value. An fd value of -1 is treated as "nothing to close". Does not
> reset *fdp.

> [spec:bubblewrap:def:utils.cleanup-freep-fn]
> static inline void cleanup_freep (void *p)

> [spec:bubblewrap:sem:utils.cleanup-freep-fn]
> Scope-cleanup handler for the cleanup_free attribute. Treats its
> argument p as a pointer-to-pointer (void **pp = p). If *pp is
> non-NULL, calls free(*pp). Does nothing (no free) when *pp is NULL.
> Does not reset *pp to NULL.

> [spec:bubblewrap:def:utils.cleanup-strvp-fn]
> static inline void cleanup_strvp (void *p)

> [spec:bubblewrap:sem:utils.cleanup-strvp-fn]
> Scope-cleanup handler for the cleanup_strv attribute. Treats its
> argument p as a pointer-to-pointer (void **pp = p) and calls
> strfreev(*pp), which frees a NULL-terminated array of strings and the
> array itself (strfreev tolerates a NULL argument). Does not reset
> *pp.

> [spec:bubblewrap:def:utils.copy-file-data-fn]
> int copy_file_data (int sfd, int dfd)

> [spec:bubblewrap:sem:utils.copy-file-data-fn]
> Copies all remaining data from source fd sfd to destination fd dfd
> using a fixed 8192-byte (BUFSIZE) stack buffer. Loops:
>
> 1. bytes_read = read(sfd, buffer, 8192).
> 2. If read returns -1: if errno == EINTR, retry the read; otherwise
> return -1 (errno left from read).
> 3. If bytes_read == 0 (EOF), break out of the loop.
> 4. Otherwise call write_to_fd(dfd, buffer, bytes_read); if that
> returns non-zero (failure), return -1 (errno set by write_to_fd,
> including ENOSPC on a short write).
>
> Returns 0 on success (full copy to EOF). Sets errno on error.

> [spec:bubblewrap:def:utils.copy-file-fn]
> int copy_file (const char *src_path, const char *dst_path, mode_t mode)

> [spec:bubblewrap:sem:utils.copy-file-fn]
> Copies the file at src_path to dst_path, creating the destination
> with the given mode.
>
> 1. Open source: sfd = open(src_path, O_CLOEXEC | O_RDONLY) wrapped in
> TEMP_FAILURE_RETRY (retries on EINTR). If sfd == -1, return -1.
> 2. Create destination: dfd = creat(dst_path, mode) wrapped in
> TEMP_FAILURE_RETRY. If dfd == -1, save errno, close(sfd), restore
> errno, and return -1.
> 3. res = copy_file_data(sfd, dfd) to stream the contents.
> 4. Save errno, close both sfd and dfd, restore the saved errno, and
> return res (0 on success, -1 on failure). Sets errno on error;
> ENOSPC on a short write (via write_to_fd).

> [spec:bubblewrap:def:utils.create-file-fn]
> int create_file (const char *path, mode_t mode, const char *content)

> [spec:bubblewrap:sem:utils.create-file-fn]
> Creates (or truncates) a file at path with the given mode and
> optionally writes content into it.
>
> 1. fd = creat(path, mode) wrapped in TEMP_FAILURE_RETRY (retries on
> EINTR). If fd == -1, return -1 (errno from creat).
> 2. res = 0. If content is non-NULL, res =
> write_to_fd(fd, content, strlen(content)).
> 3. Save errno, close(fd), restore the saved errno.
> 4. Return res (0 on success, -1 on write failure). Sets errno on
> error; ENOSPC on a short write.

> [spec:bubblewrap:def:utils.create-pid-socketpair-fn]
> void create_pid_socketpair (int sockets[2])

> [spec:bubblewrap:sem:utils.create-pid-socketpair-fn]
> Creates a connected pair of Unix domain sockets suitable for passing
> credentials (pids) between processes, storing the two fds into the
> caller-provided sockets[2] array.
>
> 1. socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets). If
> it returns non-zero, die_with_error("Can't create intermediate pids
> socket").
> 2. Enable credential passing on the first socket: setsockopt(
> sockets[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)) with an
> int enable = 1. If it returns < 0, die_with_error("Can't set
> SO_PASSCRED").
>
> No return value; fatal (exit 1) on any failure.

> [spec:bubblewrap:def:utils.die-fn]
> void die (const char *format, ...)

> [spec:bubblewrap:sem:utils.die-fn]
> Fatal error reporter. Captures the variadic arguments, calls
> bwrap_logv(LOG_ERR, format, args, NULL) to print "bwrap: <formatted
> message>\n" to stderr (no strerror detail appended), cleans up the
> va_list, then calls exit(1). Marked noreturn.

> [spec:bubblewrap:def:utils.die-oom-fn]
> void die_oom (void)

> [spec:bubblewrap:sem:utils.die-oom-fn]
> Out-of-memory fatal handler. Writes the literal string "Out of
> memory\n" to stderr via fputs, then calls exit(1). Does not go
> through bwrap_logv (no "bwrap: " prefix). Marked noreturn.

> [spec:bubblewrap:def:utils.die-unless-label-valid-fn]
> void die_unless_label_valid (UNUSED const char *label)

> [spec:bubblewrap:sem:utils.die-unless-label-valid-fn]
> Validates a SELinux label, dying if it is invalid or if labeling is
> unsupported.
>
> When compiled with SELinux support (HAVE_SELINUX): if
> is_selinux_enabled() == 1, then call security_check_context(label);
> if that returns < 0, die_with_error("invalid label %s", label);
> otherwise return normally.
>
> If SELinux is not enabled at runtime, or the binary was built
> without SELinux support, fall through and call die("labeling not
> supported on this system"). The label parameter is UNUSED when built
> without SELinux.

> [spec:bubblewrap:def:utils.die-with-error-fn]
> void die_with_error (const char *format, ...)

> [spec:bubblewrap:sem:utils.die-with-error-fn]
> Fatal error reporter that appends the current errno's message.
> Immediately saves errsv = errno (before any other work can clobber
> it). Captures the variadic arguments and calls bwrap_logv(LOG_ERR,
> format, args, strerror(errsv)), which prints "bwrap: <formatted
> message>: <strerror text>\n" to stderr. Cleans up the va_list, then
> calls exit(1). Marked noreturn.

> [spec:bubblewrap:def:utils.die-with-mount-error-fn]
> void die_with_mount_error (const char *format, ...)

> [spec:bubblewrap:sem:utils.die-with-mount-error-fn]
> Like die_with_error but formats the errno using mount_strerror
> instead of plain strerror. Saves errsv = errno first, captures the
> variadic args, and calls bwrap_logv(LOG_ERR, format, args,
> mount_strerror(errsv)) — so an ENOSPC from mount(2) is rendered as
> the "Limit exceeded" hint rather than "No space left on device".
> Prints "bwrap: <message>: <mount_strerror text>\n" to stderr, cleans
> up the va_list, then exit(1). Marked noreturn.

> [spec:bubblewrap:def:utils.ensure-dir-fn]
> int ensure_dir (const char *path, mode_t mode)

> [spec:bubblewrap:sem:utils.ensure-dir-fn]
> Ensures a directory exists at path.
>
> 1. stat(path, &buf) (follows symlinks). If it succeeds (== 0): if the
> resolved target is not a directory (!S_ISDIR), set errno = ENOTDIR
> and return -1; otherwise the directory already exists, return 0.
> 2. If stat failed, call mkdir(path, mode). If mkdir == -1 and errno
> != EEXIST, return -1 (errno from mkdir). If mkdir succeeded, or
> failed with EEXIST (someone created it concurrently), return 0.
>
> The pre-stat check exists so that on read-only filesystems (e.g.
> NFS) an existing directory reports success instead of the mkdir
> failing with EROFS instead of EEXIST. Sets errno on error.

> [spec:bubblewrap:def:utils.ensure-file-fn]
> int ensure_file (const char *path, mode_t mode)

> [spec:bubblewrap:sem:utils.ensure-file-fn]
> Ensures a non-directory file (mount-point target) exists at path.
>
> 1. stat(path, &buf) (follows symlinks). If it succeeds and the target
> is neither a directory (!S_ISDIR) nor a symlink (!S_ISLNK) — i.e. it
> is an ordinary non-directory that already exists — return 0. (Note:
> S_ISLNK can only be seen here for a dangling symlink whose target
> does not exist.)
> 2. Otherwise attempt to create it: create_file(path, mode, NULL)
> (content NULL, so an empty file). If create_file returns non-zero
> (failure) AND errno != EEXIST, return -1. If it succeeded, or failed
> with EEXIST (already present), return 0.
>
> The pre-stat check avoids the create failing with EROFS instead of
> EEXIST on read-only filesystems. Creating over a dangling symlink
> creates the symlink's target. Sets errno on error.

> [spec:bubblewrap:def:utils.fdwalk-fn]
> int fdwalk (int proc_fd, int (*cb)(void *data, int fd), void *data)

> [spec:bubblewrap:sem:utils.fdwalk-fn]
> Enumerates open file descriptors of the current process and invokes
> the callback cb(data, fd) for each. proc_fd is an fd referring to a
> mounted /proc.
>
> 1. Open the fd directory: dfd = openat(proc_fd, "self/fd", O_DIRECTORY
> | O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY) wrapped in
> TEMP_FAILURE_RETRY. If it fails (dfd == -1), return res (0) — no
> enumeration possible.
> 2. Turn dfd into a DIR* via fdopendir(dfd). If that succeeds:
>    - Loop over readdir(d) entries. Skip any entry whose name starts
> with '.'. Parse the name as a base-10 long via strtol into l with
> errno reset to 0 beforehand; skip the entry if errno != 0, or the
> end pointer e is NULL, or *e is non-zero (non-numeric name).
>    - fd = (int) l; skip if (long) fd != l (out of int range). Skip if
> fd equals dirfd(d) (the directory handle itself).
>    - Call res = cb(data, fd); if res != 0, break out of the loop.
>    - After the loop, closedir(d) and return res.
> 3. If fdopendir failed, fall back: open_max = sysconf(_SC_OPEN_MAX),
> then for fd from 0 to open_max-1, call res = cb(data, fd), breaking
> if res != 0. Return res.
>
> Return value is 0 if every callback returned 0, otherwise the first
> non-zero value a callback returned (which stops iteration).

> [spec:bubblewrap:def:utils.fork-intermediate-child-fn]
> void fork_intermediate_child (void)

> [spec:bubblewrap:sem:utils.fork-intermediate-child-fn]
> Forks and continues only in the child, terminating the parent. Calls
> fork(). If it returns -1, die_with_error("Can't fork for --pidns").
> If the return value is non-zero (the parent), call exit(0) — the
> parent is no longer needed. If it is 0 (the child), return normally
> so the caller continues as the child.

> [spec:bubblewrap:def:utils.get-file-mode-fn]
> int get_file_mode (const char *pathname)

> [spec:bubblewrap:sem:utils.get-file-mode-fn]
> Returns the file-type bits of pathname. Calls stat(pathname, &buf)
> (follows symlinks). If stat != 0 (failure), return -1 (errno set by
> stat). Otherwise return buf.st_mode & S_IFMT — i.e. only the file
> type portion of the mode (e.g. S_IFDIR, S_IFREG, S_IFLNK), with the
> permission bits masked off. Sets errno on error.

> [spec:bubblewrap:def:utils.get-newroot-path-fn]
> char * get_newroot_path (const char *path)

> [spec:bubblewrap:sem:utils.get-newroot-path-fn]
> Returns a newly allocated string that is path rebased under
> "/newroot/". First advances past all leading '/' characters of path,
> then returns strconcat("/newroot/", path) — i.e. exactly one
> "/newroot/" prefix followed by the leading-slash-stripped path. The
> result is heap-allocated (xmalloc via strconcat, dies on OOM) and
> owned by the caller.

> [spec:bubblewrap:def:utils.get-oldroot-path-fn]
> char * get_oldroot_path (const char *path)

> [spec:bubblewrap:sem:utils.get-oldroot-path-fn]
> Returns a newly allocated string that is path rebased under
> "/oldroot/". Advances past all leading '/' characters of path, then
> returns strconcat("/oldroot/", path). The result has exactly one
> "/oldroot/" prefix. Heap-allocated (xmalloc via strconcat, dies on
> OOM), owned by the caller.

> [spec:bubblewrap:def:utils.has-path-prefix-fn]
> bool has_path_prefix (const char *str, const char *prefix)

> [spec:bubblewrap:sem:utils.has-path-prefix-fn]
> Tests whether str has prefix as a path prefix, matching whole path
> elements and treating runs of slashes as a single separator. Loops:
>
> 1. Advance str past any run of '/' characters; advance prefix past
> any run of '/' characters.
> 2. If prefix is now at end of string (*prefix == 0), return true —
> all prefix elements consumed.
> 3. Compare the current path element character by character: while
> *prefix is neither 0 nor '/', if *str != *prefix return false; else
> advance both.
> 4. After matching a prefix element, require that str is also at an
> element boundary: if *str is neither '/' nor 0, return false (the
> prefix element matched only a prefix of str's element, e.g. prefix
> "/a/prefix" against "/a/prefixfoo").
> 5. Repeat the loop.
>
> So "/a/prefix" matches "/a/prefix/foo/bar" but not "/a/prefixfoo/bar",
> and extra/leading slashes are ignored.

> [spec:bubblewrap:def:utils.has-prefix-fn]
> bool has_prefix (const char *str, const char *prefix)

> [spec:bubblewrap:sem:utils.has-prefix-fn]
> Plain (non-path-aware) string prefix test. Returns strncmp(str,
> prefix, strlen(prefix)) == 0 — true iff the first strlen(prefix)
> bytes of str equal prefix. No special handling of slashes or path
> elements.

> [spec:bubblewrap:def:utils.label-create-file-fn]
> int label_create_file (UNUSED const char *file_label)

> [spec:bubblewrap:sem:utils.label-create-file-fn]
> Sets the SELinux file-creation context so subsequently created files
> get file_label. When built with HAVE_SELINUX: if is_selinux_enabled()
> > 0 and file_label is non-NULL, return setfscreatecon(file_label)
> (its return: 0 on success, -1 with errno on failure). Otherwise (no
> SELinux support, SELinux not enabled, or file_label NULL) return 0
> (no-op success). file_label is UNUSED without SELinux support.

> [spec:bubblewrap:def:utils.label-exec-fn]
> int label_exec (UNUSED const char *exec_label)

> [spec:bubblewrap:sem:utils.label-exec-fn]
> Sets the SELinux exec context for the next execve so the new process
> runs under exec_label. When built with HAVE_SELINUX: if
> is_selinux_enabled() > 0 and exec_label is non-NULL, return
> setexeccon(exec_label) (0 on success, -1/errno on failure).
> Otherwise return 0 (no-op success). exec_label is UNUSED without
> SELinux support.

> [spec:bubblewrap:def:utils.label-mount-fn]
> char * label_mount (const char *opt, UNUSED const char *mount_label)

> [spec:bubblewrap:sem:utils.label-mount-fn]
> Builds the mount option string, optionally appending an SELinux
> context= clause.
>
> When built with HAVE_SELINUX and mount_label is non-NULL: if opt is
> non-NULL, return xasprintf("%s,context=\"%s\"", opt, mount_label);
> otherwise return xasprintf("context=\"%s\"", mount_label). (The
> context value is wrapped in literal double quotes.)
>
> Otherwise (no SELinux, or mount_label NULL): if opt is non-NULL
> return xstrdup(opt) (a fresh copy); if opt is NULL return NULL.
>
> Result, when non-NULL, is heap-allocated and owned by the caller
> (allocation dies on OOM).

> [spec:bubblewrap:def:utils.load-file-at-fn]
> char * load_file_at (int dfd, const char *path)

> [spec:bubblewrap:sem:utils.load-file-at-fn]
> Opens path relative to directory fd dfd and loads its full contents.
>
> 1. fd = openat(dfd, path, O_CLOEXEC | O_RDONLY) wrapped in
> TEMP_FAILURE_RETRY. If fd == -1, return NULL (errno from openat).
> 2. data = load_file_data(fd, NULL) — reads whole file into a
> heap buffer, NUL-terminated, size not requested.
> 3. Save errno, close(fd), restore the saved errno.
> 4. Return data (the buffer on success, or NULL with errno set on
> failure). Result is caller-owned. Always NUL-terminated on success.

> [spec:bubblewrap:def:utils.load-file-data-fn]
> char * load_file_data (int fd, size_t *size)

> [spec:bubblewrap:sem:utils.load-file-data-fn]
> Reads all remaining data from fd into a single growable heap buffer
> and returns it NUL-terminated.
>
> 1. Initialize data_read = 0, data_len = 4080, and allocate data =
> xmalloc(data_len) (dies on OOM). data is tracked with cleanup_free.
> 2. Loop:
>    a. If the buffer is full (data_len == data_read + 1, reserving one
> byte for the terminator): if data_len > SSIZE_MAX / 2, set errno =
> EFBIG and return NULL. Otherwise double data_len and reallocate via
> xrealloc.
>    b. Read: res = read(fd, data + data_read, data_len - data_read - 1),
> retrying while res < 0 && errno == EINTR.
>    c. If res < 0, return NULL (errno from read).
>    d. data_read += res.
>    e. Continue looping while res > 0; stop when read returns 0 (EOF).
> 3. Write the NUL terminator: data[data_read] = 0.
> 4. If size is non-NULL, store *size = (size_t) data_read (the byte
> count, excluding the terminator).
> 5. Return steal_pointer(&data) — hand ownership of the buffer to the
> caller and null out the local so cleanup_free does not free it.
> Result is always NUL-terminated. Sets errno on error (returns NULL).

> [spec:bubblewrap:def:utils.mkdir-with-parents-fn]
> int mkdir_with_parents (const char *pathname, mode_t mode, bool create_last)

> [spec:bubblewrap:sem:utils.mkdir-with-parents-fn]
> Creates pathname and all missing parent directories (like mkdir -p),
> each with the given mode.
>
> 1. If pathname is NULL or empty (""), set errno = EINVAL and return
> -1.
> 2. Duplicate it: fn = xstrdup(pathname) (cleanup_free). Set p = fn and
> skip leading '/' characters.
> 3. Iterate over path components using p as a cursor:
>    a. Advance p over the current component (while *p && *p != '/').
>    b. If p is now at end of string (!*p), set p = NULL (this is the
> last component); otherwise temporarily terminate the component by
> writing *p = '\0'.
>    c. If create_last is false and p == NULL (this is the final
> component), break without creating it.
>    d. Call ensure_dir(fn, mode) on the prefix built so far; if it
> returns non-zero, return -1 (errno from ensure_dir).
>    e. If p is non-NULL, restore the '/' (*p++ = '/') and skip any
> further consecutive '/' characters.
>    f. Continue while p is non-NULL.
> 4. Return 0 on success. Sets errno on error. So create_last controls
> whether the final path component itself is created or only its
> parents.

> [spec:bubblewrap:def:utils.mount-strerror-fn]
> const char * mount_strerror (int errsv)

> [spec:bubblewrap:sem:utils.mount-strerror-fn]
> strerror specialized for mount(2) failures. If errsv == ENOSPC,
> returns a fixed hint string: "Limit exceeded (ENOSPC). (Hint: Check
> that /proc/sys/fs/mount-max is sufficient, typically 100000)" —
> because mount(2) uses ENOSPC to mean a limit was exceeded rather than
> a disk-space problem. For any other errno, returns strerror(errsv).
> The returned pointer is a static/const string (or strerror's static
> buffer); the caller must not free it.

> [spec:bubblewrap:def:utils.path-equal-fn]
> bool path_equal (const char *path1, const char *path2)

> [spec:bubblewrap:sem:utils.path-equal-fn]
> Compares two paths for equality element by element, treating runs of
> slashes as a single separator. Loops:
>
> 1. Advance path1 past any run of '/'; advance path2 past any run of
> '/'.
> 2. If either is now at end of string (*path1 == 0 || *path2 == 0),
> return true iff both are at end (*path1 == 0 && *path2 == 0) — i.e.
> equal only if they ended together.
> 3. Compare the current element of path1 character by character: while
> *path1 is neither 0 nor '/', if *path1 != *path2 return false, else
> advance both.
> 4. After path1's element ends, require path2 to be at an element
> boundary too: if *path2 is neither '/' nor 0, return false.
> 5. Repeat.
>
> Leading, trailing, and repeated slashes are thus ignored (e.g.
> "/a//b" equals "/a/b/").

> [spec:bubblewrap:def:utils.pivot-root-fn]
> int pivot_root (const char * new_root, const char * put_old)

> [spec:bubblewrap:sem:utils.pivot-root-fn]
> Thin wrapper for the pivot_root(2) syscall (glibc has no wrapper). If
> __NR_pivot_root is defined at compile time, returns
> syscall(__NR_pivot_root, new_root, put_old). Otherwise sets errno =
> ENOSYS and returns -1. Return/errno semantics match the raw syscall.

> [spec:bubblewrap:def:utils.raw-clone-fn]
> int raw_clone (unsigned long flags, void *child_stack)

> [spec:bubblewrap:sem:utils.raw-clone-fn]
> Thin wrapper for the clone(2) syscall that bypasses glibc's clone
> wrapper (so no child function / no glibc bookkeeping). On s390
> (__s390__) and CRIS (__CRIS__), where the first two clone arguments
> are swapped, returns (int) syscall(__NR_clone, child_stack, flags).
> On all other architectures returns (int) syscall(__NR_clone, flags,
> child_stack). Return value is the clone syscall's: the child pid in
> the parent, 0 in the child, or -1 with errno on failure. Passing
> child_stack = NULL makes the child share the caller's stack (used for
> a fork-like clone).

> [spec:bubblewrap:def:utils.read-pid-from-socket-fn]
> int read_pid_from_socket (int sockfd)

> [spec:bubblewrap:sem:utils.read-pid-from-socket-fn]
> Receives a pid sent as a SCM_CREDENTIALS ancillary message on sockfd
> (as produced by send_pid_on_socket) and returns it, already
> translated by the kernel into the receiver's pid namespace.
>
> 1. Set up a msghdr with a 1-byte iovec (recv_buf) and a control
> buffer of size CMSG_SPACE(sizeof(struct ucred)), aligned to struct
> cmsghdr.
> 2. recvmsg(sockfd, &msg, 0) wrapped in TEMP_FAILURE_RETRY. If it
> returns < 0, die_with_error("Can't read pid from socket").
> 3. If msg.msg_controllen <= 0, die("Unexpected short read from pid
> socket").
> 4. Iterate the control messages (CMSG_FIRSTHDR / CMSG_NXTHDR). For
> each, compute payload_len = cmsg->cmsg_len - CMSG_LEN(0). If
> cmsg_level == SOL_SOCKET, cmsg_type == SCM_CREDENTIALS, and
> payload_len == sizeof(struct ucred), memcpy the struct ucred out of
> CMSG_DATA and return cred.pid.
> 5. If no matching credential cmsg is found, die("No pid returned on
> socket").
>
> Fatal (exit 1) on any error; otherwise returns the received pid.

> [spec:bubblewrap:def:utils.readlink-malloc-fn]
> char * readlink_malloc (const char *pathname)

> [spec:bubblewrap:sem:utils.readlink-malloc-fn]
> Reads the target of the symlink at pathname into a freshly allocated,
> NUL-terminated string, growing the buffer until the whole target
> fits.
>
> 1. size = 50; value = NULL (cleanup_free).
> 2. Loop:
>    a. If size > SIZE_MAX / 2, die("Symbolic link target pathname too
> long").
>    b. Double size (size *= 2), then value = xrealloc(value, size)
> (dies on OOM).
>    c. n = readlink(pathname, value, size - 1). If n < 0, return NULL
> (errno from readlink).
>    d. Continue looping while size - 2 < (size_t) n, i.e. while the
> buffer may have been too small to hold the full target (readlink
> truncates without indicating truncation). Note the first iteration
> uses size = 100 for the readlink.
> 3. NUL-terminate: value[n] = 0.
> 4. Return steal_pointer(&value) — hand the buffer to the caller and
> null out the local so cleanup_free does not free it.
> Result is caller-owned, always NUL-terminated. Sets errno (returns
> NULL) on readlink error.

> [spec:bubblewrap:def:utils.send-pid-on-socket-fn]
> void send_pid_on_socket (int sockfd)

> [spec:bubblewrap:sem:utils.send-pid-on-socket-fn]
> Sends the current process's pid/uid/gid as a SCM_CREDENTIALS
> ancillary message over sockfd, so a receiver (read_pid_from_socket)
> gets the values already translated across namespaces by the kernel.
>
> 1. Build a msghdr with a 1-byte iovec (a single zero byte payload)
> and a control buffer of size CMSG_SPACE(sizeof(struct ucred)) aligned
> to struct cmsghdr.
> 2. Take the first cmsg header (CMSG_FIRSTHDR) and set cmsg_level =
> SOL_SOCKET, cmsg_type = SCM_CREDENTIALS, cmsg_len =
> CMSG_LEN(sizeof(struct ucred)).
> 3. Fill a struct ucred with cred.pid = getpid(), cred.uid =
> geteuid(), cred.gid = getegid(), and memcpy it into CMSG_DATA(cmsg).
> 4. sendmsg(sockfd, &msg, 0) wrapped in TEMP_FAILURE_RETRY. If it
> returns < 0, die_with_error("Can't send pid").
>
> No return value; fatal (exit 1) on failure.

> [spec:bubblewrap:def:utils.steal-pointer-fn]
> static inline void * steal_pointer (void *pp)

> [spec:bubblewrap:sem:utils.steal-pointer-fn]
> Ownership-transfer helper. Treats pp as a pointer-to-pointer (void
> **ptr = pp). Reads ref = *ptr, sets *ptr = NULL, and returns ref. In
> effect it takes the pointer out of the referenced variable (leaving
> it NULL, so any cleanup_free attribute on that variable becomes a
> no-op) and returns the stolen value. A companion type-safety macro
> `steal_pointer(pp)` wraps the call as `(0 ? (*(pp)) : (steal_pointer)
> (pp))` to enforce that pp is a pointer-to-pointer of the right type at
> compile time while still evaluating to the function call.

> [spec:bubblewrap:def:utils.strappend-escape-for-mount-options-fn]
> void strappend_escape_for_mount_options (StringBuilder *dest, const char *src)

> [spec:bubblewrap:sem:utils.strappend-escape-for-mount-options-fn]
> Appends src to the StringBuilder dest, backslash-escaping characters
> that are special in mount option strings, and growing dest as needed.
> Maintains a boolean `unescaped` (initially true) tracking whether the
> previous emitted character was not itself an inserted escape.
>
> Loop for each position:
> 1. If dest->offset == dest->size (buffer full), grow: dest->size =
> MAX(64, xmul(dest->size, 2)) and dest->str = xrealloc(...). (From
> size 0 this yields 64.)
> 2. Examine *src:
>    - '\0': write dest->str[dest->offset] = '\0' (without advancing
> offset past it) and return. The terminator is written but offset is
> left pointing at it.
>    - '\\', ',' or ':': if `unescaped` is true, emit a backslash
> (dest->str[dest->offset++] = '\\'), set unescaped = false, and
> `continue` WITHOUT advancing src — so the same special character is
> reprocessed on the next iteration and now falls through to default
> and is emitted literally. If `unescaped` was already false, fall
> through to default.
>    - default (any other char, or a special char whose escape was just
> emitted): write dest->str[dest->offset++] = *src and set unescaped =
> true.
> 3. Advance src (src++), except on the `continue` path above.
>
> Net effect: each of '\', ',' and ':' in src is written preceded by a
> single backslash; all other characters are copied verbatim.

> [spec:bubblewrap:def:utils.strappend-fn]
> void strappend (StringBuilder *dest, const char *src)

> [spec:bubblewrap:sem:utils.strappend-fn]
> Appends the NUL-terminated string src to the StringBuilder dest.
>
> 1. len = strlen(src). new_offset = xadd(dest->offset, len) (overflow-
> checked add; dies on OOM if it would overflow).
> 2. If new_offset >= dest->size (not enough room including the space
> for a terminator), grow: dest->size = xmul(xadd(new_offset, 1), 2)
> — that is (new_offset + 1) * 2, overflow-checked — and dest->str =
> xrealloc(dest->str, dest->size).
> 3. Copy: strncpy(dest->str + dest->offset, src, len + 1), which
> writes src plus its NUL terminator, preserving the invariant that
> dest->str stays NUL-terminated.
> 4. Set dest->offset = new_offset (positioned at the NUL byte, ready
> for the next append). No return value; only aborts via the xadd/xmul/
> xrealloc OOM paths.

> [spec:bubblewrap:def:utils.strappendf-fn]
> __attribute__((format (printf, 2, 3))) void strappendf (StringBuilder *dest, const char *fmt, ...)

> [spec:bubblewrap:sem:utils.strappendf-fn]
> printf-style append into the StringBuilder dest.
>
> 1. First attempt: len = vsnprintf(dest->str + dest->offset, dest->size
> - dest->offset, fmt, args) — writes into the remaining space and
> returns the number of characters that would have been written
> (excluding the terminator). If len < 0, die_with_error("vsnprintf").
> 2. new_offset = xadd(dest->offset, len) (overflow-checked).
> 3. If new_offset >= dest->size (the formatted text did not fit),
> grow: dest->size = xmul(xadd(new_offset, 1), 2) i.e. (new_offset+1)*2,
> and dest->str = xrealloc(...). Then re-run vsnprintf into the enlarged
> buffer (restarting the va_list), again dying on a negative return.
> 4. Set dest->offset = new_offset. The buffer is left NUL-terminated by
> vsnprintf. No return value; aborts via die_with_error or the xadd/
> xmul/xrealloc OOM paths.

> [spec:bubblewrap:def:utils.strconcat-fn]
> char * strconcat (const char *s1, const char *s2)

> [spec:bubblewrap:sem:utils.strconcat-fn]
> Concatenates two optional strings into a freshly allocated string.
> Computes len as the sum of strlen(s1) (if s1 non-NULL) and
> strlen(s2) (if s2 non-NULL). Allocates res = xmalloc(len + 1) (dies
> on OOM). Initializes res to the empty string (*res = 0), then strcat
> appends s1 (if non-NULL) and then s2 (if non-NULL). Returns res,
> caller-owned and NUL-terminated. A NULL argument contributes nothing;
> with both NULL the result is an empty string.

> [spec:bubblewrap:def:utils.strconcat3-fn]
> char * strconcat3 (const char *s1, const char *s2, const char *s3)

> [spec:bubblewrap:sem:utils.strconcat3-fn]
> Like strconcat but for three optional strings. len = sum of
> strlen of each non-NULL argument among s1, s2, s3. res = xmalloc(len
> + 1) (dies on OOM), initialized to empty (*res = 0), then strcat
> appends s1, s2, s3 in order, skipping any that are NULL. Returns res,
> caller-owned and NUL-terminated.

> [spec:bubblewrap:def:utils.strfreev-fn]
> void strfreev (char **str_array)

> [spec:bubblewrap:sem:utils.strfreev-fn]
> Frees a NULL-terminated array of strings and the array itself. If
> str_array is NULL, does nothing. Otherwise iterates i from 0 while
> str_array[i] != NULL, calling free(str_array[i]) on each element,
> then frees the array pointer str_array itself.

> [spec:bubblewrap:def:utils.string-builder]
> struct _StringBuilder {
>   char * str;
>   size_t size;
>   size_t offset;
> }

> [spec:bubblewrap:def:utils.write-file-at-fn]
> int write_file_at (int dfd, const char *path, const char *content)

> [spec:bubblewrap:sem:utils.write-file-at-fn]
> Opens an existing file at path relative to directory fd dfd and
> overwrites/writes content into it.
>
> 1. fd = openat(dfd, path, O_RDWR | O_CLOEXEC, 0) wrapped in
> TEMP_FAILURE_RETRY. (Opens read-write; does NOT create — no O_CREAT.)
> If fd == -1, return -1 (errno from openat).
> 2. res = 0. If content is non-NULL, res = write_to_fd(fd, content,
> strlen(content)).
> 3. Save errno, close(fd), restore the saved errno.
> 4. Return res (0 on success, -1 on write failure). Sets errno on
> error; ENOSPC on a short write.

> [spec:bubblewrap:def:utils.write-to-fd-fn]
> int write_to_fd (int fd, const char *content, ssize_t len)

> [spec:bubblewrap:sem:utils.write-to-fd-fn]
> Writes exactly len bytes of content to fd, handling partial writes
> and EINTR. Loop while len > 0:
>
> 1. res = write(fd, content, len).
> 2. If res < 0 and errno == EINTR, retry (continue).
> 3. If res <= 0: if res == 0 (an unexpected short/zero write), set
> errno = ENOSPC; then return -1.
> 4. Otherwise advance: len -= res, content += res, and loop.
>
> Returns 0 once all bytes are written. Sets errno on error; a zero-
> length write is reported as ENOSPC.

> [spec:bubblewrap:def:utils.xadd-fn]
> static size_t xadd (size_t a, size_t b)

> [spec:bubblewrap:sem:utils.xadd-fn]
> Overflow-checked size_t addition. Returns a + b when it does not
> overflow; if the sum would overflow SIZE_MAX, calls die_oom() (prints
> "Out of memory" and exit(1)). On GCC >= 5 it uses
> __builtin_add_overflow(a, b, &result), dying if that reports
> overflow, else returning result. Otherwise it checks a > SIZE_MAX - b
> (die_oom if so) and returns a + b.

> [spec:bubblewrap:def:utils.xasprintf-fn]
> char * xasprintf (const char *format, ...)

> [spec:bubblewrap:sem:utils.xasprintf-fn]
> printf-style allocate-and-format helper. Initializes buffer = NULL,
> captures the variadic args, and calls vasprintf(&buffer, format,
> args) which allocates a buffer of the right size and formats into it.
> If vasprintf returns -1 (allocation failure), calls die_oom().
> Otherwise returns buffer (caller-owned, NUL-terminated). Always
> returns a valid non-NULL pointer (it dies rather than returning on
> failure).

> [spec:bubblewrap:def:utils.xcalloc-fn]
> void * xcalloc (size_t nmemb, size_t size)

> [spec:bubblewrap:sem:utils.xcalloc-fn]
> Aborting wrapper around calloc. Calls res = calloc(nmemb, size)
> (allocates and zeroes nmemb*size bytes). If res == NULL, calls
> die_oom() (exit 1). Otherwise returns res. Never returns NULL.

> [spec:bubblewrap:def:utils.xclearenv-fn]
> void xclearenv (void)

> [spec:bubblewrap:sem:utils.xclearenv-fn]
> Clears the entire process environment. Calls clearenv(); if it
> returns non-zero (failure), calls die_with_error("clearenv failed")
> (appends strerror(errno) and exits 1). Otherwise returns normally.

> [spec:bubblewrap:def:utils.xmalloc-fn]
> void * xmalloc (size_t size)

> [spec:bubblewrap:sem:utils.xmalloc-fn]
> Aborting wrapper around malloc. Calls res = malloc(size). If res ==
> NULL, calls die_oom() (prints "Out of memory", exit 1). Otherwise
> returns res. Never returns NULL. (Memory is uninitialized.)

> [spec:bubblewrap:def:utils.xmul-fn]
> static size_t xmul (size_t a, size_t b)

> [spec:bubblewrap:sem:utils.xmul-fn]
> Overflow-checked size_t multiplication. Returns a * b when it does
> not overflow; otherwise calls die_oom() (exit 1). On GCC >= 5 uses
> __builtin_mul_overflow(a, b, &result), dying on overflow else
> returning result. Otherwise checks: if b != 0 and a > SIZE_MAX / b,
> die_oom(); else returns a * b (a product with b == 0 is 0 and never
> overflows).

> [spec:bubblewrap:def:utils.xrealloc-fn]
> void * xrealloc (void *ptr, size_t size)

> [spec:bubblewrap:sem:utils.xrealloc-fn]
> Aborting wrapper around realloc. asserts size != 0 (a zero size is a
> programming error here). Calls res = realloc(ptr, size). If res ==
> NULL, calls die_oom() (exit 1). Otherwise returns res. Never returns
> NULL. Passing ptr == NULL behaves like malloc(size).

> [spec:bubblewrap:def:utils.xsetenv-fn]
> void xsetenv (const char *name, const char *value, int overwrite)

> [spec:bubblewrap:sem:utils.xsetenv-fn]
> Aborting wrapper around setenv. Calls setenv(name, value, overwrite);
> if it returns non-zero (failure), calls die("setenv failed") (exit 1,
> no strerror detail). Otherwise returns normally. overwrite has the
> standard setenv meaning: 0 leaves an existing variable unchanged.

> [spec:bubblewrap:def:utils.xstrdup-fn]
> char * xstrdup (const char *str)

> [spec:bubblewrap:sem:utils.xstrdup-fn]
> Aborting wrapper around strdup. asserts str != NULL. Calls res =
> strdup(str) (allocates a copy of the string). If res == NULL, calls
> die_oom() (exit 1). Otherwise returns res, caller-owned and NUL-
> terminated. Never returns NULL.

> [spec:bubblewrap:def:utils.xunsetenv-fn]
> void xunsetenv (const char *name)

> [spec:bubblewrap:sem:utils.xunsetenv-fn]
> Aborting wrapper around unsetenv. Calls unsetenv(name); if it returns
> non-zero (failure), calls die("unsetenv failed") (exit 1, no strerror
> detail). Otherwise returns normally.
