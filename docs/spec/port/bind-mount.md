# bind-mount.c, bind-mount.h

> [spec:bubblewrap:def:bind-mount.bind-mount-fn]
> bind_mount_result bind_mount (int proc_fd, const char *src, const char *dest, bind_option_t options, char **failing_path)

> [spec:bubblewrap:sem:bind-mount.bind-mount-fn]
> Bind-mounts `src` onto `dest` (or, when `src` is NULL, re-flags an
> already-mounted `dest`), then fixes up mount flags so the result matches
> the requested `options`. Returns a `bind_mount_result` code; on the error
> paths noted below it also writes an owned path string through
> `failing_path` when that pointer is non-NULL. `proc_fd` is a directory fd
> for `/proc` used to read the mount table.
>
> Decode the option bits: `readonly = (options & BIND_READONLY) != 0`,
> `devices = (options & BIND_DEVICES) != 0`,
> `recursive = (options & BIND_RECURSIVE) != 0`.
>
> Step 1 — initial bind. If `src` is non-NULL, call
> `mount(src, dest, NULL, MS_SILENT | MS_BIND | (recursive ? MS_REC : 0), NULL)`.
> If it returns non-zero, return `BIND_MOUNT_ERROR_MOUNT`. If `src` is NULL,
> skip this (the caller has already created the mount and only wants its
> flags corrected).
>
> Step 2 — resolve dest. `resolved_dest = realpath(dest, NULL)` (owned).
> If NULL, return `BIND_MOUNT_ERROR_REALPATH_DEST`. The mount syscall
> resolves symlinks in the destination, so the mount table must be searched
> under the resolved path.
>
> Step 3 — reopen dest. `dest_fd = open(resolved_dest, O_PATH | O_CLOEXEC)`
> (retrying on EINTR, i.e. TEMP_FAILURE_RETRY). If it fails (< 0), set
> `*failing_path = resolved_dest` (transfer ownership) when `failing_path`
> is non-NULL and return `BIND_MOUNT_ERROR_REOPEN_DEST`.
>
> Step 4 — obtain the kernel's case combination of the path. Build
> `dest_proc = "/proc/self/fd/<dest_fd>"`, then
> `oldroot_dest_proc = get_oldroot_path(dest_proc)`, then
> `kernel_case_combination = readlink_malloc(oldroot_dest_proc)`. If the
> readlink fails (NULL), set `*failing_path = resolved_dest` (when non-NULL)
> and return `BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD`. This readlink value,
> not `resolved_dest`, is used to match mountinfo entries, because on
> case-insensitive filesystems mountinfo may store a different case
> combination than requested.
>
> Step 5 — parse the mount table for the destination subtree.
> `mount_tab = parse_mountinfo(proc_fd, kernel_case_combination)`. If
> `mount_tab[0].mountpoint == NULL` (destination not found in the table),
> set `*failing_path = kernel_case_combination` (when non-NULL), set
> `errno = EINVAL`, and return `BIND_MOUNT_ERROR_FIND_DEST_MOUNT`.
> Otherwise `mount_tab[0]` is the destination mount itself (assert its
> mountpoint path-equals `kernel_case_combination`).
>
> Step 6 — remount the destination with corrected flags.
> `current_flags = mount_tab[0].options`;
> `new_flags = current_flags | (devices ? 0 : MS_NODEV) | MS_NOSUID | (readonly ? MS_RDONLY : 0)`.
> If `new_flags != current_flags`, call
> `mount("none", resolved_dest, NULL, MS_SILENT | MS_BIND | MS_REMOUNT | new_flags, NULL)`;
> if it fails, set `*failing_path = resolved_dest` (when non-NULL) and
> return `BIND_MOUNT_ERROR_REMOUNT_DEST`. (A plain bind mount does not carry
> flags, so a follow-up remount is required to apply MS_NODEV/MS_NOSUID/etc.)
>
> Step 7 — recursively fix submounts. Only if `recursive`: for each
> subsequent entry `i` from 1 upward while `mount_tab[i].mountpoint != NULL`:
> compute `current_flags = mount_tab[i].options` and `new_flags` by the same
> formula, and if they differ call
> `mount("none", mount_tab[i].mountpoint, NULL, MS_SILENT | MS_BIND | MS_REMOUNT | new_flags, NULL)`.
> On failure: if `errno == EACCES`, silently ignore it (an inaccessible
> submount cannot be remounted, but the user cannot access it either). For
> any other errno, if `options & BIND_FAIL_OPEN` is set, emit
> `warn("Can't remount %s submount (%s), ignoring error", mountpoint, strerror(errno))`
> and continue to the next entry; otherwise set
> `*failing_path = xstrdup(mount_tab[i].mountpoint)` (when non-NULL) and
> return `BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT`. This does not affect mounts
> later propagated into the namespace.
>
> If all steps succeed, return `BIND_MOUNT_SUCCESS`.

> [spec:bubblewrap:def:bind-mount.bind-mount-result]
> typedef enum

> [spec:bubblewrap:def:bind-mount.bind-mount-result-to-string-fn]
> static char * bind_mount_result_to_string (bind_mount_result res, const char *failing_path, bool *want_errno_p)

> [spec:bubblewrap:sem:bind-mount.bind-mount-result-to-string-fn]
> Returns a newly-allocated (owned) human-readable string describing a
> `bind_mount_result` code, analogous to `strerror`. It also reports, via
> the optional out-parameter `want_errno_p`, whether appending
> `strerror(errno)` to the message would be meaningful.
>
> Initialize a local `want_errno = true`. Switch on `res`:
> - `BIND_MOUNT_ERROR_MOUNT` → "Unable to mount source on destination".
> - `BIND_MOUNT_ERROR_REALPATH_DEST` → "realpath(destination)".
> - `BIND_MOUNT_ERROR_REOPEN_DEST` → `open("<failing_path>", O_PATH)`
>   (the literal string with `failing_path` substituted).
> - `BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD` →
>   `readlink(/proc/self/fd/N) for "<failing_path>"`.
> - `BIND_MOUNT_ERROR_FIND_DEST_MOUNT` →
>   `Unable to find "<failing_path>" in mount table`, and set
>   `want_errno = false` (no useful errno for this case).
> - `BIND_MOUNT_ERROR_REMOUNT_DEST` →
>   `Unable to remount destination "<failing_path>" with correct flags`.
> - `BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT` →
>   `Unable to apply mount flags: remount "<failing_path>"`.
> - `BIND_MOUNT_SUCCESS` → "Success".
> - default (any other value) → "(unknown/invalid bind_mount_result)".
>
> Strings without a `<failing_path>` placeholder are produced by a plain
> string duplication; the others by formatted allocation. If `want_errno_p`
> is non-NULL, store `want_errno` into `*want_errno_p`. Return the string.

> [spec:bubblewrap:def:bind-mount.bind-option-t]
> typedef enum

> [spec:bubblewrap:def:bind-mount.cleanup-mount-tabp-fn]
> static inline void cleanup_mount_tabp (void *p)

> [spec:bubblewrap:sem:bind-mount.cleanup-mount-tabp-fn]
> Scope-exit cleanup handler used by the `cleanup_mount_tab`
> `__attribute__((cleanup(...)))` attribute. It receives `p`, a pointer to
> a `MountTab` variable (treated as `void **`). It dereferences it and, if
> the stored pointer is non-NULL, calls `mount_tab_free` on that `MountTab`.
> A NULL stored pointer is left untouched. In Rust this corresponds to the
> ordinary `Drop`/ownership behavior of the owning type and needs no
> explicit analogue.

> [spec:bubblewrap:def:bind-mount.collect-mounts-fn]
> static MountInfo * collect_mounts (MountInfo *info, MountInfoLine *line)

> [spec:bubblewrap:sem:bind-mount.collect-mounts-fn]
> Recursively flattens the `MountInfoLine` tree rooted at `line` into the
> output `MountInfo` array pointed at by `info`, writing entries in
> pre-order (self before children), and returns the pointer just past the
> last entry written.
>
> If `line->covered` is false, populate the current slot:
> `info->mountpoint = xstrdup(line->mountpoint)` (owned copy) and
> `info->options = decode_mountoptions(line->options)`, then advance `info`
> by one. If `line->covered` is true, write nothing for this node.
>
> Then iterate the children via the `first_child` / `next_sibling` linked
> list, calling `collect_mounts(info, child)` for each and updating `info`
> to its returned value. Return the final `info`. The caller sizes the
> array from `count_mounts` so the number written equals that count.

> [spec:bubblewrap:def:bind-mount.count-lines-fn]
> static unsigned int count_lines (const char *data)

> [spec:bubblewrap:sem:bind-mount.count-lines-fn]
> Counts the number of text lines in the NUL-terminated string `data`.
> Walk a pointer `p` from `data` until the NUL terminator, incrementing a
> counter for every `'\n'` seen. After the loop, if the buffer was
> non-empty (`p > data`) and the final character (the one before NUL) is
> not `'\n'`, add 1 to account for a missing trailing newline. Return the
> count. An empty string yields 0.

> [spec:bubblewrap:def:bind-mount.count-mounts-fn]
> static int count_mounts (MountInfoLine *line)

> [spec:bubblewrap:sem:bind-mount.count-mounts-fn]
> Recursively counts the number of non-covered nodes in the
> `MountInfoLine` tree rooted at `line`. Start `res = 0`; if
> `line->covered` is false, add 1. Then walk the children through the
> `first_child` / `next_sibling` linked list, adding `count_mounts(child)`
> for each child. Return `res`. This is the exact count of entries
> `collect_mounts` will emit for the same tree.

> [spec:bubblewrap:def:bind-mount.decode-mountoptions-fn]
> static unsigned long decode_mountoptions (const char *options)

> [spec:bubblewrap:sem:bind-mount.decode-mountoptions-fn]
> Parses a comma-separated mount-options string (as found in the VFS
> options field of a mountinfo line) into an `unsigned long` bitmask of
> `MS_*` flags. Uses a fixed name→flag table, in this order:
> "rw"→0, "ro"→MS_RDONLY, "nosuid"→MS_NOSUID, "nodev"→MS_NODEV,
> "noexec"→MS_NOEXEC, "noatime"→MS_NOATIME, "nodiratime"→MS_NODIRATIME,
> "relatime"→MS_RELATIME (terminated by a NULL name sentinel).
>
> Start with `flags = 0`. Tokenize `options` on commas: for each token,
> find its end at the next `','` (or end of string via `strlen`). Scan the
> table in order and, for the first entry whose name exactly equals the
> token (compared with `match_token` over the `[token, end_token)` range),
> OR that entry's flag into `flags` and stop scanning this token. Tokens
> matching no table entry contribute nothing. If the token ended at a comma
> (i.e. `*end_token != 0`), advance to the character after it and continue;
> otherwise stop. Return the accumulated `flags`.

> [spec:bubblewrap:def:bind-mount.die-with-bind-result-fn]
> void die_with_bind_result (bind_mount_result res, int saved_errno, const char *failing_path, const char *format, ...)

> [spec:bubblewrap:sem:bind-mount.die-with-bind-result-fn]
> Prints a formatted error message describing a failed `bind_mount`
> operation to stderr and then terminates the process with `exit(1)`
> (marked noreturn). `format`/`...` are a printf-style prefix message;
> `res` is the result code; `saved_errno` is the errno captured at the
> failure site; `failing_path` is the offending path (may be NULL).
>
> Steps, all writing to stderr:
> - If the global `bwrap_level_prefix` is set, print `"<%d>"` with `LOG_ERR`
>   (a syslog-style priority prefix).
> - Print the literal `"bwrap: "`.
> - Print the caller's message: `vfprintf(stderr, format, args)` with the
>   variadic arguments.
> - Obtain `message = bind_mount_result_to_string(res, failing_path, &want_errno)`
>   and print `": <message>"`. This `message` allocation is intentionally
>   leaked (the process is exiting).
> - If `want_errno` came back true, append `": <errno text>"`: for
>   `BIND_MOUNT_ERROR_MOUNT`, `BIND_MOUNT_ERROR_REMOUNT_DEST`, and
>   `BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT` use `mount_strerror(saved_errno)`
>   (mount-specific errno rendering); for all other result codes (including
>   SUCCESS/default) use `strerror(saved_errno)`.
> - Print a trailing newline, then `exit(1)`.

> [spec:bubblewrap:def:bind-mount.match-token-fn]
> static bool match_token (const char *token, const char *token_end, const char *str)

> [spec:bubblewrap:sem:bind-mount.match-token-fn]
> Returns true iff the NUL-terminated string `str` exactly equals the
> character range `[token, token_end)`. Walk both pointers in lockstep
> while `token != token_end` and `*token == *str`, advancing each. If the
> loop stops because `token == token_end` (the whole token range matched),
> return `*str == 0` (true only when `str` has no extra trailing
> characters). Otherwise (a character differed before reaching
> `token_end`), return false.

> [spec:bubblewrap:def:bind-mount.mount-info]
> struct MountInfo {
>   char *mountpoint;
>   unsigned long options;
> }

> [spec:bubblewrap:def:bind-mount.mount-info-line]
> struct MountInfoLine {
>   const char *mountpoint;
>   const char *options;
>   bool covered;
>   int id;
>   int parent_id;
>   MountInfoLine *first_child;
>   MountInfoLine *next_sibling;
> }

> [spec:bubblewrap:def:bind-mount.mount-tab]
> typedef MountInfo *MountTab

> [spec:bubblewrap:def:bind-mount.mount-tab-free-fn]
> static void mount_tab_free (MountTab tab)

> [spec:bubblewrap:sem:bind-mount.mount-tab-free-fn]
> Frees a `MountTab` (a heap array of `MountInfo` terminated by a sentinel
> entry whose `mountpoint` is NULL). Iterate from index 0 while
> `tab[i].mountpoint != NULL`, calling `free` on each `mountpoint` string
> (which `collect_mounts` allocated via `xstrdup`). Then `free` the array
> `tab` itself. In Rust this is the owning collection's normal drop.

> [spec:bubblewrap:def:bind-mount.parse-mountinfo-fn]
> static MountTab parse_mountinfo (int proc_fd, const char *root_mount)

> [spec:bubblewrap:sem:bind-mount.parse-mountinfo-fn]
> Reads `/proc/self/mountinfo` and returns a `MountTab`: a heap array of
> `MountInfo` (mountpoint + decoded flags), in pre-order, for the mount
> subtree rooted at `root_mount`, with a NULL-mountpoint sentinel appended.
> All intermediate buffers are owned/temporary and freed on return.
>
> Step 1 — load. `mountinfo = load_file_at(proc_fd, "self/mountinfo")`;
> if NULL, `die_with_error("Can't open /proc/self/mountinfo")`.
>
> Step 2 — allocate line array. `n_lines = count_lines(mountinfo)`;
> allocate `lines = xcalloc(n_lines, sizeof(MountInfoLine))` (zeroed).
>
> Step 3 — parse each line into `lines[i]`. Iterate the buffer splitting on
> `'\n'`: for each line, replace the newline with NUL (last line may have
> none) and remember the next line's start. Parse the fixed prefix with
> `sscanf(line, "%d %d %u:%u %n", &id, &parent_id, &maj, &min, &consumed)`;
> if it does not return 4, `die("Can't parse mountinfo line")`. Store `id`
> and `parent_id` into `lines[i]`; `maj`/`min` are discarded. Advance
> `rest = line + consumed`. Then, using `skip_token`:
>   - skip one token (the mount root field), consuming the trailing space;
>   - the mount point token starts here; skip it (no whitespace eating),
>     recording `mountpoint_end`, then step one past the following space;
>   - the VFS options token starts here; skip it, recording `options_end`.
> NUL-terminate at `mountpoint_end` and set
> `lines[i].mountpoint = unescape_inline(mountpoint)` (decodes octal
> escapes in place). NUL-terminate at `options_end` and set
> `lines[i].options = options`. Track `max_id` as the running maximum of
> all `id` and `parent_id`. If `path_equal(lines[i].mountpoint, root_mount)`,
> record `root = i`. Increment `i` and continue. (`root` starts at -1;
> assert `i == n_lines` at the end.)
>
> Step 4 — handle root not found. If `root == -1` (the requested
> `root_mount` never appeared), allocate a single zeroed entry
> `xcalloc(1, sizeof(MountInfo))` and return it (an empty table whose only
> element is the NULL sentinel).
>
> Step 5 — index by id. Allocate `by_id = xcalloc(max_id + 1, ...)` and set
> `by_id[lines[i].id] = &lines[i]` for every line.
>
> Step 6 — build the tree of mounts under `root_mount`, dropping entries
> that are covered (shadowed) by another. For each line `this`:
>   - Skip it (continue) unless `has_path_prefix(this->mountpoint, root_mount)`
>     (i.e. it must be at or below the root).
>   - Look up `parent = by_id[this->parent_id]`; if NULL, skip.
>   - If `parent->mountpoint` string-equals `this->mountpoint`, the parent
>     is mounted-over: set `parent->covered = true`.
>   - Insert `this` into `parent`'s child list while resolving overlaps.
>     Initialize `to_sibling = &parent->first_child`,
>     `sibling = parent->first_child`, `covered = false`. Walk the sibling
>     list: if `has_path_prefix(this->mountpoint, sibling->mountpoint)`
>     (this is under an existing sibling), set `covered = true` and break;
>     else if `has_path_prefix(sibling->mountpoint, this->mountpoint)` (the
>     sibling is under this), unlink that sibling by `*to_sibling =
>     sibling->next_sibling` (do not advance `to_sibling`); otherwise
>     advance `to_sibling = &sibling->next_sibling`. In all non-break cases
>     advance `sibling = sibling->next_sibling`.
>   - After the walk, if `covered` is true, skip (continue) without
>     inserting; otherwise append via `*to_sibling = this`.
>
> Step 7 — flatten. `n_mounts = count_mounts(&lines[root])`; allocate
> `mount_tab = xcalloc(n_mounts + 1, sizeof(MountInfo))` (extra slot is the
> zeroed NULL sentinel). `end_tab = collect_mounts(&mount_tab[0], &lines[root])`;
> assert `end_tab == &mount_tab[n_mounts]`. Return `mount_tab`
> (ownership transferred; index 0 is the `root_mount` entry).

> [spec:bubblewrap:def:bind-mount.skip-token-fn]
> static char * skip_token (char *line, bool eat_whitespace)

> [spec:bubblewrap:sem:bind-mount.skip-token-fn]
> Advances past one whitespace-delimited token in `line` and returns the
> new pointer. Increment `line` while the current character is neither a
> space `' '` nor a newline `'\n'` (so it stops at the first space or
> newline delimiter). Then, if `eat_whitespace` is true and the stopping
> character is a space, advance one more past that space. Return the
> pointer. (The caller guarantees a delimiter exists within the line, so
> the scan does not run past the field.)

> [spec:bubblewrap:def:bind-mount.unescape-inline-fn]
> static char * unescape_inline (char *escaped)

> [spec:bubblewrap:sem:bind-mount.unescape-inline-fn]
> Decodes mountinfo-style octal escape sequences in the NUL-terminated
> string `escaped`, in place, and returns `escaped` (the same buffer).
> Keep a read cursor and a write cursor both starting at the buffer start,
> and compute `end = escaped + strlen(escaped)`. While the read cursor is
> before `end`:
> - If the current character is a backslash `'\\'`, treat the next three
>   characters as octal digits and decode one byte:
>   `((c1 - '0') << 6) | ((c2 - '0') << 3) | ((c3 - '0') << 0)`; write that
>   byte at the write cursor (advance it by 1) and advance the read cursor
>   by 4.
> - Otherwise, copy the current character to the write cursor and advance
>   both cursors by 1.
> After the loop, write a NUL at the write cursor to terminate. Because the
> decoded form is never longer than the input, writing in place is safe.
> Returns the original buffer pointer.

