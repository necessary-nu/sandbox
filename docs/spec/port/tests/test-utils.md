# tests/test-utils.c

> [spec:bubblewrap:def:test-utils.main-fn]
> int main (int argc UNUSED, char **argv UNUSED)

> [spec:bubblewrap:sem:test-utils.main-fn]
> Entry point of the test-utils test program. It emits TAP (Test
> Anything Protocol) output on stdout. `argc` and `argv` are unused.
>
> Steps, in order:
> 1. Call `setvbuf(stdout, NULL, _IONBF, 0)` to make stdout unbuffered,
>    so output is flushed immediately (this matters because the test
>    helpers `die()` on failure and output must not be lost).
> 2. Call `test_n_elements()`.
> 3. Call `test_strconcat()`.
> 4. Call `test_strconcat3()`.
> 5. Call `test_has_prefix()`.
> 6. Call `test_has_path_prefix()`.
> 7. Call `test_string_builder()`.
> 8. Print the TAP plan line `1..<test_number>\n` where `<test_number>`
>    is the final value of the module-global counter incremented once
>    per `ok(...)` call across all the test functions above.
> 9. Return 0.
>
> There is a module-global unsigned counter `test_number`, initialized
> to 0, that is shared by all tests and incremented by `ok`. The number
> printed in the plan line therefore equals the total count of `ok`
> results produced during the run. If any individual assertion fails,
> the helpers call `die()` which aborts the whole program before the
> plan line is reached, so a successful exit implies every assertion
> passed.

> [spec:bubblewrap:def:test-utils.ok-fn]
> __attribute__((format(printf, 1, 2))) static void ok (const char *format, ...)

> [spec:bubblewrap:sem:test-utils.ok-fn]
> A minimal TAP "ok" reporter, printf-style (format attribute
> printf(1,2)). It reports one passing test and formats a human-readable
> description.
>
> Steps:
> 1. Pre-increment the module-global `test_number` counter (so the first
>    call yields 1).
> 2. Print `ok <test_number> - ` to stdout (no trailing newline yet),
>    where `<test_number>` is the just-incremented value.
> 3. Take the variadic arguments after `format` and print `format`
>    expanded against them (equivalent to `vprintf(format, ap)`),
>    appended directly after the prefix from step 2.
> 4. Print a trailing newline.
>
> Net effect: emits a single TAP success line of the form
> `ok N - <formatted message>\n`. It never fails; failures are reported
> elsewhere via `die()` (the `not_ok` macro is defined as
> `die(fmt, ...)`, which prints an error and aborts the program).

> [spec:bubblewrap:def:test-utils.strcmp0-fn]
> static int strcmp0 (const char *left, const char *right)

> [spec:bubblewrap:sem:test-utils.strcmp0-fn]
> NULL-safe three-way string comparison, returning a value with the same
> sign convention as `strcmp` (negative if left sorts before right, 0 if
> equal, positive if left sorts after right).
>
> Steps, checked in order (first match wins):
> 1. If `left == right` (same pointer, including both NULL), return 0.
> 2. Otherwise, if `left == NULL`, return -1 (NULL sorts before any
>    non-NULL string).
> 3. Otherwise, if `right == NULL`, return 1 (any non-NULL string sorts
>    after NULL).
> 4. Otherwise both are non-NULL: return `strcmp(left, right)`.
>
> This helper is used by the `g_assert_cmpstr` comparison macro in this
> test file so that NULL operands compare cleanly instead of crashing.

> [spec:bubblewrap:def:test-utils.test-has-path-prefix-fn]
> static void test_has_path_prefix (void)

> [spec:bubblewrap:sem:test-utils.test-has-path-prefix-fn]
> Table-driven test for the utils function `has_path_prefix(str,
> prefix)`, which tests whether `str` has `prefix` as a leading path
> component prefix, treating runs of slashes as a single separator and
> ignoring any number of leading slashes (including zero) on both
> arguments.
>
> It defines a static array of test cases, each a struct of
> `{ const char *str; const char *prefix; bool expected; }`, with the
> following entries in order:
> 1. `("/run/host/usr", "/run/host", true)`
> 2. `("/run/host/usr", "/run/host/", true)` — trailing slash on prefix
>    is fine.
> 3. `("/run/host", "/run/host", true)` — equal paths.
> 4. `("////run///host////usr", "//run//host", true)` — repeated slashes
>    collapse.
> 5. `("////run///host////usr", "//run//host////", true)` — trailing
>    repeated slashes on prefix are fine.
> 6. `("/run/hostage", "/run/host", false)` — must match on a path
>    component boundary, not merely a substring prefix.
> 7. `("foo/bar", "/foo", true)` — leading slashes are ignored, so a
>    leading slash on the prefix does not matter.
> 8. `("/foo/bar", "foo", true)` — likewise a missing leading slash on
>    the prefix does not matter.
>
> For each entry i, in order:
> 1. Read `str`, `prefix`, `expected` from the entry.
> 2. Emit a diagnostic message (printed as a `# ...` TAP comment): if
>    `expected` is true, `"<str> should have path prefix <prefix>"`,
>    otherwise `"<str> should not have path prefix <prefix>"`.
> 3. If `expected` is true, assert that `has_path_prefix(str, prefix)` is
>    true; otherwise assert that `has_path_prefix(str, prefix)` is false.
>    Each assertion, on success, reports one `ok` TAP line; on failure it
>    calls `die()` and aborts.

> [spec:bubblewrap:def:test-utils.test-has-prefix-fn]
> static void test_has_prefix (void)

> [spec:bubblewrap:sem:test-utils.test-has-prefix-fn]
> Test for the utils function `has_prefix(str, prefix)`, which returns
> true iff `str` begins with the literal (byte-for-byte) `prefix`.
>
> It performs the following assertions in order, each producing one `ok`
> TAP line on success or aborting via `die()` on failure:
> 1. `has_prefix("foo", "foo")` is true (equal strings).
> 2. `has_prefix("foobar", "foo")` is true (proper prefix).
> 3. `has_prefix("foobar", "fool")` is false (mismatch at 4th char).
> 4. `has_prefix("foo", "fool")` is false (prefix longer than str).
> 5. `has_prefix("foo", "")` is true (empty prefix always matches).
> 6. `has_prefix("", "")` is true (empty prefix of empty string).
> 7. `has_prefix("", "no")` is false (non-empty prefix of empty string).
> 8. `has_prefix("yes", "no")` is false (first char differs).

> [spec:bubblewrap:def:test-utils.test-n-elements-fn]
> static void test_n_elements (void)

> [spec:bubblewrap:sem:test-utils.test-n-elements-fn]
> Test for the `N_ELEMENTS(array)` macro, which yields the number of
> elements in a fixed-size C array (its byte size divided by the size of
> one element).
>
> Steps:
> 1. Declare a local fixed-size int array `three[] = { 1, 2, 3 }` (3
>    elements).
> 2. Assert (unsigned comparison) that `N_ELEMENTS(three) == 3`,
>    producing one `ok` TAP line on success or aborting via `die()` on
>    failure.
>
> In the Rust port there is no macro to test; the equivalent is that the
> length of a 3-element fixed array is 3.

> [spec:bubblewrap:def:test-utils.test-strconcat-fn]
> static void test_strconcat (void)

> [spec:bubblewrap:sem:test-utils.test-strconcat-fn]
> Test for the utils function `strconcat(a, b)`, which allocates and
> returns a newly-allocated string that is the concatenation of `a`
> followed by `b`.
>
> Steps:
> 1. Set `a = "aaa"` and `b = "bbb"`.
> 2. Call `ab = strconcat(a, b)`.
> 3. Assert (string comparison) that `ab` equals `"aaabbb"`, producing
>    one `ok` TAP line on success or aborting via `die()` on failure.
> 4. Free `ab` (the returned buffer is heap-allocated and owned by the
>    caller).

> [spec:bubblewrap:def:test-utils.test-strconcat3-fn]
> static void test_strconcat3 (void)

> [spec:bubblewrap:sem:test-utils.test-strconcat3-fn]
> Test for the utils function `strconcat3(a, b, c)`, which allocates and
> returns a newly-allocated string that is the concatenation of `a`,
> `b`, and `c` in that order.
>
> Steps:
> 1. Set `a = "aaa"`, `b = "bbb"`, `c = "ccc"`.
> 2. Call `abc = strconcat3(a, b, c)`.
> 3. Assert (string comparison) that `abc` equals `"aaabbbccc"`,
>    producing one `ok` TAP line on success or aborting via `die()` on
>    failure.
> 4. Free `abc` (the returned buffer is heap-allocated and owned by the
>    caller).

> [spec:bubblewrap:def:test-utils.test-string-builder-fn]
> static void test_string_builder (void)

> [spec:bubblewrap:sem:test-utils.test-string-builder-fn]
> Test for the `StringBuilder` growable-string type and its append
> helpers `strappend`, `strappendf`, and
> `strappend_escape_for_mount_options`. After each append, `sb.str` is
> the NUL-terminated accumulated string.
>
> Phase 1 — mixed appends:
> 1. Zero-initialize a `StringBuilder sb = {0}` (empty, `sb.str` may be
>    NULL/empty).
> 2. `strappend(&sb, "aaa")`, then assert `sb.str == "aaa"`.
> 3. `strappend(&sb, "bbb")`, then assert `sb.str == "aaabbb"`.
> 4. `strappendf(&sb, "c%dc%s", 9, "x")` (printf-style formatted append),
>    then assert `sb.str == "aaabbbc9cx"`.
> 5. `strappend_escape_for_mount_options(&sb, "/path :,\\")`, then assert
>    `sb.str == "aaabbbc9cx/path \\:\\,\\\\"`. That is: the appended
>    fragment `/path :,\` is escaped for mount options such that only the
>    characters `:`, `,`, and `\` are backslash-escaped; the `/`,
>    letters, and the literal space are passed through unchanged.
>    So `/path :,\` becomes `/path \:\,\\`.
> 6. `strappend(&sb, "zzz")`, then assert
>    `sb.str == "aaabbbc9cx/path \\:\\,\\\\zzz"`.
> 7. Free `sb.str` and reset `sb` to `{0}`.
>
> Phase 2 — escape of a plain string:
> 8. `strappend_escape_for_mount_options(&sb, "aaa")`, then assert
>    `sb.str == "aaa"` (no special characters, so nothing is escaped).
> 9. Free `sb.str` and reset `sb` to `{0}`.
>
> Phase 3 — escape of a long string (exercises buffer growth):
> 10. `strappend_escape_for_mount_options(&sb, <64 'a' characters>)`,
>     then assert `sb.str` equals that same 64-character string of 'a's
>     unchanged (no special characters to escape; verifies the builder
>     grows correctly past small-buffer boundaries).
> 11. Free `sb.str`.
>
> Every assertion produces one `ok` TAP line on success or aborts via
> `die()` on failure. The escape rule under test: characters `\`, `:`,
> and `,` are each replaced by a backslash followed by the character;
> all other bytes are copied verbatim.

