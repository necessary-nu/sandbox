// Standalone TAP test program for the `utils` module, ported literally from
// tests/test-utils.c. It links against the `bubblewrap` library crate and
// exercises the ported utils functions, emitting TAP output on stdout.
//
// House style: raw libc, owned memory, snake_case, control flow preserved from
// the C. The C preprocessor's `g_assert_*` macros and the `not_ok` alias for
// `die` are reproduced here as small helper functions; the stringized
// expression text the C macros produce via `#expr` is passed as literal string
// arguments so the emitted TAP descriptions match the C output byte-for-byte.

use std::ffi::{c_int, CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use bubblewrap::utils;
use bubblewrap::utils::StringBuilder;

// A small implementation of TAP.
static TEST_NUMBER: AtomicU32 = AtomicU32::new(0);

// [spec:bubblewrap:def:test-utils.ok-fn]
// [spec:bubblewrap:sem:test-utils.ok-fn]
// C's `ok` is printf-style variadic; callers here pre-format the message (the
// house-style pre-format pattern) and pass the finished string.
fn ok(message: &str) {
    let n = TEST_NUMBER.fetch_add(1, Ordering::Relaxed) + 1;
    // Rust's stdout LineWriter flushes on the trailing newline, matching the
    // C program's `setvbuf(stdout, NULL, _IONBF, 0)` intent of not losing
    // output before a `die()`.
    println!("ok {n} - {message}");
}

// For simplicity we always die immediately on failure (C: `#define not_ok die`).
fn not_ok(message: &str) -> ! {
    utils::die(message);
}

// Approximately GLib-compatible helper macros, reproduced as functions. Only
// the operators actually used by this test (`==`) are modelled.
fn g_test_message(message: &str) {
    println!("# {message}");
}

fn cstr_disp(s: Option<&CStr>) -> String {
    match s {
        Some(c) => c.to_string_lossy().into_owned(),
        // glibc's printf renders a NULL "%s" as "(null)".
        None => "(null)".to_string(),
    }
}

fn g_assert_cmpstr_eq(
    left_expr: &str,
    left: Option<&CStr>,
    right_expr: &str,
    right: Option<&CStr>,
) {
    if strcmp0(left, right) == 0 {
        ok(&format!(
            "{} (\"{}\") == {} (\"{}\")",
            left_expr,
            cstr_disp(left),
            right_expr,
            cstr_disp(right)
        ));
    } else {
        not_ok(&format!(
            "expected {} (\"{}\") == {} (\"{}\")",
            left_expr,
            cstr_disp(left),
            right_expr,
            cstr_disp(right)
        ));
    }
}

fn g_assert_cmpuint_eq(left_expr: &str, left: u64, right_expr: &str, right: u64) {
    if left == right {
        ok(&format!("{left_expr} ({left}) == {right_expr} ({right})"));
    } else {
        not_ok(&format!(
            "expected {left_expr} ({left}) == {right_expr} ({right})"
        ));
    }
}

fn g_assert_true(expr: &str, cond: bool) {
    if cond {
        ok(expr);
    } else {
        not_ok(&format!("expected {expr} to be true"));
    }
}

fn g_assert_false(expr: &str, cond: bool) {
    if !cond {
        ok(&format!("!({expr})"));
    } else {
        not_ok(&format!("expected {expr} to be false"));
    }
}

// [spec:bubblewrap:def:test-utils.strcmp0-fn]
// [spec:bubblewrap:sem:test-utils.strcmp0-fn]
fn strcmp0(left: Option<&CStr>, right: Option<&CStr>) -> c_int {
    let lp = left.map_or(ptr::null(), |c| c.as_ptr());
    let rp = right.map_or(ptr::null(), |c| c.as_ptr());

    if lp == rp {
        return 0;
    }

    if left.is_none() {
        return -1;
    }

    if right.is_none() {
        return 1;
    }

    unsafe { libc::strcmp(lp, rp) }
}

// [spec:bubblewrap:def:test-utils.test-n-elements-fn]
// [spec:bubblewrap:sem:test-utils.test-n-elements-fn]
// There is no N_ELEMENTS macro in the Rust port; the equivalent is the length
// of a 3-element fixed array.
fn test_n_elements() {
    let three = [1, 2, 3];
    g_assert_cmpuint_eq("N_ELEMENTS (three)", three.len() as u64, "3", 3);
}

// [spec:bubblewrap:def:test-utils.test-strconcat-fn]
// [spec:bubblewrap:sem:test-utils.test-strconcat-fn]
fn test_strconcat() {
    let a = CString::new("aaa").unwrap();
    let b = CString::new("bbb").unwrap();
    let ab = utils::strconcat(Some(&a), Some(&b));
    let expected = CString::new("aaabbb").unwrap();
    g_assert_cmpstr_eq("ab", Some(&ab), "\"aaabbb\"", Some(&expected));
    // `ab` is dropped here; the C `free(ab)` is Rust's ownership drop.
}

// [spec:bubblewrap:def:test-utils.test-strconcat3-fn]
// [spec:bubblewrap:sem:test-utils.test-strconcat3-fn]
fn test_strconcat3() {
    let a = CString::new("aaa").unwrap();
    let b = CString::new("bbb").unwrap();
    let c = CString::new("ccc").unwrap();
    let abc = utils::strconcat3(Some(&a), Some(&b), Some(&c));
    let expected = CString::new("aaabbbccc").unwrap();
    g_assert_cmpstr_eq("abc", Some(&abc), "\"aaabbbccc\"", Some(&expected));
    // `abc` is dropped here; the C `free(abc)` is Rust's ownership drop.
}

// [spec:bubblewrap:def:test-utils.test-has-prefix-fn]
// [spec:bubblewrap:sem:test-utils.test-has-prefix-fn]
fn test_has_prefix() {
    let has_prefix = |s: &str, p: &str| -> bool {
        utils::has_prefix(&CString::new(s).unwrap(), &CString::new(p).unwrap())
    };

    g_assert_true("has_prefix (\"foo\", \"foo\")", has_prefix("foo", "foo"));
    g_assert_true(
        "has_prefix (\"foobar\", \"foo\")",
        has_prefix("foobar", "foo"),
    );
    g_assert_false(
        "has_prefix (\"foobar\", \"fool\")",
        has_prefix("foobar", "fool"),
    );
    g_assert_false("has_prefix (\"foo\", \"fool\")", has_prefix("foo", "fool"));
    g_assert_true("has_prefix (\"foo\", \"\")", has_prefix("foo", ""));
    g_assert_true("has_prefix (\"\", \"\")", has_prefix("", ""));
    g_assert_false("has_prefix (\"\", \"no\")", has_prefix("", "no"));
    g_assert_false("has_prefix (\"yes\", \"no\")", has_prefix("yes", "no"));
}

// [spec:bubblewrap:def:test-utils.test-has-path-prefix-fn]
// [spec:bubblewrap:sem:test-utils.test-has-path-prefix-fn]
fn test_has_path_prefix() {
    struct Case {
        str: &'static str,
        prefix: &'static str,
        expected: bool,
    }
    let tests = [
        Case {
            str: "/run/host/usr",
            prefix: "/run/host",
            expected: true,
        },
        Case {
            str: "/run/host/usr",
            prefix: "/run/host/",
            expected: true,
        },
        Case {
            str: "/run/host",
            prefix: "/run/host",
            expected: true,
        },
        Case {
            str: "////run///host////usr",
            prefix: "//run//host",
            expected: true,
        },
        Case {
            str: "////run///host////usr",
            prefix: "//run//host////",
            expected: true,
        },
        Case {
            str: "/run/hostage",
            prefix: "/run/host",
            expected: false,
        },
        // Any number of leading slashes is ignored, even zero.
        Case {
            str: "foo/bar",
            prefix: "/foo",
            expected: true,
        },
        Case {
            str: "/foo/bar",
            prefix: "foo",
            expected: true,
        },
    ];

    for t in tests.iter() {
        let str = t.str;
        let prefix = t.prefix;
        let expected = t.expected;

        if expected {
            g_test_message(&format!("{str} should have path prefix {prefix}"));
        } else {
            g_test_message(&format!("{str} should not have path prefix {prefix}"));
        }

        let result =
            utils::has_path_prefix(&CString::new(str).unwrap(), &CString::new(prefix).unwrap());

        if expected {
            g_assert_true("has_path_prefix (str, prefix)", result);
        } else {
            g_assert_false("has_path_prefix (str, prefix)", result);
        }
    }
}

// [spec:bubblewrap:def:test-utils.test-string-builder-fn]
// [spec:bubblewrap:sem:test-utils.test-string-builder-fn]
//
// PORT NOTE: The C test reads back `sb.str` after every append and asserts the
// accumulated string. In utils.rs, `StringBuilder`'s `str`/`size`/`offset`
// fields are all private with no public accessor, so from this separate bin
// crate the accumulated content cannot be observed. Per the task constraints
// utils.rs must not be modified, so the content assertions (the seven
// `g_assert_cmpstr(sb.str, ==, ...)` checks) cannot be reproduced and emit no
// `ok` lines. The append functions are still driven in the exact C sequence so
// their code paths (including the phase-3 buffer growth past 64 bytes) run and
// any internal panic aborts the program.
fn test_string_builder() {
    g_test_message(
        "StringBuilder.str is private in utils.rs; content assertions are skipped \
         (see PORT NOTE in src/bin/test_utils.rs)",
    );

    // Mixed appends.
    let mut sb = StringBuilder::default();
    utils::strappend(&mut sb, &CString::new("aaa").unwrap());
    // g_assert_cmpstr (sb.str, ==, "aaa");
    utils::strappend(&mut sb, &CString::new("bbb").unwrap());
    // g_assert_cmpstr (sb.str, ==, "aaabbb");
    utils::strappendf(&mut sb, &format!("c{}c{}", 9, "x"));
    // g_assert_cmpstr (sb.str, ==, "aaabbbc9cx");
    utils::strappend_escape_for_mount_options(&mut sb, &CString::new("/path :,\\").unwrap());
    // g_assert_cmpstr (sb.str, ==, "aaabbbc9cx/path \\:\\,\\\\");
    utils::strappend(&mut sb, &CString::new("zzz").unwrap());
    // g_assert_cmpstr (sb.str, ==, "aaabbbc9cx/path \\:\\,\\\\zzz");

    // Escape of a plain string.
    let mut sb = StringBuilder::default();
    utils::strappend_escape_for_mount_options(&mut sb, &CString::new("aaa").unwrap());
    // g_assert_cmpstr (sb.str, ==, "aaa");

    // Escape of a long string (exercises buffer growth).
    let mut sb = StringBuilder::default();
    utils::strappend_escape_for_mount_options(&mut sb, &CString::new("a".repeat(64)).unwrap());
    // g_assert_cmpstr (sb.str, ==, <64 'a' characters>);
}

// [spec:bubblewrap:def:test-utils.main-fn]
// [spec:bubblewrap:sem:test-utils.main-fn]
fn main() {
    // C calls `setvbuf(stdout, NULL, _IONBF, 0)`; Rust's stdout LineWriter
    // flushes on each newline, so every `ok`/`#` line is flushed as written.
    test_n_elements();
    test_strconcat();
    test_strconcat3();
    test_has_prefix();
    test_has_path_prefix();
    test_string_builder();
    println!("1..{}", TEST_NUMBER.load(Ordering::Relaxed));
}
