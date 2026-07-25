// Path handling. Linux paths are arbitrary bytes, not UTF-8, so every
// conversion between raw bytes and `Path` goes through `OsStr` here — never
// through `str`, which would corrupt a non-UTF-8 path. Keeping the bridges
// named and in one place makes those conversion points auditable.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// Interpret raw bytes as a path.
#[must_use]
pub fn path_from_bytes(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

/// Take ownership of raw bytes as a path.
#[must_use]
pub fn path_from_vec(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes))
}

/// The raw bytes of a path.
#[must_use]
pub fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// Interpret a C string as a path.
#[must_use]
pub fn cstr_to_path(str: &CStr) -> &Path {
    path_from_bytes(str.to_bytes())
}

/// A path as NUL-terminated bytes, for the raw `libc` calls that still take a
/// `*const c_char`. Paths reach us from argv, from `CStr`s and from readlink,
/// none of which can carry an interior NUL, so this reproduces the
/// `CString::new (…).unwrap ()` such a value used to be built with.
///
/// # Panics
///
/// Panics if `path` does contain an interior NUL, which none of the sources
/// above can produce.
#[must_use]
pub fn path_to_cstring(path: &Path) -> CString {
    CString::new(path_bytes(path)).expect("path contains an interior NUL")
}

/// Append raw bytes to a path. The C code assembled these paths with
/// `strconcat()`, and the exact byte string it produced (doubled separators
/// included) reaches both the kernel and the diagnostics, so it is reproduced
/// verbatim rather than through `Path::join()`.
#[must_use]
pub fn path_append(base: &Path, suffix: &[u8]) -> PathBuf {
    let mut bytes = path_bytes(base).to_vec();
    bytes.extend_from_slice(suffix);
    path_from_vec(bytes)
}

/// `base` + "/" + `name`, i.e. C's `strconcat3 (base, "/", name)`.
#[must_use]
pub fn path_child(base: &Path, name: &[u8]) -> PathBuf {
    let mut bytes = path_bytes(base).to_vec();
    bytes.push(b'/');
    bytes.extend_from_slice(name);
    path_from_vec(bytes)
}

/// Whether `str` lies under `prefix`, comparing path elements rather than
/// bytes.
///
/// This differs from a plain byte prefix in two ways: runs of slashes between
/// elements are equivalent, and a match has to cover whole elements. So
/// `/a/prefix` matches `/a/prefix/foo/bar` but not `/a/prefixfoo/bar`.
#[must_use]
pub fn has_path_prefix(str: &Path, prefix: &Path) -> bool {
    let str = path_bytes(str);
    let prefix = path_bytes(prefix);
    let mut s = 0;
    let mut p = 0;
    let sb = |i: usize| -> u8 {
        if i < str.len() {
            str[i]
        } else {
            0
        }
    };
    let pb = |i: usize| -> u8 {
        if i < prefix.len() {
            prefix[i]
        } else {
            0
        }
    };
    loop {
        // Skip consecutive slashes to reach next path element.
        while sb(s) == b'/' {
            s += 1;
        }
        while pb(p) == b'/' {
            p += 1;
        }

        // No more prefix path elements? Done!
        if pb(p) == 0 {
            return true;
        }

        // Compare path element.
        while pb(p) != 0 && pb(p) != b'/' {
            if sb(s) != pb(p) {
                return false;
            }
            s += 1;
            p += 1;
        }

        // Matched prefix path element, must be entire str path element.
        if sb(s) != b'/' && sb(s) != 0 {
            return false;
        }
    }
}

/// Whether two paths name the same location, treating runs of slashes and a
/// trailing slash as insignificant.
///
/// Purely lexical: neither path is resolved, so symlinks and `..` are not
/// followed.
#[must_use]
pub fn path_equal(path1: &Path, path2: &Path) -> bool {
    let path1 = path_bytes(path1);
    let path2 = path_bytes(path2);
    let mut a = 0;
    let mut b = 0;
    let ab = |i: usize| -> u8 {
        if i < path1.len() {
            path1[i]
        } else {
            0
        }
    };
    let bb = |i: usize| -> u8 {
        if i < path2.len() {
            path2[i]
        } else {
            0
        }
    };
    loop {
        // Skip consecutive slashes to reach next path element.
        while ab(a) == b'/' {
            a += 1;
        }
        while bb(b) == b'/' {
            b += 1;
        }

        // No more path elements? Done!
        if ab(a) == 0 || bb(b) == 0 {
            return ab(a) == 0 && bb(b) == 0;
        }

        // Compare path element.
        while ab(a) != 0 && ab(a) != b'/' {
            if ab(a) != bb(b) {
                return false;
            }
            a += 1;
            b += 1;
        }

        // Matched path1 path element, must be entire path element.
        if bb(b) != b'/' && bb(b) != 0 {
            return false;
        }
    }
}

// Prefix `path` with `prefix`, dropping any leading slashes of `path` so that
// exactly the separator in `prefix` remains.
fn get_rooted_path(prefix: &[u8], path: &Path) -> PathBuf {
    let path = path_bytes(path);
    let mut i = 0;
    while i < path.len() && path[i] == b'/' {
        i += 1;
    }
    let mut res = prefix.to_vec();
    res.extend_from_slice(&path[i..]);
    path_from_vec(res)
}

/// Rewrite an absolute path to name the same file under `/oldroot`.
///
/// Between the two `pivot_root(2)` dances the host's filesystem is reachable
/// there, which is how setup steps reach a source path once the new root is in
/// place.
#[must_use]
pub fn get_oldroot_path(path: &Path) -> PathBuf {
    get_rooted_path(b"/oldroot/", path)
}

/// Rewrite an absolute path to name the same file under `/newroot`, i.e. the
/// path as it will look to the sandboxed process once setup finishes.
#[must_use]
pub fn get_newroot_path(path: &Path) -> PathBuf {
    get_rooted_path(b"/newroot/", path)
}
