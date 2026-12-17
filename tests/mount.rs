//! Integration tests for how setup destinations are resolved.
//!
//! Setup runs before the sandbox becomes the root, so `/newroot/<dest>` is
//! resolved against the *setup* root -- where `/oldroot` is the host's
//! filesystem. Everything here is about that gap: a destination must land
//! inside the sandbox, and no path written by a caller may reach past it.

mod common;

use common::{sandbox_bin, stderr, stdout};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A destination is resolved by prefixing `/newroot`, so `..` is resolved by
/// the kernel afterwards and can walk back out -- to `/oldroot`, where the
/// host's filesystem is reachable for as long as setup runs. Refused before
/// any setup happens, or accepting a configuration document would be enough to
/// have your filesystem written to.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn a_destination_cannot_escape_the_sandbox_being_built() {
    let dir = common::scratch_dir("escape");
    let target = dir.join("made-it");

    // /oldroot names the host during setup; ".." is what reaches it.
    let escape = format!("../oldroot{}", target.display());
    let out = std::process::Command::new(common::sandbox_bin())
        .args(["--bind", "/usr:/usr:ro", "--dir", &escape, "/bin/true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(!out.status.success(), "the escape was accepted");
    assert!(
        !target.exists(),
        "a directory was created on the host at {}",
        target.display(),
    );

    // Absolute and still escaping: the "is it absolute" test alone would pass.
    let escape = format!("/../oldroot{}", target.display());
    let out = std::process::Command::new(common::sandbox_bin())
        .args(["--bind", "/usr:/usr:ro", "--dir", &escape, "/bin/true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(!out.status.success(), "the escape was accepted");
    assert!(
        common::stderr(&out).contains(".."),
        "{}",
        common::stderr(&out)
    );
    assert!(!target.exists(), "a directory was created on the host");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The lexical check above is not the boundary, and this is why. A symlink the
/// sandbox itself creates can point out of it, and a later destination through
/// that symlink is absolute and free of `..` -- so nothing about the path text
/// gives it away. Destinations resolve with the sandbox as the root, which is
/// what makes the escape unexpressible rather than merely detectable.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn a_destination_cannot_escape_through_a_symlink() {
    let dir = common::scratch_dir("escape-link");
    let target = dir.join("made-it");

    let out = Command::new(sandbox_bin())
        .args(["--bind", "/usr:/usr:ro"])
        .arg("--symlink")
        .arg(format!("../oldroot{}:/escape", dir.display()))
        .args(["--dir", "/escape/made-it", "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(!out.status.success(), "the escape was accepted");
    assert!(
        !target.exists(),
        "a directory was created on the host at {}",
        target.display(),
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// And the scoping must not cost what it was not meant to: a destination
/// routed through a symlink that stays inside the sandbox is a legitimate
/// thing to write, and still works.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn a_destination_may_still_follow_a_symlink_inside_the_sandbox() {
    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/usr:/usr:ro",
            "--symlink",
            "usr/bin:/bin",
            "--symlink",
            "usr/lib:/lib",
            "--symlink",
            "usr/lib64:/lib64",
            "--tmpfs",
            "/data",
            "--dir",
            "/data/real",
            "--symlink",
            "data/real:/link",
            "--dir",
            "/link/inner",
            "/bin/sh",
            "-c",
            "ls -d /data/real/inner",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "/data/real/inner");
}

/// An operation that does not *create* its destination still has to resolve it
/// safely. `--chmod` carries NO_CREATE_DEST, which used to mean it skipped
/// destination handling altogether and rebuilt an ordinary pathname -- so it
/// followed a final symlink wherever it led, including onto the host.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn chmod_cannot_follow_a_symlink_out_of_the_sandbox() {
    let dir = common::scratch_dir("chmod-escape");
    let victim = dir.join("victim");
    std::fs::write(&victim, b"").unwrap();
    std::fs::set_permissions(&victim, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .expect("set the mode to start from");

    let out = Command::new(sandbox_bin())
        .args(["--bind", "/usr:/usr:ro"])
        .arg("--symlink")
        .arg(format!("../oldroot{}:/escape", victim.display()))
        .args(["--chmod", "0777:/escape", "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(!out.status.success(), "the escape was accepted");

    let mode = std::fs::metadata(&victim)
        .expect("the victim still exists")
        .permissions();
    let mode = std::os::unix::fs::PermissionsExt::mode(&mode) & 0o7777;
    assert_eq!(mode, 0o600, "the host file's mode was changed");

    let _ = std::fs::remove_dir_all(&dir);
}

/// And chmod still reaches what it should, including through a symlink that
/// stays inside the sandbox.
//
// [spec:sandbox:req:mount.destination-stays-inside/test]
#[test]
fn chmod_still_works_inside_the_sandbox() {
    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/usr:/usr:ro",
            "--symlink",
            "usr/bin:/bin",
            "--symlink",
            "usr/lib:/lib",
            "--symlink",
            "usr/lib64:/lib64",
            "--tmpfs",
            "/d",
            "--dir",
            "/d/x",
            "--symlink",
            "d/x:/link",
            "--chmod",
            "0755:/link",
            "/bin/sh",
            "-c",
            "stat -c %a /d/x",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "755");
}

/// A source is resolved once, and everything afterwards names what it resolved
/// to rather than walking the path again.
///
/// Setup stats the source to decide whether the destination should be a
/// directory or a file, and then mounts it. While those were two separate
/// resolutions of one path, a party able to replace a component between them
/// could make them disagree — and, more to the point, could redirect the mount
/// onto something the sandbox was never asked for.
///
/// The disagreement is the half of it observable from outside: a destination
/// created as a directory for a source that has since become a regular file
/// fails to mount. Two resolutions produce that within a handful of runs; one
/// cannot produce it at all, whichever of the two objects the name meant at the
/// moment it was resolved.
//
// [spec:sandbox:req:mount.source-pinned/test]
#[test]
fn a_bind_source_is_pinned_when_it_is_resolved() {
    let dir = common::scratch_dir("source-swap");
    let good = dir.join("good");
    let evil = dir.join("evil");
    std::fs::create_dir(&good).expect("create the directory source");
    std::fs::write(good.join("GOOD"), b"").expect("mark the directory source");
    std::fs::write(&evil, b"").expect("create the file source");

    // Exchanged rather than renamed in a pair, so the name the sandbox was
    // given always exists and always resolves; only what it resolves to
    // alternates.
    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let (stop, good, evil) = (Arc::clone(&stop), good.clone(), evil.clone());
        std::thread::spawn(move || {
            let good = CString::new(good.as_os_str().as_bytes()).unwrap();
            let evil = CString::new(evil.as_os_str().as_bytes()).unwrap();
            while !stop.load(Ordering::Relaxed) {
                // SAFETY: two NUL-terminated paths that outlive the call.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        good.as_ptr(),
                        libc::AT_FDCWD,
                        evil.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    )
                };
                assert_eq!(rc, 0, "RENAME_EXCHANGE failed");
            }
        })
    };

    for round in 0..40 {
        let out = Command::new(sandbox_bin())
            .args(["--bind", "/:/:ro", "--tmpfs", "/tmp", "--bind"])
            .arg(format!("{}:/tmp/x", good.display()))
            .args(["/bin/ls", "/tmp/x"])
            .stdin(Stdio::null())
            .output()
            .expect("spawn sandbox");

        // The directory source lists its marker; the file source lists itself.
        let seen = stdout(&out);
        let seen = seen.trim();
        assert!(
            out.status.success() && (seen == "GOOD" || seen == "/tmp/x"),
            "round {round}: the stat and the mount saw different sources: {}",
            stderr(&out)
        );
    }

    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("the flipping thread");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Pinning a source must not mean opening it. A socket cannot be opened at all
/// — `open(2)` answers ENXIO — and a fifo with no writer blocks until one
/// arrives, so a source descriptor taken with anything but `O_PATH` turns a
/// bind of either into a failure or a hang. Nothing about a bind needs the file
/// to be readable; the descriptor is there to name it and for nothing else.
//
// [spec:sandbox:req:mount.source-pinned/test]
#[test]
fn a_source_that_cannot_be_opened_is_still_bindable() {
    let dir = common::scratch_dir("source-socket");
    let sock = dir.join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind a unix socket");

    let out = Command::new(sandbox_bin())
        .args(["--bind", "/:/:ro", "--tmpfs", "/tmp", "--bind"])
        .arg(format!("{}:/tmp/s", sock.display()))
        .args(["/bin/sh", "-c", "test -S /tmp/s && echo SOCKET"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "SOCKET");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The one source that may be absent is a `--bind-try`'s, and *that* decision
/// belongs to the same single resolution. It used to fall back to the path
/// when there was no pin: a source that appeared between the resolution and
/// the stat was then taken by name and mounted by name, which is the window
/// this rule closes, reopened for the one option whose source is expected to
/// come and go.
///
/// So a source that was not there when the sources were resolved is absent for
/// the whole run. Either outcome is fine here — mounted, or skipped and no
/// destination created — and neither may be a failure.
//
// [spec:sandbox:req:mount.source-pinned/test]
#[test]
fn a_bind_try_source_that_appears_late_is_not_taken_by_name() {
    let dir = common::scratch_dir("try-appears");
    let good = dir.join("good");
    let hidden = dir.join("hidden");
    std::fs::create_dir(&good).expect("create the source");
    std::fs::write(good.join("GOOD"), b"").expect("mark the source");

    // The name comes and goes; only the pin decides which run sees it.
    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let (stop, good, hidden) = (Arc::clone(&stop), good.clone(), hidden.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::fs::rename(&good, &hidden).expect("hide the source");
                std::fs::rename(&hidden, &good).expect("restore the source");
            }
        })
    };

    for round in 0..40 {
        let out = Command::new(sandbox_bin())
            .args(["--bind", "/:/:ro", "--tmpfs", "/tmp", "--bind"])
            .arg(format!("{}:/tmp/x:try", good.display()))
            .args(["/bin/sh", "-c", "ls /tmp/x 2>/dev/null; echo DONE"])
            .stdin(Stdio::null())
            .output()
            .expect("spawn sandbox");

        assert!(
            out.status.success() && stdout(&out).contains("DONE"),
            "round {round}: a source absent at resolution was taken by name: {}",
            stderr(&out)
        );
    }

    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("the flipping thread");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Mounting onto a symlink destination is refused rather than following the
/// symlink to redirect the mount onto another location (including `/oldroot`).
#[test]
fn mounting_onto_a_symlink_destination_is_refused() {
    let dir = common::scratch_dir("symlink-mount-dest");
    let src_dir = dir.join("src-dir");
    let src_file = dir.join("src-file");
    std::fs::create_dir(&src_dir).expect("create src dir");
    std::fs::write(&src_file, b"hello").expect("create src file");

    // Directory bind onto a symlink destination.
    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/usr:/usr:ro",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/tmp/real",
            "--symlink",
            "real:/tmp/link",
            "--bind",
        ])
        .arg(format!("{}:/tmp/link:ro", src_dir.display()))
        .arg("/bin/true")
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert!(!out.status.success(), "dir bind onto symlink succeeded");
    assert!(
        stderr(&out).contains("Can't mount on symlink destination"),
        "stderr: {}",
        stderr(&out)
    );

    // File bind onto a symlink destination.
    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/usr:/usr:ro",
            "--tmpfs",
            "/tmp",
            "--symlink",
            "real:/tmp/link",
            "--bind",
        ])
        .arg(format!("{}:/tmp/link:ro", src_file.display()))
        .arg("/bin/true")
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert!(!out.status.success(), "file bind onto symlink succeeded");
    assert!(
        stderr(&out).contains("Can't mount on symlink destination"),
        "stderr: {}",
        stderr(&out)
    );

    // Tmpfs onto a symlink pointing at /oldroot.
    let out = Command::new(sandbox_bin())
        .args(["--bind", "/usr:/usr:ro", "--tmpfs", "/tmp", "--symlink"])
        .arg(format!("/oldroot{}:/tmp/escape", dir.display()))
        .args(["--tmpfs", "/tmp/escape", "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    assert!(!out.status.success(), "tmpfs onto symlink succeeded");
    assert!(
        stderr(&out).contains("Can't mount on symlink destination"),
        "stderr: {}",
        stderr(&out)
    );

    // --file onto a symlink pointing at a host file must not follow or truncate it.
    let host_victim = dir.join("victim");
    std::fs::write(&host_victim, b"untouched").expect("create victim");
    let (r, w) = rustix::pipe::pipe().expect("pipe");
    rustix::io::write(&w, b"overwritten").expect("write pipe");
    drop(w);
    let r_raw = std::os::fd::AsRawFd::as_raw_fd(&r);
    let out = Command::new(sandbox_bin())
        .args(["--bind", "/usr:/usr:ro", "--tmpfs", "/tmp", "--symlink"])
        .arg(format!("/oldroot{}:/tmp/escape", host_victim.display()))
        .args(["--file", &format!("{r_raw}:/tmp/escape"), "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    drop(r);
    assert!(!out.status.success(), "--file onto symlink succeeded");
    assert_eq!(
        std::fs::read(&host_victim).expect("read victim"),
        b"untouched",
        "host file was modified through final symlink"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A symlink pointing through `/proc/self/fd/N` to a directory outside the
/// sandbox must be blocked by `RESOLVE_NO_MAGICLINKS`, even when `/proc` is
/// mounted inside the sandbox.
#[test]
fn a_proc_magic_link_cannot_escape_the_sandbox() {
    let dir = common::scratch_dir("proc-magiclink");
    let escape_target = dir.join("target");
    std::fs::create_dir(&escape_target).expect("create escape target");

    // Inheritable (no O_CLOEXEC) O_PATH directory fd pointing outside /newroot.
    let escape_fd = rustix::fs::open(
        &escape_target,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .expect("open escape target");
    let fd_num = std::os::fd::AsRawFd::as_raw_fd(&escape_fd);

    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/usr:/usr:ro",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--symlink",
        ])
        .arg(format!("/proc/self/fd/{fd_num}:/tmp/magic"))
        .args(["--dir", "/tmp/magic/escaped", "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");
    drop(escape_fd);

    assert!(
        !out.status.success(),
        "proc magic link escape succeeded: stderr: {}",
        stderr(&out)
    );
    assert!(
        !escape_target.join("escaped").exists(),
        "directory was created outside sandbox via /proc/self/fd magic link"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// An intermediate absolute symlink resolves against `/newroot`, not against
/// the parent directory containing the symlink.
#[test]
fn intermediate_absolute_symlink_uses_sandbox_root() {
    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/usr:/usr:ro",
            "--symlink",
            "usr/bin:/bin",
            "--symlink",
            "usr/lib:/lib",
            "--symlink",
            "usr/lib64:/lib64",
            "--tmpfs",
            "/data",
            "--dir",
            "/data/real",
            "--tmpfs",
            "/sub",
            "--symlink",
            "/data/real:/sub/link",
            "--dir",
            "/sub/link/inner",
            "/bin/sh",
            "-c",
            "ls -d /data/real/inner",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "/data/real/inner");
}

/// A recursive read-only bind applies read-only and nosuid/nodev across the
/// bound mount tree (via `mount_setattr` on kernels 5.12+ and via the
/// mountinfo fallback on older ones).
#[test]
fn recursive_ro_bind_applies_flags_across_mounts() {
    let out = Command::new(sandbox_bin())
        .args([
            "--bind",
            "/:/:ro",
            "--proc",
            "/proc",
            "/bin/sh",
            "-c",
            "touch /tmp/should-fail 2>/dev/null && echo WRITABLE || echo RO-OK",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn sandbox");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "RO-OK");
}
