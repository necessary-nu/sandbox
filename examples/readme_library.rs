//! The library example from README.md, kept compiling and kept runnable.
//!
//! It demonstrates nothing the README does not already say. It exists so that
//! the snippet there cannot go stale without the build noticing, and so that
//! "this works" is a claim someone can check with `cargo run --example`.

use sandbox::config::{Config, Namespaces, Rights, Tmpfs};
use sandbox::limits::Limit;
use sandbox::seccomp_profile::Profile;

fn main() -> std::io::Result<()> {
    let cfg = Config::new()
        .unshare(Namespaces::all() - Namespaces::NET)
        .bind_ro("/usr", "/usr")
        // A merged-/usr host: without the lib symlinks the loader is missing
        // and execve fails with ENOENT, naming the shell rather than the
        // interpreter it could not find.
        .symlink("usr/bin", "/bin")
        .symlink("usr/lib", "/lib")
        .symlink("usr/lib64", "/lib64")
        .tmpfs(Tmpfs::new("/tmp").perms(0o700))
        .seccomp_profile(Profile::Default)
        .limit(Limit::Processes, Some(64))
        .landlock("/usr", Rights::READ | Rights::EXEC)
        .landlock("/tmp", Rights::READ | Rights::WRITE)
        .command(["/bin/sh", "-c", "echo hello from the sandbox"]);

    // SAFETY: this process is single-threaded.
    let sandbox = unsafe { cfg.spawn() }?;
    let status = sandbox.wait()?;

    std::process::exit(status);
}
