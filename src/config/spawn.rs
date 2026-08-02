//! Running a [`Config`] from inside your own program.
//!
//! [`Config::spawn`] forks, and the child does everything the `sandbox` binary
//! does. No executable is involved and nothing is serialised to a command line:
//! the argument vector is built in memory and handed to the same parser the
//! binary uses, so there is one implementation of what the options mean and no
//! version coupling between a library and a separate program.
//!
//! The fork is not an implementation detail to be optimised away. Building a
//! sandbox takes over the process that does it -- that process becomes the
//! monitor and reaper for everything inside, blocks until the sandboxed program
//! exits, blocks `SIGCHLD`, reaps every zombie it can find, and latches
//! `PR_SET_NO_NEW_PRIVS`, which cannot be undone. All of that has to happen
//! somewhere, and the fork is what keeps it off the caller. The reaping stops
//! being a hazard for free: a freshly forked child has no children of its own,
//! so there is nothing of yours for it to consume.
//!
//! # Forking and threads
//!
//! Between the fork and the sandboxed program's `execve` the child allocates,
//! which is only guaranteed to be safe if the forking process is
//! single-threaded. In a multithreaded program another thread can hold the
//! allocator's lock at the moment of the fork, and the child inherits it held
//! by a thread that does not exist there. This is the same hazard as any
//! `pre_exec` closure that does real work, and it is why [`Config::spawn`] is
//! `unsafe`: the caller is the only one who can know whether it holds.

use std::ffi::OsString;
use std::io;

use super::Config;

/// A running sandbox: the forked process that monitors it.
///
/// Dropping this without waiting leaves the sandbox running and, once it exits,
/// a zombie until this process reaps it -- the same contract as
/// [`std::process::Child`], which also neither kills nor reaps on drop.
#[derive(Debug)]
pub struct Sandbox {
    pid: libc::pid_t,
}

impl Sandbox {
    /// The process id of the sandbox's monitor, in this process's pid
    /// namespace.
    ///
    /// This is not the pid of the program running inside the sandbox, which
    /// lives in its own pid namespace when one was asked for. Use
    /// [`Config::status_fd`] to learn that one.
    #[must_use]
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Wait for the sandbox to finish, and report its exit status.
    ///
    /// The status is the sandboxed program's, in the usual shell encoding: `n`
    /// if it exited normally with status `n`, or `128 + n` if a signal killed
    /// it.
    ///
    /// # Errors
    ///
    /// Returns the error from `waitpid(2)`. Waiting is restarted if a signal
    /// interrupts it, so `EINTR` is not reported.
    pub fn wait(self) -> io::Result<i32> {
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: `status` is a live local of the right type, and `self.pid`
            // is a child of this process that nothing else waits for -- `wait`
            // consumes the handle, so there is no second waiter.
            let r = unsafe { libc::waitpid(self.pid, &raw mut status, 0) };
            if r == -1 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            return Ok(exit_code(status));
        }
    }
}

/// A `wait(2)` status word as the shell reports it.
fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        // Neither exited nor signalled: nothing sensible to report.
        255
    }
}

impl Config {
    /// Build this sandbox and run its command, in a process of this program's
    /// own making.
    ///
    /// Returns as soon as the sandbox has been forked; use [`Sandbox::wait`] to
    /// collect its exit status. The sandbox inherits this process's standard
    /// streams -- redirect them before calling if the program inside should not
    /// share them.
    ///
    /// Nothing about the calling process is changed: no `PR_SET_NO_NEW_PRIVS`,
    /// no altered signal mask, and none of its other children are reaped. All
    /// of that happens on the far side of the fork.
    ///
    /// # Safety
    ///
    /// The forked child allocates before it `execve`s, which is only sound if
    /// this process is single-threaded at the moment of the call. See the
    /// module documentation.
    ///
    /// # Errors
    ///
    /// Returns the error from `fork(2)`. A sandbox that fails to *build*
    /// reports the reason on stderr and exits non-zero, which surfaces through
    /// [`Sandbox::wait`] rather than here: by then it is the forked process's
    /// failure, not this one's.
    pub unsafe fn spawn(&self) -> io::Result<Sandbox> {
        // Built here, in the parent, because it is pure -- and so that a
        // failure to allocate happens before the fork rather than after it.
        // A path this option syntax cannot express is the caller's error, and
        // is reported here rather than turning into a different sandbox.
        let options = self
            .to_args()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut argv: Vec<OsString> = Vec::with_capacity(options.len() + 1);
        argv.push(OsString::from("sandbox"));
        argv.extend(options);

        // Anything still sitting in this process's stdio buffers would be
        // duplicated by the child, which inherits them.
        flush_stdio();

        // SAFETY: the caller has promised this process is single-threaded, which
        // is what makes the child's allocation before execve sound.
        let pid = unsafe { libc::fork() };
        if pid == -1 {
            return Err(io::Error::last_os_error());
        }

        if pid == 0 {
            // The child. `run` is the same entry point the binary uses; it
            // returns only in the monitor, once the sandbox has exited.
            let code = crate::core::run(&argv);
            // _exit, not exit: this process shares its parent's stdio buffers
            // and atexit handlers, and must not run either.
            //
            // SAFETY: _exit takes no pointers and does not return.
            unsafe { libc::_exit(code) };
        }

        Ok(Sandbox { pid })
    }
}

/// Flush what this process has buffered, so the forked child does not inherit
/// and re-emit it.
fn flush_stdio() {
    use std::io::Write;
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_follow_the_shell_convention() {
        // WIFEXITED with status n.
        assert_eq!(exit_code(7 << 8), 7);
        assert_eq!(exit_code(0), 0);
        // WIFSIGNALED with signal n is 128 + n; SIGKILL is 9.
        assert_eq!(exit_code(libc::SIGKILL), 128 + 9);
    }
}
