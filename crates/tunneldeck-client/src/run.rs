//! Running short-lived tools without ever hanging on one.

use std::io::{self, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

pub struct Output {
    pub status: ExitStatus,
    /// Wiped when dropped: some tools print credentials.
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: String,
}

/// Runs to completion, or kills the process after `timeout`.
pub fn run(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    // both pipes are drained while waiting, or a full one would block it
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let status = wait(&mut child, timeout)?;
    Ok(collect(status, stdout, stderr))
}

/// Like [`run`], but the program answers for itself to the system's privacy
/// controls, instead of TunnelDeck answering for it.
///
/// macOS holds an app responsible for what the programs it starts do, and
/// keeps apps out of other apps' data. The 1Password CLI reads the 1Password
/// app's settings: a program of the same developer may, TunnelDeck may not,
/// and the CLI then finds no account. Terminals only get away with it
/// because they were given that access.
///
/// Elsewhere this is [`run`]. A working directory is refused, and an
/// environment cleared with `env_clear` would not be: leave both alone.
pub fn run_on_its_own(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    #[cfg(target_os = "macos")]
    {
        let (pid, out, err) = own::spawn(command)?;
        let stdout = drain(Some(out));
        let stderr = drain(Some(err));
        let status = own::wait(pid, timeout)?;
        Ok(collect(status, stdout, stderr))
    }
    #[cfg(not(target_os = "macos"))]
    run(command, timeout)
}

fn collect(
    status: ExitStatus,
    stdout: thread::JoinHandle<Zeroizing<Vec<u8>>>,
    stderr: thread::JoinHandle<Zeroizing<Vec<u8>>>,
) -> Output {
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    Output { status, stdout, stderr: String::from_utf8_lossy(&stderr).trim().to_owned() }
}

fn timed_out(timeout: Duration) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("no answer in {} s", timeout.as_secs()))
}

fn drain(pipe: Option<impl Read + Send + 'static>) -> thread::JoinHandle<Zeroizing<Vec<u8>>> {
    thread::spawn(move || {
        let mut buf = Zeroizing::new(Vec::with_capacity(64 * 1024));
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    })
}

fn wait(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(timed_out(timeout));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// `posix_spawn` with the one attribute `Command` cannot set.
#[cfg(target_os = "macos")]
mod own {
    use std::collections::BTreeMap;
    use std::ffi::{CString, OsStr, OsString, c_char, c_int};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, ExitStatus};
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};

    unsafe extern "C" {
        // In libSystem (libquarantine). Terminals, browsers and debuggers use
        // it to make the programs they start answer for themselves.
        fn responsibility_spawnattrs_setdisclaim(attrs: *mut libc::posix_spawnattr_t, disclaim: c_int) -> c_int;
    }

    fn check(rc: c_int) -> io::Result<()> {
        if rc == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(rc)) }
    }

    fn cstring(bytes: Vec<u8>) -> io::Result<CString> {
        CString::new(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL byte in an argument"))
    }

    fn os(s: &OsStr) -> io::Result<CString> {
        cstring(s.as_bytes().to_vec())
    }

    /// A pipe whose ends are not inherited by anything started meanwhile.
    fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe() just opened them, and nothing else owns them.
        let ends = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        for fd in [&ends.0, &ends.1] {
            // SAFETY: a valid descriptor, owned here.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(ends)
    }

    struct Attrs(libc::posix_spawnattr_t);

    impl Attrs {
        fn new() -> io::Result<Self> {
            let mut a = ptr::null_mut();
            // SAFETY: initializes `a`, which is released by Drop only if this succeeded.
            check(unsafe { libc::posix_spawnattr_init(&mut a) })?;
            Ok(Self(a))
        }
    }

    impl Drop for Attrs {
        fn drop(&mut self) {
            // SAFETY: initialized in new().
            unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
        }
    }

    struct Actions(libc::posix_spawn_file_actions_t);

    impl Actions {
        fn new() -> io::Result<Self> {
            let mut a = ptr::null_mut();
            // SAFETY: as for Attrs.
            check(unsafe { libc::posix_spawn_file_actions_init(&mut a) })?;
            Ok(Self(a))
        }
    }

    impl Drop for Actions {
        fn drop(&mut self) {
            // SAFETY: initialized in new().
            unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
        }
    }

    /// Starts the program with its standard input on /dev/null and its
    /// output in two pipes, and nothing else inherited.
    pub fn spawn(command: &Command) -> io::Result<(libc::pid_t, File, File)> {
        if command.get_current_dir().is_some() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "a working directory"));
        }
        let program = os(command.get_program())?;
        let mut args = vec![program.clone()];
        for arg in command.get_args() {
            args.push(os(arg)?);
        }
        let mut vars: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
        for (key, value) in command.get_envs() {
            match value {
                Some(value) => vars.insert(key.to_owned(), value.to_owned()),
                None => vars.remove(key),
            };
        }
        let env = vars
            .into_iter()
            .map(|(mut key, value)| {
                key.push("=");
                key.push(value);
                cstring(key.into_vec())
            })
            .collect::<io::Result<Vec<_>>>()?;
        let pointers = |v: &[CString]| -> Vec<*mut c_char> {
            v.iter().map(|s| s.as_ptr().cast_mut()).chain([ptr::null_mut()]).collect()
        };
        let (argv, envp) = (pointers(&args), pointers(&env));

        let (out_read, out_write) = pipe()?;
        let (err_read, err_write) = pipe()?;
        let mut actions = Actions::new()?;
        let mut attrs = Attrs::new()?;
        // SAFETY: valid, initialized structures and descriptors, and C
        // strings that outlive the calls.
        unsafe {
            check(libc::posix_spawn_file_actions_addopen(&mut actions.0, 0, c"/dev/null".as_ptr(), libc::O_RDONLY, 0))?;
            check(libc::posix_spawn_file_actions_adddup2(&mut actions.0, out_write.as_raw_fd(), 1))?;
            check(libc::posix_spawn_file_actions_adddup2(&mut actions.0, err_write.as_raw_fd(), 2))?;
            // only what the actions set up is inherited, and the signals are
            // as a new program expects them (Rust ignores SIGPIPE)
            let flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT | libc::POSIX_SPAWN_SETSIGDEF | libc::POSIX_SPAWN_SETSIGMASK;
            check(libc::posix_spawnattr_setflags(&mut attrs.0, flags as libc::c_short))?;
            let mut none: libc::sigset_t = 0;
            libc::sigemptyset(&mut none);
            check(libc::posix_spawnattr_setsigmask(&mut attrs.0, &none))?;
            let mut pipe_default = none;
            libc::sigaddset(&mut pipe_default, libc::SIGPIPE);
            check(libc::posix_spawnattr_setsigdefault(&mut attrs.0, &pipe_default))?;
            check(responsibility_spawnattrs_setdisclaim(&mut attrs.0, 1))?;
            let mut pid = 0;
            check(libc::posix_spawn(&mut pid, program.as_ptr(), &actions.0, &attrs.0, argv.as_ptr(), envp.as_ptr()))?;
            Ok((pid, File::from(out_read), File::from(err_read)))
        }
        // the write ends close here, so that reading ends with the program
    }

    pub fn wait(pid: libc::pid_t, timeout: Duration) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + timeout;
        let mut status = 0;
        loop {
            // SAFETY: `pid` is a child of this process, not reaped yet.
            match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
                0 => {}
                -1 => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
                _ => return Ok(ExitStatus::from_raw(status)),
            }
            if Instant::now() >= deadline {
                // SAFETY: as above; reaped right after.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &mut status, 0);
                }
                return Err(super::timed_out(timeout));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_both_streams() {
        let out = run(Command::new("/bin/sh").args(["-c", "echo out; echo err >&2; exit 3"]), Duration::from_secs(5))
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert_eq!((&out.stdout[..], out.stderr.as_str()), (&b"out\n"[..], "err"));
    }

    #[test]
    fn on_its_own_behaves_the_same() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo \"$TD_X\"; read x || echo eof; echo err >&2; exit 3"]).env("TD_X", "x y");
        let out = run_on_its_own(&mut cmd, Duration::from_secs(5)).unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert_eq!((&out.stdout[..], out.stderr.as_str()), (&b"x y\neof\n"[..], "err"));

        let mut big = Command::new("/bin/sh");
        big.args(["-c", "head -c 1000000 /dev/zero"]);
        assert_eq!(run_on_its_own(&mut big, Duration::from_secs(10)).unwrap().stdout.len(), 1_000_000);

        let started = Instant::now();
        let e = run_on_its_own(Command::new("/bin/sleep").arg("30"), Duration::from_millis(100)).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(run_on_its_own(&mut Command::new("/nonexistent"), Duration::from_secs(1)).is_err());
    }

    #[test]
    fn survives_large_output_and_kills_on_timeout() {
        let mut big = Command::new("/bin/sh");
        big.args(["-c", "head -c 1000000 /dev/zero"]);
        assert_eq!(run(&mut big, Duration::from_secs(10)).unwrap().stdout.len(), 1_000_000);

        let started = Instant::now();
        let e = run(Command::new("/bin/sleep").arg("30"), Duration::from_millis(100)).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
