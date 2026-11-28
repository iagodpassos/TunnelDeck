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
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    Ok(Output { status, stdout, stderr: String::from_utf8_lossy(&stderr).trim().to_owned() })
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
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no answer in {} s", timeout.as_secs())));
        }
        thread::sleep(Duration::from_millis(20));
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
