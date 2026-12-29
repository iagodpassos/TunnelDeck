//! The tunnel once it is open: bytes between the gateway and a `pppd`,
//! which makes the interface and speaks PPP through a terminal of its own.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use tunneldeck_core::sonicwall::frame::{Decoder, FrameError, Sniffer, encode};

/// Where the systems keep it. It is run as it is, by root: only root may
/// be able to change it.
const PPPD: [&str; 2] = ["/usr/sbin/pppd", "/usr/bin/pppd"];

/// What the gateway's side of the tunnel is, to the loop that carries it.
pub trait Wire {
    fn fd(&self) -> RawFd;
    /// Takes what arrived; `false` once the gateway closed.
    fn take(&mut self, into: &mut Vec<u8>) -> io::Result<bool>;
    fn queue(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Sends what it can of what is queued.
    fn send(&mut self) -> io::Result<()>;
    fn pending(&self) -> bool;
}

pub struct TlsWire {
    conn: ClientConnection,
    sock: TcpStream,
}

impl TlsWire {
    /// The connection after the request that opens the tunnel went out.
    pub fn new(mut conn: ClientConnection, sock: TcpStream) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        // what pppd writes is held back instead (see `pump`)
        conn.set_buffer_limit(None);
        Ok(Self { conn, sock })
    }
}

impl Wire for TlsWire {
    fn fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    fn take(&mut self, into: &mut Vec<u8>) -> io::Result<bool> {
        loop {
            match self.conn.read_tls(&mut self.sock) {
                Ok(0) => return Ok(false),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
            let mut buf = [0u8; 16 * 1024];
            loop {
                match self.conn.reader().read(&mut buf) {
                    Ok(0) => return Ok(false),
                    Ok(n) => into.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    // closed without saying so first
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                    Err(e) => return Err(e),
                }
            }
        }
    }

    fn queue(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(bytes)
    }

    fn send(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn pending(&self) -> bool {
        self.conn.wants_write()
    }
}

/// The `pppd` to run, when it is one only root can change.
pub fn pppd() -> Result<PathBuf, String> {
    let path = PPPD.iter().map(Path::new).find(|p| p.exists()).ok_or("pppd was not found: install the ppp package")?;
    let path = path.canonicalize().map_err(|e| format!("{}: {e}", path.display()))?;
    for p in path.ancestors() {
        let meta = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        crate::config::check_trusted(meta.uid(), meta.mode(), meta.is_symlink())
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(path)
}

/// How much of what `pppd` says is kept: a link that flaps says it forever.
const MAX_PPPD_LINES: usize = 200;

/// A line for the connection's log.
fn note(what: String) {
    use std::io::Write;
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{}", tunneldeck_core::sonicwall::output::Line::Note(what));
    let _ = out.flush();
}

/// What went through the tunnel, for the log when it ends.
#[derive(Default)]
pub struct Carried {
    pub pieces_in: u64,
    pub bytes_in: u64,
    pub pieces_out: u64,
    pub bytes_out: u64,
    /// How the first piece from each end begins: the framing, never data.
    pub first_in: Vec<u8>,
    pub first_out: Vec<u8>,
}

impl std::fmt::Display for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        write!(
            f,
            "from the gateway {} piece(s), {} byte(s), first {}; to it {} piece(s), {} byte(s), first {}",
            self.pieces_in,
            self.bytes_in,
            hex(&self.first_in),
            self.pieces_out,
            self.bytes_out,
            hex(&self.first_out)
        )
    }
}

static ASKED: AtomicBool = AtomicBool::new(false);

extern "C" fn asked(_: libc::c_int) {
    ASKED.store(true, Ordering::Relaxed);
}

/// `tunneldeckd nx-pppd`: runs `pppd` on the terminal it was given and ends
/// it when asked to, or when the tunnel that started this is gone. A tunnel
/// that is killed cannot end its `pppd`, and `pppd` (which takes the
/// terminal for a line with no modem) would hold the interface until it
/// gave the link up by itself. The exit status is `pppd`'s.
///
/// The routes and the DNS stay with the service: `pppd` only makes the
/// link, with the address the gateway gives it.
pub fn keep() -> i32 {
    // SAFETY: plain system calls; the handler only sets an atomic.
    let tunnel = unsafe {
        libc::signal(libc::SIGTERM, asked as extern "C" fn(libc::c_int) as usize);
        libc::signal(libc::SIGINT, asked as extern "C" fn(libc::c_int) as usize);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::getppid()
    };
    let started = pppd().and_then(|program| {
        Command::new(program)
            .args([
                "nodetach",
                "noauth",
                "local",
                "noipdefault",
                "ipcp-accept-local",
                "nodefaultroute",
                // some gateways answer compression requests wrongly
                "noccp",
                "lcp-echo-interval",
                "10",
                "lcp-echo-failure",
                "3",
                // what it negotiates goes to the connection's log: no
                // password passes through it (`noauth`)
                "debug",
                "logfd",
                "2",
            ])
            .spawn()
            .map_err(|e| e.to_string())
    });
    let mut child = match started {
        Ok(child) => child,
        Err(e) => {
            eprintln!("cannot start pppd: {e}");
            return 1;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) => {}
            Err(_) => return 1,
        }
        // SAFETY: a plain system call.
        let orphan = unsafe { libc::getppid() } != tunnel;
        if orphan || ASKED.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // SAFETY: the pid of a child not yet waited for.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        if let Ok(Some(status)) = child.try_wait() {
            return status.code().unwrap_or(1);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    1
}

/// A `pppd` at the other end of a terminal.
pub struct Ppp {
    child: Child,
    pub terminal: File,
}

impl Ppp {
    /// `keeper` is this program, which runs `pppd` as `nx-pppd` ([`keep`]):
    /// what is at the other end of the terminal is that `pppd`.
    pub fn start(keeper: &Path) -> io::Result<Self> {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: both point at integers of this frame; the rest may be null.
        let made = unsafe {
            libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        if made != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openpty just made them, and nothing else owns them.
        let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // SAFETY: a file descriptor of this process, and flags only.
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        let child = Command::new(keeper)
            .arg("nx-pppd")
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .current_dir("/")
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave))
            .stderr(Stdio::piped())
            .spawn()?;
        let mut child = child;
        if let Some(said) = child.stderr.take() {
            std::thread::spawn(move || {
                use std::io::BufRead;
                for line in io::BufReader::new(said).lines().map_while(Result::ok).take(MAX_PPPD_LINES) {
                    note(format!("pppd: {line}"));
                }
            });
        }
        Ok(Self { child, terminal: File::from(master) })
    }

    /// Asks it to hang up, and waits for it; insists if it does not.
    pub fn stop(mut self) {
        // SAFETY: the pid of a child not yet waited for.
        unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until {
            if matches!(self.child.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// Asked to stop.
    Stopped,
    /// The gateway closed the tunnel.
    Closed,
    /// The gateway did not open it.
    Refused(String),
    /// `pppd` ended, or hung up.
    Hangup,
    Failed(String),
}

fn write_all(fd: RawFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        // SAFETY: a buffer of this frame and its length.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        bytes = &bytes[n as usize..];
    }
    Ok(())
}

/// Carries the tunnel until one of its ends is gone or `stop` is set (a
/// signal interrupts the wait). `terminal` is pppd's; `address` hears the
/// address the gateway gives this end.
pub fn pump(
    wire: &mut dyn Wire,
    terminal: RawFd,
    stop: &AtomicBool,
    address: &mut dyn FnMut(Ipv4Addr),
    carried: &mut Carried,
) -> End {
    let failed = |e: io::Error| End::Failed(e.to_string());
    let mut decoder = Decoder::default();
    let mut sniffer = Sniffer::default();
    let (mut inbox, mut framed) = (Vec::new(), Vec::new());
    let mut buf = [0u8; 8192];
    loop {
        if stop.load(Ordering::Relaxed) {
            return End::Stopped;
        }
        // while the gateway does not take what was written, pppd is not read:
        // it then holds its own writing back
        let held = wire.pending();
        let mut fds = [
            libc::pollfd { fd: wire.fd(), events: libc::POLLIN | if held { libc::POLLOUT } else { 0 }, revents: 0 },
            libc::pollfd { fd: terminal, events: if held { 0 } else { libc::POLLIN }, revents: 0 },
        ];
        // SAFETY: an array of this frame and its length.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return failed(e);
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            inbox.clear();
            let open = match wire.take(&mut inbox) {
                Ok(open) => open,
                Err(e) => return failed(e),
            };
            decoder.push(&inbox);
            loop {
                match decoder.piece() {
                    Ok(Some(piece)) => {
                        if carried.pieces_in == 0 {
                            carried.first_in = piece.iter().take(12).copied().collect();
                        }
                        carried.pieces_in += 1;
                        carried.bytes_in += piece.len() as u64;
                        if let Some(addr) = sniffer.take(&piece) {
                            address(addr);
                        }
                        if write_all(terminal, &piece).is_err() {
                            return End::Hangup;
                        }
                    }
                    Ok(None) => break,
                    Err(FrameError::Refused(said)) => return End::Refused(said),
                    Err(e) => return End::Failed(e.to_string()),
                }
            }
            if !open {
                return End::Closed;
            }
        }
        if fds[1].revents & libc::POLLIN != 0 {
            // SAFETY: a buffer of this frame and its length.
            let n = unsafe { libc::read(terminal, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                let e = io::Error::last_os_error();
                if n < 0 && e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return End::Hangup;
            }
            if carried.pieces_out == 0 {
                carried.first_out = buf[..n as usize].iter().take(12).copied().collect();
            }
            carried.pieces_out += 1;
            carried.bytes_out += n as u64;
            framed.clear();
            encode(&buf[..n as usize], &mut framed);
            if let Err(e) = wire.queue(&framed) {
                return failed(e);
            }
        } else if fds[1].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            return End::Hangup;
        }
        if let Err(e) = wire.send() {
            return failed(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    /// The gateway's side without TLS.
    struct Plain {
        sock: UnixStream,
        out: Vec<u8>,
    }

    impl Wire for Plain {
        fn fd(&self) -> RawFd {
            self.sock.as_raw_fd()
        }

        fn take(&mut self, into: &mut Vec<u8>) -> io::Result<bool> {
            let mut buf = [0u8; 4096];
            loop {
                match self.sock.read(&mut buf) {
                    Ok(0) => return Ok(false),
                    Ok(n) => into.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                    Err(e) => return Err(e),
                }
            }
        }

        fn queue(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.out.extend_from_slice(bytes);
            Ok(())
        }

        fn send(&mut self) -> io::Result<()> {
            while !self.out.is_empty() {
                match self.sock.write(&self.out) {
                    Ok(n) => drop(self.out.drain(..n)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }

        fn pending(&self) -> bool {
            !self.out.is_empty()
        }
    }

    /// The loop on a thread, between a gateway and a pppd that are the test.
    fn carried() -> (UnixStream, UnixStream, std::thread::JoinHandle<(End, Vec<Ipv4Addr>)>) {
        let (gateway, ours) = UnixStream::pair().unwrap();
        let (pppd, terminal) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let task = std::thread::spawn(move || {
            let mut wire = Plain { sock: ours, out: Vec::new() };
            let mut seen = Vec::new();
            let stop = AtomicBool::new(false);
            let end = pump(&mut wire, terminal.as_raw_fd(), &stop, &mut |a| seen.push(a), &mut Carried::default());
            (end, seen)
        });
        (gateway, pppd, task)
    }

    #[test]
    fn carries_both_ways_and_hears_the_address() {
        let (mut gateway, mut pppd, task) = carried();
        // from pppd to the gateway, each piece after its size
        pppd.write_all(b"\x7e\xff\x7d\x23hello\x7e").unwrap();
        let mut got = [0u8; 14];
        gateway.read_exact(&mut got).unwrap();
        assert_eq!(&got[..4], &[0, 0, 0, 10]);
        assert_eq!(&got[4..], b"\x7e\xff\x7d\x23hello\x7e");

        // from the gateway: the frame that settles 10.20.9.7, in two halves
        let ack = [0x7e, 0xff, 0x7d, 0x23, 0x80, 0x21, 0x02, 0x7d, 0x21, 0x7d, 0x20, 0x7d, 0x2a];
        let rest = [0x7d, 0x23, 0x7d, 0x26, 0x7d, 0x2a, 0x7d, 0x34, 0x7d, 0x29, 0x7d, 0x27, 0xaa, 0xbb, 0x7e];
        let mut wire = Vec::new();
        encode(&ack, &mut wire);
        encode(&rest, &mut wire);
        gateway.write_all(&wire).unwrap();
        let mut through = vec![0u8; ack.len() + rest.len()];
        pppd.read_exact(&mut through).unwrap();
        assert_eq!(through, [&ack[..], &rest[..]].concat());

        drop(gateway);
        let (end, seen) = task.join().unwrap();
        assert_eq!(end, End::Closed);
        assert_eq!(seen, [Ipv4Addr::new(10, 20, 9, 7)]);
    }

    #[test]
    fn ends_when_pppd_hangs_up_or_the_gateway_refuses() {
        let (_gateway, pppd, task) = carried();
        drop(pppd);
        assert_eq!(task.join().unwrap().0, End::Hangup);

        let (mut gateway, _pppd, task) = carried();
        gateway.write_all(b"HTTP/1.0 403 Forbidden\r\n\r\n").unwrap();
        assert_eq!(task.join().unwrap().0, End::Refused("Forbidden".into()));
    }
}
