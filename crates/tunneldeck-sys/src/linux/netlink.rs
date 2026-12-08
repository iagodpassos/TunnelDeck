//! A netlink socket to the kernel's routing, and interface indexes.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::rtnl::{self, Malformed, NLMSG_DONE, NLMSG_ERROR};
use crate::{Error, Result};

/// The most one read returns: the kernel sends at most 32 KiB at a time.
const BUFFER: usize = 64 * 1024;

pub struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    pub fn open() -> Result<Self> {
        // SAFETY: plain call.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
        if fd < 0 {
            return Err(Error::last_os("netlink socket"));
        }
        // SAFETY: a new descriptor, owned from here on.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // an answer that never comes must not hold the service
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        // SAFETY: the size given is that of `timeout`.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(Error::last_os("netlink socket"));
        }
        Ok(Self { fd, seq: 0 })
    }

    fn send(&mut self, build: impl FnOnce(u32) -> Vec<u8>) -> Result<u32> {
        self.seq = self.seq.wrapping_add(1);
        let msg = build(self.seq);
        // SAFETY: zero is a valid sockaddr_nl: the kernel, port 0.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `msg` and `kernel` outlive the call, with the sizes given.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&raw const kernel).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(Error::last_os("netlink send"));
        }
        Ok(self.seq)
    }

    fn receive<'b>(&self, buf: &'b mut [u8]) -> Result<&'b [u8]> {
        loop {
            // SAFETY: `buf` is writable for its length.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n >= 0 {
                return Ok(&buf[..n as usize]);
            }
            let source = io::Error::last_os_error();
            if source.kind() != io::ErrorKind::Interrupted {
                return Err(Error::Io { what: "netlink receive", source });
            }
        }
    }

    /// The bodies of the messages of `kind` a dump returned.
    pub fn dump(&mut self, build: impl FnOnce(u32) -> Vec<u8>, kind: u16) -> Result<Vec<Vec<u8>>> {
        let seq = self.send(build)?;
        let mut buf = vec![0u8; BUFFER];
        let mut out = Vec::new();
        loop {
            let read = self.receive(&mut buf)?;
            for reply in rtnl::replies(read).map_err(malformed)? {
                if reply.seq != seq {
                    continue;
                }
                match reply.kind {
                    NLMSG_DONE => return Ok(out),
                    NLMSG_ERROR => {
                        let source = io::Error::from_raw_os_error(reply.errno().unwrap_or(0));
                        return Err(Error::Io { what: "netlink dump", source });
                    }
                    k if k == kind => out.push(reply.body.to_vec()),
                    _ => {}
                }
            }
        }
    }

    /// Sends a change and waits for the kernel's answer: its error number,
    /// if any, as an `io::Error`, for the caller to tell `EEXIST` or `ESRCH`.
    pub fn ask(&mut self, build: impl FnOnce(u32) -> Vec<u8>) -> Result<io::Result<()>> {
        let seq = self.send(build)?;
        let mut buf = vec![0u8; BUFFER];
        loop {
            let read = self.receive(&mut buf)?;
            for reply in rtnl::replies(read).map_err(malformed)? {
                if reply.seq == seq
                    && let Some(errno) = reply.errno()
                {
                    return Ok(if errno == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(errno)) });
                }
            }
        }
    }
}

fn malformed(Malformed(reason): Malformed) -> Error {
    Error::Other { what: "netlink", reason: reason.into() }
}

/// Every interface's name, by index.
pub fn index_names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    // SAFETY: on success, a list ending with a zero index, valid until
    // if_freenameindex, below.
    unsafe {
        let head = libc::if_nameindex();
        if head.is_null() {
            return out;
        }
        let mut entry = head;
        while (*entry).if_index != 0 {
            out.insert((*entry).if_index, CStr::from_ptr((*entry).if_name).to_string_lossy().into_owned());
            entry = entry.add(1);
        }
        libc::if_freenameindex(head);
    }
    out
}

/// The index of the interface with this name, if there is one.
pub fn index_of(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: a valid C string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}
