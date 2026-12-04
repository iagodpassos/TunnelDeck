//! Linux support is being written; only what is trivial is here so far.

use std::os::fd::{AsFd, AsRawFd};

use tunneldeck_core::routes::RouteSnapshot;
use tunneldeck_core::system::{DnsKey, Process, Resolver};

use crate::{Error, Result};

/// Comes with the Linux service (netlink and systemd-resolved).
pub fn execute(_action: &tunneldeck_core::apply::Action) -> Result<()> {
    Err(Error::Unsupported("changing routes and DNS"))
}

/// Comes with the Linux service.
pub fn set_address(_iface: &str, _addr: std::net::Ipv4Addr, _mtu: u16) -> Result<()> {
    Err(Error::Unsupported("configuring a tunnel's interface"))
}

/// Comes with IPsec on Linux (XFRM).
pub fn forget_ipsec(_kernel: &tunneldeck_core::ipsec::kernel::Kernel) -> Result<()> {
    Err(Error::Unsupported("IPsec"))
}

/// When a process started, in clock ticks since boot (`/proc/<pid>/stat`).
pub fn process_started(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // the name, in parentheses, may hold spaces: count from after it
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

pub fn route_table() -> Result<RouteSnapshot> {
    Err(Error::Unsupported("reading the routing table"))
}

pub fn dns_keys() -> Result<Vec<DnsKey>> {
    Err(Error::Unsupported("reading the DNS configuration"))
}

pub fn resolvers() -> Result<Vec<Resolver>> {
    Err(Error::Unsupported("reading the DNS configuration"))
}

/// Distributions manage `resolv.conf` in too many ways to judge it.
pub fn resolv_conf_head() -> Option<String> {
    None
}

pub fn processes() -> Result<Vec<Process>> {
    let dir = std::fs::read_dir("/proc").map_err(|source| Error::Io { what: "/proc", source })?;
    Ok(dir
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|e| parse_stat(&std::fs::read_to_string(e.path().join("stat")).ok()?))
        .collect())
}

/// `pid (name) state ppid ...`, where the name may itself hold parentheses.
fn parse_stat(stat: &str) -> Option<Process> {
    let (pid, rest) = stat.split_once(" (")?;
    let (name, rest) = rest.rsplit_once(") ")?;
    let ppid = rest.split(' ').nth(1)?;
    Some(Process { pid: pid.parse().ok()?, ppid: ppid.parse().ok()?, name: name.to_owned() })
}

pub struct Peer {
    pub uid: u32,
    pid: i32,
}

impl Peer {
    pub fn of(socket: impl AsFd) -> Result<Self> {
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `len` is the size of `cred`.
        let rc = unsafe {
            libc::getsockopt(
                socket.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(Error::last_os("peer credentials"));
        }
        Ok(Self { uid: cred.uid, pid: cred.pid })
    }

    /// Whether the process runs one of these executables (absolute paths,
    /// which a package installs where only root can write).
    pub fn is_one_of(&self, executables: &[String]) -> Result<bool> {
        let exe = std::fs::read_link(format!("/proc/{}/exe", self.pid))
            .map_err(|source| Error::Io { what: "peer executable", source })?;
        Ok(executables.iter().any(|e| exe.as_os_str() == e.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_lines() {
        let p = parse_stat("42 (a) (b)) S 7 42 42 0").unwrap();
        assert_eq!((p.pid, p.ppid, p.name.as_str()), (42, 7, "a) (b)"));
        assert!(parse_stat("").is_none());
    }

    #[test]
    fn sees_itself() {
        let all = processes().unwrap();
        assert!(all.iter().any(|p| p.pid == std::process::id()));
    }
}
