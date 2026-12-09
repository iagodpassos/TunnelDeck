//! Carrying out the steps `tunneldeck_core::apply` decides on.
//!
//! The service holds a `dyn Net`: the system's in production, a fake that
//! only keeps a table in memory in tests and in development (`--dev`, which
//! changes nothing on the machine).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Mutex, MutexGuard};

use tunneldeck_core::apply::{Action, DnsSetting};
use tunneldeck_core::ipsec::kernel::Kernel;
use tunneldeck_core::routes::{Gateway, Route, RouteFlags, RouteSnapshot};
use tunneldeck_core::system::{DnsKey, Interface};

use crate::{Error, Result};

pub trait Net: Send + Sync {
    fn route_table(&self) -> Result<RouteSnapshot>;
    fn interfaces(&self) -> Result<Vec<Interface>>;
    /// Every service's DNS entry, its own among them.
    fn dns_keys(&self) -> Result<Vec<DnsKey>>;
    /// Deleting something that is already gone succeeds.
    fn execute(&self, action: &Action) -> Result<()>;
    /// Removes what a charon that did not stop left in the kernel.
    fn forget_ipsec(&self, kernel: &Kernel) -> Result<()>;
    /// Gives a tunnel's interface its address (point to point, to itself)
    /// and MTU, and brings it up: openconnect leaves that to its script.
    fn set_address(&self, iface: &str, addr: Ipv4Addr, mtu: u16) -> Result<()>;
    /// On Linux, the interface an IPsec tunnel goes through, made anew and
    /// up (see `tunneldeck_core::ipsec::config::Platform`).
    fn add_xfrm(&self, iface: &str, if_id: u32) -> Result<()>;
    /// Takes it away; one that is not there is as good as gone.
    fn delete_xfrm(&self, iface: &str) -> Result<()>;
}

/// The machine's own network configuration.
pub struct System;

impl Net for System {
    fn route_table(&self) -> Result<RouteSnapshot> {
        crate::route_table()
    }

    fn interfaces(&self) -> Result<Vec<Interface>> {
        crate::interfaces()
    }

    fn dns_keys(&self) -> Result<Vec<DnsKey>> {
        crate::dns_keys()
    }

    fn execute(&self, action: &Action) -> Result<()> {
        crate::platform::execute(action)
    }

    fn forget_ipsec(&self, kernel: &Kernel) -> Result<()> {
        crate::platform::forget_ipsec(kernel)
    }

    fn set_address(&self, iface: &str, addr: Ipv4Addr, mtu: u16) -> Result<()> {
        crate::platform::set_address(iface, addr, mtu)
    }

    #[cfg(target_os = "linux")]
    fn add_xfrm(&self, iface: &str, if_id: u32) -> Result<()> {
        crate::platform::add_xfrm(iface, if_id)
    }

    #[cfg(target_os = "linux")]
    fn delete_xfrm(&self, iface: &str) -> Result<()> {
        crate::platform::delete_xfrm(iface)
    }

    #[cfg(not(target_os = "linux"))]
    fn add_xfrm(&self, _iface: &str, _if_id: u32) -> Result<()> {
        Err(Error::Unsupported("XFRM interfaces"))
    }

    #[cfg(not(target_os = "linux"))]
    fn delete_xfrm(&self, _iface: &str) -> Result<()> {
        Ok(())
    }
}

/// A routing table and DNS entries in memory.
#[derive(Default)]
pub struct FakeNet {
    state: Mutex<FakeState>,
}

#[derive(Default)]
pub struct FakeState {
    pub table: RouteSnapshot,
    pub interfaces: Vec<Interface>,
    pub dns: BTreeMap<String, DnsSetting>,
    /// Every step carried out, in order.
    pub done: Vec<Action>,
    /// What was removed of an IPsec tunnel's, in the kernel.
    pub ipsec_forgotten: Vec<Kernel>,
    /// XFRM interfaces made.
    pub xfrm_made: usize,
}

impl FakeNet {
    pub fn new(table: RouteSnapshot, interfaces: Vec<Interface>) -> Self {
        Self { state: Mutex::new(FakeState { table, interfaces, ..Default::default() }) }
    }

    pub fn state(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Net for FakeNet {
    fn route_table(&self) -> Result<RouteSnapshot> {
        Ok(self.state().table.clone())
    }

    fn interfaces(&self) -> Result<Vec<Interface>> {
        Ok(self.state().interfaces.clone())
    }

    fn dns_keys(&self) -> Result<Vec<DnsKey>> {
        Ok(self
            .state()
            .dns
            .values()
            .map(|d| DnsKey {
                service: d.key.clone(),
                servers: d.servers.iter().map(|&s| s.into()).collect(),
                match_domains: d.domains.clone(),
                search_domains: if d.match_only { Vec::new() } else { d.domains.clone() },
                iface: Some(d.iface.clone()),
            })
            .collect())
    }

    fn execute(&self, action: &Action) -> Result<()> {
        let mut s = self.state();
        let up = RouteFlags { up: true, ..Default::default() };
        match action {
            Action::AddRoute { dest, iface } => {
                if !s.table.exact(dest).is_empty() {
                    return Err(Error::Other { what: "route", reason: "File exists".into() });
                }
                let route = Route { dest: *dest, gateway: Gateway::Link(iface.clone()), iface: iface.clone(), flags: up };
                s.table.routes.push(route);
            }
            Action::DeleteRoute { dest, iface } => {
                s.table.routes.retain(|r| !(r.dest == *dest && &r.iface == iface));
            }
            Action::AddPin { dest, gateway } => {
                if !s.table.exact(dest).is_empty() {
                    return Err(Error::Other { what: "route", reason: "File exists".into() });
                }
                let iface = s.table.physical_default().map_or_else(|| "en0".to_owned(), |r| r.iface.clone());
                let flags = RouteFlags { gateway: true, ..up };
                s.table.routes.push(Route { dest: *dest, gateway: Gateway::Addr(*gateway), iface, flags });
            }
            Action::DeletePin { dest, gateway } => {
                s.table.routes.retain(|r| !(r.dest == *dest && r.gateway == Gateway::Addr(*gateway)));
            }
            Action::SetDns(dns) => {
                s.dns.insert(dns.key.clone(), dns.clone());
            }
            Action::RemoveDns { key } => {
                s.dns.remove(key);
            }
            Action::FlushDnsCache => {}
        }
        s.done.push(action.clone());
        Ok(())
    }

    fn forget_ipsec(&self, kernel: &Kernel) -> Result<()> {
        self.state().ipsec_forgotten.push(kernel.clone());
        Ok(())
    }

    fn add_xfrm(&self, iface: &str, _if_id: u32) -> Result<()> {
        iface_name(iface)?;
        let mut s = self.state();
        s.interfaces.retain(|i| i.name != iface);
        s.interfaces.push(Interface { name: iface.to_owned(), ipv4: Vec::new() });
        s.xfrm_made += 1;
        Ok(())
    }

    fn delete_xfrm(&self, iface: &str) -> Result<()> {
        self.state().interfaces.retain(|i| i.name != iface);
        Ok(())
    }

    fn set_address(&self, iface: &str, addr: Ipv4Addr, _mtu: u16) -> Result<()> {
        iface_name(iface)?;
        let mut s = self.state();
        match s.interfaces.iter_mut().find(|i| i.name == iface) {
            Some(i) => i.ipv4 = vec![addr],
            None => return Err(Error::Other { what: "interface", reason: format!("{iface} does not exist") }),
        }
        Ok(())
    }
}

/// An interface name as the kernel allows them (`utun9`, `en0`, `enp0s5`,
/// `br-1a2b`), checked before it goes to the system: at most 15 bytes of
/// letters, digits, `_`, `.` and `-`, the first a letter or digit (never an
/// option, never `.` or `..`).
pub(crate) fn iface_name(name: &str) -> Result<&str> {
    let ok = name.len() <= 15
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok { Ok(name) } else { Err(Error::Other { what: "interface", reason: format!("{name:?}") }) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_behaves_like_the_kernel() {
        let net = FakeNet::default();
        let dest = "10.1.0.0/16".parse().unwrap();
        let add = Action::AddRoute { dest, iface: "utun9".into() };
        net.execute(&add).unwrap();
        assert!(net.execute(&add).is_err());
        let delete = Action::DeleteRoute { dest, iface: "utun9".into() };
        net.execute(&delete).unwrap();
        net.execute(&delete).unwrap();
        assert!(net.route_table().unwrap().routes.is_empty());
        assert_eq!(net.state().done, [add, delete.clone(), delete]);
    }

    #[test]
    fn interface_names() {
        for ok in ["utun9", "en0", "ppp12", "bridge100", "enp0s5", "wlp2s0", "br-1a2b3c4d5e6f", "vlan.10", "tun_x"] {
            assert!(iface_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "utun9 ", "utun9;x", "../en0", ".", "..", "-x", "_x", "en/0", "a:1", "abcdefghijklmn12"] {
            assert!(iface_name(bad).is_err(), "{bad:?}");
        }
    }
}
