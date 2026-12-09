//! Linux: routes and interfaces over netlink, split DNS through
//! systemd-resolved, processes and peers from /proc.

// The routing messages and the DNS records are plain data, tested on every
// system; the rest only exists on Linux.
mod dns;
mod rtnl;

#[cfg(target_os = "linux")]
mod apply;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
mod procs;
#[cfg(target_os = "linux")]
mod resolved;

#[cfg(target_os = "linux")]
pub use {
    apply::{add_xfrm, delete_xfrm, execute, forget_ipsec, route_table, set_address},
    procs::{Peer, process_started, processes},
    resolved::{dns_keys, resolv_conf_head, resolvers},
};
