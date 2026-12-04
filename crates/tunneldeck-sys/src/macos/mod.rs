// The routing message parser is plain byte handling and is tested
// everywhere; the rest only exists on macOS.
mod rtmsg;

#[cfg(target_os = "macos")]
mod apply;
#[cfg(target_os = "macos")]
mod dns;
#[cfg(target_os = "macos")]
mod peer;
#[cfg(target_os = "macos")]
mod processes;
#[cfg(target_os = "macos")]
mod routes;

#[cfg(target_os = "macos")]
pub use {
    apply::{execute, forget_ipsec, set_address},
    dns::{dns_keys, resolv_conf_head, resolvers},
    peer::Peer,
    processes::{process_started, processes},
    routes::route_table,
};
