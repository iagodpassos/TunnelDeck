//! What TunnelDeck needs from the operating system.
//!
//! Each platform module exports the same functions; everything that decides
//! anything lives in `tunneldeck-core`.

use std::io;

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
pub mod net;
mod unix;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;

pub use platform::{Peer, dns_keys, process_started, processes, resolv_conf_head, resolvers, route_table};
pub use unix::interfaces;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{what}: {source}")]
    Io { what: &'static str, source: io::Error },
    #[error("{what}: {reason}")]
    Other { what: &'static str, reason: String },
    #[error("{0} is not supported on this system yet")]
    Unsupported(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn last_os(what: &'static str) -> Self {
        Error::Io { what, source: io::Error::last_os_error() }
    }
}
