//! What the service needs to reach a FortiGate's SSL VPN, which it does
//! through openconnect: where the gateway is, and the command line for it.
//! What openconnect prints and what its hook reports are read as for any
//! other openconnect tunnel ([`crate::openconnect`]).

pub mod config;
