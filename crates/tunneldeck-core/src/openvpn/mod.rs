//! What the service needs to run openvpn: the configuration it accepts, the
//! management interface it drives openvpn through, and what the server
//! announces when it connects.

pub mod config;
pub mod mgmt;
pub mod push;
