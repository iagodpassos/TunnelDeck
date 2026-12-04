//! IKEv1 with a pre-shared key and XAuth (FortiGate's IPsec), through a
//! charon of the service's own, driven over VICI.

pub mod config;
pub mod kernel;
pub mod output;
pub mod sa;
