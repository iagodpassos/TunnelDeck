//! A pre-shared key and a user's login, XAuth in IKEv1 and EAP in IKEv2
//! (FortiGate's IPsec), through a
//! charon of the service's own, driven over VICI.

pub mod config;
pub mod kernel;
pub mod output;
pub mod sa;

/// On Linux, the interface an IPsec tunnel goes through, and the id its SAs
/// and policies carry (see `config::Platform`). One IPsec connection at a
/// time, so one name.
pub const XFRM_IFACE: &str = "tdipsec0";
pub const XFRM_IF_ID: u32 = 0x7464_6970;
