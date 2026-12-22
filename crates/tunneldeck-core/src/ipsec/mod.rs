//! A pre-shared key and a user's login, XAuth in IKEv1 and EAP in IKEv2
//! (FortiGate's IPsec), through a
//! charon of the service's own, driven over VICI.

pub mod config;
pub mod kernel;
pub mod output;
pub mod sa;

/// On Linux, each IPsec tunnel goes through an interface of its own, and its
/// SAs and policies carry that interface's id (see `config::Platform`): the
/// names and ids are numbered from these, by the place the service gave the
/// tunnel.
pub const XFRM_IFACE: &str = "tdipsec";
pub const XFRM_IF_ID: u32 = 0x7464_6970;

/// The interface and id of the tunnel in this place.
pub fn xfrm(slot: u8) -> (String, u32) {
    (format!("{XFRM_IFACE}{slot}"), XFRM_IF_ID + u32::from(slot))
}
