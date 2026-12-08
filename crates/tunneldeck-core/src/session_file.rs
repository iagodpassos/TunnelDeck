//! The `key="value"` session files the shell scripts keep in
//! `~/.local/state/vpn/<conn>.session`.
//!
//! They are read so that a VPN started by a script shows up as such. The
//! files are data from another program: anything malformed is ignored.

use serde::{Deserialize, Serialize};

use crate::cidr::{self, Ipv4Cidr};
use crate::profile::{CredentialRef, Profile};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFile {
    pub conn: String,
    pub stack: String,
    pub iface: String,
    #[serde(default)]
    pub routes: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub pid: Option<u32>,
}

/// Whether a script's connection is the one `profile` describes: named
/// after the profile, or with the name the scripts derive from the item.
pub fn is_connection_of(conn: &str, profile: &Profile) -> bool {
    let named = conn.strip_prefix("vpn-").unwrap_or(conn) == profile.id;
    match &profile.credential {
        CredentialRef::OnePassword { item, .. } => named || conn == conn_of_item(item),
        // the scripts only ever read 1Password
        CredentialRef::Local { .. } => named,
    }
}

/// Lowercase, with every run of *bytes* outside `a-z0-9` turned into one
/// `-`: unlike a profile id, accented letters are lost ("São" -> "s-o").
fn conn_of_item(item: &str) -> String {
    let dashed: String =
        item.bytes().map(|b| b.to_ascii_lowercase()).map(|b| if b.is_ascii_alphanumeric() { b as char } else { '-' }).collect();
    dashed.split('-').filter(|w| !w.is_empty()).collect::<Vec<_>>().join("-")
}

/// `None` when the file does not name a connection and its interface.
pub fn parse(text: &str) -> Option<SessionFile> {
    let mut s = SessionFile::default();
    for line in text.lines() {
        let Some((key, value)) = line.trim().split_once('=') else { continue };
        let value = value.trim().trim_matches('"');
        match key {
            "conn" => s.conn = value.to_owned(),
            "stack" => s.stack = value.to_owned(),
            "iface" => s.iface = value.to_owned(),
            "routes" => s.routes = cidr::parse_list(value).unwrap_or_default(),
            "pid" => s.pid = value.parse().ok(),
            _ => {}
        }
    }
    (!s.conn.is_empty() && !s.iface.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_session() {
        let s = parse(
            "conn=\"vpn-acme\"\nstack=\"openfortivpn\"\niface=\"ppp0\"\n\
             routes=\"10.99.0.0/24 10.99.1.0/24\"\npinned=\"\"\npid=\"4242\"\n",
        )
        .unwrap();
        assert_eq!((s.conn.as_str(), s.stack.as_str(), s.iface.as_str()), ("vpn-acme", "openfortivpn", "ppp0"));
        assert_eq!(s.routes.len(), 2);
        assert_eq!(s.pid, Some(4242));
    }

    #[test]
    fn connection_names() {
        assert_eq!(conn_of_item("VPN Filial São João"), "vpn-filial-s-o-jo-o");
        assert_eq!(conn_of_item(" VPN  ACME (2) "), "vpn-acme-2");
        let profile: Profile = serde_json::from_str(
            r#"{"id": "sao-joao", "name": "São João", "stack": "forti",
                "credential": {"source": "1password", "vault": "Work", "item": "VPN Filial São João"}}"#,
        )
        .unwrap();
        for conn in ["sao-joao", "vpn-sao-joao", "vpn-filial-s-o-jo-o"] {
            assert!(is_connection_of(conn, &profile), "{conn}");
        }
        assert!(!is_connection_of("vpn-filial", &profile));
    }

    #[test]
    fn tolerates_garbage() {
        assert!(parse("").is_none());
        assert!(parse("conn=\"x\"\n").is_none());
        let s = parse("conn=\"x\"\niface=\"utun4\"\nroutes=\"nope\"\npid=\"\"\nnoise\n").unwrap();
        assert!(s.routes.is_empty() && s.pid.is_none());
    }
}
