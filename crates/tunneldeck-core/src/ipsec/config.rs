//! What the service loads into its charon, from typed fields: the
//! connection, its secrets, and charon's own configuration. Nothing the user
//! wrote reaches charon as text.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cidr::Ipv4Cidr;
use crate::secret::Secret;
use crate::validate::{self, Invalid};
use crate::vici::Message;

/// The plugins charon loads, and nothing else: no `stroke` (it reads
/// `ipsec.secrets` and runs `_updown`), no `updown`, no `osx-attr` or
/// `resolve` (they would make the gateway's DNS the system's), no `curl`.
const COMMON: &[&str] = &["nonce", "x509", "revocation", "constraints", "pubkey", "pkcs1", "pem", "openssl", "pkcs8"];
const THEN: &[&str] = &["socket-default", "vici", "xauth-generic", "unity", "eap-identity", "eap-mschapv2"];

/// Which IKE the gateway speaks, written as its number. With it goes how
/// the user logs in: XAuth in 1 (aggressive mode), EAP-MSCHAPv2 in 2. The
/// pre-shared key is there in both; in 2 it only proves the gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum IkeVersion {
    #[default]
    V1,
    V2,
}

impl IkeVersion {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl From<IkeVersion> for u8 {
    fn from(v: IkeVersion) -> u8 {
        match v {
            IkeVersion::V1 => 1,
            IkeVersion::V2 => 2,
        }
    }
}

impl TryFrom<u8> for IkeVersion {
    type Error = String;

    fn try_from(n: u8) -> Result<Self, String> {
        match n {
            1 => Ok(IkeVersion::V1),
            2 => Ok(IkeVersion::V2),
            _ => Err(format!("there is no IKE version {n}")),
        }
    }
}

/// Where charon runs: how it reaches the kernel differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    /// PF_KEY for the SAs and policies, the routing socket for addresses:
    /// charon makes a utun for the virtual address, and the policies leave
    /// from it, so the routes decide what goes in.
    MacOs,
    /// XFRM over netlink. The SAs and policies carry `if_id`, and so hold
    /// only for what is routed into the interface of that id, which the
    /// service makes for the tunnel and where it puts the virtual address
    /// (charon has one place for all of them, and each tunnel needs its
    /// own): there too the routes decide, whatever the selectors.
    Linux { if_id: u32 },
}

impl Platform {
    /// This system's; `if_id` is that of the tunnel's interface on Linux.
    pub fn here(if_id: u32) -> Platform {
        if cfg!(target_os = "linux") { Platform::Linux { if_id } } else { Platform::MacOs }
    }

    /// The plugins, in the order charon loads them. On Linux OpenSSL does
    /// X25519 and the key derivation, as in Debian's default set.
    pub fn plugins(self) -> Vec<&'static str> {
        let kernel: &[&str] = match self {
            Platform::MacOs => &["curve25519", "kdf", "kernel-pfkey", "kernel-pfroute"],
            Platform::Linux { .. } => &["kernel-netlink"],
        };
        COMMON.iter().chain(kernel).chain(THEN).copied().collect()
    }

    fn if_id(self) -> Option<u32> {
        match self {
            Platform::MacOs => None,
            Platform::Linux { if_id, .. } => Some(if_id),
        }
    }
}

/// Where and how to log in, from the client. Checked again by the service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    #[serde(default, skip_serializing_if = "IkeVersion::is_default")]
    pub ike_version: IkeVersion,
    pub host: String,
    /// Tried when `host` does not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_backup: Option<String>,
    /// The identity of the first round, when it is not the username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_id: Option<String>,
    /// What the gateway puts behind the tunnel (the remote traffic
    /// selectors). Routes decide what actually goes in.
    pub subnets: Vec<Ipv4Cidr>,
    /// IKE and ESP proposals, as in `ipsec.conf`: a `!` at the end keeps to
    /// them, without it charon's defaults follow.
    pub ike: String,
    pub esp: String,
}

fn invalid<T>(what: &'static str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { what, reason: reason.into() })
}

/// An identity charon reads as a plain name: no `=` (a distinguished name),
/// no `%` (`%any`), no spaces.
pub fn identity(what: &'static str, s: &str) -> Result<(), Invalid> {
    if s.is_empty() || s.len() > 255 {
        return invalid(what, "must have 1 to 255 bytes");
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'+')) {
        return invalid(what, "may only have letters, digits and . _ - @ +");
    }
    Ok(())
}

/// A password or pre-shared key: anything but a NUL.
pub fn secret(what: &'static str, s: &str) -> Result<(), Invalid> {
    if s.is_empty() || s.len() > 1024 {
        return invalid(what, "must have 1 to 1024 bytes");
    }
    if s.contains('\0') {
        return invalid(what, "has a NUL");
    }
    Ok(())
}

fn proposals(s: &str) -> Vec<String> {
    match s.strip_suffix('!') {
        Some(only) => only.split(',').map(str::to_owned).collect(),
        None => s.split(',').map(str::to_owned).chain(["default".to_owned()]).collect(),
    }
}

impl Gateway {
    pub fn validate(&self) -> Result<(), Invalid> {
        validate::host(&self.host)?;
        if let Some(backup) = &self.host_backup {
            validate::host(backup)?;
        }
        if let Some(id) = &self.local_id {
            identity("local_id", id)?;
        }
        if self.subnets.is_empty() || self.subnets.len() > 64 {
            return invalid("subnet", "must have 1 to 64 networks");
        }
        validate::proposals(&self.ike)?;
        validate::proposals(&self.esp)
    }

    /// The gateways, in the order they are tried, with the name of each
    /// connection: `<id>`, then `<id>-bkp`.
    pub fn hosts(&self, id: &str) -> Vec<(String, String)> {
        let mut out = vec![(id.to_owned(), self.host.clone())];
        if let Some(backup) = &self.host_backup {
            out.push((format!("{id}-bkp"), backup.clone()));
        }
        out
    }

    /// Who this side says it is in the first round, which its pre-shared
    /// key goes by.
    pub fn identity<'a>(&'a self, username: &'a str) -> &'a str {
        self.local_id.as_deref().unwrap_or(username)
    }

    /// `load-conn` for one gateway. The CHILD_SA has the connection's name.
    /// Lifetimes and DPD are those the scripts used.
    pub fn conn(&self, name: &str, host: &str, username: &str, platform: Platform) -> Result<Message, Invalid> {
        self.validate()?;
        identity("username", username)?;
        let id = self.identity(username);
        let mut child = Message::new();
        if let Some(if_id) = platform.if_id() {
            child = child.with("if_id_in", if_id.to_string()).with("if_id_out", if_id.to_string());
        }
        let child = child
            .list("remote_ts", self.subnets.iter().map(ToString::to_string))
            .list("esp_proposals", proposals(&self.esp))
            .with("rekey_time", "42660s")
            .with("life_time", "43200s")
            .with("dpd_action", "clear")
            .with("start_action", "none");
        let local = Message::new().with("id", id);
        let conn = match self.ike_version {
            IkeVersion::V1 => Message::new()
                .with("version", "1")
                .with("aggressive", "yes")
                .section("local-1", local.with("auth", "psk"))
                .section("local-2", Message::new().with("auth", "xauth").with("xauth_id", username)),
            // FortiGate has no MOBIKE
            IkeVersion::V2 => Message::new()
                .with("version", "2")
                .with("mobike", "no")
                .section("local-1", local.with("auth", "eap-mschapv2").with("eap_id", username)),
        };
        let conn = conn
            .list("remote_addrs", [host])
            .list("vips", ["0.0.0.0"])
            .list("proposals", proposals(&self.ike))
            .with("rekey_time", "85860s")
            .with("over_time", "540s")
            .with("dpd_delay", "30s")
            .with("dpd_timeout", "120s")
            .section("remote-1", Message::new().with("auth", "psk"))
            .section("children", Message::new().section(name, child));
        Ok(Message::new().section(name, conn))
    }
}

/// `load-shared` for the pre-shared key, which is this identity's (the one
/// of the first round): charon serves several gateways, and tells their
/// keys apart by it.
pub fn psk(id: &str, identity: &str, psk: &Secret) -> Message {
    Message::new()
        .with("id", shared_ids(id, IkeVersion::V1)[0].as_str())
        .with("type", "IKE")
        .with("data", psk.expose())
        .list("owners", [identity])
}

/// The names of what `psk` and `login` load, to unload them by.
pub fn shared_ids(id: &str, version: IkeVersion) -> [String; 2] {
    let login = match version {
        IkeVersion::V1 => "xauth",
        IkeVersion::V2 => "eap",
    };
    [format!("{id}-psk"), format!("{id}-{login}")]
}

/// `load-shared` for the user's password.
pub fn login(id: &str, version: IkeVersion, username: &str, password: &Secret) -> Message {
    let kind = match version {
        IkeVersion::V1 => "XAUTH",
        IkeVersion::V2 => "EAP",
    };
    Message::new()
        .with("id", shared_ids(id, version)[1].as_str())
        .with("type", kind)
        .with("data", password.expose())
        .list("owners", [username])
}

/// charon's `strongswan.conf`, written by the service where only root can
/// reach, and named with `STRONGSWAN_CONF`: the one in the Homebrew prefix
/// belongs to the user. Its log goes to standard error, level 1, each line
/// with the name of the connection it is about: one charon serves them all.
/// It gives up on a silent gateway after about 47 s (three retransmissions)
/// rather than 165 s, so that the backup is tried sooner.
pub fn strongswan_conf(vici: &Path, platform: Platform) -> Result<String, Invalid> {
    let plain = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
    let socket = vici.to_str().filter(|s| plain(s));
    let Some(socket) = socket else { return invalid("vici socket", format!("{}", vici.display())) };
    let address = match platform {
        Platform::MacOs => "    install_virtual_ip = yes\n",
        // the service puts it on the tunnel's interface. No routing rule
        // either: with no routes of its own it would be for nothing, and
        // one that is killed leaves it behind
        Platform::Linux { .. } => "    install_virtual_ip = no\n    routing_table = 0\n",
    };
    Ok(format!(
        "charon {{\n\
         \x20   install_routes = no\n\
         {address}\
         \x20   retransmit_tries = 3\n\
         \x20   load = {plugins}\n\
         \x20   filelog {{\n\
         \x20       stderr {{\n\
         \x20           default = 1\n\
         \x20           flush_line = yes\n\
         \x20           ike_name = yes\n\
         \x20           time_format = %b %e %T\n\
         \x20       }}\n\
         \x20   }}\n\
         \x20   syslog {{\n\
         \x20       daemon {{\n\
         \x20           default = -1\n\
         \x20       }}\n\
         \x20   }}\n\
         \x20   plugins {{\n\
         \x20       vici {{\n\
         \x20           socket = unix://{socket}\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        plugins = platform.plugins().join(" "),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn gateway() -> Gateway {
        Gateway {
            ike_version: IkeVersion::V1,
            host: "vpn.example.com".into(),
            host_backup: Some("192.0.2.10".into()),
            local_id: Some("BRANCH_ID".into()),
            subnets: vec!["10.20.0.0/16".parse().unwrap(), "0.0.0.0/0".parse().unwrap()],
            ike: "aes256-sha256-modp2048".into(),
            esp: "aes256-sha1-modp2048,aes128-sha1-modp2048!".into(),
        }
    }

    #[test]
    fn builds_the_connection() {
        let g = gateway();
        assert_eq!(
            g.hosts("acme"),
            [("acme".to_owned(), "vpn.example.com".to_owned()), ("acme-bkp".into(), "192.0.2.10".into())]
        );
        let m = g.conn("acme", "vpn.example.com", "ana.souza", Platform::MacOs).unwrap();
        let c = m.section_of("acme").unwrap();
        assert_eq!((c.text("version"), c.text("aggressive")), (Some("1"), Some("yes")));
        assert_eq!(c.texts("remote_addrs"), ["vpn.example.com"]);
        assert_eq!(c.texts("vips"), ["0.0.0.0"]);
        // without a "!", charon's defaults follow
        assert_eq!(c.texts("proposals"), ["aes256-sha256-modp2048", "default"]);
        assert_eq!(c.section_of("local-1").unwrap().text("id"), Some("BRANCH_ID"));
        assert_eq!(c.section_of("local-2").unwrap().text("xauth_id"), Some("ana.souza"));
        assert_eq!(c.section_of("remote-1").unwrap().text("auth"), Some("psk"));
        let child = c.section_of("children").unwrap().section_of("acme").unwrap();
        assert_eq!(child.texts("remote_ts"), ["10.20.0.0/16", "0.0.0.0/0"]);
        assert_eq!(child.texts("esp_proposals"), ["aes256-sha1-modp2048", "aes128-sha1-modp2048"]);
        assert_eq!(child.text("start_action"), Some("none"));
        assert!(child.get("if_id_in").is_none());
        // on Linux, the SAs and policies are the XFRM interface's
        let linux = Platform::Linux { if_id: 7 };
        let m = g.conn("acme", "vpn.example.com", "ana.souza", linux).unwrap();
        let child = m.section_of("acme").unwrap().section_of("children").unwrap().section_of("acme").unwrap();
        assert_eq!((child.text("if_id_in"), child.text("if_id_out")), (Some("7"), Some("7")));
        assert_eq!(child.texts("remote_ts"), ["10.20.0.0/16", "0.0.0.0/0"]);
        // the username is the identity when there is no other
        let plain = Gateway { local_id: None, host_backup: None, ..g };
        let m = plain.conn("acme", "vpn.example.com", "ana", Platform::MacOs).unwrap();
        assert_eq!(m.section_of("acme").unwrap().section_of("local-1").unwrap().text("id"), Some("ana"));
        assert_eq!(plain.hosts("acme").len(), 1);
    }

    #[test]
    fn builds_an_ikev2_connection() {
        let g = Gateway {
            ike_version: IkeVersion::V2,
            subnets: vec!["0.0.0.0/0".parse().unwrap()],
            ike: "aes128gcm16-prfsha256-ecp384!".into(),
            esp: "aes128gcm16-ecp384!".into(),
            ..gateway()
        };
        let m = g.conn("acme", "vpn.example.com", "ana.souza", Platform::MacOs).unwrap();
        let c = m.section_of("acme").unwrap();
        assert_eq!((c.text("version"), c.text("aggressive")), (Some("2"), None));
        assert_eq!(c.texts("proposals"), ["aes128gcm16-prfsha256-ecp384"]);
        assert_eq!(c.texts("vips"), ["0.0.0.0"]);
        // the gateway proves itself with the key, the user with EAP alone
        let local = c.section_of("local-1").unwrap();
        assert_eq!((local.text("auth"), local.text("id")), (Some("eap-mschapv2"), Some("BRANCH_ID")));
        assert_eq!(local.text("eap_id"), Some("ana.souza"));
        assert!(c.section_of("local-2").is_none());
        assert_eq!(c.section_of("remote-1").unwrap().text("auth"), Some("psk"));
        let child = c.section_of("children").unwrap().section_of("acme").unwrap();
        assert_eq!(child.texts("esp_proposals"), ["aes128gcm16-ecp384"]);
    }

    #[test]
    fn reads_the_ike_version_as_a_number() {
        let text = r#"{"host":"h","subnets":["0.0.0.0/0"],"ike":"a","esp":"b"}"#;
        let g: Gateway = serde_json::from_str(text).unwrap();
        assert_eq!(g.ike_version, IkeVersion::V1);
        // left out, as before there was another
        assert_eq!(serde_json::to_string(&g).unwrap(), text);
        let g = Gateway { ike_version: IkeVersion::V2, ..g };
        let text = serde_json::to_string(&g).unwrap();
        assert!(text.contains(r#""ike_version":2"#), "{text}");
        assert_eq!(serde_json::from_str::<Gateway>(&text).unwrap(), g);
        for bad in ["0", "3", "\"2\""] {
            assert!(serde_json::from_str::<IkeVersion>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn refuses_what_charon_would_read_otherwise() {
        let g = gateway();
        for user in ["", "%any", "CN=x, O=y", "ana souza", "a\nb", &"a".repeat(256)] {
            assert!(g.conn("acme", "vpn.example.com", user, Platform::MacOs).is_err(), "{user:?}");
        }
        for bad in [
            Gateway { host: "vpn example".into(), ..gateway() },
            Gateway { host_backup: Some("x\ny".into()), ..gateway() },
            Gateway { local_id: Some("%any".into()), ..gateway() },
            Gateway { subnets: vec![], ..gateway() },
            Gateway { ike: "aes; x".into(), ..gateway() },
            Gateway { esp: "".into(), ..gateway() },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert!(secret("password", "p@ss \"word\" #1 ç").is_ok());
        assert!(secret("password", "a\0b").is_err());
        assert!(secret("psk", "").is_err());
    }

    #[test]
    fn secrets_and_charons_configuration() {
        // the key is the identity's: charon holds those of other gateways too
        let g = gateway();
        assert_eq!(g.identity("ana"), "BRANCH_ID");
        assert_eq!(Gateway { local_id: None, ..g }.identity("ana"), "ana");
        let s = psk("acme", "BRANCH_ID", &Secret::new("k3y"));
        assert_eq!((s.text("type"), s.text("data"), s.text("id")), (Some("IKE"), Some("k3y"), Some("acme-psk")));
        assert_eq!(s.texts("owners"), ["BRANCH_ID"]);
        for (version, kind, name) in [(IkeVersion::V1, "XAUTH", "acme-xauth"), (IkeVersion::V2, "EAP", "acme-eap")] {
            let l = login("acme", version, "ana", &Secret::new("pw"));
            assert_eq!((l.text("type"), l.texts("owners")), (Some(kind), vec!["ana"]));
            assert_eq!(l.text("data"), Some("pw"));
            assert_eq!(shared_ids("acme", version), ["acme-psk".to_owned(), name.to_owned()]);
            assert_eq!(l.text("id"), Some(name));
        }

        let vici = Path::new("/var/run/tunneldeck/s/acme.vici");
        let linux = Platform::Linux { if_id: 7 };
        for platform in [Platform::MacOs, linux] {
            let conf = strongswan_conf(vici, platform).unwrap();
            assert!(conf.contains("socket = unix:///var/run/tunneldeck/s/acme.vici\n"));
            assert!(conf.contains("install_routes = no\n"));
            assert!(conf.contains("retransmit_tries = 3\n"));
            // each line names its connection
            assert!(conf.contains("ike_name = yes\n"));
            let load: Vec<&str> = conf.lines().find_map(|l| l.trim().strip_prefix("load = ")).unwrap().split(' ').collect();
            for absent in ["stroke", "updown", "osx-attr", "resolve", "curl"] {
                assert!(!load.contains(&absent), "{absent}");
            }
            for present in ["vici", "xauth-generic", "eap-mschapv2", "openssl", "socket-default"] {
                assert!(load.contains(&present), "{present}");
            }
            assert_eq!(load, platform.plugins());
            assert!(strongswan_conf(Path::new("/tmp/a b\n}"), platform).is_err());
        }
        let mac = strongswan_conf(vici, Platform::MacOs).unwrap();
        assert!(mac.contains(" kernel-pfkey kernel-pfroute ") && mac.contains("\n    install_virtual_ip = yes\n"));
        assert!(!mac.contains("routing_table"));
        let conf = strongswan_conf(vici, linux).unwrap();
        assert!(conf.contains(" kernel-netlink ") && !conf.contains("pfkey"));
        // the service gives each tunnel its address, on its own interface
        assert!(conf.contains("\n    install_virtual_ip = no\n    routing_table = 0\n"));
    }
}
