//! Connecting a profile: its credential is read once, with the OpenVPN
//! configuration attached to its item (or the `.ovpn` a profile kept here
//! names), and sent to the service, which checks everything again. Cisco
//! profiles sign in through a browser first: the app does it (see `ffi`),
//! and [`cisco_request`] builds what goes to the service.

use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use serde::Serialize;
use tunneldeck_core::apply::Routing;
use tunneldeck_core::cidr::Ipv4Cidr;
use tunneldeck_core::forti::config::{self as forti, Gateway};
use tunneldeck_core::ipc::{Request, Response, StackRequest};
use tunneldeck_core::ipsec::config as ipsec;
use tunneldeck_core::onepassword::{ConfigurationError, Item};
use tunneldeck_core::openconnect;
use tunneldeck_core::openvpn::config::MAX_CONFIG;
use tunneldeck_core::profile::{CredentialRef, Profile, ProfileSet, RoutingMode, Stack, StackParams};
use tunneldeck_core::secret::Secret;
use tunneldeck_core::sonicwall;
use tunneldeck_core::validate;

use crate::credential::{self, CredentialError};
use crate::saml::Session;
use crate::service::{self, Endpoint, ServiceError};

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("no profile {0:?}")]
    NoProfile(String),
    #[error("{0} signs in through a browser: connect it from the TunnelDeck app")]
    SignIn(String),
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error("the item has no {0:?} field")]
    Missing(&'static str),
    /// For a profile kept on this computer.
    #[error("{0:?} is not filled in for this connection")]
    NotFilledIn(&'static str),
    #[error("the item's {field:?} field: {reason}")]
    Field { field: &'static str, reason: String },
    #[error("{path}: {reason}")]
    File { path: String, reason: String },
    #[error(transparent)]
    Configuration(#[from] ConfigurationError),
    #[error(transparent)]
    Invalid(#[from] validate::Invalid),
    #[error(transparent)]
    Service(#[from] ServiceError),
    /// No new connection opens without a license (`license`).
    #[error("{0}")]
    License(String),
}

/// Reads the credential (one call to 1Password, which may ask for approval,
/// or the keychain) and asks the service to connect. Returns once the service has accepted;
/// how the connection goes is in [`service::sessions`].
pub fn connect(endpoint: &Endpoint, set: &ProfileSet, id: &str) -> Result<(), ConnectError> {
    let profile = set.get(id).ok_or_else(|| ConnectError::NoProfile(id.into()))?;
    if let StackParams::Cisco { .. } = profile.params {
        return Err(ConnectError::SignIn(profile.name.clone()));
    }
    licensed()?;
    // before 1Password asks for anything: the service may not be able to
    let client = service::ready(endpoint)?;
    let item = credential::fetch(set, profile)?;
    send(client, request(set, profile, &item).map_err(|e| in_its_words(profile, e))?)
}

/// Whether a new connection may open: before anything is asked of the
/// user. Disconnecting never asks.
pub fn licensed() -> Result<(), ConnectError> {
    crate::license::check_new_connection().map_err(ConnectError::License)
}

/// What is missing from a profile kept here is not in any item.
pub fn in_its_words(profile: &Profile, e: ConnectError) -> ConnectError {
    match (e, &profile.credential) {
        (ConnectError::Missing(field), CredentialRef::Local { .. }) => ConnectError::NotFilledIn(field),
        (e, _) => e,
    }
}

/// Hands a connection to the service.
pub fn send(mut client: service::Client, request: Request) -> Result<(), ConnectError> {
    licensed()?;
    match client.request(request)? {
        Response::Accepted {} => Ok(()),
        _ => Err(ServiceError::Unexpected.into()),
    }
}

/// The request for a Cisco profile, once its login got a session.
pub fn cisco_request(profile: &Profile, routing: Routing, session: Session) -> Result<Request, ConnectError> {
    let gateway = openconnect::Gateway {
        url: session.host,
        fingerprint: session.fingerprint,
        user_agent: session.user_agent,
        version: session.version,
    };
    gateway.validate()?;
    openconnect::cookie(session.cookie.expose())?;
    let stack = StackRequest::Cisco { gateway, cookie: session.cookie };
    Ok(Request::Connect { profile: profile.id.clone(), name: profile.name.clone(), routing, stack })
}

pub fn disconnect(endpoint: &Endpoint, id: &str) -> Result<(), ServiceError> {
    match service::ready(endpoint)?.request(Request::Disconnect { profile: id.into() })? {
        Response::Accepted {} => Ok(()),
        _ => Err(ServiceError::Unexpected),
    }
}

/// The one-time code a connection waits for (state `needs_code`).
pub fn answer(endpoint: &Endpoint, id: &str, code: &str) -> Result<(), ConnectError> {
    let code = code.trim();
    validate::otp(code)?;
    match service::ready(endpoint)?.request(Request::Answer { profile: id.into(), code: Secret::new(code) })? {
        Response::Accepted {} => Ok(()),
        _ => Err(ServiceError::Unexpected.into()),
    }
}

/// The request for a profile, from its item. For OpenVPN:
/// - the configuration: the one `.ovpn` (or `.conf`) file attached to the
///   item, and nothing else; a profile kept here names a file instead
///   (`ovpn_file`, where `~/` is the home folder);
/// - `username` and `password`, when the server asks for them.
///
/// For FortiGate SSL:
/// - `host`, `port` (443 when empty), `username`, `password`;
/// - `trusted_cert`: SHA-256 digests of certificates to accept when the
///   system does not trust the gateway's, `realm` when the gateway has one.
///
/// For IPsec (a pre-shared key and XAuth, or EAP in IKEv2), the IKE version
/// and the proposals in the profile, and:
/// - `host`, `host_backup` (tried when `host` does not answer), `username`,
///   `password`, `psk`;
/// - `local_id`: the identity to show first, when it is not the username;
/// - `subnet`: the networks behind the gateway, as it was told (the traffic
///   selectors); `routes` still decide what goes in.
///
/// For all, see [`routing`].
pub fn request(set: &ProfileSet, profile: &Profile, item: &Item) -> Result<Request, ConnectError> {
    let field = |name: &'static str| item.resolve(name, &profile.aliases).map(|s| s.expose().trim().to_owned());
    let secret = |name: &'static str| item.resolve(name, &profile.aliases).cloned();
    let stack = match &profile.params {
        StackParams::OpenVpn { ovpn_file } => {
            let config = match &profile.credential {
                CredentialRef::OnePassword { .. } => {
                    item.configuration()?;
                    item.config().cloned().ok_or(ConfigurationError::None)?
                }
                CredentialRef::Local { .. } => {
                    read_config(ovpn_file.as_deref().ok_or(ConnectError::Missing("ovpn_file"))?)?
                }
            };
            StackRequest::OpenVpn {
                config,
                username: secret("username"),
                password: secret("password"),
            }
        }
        StackParams::Forti {} => {
            let bad = |field: &'static str| move |e: validate::Invalid| ConnectError::Field { field, reason: e.reason };
            let gateway = Gateway {
                host: field("host").ok_or(ConnectError::Missing("host"))?,
                port: field("port").filter(|p| !p.is_empty()).map_or(Ok(443), |p| validate::port(&p)).map_err(bad("port"))?,
                realm: field("realm").filter(|r| !r.is_empty()),
                trusted_certs: words(field("trusted_cert"))
                    .iter()
                    .map(|w| forti::digest(w))
                    .collect::<Result<_, _>>()
                    .map_err(bad("trusted_cert"))?,
            };
            gateway.validate()?;
            // a space around the name is never meant
            let username = field("username").ok_or(ConnectError::Missing("username"))?;
            forti::username(&username).map_err(bad("username"))?;
            let password = secret("password").ok_or(ConnectError::Missing("password"))?;
            forti::password(password.expose()).map_err(bad("password"))?;
            StackRequest::Forti { gateway, username: Secret::new(username), password }
        }
        StackParams::SonicWall {} => {
            let bad = |field: &'static str| move |e: validate::Invalid| ConnectError::Field { field, reason: e.reason };
            let port = field("port").filter(|p| !p.is_empty());
            let gateway = sonicwall::Gateway {
                host: field("host").ok_or(ConnectError::Missing("host"))?,
                port: port.map_or(Ok(sonicwall::DEFAULT_PORT), |p| validate::port(&p)).map_err(bad("port"))?,
                // the gateway tells capitals apart, and a name may have spaces inside
                domain: field("domain").filter(|d| !d.is_empty()).ok_or(ConnectError::Missing("domain"))?,
                trusted_certs: words(field("trusted_cert"))
                    .iter()
                    .map(|w| forti::digest(w))
                    .collect::<Result<_, _>>()
                    .map_err(bad("trusted_cert"))?,
            };
            sonicwall::domain(&gateway.domain).map_err(bad("domain"))?;
            gateway.validate()?;
            let username = field("username").ok_or(ConnectError::Missing("username"))?;
            sonicwall::username(&username).map_err(bad("username"))?;
            let password = secret("password").ok_or(ConnectError::Missing("password"))?;
            sonicwall::password(password.expose()).map_err(bad("password"))?;
            // the authenticator's code, when the item keeps it: read in the same call
            let code = item.one_time_code().cloned();
            StackRequest::SonicWall { gateway, username: Secret::new(username), password, code }
        }
        StackParams::Ipsec { ike_version, ike, esp } => {
            let bad = |field: &'static str| move |e: validate::Invalid| ConnectError::Field { field, reason: e.reason };
            let optional = |name: &'static str| field(name).filter(|v| !v.is_empty());
            let gateway = ipsec::Gateway {
                ike_version: *ike_version,
                host: field("host").ok_or(ConnectError::Missing("host"))?,
                host_backup: optional("host_backup"),
                local_id: optional("local_id"),
                subnets: cidrs("subnet", field("subnet"))?,
                ike: ike.clone(),
                esp: esp.clone(),
            };
            if gateway.subnets.is_empty() {
                return Err(ConnectError::Missing("subnet"));
            }
            if let Some(id) = &gateway.local_id {
                ipsec::identity("local_id", id).map_err(bad("local_id"))?;
            }
            gateway.validate()?;
            let username = field("username").ok_or(ConnectError::Missing("username"))?;
            ipsec::identity("username", &username).map_err(bad("username"))?;
            let password = secret("password").ok_or(ConnectError::Missing("password"))?;
            ipsec::secret("password", password.expose()).map_err(bad("password"))?;
            let psk = secret("psk").ok_or(ConnectError::Missing("psk"))?;
            ipsec::secret("psk", psk.expose()).map_err(bad("psk"))?;
            StackRequest::Ipsec { gateway, username: Secret::new(username), password, psk }
        }
        StackParams::Cisco { .. } => return Err(ConnectError::SignIn(profile.name.clone())),
    };
    let routing = routing(set, profile, item)?;
    Ok(Request::Connect { profile: profile.id.clone(), name: profile.name.clone(), routing, stack })
}

/// A field of the item that a profile reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ItemField {
    pub name: &'static str,
    /// Without it there is no connection.
    pub required: bool,
}

/// The item's fields a profile of `stack` reads, as [`request`] and
/// [`routing`] do: the stack's own, then the routing.
pub fn item_fields(stack: Stack) -> Vec<ItemField> {
    let field = |name, required| ItemField { name, required };
    let mut out = match stack {
        // the configuration is a file attached to the item, not a field of it
        Stack::OpenVpn => vec![field("username", false), field("password", false)],
        Stack::Forti => vec![
            field("host", true),
            field("port", false),
            field("username", true),
            field("password", true),
            field("realm", false),
            field("trusted_cert", false),
        ],
        Stack::Ipsec => vec![
            field("host", true),
            field("host_backup", false),
            field("username", true),
            field("password", true),
            field("psk", true),
            field("local_id", false),
            field("subnet", true),
        ],
        // to fill the login page in
        Stack::Cisco => vec![field("username", false), field("password", false)],
        Stack::SonicWall => vec![
            field("host", true),
            field("port", false),
            field("username", true),
            field("password", true),
            field("domain", true),
            field("trusted_cert", false),
        ],
    };
    out.extend([
        field("routes", false),
        field("routes_exclude", false),
        field("dns_servers", false),
        field("dns_domain", false),
    ]);
    out
}

/// What goes through the tunnel, from the item, for every stack:
/// - `routes`, `routes_exclude`: networks, separated by spaces or commas
///   (none is discovery: the tunnel comes up and nothing is applied); a
///   profile whose routing is automatic takes the server's instead, and
///   the server's DNS and domains for what is not given here; one whose
///   routing is all sends everything through the tunnel;
/// - `dns_servers`, `dns_domain`: the DNS that answers for those domains
///   only; without servers, the ones the server pushes (and for Cisco,
///   without domains, the gateway's). The domains are searched too, as the
///   scripts had them, but for Cisco: its script searched nothing.
pub fn routing(set: &ProfileSet, profile: &Profile, item: &Item) -> Result<Routing, ConnectError> {
    let field = |name: &'static str| item.resolve(name, &profile.aliases).map(|s| s.expose().trim().to_owned());
    // followed, the networks are the server's, whatever the credentials list
    let follow = profile.routing == RoutingMode::Automatic;
    let routing = Routing {
        routes: if follow { Vec::new() } else { cidrs("routes", field("routes"))? },
        exclude: cidrs("routes_exclude", field("routes_exclude"))?,
        dns_servers: addrs("dns_servers", field("dns_servers"))?,
        dns_domains: domains("dns_domain", field("dns_domain"))?,
        dns_match_only: matches!(profile.params, StackParams::Cisco { .. }),
        always_local: set.settings.always_local_hosts.clone(),
        follow,
        all_traffic: profile.routing == RoutingMode::All,
    };
    routing.validate().map_err(|e| ConnectError::Field { field: "routes", reason: e.to_string() })?;
    Ok(routing)
}

/// The 1Password item keeps the path as text: `~` was never expanded.
fn expand(path: &str) -> Option<PathBuf> {
    let path = match path.strip_prefix("~/") {
        Some(rest) => std::env::var_os("HOME").map(PathBuf::from)?.join(rest),
        None => PathBuf::from(path),
    };
    path.is_absolute().then_some(path)
}

fn read_config(path: &str) -> Result<Secret, ConnectError> {
    let fail = |reason: String| ConnectError::File { path: path.into(), reason };
    let full = expand(path).ok_or_else(|| fail("not an absolute path".into()))?;
    let file = fs::File::open(&full).map_err(|e| fail(e.to_string()))?;
    let mut text = String::new();
    file.take(MAX_CONFIG as u64 + 1).read_to_string(&mut text).map_err(|e| fail(e.to_string()))?;
    if text.len() > MAX_CONFIG {
        return Err(fail(format!("larger than {} KiB", MAX_CONFIG / 1024)));
    }
    Ok(Secret::new(text))
}

fn words(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A bare address is a host.
fn cidrs(field: &'static str, value: Option<String>) -> Result<Vec<Ipv4Cidr>, ConnectError> {
    words(value)
        .iter()
        .map(|w| {
            let parsed = match w.parse::<Ipv4Addr>() {
                Ok(addr) => Ipv4Cidr::new(addr, 32),
                Err(_) => w.parse(),
            };
            parsed.map_err(|e| ConnectError::Field { field, reason: format!("{w:?}: {e}") })
        })
        .collect()
}

fn addrs(field: &'static str, value: Option<String>) -> Result<Vec<Ipv4Addr>, ConnectError> {
    words(value)
        .iter()
        .map(|w| w.parse().map_err(|_| ConnectError::Field { field, reason: format!("{w:?} is not an IPv4 address") }))
        .collect()
}

fn domains(field: &'static str, value: Option<String>) -> Result<Vec<String>, ConnectError> {
    words(value)
        .into_iter()
        .map(|w| {
            let d = w.trim_end_matches('.').to_ascii_lowercase();
            validate::domain(&d).map(|()| d).map_err(|e| ConnectError::Field { field, reason: e.to_string() })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "client\ndev tun\nremote vpn.example.com\n";

    fn set() -> ProfileSet {
        serde_json::from_str(
            r#"{"version": 1, "settings": {"always_local_hosts": ["192.0.2.53"]}, "profiles": [
                {"id": "acme", "name": "Acme", "stack": "openvpn",
                  "credential": {"source": "1password", "vault": "Work", "item": "VPN Acme"}}]}"#,
        )
        .unwrap()
    }

    /// An item as 1Password gives it, with `files` attached.
    fn item_with(fields: &[(&str, &str)], files: &[&str]) -> Item {
        let fields: Vec<String> =
            fields.iter().map(|(l, v)| format!(r#"{{"id": "{l}", "label": "{l}", "value": "{v}"}}"#)).collect();
        let files: Vec<String> = files
            .iter()
            .map(|name| format!(r#"{{"id": "fileid01", "name": "{name}", "size": 40}}"#))
            .collect();
        Item::parse(&format!(
            r#"{{"id": "itemid01", "title": "VPN Acme", "vault": {{"id": "vaultid1"}},
                "fields": [{}], "files": [{}]}}"#,
            fields.join(","),
            files.join(",")
        ))
        .unwrap()
    }

    /// The same, with its one configuration read.
    fn item(fields: &[(&str, &str)]) -> Item {
        let mut item = item_with(fields, &["acme.ovpn"]);
        item.keep_config(Secret::new(CONFIG));
        item
    }

    #[test]
    fn builds_the_request_from_the_item() {
        let set = set();
        let full = item(&[
            ("username", "ana"),
            ("password", "pw"),
            ("routes", "10.50.0.0/16, 10.60.1.7 172.20.0.0/24"),
            ("routes_exclude", "10.50.9.0/24"),
            ("dns_servers", "10.50.0.53"),
            ("dns_domain", "Corp.Example."),
        ]);
        let Request::Connect { profile, routing, stack: StackRequest::OpenVpn { config, username, password }, .. } =
            request(&set, &set.profiles[0], &full).unwrap()
        else {
            panic!()
        };
        assert_eq!(profile, "acme");
        assert_eq!(config.expose(), CONFIG);
        assert_eq!((username.unwrap().expose(), password.unwrap().expose()), ("ana", "pw"));
        let cidr = |s: &str| s.parse::<Ipv4Cidr>().unwrap();
        assert_eq!(routing.routes, [cidr("10.50.0.0/16"), cidr("10.60.1.7/32"), cidr("172.20.0.0/24")]);
        assert_eq!(routing.exclude, [cidr("10.50.9.0/24")]);
        assert_eq!(routing.dns_servers, [Ipv4Addr::new(10, 50, 0, 53)]);
        assert_eq!(routing.dns_domains, ["corp.example"]);
        assert!(!routing.dns_match_only);
        assert_eq!(routing.always_local, [Ipv4Addr::new(192, 0, 2, 53)]);

        // no routes is discovery; no credentials is fine for the client
        let Request::Connect { routing, .. } = request(&set, &set.profiles[0], &item(&[])).unwrap() else { panic!() };
        assert!(routing.is_discovery());
        // automatic: the server's networks, whatever the item lists
        let auto = Profile { routing: RoutingMode::Automatic, ..set.profiles[0].clone() };
        let Request::Connect { routing, .. } = request(&set, &auto, &full).unwrap() else { panic!() };
        assert!(routing.follow && routing.routes.is_empty() && !routing.is_discovery());
        assert_eq!((routing.exclude.len(), routing.dns_domains), (1, vec!["corp.example".to_owned()]));
        // all of it, with the networks listed too
        let all = Profile { routing: RoutingMode::All, ..set.profiles[0].clone() };
        let Request::Connect { routing, .. } = request(&set, &all, &full).unwrap() else { panic!() };
        assert!(routing.all_traffic && !routing.follow && routing.routes.len() == 3);
        let Request::Connect { routing, .. } = request(&set, &all, &item(&[])).unwrap() else { panic!() };
        assert!(!routing.is_discovery());
        assert!(request(&set, &set.profiles[0], &item(&[("routes", "10.0.0.0/33")])).is_err());
        assert!(request(&set, &set.profiles[0], &item(&[("dns_servers", "dns.example")])).is_err());
    }

    #[test]
    fn builds_a_sonicwall_request() {
        let set: ProfileSet = serde_json::from_str(
            r#"{"version": 1, "profiles": [{"id": "gama", "name": "Gama", "stack": "sonicwall", "routing": "automatic",
                "credential": {"source": "1password", "vault": "Work", "item": "VPN Gama"}}]}"#,
        )
        .unwrap();
        let full = item(&[
            ("host", "vpn.example.com"),
            ("username", " ana "),
            ("password", " pw with spaces "),
            ("domain", " Head Office "),
        ]);
        let Request::Connect { routing, stack: StackRequest::SonicWall { gateway, username, password, code }, .. } =
            request(&set, &set.profiles[0], &full).unwrap()
        else {
            panic!()
        };
        // the port the SSL VPN listens on when none is given
        assert_eq!((gateway.host.as_str(), gateway.port), ("vpn.example.com", 4433));
        assert_eq!(gateway.domain, "Head Office");
        assert_eq!((username.expose(), password.expose()), ("ana", " pw with spaces "));
        assert!(code.is_none() && routing.follow);

        let fields = [("host", "vpn.example.com"), ("username", "a"), ("password", "p"), ("domain", "D")];
        let with_port = item(&[&fields[..], &[("port", "443")]].concat());
        let Request::Connect { stack: StackRequest::SonicWall { gateway, .. }, .. } =
            request(&set, &set.profiles[0], &with_port).unwrap()
        else {
            panic!()
        };
        assert_eq!(gateway.port, 443);

        // an item with a one-time password field brings the code of the moment along
        let otp = Item::parse(
            r#"{"title": "VPN Gama", "fields": [
                {"id": "host", "value": "vpn.example.com"}, {"id": "username", "value": "ana"},
                {"id": "password", "value": "pw"}, {"id": "domain", "value": "D"},
                {"id": "TOTP_1", "type": "OTP", "label": "one-time password", "value": "otpauth://totp/x",
                 "totp": "654321"}
            ]}"#,
        )
        .unwrap();
        let Request::Connect { stack: StackRequest::SonicWall { code, .. }, .. } =
            request(&set, &set.profiles[0], &otp).unwrap()
        else {
            panic!()
        };
        assert_eq!(code.as_ref().map(Secret::expose), Some("654321"));

        for missing in ["host", "username", "password", "domain"] {
            let without: Vec<_> = fields.into_iter().filter(|(name, _)| *name != missing).collect();
            let result = request(&set, &set.profiles[0], &item(&without));
            assert!(matches!(result, Err(ConnectError::Missing(m)) if m == missing), "{missing}");
        }
        let bad = item(&[&fields[..], &[("trusted_cert", "abc")]].concat());
        let result = request(&set, &set.profiles[0], &bad);
        assert!(matches!(result, Err(ConnectError::Field { field: "trusted_cert", .. })));
    }

    #[test]
    fn builds_a_fortigate_request() {
        let set: ProfileSet = serde_json::from_str(
            r#"{"version": 1, "profiles": [{"id": "beta", "name": "Beta", "stack": "forti", "aliases": {"port": "porta"},
                "credential": {"source": "1password", "vault": "Work", "item": "VPN Beta"}}]}"#,
        )
        .unwrap();
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let colons: Vec<String> = digest.to_uppercase().as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).into()).collect();
        let full = item(&[
            ("host", "vpn.example.com"),
            ("porta", "10443"),
            ("username", " ana "),
            ("password", " pw with spaces "),
            ("trusted_cert", &colons.join(":")),
            ("routes", "10.70.0.0/16"),
        ]);
        let Request::Connect { routing, stack: StackRequest::Forti { gateway, username, password }, .. } =
            request(&set, &set.profiles[0], &full).unwrap()
        else {
            panic!()
        };
        assert_eq!((gateway.host.as_str(), gateway.port, gateway.realm), ("vpn.example.com", 10443, None));
        assert_eq!(gateway.trusted_certs, [digest]);
        assert_eq!((username.expose(), password.expose()), ("ana", " pw with spaces "));
        assert_eq!(routing.routes.len(), 1);

        // the port is optional; the rest is not
        let minimal = item(&[("host", "vpn.example.com"), ("username", "ana"), ("password", "pw")]);
        let Request::Connect { stack: StackRequest::Forti { gateway, .. }, .. } =
            request(&set, &set.profiles[0], &minimal).unwrap()
        else {
            panic!()
        };
        assert_eq!(gateway.port, 443);
        assert!(matches!(request(&set, &set.profiles[0], &item(&[("host", "h.example")])), Err(ConnectError::Missing(_))));
        let bad_cert = item(&[("host", "vpn.example.com"), ("username", "a"), ("password", "p"), ("trusted_cert", "abc")]);
        assert!(matches!(request(&set, &set.profiles[0], &bad_cert), Err(ConnectError::Field { field: "trusted_cert", .. })));
    }

    #[test]
    fn builds_an_ipsec_request() {
        let set: ProfileSet = serde_json::from_str(
            r#"{"version": 1, "profiles": [{"id": "lab", "name": "Lab", "stack": "ipsec",
                "ike": "aes256-sha256-modp2048", "esp": "aes256-sha1-modp2048!",
                "credential": {"source": "1password", "vault": "Work", "item": "VPN Lab"}}]}"#,
        )
        .unwrap();
        let full = item(&[
            ("host", "vpn.example.com"),
            ("host_backup", "192.0.2.10"),
            ("username", " ana "),
            ("password", " pw "),
            ("psk", "k3y"),
            ("local_id", "BRANCH_ID"),
            ("subnet", "10.70.0.0/16, 10.71.0.0/16"),
            ("routes", "10.70.0.0/16"),
        ]);
        let Request::Connect { routing, stack: StackRequest::Ipsec { gateway, username, password, psk }, .. } =
            request(&set, &set.profiles[0], &full).unwrap()
        else {
            panic!()
        };
        assert_eq!(gateway.host_backup.as_deref(), Some("192.0.2.10"));
        assert_eq!(gateway.local_id.as_deref(), Some("BRANCH_ID"));
        assert_eq!(gateway.subnets, ["10.70.0.0/16".parse().unwrap(), "10.71.0.0/16".parse().unwrap()]);
        assert_eq!((gateway.ike.as_str(), gateway.esp.as_str()), ("aes256-sha256-modp2048", "aes256-sha1-modp2048!"));
        assert_eq!((username.expose(), password.expose(), psk.expose()), ("ana", " pw ", "k3y"));
        assert_eq!(routing.routes.len(), 1);

        // empty optional fields are as good as none
        let minimal = item(&[
            ("host", "vpn.example.com"),
            ("host_backup", ""),
            ("username", "ana"),
            ("password", "pw"),
            ("psk", "k3y"),
            ("subnet", "0.0.0.0/0"),
        ]);
        let Request::Connect { stack: StackRequest::Ipsec { gateway, .. }, .. } =
            request(&set, &set.profiles[0], &minimal).unwrap()
        else {
            panic!()
        };
        assert_eq!((gateway.host_backup, gateway.local_id), (None, None));
        let no_psk = item(&[("host", "h.example"), ("username", "a"), ("password", "p"), ("subnet", "10.0.0.0/8")]);
        assert!(matches!(request(&set, &set.profiles[0], &no_psk), Err(ConnectError::Missing("psk"))));
        let no_subnet = item(&[("host", "h.example"), ("username", "a"), ("password", "p"), ("psk", "k")]);
        assert!(matches!(request(&set, &set.profiles[0], &no_subnet), Err(ConnectError::Missing("subnet"))));
        let bad_id = item(&[("host", "h.example"), ("username", "a b"), ("password", "p"), ("psk", "k"), ("subnet", "10.0.0.0/8")]);
        assert!(matches!(request(&set, &set.profiles[0], &bad_id), Err(ConnectError::Field { field: "username", .. })));
    }

    #[test]
    fn refuses_only_what_it_cannot_connect_before_asking_1password() {
        let set: ProfileSet = serde_json::from_str(
            r#"{"version": 1, "profiles": [
                {"id": "lab", "name": "Lab", "stack": "ipsec", "ike": "aes256-sha256-modp2048", "esp": "aes256-sha256",
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Lab"}},
                {"id": "beta", "name": "Beta", "stack": "forti",
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Beta"}},
                {"id": "head", "name": "Head", "stack": "cisco", "server": "vpn.example.com", "usergroup": "STAFF",
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Head"}}]}"#,
        )
        .unwrap();
        // no service there: what gets past the check stops at it, before 1Password
        let nowhere = Endpoint::dev(std::env::temp_dir().join("td-no-service.sock"));
        for id in ["lab", "beta"] {
            assert!(matches!(connect(&nowhere, &set, id), Err(ConnectError::Service(_))), "{id}");
        }
        // the app signs in first
        assert!(matches!(connect(&nowhere, &set, "head"), Err(ConnectError::SignIn(_))));
    }

    #[test]
    fn builds_a_cisco_request_from_the_session() {
        let set: ProfileSet = serde_json::from_str(
            r#"{"version": 1, "profiles": [
                {"id": "head", "name": "Head", "stack": "cisco", "server": "vpn.example.com", "usergroup": "STAFF",
                 "aliases": {"routes": "subnet"},
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Head"}}]}"#,
        )
        .unwrap();
        let profile = &set.profiles[0];
        let routing = routing(&set, profile, &item(&[("subnet", "10.10.0.0/16, 10.20.0.0/16")])).unwrap();
        assert_eq!(routing.routes, ["10.10.0.0/16".parse().unwrap(), "10.20.0.0/16".parse().unwrap()]);
        assert!(routing.dns_domains.is_empty());
        // as its script had it: short names stay home
        assert!(routing.dns_match_only);
        let session = |cookie: &str, host: &str| Session {
            host: host.into(),
            cookie: Secret::new(cookie),
            fingerprint: "0123456789abcdef0123456789abcdef01234567".into(),
            user_agent: "AnyConnect Darwin_i386 4.7.00136".into(),
            version: "4.7.00136".into(),
            message: String::new(),
        };
        let Request::Connect { profile: id, stack, .. } =
            cisco_request(profile, routing.clone(), session("c00kie", "https://gw1.vpn.example.com/STAFF")).unwrap()
        else {
            panic!()
        };
        assert_eq!(id, "head");
        let StackRequest::Cisco { gateway, cookie } = stack else { panic!() };
        assert_eq!((gateway.url.as_str(), cookie.expose()), ("https://gw1.vpn.example.com/STAFF", "c00kie"));
        assert!(cisco_request(profile, routing.clone(), session("two words", "https://gw1.vpn.example.com/STAFF")).is_err());
        assert!(cisco_request(profile, routing, session("c00kie", "http://gw1.vpn.example.com/STAFF")).is_err());
    }

    #[test]
    fn the_configuration_is_the_items_own_and_nothing_else() {
        let set = set();
        let profile = &set.profiles[0];
        let refused = |item: &Item| match request(&set, profile, item) {
            Err(ConnectError::Configuration(e)) => e,
            other => panic!("{other:?}"),
        };
        // a path in a field, as it once was, is not read
        let path = item_with(&[("ovpn_file", "/tmp/acme.ovpn")], &[]);
        assert_eq!(refused(&path), ConfigurationError::None);
        assert_eq!(refused(&item_with(&[], &["notes.txt"])), ConfigurationError::None);
        let two = refused(&item_with(&[], &["a.ovpn", "b.ovpn"]));
        assert_eq!(two, ConfigurationError::Several("a.ovpn, b.ovpn".into()));
        // attached, and not read yet
        assert_eq!(refused(&item_with(&[], &["acme.ovpn"])), ConfigurationError::None);
        // nor is the file a profile named before its credentials went to 1Password
        let mut named = profile.clone();
        named.params = StackParams::OpenVpn { ovpn_file: Some("/nonexistent/acme.ovpn".into()) };
        assert!(request(&set, &named, &item(&[])).is_ok());
    }

    #[test]
    fn a_profile_kept_here_reads_the_file_it_names() {
        let dir = std::env::temp_dir().join(format!("td-connect-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let ovpn = dir.join("acme.ovpn");
        fs::write(&ovpn, CONFIG).unwrap();
        let set = set();
        let local = |file: Option<&str>| Profile {
            credential: CredentialRef::Local { fields: Default::default() },
            params: StackParams::OpenVpn { ovpn_file: file.map(str::to_owned) },
            ..set.profiles[0].clone()
        };
        let none = Item::from_fields("Acme", []);
        let Request::Connect { stack: StackRequest::OpenVpn { config, .. }, .. } =
            request(&set, &local(ovpn.to_str()), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(config.expose(), CONFIG);
        assert!(matches!(request(&set, &local(None), &none), Err(ConnectError::Missing("ovpn_file"))));
        assert!(matches!(request(&set, &local(Some("acme.ovpn")), &none), Err(ConnectError::File { .. })));
        assert_eq!(expand("~/x.ovpn"), std::env::var_os("HOME").map(|h| PathBuf::from(h).join("x.ovpn")));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The settings window lists what `request` reads: each required field,
    /// and only those, stops a connection when it is missing.
    #[test]
    fn the_fields_listed_are_the_ones_read() {
        let value = |name: &str| match name {
            "host" | "host_backup" => "vpn.example.com".into(),
            "port" => "10443".into(),
            "trusted_cert" => "0".repeat(64),
            "subnet" | "routes" => "10.0.0.0/8".into(),
            "routes_exclude" => "10.1.0.0/16".into(),
            "dns_servers" => "10.0.0.53".into(),
            "dns_domain" => "corp.example".into(),
            _ => "value".into(),
        };
        let set: ProfileSet = serde_json::from_str(
            r#"{"version": 1, "profiles": [
                {"id": "o", "name": "O", "stack": "openvpn", "credential": {"source": "1password", "vault": "W", "item": "O"}},
                {"id": "f", "name": "F", "stack": "forti", "credential": {"source": "1password", "vault": "W", "item": "F"}},
                {"id": "i", "name": "I", "stack": "ipsec", "ike": "aes256-sha256-modp2048", "esp": "aes256-sha256",
                 "credential": {"source": "1password", "vault": "W", "item": "I"}}]}"#,
        )
        .unwrap();
        for profile in &set.profiles {
            let fields = item_fields(profile.stack());
            let with = |skip: Option<&str>| {
                let filled: Vec<(&str, String)> =
                    fields.iter().filter(|f| Some(f.name) != skip).map(|f| (f.name, value(f.name))).collect();
                let pairs: Vec<(&str, &str)> = filled.iter().map(|(n, v)| (*n, v.as_str())).collect();
                item(&pairs)
            };
            request(&set, profile, &with(None)).unwrap_or_else(|e| panic!("{}: {e}", profile.id));
            for f in &fields {
                let result = request(&set, profile, &with(Some(f.name)));
                if f.required {
                    assert!(matches!(result, Err(ConnectError::Missing(n)) if n == f.name), "{} {}", profile.id, f.name);
                } else {
                    assert!(result.is_ok(), "{} {}", profile.id, f.name);
                }
            }
        }
    }
}
