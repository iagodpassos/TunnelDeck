//! Connecting a profile: its credential is read once, with the `.ovpn` it
//! names, and sent to the service, which checks everything again.

use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use tunneldeck_core::apply::Routing;
use tunneldeck_core::cidr::Ipv4Cidr;
use tunneldeck_core::ipc::{Request, Response, StackRequest};
use tunneldeck_core::onepassword::Item;
use tunneldeck_core::openvpn::config::MAX_CONFIG;
use tunneldeck_core::profile::{Profile, ProfileSet, StackParams};
use tunneldeck_core::secret::Secret;
use tunneldeck_core::validate;

use crate::onepassword::{self, FetchError};
use crate::service::{self, Endpoint, ServiceError};

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("no profile {0:?}")]
    NoProfile(String),
    #[error("TunnelDeck cannot connect {0} profiles yet")]
    Unsupported(&'static str),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error("the item has no {0:?} field")]
    Missing(&'static str),
    #[error("the item's {field:?} field: {reason}")]
    Field { field: &'static str, reason: String },
    #[error("{path}: {reason}")]
    File { path: String, reason: String },
    #[error(transparent)]
    Service(#[from] ServiceError),
}

/// Reads the credential (one call to 1Password, which may ask for approval)
/// and asks the service to connect. Returns once the service has accepted;
/// how the connection goes is in [`service::sessions`].
pub fn connect(endpoint: &Endpoint, set: &ProfileSet, id: &str) -> Result<(), ConnectError> {
    let profile = set.get(id).ok_or_else(|| ConnectError::NoProfile(id.into()))?;
    if !matches!(profile.params, StackParams::OpenVpn { .. }) {
        return Err(ConnectError::Unsupported(profile.stack().label()));
    }
    // before 1Password asks for anything: the service may not be able to
    let mut client = service::ready(endpoint)?;
    let item = onepassword::fetch(&set.settings, &profile.credential)?;
    let request = request(set, profile, &item)?;
    match client.request(request)? {
        Response::Accepted {} => Ok(()),
        _ => Err(ServiceError::Unexpected.into()),
    }
}

pub fn disconnect(endpoint: &Endpoint, id: &str) -> Result<(), ServiceError> {
    match service::ready(endpoint)?.request(Request::Disconnect { profile: id.into() })? {
        Response::Accepted {} => Ok(()),
        _ => Err(ServiceError::Unexpected),
    }
}

/// The request for an OpenVPN profile, from its item:
/// - `ovpn_file`: the configuration (`~/` is the home folder), unless the
///   profile names one;
/// - `username` and `password`, when the server asks for them;
/// - `routes`, `routes_exclude`: networks, separated by spaces or commas
///   (none is discovery: the tunnel comes up and nothing is applied);
/// - `dns_servers`, `dns_domain`: the DNS that answers for those domains
///   only; without servers, the ones the server pushes.
pub fn request(set: &ProfileSet, profile: &Profile, item: &Item) -> Result<Request, ConnectError> {
    let StackParams::OpenVpn { ovpn_file } = &profile.params else {
        return Err(ConnectError::Unsupported(profile.stack().label()));
    };
    let field = |name: &'static str| item.resolve(name, &profile.aliases).map(|s| s.expose().trim().to_owned());
    let path = match ovpn_file {
        Some(path) => path.clone(),
        None => field("ovpn_file").ok_or(ConnectError::Missing("ovpn_file"))?,
    };
    let config = read_config(&path)?;
    let routing = Routing {
        routes: cidrs("routes", field("routes"))?,
        exclude: cidrs("routes_exclude", field("routes_exclude"))?,
        dns_servers: addrs("dns_servers", field("dns_servers"))?,
        dns_domains: domains("dns_domain", field("dns_domain"))?,
        always_local: set.settings.always_local_hosts.clone(),
    };
    routing.validate().map_err(|e| ConnectError::Field { field: "routes", reason: e.to_string() })?;
    let secret = |name: &'static str| item.resolve(name, &profile.aliases).cloned();
    Ok(Request::Connect {
        profile: profile.id.clone(),
        name: profile.name.clone(),
        routing,
        stack: StackRequest::OpenVpn { config, username: secret("username"), password: secret("password") },
    })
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

    fn set(ovpn: &str) -> ProfileSet {
        serde_json::from_str(&format!(
            r#"{{"version": 1, "settings": {{"always_local_hosts": ["192.0.2.53"]}}, "profiles": [
                {{"id": "acme", "name": "Acme", "stack": "openvpn", "ovpn_file": {ovpn},
                  "credential": {{"source": "1password", "vault": "Work", "item": "VPN Acme"}}}}]}}"#
        ))
        .unwrap()
    }

    fn item(fields: &[(&str, &str)]) -> Item {
        let fields: Vec<String> =
            fields.iter().map(|(l, v)| format!(r#"{{"id": "{l}", "label": "{l}", "value": "{v}"}}"#)).collect();
        Item::parse(&format!(r#"{{"title": "VPN Acme", "fields": [{}]}}"#, fields.join(","))).unwrap()
    }

    #[test]
    fn builds_the_request_from_the_item() {
        let dir = std::env::temp_dir().join(format!("td-connect-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let ovpn = dir.join("acme.ovpn");
        fs::write(&ovpn, "client\ndev tun\nremote vpn.example.com\n").unwrap();
        let set = set(&serde_json::to_string(&ovpn).unwrap());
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
        assert_eq!(config.expose(), "client\ndev tun\nremote vpn.example.com\n");
        assert_eq!((username.unwrap().expose(), password.unwrap().expose()), ("ana", "pw"));
        let cidr = |s: &str| s.parse::<Ipv4Cidr>().unwrap();
        assert_eq!(routing.routes, [cidr("10.50.0.0/16"), cidr("10.60.1.7/32"), cidr("172.20.0.0/24")]);
        assert_eq!(routing.exclude, [cidr("10.50.9.0/24")]);
        assert_eq!(routing.dns_servers, [Ipv4Addr::new(10, 50, 0, 53)]);
        assert_eq!(routing.dns_domains, ["corp.example"]);
        assert_eq!(routing.always_local, [Ipv4Addr::new(192, 0, 2, 53)]);

        // no routes is discovery; no credentials is fine for the client
        let Request::Connect { routing, .. } = request(&set, &set.profiles[0], &item(&[])).unwrap() else { panic!() };
        assert!(routing.is_discovery());
        assert!(request(&set, &set.profiles[0], &item(&[("routes", "10.0.0.0/33")])).is_err());
        assert!(request(&set, &set.profiles[0], &item(&[("dns_servers", "dns.example")])).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_the_path_the_item_has() {
        let set = set("null");
        let missing = request(&set, &set.profiles[0], &item(&[]));
        assert!(matches!(missing, Err(ConnectError::Missing("ovpn_file"))));
        let relative = request(&set, &set.profiles[0], &item(&[("ovpn_file", "acme.ovpn")]));
        assert!(matches!(relative, Err(ConnectError::File { .. })));
        assert_eq!(expand("~/x.ovpn"), std::env::var_os("HOME").map(|h| PathBuf::from(h).join("x.ovpn")));
    }
}
