//! A client's `.ovpn`, checked and rewritten before openvpn runs it as root.
//!
//! The user's file is not trusted: a configuration can run programs (`up`,
//! `plugin`), read or write any file (`log`, `cd`, `ca /etc/...`) and change
//! the system's routes and DNS. Only the directives listed here get through,
//! each with its arguments checked, and the file openvpn reads is the one
//! rendered here, never the original. What TunnelDeck does itself (routes,
//! DNS, credentials, logging, the management interface) is dropped and
//! reported. Anything unknown is refused: a directive this does not know
//! could be one of the dangerous kind.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::validate;

/// Real configurations are a few KiB, inline certificates included.
pub const MAX_CONFIG: usize = 256 * 1024;
const MAX_BLOCK: usize = 64 * 1024;
const MAX_ARG: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sanitized {
    /// What openvpn reads, one directive per line.
    pub text: String,
    /// Whether the server wants a username and password.
    pub needs_auth: bool,
    pub dropped: Vec<Dropped>,
}

/// A directive left out, for the user to see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dropped {
    pub line: usize,
    pub directive: String,
    pub reason: DropReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Routes and DNS come from the profile, never from the file.
    Routing,
    /// TunnelDeck sets it itself.
    Managed,
    /// The username and password come from 1Password.
    Credentials,
    /// Means nothing once the rest is left out.
    Ignored,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("the configuration is larger than {} KiB", MAX_CONFIG / 1024)]
    TooLarge,
    #[error("line {line}: {reason}")]
    Syntax { line: usize, reason: &'static str },
    #[error("line {line}: {directive} is not allowed: {reason}")]
    Refused { line: usize, directive: String, reason: &'static str },
    #[error("line {line}: {directive} is not supported")]
    Unknown { line: usize, directive: String },
    // the values are never quoted: some are secrets
    #[error("line {line}: invalid {directive}: {reason}")]
    Argument { line: usize, directive: String, reason: &'static str },
    #[error("{0}")]
    Incomplete(&'static str),
}

/// Checks a configuration and renders the one openvpn will read.
pub fn sanitize(input: &str) -> Result<Sanitized, ConfigError> {
    if input.len() > MAX_CONFIG {
        return Err(ConfigError::TooLarge);
    }
    let mut out = Sanitized { text: String::new(), needs_auth: false, dropped: Vec::new() };
    let mut seen = Seen::default();
    let mut lines = input.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).enumerate();
    while let Some((index, raw)) = lines.next() {
        let line = index + 1;
        if let Some(tag) = block_open(raw) {
            let content = read_block(&mut lines, tag, line)?;
            inline(tag, &content, line, &mut out, &mut seen)?;
            continue;
        }
        let tokens = tokens(raw).map_err(|reason| ConfigError::Syntax { line, reason })?;
        let Some((name, args)) = tokens.split_first() else { continue };
        let name = name.as_str();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(ConfigError::Syntax { line, reason: "not a directive" });
        }
        match directive(name, args).map_err(|e| e.at(line, name))? {
            Verdict::Keep => {
                seen.note(name);
                render(&mut out.text, name, args);
            }
            Verdict::Auth => {
                out.needs_auth = true;
                if !args.is_empty() {
                    out.dropped.push(Dropped { line, directive: name.into(), reason: DropReason::Credentials });
                }
                render(&mut out.text, name, &[]);
            }
            Verdict::Drop(reason) => out.dropped.push(Dropped { line, directive: name.into(), reason }),
        }
    }
    seen.check()?;
    Ok(out)
}

#[derive(Default)]
struct Seen {
    client: bool,
    pull: bool,
    tls_client: bool,
    remote: bool,
    dev: bool,
}

impl Seen {
    fn note(&mut self, name: &str) {
        match name {
            "client" => self.client = true,
            "pull" => self.pull = true,
            "tls-client" => self.tls_client = true,
            "remote" => self.remote = true,
            "dev" => self.dev = true,
            _ => {}
        }
    }

    fn check(&self) -> Result<(), ConfigError> {
        if !self.client && !(self.pull && self.tls_client) {
            return Err(ConfigError::Incomplete("not a client configuration (no \"client\")"));
        }
        if !self.remote {
            return Err(ConfigError::Incomplete("no server (\"remote\")"));
        }
        if !self.dev {
            return Err(ConfigError::Incomplete("no \"dev tun\""));
        }
        Ok(())
    }
}

/// Splits a line the way openvpn does: whitespace between words, `"` and
/// `'` quoting, `\` escaping outside single quotes, and `#` or `;` starting
/// a comment where a word could start.
pub fn tokens(line: &str) -> Result<Vec<String>, &'static str> {
    #[derive(PartialEq)]
    enum Quote {
        None,
        Double,
        Single,
    }
    let mut out = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote = Quote::None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\0' || (c.is_control() && c != '\t') {
            return Err("control character");
        }
        match quote {
            Quote::Single if c == '\'' => quote = Quote::None,
            Quote::Single => word.push(c),
            Quote::Double if c == '"' => quote = Quote::None,
            Quote::Double | Quote::None if c == '\\' => {
                word.push(chars.next().ok_or("a backslash ends the line")?);
                in_word = true;
            }
            Quote::Double => word.push(c),
            Quote::None if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            Quote::None if (c == '#' || c == ';') && !in_word => break,
            Quote::None if c == '"' => (quote, in_word) = (Quote::Double, true),
            Quote::None if c == '\'' => (quote, in_word) = (Quote::Single, true),
            Quote::None => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if quote != Quote::None {
        return Err("unterminated quote");
    }
    if in_word {
        out.push(word);
    }
    Ok(out)
}

fn block_open(line: &str) -> Option<&str> {
    let tag = line.trim().strip_prefix('<')?.strip_suffix('>')?;
    (!tag.is_empty() && tag.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')).then_some(tag)
}

fn read_block<'a>(
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
    tag: &str,
    line: usize,
) -> Result<String, ConfigError> {
    let close = format!("</{tag}>");
    let mut content = String::new();
    for (_, raw) in lines.by_ref() {
        if raw.trim() == close {
            return Ok(content);
        }
        // certificates and keys are printable ASCII; anything else would be
        // a way to smuggle something past the parser
        if !raw.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b)) {
            return Err(ConfigError::Syntax { line, reason: "a block holds something other than text" });
        }
        content.push_str(raw.trim_end());
        content.push('\n');
        if content.len() > MAX_BLOCK {
            return Err(ConfigError::Syntax { line, reason: "a block is too large" });
        }
    }
    Err(ConfigError::Syntax { line, reason: "a block is never closed" })
}

fn inline(tag: &str, content: &str, line: usize, out: &mut Sanitized, seen: &mut Seen) -> Result<(), ConfigError> {
    let refuse = |reason| Err(ConfigError::Refused { line, directive: format!("<{tag}>"), reason });
    let marker = match tag {
        "ca" | "cert" | "extra-certs" => Some("-----BEGIN CERTIFICATE-----"),
        "key" => Some("-----BEGIN "),
        "tls-auth" | "tls-crypt" => Some("-----BEGIN OpenVPN Static key V1-----"),
        "tls-crypt-v2" => Some("-----BEGIN OpenVPN tls-crypt-v2 client key-----"),
        "crl-verify" => Some("-----BEGIN X509 CRL-----"),
        "pkcs12" => None,
        "auth-user-pass" => {
            out.needs_auth = true;
            out.dropped.push(Dropped { line, directive: format!("<{tag}>"), reason: DropReason::Credentials });
            return Ok(());
        }
        "connection" => return refuse("connection blocks are not supported yet"),
        "secret" => return refuse("static key mode is not supported"),
        "http-proxy-user-pass" => return refuse("proxies are not supported yet"),
        "dh" => return refuse("server option"),
        _ => {
            return Err(ConfigError::Unknown { line, directive: format!("<{tag}>") });
        }
    };
    if tag == "key" && (content.contains("ENCRYPTED") || content.contains("Proc-Type: 4,ENCRYPTED")) {
        return refuse("encrypted private keys are not supported yet");
    }
    let ok = match marker {
        Some(marker) => content.contains(marker),
        None => content.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=\n".contains(&b)),
    };
    if !ok || content.trim().is_empty() {
        return Err(ConfigError::Argument { line, directive: format!("<{tag}>"), reason: "not what this block holds" });
    }
    seen.note(tag);
    out.text.push_str(&format!("<{tag}>\n{content}</{tag}>\n"));
    Ok(())
}

enum Verdict {
    Keep,
    /// `auth-user-pass`, kept without its file.
    Auth,
    Drop(DropReason),
}

enum Problem {
    Refused(&'static str),
    Unknown,
    Argument(&'static str),
}

impl Problem {
    fn at(self, line: usize, name: &str) -> ConfigError {
        let directive = name.to_owned();
        match self {
            Problem::Refused(reason) => ConfigError::Refused { line, directive, reason },
            Problem::Unknown => ConfigError::Unknown { line, directive },
            Problem::Argument(reason) => ConfigError::Argument { line, directive, reason },
        }
    }
}

type Check = Result<Verdict, Problem>;

const PROTOS: [&str; 9] =
    ["udp", "udp4", "udp6", "tcp", "tcp4", "tcp6", "tcp-client", "tcp4-client", "tcp6-client"];

fn directive(name: &str, args: &[String]) -> Check {
    if args.iter().any(|a| a.len() > MAX_ARG) {
        return Err(Problem::Argument("too long"));
    }
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match name {
        // the connection
        "client" | "tls-client" | "pull" | "nobind" | "float" | "persist-key" | "persist-tun"
        | "persist-remote-ip" | "persist-local-ip" | "mute-replay-warnings" | "remote-random" | "fast-io"
        | "disable-dco" | "tls-exit" | "ncp-disable" | "push-peer-info" | "auth-nocache-ignore" => none(&a),
        "dev" => match a[..] {
            [dev] if dev.strip_prefix("tun").is_some_and(|n| n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit())) => {
                keep()
            }
            [_] => Err(Problem::Refused("only \"dev tun\" is supported")),
            _ => Err(Problem::Argument("expects one value")),
        },
        "dev-type" => one_of(&a, &["tun"]),
        "proto" => one_of(&a, &PROTOS),
        "remote" => remote(&a),
        "port" | "rport" | "lport" => match a[..] {
            [p] => validate::port(p).map(|_| Verdict::Keep).map_err(|_| Problem::Argument("not a port")),
            _ => Err(Problem::Argument("expects one port")),
        },
        "explicit-exit-notify" => numbers(&a, 0, 1),
        "resolv-retry" if a == ["infinite"] => keep(),
        "connect-retry" | "reneg-sec" | "keepalive" | "replay-window" | "inactive" => numbers(&a, 1, 2),
        "resolv-retry" | "connect-retry-max" | "connect-timeout" | "server-poll-timeout" | "hand-window"
        | "tran-window" | "reneg-bytes" | "reneg-pkts" | "ping" | "ping-restart" | "ping-exit" | "tls-timeout"
        | "mute" | "tun-mtu" | "tun-mtu-extra" | "link-mtu" | "sndbuf" | "rcvbuf" | "txqueuelen" => {
            numbers(&a, 1, 1)
        }
        "mssfix" | "fragment" => match a[..] {
            [] if name == "mssfix" => keep(),
            [n] | [n, "mtu"] | [n, "fixed"] if digits(n) => keep(),
            _ => Err(Problem::Argument("expects a size")),
        },
        "key-direction" => one_of(&a, &["0", "1"]),
        "topology" => one_of(&a, &["subnet", "net30", "p2p"]),
        "comp-lzo" if a.is_empty() => keep(),
        "comp-lzo" => one_of(&a, &["yes", "no", "adaptive"]),
        "compress" if a.is_empty() => keep(),
        "compress" => one_of(&a, &["lzo", "lz4", "lz4-v2", "stub", "stub-v2", "migrate"]),
        "allow-compression" => one_of(&a, &["yes", "no", "asym"]),

        // crypto and server checks
        "cipher" | "auth" | "data-ciphers-fallback" | "ecdh-curve" | "tls-cert-profile" => match a[..] {
            [v] if crypto_name(v) => keep(),
            _ => Err(Problem::Argument("expects one name")),
        },
        "data-ciphers" | "ncp-ciphers" | "tls-cipher" | "tls-ciphersuites" | "tls-groups" => match a[..] {
            [v] if crypto_name(v) => keep(),
            _ => Err(Problem::Argument("expects a list separated by ':'")),
        },
        "tls-version-min" => match a[..] {
            [v] | [v, "or-highest"] if tls_version(v) => keep(),
            _ => Err(Problem::Argument("expects a TLS version")),
        },
        "tls-version-max" => match a[..] {
            [v] if tls_version(v) => keep(),
            _ => Err(Problem::Argument("expects a TLS version")),
        },
        "remote-cert-tls" | "ns-cert-type" => one_of(&a, &["server"]),
        "remote-cert-eku" => match a[..] {
            [v] if printable(v) => keep(),
            _ => Err(Problem::Argument("expects one value")),
        },
        "remote-cert-ku" => match a.len() {
            1..=8 if a.iter().all(|v| v.len() <= 8 && v.bytes().all(|b| b.is_ascii_hexdigit())) => keep(),
            _ => Err(Problem::Argument("expects hexadecimal values")),
        },
        "verify-x509-name" => match a[..] {
            [v] | [v, "name" | "name-prefix" | "subject"] if printable(v) => keep(),
            _ => Err(Problem::Argument("expects a name and its type")),
        },
        // the certificates and keys only come inline (<ca> ... </ca>)
        "ca" | "cert" | "key" | "extra-certs" | "pkcs12" | "crl-verify" | "tls-crypt" | "tls-crypt-v2" => {
            match a[..] {
                ["[inline]"] => keep(),
                _ => Err(Problem::Refused("files are not read: put it inline in the configuration")),
            }
        }
        "tls-auth" => match a[..] {
            ["[inline]"] | ["[inline]", "0" | "1"] => keep(),
            _ => Err(Problem::Refused("files are not read: put it inline in the configuration")),
        },

        "auth-user-pass" if a.len() <= 1 => Ok(Verdict::Auth),
        "auth-user-pass" => Err(Problem::Argument("expects at most a file")),
        "static-challenge" => Err(Problem::Refused("one-time codes are not supported yet")),

        // routes and DNS are TunnelDeck's
        "route" | "route-ipv6" | "route-gateway" | "route-ipv6-gateway" | "route-metric" | "route-delay"
        | "route-method" | "route-nopull" | "redirect-gateway" | "redirect-private" | "dhcp-option" | "dns"
        | "block-outside-dns" | "register-dns" | "block-ipv6" | "allow-pull-fqdn" | "pull-filter" | "max-routes" => {
            Ok(Verdict::Drop(DropReason::Routing))
        }
        // set on openvpn's command line
        "verb" | "script-security" | "auth-retry" | "auth-nocache" | "dns-updown" | "management"
        | "management-hold" | "management-query-passwords" | "management-client" | "management-client-auth"
        | "management-client-user" | "management-client-group" | "management-log-cache" | "management-up-down"
        | "management-signal" | "management-forget-disconnect" | "management-query-proxy"
        | "management-query-remote" => Ok(Verdict::Drop(DropReason::Managed)),
        "setenv" | "setenv-safe" | "ignore-unknown-option" | "machine-readable-output" => {
            Ok(Verdict::Drop(DropReason::Ignored))
        }

        "up" | "down" | "up-delay" | "down-pre" | "up-restart" | "route-up" | "route-pre-down" | "ipchange"
        | "tls-verify" | "auth-user-pass-verify" | "client-connect" | "client-disconnect" | "learn-address"
        | "plugin" | "engine" | "providers" | "iproute" | "tls-export-cert" => {
            Err(Problem::Refused("it runs other programs or code"))
        }
        "config" | "cd" | "chroot" | "daemon" | "log" | "log-append" | "status" | "status-version" | "writepid"
        | "syslog" | "tmp-dir" | "askpass" | "user" | "group" | "dev-node" | "lladdr" | "ifconfig-noexec"
        | "route-noexec" | "mlock" | "echo" | "keying-material-exporter" => {
            Err(Problem::Refused("it reads or writes files, or changes how openvpn runs as root"))
        }
        "ifconfig" | "ifconfig-ipv6" | "ifconfig-nowarn" => Err(Problem::Refused("static addresses are not supported")),
        "http-proxy" | "http-proxy-option" | "http-proxy-user-pass" | "socks-proxy" | "socks-proxy-retry" => {
            Err(Problem::Refused("proxies are not supported yet"))
        }
        n if n.starts_with("pkcs11-") || n == "cryptoapicert" || n == "management-external-key" => {
            Err(Problem::Refused("hardware keys are not supported"))
        }
        "server" | "mode" | "client-to-client" | "push" | "dh" | "ifconfig-pool" | "client-config-dir"
        | "duplicate-cn" | "secret" => Err(Problem::Refused("server or static key option")),
        _ => Err(Problem::Unknown),
    }
}

fn keep() -> Check {
    Ok(Verdict::Keep)
}

fn none(a: &[&str]) -> Check {
    if a.is_empty() { keep() } else { Err(Problem::Argument("takes no value")) }
}

fn one_of(a: &[&str], allowed: &[&str]) -> Check {
    match a {
        [v] if allowed.contains(v) => keep(),
        _ => Err(Problem::Argument("not one of the values allowed")),
    }
}

fn digits(s: &str) -> bool {
    (1..=10).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn numbers(a: &[&str], min: usize, max: usize) -> Check {
    if (min..=max).contains(&a.len()) && a.iter().all(|v| digits(v)) {
        keep()
    } else {
        Err(Problem::Argument("expects a number"))
    }
}

fn crypto_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b":_+.@-".contains(&b))
}

fn tls_version(s: &str) -> bool {
    matches!(s, "1.0" | "1.1" | "1.2" | "1.3")
}

/// Certificate names may have accents ("Associação"), never control characters.
fn printable(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control)
}

fn remote(a: &[&str]) -> Check {
    let (host, rest) = a.split_first().ok_or(Problem::Argument("expects a server"))?;
    let host_ok = host.parse::<IpAddr>().is_ok() || validate::host(host).is_ok();
    if !host_ok {
        return Err(Problem::Argument("not a server name or address"));
    }
    match rest {
        [] => keep(),
        [port] | [port, _] if validate::port(port).is_err() => Err(Problem::Argument("not a port")),
        [_] => keep(),
        [_, proto] if PROTOS.contains(proto) => keep(),
        _ => Err(Problem::Argument("expects a server, a port and a protocol")),
    }
}

/// One directive, its values quoted unless plainly safe.
fn render(out: &mut String, name: &str, args: &[String]) {
    out.push_str(name);
    for arg in args {
        out.push(' ');
        let plain = !arg.is_empty()
            && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:/@+=,-[]".contains(&b))
            && !arg.starts_with(['#', ';']);
        if plain {
            out.push_str(arg);
        } else {
            out.push('"');
            for c in arg.chars() {
                if c == '"' || c == '\\' {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
        }
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----";
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIBfake\n-----END PRIVATE KEY-----";
    const STATIC: &str = "-----BEGIN OpenVPN Static key V1-----\n0123abcd\n-----END OpenVPN Static key V1-----";

    fn blocks(tls_auth: bool) -> String {
        let mut s = format!("<ca>\n{CERT}\n</ca>\n<cert>\n{CERT}\n</cert>\n<key>\n{KEY}\n</key>\n");
        if tls_auth {
            s.push_str(&format!("<tls-auth>\n{STATIC}\n</tls-auth>\n"));
        }
        s
    }

    /// The directives of the five real configurations, with made-up values.
    fn fixtures() -> Vec<(&'static str, String)> {
        vec![
            (
                "watchguard-tcp",
                "client\ndev tun\nproto tcp-client\nremote vpn1.example.com 443\nnobind\npersist-tun\nfloat\n\
                 keepalive 10 60\nmute-replay-warnings\nreneg-sec 28800\ntls-version-min 1.2\n\
                 remote-cert-eku \"TLS Web Server Authentication\"\nverify-x509-name \"server\" name\n\
                 data-ciphers AES-256-GCM:AES-128-GCM\ndata-ciphers-fallback AES-256-GCM\nauth-user-pass\nverb 3\n"
                    .to_owned()
                    + &blocks(false),
            ),
            (
                "pfsense-udp",
                "dev tun\npersist-tun\npersist-key\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\n\
                 data-ciphers-fallback AES-256-CBC\nauth SHA256\ntls-client\nclient\nresolv-retry infinite\n\
                 remote 203.0.113.10 1194 udp4\nnobind\nverify-x509-name \"vpn-server\" name\nauth-user-pass\n\
                 remote-cert-tls server\nexplicit-exit-notify\nkey-direction 1\n"
                    .to_owned()
                    + &blocks(true),
            ),
            (
                "fortigate-tcp",
                "client\ndev tun\nproto tcp\nremote vpn2.example.com 1194\nresolv-retry infinite\nnobind\n\
                 persist-key\npersist-tun\nauth-user-pass\nverify-x509-name 'C=BR, O=Associação Exemplo, CN=server'\n\
                 cipher AES-128-CBC\nauth SHA256\nreneg-sec 0\nroute remote_host 255.255.255.255 net_gateway\n\
                 route-delay 4\nverb 3\n"
                    .to_owned()
                    + &blocks(false),
            ),
        ]
    }

    #[test]
    fn accepts_the_real_shapes() {
        for (name, text) in fixtures() {
            let s = sanitize(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(s.needs_auth, "{name}");
            // what openvpn reads parses back to the same thing
            let again = sanitize(&s.text).unwrap_or_else(|e| panic!("{name} again: {e}"));
            assert_eq!(again.text, s.text, "{name}");
            assert!(again.dropped.is_empty(), "{name}: {:?}", again.dropped);
        }
    }

    #[test]
    fn drops_what_tunneldeck_does_itself() {
        let (_, text) = &fixtures()[2];
        let s = sanitize(text).unwrap();
        let dropped: Vec<_> = s.dropped.iter().map(|d| (d.directive.as_str(), d.reason)).collect();
        assert_eq!(
            dropped,
            [("route", DropReason::Routing), ("route-delay", DropReason::Routing), ("verb", DropReason::Managed)]
        );
        assert!(!s.text.contains("route") && !s.text.contains("verb"));
        assert!(s.text.contains("verify-x509-name \"C=BR, O=Associação Exemplo, CN=server\"\n"));
        assert!(s.text.contains(&format!("<key>\n{KEY}\n</key>\n")));
    }

    #[test]
    fn refuses_what_could_run_as_root() {
        let base = "client\ndev tun\nremote vpn.example.com 1194\n";
        for (extra, want) in [
            ("up /tmp/x.sh", "not allowed"),
            ("plugin /tmp/x.so", "not allowed"),
            ("log /etc/passwd", "not allowed"),
            ("config /tmp/other.ovpn", "not allowed"),
            ("ca /etc/ssl/cert.pem", "not allowed"),
            ("tls-auth ta.key 1", "not allowed"),
            ("cd /", "not allowed"),
            ("dev tap", "not allowed"),
            ("something-new 1", "not supported"),
            // a value cannot carry a line break into the rendered file
            ("remote \"vpn.example.com\nup x\" 1194", "unterminated quote"),
            ("<connection>\nremote x 1\n</connection>", "not allowed"),
            ("<foo>\nbar\n</foo>", "not supported"),
            ("<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n</key>", "not allowed"),
            ("<ca>\nnot a certificate\n</ca>", "invalid <ca>"),
            ("<ca>\n-----BEGIN CERTIFICATE-----", "never closed"),
            ("keepalive 10 sixty", "invalid keepalive"),
            ("remote-cert-tls client", "invalid remote-cert-tls"),
            ("verb \"3", "unterminated quote"),
        ] {
            let err = sanitize(&format!("{base}{extra}\n")).expect_err(extra).to_string();
            assert!(err.contains(want), "{extra:?}: {err}");
        }
    }

    #[test]
    fn credentials_never_come_from_the_file() {
        let s = sanitize(
            "client\ndev tun\nremote vpn.example.com\nauth-user-pass /etc/passwd\n\
             <auth-user-pass>\nuser\nhunter2\n</auth-user-pass>\n",
        )
        .unwrap();
        assert!(s.needs_auth);
        assert!(s.text.contains("auth-user-pass\n") && !s.text.contains("passwd") && !s.text.contains("hunter2"));
        assert_eq!(s.dropped.len(), 2);
        assert!(s.dropped.iter().all(|d| d.reason == DropReason::Credentials));
    }

    #[test]
    fn needs_a_client_a_server_and_a_tunnel() {
        assert!(sanitize("dev tun\nremote vpn.example.com\n").is_err());
        assert!(sanitize("client\ndev tun\n").is_err());
        assert!(sanitize("client\nremote vpn.example.com\n").is_err());
        assert!(sanitize("pull\ntls-client\ndev tun\nremote vpn.example.com\n").is_ok());
        assert!(matches!(sanitize(&"#".repeat(MAX_CONFIG + 1)), Err(ConfigError::TooLarge)));
    }

    #[test]
    fn splits_words_like_openvpn() {
        let t = |s| tokens(s).unwrap();
        assert_eq!(t("  remote  host 1194 # comment"), ["remote", "host", "1194"]);
        assert_eq!(t("a \"b c\" 'd \\e' f\\ g"), ["a", "b c", "d \\e", "f g"]);
        assert_eq!(t("a \"x\\\"y\""), ["a", "x\"y"]);
        assert_eq!(t("a b#c ;d"), ["a", "b#c"]);
        assert_eq!(t("; all comment"), Vec::<String>::new());
        assert_eq!(t("a \"\""), ["a", ""]);
        assert!(tokens("a \\").is_err());
        assert!(tokens("a 'b").is_err());
        assert!(tokens("a \u{7}").is_err());
    }

    #[test]
    fn values_are_quoted_back_safely() {
        let mut out = String::new();
        render(&mut out, "x", &["plain-1.2:3".into(), "with space".into(), "q\"\\".into(), "#c".into(), String::new()]);
        assert_eq!(out, "x plain-1.2:3 \"with space\" \"q\\\"\\\\\" \"#c\" \"\"\n");
        let args: Vec<String> = tokens(out.trim_end()).unwrap();
        assert_eq!(args, ["x", "plain-1.2:3", "with space", "q\"\\", "#c", ""]);
    }

    #[test]
    fn errors_never_quote_values() {
        let err = sanitize("client\ndev tun\nremote vpn.example.com\nauth-user-pass a b\n").unwrap_err();
        assert_eq!(err.to_string(), "line 4: invalid auth-user-pass: expects at most a file");
        let err = sanitize("client\ndev tun\nremote secret-host!! 1194\n").unwrap_err();
        assert!(!err.to_string().contains("secret-host"));
    }
}
