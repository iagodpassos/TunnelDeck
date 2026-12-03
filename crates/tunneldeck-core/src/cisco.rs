//! The AnyConnect "aggregate auth" exchange that turns a SAML login into the
//! session cookie `openconnect` connects with.
//!
//! 1. A plain GET of `https://<server>/<usergroup>` follows the redirects to
//!    the gateway that will serve the session ([`vpn_url`]).
//! 2. An `init` request asks that gateway how to log in. For SAML it answers
//!    with the login page, the page that marks the end of the login, the name
//!    of the cookie that will carry the SAML token and an `opaque` block that
//!    has to be sent back untouched ([`parse_init_answer`]).
//! 3. A browser completes the login. That is the app's part, not this one.
//! 4. An `auth-reply` trades the token for the session cookie and the hash of
//!    the gateway's certificate ([`parse_complete`]).
//!
//! The answers come from the network: they are parsed without a DTD, and
//! nothing taken from them reaches a URL bar, a cookie lookup or a command
//! line before being checked here.

use zeroize::Zeroizing;

use crate::secret::Secret;
use crate::validate;

/// The AnyConnect version openconnect claims by default, and the one the
/// gateways have been seeing from it for years.
pub const DEFAULT_VERSION: &str = "4.7.00136";

/// Where the login page may be filled in, unless a profile says otherwise:
/// Microsoft Entra ID.
pub const DEFAULT_IDP_HOSTS: [&str; 1] = ["login.microsoftonline.com"];

/// The User-Agent of the login page unless a profile says otherwise. It is
/// the one openconnect-saml's Chromium presents, so that an identity
/// provider's access policies see the same client after the switch.
pub const DEFAULT_WEB_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

/// What the gateway is told about the client. The device id and the token
/// in the User-Agent name the same system with different words, and a
/// gateway can check either: they must always go together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform {
    pub device_id: &'static str,
    pub agent_token: &'static str,
}

impl Platform {
    /// Cisco has no token for Apple silicon: its own client reports an
    /// Intel Mac on every Mac.
    pub const MAC: Platform = Platform { device_id: "mac-intel", agent_token: "Darwin_i386" };
    pub const LINUX: Platform = Platform { device_id: "linux-64", agent_token: "Linux_64" };

    pub fn current() -> Platform {
        if cfg!(target_os = "macos") { Self::MAC } else { Self::LINUX }
    }

    /// The User-Agent of the config-auth requests and of `openconnect`.
    pub fn user_agent(&self, version: &str) -> String {
        format!("AnyConnect {} {version}", self.agent_token)
    }
}

/// The hosts where a profile's login page may be filled in.
pub fn idp_hosts(configured: &[String]) -> Vec<String> {
    if configured.is_empty() {
        DEFAULT_IDP_HOSTS.iter().map(|h| (*h).to_owned()).collect()
    } else {
        configured.iter().map(|h| h.to_ascii_lowercase()).collect()
    }
}

/// The User-Agent a profile's login page is loaded with; `None` keeps the
/// browser's own.
pub fn web_user_agent(configured: Option<&str>) -> Option<String> {
    match configured {
        None => Some(DEFAULT_WEB_USER_AGENT.to_owned()),
        Some("") => None,
        Some(ua) => Some(ua.to_owned()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigAuthError {
    /// Only the position: the text may hold the session token.
    #[error("the gateway's answer is not valid XML (line {line}, column {column})")]
    Xml { line: u32, column: u32 },
    #[error("the gateway answered {found:?} where {expected:?} was expected")]
    Unexpected { expected: &'static str, found: String },
    #[error("the gateway refused the login: {0}")]
    Refused(String),
    #[error("the gateway's answer has no {0}")]
    Missing(&'static str),
    #[error("the gateway sent an invalid {what}: {reason}")]
    Invalid { what: &'static str, reason: String },
}

fn invalid(what: &'static str, reason: impl Into<String>) -> ConfigAuthError {
    ConfigAuthError::Invalid { what, reason: reason.into() }
}

/// The first URL of a login.
pub fn entry_url(server: &str, usergroup: &str) -> String {
    format!("https://{server}/{usergroup}")
}

/// The URL that every config-auth request goes to: the scheme and host the
/// entry URL ended up at, with the usergroup as the path.
pub fn vpn_url(final_url: &str, usergroup: &str) -> Result<String, ConfigAuthError> {
    let origin = origin(final_url).ok_or_else(|| invalid("redirect", final_url))?;
    Ok(format!("{origin}/{usergroup}"))
}

/// `scheme://host[:port]` of an http or https URL, without user information.
fn origin(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let port_ok = port.is_none_or(|p| validate::port(p).is_ok());
    if validate::host(host).is_ok() && port_ok {
        Some(&url[..url.len() - rest.len() + end])
    } else {
        None
    }
}

/// The host of an https URL, lowercased.
pub fn https_host(url: &str) -> Option<String> {
    let origin = origin(url).filter(|o| o.starts_with("https://"))?;
    let authority = &origin["https://".len()..];
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    Some(host.to_ascii_lowercase())
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The first request: which login does this usergroup take?
pub fn init_request(vpn_url: &str, usergroup: &str, platform: Platform, version: &str, cert_failed: bool) -> String {
    let cert = if cert_failed { "\n  <client-cert-fail/>" } else { "" };
    format!(
        r#"<?xml version='1.0' encoding='UTF-8'?>
<config-auth client="vpn" type="init" aggregate-auth-version="2">
  <version who="vpn">{version}</version>
  <device-id>{device}</device-id>
  <group-select>{group}</group-select>
  <group-access>{url}</group-access>
  <capabilities>
    <auth-method>single-sign-on-v2</auth-method>
  </capabilities>{cert}
</config-auth>
"#,
        version = escape(version),
        device = escape(platform.device_id),
        group = escape(usergroup),
        url = escape(vpn_url),
    )
}

/// The last request: the token the browser got, for the session cookie.
/// `opaque` is the block of the init answer, verbatim.
pub fn auth_reply(
    opaque: &str,
    token: &Secret,
    computer_name: &str,
    platform: Platform,
    version: &str,
) -> Zeroizing<String> {
    Zeroizing::new(format!(
        r#"<?xml version='1.0' encoding='UTF-8'?>
<config-auth client="vpn" type="auth-reply" aggregate-auth-version="2">
  <version who="vpn">{version}</version>
  <device-id computer-name="{computer}">{device}</device-id>
  <session-token/>
  <session-id/>
  {opaque}
  <auth>
    <sso-token>{token}</sso-token>
  </auth>
</config-auth>
"#,
        version = escape(version),
        computer = escape(computer_name),
        device = escape(platform.device_id),
        token = Zeroizing::new(escape(token.expose())).as_str(),
    ))
}

/// What the browser needs for the login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamlLogin {
    /// Where the login starts.
    pub login_url: String,
    /// Reaching this page means the login is over.
    pub final_url: String,
    /// The cookie, set by the gateway, that carries the token.
    pub token_cookie: String,
    /// The cookie the gateway sets instead when the login failed.
    pub error_cookie: Option<String>,
    /// To be sent back as it came, in the `auth-reply`.
    pub opaque: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitAnswer {
    Saml(SamlLogin),
    /// The gateway asked for a client certificate; asking again with
    /// `cert_failed` tells it there is none.
    CertificateRequested,
}

/// The end of a login.
#[derive(Debug)]
pub struct Complete {
    /// What `openconnect --cookie-on-stdin` reads.
    pub session_token: Secret,
    /// For `openconnect --servercert`.
    pub server_cert_hash: String,
    pub message: String,
}

fn parse(xml: &str) -> Result<roxmltree::Document<'_>, ConfigAuthError> {
    let options = roxmltree::ParsingOptions { allow_dtd: false, nodes_limit: 10_000, ..Default::default() };
    roxmltree::Document::parse_with_options(xml, options).map_err(|e| {
        let pos = e.pos();
        ConfigAuthError::Xml { line: pos.row, column: pos.col }
    })
}

type Node<'a, 'input> = roxmltree::Node<'a, 'input>;

fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children().find(|n| n.is_element() && n.tag_name().name() == name)
}

/// The trimmed text of a child, if it has any.
fn text(node: Node<'_, '_>, name: &str) -> Option<String> {
    let t = child(node, name)?.text()?.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// Checks the root and returns it with its `type`.
fn root<'a, 'input>(doc: &'a roxmltree::Document<'input>) -> Result<(Node<'a, 'input>, &'a str), ConfigAuthError> {
    let root = doc.root_element();
    if root.tag_name().name() != "config-auth" {
        return Err(ConfigAuthError::Unexpected {
            expected: "config-auth",
            found: root.tag_name().name().chars().take(40).collect(),
        });
    }
    Ok((root, root.attribute("type").unwrap_or("")))
}

/// What the gateway said went wrong, shortened.
fn refusal(auth: Option<Node<'_, '_>>) -> Option<String> {
    let auth = auth?;
    let said = text(auth, "error").or_else(|| text(auth, "message"))?;
    Some(said.chars().take(300).collect())
}

fn https_url(what: &'static str, url: String) -> Result<String, ConfigAuthError> {
    let ok = https_host(&url).is_some() && url.len() <= 4096 && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok { Ok(url) } else { Err(invalid(what, "not an https URL")) }
}

fn cookie_name(what: &'static str, name: String) -> Result<String, ConfigAuthError> {
    let ok = (1..=128).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if ok { Ok(name) } else { Err(invalid(what, format!("{name:?}"))) }
}

/// Reads the answer to [`init_request`].
pub fn parse_init_answer(xml: &str) -> Result<InitAnswer, ConfigAuthError> {
    let doc = parse(xml)?;
    let (root, kind) = root(&doc)?;
    if kind != "auth-request" {
        return Err(ConfigAuthError::Unexpected { expected: "auth-request", found: kind.chars().take(40).collect() });
    }
    if child(root, "client-cert-request").is_some() {
        return Ok(InitAnswer::CertificateRequested);
    }
    let auth = child(root, "auth").ok_or(ConfigAuthError::Missing("auth element"))?;
    if let Some(error) = text(auth, "error") {
        return Err(ConfigAuthError::Refused(error.chars().take(300).collect()));
    }
    if auth.attribute("id") != Some("main") {
        return Err(ConfigAuthError::Unexpected {
            expected: "main",
            found: auth.attribute("id").unwrap_or("").chars().take(40).collect(),
        });
    }
    let login_url = text(auth, "sso-v2-login").ok_or(ConfigAuthError::Missing("SAML login page (sso-v2-login)"))?;
    let login_url = https_url("login page", login_url)?;
    let final_url = match text(auth, "sso-v2-login-final") {
        Some(url) => https_url("final page", url)?,
        None => login_url.clone(),
    };
    // what older gateways use when they do not say
    let token_cookie = cookie_name("token cookie", text(auth, "sso-v2-token-cookie-name").unwrap_or("webvpn".into()))?;
    let error_cookie = text(auth, "sso-v2-error-cookie-name").map(|n| cookie_name("error cookie", n)).transpose()?;
    let opaque = child(root, "opaque").ok_or(ConfigAuthError::Missing("opaque block"))?;
    Ok(InitAnswer::Saml(SamlLogin {
        login_url,
        final_url,
        token_cookie,
        error_cookie,
        opaque: xml[opaque.range()].to_owned(),
        message: text(auth, "message").unwrap_or_default(),
    }))
}

/// The server certificate hashes openconnect accepts: `pin-sha256:<base64>`,
/// `sha1:<hex>`, `sha256:<hex>` or bare hex.
fn cert_hash(hash: String) -> Result<String, ConfigAuthError> {
    let ok = (16..=200).contains(&hash.len())
        && hash.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'+' | b'/' | b'=' | b'-' | b'_'))
        && !hash.starts_with('-');
    if ok { Ok(hash) } else { Err(invalid("certificate hash", "unexpected characters or length")) }
}

/// Reads the answer to [`auth_reply`].
pub fn parse_complete(xml: &str) -> Result<Complete, ConfigAuthError> {
    let doc = parse(xml)?;
    let (root, kind) = root(&doc)?;
    let auth = child(root, "auth");
    if kind != "complete" {
        return Err(match refusal(auth) {
            Some(said) => ConfigAuthError::Refused(said),
            None => ConfigAuthError::Unexpected { expected: "complete", found: kind.chars().take(40).collect() },
        });
    }
    let auth = auth.ok_or(ConfigAuthError::Missing("auth element"))?;
    if auth.attribute("id") != Some("success") {
        return Err(ConfigAuthError::Refused(refusal(Some(auth)).unwrap_or_else(|| "no reason given".into())));
    }
    let session_token = child(root, "session-token")
        .and_then(|n| n.text())
        .map(|t| Secret::new(t.trim()))
        .filter(|t| !t.is_empty())
        .ok_or(ConfigAuthError::Missing("session token"))?;
    let server_cert_hash = child(root, "config")
        .and_then(|c| child(c, "vpn-base-config"))
        .and_then(|c| text(c, "server-cert-hash"))
        .ok_or(ConfigAuthError::Missing("server certificate hash"))?;
    let message = child(auth, "banner")
        .and_then(|b| b.text())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .or_else(|| text(auth, "message"))
        .unwrap_or_default();
    Ok(Complete { session_token, server_cert_hash: cert_hash(server_cert_hash)?, message })
}

/// Answers shaped like a real gateway's, with made-up values, for the tests
/// of this crate and of the client.
#[doc(hidden)]
pub mod fixtures {
    pub const INIT_ANSWER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg">
<tunnel-group>STAFF</tunnel-group>
<aggauth-handle>1234567</aggauth-handle>
<auth-method>single-sign-on-v2</auth-method>
<config-hash>1700000000000</config-hash>
</opaque>
<auth id="main">
<title>Login</title>
<message>Please complete the authentication process in the AnyConnect Login window.</message>
<banner></banner>
<sso-v2-login>https://gw1.vpn.example.com/+CSCOE+/saml/sp/login?tgname=STAFF&amp;acsamlcap=v2</sso-v2-login>
<sso-v2-login-final>https://gw1.vpn.example.com/+CSCOE+/saml_ac_login.html</sso-v2-login-final>
<sso-v2-logout>https://gw1.vpn.example.com/+CSCOE+/saml/sp/logout</sso-v2-logout>
<sso-v2-logout-final>https://gw1.vpn.example.com/+CSCOE+/saml_ac_logout.html</sso-v2-logout-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
<sso-v2-error-cookie-name>acSamlv2Error</sso-v2-error-cookie-name>
<form>
<input type="sso" name="sso-token"></input>
</form>
</auth>
</config-auth>
"#;

    pub const OPAQUE: &str = r#"<opaque is-for="sg">
<tunnel-group>STAFF</tunnel-group>
<aggauth-handle>1234567</aggauth-handle>
<auth-method>single-sign-on-v2</auth-method>
<config-hash>1700000000000</config-hash>
</opaque>"#;

    pub const COMPLETE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
<session-id>98765</session-id>
<session-token>0A1B2C@98765@ABCD@0123456789ABCDEF</session-token>
<auth id="success">
<message id="0" param1="" param2=""></message>
</auth>
<capabilities>
<crypto-supported>ssl-dhe</crypto-supported>
</capabilities>
<config client="vpn" type="private">
<vpn-base-config>
<server-cert-hash>pin-sha256:q5Fk0mZ8nE2vYw1sTqLr4XoPcHdJb7gUaNiKe3fRtz0=</server-cert-hash>
</vpn-base-config>
<opaque is-for="vpn-client"></opaque>
</config>
</config-auth>
"#;
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[test]
    fn profile_defaults() {
        assert_eq!(idp_hosts(&[]), ["login.microsoftonline.com"]);
        assert_eq!(idp_hosts(&["Login.Example.com".into()]), ["login.example.com"]);
        assert_eq!(web_user_agent(None).as_deref(), Some(DEFAULT_WEB_USER_AGENT));
        assert_eq!(web_user_agent(Some("")), None);
        assert_eq!(web_user_agent(Some("UA/1")).as_deref(), Some("UA/1"));
    }

    #[test]
    fn urls() {
        assert_eq!(entry_url("vpn.example.com", "STAFF"), "https://vpn.example.com/STAFF");
        assert_eq!(vpn_url("https://gw1.vpn.example.com/STAFF?x=1", "STAFF").unwrap(), "https://gw1.vpn.example.com/STAFF");
        assert_eq!(vpn_url("https://gw1.vpn.example.com:8443", "STAFF").unwrap(), "https://gw1.vpn.example.com:8443/STAFF");
        assert_eq!(vpn_url("http://127.0.0.1:9/", "G").unwrap(), "http://127.0.0.1:9/G");
        for bad in ["ftp://x.example.com/", "https://user@x.example.com/", "https://x.example.com:0/", "https:///G", "x"] {
            assert!(vpn_url(bad, "G").is_err(), "{bad}");
        }
        assert_eq!(https_host("https://GW1.Example.com:443/a").as_deref(), Some("gw1.example.com"));
        assert_eq!(https_host("http://gw1.example.com/"), None);
    }

    #[test]
    fn init_request_says_what_the_client_is() {
        let xml = init_request("https://gw1.vpn.example.com/STAFF", "STAFF", Platform::MAC, DEFAULT_VERSION, false);
        assert!(xml.contains(r#"type="init""#));
        assert!(xml.contains("<device-id>mac-intel</device-id>"));
        assert!(xml.contains("<group-select>STAFF</group-select>"));
        assert!(xml.contains("<group-access>https://gw1.vpn.example.com/STAFF</group-access>"));
        assert!(xml.contains("<auth-method>single-sign-on-v2</auth-method>"));
        assert!(!xml.contains("client-cert-fail"));
        assert!(init_request("u", "G", Platform::LINUX, "1", true).contains("<client-cert-fail/>"));
        assert_eq!(Platform::MAC.user_agent(DEFAULT_VERSION), "AnyConnect Darwin_i386 4.7.00136");
        assert_eq!(Platform::LINUX.user_agent("5.0"), "AnyConnect Linux_64 5.0");
        // the request must be well formed whatever the values
        let odd = init_request("https://x.example.com/a&b", "<G>", Platform::MAC, "1\"", false);
        parse(&odd).unwrap();
    }

    #[test]
    fn reads_the_saml_login() {
        let InitAnswer::Saml(login) = parse_init_answer(INIT_ANSWER).unwrap() else { panic!() };
        assert_eq!(login.login_url, "https://gw1.vpn.example.com/+CSCOE+/saml/sp/login?tgname=STAFF&acsamlcap=v2");
        assert_eq!(login.final_url, "https://gw1.vpn.example.com/+CSCOE+/saml_ac_login.html");
        assert_eq!(login.token_cookie, "acSamlv2Token");
        assert_eq!(login.error_cookie.as_deref(), Some("acSamlv2Error"));
        // byte for byte, so that the gateway gets back exactly what it sent
        assert_eq!(login.opaque, OPAQUE);
        assert!(login.message.starts_with("Please complete"));
    }

    #[test]
    fn the_reply_carries_the_opaque_block_and_the_token() {
        let token = Secret::new("tok<en>&\"");
        let reply = auth_reply(OPAQUE, &token, "my-mac.local", Platform::MAC, DEFAULT_VERSION);
        let doc = parse(&reply).unwrap();
        let root = doc.root_element();
        assert_eq!(root.attribute("type"), Some("auth-reply"));
        let device = child(root, "device-id").unwrap();
        assert_eq!((device.attribute("computer-name"), device.text()), (Some("my-mac.local"), Some("mac-intel")));
        assert!(child(root, "session-token").is_some() && child(root, "session-id").is_some());
        assert_eq!(text(child(root, "opaque").unwrap(), "aggauth-handle").as_deref(), Some("1234567"));
        assert!(reply.contains(OPAQUE));
        let sso = child(child(root, "auth").unwrap(), "sso-token").unwrap();
        assert_eq!(sso.text(), Some("tok<en>&\""));
    }

    #[test]
    fn other_init_answers() {
        let with = |auth: &str| {
            format!(r#"<config-auth type="auth-request"><opaque/><auth id="main">{auth}</auth></config-auth>"#)
        };
        assert_eq!(
            parse_init_answer(&with("<error>Login denied</error>")).unwrap_err(),
            ConfigAuthError::Refused("Login denied".into())
        );
        assert_eq!(
            parse_init_answer(&with("<message>Enter your password</message>")).unwrap_err(),
            ConfigAuthError::Missing("SAML login page (sso-v2-login)")
        );
        assert!(matches!(
            parse_init_answer(&with("<sso-v2-login>http://plain.example.com/</sso-v2-login>")).unwrap_err(),
            ConfigAuthError::Invalid { what: "login page", .. }
        ));
        assert!(matches!(
            parse_init_answer(&with(
                "<sso-v2-login>https://a.example.com/</sso-v2-login><sso-v2-token-cookie-name>a;b</sso-v2-token-cookie-name>"
            ))
            .unwrap_err(),
            ConfigAuthError::Invalid { what: "token cookie", .. }
        ));
        let minimal = parse_init_answer(&with("<sso-v2-login>https://a.example.com/x</sso-v2-login>")).unwrap();
        let InitAnswer::Saml(minimal) = minimal else { panic!() };
        assert_eq!((minimal.final_url.as_str(), minimal.token_cookie.as_str()), ("https://a.example.com/x", "webvpn"));
        assert_eq!(minimal.opaque, "<opaque/>");

        let cert = r#"<config-auth type="auth-request"><client-cert-request/></config-auth>"#;
        assert_eq!(parse_init_answer(cert).unwrap(), InitAnswer::CertificateRequested);
        assert!(matches!(
            parse_init_answer(r#"<config-auth type="complete"/>"#).unwrap_err(),
            ConfigAuthError::Unexpected { expected: "auth-request", .. }
        ));
        assert!(matches!(parse_init_answer("<html><body>Error</body></html>").unwrap_err(), ConfigAuthError::Unexpected { .. }));
    }

    #[test]
    fn refuses_a_dtd() {
        let evil = r#"<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]>
<config-auth type="auth-request"><auth id="main"><error>&lol2;</error></auth></config-auth>"#;
        assert!(matches!(parse_init_answer(evil).unwrap_err(), ConfigAuthError::Xml { .. }));
        assert!(matches!(parse_complete("<config-auth").unwrap_err(), ConfigAuthError::Xml { .. }));
    }

    #[test]
    fn reads_the_session() {
        let complete = parse_complete(COMPLETE).unwrap();
        assert_eq!(complete.session_token.expose(), "0A1B2C@98765@ABCD@0123456789ABCDEF");
        assert_eq!(complete.server_cert_hash, "pin-sha256:q5Fk0mZ8nE2vYw1sTqLr4XoPcHdJb7gUaNiKe3fRtz0=");
        assert_eq!(complete.message, "");
        assert!(!format!("{complete:?}").contains("98765@ABCD"));
    }

    #[test]
    fn other_complete_answers() {
        let refused = r#"<config-auth type="auth-request"><opaque/><auth id="main"><error>Token expired</error></auth></config-auth>"#;
        assert_eq!(parse_complete(refused).unwrap_err(), ConfigAuthError::Refused("Token expired".into()));
        let failed = r#"<config-auth type="complete"><auth id="failure"><message>Denied</message></auth></config-auth>"#;
        assert_eq!(parse_complete(failed).unwrap_err(), ConfigAuthError::Refused("Denied".into()));
        let no_hash = COMPLETE.replace("<server-cert-hash>", "<other>").replace("</server-cert-hash>", "</other>");
        assert_eq!(parse_complete(&no_hash).unwrap_err(), ConfigAuthError::Missing("server certificate hash"));
        let bad_hash = COMPLETE.replace("pin-sha256:", "--script=/tmp/x ");
        assert!(matches!(parse_complete(&bad_hash).unwrap_err(), ConfigAuthError::Invalid { .. }));
        let no_token = COMPLETE.replace("0A1B2C@98765@ABCD@0123456789ABCDEF", " ");
        assert_eq!(parse_complete(&no_token).unwrap_err(), ConfigAuthError::Missing("session token"));
        let banner = COMPLETE.replace(r#"<message id="0" param1="" param2=""></message>"#, "<banner>Welcome</banner>");
        assert_eq!(parse_complete(&banner).unwrap().message, "Welcome");
    }
}
