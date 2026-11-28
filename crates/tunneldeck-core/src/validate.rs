//! Field validators.
//!
//! Every value that reaches a generated configuration or a command line goes
//! through one of these, in the client for early feedback and again in the
//! root service, which trusts nothing it is sent.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {what}: {reason}")]
pub struct Invalid {
    pub what: &'static str,
    pub reason: String,
}

fn invalid<T>(what: &'static str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { what, reason: reason.into() })
}

/// Identifier of a profile or session: `[a-z0-9][a-z0-9-]{0,63}`.
pub fn id(s: &str) -> Result<(), Invalid> {
    let ok_char = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    match s.as_bytes() {
        [first, ..] if *first != b'-' && s.len() <= 64 && s.bytes().all(ok_char) => Ok(()),
        _ => invalid("id", format!("{s:?} (use a-z, 0-9 and '-', up to 64 characters)")),
    }
}

/// Derives an id from a display name ("Filial São João" -> "filial-sao-joao").
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars().flat_map(char::to_lowercase) {
        let ch = fold_accent(ch);
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() == 64 {
            break;
        }
    }
    out.trim_end_matches('-').to_owned()
}

fn fold_accent(c: char) -> char {
    match c {
        'á' | 'à' | 'â' | 'ã' | 'ä' | 'å' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' => 'i',
        'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
        'ú' | 'ù' | 'û' | 'ü' => 'u',
        'ç' => 'c',
        'ñ' => 'n',
        other => other,
    }
}

/// A DNS name: labels of letters, digits, `-` and `_`, up to 253 characters.
pub fn domain(s: &str) -> Result<(), Invalid> {
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if s.len() <= 253 && s.split('.').all(label_ok) { Ok(()) } else { invalid("domain", format!("{s:?}")) }
}

/// A gateway host: a DNS name or an IPv4 address.
pub fn host(s: &str) -> Result<(), Invalid> {
    if s.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    // all-numeric labels would be a malformed address, not a name
    if s.split('.').all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return invalid("host", format!("{s:?}"));
    }
    domain(s).map_err(|e| Invalid { what: "host", reason: e.reason })
}

pub fn port(s: &str) -> Result<u16, Invalid> {
    match s.trim().parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => invalid("port", format!("{s:?}")),
    }
}

/// strongSwan proposal list ("aes256-sha256-modp2048,..."), optionally strict.
pub fn proposals(s: &str) -> Result<(), Invalid> {
    let body = s.strip_suffix('!').unwrap_or(s);
    let ok = !body.is_empty()
        && body.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b',');
    if ok { Ok(()) } else { invalid("proposal", format!("{s:?}")) }
}

/// A value that ends up inside a generated configuration line: no line
/// breaks, NUL or double quotes. The value itself is never echoed back,
/// because it may be a secret.
pub fn config_value(what: &'static str, s: &str) -> Result<(), Invalid> {
    if s.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0 | b'"')) {
        invalid(what, "contains a line break, NUL or double quote")
    } else {
        Ok(())
    }
}

/// One-time code typed by the user.
pub fn otp(s: &str) -> Result<(), Invalid> {
    if (4..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        invalid("code", "must be 4 to 16 letters or digits")
    }
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty())
}

pub fn ipv4_list(s: &str) -> Result<Vec<Ipv4Addr>, Invalid> {
    words(s)
        .map(|w| w.parse().or_else(|_| invalid("IPv4 address", format!("{w:?}"))))
        .collect()
}

/// Domains separated by whitespace or commas, lowercased, without duplicates.
pub fn domain_list(s: &str) -> Result<Vec<String>, Invalid> {
    let mut out: Vec<String> = Vec::new();
    for w in words(s) {
        let d = w.trim_end_matches('.').to_ascii_lowercase();
        domain(&d)?;
        if !out.contains(&d) {
            out.push(d);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(id("filial-norte").is_ok());
        assert!(id("a").is_ok());
        for bad in ["", "-a", "A", "a_b", "a b", "a/b", &"a".repeat(65)] {
            assert!(id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn slugs_are_valid_ids() {
        assert_eq!(slugify("Filial São João"), "filial-sao-joao");
        assert_eq!(slugify("  ACME (Matriz) / 2 "), "acme-matriz-2");
        assert_eq!(slugify("Coração & Cia."), "coracao-cia");
        for name in ["Filial São João", "ACME (Matriz)", &"x ".repeat(80)] {
            let s = slugify(name);
            assert!(id(&s).is_ok(), "{s:?}");
        }
        assert_eq!(slugify("---"), "");
    }

    #[test]
    fn domains_and_hosts() {
        for ok in ["example.com", "corp", "sub-1.example.com", "_srv.example.com"] {
            assert!(domain(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".com", "a..b", "-a.com", "a-.com", "exa mple.com", "a\nb", "a/b"] {
            assert!(domain(bad).is_err(), "{bad:?}");
        }
        assert!(host("vpn.example.com").is_ok());
        assert!(host("192.0.2.10").is_ok());
        assert!(host("192.0.2.999").is_err());
        assert!(host("1.2.3").is_err());
        assert!(host("host --script x").is_err());
    }

    #[test]
    fn ports() {
        assert_eq!(port("443"), Ok(443));
        assert_eq!(port(" 10443 "), Ok(10443));
        for bad in ["0", "65536", "-1", "x", ""] {
            assert!(port(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn proposals_accept_only_tokens() {
        assert!(proposals("aes256-sha256-modp1536,aes128-sha1-modp1536").is_ok());
        assert!(proposals("aes256-sha1-ecp384!").is_ok());
        for bad in ["", "!", "aes256 sha1", "aes\nleftupdown=/tmp/x", "AES256", "aes!sha"] {
            assert!(proposals(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn config_values_never_leak() {
        assert!(config_value("password", "p@ss w0rd#=").is_ok());
        for bad in ["a\nb", "a\rb", "a\"b", "a\0b"] {
            let e = config_value("password", bad).unwrap_err().to_string();
            assert!(!e.contains(bad));
        }
    }

    #[test]
    fn otps() {
        assert!(otp("123456").is_ok());
        assert!(otp("aB12").is_ok());
        for bad in ["123", "12 34", "12345678901234567", "12\n34", ""] {
            assert!(otp(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn lists() {
        assert_eq!(
            ipv4_list("192.0.2.1, 192.0.2.2\n192.0.2.3").unwrap(),
            ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(|s| s.parse::<Ipv4Addr>().unwrap())
        );
        assert!(ipv4_list("192.0.2.1 dns").is_err());
        assert_eq!(domain_list("Corp.Example. example.org corp.example").unwrap(), ["corp.example", "example.org"]);
        assert!(domain_list("ok.example bad/domain").is_err());
    }
}
