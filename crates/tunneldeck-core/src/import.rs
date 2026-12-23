//! Imports profiles from a folder of shell wrappers.
//!
//! Recognizes one-line wrappers around `connect_openvpn`, `connect_fortivpn`
//! and `connect_ipsec` (`connect_x "<vault>" "<item>" ["<ike>" "<esp>"]`) and
//! scripts that run `openconnect-saml` with `SERVER=`, `GROUP=` and
//! `OP_ITEM="op://<vault>/<item>"`. The scripts are only read as text, never
//! executed, and nothing about any particular vault or item is assumed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::ipsec::config::IkeVersion;
use crate::profile::{CredentialRef, Profile, SamlEngine, StackParams};
use crate::validate;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub file: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Imported {
    pub profiles: Vec<Profile>,
    /// Files that look like a VPN script but could not be read as a profile.
    pub skipped: Vec<Skipped>,
}

/// Imports from `(file name, contents)` pairs, in the given order.
pub fn import<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Imported {
    let mut out = Imported::default();
    let mut used = BTreeSet::new();
    for (file, text) in files {
        match parse_script(text) {
            Ok(None) => {}
            // another script for the same connection (a diagnostic, say)
            Ok(Some(p)) if out.profiles.iter().any(|q| q.credential == p.credential && q.params == p.params) => {}
            Ok(Some(mut profile)) => {
                profile.id = unique_id(&profile.id, &mut used);
                match profile.validate() {
                    Ok(()) => out.profiles.push(profile),
                    Err(e) => out.skipped.push(Skipped { file: file.into(), reason: e.to_string() }),
                }
            }
            Err(reason) => out.skipped.push(Skipped { file: file.into(), reason }),
        }
    }
    out
}

fn unique_id(base: &str, used: &mut BTreeSet<String>) -> String {
    let mut id = base.to_owned();
    let mut n = 2;
    while !used.insert(id.clone()) {
        let suffix = format!("-{n}");
        let keep = base.len().min(64 - suffix.len());
        id = format!("{}{suffix}", base[..keep].trim_end_matches('-'));
        n += 1;
    }
    id
}

/// `None` when the text is not a connection script at all.
fn parse_script(text: &str) -> Result<Option<Profile>, String> {
    let lines = logical_lines(text);
    for line in &lines {
        let Some(func) = ["connect_openvpn", "connect_fortivpn", "connect_ipsec"]
            .into_iter()
            .find(|f| line.strip_prefix(f).is_some_and(|rest| rest.starts_with(char::is_whitespace)))
        else {
            continue;
        };
        let words = shell_words(line)?;
        return wrapper_profile(func, &words[1..]).map(Some);
    }
    if lines.iter().any(|l| l.contains("openconnect-saml")) {
        return saml_profile(&lines);
    }
    Ok(None)
}

fn wrapper_profile(func: &str, args: &[String]) -> Result<Profile, String> {
    let wanted = if func == "connect_ipsec" { 4 } else { 2 };
    if args.len() != wanted {
        return Err(format!("{func} takes {wanted} arguments, found {}", args.len()));
    }
    let mut aliases = BTreeMap::new();
    let params = match func {
        "connect_openvpn" => StackParams::OpenVpn { ovpn_file: None },
        "connect_fortivpn" => {
            // the field name those scripts read
            aliases.insert("port".to_owned(), "porta".to_owned());
            StackParams::Forti {}
        }
        _ => StackParams::Ipsec { ike_version: IkeVersion::V1, ike: args[2].clone(), esp: args[3].clone() },
    };
    Ok(profile(&args[0], &args[1], aliases, params))
}

fn saml_profile(lines: &[String]) -> Result<Option<Profile>, String> {
    let var = |name: &str| -> Result<Option<String>, String> {
        for line in lines {
            if let Some(value) = line.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
                return shell_words(value).map(|w| w.into_iter().next());
            }
        }
        Ok(None)
    };
    let (Some(server), Some(group), Some(reference)) = (var("SERVER")?, var("GROUP")?, var("OP_ITEM")?) else {
        // a helper that merely mentions the tool
        return Ok(None);
    };
    let Some((vault, item)) = reference.strip_prefix("op://").and_then(|r| r.split_once('/')) else {
        return Err("OP_ITEM is not an op://vault/item reference".into());
    };
    let aliases = BTreeMap::from([
        ("username".to_owned(), "email".to_owned()),
        ("routes".to_owned(), "subnet".to_owned()),
    ]);
    let params = StackParams::Cisco {
        server,
        usergroup: group,
        saml_engine: SamlEngine::Native,
        idp_hosts: Vec::new(),
        web_user_agent: None,
    };
    Ok(Some(profile(vault, item, aliases, params)))
}

fn profile(vault: &str, item: &str, aliases: BTreeMap<String, String>, params: StackParams) -> Profile {
    let name = item.strip_prefix("VPN ").map(str::trim).filter(|n| !n.is_empty()).unwrap_or(item);
    Profile {
        id: validate::slugify(name),
        name: name.to_owned(),
        primary: false,
        credential: CredentialRef::OnePassword { vault: vault.to_owned(), item: item.to_owned(), account: None },
        aliases,
        keep_up: None,
        routing: Default::default(),
        params,
    }
}

/// Trimmed lines with backslash continuations joined, without comment lines.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        if current.is_empty() && raw.trim_start().starts_with('#') {
            continue;
        }
        if let Some(head) = raw.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
            continue;
        }
        current.push_str(raw);
        let line = current.trim();
        if !line.is_empty() {
            out.push(line.to_owned());
        }
        current.clear();
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_owned());
    }
    out
}

/// Splits a simple command into words, with quotes but no expansion: a word
/// that depends on a variable or a substitution cannot be imported.
fn shell_words(s: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                let w = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => w.push(c),
                        None => return Err("unterminated quote".into()),
                    }
                }
            }
            '"' => {
                let w = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') if matches!(chars.peek(), Some('"' | '\\' | '$' | '`')) => {
                            w.extend(chars.next());
                        }
                        Some('$' | '`') => return Err("depends on a shell expansion".into()),
                        Some(c) => w.push(c),
                        None => return Err("unterminated quote".into()),
                    }
                }
            }
            '$' | '`' => return Err("depends on a shell expansion".into()),
            '\\' => word.get_or_insert_default().extend(chars.next()),
            '#' if word.is_none() => break,
            ';' | '&' | '|' => break,
            c if c.is_whitespace() => words.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    Ok(words)
}

/// `HOME_DNS` from a `vpn-dns.conf`, the host those scripts keep local.
pub fn home_dns(conf: &str) -> Option<Ipv4Addr> {
    logical_lines(conf)
        .iter()
        .find_map(|l| l.strip_prefix("HOME_DNS="))
        .and_then(|v| shell_words(v).ok())
        .and_then(|w| w.first().and_then(|v| v.parse().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Stack;

    const OPENVPN: &str = "#!/bin/bash\nsource \"$HOME/bin/lib.sh\"\nconnect_openvpn \"Work\" \"VPN Filial São João\"\n";
    const FORTI: &str = "#!/bin/bash\nsource \"$HOME/bin/lib.sh\"\nconnect_fortivpn 'Work' 'VPN ACME'  # main\n\n";
    const IPSEC: &str = r#"#!/usr/bin/env bash
# connect_ipsec "Not" "This" "one" "x"
source "$HOME/bin/lib.sh"

connect_ipsec "Work" "VPN Lab" \
  "aes128-sha1-ecp384,aes256-sha256-ecp384" \
  "aes128-sha1-ecp384"
"#;
    const SAML: &str = r#"#!/bin/bash
SERVER="vpn.example.com"
GROUP="STAFF_VPN"
OC_SAML="$HOME/.local/bin/openconnect-saml"
OP_ITEM="op://Work/VPN Head Office"
PASS=$(op read "$OP_ITEM/password")
exec "$OC_SAML" \
  --server "$SERVER" \
  --usergroup "$GROUP"
"#;

    #[test]
    fn imports_every_kind() {
        let r = import([("a.sh", OPENVPN), ("b.sh", FORTI), ("c.sh", IPSEC), ("d.sh", SAML)]);
        assert!(r.skipped.is_empty(), "{:?}", r.skipped);
        let p = &r.profiles;
        assert_eq!(p.iter().map(|p| p.stack()).collect::<Vec<_>>(),
            [Stack::OpenVpn, Stack::Forti, Stack::Ipsec, Stack::Cisco]);
        assert_eq!((p[0].id.as_str(), p[0].name.as_str()), ("filial-sao-joao", "Filial São João"));
        assert_eq!(p[0].credential,
            CredentialRef::OnePassword { vault: "Work".into(), item: "VPN Filial São João".into(), account: None });
        assert_eq!(p[1].aliases["port"], "porta");
        assert_eq!(p[2].params, StackParams::Ipsec {
            ike_version: IkeVersion::V1,
            ike: "aes128-sha1-ecp384,aes256-sha256-ecp384".into(),
            esp: "aes128-sha1-ecp384".into(),
        });
        assert_eq!(p[3].params, StackParams::Cisco {
            server: "vpn.example.com".into(),
            usergroup: "STAFF_VPN".into(),
            saml_engine: SamlEngine::Native,
            idp_hosts: Vec::new(),
            web_user_agent: None,
        });
        assert_eq!(p[3].id, "head-office");
        assert_eq!(p[3].aliases["routes"], "subnet");
    }

    #[test]
    fn ignores_unrelated_files() {
        let r = import([
            ("status.sh", "#!/bin/bash\nsource lib.sh\nvpn_status\n"),
            ("notes.md", "use connect_openvpn \"Work\" \"VPN X\" to connect"),
            ("probe.sh", "# openconnect-saml probe\necho openconnect-saml\n"),
            ("lib.sh", "connect_openvpn() {\n  echo hi\n}\n"),
        ]);
        assert!(r.profiles.is_empty(), "{:?}", r.profiles);
        assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    }

    #[test]
    fn reports_what_it_cannot_read() {
        let r = import([
            ("var.sh", "connect_openvpn \"$VAULT\" \"VPN X\"\n"),
            ("few.sh", "connect_ipsec \"Work\" \"VPN X\"\n"),
            ("bad.sh", "connect_ipsec \"Work\" \"VPN X\" \"AES 256\" \"aes256\"\n"),
            ("open.sh", "connect_openvpn \"Work\" \"VPN X\n"),
        ]);
        assert!(r.profiles.is_empty());
        let files: Vec<_> = r.skipped.iter().map(|s| s.file.as_str()).collect();
        assert_eq!(files, ["var.sh", "few.sh", "bad.sh", "open.sh"]);
    }

    #[test]
    fn same_connection_is_imported_once() {
        let probe = SAML.replace("exec ", "echo probing; ");
        let r = import([("probe.sh", probe.as_str()), ("vpn.sh", SAML), ("a.sh", OPENVPN), ("b.sh", OPENVPN)]);
        assert_eq!(r.profiles.len(), 2);
        assert!(r.skipped.is_empty());
    }

    #[test]
    fn same_name_elsewhere_gets_another_id() {
        let other = |vault: &str| OPENVPN.replace("Work", vault);
        let (b, c) = (other("Lab"), other("Home"));
        let r = import([("a.sh", OPENVPN), ("b.sh", b.as_str()), ("c.sh", c.as_str())]);
        let ids: Vec<_> = r.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["filial-sao-joao", "filial-sao-joao-2", "filial-sao-joao-3"]);
    }

    #[test]
    fn reads_home_dns() {
        assert_eq!(home_dns("# comment\nHOME_DNS=\"192.0.2.53\"\n"), Some("192.0.2.53".parse().unwrap()));
        assert_eq!(home_dns("HOME_DNS=192.0.2.53 # pi\n"), Some("192.0.2.53".parse().unwrap()));
        assert_eq!(home_dns("HOME_DNS=$(whatever)\n"), None);
        assert_eq!(home_dns(""), None);
    }
}
