use std::io::{BufRead, BufReader};
use std::process::Command;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};
use tunneldeck_core::scutil;
use tunneldeck_core::system::{DnsKey, Resolver};

use crate::{Error, Result};

pub(super) const PREFIX: &str = "State:/Network/Service/";
pub(super) const SUFFIX: &str = "/DNS";

pub(super) fn store() -> Result<SCDynamicStore> {
    SCDynamicStoreBuilder::new("TunnelDeck")
        .build()
        .ok_or_else(|| Error::Other { what: "configd", reason: "no session".into() })
}

/// The DNS settings of every network service.
pub fn dns_keys() -> Result<Vec<DnsKey>> {
    let store = store()?;
    let Some(keys) = store.get_keys(format!("{PREFIX}[^/]+{SUFFIX}").as_str()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for key in keys.iter() {
        let key = key.to_string();
        let Some(service) = key.strip_prefix(PREFIX).and_then(|k| k.strip_suffix(SUFFIX)) else { continue };
        let Some(dict) = store.get(key.as_str()).and_then(|v| v.downcast_into::<CFDictionary>()) else { continue };
        let first = |name| strings(&dict, name).into_iter().next();
        out.push(DnsKey {
            service: service.to_owned(),
            servers: strings(&dict, "ServerAddresses").iter().filter_map(|s| s.parse().ok()).collect(),
            match_domains: strings(&dict, "SupplementalMatchDomains"),
            search_domains: strings(&dict, "SearchDomains"),
            // ours, the scripts' and the system's own name for it
            iface: first("TunnelDeckInterface")
                .or_else(|| first("VPNScriptInterface"))
                .or_else(|| first("InterfaceName")),
        });
    }
    out.sort_by(|a, b| a.service.cmp(&b.service));
    Ok(out)
}

/// A string, or an array of them.
pub(super) fn strings(dict: &CFDictionary, name: &str) -> Vec<String> {
    let name = CFString::new(name);
    let Some(value) = dict.find(name.as_CFTypeRef()) else { return Vec::new() };
    // SAFETY: values of a property list are CF objects, kept alive by `dict`.
    let value = unsafe { CFType::wrap_under_get_rule(*value) };
    if let Some(s) = value.downcast::<CFString>() {
        return vec![s.to_string()];
    }
    let Some(array) = value.downcast::<CFArray>() else { return Vec::new() };
    array
        .iter()
        .filter_map(|item| {
            // SAFETY: as above, kept alive by `array`.
            let item = unsafe { CFType::wrap_under_get_rule(*item) };
            item.downcast::<CFString>().map(|s| s.to_string())
        })
        .collect()
}

/// The resolvers in effect. There is no public API for them.
pub fn resolvers() -> Result<Vec<Resolver>> {
    let out = Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .env_clear()
        .output()
        .map_err(|source| Error::Io { what: "scutil --dns", source })?;
    Ok(scutil::parse_dns(&String::from_utf8_lossy(&out.stdout)))
}

/// First line of the `resolv.conf` configd generates (a comment, unless
/// something was prepended to it).
pub fn resolv_conf_head() -> Option<String> {
    let file = std::fs::File::open("/var/run/resolv.conf").ok()?;
    BufReader::new(file).lines().next()?.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_live_configuration() {
        for key in dns_keys().unwrap() {
            assert!(!key.service.contains('/'), "{key:?}");
        }
        resolvers().unwrap();
    }
}
