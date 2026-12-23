//! Changing the routes and DNS, as root.

use std::io::Write;
use std::process::{Command, Stdio};

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use tunneldeck_core::apply::{Action, DNS_KEY_PREFIX, DnsSetting};
use tunneldeck_core::ipsec::kernel::Kernel;
use tunneldeck_core::validate;

use super::dns::{PREFIX, SUFFIX, store};
use crate::net::iface_name;
use crate::{Error, Result};

pub fn execute(action: &Action) -> Result<()> {
    match action {
        Action::SetDns(dns) => set_dns(dns),
        Action::RemoveDns { key } => {
            // nothing to remove is fine
            store()?.remove(dns_path(key)?.as_str());
            Ok(())
        }
        Action::FlushDnsCache => {
            flush_dns_cache();
            Ok(())
        }
        _ => {
            let (args, deleting) = route_args(action)?;
            route(&args, deleting)
        }
    }
}

/// `route -n` arguments, and whether they delete.
fn route_args(action: &Action) -> Result<(Vec<String>, bool)> {
    Ok(match action {
        Action::AddRoute { dest, iface } => {
            (vec!["add".into(), "-net".into(), dest.to_string(), "-interface".into(), iface_name(iface)?.into()], false)
        }
        Action::DeleteRoute { dest, iface } => {
            (vec!["delete".into(), "-net".into(), dest.to_string(), "-interface".into(), iface_name(iface)?.into()], true)
        }
        Action::AddPin { dest, gateway } => (vec!["add".into(), "-net".into(), dest.to_string(), gateway.to_string()], false),
        Action::DeletePin { dest, gateway } => {
            (vec!["delete".into(), "-net".into(), dest.to_string(), gateway.to_string()], true)
        }
        _ => return Err(Error::Other { what: "route", reason: "not a route".into() }),
    })
}

fn route(args: &[String], deleting: bool) -> Result<()> {
    let out = Command::new("/sbin/route")
        .arg("-n")
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|source| Error::Io { what: "/sbin/route", source })?;
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr) + String::from_utf8_lossy(&out.stdout);
    if deleting && text.contains("not in table") {
        return Ok(());
    }
    let reason = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("failed").to_owned();
    Err(Error::Other { what: "route", reason })
}

/// As openconnect's vpnc-script does on macOS.
pub fn set_address(iface: &str, addr: std::net::Ipv4Addr, mtu: u16) -> Result<()> {
    let out = Command::new("/sbin/ifconfig")
        .args([iface_name(iface)?, "inet", &addr.to_string(), &addr.to_string(), "netmask", "255.255.255.255"])
        .args(["mtu", &mtu.to_string(), "up"])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|source| Error::Io { what: "/sbin/ifconfig", source })?;
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    Err(Error::Other { what: "ifconfig", reason: text.lines().next().unwrap_or("failed").trim().to_owned() })
}

const SETKEY: &str = "/usr/sbin/setkey";

/// The SAs and policies, through `setkey`; whether the policies are gone is
/// then read back (`-DP`, which holds no keys: `-D` would print them). What
/// `setkey -c` says is not read: it answered "Invalid argument" for policies
/// it did remove. A policy taken out, by `setkey` or by charon as it stops,
/// is still listed, marked dead, until the kernel's timer frees it, once a
/// second (`key_timehandler` in XNU's `key.c`): it is read back for a while.
pub fn forget_ipsec(kernel: &Kernel) -> Result<()> {
    let io = |source| Error::Io { what: SETKEY, source };
    let mut child = Command::new(SETKEY)
        .arg("-c")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(io)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(kernel.setkey().as_bytes()).map_err(io)?;
    }
    child.wait().map_err(io)?;
    for attempt in 0..6 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let out = Command::new(SETKEY).arg("-DP").env_clear().stdin(Stdio::null()).output().map_err(io)?;
        if !kernel.left_in(&String::from_utf8_lossy(&out.stdout)) {
            return Ok(());
        }
    }
    Err(Error::Other { what: "IPsec policies", reason: format!("those of {} are still there", kernel.vip) })
}

fn dns_path(key: &str) -> Result<String> {
    let ok = key.strip_prefix(DNS_KEY_PREFIX).is_some_and(|id| validate::id(id).is_ok());
    if !ok {
        return Err(Error::Other { what: "DNS key", reason: format!("{key:?}") });
    }
    Ok(format!("{PREFIX}{key}{SUFFIX}"))
}

fn dns_dict(dns: &DnsSetting) -> Result<CFDictionary> {
    let strings = |v: &[String]| {
        let items: Vec<CFString> = v.iter().map(|s| CFString::new(s)).collect();
        CFArray::from_CFTypes(&items).as_CFType()
    };
    let servers: Vec<String> = dns.servers.iter().map(ToString::to_string).collect();
    let mut matched = dns.domains.clone();
    if dns.all {
        // the empty domain is every name: configd makes a resolver with no
        // domain of it, beside the network's own
        matched.push(String::new());
    }
    let mut pairs: Vec<(CFString, CFType)> = vec![
        (CFString::new("ServerAddresses"), strings(&servers)),
        // a resolver for these domains only; the rest of the DNS is untouched
        (CFString::new("SupplementalMatchDomains"), strings(&matched)),
        // who owns it, for the audit to tell a live entry from a dead one
        (CFString::new("TunnelDeckInterface"), CFString::new(iface_name(&dns.iface)?).as_CFType()),
    ];
    if dns.match_only {
        // configd adds the match domains to the system's search list unless
        // told not to (a key it knows, though not in the SDK's headers)
        pairs.push((CFString::new("SupplementalMatchDomainsNoSearch"), CFNumber::from(1).as_CFType()));
    } else {
        // the system's search list takes them in
        pairs.push((CFString::new("SearchDomains"), strings(&dns.domains)));
    }
    if dns.all {
        // ahead of the network's own resolver, which has the default order
        pairs.push((CFString::new("SearchOrder"), CFNumber::from(1).as_CFType()));
    }
    Ok(CFDictionary::from_CFType_pairs(&pairs).to_untyped())
}

fn set_dns(dns: &DnsSetting) -> Result<()> {
    let path = dns_path(&dns.key)?;
    if store()?.set(path.as_str(), dns_dict(dns)?) {
        Ok(())
    } else {
        Err(Error::Other { what: "configd", reason: "the DNS entry was not accepted".into() })
    }
}

fn flush_dns_cache() {
    for (program, args) in [("/usr/bin/dscacheutil", &["-flushcache"][..]), ("/usr/bin/killall", &["-HUP", "mDNSResponder"])] {
        let _ = Command::new(program).args(args).env_clear().stdin(Stdio::null()).output();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_arguments() {
        let dest = "192.168.0.0/24".parse().unwrap();
        let (args, deleting) = route_args(&Action::AddRoute { dest, iface: "utun9".into() }).unwrap();
        assert_eq!((args.join(" "), deleting), ("add -net 192.168.0.0/24 -interface utun9".into(), false));
        let (args, deleting) =
            route_args(&Action::DeletePin { dest, gateway: "192.168.50.1".parse().unwrap() }).unwrap();
        assert_eq!((args.join(" "), deleting), ("delete -net 192.168.0.0/24 192.168.50.1".into(), true));
        assert!(route_args(&Action::AddRoute { dest, iface: "utun9 -x".into() }).is_err());
    }

    #[test]
    fn dns_entry() {
        let dns = DnsSetting {
            key: "tunneldeck-acme".into(),
            servers: vec!["10.0.0.53".parse().unwrap()],
            domains: vec!["corp.example".into(), "lab.example".into()],
            match_only: false,
            all: false,
            iface: "utun9".into(),
        };
        assert_eq!(dns_path(&dns.key).unwrap(), "State:/Network/Service/tunneldeck-acme/DNS");
        assert!(dns_path("vpn-scripts-acme").is_err());
        assert!(dns_path("tunneldeck-../x").is_err());
        let dict = dns_dict(&dns).unwrap();
        // SAFETY: the dictionary maps CFStrings to CF objects, as built above.
        let dict: CFDictionary = unsafe { CFDictionary::wrap_under_get_rule(dict.as_concrete_TypeRef()) };
        assert_eq!(super::super::dns::strings(&dict, "ServerAddresses"), ["10.0.0.53"]);
        assert_eq!(super::super::dns::strings(&dict, "SupplementalMatchDomains"), ["corp.example", "lab.example"]);
        assert_eq!(super::super::dns::strings(&dict, "SearchDomains"), ["corp.example", "lab.example"]);
        assert_eq!(super::super::dns::strings(&dict, "TunnelDeckInterface"), ["utun9"]);
        let only = dns_dict(&DnsSetting { match_only: true, ..dns.clone() }).unwrap();
        // SAFETY: as above.
        let only: CFDictionary = unsafe { CFDictionary::wrap_under_get_rule(only.as_concrete_TypeRef()) };
        assert_eq!(super::super::dns::strings(&only, "SupplementalMatchDomains"), ["corp.example", "lab.example"]);
        assert!(super::super::dns::strings(&only, "SearchDomains").is_empty());
        let no_search = |d: &CFDictionary| {
            let value = d.find(CFString::new("SupplementalMatchDomainsNoSearch").as_CFTypeRef())?;
            // SAFETY: a CF object kept alive by the dictionary.
            let value = unsafe { CFType::wrap_under_get_rule(*value) };
            value.downcast::<CFNumber>()?.to_i32()
        };
        assert_eq!(no_search(&only), Some(1));
        assert_eq!(no_search(&dict), None);
        let all = dns_dict(&DnsSetting { all: true, ..dns.clone() }).unwrap();
        assert_eq!(super::super::dns::strings(&all, "SupplementalMatchDomains"), ["corp.example", "lab.example", ""]);
        assert!(dns_dict(&DnsSetting { iface: "utun9\n".into(), ..dns }).is_err());
    }
}
