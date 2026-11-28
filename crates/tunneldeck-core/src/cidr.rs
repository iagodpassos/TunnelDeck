//! IPv4 networks in CIDR notation.
//!
//! Routes are compared by exact destination and mask, so a CIDR here is
//! always in canonical form: host bits set are an error, not something to
//! silently mask away. `10.20.0.52/24` would otherwise install the same route
//! as `10.20.0.0/24` while looking like a different one in a profile.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    #[error("not an IPv4 network: {0:?}")]
    Syntax(String),
    #[error("prefix length {0} is out of range (0..=32)")]
    Prefix(u8),
    #[error("{given} has host bits set; the network is {network}")]
    HostBits { given: String, network: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ipv4Cidr {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    pub const DEFAULT: Ipv4Cidr = Ipv4Cidr { addr: Ipv4Addr::UNSPECIFIED, prefix: 0 };

    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, CidrError> {
        if prefix > 32 {
            return Err(CidrError::Prefix(prefix));
        }
        let mask = mask_for(prefix);
        let bits = u32::from(addr);
        if bits & !mask != 0 {
            return Err(CidrError::HostBits {
                given: format!("{addr}/{prefix}"),
                network: format!("{}/{prefix}", Ipv4Addr::from(bits & mask)),
            });
        }
        Ok(Self { addr, prefix })
    }

    /// Builds the network containing `addr`, dropping the host bits.
    pub fn containing(addr: Ipv4Addr, prefix: u8) -> Result<Self, CidrError> {
        if prefix > 32 {
            return Err(CidrError::Prefix(prefix));
        }
        Ok(Self { addr: Ipv4Addr::from(u32::from(addr) & mask_for(prefix)), prefix })
    }

    pub fn host(addr: Ipv4Addr) -> Self {
        Self { addr, prefix: 32 }
    }

    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn mask(&self) -> u32 {
        mask_for(self.prefix)
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.mask())
    }

    pub fn is_default(&self) -> bool {
        self.prefix == 0
    }

    pub fn is_host(&self) -> bool {
        self.prefix == 32
    }

    pub fn contains_addr(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.addr)
    }

    /// True when `other` lies entirely inside `self` (equal counts).
    pub fn contains(&self, other: &Ipv4Cidr) -> bool {
        other.prefix >= self.prefix && self.contains_addr(other.addr)
    }

    pub fn overlaps(&self, other: &Ipv4Cidr) -> bool {
        self.contains(other) || other.contains(self)
    }
}

fn mask_for(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) }
}

/// Prefix length of a contiguous netmask, or `None` for a mask with holes.
pub fn prefix_of_mask(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    if bits.checked_shl(ones).unwrap_or(0) == 0 { Some(ones as u8) } else { None }
}

impl FromStr for Ipv4Cidr {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => {
                let p: u8 = p.parse().map_err(|_| CidrError::Syntax(s.to_owned()))?;
                (a, p)
            }
            None => (s, 32),
        };
        let addr: Ipv4Addr = addr.parse().map_err(|_| CidrError::Syntax(s.to_owned()))?;
        Self::new(addr, prefix)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl TryFrom<String> for Ipv4Cidr {
    type Error = CidrError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Ipv4Cidr> for String {
    fn from(c: Ipv4Cidr) -> String {
        c.to_string()
    }
}

/// Parses a list of networks separated by whitespace or commas, with `#`
/// comments running to the end of the line (the format of the scripts'
/// `routes` field and of a split-nets file).
pub fn parse_list(s: &str) -> Result<Vec<Ipv4Cidr>, CidrError> {
    let mut out = Vec::new();
    for line in s.lines() {
        let line = line.split('#').next().unwrap_or("");
        for word in line.split(|c: char| c.is_whitespace() || c == ',') {
            if !word.is_empty() {
                out.push(word.parse()?);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Ipv4Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_prints() {
        assert_eq!(c("10.0.0.0/8").to_string(), "10.0.0.0/8");
        assert_eq!(c(" 192.0.2.7 ").to_string(), "192.0.2.7/32");
        assert_eq!(c("0.0.0.0/0"), Ipv4Cidr::DEFAULT);
    }

    #[test]
    fn rejects_host_bits_and_bad_prefix() {
        assert!(matches!("10.20.0.52/24".parse::<Ipv4Cidr>(), Err(CidrError::HostBits { .. })));
        assert!(matches!("10.0.0.0/33".parse::<Ipv4Cidr>(), Err(CidrError::Prefix(33))));
        assert!(matches!("10.0.0/8".parse::<Ipv4Cidr>(), Err(CidrError::Syntax(_))));
        assert!(matches!("10.0.0.0/x".parse::<Ipv4Cidr>(), Err(CidrError::Syntax(_))));
    }

    #[test]
    fn containment() {
        let catch_all = c("192.168.0.0/16");
        assert!(catch_all.contains(&c("192.168.10.0/24")));
        assert!(catch_all.contains(&catch_all));
        assert!(!c("192.168.10.0/24").contains(&catch_all));
        assert!(c("192.168.10.0/24").overlaps(&catch_all));
        assert!(!c("10.0.0.0/8").overlaps(&catch_all));
        assert!(Ipv4Cidr::DEFAULT.contains(&c("203.0.113.9/32")));
        assert!(c("10.20.1.0/24").contains_addr("10.20.1.59".parse().unwrap()));
    }

    #[test]
    fn containing_drops_host_bits() {
        let n = Ipv4Cidr::containing("10.20.0.52".parse().unwrap(), 24).unwrap();
        assert_eq!(n, c("10.20.0.0/24"));
    }

    #[test]
    fn masks() {
        assert_eq!(prefix_of_mask("255.255.255.0".parse().unwrap()), Some(24));
        assert_eq!(prefix_of_mask("0.0.0.0".parse().unwrap()), Some(0));
        assert_eq!(prefix_of_mask("255.255.255.255".parse().unwrap()), Some(32));
        assert_eq!(prefix_of_mask("255.0.255.0".parse().unwrap()), None);
        assert_eq!(c("172.16.0.0/12").netmask(), "255.240.0.0".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn list_with_commas_and_comments() {
        let l = parse_list("10.0.0.0/8, 172.16.0.0/12\n# comment\n192.0.2.1 # host\n").unwrap();
        assert_eq!(l, vec![c("10.0.0.0/8"), c("172.16.0.0/12"), c("192.0.2.1/32")]);
        assert!(parse_list("10.0.0.0/8 nope").is_err());
    }

    #[test]
    fn serde_as_string() {
        let v: Vec<Ipv4Cidr> = serde_json::from_str(r#"["10.0.0.0/8"]"#).unwrap();
        assert_eq!(serde_json::to_string(&v).unwrap(), r#"["10.0.0.0/8"]"#);
        assert!(serde_json::from_str::<Ipv4Cidr>(r#""10.0.0.1/8""#).is_err());
    }
}
