//! What charon puts in the kernel for a tunnel (macOS, PF_KEY): the SAs
//! between the two hosts, and the policies between the virtual address and
//! the networks behind the gateway. charon removes them when it stops; one
//! that is killed leaves them behind, for the service to remove, and only
//! them.

use std::fmt::Write;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::sa::Sa;
use crate::cidr::Ipv4Cidr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kernel {
    /// This machine's address and the gateway's, as IKE runs between them.
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
    pub vip: Ipv4Addr,
    pub remote_ts: Vec<Ipv4Cidr>,
}

impl Kernel {
    pub fn of(sa: &Sa) -> Option<Self> {
        Some(Self { local: sa.local_host?, remote: sa.remote_host?, vip: *sa.vips.first()?, remote_ts: sa.remote_ts.clone() })
    }

    /// For `setkey -c`. A policy is found by its selector and direction, and
    /// the line needs a policy after the direction, any one.
    pub fn setkey(&self) -> String {
        let Self { local, remote, vip, .. } = self;
        let mut out = format!("deleteall {local} {remote} esp;\ndeleteall {remote} {local} esp;\n");
        for ts in &self.remote_ts {
            let _ = writeln!(out, "spddelete {vip}/32[any] {ts}[any] any -P out none;");
            let _ = writeln!(out, "spddelete {ts}[any] {vip}/32[any] any -P in none;");
        }
        out
    }

    /// Whether `setkey -DP` (the policies, which hold no keys) still lists
    /// one for the virtual address; `10.1.2.3[any]` there.
    pub fn left_in(&self, policies: &str) -> bool {
        let (bare, net) = (format!("{}[", self.vip), format!("{}/32[", self.vip));
        policies.split_whitespace().any(|t| t.starts_with(&bare) || t.starts_with(&net))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel() -> Kernel {
        Kernel {
            local: "192.0.2.10".parse().unwrap(),
            remote: "198.51.100.1".parse().unwrap(),
            vip: "10.9.0.5".parse().unwrap(),
            remote_ts: vec!["0.0.0.0/0".parse().unwrap(), "10.20.0.0/16".parse().unwrap()],
        }
    }

    #[test]
    fn commands_for_setkey() {
        assert_eq!(
            kernel().setkey(),
            "deleteall 192.0.2.10 198.51.100.1 esp;\n\
             deleteall 198.51.100.1 192.0.2.10 esp;\n\
             spddelete 10.9.0.5/32[any] 0.0.0.0/0[any] any -P out none;\n\
             spddelete 0.0.0.0/0[any] 10.9.0.5/32[any] any -P in none;\n\
             spddelete 10.9.0.5/32[any] 10.20.0.0/16[any] any -P out none;\n\
             spddelete 10.20.0.0/16[any] 10.9.0.5/32[any] any -P in none;\n"
        );
    }

    #[test]
    fn policies_left() {
        let k = kernel();
        let dump = "10.9.0.5[any] 0.0.0.0/0[any] any\n\tout ipsec\n\tesp/tunnel/192.0.2.10-198.51.100.1/require\n";
        assert!(k.left_in(dump));
        assert!(k.left_in("0.0.0.0/0[any] 10.9.0.5/32[any] any\n\tin ipsec\n"));
        assert!(!k.left_in("10.9.0.55[any] 0.0.0.0/0[any] any\n\tout ipsec\n"));
        assert!(!k.left_in("No SPD entries.\n"));
    }

    #[test]
    fn needs_both_hosts_and_an_address() {
        let sa = Sa {
            local_host: Some("192.0.2.10".parse().unwrap()),
            remote_host: Some("198.51.100.1".parse().unwrap()),
            vips: vec!["10.9.0.5".parse().unwrap()],
            ..Sa::default()
        };
        assert_eq!(Kernel::of(&sa).unwrap().vip, "10.9.0.5".parse::<Ipv4Addr>().unwrap());
        assert!(Kernel::of(&Sa { vips: vec![], ..sa.clone() }).is_none());
        assert!(Kernel::of(&Sa { remote_host: None, ..sa }).is_none());
    }
}
