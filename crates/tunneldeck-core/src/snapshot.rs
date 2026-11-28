//! Saved pictures of the network state, to prove that connecting and
//! disconnecting leaves nothing behind.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::routes::{Gateway, Route, RouteSnapshot};
use crate::system::{DnsKey, Resolver};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    /// Seconds since the Unix epoch.
    pub taken_at: u64,
    pub routes: Vec<Route>,
    pub dns_keys: Vec<DnsKey>,
    pub resolvers: Vec<Resolver>,
}

impl NetworkSnapshot {
    /// Entries the system clones on demand (ARP and the like) come and go by
    /// themselves and are left out.
    pub fn new(taken_at: u64, table: RouteSnapshot, dns_keys: Vec<DnsKey>, resolvers: Vec<Resolver>) -> Self {
        let routes = table.routes.into_iter().filter(|r| !r.flags.cloned).collect();
        Self { taken_at, routes, dns_keys, resolvers }
    }

    fn lines(&self) -> BTreeMap<String, usize> {
        let routes = self.routes.iter().map(route_line);
        let keys = self.dns_keys.iter().map(key_line);
        let resolvers = self.resolvers.iter().map(resolver_line);
        let mut out = BTreeMap::new();
        for line in routes.chain(keys).chain(resolvers) {
            *out.entry(line).or_default() += 1;
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Diff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// Compares regardless of order, counting repeated entries.
pub fn diff(before: &NetworkSnapshot, after: &NetworkSnapshot) -> Diff {
    let (before, after) = (before.lines(), after.lines());
    let surplus = |a: &BTreeMap<String, usize>, b: &BTreeMap<String, usize>| {
        a.iter()
            .flat_map(|(line, n)| {
                let extra = n.saturating_sub(b.get(line).copied().unwrap_or(0));
                std::iter::repeat_n(line.clone(), extra)
            })
            .collect()
    };
    Diff { added: surplus(&after, &before), removed: surplus(&before, &after) }
}

fn route_line(r: &Route) -> String {
    let gateway = match &r.gateway {
        Gateway::Addr(a) => format!(" via {a}"),
        Gateway::Link(_) | Gateway::None => String::new(),
    };
    let scoped = if r.flags.ifscope { " (scoped)" } else { "" };
    format!("route {}{gateway} dev {}{scoped}", r.dest, r.iface)
}

fn join<T: ToString>(items: &[T]) -> String {
    items.iter().map(T::to_string).collect::<Vec<_>>().join(",")
}

fn key_line(k: &DnsKey) -> String {
    format!(
        "dns {} servers=[{}] match=[{}] search=[{}] dev={}",
        k.service,
        join(&k.servers),
        join(&k.match_domains),
        join(&k.search_domains),
        k.iface.as_deref().unwrap_or("-"),
    )
}

fn resolver_line(r: &Resolver) -> String {
    format!(
        "resolver{} domain={} servers=[{}] search=[{}] dev={}",
        if r.scoped { " (scoped)" } else { "" },
        r.domain.as_deref().unwrap_or("-"),
        join(&r.nameservers),
        join(&r.search_domains),
        r.iface.as_deref().unwrap_or("-"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::test_util::{route, sample};

    fn snap(table: RouteSnapshot) -> NetworkSnapshot {
        let key = DnsKey {
            service: "tunneldeck-acme".into(),
            servers: vec!["10.99.1.10".parse().unwrap()],
            match_domains: vec!["corp.example".into()],
            ..Default::default()
        };
        NetworkSnapshot::new(0, table, vec![key], vec![Resolver::default()])
    }

    #[test]
    fn order_and_cloned_entries_do_not_matter() {
        let mut shuffled = sample();
        shuffled.routes.reverse();
        shuffled.routes.retain(|r| !r.flags.cloned);
        assert!(diff(&snap(sample()), &snap(shuffled)).is_empty());
    }

    #[test]
    fn reports_both_directions() {
        let before = snap(sample());
        let mut table = sample();
        table.routes.retain(|r| r.iface != "utun6");
        table.routes.push(route("10.99.2.0/24", "utun7"));
        let mut after = snap(table);
        after.dns_keys.clear();
        let d = diff(&before, &after);
        assert_eq!(d.added, ["route 10.99.2.0/24 dev utun7"]);
        assert_eq!(d.removed, [
            "dns tunneldeck-acme servers=[10.99.1.10] match=[corp.example] search=[] dev=-",
            "route 10.99.1.0/24 dev utun6",
        ]);
    }

    #[test]
    fn duplicated_routes_show_up() {
        let mut table = sample();
        table.routes.push(route("10.99.1.0/24", "utun6"));
        assert_eq!(diff(&snap(sample()), &snap(table)).added, ["route 10.99.1.0/24 dev utun6"]);
    }

    #[test]
    fn round_trips_as_json() {
        let s = snap(sample());
        let back: NetworkSnapshot = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }
}
