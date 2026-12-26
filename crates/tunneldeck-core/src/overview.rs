//! Profiles and what is running, as one list for the user interfaces.

use serde::Serialize;

use crate::audit::{Dirt, External, Report};
use crate::profile::RoutingMode;
use crate::profile::{ProfileSet, Stack};
use crate::session::SessionInfo;
use crate::session_file::is_connection_of;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Disconnected,
    /// Connected by something other than TunnelDeck.
    External,
    /// A session of TunnelDeck's service, in any state: see `session`.
    Managed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Row {
    pub id: String,
    pub name: String,
    pub stack: Stack,
    pub stack_label: &'static str,
    pub primary: bool,
    /// Whose word it is, what goes through the tunnel; left out when it is
    /// the list of the credentials.
    #[serde(skip_serializing_if = "RoutingMode::is_manual")]
    pub routing: RoutingMode,
    pub state: State,
    pub iface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionInfo>,
    /// The session's warnings, for people.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A running VPN that no profile accounts for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unmatched {
    pub stack_label: &'static str,
    #[serde(flatten)]
    pub external: External,
}

impl From<&External> for Unmatched {
    fn from(external: &External) -> Self {
        Self { stack_label: external.stack.label(), external: external.clone() }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Overview {
    /// The primary first, then by name.
    pub profiles: Vec<Row>,
    pub unmatched: Vec<Unmatched>,
    pub dirt: Vec<Dirt>,
}

/// `sessions` are the service's; one whose profile is gone is listed with
/// the VPNs no profile accounts for.
pub fn build(set: &ProfileSet, report: Report, sessions: &[SessionInfo]) -> Overview {
    let profiles = set.sorted();
    let mut running: Vec<Option<&External>> = vec![None; profiles.len()];
    let mut unmatched = Vec::new();

    let (named, anonymous): (Vec<_>, Vec<_>) = report.external.iter().partition(|e| e.conn.is_some());
    for ext in named {
        let conn = ext.conn.as_deref().unwrap_or_default();
        match profiles.iter().position(|p| is_connection_of(conn, p)) {
            Some(i) if running[i].is_none() => running[i] = Some(ext),
            _ => unmatched.push(ext.into()),
        }
    }
    // Without a name, a VPN can only be told apart by its stack, which is
    // enough when a single profile uses it. Not a profile the service
    // connected: the service's own tunnels are never in the report.
    let managed = |i: usize| sessions.iter().any(|s| s.id == profiles[i].id);
    for ext in anonymous {
        let mut same_stack = (0..profiles.len()).filter(|&i| profiles[i].stack() == ext.stack && !managed(i));
        match (same_stack.next(), same_stack.next()) {
            (Some(i), None) if running[i].is_none() => running[i] = Some(ext),
            _ => unmatched.push(ext.into()),
        }
    }

    for s in sessions.iter().filter(|s| set.get(&s.id).is_none()) {
        let external = External { stack: s.stack, conn: Some(s.name.clone()), iface: s.iface.clone(), pid: s.pid };
        unmatched.push((&external).into());
    }
    // Who has each tunnel, to name the connection a network stays with.
    let owners: Vec<(&str, &str, &str)> = sessions
        .iter()
        .filter_map(|s| Some((s.id.as_str(), s.name.as_str(), s.iface.as_deref()?)))
        .chain(
            profiles
                .iter()
                .zip(&running)
                .filter_map(|(p, ext)| Some((p.id.as_str(), p.name.as_str(), (*ext)?.iface.as_deref()?))),
        )
        .collect();
    let profiles = profiles
        .into_iter()
        .zip(running)
        .map(|(p, ext)| {
            let session = sessions.iter().find(|s| s.id == p.id).cloned();
            let state = match (&session, ext) {
                (Some(_), _) => State::Managed,
                (None, Some(_)) => State::External,
                (None, None) => State::Disconnected,
            };
            let iface = session.as_ref().and_then(|s| s.iface.clone()).or_else(|| ext.and_then(|e| e.iface.clone()));
            let other = |iface: &str| {
                owners.iter().find(|(id, _, of)| *id != p.id && *of == iface).map(|(_, name, _)| name.to_string())
            };
            let warnings = session.iter().flat_map(|s| &s.warnings).map(|w| w.told(other)).collect();
            Row {
                id: p.id.clone(),
                name: p.name.clone(),
                stack: p.stack(),
                stack_label: p.stack().label(),
                primary: p.primary,
                routing: p.routing,
                state,
                iface,
                session,
                warnings,
            }
        })
        .collect();
    Overview { profiles, unmatched, dirt: report.dirt }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::Warning;

    fn set() -> ProfileSet {
        let profile = |id: &str, rest: &str| {
            format!(
                r#"{{"id": "{id}", "name": "{id}", {rest},
                    "credential": {{"source": "1password", "vault": "Work", "item": "VPN {id}"}}}}"#
            )
        };
        let profiles = [
            profile("beta", r#""stack": "openvpn""#),
            profile("alpha", r#""stack": "openvpn""#),
            profile("hq", r#""stack": "cisco", "server": "vpn.example.com", "usergroup": "G", "primary": true"#),
        ];
        let set: ProfileSet =
            serde_json::from_str(&format!(r#"{{"version": 1, "profiles": [{}]}}"#, profiles.join(","))).unwrap();
        set.validate().unwrap();
        set
    }

    fn ext(stack: Stack, conn: Option<&str>, iface: Option<&str>) -> External {
        External { stack, conn: conn.map(Into::into), iface: iface.map(Into::into), pid: None }
    }

    fn states(o: &Overview) -> Vec<(&str, State)> {
        o.profiles.iter().map(|r| (r.id.as_str(), r.state)).collect()
    }

    #[test]
    fn matches_by_name_and_by_a_unique_stack() {
        let external = vec![ext(Stack::Cisco, None, None), ext(Stack::OpenVpn, Some("vpn-beta"), Some("utun7"))];
        let o = build(&set(), Report { external, dirt: vec![] }, &[]);
        assert_eq!(states(&o),
            [("hq", State::External), ("alpha", State::Disconnected), ("beta", State::External)]);
        assert_eq!(o.profiles[2].iface.as_deref(), Some("utun7"));
        assert!(o.unmatched.is_empty());
    }

    #[test]
    fn never_guesses() {
        let external = vec![
            ext(Stack::OpenVpn, None, None),
            ext(Stack::OpenVpn, Some("other"), Some("utun8")),
            ext(Stack::Forti, None, None),
            ext(Stack::Cisco, None, None),
            ext(Stack::Cisco, None, None),
        ];
        let o = build(&set(), Report { external, dirt: vec![] }, &[]);
        assert_eq!(states(&o),
            [("hq", State::External), ("alpha", State::Disconnected), ("beta", State::Disconnected)]);
        assert_eq!(o.unmatched.len(), 4);
    }

    #[test]
    fn shows_the_services_sessions() {
        let mut alpha = SessionInfo::new("alpha", "alpha", Stack::OpenVpn);
        alpha.iface = Some("utun9".into());
        let gone = SessionInfo::new("deleted", "Deleted", Stack::OpenVpn);
        let o = build(&set(), Report::default(), &[alpha, gone]);
        assert_eq!(states(&o),
            [("hq", State::Disconnected), ("alpha", State::Managed), ("beta", State::Disconnected)]);
        assert_eq!(o.profiles[1].iface.as_deref(), Some("utun9"));
        assert_eq!(o.unmatched[0].external.conn.as_deref(), Some("Deleted"));

        // a network that stayed with another connection names it
        let taken = |iface: &str| Warning::Taken { dest: "10.99.1.0/24".parse().unwrap(), owner: iface.into() };
        let mut alpha = SessionInfo::new("alpha", "Alpha", Stack::OpenVpn);
        alpha.iface = Some("utun9".into());
        let mut beta = SessionInfo::new("beta", "beta", Stack::OpenVpn);
        beta.iface = Some("utun10".into());
        beta.warnings = vec![taken("utun9"), taken("utun7"), taken("en0"), taken("utun10")];
        let external = vec![ext(Stack::Cisco, None, Some("utun7"))];
        let o = build(&set(), Report { external, dirt: vec![] }, &[alpha, beta.clone()]);
        assert_eq!(o.profiles[2].warnings, [
            "10.99.1.0/24 already goes through Alpha (utun9), and stays there",
            "10.99.1.0/24 already goes through hq (utun7), and stays there",
            "10.99.1.0/24 already goes through en0, and stays there",
            "10.99.1.0/24 already goes through utun10, and stays there",
        ]);
        let alone = beta.warnings_told(std::slice::from_ref(&beta));
        assert_eq!(alone[0], "10.99.1.0/24 already goes through utun9, and stays there");

        // another tunnel of the same stack is someone else's
        let hq = SessionInfo::new("hq", "hq", Stack::Cisco);
        let o = build(&set(), Report { external: vec![ext(Stack::Cisco, None, None)], dirt: vec![] }, &[hq]);
        assert_eq!(o.profiles[0].state, State::Managed);
        assert_eq!(o.unmatched.len(), 1);
    }
}
