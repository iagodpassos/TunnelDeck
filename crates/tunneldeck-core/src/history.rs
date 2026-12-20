//! The history of the connections: what the service writes down each time
//! one comes up, drops or ends, and how that reads as one record per
//! connection.
//!
//! The service only ever adds lines, one event each, so that a computer
//! switched off in the middle leaves nothing half written: a connection
//! with no end is closed later, at the last moment the service is known to
//! have been running. Nothing secret is in it: no username, password, key,
//! cookie or code.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::profile::Stack;

/// Whether the connections are written down, and for how long they are
/// kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub enabled: bool,
    /// Whole months besides the current one; 0 keeps everything.
    pub keep_months: u32,
}

/// The most months that can be asked for: beyond it, keep everything.
pub const MAX_KEEP_MONTHS: u32 = 120;

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: true, keep_months: 3 }
    }
}

/// How a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// Disconnected on request: the user's, or the app's on their behalf.
    User,
    /// Up, and then lost for good.
    Dropped,
    /// Up, until the gateway no longer took the session a login got.
    Expired,
    /// Never came up.
    Failed,
    /// Never came up: the gateway refused the username, password or code.
    Refused,
    /// The service stopped or the computer was switched off with it up: the
    /// time is the last the service is known to have been running.
    Stopped,
}

/// One line of the history. `at` is in seconds since the epoch; `session`
/// ties the lines of one connection together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// A connection is asked for.
    Attempt { at: u64, session: String, profile: String, name: String, stack: Stack },
    /// The tunnel is up: the first time, or again after a drop.
    Up {
        at: u64,
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<Ipv4Addr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        iface: Option<String>,
        #[serde(default)]
        routes: u32,
    },
    /// The tunnel dropped, and is being brought back.
    Down { at: u64, session: String, reason: String },
    End {
        at: u64,
        session: String,
        reason: EndReason,
        /// The service's words for it, when there are any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// The history was switched on or off: a gap in it has a reason.
    Recording { at: u64, enabled: bool },
    /// Everything before was erased on request.
    Cleared { at: u64 },
}

impl Event {
    pub fn at(&self) -> u64 {
        match self {
            Event::Attempt { at, .. }
            | Event::Up { at, .. }
            | Event::Down { at, .. }
            | Event::End { at, .. }
            | Event::Recording { at, .. }
            | Event::Cleared { at } => *at,
        }
    }
}

/// A drop within a connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drop {
    pub at: u64,
    /// When it came back; none when it never did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub back: Option<u64>,
    pub reason: String,
}

/// One connection, or one attempt at it, from the first to the last of its
/// events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub session: String,
    pub profile: String,
    pub name: String,
    pub stack: Stack,
    /// When it was asked for.
    pub began: u64,
    /// When the tunnel first came up; none when it never did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected: Option<u64>,
    /// None while it lasts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<EndReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default)]
    pub routes: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drops: Vec<Drop>,
    /// With the tunnel up, the drops left out; up to `ended`, or to the
    /// moment it was read while it lasts.
    pub connected_secs: u64,
}

impl Record {
    /// Whether any of it falls within `from..=to`.
    pub fn overlaps(&self, from: u64, to: u64) -> bool {
        self.began <= to && self.ended.is_none_or(|e| e >= from)
    }

    fn close(&mut self, at: u64, reason: EndReason, detail: Option<String>) {
        if self.ended.is_some() {
            return;
        }
        self.ended = Some(at.max(self.began));
        self.end = Some(reason);
        self.detail = detail;
    }

    fn count(&mut self, now: u64) {
        let Some(up) = self.connected else {
            self.connected_secs = 0;
            return;
        };
        let until = self.ended.unwrap_or(now).max(up);
        let down: u64 = self
            .drops
            .iter()
            .map(|d| d.back.unwrap_or(until).min(until).saturating_sub(d.at.min(until)))
            .sum();
        self.connected_secs = (until - up).saturating_sub(down);
    }
}

/// What turned the history on or off, or emptied it: shown among the
/// records, so that a time with nothing in it explains itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mark", rename_all = "snake_case")]
pub enum Mark {
    Recording { at: u64, enabled: bool },
    Cleared { at: u64 },
}

impl Mark {
    pub fn at(&self) -> u64 {
        match self {
            Mark::Recording { at, .. } | Mark::Cleared { at } => *at,
        }
    }
}

/// The events as records, oldest first. One whose first line is gone (it
/// was older than what is kept) is left out; `now` counts the time of those
/// that still last.
pub fn fold(events: impl IntoIterator<Item = Event>, now: u64) -> (Vec<Record>, Vec<Mark>) {
    let mut records: Vec<Record> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut marks = Vec::new();
    for event in events {
        match event {
            Event::Attempt { at, session, profile, name, stack } => {
                if index.contains_key(&session) {
                    continue;
                }
                index.insert(session.clone(), records.len());
                records.push(Record {
                    session,
                    profile,
                    name,
                    stack,
                    began: at,
                    connected: None,
                    ended: None,
                    end: None,
                    detail: None,
                    gateway: None,
                    address: None,
                    iface: None,
                    routes: 0,
                    drops: Vec::new(),
                    connected_secs: 0,
                });
            }
            Event::Up { at, session, gateway, address, iface, routes } => {
                let Some(r) = index.get(&session).map(|&i| &mut records[i]).filter(|r| r.ended.is_none()) else {
                    continue;
                };
                if r.connected.is_none() {
                    r.connected = Some(at.max(r.began));
                } else if let Some(drop) = r.drops.last_mut().filter(|d| d.back.is_none()) {
                    drop.back = Some(at.max(drop.at));
                }
                // the latest: a backup gateway or a new address after a drop
                r.gateway = gateway.or(r.gateway.take());
                r.address = address.or(r.address);
                r.iface = iface.or(r.iface.take());
                r.routes = routes;
            }
            Event::Down { at, session, reason } => {
                let Some(r) = index.get(&session).map(|&i| &mut records[i]).filter(|r| r.ended.is_none()) else {
                    continue;
                };
                let up = r.connected.is_some() && r.drops.last().is_none_or(|d| d.back.is_some());
                if up {
                    r.drops.push(Drop { at, back: None, reason });
                }
            }
            Event::End { at, session, reason, detail } => {
                if let Some(r) = index.get(&session).map(|&i| &mut records[i]) {
                    r.close(at, reason, detail);
                }
            }
            Event::Recording { at, enabled } => marks.push(Mark::Recording { at, enabled }),
            Event::Cleared { at } => marks.push(Mark::Cleared { at }),
        }
    }
    for r in &mut records {
        r.count(now);
    }
    (records, marks)
}

/// The year and month (1 to 12) of a moment, in UTC: what the history's
/// files are named after.
pub fn month_of(at: u64) -> (i64, u32) {
    // Howard Hinnant's civil_from_days
    let days = (at / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month)
}

/// `2026-12`, for a file's name.
pub fn month_name((year, month): (i64, u32)) -> String {
    format!("{year:04}-{month:02}")
}

/// The reverse of [`month_name`]; none for anything else.
pub fn parse_month(name: &str) -> Option<(i64, u32)> {
    let (year, month) = name.split_once('-')?;
    if year.len() != 4 || month.len() != 2 || !name.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return None;
    }
    let month: u32 = month.parse().ok()?;
    (1..=12).contains(&month).then_some((year.parse().ok()?, month))
}

/// Whether a month's file is past what is kept, `keep_months` whole months
/// before the current one. Never the current month, and nothing when
/// everything is kept.
pub fn is_stale(file: (i64, u32), now: (i64, u32), keep_months: u32) -> bool {
    let count = |(y, m): (i64, u32)| y * 12 + i64::from(m);
    keep_months != 0 && count(now) - count(file) > i64::from(keep_months)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(at: u64, session: &str) -> Event {
        Event::Attempt { at, session: session.into(), profile: "acme".into(), name: "Acme".into(), stack: Stack::OpenVpn }
    }

    fn up(at: u64, session: &str) -> Event {
        Event::Up {
            at,
            session: session.into(),
            gateway: Some("vpn.example.com".into()),
            address: Some(Ipv4Addr::new(10, 8, 0, 2)),
            iface: Some("utun9".into()),
            routes: 2,
        }
    }

    fn down(at: u64, session: &str) -> Event {
        Event::Down { at, session: session.into(), reason: "connection lost".into() }
    }

    fn end(at: u64, session: &str, reason: EndReason) -> Event {
        Event::End { at, session: session.into(), reason, detail: None }
    }

    #[test]
    fn a_connection_with_its_drops() {
        let events = [
            attempt(100, "a"),
            up(110, "a"),
            down(200, "a"),
            up(230, "a"),
            down(300, "a"),
            // lost for good while down
            end(360, "a", EndReason::Dropped),
        ];
        let (records, marks) = fold(events, 1_000);
        assert!(marks.is_empty());
        let r = &records[0];
        assert_eq!((r.began, r.connected, r.ended, r.end), (100, Some(110), Some(360), Some(EndReason::Dropped)));
        assert_eq!(r.drops.len(), 2);
        assert_eq!(r.drops[0], Drop { at: 200, back: Some(230), reason: "connection lost".into() });
        assert_eq!(r.drops[1].back, None);
        // 110..200 and 230..300
        assert_eq!(r.connected_secs, 160);
        assert_eq!((r.gateway.as_deref(), r.iface.as_deref(), r.routes), (Some("vpn.example.com"), Some("utun9"), 2));
    }

    #[test]
    fn attempts_that_failed_and_those_that_last() {
        let events = [
            attempt(100, "a"),
            Event::End { at: 130, session: "a".into(), reason: EndReason::Refused, detail: Some("refused".into()) },
            attempt(200, "b"),
            up(205, "b"),
        ];
        let (records, _) = fold(events, 1_005);
        assert_eq!((records[0].connected, records[0].connected_secs), (None, 0));
        assert_eq!(records[0].detail.as_deref(), Some("refused"));
        // still up: counted up to now
        assert_eq!((records[1].ended, records[1].connected_secs), (None, 800));
        assert!(records[1].overlaps(900, 950) && !records[0].overlaps(900, 950));
        assert!(records[0].overlaps(0, 100) && !records[1].overlaps(0, 199));
    }

    #[test]
    fn what_does_not_fit_is_left_out() {
        let events = [
            // its first line went with an older file
            up(50, "old"),
            end(60, "old", EndReason::User),
            attempt(100, "a"),
            // twice up, after the service took the tunnel back
            up(110, "a"),
            up(150, "a"),
            // down before it was ever up, and an end twice
            attempt(200, "b"),
            down(210, "b"),
            end(220, "b", EndReason::Failed),
            end(230, "b", EndReason::User),
            // nothing after the end
            up(240, "b"),
            Event::Recording { at: 300, enabled: false },
            Event::Cleared { at: 310 },
        ];
        let (records, marks) = fold(events, 400);
        assert_eq!(records.len(), 2);
        assert_eq!((records[0].connected, records[0].drops.len(), records[0].connected_secs), (Some(110), 0, 290));
        assert_eq!((records[1].ended, records[1].end, records[1].connected), (Some(220), Some(EndReason::Failed), None));
        assert!(records[1].drops.is_empty());
        assert_eq!(marks, [Mark::Recording { at: 300, enabled: false }, Mark::Cleared { at: 310 }]);
    }

    #[test]
    fn the_wire_format() {
        let line = r#"{"event":"up","at":110,"session":"a","gateway":"vpn.example.com","address":"10.8.0.2","iface":"utun9","routes":2}"#;
        assert_eq!(serde_json::to_string(&up(110, "a")).unwrap(), line);
        assert_eq!(serde_json::from_str::<Event>(line).unwrap(), up(110, "a"));
        let end = r#"{"event":"end","at":9,"session":"a","reason":"stopped"}"#;
        assert_eq!(serde_json::to_string(&end_event()).unwrap(), end);
        fn end_event() -> Event {
            Event::End { at: 9, session: "a".into(), reason: EndReason::Stopped, detail: None }
        }
    }

    #[test]
    fn months() {
        assert_eq!(month_of(0), (1970, 1));
        // 2026-12-20 12:00:00 UTC
        assert_eq!(month_of(1_797_768_000), (2026, 12));
        // the last second of February in a leap year, and the next
        assert_eq!(month_of(1_709_251_199), (2024, 2));
        assert_eq!(month_of(1_709_251_200), (2024, 3));
        assert_eq!(month_name((2026, 3)), "2026-03");
        assert_eq!(parse_month("2026-03"), Some((2026, 3)));
        for bad in ["2026-13", "2026-3", "26-03", "2026_03", "abcd-ef", ""] {
            assert_eq!(parse_month(bad), None, "{bad}");
        }
        // three whole months besides this one
        assert!(!is_stale((2026, 9), (2026, 12), 3));
        assert!(is_stale((2026, 8), (2026, 12), 3));
        assert!(is_stale((2025, 12), (2026, 4), 3) && !is_stale((2026, 1), (2026, 4), 3));
        assert!(!is_stale((2000, 1), (2026, 12), 0));
    }
}
