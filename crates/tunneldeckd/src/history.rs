//! The history of the connections, on disk: one file of events a month,
//! only ever added to, where root alone reads and writes. The clients get
//! it from the service, as records.
//!
//! Unlike the journal, it outlives a restart of the computer: it is what
//! the user shows for when they were connected.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use tunneldeck_core::history::{self, EndReason, Event, MAX_KEEP_MONTHS, Mark, Record, Settings};
use tunneldeck_core::session::now;

use crate::layout::private_dir;

/// The most records in an answer, the newest: well within a frame.
const MAX_RECORDS: usize = 1500;

pub struct History {
    dir: PathBuf,
    /// Held for every read and write of the files.
    settings: Mutex<Settings>,
}

/// What a request for the history gets.
pub struct Page {
    pub records: Vec<Record>,
    pub marks: Vec<Mark>,
    pub truncated: bool,
}

impl History {
    pub fn open(dir: &Path) -> io::Result<Self> {
        private_dir(dir)?;
        let settings = fs::read(dir.join("settings.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
            .filter(|s| s.keep_months <= MAX_KEEP_MONTHS)
            .unwrap_or_default();
        Ok(Self { dir: dir.to_owned(), settings: Mutex::new(settings) })
    }

    fn lock(&self) -> MutexGuard<'_, Settings> {
        self.settings.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub fn settings(&self) -> Settings {
        *self.lock()
    }

    /// Changes what is given, and says how it stands. Switching it on or
    /// off is itself written down.
    pub fn set(&self, enabled: Option<bool>, keep_months: Option<u32>) -> Result<Settings, String> {
        if keep_months.is_some_and(|k| k > MAX_KEEP_MONTHS) {
            return Err(format!("at most {MAX_KEEP_MONTHS} months, or 0 to keep everything"));
        }
        let mut settings = self.lock();
        let new = Settings {
            enabled: enabled.unwrap_or(settings.enabled),
            keep_months: keep_months.unwrap_or(settings.keep_months),
        };
        if new == *settings {
            return Ok(new);
        }
        let bytes = serde_json::to_vec(&new).map_err(|e| e.to_string())?;
        replace(&self.dir.join("settings.json"), &bytes).map_err(|e| format!("the setting could not be kept: {e}"))?;
        if new.enabled != settings.enabled {
            log(self.append(&Event::Recording { at: now(), enabled: new.enabled }));
        }
        *settings = new;
        self.prune_locked(new, now());
        Ok(new)
    }

    /// The first event of a connection: written, and `true`, when the
    /// history is on. What follows of that connection goes with [`add`]
    /// whatever the setting is by then, so that it gets its end.
    ///
    /// [`add`]: History::add
    pub fn begin(&self, event: &Event) -> bool {
        let settings = self.lock();
        if !settings.enabled {
            return false;
        }
        match self.append(event) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("history: {e}");
                false
            }
        }
    }

    pub fn add(&self, event: &Event) {
        let _held = self.lock();
        log(self.append(event));
    }

    /// In the file of the month it is written in.
    fn append(&self, event: &Event) -> io::Result<()> {
        let name = history::month_name(history::month_of(now()));
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        let mut file =
            fs::OpenOptions::new().append(true).create(true).mode(0o600).open(self.dir.join(format!("{name}.jsonl")))?;
        file.write_all(&line)?;
        file.sync_data()
    }

    /// The months there are files for, oldest first.
    fn months(&self) -> Vec<((i64, u32), PathBuf)> {
        let Ok(dir) = fs::read_dir(&self.dir) else { return Vec::new() };
        let mut months: Vec<_> = dir
            .flatten()
            .filter_map(|item| {
                let path = item.path();
                let month = history::parse_month(path.file_name()?.to_str()?.strip_suffix(".jsonl")?)?;
                Some((month, path))
            })
            .collect();
        months.sort();
        months
    }

    /// Every event, in the order written. A line that cannot be read is
    /// left out: one cut short by a power cut, at worst.
    fn events(&self) -> Vec<Event> {
        let mut events = Vec::new();
        for (_, path) in self.months() {
            let Ok(text) = fs::read_to_string(&path) else {
                eprintln!("history: cannot read {}", path.display());
                continue;
            };
            events.extend(text.lines().filter_map(|l| serde_json::from_str::<Event>(l).ok()));
        }
        events
    }

    /// What was up, or tried, at some point of `from..=to`.
    pub fn read(&self, from: u64, to: u64) -> Page {
        let _held = self.lock();
        let (records, marks) = history::fold(self.events(), now());
        let mut records: Vec<Record> = records.into_iter().filter(|r| r.overlaps(from, to)).collect();
        let truncated = records.len() > MAX_RECORDS;
        if truncated {
            records.drain(..records.len() - MAX_RECORDS);
        }
        let marks = marks.into_iter().filter(|m| (from..=to).contains(&m.at())).collect();
        Page { records, marks, truncated }
    }

    /// Erases everything but the connections that still last, which keep
    /// what was written of them.
    pub fn clear(&self) -> io::Result<()> {
        let _held = self.lock();
        let events = self.events();
        let (records, _) = history::fold(events.clone(), now());
        let open: BTreeSet<&str> = records.iter().filter(|r| r.ended.is_none()).map(|r| r.session.as_str()).collect();
        for (_, path) in self.months() {
            fs::remove_file(path)?;
        }
        self.append(&Event::Cleared { at: now() })?;
        for event in &events {
            let session = match event {
                Event::Attempt { session, .. }
                | Event::Up { session, .. }
                | Event::Down { session, .. }
                | Event::End { session, .. } => session.as_str(),
                Event::Recording { .. } | Event::Cleared { .. } => continue,
            };
            if open.contains(session) {
                self.append(event)?;
            }
        }
        Ok(())
    }

    /// Removes the months past what is kept.
    pub fn prune(&self) {
        let settings = self.lock();
        self.prune_locked(*settings, now());
    }

    fn prune_locked(&self, settings: Settings, at: u64) {
        let current = history::month_of(at);
        for (month, path) in self.months() {
            if history::is_stale(month, current, settings.keep_months) {
                match fs::remove_file(&path) {
                    Ok(()) => eprintln!("history: {} is past what is kept, removed", history::month_name(month)),
                    Err(e) => eprintln!("history: {}: {e}", path.display()),
                }
            }
        }
    }

    /// Notes that the service runs at `at`: where a connection ends, should
    /// nothing else be heard of it.
    pub fn beat(&self, at: u64) {
        let _held = self.lock();
        log(replace(&self.dir.join("alive"), at.to_string().as_bytes()));
    }

    fn last_beat(&self) -> Option<u64> {
        fs::read_to_string(self.dir.join("alive")).ok()?.trim().parse().ok()
    }

    /// Ends the connections that were left open and are not among `live`,
    /// those the service took back: it stopped, or the computer was switched
    /// off, with them up. They end when the service last noted it ran, or
    /// at their own last event when that is later.
    pub fn close_stale(&self, live: &BTreeSet<String>) {
        let _held = self.lock();
        let beat = self.last_beat().unwrap_or(0);
        let at = now();
        let (records, _) = history::fold(self.events(), at);
        for r in records.iter().filter(|r| r.ended.is_none() && !live.contains(&r.session)) {
            let last = r.drops.iter().flat_map(|d| [Some(d.at), d.back]).flatten().chain(r.connected).fold(r.began, u64::max);
            let ended = beat.max(last).min(at);
            log(self.append(&Event::End { at: ended, session: r.session.clone(), reason: EndReason::Stopped, detail: None }));
        }
    }
}

fn log(done: io::Result<()>) {
    if let Err(e) = done {
        eprintln!("history: {e}");
    }
}

/// In one step: a reader sees the old file or the new one.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temp = path.with_extension("new");
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tunneldeck_core::profile::Stack;

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dir() -> Dir {
        static N: AtomicU64 = AtomicU64::new(0);
        Dir(std::env::temp_dir().join(format!("td-history-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed))))
    }

    fn attempt(session: &str, at: u64) -> Event {
        Event::Attempt { at, session: session.into(), profile: "acme".into(), name: "Acme".into(), stack: Stack::OpenVpn }
    }

    fn up(session: &str, at: u64) -> Event {
        Event::Up { at, session: session.into(), gateway: None, address: None, iface: Some("utun9".into()), routes: 1 }
    }

    #[test]
    fn writes_reads_and_keeps_its_files_private() {
        let d = dir();
        let h = History::open(&d.0).unwrap();
        assert_eq!(h.settings(), Settings { enabled: true, keep_months: 3 });
        let t = now();
        assert!(h.begin(&attempt("a", t - 100)));
        h.add(&up("a", t - 90));
        h.add(&Event::End { at: t - 10, session: "a".into(), reason: EndReason::User, detail: None });
        let page = h.read(0, u64::MAX);
        assert_eq!(page.records.len(), 1);
        assert_eq!((page.records[0].connected_secs, page.records[0].end), (80, Some(EndReason::User)));
        assert!(!page.truncated);
        // out of the range asked for
        assert!(h.read(t, u64::MAX).records.is_empty());
        let file = d.0.join(format!("{}.jsonl", history::month_name(history::month_of(t))));
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&d.0).unwrap().permissions().mode() & 0o777, 0o700);
        // a line cut short does not hide the rest
        fs::OpenOptions::new().append(true).open(&file).unwrap().write_all(b"{\"event\":\"up\",\"at\":1").unwrap();
        assert_eq!(History::open(&d.0).unwrap().read(0, u64::MAX).records.len(), 1);
    }

    #[test]
    fn off_keeps_what_there_is_and_ends_what_lasts() {
        let d = dir();
        let h = History::open(&d.0).unwrap();
        let t = now();
        assert!(h.begin(&attempt("a", t - 50)));
        h.add(&up("a", t - 40));
        assert_eq!(h.set(Some(false), None).unwrap(), Settings { enabled: false, keep_months: 3 });
        // a new one is not written down; the one that lasts gets its end
        assert!(!h.begin(&attempt("b", t - 5)));
        h.add(&Event::End { at: t, session: "a".into(), reason: EndReason::Dropped, detail: Some("gone".into()) });
        let again = History::open(&d.0).unwrap();
        assert!(!again.settings().enabled);
        let page = again.read(0, u64::MAX);
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].end, Some(EndReason::Dropped));
        assert!(matches!(page.marks[..], [Mark::Recording { enabled: false, .. }]));
        assert!(again.set(None, Some(MAX_KEEP_MONTHS + 1)).is_err());
        assert_eq!(again.set(Some(true), Some(0)).unwrap(), Settings { enabled: true, keep_months: 0 });
        assert_eq!(again.read(0, u64::MAX).marks.len(), 2);
    }

    #[test]
    fn closes_what_a_stop_left_open() {
        let d = dir();
        let h = History::open(&d.0).unwrap();
        let t = now();
        for s in ["gone", "kept", "late"] {
            assert!(h.begin(&attempt(s, t - 500)));
            h.add(&up(s, t - 490));
        }
        // heard of after the service last noted it ran
        h.add(&Event::Down { at: t - 100, session: "late".into(), reason: "lost".into() });
        h.beat(t - 200);
        h.close_stale(&BTreeSet::from(["kept".to_owned()]));
        let page = h.read(0, u64::MAX);
        let of = |s: &str| page.records.iter().find(|r| r.session == s).unwrap();
        assert_eq!((of("gone").ended, of("gone").end), (Some(t - 200), Some(EndReason::Stopped)));
        assert_eq!(of("gone").connected_secs, 290);
        assert_eq!(of("kept").ended, None);
        assert_eq!(of("late").ended, Some(t - 100));
        // once
        h.close_stale(&BTreeSet::new());
        assert_eq!(h.read(0, u64::MAX).records.iter().filter(|r| r.session == "gone").count(), 1);
    }

    #[test]
    fn clears_all_but_what_lasts_and_prunes_old_months() {
        let d = dir();
        let h = History::open(&d.0).unwrap();
        let t = now();
        assert!(h.begin(&attempt("old", t - 500)));
        h.add(&Event::End { at: t - 400, session: "old".into(), reason: EndReason::User, detail: None });
        assert!(h.begin(&attempt("live", t - 300)));
        h.add(&up("live", t - 290));
        h.clear().unwrap();
        let page = h.read(0, u64::MAX);
        assert_eq!(page.records.len(), 1);
        assert_eq!((page.records[0].session.as_str(), page.records[0].connected), ("live", Some(t - 290)));
        assert!(matches!(page.marks[..], [Mark::Cleared { .. }]));

        let (year, month) = history::month_of(t);
        let back = |n: i64| {
            let count = year * 12 + i64::from(month) - 1 - n;
            history::month_name((count.div_euclid(12), (count.rem_euclid(12) + 1) as u32))
        };
        for n in [3, 4, 30] {
            fs::write(d.0.join(format!("{}.jsonl", back(n))), "").unwrap();
        }
        fs::write(d.0.join("notes.txt"), "").unwrap();
        h.prune();
        let left: BTreeSet<String> = fs::read_dir(&d.0).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
        assert!(left.contains(&format!("{}.jsonl", back(3))) && left.contains(&format!("{}.jsonl", back(0))));
        assert!(!left.contains(&format!("{}.jsonl", back(4))) && !left.contains(&format!("{}.jsonl", back(30))));
        assert!(left.contains("notes.txt"));
        // everything kept
        h.set(None, Some(0)).unwrap();
        fs::write(d.0.join(format!("{}.jsonl", back(30))), "").unwrap();
        h.prune();
        assert!(d.0.join(format!("{}.jsonl", back(30))).exists());
    }
}
