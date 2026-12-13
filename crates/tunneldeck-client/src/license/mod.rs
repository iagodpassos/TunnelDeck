//! The license of official builds (docs/licensing.md). An official build
//! opens new connections during its 60-day evaluation and then with a
//! license that covers it; past both, it still disconnects, cleans up and
//! keeps whatever is up: a license never takes a tunnel down.
//!
//! A license covers, for good, every version whose line (x.y) came out by
//! the day its updates end. A newer version has 30 days with a notice.
//!
//! Built without the `licensing` feature (`-DTUNNELDECK_LICENSING=OFF`),
//! none of this is checked: the copy a person compiles for themselves, or
//! an organization with a seat for everyone who uses it.

#[cfg(feature = "licensing")]
pub mod key;
#[cfg(feature = "licensing")]
mod state;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const TRIAL_DAYS: i64 = 60;
pub const GRACE_DAYS: i64 = 30;
/// The line of this version, x.y, and the day it first came out. Both
/// change when the minor version does (x.y.0), never for a fix (x.y.z):
/// fixes stay covered with their line.
pub const LINE: &str = "0.1";
pub const LINE_RELEASED: &str = "2026-12-13";
/// Where a license is bought: an Extra on Buy Me a Coffee, issued by the
/// sales issuer (key `k2`).
pub const BUY_URL: &str = "https://buymeacoffee.com/iagodpassos/e/609620";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Compiled with licensing turned off.
    SelfBuilt,
    /// In its evaluation, `until` the last day.
    Trial,
    /// A license covers this version.
    Licensed,
    /// A license that does not cover this version: new connections still
    /// open, `until` the last day.
    Grace,
    /// No new connections, for the `reason`.
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    TrialOver,
    /// This version came out after the license's updates ended.
    NotCovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A person, also one working on their own account.
    Individual,
    /// Seats for the people who use it on an organization's behalf.
    Organization,
}

/// The license in use, for people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    pub seats: u32,
    pub updates_until: String,
    pub updates_ended: bool,
    /// Whether it covers this version.
    pub covers: bool,
    /// Installed for the whole computer (by an organization), not by this user.
    pub system: bool,
}

/// Where this copy stands (docs/ipc.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub state: State,
    /// The last day of the evaluation or of the 30 days.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_left: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<Summary>,
    /// A license file that could not be used, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    pub line_released: &'static str,
    pub buy_url: &'static str,
}

impl Status {
    fn new(state: State) -> Status {
        Status {
            state,
            until: None,
            days_left: None,
            reason: None,
            license: None,
            problem: None,
            line_released: LINE_RELEASED,
            buy_url: BUY_URL,
        }
    }

    pub fn allows_new_connections(&self) -> bool {
        self.state != State::Required
    }

    /// Why a new connection does not open, for people.
    pub fn refusal(&self) -> Option<String> {
        match (self.state, &self.license) {
            (State::Required, Some(l)) if self.reason == Some(Reason::NotCovered) => Some(format!(
                "this version of TunnelDeck came out after the license's updates ended ({}): renew the license, or \
                 go back to a version from before then",
                l.updates_until
            )),
            (State::Required, _) => {
                Some(format!("the {TRIAL_DAYS}-day evaluation of TunnelDeck is over: a license is needed to connect"))
            }
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LicenseError {
    #[error("this copy of TunnelDeck was compiled with licensing turned off: it needs no license")]
    SelfBuilt,
    #[error("{0}")]
    Invalid(String),
    #[error("could not save the license: {0}")]
    Save(std::io::Error),
    #[error("could not remove the license: {0}")]
    Remove(std::io::Error),
}

/// The user's data folder; in the tests, one of their own, so that they
/// never start or read the evaluation of the copy in use.
fn data_dir() -> PathBuf {
    if cfg!(test) {
        return std::env::temp_dir().join(format!("tunneldeck-license-test-{}", std::process::id()));
    }
    crate::paths::data_dir()
}

/// The license this user installed.
pub fn user_path() -> PathBuf {
    data_dir().join("license")
}

/// One an organization installed for everyone on the computer.
pub fn system_path() -> PathBuf {
    if cfg!(test) {
        return data_dir().join("system-license");
    }
    PathBuf::from(if cfg!(target_os = "macos") {
        "/Library/Application Support/TunnelDeck/license"
    } else {
        "/etc/tunneldeck/license"
    })
}

/// Fails with the reason, for people, when no new connection may open.
pub fn check_new_connection() -> Result<(), String> {
    status().refusal().map_or(Ok(()), Err)
}

#[cfg(not(feature = "licensing"))]
pub fn status() -> Status {
    Status::new(State::SelfBuilt)
}

#[cfg(not(feature = "licensing"))]
pub fn install(_text: &str) -> Result<Status, LicenseError> {
    Err(LicenseError::SelfBuilt)
}

#[cfg(not(feature = "licensing"))]
pub fn remove() -> Result<Status, LicenseError> {
    Err(LicenseError::SelfBuilt)
}

/// Where this copy stands. Counts the evaluation from the first time it is
/// asked.
#[cfg(feature = "licensing")]
pub fn status() -> Status {
    use state::{Build, Record};

    let record_path = data_dir().join("license-state.json");
    let record: Record = std::fs::read(&record_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let build = Build { line: LINE, released: key::Day::parse(LINE_RELEASED).unwrap_or(key::Day(0)), keys: key::KEYS };
    let (status, kept) =
        state::evaluate(key::Day::today(), &build, read(&user_path()), read(&system_path()), &record);
    if kept != record
        && let Ok(json) = serde_json::to_vec_pretty(&kept)
    {
        // unsaved, the evaluation counts from today again: no harm
        let _ = crate::store::write_private(&record_path, &json);
    }
    status
}

/// Checks a license and installs it for this user, in place of theirs.
#[cfg(feature = "licensing")]
pub fn install(text: &str) -> Result<Status, LicenseError> {
    let license = key::verify(text, key::KEYS).map_err(|e| LicenseError::Invalid(e.to_string()))?;
    crate::store::write_private(&user_path(), format!("{}\n", license.text).as_bytes()).map_err(LicenseError::Save)?;
    Ok(status())
}

/// Removes this user's license; one installed for the computer stays.
#[cfg(feature = "licensing")]
pub fn remove() -> Result<Status, LicenseError> {
    match std::fs::remove_file(user_path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(LicenseError::Remove(e)),
        _ => Ok(status()),
    }
}

/// A license file's text; none when there is no file.
#[cfg(feature = "licensing")]
fn read(path: &std::path::Path) -> state::Found {
    use std::io::Read;

    let mut text = String::new();
    match std::fs::File::open(path).and_then(|f| f.take(16 * 1024).read_to_string(&mut text)) {
        Ok(_) => Some(Ok(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some(Err(format!("could not read {}: {e}", path.display()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_is_this_versions() {
        assert!(env!("CARGO_PKG_VERSION").starts_with(&format!("{LINE}.")), "LINE and LINE_RELEASED need updating");
        #[cfg(feature = "licensing")]
        assert!(key::Day::parse(LINE_RELEASED).is_some());
    }

    #[test]
    fn only_a_copy_past_its_evaluation_or_its_thirty_days_refuses() {
        for state in [State::SelfBuilt, State::Trial, State::Licensed, State::Grace] {
            assert_eq!(Status::new(state).refusal(), None);
        }
        let mut over = Status::new(State::Required);
        over.reason = Some(Reason::TrialOver);
        assert_eq!(
            over.refusal().as_deref(),
            Some("the 60-day evaluation of TunnelDeck is over: a license is needed to connect")
        );
        assert!(!over.allows_new_connections());
    }

    #[cfg(not(feature = "licensing"))]
    #[test]
    fn a_self_built_copy_needs_no_license() {
        assert_eq!(status().state, State::SelfBuilt);
        assert!(check_new_connection().is_ok());
        assert!(matches!(install("TD1-x.y"), Err(LicenseError::SelfBuilt)));
    }
}
