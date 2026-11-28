//! The C interface used by the Qt app, declared in `include/tunneldeck.h`.
//!
//! It is JSON in and JSON out, so the ABI stays at a couple of functions
//! while the messages evolve.

use std::ffi::{CString, c_char};
use std::panic::catch_unwind;

use serde::Serialize;
use tunneldeck_core::overview::{self, Overview};

use crate::service::{self, Endpoint, Status};
use crate::{collect, paths, store};

#[derive(Serialize)]
struct State {
    version: &'static str,
    service: Status,
    #[serde(flatten)]
    overview: Overview,
    /// What could not be read; the rest is still valid.
    problems: Vec<String>,
}

fn state() -> State {
    let mut problems = Vec::new();
    let set = store::load(&paths::profiles()).unwrap_or_else(|e| {
        problems.push(e.to_string());
        Default::default()
    });
    let (report, failed) = collect::audit(&set.settings);
    problems.extend(failed);
    State {
        version: env!("CARGO_PKG_VERSION"),
        service: service::status(&Endpoint::from_environment()),
        overview: overview::build(&set, report),
        problems,
    }
}

/// Everything the main window and the tray menu show. Takes a moment (it
/// runs `scutil` and may wait for the service): call it off the main thread.
///
/// Returns a JSON object to be released with [`td_string_free`], or null if
/// it failed.
#[unsafe(no_mangle)]
pub extern "C" fn td_state_json() -> *mut c_char {
    // a panic must not unwind into C++
    catch_unwind(|| serde_json::to_string(&state()).ok().and_then(|json| CString::new(json).ok()))
        .ok()
        .flatten()
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Releases a string returned by this library. Null is ignored.
///
/// # Safety
///
/// `s` must be null or a pointer obtained from this library and not yet
/// released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: per the contract above, it came from CString::into_raw.
        drop(unsafe { CString::from_raw(s) });
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use tunneldeck_core::audit::{DirtKind, External, Report};
    use tunneldeck_core::profile::Stack;

    use super::*;

    /// The app's tests read this same file, so neither side can change the
    /// format alone. Regenerate it with `UPDATE_FIXTURES=1 cargo test`.
    #[test]
    fn state_matches_the_fixture_of_the_app() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../app/tests/state.json");
        let profile = |id: &str, name: &str, rest: &str| {
            format!(
                r#"{{"id": "{id}", "name": "{name}", {rest},
                    "credential": {{"source": "1password", "vault": "Work", "item": "VPN {name}"}}}}"#
            )
        };
        let profiles = [
            profile("branch", "Branch & Co", r#""stack": "openvpn""#),
            profile("head-office", "Head Office",
                r#""stack": "cisco", "server": "vpn.example.com", "usergroup": "STAFF", "primary": true"#),
            profile("lab", "Lab", r#""stack": "ipsec", "ike": "aes256-sha256-modp2048", "esp": "aes256-sha256""#),
        ];
        let set = serde_json::from_str(&format!(r#"{{"version": 1, "profiles": [{}]}}"#, profiles.join(","))).unwrap();
        let external = |stack, conn: Option<&str>, iface: Option<&str>| External {
            stack,
            conn: conn.map(Into::into),
            iface: iface.map(Into::into),
            pid: None,
        };
        let report = Report {
            external: vec![
                external(Stack::OpenVpn, Some("vpn-branch"), Some("utun8")),
                external(Stack::Forti, None, None),
                external(Stack::Cisco, None, None),
            ],
            dirt: vec![
                DirtKind::DeadResolver { iface: "utun9".into() }.into(),
                DirtKind::StaleSession { conn: "old".into(), iface: "utun5".into() }.into(),
            ],
        };
        let state = State {
            version: "1.2.3",
            service: Status::Running { version: "1.2.3".into(), pid: 42, uptime_secs: 60, dev: true },
            overview: overview::build(&set, report),
            problems: vec!["something could not be read".into()],
        };
        let json = serde_json::to_string_pretty(&state).unwrap() + "\n";
        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            std::fs::write(path, &json).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), json);
    }

    #[test]
    fn state_is_valid_json_with_the_fields_the_app_reads() {
        let ptr = td_state_json();
        assert!(!ptr.is_null());
        // SAFETY: just returned by td_state_json, and released only once.
        let json = unsafe {
            let json = CStr::from_ptr(ptr).to_str().unwrap().to_owned();
            td_string_free(ptr);
            td_string_free(std::ptr::null_mut());
            json
        };
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        for field in ["profiles", "unmatched", "dirt", "problems"] {
            assert!(v[field].is_array(), "{field}");
        }
        assert!(v["service"]["state"].is_string());
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    }
}
