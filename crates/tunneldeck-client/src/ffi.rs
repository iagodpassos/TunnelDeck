//! The C interface used by the Qt app, declared in `include/tunneldeck.h`.
//!
//! It is JSON in and JSON out, so the ABI stays at a couple of functions
//! while the messages evolve.

use std::ffi::{CStr, CString, c_char};
use std::fmt::Display;
use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::Serialize;
use serde_json::json;
use tunneldeck_core::apply::Routing;
use tunneldeck_core::cisco;
use tunneldeck_core::overview::{self, Overview};
use tunneldeck_core::profile::{Profile, StackParams};
use tunneldeck_core::secret::Secret;
use zeroize::Zeroize;

use crate::saml::Login;
use crate::service::{self, Endpoint, Status};
use crate::{collect, connect, onepassword, paths, store};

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
    let endpoint = Endpoint::from_environment();
    let service = service::status(&endpoint);
    let sessions = match service {
        Status::Running { .. } => service::sessions(&endpoint).unwrap_or_else(|e| {
            problems.push(e.to_string());
            Vec::new()
        }),
        _ => Vec::new(),
    };
    let own: Vec<u32> = sessions.iter().filter_map(|s| s.pid).collect();
    let (report, failed) = collect::audit(&set.settings, &own);
    problems.extend(failed);
    State { version: env!("CARGO_PKG_VERSION"), service, overview: overview::build(&set, report, &sessions), problems }
}

fn done(result: Result<(), String>) -> *mut c_char {
    into_c(match result {
        Ok(()) => json!({"ok": true}).to_string(),
        Err(e) => failure(e),
    })
}

/// Connects a profile: reads its credentials (1Password may ask for
/// approval) and hands the connection to the service. Blocks, for minutes
/// if 1Password asks: call it off the main thread. How the connection goes
/// shows in [`td_state_json`].
///
/// Returns `{"ok": true}` or `{"ok": false, "error": "..."}`, to be released
/// with [`td_string_free`].
///
/// # Safety
///
/// `profile_id` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_connect(profile_id: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let Some(id) = (unsafe { borrow(profile_id) }) else { return into_c(failure("no profile given")) };
    let result = catch_unwind(|| {
        let set = store::load(&paths::profiles()).map_err(|e| e.to_string())?;
        connect::connect(&Endpoint::from_environment(), &set, id).map_err(|e| e.to_string())
    });
    done(result.unwrap_or_else(|_| Err("internal error".into())))
}

/// Disconnects a profile, or dismisses its failed connection. Returns as
/// [`td_connect`] does.
///
/// # Safety
///
/// `profile_id` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_disconnect(profile_id: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let Some(id) = (unsafe { borrow(profile_id) }) else { return into_c(failure("no profile given")) };
    let result = catch_unwind(|| connect::disconnect(&Endpoint::from_environment(), id).map_err(|e| e.to_string()));
    done(result.unwrap_or_else(|_| Err("internal error".into())))
}

/// Gives a connection the one-time code it waits for. Returns as
/// [`td_connect`] does.
///
/// # Safety
///
/// Both must be null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_answer(profile_id: *const c_char, code: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let (Some(id), Some(code)) = (unsafe { borrow(profile_id) }, unsafe { borrow(code) }) else {
        return into_c(failure("no profile or code given"));
    };
    let result = catch_unwind(|| connect::answer(&Endpoint::from_environment(), id, code).map_err(|e| e.to_string()));
    done(result.unwrap_or_else(|_| Err("internal error".into())))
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

fn into_c(json: String) -> *mut c_char {
    CString::new(json).map_or(std::ptr::null_mut(), CString::into_raw)
}

fn failure(e: impl Display) -> String {
    json!({"ok": false, "error": e.to_string()}).to_string()
}

/// # Safety
///
/// `s` must be null or a valid C string that outlives the result.
unsafe fn borrow<'a>(s: *const c_char) -> Option<&'a str> {
    // SAFETY: per the contract above.
    (!s.is_null()).then(|| unsafe { CStr::from_ptr(s) }.to_str().ok()).flatten()
}

/// A SAML login between [`td_saml_begin`] and [`td_saml_finish`] or
/// [`td_saml_cancel`], with what the connection will need once it is over.
pub struct TdSamlLogin {
    profile: Profile,
    routing: Routing,
    login: Login,
    password: Option<Secret>,
}

#[derive(Serialize)]
struct Begun<'a> {
    ok: bool,
    id: &'a str,
    name: &'a str,
    login_url: &'a str,
    final_url: &'a str,
    token_cookie: &'a str,
    error_cookie: Option<&'a str>,
    idp_hosts: Vec<String>,
    user_agent: Option<String>,
    username: Option<String>,
    has_password: bool,
}

fn saml_begin(profile_id: &str) -> Result<(String, TdSamlLogin), String> {
    let set = store::load(&paths::profiles()).map_err(|e| e.to_string())?;
    let profile = set.get(profile_id).ok_or_else(|| format!("there is no profile {profile_id:?}"))?;
    let StackParams::Cisco { server, usergroup, idp_hosts, web_user_agent, .. } = &profile.params else {
        return Err(format!("{} does not log in with SAML", profile.name));
    };
    // before 1Password asks for anything: the service may not be able to
    // connect, and the login would be for nothing
    service::ready(&Endpoint::from_environment()).map_err(|e| e.to_string())?;
    // before the gateway hands out a login: approving this may take a while;
    // the item has the routes too
    let item = onepassword::fetch(&set.settings, &profile.credential).map_err(|e| e.to_string())?;
    let routing = connect::routing(&set, profile, &item).map_err(|e| e.to_string())?;
    let username = item.resolve("username", &profile.aliases).map(|u| u.expose().to_owned());
    let password = item.resolve("password", &profile.aliases).cloned();
    drop(item);
    let login = Login::begin(server, usergroup).map_err(|e| e.to_string())?;
    let saml = login.saml();
    let begun = Begun {
        ok: true,
        id: &profile.id,
        name: &profile.name,
        login_url: &saml.login_url,
        final_url: &saml.final_url,
        token_cookie: &saml.token_cookie,
        error_cookie: saml.error_cookie.as_deref(),
        idp_hosts: cisco::idp_hosts(idp_hosts),
        user_agent: cisco::web_user_agent(web_user_agent.as_deref()),
        has_password: password.is_some(),
        username,
    };
    let json = serde_json::to_string(&begun).map_err(|e| e.to_string())?;
    Ok((json, TdSamlLogin { profile: profile.clone(), routing, login, password }))
}

/// Starts connecting a Cisco profile, with a SAML login: checks that the
/// service is there, reads the profile's item from 1Password (the account
/// and the routes) and asks the gateway how to log in. Blocks, for minutes if 1Password asks
/// for approval: call it off the main thread.
///
/// Returns a JSON object. When it holds `"ok": true`, `*login` receives the
/// login, to be given to [`td_saml_finish`] or [`td_saml_cancel`].
///
/// # Safety
///
/// `profile_id` must be a valid C string and `login` a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_saml_begin(profile_id: *const c_char, login: *mut *mut TdSamlLogin) -> *mut c_char {
    if login.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: per the contract above.
    unsafe { *login = std::ptr::null_mut() };
    // SAFETY: per the contract above.
    let Some(profile_id) = (unsafe { borrow(profile_id) }) else { return into_c(failure("no profile given")) };
    let result = catch_unwind(AssertUnwindSafe(|| saml_begin(profile_id))).unwrap_or_else(|_| Err("internal error".into()));
    match result {
        Ok((json, started)) => {
            // SAFETY: per the contract above.
            unsafe { *login = Box::into_raw(Box::new(started)) };
            into_c(json)
        }
        Err(e) => into_c(failure(e)),
    }
}

/// The password to fill in the login page with, or null. Release it with
/// [`td_secret_free`].
///
/// # Safety
///
/// `login` must come from [`td_saml_begin`] and not be finished or cancelled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_saml_password(login: *const TdSamlLogin) -> *mut c_char {
    // SAFETY: per the contract above.
    let Some(login) = (unsafe { login.as_ref() }) else { return std::ptr::null_mut() };
    login
        .password
        .as_ref()
        .and_then(|p| CString::new(p.expose()).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

fn saml_finish(started: TdSamlLogin, token: &Secret) -> Result<String, String> {
    let TdSamlLogin { profile, routing, login, .. } = started;
    let session = login.finish(token).map_err(|e| e.to_string())?;
    let message = session.message.clone();
    let request = connect::cisco_request(&profile, routing, session).map_err(|e| e.to_string())?;
    let client = service::ready(&Endpoint::from_environment()).map_err(|e| e.to_string())?;
    connect::send(client, request).map_err(|e| e.to_string())?;
    Ok(json!({"ok": true, "message": message}).to_string())
}

/// Trades the token the browser got for the session and hands it to the
/// service, which connects. Blocks: call it off the main thread. Takes
/// `login` whatever the outcome. Returns as [`td_connect`] does, with what
/// the gateway said, if anything, in `message`; how the connection goes
/// then shows in [`td_state_json`].
///
/// # Safety
///
/// `login` must come from [`td_saml_begin`] and not be finished or
/// cancelled; `token` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_saml_finish(login: *mut TdSamlLogin, token: *const c_char) -> *mut c_char {
    if login.is_null() {
        return into_c(failure("no login given"));
    }
    // SAFETY: per the contract above, it came from Box::into_raw.
    let started = unsafe { Box::from_raw(login) };
    // SAFETY: per the contract above.
    let Some(token) = (unsafe { borrow(token) }).filter(|t| !t.is_empty()).map(Secret::new) else {
        return into_c(failure("the browser returned no token"));
    };
    let result = catch_unwind(AssertUnwindSafe(|| saml_finish(*started, &token))).unwrap_or_else(|_| Err("internal error".into()));
    into_c(result.unwrap_or_else(failure))
}

/// Abandons a login. Null is ignored.
///
/// # Safety
///
/// `login` must be null or come from [`td_saml_begin`] and not be finished
/// or cancelled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_saml_cancel(login: *mut TdSamlLogin) {
    if !login.is_null() {
        // SAFETY: per the contract above, it came from Box::into_raw.
        drop(unsafe { Box::from_raw(login) });
    }
}

/// Wipes and releases a secret returned by this library. Null is ignored.
///
/// # Safety
///
/// `s` must be null or a pointer obtained from this library and not yet
/// released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_secret_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: per the contract above, it came from CString::into_raw.
        let mut bytes = unsafe { CString::from_raw(s) }.into_bytes_with_nul();
        bytes.zeroize();
    }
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

    fn sessions() -> Vec<tunneldeck_core::session::SessionInfo> {
        use tunneldeck_core::apply::Warning;
        use tunneldeck_core::session::{SessionInfo, SessionState};
        let mut depot = SessionInfo::new("depot", "Depot", Stack::OpenVpn);
        depot.set_state(SessionState::Connected);
        depot.iface = Some("utun9".into());
        depot.pid = Some(4242);
        depot.routes = vec!["10.50.0.0/16".parse().unwrap(), "10.60.0.53/32".parse().unwrap()];
        depot.dns_domains = vec!["corp.example".into()];
        depot.warnings = vec![Warning::NoDnsServers];
        depot.pushed = Some(tunneldeck_core::openvpn::push::Pushed {
            routes: vec!["10.50.0.0/16".parse().unwrap(), "10.70.0.0/16".parse().unwrap()],
            dns: vec!["10.50.0.53".parse().unwrap()],
            domains: vec!["corp.example".into()],
            redirect_gateway: true,
        });
        depot.dropped = vec![tunneldeck_core::openvpn::config::Dropped {
            line: 7,
            directive: "route-delay".into(),
            reason: tunneldeck_core::openvpn::config::DropReason::Routing,
        }];
        let mut store = SessionInfo::new("store", "Store", Stack::OpenVpn);
        store.set_state(SessionState::Failed { reason: "the server refused the username or password".into() });
        let mut yard = SessionInfo::new("yard", "Yard", Stack::Forti);
        yard.set_state(SessionState::NeedsCode { until: 1_764_700_120 });
        for s in [&mut depot, &mut store, &mut yard] {
            s.since = 1_764_700_000;
        }
        vec![depot, store, yard]
    }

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
            profile("depot", "Depot", r#""stack": "openvpn""#),
            profile("store", "Store", r#""stack": "openvpn""#),
            profile("yard", "Yard", r#""stack": "forti""#),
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
            overview: overview::build(&set, report, &sessions()),
            problems: vec!["something could not be read".into()],
        };
        let json = serde_json::to_string_pretty(&state).unwrap() + "\n";
        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            std::fs::write(path, &json).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), json);
    }

    #[test]
    fn saml_calls_fail_cleanly() {
        let mut login: *mut TdSamlLogin = std::ptr::dangling_mut();
        // SAFETY: valid arguments; each result is released once.
        unsafe {
            let json = td_saml_begin(c"no-such-profile".as_ptr(), &mut login);
            assert!(login.is_null());
            let v: serde_json::Value = serde_json::from_str(CStr::from_ptr(json).to_str().unwrap()).unwrap();
            assert_eq!(v["ok"], false);
            assert!(v["error"].is_string());
            td_string_free(json);

            let json = td_saml_finish(std::ptr::null_mut(), c"t".as_ptr());
            assert!(CStr::from_ptr(json).to_str().unwrap().contains(r#""ok":false"#));
            td_string_free(json);
            assert!(td_saml_password(std::ptr::null()).is_null());
            assert!(td_saml_begin(c"x".as_ptr(), std::ptr::null_mut()).is_null());
            td_saml_cancel(std::ptr::null_mut());
            td_secret_free(std::ptr::null_mut());
            td_secret_free(CString::new("secret").unwrap().into_raw());
        }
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
