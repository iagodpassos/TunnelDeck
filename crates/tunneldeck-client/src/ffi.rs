//! The C interface used by the Qt app, declared in `include/tunneldeck.h`.
//!
//! It is JSON in and JSON out, so the ABI stays at a couple of functions
//! while the messages evolve.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char};
use std::fmt::Display;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use serde::Serialize;
use serde_json::json;
use tunneldeck_core::apply::Routing;
use tunneldeck_core::cisco;
use tunneldeck_core::overview::{self, Overview};
use tunneldeck_core::profile::{Profile, Settings, StackParams};
use tunneldeck_core::secret::Secret;
use zeroize::Zeroize;

use crate::saml::Login;
use crate::service::{self, Endpoint, Status};
use crate::vault::VaultError;
use crate::{
    clean, collect, connect, credential, doctor, history, license, ovpn, paths, settings, store, update, vault,
};

#[derive(Serialize)]
struct State {
    version: &'static str,
    service: Status,
    license: license::Status,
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
    State {
        version: env!("CARGO_PKG_VERSION"),
        service,
        license: license::status(),
        overview: overview::build(&set, report, &sessions),
        problems,
    }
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

/// Where the app listens for `tunneldeckctl` (see [`crate::app_link`]), a
/// path to be released with [`td_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn td_app_link_path() -> *mut c_char {
    catch_unwind(|| CString::new(crate::app_link::path().into_os_string().into_encoded_bytes()).ok())
        .ok()
        .flatten()
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Removes what dead sessions left behind that TunnelDeck may remove (see
/// [`crate::clean`]). Takes a moment: call it off the main thread.
///
/// Returns `{"ok": true, "removed": [...], "failed": [...]}`, to be released
/// with [`td_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn td_clean() -> *mut c_char {
    guarded(|| {
        let settings = store::load(&paths::profiles()).map(|set| set.settings).unwrap_or_default();
        success(&clean::clean(&Endpoint::from_environment(), &settings))
    })
}

/// Waits until the service's connections change from `since`, a count it
/// returned before (0 the first time), or for about half a minute without
/// any. Blocks: call it from a thread of its own.
///
/// Returns `{"ok": true, "changes": n}`, after which the state is read
/// again and watched from `n`, or `{"ok": false, "error": "..."}`; release it
/// with [`td_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn td_watch(since: u64) -> *mut c_char {
    guarded(|| match service::watch(&Endpoint::from_environment(), since) {
        Ok(changes) => json!({"ok": true, "changes": changes}).to_string(),
        Err(e) => failure(e),
    })
}

/// The history of the connections the service keeps: those that were up,
/// or tried, at some point of `from..=to` (seconds since the epoch), oldest
/// first, and how the history is set.
///
/// Returns `{"ok": true, "records": [...], "marks": [...], "truncated": bool,
/// "enabled": bool, "keep_months": n}` (docs/ipc.md) or `{"ok": false,
/// "error": "..."}`; release it with [`td_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn td_history(from: u64, to: u64) -> *mut c_char {
    guarded(|| match history::read(&Endpoint::from_environment(), from, to) {
        Ok(found) => success(&found),
        Err(e) => failure(e),
    })
}

/// Switches the history on (`enabled` 1) or off (0), and sets for how many
/// months it is kept (0: for ever); a negative value leaves that one as it
/// is. Switching it off keeps what there is.
///
/// Returns `{"ok": true, "enabled": bool, "keep_months": n}`, how it stands,
/// or `{"ok": false, "error": "..."}`; release it with [`td_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn td_history_settings(enabled: i32, keep_months: i32) -> *mut c_char {
    guarded(|| {
        let enabled = (enabled >= 0).then_some(enabled != 0);
        match history::set(&Endpoint::from_environment(), enabled, u32::try_from(keep_months).ok()) {
            Ok(settings) => success(&settings),
            Err(e) => failure(e),
        }
    })
}

/// Erases the history, but for the connections that still last.
///
/// Returns `{"ok": true}` or `{"ok": false, "error": "..."}`; release it with
/// [`td_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn td_history_clear() -> *mut c_char {
    guarded(|| match history::clear(&Endpoint::from_environment()) {
        Ok(()) => json!({"ok": true}).to_string(),
        Err(e) => failure(e),
    })
}

/// Asks GitHub whether a newer TunnelDeck came out (see [`update`]). Blocks
/// for up to a quarter of a minute: call it off the main thread, and no more
/// often than the user would.
///
/// Returns `{"ok": true, "current": "0.2.0", "latest": "0.3.0", "newer": bool,
/// "url": "..."}` or `{"ok": false, "error": "..."}`; release it with
/// [`td_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn td_update_check() -> *mut c_char {
    guarded(|| match update::check() {
        Ok(found) => success(&found),
        Err(e) => failure(e),
    })
}

/// `value`, an object, with `"ok": true` added.
fn success(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::Object(mut map)) => {
            map.insert("ok".into(), json!(true));
            serde_json::Value::Object(map).to_string()
        }
        Ok(_) => failure("not an object"),
        Err(e) => failure(e),
    }
}

fn edit_failure(e: &settings::EditError) -> String {
    json!({"ok": false, "error": e.to_string(), "field": e.field()}).to_string()
}

fn guarded(f: impl FnOnce() -> String) -> *mut c_char {
    into_c(catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| failure("internal error")))
}

/// Installs a license for this user, as pasted or as its file holds it,
/// once it checks out. Returns the license's status (as `"license"` in
/// [`td_state_json`]) with `"ok": true`, or `{"ok": false, "error": "..."}`.
///
/// # Safety
///
/// `text` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_license_install(text: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let Some(text) = (unsafe { borrow(text) }) else { return into_c(failure("no license given")) };
    guarded(|| match license::install(text) {
        Ok(status) => success(&status),
        Err(e) => failure(e),
    })
}

/// Removes this user's license; one installed for the whole computer stays.
/// Returns as [`td_license_install`] does.
#[unsafe(no_mangle)]
pub extern "C" fn td_license_remove() -> *mut c_char {
    guarded(|| match license::remove() {
        Ok(status) => success(&status),
        Err(e) => failure(e),
    })
}

/// What the settings window starts from: the profiles, in the order of the
/// file, the settings they share, the defaults of what can be left blank
/// and the item's fields each stack reads. Returns that object with
/// `"ok": true`, or `{"ok": false, "error": "..."}`.
#[unsafe(no_mangle)]
pub extern "C" fn td_settings_json() -> *mut c_char {
    guarded(|| match settings::editable(&paths::profiles()) {
        Ok(editable) => success(&editable),
        Err(e) => failure(e),
    })
}

/// Saves a profile, given as `profiles.json` has it: in place of the one
/// whose id is `replacing`, or as a new one when that is null. Returns
/// `{"ok": true, "id": "..."}`, or a failure that names the `field` at
/// fault when there is one.
///
/// # Safety
///
/// Both must be null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_profile_put(profile_json: *const c_char, replacing: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let (json, replacing) = (unsafe { borrow(profile_json) }, unsafe { borrow(replacing) });
    guarded(|| {
        let profile: Profile = match json.map(serde_json::from_str) {
            Some(Ok(profile)) => profile,
            Some(Err(e)) => return failure(e),
            None => return failure("no profile given"),
        };
        match settings::put_profile(&paths::profiles(), profile, replacing) {
            Ok(id) => json!({"ok": true, "id": id}).to_string(),
            Err(e) => edit_failure(&e),
        }
    })
}

/// Reads an OpenVPN configuration someone was handed, with the files beside
/// it. Returns `{"ok": true, "name", "server", "needs_auth", "has_routing",
/// "has_credentials", "embedded": [...], "missing": [...], "problem"}`
/// (`problem` is why it would not connect, or null), or
/// `{"ok": false, "error": "..."}` when the file cannot be read.
///
/// # Safety
///
/// `path` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_ovpn_inspect(path: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let path = unsafe { borrow(path) };
    guarded(|| {
        let Some(path) = path else { return failure("no file given") };
        match ovpn::inspect(Path::new(path)) {
            Ok(found) => {
                let mut out = serde_json::to_value(&found).unwrap_or_else(|_| json!({}));
                out["ok"] = json!(true);
                out.to_string()
            }
            Err(e) => failure(e),
        }
    })
}

/// Keeps a copy of an OpenVPN configuration, with the files beside it put
/// inline, for a profile's `ovpn_file`. Returns `{"ok": true, "path": "..."}`
/// or `{"ok": false, "error": "..."}`. Removing the profile removes the copy.
///
/// # Safety
///
/// `path` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_ovpn_adopt(path: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let path = unsafe { borrow(path) };
    guarded(|| {
        let Some(path) = path else { return failure("no file given") };
        match ovpn::adopt(Path::new(path)) {
            Ok(copy) => json!({"ok": true, "path": copy.to_string_lossy()}).to_string(),
            Err(e) => failure(e),
        }
    })
}

/// Saves or removes the secrets of a saved profile kept on this computer,
/// given as `{"password": "...", "psk": null}`: a value saves it, null or
/// an empty one removes it. Returns as [`td_connect`] does; with
/// `"vault": "locked"` or `"missing"` when the passwords file needs its
/// master password, or a new one. The keychain may ask: call it off the
/// main thread.
///
/// # Safety
///
/// Both must be null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_profile_secrets_put(profile_id: *const c_char, secrets_json: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let (id, json) = (unsafe { borrow(profile_id) }, unsafe { borrow(secrets_json) });
    let Some(id) = id else { return into_c(failure("no profile given")) };
    guarded(|| {
        let secrets: BTreeMap<String, Option<Secret>> = match json.map(serde_json::from_str) {
            Some(Ok(secrets)) => secrets,
            // never quoted: it holds secrets
            Some(Err(_)) => return failure("the secrets are not valid JSON"),
            None => return failure("no secrets given"),
        };
        match settings::put_secrets(&paths::profiles(), id, secrets) {
            Ok(()) => json!({"ok": true}).to_string(),
            Err(e) => edit_failure(&e),
        }
    })
}

/// The passwords file, on a Linux without a keyring. `td_vault_create`
/// makes it, with this master password; `td_vault_unlock` opens it for as
/// long as this process runs, or until `td_vault_lock`; `td_vault_change`
/// gives the open one another master password. They return as
/// [`td_connect`] does; Argon2 takes a moment: call them off the main thread.
///
/// # Safety
///
/// `password` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_vault_create(password: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let password = unsafe { borrow(password) }.map(Secret::new);
    guarded(|| vault_done(password.as_ref().map(|p| vault::file::create(&vault::file_path(), p))))
}

/// See [`td_vault_create`].
///
/// # Safety
///
/// `password` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_vault_unlock(password: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let password = unsafe { borrow(password) }.map(Secret::new);
    guarded(|| vault_done(password.as_ref().map(|p| vault::file::unlock(&vault::file_path(), p))))
}

/// See [`td_vault_create`].
///
/// # Safety
///
/// `password` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_vault_change(password: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let password = unsafe { borrow(password) }.map(Secret::new);
    guarded(|| vault_done(password.as_ref().map(|p| vault::file::change(&vault::file_path(), p))))
}

/// See [`td_vault_create`].
#[unsafe(no_mangle)]
pub extern "C" fn td_vault_lock() -> *mut c_char {
    guarded(|| {
        vault::file::lock(&vault::file_path());
        json!({"ok": true}).to_string()
    })
}

fn vault_done(result: Option<Result<(), VaultError>>) -> String {
    match result {
        Some(Ok(())) => json!({"ok": true}).to_string(),
        Some(Err(e)) => failure(e),
        None => failure("no master password given"),
    }
}

/// Removes a profile. Returns as [`td_connect`] does.
///
/// # Safety
///
/// `profile_id` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_profile_remove(profile_id: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let Some(id) = (unsafe { borrow(profile_id) }) else { return into_c(failure("no profile given")) };
    guarded(|| match settings::remove_profile(&paths::profiles(), id) {
        Ok(()) => json!({"ok": true}).to_string(),
        Err(e) => edit_failure(&e),
    })
}

/// Saves the settings the profiles share, given as `profiles.json` has
/// them. Returns as [`td_profile_put`] does, without the id.
///
/// # Safety
///
/// `settings_json` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_settings_put(settings_json: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let json = unsafe { borrow(settings_json) };
    guarded(|| {
        let shared: Settings = match json.map(serde_json::from_str) {
            Some(Ok(shared)) => shared,
            Some(Err(e)) => return failure(e),
            None => return failure("no settings given"),
        };
        match settings::put_settings(&paths::profiles(), shared) {
            Ok(()) => json!({"ok": true}).to_string(),
            Err(e) => edit_failure(&e),
        }
    })
}

/// Reads the item of a profile, saved or not (given as `profiles.json` has
/// it), and tells which fields were found and what would stop it from
/// connecting; never a value. Blocks, for minutes if 1Password asks for
/// approval: call it off the main thread. Returns the check with
/// `"ok": true`, or a failure.
///
/// # Safety
///
/// `profile_json` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_profile_check(profile_json: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let json = unsafe { borrow(profile_json) };
    guarded(|| {
        let profile: Profile = match json.map(serde_json::from_str) {
            Some(Ok(profile)) => profile,
            Some(Err(e)) => return failure(e),
            None => return failure("no profile given"),
        };
        match settings::check(&paths::profiles(), &profile) {
            Ok(check) => success(&check),
            Err(e) => failure(e),
        }
    })
}

/// Attaches the OpenVPN configuration in `path` to the 1Password item of a
/// profile, saved or not (given as `profiles.json` has it), with the files
/// beside it inline and in place of the one the item had. Blocks, for
/// minutes if 1Password asks for approval: call it off the main thread.
/// Returns `{"ok": true, "name", "size", "embedded": [...]}` or a failure.
///
/// # Safety
///
/// `profile_json` and `path` must each be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn td_ovpn_store(profile_json: *const c_char, path: *const c_char) -> *mut c_char {
    // SAFETY: per the contract above.
    let (json, path) = unsafe { (borrow(profile_json), borrow(path)) };
    guarded(|| {
        let profile: Profile = match json.map(serde_json::from_str) {
            Some(Ok(profile)) => profile,
            Some(Err(e)) => return failure(e),
            None => return failure("no profile given"),
        };
        let Some(path) = path else { return failure("no file given") };
        let set = store::load(&paths::profiles()).unwrap_or_default();
        match ovpn::store(&set, &profile, Path::new(path)) {
            Ok(stored) => success(&stored),
            Err(e) => failure(e),
        }
    })
}

/// The programs the connections depend on, where they are and their
/// version: `{"ok": true, "tools": [...]}`. Runs each of them: call it off
/// the main thread.
#[unsafe(no_mangle)]
pub extern "C" fn td_tools_json() -> *mut c_char {
    guarded(|| {
        let set = store::load(&paths::profiles()).unwrap_or_default();
        json!({"ok": true, "tools": doctor::tools(&set.settings)}).to_string()
    })
}

fn into_c(json: String) -> *mut c_char {
    CString::new(json).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// With `"vault": "locked"` or `"missing"` when the passwords file needs its
/// master password, or a new one: the app asks for it and tries again.
fn failure(e: impl Display) -> String {
    let error = e.to_string();
    let mut out = json!({"ok": false, "error": error});
    if error.contains(&VaultError::Locked.to_string()) {
        out["vault"] = json!("locked");
    } else if error.contains(&VaultError::NoFile.to_string()) {
        out["vault"] = json!("missing");
    }
    out.to_string()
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
    // before the login: it would be for nothing
    connect::licensed().map_err(|e| e.to_string())?;
    // before 1Password asks for anything: the service may not be able to
    // connect, and the login would be for nothing
    service::ready(&Endpoint::from_environment()).map_err(|e| e.to_string())?;
    // before the gateway hands out a login: approving this may take a while;
    // the item has the routes too
    let item = credential::fetch(&set, profile).map_err(|e| e.to_string())?;
    let routing = connect::routing(&set, profile, &item).map_err(|e| connect::in_its_words(profile, e).to_string())?;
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
        yard.set_state(SessionState::NeedsCode { until: 1_764_700_120, kind: None, prompt: None });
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
            license: license::Status {
                state: license::State::Licensed,
                until: None,
                days_left: None,
                reason: None,
                license: Some(license::Summary {
                    id: "TD-TEST-0001".into(),
                    kind: license::Kind::Individual,
                    name: "Ana Example".into(),
                    email: "ana@example.com".into(),
                    org: None,
                    seats: 1,
                    updates_until: "2028-01-10".into(),
                    updates_ended: false,
                    covers: true,
                    system: false,
                }),
                problem: None,
                line_released: "2027-06-01",
                buy_url: license::BUY_URL,
            },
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

    /// What the settings window is given, in a file its tests read too.
    /// Regenerate it with `UPDATE_FIXTURES=1 cargo test`.
    #[test]
    fn settings_match_the_fixture_of_the_app() {
        use std::path::Path;

        use tunneldeck_core::onepassword::Item;

        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../app/tests/settings.json");
        let set: tunneldeck_core::profile::ProfileSet = serde_json::from_str(
            r#"{"version": 1, "settings": {"always_local_hosts": ["192.0.2.53"]}, "profiles": [
                {"id": "branch", "name": "Branch & Co", "stack": "openvpn",
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Branch"}},
                {"id": "head-office", "name": "Head Office", "primary": true, "stack": "cisco",
                 "server": "vpn.example.com", "usergroup": "STAFF", "aliases": {"routes": "subnet"},
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Head Office"}},
                {"id": "acme", "name": "Acme", "stack": "forti", "aliases": {"port": "porta"},
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Acme", "account": "acme"}},
                {"id": "lab", "name": "Lab", "stack": "ipsec", "ike": "aes256-sha256-modp2048", "esp": "aes256-sha256",
                 "credential": {"source": "1password", "vault": "Work", "item": "VPN Lab"}},
                {"id": "depot", "name": "Depot", "stack": "forti",
                 "credential": {"source": "local", "fields": {"host": "vpn.depot.example", "username": "bob",
                                "routes": "10.30.0.0/16"}}}]}"#,
        )
        .unwrap();
        let acme = set.get("acme").unwrap().clone();
        let item = Item::parse(
            r#"{"title": "VPN Acme", "fields": [
                {"id": "a", "label": "host", "value": "vpn.example.com"},
                {"id": "b", "label": "porta", "value": "10443"},
                {"id": "c", "label": "username", "value": "alice"},
                {"id": "d", "label": "routes", "value": "10.1.0.0/16 10.2.0.0/16"},
                {"id": "e", "label": "dns_domain", "value": "corp.example"}]}"#,
        )
        .unwrap();
        let check = settings::check_item(&set, &acme, &item);
        let tools = vec![
            doctor::Tool {
                name: "op",
                stacks: vec![],
                path: Some("/opt/homebrew/bin/op".into()),
                version: Some("2.30.0".into()),
                service: None,
            },
            doctor::Tool {
                name: "openvpn",
                stacks: vec![tunneldeck_core::profile::Stack::OpenVpn],
                path: Some("/opt/homebrew/sbin/openvpn".into()),
                version: Some("OpenVPN 2.7.1 arm64-apple-darwin".into()),
                // Homebrew updated it after the service copied it
                service: Some(doctor::ServiceTool { copy: true, version: Some("2.7.0".into()), current: false }),
            },
            doctor::Tool {
                name: "charon",
                stacks: vec![tunneldeck_core::profile::Stack::Ipsec],
                path: None,
                version: None,
                service: None,
            },
        ];
        let secrets = settings::Secrets {
            vault: vault::State { kind: vault::Kind::Keychain, file: None },
            stored: BTreeMap::from([("depot".to_owned(), vec!["password".to_owned()])]),
            error: None,
        };
        let editable = settings::editable_of(
            set,
            Path::new("/Users/someone/Library/Application Support/TunnelDeck/profiles.json"),
            Some(Path::new("/opt/homebrew/bin/op")),
            secrets,
        );
        let parse = |s: String| serde_json::from_str::<serde_json::Value>(&s).unwrap();
        let fixture = json!({
            "editable": parse(success(&editable)),
            "check": parse(success(&check)),
            "tools": json!({"ok": true, "tools": tools}),
        });
        let text = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            std::fs::write(path, &text).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), text);
    }

    /// Only what fails before the file is read: the real one is the user's.
    #[test]
    fn settings_calls_fail_cleanly() {
        let read = |ptr: *mut c_char| {
            // SAFETY: just returned by this library, and released only once.
            let v: serde_json::Value = unsafe {
                let v = serde_json::from_str(CStr::from_ptr(ptr).to_str().unwrap()).unwrap();
                td_string_free(ptr);
                v
            };
            assert_eq!(v["ok"], false, "{v}");
            assert!(v["error"].is_string());
        };
        // SAFETY: valid arguments.
        unsafe {
            read(td_profile_put(std::ptr::null(), std::ptr::null()));
            read(td_profile_put(c"{".as_ptr(), std::ptr::null()));
            read(td_profile_put(cr#"{"id": "x", "name": "X", "stack": "nope"}"#.as_ptr(), c"x".as_ptr()));
            read(td_profile_remove(std::ptr::null()));
            read(td_settings_put(cr#"{"always_local_hosts": ["not an address"]}"#.as_ptr()));
            read(td_profile_check(c"[]".as_ptr()));
        }
        assert_eq!(success(&json!({"a": 1})), r#"{"a":1,"ok":true}"#);
        assert!(success(&json!([1])).contains(r#""ok":false"#));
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
