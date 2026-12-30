//! Command line companion of TunnelDeck.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{fmt, fs, io};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use tunneldeck_client::service::{self, Endpoint, Status};
use tunneldeck_client::connect::ConnectError;
use tunneldeck_client::credential::{self, CredentialError};
use tunneldeck_client::settings::{self, EditError};
use tunneldeck_client::vault::{self, VaultError};
use tunneldeck_client::license::{self, Reason};
use tunneldeck_client::{app_link, collect, connect, doctor, ovpn, paths, saml, store};
use tunneldeck_core::cisco;
use tunneldeck_core::overview::{self, State};
use tunneldeck_core::profile::{RoutingMode, StackParams};
use tunneldeck_core::secret::Secret;
use tunneldeck_core::session::{CodeKind, SessionInfo, SessionState};
use tunneldeck_core::snapshot::{self, NetworkSnapshot};
use tunneldeck_core::{import, validate};

/// `println!` panics when the reader goes away, as in `tunneldeckctl | head`.
macro_rules! outln {
    ($($arg:tt)*) => { print_line(format_args!($($arg)*)) };
}

fn print_line(line: fmt::Arguments<'_>) {
    if writeln!(io::stdout(), "{line}").is_err() {
        std::process::exit(1);
    }
}

#[derive(Parser)]
#[command(name = "tunneldeckctl", version, about = "Command line companion of TunnelDeck")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show the service, the profiles and what is connected
    Status {
        /// Socket of a development service (tunneldeckd --dev)
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Look for leftovers of dead VPN sessions (fails if there are any)
    Audit {
        #[arg(long)]
        json: bool,
    },
    /// Remove the leftovers that are TunnelDeck's to remove (the audit
    /// lists the rest)
    Clean {
        /// Socket of a development service (tunneldeckd --dev)
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Save the network state, or compare it with a saved one
    #[command(subcommand)]
    Snapshot(SnapshotCmd),
    /// Import profiles from a folder of shell wrappers (shows them only,
    /// unless --write is given)
    Import {
        dir: PathBuf,
        /// vpn-dns.conf whose HOME_DNS must always stay local
        #[arg(long)]
        dns_conf: Option<PathBuf>,
        /// Id of the always-on profile, listed first
        #[arg(long)]
        primary: Option<String>,
        /// Save to profiles.json, which must not have profiles yet
        #[arg(long)]
        write: bool,
    },
    /// Read a profile's credentials and show which fields are filled
    /// (never their values); 1Password may ask for approval
    Fetch { profile: String },
    /// Save a secret of a profile kept on this computer, typed without
    /// echo (or read from the standard input); an empty one removes it
    Secret {
        profile: String,
        /// password or psk
        #[arg(default_value = "password")]
        field: String,
    },
    /// Attach an OpenVPN configuration to a profile's 1Password item, with
    /// the files beside it inline, in place of the one the item has;
    /// 1Password may ask for approval
    OvpnStore { profile: String, file: PathBuf },
    /// Ask the gateway of a SAML profile how it logs in, without logging in
    SamlCheck { profile: String },
    /// Connect a profile through the service; 1Password may ask for approval.
    /// One that signs in through a browser (Cisco) connects through the app,
    /// which is opened if it is not running
    Connect {
        profile: String,
        /// Return once the service has accepted, without waiting
        #[arg(long)]
        no_wait: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Give a connection the one-time code it waits for, read from the
    /// standard input
    Answer {
        profile: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Disconnect a profile, or dismiss its failed connection
    Disconnect {
        profile: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Show the service's connections in detail
    Sessions {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Show the connections of the last days as the service wrote them
    /// down, or change how it keeps them
    History {
        /// How far back to show
        #[arg(long, default_value_t = 90)]
        days: u32,
        /// Only this profile's
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        json: bool,
        /// Write the connections down from now on
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Stop writing them down; what there is stays
        #[arg(long)]
        disable: bool,
        /// Keep this many months (0: for ever)
        #[arg(long, value_name = "MONTHS")]
        keep: Option<u32>,
        /// Erase the history
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Check the programs TunnelDeck depends on
    Doctor,
    /// Ask GitHub whether a newer TunnelDeck came out (nothing is installed)
    Update,
    /// Show the license, or install or remove this user's
    #[command(subcommand)]
    License(LicenseCmd),
}

#[derive(Subcommand)]
enum LicenseCmd {
    /// Where this copy stands: its evaluation, its license (fails when no
    /// new connection opens)
    Status,
    /// Install a license for this user, from its file or, with "-", from the
    /// standard input
    Install { file: PathBuf },
    /// Remove this user's license (one installed for the whole computer stays)
    Remove,
}

#[derive(Subcommand)]
enum SnapshotCmd {
    Save { name: String },
    /// Fails if anything changed since the snapshot
    Diff { name: String },
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Cmd::Status { socket } => status(socket),
        Cmd::Audit { json } => audit(json),
        Cmd::Clean { socket } => clean(&endpoint(socket)),
        Cmd::Snapshot(SnapshotCmd::Save { name }) => snapshot_save(&name),
        Cmd::Snapshot(SnapshotCmd::Diff { name }) => snapshot_diff(&name),
        Cmd::Import { dir, dns_conf, primary, write } => {
            import_profiles(&dir, dns_conf.as_deref(), primary.as_deref(), write)
        }
        Cmd::Fetch { profile } => fetch(&profile),
        Cmd::Secret { profile, field } => put_secret(&profile, &field),
        Cmd::OvpnStore { profile, file } => ovpn_store(&profile, &file),
        Cmd::SamlCheck { profile } => saml_check(&profile),
        Cmd::Connect { profile, no_wait, socket } => connect_profile(&profile, !no_wait, &endpoint(socket)),
        Cmd::Answer { profile, socket } => answer(&profile, &endpoint(socket)),
        Cmd::Disconnect { profile, socket } => disconnect_profile(&profile, &endpoint(socket)),
        Cmd::Sessions { json, socket } => sessions(json, &endpoint(socket)),
        Cmd::History { days, profile, json, enable, disable, keep, clear, socket } => {
            let enabled = if enable { Some(true) } else { disable.then_some(false) };
            let endpoint = endpoint(socket);
            if enabled.is_some() || keep.is_some() || clear {
                history_change(enabled, keep, clear, &endpoint)
            } else {
                history(days, profile.as_deref(), json, &endpoint)
            }
        }
        Cmd::Doctor => doctor(),
        Cmd::Update => update(),
        Cmd::License(LicenseCmd::Status) => license_status(),
        Cmd::License(LicenseCmd::Install { file }) => license_install(&file),
        Cmd::License(LicenseCmd::Remove) => license_remove(),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("tunneldeckctl: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn warn(problems: &[String]) {
    for p in problems {
        eprintln!("warning: {p}");
    }
}

fn endpoint(socket: Option<PathBuf>) -> Endpoint {
    socket.map_or_else(Endpoint::from_environment, Endpoint::dev)
}

fn describe(s: &SessionInfo) -> String {
    let state = match &s.state {
        SessionState::Starting => "starting".to_owned(),
        SessionState::Connecting { step } => format!("connecting ({})", step.to_lowercase().replace('_', " ")),
        SessionState::Connected if s.discovery => "connected, discovery (nothing applied)".to_owned(),
        SessionState::Connected => format!("connected, {} route(s)", s.routes.len()),
        SessionState::Reconnecting { reason } => format!("reconnecting ({reason})"),
        SessionState::NeedsCode { until, kind, .. } => {
            let left = until.saturating_sub(tunneldeck_core::session::now());
            let code = match kind {
                Some(CodeKind::Totp) => "the code of the authenticator app",
                None => "the one-time code",
            };
            format!("waiting for {code} ({left} s left)")
        }
        SessionState::Disconnecting => "disconnecting".to_owned(),
        SessionState::Failed { reason } => format!("failed: {reason}"),
        SessionState::Expired { reason } => format!("expired: {reason}"),
    };
    match &s.iface {
        Some(iface) if !s.state.is_over() => format!("{state} ({iface})"),
        _ => state,
    }
}

fn status(socket: Option<PathBuf>) -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    let endpoint = endpoint(socket);
    let status = service::status(&endpoint);
    let sessions = match status {
        Status::Running { .. } => service::sessions(&endpoint)?,
        _ => Vec::new(),
    };
    match status {
        Status::Running { version, pid, uptime_secs, dev } => {
            let dev = if dev { ", development" } else { "" };
            outln!("Service: running ({version}, pid {pid}, up {uptime_secs} s{dev})");
        }
        Status::NotRunning { reason } => outln!("Service: {reason}"),
        Status::Outdated { version } => outln!("Service: version {version} speaks another protocol, update it"),
        Status::Unauthorized { version } => {
            outln!("Service: running ({version}), but this program is not registered with it")
        }
        Status::Failed { reason } => outln!("Service: {reason}"),
    }
    outln!("License: {}", license_line(&license::status()));

    let own: Vec<u32> = sessions.iter().filter_map(|s| s.pid).collect();
    let (report, problems) = collect::audit(&set.settings, &own);
    let o = overview::build(&set, report, &sessions);
    outln!("\nProfiles:");
    if o.profiles.is_empty() {
        outln!("  none (see: tunneldeckctl import --help)");
    }
    for p in &o.profiles {
        let state = match (&p.state, &p.iface) {
            (State::Disconnected, _) => "-".to_owned(),
            (State::External, Some(iface)) => format!("connected outside TunnelDeck ({iface})"),
            (State::External, None) => "connected outside TunnelDeck".to_owned(),
            (State::Managed, _) => p.session.as_ref().map(describe).unwrap_or_default(),
        };
        let mark = if p.primary { "*" } else { " " };
        let routing = match p.routing {
            RoutingMode::Manual => "",
            RoutingMode::Automatic => "  [automatic]",
            RoutingMode::All => "  [all traffic]",
        };
        outln!("{mark} {:<28} {:<20} {state}{routing}", p.id, p.stack_label);
    }
    for u in &o.unmatched {
        let what = u.external.conn.as_deref().unwrap_or("unknown connection");
        outln!("? {what:<28} {:<20} {}", u.stack_label, u.external.iface.as_deref().unwrap_or("-"));
    }
    if !o.dirt.is_empty() {
        outln!("\n{} leftover(s), see: tunneldeckctl audit", o.dirt.len());
    }
    warn(&problems);
    Ok(problems.is_empty())
}

fn audit(json: bool) -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    let endpoint = Endpoint::from_environment();
    // without the service, every tunnel would count as started elsewhere
    let own: Vec<u32> = match service::status(&endpoint) {
        Status::Running { .. } => service::sessions(&endpoint)?.iter().filter_map(|s| s.pid).collect(),
        _ => Vec::new(),
    };
    let (report, problems) = collect::audit(&set.settings, &own);
    if json {
        outln!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.dirt.is_empty() && problems.is_empty() {
        outln!("Clean.");
    } else {
        for d in &report.dirt {
            outln!("{} {}", if d.blocking { "!" } else { "-" }, d.text);
        }
    }
    warn(&problems);
    Ok(report.dirt.is_empty() && problems.is_empty())
}

fn clean(endpoint: &Endpoint) -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    let done = tunneldeck_client::clean::clean(endpoint, &set.settings);
    if done.removed.is_empty() && done.failed.is_empty() {
        outln!("Nothing to remove.");
    }
    for r in &done.removed {
        outln!("removed: {r}");
    }
    for f in &done.failed {
        outln!("stayed: {f}");
    }
    Ok(done.failed.is_empty())
}

/// A moment in this computer's time, as `2026-12-20 11:22`.
fn local_time(at: u64) -> String {
    let secs = libc::time_t::try_from(at).unwrap_or(0);
    // SAFETY: both structures are this function's, and the format is a C
    // string that fits the buffer.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let mut buf = [0u8; 32];
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return at.to_string();
        }
        let n = libc::strftime(buf.as_mut_ptr().cast(), buf.len(), c"%Y-%m-%d %H:%M".as_ptr(), &tm);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

/// `3 h 05 min`, or `45 s` under a minute.
fn span(secs: u64) -> String {
    match (secs / 3600, secs % 3600 / 60) {
        (0, 0) => format!("{secs} s"),
        (0, m) => format!("{m} min"),
        (h, m) => format!("{h} h {m:02} min"),
    }
}

fn days_of(days: u32) -> String {
    if days == 1 { "day".into() } else { format!("{days} days") }
}

fn history_settings_line(enabled: bool, keep_months: u32) -> String {
    let kept = match keep_months {
        0 => "kept for ever".to_owned(),
        1 => "kept for a month".to_owned(),
        n => format!("kept for {n} months"),
    };
    format!("History: {}, {kept}", if enabled { "on" } else { "off" })
}

fn history(days: u32, profile: Option<&str>, json: bool, endpoint: &Endpoint) -> anyhow::Result<bool> {
    use tunneldeck_core::history::{EndReason, Mark};
    let now = tunneldeck_core::session::now();
    let from = now.saturating_sub(u64::from(days) * 86_400);
    let mut found = tunneldeck_client::history::read(endpoint, from, u64::MAX)?;
    if let Some(profile) = profile {
        found.records.retain(|r| r.profile == profile);
    }
    if json {
        outln!("{}", serde_json::to_string_pretty(&found)?);
        return Ok(true);
    }
    outln!("{}", history_settings_line(found.enabled, found.keep_months));
    if found.truncated {
        outln!("There is more than fits: the oldest are left out, ask for fewer days.");
    }
    for mark in &found.marks {
        match mark {
            Mark::Recording { at, enabled } => {
                outln!("{}  the history was switched {}", local_time(*at), if *enabled { "on" } else { "off" })
            }
            Mark::Cleared { at } => outln!("{}  the history was erased", local_time(*at)),
        }
    }
    if found.records.is_empty() {
        outln!("No connections in the last {}.", days_of(days));
        return Ok(true);
    }
    let mut total = BTreeMap::<&str, u64>::new();
    for r in &found.records {
        *total.entry(r.name.as_str()).or_default() += r.connected_secs;
        let end = match (r.ended, r.end) {
            (None, _) => "still up".to_owned(),
            (Some(at), reason) => {
                let why = match reason {
                    Some(EndReason::User) | None => "disconnected",
                    Some(EndReason::Dropped) => "dropped",
                    Some(EndReason::Expired) => "expired",
                    Some(EndReason::Failed) => "failed",
                    Some(EndReason::Refused) => "refused",
                    Some(EndReason::Stopped) => "service or computer stopped",
                };
                format!("{}  {why}", local_time(at))
            }
        };
        let up = if r.connected.is_some() { span(r.connected_secs) } else { "never up".to_owned() };
        outln!("{}  {}  {up}  until {end}", local_time(r.connected.unwrap_or(r.began)), r.name);
        let mut facts = Vec::new();
        facts.extend(r.gateway.as_ref().map(|g| format!("gateway {g}")));
        facts.extend(r.address.map(|a| format!("address {a}")));
        facts.extend(r.iface.as_ref().map(|i| format!("{i}, {} route(s)", r.routes)));
        if !facts.is_empty() {
            outln!("    {}", facts.join(", "));
        }
        if let Some(detail) = &r.detail {
            outln!("    {detail}");
        }
        for d in &r.drops {
            match d.back {
                Some(back) => outln!("    dropped {} for {}: {}", local_time(d.at), span(back.saturating_sub(d.at)), d.reason),
                None => outln!("    dropped {}: {}", local_time(d.at), d.reason),
            }
        }
    }
    outln!("Connected, in the last {}:", days_of(days));
    for (name, secs) in total {
        outln!("  {name}: {}", span(secs));
    }
    Ok(true)
}

fn history_change(enabled: Option<bool>, keep: Option<u32>, clear: bool, endpoint: &Endpoint) -> anyhow::Result<bool> {
    if clear {
        tunneldeck_client::history::clear(endpoint)?;
        outln!("The history was erased.");
    }
    let now = tunneldeck_client::history::set(endpoint, enabled, keep)?;
    outln!("{}", history_settings_line(now.enabled, now.keep_months));
    Ok(true)
}

fn snapshot_path(name: &str) -> anyhow::Result<PathBuf> {
    // it becomes a file name
    validate::id(name)?;
    Ok(paths::snapshots().join(format!("{name}.json")))
}

fn snapshot_save(name: &str) -> anyhow::Result<bool> {
    let path = snapshot_path(name)?;
    let snap = collect::snapshot()?;
    store::write_private(&path, &serde_json::to_vec_pretty(&snap)?)
        .with_context(|| path.display().to_string())?;
    outln!("Saved {} routes and {} DNS entries as {name:?}.", snap.routes.len(), snap.dns_keys.len());
    Ok(true)
}

fn snapshot_diff(name: &str) -> anyhow::Result<bool> {
    let path = snapshot_path(name)?;
    let text = fs::read_to_string(&path).with_context(|| path.display().to_string())?;
    let before: NetworkSnapshot = serde_json::from_str(&text).with_context(|| path.display().to_string())?;
    let diff = snapshot::diff(&before, &collect::snapshot()?);
    for line in &diff.removed {
        outln!("- {line}");
    }
    for line in &diff.added {
        outln!("+ {line}");
    }
    if diff.is_empty() {
        outln!("No changes.");
    }
    Ok(diff.is_empty())
}

fn import_profiles(
    dir: &Path,
    dns_conf: Option<&Path>,
    primary: Option<&str>,
    write: bool,
) -> anyhow::Result<bool> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // what is not text is not a script
        if entry.file_type()?.is_file()
            && let Ok(text) = fs::read_to_string(entry.path())
        {
            files.push((name, text));
        }
    }
    files.sort();
    let imported = import::import(files.iter().map(|(n, t)| (n.as_str(), t.as_str())));

    let path = paths::profiles();
    let mut set = store::load(&path)?;
    if write && !set.profiles.is_empty() {
        bail!("{} already has profiles", path.display());
    }
    set.profiles = imported.profiles;
    if let Some(conf) = dns_conf {
        let text = fs::read_to_string(conf).with_context(|| conf.display().to_string())?;
        let host = import::home_dns(&text).with_context(|| format!("no HOME_DNS in {}", conf.display()))?;
        if !set.settings.always_local_hosts.contains(&host) {
            set.settings.always_local_hosts.push(host);
        }
    }
    if let Some(id) = primary {
        let found = set.profiles.iter_mut().find(|p| p.id == id);
        found.with_context(|| format!("no imported profile {id:?}"))?.primary = true;
    }
    set.validate()?;

    for p in set.sorted() {
        outln!("{} {:<28} {:<20} {}", if p.primary { "*" } else { " " }, p.id, p.stack().label(), p.name);
    }
    for s in &imported.skipped {
        eprintln!("skipped {}: {}", s.file, s.reason);
    }
    if write {
        store::save(&path, &set)?;
        outln!("\nSaved {} profiles to {}.", set.profiles.len(), path.display());
    } else {
        outln!("\n{} profiles found; add --write to save them.", set.profiles.len());
    }
    Ok(imported.skipped.is_empty())
}

fn fetch(id: &str) -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    let profile = set.get(id).with_context(|| format!("no profile {id:?}"))?;
    let item = with_vault(|| Ok(credential::fetch(&set, profile)?))?;
    outln!("{}: {}", item.title, item.filled_labels().join(", "));
    for file in item.configurations() {
        let read = if item.config().is_some() { "read" } else { "not read" };
        outln!("configuration: {} ({} bytes, {read})", file.name, file.size);
    }
    Ok(true)
}

fn ovpn_store(id: &str, file: &Path) -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    let profile = set.get(id).with_context(|| format!("no profile {id:?}"))?;
    let stored = ovpn::store(&set, profile, file)?;
    outln!("{id}: {} is in the item ({} bytes)", stored.name, stored.size);
    if !stored.embedded.is_empty() {
        outln!("with, inline: {}", stored.embedded.join(", "));
    }
    Ok(true)
}

fn put_secret(id: &str, field: &str) -> anyhow::Result<bool> {
    let value = if io::stdin().is_terminal() {
        read_hidden(&format!("{field} of {id}: "))?
    } else {
        read_line_secret()?
    };
    let removing = value.is_empty();
    let secrets = BTreeMap::from([(field.to_owned(), Some(value))]);
    with_vault(|| Ok(settings::put_secrets(&paths::profiles(), id, secrets.clone())?))?;
    outln!("{id}: {field} {}", if removing { "removed" } else { "saved" });
    Ok(true)
}

/// What the passwords file needs, if that is why `e` happened: `Some(true)`
/// to be made, `Some(false)` to be unlocked.
fn vault_needs(e: &anyhow::Error) -> Option<bool> {
    fn from_credential(c: &CredentialError) -> Option<&VaultError> {
        match c {
            CredentialError::Vault(v) => Some(v),
            _ => None,
        }
    }
    let v = e
        .downcast_ref::<VaultError>()
        .or_else(|| e.downcast_ref::<CredentialError>().and_then(from_credential))
        .or_else(|| match e.downcast_ref::<ConnectError>() {
            Some(ConnectError::Credential(c)) => from_credential(c),
            _ => None,
        })
        .or_else(|| match e.downcast_ref::<EditError>() {
            Some(EditError::Vault(v)) => Some(v),
            _ => None,
        });
    match v {
        Some(VaultError::NoFile) => Some(true),
        Some(VaultError::Locked) => Some(false),
        _ => None,
    }
}

/// Runs `f`; if the passwords file needs its master password, asks for it
/// on the terminal and runs `f` again. It stays open until this exits.
fn with_vault<T>(mut f: impl FnMut() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let e = match f() {
        Err(e) => e,
        ok => return ok,
    };
    let Some(missing) = vault_needs(&e) else { return Err(e) };
    if !io::stdin().is_terminal() {
        return Err(e);
    }
    let path = vault::file_path();
    if missing {
        eprintln!(
            "TunnelDeck keeps these passwords in a file of its own, encrypted with a master password.\n\
             Choose one, of at least 8 characters: it cannot be recovered."
        );
        let first = read_hidden("New master password: ")?;
        let again = read_hidden("The same again: ")?;
        if first != again {
            bail!("the two master passwords differ");
        }
        vault::file::create(&path, &first)?;
    } else {
        let mut tries = 0;
        loop {
            match vault::file::unlock(&path, &read_hidden("Master password: ")?) {
                Ok(()) => break,
                Err(VaultError::WrongPassword) if tries < 2 => {
                    eprintln!("That is not it.");
                    tries += 1;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    f()
}

/// A line from the terminal, not shown as it is typed.
fn read_hidden(prompt: &str) -> anyhow::Result<Secret> {
    use std::os::fd::AsRawFd;
    let fd = io::stdin().as_raw_fd();
    eprint!("{prompt}");
    let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: tcgetattr fills `term` when it returns 0, which is checked.
    let saved = (unsafe { libc::tcgetattr(fd, term.as_mut_ptr()) } == 0).then(|| unsafe { term.assume_init() });
    if let Some(t) = saved {
        let mut quiet = t;
        quiet.c_lflag &= !libc::ECHO;
        quiet.c_lflag |= libc::ECHONL;
        // SAFETY: a termios read from the same descriptor, changed in its flags.
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) };
    }
    let read = read_line_secret();
    if let Some(t) = saved {
        // SAFETY: as it was.
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &t) };
    }
    read
}

fn read_line_secret() -> anyhow::Result<Secret> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let len = line.trim_end_matches(['\n', '\r']).len();
    line.truncate(len);
    Ok(Secret::new(line))
}

fn connect_profile(id: &str, wait: bool, endpoint: &Endpoint) -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    match set.get(id) {
        // only the app has the browser
        Some(profile) if matches!(profile.params, StackParams::Cisco { .. }) => {
            if !sign_in_through_app(id, &profile.name, wait, endpoint)? {
                return Ok(false);
            }
            if !wait {
                return Ok(true);
            }
        }
        _ => {
            with_vault(|| Ok(connect::connect(endpoint, &set, id)?))?;
            if !wait {
                outln!("{id}: accepted");
                return Ok(true);
            }
        }
    }
    let mut last = String::new();
    let mut asked = None;
    // the service gives up by itself, or keeps trying when openvpn does
    loop {
        let sessions = service::sessions(endpoint)?;
        let Some(s) = sessions.iter().find(|s| s.id == id) else { bail!("the connection is gone") };
        let now = describe(s);
        if now != last {
            outln!("{id}: {now}");
            last = now;
        }
        match s.state {
            SessionState::Connected => {
                for w in s.warnings_told(&sessions) {
                    eprintln!("warning: {w}");
                }
                return Ok(true);
            }
            SessionState::Failed { .. } | SessionState::Expired { .. } => return Ok(false),
            // once per request of the gateway
            SessionState::NeedsCode { until, kind, ref prompt } if asked != Some(until) => {
                asked = Some(until);
                if io::stdin().is_terminal() {
                    // in the gateway's words, when it said something
                    if let Some(prompt) = prompt {
                        eprintln!("{prompt}");
                    }
                    let code = read_code(kind)?;
                    if let Err(e) = connect::answer(endpoint, id, &code) {
                        eprintln!("error: {e}");
                    }
                } else {
                    outln!("{id}: give it with `tunneldeckctl answer {id}`");
                }
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(500)),
        }
    }
}

/// Asks the app to connect it, as its Connect button would, opening the
/// app if it is not running, and tells how the sign-in goes. Ctrl+C stops
/// only the telling: the app carries on.
fn sign_in_through_app(id: &str, name: &str, wait: bool, endpoint: &Endpoint) -> anyhow::Result<bool> {
    // the app would sign in for nothing: the service turns it away after
    if let Some(s) = service::sessions(endpoint)?.iter().find(|s| s.id == id && !s.state.is_over()) {
        bail!("{name} is already connected or busy: {}", describe(s));
    }
    let mut link = match app_link::Link::connect(id) {
        Err(app_link::LinkError::NotRunning) => {
            outln!("{id}: opening the TunnelDeck app");
            open_app()?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            loop {
                match app_link::Link::connect(id) {
                    Err(app_link::LinkError::NotRunning) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                    }
                    Err(app_link::LinkError::NotRunning) => bail!("the TunnelDeck app did not open"),
                    other => break other?,
                }
            }
        }
        other => other?,
    };
    outln!("{id}: signing in through the TunnelDeck app");
    if !wait {
        return Ok(true);
    }
    let mut last = String::new();
    loop {
        match link.event()? {
            Some(app_link::Event::Stage { text, .. }) => {
                if text != last {
                    outln!("{id}: {text}");
                    last = text;
                }
            }
            Some(app_link::Event::Done { error }) if error.is_empty() => break,
            Some(app_link::Event::Done { error }) => bail!("{error}"),
            None => bail!("the TunnelDeck app quit during the sign-in"),
        }
    }
    // the service has it, unless the user gave up in the app
    if !service::sessions(endpoint)?.iter().any(|s| s.id == id) {
        outln!("{id}: the sign-in was cancelled in the app");
        return Ok(false);
    }
    Ok(true)
}

/// The app this tunneldeckctl came with: the bundle it is in on macOS, the
/// `tunneldeck` beside it on Linux, in the desktop session.
fn open_app() -> anyhow::Result<()> {
    let exe = std::env::current_exe().and_then(fs::canonicalize).context("where tunneldeckctl is")?;
    if cfg!(target_os = "macos") {
        let bundle = exe.ancestors().nth(3).filter(|b| {
            b.extension().is_some_and(|e| e == "app") && exe.parent().is_some_and(|p| p.ends_with("Contents/MacOS"))
        });
        let Some(bundle) = bundle else { bail!("open the TunnelDeck app first") };
        // in the background: the window comes when the sign-in needs it
        let status = std::process::Command::new("/usr/bin/open").arg("-g").arg(bundle).status()?;
        if !status.success() {
            bail!("could not open {}", bundle.display());
        }
        return Ok(());
    }
    let app = exe.with_file_name("tunneldeck");
    if !app.is_file() {
        bail!("open the TunnelDeck app first");
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_none() && std::env::var_os("DISPLAY").is_none() {
        bail!("open the TunnelDeck app first: there is no desktop session here");
    }
    use std::os::unix::process::CommandExt;
    std::process::Command::new(&app)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        // not stopped with this terminal's Ctrl+C
        .process_group(0)
        .spawn()
        .with_context(|| format!("could not open {}", app.display()))?;
    Ok(())
}

fn read_code(kind: Option<CodeKind>) -> anyhow::Result<String> {
    match kind {
        Some(CodeKind::Totp) => eprint!("Code of the authenticator app: "),
        None => eprint!("One-time code: "),
    }
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn answer(id: &str, endpoint: &Endpoint) -> anyhow::Result<bool> {
    let code = if io::stdin().is_terminal() {
        read_code(None)?
    } else {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        line.trim().to_owned()
    };
    connect::answer(endpoint, id, &code)?;
    outln!("{id}: code given");
    Ok(true)
}

fn disconnect_profile(id: &str, endpoint: &Endpoint) -> anyhow::Result<bool> {
    connect::disconnect(endpoint, id)?;
    outln!("{id}: disconnecting");
    Ok(true)
}

fn sessions(json: bool, endpoint: &Endpoint) -> anyhow::Result<bool> {
    let sessions = service::sessions(endpoint)?;
    if json {
        outln!("{}", serde_json::to_string_pretty(&sessions)?);
        return Ok(true);
    }
    if sessions.is_empty() {
        outln!("No connections.");
    }
    for s in &sessions {
        outln!("{} ({}): {}", s.name, s.id, describe(s));
        for r in &s.routes {
            outln!("  route   {r}");
        }
        if !s.dns_domains.is_empty() {
            outln!("  dns     {}", s.dns_domains.join(", "));
        }
        if let Some(p) = &s.pushed {
            let routes: Vec<String> = p.routes.iter().map(ToString::to_string).collect();
            let dns: Vec<String> = p.dns.iter().map(ToString::to_string).collect();
            outln!("  offered routes {}", if routes.is_empty() { "-".into() } else { routes.join(" ") });
            let dns = [dns, p.domains.clone()].concat();
            outln!("  offered dns    {}", if dns.is_empty() { "-".into() } else { dns.join(" ") });
            if p.redirect_gateway {
                // the two halves of everything are there when it was taken
                let taken = s.routes.iter().any(|r| r.to_string() == "0.0.0.0/1");
                outln!("  offered all traffic ({})", if taken { "applied" } else { "ignored" });
            }
        }
        for w in s.warnings_told(&sessions) {
            outln!("  warning {w}");
        }
        for d in &s.dropped {
            outln!("  left out line {}: {} ({:?})", d.line, d.directive, d.reason);
        }
    }
    Ok(true)
}

fn saml_check(id: &str) -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    let profile = set.get(id).with_context(|| format!("no profile {id:?}"))?;
    let StackParams::Cisco { server, usergroup, idp_hosts, web_user_agent, .. } = &profile.params else {
        bail!("{} does not log in with SAML", profile.name);
    };
    let login = saml::Login::begin(server, usergroup)?;
    let s = login.saml();
    outln!("Login page:      {}", s.login_url);
    outln!("Final page:      {}", s.final_url);
    outln!("Token cookie:    {}", s.token_cookie);
    outln!("Error cookie:    {}", s.error_cookie.as_deref().unwrap_or("-"));
    outln!("Filled in on:    {}", cisco::idp_hosts(idp_hosts).join(", "));
    let ua = cisco::web_user_agent(web_user_agent.as_deref());
    outln!("Browser agent:   {}", ua.as_deref().unwrap_or("the browser's own"));
    if !s.message.is_empty() {
        outln!("Gateway says:    {}", s.message);
    }
    Ok(true)
}

fn update() -> anyhow::Result<bool> {
    let found = tunneldeck_client::update::check()?;
    if found.newer {
        outln!("TunnelDeck {} is available; this is {}.", found.latest, found.current);
        outln!("{}", found.url);
    } else {
        outln!("This is TunnelDeck {}; the latest release is {}.", found.current, found.latest);
    }
    Ok(true)
}

fn doctor() -> anyhow::Result<bool> {
    let set = store::load(&paths::profiles())?;
    let mut ok = true;
    for tool in doctor::tools(&set.settings) {
        // only what some profile uses has to be there
        let needed = match tool.stacks.as_slice() {
            [] => !set.profiles.is_empty(),
            stacks => set.profiles.iter().any(|p| stacks.contains(&p.stack())),
        };
        match &tool.path {
            Some(path) => {
                let version = tool.version.as_deref().unwrap_or("unknown version");
                outln!("ok       {:<13} {version} ({})", tool.name, path.display());
            }
            None if needed => {
                ok = false;
                outln!("MISSING  {}", tool.name);
            }
            None => outln!("absent   {:<13} (no profile needs it)", tool.name),
        }
    }
    Ok(ok)
}

/// Where this copy stands, in a line.
fn license_line(s: &license::Status) -> String {
    let left = |days: Option<i64>| days.map_or_else(String::new, |d| format!(", {d} day(s) left"));
    let until = s.until.as_deref().unwrap_or("?");
    let covered = s.license.as_ref().map_or("?", |l| l.updates_until.as_str());
    match s.state {
        license::State::SelfBuilt => "none needed (compiled with licensing turned off)".to_owned(),
        license::State::Trial => format!("evaluation, until {until}{}", left(s.days_left)),
        license::State::Licensed => "licensed".to_owned(),
        license::State::Grace => format!(
            "this version came out after the license's updates ended ({covered}): new connections open until \
             {until}{}",
            left(s.days_left)
        ),
        license::State::Required if s.reason == Some(Reason::NotCovered) => {
            format!("this version came out after the license's updates ended ({covered}): no new connections")
        }
        license::State::Required => "the evaluation is over: no new connections".to_owned(),
    }
}

fn license_status() -> anyhow::Result<bool> {
    let s = license::status();
    outln!("{}", license_line(&s));
    if let Some(l) = &s.license {
        let who = match &l.org {
            Some(org) => format!("{org}, {} seat(s)", l.seats),
            None => format!("{} <{}>", l.name, l.email),
        };
        let place = if l.system { ", installed for the whole computer" } else { "" };
        outln!("License {}: {who}{place}", l.id);
        let ended = if l.updates_ended { "ended" } else { "included until" };
        let covers = if l.covers { "covers this version" } else { "does not cover this version" };
        outln!("Updates {ended} {}: {covers}", l.updates_until);
    }
    if s.state != license::State::SelfBuilt && s.state != license::State::Licensed {
        outln!("Buy one: {}", s.buy_url);
    }
    if let Some(problem) = &s.problem {
        eprintln!("warning: {problem}");
    }
    Ok(s.allows_new_connections())
}

fn license_install(file: &Path) -> anyhow::Result<bool> {
    let text = if file == Path::new("-") {
        io::read_to_string(io::stdin().take(16 * 1024))?
    } else {
        fs::read_to_string(file).with_context(|| file.display().to_string())?
    };
    let s = license::install(&text)?;
    outln!("Installed. {}", license_line(&s));
    Ok(s.allows_new_connections())
}

fn license_remove() -> anyhow::Result<bool> {
    let s = license::remove()?;
    outln!("Removed. {}", license_line(&s));
    Ok(true)
}
