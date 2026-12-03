use std::path::PathBuf;

fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

/// Where profiles and snapshots are kept.
pub fn data_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        return home().join("Library/Application Support/TunnelDeck");
    }
    match std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from) {
        Some(dir) if dir.is_absolute() => dir.join("tunneldeck"),
        _ => home().join(".config/tunneldeck"),
    }
}

pub fn profiles() -> PathBuf {
    data_dir().join("profiles.json")
}

pub fn snapshots() -> PathBuf {
    data_dir().join("snapshots")
}

/// For what must not outlive the login session: a directory inside the
/// user's own temporary directory, which only the user can enter.
pub fn runtime_dir() -> Option<PathBuf> {
    let (var, name) = if cfg!(target_os = "macos") { ("TMPDIR", "TunnelDeck") } else { ("XDG_RUNTIME_DIR", "tunneldeck") };
    std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute()).map(|p| p.join(name))
}

/// Where the shell scripts keep their session files.
pub fn script_sessions() -> PathBuf {
    home().join(".local/state/vpn")
}
