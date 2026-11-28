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

/// Where the shell scripts keep their session files.
pub fn script_sessions() -> PathBuf {
    home().join(".local/state/vpn")
}
