//! The root service.

mod config;
mod server;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, bail};
use tokio::signal::unix::{SignalKind, signal};
use tunneldeck_core::ipc;

use crate::config::Policy;

const USAGE: &str = "\
Usage: tunneldeckd            run as the installed service (needs root)
       tunneldeckd --dev [--socket PATH] [--client ID]...
                              run unprivileged, for development: it only
                              answers this user and changes nothing; with
                              --client, only the given programs (code
                              directory hash on macOS, path elsewhere)
       tunneldeckd --version";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Service,
    Dev { socket: PathBuf, clients: Vec<String> },
    Version,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<Mode> {
    let mut dev = false;
    let mut socket = None;
    let mut clients = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dev" => dev = true,
            "--socket" => socket = Some(PathBuf::from(args.next().context("--socket needs a path")?)),
            "--client" => clients.push(args.next().context("--client needs a value")?),
            "--version" => return Ok(Mode::Version),
            other => bail!("unknown argument {other:?}\n{USAGE}"),
        }
    }
    if dev {
        let default = || std::env::temp_dir().join("tunneldeck-dev/tunneldeckd.sock");
        return Ok(Mode::Dev { socket: socket.unwrap_or_else(default), clients });
    }
    if socket.is_some() || !clients.is_empty() {
        bail!("--socket and --client only go with --dev");
    }
    Ok(Mode::Service)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tunneldeckd: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    // SAFETY: no preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    let (socket, policy) = match parse_args(std::env::args().skip(1))? {
        Mode::Version => {
            println!("tunneldeckd {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        // by default, it trusts every program of the user that started it
        Mode::Dev { .. } if euid == 0 => bail!("--dev refuses to run as root"),
        Mode::Dev { socket, clients } => (socket, Policy::dev(uid, clients)),
        Mode::Service if euid != 0 => bail!("the service needs root (use --dev for development)"),
        Mode::Service => (PathBuf::from(ipc::SOCKET), Policy::load(config::PATH.as_ref())?),
    };
    tokio::runtime::Runtime::new()?.block_on(async {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        let listener = server::bind(&socket, &policy)?;
        eprintln!("tunneldeckd {} listening on {}", env!("CARGO_PKG_VERSION"), socket.display());
        tokio::select! {
            result = server::serve(listener, policy) => result?,
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        let _ = std::fs::remove_file(&socket);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> anyhow::Result<Mode> {
        parse_args(args.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn arguments() {
        assert_eq!(parse(&[]).unwrap(), Mode::Service);
        assert_eq!(parse(&["--version"]).unwrap(), Mode::Version);
        assert_eq!(
            parse(&["--client", "a", "--dev", "--socket", "/x", "--client", "b"]).unwrap(),
            Mode::Dev { socket: "/x".into(), clients: vec!["a".into(), "b".into()] }
        );
        assert!(matches!(parse(&["--dev"]).unwrap(), Mode::Dev { clients, .. } if clients.is_empty()));
        for bad in [&["--socket", "/x"][..], &["--client", "a"], &["--dev", "--socket"], &["--dev", "--client"], &["-x"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
