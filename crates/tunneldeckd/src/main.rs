//! The root service.

mod config;
mod history;
mod journal;
mod launch;
mod layout;
mod macho;
mod nx;
mod server;
mod session;
mod simcharon;
mod tls;
mod tools;
mod vici;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, bail};
use tokio::signal::unix::{SignalKind, signal};
use tunneldeck_core::ipc;
use tunneldeck_sys::net::{FakeNet, Net, System};

use crate::config::Policy;
use crate::launch::{Launcher, Sim};
use crate::layout::Layout;
use crate::session::Manager;

const USAGE: &str = "\
Usage: tunneldeckd            run as the installed service (needs root)
       tunneldeckd --dev [--socket PATH] [--client ID]...
                              run unprivileged, for development: it only
                              answers this user and changes nothing; with
                              --client, only the given programs (code
                              directory hash on macOS, path elsewhere);
                              connections are simulated
       tunneldeckd --describe-tools
                              print what the service would run, as found
       tunneldeckd --install-tools
                              copy those programs where only root writes
                              (macOS) and print what the installer records
       tunneldeckd --stop-all ends every tunnel and undoes its changes, with
                              the service stopped (for uninstalling)
       tunneldeckd vpnc-hook NONCE
                              openconnect's script: prints what openconnect
                              gave it, on one line, for the service
       tunneldeckd nx-tunnel  one SonicWall SSL VPN tunnel, as the service
                              starts it: what to do comes on its input
       tunneldeckd nx-pppd    the pppd of such a tunnel, as the tunnel
                              starts it: ended with the tunnel, however
                              the tunnel ends
       tunneldeckd --version";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Service,
    Dev { socket: PathBuf, clients: Vec<String> },
    DescribeTools,
    InstallTools,
    StopAll,
    Version,
    Hook { nonce: String },
    Tunnel,
    Pppd,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<Mode> {
    let mut dev = false;
    let mut socket = None;
    let mut clients = Vec::new();
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|a| a == "vpnc-hook") {
        let (_, nonce, rest) = (args.next(), args.next(), args.next());
        return match (nonce, rest) {
            (Some(nonce), None) => Ok(Mode::Hook { nonce }),
            _ => bail!("vpnc-hook takes the nonce alone\n{USAGE}"),
        };
    }
    if args.peek().is_some_and(|a| a == "nx-tunnel") {
        return match (args.next(), args.next()) {
            (_, None) => Ok(Mode::Tunnel),
            _ => bail!("nx-tunnel takes no argument\n{USAGE}"),
        };
    }
    if args.peek().is_some_and(|a| a == "nx-pppd") {
        return match (args.next(), args.next()) {
            (_, None) => Ok(Mode::Pppd),
            _ => bail!("nx-pppd takes no argument\n{USAGE}"),
        };
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dev" => dev = true,
            "--socket" => socket = Some(PathBuf::from(args.next().context("--socket needs a path")?)),
            "--client" => clients.push(args.next().context("--client needs a value")?),
            "--version" => return Ok(Mode::Version),
            "--describe-tools" => return Ok(Mode::DescribeTools),
            "--install-tools" => return Ok(Mode::InstallTools),
            "--stop-all" => return Ok(Mode::StopAll),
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
        // run by openconnect, as root, with the gateway's variables: it
        // prints them, for the service to check, and does nothing else
        Mode::Hook { nonce } => {
            use std::io::Write;
            tunneldeck_core::openconnect::nonce(&nonce)?;
            let env = std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned()));
            let mut out = std::io::stdout().lock();
            out.write_all(tunneldeck_core::openconnect::hook::line(&nonce, env).as_bytes())?;
            out.flush()?;
            return Ok(());
        }
        // started by the service itself, for one SonicWall connection
        Mode::Tunnel => {
            if !nx::main() {
                std::process::exit(1);
            }
            return Ok(());
        }
        // started by that tunnel, to keep its pppd no longer than itself
        Mode::Pppd => std::process::exit(nx::pppd_main()),
        Mode::Version => {
            println!("tunneldeckd {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Mode::DescribeTools => {
            println!("{}", serde_json::to_string(&tools::describe_installed())?);
            return Ok(());
        }
        Mode::InstallTools if euid != 0 => bail!("--install-tools needs root"),
        Mode::InstallTools => {
            // on Linux the distribution's packages already belong to root
            #[cfg(target_os = "macos")]
            let found = tools::install(tools::COPIES.as_ref())?;
            #[cfg(not(target_os = "macos"))]
            let found = tools::describe_installed();
            println!("{}", serde_json::to_string(&found)?);
            return Ok(());
        }
        Mode::StopAll if euid != 0 => bail!("--stop-all needs root"),
        Mode::StopAll => {
            return tokio::runtime::Runtime::new()?.block_on(async {
                let mgr = Manager::new(Arc::new(System), Launcher::Real(Box::default()), Layout::service())?;
                mgr.stop_all().await;
                Ok(())
            });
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
        // the socket's directory first: the state's inside it is root's alone
        let listener = server::bind(&socket, &policy)?;
        let manager = if policy.dev {
            // the real tables to start from, changed only in memory
            let net = Arc::new(FakeNet::new(System.route_table()?, System.interfaces()?));
            Manager::new(net.clone(), Launcher::Sim(Sim::new(net)), Layout::dev(&socket))?
        } else {
            let layout = Layout { log_owner: Some(policy.uid), ..Layout::service() };
            Manager::new(Arc::new(System), Launcher::Real(Box::new(policy.tools.clone())), layout)?
        };
        manager.recover().await;
        tokio::spawn(manager.clone().keep_history());
        eprintln!("tunneldeckd {} listening on {}", env!("CARGO_PKG_VERSION"), socket.display());
        tokio::select! {
            result = server::serve(listener, policy, manager) => result?,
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
        assert_eq!(parse(&["--stop-all"]).unwrap(), Mode::StopAll);
        assert_eq!(parse(&["--describe-tools"]).unwrap(), Mode::DescribeTools);
        assert_eq!(parse(&["--install-tools"]).unwrap(), Mode::InstallTools);
        assert_eq!(
            parse(&["--client", "a", "--dev", "--socket", "/x", "--client", "b"]).unwrap(),
            Mode::Dev { socket: "/x".into(), clients: vec!["a".into(), "b".into()] }
        );
        assert!(matches!(parse(&["--dev"]).unwrap(), Mode::Dev { clients, .. } if clients.is_empty()));
        assert_eq!(parse(&["vpnc-hook", "ab"]).unwrap(), Mode::Hook { nonce: "ab".into() });
        assert!(parse(&["vpnc-hook"]).is_err());
        assert!(parse(&["vpnc-hook", "ab", "--dev"]).is_err());
        assert!(parse(&["--dev", "vpnc-hook", "ab"]).is_err());
        for bad in [&["--socket", "/x"][..], &["--client", "a"], &["--dev", "--socket"], &["--dev", "--client"], &["-x"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
