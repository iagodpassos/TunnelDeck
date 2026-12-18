//! A simulated charon: it speaks VICI for real and logs as charon does, so
//! that the IPsec driver runs whole in tests and in the development mode.
//!
//! A gateway named `down.*` never answers. The password "wrong" is refused;
//! "code" makes the gateway ask for a one-time code, which must be "123456"
//! and is read from a file, as the patched charon does; with "late" charon
//! has given up on the login by the time the code comes; with
//! "code-unpatched" the gateway asks for one that charon, without the patch,
//! cannot pass on.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::io::DuplexStream;
use tokio::sync::mpsc;
use tunneldeck_core::system::Interface;
use tunneldeck_core::vici::{Message, Packet};
use tunneldeck_sys::net::FakeNet;

use crate::vici::{read_packet, write_packet};

struct Conn {
    host: String,
    subnets: Vec<String>,
    /// IKEv2, with EAP.
    v2: bool,
}

#[derive(Default)]
struct State {
    conns: BTreeMap<String, Conn>,
    username: Option<String>,
    password: Option<String>,
    /// The IKE_SAs, and whether each has its CHILD_SA installed.
    sas: BTreeMap<String, bool>,
    /// What the client listens to, and where it goes.
    registered: BTreeSet<String>,
    events: Option<mpsc::Sender<Packet>>,
}

pub struct Charon {
    state: Mutex<State>,
    log: mpsc::Sender<Vec<u8>>,
    net: Arc<FakeNet>,
    iface: String,
    /// `iface` is the service's XFRM interface (Linux), where the address
    /// goes and comes; otherwise charon's own utun, made and taken away.
    xfrm: bool,
    local: Ipv4Addr,
    otp: PathBuf,
}

impl Charon {
    pub fn new(log: mpsc::Sender<Vec<u8>>, net: Arc<FakeNet>, iface: &str, xfrm: bool, local: Ipv4Addr, otp: &Path) -> Arc<Self> {
        Arc::new(Self { state: Mutex::default(), log, net, iface: iface.into(), xfrm, local, otp: otp.into() })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn say(&self, text: &str) {
        let _ = self.log.send(format!("Jan  1 00:00:00 07[IKE] {text}\n").into_bytes()).await;
    }

    /// Serves one client after another, until the task is dropped.
    pub async fn run(self: Arc<Self>, mut clients: mpsc::Receiver<DuplexStream>) -> String {
        self.say("charon (simulated) starting").await;
        while let Some(stream) = clients.recv().await {
            self.serve(stream).await;
        }
        "charon stopped".into()
    }

    async fn serve(self: &Arc<Self>, stream: DuplexStream) {
        let (mut read, mut write) = tokio::io::split(stream);
        let (tx, mut events) = mpsc::channel(64);
        {
            let mut st = self.lock();
            st.registered.clear();
            st.events = Some(tx);
        }
        loop {
            tokio::select! {
                packet = read_packet(&mut read) => {
                    let Ok(packet) = packet else { return };
                    for reply in self.handle(packet) {
                        if write_packet(&mut write, &reply).await.is_err() {
                            return;
                        }
                    }
                }
                Some(event) = events.recv() => {
                    if write_packet(&mut write, &event).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    fn event(&self, name: &str, message: Message) {
        let st = self.lock();
        if st.registered.contains(name)
            && let Some(tx) = &st.events
        {
            let _ = tx.try_send(Packet::Event { name: name.into(), message });
        }
    }

    fn sa(&self, conn: &str, installed: bool) -> Message {
        let mut ike = Message::new()
            .with("state", if installed { "ESTABLISHED" } else { "CONNECTING" })
            .with("local-host", "192.0.2.10")
            .with("remote-host", "198.51.100.1")
            .list("local-vips", if installed { vec![self.local.to_string()] } else { vec![] });
        if installed {
            let subnets = self.lock().conns.get(conn).map(|c| c.subnets.clone()).unwrap_or_default();
            let child = Message::new()
                .with("name", conn)
                .with("state", "INSTALLED")
                .list("local-ts", [format!("{}/32", self.local)])
                .list("remote-ts", subnets);
            ike = ike.section("child-sas", Message::new().section(&format!("{conn}-1"), child));
        }
        Message::new().section(conn, ike)
    }

    fn ok() -> Packet {
        Packet::Response(Message::new().with("success", "yes"))
    }

    fn no(why: &str) -> Packet {
        Packet::Response(Message::new().with("success", "no").with("errmsg", why))
    }

    fn handle(self: &Arc<Self>, packet: Packet) -> Vec<Packet> {
        let (command, message) = match packet {
            Packet::Register(name) => {
                self.lock().registered.insert(name);
                return vec![Packet::Confirm];
            }
            Packet::Request { command, message } => (command, message),
            _ => return vec![],
        };
        match command.as_str() {
            "load-shared" => {
                if matches!(message.text("type"), Some("XAUTH" | "EAP")) {
                    let mut st = self.lock();
                    st.password = message.text("data").map(str::to_owned);
                    st.username = message.texts("owners").first().map(|s| (*s).to_owned());
                }
                vec![Self::ok()]
            }
            "load-conn" => {
                let mut st = self.lock();
                for (name, conn) in message.entries() {
                    let tunneldeck_core::vici::Value::Section(conn) = conn else { continue };
                    let host = conn.texts("remote_addrs").first().map(|s| (*s).to_owned()).unwrap_or_default();
                    let subnets = conn
                        .section_of("children")
                        .and_then(|c| c.section_of(name))
                        .map(|c| c.texts("remote_ts").into_iter().map(str::to_owned).collect())
                        .unwrap_or_default();
                    let v2 = conn.text("version") == Some("2");
                    st.conns.insert(name.to_owned(), Conn { host, subnets, v2 });
                }
                vec![Self::ok()]
            }
            "initiate" => {
                let name = message.text("child").or(message.text("ike")).unwrap_or_default().to_owned();
                if !self.lock().conns.contains_key(&name) {
                    return vec![Self::no(&format!("CHILD_SA config '{name}' not found"))];
                }
                self.lock().sas.insert(name.clone(), false);
                tokio::spawn(self.clone().negotiate(name));
                vec![Self::ok()]
            }
            "list-sas" => {
                let sas: Vec<(String, bool)> = self.lock().sas.iter().map(|(k, v)| (k.clone(), *v)).collect();
                let mut out: Vec<Packet> =
                    sas.iter().map(|(n, up)| Packet::Event { name: "list-sa".into(), message: self.sa(n, *up) }).collect();
                if !self.lock().registered.contains("list-sa") {
                    out.clear();
                }
                out.push(Packet::Response(Message::new()));
                out
            }
            "terminate" => {
                let name = message.text("ike").unwrap_or_default().to_owned();
                let removed = self.lock().sas.remove(&name);
                match removed {
                    Some(installed) => {
                        if installed {
                            self.down(&name);
                        }
                        vec![Self::ok()]
                    }
                    None => vec![Self::no("no matching SAs to terminate found")],
                }
            }
            _ => vec![Packet::UnknownCommand],
        }
    }

    fn down(&self, conn: &str) {
        let mut net = self.net.state();
        if self.xfrm {
            if let Some(i) = net.interfaces.iter_mut().find(|i| i.name == self.iface) {
                i.ipv4.clear();
            }
        } else {
            net.interfaces.retain(|i| i.name != self.iface);
        }
        net.table.routes.retain(|r| r.iface != self.iface);
        drop(net);
        let gone = Message::new().with("up", "no").section(conn, Message::new().with("state", "DELETING"));
        self.event("child-updown", gone.clone());
        self.event("ike-updown", gone);
    }

    fn gone(&self, conn: &str) {
        self.lock().sas.remove(conn);
    }

    async fn negotiate(self: Arc<Self>, conn: String) {
        let (host, v2) = self.lock().conns.get(&conn).map(|c| (c.host.clone(), c.v2)).unwrap_or_default();
        let mode = if v2 { "" } else { "Aggressive Mode " };
        self.say(&format!("initiating {mode}IKE_SA {conn}[1] to {host}")).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        if host.starts_with("down.") {
            self.say("giving up after 5 retransmits").await;
            self.say("establishing IKE_SA failed, peer not responding").await;
            return self.gone(&conn);
        }
        let (user, password) = {
            let st = self.lock();
            (st.username.clone().unwrap_or_default(), st.password.clone().unwrap_or_default())
        };
        if v2 {
            if password == "mute" {
                self.say(&format!("server requested EAP_IDENTITY (id 0x01), sending '{user}'")).await;
                self.say("giving up after 3 retransmits").await;
                self.say("establishing IKE_SA failed, peer not responding").await;
                return self.gone(&conn);
            }
            let failed: &[&str] = match password.as_str() {
                "wrong" => &["received EAP_FAILURE, EAP authentication failed"],
                "wrong-psk" => &["tried 1 shared key for 'BRANCH_ID' - '198.51.100.1', but MAC mismatched"],
                "no-child" => &[
                    "received TS_UNACCEPTABLE notify, no CHILD_SA built",
                    "failed to establish CHILD_SA, keeping IKE_SA",
                ],
                _ => &["EAP method EAP_MSCHAPV2 succeeded, MSK established"],
            };
            for line in failed {
                self.say(line).await;
            }
            if password.starts_with("wrong") {
                return self.gone(&conn);
            }
            if password == "no-child" {
                // the IKE_SA stays, empty
                return;
            }
        } else if password == "code" || password == "late" {
            self.say(&format!(
                "xauth-totp: OTP challenge detected (prompt: Email Code), waiting for {} (up to 90s)",
                self.otp.display()
            ))
            .await;
            let mut code = None;
            for _ in 0..100 {
                if let Ok(text) = std::fs::read_to_string(&self.otp) {
                    let _ = std::fs::remove_file(&self.otp);
                    code = Some(text.trim_end().to_owned());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            match code {
                None => {
                    self.say(&format!("xauth-totp: timeout waiting for {}", self.otp.display())).await;
                    return self.gone(&conn);
                }
                Some(c) if c != "123456" => {
                    self.say(&format!("XAuth authentication of '{user}' (myself) failed")).await;
                    return self.gone(&conn);
                }
                Some(_) if password == "late" => {
                    self.say("peer did not initiate expected exchange, reestablishing IKE_SA").await;
                    return self.say(&format!("initiating Aggressive Mode IKE_SA {conn}[2] to {host}")).await;
                }
                Some(_) => {}
            }
        } else if password == "code-unpatched" {
            // without the patch: the prompt is logged, the password sent again
            let _ = self.log.send(b"Jan  1 00:00:00 07[CFG] XAuth message: Email Code:\n".to_vec()).await;
            self.say(&format!("XAuth authentication of '{user}' (myself) failed")).await;
            return self.gone(&conn);
        } else if password == "wrong" {
            self.say(&format!("XAuth authentication of '{user}' (myself) failed")).await;
            return self.gone(&conn);
        }
        if !v2 {
            self.say(&format!("XAuth authentication of '{user}' (myself) successful")).await;
        }
        if !self.lock().sas.contains_key(&conn) {
            // terminated meanwhile
            return;
        }
        if !self.xfrm {
            self.say(&format!("created TUN device: {}", self.iface)).await;
        }
        // the events come on the socket, the log from a file: the line may
        // be read after them, as it was on Linux
        let late = password == "late-log";
        if !late {
            self.say(&format!("installing new virtual IP {}", self.local)).await;
        }
        let installed = {
            let mut net = self.net.state();
            match net.interfaces.iter_mut().find(|i| i.name == self.iface) {
                Some(i) if self.xfrm => {
                    i.ipv4 = vec![self.local];
                    true
                }
                // charon on Linux puts it on an interface it is given
                None if self.xfrm => false,
                _ => {
                    net.interfaces.retain(|i| i.name != self.iface);
                    net.interfaces.push(Interface { name: self.iface.clone(), ipv4: vec![self.local] });
                    true
                }
            }
        };
        if !installed {
            self.say(&format!("unable to install virtual IP {}: {} is not there", self.local, self.iface)).await;
            return;
        }
        self.lock().sas.insert(conn.clone(), true);
        let mut up = self.sa(&conn, true);
        up = Message::new().with("up", "yes").section(&conn, up.section_of(&conn).cloned().unwrap_or_default());
        self.event("ike-updown", up.clone());
        self.event("child-updown", up);
        if late {
            tokio::time::sleep(Duration::from_millis(300)).await;
            self.say(&format!("installing new virtual IP {}", self.local)).await;
        }
    }
}
