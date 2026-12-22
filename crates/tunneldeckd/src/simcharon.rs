//! A simulated charon: it speaks VICI for real and logs as charon does, so
//! that the IPsec driver runs whole in tests and in the development mode.
//!
//! A gateway named `down.*` never answers. The password "wrong" is refused;
//! "code" makes the gateway ask for a one-time code, which must be "123456"
//! and is read from a file, as the patched charon does; with "late" charon
//! has given up on the login by the time the code comes; with
//! "code-unpatched" the gateway asks for one that charon, without the patch,
//! cannot pass on.
//!
//! As the real one, it serves several clients at once and several
//! connections, each with its own address (and, on macOS, its own utun), and
//! names the connection in each line it logs about one.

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

/// An IKE_SA, and its CHILD_SA once it is installed.
struct SaState {
    installed: bool,
    /// charon's number for it, as logged.
    unique: u32,
    vip: Ipv4Addr,
    /// The utun charon made for the address (macOS).
    iface: Option<String>,
}

/// What a client listens to, and where it goes.
struct ClientEnd {
    registered: BTreeSet<String>,
    events: mpsc::Sender<Packet>,
}

#[derive(Default)]
struct State {
    conns: BTreeMap<String, Conn>,
    /// The logins, by the name each was loaded under: user and password.
    logins: BTreeMap<String, (String, String)>,
    sas: BTreeMap<String, SaState>,
    clients: BTreeMap<u32, ClientEnd>,
    next: u32,
}

pub struct Charon {
    state: Mutex<State>,
    log: mpsc::Sender<Vec<u8>>,
    net: Arc<FakeNet>,
    /// The service makes each tunnel's interface and gives it its address
    /// (Linux); otherwise charon makes a utun of its own for each.
    xfrm: bool,
    /// Which simulated charon this is: its addresses and utuns are its own.
    n: u32,
    otp: PathBuf,
    /// The utuns it made, for whoever ends it to take away.
    made: Arc<Mutex<Vec<String>>>,
}

impl Charon {
    pub fn new(log: mpsc::Sender<Vec<u8>>, net: Arc<FakeNet>, xfrm: bool, n: u32, otp: &Path, made: Arc<Mutex<Vec<String>>>) -> Arc<Self> {
        Arc::new(Self { state: Mutex::default(), log, net, xfrm, n, otp: otp.into(), made })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A line about a connection, named as charon does with `ike_name`.
    /// A line that names no connection of its own, as charon's about what
    /// it is asked over VICI.
    fn note(&self, text: &str) {
        let _ = self.log.try_send(format!("Jan  1 00:00:00 05[CFG] {text}\n").into_bytes());
    }

    async fn say(&self, conn: &str, text: &str) {
        self.say_as(conn, "IKE", text).await;
    }

    async fn say_as(&self, conn: &str, group: &str, text: &str) {
        let unique = self.lock().sas.get(conn).map_or(0, |s| s.unique);
        let _ = self.log.send(format!("Jan  1 00:00:00 07[{group}] <{conn}|{unique}> {text}\n").into_bytes()).await;
    }

    /// Serves its clients, until the task is dropped.
    pub async fn run(self: Arc<Self>, mut clients: mpsc::Receiver<DuplexStream>) -> String {
        let _ = self.log.send(b"Jan  1 00:00:00 00[DMN] charon (simulated) starting\n".to_vec()).await;
        while let Some(stream) = clients.recv().await {
            let me = self.clone();
            tokio::spawn(async move { me.serve(stream).await });
        }
        "charon stopped".into()
    }

    async fn serve(self: &Arc<Self>, stream: DuplexStream) {
        let (mut read, mut write) = tokio::io::split(stream);
        let (tx, mut events) = mpsc::channel(64);
        let client = {
            let mut st = self.lock();
            st.next += 1;
            let client = st.next;
            st.clients.insert(client, ClientEnd { registered: BTreeSet::new(), events: tx });
            client
        };
        loop {
            tokio::select! {
                packet = read_packet(&mut read) => {
                    let Ok(packet) = packet else { break };
                    let mut failed = false;
                    for reply in self.handle(client, packet) {
                        failed |= write_packet(&mut write, &reply).await.is_err();
                    }
                    if failed {
                        break;
                    }
                }
                Some(event) = events.recv() => {
                    if write_packet(&mut write, &event).await.is_err() {
                        break;
                    }
                }
            }
        }
        self.lock().clients.remove(&client);
    }

    /// To every client that listens to it.
    fn event(&self, name: &str, message: Message) {
        let st = self.lock();
        for client in st.clients.values().filter(|c| c.registered.contains(name)) {
            let _ = client.events.try_send(Packet::Event { name: name.into(), message: message.clone() });
        }
    }

    fn sa(&self, conn: &str) -> Message {
        let st = self.lock();
        let (installed, vip) = st.sas.get(conn).map_or((false, Ipv4Addr::UNSPECIFIED), |s| (s.installed, s.vip));
        let mut ike = Message::new()
            .with("state", if installed { "ESTABLISHED" } else { "CONNECTING" })
            .with("local-host", "192.0.2.10")
            .with("remote-host", "198.51.100.1")
            .list("local-vips", if installed { vec![vip.to_string()] } else { vec![] });
        if installed {
            let subnets = st.conns.get(conn).map(|c| c.subnets.clone()).unwrap_or_default();
            let child = Message::new()
                .with("name", conn)
                .with("state", "INSTALLED")
                .list("local-ts", [format!("{vip}/32")])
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

    /// The login of a connection: loaded under its name, or under the name
    /// of the connection it backs up.
    fn login_of(&self, conn: &str) -> (String, String) {
        let st = self.lock();
        let base = conn.strip_suffix("-bkp").unwrap_or(conn);
        ["xauth", "eap"].iter().find_map(|kind| st.logins.get(&format!("{base}-{kind}")).cloned()).unwrap_or_default()
    }

    fn handle(self: &Arc<Self>, client: u32, packet: Packet) -> Vec<Packet> {
        let (command, message) = match packet {
            Packet::Register(name) => {
                if let Some(c) = self.lock().clients.get_mut(&client) {
                    c.registered.insert(name);
                }
                return vec![Packet::Confirm];
            }
            Packet::Request { command, message } => (command, message),
            _ => return vec![],
        };
        match command.as_str() {
            "load-shared" => {
                if matches!(message.text("type"), Some("XAUTH" | "EAP")) {
                    let user = message.texts("owners").first().map(|s| (*s).to_owned()).unwrap_or_default();
                    let password = message.text("data").unwrap_or_default().to_owned();
                    let id = message.text("id").unwrap_or_default().to_owned();
                    self.lock().logins.insert(id, (user, password));
                }
                vec![Self::ok()]
            }
            "unload-shared" => {
                self.note(&format!("unloaded shared key with id '{}'", message.text("id").unwrap_or_default()));
                self.lock().logins.remove(message.text("id").unwrap_or_default());
                vec![Self::ok()]
            }
            "load-conn" => {
                let mut st = self.lock();
                for (name, conn) in message.entries() {
                    let tunneldeck_core::vici::Value::Section(conn) = conn else { continue };
                    self.note(&format!("added vici connection: {name}"));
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
            "unload-conn" => match self.lock().conns.remove(message.text("name").unwrap_or_default()) {
                Some(_) => {
                    self.note(&format!("removed vici connection: {}", message.text("name").unwrap_or_default()));
                    vec![Self::ok()]
                }
                None => vec![Self::no("connection not found")],
            },
            "initiate" => {
                let name = message.text("child").or(message.text("ike")).unwrap_or_default().to_owned();
                let mut st = self.lock();
                if !st.conns.contains_key(&name) {
                    return vec![Self::no(&format!("CHILD_SA config '{name}' not found"))];
                }
                st.next += 1;
                let k = st.next;
                // each its own, and no other simulated program's
                let vip = Ipv4Addr::new(10, 97, (self.n % 250) as u8, (2 + k % 250) as u8);
                let iface = (!self.xfrm).then(|| format!("utun{}", 1000 + (self.n * 64 + k) % 9000));
                st.sas.insert(name.clone(), SaState { installed: false, unique: k, vip, iface });
                drop(st);
                tokio::spawn(self.clone().negotiate(name));
                vec![Self::ok()]
            }
            "list-sas" => {
                let listens = self.lock().clients.get(&client).is_some_and(|c| c.registered.contains("list-sa"));
                let names: Vec<String> = self.lock().sas.keys().cloned().collect();
                let mut out: Vec<Packet> = Vec::new();
                if listens {
                    out.extend(names.iter().map(|n| Packet::Event { name: "list-sa".into(), message: self.sa(n) }));
                }
                out.push(Packet::Response(Message::new()));
                out
            }
            "terminate" => {
                let name = message.text("ike").unwrap_or_default().to_owned();
                let removed = self.lock().sas.remove(&name);
                match removed {
                    Some(sa) => {
                        if sa.installed {
                            self.down(&name, &sa);
                        }
                        vec![Self::ok()]
                    }
                    None => vec![Self::no("no matching SAs to terminate found")],
                }
            }
            _ => vec![Packet::UnknownCommand],
        }
    }

    fn down(&self, conn: &str, sa: &SaState) {
        if let Some(iface) = &sa.iface {
            let mut net = self.net.state();
            net.interfaces.retain(|i| &i.name != iface);
            net.table.routes.retain(|r| &r.iface != iface);
            drop(net);
            self.made.lock().unwrap_or_else(|e| e.into_inner()).retain(|i| i != iface);
        }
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
        self.say(&conn, &format!("initiating {mode}IKE_SA {conn}[1] to {host}")).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        if host.starts_with("down.") {
            self.say(&conn, "giving up after 5 retransmits").await;
            self.say(&conn, "establishing IKE_SA failed, peer not responding").await;
            return self.gone(&conn);
        }
        let (user, password) = self.login_of(&conn);
        if v2 {
            if password == "mute" {
                self.say(&conn, &format!("server requested EAP_IDENTITY (id 0x01), sending '{user}'")).await;
                self.say(&conn, "giving up after 3 retransmits").await;
                self.say(&conn, "establishing IKE_SA failed, peer not responding").await;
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
                self.say(&conn, line).await;
            }
            if password.starts_with("wrong") {
                return self.gone(&conn);
            }
            if password == "no-child" {
                // the IKE_SA stays, empty
                return;
            }
        } else if password == "code" || password == "late" {
            let asked = format!(
                "xauth-totp: OTP challenge detected (prompt: Email Code), waiting for {} (up to 90s)",
                self.otp.display()
            );
            self.say(&conn, &asked).await;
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
                    self.say(&conn, &format!("xauth-totp: timeout waiting for {}", self.otp.display())).await;
                    return self.gone(&conn);
                }
                Some(c) if c != "123456" => {
                    self.say(&conn, &format!("XAuth authentication of '{user}' (myself) failed")).await;
                    return self.gone(&conn);
                }
                Some(_) if password == "late" => {
                    self.say(&conn, "peer did not initiate expected exchange, reestablishing IKE_SA").await;
                    return self.say(&conn, &format!("initiating Aggressive Mode IKE_SA {conn}[2] to {host}")).await;
                }
                Some(_) => {}
            }
        } else if password == "code-unpatched" {
            // without the patch: the prompt is logged, the password sent again
            self.say_as(&conn, "CFG", "XAuth message: Email Code:").await;
            self.say(&conn, &format!("XAuth authentication of '{user}' (myself) failed")).await;
            return self.gone(&conn);
        } else if password == "wrong" {
            self.say(&conn, &format!("XAuth authentication of '{user}' (myself) failed")).await;
            return self.gone(&conn);
        }
        if !v2 {
            self.say(&conn, &format!("XAuth authentication of '{user}' (myself) successful")).await;
        }
        let Some((vip, iface)) = self.lock().sas.get(&conn).map(|s| (s.vip, s.iface.clone())) else {
            // terminated meanwhile
            return;
        };
        if let Some(iface) = &iface {
            self.say_as(&conn, "LIB", &format!("created TUN device: {iface}")).await;
        }
        // the events come on the socket, the log from a file: the line may
        // be read after them, as it was on Linux
        let late = password == "late-log";
        if !late {
            self.say(&conn, &format!("installing new virtual IP {vip}")).await;
        }
        // on Linux the service gives the tunnel's interface its address
        if let Some(iface) = iface {
            let mut net = self.net.state();
            net.interfaces.retain(|i| i.name != iface);
            net.interfaces.push(Interface { name: iface.clone(), ipv4: vec![vip] });
            drop(net);
            self.made.lock().unwrap_or_else(|e| e.into_inner()).push(iface);
        }
        match self.lock().sas.get_mut(&conn) {
            Some(sa) => sa.installed = true,
            None => return,
        }
        let mut up = self.sa(&conn);
        up = Message::new().with("up", "yes").section(&conn, up.section_of(&conn).cloned().unwrap_or_default());
        self.event("ike-updown", up.clone());
        self.event("child-updown", up);
        if late {
            tokio::time::sleep(Duration::from_millis(300)).await;
            self.say(&conn, &format!("installing new virtual IP {vip}")).await;
        }
    }
}
