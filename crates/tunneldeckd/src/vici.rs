//! Talking to charon over its VICI socket: commands, each with its answer,
//! and the events it raises at any time in between.

use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tunneldeck_core::ipsec::sa::{self, Sa};
use tunneldeck_core::vici::{Message, Packet, ViciError};
use zeroize::Zeroizing;

use crate::launch::Io;

/// For charon to answer a command.
const ANSWER: Duration = Duration::from_secs(10);

fn invalid(e: ViciError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub async fn read_packet(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Packet> {
    let mut header = [0; 4];
    r.read_exact(&mut header).await?;
    let len = Packet::length(header).map_err(invalid)?;
    let mut body = Zeroizing::new(vec![0; len]);
    r.read_exact(&mut body).await?;
    Packet::decode(&body).map_err(invalid)
}

pub async fn write_packet(w: &mut (impl AsyncWrite + Unpin), packet: &Packet) -> io::Result<()> {
    let frame = packet.frame().map_err(invalid)?;
    w.write_all(&frame).await?;
    w.flush().await
}

pub struct Client {
    write: WriteHalf<Box<dyn Io>>,
    replies: mpsc::Receiver<Packet>,
    events: mpsc::Receiver<(String, Message)>,
    /// Events that came while a command waited for its answer.
    pending: VecDeque<(String, Message)>,
    /// Reads the socket; ends with the client, letting the socket go.
    reader: tokio::task::AbortHandle,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Client {
    pub fn new(io: Box<dyn Io>) -> Self {
        let (mut read, write) = tokio::io::split(io);
        let (reply_tx, replies) = mpsc::channel(4);
        let (event_tx, events) = mpsc::channel(256);
        let reader = tokio::spawn(async move {
            loop {
                let delivered = match read_packet(&mut read).await {
                    Ok(Packet::Event { name, message }) => event_tx.send((name, message)).await.is_ok(),
                    Ok(other) => reply_tx.send(other).await.is_ok(),
                    // closed, or something charon would never send
                    Err(_) => return,
                };
                if !delivered {
                    return;
                }
            }
        })
        .abort_handle();
        Self { write, replies, events, pending: VecDeque::new(), reader }
    }

    async fn exchange(&mut self, packet: Packet) -> Result<Packet, String> {
        write_packet(&mut self.write, &packet).await.map_err(|e| format!("charon's control socket: {e}"))?;
        match timeout(ANSWER, self.replies.recv()).await {
            Ok(Some(p)) => Ok(p),
            Ok(None) => Err("charon closed its control socket".into()),
            Err(_) => Err("charon did not answer".into()),
        }
    }

    pub async fn register(&mut self, event: &str) -> Result<(), String> {
        match self.exchange(Packet::Register(event.into())).await? {
            Packet::Confirm => Ok(()),
            _ => Err(format!("charon does not raise {event} events")),
        }
    }

    /// A command, and its answer when it went through.
    pub async fn command(&mut self, command: &str, message: Message) -> Result<Message, String> {
        match self.exchange(Packet::Request { command: command.into(), message }).await? {
            Packet::Response(m) if m.get("success").is_none() || m.yes("success") => Ok(m),
            Packet::Response(m) => Err(m.text("errmsg").unwrap_or("it failed").to_owned()),
            Packet::UnknownCommand => Err(format!("charon has no {command} command")),
            _ => Err("charon answered out of turn".into()),
        }
    }

    /// The SAs, without waiting for one charon is busy with (one waiting
    /// for a one-time code, say): those are left out. Needs `list-sa`
    /// events registered.
    pub async fn list_sas(&mut self) -> Result<Vec<Sa>, String> {
        self.command("list-sas", Message::new().with("noblock", "yes")).await?;
        // the events came before the answer, so they are all in by now
        let mut out = Vec::new();
        while let Ok((name, message)) = self.events.try_recv() {
            if name == "list-sa" {
                out.extend(sa::sas(&message));
            } else {
                self.pending.push_back((name, message));
            }
        }
        Ok(out)
    }

    /// The next event; `None` once charon closed the socket.
    pub async fn event(&mut self) -> Option<(String, Message)> {
        if let Some(e) = self.pending.pop_front() {
            return Some(e);
        }
        self.events.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A charon that answers a `list-sas` with one SA, and raises an event
    /// before the answer.
    #[tokio::test]
    async fn sorts_events_from_answers() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(theirs);
            while let Ok(p) = read_packet(&mut read).await {
                let reply = match p {
                    Packet::Register(_) => vec![Packet::Confirm],
                    Packet::Request { command, .. } if command == "list-sas" => vec![
                        Packet::Event { name: "child-updown".into(), message: Message::new().with("up", "yes") },
                        Packet::Event {
                            name: "list-sa".into(),
                            message: Message::new().section("acme", Message::new().with("state", "ESTABLISHED")),
                        },
                        Packet::Response(Message::new()),
                    ],
                    Packet::Request { command, .. } if command == "initiate" => {
                        vec![Packet::Response(Message::new().with("success", "no").with("errmsg", "config 'x' not found"))]
                    }
                    _ => vec![Packet::UnknownCommand],
                };
                for r in reply {
                    write_packet(&mut write, &r).await.unwrap();
                }
            }
        });
        let mut c = Client::new(Box::new(ours));
        c.register("list-sa").await.unwrap();
        let sas = c.list_sas().await.unwrap();
        assert_eq!(sas.len(), 1);
        assert!(sas[0].established);
        // the other event waits for its turn
        assert_eq!(c.event().await.unwrap().0, "child-updown");
        assert_eq!(c.command("initiate", Message::new()).await.unwrap_err(), "config 'x' not found");
        assert!(c.command("nothing", Message::new()).await.unwrap_err().contains("no nothing command"));
    }
}
