//! The tunnel: a TLS connection that, after one request, carries what a
//! `pppd` writes and reads, in pieces of at most [`MAX_FRAME`] bytes, each
//! after its size in four bytes.
//!
//! What goes by is PPP as a serial line would carry it. [`Sniffer`] reads
//! along just enough to learn the address the gateway gave this end, which
//! is how the service finds the interface: the `pppd` of macOS says nothing
//! where a program could read it.

use std::net::Ipv4Addr;

use crate::validate::Invalid;

/// The largest piece taken from the gateway. `pppd` writes far less at a time.
pub const MAX_FRAME: usize = 64 * 1024;
/// The largest piece sent, as NetExtender does.
pub const MAX_SEND: usize = 1514;

/// The request that turns the connection into the tunnel. `key` is what
/// the login got: it is checked because it comes from the gateway and goes
/// into a header.
pub fn connect_request(key: &str) -> Result<Vec<u8>, Invalid> {
    if key.is_empty() || key.len() > 1024 || !key.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(Invalid { what: "session", reason: "is not what a gateway gives".into() });
    }
    let headers = [
        ("X-SSLVPN-PROTOCOL", "2.0"),
        ("X-SSLVPN-SERVICE", "NETEXTENDER"),
        ("Proxy-Authorization", key),
        ("X-NX-Client-Platform", "Linux"),
        ("Connection-Medium", "MacOS"),
        ("X-NE-PROTOCOL", "2.0"),
        ("Frame-Encode", "off"),
    ];
    let mut out = String::from("CONNECT localhost:0 HTTP/1.0\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    Ok(out.into_bytes())
}

/// A piece of what `pppd` wrote, as the gateway takes it.
pub fn encode(piece: &[u8], out: &mut Vec<u8>) {
    for chunk in piece.chunks(MAX_SEND) {
        out.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// An HTTP answer where the tunnel should be: the gateway did not open
    /// it. Holds what it said after the status.
    #[error("the gateway did not open the tunnel: {0}")]
    Refused(String),
    #[error("the gateway sent a piece of {0} bytes")]
    TooLarge(usize),
}

/// Takes what arrives from the gateway and gives back the pieces for `pppd`.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole piece, or `None` until more arrives.
    pub fn piece(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        if self.buf.starts_with(b"HTTP") {
            let Some(end) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                return if self.buf.len() > 1024 { Err(FrameError::Refused(String::new())) } else { Ok(None) };
            };
            let line = String::from_utf8_lossy(&self.buf[..end]);
            let said = line.splitn(3, ' ').nth(2).unwrap_or("");
            return Err(FrameError::Refused(super::login::text(said)));
        }
        let size = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if size > MAX_FRAME {
            return Err(FrameError::TooLarge(size));
        }
        if self.buf.len() < 4 + size {
            return Ok(None);
        }
        let piece = self.buf[4..4 + size].to_vec();
        self.buf.drain(..4 + size);
        Ok(Some(piece))
    }
}

const FLAG: u8 = 0x7e;
const ESCAPE: u8 = 0x7d;
/// IPCP, and in it the answer that settles an address.
const IPCP: [u8; 2] = [0x80, 0x21];
const CONFIGURE_ACK: u8 = 2;
const OPTION_ADDRESS: u8 = 3;
/// No PPP frame that matters here is longer.
const MAX_PPP: usize = 4096;

/// Reads the PPP that comes from the gateway for the address it agreed to
/// give this end: the `Configure-Ack` of IPCP that repeats the address
/// `pppd` asked for last.
#[derive(Default)]
pub struct Sniffer {
    frame: Vec<u8>,
    escaped: bool,
    skipping: bool,
}

impl Sniffer {
    /// Takes in bytes for `pppd`; the address, when they settle one.
    pub fn take(&mut self, bytes: &[u8]) -> Option<Ipv4Addr> {
        let mut found = None;
        for &b in bytes {
            match b {
                FLAG => {
                    if !self.skipping
                        && let Some(addr) = address(&self.frame)
                    {
                        found = Some(addr);
                    }
                    self.frame.clear();
                    self.escaped = false;
                    self.skipping = false;
                }
                ESCAPE => self.escaped = true,
                _ if self.skipping => {}
                _ => {
                    self.frame.push(if self.escaped { b ^ 0x20 } else { b });
                    self.escaped = false;
                    if self.frame.len() > MAX_PPP {
                        self.frame.clear();
                        self.skipping = true;
                    }
                }
            }
        }
        found
    }
}

/// The address in a frame, if it is the gateway agreeing to one.
fn address(frame: &[u8]) -> Option<Ipv4Addr> {
    // the address and control bytes may have been left out
    let frame = frame.strip_prefix(&[0xff, 0x03]).unwrap_or(frame);
    let packet = frame.strip_prefix(&IPCP)?;
    let (&code, rest) = packet.split_first()?;
    if code != CONFIGURE_ACK || rest.len() < 3 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
    // the length counts the code, the identifier and itself
    let mut options = packet.get(4..length)?;
    while let [kind, size, ..] = *options {
        let size = usize::from(size);
        let option = options.get(2..size)?;
        if kind == OPTION_ADDRESS
            && let [a, b, c, d] = *option
        {
            let addr = Ipv4Addr::new(a, b, c, d);
            return (!addr.is_unspecified()).then_some(addr);
        }
        options = &options[size..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_names_the_session() {
        let text = String::from_utf8(connect_request("c2Vzc2lvbg==").unwrap()).unwrap();
        assert!(text.starts_with("CONNECT localhost:0 HTTP/1.0\r\nX-SSLVPN-PROTOCOL: 2.0\r\n"));
        assert!(text.contains("\r\nProxy-Authorization: c2Vzc2lvbg==\r\n"));
        assert!(text.ends_with("\r\nFrame-Encode: off\r\n\r\n"));
        for bad in ["", "a b", "a\r\nX-Other: 1", "é", &"x".repeat(1025)] {
            assert!(connect_request(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pieces_come_whole_however_they_arrive() {
        let mut wire = Vec::new();
        encode(b"first", &mut wire);
        encode(&[7u8; 3000], &mut wire);
        // 3000 bytes go as two pieces
        assert_eq!(wire.len(), 4 + 5 + 4 + 1514 + 4 + 1486);

        let mut d = Decoder::default();
        let mut got = Vec::new();
        for chunk in wire.chunks(7) {
            d.push(chunk);
            while let Some(piece) = d.piece().unwrap() {
                got.push(piece);
            }
        }
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], b"first");
        assert_eq!(got[1].len() + got[2].len(), 3000);
        assert_eq!(d.piece().unwrap(), None);
    }

    #[test]
    fn an_answer_in_place_of_the_tunnel_is_a_refusal() {
        let mut d = Decoder::default();
        d.push(b"HTTP/1.0 403 Forb");
        assert_eq!(d.piece(), Ok(None));
        d.push(b"idden\r\nServer: x\r\n\r\n");
        assert_eq!(d.piece(), Err(FrameError::Refused("Forbidden".into())));

        let mut d = Decoder::default();
        d.push(&[0x00, 0x02, 0x00, 0x00, 1, 2, 3]);
        assert_eq!(d.piece(), Err(FrameError::TooLarge(131_072)));
    }

    /// A frame as a serial line carries it.
    fn on_the_line(frame: &[u8]) -> Vec<u8> {
        let mut out = vec![FLAG];
        for &b in frame {
            if b < 0x20 || b == FLAG || b == ESCAPE {
                out.extend([ESCAPE, b ^ 0x20]);
            } else {
                out.push(b);
            }
        }
        out.push(FLAG);
        out
    }

    fn ipcp(code: u8, options: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff, 0x03, 0x80, 0x21, code, 0x01];
        f.extend(((4 + options.len()) as u16).to_be_bytes());
        f.extend(options);
        f.extend([0xaa, 0xbb]); // the checksum, which is not looked at
        f
    }

    #[test]
    fn learns_the_address_the_gateway_agreed_to() {
        let mut s = Sniffer::default();
        // LCP, and the gateway's own request: neither settles this end's address
        assert_eq!(s.take(&on_the_line(&[0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4])), None);
        assert_eq!(s.take(&on_the_line(&ipcp(1, &[3, 6, 10, 20, 0, 1]))), None);
        // a refusal that suggests an address is not yet the address
        assert_eq!(s.take(&on_the_line(&ipcp(3, &[3, 6, 10, 20, 9, 7]))), None);

        // the ack, with another option before it, arriving in two halves
        let ack = on_the_line(&ipcp(2, &[129, 6, 10, 20, 0, 10, 3, 6, 10, 20, 9, 7]));
        let (a, b) = ack.split_at(9);
        assert_eq!(s.take(a), None);
        assert_eq!(s.take(b), Some(Ipv4Addr::new(10, 20, 9, 7)));
    }

    #[test]
    fn reads_frames_without_the_address_bytes_and_ignores_broken_ones() {
        let mut s = Sniffer::default();
        let short = &ipcp(2, &[3, 6, 10, 0, 0, 5])[2..];
        assert_eq!(s.take(&on_the_line(short)), Some(Ipv4Addr::new(10, 0, 0, 5)));

        // a length that runs past the frame, an option of size 0, no address at all
        assert_eq!(s.take(&on_the_line(&[0x80, 0x21, 2, 1, 0, 60, 3, 6, 1, 1])), None);
        assert_eq!(s.take(&on_the_line(&[0x80, 0x21, 2, 1, 0, 8, 3, 0, 1, 1])), None);
        assert_eq!(s.take(&on_the_line(&ipcp(2, &[3, 6, 0, 0, 0, 0]))), None);

        // a frame too long to be one is dropped whole, and the next is read
        let mut long = vec![FLAG];
        long.extend(vec![0x41; 5000]);
        assert_eq!(s.take(&long), None);
        assert_eq!(s.take(&on_the_line(&ipcp(2, &[3, 6, 10, 0, 0, 6]))), Some(Ipv4Addr::new(10, 0, 0, 6)));
    }
}
