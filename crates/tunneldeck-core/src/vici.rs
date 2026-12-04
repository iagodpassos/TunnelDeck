//! strongSwan's VICI protocol, which the service speaks with its own charon
//! over a socket only root can reach: commands with their responses, and
//! events.
//!
//! A frame is a 4-byte big-endian length followed by a packet: its type, a
//! name for the named types, and a message. A message is a tree of sections,
//! keys with values, and lists of values. Values are bytes; charon uses
//! strings. Written from the protocol's description in the plugin's README.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The longest frame charon accepts.
pub const MAX_FRAME: usize = 512 * 1024;
/// Sections within sections, at most: charon's messages need four or five.
const MAX_DEPTH: usize = 16;

const SECTION_START: u8 = 1;
const SECTION_END: u8 = 2;
const KEY_VALUE: u8 = 3;
const LIST_START: u8 = 4;
const LIST_ITEM: u8 = 5;
const LIST_END: u8 = 6;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("vici: {0}")]
pub struct ViciError(pub &'static str);

fn fail<T>(why: &'static str) -> Result<T, ViciError> {
    Err(ViciError(why))
}

/// A value, wiped when dropped: some are passwords. Never printed.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Blob(Vec<u8>);

impl Blob {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }
}

impl fmt::Debug for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blob({} bytes)", self.0.len())
    }
}

impl From<&str> for Blob {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl From<String> for Blob {
    fn from(s: String) -> Self {
        Self(s.into_bytes())
    }
}

impl From<&String> for Blob {
    fn from(s: &String) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl From<Vec<u8>> for Blob {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Blob(Blob),
    Section(Message),
    List(Vec<Blob>),
}

/// A section: what it holds, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    entries: Vec<(String, Value)>,
}

impl Message {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, key: &str, value: impl Into<Blob>) -> Self {
        self.entries.push((key.to_owned(), Value::Blob(value.into())));
        self
    }

    pub fn section(mut self, key: &str, section: Message) -> Self {
        self.entries.push((key.to_owned(), Value::Section(section)));
        self
    }

    pub fn list<I, B>(mut self, key: &str, items: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Blob>,
    {
        self.entries.push((key.to_owned(), Value::List(items.into_iter().map(Into::into).collect())));
        self
    }

    pub fn entries(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::Blob(b) => b.as_str(),
            _ => None,
        }
    }

    pub fn section_of(&self, key: &str) -> Option<&Message> {
        match self.get(key)? {
            Value::Section(m) => Some(m),
            _ => None,
        }
    }

    /// The list's items that are text.
    pub fn texts(&self, key: &str) -> Vec<&str> {
        match self.get(key) {
            Some(Value::List(items)) => items.iter().filter_map(Blob::as_str).collect(),
            _ => Vec::new(),
        }
    }

    /// charon's booleans: `yes` and `no`.
    pub fn yes(&self, key: &str) -> bool {
        self.text(key) == Some("yes")
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ViciError> {
        // room enough for what the service sends, so that no secret is left
        // behind in a buffer given up as it grows
        let mut out = Zeroizing::new(Vec::with_capacity(8192));
        self.encode_into(&mut out, 0)?;
        Ok(out)
    }

    fn encode_into(&self, out: &mut Vec<u8>, depth: usize) -> Result<(), ViciError> {
        if depth > MAX_DEPTH {
            return fail("sections nested too deep");
        }
        for (key, value) in &self.entries {
            match value {
                Value::Blob(b) => {
                    out.push(KEY_VALUE);
                    put_name(out, key)?;
                    put_value(out, b)?;
                }
                Value::Section(m) => {
                    out.push(SECTION_START);
                    put_name(out, key)?;
                    m.encode_into(out, depth + 1)?;
                    out.push(SECTION_END);
                }
                Value::List(items) => {
                    out.push(LIST_START);
                    put_name(out, key)?;
                    for b in items {
                        out.push(LIST_ITEM);
                        put_value(out, b)?;
                    }
                    out.push(LIST_END);
                }
            }
        }
        Ok(())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ViciError> {
        let mut r = Reader { bytes, pos: 0 };
        // the root, then each open section with its name
        let mut open: Vec<(String, Message)> = vec![(String::new(), Message::new())];
        let mut list: Option<(String, Vec<Blob>)> = None;
        while let Some(kind) = r.byte() {
            match (kind, list.as_mut()) {
                (LIST_ITEM, Some((_, items))) => items.push(r.value()?),
                (LIST_END, Some(_)) => {
                    let (name, items) = list.take().expect("just matched");
                    top(&mut open).entries.push((name, Value::List(items)));
                }
                (LIST_ITEM | LIST_END, None) => return fail("a list item outside a list"),
                (_, Some(_)) => return fail("an unfinished list"),
                (SECTION_START, None) => {
                    if open.len() > MAX_DEPTH {
                        return fail("sections nested too deep");
                    }
                    let name = r.name()?;
                    open.push((name, Message::new()));
                }
                (SECTION_END, None) => {
                    if open.len() == 1 {
                        return fail("a section closed twice");
                    }
                    let (name, section) = open.pop().expect("more than the root");
                    top(&mut open).entries.push((name, Value::Section(section)));
                }
                (KEY_VALUE, None) => {
                    let name = r.name()?;
                    let value = r.value()?;
                    top(&mut open).entries.push((name, Value::Blob(value)));
                }
                (LIST_START, None) => list = Some((r.name()?, Vec::new())),
                _ => return fail("an unknown element"),
            }
        }
        if list.is_some() || open.len() != 1 {
            return fail("an unfinished section or list");
        }
        Ok(open.pop().expect("the root").1)
    }
}

/// The innermost open section.
fn top(open: &mut [(String, Message)]) -> &mut Message {
    &mut open.last_mut().expect("the root is never closed").1
}

fn put_name(out: &mut Vec<u8>, name: &str) -> Result<(), ViciError> {
    let Ok(len) = u8::try_from(name.len()) else { return fail("a name longer than 255 bytes") };
    out.push(len);
    out.extend_from_slice(name.as_bytes());
    Ok(())
}

fn put_value(out: &mut Vec<u8>, b: &Blob) -> Result<(), ViciError> {
    let Ok(len) = u16::try_from(b.0.len()) else { return fail("a value longer than 65535 bytes") };
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&b.0);
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn take(&mut self, n: usize) -> Result<&[u8], ViciError> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.bytes.len());
        let Some(end) = end else { return fail("cut short") };
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn name(&mut self) -> Result<String, ViciError> {
        let Some(len) = self.byte() else { return fail("cut short") };
        let bytes = self.take(len.into())?;
        match std::str::from_utf8(bytes) {
            Ok(s) if s.is_ascii() => Ok(s.to_owned()),
            _ => fail("a name that is not ASCII"),
        }
    }

    fn value(&mut self) -> Result<Blob, ViciError> {
        let len = u16::from_be_bytes([self.byte().ok_or(ViciError("cut short"))?, self.byte().ok_or(ViciError("cut short"))?]);
        Ok(Blob(self.take(len.into())?.to_vec()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    Request { command: String, message: Message },
    Response(Message),
    /// charon has no such command.
    UnknownCommand,
    Register(String),
    Unregister(String),
    /// The registration went through.
    Confirm,
    /// charon has no such event.
    UnknownEvent,
    Event { name: String, message: Message },
}

impl Packet {
    /// The whole frame, its length first.
    pub fn frame(&self) -> Result<Zeroizing<Vec<u8>>, ViciError> {
        let mut body = Zeroizing::new(Vec::with_capacity(8192 + 300));
        body.extend_from_slice(&[0; 4]);
        let named = |body: &mut Vec<u8>, kind: u8, name: &str| {
            body.push(kind);
            put_name(body, name)
        };
        match self {
            Packet::Request { command, message } => {
                named(&mut body, 0, command)?;
                body.extend_from_slice(&message.encode()?);
            }
            Packet::Response(message) => {
                body.push(1);
                body.extend_from_slice(&message.encode()?);
            }
            Packet::UnknownCommand => body.push(2),
            Packet::Register(name) => named(&mut body, 3, name)?,
            Packet::Unregister(name) => named(&mut body, 4, name)?,
            Packet::Confirm => body.push(5),
            Packet::UnknownEvent => body.push(6),
            Packet::Event { name, message } => {
                named(&mut body, 7, name)?;
                body.extend_from_slice(&message.encode()?);
            }
        }
        let len = body.len() - 4;
        if len > MAX_FRAME {
            return fail("a frame longer than 512 KiB");
        }
        body[..4].copy_from_slice(&(len as u32).to_be_bytes());
        Ok(body)
    }

    /// From a frame's length: how many bytes follow.
    pub fn length(header: [u8; 4]) -> Result<usize, ViciError> {
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 || len > MAX_FRAME {
            return fail("a frame of no or too many bytes");
        }
        Ok(len)
    }

    /// A packet, from what followed its frame's length.
    pub fn decode(bytes: &[u8]) -> Result<Self, ViciError> {
        let mut r = Reader { bytes, pos: 0 };
        let Some(kind) = r.byte() else { return fail("an empty packet") };
        let rest = |r: &Reader<'_>| Message::decode(&r.bytes[r.pos..]);
        let only = |r: &Reader<'_>, p: Packet| if r.pos == r.bytes.len() { Ok(p) } else { fail("bytes after the packet") };
        match kind {
            0 => {
                let command = r.name()?;
                Ok(Packet::Request { command, message: rest(&r)? })
            }
            1 => Ok(Packet::Response(rest(&r)?)),
            2 => only(&r, Packet::UnknownCommand),
            3 => {
                let name = r.name()?;
                only(&r, Packet::Register(name))
            }
            4 => {
                let name = r.name()?;
                only(&r, Packet::Unregister(name))
            }
            5 => only(&r, Packet::Confirm),
            6 => only(&r, Packet::UnknownEvent),
            7 => {
                let name = r.name()?;
                Ok(Packet::Event { name, message: rest(&r)? })
            }
            _ => fail("an unknown packet type"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_the_readmes_example() {
        let m = Message::new()
            .with("key1", "value1")
            .section("section1", Message::new().section("sub-section", Message::new().with("key2", "value2")).list(
                "list1",
                ["item1", "item2"],
            ));
        let mut expected = vec![3, 4];
        expected.extend(b"key1");
        expected.extend([0, 6]);
        expected.extend(b"value1");
        expected.extend([1, 8]);
        expected.extend(b"section1");
        expected.extend([1, 11]);
        expected.extend(b"sub-section");
        expected.extend([3, 4]);
        expected.extend(b"key2");
        expected.extend([0, 6]);
        expected.extend(b"value2");
        expected.push(2);
        expected.extend([4, 5]);
        expected.extend(b"list1");
        expected.extend([5, 0, 5]);
        expected.extend(b"item1");
        expected.extend([5, 0, 5]);
        expected.extend(b"item2");
        expected.extend([6, 2]);
        assert_eq!(*m.encode().unwrap(), expected);
        let back = Message::decode(&expected).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.text("key1"), Some("value1"));
        let s = back.section_of("section1").unwrap();
        assert_eq!(s.texts("list1"), ["item1", "item2"]);
        assert_eq!(s.section_of("sub-section").unwrap().text("key2"), Some("value2"));
        assert_eq!(back.text("section1"), None);
    }

    #[test]
    fn refuses_what_is_malformed() {
        for bad in [
            &[1, 1, b'a'][..],          // a section never closed
            &[2],                       // closed twice
            &[5, 0, 0],                 // an item outside a list
            &[4, 1, b'l', 4, 1, b'm'],  // a list in a list
            &[4, 1, b'l', 3, 1, b'k', 0, 0, 6], // a key in a list
            &[3, 1, b'k', 0, 5, b'a'],  // cut short
            &[3, 1, 0xff, 0, 0],        // a name that is not ASCII
            &[9],
        ] {
            assert!(Message::decode(bad).is_err(), "{bad:?}");
        }
        let mut deep = Vec::new();
        for _ in 0..=MAX_DEPTH {
            deep.extend([1, 1, b's']);
        }
        deep.extend(std::iter::repeat_n(2, MAX_DEPTH + 1));
        assert!(Message::decode(&deep).is_err());
        assert!(Message::new().with(&"k".repeat(256), "v").encode().is_err());
        assert!(Message::new().with("k", vec![0; 65536]).encode().is_err());
    }

    #[test]
    fn frames_packets() {
        let request = Packet::Request { command: "load-shared".into(), message: Message::new().with("type", "IKE") };
        let frame = request.frame().unwrap();
        let len = Packet::length(frame[..4].try_into().unwrap()).unwrap();
        assert_eq!(len, frame.len() - 4);
        assert_eq!(frame[4..7], [0, 11, b'l']);
        assert_eq!(Packet::decode(&frame[4..]).unwrap(), request);
        for p in [
            Packet::Response(Message::new().with("success", "yes")),
            Packet::UnknownCommand,
            Packet::Register("ike-updown".into()),
            Packet::Unregister("log".into()),
            Packet::Confirm,
            Packet::UnknownEvent,
            Packet::Event { name: "child-updown".into(), message: Message::new().with("up", "yes") },
        ] {
            let frame = p.frame().unwrap();
            assert_eq!(Packet::decode(&frame[4..]).unwrap(), p);
        }
        assert!(Packet::decode(&[5, 0]).is_err());
        assert!(Packet::decode(&[8]).is_err());
        assert!(Packet::length([0; 4]).is_err());
        assert!(Packet::length((MAX_FRAME as u32 + 1).to_be_bytes()).is_err());
        // what a password looks like in a log
        let m = Message::new().with("data", "hunter2");
        assert!(!format!("{m:?}").contains("hunter2"));
        assert!(m.yes("data").eq(&false));
    }
}
