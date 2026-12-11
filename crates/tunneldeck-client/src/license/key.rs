//! What a license key is: a JSON payload signed with Ed25519, written as
//! `TD1-<payload>.<signature>`, both in unpadded base64url. The payload
//! names whom it is for and until when it includes new versions; nothing
//! in it is trusted until its signature checks out against one of the
//! public keys built in.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

pub use super::Kind;

pub const PREFIX: &str = "TD1-";
/// What a signature covers before the payload, so that it can never pass
/// for a signature of anything else.
const CONTEXT: &[u8] = b"TunnelDeck license 1\n";
const MAX_TEXT: usize = 8 * 1024;

/// The public keys whose signatures this build accepts, by id. A new key is
/// added beside the old ones; an old one leaves only once no license signed
/// with it is still in use.
pub const KEYS: &[(&str, [u8; 32])] = &[
    // signs the sales, in the author's issuer (docs/licensing.md)
    (
        "k2",
        [
            0x07, 0xcf, 0x53, 0xe5, 0xcb, 0xc1, 0xef, 0x9e, 0xdd, 0xc6, 0x88, 0xbc, 0xa4, 0x26, 0xfc, 0x73,
            0x45, 0x32, 0x87, 0xe7, 0xaa, 0x84, 0x0c, 0xff, 0x61, 0xa4, 0x4f, 0xc6, 0x14, 0xdc, 0xa3, 0xa6,
        ],
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("this is not a TunnelDeck license")]
    NotALicense,
    #[error("the license is damaged")]
    Damaged,
    #[error("the license does not match its signature: it was changed or is damaged")]
    BadSignature,
    #[error("the license was signed with a key this version of TunnelDeck does not know ({0})")]
    UnknownKey(String),
    #[error("the license is of a newer kind: update TunnelDeck to use it")]
    NewerFormat,
    #[error("the license's {0} is not valid")]
    Field(&'static str),
}

/// A day, counted from 1970-01-01 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day(pub i64);

impl Day {
    pub fn today() -> Day {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Day((secs / 86_400) as i64)
    }

    /// `YYYY-MM-DD`, between the years 2000 and 9999.
    pub fn parse(text: &str) -> Option<Day> {
        let b = text.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let number = |s: &str| s.bytes().all(|c| c.is_ascii_digit()).then(|| s.parse::<i64>().ok()).flatten();
        let (y, m, d) = (number(&text[0..4])?, number(&text[5..7])?, number(&text[8..10])?);
        if !(2000..=9999).contains(&y) || !(1..=12).contains(&m) || d < 1 {
            return None;
        }
        let day = Day(days_from_civil(y, m, d));
        // the 31st of a short month comes back as another day
        (day.civil() == (y, m, d)).then_some(day)
    }

    pub fn plus(self, days: i64) -> Day {
        Day(self.0 + days)
    }

    fn civil(self) -> (i64, i64, i64) {
        civil_from_days(self.0)
    }
}

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = self.civil();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

// Howard Hinnant's algorithms, for years from 0 on.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// What a license says, as signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    /// 1
    pub v: u32,
    /// Which of [`KEYS`] signed it.
    pub kid: String,
    /// The license's number, as the sale knows it.
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    pub seats: u32,
    pub issued: String,
    /// New versions are included until this day: each version whose line
    /// (x.y) came out by then stays licensed for good.
    pub updates_until: String,
}

impl Payload {
    pub fn check(&self) -> Result<(), KeyError> {
        let text = |s: &str, max: usize| !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control);
        if !text(&self.kid, 32) {
            return Err(KeyError::Field("key id"));
        }
        if !text(&self.id, 64) {
            return Err(KeyError::Field("number"));
        }
        if !text(&self.name, 200) {
            return Err(KeyError::Field("name"));
        }
        if !text(&self.email, 254) || !self.email.contains('@') {
            return Err(KeyError::Field("e-mail"));
        }
        match (self.kind, &self.org) {
            (Kind::Organization, Some(org)) if text(org, 200) => {}
            (Kind::Organization, _) => return Err(KeyError::Field("organization")),
            (Kind::Individual, Some(org)) if !text(org, 200) => return Err(KeyError::Field("organization")),
            (Kind::Individual, _) => {}
        }
        if self.seats == 0 || (self.kind == Kind::Individual && self.seats != 1) {
            return Err(KeyError::Field("number of seats"));
        }
        let issued = Day::parse(&self.issued).ok_or(KeyError::Field("issue date"))?;
        let until = Day::parse(&self.updates_until).ok_or(KeyError::Field("end of updates"))?;
        if until < issued {
            return Err(KeyError::Field("end of updates"));
        }
        Ok(())
    }

    pub fn updates_until(&self) -> Day {
        Day::parse(&self.updates_until).unwrap_or(Day(0))
    }
}

/// A license whose signature checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct License {
    pub payload: Payload,
    /// As it is saved: without the line breaks and spaces it came with.
    pub text: String,
}

/// What a signature covers.
pub fn signed_message(payload: &[u8]) -> Vec<u8> {
    [CONTEXT, payload].concat()
}

/// The text of a license, from its payload and the signature of
/// [`signed_message`].
pub fn encode(payload: &[u8], signature: &[u8]) -> String {
    format!("{PREFIX}{}.{}", B64.encode(payload), B64.encode(signature))
}

/// Reads and checks a license, as pasted or as its file holds it: line
/// breaks and spaces are left out.
pub fn verify(text: &str, keys: &[(&str, [u8; 32])]) -> Result<License, KeyError> {
    if text.len() > MAX_TEXT {
        return Err(KeyError::NotALicense);
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let body = compact.strip_prefix(PREFIX).ok_or(KeyError::NotALicense)?;
    let (payload, signature) = body.split_once('.').ok_or(KeyError::Damaged)?;
    let payload = B64.decode(payload).map_err(|_| KeyError::Damaged)?;
    let signature = B64.decode(signature).map_err(|_| KeyError::Damaged)?;

    // read first only to pick the key: nothing else is trusted until then
    #[derive(Deserialize)]
    struct Header {
        v: u32,
        kid: String,
    }
    let header: Header = serde_json::from_slice(&payload).map_err(|_| KeyError::Damaged)?;
    if header.v != 1 {
        return Err(KeyError::NewerFormat);
    }
    let Some((_, key)) = keys.iter().find(|(id, _)| *id == header.kid) else {
        let shown: String = header.kid.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(16).collect();
        return Err(KeyError::UnknownKey(shown));
    };
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&signed_message(&payload), &signature)
        .map_err(|_| KeyError::BadSignature)?;

    let payload: Payload = serde_json::from_slice(&payload).map_err(|_| KeyError::Damaged)?;
    payload.check()?;
    Ok(License { payload, text: compact })
}

#[cfg(test)]
pub(crate) mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    /// A key made for the test, and its entry for [`KEYS`].
    pub(crate) fn test_key(kid: &'static str) -> (Ed25519KeyPair, (&'static str, [u8; 32])) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        (pair, (kid, public))
    }

    pub(crate) fn payload(kid: &str, updates_until: &str) -> Payload {
        Payload {
            v: 1,
            kid: kid.into(),
            id: "TD-TEST-0001".into(),
            kind: Kind::Individual,
            name: "Ana Example".into(),
            email: "ana@example.com".into(),
            org: None,
            seats: 1,
            issued: "2027-01-10".into(),
            updates_until: updates_until.into(),
        }
    }

    pub(crate) fn sign(pair: &Ed25519KeyPair, payload: &Payload) -> String {
        let json = serde_json::to_vec(payload).unwrap();
        encode(&json, pair.sign(&signed_message(&json)).as_ref())
    }

    #[test]
    fn days_go_both_ways() {
        for (text, day) in [("2000-01-01", 10_957), ("2026-12-10", 20_797), ("2028-02-29", 21_243)] {
            assert_eq!(Day::parse(text), Some(Day(day)), "{text}");
            assert_eq!(Day(day).to_string(), text);
        }
        for bad in ["2027-02-29", "2027-13-01", "2027-04-31", "1999-12-31", "2027-1-01", "2027/01/01", "２０２７-01-01"] {
            assert_eq!(Day::parse(bad), None, "{bad}");
        }
        let mut day = Day::parse("2027-12-30").unwrap();
        for next in ["2027-12-31", "2028-01-01", "2028-01-02"] {
            day = day.plus(1);
            assert_eq!(day.to_string(), next);
        }
    }

    #[test]
    fn a_signed_license_checks_out_with_its_key_only() {
        let (pair, entry) = test_key("t1");
        let (_, other) = test_key("t1");
        let text = sign(&pair, &payload("t1", "2028-01-10"));
        let license = verify(&text, &[entry]).unwrap();
        assert_eq!(license.payload.name, "Ana Example");
        assert_eq!(license.payload.updates_until(), Day::parse("2028-01-10").unwrap());
        assert_eq!(verify(&text, &[other]), Err(KeyError::BadSignature));
        assert_eq!(verify(&text, &[]), Err(KeyError::UnknownKey("t1".into())));
    }

    #[test]
    fn line_breaks_and_spaces_do_not_matter() {
        let (pair, entry) = test_key("t1");
        let text = sign(&pair, &payload("t1", "2028-01-10"));
        let wrapped: String = text.as_bytes().chunks(40).map(|c| format!("  {}\r\n", std::str::from_utf8(c).unwrap())).collect();
        assert_eq!(verify(&wrapped, &[entry]).unwrap().text, text);
    }

    #[test]
    fn a_changed_license_is_refused() {
        let (pair, entry) = test_key("t1");
        let text = sign(&pair, &payload("t1", "2028-01-10"));
        let (head, signature) = text.split_once('.').unwrap();
        let json = B64.decode(&head[PREFIX.len()..]).unwrap();
        let changed = String::from_utf8(json).unwrap().replace("2028-01-10", "2099-01-10");
        let forged = format!("{PREFIX}{}.{signature}", B64.encode(changed));
        assert_eq!(verify(&forged, &[entry]), Err(KeyError::BadSignature));

        let mut flipped = text.into_bytes();
        let last = flipped.len() - 2;
        flipped[last] = if flipped[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(verify(&String::from_utf8(flipped).unwrap(), &[entry]), Err(KeyError::BadSignature));
    }

    #[test]
    fn what_is_not_a_license_says_so() {
        let (_, entry) = test_key("t1");
        assert_eq!(verify("hello", &[entry]), Err(KeyError::NotALicense));
        assert_eq!(verify("TD1-abc", &[entry]), Err(KeyError::Damaged));
        assert_eq!(verify("TD1-!!.!!", &[entry]), Err(KeyError::Damaged));
        assert_eq!(verify(&"TD1-a.".repeat(3000), &[entry]), Err(KeyError::NotALicense));
        let newer = encode(br#"{"v":2,"kid":"t1"}"#, &[0; 64]);
        assert_eq!(verify(&newer, &[entry]), Err(KeyError::NewerFormat));
    }

    #[test]
    fn a_signed_payload_must_still_make_sense() {
        let (pair, entry) = test_key("t1");
        type Change = fn(&mut Payload);
        let cases: [(Change, &str); 6] = [
            (|p| p.email = "nobody".into(), "e-mail"),
            (|p| p.kind = Kind::Organization, "organization"),
            (|p| p.seats = 3, "number of seats"),
            (|p| p.updates_until = "2026-01-01".into(), "end of updates"),
            (|p| p.issued = "soon".into(), "issue date"),
            (|p| p.name = "Ana\u{7}".into(), "name"),
        ];
        for (change, field) in cases {
            let mut p = payload("t1", "2028-01-10");
            change(&mut p);
            assert_eq!(verify(&sign(&pair, &p), &[entry]), Err(KeyError::Field(field)), "{field}");
        }
        let mut org = payload("t1", "2028-01-10");
        org.kind = Kind::Organization;
        org.org = Some("Example Ltd".into());
        org.seats = 25;
        assert_eq!(verify(&sign(&pair, &org), &[entry]).unwrap().payload.seats, 25);
    }
}
