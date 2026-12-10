//! Makes the key pair of TunnelDeck's licenses and signs them. Only the
//! author runs it: the private key never enters the repository, a package
//! or the CI (docs/licensing.md).
//!
//!   tunneldeck-signer keygen --kid k1 --out k1.key
//!   op read "op://Vault/TunnelDeck license key k1/key" |
//!     tunneldeck-signer sign --key - --name "Ana Example" --email ana@example.com

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand, ValueEnum};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tunneldeck_client::license::Kind;
use tunneldeck_client::license::key::{self, Day, KEYS, Payload};

#[derive(Parser)]
#[command(name = "tunneldeck-signer", about = "Key pair and licenses of TunnelDeck's official builds")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make a key pair: the private key goes to a new file (keep it in
    /// 1Password, then delete the file); the public key, as the line to add
    /// to KEYS in crates/tunneldeck-client/src/license/key.rs, to the output
    Keygen {
        /// The key's id, as licenses will name it
        #[arg(long)]
        kid: String,
        /// Where the private key goes; must not exist yet
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a license and write its text to the output
    Sign {
        /// The private key's file, or "-" to read it from the standard input
        #[arg(long)]
        key: PathBuf,
        /// The key's id; the first of KEYS when left out
        #[arg(long)]
        kid: Option<String>,
        #[arg(long, value_enum, default_value_t = KindArg::Individual)]
        kind: KindArg,
        #[arg(long)]
        name: String,
        #[arg(long)]
        email: String,
        /// The organization: for an organization's license
        #[arg(long)]
        org: Option<String>,
        #[arg(long, default_value_t = 1)]
        seats: u32,
        /// The license's number; made up when left out
        #[arg(long)]
        id: Option<String>,
        /// YYYY-MM-DD; today when left out
        #[arg(long)]
        issued: Option<String>,
        /// YYYY-MM-DD; a year after it was issued when left out
        #[arg(long)]
        updates_until: Option<String>,
    },
    /// Check a license against the keys built in and show what it says
    Show {
        /// Its file, or "-" for the standard input
        file: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum KindArg {
    Individual,
    Organization,
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Cmd::Keygen { kid, out } => keygen(&kid, &out),
        Cmd::Sign { key, kid, kind, name, email, org, seats, id, issued, updates_until } => {
            let kind = match kind {
                KindArg::Individual => Kind::Individual,
                KindArg::Organization => Kind::Organization,
            };
            let issued = match issued {
                Some(day) => Day::parse(&day).with_context(|| format!("--issued {day}"))?,
                None => Day::today(),
            };
            let updates_until = match updates_until {
                Some(day) => Day::parse(&day).with_context(|| format!("--updates-until {day}"))?,
                None => a_year_after(issued),
            };
            let kid = match kid.or_else(|| KEYS.first().map(|(id, _)| (*id).to_owned())) {
                Some(kid) => kid,
                None => bail!("no key built in yet: give --kid"),
            };
            let payload = Payload {
                v: 1,
                kid,
                id: id.map_or_else(|| made_up_id(issued), Ok)?,
                kind,
                name,
                email,
                org,
                seats,
                issued: issued.to_string(),
                updates_until: updates_until.to_string(),
            };
            println!("{}", sign(&read(&key)?, &payload)?);
            Ok(())
        }
        Cmd::Show { file } => {
            let license = key::verify(&read(&file)?, KEYS)?;
            println!("{}", serde_json::to_string_pretty(&license.payload)?);
            Ok(())
        }
    }
}

fn read(path: &Path) -> anyhow::Result<String> {
    let mut text = String::new();
    if path == Path::new("-") {
        io::stdin().take(64 * 1024).read_to_string(&mut text)?;
    } else {
        std::fs::File::open(path)
            .and_then(|f| f.take(64 * 1024).read_to_string(&mut text))
            .with_context(|| path.display().to_string())?;
    }
    Ok(text)
}

fn keygen(kid: &str, out: &Path) -> anyhow::Result<()> {
    if kid.is_empty() || !kid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        bail!("a key id is letters, digits and dashes");
    }
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| anyhow::anyhow!("no key made"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| anyhow::anyhow!("no key made"))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .with_context(|| out.display().to_string())?;
    file.write_all(format!("{}\n", B64.encode(pkcs8.as_ref())).as_bytes())?;
    file.sync_all()?;
    let bytes: Vec<String> = pair.public_key().as_ref().iter().map(|b| format!("0x{b:02x}")).collect();
    println!("(\"{kid}\", [{}]),", bytes.join(", "));
    Ok(())
}

/// The text of a signed license, checked with the key's own public half.
fn sign(private: &str, payload: &Payload) -> anyhow::Result<String> {
    payload.check()?;
    let pkcs8 = B64.decode(private.trim()).context("the private key is not base64")?;
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| anyhow::anyhow!("this is not a private key"))?;
    if let Some((_, public)) = KEYS.iter().find(|(id, _)| *id == payload.kid)
        && public.as_slice() != pair.public_key().as_ref()
    {
        bail!("this private key is not {}'s", payload.kid);
    }
    let json = serde_json::to_vec(payload)?;
    let text = key::encode(&json, pair.sign(&key::signed_message(&json)).as_ref());
    let public: [u8; 32] = pair.public_key().as_ref().try_into()?;
    key::verify(&text, &[(payload.kid.as_str(), public)])?;
    Ok(text)
}

/// The same day a year later; the 1st of March for the 29th of February.
fn a_year_after(day: Day) -> Day {
    let text = day.to_string();
    let year: i64 = text[..4].parse().unwrap_or(2000);
    Day::parse(&format!("{}{}", year + 1, &text[4..])).unwrap_or(day.plus(366))
}

fn made_up_id(issued: Day) -> anyhow::Result<String> {
    let mut random = [0u8; 3];
    SystemRandom::new().fill(&mut random).map_err(|_| anyhow::anyhow!("no random bytes"))?;
    let digits: String = random.iter().map(|b| format!("{b:02X}")).collect();
    Ok(format!("TD-{}-{digits}", issued.to_string().replace('-', "")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_what_the_app_accepts() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        let payload = Payload {
            v: 1,
            kid: "t9".into(),
            id: made_up_id(Day::parse("2027-01-10").unwrap()).unwrap(),
            kind: Kind::Organization,
            name: "Ana Example".into(),
            email: "it@example.com".into(),
            org: Some("Example Ltd".into()),
            seats: 12,
            issued: "2027-01-10".into(),
            updates_until: a_year_after(Day::parse("2027-01-10").unwrap()).to_string(),
        };
        let text = sign(&B64.encode(pkcs8.as_ref()), &payload).unwrap();
        let license = key::verify(&text, &[("t9", public)]).unwrap();
        assert_eq!(license.payload, payload);
        assert_eq!(license.payload.updates_until, "2028-01-10");
        assert!(license.payload.id.starts_with("TD-20270110-"));
    }

    #[test]
    fn a_year_after_a_leap_day_is_the_first_of_march() {
        assert_eq!(a_year_after(Day::parse("2028-02-29").unwrap()).to_string(), "2029-03-01");
    }
}
