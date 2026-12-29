//! TLS to a gateway: its certificate must be one the system trusts, or one
//! whose digest the profile names. Many of these gateways present a
//! certificate they signed themselves.
//!
//! The SonicWall tunnel talks to its gateway through it. For a FortiGate the
//! service only looks: openconnect makes the tunnel, and is told the public
//! key of the certificate that passed here, which is then all it accepts.

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use rustls_platform_verifier::Verifier;
use sha2::{Digest, Sha256};

use crate::nx::web::{Dial, Stream};

const CONNECT: Duration = Duration::from_secs(15);
const WAIT: Duration = Duration::from_secs(20);

/// The certificate a gateway showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The SHA-256 of the whole certificate, as the profile names it.
    pub digest: String,
    /// The SHA-256 of its public key (the SubjectPublicKeyInfo), when the
    /// certificate could be read that far.
    pub key: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Seen {
    fn of(cert: &CertificateDer<'_>) -> Self {
        let key = ParsedCertificate::try_from(cert).ok().map(|c| hex(&Sha256::digest(c.subject_public_key_info())));
        Self { digest: hex(&Sha256::digest(cert.as_ref())), key }
    }
}

/// The system's verdict, unless the profile trusts the certificate by its
/// digest. Either way what was shown is remembered, to tell the user.
#[derive(Debug)]
struct Pinned {
    system: Verifier,
    trusted: Vec<String>,
    seen: Arc<Mutex<Option<Seen>>>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen = Seen::of(end_entity);
        let trusted = self.trusted.contains(&seen.digest);
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(seen);
        if trusted {
            return Ok(ServerCertVerified::assertion());
        }
        self.system.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.system.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.system.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.system.supported_verify_schemes()
    }
}

pub struct Tls {
    config: Arc<ClientConfig>,
    host: String,
    port: u16,
    seen: Arc<Mutex<Option<Seen>>>,
}

impl Tls {
    pub fn new(host: &str, port: u16, trusted: &[String]) -> Result<Self, String> {
        let provider: Arc<CryptoProvider> = Arc::new(rustls::crypto::ring::default_provider());
        let seen = Arc::new(Mutex::new(None));
        let system =
            Verifier::new(provider.clone()).map_err(|e| format!("cannot read the system's certificates: {e}"))?;
        let verifier = Pinned { system, trusted: trusted.to_vec(), seen: seen.clone() };
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Self { config: Arc::new(config), host: host.to_owned(), port, seen })
    }

    /// Connected and through the handshake, so that a certificate that is
    /// not trusted shows here and nowhere later.
    pub fn connect(&self) -> io::Result<(ClientConnection, TcpStream)> {
        let name = ServerName::try_from(self.host.clone()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{} has no address", self.host));
        let mut sock = None;
        for addr in (self.host.as_str(), self.port).to_socket_addrs()?.filter(|a| a.is_ipv4()) {
            match TcpStream::connect_timeout(&addr, CONNECT) {
                Ok(s) => {
                    sock = Some(s);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let mut sock = sock.ok_or(last)?;
        sock.set_nodelay(true)?;
        sock.set_read_timeout(Some(WAIT))?;
        sock.set_write_timeout(Some(WAIT))?;
        let mut conn = ClientConnection::new(self.config.clone(), name).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)?;
        }
        Ok((conn, sock))
    }

    /// The digest of the certificate that was turned down, when that is
    /// why `e` happened.
    pub fn untrusted(&self, e: &io::Error) -> Option<String> {
        let tls = e.get_ref()?.downcast_ref::<rustls::Error>()?;
        if !matches!(tls, rustls::Error::InvalidCertificate(_)) {
            return None;
        }
        self.seen().map(|s| s.digest)
    }

    /// The certificate of the last handshake.
    pub fn seen(&self) -> Option<Seen> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Why a gateway's certificate could not be vouched for.
#[derive(Debug, PartialEq, Eq)]
pub enum NoPin {
    /// Neither the system nor the profile trusts it: its digest.
    Untrusted(String),
    Other(String),
}

/// Connects to the gateway as far as its certificate, and returns the hash
/// of the public key of the one that passed, as openconnect's `--servercert`
/// takes it.
pub fn pin(host: &str, port: u16, trusted: &[String]) -> Result<String, NoPin> {
    let tls = Tls::new(host, port, trusted).map_err(NoPin::Other)?;
    match tls.connect() {
        Ok(_) => match tls.seen().and_then(|s| s.key) {
            Some(key) => Ok(format!("sha256:{key}")),
            None => Err(NoPin::Other("the gateway's certificate could not be read".into())),
        },
        Err(e) => Err(match tls.untrusted(&e) {
            Some(digest) => NoPin::Untrusted(digest),
            None => NoPin::Other(format!("cannot reach {host}:{port}: {e}")),
        }),
    }
}

impl Dial for Tls {
    fn dial(&self) -> io::Result<Box<dyn Stream>> {
        let (conn, sock) = self.connect()?;
        Ok(Box::new(StreamOwned::new(conn, sock)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate made for this test (`CN=vpn.example.com`, a P-256 key),
    /// with what `openssl dgst -sha256` gives for it whole and for its
    /// public key (`openssl x509 -pubkey | openssl pkey -pubin -outform der`).
    const CERT: &str = "\
        3082018b30820130a003020102021402bbfd2a6ff4565db97f2880179f459715ad9b86300a06082a8648ce3d040302301a311830\
        1606035504030c0f76706e2e6578616d706c652e636f6d301e170d3236313232393230343134355a170d33363132323632303431\
        34355a301a3118301606035504030c0f76706e2e6578616d706c652e636f6d3059301306072a8648ce3d020106082a8648ce3d03\
        010703420004b0deda1bf6e08ba22c2124389179695b5e45d249a81a44d24c5f501e1d255f6bfe4812e0213c2f1e875591d0368f\
        3d8a1c9ed75c64623b66947c2ea8c77056f7a3543052301d0603551d0e04160414ca73f2ecaf23fb2452fc62fe1e00744b94ca73\
        73300f0603551d130101ff040530030101ff30200603551d1104193017820f76706e2e6578616d706c652e636f6d87047f000001\
        300a06082a8648ce3d0403020349003046022100ec9665ba8ef43d37c4594d8ef314b9d8f8c76bf3f433bd88bf1a88b1141b9d07\
        022100dbaa11899978318bc9725c14f65ebd7f7d637af6a720d532a3ee48b5afa8f0fd\
        ";
    const DIGEST: &str = "b44d1785fdfd19a3822b4750264e544ef75c6b8bc79b51bfcf3088b3d5bf677a";
    const KEY: &str = "51b42167f6e2cde59ae13f920e0a120fc6ac03602ae540c057eafebd91280d7f";

    #[test]
    fn tells_a_certificate_from_its_public_key() {
        let byte = |d: &[u8]| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap();
        let der: Vec<u8> = CERT.trim().as_bytes().chunks(2).map(byte).collect();
        let seen = Seen::of(&CertificateDer::from(der));
        assert_eq!(seen, Seen { digest: DIGEST.into(), key: Some(KEY.into()) });
        // what openconnect is given is the key's, in the form it takes
        tunneldeck_core::forti::config::pin(&format!("sha256:{KEY}")).unwrap();
        // not a certificate: a digest all the same, and no key
        let odd = Seen::of(&CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01]));
        assert!(odd.key.is_none() && odd.digest.len() == 64);
    }

    #[test]
    fn a_gateway_that_is_not_there_is_no_untrusted_certificate() {
        // a port nothing listens on
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let Err(NoPin::Other(e)) = pin("127.0.0.1", port, &[]) else { panic!("it answered") };
        assert!(e.starts_with(&format!("cannot reach 127.0.0.1:{port}: ")), "{e}");
    }
}
