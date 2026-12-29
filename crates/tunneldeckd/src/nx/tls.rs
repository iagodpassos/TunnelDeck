//! TLS to the gateway: its certificate must be one the system trusts, or
//! one whose digest the profile names. Many of these gateways present a
//! certificate they signed themselves.

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use rustls_platform_verifier::Verifier;
use sha2::{Digest, Sha256};

use super::web::{Dial, Stream};

const CONNECT: Duration = Duration::from_secs(15);
const WAIT: Duration = Duration::from_secs(20);

/// The system's verdict, unless the profile trusts the certificate by its
/// digest. Either way the digest shown is remembered, to tell the user.
#[derive(Debug)]
struct Pinned {
    system: Verifier,
    trusted: Vec<String>,
    seen: Arc<Mutex<Option<String>>>,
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
        let digest: String = Sha256::digest(end_entity.as_ref()).iter().map(|b| format!("{b:02x}")).collect();
        let trusted = self.trusted.contains(&digest);
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(digest);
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
    seen: Arc<Mutex<Option<String>>>,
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
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Dial for Tls {
    fn dial(&self) -> io::Result<Box<dyn Stream>> {
        let (conn, sock) = self.connect()?;
        Ok(Box::new(StreamOwned::new(conn, sock)))
    }
}
