//! Talking to the server over TLS.
//!
//! By default the server uses a certificate it made itself, and the install
//! command carries the SHA-256 hash of its public key ("pin"). The agent
//! then accepts exactly that key: no certificate authority is involved, so
//! nothing has to be installed on the device and a look-alike server with
//! any other key is refused. With no pin, normal public-CA validation is used.

use base64::Engine;
use flate2::{write::GzEncoder, Compression};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug)]
pub enum Error {
    /// The server refused this device's key: revoked or deleted.
    Unauthorized(String),
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unauthorized(m) | Error::Other(m) => f.write_str(m),
        }
    }
}

pub fn parse_pin(pin: &str) -> Result<[u8; 32], String> {
    let b64 = pin.trim().strip_prefix("sha256//").unwrap_or(pin.trim());
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| format!("invalid pin {pin:?}: expected sha256//<base64>"))?;
    raw.try_into()
        .map_err(|_| format!("invalid pin {pin:?}: not a SHA-256 hash"))
}

#[derive(Debug)]
struct PinnedKey {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|e| rustls::Error::General(format!("bad server certificate: {e}")))?;
        let spki = cert.subject_public_key_info();
        if Sha256::digest(spki.as_ref()).as_slice() == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server key does not match the pinned key (wrong server, or its key changed)"
                    .into(),
            ))
        }
    }

    // The handshake signatures prove the server holds the private key that
    // matches the pinned public key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct Client {
    base: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(server: &str, pin: &str) -> Result<Self, String> {
        let base = server.trim_end_matches('/').to_string();
        if !base.starts_with("https://") {
            return Err(format!(
                "server URL must start with https:// (got {server:?})"
            ));
        }
        // ring rather than aws-lc-rs: pure Rust plus a little C, so the agent
        // cross-compiles to static musl binaries without cmake or a C++ toolchain.
        #[allow(deprecated)]
        let provider = Arc::new(ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?;
        let tls = if pin.trim().is_empty() {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            builder
                .dangerous() // replaces CA validation with the stricter key pin
                .with_custom_certificate_verifier(Arc::new(PinnedKey {
                    pin: parse_pin(pin)?,
                    provider,
                }))
                .with_no_client_auth()
        };
        let agent = ureq::AgentBuilder::new()
            .tls_config(Arc::new(tls))
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("vulnwarden-agent/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Client { base, agent })
    }

    /// POST a gzip-compressed JSON body and decode the JSON reply.
    pub fn post<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: &B,
    ) -> Result<R, Error> {
        let json = serde_json::to_vec(body).map_err(|e| Error::Other(e.to_string()))?;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&json)
            .map_err(|e| Error::Other(e.to_string()))?;
        let data = gz.finish().map_err(|e| Error::Other(e.to_string()))?;

        let mut req = self
            .agent
            .post(&format!("{}{}", self.base, path))
            .set("Content-Type", "application/json")
            .set("Content-Encoding", "gzip");
        if let Some(b) = bearer {
            req = req.set("Authorization", &format!("Bearer {b}"));
        }
        match req.send_bytes(&data) {
            Ok(resp) => resp
                .into_json()
                .map_err(|e| Error::Other(format!("bad reply from server: {e}"))),
            Err(ureq::Error::Status(code, resp)) => {
                let detail = resp
                    .into_json::<serde_json::Value>()
                    .ok()
                    .and_then(|v| {
                        v.get("detail")
                            .map(|d| d.as_str().map(String::from).unwrap_or(d.to_string()))
                    })
                    .unwrap_or_default();
                let msg = format!("server answered {code}: {detail}");
                if code == 401 || code == 403 {
                    Err(Error::Unauthorized(msg))
                } else {
                    Err(Error::Other(msg))
                }
            }
            Err(e) => Err(Error::Other(format!("cannot reach {}: {e}", self.base))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins() {
        let pin = format!(
            "sha256//{}",
            base64::engine::general_purpose::STANDARD.encode([7u8; 32])
        );
        assert_eq!(parse_pin(&pin).unwrap(), [7u8; 32]);
        assert!(parse_pin("sha256//short").is_err());
        assert!(Client::new("http://x", "").is_err());
    }
}
