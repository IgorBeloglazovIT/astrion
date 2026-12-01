





use std::io::Read;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use sha2::Digest;

use openssl::ssl::{
    SslConnector, SslConnectorBuilder, SslMethod, SslOptions, SslStream, SslVersion,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ClientConnection;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, StreamOwned};
use x509_parser::prelude::*;

const CHAIN_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const CRL_FETCH_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_CRL_BYTES: usize = 1024 * 1024;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsChainEntry {

    pub subject: String,

    pub issuer: String,

    pub not_before: i64,

    pub not_after: i64,

    pub sha256_fingerprint: String,

    pub self_signed: bool,

    pub serial_hex: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepTlsEvidence {

    pub version: Option<String>,

    pub cipher: Option<String>,

    pub chain: Vec<TlsChainEntry>,

    pub trust_error: Option<String>,

    pub legacy_tls10: bool,
    pub legacy_tls11: bool,
    pub legacy_rc4: bool,
    pub legacy_tdes: bool,

    pub crl_status: CrlStatus,

    pub sct_present: Option<bool>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlStatus {

    NotRevoked,

    Revoked,

    Unavailable,
}


#[derive(Debug)]
struct AcceptAnyVerifier;

impl AcceptAnyVerifier {

    fn supported_schemes() -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

impl ServerCertVerifier for AcceptAnyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::supported_schemes()
    }
}



fn strict_trust_error(address: IpAddr, port: u16) -> Option<String> {
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CHAIN_PROBE_TIMEOUT)
        .connect_timeout(CHAIN_PROBE_TIMEOUT)
        .no_proxy()
        .no_hickory_dns()
        .http1_only()
        .build()
        .ok()?;
    let response = client.head(format!("https://{address}:{port}/")).send();
    match response {
        Ok(_) => None,
        Err(error) => Some(error.to_string()),
    }
}


fn chain_entry(der: &[u8]) -> Option<TlsChainEntry> {
    let (_, certificate) = parse_x509_certificate(der).ok()?;
    let subject = String::from_utf8_lossy(certificate.subject().as_raw()).into_owned();
    let issuer = String::from_utf8_lossy(certificate.issuer().as_raw()).into_owned();
    let digest = sha2::Sha256::digest(der);
    let fingerprint = digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Some(TlsChainEntry {
        subject: readable_name(&subject),
        issuer: readable_name(&issuer),
        not_before: certificate.validity().not_before.timestamp(),
        not_after: certificate.validity().not_after.timestamp(),
        sha256_fingerprint: fingerprint,
        self_signed: subject == issuer,
        serial_hex: der
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>(),
    })
}


fn readable_name(raw: &str) -> String {
    raw.split(',')
        .map(str::trim)
        .filter(|part| {
            part.starts_with("CN =")
                || part.starts_with("CN=")
                || part.starts_with("O =")
                || part.starts_with("O=")
        })
        .map(|part| part.replace(" = ", "="))
        .collect::<Vec<_>>()
        .join(", ")
}


fn sct_present(der: &[u8]) -> Option<bool> {
    let (_, certificate) = parse_x509_certificate(der).ok()?;
    Some(
        certificate
            .extensions()
            .iter()
            .any(|extension| extension.oid.to_string() == "1.3.6.1.4.1.11129.2.4.2"),
    )
}


fn crl_distribution_points(der: &[u8]) -> Vec<String> {
    let Ok((_, certificate)) = parse_x509_certificate(der) else {
        return Vec::new();
    };
    for extension in certificate.extensions() {
        if let ParsedExtension::CRLDistributionPoints(points) = &extension.parsed_extension() {
            return points
                .points
                .iter()
                .filter_map(|point| {
                    point.distribution_point.as_ref().and_then(|dp| match dp {
                        DistributionPointName::FullName(names) => {
                            names.iter().find_map(|name| match name {
                                GeneralName::URI(uri) => Some(uri.to_string()),
                                _ => None,
                            })
                        }
                        DistributionPointName::NameRelativeToCRLIssuer(_) => None,
                    })
                })
                .collect();
        }
    }
    Vec::new()
}


fn crl_revocation_status(crl_bytes: &[u8], serial_hex: &str) -> CrlStatus {
    let Ok((_, crl)) = parse_x509_crl(crl_bytes) else {
        return CrlStatus::Unavailable;
    };
    for revoked in crl.iter_revoked_certificates() {
        let revoked_hex: String = revoked
            .raw_serial()
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect();
        if revoked_hex == serial_hex {
            return CrlStatus::Revoked;
        }
    }
    CrlStatus::NotRevoked
}


fn fetch_crl(urls: &[String]) -> Option<Vec<u8>> {
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(2))
        .timeout(CRL_FETCH_TIMEOUT)
        .connect_timeout(CRL_FETCH_TIMEOUT)
        .no_proxy()
        .no_hickory_dns()
        .build()
        .ok()?;
    for url in urls.iter().take(3) {
        let Ok(response) = client.get(url).send() else {
            continue;
        };
        if !response.status().is_success() {
            continue;
        }
        let mut body = Vec::new();
        let mut limited = response.take(MAX_CRL_BYTES as u64 + 1);
        if limited.read_to_end(&mut body).is_err() {
            continue;
        }
        body.truncate(MAX_CRL_BYTES);
        return Some(body);
    }
    None
}


pub fn deep_tls_probe(address: IpAddr, port: u16) -> Option<DeepTlsEvidence> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(AcceptAnyVerifier);
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let server_name = ServerName::try_from(address.to_string()).ok()?;
    let connection = ClientConnection::new(Arc::new(config), server_name).ok()?;
    let stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::new(address, port),
        CHAIN_PROBE_TIMEOUT,
    )
    .ok()?;
    let _ = stream.set_read_timeout(Some(CHAIN_PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CHAIN_PROBE_TIMEOUT));
    let mut tls = StreamOwned::new(connection, stream);


    let request = format!("HEAD / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    {
        use std::io::{Read, Write};
        let _ = tls.write_all(request.as_bytes());
        let mut head = [0u8; 512];
        let _ = tls.read(&mut head);
    }

    let mut evidence = DeepTlsEvidence {
        version: Some(format!("{:?}", tls.conn.protocol_version())),
        cipher: tls
            .conn
            .negotiated_cipher_suite()
            .map(|suite| format!("{:?}", suite.suite())),
        chain: Vec::new(),
        trust_error: strict_trust_error(address, port),
        legacy_tls10: false,
        legacy_tls11: false,
        legacy_rc4: false,
        legacy_tdes: false,
        crl_status: CrlStatus::Unavailable,
        sct_present: None,
    };

    let peer = tls.conn.peer_certificates().map(|certs| {
        certs
            .iter()
            .filter_map(|certificate| chain_entry(certificate.as_ref()))
            .collect::<Vec<_>>()
    });
    drop(tls);

    let chain = peer?;
    let leaf_der = first_leaf_der(address, port);
    if let Some(der) = leaf_der {
        evidence.sct_present = sct_present(&der);
        let points = crl_distribution_points(&der);
        let serial = chain
            .first()
            .map(|entry| entry.serial_hex.clone())
            .unwrap_or_default();
        if let (Some(crl_bytes), false) = (fetch_crl(&points), serial.is_empty()) {
            evidence.crl_status = crl_revocation_status(&crl_bytes, &serial);
        }
    }
    evidence.chain = chain;

    let legacy = legacy_tls_probe(address, port);
    evidence.legacy_tls10 = legacy.0;
    evidence.legacy_tls11 = legacy.1;
    evidence.legacy_rc4 = legacy.2;
    evidence.legacy_tdes = legacy.3;
    Some(evidence)
}



fn first_leaf_der(address: IpAddr, port: u16) -> Option<Vec<u8>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(AcceptAnyVerifier);
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let server_name = ServerName::try_from(address.to_string()).ok()?;
    let connection = ClientConnection::new(Arc::new(config), server_name).ok()?;
    let stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::new(address, port),
        CHAIN_PROBE_TIMEOUT,
    )
    .ok()?;
    let _ = stream.set_read_timeout(Some(CHAIN_PROBE_TIMEOUT));
    let mut tls = StreamOwned::new(connection, stream);
    use std::io::{Read, Write};
    let _ = tls.write_all(b"HEAD / HTTP/1.1\r\nConnection: close\r\n\r\n");
    let mut head = [0u8; 256];
    let _ = tls.read(&mut head);
    tls.conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|certificate| certificate.as_ref().to_vec())
}




fn legacy_tls_probe(address: IpAddr, port: u16) -> (bool, bool, bool, bool) {
    let tls10 = legacy_handshake(address, port, Some(SslVersion::TLS1), None);
    let tls11 = legacy_handshake(address, port, Some(SslVersion::TLS1_1), None);
    let rc4 = legacy_handshake(address, port, None, Some("RC4"));
    let tdes = legacy_handshake(address, port, None, Some("DES-CBC3"));
    (tls10, tls11, rc4, tdes)
}


fn legacy_handshake(
    address: IpAddr,
    port: u16,
    version: Option<SslVersion>,
    ciphers: Option<&str>,
) -> bool {
    let Ok(mut builder) = SslConnector::builder(SslMethod::tls()) else {
        return false;
    };

    let _ = openssl::provider::Provider::load(None, "legacy");
    builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
    builder.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
    if let Some(version) = version {
        if builder.set_min_proto_version(Some(version)).is_err() {
            return false;
        }
        if builder.set_max_proto_version(Some(version)).is_err() {
            return false;
        }
    }
    if let Some(ciphers) = ciphers {
        if builder.set_cipher_list(ciphers).is_err() {
            return false;
        }
    }
    let Ok(connector) = finish_connector(builder) else {
        return false;
    };
    let stream = match TcpStream::connect_timeout(
        &std::net::SocketAddr::new(address, port),
        CHAIN_PROBE_TIMEOUT,
    ) {
        Ok(stream) => stream,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(CHAIN_PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CHAIN_PROBE_TIMEOUT));
    let configured = connector.configure();
    let Ok(configure) = configured else {
        return false;
    };
    let ssl_stream_result = configure
        .into_ssl("probe")
        .ok()
        .and_then(|ssl| SslStream::new(ssl, stream).ok());
    let Some(mut ssl_stream) = ssl_stream_result else {
        return false;
    };


    std::io::Write::flush(&mut ssl_stream).is_ok()
}



fn finish_connector(builder: SslConnectorBuilder) -> Result<SslConnector, ()> {
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use super::{chain_entry, crl_distribution_points, readable_name, sct_present};

    const SAMPLE_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIFVjCCBD6gAwIBAgIQD7dDnSrmwrKkVFGApKAtCTANBgkqhkiG9w0BAQsFADBH\nMQswCQYDVQQGEwJVUzEWMBQGA1UEChMNTGV0J3MgRW5jcnlwdDEwMC4GA1UEAxMn\nRTUgU2VjdXJlIExheWVyIFBDQSAyIENlcnRpZmljYXRlIEF1dGhvcml0eSBSMg==\n-----END CERTIFICATE-----";

    #[test]
    fn readable_name_keeps_cn_and_o() {
        let name = readable_name("CN = example.org, O = Example Corp, C = US");
        assert!(name.contains("CN=example.org"));
        assert!(name.contains("O=Example Corp"));
        assert!(!name.contains("C = US"));
    }

    #[test]
    fn helpers_handle_invalid_input() {
        assert!(chain_entry(b"not a certificate").is_none());
        assert_eq!(sct_present(b"broken"), None);
        assert!(crl_distribution_points(b"broken").is_empty());
        assert!(SAMPLE_CERT_PEM.starts_with("-----BEGIN"));
    }
}
