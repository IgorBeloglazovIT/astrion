



















use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::network::{IpPortEvidence, TlsCertificateEvidence};
use crate::tarpit::{TARPIT_BANNER_WINDOW, TARPIT_DEFAULT_THRESHOLD, TARPIT_HANG_WINDOW};


const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

const MAX_READ: usize = 4096;

const MAX_STORED: usize = 512;


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImapProbeEvidence {

    pub is_imap: bool,



    pub starttls_offered: bool,

    pub capability: Option<String>,

    pub banner: Option<String>,

    pub responses: Vec<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepPortVerdict {

    pub evidence: IpPortEvidence,

    pub stub: bool,

    pub has_vulnerability_hint: bool,

    pub hidden_from_open_list: bool,

    pub imap: ImapProbeEvidence,

    pub self_signed: Option<bool>,

    pub tls_version: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepIpAuditEvidence {

    pub address: std::net::IpAddr,

    pub total_open_scanned: usize,

    pub visible: Vec<DeepPortVerdict>,

    pub hidden_stubs: Vec<DeepPortVerdict>,

    pub hidden_tarpit: Vec<DeepPortVerdict>,
}







pub fn deep_verify_open_port(
    address: std::net::IpAddr,
    port: u16,
    tarpit_threshold: u8,
) -> DeepPortVerdict {
    let mut evidence = crate::network::probe_ip_port_with(
        address,
        port,
        tarpit_threshold,
        TARPIT_BANNER_WINDOW,
        TARPIT_HANG_WINDOW,
    );


    if evidence.tls.is_some() && evidence.chain.is_none() && !evidence.tarpit {
        evidence.chain = crate::tls_deep::deep_tls_probe(address, port);
    }

    let imap = if evidence.tarpit {
        ImapProbeEvidence::default()
    } else {
        imap_probe(address, port, PROBE_TIMEOUT)
    };

    let self_signed = evidence
        .tls
        .as_ref()
        .and_then(|tls| tls.certificate.as_ref())
        .and_then(|cert: &TlsCertificateEvidence| cert.self_signed);
    let tls_version = evidence.tls.as_ref().and_then(|tls| tls.version.clone());

    let stub = is_pure_stub(&evidence);
    let has_vulnerability_hint = has_vulnerability_hint(&evidence, &imap);
    let hidden_from_open_list = evidence.tarpit
        || (stub && !has_vulnerability_hint)
        || evidence_hidden_from_open_list(&evidence);

    DeepPortVerdict {
        evidence,
        stub,
        has_vulnerability_hint,
        hidden_from_open_list,
        imap,
        self_signed,
        tls_version,
    }
}






pub fn deep_verify_open_ports(
    address: std::net::IpAddr,
    open_ports: &[u16],
    tarpit_threshold: u8,
) -> DeepIpAuditEvidence {
    let total_open_scanned = open_ports.len();
    let mut verdicts = Vec::with_capacity(open_ports.len());
    for &port in open_ports {
        verdicts.push(deep_verify_open_port(address, port, tarpit_threshold));
    }
    partition_open_ports(address, total_open_scanned, verdicts)
}



pub fn full_ip_audit_deep(address: std::net::IpAddr, tarpit_threshold: u8) -> DeepIpAuditEvidence {
    let open = crate::network::scan_all_tcp_ports(address);
    deep_verify_open_ports(address, &open, tarpit_threshold)
}


pub fn full_ip_audit_deep_default(address: std::net::IpAddr) -> DeepIpAuditEvidence {
    full_ip_audit_deep(address, TARPIT_DEFAULT_THRESHOLD)
}


pub fn partition_open_ports(
    address: std::net::IpAddr,
    total_open_scanned: usize,
    verdicts: Vec<DeepPortVerdict>,
) -> DeepIpAuditEvidence {
    let mut visible = Vec::new();
    let mut hidden_stubs = Vec::new();
    let mut hidden_tarpit = Vec::new();
    for v in verdicts {
        if v.evidence.tarpit {
            hidden_tarpit.push(v);
        } else if v.hidden_from_open_list {
            hidden_stubs.push(v);
        } else {
            visible.push(v);
        }
    }
    DeepIpAuditEvidence {
        address,
        total_open_scanned,
        visible,
        hidden_stubs,
        hidden_tarpit,
    }
}


pub fn is_tarpit_hidden(v: &DeepPortVerdict) -> bool {
    v.evidence.tarpit
}


pub fn is_pure_stub(e: &IpPortEvidence) -> bool {
    if e.tarpit {
        return false;
    }
    let no_banner = e.banner.as_deref().map(str::trim).unwrap_or("").is_empty();
    let no_product =
        e.product.is_none() && e.version.is_none() && e.os_hint.is_none() && e.vendor.is_none();
    let no_tls = e.tls.is_none() && e.chain.is_none();
    let no_http = e.http.is_none();
    let unknown_service = matches!(e.service.as_str(), "tcp" | "unknown" | "");
    no_banner && no_product && no_tls && no_http && unknown_service
}


pub fn has_vulnerability_hint(e: &IpPortEvidence, imap: &ImapProbeEvidence) -> bool {

    if e.tls
        .as_ref()
        .and_then(|t| t.certificate.as_ref())
        .and_then(|c| c.self_signed)
        .unwrap_or(false)
    {
        return true;
    }

    if let Some(v) = e.tls.as_ref().and_then(|t| t.version.as_deref()) {
        let vl = v.to_ascii_lowercase();
        if vl.contains("1.0") || vl.contains("1.1") || vl.contains("ssl") {
            return true;
        }
    }

    let dangerous = matches!(
        e.service.as_str(),
        "telnet"
            | "rdp"
            | "vnc"
            | "smb"
            | "microsoft-ds"
            | "netbios-ssn"
            | "winrm"
            | "ftp"
            | "rexec"
            | "rlogin"
    ) || matches!(e.port, 21 | 23 | 445 | 3389 | 5900 | 5985 | 5986);
    if dangerous {
        return true;
    }


    let _ = imap;
    false
}


fn evidence_hidden_from_open_list(_e: &IpPortEvidence) -> bool {
    false
}


pub fn imap_probe(address: std::net::IpAddr, port: u16, timeout: Duration) -> ImapProbeEvidence {
    let addr = SocketAddr::new(address, port);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return ImapProbeEvidence::default();
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut out = ImapProbeEvidence::default();


    if let Some(text) = read_once(&mut stream) {
        if !text.is_empty() {
            out.banner = Some(text.clone());
            note_response(&mut out, &text);
        }
    }


    if let Some(resp) = send_and_read(&mut stream, "a1 CAPABILITY\r\n") {
        if resp.to_ascii_uppercase().contains("IMAP4") || resp.contains("CAPABILITY") {
            out.is_imap = true;
        }
        out.capability = Some(resp.clone());
        note_response(&mut out, &resp);
    }


    if let Some(resp) = send_and_read(&mut stream, "a2 NOOP\r\n") {
        note_response(&mut out, &resp);
    }


    if let Some(resp) = send_and_read(&mut stream, "a1 STARTTLS\r\n") {
        let up = resp.to_ascii_uppercase();
        let rejected = up.contains("400 BAD REQUEST")
            || up.starts_with("HTTP/1.1 400")
            || up.starts_with("HTTP/1.0 400")
            || up.contains(" BAD")
            || up.contains(" NO ");
        let ok = (up.contains(" OK") || up.contains("BEGIN TLS") || up.contains("START TLS"))
            && !rejected;
        out.starttls_offered = ok;
        note_response(&mut out, &resp);
    }


    let _ = send_and_read(&mut stream, "a2 LOGOUT\r\n");


    if !out.is_imap {
        let hay = out.responses.join("\n").to_ascii_uppercase();
        let banner_ok = out
            .banner
            .as_deref()
            .map(|b| b.starts_with("* OK") || b.starts_with("* PREAUTH"))
            .unwrap_or(false);
        out.is_imap = banner_ok || hay.contains("IMAP4");
    }

    out
}

fn note_response(out: &mut ImapProbeEvidence, resp: &str) {
    if out.responses.len() < 8 {
        out.responses.push(resp.to_owned());
    }
}

fn send_and_read(stream: &mut TcpStream, cmd: &str) -> Option<String> {
    stream.write_all(cmd.as_bytes()).ok()?;
    read_once(stream)
}

fn read_once(stream: &mut TcpStream) -> Option<String> {
    let mut buf = [0u8; MAX_READ];
    match stream.read(&mut buf) {
        Ok(0) => None,
        Ok(n) => Some(sanitize(&buf[..n], MAX_STORED)),
        Err(_) => None,
    }
}

fn sanitize(bytes: &[u8], max: usize) -> String {
    let mut s = String::with_capacity(bytes.len().min(max));
    for &b in bytes {
        if s.chars().count() >= max {
            break;
        }
        match b {
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push('.'),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{
        HttpResponseEvidence, IpPortEvidence, TlsCertificateEvidence, TlsEvidence,
    };

    fn base(port: u16) -> IpPortEvidence {
        IpPortEvidence {
            port,
            open: true,
            service: "tcp".to_owned(),
            banner: None,
            vendor: None,
            product: None,
            version: None,
            os_hint: None,
            tls: None,
            chain: None,
            http: None,
            tarpit: false,
            tarpit_score: 0,
            tarpit_reasons: Vec::new(),
            connection_reset: false,
        }
    }

    #[test]
    fn pure_stub_detected() {
        assert!(is_pure_stub(&base(12345)));
    }

    #[test]
    fn real_service_not_stub() {
        let mut e = base(443);
        e.service = "https".to_owned();
        assert!(!is_pure_stub(&e));
    }

    #[test]
    fn banner_not_stub() {
        let mut e = base(8894);
        e.banner = Some("* OK IMAP4 ready".to_owned());
        assert!(!is_pure_stub(&e));
    }

    #[test]
    fn tarpit_not_stub() {
        let mut e = base(23);
        e.tarpit = true;
        assert!(!is_pure_stub(&e));
    }

    #[test]
    fn self_signed_is_vulnerability_hint() {
        let mut e = base(443);
        e.service = "https".to_owned();
        e.tls = Some(TlsEvidence {
            version: Some("TLS 1.3".to_owned()),
            certificate: Some(TlsCertificateEvidence {
                subject: "CN=x".to_owned(),
                issuer: "CN=x".to_owned(),
                not_before: 0,
                not_after: 0,
                sha256_fingerprint: "x".to_owned(),
                self_signed: Some(true),
            }),
        });
        assert!(has_vulnerability_hint(&e, &ImapProbeEvidence::default()));
    }

    #[test]
    fn partition_filters_hidden() {
        let visible = base(443);
        let mut vis = visible.clone();
        vis.service = "https".to_owned();

        let stub_verdict = DeepPortVerdict {
            evidence: base(40000),
            stub: true,
            has_vulnerability_hint: false,
            hidden_from_open_list: true,
            imap: ImapProbeEvidence::default(),
            self_signed: None,
            tls_version: None,
        };
        let visible_verdict = DeepPortVerdict {
            evidence: vis,
            stub: false,
            has_vulnerability_hint: false,
            hidden_from_open_list: false,
            imap: ImapProbeEvidence::default(),
            self_signed: None,
            tls_version: None,
        };
        let tarpit_verdict = DeepPortVerdict {
            evidence: {
                let mut e = base(23);
                e.tarpit = true;
                e
            },
            stub: false,
            has_vulnerability_hint: true,
            hidden_from_open_list: true,
            imap: ImapProbeEvidence::default(),
            self_signed: None,
            tls_version: None,
        };

        let out = partition_open_ports(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            3,
            vec![stub_verdict, visible_verdict, tarpit_verdict],
        );
        assert_eq!(out.visible.len(), 1);
        assert_eq!(out.hidden_stubs.len(), 1);
        assert_eq!(out.hidden_tarpit.len(), 1);
        assert_eq!(out.total_open_scanned, 3);
    }

    #[test]
    fn sanitize_escapes_control() {
        let s = sanitize(b"* OK\r\nHello", 100);
        assert!(s.contains("* OK"));
        assert!(s.contains("\\r\\n"));
    }

    #[test]
    fn http_does_not_imply_stub() {
        let mut e = base(8080);
        e.http = Some(HttpResponseEvidence {
            status: 200,
            headers: Vec::new(),
        });
        assert!(!is_pure_stub(&e));
    }
}
