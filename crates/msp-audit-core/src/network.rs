





use reqwest::header::{HeaderMap, ACCEPT, ACCEPT_ENCODING, CONNECTION, USER_AGENT};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
#[cfg(test)]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex, OnceLock, TryLockError};
use std::thread;
use std::time::Duration;
use thiserror::Error;
use url::{Host, Url};
use x509_parser::parse_x509_certificate;

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::ptr;
#[cfg(windows)]
use windows_sys::core::PWSTR;
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_PTR_DATAW, DNS_QUERY_NO_HOSTS_FILE,
    DNS_QUERY_NO_LOCAL_NAME, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_STANDARD,
    DNS_QUERY_TREAT_AS_FQDN, DNS_RECORDA, DNS_RECORDW, DNS_TXT_DATAW, DNS_TYPE_PTR, DNS_TYPE_TEXT,
};

use crate::model::TargetKind;
use crate::validation::normalize_target;

const WEBSITE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const WEBSITE_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_DNS_ADDRESSES: usize = 16;
#[cfg(windows)]
const MAX_DNS_TXT_RECORDS: usize = 64;
#[cfg(windows)]
const MAX_DNS_TXT_RECORD_BYTES: usize = 4 * 1024;
#[cfg(windows)]
const MAX_DNS_TXT_TOTAL_BYTES: usize = 64 * 1024;
#[cfg(windows)]
const MAX_DNS_TXT_SEGMENTS: usize = 32;
#[cfg(windows)]
const MAX_DNS_TXT_SEGMENT_UNITS: usize = 4 * 1024;
#[cfg(windows)]
const MAX_DNS_RECORD_NODES: usize = 128;

const MAX_DNS_PTR_NAMES: usize = 8;
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
const MAX_HEADER_VALUES_PER_NAME: usize = 64;
const MAX_HEADER_VALUE_CHARS: usize = 4 * 1024;

const MAX_ACCESS_PROBE_REQUESTS: usize = 2;

const MAX_ACCESS_PROBE_TARGETS: usize = 8;

const ADMIN_PROBE_PATHS: [&str; 6] = [
    "/admin",
    "/admin/login",
    "/wp-admin",
    "/wp-admin/index.php",
    "/api/admin",
    "/management",
];

const INTERNAL_PROBE_PATHS: [&str; 4] = ["/api/_internal", "/_internal", "/debug", "/api/debug"];

const IP_PORT_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

const IP_PROBE_TOTAL_TIMEOUT: Duration = Duration::from_secs(2);

const IP_SCAN_WORKERS: usize = 512;

const IP_PROBE_WORKERS: usize = 128;

const IP_PRESCAN_EXTRA_PORTS: [u16; 20] = [
    1433, 1521, 3128, 3306, 3389, 5432, 5900, 5901, 5985, 5986, 6379, 8080, 8081, 8443, 8888, 9090,
    9200, 9999, 10443, 27017,
];

pub const DATABASE_PORTS: [u16; 7] = [1433, 1521, 3306, 5432, 6379, 9200, 27017];

pub const MANAGEMENT_PORTS: [u16; 5] = [22, 23, 5900, 5985, 5986];

pub const HTTP_PROBE_PORTS: [u16; 13] = [
    80, 81, 88, 591, 8000, 8008, 8080, 8081, 8888, 9090, 9200, 10443, 443,
];

static DNS_LOOKUP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static IP_HTTP_CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();
static IP_TLS_CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();


fn ip_http_client() -> &'static reqwest::blocking::Client {
    IP_HTTP_CLIENT.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(IP_PROBE_TOTAL_TIMEOUT)
            .connect_timeout(IP_PORT_CONNECT_TIMEOUT)
            .no_proxy()
            .no_hickory_dns()
            .http1_only()
            .http1_max_headers(64)
            .referer(false)
            .retry(reqwest::retry::never())
            .build()
            .expect("HTTP probe client builds with static options")
    })
}


fn ip_tls_client() -> &'static reqwest::blocking::Client {
    IP_TLS_CLIENT.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(IP_PROBE_TOTAL_TIMEOUT)
            .connect_timeout(IP_PORT_CONNECT_TIMEOUT)
            .no_proxy()
            .no_hickory_dns()
            .http1_only()
            .http1_max_headers(64)
            .referer(false)
            .retry(reqwest::retry::never())
            .https_only(true)
            .tls_info(true)
            .build()
            .expect("TLS probe client builds with static options")
    })
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConnectivityError {

    #[error("Не удалось разрешить адрес источника фидов")]
    Resolve,

    #[error("Источник фидов недоступен")]
    Unavailable,
}





pub fn check_nvd_connectivity(timeout: Duration) -> Result<(), ConnectivityError> {
    let addresses = ("nvd.nist.gov", 443)
        .to_socket_addrs()
        .map_err(|_| ConnectivityError::Resolve)?;
    for address in addresses {
        if TcpStream::connect_timeout(&address, timeout).is_ok() {
            return Ok(());
        }
    }
    Err(ConnectivityError::Unavailable)
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsAddressStatus {

    Resolved,

    Literal,

    Unavailable,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTxtStatus {

    Records,

    NoRecords,

    Unavailable,

    NotApplicable,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTxtEvidence {

    pub query_name: String,

    pub status: DnsTxtStatus,

    pub records: Vec<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedHttpHeader {

    pub name: String,

    pub value: String,

    pub truncated: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseEvidence {

    pub status: u16,

    pub headers: Vec<ObservedHttpHeader>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertificateEvidence {

    pub subject: String,

    pub issuer: String,

    pub not_before: i64,

    pub not_after: i64,

    pub sha256_fingerprint: String,

    pub self_signed: Option<bool>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsPtrStatus {

    Resolved,

    NoRecords,

    Unavailable,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPtrEvidence {

    pub query_name: String,

    pub status: DnsPtrStatus,

    pub names: Vec<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsEvidence {

    pub version: Option<String>,

    pub certificate: Option<TlsCertificateEvidence>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebsiteAuditNotice {

    AddressResolutionUnavailable,

    AddressAnswerLimitExceeded,

    RestrictedAddressBlocked,

    HttpsRequired,

    RequestTimedOut,

    HttpsRequestUnavailable,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebsiteAuditEvidence {

    pub target_url: String,

    pub host: String,

    pub address_status: DnsAddressStatus,

    pub resolved_addresses: Vec<IpAddr>,

    pub pinned_address: Option<IpAddr>,

    pub root_txt: DnsTxtEvidence,

    pub dmarc_txt: DnsTxtEvidence,

    pub ptr: DnsPtrEvidence,

    pub http: Option<HttpResponseEvidence>,

    pub tls: Option<TlsEvidence>,

    pub tls_deep: Option<crate::tls_deep::DeepTlsEvidence>,

    pub notice: Option<WebsiteAuditNotice>,

    pub access_probes: Vec<WebsiteAccessProbeEvidence>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebsiteAccessProbeKind {

    Identifier,

    AdminPath,

    InternalFunction,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPortEvidence {

    pub port: u16,

    pub open: bool,

    pub service: String,

    pub banner: Option<String>,

    pub vendor: Option<String>,

    pub product: Option<String>,

    pub version: Option<String>,

    pub os_hint: Option<String>,

    pub tls: Option<TlsEvidence>,

    pub chain: Option<crate::tls_deep::DeepTlsEvidence>,

    pub http: Option<HttpResponseEvidence>,

    pub tarpit: bool,

    pub tarpit_score: u8,

    pub tarpit_reasons: Vec<String>,

    pub connection_reset: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAuditEvidence {

    pub address: IpAddr,

    pub ports: Vec<IpPortEvidence>,

    pub tarpit_ports: Vec<IpPortEvidence>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebsiteAccessProbeEvidence {

    pub kind: WebsiteAccessProbeKind,

    pub probe_url: String,

    pub status: Option<u16>,
}

enum AddressResolution {
    Resolved(Vec<IpAddr>),
    Unavailable,
    TooMany(Vec<IpAddr>),
}



fn run_bounded_dns_lookup<T, F>(lookup: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (sender, receiver) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("astrion-dns-lookup".to_owned())
        .spawn(move || {
            let lock = DNS_LOOKUP_LOCK.get_or_init(|| Mutex::new(()));
            let guard = match lock.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(error)) => error.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    let _ = sender.send(None);
                    return;
                }
            };
            let result = lookup();
            drop(guard);
            let _ = sender.send(Some(result));
        });
    if worker.is_err() {
        return None;
    }
    receiver.recv_timeout(DNS_LOOKUP_TIMEOUT).ok().flatten()
}


const IDENTIFIER_QUERY_KEYS: [&str; 12] = [
    "user_id",
    "account_id",
    "object_id",
    "resource_id",
    "record_id",
    "entity_id",
    "client_id",
    "customer_id",
    "order_id",
    "ticket_id",
    "document_id",
    "file_id",
];





pub fn access_probe_urls(url: &str) -> Vec<String> {
    let Ok(mut parsed) = Url::parse(url) else {
        return Vec::new();
    };
    if let Some(query) = parsed.query() {
        let mut mutated_pairs = Vec::new();
        let mut changed = false;
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let mut parts = pair.splitn(2, '=');
            let key = parts.next().unwrap_or_default().to_owned();
            let value = parts.next().unwrap_or_default().to_owned();
            if !IDENTIFIER_QUERY_KEYS.contains(&key.as_str()) {
                mutated_pairs.push(pair.to_owned());
                continue;
            }
            if let Ok(number) = value.parse::<u64>() {
                mutated_pairs.push(format!("{key}={}", number + 1));
                changed = true;
            } else {
                mutated_pairs.push(pair.to_owned());
            }
        }
        if changed {
            let new_query = mutated_pairs.join("&");
            parsed.set_query(Some(new_query.as_str()));
            return vec![parsed.to_string()];
        }
    }
    let trimmed = parsed.path().trim_start_matches('/').to_owned();
    if let Some((parent, segment)) = trimmed.rsplit_once('/') {
        if is_identifier_segment(segment) {
            parsed.set_path(&format!("/{parent}/{}", mutate_identifier(segment)));
            return vec![parsed.to_string()];
        }
    }
    Vec::new()
}


fn is_identifier_segment(segment: &str) -> bool {
    if segment.parse::<u64>().is_ok() {
        return true;
    }
    let parts: Vec<&str> = segment.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_hexdigit()))
}


fn mutate_identifier(segment: &str) -> String {
    if let Ok(number) = segment.parse::<u64>() {
        return (number + 1).to_string();
    }
    let mut chars: Vec<char> = segment.chars().collect();
    let last = chars.len() - 1;
    if last == 0 || !chars[last].is_ascii_hexdigit() {
        return segment.to_owned();
    }
    let next_value = (chars[last].to_digit(16).expect("hex digit") + 1) % 16;
    chars[last] = std::char::from_digit(next_value, 16).expect("hex digit");
    chars.iter().collect()
}


fn website_access_probe_targets(
    base_url: &str,
    host: &str,
    domain_host: bool,
    address: IpAddr,
) -> Vec<(WebsiteAccessProbeKind, String, bool)> {
    let _ = (host, domain_host, address);
    let Ok(base) = Url::parse(base_url) else {
        return Vec::new();
    };
    let https = base.scheme() == "https";
    let mut targets = Vec::new();
    let mut push = |kind: WebsiteAccessProbeKind, url: String, https: bool| {
        if targets.len() < MAX_ACCESS_PROBE_TARGETS {
            targets.push((kind, url, https));
        }
    };
    for probe_url in access_probe_urls(base_url)
        .into_iter()
        .take(MAX_ACCESS_PROBE_REQUESTS)
    {
        push(WebsiteAccessProbeKind::Identifier, probe_url, https);
    }
    for path in ADMIN_PROBE_PATHS {
        let mut probe = base.clone();
        probe.set_path(path);
        push(WebsiteAccessProbeKind::AdminPath, probe.to_string(), https);
    }
    for path in INTERNAL_PROBE_PATHS {
        let mut probe = base.clone();
        probe.set_path(path);
        push(
            WebsiteAccessProbeKind::InternalFunction,
            probe.to_string(),
            https,
        );
    }
    targets
}











pub fn bounded_website_audit<BeforeDns, BeforeHttp>(
    authorized_url: &str,
    before_dns: BeforeDns,
    before_http: BeforeHttp,
) -> Result<WebsiteAuditEvidence, String>
where
    BeforeDns: FnOnce() -> Result<(), String>,
    BeforeHttp: Fn() -> Result<(), String>,
{
    let normalized =
        normalize_target(TargetKind::Url, authorized_url).map_err(|error| error.to_string())?;
    if normalized != authorized_url {
        return Err("Для live-проверки требуется точный нормализованный URL из scope.".to_owned());
    }
    let url = Url::parse(&normalized)
        .map_err(|_| "Сохранённый URL больше нельзя разобрать.".to_owned())?;
    let host = url
        .host()
        .ok_or_else(|| "В сохранённом URL отсутствует хост.".to_owned())?;
    if let Host::Domain(domain) = &host {
        normalize_target(TargetKind::Domain, domain).map_err(|_| {
            "Для live-проверки требуется полное доменное имя; неуточнённые имена не разрешаются."
                .to_owned()
        })?;
    }
    let host_label = url
        .host_str()
        .ok_or_else(|| "В сохранённом URL отсутствует хост.".to_owned())?
        .to_owned();

    before_dns()?;

    let domain_host = matches!(&host, Host::Domain(_));
    let (address_status, resolved_addresses, address_notice) = match &host {
        Host::Ipv4(address) => (DnsAddressStatus::Literal, vec![IpAddr::V4(*address)], None),
        Host::Ipv6(address) => (DnsAddressStatus::Literal, vec![IpAddr::V6(*address)], None),
        Host::Domain(domain) => match resolve_domain_addresses(domain, url.port_or_known_default())
        {
            AddressResolution::Resolved(addresses) => (DnsAddressStatus::Resolved, addresses, None),
            AddressResolution::Unavailable => (
                DnsAddressStatus::Unavailable,
                Vec::new(),
                Some(WebsiteAuditNotice::AddressResolutionUnavailable),
            ),
            AddressResolution::TooMany(addresses) => (
                DnsAddressStatus::Unavailable,
                addresses,
                Some(WebsiteAuditNotice::AddressAnswerLimitExceeded),
            ),
        },
    };

    let (root_txt, dmarc_txt) = match &host {
        Host::Domain(domain) => {
            let dmarc_name = format!("_dmarc.{domain}");
            (query_txt(domain), query_txt(&dmarc_name))
        }
        Host::Ipv4(_) | Host::Ipv6(_) => (
            txt_not_applicable(&host_label),
            txt_not_applicable(&host_label),
        ),
    };

    let mut evidence = WebsiteAuditEvidence {
        target_url: normalized.clone(),
        host: host_label,
        address_status,
        resolved_addresses,
        pinned_address: None,
        root_txt,
        dmarc_txt,
        ptr: DnsPtrEvidence {
            query_name: String::new(),
            status: DnsPtrStatus::Unavailable,
            names: Vec::new(),
        },
        http: None,
        tls: None,
        tls_deep: None,
        notice: address_notice,
        access_probes: Vec::new(),
    };

    if evidence.address_status == DnsAddressStatus::Unavailable {
        return Ok(evidence);
    }
    if evidence.resolved_addresses.is_empty() {
        evidence.notice = Some(WebsiteAuditNotice::AddressResolutionUnavailable);
        return Ok(evidence);
    }

    let pinned_address = evidence.resolved_addresses[0];

    let ptr_evidence = match reverse_dns_name(pinned_address) {
        Some(query_name) => query_ptr(&query_name),
        None => DnsPtrEvidence {
            query_name: String::new(),
            status: DnsPtrStatus::Unavailable,
            names: Vec::new(),
        },
    };
    evidence.ptr = ptr_evidence;

    if url.scheme() != "https" {
        before_http()?;
        let (http, _tls) = request_plain_head(
            &evidence.target_url,
            &evidence.host,
            domain_host,
            pinned_address,
        )
        .map_err(|failure| match failure {
            RequestFailure::Timeout => {
                evidence.notice = Some(WebsiteAuditNotice::RequestTimedOut);
                "Ограниченная HTTP-проверка не удалась: таймаут".to_owned()
            }
            RequestFailure::Unavailable => {
                evidence.notice = Some(WebsiteAuditNotice::HttpsRequestUnavailable);
                "Ограниченная HTTP-проверка не удалась".to_owned()
            }
        })?;
        evidence.http = Some(http);
    } else {
        evidence.pinned_address = Some(pinned_address);
        before_http()?;

        match request_pinned_head(
            &evidence.target_url,
            &evidence.host,
            domain_host,
            pinned_address,
        ) {
            Ok((http, tls)) => {
                evidence.http = Some(http);
                evidence.tls = Some(tls);
            }
            Err(RequestFailure::Timeout) => {
                evidence.notice = Some(WebsiteAuditNotice::RequestTimedOut);
            }
            Err(RequestFailure::Unavailable) => {
                evidence.notice = Some(WebsiteAuditNotice::HttpsRequestUnavailable);
            }
        }
    }

    if evidence.http.is_some() {
        for (kind, probe_url, https) in
            website_access_probe_targets(&normalized, &evidence.host, domain_host, pinned_address)
        {
            before_http()?;
            let (http, _tls) = if https {
                perform_head(
                    &probe_url,
                    &evidence.host,
                    domain_host,
                    pinned_address,
                    true,
                )
                .map_err(|failure| match failure {
                    RequestFailure::Timeout => {
                        evidence.notice = Some(WebsiteAuditNotice::RequestTimedOut);
                        "Ограниченная HTTP-проверка не удалась: таймаут".to_owned()
                    }
                    RequestFailure::Unavailable => {
                        evidence.notice = Some(WebsiteAuditNotice::HttpsRequestUnavailable);
                        "Ограниченная HTTP-проверка не удалась".to_owned()
                    }
                })?
            } else {
                perform_head(
                    &probe_url,
                    &evidence.host,
                    domain_host,
                    pinned_address,
                    false,
                )
                .map_err(|failure| match failure {
                    RequestFailure::Timeout => {
                        evidence.notice = Some(WebsiteAuditNotice::RequestTimedOut);
                        "Ограниченная HTTP-проверка не удалась: таймаут".to_owned()
                    }
                    RequestFailure::Unavailable => {
                        evidence.notice = Some(WebsiteAuditNotice::HttpsRequestUnavailable);
                        "Ограниченная HTTP-проверка не удалась".to_owned()
                    }
                })?
            };
            evidence.access_probes.push(WebsiteAccessProbeEvidence {
                kind,
                probe_url,
                status: Some(http.status),
            });
        }
    }

    Ok(evidence)
}





fn perform_head(
    target_url: &str,
    host_header: &str,
    domain_host: bool,
    address: IpAddr,
    https_only: bool,
) -> Result<(HttpResponseEvidence, TlsEvidence), RequestFailure> {
    let mut client_builder = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(WEBSITE_TOTAL_TIMEOUT)
        .connect_timeout(WEBSITE_CONNECT_TIMEOUT)
        .no_proxy()
        .no_hickory_dns()
        .http1_only()
        .http1_max_headers(64)
        .referer(false)
        .retry(reqwest::retry::never());
    if https_only {
        client_builder = client_builder.https_only(true).tls_info(true);
    }
    if domain_host {
        let pinned_socket = SocketAddr::new(address, 0);
        client_builder = client_builder.resolve(host_header, pinned_socket);
        if let Some(host_without_trailing_dot) = host_header.strip_suffix('.') {
            client_builder = client_builder.resolve(host_without_trailing_dot, pinned_socket);
        }
    }
    let client = client_builder
        .build()
        .map_err(|_| RequestFailure::Unavailable)?;
    let response = client
        .head(target_url)
        .header(USER_AGENT, "Astrion/0.1")
        .header(ACCEPT, "*/*")
        .header(ACCEPT_ENCODING, "identity")
        .header(CONNECTION, "close")
        .send()
        .map_err(|error| {
            if error.is_timeout() {
                RequestFailure::Timeout
            } else {
                RequestFailure::Unavailable
            }
        })?;

    let status = response.status().as_u16();
    let headers = selected_security_headers(response.headers());
    if !https_only {
        return Ok((
            HttpResponseEvidence { status, headers },
            TlsEvidence {
                version: None,
                certificate: None,
            },
        ));
    }
    let tls_info = response.extensions().get::<reqwest::tls::TlsInfo>();
    let tls = TlsEvidence {
        version: tls_info
            .and_then(reqwest::tls::TlsInfo::version)
            .map(tls_version_label),
        certificate: tls_info
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
            .and_then(parse_leaf_certificate),
    };
    Ok((HttpResponseEvidence { status, headers }, tls))
}


pub fn port_is_open(address: IpAddr, port: u16, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&SocketAddr::new(address, port), timeout).is_ok()
}





pub fn scan_tcp_ports(address: IpAddr, ports: &[u16], workers: usize) -> Vec<u16> {
    let scanned = AtomicU64::new(0);
    let open = AtomicU64::new(0);
    scan_tcp_ports_counting(address, ports, workers, &scanned, &open)
}


fn scan_tcp_ports_counting(
    address: IpAddr,
    ports: &[u16],
    workers: usize,
    scanned: &AtomicU64,
    open_counter: &AtomicU64,
) -> Vec<u16> {
    let ports = ports.to_vec();
    if ports.is_empty() {
        return Vec::new();
    }
    let workers = workers.clamp(1, IP_SCAN_WORKERS.max(1));
    let next_index = AtomicUsize::new(0);
    let open = Mutex::new(Vec::<u16>::new());
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next_index.fetch_add(1, Ordering::Relaxed);
                let Some(port) = ports.get(index) else {
                    break;
                };
                if port_is_open(address, *port, IP_PORT_CONNECT_TIMEOUT) {
                    if let Ok(mut open) = open.lock() {
                        open.push(*port);
                    }
                    open_counter.fetch_add(1, Ordering::Relaxed);
                }
                scanned.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    let mut open = open.into_inner().unwrap_or_default();
    open.sort_unstable();
    open.dedup();
    open
}


pub fn scan_all_tcp_ports(address: IpAddr) -> Vec<u16> {
    let ports: Vec<u16> = (1..=u16::MAX).collect();
    scan_tcp_ports(address, &ports, IP_SCAN_WORKERS)
}


pub fn classify_port_service(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        143 => "imap",
        443 => "https",
        445 => "smb",
        1433 => "mssql",
        1521 => "oracle",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5900 => "vnc",
        5985 => "winrm",
        5986 => "winrm-https",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        9090 => "management-http",
        9200 => "elasticsearch",
        27017 => "mongodb",
        _ => "tcp",
    }
}


fn split_product_version_token(token: &str) -> (String, Option<String>) {
    for separator in ['/', '_'] {
        if let Some((product, version)) = token.split_once(separator) {
            let product = product.trim();
            let version = version.trim();
            if !product.is_empty()
                && version.starts_with(|character: char| character.is_ascii_digit())
            {
                return (product.to_owned(), Some(version.to_owned()));
            }
        }
    }
    (token.to_owned(), None)
}


pub fn parse_service_banner(banner: &str) -> (Option<String>, Option<String>, Option<String>) {
    let lower = banner.to_ascii_lowercase();
    let os_hint = [
        "windows",
        "microsoft",
        "ubuntu",
        "debian",
        "centos",
        "rhel",
        "freebsd",
        "linux",
    ]
    .into_iter()
    .find(|hint| lower.contains(hint))
    .map(str::to_owned);

    if let Some(rest) = banner.trim().strip_prefix("SSH-") {
        if let Some((_protocol, ident)) = rest.split_once('-') {
            if let Some(first) = ident.split_whitespace().next() {
                let (product, version) = split_product_version_token(first);
                return (Some(product), version, os_hint);
            }
        }
    }

    let tokens: Vec<&str> = banner
        .split(|character: char| {
            character.is_whitespace() || matches!(character, ',' | '(' | ')' | '[' | ']')
        })
        .filter(|token| !token.is_empty())
        .collect();
    for (index, token) in tokens.iter().enumerate() {
        let (product, version) = split_product_version_token(token);
        if let Some(version) = version {
            return (Some(product), Some(version), os_hint);
        }
        let starts_alpha = token
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphabetic());
        if starts_alpha {
            if let Some(next) = tokens.get(index + 1) {
                let starts_digit = next
                    .chars()
                    .next()
                    .is_some_and(|character| character.is_ascii_digit());
                if starts_digit && next.contains('.') {
                    return (Some((*token).to_owned()), Some((*next).to_owned()), os_hint);
                }
            }
        }
    }

    (None, None, os_hint)
}


pub fn ip_http_head(address: IpAddr, port: u16) -> Option<HttpResponseEvidence> {
    let url = format!("http://{address}:{port}/");
    let response = ip_http_client()
        .head(&url)
        .header(USER_AGENT, "Astrion/0.1")
        .header(ACCEPT, "*/*")
        .header(ACCEPT_ENCODING, "identity")
        .header(CONNECTION, "close")
        .send()
        .ok()?;
    Some(HttpResponseEvidence {
        status: response.status().as_u16(),
        headers: selected_security_headers(response.headers()),
    })
}




pub fn ip_tls_head(address: IpAddr, port: u16) -> Option<TlsEvidence> {
    let url = format!("https://{address}:{port}/");
    let response = ip_tls_client()
        .head(&url)
        .header(USER_AGENT, "Astrion/0.1")
        .header(ACCEPT, "*/*")
        .header(ACCEPT_ENCODING, "identity")
        .header(CONNECTION, "close")
        .send()
        .ok()?;
    let tls_info = response.extensions().get::<reqwest::tls::TlsInfo>();
    Some(TlsEvidence {
        version: tls_info
            .and_then(reqwest::tls::TlsInfo::version)
            .map(tls_version_label),
        certificate: tls_info
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
            .and_then(parse_leaf_certificate),
    })
}


fn header_value(headers: &[ObservedHttpHeader], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.clone())
}


#[derive(Debug, Clone, PartialEq, Eq)]
enum BannerOutcome {

    Data(Vec<u8>),

    Silent,

    Closed,

    Reset,

    Failed,
}


#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeOutcome {

    Data(Vec<u8>),

    Reset,

    Hang,

    Closed,

    Skipped,
}


fn read_with_window(stream: &mut TcpStream, window: Duration) -> BannerOutcome {
    let started = std::time::Instant::now();
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buffer = [0u8; 512];
    let mut collected = Vec::new();
    loop {
        if started.elapsed() >= window || collected.len() >= crate::tarpit::TARPIT_BANNER_MAX_BYTES
        {
            break;
        }
        match stream.read(&mut buffer) {
            Ok(0) => {
                return if collected.is_empty() {
                    BannerOutcome::Closed
                } else {
                    BannerOutcome::Data(std::mem::take(&mut collected))
                };
            }
            Ok(read) => {
                collected.extend_from_slice(&buffer[..read]);
                if collected.len() >= crate::tarpit::TARPIT_BANNER_MAX_BYTES {
                    break;
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::ConnectionReset
                    || error.kind() == std::io::ErrorKind::ConnectionAborted =>
            {
                return if collected.is_empty() {
                    BannerOutcome::Reset
                } else {
                    BannerOutcome::Data(std::mem::take(&mut collected))
                };
            }
            Err(_) => return BannerOutcome::Failed,
        }
    }
    if collected.is_empty() {
        BannerOutcome::Silent
    } else {
        BannerOutcome::Data(collected)
    }
}


fn banner_probe(address: IpAddr, port: u16, window: Duration) -> (BannerOutcome, Option<String>) {
    let stream = match TcpStream::connect_timeout(
        &SocketAddr::new(address, port),
        IP_PORT_CONNECT_TIMEOUT,
    ) {
        Ok(stream) => stream,
        Err(_) => return (BannerOutcome::Failed, None),
    };
    let _ = stream.set_write_timeout(Some(window));
    let mut stream = stream;
    let outcome = read_with_window(&mut stream, window);
    let text = match &outcome {
        BannerOutcome::Data(bytes) => banner_text(bytes),
        _ => None,
    };
    (outcome, text)
}


fn banner_text(bytes: &[u8]) -> Option<String> {
    let text: String = bytes
        .iter()
        .filter(|byte| byte.is_ascii_graphic() || **byte == b' ' || **byte == b'\t')
        .map(|byte| *byte as char)
        .collect();
    let text = text.trim().to_owned();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}


fn http_raw_probe(address: IpAddr, port: u16, window: Duration) -> (ProbeOutcome, Option<String>) {
    let mut stream = match TcpStream::connect_timeout(
        &SocketAddr::new(address, port),
        IP_PORT_CONNECT_TIMEOUT,
    ) {
        Ok(stream) => stream,
        Err(_) => return (ProbeOutcome::Skipped, None),
    };
    let payload = format!("HEAD / HTTP/1.0\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    let _ = stream.set_write_timeout(Some(window));
    if stream.write_all(payload.as_bytes()).is_err() {
        return (ProbeOutcome::Reset, None);
    }
    let outcome = read_with_window(&mut stream, window);
    let text = match &outcome {
        BannerOutcome::Data(bytes) => banner_text(bytes),
        BannerOutcome::Closed => {
            return (ProbeOutcome::Closed, None);
        }
        BannerOutcome::Reset => {
            return (ProbeOutcome::Reset, None);
        }
        BannerOutcome::Silent => return (ProbeOutcome::Hang, None),
        BannerOutcome::Failed => return (ProbeOutcome::Skipped, None),
    };


    (
        ProbeOutcome::Data(match outcome {
            BannerOutcome::Data(bytes) => bytes,
            _ => Vec::new(),
        }),
        text,
    )
}







pub fn probe_ip_port(address: IpAddr, port: u16) -> IpPortEvidence {
    probe_ip_port_with(
        address,
        port,
        crate::tarpit::TARPIT_DEFAULT_THRESHOLD,
        crate::tarpit::TARPIT_BANNER_WINDOW,
        crate::tarpit::TARPIT_HANG_WINDOW,
    )
}


pub fn probe_ip_port_with(
    address: IpAddr,
    port: u16,
    threshold: u8,
    banner_window: Duration,
    hang_window: Duration,
) -> IpPortEvidence {
    let mut service = classify_port_service(port).to_owned();
    let mut score = crate::tarpit::TarpitScore::new();
    let mut connection_reset = false;


    let (banner_outcome, banner) = banner_probe(address, port, banner_window);
    let mut raw_http = None;
    match &banner_outcome {
        BannerOutcome::Data(bytes) => {
            if crate::tarpit::is_junk_banner(bytes) {
                score.add(1, "мусорный баннер и закрытие соединения");
            }
        }
        BannerOutcome::Silent => {
            score.add(1, "нет баннера в течение окна ожидания");
        }
        BannerOutcome::Closed => {
            score.add(1, "соединение закрыто сразу после подключения");
        }
        BannerOutcome::Reset => {
            score.add(1, "соединение сброшено (RST) сразу после подключения");
            connection_reset = true;
        }
        BannerOutcome::Failed => {}
    }

    let (mut vendor, mut product, mut version, mut os_hint) = (None, None, None, None);
    if let Some(text) = &banner {
        let (parsed_product, parsed_version, parsed_os) = parse_service_banner(text);
        product = parsed_product;
        version = parsed_version;
        os_hint = parsed_os;
        if let Some(mapped) = product.as_deref().and_then(crate::cve::map_product) {
            vendor = Some(mapped.vendor.to_owned());
            product = Some(mapped.product.to_owned());
        }
    }


    if banner.is_none() && score.score() < threshold {
        let (outcome, text) = http_raw_probe(address, port, hang_window);
        match outcome {
            ProbeOutcome::Reset => {
                score.add(1, "сброс (RST) сразу после тестового запроса");
                connection_reset = true;
            }
            ProbeOutcome::Hang => {
                score.add(2, "нет ответа и соединение не закрыто до жёсткого таймаута");
            }
            ProbeOutcome::Closed => {
                score.add(1, "закрыл соединение без ответа на HEAD-запрос");
            }
            ProbeOutcome::Data(_) => {
                raw_http = text;
            }
            ProbeOutcome::Skipped => {}
        }
    }

    let tarpit = crate::tarpit::is_tarpit(&score, threshold);
    let tarpit_score = score.score();
    let tarpit_reasons = score.reasons().to_vec();
    if tarpit {
        tracing::info!(
            "[TARPIT] Port {port} marked as Tarpit (Score: {tarpit_score}). Hidden from main report. Reasons: {}",
            tarpit_reasons.join("; ")
        );
        return IpPortEvidence {
            port,
            open: true,
            service,
            banner,
            vendor,
            product,
            version,
            os_hint,
            tls: None,
            chain: None,
            http: None,
            tarpit,
            tarpit_score,
            tarpit_reasons,
            connection_reset,
        };
    }


    let mut http = None;
    if raw_http.is_some() || HTTP_PROBE_PORTS.contains(&port) || service == "tcp" {
        if let Some(response) = ip_http_head(address, port) {
            if service == "tcp" {
                service = "http".to_owned();
            }
            http = Some(response);
        }
    }

    if let Some(response) = &http {
        if let Some(server) = header_value(&response.headers, "server") {
            if let Some(mapping) = crate::cve::server_product_mapping(&server) {
                vendor = Some(mapping.vendor.to_owned());
                product = Some(mapping.product.to_owned());
            }
            if let Some(observed) = crate::cve::server_product(&server) {
                version = observed.version;
            }
        }
    }

    let mut tls = None;
    let https_likely = matches!(port, 443 | 4443 | 5986 | 8443);
    if https_likely || (banner.is_none() && http.is_none()) {
        tls = ip_tls_head(address, port);
        if tls.is_some() && service == "tcp" {
            service = "https".to_owned();
        }
    }

    IpPortEvidence {
        port,
        open: true,
        service,
        banner,
        vendor,
        product,
        version,
        os_hint,
        tls,
        chain: None,
        http,
        tarpit,
        tarpit_score,
        tarpit_reasons,
        connection_reset,
    }
}





pub fn full_ip_audit(address: IpAddr) -> IpAuditEvidence {
    let progress = IpScanProgress::new();
    full_ip_audit_with_progress(address, &progress, crate::tarpit::TARPIT_DEFAULT_THRESHOLD)
}




fn ip_prescan_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = (1..=1024).collect();
    ports.extend(IP_PRESCAN_EXTRA_PORTS);
    ports
}


#[derive(Debug, Default)]
pub struct IpScanProgress {

    pub ports_scanned: AtomicU64,

    pub ports_total: AtomicU64,

    pub ports_open: AtomicU64,

    pub probes_done: AtomicU64,

    pub probes_total: AtomicU64,

    pub aborted_early: AtomicBool,
}

impl IpScanProgress {

    pub fn new() -> Self {
        let progress = Self::default();
        progress
            .ports_total
            .store(u16::MAX as u64, Ordering::Relaxed);
        progress
    }


    pub fn port_percent(&self) -> f64 {
        let total = self.ports_total.load(Ordering::Relaxed);
        if total == 0 {
            return 100.0;
        }
        let scanned = self.ports_scanned.load(Ordering::Relaxed).min(total);
        scanned as f64 / total as f64 * 100.0
    }
}




pub fn full_ip_audit_with_progress(
    address: IpAddr,
    progress: &IpScanProgress,
    tarpit_threshold: u8,
) -> IpAuditEvidence {
    let prescan = ip_prescan_ports();
    let open_prescan = scan_tcp_ports_counting(
        address,
        &prescan,
        IP_SCAN_WORKERS,
        &progress.ports_scanned,
        &progress.ports_open,
    );
    if open_prescan.is_empty() {
        progress.aborted_early.store(true, Ordering::Relaxed);
        return IpAuditEvidence {
            address,
            ports: Vec::new(),
            tarpit_ports: Vec::new(),
        };
    }

    let prescan_set: std::collections::HashSet<u16> = prescan.iter().copied().collect();
    let rest: Vec<u16> = (1025..=u16::MAX)
        .filter(|port| !prescan_set.contains(port))
        .collect();
    let open_rest = scan_tcp_ports_counting(
        address,
        &rest,
        IP_SCAN_WORKERS,
        &progress.ports_scanned,
        &progress.ports_open,
    );

    let mut open_ports = open_prescan;
    open_ports.extend(open_rest);
    open_ports.sort_unstable();
    open_ports.dedup();

    progress
        .probes_total
        .store(open_ports.len() as u64, Ordering::Relaxed);


    let next_index = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(open_ports.len()));

    let backoff = crate::tarpit::BackoffState::new();
    thread::scope(|scope| {
        for _ in 0..IP_PROBE_WORKERS {
            scope.spawn(|| loop {
                let index = next_index.fetch_add(1, Ordering::Relaxed);
                let Some(port) = open_ports.get(index) else {
                    break;
                };
                let delay = backoff.delay();
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                let evidence = probe_ip_port_with(
                    address,
                    *port,
                    tarpit_threshold,
                    crate::tarpit::TARPIT_BANNER_WINDOW,
                    crate::tarpit::TARPIT_HANG_WINDOW,
                );
                if evidence.connection_reset {
                    backoff.record_reset();
                }
                backoff.record_probe();
                if let Ok(mut results) = results.lock() {
                    results.push(evidence);
                }
                progress.probes_done.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    let mut ports = results.into_inner().unwrap_or_default();
    ports.sort_by_key(|port| port.port);


    let mut deep_probed = 0usize;
    for port in ports.iter_mut() {
        if port.tls.is_some() && deep_probed < 2 {
            port.chain = crate::tls_deep::deep_tls_probe(address, port.port);
            deep_probed += 1;
        }
    }


    let (mut ports, tarpit_ports) = crate::tarpit::partition_tarpit(ports, tarpit_threshold);


    ports.retain(|p| !crate::port_verify::is_pure_stub(p));
    for hidden in &tarpit_ports {
        tracing::debug!(
            "Port {} marked as Tarpit (Score: {}). Hidden from main report. Reasons: {}",
            hidden.port,
            hidden.tarpit_score,
            hidden.tarpit_reasons.join("; ")
        );
    }
    IpAuditEvidence {
        address,
        ports,
        tarpit_ports,
    }
}





fn request_plain_head(
    target_url: &str,
    host_header: &str,
    domain_host: bool,
    address: IpAddr,
) -> Result<(HttpResponseEvidence, TlsEvidence), RequestFailure> {
    perform_head(target_url, host_header, domain_host, address, false)
}

fn resolve_domain_addresses(domain: &str, port: Option<u16>) -> AddressResolution {
    let Some(port) = port else {
        return AddressResolution::Unavailable;
    };
    let domain = domain.to_owned();
    run_bounded_dns_lookup(move || resolve_domain_addresses_sync(&domain, port))
        .unwrap_or(AddressResolution::Unavailable)
}

fn resolve_domain_addresses_sync(domain: &str, port: u16) -> AddressResolution {

    let absolute_domain = format!("{}.", domain.trim_end_matches('.'));
    let Ok(addresses) = (absolute_domain.as_str(), port).to_socket_addrs() else {
        return AddressResolution::Unavailable;
    };
    let mut resolved = Vec::new();
    for address in addresses {
        resolved.push(address.ip());
        if resolved.len() > MAX_DNS_ADDRESSES {
            resolved.sort_unstable();
            resolved.dedup();
            if resolved.len() > MAX_DNS_ADDRESSES {
                resolved.truncate(MAX_DNS_ADDRESSES);
                return AddressResolution::TooMany(resolved);
            }
        }
    }
    resolved.sort_unstable();
    resolved.dedup();
    if resolved.is_empty() {
        AddressResolution::Unavailable
    } else if resolved.len() > MAX_DNS_ADDRESSES {
        resolved.truncate(MAX_DNS_ADDRESSES);
        AddressResolution::TooMany(resolved)
    } else {
        AddressResolution::Resolved(resolved)
    }
}

fn txt_not_applicable(query_name: &str) -> DnsTxtEvidence {
    DnsTxtEvidence {
        query_name: query_name.to_owned(),
        status: DnsTxtStatus::NotApplicable,
        records: Vec::new(),
    }
}

fn txt_unavailable(query_name: impl Into<String>) -> DnsTxtEvidence {
    DnsTxtEvidence {
        query_name: query_name.into(),
        status: DnsTxtStatus::Unavailable,
        records: Vec::new(),
    }
}

#[cfg(windows)]
fn query_txt(query_name: &str) -> DnsTxtEvidence {
    let worker_query_name = query_name.to_owned();
    let fallback_query_name = query_name.to_owned();
    run_bounded_dns_lookup(move || query_txt_windows(&worker_query_name))
        .unwrap_or_else(|| txt_unavailable(fallback_query_name))
}

#[cfg(windows)]
fn query_txt_windows(query_name: &str) -> DnsTxtEvidence {
    struct RecordList(*mut DNS_RECORDA);

    impl Drop for RecordList {
        fn drop(&mut self) {
            if !self.0.is_null() {

                unsafe {
                    DnsFree(self.0.cast::<c_void>(), DnsFreeRecordList);
                }
            }
        }
    }

    fn no_records(status: u32) -> bool {
        matches!(status, 0 | 9003 | 9007 | 9501)
    }

    fn read_txt_record(record: *mut DNS_RECORDW) -> Option<String> {

        let data = unsafe { ptr::addr_of!((*record).Data).cast::<DNS_TXT_DATAW>() };
        let segment_count = unsafe { (*data).dwStringCount as usize };
        if segment_count > MAX_DNS_TXT_SEGMENTS {
            return None;
        }
        let segments = unsafe { ptr::addr_of!((*data).pStringArray).cast::<PWSTR>() };
        let mut text = String::new();
        for index in 0..segment_count {

            let segment = unsafe { *segments.add(index) };
            let decoded = read_wide_string(segment, MAX_DNS_TXT_SEGMENT_UNITS)?;
            if text.len().saturating_add(decoded.len()) > MAX_DNS_TXT_RECORD_BYTES {
                return None;
            }
            text.push_str(&decoded);
        }
        Some(text)
    }

    fn read_wide_string(value: windows_sys::core::PWSTR, max_units: usize) -> Option<String> {
        if value.is_null() {
            return None;
        }
        let mut length = 0;

        while length < max_units && unsafe { *value.add(length) } != 0 {
            length += 1;
        }
        if length == max_units {
            return None;
        }

        let units = unsafe { std::slice::from_raw_parts(value, length) };
        Some(
            String::from_utf16_lossy(units)
                .chars()
                .filter(|character| !character.is_control())
                .collect(),
        )
    }

    if query_name.len() > 253 {
        return DnsTxtEvidence {
            query_name: query_name.to_owned(),
            status: DnsTxtStatus::Unavailable,
            records: Vec::new(),
        };
    }
    let name_wide = query_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut records = ptr::null_mut();

    let status = unsafe {
        DnsQuery_W(
            name_wide.as_ptr(),
            DNS_TYPE_TEXT,
            DNS_QUERY_STANDARD
                | DNS_QUERY_NO_HOSTS_FILE
                | DNS_QUERY_NO_LOCAL_NAME
                | DNS_QUERY_NO_MULTICAST
                | DNS_QUERY_NO_NETBT
                | DNS_QUERY_TREAT_AS_FQDN,
            ptr::null_mut(),
            &mut records,
            ptr::null_mut(),
        )
    };
    let _record_list = RecordList(records);
    if status != 0 {
        return DnsTxtEvidence {
            query_name: query_name.to_owned(),
            status: if no_records(status) {
                DnsTxtStatus::NoRecords
            } else {
                DnsTxtStatus::Unavailable
            },
            records: Vec::new(),
        };
    }
    if records.is_null() {
        return DnsTxtEvidence {
            query_name: query_name.to_owned(),
            status: DnsTxtStatus::NoRecords,
            records: Vec::new(),
        };
    }

    let mut text_records = Vec::new();
    let mut total_text_bytes = 0_usize;
    let mut current = records.cast::<DNS_RECORDW>();
    let mut visited = 0;
    while !current.is_null() {
        visited += 1;
        if visited > MAX_DNS_RECORD_NODES {
            return DnsTxtEvidence {
                query_name: query_name.to_owned(),
                status: DnsTxtStatus::Unavailable,
                records: Vec::new(),
            };
        }
        let record_type = unsafe { (*current).wType };
        if record_type == DNS_TYPE_TEXT {
            let Some(text) = read_txt_record(current) else {
                return DnsTxtEvidence {
                    query_name: query_name.to_owned(),
                    status: DnsTxtStatus::Unavailable,
                    records: Vec::new(),
                };
            };
            total_text_bytes = total_text_bytes.saturating_add(text.len());
            if total_text_bytes > MAX_DNS_TXT_TOTAL_BYTES {
                return DnsTxtEvidence {
                    query_name: query_name.to_owned(),
                    status: DnsTxtStatus::Unavailable,
                    records: Vec::new(),
                };
            }
            text_records.push(text);
            if text_records.len() > MAX_DNS_TXT_RECORDS {
                return DnsTxtEvidence {
                    query_name: query_name.to_owned(),
                    status: DnsTxtStatus::Unavailable,
                    records: Vec::new(),
                };
            }
        }

        current = unsafe { (*current).pNext };
    }
    let status = if text_records.is_empty() {
        DnsTxtStatus::NoRecords
    } else {
        DnsTxtStatus::Records
    };
    DnsTxtEvidence {
        query_name: query_name.to_owned(),
        status,
        records: text_records,
    }
}

#[cfg(not(windows))]
fn query_txt(query_name: &str) -> DnsTxtEvidence {
    txt_unavailable(query_name)
}

fn ptr_unavailable(query_name: &str) -> DnsPtrEvidence {
    DnsPtrEvidence {
        query_name: query_name.to_owned(),
        status: DnsPtrStatus::Unavailable,
        names: Vec::new(),
    }
}

#[cfg(not(windows))]
fn query_ptr(query_name: &str) -> DnsPtrEvidence {
    ptr_unavailable(query_name)
}

#[cfg(windows)]
fn query_ptr(query_name: &str) -> DnsPtrEvidence {
    let worker_query_name = query_name.to_owned();
    let fallback_query_name = query_name.to_owned();
    run_bounded_dns_lookup(move || query_ptr_windows(&worker_query_name))
        .unwrap_or_else(|| ptr_unavailable(&fallback_query_name))
}

#[cfg(windows)]
fn query_ptr_windows(query_name: &str) -> DnsPtrEvidence {
    struct RecordList(*mut DNS_RECORDA);

    impl Drop for RecordList {
        fn drop(&mut self) {
            if !self.0.is_null() {

                unsafe {
                    DnsFree(self.0.cast::<c_void>(), DnsFreeRecordList);
                }
            }
        }
    }

    fn no_records(status: u32) -> bool {
        matches!(status, 0 | 9003 | 9007 | 9501)
    }

    fn read_wide_cstr(value: windows_sys::core::PWSTR) -> Option<String> {

        if value.is_null() {
            return None;
        }
        let mut length = 0_usize;
        while length < 4_096 && unsafe { *value.add(length) } != 0 {
            length += 1;
        }
        if length == 4_096 {
            return None;
        }
        let units = unsafe { std::slice::from_raw_parts(value, length) };
        Some(
            String::from_utf16_lossy(units)
                .chars()
                .filter(|character| !character.is_control())
                .collect(),
        )
    }

    if query_name.len() > 253 {
        return ptr_unavailable(query_name);
    }
    let name_wide = query_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut records = ptr::null_mut();
    let status = unsafe {
        DnsQuery_W(
            name_wide.as_ptr(),
            DNS_TYPE_PTR,
            DNS_QUERY_STANDARD
                | DNS_QUERY_NO_HOSTS_FILE
                | DNS_QUERY_NO_LOCAL_NAME
                | DNS_QUERY_NO_MULTICAST
                | DNS_QUERY_NO_NETBT
                | DNS_QUERY_TREAT_AS_FQDN,
            ptr::null_mut(),
            &mut records,
            ptr::null_mut(),
        )
    };
    let _record_list = RecordList(records);
    if status != 0 {
        return DnsPtrEvidence {
            query_name: query_name.to_owned(),
            status: if no_records(status) {
                DnsPtrStatus::NoRecords
            } else {
                DnsPtrStatus::Unavailable
            },
            names: Vec::new(),
        };
    }
    if records.is_null() {
        return DnsPtrEvidence {
            query_name: query_name.to_owned(),
            status: DnsPtrStatus::NoRecords,
            names: Vec::new(),
        };
    }

    let mut names = Vec::new();
    let mut current = records.cast::<DNS_RECORDA>();
    while !current.is_null() {
        if unsafe { (*current).wType } == DNS_TYPE_PTR {
            let data = unsafe { ptr::addr_of!((*current).Data).cast::<DNS_PTR_DATAW>() };
            let name_host = unsafe { (*data).pNameHost };
            if let Some(name) = read_wide_cstr(name_host) {
                if names.len() < MAX_DNS_PTR_NAMES && !names.iter().any(|n| n == &name) {
                    names.push(name);
                }
            }
        }

        current = unsafe { (*current).pNext };
    }
    let ptr_status = if names.is_empty() {
        DnsPtrStatus::NoRecords
    } else {
        DnsPtrStatus::Resolved
    };
    DnsPtrEvidence {
        query_name: query_name.to_owned(),
        status: ptr_status,
        names,
    }
}


fn reverse_dns_name(address: IpAddr) -> Option<String> {
    match address {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            let reversed = [octets[3], octets[2], octets[1], octets[0]];
            let labels = reversed
                .iter()
                .map(|octet| octet.to_string())
                .collect::<Vec<_>>()
                .join(".");
            let name = format!("{labels}.in-addr.arpa.");
            (name.len() <= 253).then_some(name)
        }
        IpAddr::V6(ip) => {
            let mut hex = String::with_capacity(32);
            for segment in ip.segments() {
                hex.push_str(&format!("{segment:04x}"));
            }
            let reversed: String = hex.chars().rev().collect();
            let labels = reversed
                .chars()
                .map(|character| character.to_string())
                .collect::<Vec<_>>()
                .join(".");
            let name = format!("{labels}.ip6.arpa.");
            (name.len() <= 253).then_some(name)
        }
    }
}

#[cfg(test)]
fn address_is_never_connectable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            ip.is_unspecified()
                || ip.is_multicast()
                || ip == Ipv4Addr::BROADCAST
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 240
                || ipv4_in_network(ip, Ipv4Addr::new(169, 254, 0, 0), 16)
                || ipv4_in_network(ip, Ipv4Addr::new(192, 0, 0, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(192, 0, 2, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(192, 88, 99, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(198, 18, 0, 0), 15)
                || ipv4_in_network(ip, Ipv4Addr::new(198, 51, 100, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(203, 0, 113, 0), 24)
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ipv6_in_site_local_range(ip)
                || ipv6_in_documentation_range(ip)
                || ipv6_in_network(ip, std::net::Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64)
                || ipv6_in_network(ip, std::net::Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0), 48)
                || ipv6_in_network(
                    ip,
                    std::net::Ipv6Addr::new(0x2001, 0x0010, 0, 0, 0, 0, 0, 0),
                    28,
                )
                || ipv6_in_network(
                    ip,
                    std::net::Ipv6Addr::new(0x2001, 0x0020, 0, 0, 0, 0, 0, 0),
                    28,
                )
                || ipv6_in_network(ip, std::net::Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16)
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| address_is_never_connectable(IpAddr::V4(mapped)))
        }
    }
}

#[cfg(test)]
fn ipv4_in_network(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let address = u32::from(address);
    let network = u32::from(network);
    let mask = u32::MAX << (32 - prefix);
    (address & mask) == (network & mask)
}

#[cfg(test)]
fn ipv6_in_documentation_range(address: std::net::Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x0d && octets[3] == 0xb8
}

#[cfg(test)]
fn ipv6_in_network(address: std::net::Ipv6Addr, network: std::net::Ipv6Addr, prefix: u32) -> bool {
    let mask = u128::MAX << (128 - prefix);
    (u128::from(address) & mask) == (u128::from(network) & mask)
}

#[cfg(test)]
fn ipv6_in_site_local_range(address: std::net::Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] == 0xfe && (octets[1] & 0xc0) == 0xc0
}

fn request_pinned_head(
    target_url: &str,
    host_header: &str,
    domain_host: bool,
    address: IpAddr,
) -> Result<(HttpResponseEvidence, TlsEvidence), RequestFailure> {
    perform_head(target_url, host_header, domain_host, address, true)
}

fn selected_security_headers(headers: &HeaderMap) -> Vec<ObservedHttpHeader> {
    const OBSERVED_HTTP_HEADERS: [&str; 9] = [
        "strict-transport-security",
        "content-security-policy",
        "content-security-policy-report-only",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-opener-policy",
        "server",
    ];

    let mut observed = Vec::new();
    for name in OBSERVED_HTTP_HEADERS {
        for value in headers
            .get_all(name)
            .iter()
            .take(MAX_HEADER_VALUES_PER_NAME)
        {
            let Ok(value) = value.to_str() else {
                continue;
            };
            let truncated = value.chars().count() > MAX_HEADER_VALUE_CHARS;
            let value = value.chars().take(MAX_HEADER_VALUE_CHARS).collect();
            observed.push(ObservedHttpHeader {
                name: name.to_owned(),
                value,
                truncated,
            });
        }
    }
    observed
}

fn tls_version_label(version: reqwest::tls::Version) -> String {
    if version == reqwest::tls::Version::TLS_1_0 {
        "TLS 1.0".to_owned()
    } else if version == reqwest::tls::Version::TLS_1_1 {
        "TLS 1.1".to_owned()
    } else if version == reqwest::tls::Version::TLS_1_2 {
        "TLS 1.2".to_owned()
    } else if version == reqwest::tls::Version::TLS_1_3 {
        "TLS 1.3".to_owned()
    } else {
        "Неизвестно".to_owned()
    }
}

fn parse_leaf_certificate(der: &[u8]) -> Option<TlsCertificateEvidence> {
    if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    let (remaining, certificate) = parse_x509_certificate(der).ok()?;
    if !remaining.is_empty() {
        return None;
    }
    let subject = bounded_display(&certificate.subject().to_string(), 512);
    let issuer = bounded_display(&certificate.issuer().to_string(), 512);
    let self_signed = if certificate.subject() != certificate.issuer() {
        Some(false)
    } else if certificate.verify_signature(None).is_ok() {
        Some(true)
    } else {
        None
    };
    let digest = Sha256::digest(der);
    let sha256_fingerprint = digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Some(TlsCertificateEvidence {
        subject,
        issuer,
        not_before: certificate.validity().not_before.timestamp(),
        not_after: certificate.validity().not_after.timestamp(),
        sha256_fingerprint,
        self_signed,
    })
}

fn bounded_display(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(max_chars)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestFailure {
    Timeout,
    Unavailable,
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::{
        access_probe_urls, address_is_never_connectable, bounded_website_audit,
        classify_port_service, ip_prescan_ports, parse_service_banner, probe_ip_port_with,
        reverse_dns_name, run_bounded_dns_lookup, scan_tcp_ports, IpScanProgress,
        IP_PRESCAN_EXTRA_PORTS,
    };

    #[test]
    fn public_ip_is_allowed_but_metadata_and_reserved_ranges_are_blocked() {
        assert!(!address_is_never_connectable(
            IpAddr::from_str("8.8.8.8").expect("public IPv4")
        ));
        assert!(address_is_never_connectable(
            IpAddr::from_str("169.254.169.254").expect("link-local metadata IPv4")
        ));
        assert!(address_is_never_connectable(
            IpAddr::from_str("2001:db8::1").expect("IPv6 documentation address")
        ));
    }

    #[test]
    fn reverse_dns_name_builds_ptr_names_for_ipv4_and_ipv6() {
        assert_eq!(
            reverse_dns_name(IpAddr::from_str("93.184.216.34").expect("IPv4")),
            Some("34.216.184.93.in-addr.arpa.".to_owned())
        );
        let ipv6_reverse = reverse_dns_name(IpAddr::from_str("2001:db8::1").expect("IPv6"))
            .expect("PTR name for IPv6");
        assert!(ipv6_reverse.ends_with(".ip6.arpa."));
        assert!(ipv6_reverse.len() <= 253);
    }

    #[test]
    fn bounded_dns_worker_returns_a_completed_local_result() {
        assert_eq!(run_bounded_dns_lookup(|| 42), Some(42));
    }

    #[test]
    fn dns_gate_runs_before_any_network_request_and_can_block_it() {
        let http_called = AtomicBool::new(false);
        let result = bounded_website_audit(
            "https://example.org/",
            || Err("authorization expired".to_owned()),
            || {
                http_called.store(true, Ordering::SeqCst);
                Ok(())
            },
        );
        assert_eq!(
            result.expect_err("gate blocks the operation"),
            "authorization expired"
        );
        assert!(!http_called.load(Ordering::SeqCst));
    }

    #[test]
    fn live_check_rejects_non_normalized_scope_urls_before_dns() {
        let result = bounded_website_audit(
            "https://EXAMPLE.org/",
            || panic!("DNS gate must not be reached"),
            || panic!("HTTP gate must not be reached"),
        );
        assert!(result.is_err());
    }

    #[test]
    fn live_check_rejects_unqualified_hostnames_before_dns() {
        let result = bounded_website_audit(
            "https://localhost/",
            || panic!("DNS gate must not be reached"),
            || panic!("HTTP gate must not be reached"),
        );
        assert!(result.is_err());
    }

    #[test]
    fn http_url_runs_bounded_http_head_behind_authorization_gate() {
        let http_called = AtomicBool::new(false);
        let result = bounded_website_audit(
            "http://8.8.8.8/",
            || Ok(()),
            || {
                http_called.store(true, Ordering::SeqCst);
                Err("authorization expired".to_owned())
            },
        );
        assert_eq!(
            result.expect_err("gate blocks the operation"),
            "authorization expired"
        );
        assert!(http_called.load(Ordering::SeqCst));
    }

    #[test]
    fn restricted_ip_is_no_longer_blocked_and_http_stage_runs() {
        let http_called = AtomicBool::new(false);
        let result = bounded_website_audit(
            "https://192.168.1.20/",
            || Ok(()),
            || {
                http_called.store(true, Ordering::SeqCst);
                Err("authorization expired".to_owned())
            },
        );
        assert_eq!(
            result.expect_err("authorization gate still applies at the http stage"),
            "authorization expired"
        );
        assert!(http_called.load(Ordering::SeqCst));
    }

    #[test]
    fn access_probe_urls_mutate_numeric_query_identifiers() {
        let probes = access_probe_urls("https://api.example.com/api/users?user_id=123");
        assert_eq!(
            probes,
            vec!["https://api.example.com/api/users?user_id=124".to_owned()]
        );
    }

    #[test]
    fn access_probe_urls_mutate_numeric_path_segments() {
        let probes = access_probe_urls("https://api.example.com/api/users/123");
        assert_eq!(
            probes,
            vec!["https://api.example.com/api/users/124".to_owned()]
        );
    }

    #[test]
    fn access_probe_urls_without_identifiers_returns_no_probes() {
        assert!(access_probe_urls("https://api.example.com/api/users").is_empty());
    }

    #[test]
    fn parse_service_banner_extracts_ssh_product_version_and_os() {
        let (product, version, os) =
            parse_service_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-4ubuntu3.11");
        assert_eq!(product.as_deref(), Some("OpenSSH"));
        assert_eq!(version.as_deref(), Some("9.6p1"));
        assert_eq!(os.as_deref(), Some("ubuntu"));
    }

    #[test]
    fn parse_service_banner_extracts_name_version_pairs() {
        let (product, version, os) = parse_service_banner("220 vsftpd 3.0.3 ready");
        assert_eq!(product.as_deref(), Some("vsftpd"));
        assert_eq!(version.as_deref(), Some("3.0.3"));
        assert_eq!(os, None);
    }

    #[test]
    fn parse_service_banner_without_known_tokens_returns_nothing() {
        let (product, version, os) = parse_service_banner("220 Welcome to the server");
        assert_eq!(product, None);
        assert_eq!(version, None);
        assert_eq!(os, None);
    }

    #[test]
    fn classify_port_service_maps_known_ports() {
        assert_eq!(classify_port_service(22), "ssh");
        assert_eq!(classify_port_service(445), "smb");
        assert_eq!(classify_port_service(3389), "rdp");
        assert_eq!(classify_port_service(5900), "vnc");
        assert_eq!(classify_port_service(12345), "tcp");
    }

    #[test]
    fn scan_tcp_ports_finds_local_listeners() {
        let first = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let second = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let address = IpAddr::from_str("127.0.0.1").expect("loopback");
        let open = scan_tcp_ports(
            address,
            &[
                first.local_addr().expect("addr").port(),
                second.local_addr().expect("addr").port(),
            ],
            2,
        );
        assert!(open.contains(&first.local_addr().expect("addr").port()));
        assert!(open.contains(&second.local_addr().expect("addr").port()));
    }

    #[test]
    fn ip_scan_progress_reports_percent_of_full_plan() {
        let progress = IpScanProgress::new();
        assert_eq!(progress.port_percent(), 0.0);
        progress.ports_scanned.store(32_767, Ordering::Relaxed);
        let expected = 32_767_f64 / 65_535_f64 * 100.0;
        assert!((progress.port_percent() - expected).abs() < 1e-9);
        progress.ports_scanned.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(progress.port_percent(), 100.0);
    }

    #[test]
    fn ip_prescan_covers_wellknown_and_typical_service_ports() {
        let prescan = ip_prescan_ports();
        assert_eq!(prescan.len(), 1024 + IP_PRESCAN_EXTRA_PORTS.len());
        for port in [80, 443, 22, 3389, 3306, 27017, 10443] {
            assert!(prescan.contains(&port), "prescan must contain {port}");
        }

        let mut sorted = prescan.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), prescan.len());
    }


    fn silent_listener() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };

                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(30));
                    drop(stream);
                });
            }
        });
        port
    }

    #[test]
    fn silent_hanging_port_scores_tarpit_and_is_hidden() {
        let port = silent_listener();
        let address = IpAddr::from_str("127.0.0.1").expect("loopback");
        let evidence = probe_ip_port_with(
            address,
            port,
            2,
            Duration::from_millis(150),
            Duration::from_millis(250),
        );
        assert!(evidence.tarpit, "silent+hang port must be marked tarpit");
        assert!(evidence.tarpit_score >= 2);
        assert!(evidence
            .tarpit_reasons
            .iter()
            .any(|reason| reason.contains("нет баннера")));
        assert!(evidence
            .tarpit_reasons
            .iter()
            .any(|reason| reason.contains("жёсткого таймаута")));
        assert!(evidence.http.is_none());
        assert!(evidence.tls.is_none());
    }

    #[test]
    fn junk_then_close_port_gets_junk_point() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    use std::io::Write;
                    let _ = stream.write_all(&[0x01, 0x02, 0x00, 0xFF, 0x03, 0xFE]);
                    let _ = stream.flush();
                    drop(stream);
                });
            }
        });
        let address = IpAddr::from_str("127.0.0.1").expect("loopback");
        let evidence = probe_ip_port_with(
            address,
            port,
            2,
            Duration::from_millis(150),
            Duration::from_millis(250),
        );
        assert!(
            evidence
                .tarpit_reasons
                .iter()
                .any(|reason| reason.contains("мусорный баннер")),
            "junk banner must score +1"
        );
        assert!(!evidence.tarpit, "junk alone is +1, below threshold 2");
    }

    #[test]
    fn responding_http_port_is_not_tarpit() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut buffer = [0u8; 512];
                    let _ = stream.read(&mut buffer);
                    let _ = stream.write_all(
                        b"HTTP/1.0 200 OK\r\nServer: nginx/1.18.0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                    drop(stream);
                });
            }
        });
        let address = IpAddr::from_str("127.0.0.1").expect("loopback");
        let evidence = probe_ip_port_with(
            address,
            port,
            2,
            Duration::from_millis(150),
            Duration::from_millis(300),
        );
        assert!(!evidence.tarpit, "normal HTTP must not be tarpit");
        assert!(evidence.http.is_some(), "HTTP evidence collected");
        assert_eq!(evidence.product.as_deref(), Some("nginx"));
        assert_eq!(evidence.version.as_deref(), Some("1.18.0"));
    }
}
