use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use url::Url;

use crate::error::CoreError;
use crate::model::{AssetKind, AuthorizationRecord, Project, ProjectKind, Scope, TargetKind};


pub fn normalize_asset_value(kind: AssetKind, raw: &str) -> Result<String, CoreError> {
    match kind {
        AssetKind::Domain => normalize_target(TargetKind::Domain, raw),
        AssetKind::Ip => normalize_target(TargetKind::Ip, raw),
        AssetKind::Url => normalize_target(TargetKind::Url, raw),
        AssetKind::WindowsHost => normalize_target(TargetKind::WindowsHost, raw),
        AssetKind::CloudResource => {
            let value = raw.trim();
            if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
                return Err(CoreError::Validation(
                    "идентификатор облачного ресурса пуст, слишком длинный или содержит управляющие символы"
                        .to_owned(),
                ));
            }
            Ok(value.to_owned())
        }
    }
}


pub fn normalize_target(kind: TargetKind, raw: &str) -> Result<String, CoreError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(CoreError::Validation(
            "значение цели обязательно".to_owned(),
        ));
    }

    match kind {
        TargetKind::Domain => normalize_domain(value),
        TargetKind::Ip => normalize_ip(value),
        TargetKind::Cidr => normalize_cidr(value),
        TargetKind::Asn => normalize_asn(value),
        TargetKind::Url => normalize_url(value),
        TargetKind::WindowsHost => normalize_windows_host(value),
        TargetKind::CloudAccount => normalize_cloud_account(value),
    }
}




pub fn validate_scan_request(
    project: &Project,
    scope: &Scope,
    authorization: Option<&AuthorizationRecord>,
    now: i64,
    allow_internal: bool,
) -> Result<(), CoreError> {
    if project.archived {
        return Err(CoreError::Authorization("проект архивирован".to_owned()));
    }
    if scope.client_id != project.client_id || scope.project_id != project.id {
        return Err(CoreError::Authorization(
            "цель не принадлежит выбранному клиенту и проекту".to_owned(),
        ));
    }
    if !scope.kind.supports_scanning() {
        return Err(CoreError::Authorization(
            "для этого типа цели сканирование в v1.0 отключено".to_owned(),
        ));
    }
    if scope.kind == TargetKind::WindowsHost {
        return Err(CoreError::Authorization(
            "Windows-хост проверяется отдельным локальным аудитом, не внешним scan pipeline"
                .to_owned(),
        ));
    }
    if project.kind == ProjectKind::Cloud {
        return Err(CoreError::Authorization(
            "облачные коллекторы не входят в v1.0".to_owned(),
        ));
    }

    let authorization = authorization
        .ok_or_else(|| CoreError::Authorization("для цели не записана авторизация".to_owned()))?;
    if authorization.scope_id != scope.id || authorization.client_id != scope.client_id {
        return Err(CoreError::Authorization(
            "авторизация относится к другой цели".to_owned(),
        ));
    }
    if !authorization.acknowledged || authorization.granted_at > now {
        return Err(CoreError::Authorization(
            "авторизация не подтверждена".to_owned(),
        ));
    }
    if authorization.expires_at <= now {
        return Err(CoreError::AuthorizationExpired(
            "повторно подтвердите полномочия и обновите срок действия".to_owned(),
        ));
    }

    validate_target_bounds(scope)?;
    validate_internal_target(project.kind, scope, allow_internal)
}


pub fn validate_local_audit_request(
    project: &Project,
    scope: &Scope,
    authorization: Option<&AuthorizationRecord>,
    current_host: &str,
    now: i64,
) -> Result<(), CoreError> {
    if project.archived {
        return Err(CoreError::Authorization("проект архивирован".to_owned()));
    }
    if !matches!(project.kind, ProjectKind::Internal | ProjectKind::Mixed) {
        return Err(CoreError::Authorization(
            "локальный Windows-аудит доступен только в internal/mixed проекте".to_owned(),
        ));
    }
    if scope.client_id != project.client_id || scope.project_id != project.id {
        return Err(CoreError::Authorization(
            "цель не принадлежит выбранному клиенту и проекту".to_owned(),
        ));
    }
    if scope.kind != TargetKind::WindowsHost {
        return Err(CoreError::Authorization(
            "локальный Windows-аудит требует цель типа Windows-хост".to_owned(),
        ));
    }
    let current_host = normalize_target(TargetKind::WindowsHost, current_host)?;
    if scope.value != current_host {
        return Err(CoreError::Authorization(
            "локальный аудит может выполняться только для текущего компьютера".to_owned(),
        ));
    }
    let authorization = authorization.ok_or_else(|| {
        CoreError::Authorization("для локального хоста не записана авторизация".to_owned())
    })?;
    if authorization.scope_id != scope.id || authorization.client_id != scope.client_id {
        return Err(CoreError::Authorization(
            "авторизация относится к другому локальному хосту".to_owned(),
        ));
    }
    if !authorization.acknowledged || authorization.granted_at > now {
        return Err(CoreError::Authorization(
            "авторизация локального хоста не подтверждена".to_owned(),
        ));
    }
    if authorization.expires_at <= now {
        return Err(CoreError::AuthorizationExpired(
            "обновите разрешение для локального Windows-хоста".to_owned(),
        ));
    }
    Ok(())
}


pub fn validate_target_bounds(scope: &Scope) -> Result<(), CoreError> {
    match scope.kind {
        TargetKind::Cidr => {
            let network = IpNet::from_str(&scope.value).map_err(|_| {
                CoreError::Validation("некорректный CIDR в сохранённой цели".to_owned())
            })?;
            let allowed = match network {
                IpNet::V4(net) => net.prefix_len() >= 24,
                IpNet::V6(net) => net.prefix_len() >= 120,
            };
            if !allowed {
                return Err(CoreError::Authorization(
                    "CIDR шире /24 для IPv4 или /120 для IPv6; требуется разбить scope на меньшие сети"
                        .to_owned(),
                ));
            }
        }
        TargetKind::Asn | TargetKind::CloudAccount => {
            return Err(CoreError::Authorization(
                "ASN и облачные аккаунты в v1.0 — только инвентарные записи".to_owned(),
            ));
        }
        _ => {}
    }
    Ok(())
}

fn normalize_domain(value: &str) -> Result<String, CoreError> {
    if IpAddr::from_str(value).is_ok() {
        return Err(CoreError::Validation(
            "в поле домена укажите DNS-имя, а не IP-адрес".to_owned(),
        ));
    }
    let without_dot = value.trim_end_matches('.');
    let ascii = idna::domain_to_ascii(without_dot)
        .map_err(|_| CoreError::Validation("некорректное доменное имя".to_owned()))?
        .to_ascii_lowercase();
    if ascii.len() > 253 || !ascii.contains('.') || !valid_dns_labels(&ascii) {
        return Err(CoreError::Validation(
            "укажите полное доменное имя с корректными DNS-метками".to_owned(),
        ));
    }
    Ok(ascii)
}

fn valid_dns_labels(value: &str) -> bool {
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn normalize_ip(value: &str) -> Result<String, CoreError> {
    IpAddr::from_str(value)
        .map(|address| address.to_string())
        .map_err(|_| CoreError::Validation("укажите корректный IPv4 или IPv6 адрес".to_owned()))
}

fn normalize_cidr(value: &str) -> Result<String, CoreError> {
    IpNet::from_str(value)
        .map(|network| network.trunc().to_string())
        .map_err(|_| CoreError::Validation("укажите корректную CIDR-сеть".to_owned()))
}

fn normalize_asn(value: &str) -> Result<String, CoreError> {
    let upper = value.to_ascii_uppercase();
    let digits = upper.strip_prefix("AS").unwrap_or(&upper);
    let number = digits
        .parse::<u32>()
        .map_err(|_| CoreError::Validation("ASN должен иметь вид AS12345".to_owned()))?;
    if number == 0 {
        return Err(CoreError::Validation(
            "ASN должен быть больше нуля".to_owned(),
        ));
    }
    Ok(format!("AS{number}"))
}

fn normalize_url(value: &str) -> Result<String, CoreError> {
    if value.len() > 2048 {
        return Err(CoreError::Validation("URL превышает 2048 байт".to_owned()));
    }
    let mut url =
        Url::parse(value).map_err(|_| CoreError::Validation("некорректный URL".to_owned()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(CoreError::Validation(
            "поддерживаются только URL со схемой http или https".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CoreError::Validation(
            "URL не должен содержать логин или пароль".to_owned(),
        ));
    }
    if url.host_str().is_none() {
        return Err(CoreError::Validation("в URL отсутствует хост".to_owned()));
    }
    url.set_fragment(None);
    Ok(url.to_string())
}

fn normalize_windows_host(value: &str) -> Result<String, CoreError> {
    if let Ok(address) = IpAddr::from_str(value) {
        return Ok(address.to_string());
    }
    let host = idna::domain_to_ascii(value.trim_end_matches('.'))
        .map_err(|_| CoreError::Validation("некорректное имя Windows-хоста".to_owned()))?
        .to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || !valid_dns_labels(&host) {
        return Err(CoreError::Validation(
            "некорректное имя Windows-хоста".to_owned(),
        ));
    }
    Ok(host)
}

fn normalize_cloud_account(value: &str) -> Result<String, CoreError> {
    if value.len() > 128
        || value.chars().any(char::is_control)
        || value.contains('/')
        || value.contains('\\')
    {
        return Err(CoreError::Validation(
            "идентификатор облачной учётной записи слишком длинный или содержит недопустимые символы"
                .to_owned(),
        ));
    }
    Ok(value.to_owned())
}

fn validate_internal_target(
    project_kind: ProjectKind,
    scope: &Scope,
    allow_internal: bool,
) -> Result<(), CoreError> {
    let literal_ip = match scope.kind {
        TargetKind::Ip => IpAddr::from_str(&scope.value).ok(),
        TargetKind::Url => Url::parse(&scope.value)
            .ok()
            .and_then(|url| match url.host()? {
                url::Host::Ipv4(address) => Some(IpAddr::V4(address)),
                url::Host::Ipv6(address) => Some(IpAddr::V6(address)),
                url::Host::Domain(_) => None,
            }),
        _ => None,
    };

    if let Some(address) = literal_ip {
        let is_internal = is_restricted_address(address);
        if is_internal
            && (!allow_internal
                || !matches!(project_kind, ProjectKind::Internal | ProjectKind::Mixed))
        {
            return Err(CoreError::Authorization(
                "локальные, приватные и служебные адреса требуют internal/mixed проекта и явного разрешения внутреннего scope"
                    .to_owned(),
            ));
        }
    }

    if scope.kind == TargetKind::Cidr {
        let network = IpNet::from_str(&scope.value)
            .map_err(|_| CoreError::Validation("некорректная CIDR-сеть".to_owned()))?;
        if is_restricted_address(network.network())
            && (!allow_internal
                || !matches!(project_kind, ProjectKind::Internal | ProjectKind::Mixed))
        {
            return Err(CoreError::Authorization(
                "локальная или служебная CIDR-сеть требует internal/mixed проекта и явного разрешения внутреннего scope"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}





pub fn is_restricted_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip == Ipv4Addr::BROADCAST
                || ip.octets()[0] == 0
                || ipv4_in_network(ip, Ipv4Addr::new(100, 64, 0, 0), 10)
                || ipv4_in_network(ip, Ipv4Addr::new(192, 0, 0, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(192, 0, 2, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(192, 88, 99, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(198, 18, 0, 0), 15)
                || ipv4_in_network(ip, Ipv4Addr::new(198, 51, 100, 0), 24)
                || ipv4_in_network(ip, Ipv4Addr::new(203, 0, 113, 0), 24)
                || ip.octets()[0] >= 240
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip == Ipv6Addr::LOCALHOST
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| is_restricted_address(IpAddr::V4(mapped)))
                || ipv6_in_site_local_range(ip)
                || ipv6_in_documentation_range(ip)
                || ipv6_in_network(ip, Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64)
                || ipv6_in_network(ip, Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0), 48)
                || ipv6_in_network(ip, Ipv6Addr::new(0x2001, 0x0010, 0, 0, 0, 0, 0, 0), 28)
                || ipv6_in_network(ip, Ipv6Addr::new(0x2001, 0x0020, 0, 0, 0, 0, 0, 0), 28)
                || ipv6_in_network(ip, Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16)
        }
    }
}

fn ipv4_in_network(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let address = u32::from(address);
    let network = u32::from(network);
    let mask = u32::MAX << (32 - prefix);
    (address & mask) == (network & mask)
}

fn ipv6_in_documentation_range(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x0d && octets[3] == 0xb8
}

fn ipv6_in_network(address: Ipv6Addr, network: Ipv6Addr, prefix: u32) -> bool {
    let mask = u128::MAX << (128 - prefix);
    (u128::from(address) & mask) == (u128::from(network) & mask)
}

fn ipv6_in_site_local_range(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] == 0xfe && (octets[1] & 0xc0) == 0xc0
}

#[cfg(test)]
mod tests {
    use super::{
        is_restricted_address, normalize_target, validate_local_audit_request,
        validate_scan_request,
    };
    use crate::model::{AuthorizationRecord, Project, ProjectKind, Scope, TargetKind};

    #[test]
    fn domain_is_normalized_to_ascii() {
        let value = normalize_target(TargetKind::Domain, " WWW.Exämple.COM. ")
            .expect("valid internationalized domain");
        assert_eq!(value, "www.xn--exmple-cua.com");
    }

    #[test]
    fn domain_field_rejects_ip_addresses() {
        assert!(normalize_target(TargetKind::Domain, "192.0.2.10").is_err());
    }

    #[test]
    fn reserved_ipv4_and_ipv6_ranges_are_restricted() {
        assert!(is_restricted_address("192.88.99.1".parse().expect("IPv4")));
        assert!(is_restricted_address("2001:2::1".parse().expect("IPv6")));
        assert!(is_restricted_address("2002::1".parse().expect("IPv6")));
    }

    #[test]
    fn url_rejects_embedded_credentials() {
        assert!(normalize_target(TargetKind::Url, "https://user:pass@example.com").is_err());
    }

    #[test]
    fn asn_is_inventory_only() {
        assert_eq!(
            normalize_target(TargetKind::Asn, "as64500").expect("valid ASN"),
            "AS64500"
        );
    }

    #[test]
    fn scan_gate_requires_active_user_attestation() {
        let project = Project {
            id: "p1".to_owned(),
            client_id: "c1".to_owned(),
            name: "External".to_owned(),
            kind: ProjectKind::External,
            archived: false,
            created_at: 1,
            updated_at: 1,
        };
        let scope = Scope {
            id: "s1".to_owned(),
            client_id: "c1".to_owned(),
            project_id: "p1".to_owned(),
            kind: TargetKind::Domain,
            value: "example.org".to_owned(),
            display_name: "example.org".to_owned(),
            created_at: 1,
            updated_at: 1,
        };
        let authorization = AuthorizationRecord {
            id: "a1".to_owned(),
            client_id: "c1".to_owned(),
            scope_id: "s1".to_owned(),
            reference: "ticket-1".to_owned(),
            note: String::new(),
            granted_at: 10,
            expires_at: 100,
            acknowledged: true,
        };

        assert!(validate_scan_request(&project, &scope, Some(&authorization), 50, false).is_ok());
        assert!(validate_scan_request(&project, &scope, None, 50, false).is_err());
        assert!(validate_scan_request(&project, &scope, Some(&authorization), 100, false).is_err());
    }

    #[test]
    fn scan_gate_rejects_asn_and_broad_ranges() {
        let project = Project {
            id: "p1".to_owned(),
            client_id: "c1".to_owned(),
            name: "External".to_owned(),
            kind: ProjectKind::External,
            archived: false,
            created_at: 1,
            updated_at: 1,
        };
        let authorization = AuthorizationRecord {
            id: "a1".to_owned(),
            client_id: "c1".to_owned(),
            scope_id: "s1".to_owned(),
            reference: "ticket-1".to_owned(),
            note: String::new(),
            granted_at: 10,
            expires_at: 100,
            acknowledged: true,
        };
        let asn = Scope {
            id: "s1".to_owned(),
            client_id: "c1".to_owned(),
            project_id: "p1".to_owned(),
            kind: TargetKind::Asn,
            value: "AS64500".to_owned(),
            display_name: "AS64500".to_owned(),
            created_at: 1,
            updated_at: 1,
        };
        assert!(validate_scan_request(&project, &asn, Some(&authorization), 50, false).is_err());

        let broad_cidr = Scope {
            id: "s1".to_owned(),
            client_id: "c1".to_owned(),
            project_id: "p1".to_owned(),
            kind: TargetKind::Cidr,
            value: "8.8.0.0/16".to_owned(),
            display_name: "wide range".to_owned(),
            created_at: 1,
            updated_at: 1,
        };
        assert!(
            validate_scan_request(&project, &broad_cidr, Some(&authorization), 50, false).is_err()
        );
    }

    #[test]
    fn private_address_requires_internal_project_and_explicit_flag() {
        let scope = Scope {
            id: "s1".to_owned(),
            client_id: "c1".to_owned(),
            project_id: "p1".to_owned(),
            kind: TargetKind::Ip,
            value: "192.168.1.20".to_owned(),
            display_name: "internal host".to_owned(),
            created_at: 1,
            updated_at: 1,
        };
        let authorization = AuthorizationRecord {
            id: "a1".to_owned(),
            client_id: "c1".to_owned(),
            scope_id: "s1".to_owned(),
            reference: "ticket-1".to_owned(),
            note: String::new(),
            granted_at: 10,
            expires_at: 100,
            acknowledged: true,
        };
        let mut project = Project {
            id: "p1".to_owned(),
            client_id: "c1".to_owned(),
            name: "Internal".to_owned(),
            kind: ProjectKind::External,
            archived: false,
            created_at: 1,
            updated_at: 1,
        };
        assert!(validate_scan_request(&project, &scope, Some(&authorization), 50, true).is_err());
        project.kind = ProjectKind::Internal;
        assert!(validate_scan_request(&project, &scope, Some(&authorization), 50, false).is_err());
        assert!(validate_scan_request(&project, &scope, Some(&authorization), 50, true).is_ok());
    }

    #[test]
    fn local_audit_is_bound_to_the_current_windows_host() {
        let project = Project {
            id: "p1".to_owned(),
            client_id: "c1".to_owned(),
            name: "Local".to_owned(),
            kind: ProjectKind::Internal,
            archived: false,
            created_at: 1,
            updated_at: 1,
        };
        let scope = Scope {
            id: "s1".to_owned(),
            client_id: "c1".to_owned(),
            project_id: "p1".to_owned(),
            kind: TargetKind::WindowsHost,
            value: "workstation-01".to_owned(),
            display_name: "workstation-01".to_owned(),
            created_at: 1,
            updated_at: 1,
        };
        let authorization = AuthorizationRecord {
            id: "a1".to_owned(),
            client_id: "c1".to_owned(),
            scope_id: "s1".to_owned(),
            reference: "ticket-1".to_owned(),
            note: String::new(),
            granted_at: 10,
            expires_at: 100,
            acknowledged: true,
        };
        assert!(validate_local_audit_request(
            &project,
            &scope,
            Some(&authorization),
            "WORKSTATION-01",
            50
        )
        .is_ok());
        assert!(validate_local_audit_request(
            &project,
            &scope,
            Some(&authorization),
            "another-host",
            50
        )
        .is_err());
    }
}
