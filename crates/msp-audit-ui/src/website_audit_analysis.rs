use std::collections::BTreeMap;

use msp_audit_core::cve::{assess_server_software, AffectedProduct, ServerSoftwareStatus};
use msp_audit_core::db::{CveMatch, ProductCveAssessment};
use msp_audit_core::network::{
    classify_port_service, DnsPtrStatus, DnsTxtEvidence, DnsTxtStatus, IpAuditEvidence,
    IpPortEvidence, WebsiteAccessProbeKind, WebsiteAuditEvidence, DATABASE_PORTS, MANAGEMENT_PORTS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WebsiteAuditStatus {
    Passed,
    Finding,
    Unavailable,
    Observed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WebsiteAuditCheck {
    pub check_id: &'static str,
    pub status: WebsiteAuditStatus,
    pub explanation: String,
}

pub(super) fn analyze(
    evidence: &WebsiteAuditEvidence,
    now: i64,
    affected: &[AffectedProduct],
    assessments: &[(String, String, ProductCveAssessment)],
    hsts_preloaded: Option<bool>,
) -> Vec<WebsiteAuditCheck> {
    let headers = collect_headers(evidence);
    let is_https = evidence.target_url.starts_with("https://");
    let successful_head = evidence
        .http
        .as_ref()
        .is_some_and(|response| (200..300).contains(&response.status));
    let mut checks = Vec::with_capacity(10);

    let hsts_present = has_valid_hsts(&headers);
    checks.push(if !is_https {
        result(
            "EXT-HDR-HSTS",
            WebsiteAuditStatus::Unavailable,
            "Для проверки HSTS нужен HTTPS URL; сетевой HTTP-запрос не выполнялся.",
        )
    } else {
        presence_result(
            "EXT-HDR-HSTS",
            hsts_present,
            successful_head,
            "В полученном HEAD-ответе есть HSTS с положительным max-age.",
            "В успешном HEAD-ответе HSTS отсутствует или max-age не является положительным.",
            "Нет успешного HEAD-ответа, по которому можно оценить отсутствие HSTS.",
        )
    });

    let csp = header_values(&headers, "content-security-policy");
    let csp_present = csp.is_some_and(|values| values.iter().any(|value| !value.trim().is_empty()));
    checks.push(presence_result(
        "EXT-HDR-CSP",
        csp_present,
        successful_head,
        "Content-Security-Policy присутствует в полученном HEAD-ответе.",
        "Content-Security-Policy отсутствует в полученном успешном HEAD-ответе.",
        "Нет успешного HEAD-ответа, по которому можно оценить отсутствие CSP.",
    ));

    let xfo_present = has_protective_x_frame_options(&headers);
    let frame_ancestors_present = csp.is_some_and(|values| {
        values
            .iter()
            .any(|value| has_restrictive_frame_ancestors(value))
    });
    let csp_value_truncated = evidence.http.as_ref().is_some_and(|response| {
        response.headers.iter().any(|header| {
            header.name.eq_ignore_ascii_case("content-security-policy") && header.truncated
        })
    });
    checks.push(presence_result(
        "EXT-HDR-XFO",
        xfo_present || frame_ancestors_present,
        successful_head && !csp_value_truncated,
        "Защита от встраивания через X-Frame-Options или ограничивающий CSP frame-ancestors присутствует в HEAD-ответе.",
        "В успешном HEAD-ответе нет действующего X-Frame-Options или ограничивающего CSP frame-ancestors.",
        if csp_value_truncated {
            "CSP заголовок сокращён; отсутствие frame-ancestors нельзя подтвердить."
        } else {
            "Нет успешного HEAD-ответа, по которому можно оценить защиту от встраивания."
        },
    ));

    checks.push(analyze_referrer_policy(&headers, successful_head));
    checks.push(analyze_cross_origin_policy(&headers, successful_head));
    checks.push(analyze_permissions_policy(&headers, successful_head));

    checks.push(analyze_spf(&evidence.root_txt));
    checks.push(analyze_dmarc(&evidence.dmarc_txt));
    checks.push(result(
        "EXT-DNS-DKIM",
        WebsiteAuditStatus::Unavailable,
        "DKIM не проверялся: для точечного TXT-запроса нужен известный selector; подбор и перечисление selector не выполняются.",
    ));
    checks.push(analyze_certificate_expiry(evidence, now));
    checks.push(analyze_self_signed_certificate(evidence));
    checks.push(analyze_tls_version(evidence));
    checks.push(analyze_certificate_not_before(evidence, now));
    checks.push(analyze_http_status(evidence));
    checks.push(analyze_server_software(evidence, affected, assessments));
    checks.push(analyze_idor(evidence));
    checks.push(analyze_forced_browse(evidence));
    checks.push(analyze_function_access(evidence));
    checks.push(analyze_alt_hostname(evidence));
    checks.extend(analyze_tls_deep(None, evidence.tls_deep.as_ref()));
    checks.push(analyze_hsts_preload(is_https, hsts_preloaded));
    checks
}


fn analyze_tls_deep(
    port: Option<u16>,
    deep: Option<&msp_audit_core::tls_deep::DeepTlsEvidence>,
) -> Vec<WebsiteAuditCheck> {
    use msp_audit_core::tls_deep::CrlStatus;

    let Some(deep) = deep else {
        let scope = port
            .map(|port| format!(" (порт {port})"))
            .unwrap_or_default();
        return vec![
            result(
                "EXT-TLS-CHAIN",
                WebsiteAuditStatus::Unavailable,
                format!("Цепочка сертификатов не наблюдалась{scope}."),
            ),
            result(
                "EXT-TLS-LEGACY",
                WebsiteAuditStatus::Unavailable,
                format!("Legacy-проба не выполнялась: TLS-рукопожатие не удалось{scope}."),
            ),
            result(
                "EXT-TLS-REVOKED",
                WebsiteAuditStatus::Unavailable,
                format!("Отзыв сертификата не проверялся{scope}."),
            ),
            result(
                "EXT-TLS-CT",
                WebsiteAuditStatus::Unavailable,
                format!("SCT-признак недоступен{scope}."),
            ),
        ];
    };
    let scope = port
        .map(|port| format!(" (порт {port})"))
        .unwrap_or_default();


    let chain_check = if deep.chain.len() == 1 && !deep.chain[0].self_signed {
        result(
            "EXT-TLS-CHAIN",
            WebsiteAuditStatus::Finding,
            format!("Сервер отдал только leaf-сертификат{scope}; промежуточные не отправлены."),
        )
    } else {
        let mut breaks: Vec<String> = Vec::new();
        for (index, pair) in deep.chain.windows(2).enumerate() {
            if pair[0].issuer != pair[1].subject {
                breaks.push(format!(
                    "разрыв между звеном {} и {} (issuer ≠ subject)",
                    index + 1,
                    index + 2
                ));
            }
        }
        if !breaks.is_empty() {
            result(
                "EXT-TLS-CHAIN",
                WebsiteAuditStatus::Finding,
                format!(
                    "Цепочка сертификатов повреждена{scope}: {}.",
                    breaks.join("; ")
                ),
            )
        } else if deep.chain.is_empty() {
            result(
                "EXT-TLS-CHAIN",
                WebsiteAuditStatus::Unavailable,
                format!("Цепочка не получена{scope}."),
            )
        } else {
            result(
                "EXT-TLS-CHAIN",
                WebsiteAuditStatus::Passed,
                format!(
                    "Цепочка из {} звеньев связна{scope}{}.",
                    deep.chain.len(),
                    if deep.chain[0].self_signed {
                        " (leaf self-signed)"
                    } else {
                        ""
                    }
                ),
            )
        }
    };


    let mut legacy_hits: Vec<&str> = Vec::new();
    if deep.legacy_tls10 {
        legacy_hits.push("TLS 1.0");
    }
    if deep.legacy_tls11 {
        legacy_hits.push("TLS 1.1");
    }
    if deep.legacy_rc4 {
        legacy_hits.push("RC4");
    }
    if deep.legacy_tdes {
        legacy_hits.push("3DES");
    }
    let legacy_check = if legacy_hits.is_empty() {
        result(
            "EXT-TLS-LEGACY",
            WebsiteAuditStatus::Passed,
            format!(
                "Сервер не принял TLS 1.0/1.1, RC4 и 3DES{scope} (согласовано {:?}).",
                deep.version
            ),
        )
    } else {
        result(
            "EXT-TLS-LEGACY",
            WebsiteAuditStatus::Finding,
            format!(
                "Сервер принял устаревшие варианты{scope}: {}.",
                legacy_hits.join(", ")
            ),
        )
    };

    let revoked_check = match deep.crl_status {
        CrlStatus::Revoked => result(
            "EXT-TLS-REVOKED",
            WebsiteAuditStatus::Finding,
            format!("Leaf-сертификат найден в CRL (отозван){scope}."),
        ),
        CrlStatus::NotRevoked => result(
            "EXT-TLS-REVOKED",
            WebsiteAuditStatus::Passed,
            format!("CRL получен, leaf-сертификат не отозван{scope}."),
        ),
        CrlStatus::Unavailable => result(
            "EXT-TLS-REVOKED",
            WebsiteAuditStatus::Unavailable,
            format!("CRL недоступен или CDP отсутствует{scope}; отзыв не подтверждён."),
        ),
    };

    let ct_check = match deep.sct_present {
        Some(true) => result(
            "EXT-TLS-CT",
            WebsiteAuditStatus::Passed,
            format!("В leaf-сертификате есть embedded SCT{scope}."),
        ),
        Some(false) => result(
            "EXT-TLS-CT",
            WebsiteAuditStatus::Finding,
            format!("В leaf-сертификате нет SCT{scope}; CT-логирование не подтверждено."),
        ),
        None => result(
            "EXT-TLS-CT",
            WebsiteAuditStatus::Unavailable,
            format!("SCT-признак не получен{scope}."),
        ),
    };

    vec![chain_check, legacy_check, revoked_check, ct_check]
}


fn analyze_hsts_preload(is_https: bool, preloaded: Option<bool>) -> WebsiteAuditCheck {
    match preloaded {
        Some(true) => result(
            "EXT-HSTS-PRELOAD",
            WebsiteAuditStatus::Passed,
            "Домен присутствует в HSTS preload списке.",
        ),
        Some(false) if !is_https => result(
            "EXT-HSTS-PRELOAD",
            WebsiteAuditStatus::Unavailable,
            "Для HSTS preload нужен HTTPS; домен не в preload (список импортирован).",
        ),
        Some(false) => result(
            "EXT-HSTS-PRELOAD",
            WebsiteAuditStatus::Finding,
            "Домен отсутствует в HSTS preload списке (список импортирован).",
        ),
        None => result(
            "EXT-HSTS-PRELOAD",
            WebsiteAuditStatus::Unavailable,
            "HSTS preload список не импортирован; проверка недоступна.",
        ),
    }
}

fn collect_headers(evidence: &WebsiteAuditEvidence) -> BTreeMap<String, Vec<String>> {
    let mut headers = BTreeMap::<String, Vec<String>>::new();
    if let Some(response) = &evidence.http {
        for header in &response.headers {
            headers
                .entry(header.name.to_ascii_lowercase())
                .or_default()
                .push(header.value.clone());
        }
    }
    headers
}

fn has_valid_hsts(headers: &BTreeMap<String, Vec<String>>) -> bool {
    header_values(headers, "strict-transport-security").is_some_and(|values| {
        values.len() == 1
            && values[0].split(';').any(|directive| {
                directive
                    .trim()
                    .split_once('=')
                    .filter(|(name, _)| name.trim().eq_ignore_ascii_case("max-age"))
                    .and_then(|(_, seconds)| seconds.trim().parse::<u64>().ok())
                    .is_some_and(|seconds| seconds > 0)
            })
    })
}

fn has_protective_x_frame_options(headers: &BTreeMap<String, Vec<String>>) -> bool {
    header_values(headers, "x-frame-options").is_some_and(|values| {
        !values.is_empty()
            && (values
                .iter()
                .all(|value| value.trim().eq_ignore_ascii_case("deny"))
                || values
                    .iter()
                    .all(|value| value.trim().eq_ignore_ascii_case("sameorigin")))
    })
}

fn has_restrictive_frame_ancestors(value: &str) -> bool {
    value.split(';').any(|directive| {
        let mut tokens = directive.split_whitespace();
        let Some(name) = tokens.next() else {
            return false;
        };
        if !name.eq_ignore_ascii_case("frame-ancestors") {
            return false;
        }
        !tokens.any(|source| source == "*")
    })
}


fn analyze_referrer_policy(
    headers: &BTreeMap<String, Vec<String>>,
    successful_head: bool,
) -> WebsiteAuditCheck {
    let restrictive = header_values(headers, "referrer-policy").is_some_and(|values| {
        values.iter().any(|value| {
            let lower = value.trim().to_ascii_lowercase();
            lower.contains("no-referrer") || lower.starts_with("strict-origin")
        })
    });
    presence_result(
        "EXT-HDR-REFERER",
        restrictive,
        successful_head,
        "Referrer-Policy задан ограничивающим значением; передача URL между источниками ограничена.",
        "Referrer-Policy отсутствует или разрешает передачу полного URL между источниками.",
        "Нет успешного HEAD-ответа, по которому можно оценить Referrer-Policy.",
    )
}


fn analyze_cross_origin_policy(
    headers: &BTreeMap<String, Vec<String>>,
    successful_head: bool,
) -> WebsiteAuditCheck {
    let restrictive = header_values(headers, "cross-origin-opener-policy").is_some_and(|values| {
        values.iter().any(|value| {
            value.split(';').any(|directive| {
                let mut tokens = directive.split_whitespace();
                let Some(name) = tokens.next() else {
                    return false;
                };
                if !name.eq_ignore_ascii_case("same-origin")
                    && !name.eq_ignore_ascii_case("same-site")
                {
                    return false;
                }
                true
            })
        })
    });
    presence_result(
        "EXT-HDR-COOP",
        restrictive,
        successful_head,
        "Cross-Origin-Opener-Policy задан ограничивающим значением same-origin/same-site.",
        "Cross-Origin-Opener-Policy отсутствует или не ограничивает попарные окна.",
        "Нет успешного HEAD-ответа, по которому можно оценить Cross-Origin-Opener-Policy.",
    )
}

fn header_values<'a>(
    headers: &'a BTreeMap<String, Vec<String>>,
    name: &str,
) -> Option<&'a Vec<String>> {
    headers.get(name)
}

fn presence_result(
    check_id: &'static str,
    present: bool,
    absence_confirmed: bool,
    passed: &str,
    finding: &str,
    unavailable: &str,
) -> WebsiteAuditCheck {
    match (present, absence_confirmed) {
        (true, _) => result(check_id, WebsiteAuditStatus::Passed, passed),
        (false, true) => result(check_id, WebsiteAuditStatus::Finding, finding),
        (false, false) => result(check_id, WebsiteAuditStatus::Unavailable, unavailable),
    }
}


fn analyze_permissions_policy(
    headers: &BTreeMap<String, Vec<String>>,
    successful_head: bool,
) -> WebsiteAuditCheck {
    let restrictive = header_values(headers, "permissions-policy").is_some_and(|values| {
        values
            .iter()
            .any(|value| is_restrictive_permissions_policy(value))
    });
    presence_result(
        "EXT-HDR-PERM",
        restrictive,
        successful_head,
        "Permissions-Policy задан ограничивающим образом; лишние permissions запрещены.",
        "Permissions-Policy отсутствует или разрешает использование лишних permissions.",
        "Нет успешного HEAD-ответа, по которому можно оценить Permissions-Policy.",
    )
}

fn is_restrictive_permissions_policy(value: &str) -> bool {
    value
        .split(';')
        .filter(|directive| !directive.trim().is_empty())
        .all(|directive| {
            let Some((_, allowlist)) = directive.split_once('=') else {
                return false;
            };
            allowlist.split(',').map(|token| token.trim()).all(|token| {
                token.is_empty() || token.eq_ignore_ascii_case("none") || token == "()"
            })
        })
}

fn analyze_spf(evidence: &DnsTxtEvidence) -> WebsiteAuditCheck {
    if !dns_query_completed(evidence.status) {
        return result(
            "EXT-DNS-SPF",
            WebsiteAuditStatus::Unavailable,
            "TXT-запрос домена не завершился подтверждённым ответом; отсутствие SPF не предполагается.",
        );
    }
    let spf_records = evidence
        .records
        .iter()
        .map(|record| record.trim())
        .filter(|record| {
            record
                .split_whitespace()
                .next()
                .is_some_and(|version| version.eq_ignore_ascii_case("v=spf1"))
        })
        .collect::<Vec<_>>();
    if spf_records.is_empty() {
        return result(
            "EXT-DNS-SPF",
            WebsiteAuditStatus::Finding,
            "В успешно полученных TXT-записях домена нет SPF-записи v=spf1.",
        );
    }
    if spf_records.len() > 1 {
        return result(
            "EXT-DNS-SPF",
            WebsiteAuditStatus::Finding,
            "Найдено несколько SPF-записей; для домена должна публиковаться одна SPF policy.",
        );
    }
    if spf_records[0].split_whitespace().any(|token| {
        let token = token.trim_matches('"');
        token.eq_ignore_ascii_case("all") || token.eq_ignore_ascii_case("+all")
    }) {
        return result(
            "EXT-DNS-SPF",
            WebsiteAuditStatus::Finding,
            "Полученная SPF-запись содержит разрешающий механизм +all или all.",
        );
    }
    result(
        "EXT-DNS-SPF",
        WebsiteAuditStatus::Passed,
        "В полученной SPF-записи v=spf1 не найден разрешающий механизм +all.",
    )
}

fn analyze_dmarc(evidence: &DnsTxtEvidence) -> WebsiteAuditCheck {
    if !dns_query_completed(evidence.status) {
        return result(
            "EXT-DNS-DMARC",
            WebsiteAuditStatus::Unavailable,
            "TXT-запрос _dmarc завершился без подтверждённого ответа; отсутствие DMARC не предполагается.",
        );
    }
    let records = evidence
        .records
        .iter()
        .map(|record| record.trim())
        .filter(|record| {
            record
                .split(';')
                .next()
                .is_some_and(|version| version.trim().eq_ignore_ascii_case("v=DMARC1"))
        })
        .collect::<Vec<_>>();
    if records.is_empty() {
        return result(
            "EXT-DNS-DMARC",
            WebsiteAuditStatus::Finding,
            "В успешно полученных TXT-записях _dmarc нет записи DMARC v=DMARC1.",
        );
    }
    if records.len() > 1 {
        return result(
            "EXT-DNS-DMARC",
            WebsiteAuditStatus::Finding,
            "Для _dmarc получено несколько DMARC-записей; оставьте одну policy.",
        );
    }
    let policy = records[0]
        .split(';')
        .filter_map(|field| field.trim().split_once('='))
        .find_map(|(name, value)| name.trim().eq_ignore_ascii_case("p").then(|| value.trim()));
    match policy.map(str::to_ascii_lowercase).as_deref() {
        Some("none") => result(
            "EXT-DNS-DMARC",
            WebsiteAuditStatus::Finding,
            "DMARC-запись получена, но p=none оставляет policy в режиме наблюдения.",
        ),
        Some("quarantine" | "reject") => result(
            "EXT-DNS-DMARC",
            WebsiteAuditStatus::Passed,
            "Получена DMARC v=DMARC1 с policy p=quarantine/reject.",
        ),
        Some(_) => result(
            "EXT-DNS-DMARC",
            WebsiteAuditStatus::Finding,
            "В DMARC-записи указана неизвестная или некорректная policy p=.",
        ),
        None => result(
            "EXT-DNS-DMARC",
            WebsiteAuditStatus::Finding,
            "В полученной DMARC-записи отсутствует обязательная policy p=.",
        ),
    }
}

fn dns_query_completed(status: DnsTxtStatus) -> bool {
    matches!(status, DnsTxtStatus::Records | DnsTxtStatus::NoRecords)
}

fn analyze_certificate_expiry(evidence: &WebsiteAuditEvidence, now: i64) -> WebsiteAuditCheck {
    match evidence
        .tls
        .as_ref()
        .and_then(|tls| tls.certificate.as_ref())
    {
        Some(certificate) if certificate.not_after <= now => result(
            "EXT-TLS-EXPIRED",
            WebsiteAuditStatus::Finding,
            "В полученном leaf-сертификате notAfter уже прошёл.",
        ),
        Some(_) => result(
            "EXT-TLS-EXPIRED",
            WebsiteAuditStatus::Passed,
            "В полученном leaf-сертификате notAfter ещё не наступил.",
        ),
        None => result(
            "EXT-TLS-EXPIRED",
            WebsiteAuditStatus::Unavailable,
            "Срок действия сертификата недоступен: подтверждённый leaf-сертификат не получен.",
        ),
    }
}

fn analyze_self_signed_certificate(evidence: &WebsiteAuditEvidence) -> WebsiteAuditCheck {
    match evidence
        .tls
        .as_ref()
        .and_then(|tls| tls.certificate.as_ref())
        .and_then(|certificate| certificate.self_signed)
    {
        Some(true) => result(
            "EXT-TLS-SELFSIGNED",
            WebsiteAuditStatus::Finding,
            "Подпись полученного сертификата проверена его собственным ключом.",
        ),
        Some(false) => result(
            "EXT-TLS-SELFSIGNED",
            WebsiteAuditStatus::Passed,
            "Полученный leaf-сертификат не является самоподписанным.",
        ),
        None => result(
            "EXT-TLS-SELFSIGNED",
            WebsiteAuditStatus::Unavailable,
            "Самоподписанность сертификата не удалось криптографически подтвердить.",
        ),
    }
}

fn analyze_tls_version(evidence: &WebsiteAuditEvidence) -> WebsiteAuditCheck {
    let Some(version) = evidence.tls.as_ref().and_then(|tls| tls.version.as_deref()) else {
        return result(
            "EXT-TLS-WEAK",
            WebsiteAuditStatus::Unavailable,
            "Согласованная версия TLS не предоставлена TLS backend.",
        );
    };
    match version.trim().to_ascii_lowercase().as_str() {
        "tls 1.0" | "tls 1.1" | "tls1.0" | "tls1.1" | "sslv3" | "ssl 3.0" => result(
            "EXT-TLS-WEAK",
            WebsiteAuditStatus::Finding,
            format!("В единственном HTTPS-соединении согласован устаревший протокол {version}."),
        ),
        "tls 1.2" | "tls 1.3" | "tls1.2" | "tls1.3" => result(
            "EXT-TLS-WEAK",
            WebsiteAuditStatus::Passed,
            format!("В единственном HTTPS-соединении согласован {version}; cipher suites не проверялись."),
        ),
        _ => result(
            "EXT-TLS-WEAK",
            WebsiteAuditStatus::Unavailable,
            "Получена неизвестная версия TLS; вывод о её стойкости не сделан.",
        ),
    }
}

fn analyze_certificate_not_before(evidence: &WebsiteAuditEvidence, now: i64) -> WebsiteAuditCheck {
    let Some(certificate) = evidence
        .tls
        .as_ref()
        .and_then(|tls| tls.certificate.as_ref())
    else {
        return result(
            "EXT-TLS-NBF",
            WebsiteAuditStatus::Unavailable,
            "Leaf-сертификат ещё не в валидном окне не может быть оценен без подтверждённого сертификата.",
        );
    };
    if certificate.not_before > now {
        return result(
            "EXT-TLS-NBF",
            WebsiteAuditStatus::Finding,
            format!(
                "Leaf-сертификат станет валидным только после Unix-времени {}.",
                certificate.not_before
            ),
        );
    }
    result(
        "EXT-TLS-NBF",
        WebsiteAuditStatus::Passed,
        "Leaf-сертификат находится в пределах валидного окна (notBefore не позже текущего момента).",
    )
}

fn analyze_http_status(evidence: &WebsiteAuditEvidence) -> WebsiteAuditCheck {
    match evidence.http.as_ref().map(|response| response.status) {
        Some(status) if is_http_redirect(status) => result(
            "EXT-HTTP-STATUS",
            WebsiteAuditStatus::Observed,
            format!("HEAD вернул HTTP {status}; редирект намеренно не выполнялся."),
        ),
        Some(status @ (405 | 501)) => result(
            "EXT-HTTP-STATUS",
            WebsiteAuditStatus::Observed,
            format!("HEAD вернул HTTP {status}; GET fallback не выполнялся."),
        ),
        Some(status) => result(
            "EXT-HTTP-STATUS",
            WebsiteAuditStatus::Observed,
            format!("Получен HTTP {status} для точного URL scope; тело ответа не читалось."),
        ),
        None => result(
            "EXT-HTTP-STATUS",
            WebsiteAuditStatus::Unavailable,
            "HTTPS HEAD-ответ не получен; причина указана в разделе подключения.",
        ),
    }
}

fn is_http_redirect(status: u16) -> bool {
    matches!(status, 300..=303 | 305 | 307 | 308)
}






fn analyze_server_software(
    evidence: &WebsiteAuditEvidence,
    affected: &[AffectedProduct],
    assessments: &[(String, String, ProductCveAssessment)],
) -> WebsiteAuditCheck {
    let check_id = "EXT-SOFTWARE-OUTDATED";
    let Some(response) = evidence.http.as_ref() else {
        return result(
            check_id,
            WebsiteAuditStatus::Unavailable,
            "Нет подтверждённого HTTP-ответа; версия серверного ПО не оценивается.",
        );
    };
    if !(200..300).contains(&response.status) {
        return result(
            check_id,
            WebsiteAuditStatus::Unavailable,
            "Версия серверного ПО оценивается только по успешному HEAD-ответу.",
        );
    }
    let Some(server_value) = response.headers.iter().find_map(|header| {
        (header.name == "server" && !header.value.trim().is_empty())
            .then(|| header.value.trim().to_owned())
    }) else {
        return result(
            check_id,
            WebsiteAuditStatus::Unavailable,
            "Сервер не сообщил версию; отсутствие устаревшего ПО не оценивается.",
        );
    };

    let assessment = assess_server_software(Some(&server_value), affected);
    match assessment.status {
        ServerSoftwareStatus::Unavailable => result(
            check_id,
            WebsiteAuditStatus::Unavailable,
            "Версия серверного ПО не сопоставлена с продуктом или в локальном CVE-кэше нет затронутых записей.",
        ),
        ServerSoftwareStatus::NotAffected => result(
            check_id,
            WebsiteAuditStatus::Passed,
            format!(
                "Серверное ПО {} версии {} не входит в затронутые CVE-диапазоны.",
                assessment.product.as_deref().unwrap_or(""),
                assessment.version.as_deref().unwrap_or("")
            ),
        ),
        ServerSoftwareStatus::Affected => {
            let product = assessment.product.clone().unwrap_or_default();
            let version = assessment.version.clone().unwrap_or_default();
            let matched = assessments.iter().find(|(assessment_product, assessment_version, _)| {
                assessment_product == &product && assessment_version == &version
            });
            let counts = matched.and_then(|(_, _, assessment)| {
                if assessment.product_known {
                    let likely = assessment
                        .cves
                        .iter()
                        .filter(|cve| msp_audit_core::cve::exploitation_likely(cve.in_kev, cve.epss))
                        .count();
                    Some((likely, assessment.cves.len()))
                } else {
                    None
                }
            });
            let backport = msp_audit_core::cve::backport_likely(&version, None);
            let backport_note = if backport {
                " (дистрибутивная сборка — возможен backport-патч, подтвердить)"
            } else {
                ""
            };
            match counts {
                Some((likely, total)) if total > 0 && likely == 0 => {

                    result(
                        check_id,
                        WebsiteAuditStatus::Observed,
                        format!(
                            "Серверное ПО {product} версии {version}{backport_note} входит в затронутые диапазоны, но эксплуатация маловероятна (EPSS/KEV); подтвердить установленные патчи."
                        ),
                    )
                }
                Some((likely, total)) if likely > 0 => result(
                    check_id,
                    WebsiteAuditStatus::Finding,
                    format!(
                        "Серверное ПО {product} версии {version}{backport_note} входит в затронутые CVE-диапазоны ({likely} из {total} эксплуатируемых); требуется обновление."
                    ),
                ),
                _ => result(
                    check_id,
                    WebsiteAuditStatus::Finding,
                    format!(
                        "Серверное ПО {product} версии {version}{backport_note} входит в затронутые CVE-диапазоны; требуется обновление."
                    ),
                ),
            }
        }
    }
}


fn analyze_idor(evidence: &WebsiteAuditEvidence) -> WebsiteAuditCheck {
    let probes = evidence
        .access_probes
        .iter()
        .filter(|probe| probe.kind == WebsiteAccessProbeKind::Identifier)
        .collect::<Vec<_>>();
    if probes.is_empty() {
        return result(
            "EXT-IDOR",
            WebsiteAuditStatus::Unavailable,
            "Идентификаторы в авторизованном URL не позволяют сформировать probe-запросы.",
        );
    }
    for probe in &probes {
        let Some(status) = probe.status else {
            return result(
                "EXT-IDOR",
                WebsiteAuditStatus::Unavailable,
                "Probe-запрос с изменённым идентификатором не был подтверждён.",
            );
        };
        if (200..300).contains(&status) {
            return result(
                "EXT-IDOR",
                WebsiteAuditStatus::Finding,
                format!(
                    "Запрос с изменённым идентификатором ({}) завершился успешно: HTTP {status}. Возможен горизонтальный доступ (IDOR/BOLA).",
                    probe.probe_url
                ),
            );
        }
    }
    let first = probes[0];
    result(
        "EXT-IDOR",
        WebsiteAuditStatus::Passed,
        format!(
            "Запрос с изменённым идентификатором ({}) корректно отклонён: HTTP {}.",
            first.probe_url,
            first.status.expect("status resolved for every probe"),
        ),
    )
}


fn analyze_forced_browse(evidence: &WebsiteAuditEvidence) -> WebsiteAuditCheck {
    let probes = evidence
        .access_probes
        .iter()
        .filter(|probe| probe.kind == WebsiteAccessProbeKind::AdminPath)
        .collect::<Vec<_>>();
    if probes.is_empty() {
        return result(
            "EXT-FORCED_BROWSE",
            WebsiteAuditStatus::Unavailable,
            "Административные пути не проверялись: не было подтверждённого HEAD-ответа.",
        );
    }
    for probe in &probes {
        let Some(status) = probe.status else {
            return result(
                "EXT-FORCED_BROWSE",
                WebsiteAuditStatus::Unavailable,
                "Probe-запрос админ-пути не был подтверждён.",
            );
        };
        if (200..300).contains(&status) {
            return result(
                "EXT-FORCED_BROWSE",
                WebsiteAuditStatus::Finding,
                format!(
                    "Обнаружен путь админ-функции (forced browsing): {} доступен без подтверждения привилегий (HTTP {status}).",
                    probe.probe_url
                ),
            );
        }
    }
    let first = probes[0];
    result(
        "EXT-FORCED_BROWSE",
        WebsiteAuditStatus::Passed,
        format!(
            "Запрос админ-пути был корректно отклонён: {} (HTTP {}).",
            first.probe_url,
            first.status.expect("status resolved for every probe"),
        ),
    )
}


fn analyze_function_access(evidence: &WebsiteAuditEvidence) -> WebsiteAuditCheck {
    let probes = evidence
        .access_probes
        .iter()
        .filter(|probe| probe.kind == WebsiteAccessProbeKind::InternalFunction)
        .collect::<Vec<_>>();
    if probes.is_empty() {
        return result(
            "EXT-FN-ACCESS",
            WebsiteAuditStatus::Unavailable,
            "Внутренние функции не проверялись: не было подтверждённого HEAD-ответа.",
        );
    }
    for probe in &probes {
        let Some(status) = probe.status else {
            return result(
                "EXT-FN-ACCESS",
                WebsiteAuditStatus::Unavailable,
                "Probe-запрос внутренней функции не был подтверждён.",
            );
        };
        if (200..300).contains(&status) {
            return result(
                "EXT-FN-ACCESS",
                WebsiteAuditStatus::Finding,
                format!(
                    "Внутренняя функция доступна без проверки прав: {} (HTTP {status}).",
                    probe.probe_url
                ),
            );
        }
    }
    let first = probes[0];
    result(
        "EXT-FN-ACCESS",
        WebsiteAuditStatus::Passed,
        format!(
            "Запрос внутренней функции был корректно отклонён: {} (HTTP {}).",
            first.probe_url,
            first.status.expect("status resolved for every probe"),
        ),
    )
}


fn analyze_alt_hostname(evidence: &WebsiteAuditEvidence) -> WebsiteAuditCheck {
    let ptr = &evidence.ptr;
    if ptr.status != DnsPtrStatus::Resolved || ptr.names.is_empty() {
        return result(
            "EXT-ALT-HOSTNAME",
            WebsiteAuditStatus::Unavailable,
            "PTR-запрос для адреса проверяемой цели не выполнен.",
        );
    }
    let audited_host = evidence.host.trim().to_ascii_lowercase();
    let additional: Vec<&str> = ptr
        .names
        .iter()
        .map(|name| name.as_str())
        .filter(|name| name.trim().to_ascii_lowercase() != audited_host)
        .collect();
    if additional.is_empty() {
        return result(
            "EXT-ALT-HOSTNAME",
            WebsiteAuditStatus::Passed,
            format!(
                "PTR-запрос для адреса проверяемой цели подтвердил адрес: {}.",
                ptr.names[0]
            ),
        );
    }
    result(
        "EXT-ALT-HOSTNAME",
        WebsiteAuditStatus::Finding,
        format!(
            "На том же IP, что и проверяемый URL, определены дополнительные адреса: {}.",
            additional.join(", ")
        ),
    )
}

pub(super) fn result(
    check_id: &'static str,
    status: WebsiteAuditStatus,
    explanation: impl Into<String>,
) -> WebsiteAuditCheck {
    WebsiteAuditCheck {
        check_id,
        status,
        explanation: explanation.into(),
    }
}


const EPSS_FINDING_THRESHOLD: f64 = 0.1;

const MAX_PORTS_IN_EXPLANATION: usize = 64;

fn port_list(ports: &[u16]) -> String {
    ports
        .iter()
        .take(MAX_PORTS_IN_EXPLANATION)
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}





pub(super) fn analyze_ip(
    evidence: &IpAuditEvidence,
    now: i64,
    assessments: &[(u16, ProductCveAssessment)],
) -> Vec<WebsiteAuditCheck> {
    let open_ports: Vec<u16> = evidence.ports.iter().map(|port| port.port).collect();
    let by_port = |port: u16| {
        evidence
            .ports
            .iter()
            .find(|candidate| candidate.port == port)
    };

    let mut checks = Vec::with_capacity(12);

    checks.push(if open_ports.is_empty() {
        result(
            "EXT-PORT-OPEN",
            WebsiteAuditStatus::Passed,
            "Не найдено открытых TCP-портов из диапазона 1–65535.",
        )
    } else {
        result(
            "EXT-PORT-OPEN",
            WebsiteAuditStatus::Finding,
            format!(
                "Открытые TCP-порты ({}): {}.",
                open_ports.len(),
                port_list(&open_ports)
            ),
        )
    });

    checks.push(match by_port(445) {
        Some(_) => result(
            "EXT-PORT-SMB",
            WebsiteAuditStatus::Finding,
            "Порт SMB (445) открыт на проверяемом адресе.",
        ),
        None => result(
            "EXT-PORT-SMB",
            WebsiteAuditStatus::Passed,
            "Порт SMB (445) закрыт или не отвечает.",
        ),
    });

    checks.push(match by_port(3389) {
        Some(_) => result(
            "EXT-PORT-RDP",
            WebsiteAuditStatus::Finding,
            "Порт RDP (3389) открыт на проверяемом адресе.",
        ),
        None => result(
            "EXT-PORT-RDP",
            WebsiteAuditStatus::Passed,
            "Порт RDP (3389) закрыт или не отвечает.",
        ),
    });

    let database_open: Vec<u16> = open_ports
        .iter()
        .copied()
        .filter(|port| DATABASE_PORTS.contains(port))
        .collect();
    checks.push(if database_open.is_empty() {
        result(
            "EXT-PORT-DB",
            WebsiteAuditStatus::Passed,
            "Порты известных СУБД закрыты или не отвечают.",
        )
    } else {
        result(
            "EXT-PORT-DB",
            WebsiteAuditStatus::Finding,
            format!("Открыты порты СУБД: {}.", port_list(&database_open)),
        )
    });

    let management_open: Vec<u16> = open_ports
        .iter()
        .copied()
        .filter(|port| MANAGEMENT_PORTS.contains(port))
        .collect();
    checks.push(if management_open.is_empty() {
        result(
            "EXT-MGMT-OPEN",
            WebsiteAuditStatus::Passed,
            "Управляющие интерфейсы (SSH/Telnet/VNC/WinRM) закрыты или не отвечают.",
        )
    } else {
        result(
            "EXT-MGMT-OPEN",
            WebsiteAuditStatus::Finding,
            format!(
                "Открыты управляющие интерфейсы: {} ({}).",
                port_list(&management_open),
                management_open
                    .iter()
                    .map(|port| classify_port_service(*port))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    });

    checks.push(analyze_ip_software_outdated(evidence, assessments));
    checks.push(analyze_ip_cve_kev(assessments));
    checks.push(analyze_ip_cve_epss(assessments));
    checks.extend(analyze_ip_tls(evidence, now));


    checks.push(if evidence.tarpit_ports.is_empty() {
        if evidence.ports.is_empty() {
            result(
                "EXT-TARPIT-DECOY",
                WebsiteAuditStatus::Unavailable,
                "Открытых портов не наблюдалось; ловушки не анализировались.",
            )
        } else {
            result(
                "EXT-TARPIT-DECOY",
                WebsiteAuditStatus::Passed,
                "Порты-ловушки (Tarpit/Blackhole) не обнаружены.",
            )
        }
    } else {
        let examples: Vec<String> = evidence
            .tarpit_ports
            .iter()
            .take(6)
            .map(|port| {
                format!(
                    "{} (Score {}; {})",
                    port.port,
                    port.tarpit_score,
                    port.tarpit_reasons.join("; ")
                )
            })
            .collect();
        result(
            "EXT-TARPIT-DECOY",
            WebsiteAuditStatus::Finding,
            format!(
                "Скрыто портов-ловушек: {}; примеры: {}. Порты исключены из основного списка и CVE-матчинга.",
                evidence.tarpit_ports.len(),
                examples.join("; ")
            ),
        )
    });


    for port in evidence.ports.iter().filter(|port| port.chain.is_some()) {
        checks.extend(analyze_tls_deep(Some(port.port), port.chain.as_ref()));
    }

    checks
}


fn analyze_ip_software_outdated(
    evidence: &IpAuditEvidence,
    assessments: &[(u16, ProductCveAssessment)],
) -> WebsiteAuditCheck {
    if evidence.ports.is_empty() {
        return result(
            "EXT-SOFTWARE-OUTDATED",
            WebsiteAuditStatus::Unavailable,
            "Открытых портов нет; продукт и версия не наблюдались.",
        );
    }
    let observed: Vec<(u16, &IpPortEvidence)> = evidence
        .ports
        .iter()
        .filter(|port| port.product.is_some() && port.version.is_some())
        .map(|port| (port.port, port))
        .collect();
    if observed.is_empty() {
        return result(
            "EXT-SOFTWARE-OUTDATED",
            WebsiteAuditStatus::Unavailable,
            "Баннеры и Server header не содержат продукт/версию; сопоставление невозможно.",
        );
    }
    let mut vulnerable: Vec<String> = Vec::new();
    let mut unlikely: Vec<String> = Vec::new();
    let mut not_affected: Vec<String> = Vec::new();
    let mut unknown_products: Vec<String> = Vec::new();
    for (port, port_evidence) in &observed {
        let product = port_evidence.product.as_deref().unwrap_or("");
        let version = port_evidence.version.as_deref().unwrap_or("");
        let Some((_, assessment)) = assessments
            .iter()
            .find(|(assessment_port, _)| assessment_port == port)
        else {
            unknown_products.push(format!("{port}: {product} {version}"));
            continue;
        };
        if !assessment.product_known {
            unknown_products.push(format!("{port}: {product} {version}"));
            continue;
        }
        let likely: Vec<&CveMatch> = assessment
            .cves
            .iter()
            .filter(|cve| msp_audit_core::cve::exploitation_likely(cve.in_kev, cve.epss))
            .collect();
        let backport =
            msp_audit_core::cve::backport_likely(version, port_evidence.os_hint.as_deref());
        let backport_note = if backport {
            " (дистрибутивная сборка — возможен backport-патч, подтвердить)"
        } else {
            ""
        };
        if assessment.cves.is_empty() {
            not_affected.push(format!("{port}: {product} {version}"));
        } else if likely.is_empty() {


            unlikely.push(format!(
                "{}: {} {}{} ({} CVE, EPSS/KEV ниже порога)",
                port,
                product,
                version,
                backport_note,
                assessment.cves.len()
            ));
        } else {
            vulnerable.push(format!(
                "{}: {} {}{} ({} CVE, {} эксплуатируемых)",
                port,
                product,
                version,
                backport_note,
                assessment.cves.len(),
                likely.len()
            ));
        }
    }
    if !vulnerable.is_empty() {
        return result(
            "EXT-SOFTWARE-OUTDATED",
            WebsiteAuditStatus::Finding,
            format!(
                "Наблюдённые версии входят в затронутые CVE-диапазоны с вероятной эксплуатацией: {}.",
                vulnerable.join("; ")
            ),
        );
    }
    if !unlikely.is_empty() {
        return result(
            "EXT-SOFTWARE-OUTDATED",
            WebsiteAuditStatus::Observed,
            format!(
                "Версии в затронутых диапазонах, но эксплуатация маловероятна (EPSS/KEV): {}; подтвердить установленные патчи.",
                unlikely.join("; ")
            ),
        );
    }
    if !not_affected.is_empty() {
        return result(
            "EXT-SOFTWARE-OUTDATED",
            WebsiteAuditStatus::Passed,
            format!(
                "Наблюдённые версии не входят в известные затронутые диапазоны: {}.",
                not_affected.join("; ")
            ),
        );
    }
    result(
        "EXT-SOFTWARE-OUTDATED",
        WebsiteAuditStatus::Unavailable,
        format!(
            "Наблюдённые продукты отсутствуют в локальном CVE-кэше: {}.",
            unknown_products.join("; ")
        ),
    )
}


fn analyze_ip_cve_kev(assessments: &[(u16, ProductCveAssessment)]) -> WebsiteAuditCheck {
    let kev: Vec<String> = assessments
        .iter()
        .flat_map(|(port, assessment)| {
            assessment
                .cves
                .iter()
                .filter(|cve| cve.in_kev)
                .map(|cve| {
                    format!(
                        "порт {}: {}{}",
                        port,
                        cve.cve_id,
                        cve.cvss_v3
                            .map(|score| format!(" (CVSS {score:.1})"))
                            .unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    if !kev.is_empty() {
        return result(
            "EXT-CVE-KEV",
            WebsiteAuditStatus::Finding,
            format!(
                "Наблюдённые версии соответствуют CVE из CISA KEV: {}.",
                kev.join("; ")
            ),
        );
    }
    if assessments
        .iter()
        .any(|(_, assessment)| assessment.product_known)
    {
        return result(
            "EXT-CVE-KEV",
            WebsiteAuditStatus::Passed,
            "Совпадений с CISA KEV в локальном кэше нет.",
        );
    }
    result(
        "EXT-CVE-KEV",
        WebsiteAuditStatus::Unavailable,
        "Наблюдённые продукты не сопоставлены с локальным CVE-кэшем; KEV-совпадения неизвестны.",
    )
}


fn analyze_ip_cve_epss(assessments: &[(u16, ProductCveAssessment)]) -> WebsiteAuditCheck {
    let epss: Vec<String> = assessments
        .iter()
        .flat_map(|(port, assessment)| {
            assessment
                .cves
                .iter()
                .filter(|cve| {
                    cve.epss
                        .is_some_and(|score| score >= EPSS_FINDING_THRESHOLD)
                })
                .map(|cve| {
                    format!(
                        "порт {}: {} (EPSS {:.3})",
                        port,
                        cve.cve_id,
                        cve.epss.unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    if !epss.is_empty() {
        return result(
            "EXT-CVE-EPSS",
            WebsiteAuditStatus::Finding,
            format!(
                "Наблюдённые версии соответствуют CVE с EPSS ≥ {:.1}: {}.",
                EPSS_FINDING_THRESHOLD,
                epss.join("; ")
            ),
        );
    }
    if assessments
        .iter()
        .any(|(_, assessment)| assessment.product_known)
    {
        return result(
            "EXT-CVE-EPSS",
            WebsiteAuditStatus::Passed,
            "Совпадений с CVE при EPSS выше порога в локальном кэше нет.",
        );
    }
    result(
        "EXT-CVE-EPSS",
        WebsiteAuditStatus::Unavailable,
        "Наблюдённые продукты не сопоставлены с локальным CVE-кэшем; EPSS-совпадения неизвестны.",
    )
}


fn analyze_ip_tls(evidence: &IpAuditEvidence, now: i64) -> Vec<WebsiteAuditCheck> {
    let tls_ports: Vec<&IpPortEvidence> = evidence
        .ports
        .iter()
        .filter(|port| port.tls.is_some())
        .collect();
    if tls_ports.is_empty() {
        return vec![result(
            "EXT-TLS-WEAK",
            WebsiteAuditStatus::Unavailable,
            "TLS-рукопожатие не удалось провести ни на одном открытом порту; TLS-оценки недоступны.",
        )];
    }

    let expired: Vec<u16> = tls_ports
        .iter()
        .filter(|port| {
            port.tls
                .as_ref()
                .and_then(|tls| tls.certificate.as_ref())
                .is_some_and(|certificate| certificate.not_after < now)
        })
        .map(|port| port.port)
        .collect();
    let expired_check = if !expired.is_empty() {
        result(
            "EXT-TLS-EXPIRED",
            WebsiteAuditStatus::Finding,
            format!(
                "Срок действия сертификата истёк на портах: {}.",
                port_list(&expired)
            ),
        )
    } else {
        result(
            "EXT-TLS-EXPIRED",
            WebsiteAuditStatus::Passed,
            format!(
                "Наблюдённые сертификаты (порты {}) действительны по notAfter.",
                port_list(&tls_ports.iter().map(|port| port.port).collect::<Vec<_>>())
            ),
        )
    };

    let self_signed: Vec<u16> = tls_ports
        .iter()
        .filter(|port| {
            port.tls
                .as_ref()
                .and_then(|tls| tls.certificate.as_ref())
                .and_then(|certificate| certificate.self_signed)
                .unwrap_or(false)
        })
        .map(|port| port.port)
        .collect();
    let self_signed_check = if !self_signed.is_empty() {
        result(
            "EXT-TLS-SELFSIGNED",
            WebsiteAuditStatus::Finding,
            format!(
                "Самоподписанные сертификаты на портах: {}.",
                port_list(&self_signed)
            ),
        )
    } else {
        result(
            "EXT-TLS-SELFSIGNED",
            WebsiteAuditStatus::Passed,
            "Самоподписанные сертификаты среди наблюдённых не обнаружены.",
        )
    };

    let not_yet_valid: Vec<u16> = tls_ports
        .iter()
        .filter(|port| {
            port.tls
                .as_ref()
                .and_then(|tls| tls.certificate.as_ref())
                .is_some_and(|certificate| certificate.not_before > now)
        })
        .map(|port| port.port)
        .collect();
    let not_yet_valid_check = if !not_yet_valid.is_empty() {
        result(
            "EXT-TLS-NBF",
            WebsiteAuditStatus::Finding,
            format!(
                "Сертификаты ещё не в валидном окне (notBefore в будущем) на портах: {}.",
                port_list(&not_yet_valid)
            ),
        )
    } else {
        result(
            "EXT-TLS-NBF",
            WebsiteAuditStatus::Passed,
            "Наблюдённые сертификаты уже действительны по notBefore.",
        )
    };

    let weak: Vec<u16> = tls_ports
        .iter()
        .filter(|port| {
            port.tls
                .as_ref()
                .and_then(|tls| tls.version.as_deref())
                .is_some_and(|version| {
                    version.starts_with("SSL")
                        || version.starts_with("TLS 1.0")
                        || version.starts_with("TLS 1.1")
                })
        })
        .map(|port| port.port)
        .collect();
    let weak_check = if !weak.is_empty() {
        result(
            "EXT-TLS-WEAK",
            WebsiteAuditStatus::Finding,
            format!("Согласован устаревший TLS на портах: {}.", port_list(&weak)),
        )
    } else {
        result(
            "EXT-TLS-WEAK",
            WebsiteAuditStatus::Passed,
            "Устаревшие версии TLS среди наблюдённых согласований не найдены.",
        )
    };

    vec![
        expired_check,
        self_signed_check,
        not_yet_valid_check,
        weak_check,
    ]
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::str::FromStr;

    use msp_audit_core::db::{CveMatch, ProductCveAssessment};
    use msp_audit_core::network::{
        DnsAddressStatus, DnsPtrEvidence, DnsPtrStatus, DnsTxtEvidence, DnsTxtStatus,
        HttpResponseEvidence, IpAuditEvidence, IpPortEvidence, ObservedHttpHeader,
        TlsCertificateEvidence, TlsEvidence, WebsiteAccessProbeEvidence, WebsiteAccessProbeKind,
        WebsiteAuditEvidence,
    };

    use super::{analyze, analyze_hsts_preload, analyze_ip, analyze_tls_deep, WebsiteAuditStatus};

    fn evidence() -> WebsiteAuditEvidence {
        WebsiteAuditEvidence {
            target_url: "https://example.org/".to_owned(),
            host: "example.org".to_owned(),
            address_status: DnsAddressStatus::Unavailable,
            resolved_addresses: Vec::new(),
            pinned_address: None,
            root_txt: DnsTxtEvidence {
                query_name: "example.org".to_owned(),
                status: DnsTxtStatus::Unavailable,
                records: Vec::new(),
            },
            dmarc_txt: DnsTxtEvidence {
                query_name: "_dmarc.example.org".to_owned(),
                status: DnsTxtStatus::Unavailable,
                records: Vec::new(),
            },
            ptr: DnsPtrEvidence {
                query_name: "93.184.216.34.in-addr.arpa.".to_owned(),
                status: DnsPtrStatus::Unavailable,
                names: Vec::new(),
            },
            http: None,
            tls: None,
            tls_deep: None,
            notice: None,
            access_probes: Vec::new(),
        }
    }

    fn status(checks: &[super::WebsiteAuditCheck], id: &str) -> WebsiteAuditStatus {
        checks
            .iter()
            .find(|check| check.check_id == id)
            .expect("check exists")
            .status
    }

    #[test]
    fn missing_live_evidence_is_unavailable_not_a_finding() {
        let checks = analyze(&evidence(), 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-HDR-HSTS"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-DNS-SPF"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-DNS-DMARC"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-TLS-EXPIRED"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-TLS-WEAK"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn absent_headers_are_findings_only_for_successful_head_response() {
        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![ObservedHttpHeader {
                name: "strict-transport-security".to_owned(),
                value: "max-age=31536000".to_owned(),
                truncated: false,
            }],
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-HDR-HSTS"), WebsiteAuditStatus::Passed);
        assert_eq!(status(&checks, "EXT-HDR-CSP"), WebsiteAuditStatus::Finding);
        assert_eq!(status(&checks, "EXT-HDR-XFO"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn disabled_hsts_and_unsupported_xfo_values_do_not_pass() {
        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![
                ObservedHttpHeader {
                    name: "strict-transport-security".to_owned(),
                    value: "max-age=0".to_owned(),
                    truncated: false,
                },
                ObservedHttpHeader {
                    name: "x-frame-options".to_owned(),
                    value: "ALLOW-FROM https://example.org".to_owned(),
                    truncated: false,
                },
            ],
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-HDR-HSTS"), WebsiteAuditStatus::Finding);
        assert_eq!(status(&checks, "EXT-HDR-XFO"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn redirects_are_observed_but_missing_headers_are_not_site_findings() {
        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 302,
            headers: Vec::new(),
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-HDR-HSTS"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-HDR-CSP"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-HTTP-STATUS"),
            WebsiteAuditStatus::Observed
        );
    }

    #[test]
    fn truncated_csp_does_not_create_a_frame_protection_finding() {
        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![ObservedHttpHeader {
                name: "content-security-policy".to_owned(),
                value: "default-src 'self'".to_owned(),
                truncated: true,
            }],
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-HDR-XFO"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn successful_dns_answers_are_analyzed_without_guessing_dkim_selectors() {
        let mut data = evidence();
        data.root_txt = DnsTxtEvidence {
            query_name: "example.org".to_owned(),
            status: DnsTxtStatus::Records,
            records: vec!["v=spf1 +all".to_owned()],
        };
        data.dmarc_txt = DnsTxtEvidence {
            query_name: "_dmarc.example.org".to_owned(),
            status: DnsTxtStatus::Records,
            records: vec!["v=DMARC1; p=none".to_owned()],
        };
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-DNS-SPF"), WebsiteAuditStatus::Finding);
        assert_eq!(
            status(&checks, "EXT-DNS-DMARC"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(
            status(&checks, "EXT-DNS-DKIM"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn observed_certificate_metadata_drives_tls_checks() {
        let mut data = evidence();
        data.tls = Some(TlsEvidence {
            version: Some("TLS 1.1".to_owned()),
            certificate: Some(TlsCertificateEvidence {
                subject: "CN=example.org".to_owned(),
                issuer: "CN=example.org".to_owned(),
                not_before: 10,
                not_after: 50,
                sha256_fingerprint: "00".to_owned(),
                self_signed: Some(true),
            }),
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-TLS-EXPIRED"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(
            status(&checks, "EXT-TLS-SELFSIGNED"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(status(&checks, "EXT-TLS-WEAK"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn deep_headers_pass_only_with_restrictive_observed_values() {
        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![
                ObservedHttpHeader {
                    name: "referrer-policy".to_owned(),
                    value: "strict-origin-when-cross-origin".to_owned(),
                    truncated: false,
                },
                ObservedHttpHeader {
                    name: "cross-origin-opener-policy".to_owned(),
                    value: "same-origin".to_owned(),
                    truncated: false,
                },
            ],
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-HDR-REFERER"),
            WebsiteAuditStatus::Passed
        );
        assert_eq!(status(&checks, "EXT-HDR-COOP"), WebsiteAuditStatus::Passed);
    }

    #[test]
    fn http_head_evidence_is_analyzed_for_deep_headers() {
        let mut data = evidence();
        data.target_url = "http://example.org/".to_owned();
        data.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![ObservedHttpHeader {
                name: "content-security-policy".to_owned(),
                value: "default-src 'self'".to_owned(),
                truncated: false,
            }],
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-HDR-CSP"), WebsiteAuditStatus::Passed);
        assert_eq!(
            status(&checks, "EXT-HDR-HSTS"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn missing_deep_headers_are_findings_only_for_confirmed_head_response() {
        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 200,
            headers: Vec::new(),
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-HDR-REFERER"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(status(&checks, "EXT-HDR-COOP"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn permissions_policy_passes_only_with_restrictive_observed_value() {
        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![ObservedHttpHeader {
                name: "permissions-policy".to_owned(),
                value: "camera=(); microphone=(); geolocation=();".to_owned(),
                truncated: false,
            }],
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-HDR-PERM"), WebsiteAuditStatus::Passed);

        let mut missing = evidence();
        missing.http = Some(HttpResponseEvidence {
            status: 200,
            headers: Vec::new(),
        });
        let checks = analyze(&missing, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-HDR-PERM"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn certificate_not_before_in_future_is_a_finding() {
        let mut data = evidence();
        data.tls = Some(TlsEvidence {
            version: Some("TLS 1.3".to_owned()),
            certificate: Some(TlsCertificateEvidence {
                subject: "CN=example.org".to_owned(),
                issuer: "CN=example.org".to_owned(),
                not_before: 200,
                not_after: 500,
                sha256_fingerprint: "00".to_owned(),
                self_signed: Some(false),
            }),
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-TLS-NBF"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn server_header_without_successful_head_or_version_is_unavailable() {
        let checks = analyze(&evidence(), 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Unavailable
        );

        let mut data = evidence();
        data.http = Some(HttpResponseEvidence {
            status: 500,
            headers: vec![ObservedHttpHeader {
                name: "server".to_owned(),
                value: "nginx/1.18.0".to_owned(),
                truncated: false,
            }],
        });
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn server_header_assessment_uses_local_affected_records() {
        let affected = vec![msp_audit_core::cve::AffectedProduct {
            vendor: "nginx".to_owned(),
            product: "nginx".to_owned(),
            cpe_uri: "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*".to_owned(),
            versions: msp_audit_core::cve::VersionBounds {
                start_including: Some("1.0.0".to_owned()),
                start_excluding: None,
                end_including: None,
                end_excluding: Some("1.20.0".to_owned()),
            },
        }];

        let mut vulnerable = evidence();
        vulnerable.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![ObservedHttpHeader {
                name: "server".to_owned(),
                value: "nginx/1.18.0".to_owned(),
                truncated: false,
            }],
        });
        let checks = analyze(&vulnerable, 100, &affected, &[], None);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Finding
        );

        let mut patched = evidence();
        patched.http = Some(HttpResponseEvidence {
            status: 200,
            headers: vec![ObservedHttpHeader {
                name: "server".to_owned(),
                value: "nginx/1.20.0".to_owned(),
                truncated: false,
            }],
        });
        let checks = analyze(&patched, 100, &affected, &[], None);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Passed
        );
    }

    #[test]
    fn idor_probe_to_mutated_identifier_succeeds_is_a_finding() {
        let mut data = evidence();
        data.access_probes = vec![WebsiteAccessProbeEvidence {
            kind: WebsiteAccessProbeKind::Identifier,
            probe_url: "https://api.example.com/api/users/124".to_owned(),
            status: Some(200),
        }];
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-IDOR"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn idor_probe_denial_is_pass() {
        let mut data = evidence();
        data.access_probes = vec![WebsiteAccessProbeEvidence {
            kind: WebsiteAccessProbeKind::Identifier,
            probe_url: "https://api.example.com/api/users/124".to_owned(),
            status: Some(403),
        }];
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-IDOR"), WebsiteAuditStatus::Passed);
    }

    #[test]
    fn idor_without_identifier_probes_is_unavailable() {
        let checks = analyze(&evidence(), 100, &[], &[], None);
        assert_eq!(status(&checks, "EXT-IDOR"), WebsiteAuditStatus::Unavailable);
    }

    #[test]
    fn forced_browse_probe_success_is_a_finding() {
        let mut data = evidence();
        data.access_probes = vec![WebsiteAccessProbeEvidence {
            kind: WebsiteAccessProbeKind::AdminPath,
            probe_url: "https://api.example.com/admin".to_owned(),
            status: Some(200),
        }];
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-FORCED_BROWSE"),
            WebsiteAuditStatus::Finding
        );
    }

    #[test]
    fn internal_function_probe_success_is_a_finding() {
        let mut data = evidence();
        data.access_probes = vec![WebsiteAccessProbeEvidence {
            kind: WebsiteAccessProbeKind::InternalFunction,
            probe_url: "https://api.example.com/api/_internal".to_owned(),
            status: Some(200),
        }];
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-FN-ACCESS"),
            WebsiteAuditStatus::Finding
        );
    }

    #[test]
    fn alt_hostname_probe_with_other_addresses_on_ip_is_a_finding() {
        let mut data = evidence();
        data.ptr = DnsPtrEvidence {
            query_name: "5.35.208.12.in-addr.arpa.".to_owned(),
            status: DnsPtrStatus::Resolved,
            names: vec![
                "shared-hosting.example".to_owned(),
                "audited.example".to_owned(),
            ],
        };
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-ALT-HOSTNAME"),
            WebsiteAuditStatus::Finding
        );
    }

    #[test]
    fn alt_hostname_probe_with_only_audited_host_is_pass() {
        let mut data = evidence();
        data.ptr = DnsPtrEvidence {
            query_name: "93.184.216.34.in-addr.arpa.".to_owned(),
            status: DnsPtrStatus::Resolved,
            names: vec!["example.org".to_owned()],
        };
        let checks = analyze(&data, 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-ALT-HOSTNAME"),
            WebsiteAuditStatus::Passed
        );
    }

    #[test]
    fn alt_hostname_without_ptr_result_is_unavailable() {
        let checks = analyze(&evidence(), 100, &[], &[], None);
        assert_eq!(
            status(&checks, "EXT-ALT-HOSTNAME"),
            WebsiteAuditStatus::Unavailable
        );
    }

    fn ip_port(port: u16, service: &str) -> IpPortEvidence {
        IpPortEvidence {
            port,
            open: true,
            service: service.to_owned(),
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
    fn ip_audit_without_open_ports_passes_and_marks_tls_unavailable() {
        let evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: Vec::new(),
        };
        let checks = analyze_ip(&evidence, 100, &[]);
        assert_eq!(status(&checks, "EXT-PORT-OPEN"), WebsiteAuditStatus::Passed);
        assert_eq!(status(&checks, "EXT-PORT-SMB"), WebsiteAuditStatus::Passed);
        assert_eq!(status(&checks, "EXT-PORT-RDP"), WebsiteAuditStatus::Passed);
        assert_eq!(status(&checks, "EXT-PORT-DB"), WebsiteAuditStatus::Passed);
        assert_eq!(status(&checks, "EXT-MGMT-OPEN"), WebsiteAuditStatus::Passed);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-CVE-KEV"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-TLS-WEAK"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn ip_audit_flags_rdp_smb_management_and_database_ports() {
        let evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: vec![
                ip_port(22, "ssh"),
                ip_port(445, "smb"),
                ip_port(3389, "rdp"),
                ip_port(3306, "mysql"),
            ],
        };
        let checks = analyze_ip(&evidence, 100, &[]);
        assert_eq!(
            status(&checks, "EXT-PORT-OPEN"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(status(&checks, "EXT-PORT-SMB"), WebsiteAuditStatus::Finding);
        assert_eq!(status(&checks, "EXT-PORT-RDP"), WebsiteAuditStatus::Finding);
        assert_eq!(status(&checks, "EXT-PORT-DB"), WebsiteAuditStatus::Finding);
        assert_eq!(
            status(&checks, "EXT-MGMT-OPEN"),
            WebsiteAuditStatus::Finding
        );
    }

    #[test]
    fn ip_audit_matches_local_cve_cache_for_observed_version() {
        let mut ssh = ip_port(22, "ssh");
        ssh.vendor = Some("openbsd".to_owned());
        ssh.product = Some("openssh".to_owned());
        ssh.version = Some("9.6p1".to_owned());
        let evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: vec![ssh],
        };
        let assessment = ProductCveAssessment {
            product_known: true,
            cves: vec![CveMatch {
                cve_id: "CVE-2025-12345".to_owned(),
                cvss_v3: Some(8.1),
                epss: Some(0.4),
                in_kev: true,
            }],
        };
        let checks = analyze_ip(&evidence, 100, &[(22, assessment)]);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(status(&checks, "EXT-CVE-KEV"), WebsiteAuditStatus::Finding);
        assert_eq!(status(&checks, "EXT-CVE-EPSS"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn ip_audit_unmatched_product_stays_unavailable_not_finding() {
        let mut http = ip_port(8080, "http");
        http.product = Some("unicorn-httpd".to_owned());
        http.version = Some("1.0.0".to_owned());
        let evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: vec![http],
        };
        let checks = analyze_ip(&evidence, 100, &[]);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-CVE-KEV"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-CVE-EPSS"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn ip_audit_low_epss_cves_downgrade_to_observed() {
        let mut ssh = ip_port(22, "ssh");
        ssh.vendor = Some("openbsd".to_owned());
        ssh.product = Some("openssh".to_owned());
        ssh.version = Some("9.6p1".to_owned());
        let evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: vec![ssh],
        };
        let assessment = ProductCveAssessment {
            product_known: true,
            cves: vec![CveMatch {
                cve_id: "CVE-2025-00001".to_owned(),
                cvss_v3: Some(9.8),
                epss: Some(0.001),
                in_kev: false,
            }],
        };
        let checks = analyze_ip(&evidence, 100, &[(22, assessment)]);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Observed
        );
        assert_eq!(status(&checks, "EXT-CVE-KEV"), WebsiteAuditStatus::Passed);
        assert_eq!(status(&checks, "EXT-CVE-EPSS"), WebsiteAuditStatus::Passed);
    }

    #[test]
    fn ip_audit_high_epss_cves_stay_finding() {
        let mut ssh = ip_port(22, "ssh");
        ssh.vendor = Some("openbsd".to_owned());
        ssh.product = Some("openssh".to_owned());
        ssh.version = Some("9.6p1".to_owned());
        let evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: vec![ssh],
        };
        let assessment = ProductCveAssessment {
            product_known: true,
            cves: vec![CveMatch {
                cve_id: "CVE-2025-00002".to_owned(),
                cvss_v3: Some(9.8),
                epss: Some(0.4),
                in_kev: false,
            }],
        };
        let checks = analyze_ip(&evidence, 100, &[(22, assessment)]);
        assert_eq!(
            status(&checks, "EXT-SOFTWARE-OUTDATED"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(status(&checks, "EXT-CVE-EPSS"), WebsiteAuditStatus::Finding);
    }

    #[test]
    fn deep_tls_evidence_produces_four_checks() {
        use msp_audit_core::tls_deep::{CrlStatus, DeepTlsEvidence, TlsChainEntry};

        let deep = DeepTlsEvidence {
            version: Some("TLS1.3".to_owned()),
            cipher: Some("TLS13_AES_128_GCM_SHA256".to_owned()),
            chain: vec![TlsChainEntry {
                subject: "CN=example.org".to_owned(),
                issuer: "CN=R11".to_owned(),
                not_before: 0,
                not_after: 500,
                sha256_fingerprint: "AA".to_owned(),
                self_signed: false,
                serial_hex: "1A".to_owned(),
            }],
            trust_error: None,
            legacy_tls10: true,
            legacy_tls11: false,
            legacy_rc4: false,
            legacy_tdes: true,
            crl_status: CrlStatus::NotRevoked,
            sct_present: Some(true),
        };
        let checks = analyze_tls_deep(Some(443), Some(&deep));
        assert_eq!(checks.len(), 4);
        assert_eq!(
            status(&checks, "EXT-TLS-CHAIN"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(
            status(&checks, "EXT-TLS-LEGACY"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(
            status(&checks, "EXT-TLS-REVOKED"),
            WebsiteAuditStatus::Passed
        );
        assert_eq!(status(&checks, "EXT-TLS-CT"), WebsiteAuditStatus::Passed);
        assert!(checks
            .iter()
            .find(|check| check.check_id == "EXT-TLS-LEGACY")
            .expect("check")
            .explanation
            .contains("TLS 1.0"));

        let mut broken = deep.clone();
        broken.chain.push(TlsChainEntry {
            subject: "CN=Other Root".to_owned(),
            issuer: "CN=Other Root".to_owned(),
            not_before: 0,
            not_after: 500,
            sha256_fingerprint: "BB".to_owned(),
            self_signed: true,
            serial_hex: "2B".to_owned(),
        });
        let checks = analyze_tls_deep(None, Some(&broken));
        assert_eq!(
            status(&checks, "EXT-TLS-CHAIN"),
            WebsiteAuditStatus::Finding
        );
    }

    #[test]
    fn hsts_preload_check_has_three_outcomes() {
        let passed = analyze_hsts_preload(true, Some(true));
        let finding = analyze_hsts_preload(true, Some(false));
        let unavailable = analyze_hsts_preload(true, None);
        assert_eq!(
            status(&[passed], "EXT-HSTS-PRELOAD"),
            WebsiteAuditStatus::Passed
        );
        assert_eq!(
            status(&[finding], "EXT-HSTS-PRELOAD"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(
            status(&[unavailable], "EXT-HSTS-PRELOAD"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn ip_audit_tls_certificate_and_version_checks() {
        let mut https = ip_port(443, "https");
        https.tls = Some(TlsEvidence {
            version: Some("TLS 1.2".to_owned()),
            certificate: Some(TlsCertificateEvidence {
                subject: "CN=example".to_owned(),
                issuer: "CN=Example CA".to_owned(),
                not_before: 50,
                not_after: 500,
                sha256_fingerprint: "AA".to_owned(),
                self_signed: Some(false),
            }),
        });
        let evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: vec![https],
        };
        let checks = analyze_ip(&evidence, 100, &[]);
        assert_eq!(
            status(&checks, "EXT-TLS-EXPIRED"),
            WebsiteAuditStatus::Passed
        );
        assert_eq!(
            status(&checks, "EXT-TLS-SELFSIGNED"),
            WebsiteAuditStatus::Passed
        );
        assert_eq!(status(&checks, "EXT-TLS-NBF"), WebsiteAuditStatus::Passed);
        assert_eq!(status(&checks, "EXT-TLS-WEAK"), WebsiteAuditStatus::Passed);

        let mut expired = ip_port(443, "https");
        expired.tls = Some(TlsEvidence {
            version: Some("TLS 1.1".to_owned()),
            certificate: Some(TlsCertificateEvidence {
                subject: "CN=example".to_owned(),
                issuer: "CN=example".to_owned(),
                not_before: 0,
                not_after: 50,
                sha256_fingerprint: "AA".to_owned(),
                self_signed: Some(true),
            }),
        });
        let expired_evidence = IpAuditEvidence {
            tarpit_ports: Vec::new(),
            address: IpAddr::from_str("203.0.113.10").expect("IPv4"),
            ports: vec![expired],
        };
        let checks = analyze_ip(&expired_evidence, 100, &[]);
        assert_eq!(
            status(&checks, "EXT-TLS-EXPIRED"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(
            status(&checks, "EXT-TLS-SELFSIGNED"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(status(&checks, "EXT-TLS-WEAK"), WebsiteAuditStatus::Finding);
    }
}
