

use msp_audit_core::web_probe::WebProbeEvidence;

use crate::website_audit_analysis::{result, WebsiteAuditCheck, WebsiteAuditStatus};


pub(super) fn analyze_web_probe(evidence: &WebProbeEvidence) -> Vec<WebsiteAuditCheck> {
    let mut checks = Vec::with_capacity(4);


    let exposed_hits: Vec<String> = evidence
        .exposed
        .iter()
        .filter_map(|file| {
            file.signature
                .as_ref()
                .map(|signature| format!("{} ({})", file.path, signature))
        })
        .collect();
    checks.push(if !exposed_hits.is_empty() {
        result(
            "EXT-WEB-EXPOSED-FILES",
            WebsiteAuditStatus::Finding,
            format!(
                "Открыты служебные/backup-файлы: {}.",
                exposed_hits.join(", ")
            ),
        )
    } else if evidence.exposed.is_empty() {
        result(
            "EXT-WEB-EXPOSED-FILES",
            WebsiteAuditStatus::Unavailable,
            "Exposed-пути не проверялись: отсутствует подтверждённый доступ.",
        )
    } else {
        result(
            "EXT-WEB-EXPOSED-FILES",
            WebsiteAuditStatus::Passed,
            "Открытых .git/.env/backup и служебных файлов не найдено.",
        )
    });


    let sqli_hits: Vec<String> = evidence
        .sqli
        .iter()
        .filter_map(|probe| {
            probe
                .indicator
                .as_ref()
                .map(|indicator| format!("{} ({})", probe.param, indicator))
        })
        .collect();
    checks.push(if !sqli_hits.is_empty() {
        result(
            "EXT-WEB-SQLI",
            WebsiteAuditStatus::Finding,
            format!(
                "Параметры отвечают сигнатурами ошибок БД после нагрузки `' (detection-only): {}.",
                sqli_hits.join(", ")
            ),
        )
    } else if evidence.sqli.is_empty() {
        result(
            "EXT-WEB-SQLI",
            WebsiteAuditStatus::Unavailable,
            "Query-параметры в URL отсутствуют; SQLi-детект не выполнялся.",
        )
    } else {
        result(
            "EXT-WEB-SQLI",
            WebsiteAuditStatus::Passed,
            "Сигнатур ошибок БД в ответах на нагрузку `' не найдено.",
        )
    });


    let xss_hits: Vec<String> = evidence
        .xss
        .iter()
        .filter_map(|probe| {
            probe
                .indicator
                .as_ref()
                .map(|indicator| format!("{} ({})", probe.param, indicator))
        })
        .collect();
    checks.push(if !xss_hits.is_empty() {
        result(
            "EXT-WEB-XSS-REFLECT",
            WebsiteAuditStatus::Finding,
            format!("Параметры отражаются в ответе: {}.", xss_hits.join(", ")),
        )
    } else if evidence.xss.is_empty() {
        result(
            "EXT-WEB-XSS-REFLECT",
            WebsiteAuditStatus::Unavailable,
            "Query-параметры в URL отсутствуют; XSS-детект не выполнялся.",
        )
    } else {
        result(
            "EXT-WEB-XSS-REFLECT",
            WebsiteAuditStatus::Passed,
            "Отражения тестового маркера в ответах не найдено.",
        )
    });


    let cred_hits: Vec<String> = evidence
        .default_creds
        .iter()
        .map(|hit| {
            format!(
                "{} · {}:{} (через {})",
                hit.panel_url, hit.username, hit.password, hit.via
            )
        })
        .collect();
    checks.push(if !cred_hits.is_empty() {
        result(
            "EXT-WEB-DEFAULT-CREDS",
            WebsiteAuditStatus::Finding,
            format!(
                "Подозрение входа с дефолтными учётными данными: {}.",
                cred_hits.join("; ")
            ),
        )
    } else if evidence.logins.is_empty() {
        result(
            "EXT-WEB-DEFAULT-CREDS",
            WebsiteAuditStatus::Unavailable,
            "Панели входа не обнаружены (или доступ закрыт); проверка кредов не выполнялась.",
        )
    } else {
        result(
            "EXT-WEB-DEFAULT-CREDS",
            WebsiteAuditStatus::Passed,
            format!(
                "Найдено панелей входа: {}; ни одна стандартная пара не сработала.",
                evidence.logins.len()
            ),
        )
    });

    checks
}

#[cfg(test)]
mod tests {
    use msp_audit_core::web_probe::{
        DefaultCredHit, ExposedFileEvidence, LoginTargetEvidence, ParamProbeEvidence,
        WebProbeEvidence,
    };

    use super::analyze_web_probe;
    use crate::website_audit_analysis::{WebsiteAuditCheck, WebsiteAuditStatus};

    fn status(checks: &[WebsiteAuditCheck], id: &str) -> WebsiteAuditStatus {
        checks
            .iter()
            .find(|check| check.check_id == id)
            .map(|check| check.status)
            .expect("check present")
    }

    fn empty_evidence() -> WebProbeEvidence {
        WebProbeEvidence {
            target_url: "https://example.org/".to_owned(),
            host: "example.org".to_owned(),
            exposed: Vec::new(),
            sqli: Vec::new(),
            xss: Vec::new(),
            logins: Vec::new(),
            default_creds: Vec::new(),
        }
    }

    #[test]
    fn web_probe_without_probes_is_unavailable() {
        let checks = analyze_web_probe(&empty_evidence());
        assert_eq!(
            status(&checks, "EXT-WEB-EXPOSED-FILES"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-WEB-SQLI"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-WEB-XSS-REFLECT"),
            WebsiteAuditStatus::Unavailable
        );
        assert_eq!(
            status(&checks, "EXT-WEB-DEFAULT-CREDS"),
            WebsiteAuditStatus::Unavailable
        );
    }

    #[test]
    fn exposed_files_and_sqli_indicators_are_findings() {
        let mut evidence = empty_evidence();
        evidence.exposed = vec![ExposedFileEvidence {
            path: "/.git/HEAD".to_owned(),
            status: Some(200),
            signature: Some("ref: refs/".to_owned()),
        }];
        evidence.sqli = vec![ParamProbeEvidence {
            probe_url: "https://example.org/item?id=1'".to_owned(),
            param: "id".to_owned(),
            status: Some(200),
            indicator: Some("sql syntax".to_owned()),
        }];
        evidence.xss = vec![ParamProbeEvidence {
            probe_url: "https://example.org/item?q=marker".to_owned(),
            param: "q".to_owned(),
            status: Some(200),
            indicator: Some("значение отражается в ответе без экранирования".to_owned()),
        }];
        let checks = analyze_web_probe(&evidence);
        assert_eq!(
            status(&checks, "EXT-WEB-EXPOSED-FILES"),
            WebsiteAuditStatus::Finding
        );
        assert_eq!(status(&checks, "EXT-WEB-SQLI"), WebsiteAuditStatus::Finding);
        assert_eq!(
            status(&checks, "EXT-WEB-XSS-REFLECT"),
            WebsiteAuditStatus::Finding
        );
    }

    #[test]
    fn clean_probes_are_passes_and_default_creds_finding() {
        let mut evidence = empty_evidence();
        evidence.exposed = vec![ExposedFileEvidence {
            path: "/.git/HEAD".to_owned(),
            status: Some(404),
            signature: None,
        }];
        evidence.sqli = vec![ParamProbeEvidence {
            probe_url: "https://example.org/item?id=1'".to_owned(),
            param: "id".to_owned(),
            status: Some(200),
            indicator: None,
        }];
        evidence.logins = vec![LoginTargetEvidence {
            page_url: "https://example.org/admin".to_owned(),
            action: "https://example.org/admin/login".to_owned(),
            method: "POST".to_owned(),
            username_field: "user".to_owned(),
            password_field: "pass".to_owned(),
        }];
        evidence.default_creds = vec![DefaultCredHit {
            panel_url: "https://example.org/admin".to_owned(),
            username: "admin".to_owned(),
            password: "admin".to_owned(),
            via: "form",
        }];
        let checks = analyze_web_probe(&evidence);
        assert_eq!(
            status(&checks, "EXT-WEB-EXPOSED-FILES"),
            WebsiteAuditStatus::Passed
        );
        assert_eq!(status(&checks, "EXT-WEB-SQLI"), WebsiteAuditStatus::Passed);
        assert_eq!(
            status(&checks, "EXT-WEB-DEFAULT-CREDS"),
            WebsiteAuditStatus::Finding
        );
        assert!(checks
            .iter()
            .find(|check| check.check_id == "EXT-WEB-DEFAULT-CREDS")
            .expect("check")
            .explanation
            .contains("admin:admin"));
    }
}
