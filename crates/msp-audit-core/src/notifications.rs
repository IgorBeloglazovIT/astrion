





use serde_json::{json, Value};

use crate::findings::Finding;


pub const TICKET_SOURCE: &str = "astrion";





pub fn ticket_webhook_payload(findings: &[Finding]) -> Value {
    json!({
        "source": TICKET_SOURCE,
        "findings": findings.iter().map(|finding| json!({
            "check_id": finding.check_id,
            "title": finding.title,
            "status": finding.status.as_str(),
            "risk_score": finding.risk_score,
            "cve_ids": finding.cve_ids,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::ticket_webhook_payload;
    use crate::findings::{Finding, FindingStatus};

    fn finding(check_id: &str, cve_ids: Vec<String>) -> Finding {
        Finding {
            id: "finding-1".to_owned(),
            client_id: "client-1".to_owned(),
            project_id: "project-1".to_owned(),
            asset_id: "asset-1".to_owned(),
            service_id: None,
            check_id: check_id.to_owned(),
            dedup_key: "dedup".to_owned(),
            discriminator: "scope-1".to_owned(),
            title: "Заголовок".to_owned(),
            description: "Описание".to_owned(),
            remediation: "Рекомендация".to_owned(),
            base_severity: 5.0,
            risk_score: 6.0,
            confidence: 0.8,
            status: FindingStatus::Open,
            evidence: serde_json::Value::Null,
            cve_ids,
            first_seen: 1,
            last_seen: 2,
            due_at: None,
            last_scan_id: None,
            consecutive_clean_scans: 0,
        }
    }

    #[test]
    fn ticket_payload_contains_only_safe_operational_fields() {
        let payload =
            ticket_webhook_payload(&[finding("EXT-HDR-HSTS", vec!["CVE-2025-12345".to_owned()])]);
        assert_eq!(payload["source"], "astrion");
        let entries = payload["findings"].as_array().expect("findings array");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["check_id"], "EXT-HDR-HSTS");
        assert_eq!(entries[0]["status"], "open");
        assert_eq!(entries[0]["risk_score"], 6.0);
        assert_eq!(entries[0]["cve_ids"][0], "CVE-2025-12345");
        assert!(entries[0].get("evidence").is_none());
    }

    #[test]
    fn ticket_payload_allows_empty_findings() {
        let payload = ticket_webhook_payload(&[]);
        assert_eq!(payload["source"], "astrion");
        assert!(payload["findings"]
            .as_array()
            .expect("findings array")
            .is_empty());
    }
}
