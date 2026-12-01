





use serde::Deserialize;

use crate::db::Database;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomComponent {

    pub name: String,

    pub version: Option<String>,

    pub cpe: Option<String>,

    pub purl: Option<String>,
}


#[derive(Debug, Clone, PartialEq)]
pub struct SbomMatch {

    pub component: String,

    pub vendor: Option<String>,

    pub product: String,

    pub cve_id: String,

    pub cvss_v3: Option<f64>,

    pub in_kev: bool,

    pub epss: Option<f64>,

    pub likely: bool,
}


#[derive(Debug, Deserialize)]
struct CycloneDxDocument {
    #[serde(default)]
    components: Vec<CycloneDxComponent>,
    #[serde(default)]
    metadata: Option<CycloneDxMetadata>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxMetadata {
    #[serde(default)]
    component: Option<CycloneDxComponent>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxComponent {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    cpe: Option<String>,
    #[serde(default)]
    purl: Option<String>,
}




pub fn parse_cyclonedx(bytes: &[u8]) -> Result<Vec<SbomComponent>, crate::error::CoreError> {
    if bytes.is_empty() {
        return Err(crate::error::CoreError::Validation(
            "SBOM файл пуст".to_owned(),
        ));
    }
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(crate::error::CoreError::Validation(
            "SBOM файл превышает лимит 64 МиБ".to_owned(),
        ));
    }
    let document: CycloneDxDocument = serde_json::from_slice(bytes).map_err(|error| {
        crate::error::CoreError::Validation(format!("Некорректный CycloneDX JSON: {error}"))
    })?;
    let mut components = Vec::new();
    for component in document.components {
        let name = component.name.trim().to_owned();
        if name.is_empty() {
            continue;
        }
        components.push(SbomComponent {
            name,
            version: component
                .version
                .filter(|version| !version.trim().is_empty()),
            cpe: component.cpe.filter(|cpe| !cpe.trim().is_empty()),
            purl: component.purl.filter(|purl| !purl.trim().is_empty()),
        });
    }
    if let Some(component) = document.metadata.and_then(|metadata| metadata.component) {
        let name = component.name.trim().to_owned();
        if !name.is_empty() {
            components.insert(
                0,
                SbomComponent {
                    name,
                    version: component
                        .version
                        .filter(|version| !version.trim().is_empty()),
                    cpe: component.cpe.filter(|cpe| !cpe.trim().is_empty()),
                    purl: component.purl.filter(|purl| !purl.trim().is_empty()),
                },
            );
        }
    }
    Ok(components)
}


pub fn match_sbom(
    database: &Database,
    components: &[SbomComponent],
) -> Result<Vec<SbomMatch>, crate::error::CoreError> {
    let mut matches = Vec::new();
    for component in components {
        let (vendor, product) = component_identity(component);
        let assessment = database.match_cves_for_product(
            vendor.as_deref(),
            &product,
            component.version.as_deref(),
        )?;
        if !assessment.product_known {
            continue;
        }
        let component_label = format!(
            "{}{}",
            component.name,
            component
                .version
                .as_deref()
                .map(|version| format!("@{version}"))
                .unwrap_or_default()
        );
        for cve in assessment.cves {
            matches.push(SbomMatch {
                component: component_label.clone(),
                vendor: vendor.clone(),
                product: product.clone(),
                cve_id: cve.cve_id,
                cvss_v3: cve.cvss_v3,
                in_kev: cve.in_kev,
                epss: cve.epss,
                likely: crate::cve::exploitation_likely(cve.in_kev, cve.epss),
            });
        }
    }
    Ok(matches)
}


fn component_identity(component: &SbomComponent) -> (Option<String>, String) {
    if let Some(cpe) = &component.cpe {
        if let Some(affected) =
            crate::cve::affected_product_from_cpe(cpe, crate::cve::VersionBounds::default())
        {
            return (Some(affected.vendor), affected.product);
        }
    }
    if let Some(mapping) = crate::cve::map_product(&component.name) {
        return (Some(mapping.vendor.to_owned()), mapping.product.to_owned());
    }
    (None, crate::cve::normalize_product_name(&component.name))
}





pub fn save_sbom_findings(
    database: &Database,
    client_id: &str,
    project_id: &str,
    asset_id: &str,
    matches: &[SbomMatch],
    actor: &str,
) -> Result<usize, crate::error::CoreError> {
    let mut saved = 0usize;
    for m in matches.iter().filter(|m| m.likely) {
        let title = format!("SBOM: {} уязвим ({} CVE)", m.component, m.cve_id);
        let draft = crate::findings::FindingDraft {
            client_id: client_id.to_owned(),
            project_id: project_id.to_owned(),
            asset_id: asset_id.to_owned(),
            service_id: None,
            check_id: "EXT-SBOM-CVE".to_owned(),
            discriminator: format!("sbom:{}", m.component),
            title,
            description: format!(
                "Компонент SBOM {} ({} {}) совпал с CVE из локального кэша.",
                m.component,
                m.product,
                m.vendor.as_deref().unwrap_or("—")
            ),
            remediation: crate::checks::find_check("EXT-SBOM-CVE")
                .map(|check| check.remediation.to_owned())
                .unwrap_or_default(),
            base_severity: m.cvss_v3.map(|score| score as f32).unwrap_or(7.0),
            risk_score: m.cvss_v3.map(|score| score as f32).unwrap_or(7.0),
            confidence: crate::cve::MatchConfidence::VersionedProduct.score(),
            evidence: serde_json::json!({
                "component": m.component,
                "vendor": m.vendor,
                "product": m.product,
                "cve_ids": [m.cve_id],
            }),
            cve_ids: vec![m.cve_id.clone()],
            due_at: None,
        };
        database.upsert_finding(&draft, None, actor)?;
        saved += 1;
    }
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::{component_identity, parse_cyclonedx, SbomComponent};

    #[test]
    fn parses_cyclonedx_components_and_metadata() {
        let bytes = br#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "web-app", "version": "1.0.0"}},
            "components": [
                {"name": "nginx", "version": "1.18.0",
                 "cpe": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*:*",
                 "purl": "pkg:generic/nginx@1.18.0"},
                {"name": "  ", "version": "0"},
                {"name": "unknown-lib", "version": "2.3.4"}
            ]
        }"#;
        let components = parse_cyclonedx(bytes).expect("parse SBOM");
        assert_eq!(components.len(), 3);
        assert_eq!(components[0].name, "web-app");
        assert_eq!(
            components[1].cpe.as_deref(),
            Some("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*:*")
        );
        assert_eq!(components[2].purl, None);
    }

    #[test]
    fn rejects_empty_and_oversized_sbom() {
        assert!(parse_cyclonedx(b"").is_err());
        let oversized = vec![b' '; 65 * 1024 * 1024];
        assert!(parse_cyclonedx(&oversized).is_err());
        assert!(parse_cyclonedx(b"{invalid").is_err());
    }

    #[test]
    fn component_identity_prefers_cpe_then_mapping() {
        let component = SbomComponent {
            name: "nginx".to_owned(),
            version: Some("1.18.0".to_owned()),
            cpe: Some("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*:*".to_owned()),
            purl: None,
        };
        let (vendor, product) = component_identity(&component);
        assert_eq!(vendor.as_deref(), Some("nginx"));
        assert_eq!(product, "nginx");

        let mapped = SbomComponent {
            name: "httpd".to_owned(),
            version: None,
            cpe: None,
            purl: None,
        };
        let (vendor, product) = component_identity(&mapped);
        assert_eq!(vendor.as_deref(), Some("apache"));
        assert_eq!(product, "http_server");
    }
}
