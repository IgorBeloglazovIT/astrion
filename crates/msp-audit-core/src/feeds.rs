




use std::io::Cursor;

use serde::Deserialize;
use url::Url;

use crate::cve::VersionBounds;
use crate::error::CoreError;

pub const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;
const MAX_FEED_RECORDS: usize = 150_000;
const MAX_REFERENCES: usize = 256;
const MAX_CPE_MATCHES_PER_CVE: usize = 5_000;
const MAX_ALIASES_PER_CVE: usize = 128;
const MAX_DESCRIPTION_BYTES: usize = 64 * 1024;
const MAX_CPE_BYTES: usize = 2_048;
const MAX_REFERENCE_BYTES: usize = 2_048;
const MAX_VERSION_BYTES: usize = 128;
const MAX_ALIAS_BYTES: usize = 256;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedSource {

    Nvd,

    Kev,

    Epss,

    Osv,
}

impl FeedSource {

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nvd => "nvd",
            Self::Kev => "kev",
            Self::Epss => "epss",
            Self::Osv => "osv",
        }
    }
}


#[derive(Debug, Clone, Default)]
pub struct CveFeedRecord {
    pub cve_id: String,
    pub description: Option<String>,
    pub cvss_v3: Option<f64>,
    pub cvss_v3_vector: Option<String>,
    pub cvss_v4: Option<f64>,
    pub cvss_v4_vector: Option<String>,
    pub epss: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub in_kev: Option<bool>,
    pub kev_date_added: Option<String>,
    pub published_at: Option<String>,
    pub modified_at: Option<String>,

    pub references: Option<Vec<String>>,

    pub cpe_matches: Option<Vec<CpeFeedMatch>>,
    pub aliases: Vec<String>,
}


#[derive(Debug, Clone, Default)]
pub struct CpeFeedMatch {
    pub cpe_uri: String,
    pub vulnerable: bool,
    pub versions: VersionBounds,
}


#[derive(Debug, Clone)]
pub struct FeedBatch {
    pub source: FeedSource,
    pub records: Vec<CveFeedRecord>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedImportSummary {
    pub source: FeedSource,
    pub record_count: usize,
    pub cpe_match_count: usize,
}


pub fn parse_feed(source: FeedSource, bytes: &[u8]) -> Result<FeedBatch, CoreError> {
    if bytes.is_empty() {
        return Err(feed_error("файл фида пуст"));
    }
    if bytes.len() > MAX_FEED_BYTES {
        return Err(feed_error("файл фида превышает лимит 64 МиБ"));
    }

    let records = match source {
        FeedSource::Nvd => parse_nvd(bytes)?,
        FeedSource::Kev => parse_kev(bytes)?,
        FeedSource::Epss => parse_epss(bytes)?,
        FeedSource::Osv => parse_osv(bytes)?,
    };
    if records.len() > MAX_FEED_RECORDS {
        return Err(feed_error("в фиде слишком много CVE-записей"));
    }
    Ok(FeedBatch { source, records })
}

fn parse_nvd(bytes: &[u8]) -> Result<Vec<CveFeedRecord>, CoreError> {
    let feed: NvdFeed = serde_json::from_slice(bytes)?;
    if feed
        .version
        .as_deref()
        .is_some_and(|version| version != "2.0")
    {
        return Err(feed_error("поддерживается только NVD JSON 2.0"));
    }
    if feed
        .format
        .as_deref()
        .is_some_and(|format| format != "NVD_CVE")
    {
        return Err(feed_error("неизвестный формат NVD-фида"));
    }
    if feed.vulnerabilities.len() > MAX_FEED_RECORDS {
        return Err(feed_error("в NVD-фиде слишком много записей"));
    }

    let mut records = Vec::with_capacity(feed.vulnerabilities.len());
    for item in feed.vulnerabilities {
        let cve = item.cve;
        let cve_id = require_cve_id(&cve.id)?;
        let description = cve
            .descriptions
            .iter()
            .find(|description| description.lang.eq_ignore_ascii_case("en"))
            .or_else(|| cve.descriptions.first())
            .map(|description| {
                bounded_text(&description.value, "description", MAX_DESCRIPTION_BYTES)
            })
            .transpose()?;

        let (cvss_v3, cvss_v3_vector) = cve
            .metrics
            .as_ref()
            .and_then(|metrics| {
                select_metric(&metrics.cvss_v31).or_else(|| select_metric(&metrics.cvss_v30))
            })
            .map(|data| {
                Ok::<_, CoreError>((
                    Some(validate_score(data.base_score, 10.0, "CVSS v3")?),
                    data.vector_string
                        .as_deref()
                        .map(|value| bounded_text(value, "CVSS vector", 512))
                        .transpose()?,
                ))
            })
            .transpose()?
            .unwrap_or((None, None));
        let (cvss_v4, cvss_v4_vector) = cve
            .metrics
            .as_ref()
            .and_then(|metrics| select_metric(&metrics.cvss_v40))
            .map(|data| {
                Ok::<_, CoreError>((
                    Some(validate_score(data.base_score, 10.0, "CVSS v4")?),
                    data.vector_string
                        .as_deref()
                        .map(|value| bounded_text(value, "CVSS vector", 512))
                        .transpose()?,
                ))
            })
            .transpose()?
            .unwrap_or((None, None));

        let mut cpe_matches = Vec::new();
        if let Some(configurations) = cve.configurations.as_deref() {
            for configuration in configurations {
                collect_cpe_matches(&configuration.nodes, 0, &mut cpe_matches)?;
            }
        }

        let references = cve
            .references
            .iter()
            .take(MAX_REFERENCES + 1)
            .map(|reference| validate_reference(&reference.url))
            .collect::<Result<Vec<_>, _>>()?;
        if references.len() > MAX_REFERENCES {
            return Err(feed_error("у CVE слишком много ссылок"));
        }

        records.push(CveFeedRecord {
            cve_id,
            description,
            cvss_v3,
            cvss_v3_vector,
            cvss_v4,
            cvss_v4_vector,
            published_at: cve
                .published
                .as_deref()
                .map(|value| bounded_text(value, "published", 64))
                .transpose()?,
            modified_at: cve
                .last_modified
                .as_deref()
                .map(|value| bounded_text(value, "lastModified", 64))
                .transpose()?,
            references: Some(references),
            cpe_matches: Some(cpe_matches),
            ..CveFeedRecord::default()
        });
    }
    Ok(records)
}

fn select_metric(metrics: &[NvdMetric]) -> Option<&NvdCvssData> {
    metrics
        .iter()
        .find(|metric| metric.metric_type.as_deref() == Some("Primary"))
        .or_else(|| metrics.first())
        .and_then(|metric| metric.cvss_data.as_ref())
}

fn collect_cpe_matches(
    nodes: &[NvdNode],
    depth: usize,
    output: &mut Vec<CpeFeedMatch>,
) -> Result<(), CoreError> {
    if depth > 32 {
        return Err(feed_error("превышена глубина дерева CPE"));
    }
    for node in nodes {
        for cpe_match in &node.cpe_match {
            if output.len() >= MAX_CPE_MATCHES_PER_CVE {
                return Err(feed_error("у CVE слишком много CPE-условий"));
            }
            let cpe_uri = bounded_text(&cpe_match.criteria, "CPE URI", MAX_CPE_BYTES)?;
            if !cpe_uri.starts_with("cpe:2.3:") {
                return Err(feed_error("NVD содержит CPE не в формате 2.3"));
            }
            output.push(CpeFeedMatch {
                cpe_uri,
                vulnerable: cpe_match.vulnerable,
                versions: VersionBounds {
                    start_including: bounded_optional(
                        cpe_match.version_start_including.as_deref(),
                        "versionStartIncluding",
                        MAX_VERSION_BYTES,
                    )?,
                    start_excluding: bounded_optional(
                        cpe_match.version_start_excluding.as_deref(),
                        "versionStartExcluding",
                        MAX_VERSION_BYTES,
                    )?,
                    end_including: bounded_optional(
                        cpe_match.version_end_including.as_deref(),
                        "versionEndIncluding",
                        MAX_VERSION_BYTES,
                    )?,
                    end_excluding: bounded_optional(
                        cpe_match.version_end_excluding.as_deref(),
                        "versionEndExcluding",
                        MAX_VERSION_BYTES,
                    )?,
                },
            });
        }
        collect_cpe_matches(&node.children, depth + 1, output)?;
    }
    Ok(())
}

fn parse_kev(bytes: &[u8]) -> Result<Vec<CveFeedRecord>, CoreError> {
    let catalog: KevCatalog = serde_json::from_slice(bytes)?;
    if catalog.vulnerabilities.len() > MAX_FEED_RECORDS {
        return Err(feed_error("в KEV-фиде слишком много записей"));
    }
    catalog
        .vulnerabilities
        .into_iter()
        .map(|item| {
            let description = item
                .short_description
                .or(item.vulnerability_name)
                .map(|value| bounded_text(&value, "shortDescription", MAX_DESCRIPTION_BYTES))
                .transpose()?;
            let date_added = bounded_text(&item.date_added, "dateAdded", 64)?;
            Ok(CveFeedRecord {
                cve_id: require_cve_id(&item.cve_id)?,
                description,
                in_kev: Some(true),
                kev_date_added: Some(date_added),
                ..CveFeedRecord::default()
            })
        })
        .collect()
}

fn parse_epss(bytes: &[u8]) -> Result<Vec<CveFeedRecord>, CoreError> {
    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_reader(Cursor::new(bytes));
    let headers = reader
        .headers()
        .map_err(|_| feed_error("не удалось прочитать заголовок EPSS CSV"))?
        .clone();
    let column = |name: &str| {
        headers
            .iter()
            .position(|header| header.eq_ignore_ascii_case(name))
            .ok_or_else(|| feed_error("EPSS CSV должен содержать cve, epss и percentile"))
    };
    let cve_column = column("cve")?;
    let epss_column = column("epss")?;
    let percentile_column = column("percentile")?;

    let mut records = Vec::new();
    for row in reader.records() {
        if records.len() >= MAX_FEED_RECORDS {
            return Err(feed_error("в EPSS CSV слишком много записей"));
        }
        let row = row.map_err(|_| feed_error("некорректная строка EPSS CSV"))?;
        let value = |index: usize| {
            row.get(index)
                .ok_or_else(|| feed_error("в строке EPSS CSV не хватает полей"))
        };
        let epss = parse_probability(value(epss_column)?, "EPSS")?;
        let percentile = parse_probability(value(percentile_column)?, "EPSS percentile")?;
        records.push(CveFeedRecord {
            cve_id: require_cve_id(value(cve_column)?)?,
            epss: Some(epss),
            epss_percentile: Some(percentile),
            ..CveFeedRecord::default()
        });
    }
    Ok(records)
}

fn parse_osv(bytes: &[u8]) -> Result<Vec<CveFeedRecord>, CoreError> {
    let document: OsvDocument = serde_json::from_slice(bytes)?;
    let entries = match document {
        OsvDocument::Bulk { vulns } | OsvDocument::Array(vulns) => vulns,
        OsvDocument::Single(entry) => vec![entry],
    };
    if entries.len() > MAX_FEED_RECORDS {
        return Err(feed_error("в OSV-фиде слишком много записей"));
    }

    let mut records = Vec::new();
    for entry in entries {
        let mut cve_ids = Vec::new();
        if let Some(id) = canonical_cve_id(&entry.id) {
            cve_ids.push(id);
        }
        for alias in &entry.aliases {
            if let Some(id) = canonical_cve_id(alias) {
                if !cve_ids.contains(&id) {
                    cve_ids.push(id);
                }
            }
        }
        if cve_ids.is_empty() {
            continue;
        }
        if cve_ids.len() > MAX_ALIASES_PER_CVE {
            return Err(feed_error("у OSV-записи слишком много CVE aliases"));
        }

        let description = entry
            .details
            .as_deref()
            .or(entry.summary.as_deref())
            .map(|value| bounded_text(value, "OSV details", MAX_DESCRIPTION_BYTES))
            .transpose()?;
        let references = entry
            .references
            .iter()
            .take(MAX_REFERENCES + 1)
            .map(|reference| validate_reference(&reference.url))
            .collect::<Result<Vec<_>, _>>()?;
        if references.len() > MAX_REFERENCES {
            return Err(feed_error("у OSV-записи слишком много ссылок"));
        }
        let published_at = bounded_optional(entry.published.as_deref(), "published", 64)?;
        let modified_at = bounded_optional(entry.modified.as_deref(), "modified", 64)?;

        let mut non_cve_aliases = Vec::new();
        if cve_ids.len() == 1 {
            if !entry.id.is_empty() && canonical_cve_id(&entry.id).is_none() {
                non_cve_aliases.push(bounded_text(&entry.id, "OSV id", MAX_ALIAS_BYTES)?);
            }
            for alias in entry.aliases {
                if canonical_cve_id(&alias).is_none() {
                    let alias = bounded_text(&alias, "OSV alias", MAX_ALIAS_BYTES)?;
                    if !non_cve_aliases.contains(&alias) {
                        non_cve_aliases.push(alias);
                    }
                }
            }
            if non_cve_aliases.len() > MAX_ALIASES_PER_CVE {
                return Err(feed_error("у OSV-записи слишком много aliases"));
            }
        }

        for cve_id in cve_ids {
            records.push(CveFeedRecord {
                cve_id,
                description: description.clone(),
                published_at: published_at.clone(),
                modified_at: modified_at.clone(),
                references: Some(references.clone()),
                aliases: non_cve_aliases.clone(),
                ..CveFeedRecord::default()
            });
            if records.len() > MAX_FEED_RECORDS {
                return Err(feed_error("в OSV-фиде слишком много CVE-записей"));
            }
        }
    }
    Ok(records)
}

fn require_cve_id(value: &str) -> Result<String, CoreError> {
    canonical_cve_id(value).ok_or_else(|| feed_error("некорректный идентификатор CVE"))
}

fn canonical_cve_id(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_uppercase();
    let mut parts = value.split('-');
    let prefix = parts.next()?;
    let year = parts.next()?;
    let sequence = parts.next()?;
    if parts.next().is_some()
        || prefix != "CVE"
        || year.len() != 4
        || !year.bytes().all(|byte| byte.is_ascii_digit())
        || sequence.len() < 4
        || sequence.len() > 16
        || !sequence.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(value)
}

fn parse_probability(value: &str, field: &str) -> Result<f64, CoreError> {
    let probability = value
        .parse::<f64>()
        .map_err(|_| feed_error("некорректное числовое значение в EPSS CSV"))?;
    if !probability.is_finite() || !(0.0..=1.0).contains(&probability) {
        return Err(feed_error(&format!("{field} должен быть в диапазоне 0–1")));
    }
    Ok(probability)
}

fn validate_score(score: f64, max: f64, field: &str) -> Result<f64, CoreError> {
    if !score.is_finite() || !(0.0..=max).contains(&score) {
        return Err(feed_error(&format!("{field} вне допустимого диапазона")));
    }
    Ok(score)
}

fn bounded_optional(
    value: Option<&str>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, CoreError> {
    value
        .map(|value| bounded_text(value, field, max_bytes))
        .transpose()
}

fn bounded_text(value: &str, field: &str, max_bytes: usize) -> Result<String, CoreError> {
    let value = value.trim();
    if value.len() > max_bytes
        || value.chars().any(|character| {
            character == '\0'
                || (character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
        })
    {
        return Err(feed_error(&format!(
            "{field} превышает лимит или содержит управляющие символы"
        )));
    }
    Ok(value.to_owned())
}

fn validate_reference(value: &str) -> Result<String, CoreError> {
    let value = bounded_text(value, "reference URL", MAX_REFERENCE_BYTES)?;
    let url = Url::parse(&value).map_err(|_| feed_error("некорректный reference URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(feed_error(
            "reference URL должен быть HTTP(S) без credentials",
        ));
    }
    Ok(url.to_string())
}

fn feed_error(message: &str) -> CoreError {
    CoreError::Validation(format!("feed import: {message}"))
}

#[derive(Debug, Deserialize)]
struct NvdFeed {
    version: Option<String>,
    format: Option<String>,
    #[serde(default)]
    vulnerabilities: Vec<NvdVulnerability>,
}

#[derive(Debug, Deserialize)]
struct NvdVulnerability {
    cve: NvdCve,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCve {
    id: String,
    #[serde(default)]
    descriptions: Vec<NvdDescription>,
    published: Option<String>,
    last_modified: Option<String>,
    metrics: Option<NvdMetrics>,
    configurations: Option<Vec<NvdConfiguration>>,
    #[serde(default)]
    references: Vec<NvdReference>,
}

#[derive(Debug, Deserialize)]
struct NvdDescription {
    lang: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct NvdMetrics {
    #[serde(default, rename = "cvssMetricV40")]
    cvss_v40: Vec<NvdMetric>,
    #[serde(default, rename = "cvssMetricV31")]
    cvss_v31: Vec<NvdMetric>,
    #[serde(default, rename = "cvssMetricV30")]
    cvss_v30: Vec<NvdMetric>,
}

#[derive(Debug, Deserialize)]
struct NvdMetric {
    #[serde(rename = "type")]
    metric_type: Option<String>,
    #[serde(rename = "cvssData")]
    cvss_data: Option<NvdCvssData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssData {
    base_score: f64,
    vector_string: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NvdConfiguration {
    #[serde(default)]
    nodes: Vec<NvdNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdNode {
    #[serde(default)]
    cpe_match: Vec<NvdCpeMatch>,
    #[serde(default)]
    children: Vec<NvdNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCpeMatch {
    criteria: String,
    #[serde(default)]
    vulnerable: bool,
    version_start_including: Option<String>,
    version_start_excluding: Option<String>,
    version_end_including: Option<String>,
    version_end_excluding: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NvdReference {
    url: String,
}

#[derive(Debug, Deserialize)]
struct KevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
    date_added: String,
    short_description: Option<String>,
    vulnerability_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OsvDocument {
    Bulk { vulns: Vec<OsvEntry> },
    Array(Vec<OsvEntry>),
    Single(OsvEntry),
}

#[derive(Debug, Deserialize)]
struct OsvEntry {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    summary: Option<String>,
    details: Option<String>,
    published: Option<String>,
    modified: Option<String>,
    #[serde(default)]
    references: Vec<OsvReference>,
}

#[derive(Debug, Deserialize)]
struct OsvReference {
    url: String,
}

#[cfg(test)]
mod tests {
    use super::{parse_feed, FeedSource};

    #[test]
    fn parses_nvd_cve_score_ranges_and_safe_references() {
        let json = br#"{
            "format": "NVD_CVE",
            "version": "2.0",
            "vulnerabilities": [{
                "cve": {
                    "id": "cve-2025-12345",
                    "published": "2025-01-01T00:00:00.000",
                    "lastModified": "2025-02-01T00:00:00.000",
                    "descriptions": [{"lang":"en","value":"Example vulnerability"}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 7.5,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                            }
                        }]
                    },
                    "configurations": [{
                        "nodes": [{
                            "operator": "OR",
                            "cpeMatch": [{
                                "vulnerable": true,
                                "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "1.0.0",
                                "versionEndExcluding": "1.20.0"
                            }]
                        }]
                    }],
                    "references": [{"url":"https://nvd.nist.gov/vuln/detail/CVE-2025-12345"}]
                }
            }]
        }"#;
        let batch = parse_feed(FeedSource::Nvd, json).expect("parse NVD");
        assert_eq!(batch.records.len(), 1);
        let record = &batch.records[0];
        assert_eq!(record.cve_id, "CVE-2025-12345");
        assert_eq!(record.cvss_v3, Some(7.5));
        assert_eq!(record.cpe_matches.as_ref().map(Vec::len), Some(1));
        assert_eq!(record.references.as_ref().map(Vec::len), Some(1));
    }

    #[test]
    fn parses_kev_epss_and_osv_local_formats() {
        let kev = br#"{
            "vulnerabilities": [{
                "cveID": "CVE-2025-12345",
                "dateAdded": "2025-01-02",
                "shortDescription": "Known exploited vulnerability"
            }]
        }"#;
        let kev_batch = parse_feed(FeedSource::Kev, kev).expect("parse KEV");
        assert_eq!(kev_batch.records[0].in_kev, Some(true));
        assert_eq!(
            kev_batch.records[0].kev_date_added.as_deref(),
            Some("2025-01-02")
        );

        let epss = b"cve,epss,percentile\nCVE-2025-12345,0.12345,0.98765\n";
        let epss_batch = parse_feed(FeedSource::Epss, epss).expect("parse EPSS");
        assert_eq!(epss_batch.records[0].epss, Some(0.12345));
        assert_eq!(epss_batch.records[0].epss_percentile, Some(0.98765));

        let osv = br#"{
            "id":"GHSA-abcd-1234",
            "aliases":["CVE-2025-12345"],
            "summary":"OSV example",
            "references":[{"type":"ADVISORY","url":"https://osv.dev/vulnerability/GHSA-abcd-1234"}]
        }"#;
        let osv_batch = parse_feed(FeedSource::Osv, osv).expect("parse OSV");
        assert_eq!(osv_batch.records[0].cve_id, "CVE-2025-12345");
        assert_eq!(
            osv_batch.records[0].aliases,
            vec!["GHSA-abcd-1234".to_owned()]
        );
    }

    #[test]
    fn rejects_invalid_scores_and_non_http_references() {
        let epss = b"cve,epss,percentile\nCVE-2025-12345,1.1,0.5\n";
        assert!(parse_feed(FeedSource::Epss, epss).is_err());

        let kev = br#"{
            "vulnerabilities": [{
                "cveID":"CVE-2025-12345",
                "dateAdded":"2025-01-02",
                "shortDescription":"test"
            }]
        }"#;
        assert!(parse_feed(FeedSource::Kev, kev).is_ok());
        assert!(super::validate_reference("javascript:alert(1)").is_err());
    }
}
