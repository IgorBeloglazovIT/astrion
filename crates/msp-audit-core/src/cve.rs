




use std::cmp::Ordering;

use serde::{Deserialize, Serialize};


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductMapping {

    pub vendor: &'static str,

    pub product: &'static str,

    pub aliases: &'static [&'static str],
}

const PRODUCT_MAPPINGS: &[ProductMapping] = &[
    ProductMapping {
        vendor: "nginx",
        product: "nginx",
        aliases: &["nginx", "nginx open source", "nginx plus"],
    },
    ProductMapping {
        vendor: "apache",
        product: "http_server",
        aliases: &["apache", "apache http server", "httpd"],
    },
    ProductMapping {
        vendor: "php",
        product: "php",
        aliases: &["php", "php engine"],
    },
    ProductMapping {
        vendor: "wordpress",
        product: "wordpress",
        aliases: &["wordpress", "wordpress cms"],
    },
    ProductMapping {
        vendor: "apache",
        product: "tomcat",
        aliases: &["apache tomcat", "tomcat"],
    },
    ProductMapping {
        vendor: "openssl",
        product: "openssl",
        aliases: &["openssl"],
    },
    ProductMapping {
        vendor: "openbsd",
        product: "openssh",
        aliases: &["openssh", "open ssh"],
    },
    ProductMapping {
        vendor: "oracle",
        product: "mysql",
        aliases: &["mysql", "mysql server"],
    },
    ProductMapping {
        vendor: "postgresql",
        product: "postgresql",
        aliases: &["postgresql", "postgres"],
    },
    ProductMapping {
        vendor: "redis",
        product: "redis",
        aliases: &["redis", "redis server"],
    },
    ProductMapping {
        vendor: "mongodb",
        product: "mongodb",
        aliases: &["mongodb", "mongo db"],
    },
    ProductMapping {
        vendor: "nodejs",
        product: "node.js",
        aliases: &["node.js", "nodejs", "node"],
    },
    ProductMapping {
        vendor: "haxx",
        product: "curl",
        aliases: &["curl", "libcurl"],
    },
    ProductMapping {
        vendor: "drupal",
        product: "drupal",
        aliases: &["drupal"],
    },
    ProductMapping {
        vendor: "joomla",
        product: "joomla",
        aliases: &["joomla", "joomla cms"],
    },
    ProductMapping {
        vendor: "microsoft",
        product: "internet_information_services",
        aliases: &["iis", "internet information services", "microsoft iis"],
    },
];


pub fn normalize_product_name(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect()
}


pub fn map_product(value: &str) -> Option<&'static ProductMapping> {
    let normalized = normalize_product_name(value);
    PRODUCT_MAPPINGS.iter().find(|mapping| {
        mapping
            .aliases
            .iter()
            .any(|alias| normalize_product_name(alias) == normalized)
    })
}


pub fn cpe23_for_product(mapping: &ProductMapping, version: Option<&str>) -> String {
    let version = version.unwrap_or("*");
    format!(
        "cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*",
        escape_cpe_component(mapping.vendor),
        escape_cpe_component(mapping.product),
        escape_cpe_component(version)
    )
}

fn escape_cpe_component(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '\\' | ':' | '*' | '?') {
            output.push('\\');
        }
        output.push(character);
    }
    output.to_ascii_lowercase()
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerSoftwareStatus {

    Unavailable,

    NotAffected,

    Affected,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSoftwareAssessment {

    pub status: ServerSoftwareStatus,

    pub product: Option<String>,

    pub version: Option<String>,
}


fn server_product_parts(value: &str) -> Option<(&'static ProductMapping, Option<String>)> {
    let value = value.trim();
    let (raw_product, raw_version) = value.split_once('/')?;
    let product_token = raw_product.trim();
    if product_token.is_empty() {
        return None;
    }
    let version = raw_version
        .split('(')
        .next()
        .unwrap_or(raw_version)
        .trim()
        .trim_start_matches('v')
        .trim()
        .to_owned();
    if version.is_empty() {
        return None;
    }
    let mapping = map_product(product_token)?;
    Some((mapping, Some(version)))
}





pub fn server_product(value: &str) -> Option<ObservedProduct> {
    let (mapping, version) = server_product_parts(value)?;
    Some(ObservedProduct {
        name: mapping.product.to_owned(),
        version,
        cpe_uri: None,
    })
}






pub fn assess_server_software(
    server: Option<&str>,
    affected: &[AffectedProduct],
) -> ServerSoftwareAssessment {
    let unavailable = || ServerSoftwareAssessment {
        status: ServerSoftwareStatus::Unavailable,
        product: None,
        version: None,
    };
    let Some(server_value) = server.map(str::trim).filter(|value| !value.is_empty()) else {
        return unavailable();
    };
    let Some((mapping, version)) = server_product_parts(server_value) else {
        return unavailable();
    };
    let Some(version) = version.as_deref() else {
        return ServerSoftwareAssessment {
            status: ServerSoftwareStatus::Unavailable,
            product: Some(mapping.product.to_owned()),
            version: None,
        };
    };

    let mut product_known = false;
    let mut version_vulnerable = false;
    for record in affected {
        if normalize_product_name(mapping.vendor) != normalize_product_name(&record.vendor) {
            continue;
        }
        if normalize_product_name(mapping.product) != normalize_product_name(&record.product) {
            continue;
        }
        product_known = true;
        if version_in_bounds(version, &record.versions) {
            version_vulnerable = true;
        }
    }

    ServerSoftwareAssessment {
        status: if !product_known {
            ServerSoftwareStatus::Unavailable
        } else if version_vulnerable {
            ServerSoftwareStatus::Affected
        } else {
            ServerSoftwareStatus::NotAffected
        },
        product: Some(mapping.product.to_owned()),
        version: Some(version.to_owned()),
    }
}


pub fn affected_product_from_cpe(
    cpe_uri: &str,
    versions: VersionBounds,
) -> Option<AffectedProduct> {
    let rest = cpe_uri.strip_prefix("cpe:2.3:")?;
    let mut components = rest.split(':');
    let _part = components.next()?;
    let vendor = components.next()?.trim();
    let product = components.next()?.trim();
    if vendor.is_empty() || product.is_empty() {
        return None;
    }
    Some(AffectedProduct {
        vendor: vendor.to_owned(),
        product: product.to_owned(),
        cpe_uri: cpe_uri.to_owned(),
        versions,
    })
}


pub fn server_product_mapping(value: &str) -> Option<&'static ProductMapping> {
    server_product_parts(value).map(|(mapping, _)| mapping)
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionBounds {

    pub start_including: Option<String>,

    pub start_excluding: Option<String>,

    pub end_including: Option<String>,

    pub end_excluding: Option<String>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchConfidence {

    ExactCpe,

    VersionedProduct,

    ProductOnly,
}

impl MatchConfidence {

    pub const fn score(self) -> f32 {
        match self {
            Self::ExactCpe => 0.9,
            Self::VersionedProduct => 0.7,
            Self::ProductOnly => 0.5,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProduct {

    pub name: String,

    pub version: Option<String>,

    pub cpe_uri: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedProduct {

    pub vendor: String,

    pub product: String,

    pub cpe_uri: String,

    pub versions: VersionBounds,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductMatch {

    pub confidence: MatchConfidence,

    pub observed_version: Option<String>,

    pub cpe_uri: String,
}


pub fn match_affected_product(
    observed: &ObservedProduct,
    affected: &AffectedProduct,
) -> Option<ProductMatch> {
    let mapping = map_product(&observed.name)?;
    if normalize_product_name(mapping.vendor) != normalize_product_name(&affected.vendor)
        || normalize_product_name(mapping.product) != normalize_product_name(&affected.product)
    {
        return None;
    }
    if let Some(version) = observed.version.as_deref() {
        if !version_in_bounds(version, &affected.versions) {
            return None;
        }
    }

    let exact_cpe = observed.version.as_deref().is_some_and(|version| {
        let exact = cpe23_for_product(mapping, Some(version));
        affected.cpe_uri.eq_ignore_ascii_case(&exact)
            && observed
                .cpe_uri
                .as_deref()
                .is_some_and(|observed_cpe| observed_cpe.eq_ignore_ascii_case(&exact))
    });
    let confidence = if exact_cpe && observed.version.is_some() {
        MatchConfidence::ExactCpe
    } else if observed.version.is_some() {
        MatchConfidence::VersionedProduct
    } else {
        MatchConfidence::ProductOnly
    };
    Some(ProductMatch {
        confidence,
        observed_version: observed.version.clone(),
        cpe_uri: affected.cpe_uri.clone(),
    })
}






pub fn compare_versions(left: &str, right: &str) -> Ordering {
    let left = tokenize_version(left);
    let right = tokenize_version(right);
    let max_len = left.len().max(right.len());
    for index in 0..max_len {
        match (left.get(index), right.get(index)) {
            (Some(left), Some(right)) => {
                let ordering = compare_token(left, right);
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            (Some(VersionToken::Number(0)), None) | (None, Some(VersionToken::Number(0))) => {}
            (Some(VersionToken::Number(_)), None) => return Ordering::Greater,
            (None, Some(VersionToken::Number(_))) => return Ordering::Less,
            (Some(VersionToken::Text(_)), None) => return Ordering::Less,
            (None, Some(VersionToken::Text(_))) => return Ordering::Greater,
            (None, None) => break,
        }
    }
    Ordering::Equal
}


pub fn version_in_bounds(version: &str, bounds: &VersionBounds) -> bool {
    if let Some(start) = bounds.start_including.as_deref() {
        if compare_versions(version, start) == Ordering::Less {
            return false;
        }
    }
    if let Some(start) = bounds.start_excluding.as_deref() {
        if compare_versions(version, start) != Ordering::Greater {
            return false;
        }
    }
    if let Some(end) = bounds.end_including.as_deref() {
        if compare_versions(version, end) == Ordering::Greater {
            return false;
        }
    }
    if let Some(end) = bounds.end_excluding.as_deref() {
        if compare_versions(version, end) != Ordering::Less {
            return false;
        }
    }
    true
}




pub const EPSS_EXPLOITATION_THRESHOLD: f64 = 0.01;





pub fn exploitation_likely(in_kev: bool, epss: Option<f64>) -> bool {
    in_kev || epss.is_some_and(|score| score >= EPSS_EXPLOITATION_THRESHOLD)
}


const BACKPORT_VERSION_MARKERS: [&str; 16] = [
    "ubuntu", "debian", "deb", "el7", "el8", "el9", "el10", "centos", "rhel", "fedora", "suse",
    "alma", "rocky", "amzn", "oracle", "photon",
];


const BACKPORT_OS_MARKERS: [&str; 12] = [
    "ubuntu",
    "debian",
    "centos",
    "rhel",
    "red hat",
    "fedora",
    "suse",
    "alma",
    "rocky",
    "amzn",
    "oracle linux",
    "photon",
];







pub fn backport_likely(version: &str, os_hint: Option<&str>) -> bool {
    let version_lower = version.to_ascii_lowercase();
    if BACKPORT_VERSION_MARKERS
        .iter()
        .any(|marker| version_lower.contains(marker))
    {
        return true;
    }
    let Some(os_hint) = os_hint.map(str::to_ascii_lowercase) else {
        return false;
    };
    BACKPORT_OS_MARKERS
        .iter()
        .any(|marker| os_hint.contains(marker))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VersionToken {
    Number(u64),
    Text(String),
}

fn tokenize_version(value: &str) -> Vec<VersionToken> {
    let value = value.trim();
    let value = value
        .strip_prefix('v')
        .or(value.strip_prefix('V'))
        .unwrap_or(value);
    let value = value.split('+').next().unwrap_or_default();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut current_is_numeric = None;

    let flush = |tokens: &mut Vec<VersionToken>, current: &mut String, is_numeric: Option<bool>| {
        if current.is_empty() {
            return;
        }
        if is_numeric == Some(true) {
            if let Ok(number) = current.parse::<u64>() {
                tokens.push(VersionToken::Number(number));
            } else {
                tokens.push(VersionToken::Text(current.to_ascii_lowercase()));
            }
        } else {
            tokens.push(VersionToken::Text(current.to_ascii_lowercase()));
        }
        current.clear();
    };

    for character in value.chars() {
        if !character.is_ascii_alphanumeric() {
            flush(&mut tokens, &mut current, current_is_numeric);
            current_is_numeric = None;
            continue;
        }
        let is_numeric = character.is_ascii_digit();
        if current_is_numeric.is_some_and(|previous| previous != is_numeric) {
            flush(&mut tokens, &mut current, current_is_numeric);
        }
        current_is_numeric = Some(is_numeric);
        current.push(character);
    }
    flush(&mut tokens, &mut current, current_is_numeric);
    tokens
}

fn compare_token(left: &VersionToken, right: &VersionToken) -> Ordering {
    match (left, right) {
        (VersionToken::Number(left), VersionToken::Number(right)) => left.cmp(right),
        (VersionToken::Text(left), VersionToken::Text(right)) => left.cmp(right),
        (VersionToken::Number(_), VersionToken::Text(_)) => Ordering::Greater,
        (VersionToken::Text(_), VersionToken::Number(_)) => Ordering::Less,
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{
        affected_product_from_cpe, assess_server_software, backport_likely, compare_versions,
        cpe23_for_product, exploitation_likely, map_product, match_affected_product,
        normalize_product_name, server_product, server_product_mapping, version_in_bounds,
        AffectedProduct, MatchConfidence, ObservedProduct, ServerSoftwareStatus, VersionBounds,
    };

    #[test]
    fn exploitation_policy_requires_kev_or_epss_threshold() {
        assert!(exploitation_likely(true, None));
        assert!(exploitation_likely(true, Some(0.0)));
        assert!(exploitation_likely(false, Some(0.05)));
        assert!(exploitation_likely(false, Some(0.01)));
        assert!(!exploitation_likely(false, Some(0.009)));
        assert!(!exploitation_likely(false, None));
    }

    #[test]
    fn backport_detection_covers_distro_markers_and_os_hints() {
        assert!(backport_likely("1.18.0-3ubuntu5", None));
        assert!(backport_likely("1.18.0-13+deb11u5", None));
        assert!(backport_likely("8.5", Some("Ubuntu Linux")));
        assert!(!backport_likely("9.6p1", None));
        assert!(!backport_likely("1.18.0", None));
        assert!(!backport_likely("1.0~rc1", None));
    }

    #[test]
    fn parses_server_header_product_and_version() {
        let nginx = server_product("nginx/1.18.0").expect("nginx server header");
        assert_eq!(nginx.version.as_deref(), Some("1.18.0"));
        assert_eq!(nginx.name, "nginx");

        let apache = server_product("Apache/2.4.41 (Unix)").expect("apache server header");
        assert_eq!(apache.version.as_deref(), Some("2.4.41"));
        assert_eq!(apache.name, "http_server");

        let iis = server_product("Microsoft-IIS/8.5").expect("iis server header");
        assert_eq!(iis.version.as_deref(), Some("8.5"));
        assert_eq!(iis.name, "internet_information_services");

        assert!(server_product("cloudflare").is_none());
        assert!(server_product("nginx/").is_none());
    }

    #[test]
    fn server_mapping_resolves_known_products() {
        let apache = server_product_mapping("Apache/2.4.41 (Unix)").expect("apache mapping");
        assert_eq!(apache.vendor, "apache");
        assert_eq!(apache.product, "http_server");

        assert!(server_product_mapping("haproxy/2.0").is_none());
        assert!(server_product_mapping("nginx").is_none());
    }

    #[test]
    fn server_assessment_uses_local_affected_ranges() {
        let affected = [AffectedProduct {
            vendor: "nginx".to_owned(),
            product: "nginx".to_owned(),
            cpe_uri: cpe23_for_product(
                map_product("nginx").expect("nginx mapping"),
                Some("1.18.0"),
            ),
            versions: VersionBounds {
                start_including: Some("1.0.0".to_owned()),
                start_excluding: None,
                end_including: None,
                end_excluding: Some("1.20.0".to_owned()),
            },
        }];

        let vulnerable = assess_server_software(Some("nginx/1.18.0"), &affected);
        assert_eq!(vulnerable.status, ServerSoftwareStatus::Affected);
        assert_eq!(vulnerable.product.as_deref(), Some("nginx"));
        assert_eq!(vulnerable.version.as_deref(), Some("1.18.0"));

        let patched = assess_server_software(Some("nginx/1.20.0"), &affected);
        assert_eq!(patched.status, ServerSoftwareStatus::NotAffected);

        let unknown_product = assess_server_software(Some("haproxy/2.0"), &affected);
        assert_eq!(unknown_product.status, ServerSoftwareStatus::Unavailable);

        let missing = assess_server_software(None, &affected);
        assert_eq!(missing.status, ServerSoftwareStatus::Unavailable);

        let without_feed = assess_server_software(Some("nginx/1.18.0"), &[]);
        assert_eq!(without_feed.status, ServerSoftwareStatus::Unavailable);
    }

    #[test]
    fn maps_common_web_products_and_builds_cpe() {
        let nginx = map_product("NGINX").expect("nginx mapping");
        assert_eq!(nginx.vendor, "nginx");
        assert_eq!(
            cpe23_for_product(nginx, Some("1.18.0")),
            "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"
        );
        assert_eq!(
            normalize_product_name("Apache HTTP Server"),
            "apachehttpserver"
        );
        assert!(map_product("apache http server").is_some());
        assert!(map_product("PHP").is_some());
        assert!(map_product("WordPress").is_some());
    }

    #[test]
    fn compares_numeric_and_vendor_versions() {
        assert_eq!(compare_versions("1.18.0", "1.19.0"), Ordering::Less);
        assert_eq!(compare_versions("2.4.9", "2.4.58"), Ordering::Less);
        assert_eq!(compare_versions("8.2.0", "8.2.10"), Ordering::Less);
        assert_eq!(compare_versions("1.18.0-1", "1.18.0-2"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0-rc1", "1.0.0"), Ordering::Less);
        assert_eq!(compare_versions("v1.2.0+build.5", "1.2"), Ordering::Equal);
    }

    #[test]
    fn version_bounds_respect_inclusive_and_exclusive_edges() {
        let bounds = VersionBounds {
            start_including: Some("1.0.0".to_owned()),
            start_excluding: None,
            end_including: None,
            end_excluding: Some("2.0.0".to_owned()),
        };
        assert!(version_in_bounds("1.0.0", &bounds));
        assert!(version_in_bounds("1.9.9", &bounds));
        assert!(!version_in_bounds("0.9.9", &bounds));
        assert!(!version_in_bounds("2.0.0", &bounds));
    }

    #[test]
    fn matching_uses_local_product_mapping_and_version_range() {
        let affected = AffectedProduct {
            vendor: "nginx".to_owned(),
            product: "nginx".to_owned(),
            cpe_uri: cpe23_for_product(map_product("nginx").expect("mapping"), Some("1.18.0")),
            versions: VersionBounds {
                start_including: Some("1.0.0".to_owned()),
                start_excluding: None,
                end_including: None,
                end_excluding: Some("1.20.0".to_owned()),
            },
        };
        let observed = ObservedProduct {
            name: "nginx".to_owned(),
            version: Some("1.18.0".to_owned()),
            cpe_uri: Some(affected.cpe_uri.clone()),
        };
        let matched =
            match_affected_product(&observed, &affected).expect("version is in vulnerable range");
        assert_eq!(matched.confidence, MatchConfidence::ExactCpe);
        assert_eq!(matched.confidence.score(), 0.9);

        let fixed = ObservedProduct {
            version: Some("1.20.0".to_owned()),
            ..observed
        };
        assert!(match_affected_product(&fixed, &affected).is_none());
    }

    #[test]
    fn parses_affected_cpe_uri_into_product_and_bounds() {
        let parsed = affected_product_from_cpe(
            "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
            VersionBounds {
                start_including: Some("1.0.0".to_owned()),
                start_excluding: None,
                end_including: None,
                end_excluding: Some("1.20.0".to_owned()),
            },
        )
        .expect("cpe must parse");
        assert_eq!(parsed.vendor, "nginx");
        assert_eq!(parsed.product, "nginx");
        assert_eq!(parsed.versions.end_excluding.as_deref(), Some("1.20.0"));

        assert!(affected_product_from_cpe("not-a-cpe", VersionBounds::default()).is_none());
    }
}
