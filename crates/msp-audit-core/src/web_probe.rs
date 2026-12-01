








use std::io::Read;
use std::sync::OnceLock;

use url::Url;


const MAX_WEB_BODY_BYTES: usize = 256 * 1024;

const WEB_PROBE_TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);

const WEB_PROBE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

const MAX_PARAM_PROBES: usize = 8;

const MAX_CRED_ATTEMPTS_PER_PANEL: usize = 300;

const MAX_BASIC_AUTH_ATTEMPTS: usize = 100;

const MAX_LOGIN_PANELS: usize = 2;

const MAX_EXPOSED_PATHS: usize = 16;


const XSS_MARKER: &str = "astrion7qz<>()\"'";


const DEFAULT_CRED_USERS: [&str; 12] = [
    "admin",
    "administrator",
    "root",
    "user",
    "test",
    "guest",
    "operator",
    "supervisor",
    "manager",
    "support",
    "sysadmin",
    "demo",
];


const DEFAULT_CRED_PASSWORDS: [&str; 25] = [
    "admin",
    "password",
    "123456",
    "12345",
    "12345678",
    "123456789",
    "1234567890",
    "admin123",
    "root",
    "toor",
    "pass",
    "test",
    "guest",
    "qwerty",
    "changeme",
    "letmein",
    "abc123",
    "password1",
    "P@ssw0rd",
    "admin@123",
    "1111",
    "0000",
    "secret",
    "default",
    "manager",
];


const EXPOSED_PATH_SIGNATURES: [(&str, &[&str]); 14] = [
    ("/.git/HEAD", &["ref: refs/"]),
    ("/.git/config", &["[core]", "[remote"]),
    (
        "/.env",
        &["DB_", "APP_KEY", "SECRET", "API_KEY", "PASSWORD="],
    ),
    ("/.env.local", &["DB_", "APP_KEY", "SECRET", "API_KEY"]),
    ("/backup.zip", &["PK"]),
    ("/site.zip", &["PK"]),
    ("/dump.sql", &["CREATE TABLE", "INSERT INTO"]),
    ("/db.sql", &["CREATE TABLE", "INSERT INTO"]),
    ("/wp-config.php.bak", &["DB_NAME", "<?php"]),
    ("/.htaccess", &["RewriteRule", "Deny from"]),
    ("/web.config", &["<configuration"]),
    ("/.DS_Store", &["Bud1"]),
    ("/.svn/wc.db", &["SQLite format 3"]),
    ("/actuator/health", &["\"status\"", "\"UP\""]),
];


const LOGIN_PANEL_PATHS: [&str; 6] = [
    "/admin",
    "/admin/login",
    "/wp-admin",
    "/management",
    "/login",
    "/administrator",
];


const SQL_ERROR_SIGNATURES: [&str; 12] = [
    "sql syntax",
    "syntax error",
    "unclosed quotation",
    "unterminated string",
    "mysql_fetch",
    "warning: mysql",
    "psql:",
    "sqlite3.",
    "sqlite_error",
    "odbc driver",
    "ora-00933",
    "ora-01756",
];


const LOGIN_FAILURE_MARKERS: [&str; 8] = [
    "invalid",
    "incorrect",
    "wrong password",
    "failed",
    "denied",
    "неверн",
    "ошибка",
    "login failed",
];

static WEB_PROBE_CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();
static EXPLOIT_CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();


pub fn exploit_client() -> &'static reqwest::blocking::Client {
    EXPLOIT_CLIENT.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(10))
            .connect_timeout(WEB_PROBE_CONNECT_TIMEOUT)
            .no_proxy()
            .no_hickory_dns()
            .http1_only()
            .http1_max_headers(64)
            .referer(false)
            .retry(reqwest::retry::never())
            .build()
            .expect("exploit client builds with static options")
    })
}


pub fn sql_error_signature_present(lower_text: &str) -> bool {
    SQL_ERROR_SIGNATURES
        .iter()
        .any(|signature| lower_text.contains(signature))
}


fn web_probe_client() -> &'static reqwest::blocking::Client {
    WEB_PROBE_CLIENT.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(2))
            .timeout(WEB_PROBE_TOTAL_TIMEOUT)
            .connect_timeout(WEB_PROBE_CONNECT_TIMEOUT)
            .no_proxy()
            .no_hickory_dns()
            .http1_only()
            .http1_max_headers(64)
            .referer(false)
            .retry(reqwest::retry::never())
            .user_agent("Astrion/0.1 web-probe")
            .build()
            .expect("web probe client builds with static options")
    })
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebPageResponse {

    pub status: u16,

    pub headers: Vec<(String, String)>,

    pub body: Vec<u8>,
}

impl WebPageResponse {

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }


    pub fn is_html(&self) -> bool {
        let text = self.body_text();
        let lower = text.to_ascii_lowercase();
        lower.contains("<html") || lower.contains("<!doctype html") || lower.contains("<form")
    }
}


fn response_header(response: &WebPageResponse, name: &str) -> Option<String> {
    response
        .headers
        .iter()
        .find(|(header_name, _)| header_name == name)
        .map(|(_, value)| value.clone())
}


pub fn fetch_web_page(url: &str) -> Option<WebPageResponse> {
    let response = web_probe_client()
        .get(url)
        .header(reqwest::header::ACCEPT, "*/*")
        .send()
        .ok()?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str().to_ascii_lowercase();
            let value = value.to_str().ok()?.to_owned();
            matches!(
                name.as_str(),
                "content-type" | "www-authenticate" | "location" | "server"
            )
            .then_some((name, value))
        })
        .collect();
    let mut body = Vec::new();
    let mut limited = response.take((MAX_WEB_BODY_BYTES + 1) as u64);
    let _ = limited.read_to_end(&mut body);
    body.truncate(MAX_WEB_BODY_BYTES);
    Some(WebPageResponse {
        status,
        headers,
        body,
    })
}


fn post_or_basic(
    url: &str,
    form: Option<&[(String, String)]>,
    basic: Option<(&str, &str)>,
) -> Option<WebPageResponse> {
    let mut request = web_probe_client()
        .post(url)
        .header(reqwest::header::ACCEPT, "*/*");
    if let Some((user, password)) = basic {
        request = request.header(
            reqwest::header::AUTHORIZATION,
            basic_auth_value(user, password),
        );
    }
    if let Some(form) = form {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in form {
            serializer.append_pair(name, value);
        }
        request = request
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(serializer.finish());
    } else {
        request = request.header(reqwest::header::CONTENT_LENGTH, "0");
    }
    let response = request.send().ok()?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str().to_ascii_lowercase();
            let value = value.to_str().ok()?.to_owned();
            matches!(
                name.as_str(),
                "content-type" | "www-authenticate" | "location"
            )
            .then_some((name, value))
        })
        .collect();
    let mut body = Vec::new();
    let mut limited = response.take((MAX_WEB_BODY_BYTES + 1) as u64);
    let _ = limited.read_to_end(&mut body);
    body.truncate(MAX_WEB_BODY_BYTES);
    Some(WebPageResponse {
        status,
        headers,
        body,
    })
}


fn basic_auth_value(user: &str, password: &str) -> String {
    let raw = format!("{user}:{password}");
    format!("Basic {}", base64_encode(raw.as_bytes()))
}


fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        output.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        output.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            output.push(ALPHABET[(triple >> 6) as usize & 63] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(ALPHABET[triple as usize & 63] as char);
        } else {
            output.push('=');
        }
    }
    output
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedFileEvidence {

    pub path: String,

    pub status: Option<u16>,

    pub signature: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamProbeEvidence {

    pub probe_url: String,

    pub param: String,

    pub status: Option<u16>,

    pub indicator: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginTargetEvidence {

    pub page_url: String,

    pub action: String,

    pub method: String,

    pub username_field: String,

    pub password_field: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultCredHit {

    pub panel_url: String,

    pub username: String,

    pub password: String,

    pub via: &'static str,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebProbeEvidence {

    pub target_url: String,

    pub host: String,

    pub exposed: Vec<ExposedFileEvidence>,

    pub sqli: Vec<ParamProbeEvidence>,

    pub xss: Vec<ParamProbeEvidence>,

    pub logins: Vec<LoginTargetEvidence>,

    pub default_creds: Vec<DefaultCredHit>,
}





pub fn run_web_probe<G>(authorized_url: &str, gate: G) -> Result<WebProbeEvidence, String>
where
    G: Fn() -> Result<(), String>,
{
    let normalized =
        crate::validation::normalize_target(crate::model::TargetKind::Url, authorized_url)
            .map_err(|error| error.to_string())?;
    if normalized != authorized_url {
        return Err("Для веб-проверки требуется точный нормализованный URL из scope.".to_owned());
    }
    let url = Url::parse(&normalized).map_err(|_| "URL больше нельзя разобрать.".to_owned())?;
    let host = url
        .host_str()
        .ok_or_else(|| "В URL отсутствует хост.".to_owned())?
        .to_owned();

    gate()?;
    let exposed = probe_exposed_files(&normalized);

    let query_params: Vec<String> = url
        .query_pairs()
        .map(|(name, _)| name.into_owned())
        .take(MAX_PARAM_PROBES)
        .collect();

    gate()?;
    let sqli = if query_params.is_empty() {
        Vec::new()
    } else {
        probe_sqli(&url, &query_params)
    };

    gate()?;
    let xss = if query_params.is_empty() {
        Vec::new()
    } else {
        probe_xss_reflection(&url, &query_params)
    };

    gate()?;
    let logins = discover_login_panels(&normalized);

    gate()?;
    let mut default_creds = Vec::new();
    for login in logins.iter().take(MAX_LOGIN_PANELS) {
        if login.method.eq_ignore_ascii_case("post") {
            default_creds.extend(probe_form_credentials(&normalized, login));
        }
    }

    if let Some(basic_hits) = probe_basic_auth(&normalized) {
        default_creds.extend(basic_hits);
    }

    Ok(WebProbeEvidence {
        target_url: normalized,
        host,
        exposed,
        sqli,
        xss,
        logins,
        default_creds,
    })
}


fn probe_exposed_files(base_url: &str) -> Vec<ExposedFileEvidence> {
    let mut evidence = Vec::new();
    for (path, signatures) in EXPOSED_PATH_SIGNATURES {
        if evidence.len() >= MAX_EXPOSED_PATHS {
            break;
        }
        let probe_url = format!("{}{}", base_url.trim_end_matches('/'), path);
        let Some(response) = fetch_web_page(&probe_url) else {
            evidence.push(ExposedFileEvidence {
                path: path.to_owned(),
                status: None,
                signature: None,
            });
            continue;
        };
        let body = response.body_text();
        let signature = if (200..300).contains(&response.status) {
            signatures
                .iter()
                .find(|candidate| body.contains(*candidate))
                .map(|found| (*found).to_owned())
        } else {
            None
        };
        evidence.push(ExposedFileEvidence {
            path: path.to_owned(),
            status: Some(response.status),
            signature,
        });
    }
    evidence
}


fn url_with_param(base: &Url, param: &str, value: &str) -> Option<String> {
    let mut probe = base.clone();
    let pairs: Vec<(String, String)> = probe
        .query_pairs()
        .map(|(name, existing)| {
            if name == param {
                (name.into_owned(), value.to_owned())
            } else {
                (name.into_owned(), existing.into_owned())
            }
        })
        .collect();
    {
        let mut serializer = probe.query_pairs_mut();
        serializer.clear();
        for (name, value) in pairs {
            serializer.append_pair(&name, &value);
        }
    }
    Some(probe.to_string())
}


fn probe_sqli(base: &Url, params: &[String]) -> Vec<ParamProbeEvidence> {
    let mut evidence = Vec::new();
    for param in params.iter().take(MAX_PARAM_PROBES) {
        let Some(current) = base.query_pairs().find(|(name, _)| name == param) else {
            continue;
        };
        let payload = format!("{}'", current.1);
        let Some(probe_url) = url_with_param(base, param, &payload) else {
            continue;
        };
        let Some(response) = fetch_web_page(&probe_url) else {
            evidence.push(ParamProbeEvidence {
                probe_url,
                param: param.clone(),
                status: None,
                indicator: None,
            });
            continue;
        };
        let body = response.body_text().to_ascii_lowercase();
        let indicator = if (200..500).contains(&response.status) {
            SQL_ERROR_SIGNATURES
                .iter()
                .find(|candidate| body.contains(*candidate))
                .map(|found| (*found).to_owned())
        } else {
            None
        };
        evidence.push(ParamProbeEvidence {
            probe_url,
            param: param.clone(),
            status: Some(response.status),
            indicator,
        });
    }
    evidence
}


fn probe_xss_reflection(base: &Url, params: &[String]) -> Vec<ParamProbeEvidence> {
    let mut evidence = Vec::new();
    for param in params.iter().take(MAX_PARAM_PROBES) {
        let Some(probe_url) = url_with_param(base, param, XSS_MARKER) else {
            continue;
        };
        let Some(response) = fetch_web_page(&probe_url) else {
            evidence.push(ParamProbeEvidence {
                probe_url,
                param: param.clone(),
                status: None,
                indicator: None,
            });
            continue;
        };
        let body = response.body_text();
        let escaped = body.contains("astrion7qz&lt;");
        let raw = body.contains("astrion7qz<");
        let indicator = if escaped {
            Some("значение отражается в HTML-экранированном виде".to_owned())
        } else if raw {
            Some("значение отражается в ответе без экранирования".to_owned())
        } else {
            None
        };
        evidence.push(ParamProbeEvidence {
            probe_url,
            param: param.clone(),
            status: Some(response.status),
            indicator,
        });
    }
    evidence
}


fn discover_login_panels(base_url: &str) -> Vec<LoginTargetEvidence> {
    let mut candidates: Vec<String> = vec![base_url.to_owned()];
    for path in LOGIN_PANEL_PATHS {
        candidates.push(format!("{}{}", base_url.trim_end_matches('/'), path));
    }
    let mut logins = Vec::new();
    for page_url in candidates {
        if logins.len() >= MAX_LOGIN_PANELS {
            break;
        }
        let Some(response) = fetch_web_page(&page_url) else {
            continue;
        };
        if !(200..300).contains(&response.status) || !response.is_html() {
            continue;
        }
        if let Some(login) = parse_login_form(&page_url, &response.body_text()) {
            logins.push(login);
        }
    }
    logins
}


fn parse_login_form(page_url: &str, html: &str) -> Option<LoginTargetEvidence> {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(form_start) = lower[search_from..].find("<form") {
        let absolute_start = search_from + form_start;
        let form_end = lower[absolute_start..]
            .find("</form>")
            .map(|end| absolute_start + end)
            .unwrap_or(lower.len());
        let form = &html[absolute_start..form_end];
        let form_lower = form.to_ascii_lowercase();
        if form_lower.contains("type=\"password\"") || form_lower.contains("type='password'") {
            let action = extract_attribute(form, "action").unwrap_or_default();
            let method = extract_attribute(form, "method")
                .unwrap_or_else(|| "post".to_owned())
                .to_ascii_uppercase();
            let action_url = resolve_action(page_url, &action);
            if let Some((username_field, password_field)) = form_field_names(form) {
                return Some(LoginTargetEvidence {
                    page_url: page_url.to_owned(),
                    action: action_url,
                    method,
                    username_field,
                    password_field,
                });
            }
        }
        search_from = absolute_start + 5;
    }
    None
}


fn extract_attribute(fragment: &str, attribute: &str) -> Option<String> {
    let lower = fragment.to_ascii_lowercase();
    let needle = format!("{attribute}=");
    let position = lower.find(&needle)?;
    let rest = &fragment[position + needle.len()..];
    let rest = rest.trim_start();
    let quote = rest.chars().next()?;
    if quote == '"' || quote == '\'' {
        let value: String = rest[1..].chars().take_while(|c| *c != quote).collect();
        Some(value)
    } else {
        let value: String = rest
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '>')
            .collect();
        Some(value)
    }
}


fn form_field_names(form: &str) -> Option<(String, String)> {
    let mut username_field = None;
    let mut password_field = None;
    let lower = form.to_ascii_lowercase();
    let mut cursor = 0;
    while let Some(input_start) = lower[cursor..].find("<input") {
        let absolute = cursor + input_start;
        let tag_end = lower[absolute..]
            .find('>')
            .map(|end| absolute + end)
            .unwrap_or(lower.len());
        let tag = &form[absolute..tag_end];
        let name = extract_attribute(tag, "name").unwrap_or_default();
        let input_type = extract_attribute(tag, "type")
            .unwrap_or_else(|| "text".to_owned())
            .to_ascii_lowercase();
        if !name.is_empty() {
            match input_type.as_str() {
                "password" => {
                    password_field.get_or_insert_with(|| name.clone());
                }
                "hidden" | "submit" | "checkbox" | "radio" | "file" | "button" | "image" => {}
                _ => {
                    username_field.get_or_insert_with(|| name.clone());
                }
            }
        }
        cursor = absolute + 6;
        if username_field.is_some() && password_field.is_some() {
            break;
        }
    }
    match (username_field, password_field) {
        (Some(user), Some(pass)) => Some((user, pass)),

        (None, Some(pass)) => Some(("admin".to_owned(), pass)),
        _ => None,
    }
}


fn resolve_action(page_url: &str, action: &str) -> String {
    let action = action.trim();
    if action.is_empty() {
        return page_url.to_owned();
    }
    match Url::parse(page_url)
        .ok()
        .and_then(|base| base.join(action).ok())
    {
        Some(joined) => joined.to_string(),
        None => page_url.to_owned(),
    }
}


fn login_success_suspected(response: &WebPageResponse) -> bool {
    let body = response.body_text().to_ascii_lowercase();
    let error_marker = LOGIN_FAILURE_MARKERS
        .iter()
        .any(|marker| body.contains(marker));
    let has_password_input = body.contains("type=\"password\"");
    (300..=399).contains(&response.status) && !error_marker
        || ((200..300).contains(&response.status) && !has_password_input && !error_marker)
}


fn probe_form_credentials(base_url: &str, login: &LoginTargetEvidence) -> Vec<DefaultCredHit> {
    let mut hits = Vec::new();
    let mut attempts = 0usize;
    'outer: for user in DEFAULT_CRED_USERS {
        for password in DEFAULT_CRED_PASSWORDS {
            if attempts >= MAX_CRED_ATTEMPTS_PER_PANEL || hits.len() >= 3 {
                break 'outer;
            }
            attempts += 1;
            let form: Vec<(String, String)> = vec![
                (login.username_field.clone(), user.to_owned()),
                (login.password_field.clone(), password.to_owned()),
            ];
            let Some(response) = post_or_basic(&login.action, Some(&form), None) else {
                break 'outer;
            };
            if login_success_suspected(&response) {
                hits.push(DefaultCredHit {
                    panel_url: login.page_url.clone(),
                    username: user.to_owned(),
                    password: password.to_owned(),
                    via: "form",
                });

                break 'outer;
            }
        }
    }
    let _ = base_url;
    hits
}


fn probe_basic_auth(base_url: &str) -> Option<Vec<DefaultCredHit>> {
    let response = fetch_web_page(base_url)?;
    if response.status != 401 {
        return None;
    }
    let authenticate = response_header(&response, "www-authenticate")?;
    if !authenticate.to_ascii_lowercase().starts_with("basic") {
        return None;
    }
    let mut hits = Vec::new();
    let mut attempts = 0usize;
    'outer: for user in DEFAULT_CRED_USERS.iter().take(4) {
        for password in DEFAULT_CRED_PASSWORDS.iter().take(25) {
            if attempts >= MAX_BASIC_AUTH_ATTEMPTS || hits.len() >= 3 {
                break 'outer;
            }
            attempts += 1;
            let Some(response) = post_or_basic(base_url, None, Some((user, password))) else {
                break 'outer;
            };
            if (200..300).contains(&response.status) {
                hits.push(DefaultCredHit {
                    panel_url: base_url.to_owned(),
                    username: (*user).to_owned(),
                    password: (*password).to_owned(),
                    via: "basic",
                });
                break 'outer;
            }
        }
    }
    Some(hits)
}

#[cfg(test)]
mod tests {
    use super::{
        base64_encode, extract_attribute, fetch_web_page, form_field_names, parse_login_form,
        resolve_action, url_with_param,
    };
    use url::Url;

    #[test]
    fn base64_encoder_matches_known_vectors() {
        assert_eq!(base64_encode(b"admin:admin"), "YWRtaW46YWRtaW4=");
        assert_eq!(base64_encode(b"user"), "dXNlcg==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
    }

    #[test]
    fn url_with_param_replaces_only_target_parameter() {
        let base = Url::parse("https://example.org/item?id=123&lang=en").expect("url");
        let probe = url_with_param(&base, "id", "124'").expect("probe url");
        assert_eq!(probe, "https://example.org/item?id=124%27&lang=en");
    }

    #[test]
    fn login_form_parser_extracts_action_and_fields() {
        let html = r#"<html><form action="/do_login" method="post">
            <input type="text" name="user_name">
            <input type="hidden" name="csrf" value="x">
            <input type="password" name="user_pass">
            <input type="submit" value="Go">
        </form></html>"#;
        let login = parse_login_form("https://example.org/admin", html).expect("login form");
        assert_eq!(login.action, "https://example.org/do_login");
        assert_eq!(login.method, "POST");
        assert_eq!(login.username_field, "user_name");
        assert_eq!(login.password_field, "user_pass");
    }

    #[test]
    fn form_without_action_resolves_to_page_url() {
        assert_eq!(
            resolve_action("https://example.org/admin", ""),
            "https://example.org/admin"
        );
        assert_eq!(
            resolve_action("https://example.org/admin", "../login"),
            "https://example.org/login"
        );
    }

    #[test]
    fn attribute_extractor_handles_quotes() {
        assert_eq!(
            extract_attribute(r#"<input type="password" name="pass">"#, "name"),
            Some("pass".to_owned())
        );
        assert_eq!(
            extract_attribute("<form method=post>", "method"),
            Some("post".to_owned())
        );
    }

    #[test]
    fn form_field_names_falls_back_to_admin_without_text_input() {
        let fields = form_field_names(r#"<input type="password" name="pwd">"#);
        assert_eq!(fields, Some(("admin".to_owned(), "pwd".to_owned())));
    }

    #[test]
    fn fetch_web_page_handles_unreachable_host_as_none() {
        assert!(fetch_web_page("https://invalid.invalid/").is_none());
    }
}
