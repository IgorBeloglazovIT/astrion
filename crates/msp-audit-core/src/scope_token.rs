







use std::io::Read;
use url::Url;


pub const VERIFICATION_PATH: &str = "/.well-known/security-audit.txt";


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStatus {

    Verified,

    Unavailable,

    Missing,

    Mismatch,
}

impl TokenStatus {

    pub fn allows_active(self) -> bool {
        self == Self::Verified
    }


    pub fn describe(self) -> &'static str {
        match self {
            Self::Verified => "токен подтверждён",
            Self::Unavailable => "файл маркера недоступен",
            Self::Missing => "токен отсутствует в файле",
            Self::Mismatch => "токен не совпал — цель сменила владельца",
        }
    }
}






pub fn verify_scope_token(
    address: std::net::IpAddr,
    port: u16,
    host: &str,
    expected_token: &str,
    data_dir: Option<&std::path::Path>,
) -> TokenStatus {
    if !crate::kill_switch::active_action_allowed(data_dir) {
        return TokenStatus::Unavailable;
    }
    let token = expected_token.trim();
    if token.is_empty() {
        return TokenStatus::Unavailable;
    }
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{address}:{port}{}", VERIFICATION_PATH);
        let Some(client) = verification_client() else {
            return TokenStatus::Unavailable;
        };
        let response = client
            .get(&url)
            .header(reqwest::header::HOST, host)
            .header(reqwest::header::ACCEPT, "text/plain")
            .send();
        let Ok(response) = response else {
            continue;
        };
        if !response.status().is_success() {
            continue;
        }
        let mut body = Vec::new();
        let mut limited = response.take(64 * 1024 + 1);
        if limited.read_to_end(&mut body).is_err() {
            return TokenStatus::Unavailable;
        }
        let text = String::from_utf8_lossy(&body);
        return if text.contains(token) {
            TokenStatus::Verified
        } else {
            TokenStatus::Missing
        };
    }

    TokenStatus::Unavailable
}


pub fn body_looks_like_token_file(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    !(lower.contains("<html") || lower.contains("<!doctype"))
}


fn verification_client() -> Option<reqwest::blocking::Client> {
    static CLIENT: std::sync::OnceLock<reqwest::blocking::Client> = std::sync::OnceLock::new();
    Some(
        CLIENT
            .get_or_init(|| {
                reqwest::blocking::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(std::time::Duration::from_secs(5))
                    .connect_timeout(std::time::Duration::from_secs(3))
                    .no_proxy()
                    .no_hickory_dns()
                    .http1_only()
                    .user_agent("Astrion/0.1 scope-verification")
                    .build()
                    .expect("verification client builds")
            })
            .clone(),
    )
}


pub fn verification_url(host_or_ip: &str) -> String {
    if let Ok(url) = Url::parse(&format!("https://{host_or_ip}")) {
        if let Ok(joined) = url.join(VERIFICATION_PATH) {
            return joined.to_string();
        }
    }
    format!("https://{host_or_ip}{VERIFICATION_PATH}")
}

#[cfg(test)]
mod tests {
    use super::{body_looks_like_token_file, verification_url};

    #[test]
    fn html_body_is_not_a_token_file() {
        assert!(!body_looks_like_token_file(
            "<!DOCTYPE html><html><body>404</body></html>"
        ));
        assert!(body_looks_like_token_file("astrion-token=REQ-1042\n"));
    }

    #[test]
    fn verification_url_appends_well_known_path() {
        assert_eq!(
            verification_url("example.org"),
            "https://example.org/.well-known/security-audit.txt"
        );
    }
}
