








use std::io::Read;
use std::time::Duration;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationTicket {

    pub rule_id: String,

    pub description: String,

    pub applied_at: i64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {

    Healthy,

    Broken,

    Unknown,
}


pub struct CloudflareRemediation<'a> {

    pub api_token: &'a str,

    pub zone_id: &'a str,

    pub database: Option<&'a crate::db::Database>,
}

impl<'a> CloudflareRemediation<'a> {



    pub fn apply_admin_block(&self) -> Result<RemediationTicket, String> {
        let body = serde_json::json!({
            "filter": {
                "expression": r#"(http.request.uri.path contains "/admin")"#,
                "paused": false
            },
            "action": "block",
            "description": "Astrion auto-remediation: block /admin"
        });
        let (status, body_bytes) = self.request(
            "POST",
            &format!(
                "https://api.cloudflare.com/client/v4/zones/{}/firewall/rules",
                self.zone_id
            ),
            Some(body),
        )?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "Cloudflare вернул {status}: {}",
                truncate(&body_bytes, 200)
            ));
        }
        let rule_id = serde_json::from_slice::<serde_json::Value>(&body_bytes)
            .ok()
            .and_then(|value| value["result"]["id"].as_str().map(str::to_owned))
            .ok_or_else(|| "Cloudflare не вернул id правила".to_owned())?;
        Ok(RemediationTicket {
            rule_id,
            description: "Cloudflare WAF: block /admin".to_owned(),
            applied_at: now_unix(),
        })
    }


    pub fn rollback(&self, ticket: &RemediationTicket) -> Result<(), String> {
        let (status, body_bytes) = self.request(
            "DELETE",
            &format!(
                "https://api.cloudflare.com/client/v4/zones/{}/firewall/rules/{}",
                self.zone_id, ticket.rule_id
            ),
            None,
        )?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "Cloudflare rollback вернул {status}: {}",
                truncate(&body_bytes, 200)
            ));
        }
        Ok(())
    }

    fn request(
        &self,
        method: &str,
        url: &str,
        json_body: Option<serde_json::Value>,
    ) -> Result<(u16, Vec<u8>), String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .map_err(|error| format!("клиент Cloudflare: {error}"))?;
        let mut request = match method {
            "POST" => client.post(url),
            "DELETE" => client.delete(url),
            _ => client.get(url),
        };
        request = request
            .header("Authorization", format!("Bearer {}", self.api_token))
            .header("Content-Type", "application/json");
        if let Some(body) = json_body {
            request = request
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(&body).map_err(|error| format!("json: {error}"))?);
        }
        let response = request.send().map_err(|error| format!("сеть: {error}"))?;
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        let mut limited = response.take(256 * 1024);
        limited
            .read_to_end(&mut bytes)
            .map_err(|error| format!("чтение ответа: {error}"))?;
        if let Some(database) = self.database {
            let _ = database.legal_log_append(
                "auto_remediation",
                &format!("cloudflare.{method}"),
                url,
                &crate::legal_log::hash_response(&bytes),
            );
        }
        Ok((status, bytes))
    }
}


pub fn check_health(address: std::net::IpAddr, port: u16, host: &str) -> HealthStatus {
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{address}:{port}/");
        let client = match reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .connect_timeout(Duration::from_secs(4))
            .no_proxy()
            .no_hickory_dns()
            .build()
        {
            Ok(client) => client,
            Err(_) => return HealthStatus::Unknown,
        };
        let Ok(response) = client.head(&url).header(reqwest::header::HOST, host).send() else {
            continue;
        };
        let status = response.status().as_u16();
        return if (500..600).contains(&status) {
            HealthStatus::Broken
        } else {
            HealthStatus::Healthy
        };
    }
    HealthStatus::Unknown
}


pub const ROLLBACK_CHECK_DELAY: Duration = Duration::from_secs(5 * 60);

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

fn truncate(bytes: &[u8], max: usize) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(max)]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{check_health, HealthStatus};
    use std::str::FromStr;

    #[test]
    fn health_check_classifies_5xx_vs_ok() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut buffer = [0u8; 256];
                    let _ = stream.read(&mut buffer);
                    let _ = stream.write_all(
                        b"HTTP/1.0 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                    drop(stream);
                });
            }
        });
        let address = std::net::IpAddr::from_str("127.0.0.1").expect("ip");
        assert_eq!(
            check_health(address, port, "127.0.0.1"),
            HealthStatus::Broken
        );
    }
}
