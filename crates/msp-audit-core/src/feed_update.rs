




use std::io::Read;
use std::sync::OnceLock;
use std::time::Duration;

use crate::db::Database;
use crate::feeds::FeedSource;

const NVD_API_BASE: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const NVD_RESULTS_PER_PAGE: usize = 2000;
const NVD_MAX_PAGES: usize = 30;
const NVD_PAGE_DELAY_WITHOUT_KEY: Duration = Duration::from_secs(6);
const NVD_PAGE_DELAY_WITH_KEY: Duration = Duration::from_millis(1200);
const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;

static FEED_HTTP_CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();


fn feed_http_client(api_key: Option<&str>) -> &'static reqwest::blocking::Client {
    FEED_HTTP_CLIENT.get_or_init(|| {
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(10))
            .no_proxy()
            .user_agent("Astrion/0.1 feed-update");
        if let Some(key) = api_key.filter(|key| !key.trim().is_empty()) {
            let mut headers = reqwest::header::HeaderMap::new();
            if let Ok(value) = reqwest::header::HeaderValue::from_str(key.trim()) {
                headers.insert("apiKey", value);
            }
            builder = builder.default_headers(headers);
        }
        builder.build().expect("feed http client builds")
    })
}


#[derive(Debug, Clone)]
pub struct FeedUpdateSummary {

    pub source: &'static str,

    pub imported: usize,

    pub requests: usize,

    pub message: String,
}


pub fn update_nvd_online(
    database: &Database,
    api_key: Option<&str>,
    actor: &str,
) -> Result<FeedUpdateSummary, String> {
    let client = feed_http_client(api_key);
    let delay = if api_key.map(|key| !key.trim().is_empty()).unwrap_or(false) {
        NVD_PAGE_DELAY_WITH_KEY
    } else {
        NVD_PAGE_DELAY_WITHOUT_KEY
    };


    let since = database
        .feed_last_success("nvd")
        .unwrap_or(None)
        .unwrap_or_else(|| now_unix() - 7 * 86_400);
    let since = since.min(now_unix() - 60);
    let end = now_unix();
    let start_iso = iso8601(since);
    let end_iso = iso8601(end);

    let mut start_index = 0usize;
    let mut total = usize::MAX;
    let mut imported = 0usize;
    let mut requests = 0usize;
    while start_index < total && requests < NVD_MAX_PAGES {
        let url = format!(
            "{NVD_API_BASE}?lastModStartDate={start_iso}&lastModEndDate={end_iso}\
             &resultsPerPage={NVD_RESULTS_PER_PAGE}&startIndex={start_index}"
        );
        let response = client
            .get(&url)
            .send()
            .map_err(|error| format!("NVD недоступен: {error}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "NVD вернул статус {}; при отсутствии ключа лимит 5 запросов за 30 секунд",
                response.status()
            ));
        }
        let mut bytes = Vec::new();
        let mut limited = response.take((MAX_FEED_BYTES + 1) as u64);
        limited
            .read_to_end(&mut bytes)
            .map_err(|error| format!("Не удалось прочитать ответ NVD: {error}"))?;
        if bytes.len() > MAX_FEED_BYTES {
            return Err("Ответ NVD превышает лимит 64 МиБ".to_owned());
        }

        if requests == 0 {
            if let Ok(document) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                total = document
                    .get("totalResults")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
            }
        }

        let summary = database
            .import_feed_bytes(FeedSource::Nvd, &bytes, actor)
            .map_err(|error| format!("Не удалось импортировать страницу NVD: {error}"))?;
        imported += summary.record_count;
        requests += 1;
        start_index += NVD_RESULTS_PER_PAGE;
        if start_index < total {
            std::thread::sleep(delay);
        }
    }

    Ok(FeedUpdateSummary {
        source: "nvd",
        imported,
        requests,
        message: format!("NVD инкрементально: {imported} CVE за {requests} запросов"),
    })
}


pub fn update_kev_online(database: &Database, actor: &str) -> Result<FeedUpdateSummary, String> {
    let client = feed_http_client(None);
    let response = client
        .get(KEV_URL)
        .send()
        .map_err(|error| format!("KEV недоступен: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("KEV вернул статус {}", response.status()));
    }
    let mut bytes = Vec::new();
    let mut limited = response.take((MAX_FEED_BYTES + 1) as u64);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Не удалось прочитать KEV: {error}"))?;
    let summary = database
        .import_feed_bytes(FeedSource::Kev, &bytes, actor)
        .map_err(|error| format!("Не удалось импортировать KEV: {error}"))?;
    Ok(FeedUpdateSummary {
        source: "kev",
        imported: summary.record_count,
        requests: 1,
        message: format!("KEV обновлён: {} записей", summary.record_count),
    })
}


pub fn update_feeds_online(
    database: &Database,
    api_key: Option<&str>,
    actor: &str,
) -> Vec<FeedUpdateSummary> {
    let mut summaries = Vec::new();
    match update_nvd_online(database, api_key, actor) {
        Ok(summary) => summaries.push(summary),
        Err(message) => summaries.push(FeedUpdateSummary {
            source: "nvd",
            imported: 0,
            requests: 0,
            message,
        }),
    }
    match update_kev_online(database, actor) {
        Ok(summary) => summaries.push(summary),
        Err(message) => summaries.push(FeedUpdateSummary {
            source: "kev",
            imported: 0,
            requests: 0,
            message,
        }),
    }
    summaries
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}


fn iso8601(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}
