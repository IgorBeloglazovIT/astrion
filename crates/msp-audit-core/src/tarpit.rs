







use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;


pub const TARPIT_BANNER_WINDOW: Duration = Duration::from_secs(2);

pub const TARPIT_HANG_WINDOW: Duration = Duration::from_secs(5);

pub const TARPIT_DEFAULT_THRESHOLD: u8 = 2;

pub const TARPIT_BANNER_MAX_BYTES: usize = 1024;


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TarpitScore {
    score: u8,
    reasons: Vec<String>,
}

impl TarpitScore {

    pub fn new() -> Self {
        Self::default()
    }


    pub fn add(&mut self, points: u8, reason: impl Into<String>) {
        self.score = self.score.saturating_add(points);
        self.reasons.push(reason.into());
    }


    pub fn score(&self) -> u8 {
        self.score
    }


    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }
}


pub fn is_tarpit(score: &TarpitScore, threshold: u8) -> bool {
    score.score() >= threshold
}





pub fn is_junk_banner(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(TARPIT_BANNER_MAX_BYTES)];
    let junk = sample
        .iter()
        .filter(|byte| {
            let byte = **byte;
            byte == 0 || (byte < 0x20 && byte != b'\r' && byte != b'\n' && byte != b'\t')
        })
        .count();
    junk * 10 > sample.len() * 4
}


#[derive(Debug, Default)]
pub struct BackoffState {
    probes: AtomicU64,
    resets: AtomicU64,
}

impl BackoffState {

    pub fn new() -> Self {
        Self::default()
    }


    pub fn record_probe(&self) {
        self.probes.fetch_add(1, Ordering::Relaxed);
    }


    pub fn record_reset(&self) {
        self.resets.fetch_add(1, Ordering::Relaxed);
    }






    pub fn delay(&self) -> Duration {
        let probes = self.probes.load(Ordering::Relaxed);
        let resets = self.resets.load(Ordering::Relaxed);
        if resets < 5 {
            return Duration::ZERO;
        }
        let ratio = resets as f64 / probes.max(1) as f64;
        if ratio >= 0.75 {
            Duration::from_millis(500)
        } else if ratio >= 0.5 {
            Duration::from_millis(200)
        } else if ratio >= 0.3 {
            Duration::from_millis(80)
        } else {
            Duration::ZERO
        }
    }
}




pub fn partition_tarpit(
    ports: Vec<crate::network::IpPortEvidence>,
    threshold: u8,
) -> (
    Vec<crate::network::IpPortEvidence>,
    Vec<crate::network::IpPortEvidence>,
) {
    let mut main = Vec::new();
    let mut hidden = Vec::new();
    for port in ports {
        if port.tarpit && port.tarpit_score >= threshold {
            hidden.push(port);
        } else {
            main.push(port);
        }
    }
    (main, hidden)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        is_junk_banner, is_tarpit, partition_tarpit, BackoffState, TarpitScore,
        TARPIT_DEFAULT_THRESHOLD,
    };

    #[test]
    fn score_accumulates_points_and_reasons() {
        let mut score = TarpitScore::new();
        assert_eq!(score.score(), 0);
        score.add(1, "нет баннера");
        score.add(2, "зависание");
        assert_eq!(score.score(), 3);
        assert_eq!(score.reasons().len(), 2);
        assert!(is_tarpit(&score, TARPIT_DEFAULT_THRESHOLD));
        assert!(!is_tarpit(&score, 4));
    }

    #[test]
    fn junk_banner_detects_binary_garbage() {
        assert!(is_junk_banner(&[0x01, 0x02, 0x03, 0xFF, 0x00, 0x07]));
        assert!(!is_junk_banner(b"SSH-2.0-OpenSSH_9.6p1\r\n"));
        assert!(!is_junk_banner(b"220 vsftpd 3.0.3\r\n"));
        assert!(!is_junk_banner(b"HTTP/1.0 200 OK\r\n"));
        assert!(!is_junk_banner(&[]));
    }

    #[test]
    fn backoff_delay_grows_with_reset_ratio() {
        let backoff = BackoffState::new();
        assert_eq!(backoff.delay(), Duration::ZERO);
        for _ in 0..5 {
            backoff.record_probe();
            backoff.record_reset();
        }
        assert_eq!(backoff.delay(), Duration::from_millis(500));
        let backoff = BackoffState::new();
        for _ in 0..10 {
            backoff.record_probe();
        }
        for _ in 0..5 {
            backoff.record_reset();
        }
        assert_eq!(backoff.delay(), Duration::from_millis(200));
        let backoff = BackoffState::new();
        for _ in 0..10 {
            backoff.record_probe();
        }
        for _ in 0..3 {
            backoff.record_reset();
        }
        assert_eq!(backoff.delay(), Duration::ZERO);
    }

    #[test]
    fn partition_moves_only_tarpit_ports() {
        let normal = crate::network::IpPortEvidence {
            port: 80,
            open: true,
            service: "http".to_owned(),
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
        };
        let mut trap = normal.clone();
        trap.port = 23;
        trap.tarpit = true;
        trap.tarpit_score = 3;
        trap.tarpit_reasons = vec!["нет баннера".to_owned(), "зависание".to_owned()];
        let (main, hidden) = partition_tarpit(vec![normal.clone(), trap], 2);
        assert_eq!(main.len(), 1);
        assert_eq!(main[0].port, 80);
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].port, 23);

        let (main, hidden) = partition_tarpit(vec![normal], 5);
        assert_eq!(main.len(), 1);
        assert!(hidden.is_empty());
    }
}
