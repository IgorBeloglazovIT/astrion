use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::model::CheckResult;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {

    Open,

    InProgress,

    RiskAccepted,

    FalsePositive,

    Fixed,
}

impl FindingStatus {

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::RiskAccepted => "risk_accepted",
            Self::FalsePositive => "false_positive",
            Self::Fixed => "fixed",
        }
    }


    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "in_progress" => Some(Self::InProgress),
            "risk_accepted" => Some(Self::RiskAccepted),
            "false_positive" => Some(Self::FalsePositive),
            "fixed" => Some(Self::Fixed),
            _ => None,
        }
    }





    pub const fn excluded_from_score(self) -> bool {
        matches!(self, Self::FalsePositive)
    }


    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::Open => matches!(
                next,
                Self::InProgress | Self::RiskAccepted | Self::FalsePositive | Self::Fixed
            ),
            Self::InProgress => matches!(
                next,
                Self::Open | Self::RiskAccepted | Self::FalsePositive | Self::Fixed
            ),
            Self::RiskAccepted => matches!(
                next,
                Self::Open | Self::InProgress | Self::FalsePositive | Self::Fixed
            ),
            Self::FalsePositive | Self::Fixed => matches!(next, Self::Open),
        }
    }
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingDraft {

    pub client_id: String,

    pub project_id: String,

    pub asset_id: String,

    pub service_id: Option<String>,

    pub check_id: String,

    pub discriminator: String,

    pub title: String,

    pub description: String,

    pub remediation: String,

    pub base_severity: f32,

    pub risk_score: f32,

    pub confidence: f32,

    pub evidence: Value,

    pub cve_ids: Vec<String>,

    pub due_at: Option<i64>,
}

impl FindingDraft {

    pub fn from_check_result(
        result: &CheckResult,
        client_id: impl Into<String>,
        project_id: impl Into<String>,
        discriminator: impl Into<String>,
        risk_score: f32,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            project_id: project_id.into(),
            asset_id: result.asset_id.clone(),
            service_id: result.service_id.clone(),
            check_id: result.check_id.clone(),
            discriminator: discriminator.into(),
            title: result.title.clone(),
            description: result.description.clone(),
            remediation: result.remediation.clone(),
            base_severity: result.base_severity,
            risk_score,
            confidence: result.confidence,
            evidence: result.evidence.clone(),
            cve_ids: result.cve_ids.clone(),
            due_at: None,
        }
    }


    pub fn dedup_key(&self) -> String {
        make_dedup_key(
            &self.check_id,
            &self.asset_id,
            self.service_id.as_deref(),
            &self.discriminator,
        )
    }
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {

    pub id: String,

    pub client_id: String,

    pub project_id: String,

    pub asset_id: String,

    pub service_id: Option<String>,

    pub check_id: String,

    pub dedup_key: String,

    pub discriminator: String,

    pub title: String,

    pub description: String,

    pub remediation: String,

    pub base_severity: f32,

    pub risk_score: f32,

    pub confidence: f32,

    pub status: FindingStatus,

    pub evidence: Value,

    pub cve_ids: Vec<String>,

    pub first_seen: i64,

    pub last_seen: i64,

    pub due_at: Option<i64>,

    pub last_scan_id: Option<String>,

    pub consecutive_clean_scans: u32,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingEvent {

    pub id: String,

    pub client_id: String,

    pub finding_id: String,

    pub actor: String,

    pub event_type: String,

    pub old_status: Option<FindingStatus>,

    pub new_status: Option<FindingStatus>,

    pub comment: String,

    pub created_at: i64,
}





pub fn make_dedup_key(
    check_id: &str,
    asset_id: &str,
    service_id: Option<&str>,
    discriminator: &str,
) -> String {
    let components = [
        check_id.as_bytes(),
        asset_id.as_bytes(),
        service_id.unwrap_or("").as_bytes(),
        discriminator.as_bytes(),
    ];
    let mut hasher = Sha256::new();
    for component in components {
        hasher.update((component.len() as u64).to_be_bytes());
        hasher.update(component);
    }
    let digest = hasher.finalize();
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(hex_digit(byte >> 4));
        output.push(hex_digit(byte & 0x0f));
    }
    output
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'a' + (nibble - 10)),
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotItem {

    pub object_key: String,

    pub state_hash: String,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotChangeKind {

    New,

    Removed,

    Changed,

    Unchanged,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotChange {

    pub object_key: String,

    pub kind: SnapshotChangeKind,
}


pub fn diff_snapshots(before: &[SnapshotItem], after: &[SnapshotItem]) -> Vec<SnapshotChange> {
    let before_by_key: BTreeMap<&str, &str> = before
        .iter()
        .map(|item| (item.object_key.as_str(), item.state_hash.as_str()))
        .collect();
    let after_by_key: BTreeMap<&str, &str> = after
        .iter()
        .map(|item| (item.object_key.as_str(), item.state_hash.as_str()))
        .collect();

    let mut changes = Vec::with_capacity(before.len().max(after.len()));
    for (key, after_hash) in &after_by_key {
        let kind = match before_by_key.get(key) {
            None => SnapshotChangeKind::New,
            Some(before_hash) if before_hash == after_hash => SnapshotChangeKind::Unchanged,
            Some(_) => SnapshotChangeKind::Changed,
        };
        changes.push(SnapshotChange {
            object_key: (*key).to_owned(),
            kind,
        });
    }
    for key in before_by_key.keys() {
        if !after_by_key.contains_key(key) {
            changes.push(SnapshotChange {
                object_key: (*key).to_owned(),
                kind: SnapshotChangeKind::Removed,
            });
        }
    }
    changes.sort_by(|left, right| left.object_key.cmp(&right.object_key));
    changes
}


pub fn default_due_at(risk_score: f32, detected_at: i64) -> Option<i64> {
    let days = match crate::risk::risk_band(risk_score) {
        crate::risk::RiskBand::Critical => 3,
        crate::risk::RiskBand::High => 14,
        crate::risk::RiskBand::Medium => 30,
        crate::risk::RiskBand::Low => 90,
        crate::risk::RiskBand::Info => return None,
    };
    Some(detected_at.saturating_add(days * 86_400))
}

#[cfg(test)]
mod tests {
    use super::default_due_at;
    use super::{diff_snapshots, make_dedup_key, FindingStatus, SnapshotChangeKind, SnapshotItem};

    #[test]
    fn finding_status_transitions_allow_reopen() {
        assert!(FindingStatus::Fixed.can_transition_to(FindingStatus::Open));
        assert!(!FindingStatus::Fixed.can_transition_to(FindingStatus::InProgress));
        assert!(!FindingStatus::FalsePositive.can_transition_to(FindingStatus::Fixed));
    }

    #[test]
    fn false_positive_is_the_only_status_marked_excluded_by_spec() {
        assert!(FindingStatus::FalsePositive.excluded_from_score());
        assert!(!FindingStatus::RiskAccepted.excluded_from_score());
        assert!(!FindingStatus::Fixed.excluded_from_score());
    }

    #[test]
    fn default_sla_uses_risk_bands() {
        assert_eq!(default_due_at(9.0, 0), Some(3 * 86_400));
        assert_eq!(default_due_at(7.0, 0), Some(14 * 86_400));
        assert_eq!(default_due_at(4.0, 0), Some(30 * 86_400));
        assert_eq!(default_due_at(1.0, 0), Some(90 * 86_400));
        assert_eq!(default_due_at(0.0, 0), None);
    }

    #[test]
    fn dedup_key_is_stable_and_components_do_not_alias() {
        assert_eq!(
            make_dedup_key("a", "b", Some("c"), "d"),
            make_dedup_key("a", "b", Some("c"), "d")
        );
        assert_ne!(
            make_dedup_key("a|b", "c", None, "d"),
            make_dedup_key("a", "b|c", None, "d")
        );
    }

    #[test]
    fn snapshot_diff_reports_new_removed_changed_and_unchanged() {
        let before = vec![
            SnapshotItem {
                object_key: "asset:1".to_owned(),
                state_hash: "same".to_owned(),
            },
            SnapshotItem {
                object_key: "service:2".to_owned(),
                state_hash: "old".to_owned(),
            },
            SnapshotItem {
                object_key: "finding:3".to_owned(),
                state_hash: "gone".to_owned(),
            },
        ];
        let after = vec![
            SnapshotItem {
                object_key: "asset:1".to_owned(),
                state_hash: "same".to_owned(),
            },
            SnapshotItem {
                object_key: "service:2".to_owned(),
                state_hash: "new".to_owned(),
            },
            SnapshotItem {
                object_key: "asset:4".to_owned(),
                state_hash: "new".to_owned(),
            },
        ];
        let changes = diff_snapshots(&before, &after);
        assert_eq!(changes.len(), 4);
        assert_eq!(changes[0].kind, SnapshotChangeKind::Unchanged);
        assert_eq!(changes[1].kind, SnapshotChangeKind::New);
        assert_eq!(changes[2].kind, SnapshotChangeKind::Removed);
        assert_eq!(changes[3].kind, SnapshotChangeKind::Changed);
    }
}
