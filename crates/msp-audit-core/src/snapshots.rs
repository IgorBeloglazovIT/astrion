use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::findings::SnapshotChangeKind;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotObjectType {

    Asset,

    Service,

    Finding,
}

impl SnapshotObjectType {

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asset => "asset",
            Self::Service => "service",
            Self::Finding => "finding",
        }
    }


    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "asset" => Some(Self::Asset),
            "service" => Some(Self::Service),
            "finding" => Some(Self::Finding),
            _ => None,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotItemDraft {

    pub object_type: SnapshotObjectType,

    pub object_key: String,

    pub payload: Value,
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {

    pub id: String,

    pub client_id: String,

    pub project_id: String,

    pub scan_id: String,

    pub hygiene_score: Option<f32>,

    pub created_at: i64,
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDiffEntry {

    pub change: SnapshotChangeKind,

    pub object_type: SnapshotObjectType,

    pub object_key: String,

    pub before: Option<Value>,

    pub after: Option<Value>,
}





pub fn state_hash(payload: &Value) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_vec(payload)?;
    Ok(blake3::hash(&canonical).to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::state_hash;

    #[test]
    fn snapshot_hash_is_stable_for_equivalent_json() {
        let first = json!({"a": 1, "b": {"x": true}});
        let second = json!({"b": {"x": true}, "a": 1});
        assert_eq!(
            state_hash(&first).expect("hash"),
            state_hash(&second).expect("hash")
        );
    }

    #[test]
    fn snapshot_hash_changes_when_state_changes() {
        assert_ne!(
            state_hash(&json!({"state": "old"})).expect("hash"),
            state_hash(&json!({"state": "new"})).expect("hash")
        );
    }
}
