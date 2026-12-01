






#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalLogEntry {

    pub seq: i64,

    pub ts: i64,

    pub actor: String,

    pub action: String,

    pub payload: String,

    pub response_hash: String,

    pub prev_hash: String,

    pub entry_hash: String,
}


pub fn hash_response(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(body);
    format!("{:x}", digest)
}
