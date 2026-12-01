use serde::{Deserialize, Serialize};


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {

    pub id: String,

    pub name: String,

    pub contact: Option<String>,

    pub email: Option<String>,

    pub phone: Option<String>,

    pub notes: Option<String>,

    pub color: String,

    pub archived: bool,

    pub created_at: i64,

    pub updated_at: i64,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientDraft {

    pub name: String,

    pub contact: String,

    pub email: String,

    pub phone: String,

    pub notes: String,

    pub color: String,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectKind {

    External,

    Internal,

    Cloud,

    Mixed,
}

impl ProjectKind {

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Internal => "internal",
            Self::Cloud => "cloud",
            Self::Mixed => "mixed",
        }
    }


    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "external" => Some(Self::External),
            "internal" => Some(Self::Internal),
            "cloud" => Some(Self::Cloud),
            "mixed" => Some(Self::Mixed),
            _ => None,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {

    pub id: String,

    pub client_id: String,

    pub name: String,

    pub kind: ProjectKind,

    pub archived: bool,

    pub created_at: i64,

    pub updated_at: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDraft {

    pub name: String,

    pub kind: ProjectKind,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {

    Domain,

    Ip,

    Cidr,

    Asn,

    Url,

    WindowsHost,

    CloudAccount,
}

impl TargetKind {

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ip => "ip",
            Self::Cidr => "cidr",
            Self::Asn => "asn",
            Self::Url => "url",
            Self::WindowsHost => "windows_host",
            Self::CloudAccount => "cloud_account",
        }
    }


    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "domain" => Some(Self::Domain),
            "ip" => Some(Self::Ip),
            "cidr" => Some(Self::Cidr),
            "asn" => Some(Self::Asn),
            "url" => Some(Self::Url),
            "windows_host" => Some(Self::WindowsHost),
            "cloud_account" => Some(Self::CloudAccount),
            _ => None,
        }
    }





    pub const fn supports_scanning(self) -> bool {
        matches!(
            self,
            Self::Domain | Self::Ip | Self::Cidr | Self::Url | Self::WindowsHost
        )
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {

    pub id: String,

    pub client_id: String,

    pub project_id: String,

    pub kind: TargetKind,

    pub value: String,

    pub display_name: String,

    pub created_at: i64,

    pub updated_at: i64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {

    Domain,

    Ip,

    Url,

    WindowsHost,

    CloudResource,
}

impl AssetKind {

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ip => "ip",
            Self::Url => "url",
            Self::WindowsHost => "windows_host",
            Self::CloudResource => "cloud_resource",
        }
    }


    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "domain" => Some(Self::Domain),
            "ip" => Some(Self::Ip),
            "url" => Some(Self::Url),
            "windows_host" => Some(Self::WindowsHost),
            "cloud_resource" => Some(Self::CloudResource),
            _ => None,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {

    pub id: String,

    pub client_id: String,

    pub project_id: String,

    pub parent_asset_id: Option<String>,

    pub kind: AssetKind,

    pub value: String,

    pub display_name: String,

    pub criticality: u8,

    pub owner: Option<String>,

    pub tags: Vec<String>,

    pub exposure: Exposure,

    pub first_seen: i64,

    pub last_seen: i64,

    pub updated_at: i64,
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssetDraft {

    pub kind: AssetKind,

    pub value: String,

    pub display_name: String,

    pub criticality: u8,

    pub owner: String,

    pub tags: Vec<String>,

    pub exposure: Exposure,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDraft {

    pub kind: TargetKind,

    pub value: String,

    pub display_name: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRecord {

    pub id: String,

    pub client_id: String,

    pub scope_id: String,

    pub reference: String,

    pub note: String,

    pub granted_at: i64,

    pub expires_at: i64,

    pub acknowledged: bool,
}

impl AuthorizationRecord {

    pub fn is_active_at(&self, now: i64) -> bool {
        self.acknowledged && self.expires_at > now && self.granted_at <= now
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationDraft {

    pub reference: String,

    pub note: String,

    pub expires_at: i64,

    pub acknowledged: bool,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {

    Internet,

    Dmz,

    Internal,

    Local,
}

impl Exposure {

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Dmz => "dmz",
            Self::Internal => "internal",
            Self::Local => "local",
        }
    }


    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "internet" => Some(Self::Internet),
            "dmz" => Some(Self::Dmz),
            "internal" => Some(Self::Internal),
            "local" => Some(Self::Local),
            _ => None,
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {

    Low,

    Medium,

    High,
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {

    pub check_id: String,

    pub asset_id: String,

    pub service_id: Option<String>,

    pub base_severity: f32,

    pub confidence: f32,

    pub title: String,

    pub description: String,

    pub remediation: String,

    pub evidence: serde_json::Value,

    pub cve_ids: Vec<String>,
}
