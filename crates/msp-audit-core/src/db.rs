use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use rusqlite::params;
use rusqlite::OptionalExtension;
use rusqlite::Transaction;
use rusqlite::TransactionBehavior;
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CoreError;
use crate::feeds::{parse_feed, CveFeedRecord, FeedImportSummary, FeedSource, MAX_FEED_BYTES};
use crate::findings::{
    default_due_at, Finding, FindingDraft, FindingEvent, FindingStatus, SnapshotChangeKind,
};
use crate::model::{
    Asset, AssetDraft, AssetKind, AuthorizationDraft, AuthorizationRecord, Client, ClientDraft,
    Exposure, Project, ProjectDraft, ProjectKind, Scope, ScopeDraft, TargetKind,
};
use crate::snapshots::{
    state_hash, Snapshot, SnapshotDiffEntry, SnapshotItemDraft, SnapshotObjectType,
};
use crate::validation::{
    normalize_asset_value, normalize_target, validate_local_audit_request, validate_scan_request,
};

const LATEST_SCHEMA_VERSION: i64 = 3;
const EMBEDDED_MIGRATIONS: &[(i64, &str)] = &[
    (
        1,
        include_str!("../../../migrations/V1__initial_schema.sql"),
    ),
    (2, include_str!("../../../migrations/V2__hsts_preload.sql")),
    (3, include_str!("../../../migrations/V3__legal_log.sql")),
];


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {

    pub id: String,

    pub client_id: Option<String>,

    pub client_name_snapshot: Option<String>,

    pub actor: String,

    pub action: String,

    pub entity_type: String,

    pub entity_id: String,

    pub details_json: String,

    pub created_at: i64,
}


#[derive(Debug, Clone, PartialEq)]
pub struct CveMatch {

    pub cve_id: String,

    pub cvss_v3: Option<f64>,

    pub epss: Option<f64>,

    pub in_kev: bool,
}


#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProductCveAssessment {

    pub product_known: bool,

    pub cves: Vec<CveMatch>,
}





pub struct Database {
    connection: Mutex<rusqlite::Connection>,
    data_dir: Option<PathBuf>,
    database_path: Option<PathBuf>,
}

impl Database {





    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, CoreError> {
        let data_dir = data_dir.as_ref();
        fs::create_dir_all(data_dir)?;
        let key = Zeroizing::new(load_or_create_database_key(data_dir)?);
        let database_path = data_dir.join("msp-audit.db");
        let mut connection = rusqlite::Connection::open(&database_path)?;
        Self::configure_and_migrate(&mut connection, &key, Some(&database_path))?;
        Ok(Self {
            connection: Mutex::new(connection),
            data_dir: Some(data_dir.to_path_buf()),
            database_path: Some(data_dir.join("msp-audit.db")),
        })
    }


    pub fn integrity_check(&self) -> Result<bool, CoreError> {
        let connection = self.lock()?;
        let result: String =
            connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result.eq_ignore_ascii_case("ok"))
    }






    pub fn import_feed_bytes(
        &self,
        source: FeedSource,
        bytes: &[u8],
        actor: &str,
    ) -> Result<FeedImportSummary, CoreError> {
        let actor = normalize_required_text(actor, "оператор")?;
        let batch = match parse_feed(source, bytes) {
            Ok(batch) => batch,
            Err(error) => {
                self.record_feed_failure(source, &actor, &error)?;
                return Err(error);
            }
        };
        match self.import_feed_batch(batch, &actor) {
            Ok(summary) => Ok(summary),
            Err(error) => {
                self.record_feed_failure(source, &actor, &error)?;
                Err(error)
            }
        }
    }



    pub fn import_feed_file(
        &self,
        source: FeedSource,
        file_path: impl AsRef<Path>,
        actor: &str,
    ) -> Result<FeedImportSummary, CoreError> {
        let actor = normalize_required_text(actor, "оператор")?;
        let parsed =
            read_feed_file(file_path.as_ref()).and_then(|bytes| parse_feed(source, &bytes));
        let batch = match parsed {
            Ok(batch) => batch,
            Err(error) => {
                self.record_feed_failure(source, &actor, &error)?;
                return Err(error);
            }
        };
        match self.import_feed_batch(batch, &actor) {
            Ok(summary) => Ok(summary),
            Err(error) => {
                self.record_feed_failure(source, &actor, &error)?;
                Err(error)
            }
        }
    }

    fn import_feed_batch(
        &self,
        batch: crate::feeds::FeedBatch,
        actor: &str,
    ) -> Result<FeedImportSummary, CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut cpe_match_count = 0_usize;

        for record in &batch.records {
            upsert_cve_feed_record(&transaction, batch.source, record, now)?;
            cpe_match_count = cpe_match_count
                .saturating_add(record.cpe_matches.as_ref().map_or(0, std::vec::Vec::len));
        }

        let record_count = batch.records.len();
        transaction.execute(
            "INSERT INTO feed_state
                (feed_id, last_attempt_at, last_success_at, etag, status, record_count,
                 last_error_code)
             VALUES (?1, ?2, ?2, NULL, 'ok', ?3, NULL)
             ON CONFLICT(feed_id) DO UPDATE SET
                last_attempt_at = excluded.last_attempt_at,
                last_success_at = excluded.last_success_at,
                status = 'ok',
                record_count = excluded.record_count,
                last_error_code = NULL",
            params![batch.source.as_str(), now, record_count as i64],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: None,
                client_name_snapshot: None,
                actor,
                action: "feed.imported",
                entity_type: "feed",
                entity_id: batch.source.as_str(),
                details: json!({
                    "record_count": record_count,
                    "cpe_match_count": cpe_match_count
                }),
                created_at: now,
            },
        )?;
        transaction.commit()?;

        Ok(FeedImportSummary {
            source: batch.source,
            record_count,
            cpe_match_count,
        })
    }





    pub fn list_affected_products(&self) -> Result<Vec<crate::cve::AffectedProduct>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT c.cpe_uri, c.vulnerable, c.version_start_including, c.version_start_excluding,
                    c.version_end_including, c.version_end_excluding
             FROM cve_cpe AS c
             JOIN cves AS k ON k.id = c.cve_id
             WHERE c.vulnerable = 1",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        })?;
        let mut affected = Vec::new();
        for row in rows {
            let (
                cpe_uri,
                _vulnerable,
                start_including,
                start_excluding,
                end_including,
                end_excluding,
            ) = row?;
            let versions = crate::cve::VersionBounds {
                start_including: start_including.clone(),
                start_excluding: start_excluding.clone(),
                end_including: end_including.clone(),
                end_excluding: end_excluding.clone(),
            };
            if let Some(product) = crate::cve::affected_product_from_cpe(&cpe_uri, versions) {
                affected.push(product);
            }
        }
        Ok(affected)
    }







    pub fn match_cves_for_product(
        &self,
        vendor: Option<&str>,
        product: &str,
        version: Option<&str>,
    ) -> Result<ProductCveAssessment, CoreError> {
        const MAX_CVE_MATCHES: usize = 64;
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT c.cpe_uri, c.version_start_including, c.version_start_excluding,
                    c.version_end_including, c.version_end_excluding,
                    k.id, k.cvss_v3, k.epss, k.in_kev
             FROM cve_cpe AS c
             JOIN cves AS k ON k.id = c.cve_id
             WHERE c.vulnerable = 1",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<f64>>(6)?,
                row.get::<_, Option<f64>>(7)?,
                row.get::<_, i64>(8)?,
            ))
        })?;
        let product_normalized = crate::cve::normalize_product_name(product);
        let vendor_normalized = vendor
            .map(crate::cve::normalize_product_name)
            .filter(|value| !value.is_empty());
        let mut assessment = ProductCveAssessment {
            product_known: false,
            cves: Vec::new(),
        };
        let mut seen = std::collections::HashSet::<String>::new();
        for row in rows {
            let (
                cpe_uri,
                start_including,
                start_excluding,
                end_including,
                end_excluding,
                cve_id,
                cvss_v3,
                epss,
                in_kev,
            ) = row?;
            let bounds = crate::cve::VersionBounds {
                start_including,
                start_excluding,
                end_including,
                end_excluding,
            };
            let Some(affected) = crate::cve::affected_product_from_cpe(&cpe_uri, bounds) else {
                continue;
            };
            if crate::cve::normalize_product_name(&affected.product) != product_normalized {
                continue;
            }
            if let Some(vendor_normalized) = &vendor_normalized {
                if crate::cve::normalize_product_name(&affected.vendor) != *vendor_normalized {
                    continue;
                }
            }
            assessment.product_known = true;
            if let Some(version) = version {
                if !crate::cve::version_in_bounds(version, &affected.versions) {
                    continue;
                }
            }
            if seen.insert(cve_id.clone()) {
                assessment.cves.push(CveMatch {
                    cve_id,
                    cvss_v3,
                    epss,
                    in_kev: in_kev != 0,
                });
            }
            if assessment.cves.len() >= MAX_CVE_MATCHES {
                break;
            }
        }
        assessment.cves.sort_by(|left, right| {
            right
                .cvss_v3
                .partial_cmp(&left.cvss_v3)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| left.cve_id.cmp(&right.cve_id))
        });
        Ok(assessment)
    }


    pub fn feed_last_success(&self, feed_id: &str) -> Result<Option<i64>, CoreError> {
        let connection = self.lock()?;
        let last_success = connection
            .query_row(
                "SELECT last_success_at FROM feed_state WHERE feed_id = ?1",
                [feed_id],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?;
        Ok(last_success.flatten())
    }




    pub fn import_hsts_preload(
        &self,
        entries: &[(String, bool)],
        actor: &str,
    ) -> Result<usize, CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM hsts_preload", [])?;
        let mut inserted = 0usize;
        let mut seen = std::collections::HashSet::<String>::new();
        for (domain, include_subdomains) in entries {
            let domain = domain.trim().trim_start_matches('.').to_ascii_lowercase();
            if domain.is_empty() || !seen.insert(domain.clone()) {
                continue;
            }
            transaction.execute(
                "INSERT OR IGNORE INTO hsts_preload (domain, include_subdomains, updated_at)
                 VALUES (?1, ?2, ?3)",
                params![domain, *include_subdomains as i64, now],
            )?;
            inserted += 1;
        }
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: None,
                client_name_snapshot: None,
                actor,
                action: "hsts_preload.imported",
                entity_type: "hsts_preload",
                entity_id: "local",
                details: json!({"count": inserted}),
                ..Default::default()
            },
        )?;
        transaction.commit()?;
        Ok(inserted)
    }






    pub fn hsts_preload_contains(&self, domain: &str) -> Result<Option<bool>, CoreError> {
        let count: i64 =
            self.lock()?
                .query_row("SELECT COUNT(*) FROM hsts_preload", [], |row| row.get(0))?;
        if count == 0 {
            return Ok(None);
        }
        let connection = self.lock()?;
        let domain = domain.trim().trim_start_matches('.').to_ascii_lowercase();
        if connection
            .query_row(
                "SELECT 1 FROM hsts_preload WHERE domain = ?1",
                [&domain],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .is_some()
        {
            return Ok(Some(true));
        }
        let parts: Vec<&str> = domain.split('.').collect();
        for index in 1..parts.len() {
            let parent = parts[index..].join(".");
            let include: Option<i64> = connection
                .query_row(
                    "SELECT include_subdomains FROM hsts_preload WHERE domain = ?1",
                    [&parent],
                    |row| row.get(0),
                )
                .optional()?;
            if include == Some(1) {
                return Ok(Some(true));
            }
        }
        Ok(Some(false))
    }



    pub fn set_scope_verification_token(
        &self,
        scope_id: &str,
        token: &str,
        actor: &str,
    ) -> Result<(), CoreError> {
        let token = token.trim();
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = transaction.execute(
            "UPDATE scope_authorizations
             SET verification_token = ?1
             WHERE scope_id = ?2 AND expires_at > ?3",
            params![token, scope_id, now],
        )?;
        if updated == 0 {
            return Err(CoreError::Validation(
                "действующая авторизация для цели не найдена".to_owned(),
            ));
        }
        insert_audit(
            &transaction,
            AuditRecord {
                actor,
                action: "scope.verification_token.set",
                entity_type: "scope",
                entity_id: scope_id,
                ..Default::default()
            },
        )?;
        transaction.commit()?;
        Ok(())
    }


    pub fn scope_verification_token(&self, scope_id: &str) -> Result<Option<String>, CoreError> {
        let connection = self.lock()?;
        let token: Option<String> = connection
            .query_row(
                "SELECT verification_token FROM scope_authorizations
                 WHERE scope_id = ?1 AND expires_at > ?2
                 ORDER BY created_at DESC LIMIT 1",
                params![scope_id, now_unix()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(token.filter(|token| !token.trim().is_empty()))
    }





    pub fn legal_log_append(
        &self,
        actor: &str,
        action: &str,
        payload: &str,
        response_hash: &str,
    ) -> Result<String, CoreError> {
        use sha2::{Digest, Sha256};
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev_hash: String = transaction
            .query_row(
                "SELECT entry_hash FROM legal_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "GENESIS".to_owned());
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(now.to_string().as_bytes());
        hasher.update(actor.as_bytes());
        hasher.update(action.as_bytes());
        hasher.update(payload.as_bytes());
        hasher.update(response_hash.as_bytes());
        let entry_hash = format!("{:x}", hasher.finalize());
        transaction.execute(
            "INSERT INTO legal_log (ts, actor, action, payload, response_hash, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![now, actor, action, payload, response_hash, prev_hash, entry_hash],
        )?;
        transaction.commit()?;
        Ok(entry_hash)
    }


    pub fn legal_log_tail(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::legal_log::LegalLogEntry>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT seq, ts, actor, action, payload, response_hash, prev_hash, entry_hash
             FROM legal_log ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([limit.clamp(1, 1000) as i64], |row| {
            Ok(crate::legal_log::LegalLogEntry {
                seq: row.get(0)?,
                ts: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                payload: row.get(4)?,
                response_hash: row.get(5)?,
                prev_hash: row.get(6)?,
                entry_hash: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }




    pub fn legal_log_verify(&self) -> Result<(), CoreError> {
        use sha2::{Digest, Sha256};
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT seq, ts, actor, action, payload, response_hash, prev_hash, entry_hash
             FROM legal_log ORDER BY seq ASC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(crate::legal_log::LegalLogEntry {
                seq: row.get(0)?,
                ts: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                payload: row.get(4)?,
                response_hash: row.get(5)?,
                prev_hash: row.get(6)?,
                entry_hash: row.get(7)?,
            })
        })?;
        let mut expected_prev = "GENESIS".to_owned();
        for row in rows {
            let entry = row?;
            if entry.prev_hash != expected_prev {
                return Err(CoreError::Validation(format!(
                    "legal_log: разрыв цепочки на записи seq {}",
                    entry.seq
                )));
            }
            let mut hasher = Sha256::new();
            hasher.update(entry.prev_hash.as_bytes());
            hasher.update(entry.ts.to_string().as_bytes());
            hasher.update(entry.actor.as_bytes());
            hasher.update(entry.action.as_bytes());
            hasher.update(entry.payload.as_bytes());
            hasher.update(entry.response_hash.as_bytes());
            let recomputed = format!("{:x}", hasher.finalize());
            if recomputed != entry.entry_hash {
                return Err(CoreError::Validation(format!(
                    "legal_log: entry_hash не совпадает на записи seq {}",
                    entry.seq
                )));
            }
            expected_prev = entry.entry_hash;
        }
        Ok(())
    }

    fn record_feed_failure(
        &self,
        source: FeedSource,
        actor: &str,
        error: &CoreError,
    ) -> Result<(), CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO feed_state
                (feed_id, last_attempt_at, last_success_at, etag, status, record_count,
                 last_error_code)
             VALUES (?1, ?2, NULL, NULL, 'error', 0, ?3)
             ON CONFLICT(feed_id) DO UPDATE SET
                last_attempt_at = excluded.last_attempt_at,
                status = 'error',
                last_error_code = excluded.last_error_code",
            params![source.as_str(), now, error.code()],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: None,
                client_name_snapshot: None,
                actor,
                action: "feed.import_failed",
                entity_type: "feed",
                entity_id: source.as_str(),
                details: json!({"error_code": error.code()}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }


    pub fn default_backup_path(&self) -> Option<PathBuf> {
        self.data_dir.as_ref().map(|data_dir| {
            data_dir
                .join("backups")
                .join(format!("msp-audit-{}.zip", Uuid::new_v4()))
        })
    }


    pub fn default_export_path(&self, extension: &str) -> Option<PathBuf> {
        if !matches!(extension, "csv" | "json" | "docx" | "pdf" | "dojo.json") {
            return None;
        }
        self.data_dir.as_ref().map(|data_dir| {
            data_dir
                .join("reports")
                .join(format!("findings-{}.{}", Uuid::new_v4(), extension))
        })
    }


    pub fn data_directory(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }


    pub fn get_global_setting(&self, setting_key: &str) -> Result<Option<Value>, CoreError> {
        let connection = self.lock()?;
        let value_json: Option<String> = connection
            .query_row(
                "SELECT value_json FROM settings
                 WHERE client_id IS NULL AND setting_key = ?1",
                [setting_key],
                |row| row.get(0),
            )
            .optional()?;
        value_json
            .map(|value| serde_json::from_str(&value).map_err(CoreError::from))
            .transpose()
    }


    pub fn set_global_setting(
        &self,
        setting_key: &str,
        value: &Value,
        actor: &str,
    ) -> Result<(), CoreError> {
        let setting_key = normalize_required_text(setting_key, "ключ настройки")?;
        if setting_key.len() > 128 {
            return Err(CoreError::Validation(
                "ключ настройки превышает 128 символов".to_owned(),
            ));
        }
        let value_json = serde_json::to_string(value)?;
        if value_json.len() > 1024 * 1024 {
            return Err(CoreError::Validation("настройка превышает 1 МБ".to_owned()));
        }
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_id: Option<String> = transaction
            .query_row(
                "SELECT id FROM settings
                 WHERE client_id IS NULL AND setting_key = ?1",
                [&setting_key],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(id) = existing_id {
            transaction.execute(
                "UPDATE settings SET value_json = ?2, updated_at = ?3
                 WHERE id = ?1 AND client_id IS NULL",
                params![id, value_json, now],
            )?;
        } else {
            transaction.execute(
                "INSERT INTO settings(id, client_id, setting_key, value_json, updated_at)
                 VALUES (?1, NULL, ?2, ?3, ?4)",
                params![Uuid::new_v4().to_string(), setting_key, value_json, now],
            )?;
        }
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: None,
                client_name_snapshot: None,
                actor,
                action: "setting.updated",
                entity_type: "setting",
                entity_id: &setting_key,
                details: json!({"key": setting_key}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }





    pub fn backup_to_zip(&self, archive_path: impl AsRef<Path>) -> Result<(), CoreError> {
        let data_dir = self
            .data_dir
            .as_deref()
            .ok_or(CoreError::UnsupportedPlatform)?;
        let database_path = self
            .database_path
            .as_deref()
            .ok_or(CoreError::UnsupportedPlatform)?;
        let connection = self.lock()?;
        let (busy, _, _): (i64, i64, i64) =
            connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if busy != 0 {
            return Err(CoreError::Validation(
                "база занята; резервная копия не создана".to_owned(),
            ));
        }

        let archive_path = archive_path.as_ref();
        if archive_path.exists() || archive_path == database_path {
            return Err(CoreError::Validation(
                "резервная копия должна записываться в новый файл, не поверх существующих данных"
                    .to_owned(),
            ));
        }
        let parent = archive_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let file_name = archive_path
            .file_name()
            .ok_or_else(|| CoreError::Validation("укажите имя ZIP-файла".to_owned()))?
            .to_string_lossy();
        let temporary_path = parent.join(format!("{file_name}.{}.tmp", Uuid::new_v4()));
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)?;
        let mut temporary_file_guard = TempFileCleanup::new(temporary_path.clone());
        let mut archive = zip::ZipWriter::new(output);
        let mut total_bytes = 0_u64;
        add_file_to_archive(
            &mut archive,
            database_path,
            "msp-audit.db",
            &mut total_bytes,
        )?;
        add_file_to_archive(
            &mut archive,
            &data_dir.join("key.bin"),
            "key.bin",
            &mut total_bytes,
        )?;
        let config_path = data_dir.join("config.toml");
        if config_path.is_file() {
            add_file_to_archive(&mut archive, &config_path, "config.toml", &mut total_bytes)?;
        }
        for directory in ["templates", "logos"] {
            let root = data_dir.join(directory);
            if root.is_dir() {
                add_directory_to_archive(&mut archive, &root, &root, directory, &mut total_bytes)?;
            }
        }
        let manifest = json!({
            "format_version": 1,
            "schema_version": 1,
            "created_at": now_unix(),
            "database_encrypted": true,
            "key_protection": "Windows DPAPI current user"
        });
        archive.start_file(
            "manifest.json",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        archive.write_all(manifest.to_string().as_bytes())?;
        let output = archive.finish()?;
        output.sync_all()?;
        drop(connection);
        fs::rename(&temporary_path, archive_path)?;
        temporary_file_guard.disarm();
        Ok(())
    }





    pub fn restore_backup(
        archive_path: impl AsRef<Path>,
        destination_dir: impl AsRef<Path>,
    ) -> Result<(), CoreError> {
        let archive_path = archive_path.as_ref();
        let destination_dir = destination_dir.as_ref();
        if destination_dir.exists() {
            return Err(CoreError::Validation(
                "для восстановления выберите новую, ещё не существующую папку".to_owned(),
            ));
        }
        let parent = destination_dir
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let temporary_dir = parent.join(format!(".msp-audit-restore-{}", Uuid::new_v4()));
        fs::create_dir(&temporary_dir)?;

        let result = extract_backup_archive(archive_path, &temporary_dir).and_then(|()| {
            let restored = Database::open(&temporary_dir)?;
            if !restored.integrity_check()? {
                return Err(CoreError::Validation(
                    "восстановленная база не прошла integrity_check".to_owned(),
                ));
            }
            drop(restored);
            fs::rename(&temporary_dir, destination_dir)?;
            Ok(())
        });
        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary_dir);
        }
        result
    }


    pub fn create_client(&self, draft: &ClientDraft, actor: &str) -> Result<Client, CoreError> {
        let draft = normalize_client_draft(draft)?;
        let id = Uuid::new_v4().to_string();
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO clients
                (id, name, contact, email, phone, notes, color, archived, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?8)",
            params![
                id,
                draft.name,
                optional_sql_text(&draft.contact),
                optional_sql_text(&draft.email),
                optional_sql_text(&draft.phone),
                optional_sql_text(&draft.notes),
                draft.color,
                now
            ],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(&id),
                client_name_snapshot: Some(&draft.name),
                actor,
                action: "client.created",
                entity_type: "client",
                entity_id: &id,
                details: json!({"name": draft.name}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        drop(connection);
        self.client_by_id(&id)?
            .ok_or_else(|| CoreError::NotFound("созданный клиент".to_owned()))
    }


    pub fn list_clients(&self, include_archived: bool) -> Result<Vec<Client>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, name, contact, email, phone, notes, color, archived, created_at, updated_at
             FROM clients
             WHERE (?1 = 1 OR archived = 0)
             ORDER BY archived ASC, name COLLATE NOCASE ASC",
        )?;
        let rows =
            statement.query_map([if include_archived { 1_i64 } else { 0_i64 }], map_client)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }


    pub fn client_by_id(&self, id: &str) -> Result<Option<Client>, CoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, name, contact, email, phone, notes, color, archived, created_at, updated_at
                 FROM clients WHERE id = ?1",
                [id],
                map_client,
            )
            .optional()
            .map_err(CoreError::from)
    }


    pub fn update_client(
        &self,
        id: &str,
        draft: &ClientDraft,
        actor: &str,
    ) -> Result<Client, CoreError> {
        let draft = normalize_client_draft(draft)?;
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_name: Option<String> = transaction
            .query_row("SELECT name FROM clients WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        let existing_name =
            existing_name.ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        transaction.execute(
            "UPDATE clients
             SET name = ?2, contact = ?3, email = ?4, phone = ?5, notes = ?6, color = ?7,
                 updated_at = ?8
             WHERE id = ?1",
            params![
                id,
                draft.name,
                optional_sql_text(&draft.contact),
                optional_sql_text(&draft.email),
                optional_sql_text(&draft.phone),
                optional_sql_text(&draft.notes),
                draft.color,
                now
            ],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(id),
                client_name_snapshot: Some(&draft.name),
                actor,
                action: "client.updated",
                entity_type: "client",
                entity_id: id,
                details: json!({"previous_name": existing_name, "name": draft.name}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        drop(connection);
        self.client_by_id(id)?
            .ok_or_else(|| CoreError::NotFound("обновлённый клиент".to_owned()))
    }


    pub fn archive_client(&self, id: &str, actor: &str) -> Result<(), CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let name: Option<String> = transaction
            .query_row("SELECT name FROM clients WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        let name = name.ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        transaction.execute(
            "UPDATE clients SET archived = 1, updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(id),
                client_name_snapshot: Some(&name),
                actor,
                action: "client.archived",
                entity_type: "client",
                entity_id: id,
                details: json!({"name": name}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }


    pub fn unarchive_client(&self, id: &str, actor: &str) -> Result<(), CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let client: Option<(String, i64)> = transaction
            .query_row(
                "SELECT name, archived FROM clients WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (name, archived) = client.ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        if archived == 0 {
            return Err(CoreError::Validation(
                "клиент уже находится в активном списке".to_owned(),
            ));
        }
        transaction.execute(
            "UPDATE clients SET archived = 0, updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(id),
                client_name_snapshot: Some(&name),
                actor,
                action: "client.unarchived",
                entity_type: "client",
                entity_id: id,
                details: json!({"name": name}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }





    pub fn delete_client(
        &self,
        id: &str,
        confirmation_name: &str,
        actor: &str,
    ) -> Result<(), CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let name: Option<String> = transaction
            .query_row("SELECT name FROM clients WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        let name = name.ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        if confirmation_name != name {
            return Err(CoreError::Validation(
                "для удаления введите точное название клиента".to_owned(),
            ));
        }
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(id),
                client_name_snapshot: Some(&name),
                actor,
                action: "client.deleted",
                entity_type: "client",
                entity_id: id,
                details: json!({"name": name}),
                created_at: now,
            },
        )?;
        transaction.execute("DELETE FROM clients WHERE id = ?1", [id])?;
        transaction.commit()?;
        Ok(())
    }


    pub fn create_project(
        &self,
        client_id: &str,
        draft: &ProjectDraft,
        actor: &str,
    ) -> Result<Project, CoreError> {
        let name = normalize_required_text(&draft.name, "название проекта")?;
        let id = Uuid::new_v4().to_string();
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let client: Option<(String, i64)> = transaction
            .query_row(
                "SELECT name, archived FROM clients WHERE id = ?1",
                [client_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (client_name, archived) =
            client.ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        if archived != 0 {
            return Err(CoreError::Validation(
                "нельзя добавлять проект в архивного клиента".to_owned(),
            ));
        }
        transaction.execute(
            "INSERT INTO projects
                (id, client_id, name, kind, archived, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)",
            params![id, client_id, name, draft.kind.as_str(), now],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "project.created",
                entity_type: "project",
                entity_id: &id,
                details: json!({"name": name, "kind": draft.kind.as_str()}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        drop(connection);
        self.project_by_id(client_id, &id)?
            .ok_or_else(|| CoreError::NotFound("созданный проект".to_owned()))
    }


    pub fn list_projects(
        &self,
        client_id: &str,
        include_archived: bool,
    ) -> Result<Vec<Project>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, name, kind, archived, created_at, updated_at
             FROM projects
             WHERE client_id = ?1 AND (?2 = 1 OR archived = 0)
             ORDER BY archived ASC, name COLLATE NOCASE ASC",
        )?;
        let rows = statement.query_map(
            params![client_id, if include_archived { 1_i64 } else { 0_i64 }],
            map_project,
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }


    pub fn project_by_id(&self, client_id: &str, id: &str) -> Result<Option<Project>, CoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, client_id, name, kind, archived, created_at, updated_at
                 FROM projects WHERE client_id = ?1 AND id = ?2",
                params![client_id, id],
                map_project,
            )
            .optional()
            .map_err(CoreError::from)
    }


    pub fn archive_project(
        &self,
        client_id: &str,
        project_id: &str,
        actor: &str,
    ) -> Result<(), CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let name: Option<String> = transaction
            .query_row(
                "SELECT name FROM projects WHERE client_id = ?1 AND id = ?2",
                params![client_id, project_id],
                |row| row.get(0),
            )
            .optional()?;
        let name = name.ok_or_else(|| CoreError::NotFound("проект".to_owned()))?;
        transaction.execute(
            "UPDATE projects SET archived = 1, updated_at = ?3
             WHERE client_id = ?1 AND id = ?2",
            params![client_id, project_id, now],
        )?;
        let client_name = client_name(&transaction, client_id)?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "project.archived",
                entity_type: "project",
                entity_id: project_id,
                details: json!({"name": name}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }


    pub fn create_asset(
        &self,
        client_id: &str,
        project_id: &str,
        draft: &AssetDraft,
        actor: &str,
    ) -> Result<Asset, CoreError> {
        let draft = normalize_asset_draft(draft)?;
        let id = Uuid::new_v4().to_string();
        let now = now_unix();
        let tags_json = serde_json::to_string(&draft.tags)?;
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let project: Option<(String, i64, i64)> = transaction
            .query_row(
                "SELECT c.name, c.archived, p.archived
                 FROM projects p JOIN clients c ON c.id = p.client_id
                 WHERE p.client_id = ?1 AND p.id = ?2",
                params![client_id, project_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (client_name, client_archived, project_archived) =
            project.ok_or_else(|| CoreError::NotFound("проект клиента".to_owned()))?;
        if client_archived != 0 || project_archived != 0 {
            return Err(CoreError::Validation(
                "нельзя добавлять актив в архивного клиента или проект".to_owned(),
            ));
        }
        transaction.execute(
            "INSERT INTO assets
                (id, client_id, project_id, kind, canonical_value, display_name, criticality,
                 owner, tags_json, exposure, first_seen, last_seen, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?11)",
            params![
                id,
                client_id,
                project_id,
                draft.kind.as_str(),
                draft.value,
                draft.display_name,
                draft.criticality,
                optional_sql_text(&draft.owner),
                tags_json,
                draft.exposure.as_str(),
                now
            ],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "asset.created",
                entity_type: "asset",
                entity_id: &id,
                details: json!({
                    "kind": draft.kind.as_str(),
                    "value": draft.value,
                    "criticality": draft.criticality
                }),
                created_at: now,
            },
        )?;
        let asset = transaction.query_row(
            "SELECT id, client_id, project_id, parent_asset_id, kind, canonical_value,
                    display_name, criticality, owner, tags_json, exposure, first_seen,
                    last_seen, updated_at
             FROM assets WHERE client_id = ?1 AND id = ?2",
            params![client_id, id],
            map_asset,
        )?;
        transaction.commit()?;
        Ok(asset)
    }


    pub fn list_assets(&self, client_id: &str, project_id: &str) -> Result<Vec<Asset>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, project_id, parent_asset_id, kind, canonical_value,
                    display_name, criticality, owner, tags_json, exposure, first_seen,
                    last_seen, updated_at
             FROM assets
             WHERE client_id = ?1 AND project_id = ?2
             ORDER BY criticality DESC, display_name COLLATE NOCASE",
        )?;
        let rows = statement.query_map(params![client_id, project_id], map_asset)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }


    pub fn asset_by_id(&self, client_id: &str, asset_id: &str) -> Result<Option<Asset>, CoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, client_id, project_id, parent_asset_id, kind, canonical_value,
                        display_name, criticality, owner, tags_json, exposure, first_seen,
                        last_seen, updated_at
                 FROM assets WHERE client_id = ?1 AND id = ?2",
                params![client_id, asset_id],
                map_asset,
            )
            .optional()
            .map_err(CoreError::from)
    }


    pub fn update_asset(
        &self,
        client_id: &str,
        asset_id: &str,
        draft: &AssetDraft,
        actor: &str,
    ) -> Result<Asset, CoreError> {
        let draft = normalize_asset_draft(draft)?;
        let now = now_unix();
        let tags_json = serde_json::to_string(&draft.tags)?;
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous_name: Option<String> = transaction
            .query_row(
                "SELECT display_name FROM assets WHERE client_id = ?1 AND id = ?2",
                params![client_id, asset_id],
                |row| row.get(0),
            )
            .optional()?;
        let previous_name = previous_name.ok_or_else(|| CoreError::NotFound("актив".to_owned()))?;
        transaction.execute(
            "UPDATE assets
             SET kind = ?3, canonical_value = ?4, display_name = ?5, criticality = ?6,
                 owner = ?7, tags_json = ?8, exposure = ?9, updated_at = ?10
             WHERE client_id = ?1 AND id = ?2",
            params![
                client_id,
                asset_id,
                draft.kind.as_str(),
                draft.value,
                draft.display_name,
                draft.criticality,
                optional_sql_text(&draft.owner),
                tags_json,
                draft.exposure.as_str(),
                now
            ],
        )?;
        let client_name = client_name(&transaction, client_id)?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "asset.updated",
                entity_type: "asset",
                entity_id: asset_id,
                details: json!({
                    "previous_name": previous_name,
                    "name": draft.display_name,
                    "criticality": draft.criticality
                }),
                created_at: now,
            },
        )?;
        let asset = transaction.query_row(
            "SELECT id, client_id, project_id, parent_asset_id, kind, canonical_value,
                    display_name, criticality, owner, tags_json, exposure, first_seen,
                    last_seen, updated_at
             FROM assets WHERE client_id = ?1 AND id = ?2",
            params![client_id, asset_id],
            map_asset,
        )?;
        transaction.commit()?;
        Ok(asset)
    }


    pub fn create_scope(
        &self,
        client_id: &str,
        project_id: &str,
        draft: &ScopeDraft,
        actor: &str,
    ) -> Result<Scope, CoreError> {
        let canonical_value = normalize_target(draft.kind, &draft.value)?;
        let display_name = if draft.display_name.trim().is_empty() {
            canonical_value.clone()
        } else {
            normalize_required_text(&draft.display_name, "имя цели")?
        };
        let id = Uuid::new_v4().to_string();
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let project: Option<(String, String, i64, i64)> = transaction
            .query_row(
                "SELECT c.name, p.name, c.archived, p.archived
                 FROM projects p JOIN clients c ON c.id = p.client_id
                 WHERE p.client_id = ?1 AND p.id = ?2",
                params![client_id, project_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let (client_name, project_name, client_archived, project_archived) =
            project.ok_or_else(|| CoreError::NotFound("проект клиента".to_owned()))?;
        if client_archived != 0 || project_archived != 0 {
            return Err(CoreError::Validation(
                "нельзя добавлять цель в архивного клиента или проект".to_owned(),
            ));
        }
        transaction.execute(
            "INSERT INTO scopes
                (id, client_id, project_id, kind, canonical_value, display_name, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                id,
                client_id,
                project_id,
                draft.kind.as_str(),
                canonical_value,
                display_name,
                now
            ],
        )?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "scope.created",
                entity_type: "scope",
                entity_id: &id,
                details: json!({
                    "project": project_name,
                    "kind": draft.kind.as_str(),
                    "value": canonical_value
                }),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        drop(connection);
        self.scope_by_id(client_id, &id)?
            .ok_or_else(|| CoreError::NotFound("созданная цель".to_owned()))
    }


    pub fn list_scopes(&self, client_id: &str, project_id: &str) -> Result<Vec<Scope>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, project_id, kind, canonical_value, display_name, created_at, updated_at
             FROM scopes WHERE client_id = ?1 AND project_id = ?2
             ORDER BY kind, canonical_value COLLATE NOCASE",
        )?;
        let rows = statement.query_map(params![client_id, project_id], map_scope)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }


    pub fn scope_by_id(&self, client_id: &str, id: &str) -> Result<Option<Scope>, CoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, client_id, project_id, kind, canonical_value, display_name, created_at, updated_at
                 FROM scopes WHERE client_id = ?1 AND id = ?2",
                params![client_id, id],
                map_scope,
            )
            .optional()
            .map_err(CoreError::from)
    }


    pub fn record_authorization(
        &self,
        client_id: &str,
        scope_id: &str,
        draft: &AuthorizationDraft,
        actor: &str,
    ) -> Result<AuthorizationRecord, CoreError> {
        let reference = normalize_required_text(&draft.reference, "ссылка/номер авторизации")?;
        let note = draft.note.trim().to_owned();
        let now = now_unix();
        if !draft.acknowledged {
            return Err(CoreError::Authorization(
                "перед сохранением подтвердите наличие разрешения на аудит".to_owned(),
            ));
        }
        if draft.expires_at <= now {
            return Err(CoreError::Validation(
                "срок авторизации должен быть в будущем".to_owned(),
            ));
        }
        if self.scope_by_id(client_id, scope_id)?.is_none() {
            return Err(CoreError::NotFound("цель".to_owned()));
        }
        let id = Uuid::new_v4().to_string();
        let record = AuthorizationRecord {
            id: id.clone(),
            client_id: client_id.to_owned(),
            scope_id: scope_id.to_owned(),
            reference,
            note,
            granted_at: now,
            expires_at: draft.expires_at,
            acknowledged: true,
        };
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO scope_authorizations
                (id, client_id, scope_id, reference, note, granted_at, expires_at, acknowledged, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?6)",
            params![
                record.id,
                record.client_id,
                record.scope_id,
                record.reference,
                record.note,
                record.granted_at,
                record.expires_at
            ],
        )?;
        let client_name = client_name(&transaction, client_id)?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "authorization.recorded",
                entity_type: "scope",
                entity_id: scope_id,
                details: json!({
                    "expires_at": record.expires_at,
                    "acknowledged": record.acknowledged
                }),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        Ok(record)
    }


    pub fn latest_authorization(
        &self,
        client_id: &str,
        scope_id: &str,
    ) -> Result<Option<AuthorizationRecord>, CoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, client_id, scope_id, reference, note, granted_at, expires_at, acknowledged
                 FROM scope_authorizations
                 WHERE client_id = ?1 AND scope_id = ?2
                 ORDER BY granted_at DESC, created_at DESC LIMIT 1",
                params![client_id, scope_id],
                map_authorization,
            )
            .optional()
            .map_err(CoreError::from)
    }


    pub fn latest_authorizations_for_project(
        &self,
        client_id: &str,
        project_id: &str,
    ) -> Result<HashMap<String, AuthorizationRecord>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, scope_id, reference, note, granted_at, expires_at, acknowledged
             FROM scope_authorizations
             WHERE client_id = ?1
               AND scope_id IN (
                   SELECT id FROM scopes WHERE client_id = ?1 AND project_id = ?2
               )
             ORDER BY scope_id, granted_at DESC, created_at DESC, id DESC",
        )?;
        let rows = statement.query_map(params![client_id, project_id], map_authorization)?;
        let mut latest = HashMap::new();
        for row in rows {
            let record = row?;
            let scope_id = record.scope_id.clone();
            latest.entry(scope_id).or_insert(record);
        }
        Ok(latest)
    }


    pub fn validate_scan_scope(
        &self,
        client_id: &str,
        project_id: &str,
        scope_id: &str,
        now: i64,
        allow_internal: bool,
    ) -> Result<(), CoreError> {
        let client = self
            .client_by_id(client_id)?
            .ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        if client.archived {
            return Err(CoreError::Authorization("клиент архивирован".to_owned()));
        }
        let project = self
            .project_by_id(client_id, project_id)?
            .ok_or_else(|| CoreError::NotFound("проект".to_owned()))?;
        let scope = self
            .scope_by_id(client_id, scope_id)?
            .ok_or_else(|| CoreError::NotFound("цель".to_owned()))?;
        let authorization = self.latest_authorization(client_id, scope_id)?;
        validate_scan_request(
            &project,
            &scope,
            authorization.as_ref(),
            now,
            allow_internal,
        )
    }




    pub fn validate_website_audit_scope(
        &self,
        client_id: &str,
        project_id: &str,
        scope_id: &str,
        expected_url: &str,
        now: i64,
        allow_internal: bool,
    ) -> Result<(), CoreError> {
        if normalize_target(TargetKind::Url, expected_url)? != expected_url {
            return Err(CoreError::Validation(
                "live-проверка требует нормализованный URL".to_owned(),
            ));
        }
        let connection = self.lock()?;
        let client = connection
            .query_row(
                "SELECT id, name, contact, email, phone, notes, color, archived, created_at, updated_at
                 FROM clients WHERE id = ?1",
                [client_id],
                map_client,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        if client.archived {
            return Err(CoreError::Authorization("клиент архивирован".to_owned()));
        }
        let project = connection
            .query_row(
                "SELECT id, client_id, name, kind, archived, created_at, updated_at
                 FROM projects WHERE client_id = ?1 AND id = ?2",
                params![client_id, project_id],
                map_project,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("проект".to_owned()))?;
        let scope = connection
            .query_row(
                "SELECT id, client_id, project_id, kind, canonical_value, display_name, created_at, updated_at
                 FROM scopes WHERE client_id = ?1 AND id = ?2",
                params![client_id, scope_id],
                map_scope,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("URL-цель".to_owned()))?;
        if scope.kind != TargetKind::Url || scope.value != expected_url {
            return Err(CoreError::Authorization(
                "URL больше не совпадает с точной сохранённой URL-целью".to_owned(),
            ));
        }
        if allow_internal && !matches!(project.kind, ProjectKind::Internal | ProjectKind::Mixed) {
            return Err(CoreError::Authorization(
                "внутренние адреса доступны только для internal/mixed проекта".to_owned(),
            ));
        }
        let authorization = connection
            .query_row(
                "SELECT id, client_id, scope_id, reference, note, granted_at, expires_at, acknowledged
                 FROM scope_authorizations
                 WHERE client_id = ?1 AND scope_id = ?2
                 ORDER BY granted_at DESC, created_at DESC LIMIT 1",
                params![client_id, scope_id],
                map_authorization,
            )
            .optional()?;
        validate_scan_request(
            &project,
            &scope,
            authorization.as_ref(),
            now,
            allow_internal,
        )
    }



    pub fn validate_local_audit_scope(
        &self,
        client_id: &str,
        project_id: &str,
        scope_id: &str,
        current_host: &str,
        now: i64,
    ) -> Result<(), CoreError> {
        let client = self
            .client_by_id(client_id)?
            .ok_or_else(|| CoreError::NotFound("клиент".to_owned()))?;
        if client.archived {
            return Err(CoreError::Authorization("клиент архивирован".to_owned()));
        }
        let project = self
            .project_by_id(client_id, project_id)?
            .ok_or_else(|| CoreError::NotFound("проект".to_owned()))?;
        let scope = self
            .scope_by_id(client_id, scope_id)?
            .ok_or_else(|| CoreError::NotFound("Windows-хост".to_owned()))?;
        let authorization = self.latest_authorization(client_id, scope_id)?;
        validate_local_audit_request(&project, &scope, authorization.as_ref(), current_host, now)
    }


    pub fn list_audit_log(
        &self,
        client_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AuditEntry>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, client_name_snapshot, actor, action, entity_type, entity_id,
                    details_json, created_at
             FROM audit_log
             WHERE (?1 IS NULL OR client_id = ?1)
             ORDER BY created_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows =
            statement.query_map(params![client_id, i64::from(limit.clamp(1, 5000))], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    client_id: row.get(1)?,
                    client_name_snapshot: row.get(2)?,
                    actor: row.get(3)?,
                    action: row.get(4)?,
                    entity_type: row.get(5)?,
                    entity_id: row.get(6)?,
                    details_json: row.get(7)?,
                    created_at: row.get(8)?,
                })
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }





    pub fn upsert_finding(
        &self,
        draft: &FindingDraft,
        scan_id: Option<&str>,
        actor: &str,
    ) -> Result<Finding, CoreError> {
        validate_finding_draft(draft)?;
        let dedup_key = draft.dedup_key();
        let now = now_unix();
        let due_at = draft
            .due_at
            .or_else(|| default_due_at(draft.risk_score, now));
        let evidence_json = draft.evidence.to_string();
        let cve_ids_json = serde_json::to_string(&draft.cve_ids)?;
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let asset_belongs_to_project: bool = transaction.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM assets
                 WHERE client_id = ?1 AND project_id = ?2 AND id = ?3
             )",
            params![draft.client_id, draft.project_id, draft.asset_id],
            |row| row.get::<_, i64>(0).map(|exists| exists != 0),
        )?;
        if !asset_belongs_to_project {
            return Err(CoreError::Validation(
                "актив не принадлежит указанному клиенту и проекту".to_owned(),
            ));
        }
        if let Some(service_id) = draft.service_id.as_deref() {
            let service_belongs_to_asset: bool = transaction.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM services
                     WHERE client_id = ?1 AND project_id = ?2 AND asset_id = ?3 AND id = ?4
                 )",
                params![
                    draft.client_id,
                    draft.project_id,
                    draft.asset_id,
                    service_id
                ],
                |row| row.get::<_, i64>(0).map(|exists| exists != 0),
            )?;
            if !service_belongs_to_asset {
                return Err(CoreError::Validation(
                    "сервис не принадлежит указанному активу".to_owned(),
                ));
            }
        }

        let existing: Option<(String, String)> = transaction
            .query_row(
                "SELECT id, status FROM findings WHERE client_id = ?1 AND dedup_key = ?2",
                params![draft.client_id, dedup_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let client_name = client_name(&transaction, &draft.client_id)?;
        let finding_id = if let Some((id, status_value)) = existing {
            let status = FindingStatus::parse(&status_value).ok_or_else(|| {
                CoreError::Validation("в базе указан неизвестный статус finding".to_owned())
            })?;
            let next_status = if status == FindingStatus::Fixed {
                FindingStatus::Open
            } else {
                status
            };
            transaction.execute(
                "UPDATE findings
                 SET service_id = ?3, title = ?4, description = ?5, remediation = ?6,
                     base_severity = ?7, risk_score = ?8, confidence = ?9,
                     severity_band = ?10, status = ?11, evidence_json = ?12, cve_ids_json = ?13,
                     last_seen = ?14, due_at = COALESCE(due_at, ?15),
                     last_scan_id = COALESCE(?16, last_scan_id), consecutive_clean_scans = 0
                 WHERE client_id = ?1 AND id = ?2",
                params![
                    draft.client_id,
                    id,
                    draft.service_id,
                    draft.title,
                    draft.description,
                    draft.remediation,
                    draft.base_severity,
                    draft.risk_score,
                    draft.confidence,
                    risk_band_str(draft.risk_score),
                    next_status.as_str(),
                    evidence_json,
                    cve_ids_json,
                    now,
                    due_at,
                    scan_id
                ],
            )?;
            if status == FindingStatus::Fixed {
                insert_finding_event(
                    &transaction,
                    FindingEventInsert {
                        client_id: &draft.client_id,
                        finding_id: &id,
                        actor,
                        event_type: "reopened",
                        old_status: Some(FindingStatus::Fixed),
                        new_status: Some(FindingStatus::Open),
                        comment: "Обнаружено повторным сканом.",
                        created_at: now,
                    },
                )?;
                insert_audit(
                    &transaction,
                    AuditRecord {
                        client_id: Some(&draft.client_id),
                        client_name_snapshot: Some(&client_name),
                        actor,
                        action: "finding.reopened",
                        entity_type: "finding",
                        entity_id: &id,
                        details: json!({"check_id": draft.check_id}),
                        created_at: now,
                    },
                )?;
            }
            id
        } else {
            let id = Uuid::new_v4().to_string();
            transaction.execute(
                "INSERT INTO findings
                    (id, client_id, project_id, asset_id, service_id, check_id, dedup_key,
                     discriminator, title, description, remediation, base_severity, risk_score,
                     confidence, severity_band, status, evidence_json, cve_ids_json, first_seen,
                     last_seen, due_at, last_scan_id, consecutive_clean_scans)
                 VALUES
                    (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                     'open', ?16, ?17, ?18, ?18, ?19, ?20, 0)",
                params![
                    id,
                    draft.client_id,
                    draft.project_id,
                    draft.asset_id,
                    draft.service_id,
                    draft.check_id,
                    dedup_key,
                    draft.discriminator,
                    draft.title,
                    draft.description,
                    draft.remediation,
                    draft.base_severity,
                    draft.risk_score,
                    draft.confidence,
                    risk_band_str(draft.risk_score),
                    evidence_json,
                    cve_ids_json,
                    now,
                    due_at,
                    scan_id
                ],
            )?;
            insert_finding_event(
                &transaction,
                FindingEventInsert {
                    client_id: &draft.client_id,
                    finding_id: &id,
                    actor,
                    event_type: "created",
                    old_status: None,
                    new_status: Some(FindingStatus::Open),
                    comment: "Находка создана.",
                    created_at: now,
                },
            )?;
            insert_audit(
                &transaction,
                AuditRecord {
                    client_id: Some(&draft.client_id),
                    client_name_snapshot: Some(&client_name),
                    actor,
                    action: "finding.created",
                    entity_type: "finding",
                    entity_id: &id,
                    details: json!({"check_id": draft.check_id, "risk_score": draft.risk_score}),
                    created_at: now,
                },
            )?;
            id
        };

        let finding = transaction.query_row(
            "SELECT id, client_id, project_id, asset_id, service_id, check_id, dedup_key,
                    discriminator, title, description, remediation, base_severity, risk_score,
                    confidence, status, evidence_json, cve_ids_json, first_seen, last_seen,
                    due_at, last_scan_id, consecutive_clean_scans
             FROM findings WHERE client_id = ?1 AND id = ?2",
            params![draft.client_id, finding_id],
            map_finding,
        )?;
        transaction.commit()?;
        Ok(finding)
    }


    pub fn list_findings(
        &self,
        client_id: &str,
        project_id: Option<&str>,
        status: Option<FindingStatus>,
        limit: u32,
    ) -> Result<Vec<Finding>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, project_id, asset_id, service_id, check_id, dedup_key,
                    discriminator, title, description, remediation, base_severity, risk_score,
                    confidence, status, evidence_json, cve_ids_json, first_seen, last_seen,
                    due_at, last_scan_id, consecutive_clean_scans
             FROM findings
             WHERE client_id = ?1
               AND (?2 IS NULL OR project_id = ?2)
               AND (?3 IS NULL OR status = ?3)
             ORDER BY risk_score DESC, last_seen DESC
             LIMIT ?4",
        )?;
        let status_value = status.map(FindingStatus::as_str);
        let rows = statement.query_map(
            params![
                client_id,
                project_id,
                status_value,
                i64::from(limit.clamp(1, 5000))
            ],
            map_finding,
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }


    pub fn export_findings_json(
        &self,
        client_id: &str,
        output_path: impl AsRef<Path>,
    ) -> Result<(), CoreError> {
        let findings = self.list_findings(client_id, None, None, 5000)?;
        self.record_export_action(client_id, "findings.exported.json", findings.len())?;
        let output_path = output_path.as_ref();
        create_new_output_parent(output_path)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output_path)?;
        serde_json::to_writer_pretty(&mut file, &findings)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }





    fn cve_details_for(&self, cve_ids: &[String]) -> Vec<(String, Option<f64>, bool, Option<f64>)> {
        let mut out = Vec::new();
        if cve_ids.is_empty() {
            return out;
        }
        let Ok(connection) = self.lock() else {
            return Vec::new();
        };
        let Ok(mut statement) =
            connection.prepare("SELECT cvss_v3, in_kev, epss FROM cves WHERE id = ?1")
        else {
            return Vec::new();
        };
        for cve_id in cve_ids {
            let details = statement.query_row([cve_id], |row| {
                Ok((
                    row.get::<_, Option<f64>>(0)?,
                    row.get::<_, i64>(1)? != 0,
                    row.get::<_, Option<f64>>(2)?,
                ))
            });
            out.push(match details {
                Ok((cvss, kev, epss)) => (cve_id.clone(), cvss, kev, epss),
                Err(_) => (cve_id.clone(), None, false, None),
            });
        }
        out
    }


    fn cve_report_line(&self, cve_ids: &[String]) -> String {
        if cve_ids.is_empty() {
            return "CVE: —".to_owned();
        }
        let details = self.cve_details_for(cve_ids);
        let parts: Vec<String> = details
            .iter()
            .map(|(cve_id, cvss, kev, epss)| {
                let mut line = cve_id.clone();
                if let Some(cvss) = cvss {
                    line.push_str(&format!(" (CVSS {cvss:.1}"));
                    if *kev {
                        line.push_str(", KEV");
                    }
                    if let Some(epss) = epss {
                        line.push_str(&format!(", EPSS {epss:.3}"));
                    }
                    line.push(')');
                } else if *kev {
                    line.push_str(" (KEV)");
                }
                line
            })
            .collect();
        format!("CVE: {}", parts.join(", "))
    }


    fn priority_line(risk_score: f32, due_at: Option<i64>) -> String {
        let band = match crate::risk::risk_band(risk_score) {
            crate::risk::RiskBand::Critical => "Критический",
            crate::risk::RiskBand::High => "Высокий",
            crate::risk::RiskBand::Medium => "Средний",
            crate::risk::RiskBand::Low => "Низкий",
            crate::risk::RiskBand::Info => "Информационный",
        };
        match due_at {
            Some(due_at) => format!("Приоритет: {band}; срок устранения UTC Unix: {due_at}"),
            None => format!("Приоритет: {band}; срок устранения: —"),
        }
    }


    pub fn export_findings_defectdojo(
        &self,
        client_id: &str,
        output_path: impl AsRef<Path>,
    ) -> Result<(), CoreError> {
        let findings = self.list_findings(client_id, None, None, 5000)?;
        self.record_export_action(client_id, "findings.exported.defectdojo", findings.len())?;
        let mut entries = Vec::with_capacity(findings.len());
        for finding in &findings {
            let severity = match crate::risk::risk_band(finding.risk_score) {
                crate::risk::RiskBand::Critical => "Critical",
                crate::risk::RiskBand::High => "High",
                crate::risk::RiskBand::Medium => "Medium",
                crate::risk::RiskBand::Low => "Low",
                crate::risk::RiskBand::Info => "Info",
            };
            let mut description = finding.description.clone();
            let cve_line = self.cve_report_line(&finding.cve_ids);
            if !finding.cve_ids.is_empty() {
                description.push(' ');
                description.push_str(&cve_line);
            }
            entries.push(serde_json::json!({
                "title": format!("{} — {}", finding.check_id, finding.title),
                "severity": severity,
                "description": description,
                "mitigation": finding.remediation,
                "cve": finding.cve_ids.join(","),
                "active": matches!(
                    finding.status,
                    FindingStatus::Open | FindingStatus::InProgress
                ),
                "verified": false,
                "unique_id_from_tool": finding.id,
                "date": format_rfc3339(finding.first_seen),
                "risk": finding.risk_score,
                "tags": ["astrion", finding.check_id],
            }));
        }
        let output_path = output_path.as_ref();
        create_new_output_parent(output_path)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output_path)?;
        serde_json::to_writer_pretty(
            &mut file,
            &serde_json::json!({"name": "Astrion report", "findings": entries}),
        )?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }


    pub fn export_findings_csv(
        &self,
        client_id: &str,
        output_path: impl AsRef<Path>,
    ) -> Result<(), CoreError> {
        let findings = self.list_findings(client_id, None, None, 5000)?;
        self.record_export_action(client_id, "findings.exported.csv", findings.len())?;
        let output_path = output_path.as_ref();
        create_new_output_parent(output_path)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output_path)?;
        file.write_all(
            b"id,check_id,title,status,risk_score,confidence,asset_id,service_id,first_seen,last_seen,due_at,cve_ids\n",
        )?;
        for finding in findings {
            let row = [
                finding.id,
                finding.check_id,
                finding.title,
                finding.status.as_str().to_owned(),
                finding.risk_score.to_string(),
                finding.confidence.to_string(),
                finding.asset_id,
                finding.service_id.unwrap_or_default(),
                finding.first_seen.to_string(),
                finding.last_seen.to_string(),
                finding
                    .due_at
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
                finding.cve_ids.join(";"),
            ];
            let escaped = row.iter().map(|value| csv_field(value)).collect::<Vec<_>>();
            file.write_all(escaped.join(",").as_bytes())?;
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
        Ok(())
    }


    pub fn export_findings_docx(
        &self,
        client_id: &str,
        output_path: impl AsRef<Path>,
    ) -> Result<(), CoreError> {
        let findings = self.list_findings(client_id, None, None, 5000)?;
        self.record_export_action(client_id, "findings.exported.docx", findings.len())?;
        let output_path = output_path.as_ref();
        create_new_output_parent(output_path)?;
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output_path)?;
        let mut cleanup = TempFileCleanup::new(output_path.to_path_buf());
        let mut archive = zip::ZipWriter::new(output);
        let options = || {
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
        };

        archive.start_file("[Content_Types].xml", options())?;
        archive.write_all(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#,
        )?;
        archive.start_file("_rels/.rels", options())?;
        archive.write_all(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#,
        )?;

        archive.start_file("word/document.xml", options())?;
        archive.write_all(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>"#,
        )?;
        write_docx_paragraph(&mut archive, "Astrion — отчёт по находкам")?;
        write_docx_paragraph(
            &mut archive,
            &format!("Клиент: {client_id}; сформировано UTC Unix: {}", now_unix()),
        )?;
        write_docx_paragraph(&mut archive, &format!("Всего находок: {}", findings.len()))?;

        for finding in findings {
            let status = match finding.status {
                FindingStatus::Open => "Открыта",
                FindingStatus::InProgress => "В работе",
                FindingStatus::RiskAccepted => "Риск принят",
                FindingStatus::FalsePositive => "Ложное срабатывание",
                FindingStatus::Fixed => "Исправлена",
            };
            write_docx_paragraph(
                &mut archive,
                &format!("{} — {}", finding.check_id, finding.title),
            )?;
            write_docx_paragraph(
                &mut archive,
                &format!(
                    "Статус: {status}; риск: {:.1}/10; уверенность: {:.0}%",
                    finding.risk_score,
                    finding.confidence * 100.0
                ),
            )?;
            write_docx_paragraph(
                &mut archive,
                &format!(
                    "Актив: {}; сервис: {}",
                    finding.asset_id,
                    finding.service_id.as_deref().unwrap_or("—")
                ),
            )?;
            write_docx_paragraph(&mut archive, &format!("Описание: {}", finding.description))?;
            write_docx_paragraph(
                &mut archive,
                &Self::priority_line(finding.risk_score, finding.due_at),
            )?;
            write_docx_paragraph(
                &mut archive,
                &format!("Рекомендация: {}", finding.remediation),
            )?;
            write_docx_paragraph(&mut archive, &self.cve_report_line(&finding.cve_ids))?;
            write_docx_paragraph(
                &mut archive,
                &format!(
                    "Первое обнаружение UTC Unix: {}; последнее: {}",
                    finding.first_seen, finding.last_seen
                ),
            )?;
        }
        archive.write_all(b"  </w:body>\n</w:document>")?;
        let output = archive.finish()?;
        output.sync_all()?;
        cleanup.disarm();
        Ok(())
    }


    pub fn export_findings_pdf(
        &self,
        client_id: &str,
        output_path: impl AsRef<Path>,
    ) -> Result<(), CoreError> {
        let findings = self.list_findings(client_id, None, None, 5000)?;
        self.record_export_action(client_id, "findings.exported.pdf", findings.len())?;

        let font = printpdf::ParsedFont::from_bytes(
            epaint_default_fonts::UBUNTU_LIGHT,
            0,
            &mut Vec::new(),
        )
        .ok_or_else(|| {
            CoreError::Validation("Не удалось загрузить встроенный шрифт PDF-отчёта.".to_owned())
        })?;
        let mut document = printpdf::PdfDocument::new("Astrion — отчёт по находкам");
        let font_id = document.add_font(&font);

        let mut lines = Vec::new();
        append_pdf_lines(&mut lines, "Astrion — отчёт по находкам");
        append_pdf_lines(
            &mut lines,
            &format!("Клиент: {client_id}; сформировано UTC Unix: {}", now_unix()),
        );
        append_pdf_lines(&mut lines, &format!("Всего находок: {}", findings.len()));
        lines.push(String::new());
        for finding in findings {
            let status = match finding.status {
                FindingStatus::Open => "Открыта",
                FindingStatus::InProgress => "В работе",
                FindingStatus::RiskAccepted => "Риск принят",
                FindingStatus::FalsePositive => "Ложное срабатывание",
                FindingStatus::Fixed => "Исправлена",
            };
            append_pdf_lines(
                &mut lines,
                &format!("{} — {}", finding.check_id, finding.title),
            );
            append_pdf_lines(
                &mut lines,
                &format!(
                    "Статус: {status}; риск: {:.1}/10; уверенность: {:.0}%",
                    finding.risk_score,
                    finding.confidence * 100.0
                ),
            );
            append_pdf_lines(
                &mut lines,
                &format!(
                    "Актив: {}; сервис: {}",
                    finding.asset_id,
                    finding.service_id.as_deref().unwrap_or("—")
                ),
            );
            append_pdf_lines(&mut lines, &format!("Описание: {}", finding.description));
            append_pdf_lines(
                &mut lines,
                &Self::priority_line(finding.risk_score, finding.due_at),
            );
            append_pdf_lines(
                &mut lines,
                &format!("Рекомендация: {}", finding.remediation),
            );
            let cve_ids = finding
                .cve_ids
                .iter()
                .take(100)
                .cloned()
                .collect::<Vec<_>>();
            append_pdf_lines(&mut lines, &self.cve_report_line(&cve_ids));
            append_pdf_lines(
                &mut lines,
                &format!(
                    "Первое обнаружение UTC Unix: {}; последнее: {}",
                    finding.first_seen, finding.last_seen
                ),
            );
            lines.push(String::new());
        }
        if lines.is_empty() {
            lines.push("Находок нет.".to_owned());
        }

        let pages = lines
            .chunks(58)
            .map(|page_lines| {
                let mut operations = vec![
                    printpdf::Op::StartTextSection,
                    printpdf::Op::SetTextCursor {
                        pos: printpdf::Point::new(printpdf::Mm(15.0), printpdf::Mm(282.0)),
                    },
                    printpdf::Op::SetFont {
                        size: printpdf::Pt(9.0),
                        font: printpdf::PdfFontHandle::External(font_id.clone()),
                    },
                    printpdf::Op::SetLineHeight {
                        lh: printpdf::Pt(11.0),
                    },
                ];
                for (index, line) in page_lines.iter().enumerate() {
                    if index > 0 {
                        operations.push(printpdf::Op::AddLineBreak);
                    }
                    operations.push(printpdf::Op::ShowText {
                        items: vec![printpdf::TextItem::Text(line.clone())],
                    });
                }
                operations.push(printpdf::Op::EndTextSection);
                printpdf::PdfPage::new(printpdf::Mm(210.0), printpdf::Mm(297.0), operations)
            })
            .collect();
        let pdf_bytes = document
            .with_pages(pages)
            .save(&printpdf::PdfSaveOptions::default(), &mut Vec::new());
        if pdf_bytes.len() > 64 * 1024 * 1024 {
            return Err(CoreError::Validation(
                "PDF-отчёт превышает ограничение размера 64 МиБ.".to_owned(),
            ));
        }

        let output_path = output_path.as_ref();
        create_new_output_parent(output_path)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output_path)?;
        let mut cleanup = TempFileCleanup::new(output_path.to_path_buf());
        output.write_all(&pdf_bytes)?;
        output.sync_all()?;
        cleanup.disarm();
        Ok(())
    }

    fn record_export_action(
        &self,
        client_id: &str,
        action: &str,
        record_count: usize,
    ) -> Result<(), CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let client_name = client_name(&transaction, client_id)?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor: "local_user",
                action,
                entity_type: "finding",
                entity_id: client_id,
                details: json!({"record_count": record_count}),
                created_at: now,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }


    pub fn transition_finding(
        &self,
        client_id: &str,
        finding_id: &str,
        next_status: FindingStatus,
        actor: &str,
        comment: &str,
    ) -> Result<Finding, CoreError> {
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<(String, String)> = transaction
            .query_row(
                "SELECT status, project_id FROM findings WHERE client_id = ?1 AND id = ?2",
                params![client_id, finding_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (status_value, _project_id) =
            current.ok_or_else(|| CoreError::NotFound("находка".to_owned()))?;
        let current_status = FindingStatus::parse(&status_value)
            .ok_or_else(|| CoreError::Validation("неизвестный статус finding".to_owned()))?;
        if !current_status.can_transition_to(next_status) {
            return Err(CoreError::Validation(
                "недопустимый переход статуса finding".to_owned(),
            ));
        }
        transaction.execute(
            "UPDATE findings SET status = ?3 WHERE client_id = ?1 AND id = ?2",
            params![client_id, finding_id, next_status.as_str()],
        )?;
        insert_finding_event(
            &transaction,
            FindingEventInsert {
                client_id,
                finding_id,
                actor,
                event_type: "status_changed",
                old_status: Some(current_status),
                new_status: Some(next_status),
                comment: comment.trim(),
                created_at: now,
            },
        )?;
        let client_name = client_name(&transaction, client_id)?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "finding.status_changed",
                entity_type: "finding",
                entity_id: finding_id,
                details: json!({
                    "from": current_status.as_str(),
                    "to": next_status.as_str()
                }),
                created_at: now,
            },
        )?;
        let finding = transaction.query_row(
            "SELECT id, client_id, project_id, asset_id, service_id, check_id, dedup_key,
                    discriminator, title, description, remediation, base_severity, risk_score,
                    confidence, status, evidence_json, cve_ids_json, first_seen, last_seen,
                    due_at, last_scan_id, consecutive_clean_scans
             FROM findings WHERE client_id = ?1 AND id = ?2",
            params![client_id, finding_id],
            map_finding,
        )?;
        transaction.commit()?;
        Ok(finding)
    }


    pub fn list_finding_events(
        &self,
        client_id: &str,
        finding_id: &str,
    ) -> Result<Vec<FindingEvent>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, finding_id, actor, event_type, old_status, new_status,
                    comment, created_at
             FROM finding_events
             WHERE client_id = ?1 AND finding_id = ?2
             ORDER BY created_at DESC, id DESC",
        )?;
        let rows = statement.query_map(params![client_id, finding_id], map_finding_event)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }






    pub fn apply_clean_scan(
        &self,
        client_id: &str,
        project_id: &str,
        scan_id: &str,
        seen_dedup_keys: &[String],
        scan_complete: bool,
        actor: &str,
    ) -> Result<u32, CoreError> {
        if !scan_complete {
            return Ok(0);
        }
        let seen: HashSet<&str> = seen_dedup_keys.iter().map(String::as_str).collect();
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let scan_status: Option<String> = transaction
            .query_row(
                "SELECT status FROM scans WHERE client_id = ?1 AND project_id = ?2 AND id = ?3",
                params![client_id, project_id, scan_id],
                |row| row.get(0),
            )
            .optional()?;
        if scan_status.as_deref() != Some("completed") {
            return Err(CoreError::Validation(
                "автозакрытие находок допускается только после полного успешного скана".to_owned(),
            ));
        }

        let mut statement = transaction.prepare(
            "SELECT id, dedup_key, status, consecutive_clean_scans
             FROM findings
             WHERE client_id = ?1 AND project_id = ?2
               AND status IN ('open', 'in_progress', 'risk_accepted')",
        )?;
        let rows = statement.query_map(params![client_id, project_id], |row| {
            let clean_scans_value: i64 = row.get(3)?;
            let clean_scans = u32::try_from(clean_scans_value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                clean_scans,
            ))
        })?;
        let candidates = rows.collect::<Result<Vec<_>, _>>()?;
        drop(statement);

        let mut fixed_count = 0_u32;
        for (finding_id, dedup_key, status_value, clean_scans) in candidates {
            if seen.contains(dedup_key.as_str()) {
                continue;
            }
            let current_status = FindingStatus::parse(&status_value)
                .ok_or_else(|| CoreError::Validation("неизвестный статус finding".to_owned()))?;
            let next_count = clean_scans.saturating_add(1);
            let became_fixed = next_count >= 2;
            let next_status = if became_fixed {
                FindingStatus::Fixed
            } else {
                current_status
            };
            transaction.execute(
                "UPDATE findings
                 SET consecutive_clean_scans = ?3, last_scan_id = ?4, status = ?5
                 WHERE client_id = ?1 AND id = ?2",
                params![
                    client_id,
                    finding_id,
                    next_count,
                    scan_id,
                    next_status.as_str()
                ],
            )?;
            if became_fixed {
                fixed_count = fixed_count.saturating_add(1);
                insert_finding_event(
                    &transaction,
                    FindingEventInsert {
                        client_id,
                        finding_id: &finding_id,
                        actor,
                        event_type: "auto_fixed",
                        old_status: Some(current_status),
                        new_status: Some(FindingStatus::Fixed),
                        comment: "Не обнаружена в двух последовательных полных сканах.",
                        created_at: now,
                    },
                )?;
            }
        }
        transaction.commit()?;
        Ok(fixed_count)
    }


    pub fn create_snapshot(
        &self,
        client_id: &str,
        project_id: &str,
        scan_id: &str,
        hygiene_score: Option<f32>,
        items: &[SnapshotItemDraft],
        actor: &str,
    ) -> Result<Snapshot, CoreError> {
        if let Some(score) = hygiene_score {
            if !score.is_finite() || !(0.0..=100.0).contains(&score) {
                return Err(CoreError::Validation(
                    "hygiene score должен быть в диапазоне 0–100".to_owned(),
                ));
            }
        }
        if items.len() > 100_000 {
            return Err(CoreError::Validation(
                "в snapshot превышено максимальное число элементов".to_owned(),
            ));
        }
        let mut unique_keys = HashSet::with_capacity(items.len());
        let mut prepared = Vec::with_capacity(items.len());
        let mut total_bytes = 0_usize;
        for item in items {
            if item.object_key.trim().is_empty() || item.object_key.len() > 512 {
                return Err(CoreError::Validation(
                    "ключ элемента snapshot пуст или превышает 512 байт".to_owned(),
                ));
            }
            if !unique_keys.insert((item.object_type.as_str(), item.object_key.as_str())) {
                return Err(CoreError::Validation(
                    "в snapshot обнаружен повторяющийся ключ объекта".to_owned(),
                ));
            }
            let payload_json = item.payload.to_string();
            total_bytes = total_bytes.saturating_add(payload_json.len());
            if payload_json.len() > 2 * 1024 * 1024 || total_bytes > 100 * 1024 * 1024 {
                return Err(CoreError::Validation(
                    "данные snapshot превышают допустимый размер".to_owned(),
                ));
            }
            prepared.push((
                item.object_type,
                item.object_key.as_str(),
                state_hash(&item.payload)?,
                payload_json,
            ));
        }

        let id = Uuid::new_v4().to_string();
        let now = now_unix();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let scan: Option<String> = transaction
            .query_row(
                "SELECT status FROM scans
                 WHERE client_id = ?1 AND project_id = ?2 AND id = ?3",
                params![client_id, project_id, scan_id],
                |row| row.get(0),
            )
            .optional()?;
        if scan.as_deref() != Some("completed") {
            return Err(CoreError::Validation(
                "snapshot создаётся только после полного успешного скана".to_owned(),
            ));
        }
        transaction.execute(
            "INSERT INTO snapshots
                (id, client_id, project_id, scan_id, hygiene_score, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, client_id, project_id, scan_id, hygiene_score, now],
        )?;
        for (object_type, object_key, hash, payload_json) in prepared {
            transaction.execute(
                "INSERT INTO snapshot_items
                    (id, client_id, snapshot_id, object_type, object_key, state_hash, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    Uuid::new_v4().to_string(),
                    client_id,
                    id,
                    object_type.as_str(),
                    object_key,
                    hash,
                    payload_json
                ],
            )?;
        }
        let client_name = client_name(&transaction, client_id)?;
        insert_audit(
            &transaction,
            AuditRecord {
                client_id: Some(client_id),
                client_name_snapshot: Some(&client_name),
                actor,
                action: "snapshot.created",
                entity_type: "snapshot",
                entity_id: &id,
                details: json!({"project_id": project_id, "item_count": items.len()}),
                created_at: now,
            },
        )?;
        let snapshot = Snapshot {
            id,
            client_id: client_id.to_owned(),
            project_id: project_id.to_owned(),
            scan_id: scan_id.to_owned(),
            hygiene_score,
            created_at: now,
        };
        transaction.commit()?;
        Ok(snapshot)
    }


    pub fn list_snapshots(
        &self,
        client_id: &str,
        project_id: &str,
    ) -> Result<Vec<Snapshot>, CoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, client_id, project_id, scan_id, hygiene_score, created_at
             FROM snapshots
             WHERE client_id = ?1 AND project_id = ?2
             ORDER BY created_at DESC, id DESC",
        )?;
        let rows = statement.query_map(params![client_id, project_id], |row| {
            Ok(Snapshot {
                id: row.get(0)?,
                client_id: row.get(1)?,
                project_id: row.get(2)?,
                scan_id: row.get(3)?,
                hygiene_score: row.get::<_, Option<f64>>(4)?.map(|score| score as f32),
                created_at: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }


    pub fn diff_snapshots(
        &self,
        client_id: &str,
        before_id: &str,
        after_id: &str,
    ) -> Result<Vec<SnapshotDiffEntry>, CoreError> {
        let connection = self.lock()?;
        let before_project: Option<String> = connection
            .query_row(
                "SELECT project_id FROM snapshots WHERE client_id = ?1 AND id = ?2",
                params![client_id, before_id],
                |row| row.get(0),
            )
            .optional()?;
        let after_project: Option<String> = connection
            .query_row(
                "SELECT project_id FROM snapshots WHERE client_id = ?1 AND id = ?2",
                params![client_id, after_id],
                |row| row.get(0),
            )
            .optional()?;
        let before_project =
            before_project.ok_or_else(|| CoreError::NotFound("первый snapshot".to_owned()))?;
        let after_project =
            after_project.ok_or_else(|| CoreError::NotFound("второй snapshot".to_owned()))?;
        if before_project != after_project {
            return Err(CoreError::Validation(
                "сравнивать можно только snapshot одного проекта".to_owned(),
            ));
        }

        let before_items = snapshot_item_map(&connection, client_id, before_id)?;
        let after_items = snapshot_item_map(&connection, client_id, after_id)?;
        let keys: BTreeSet<(String, String)> = before_items
            .keys()
            .chain(after_items.keys())
            .cloned()
            .collect();
        let mut diff = Vec::with_capacity(keys.len());
        for (object_type_value, object_key) in keys {
            let before = before_items.get(&(object_type_value.clone(), object_key.clone()));
            let after = after_items.get(&(object_type_value.clone(), object_key.clone()));
            let change = match (before, after) {
                (None, Some(_)) => SnapshotChangeKind::New,
                (Some(_), None) => SnapshotChangeKind::Removed,
                (Some((before_hash, _)), Some((after_hash, _))) if before_hash != after_hash => {
                    SnapshotChangeKind::Changed
                }
                (Some(_), Some(_)) => SnapshotChangeKind::Unchanged,
                (None, None) => continue,
            };
            let object_type = SnapshotObjectType::parse(&object_type_value).ok_or_else(|| {
                CoreError::Validation("в snapshot указан неизвестный тип объекта".to_owned())
            })?;
            diff.push(SnapshotDiffEntry {
                change,
                object_type,
                object_key,
                before: before.map(|(_, payload)| payload.clone()),
                after: after.map(|(_, payload)| payload.clone()),
            });
        }
        Ok(diff)
    }

    fn lock(&self) -> Result<MutexGuard<'_, rusqlite::Connection>, CoreError> {
        self.connection.lock().map_err(|_| CoreError::DatabaseLock)
    }

    fn configure_and_migrate(
        connection: &mut rusqlite::Connection,
        key: &[u8; 32],
        database_path: Option<&Path>,
    ) -> Result<(), CoreError> {
        let mut key_hex = bytes_to_hex(key);
        let mut key_statement = format!("PRAGMA key = \"x'{key_hex}'\";");
        let key_result = connection.execute_batch(&key_statement);
        key_statement.zeroize();
        key_hex.zeroize();
        key_result?;

        let cipher_version: Option<String> = connection
            .query_row("PRAGMA cipher_version", [], |row| row.get(0))
            .optional()?;
        if !matches!(cipher_version.as_deref(), Some(version) if !version.trim().is_empty()) {
            return Err(CoreError::SqlCipherUnavailable);
        }

        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = FULL;
             PRAGMA journal_mode = WAL;
             PRAGMA cipher_memory_security = ON;",
        )?;
        apply_embedded_migrations(connection, database_path)?;
        Ok(())
    }

    #[cfg(test)]
    fn in_memory_for_test() -> Result<Self, CoreError> {
        let mut connection = rusqlite::Connection::open_in_memory()?;
        Self::configure_and_migrate(&mut connection, &[0x4a; 32], None)?;
        Ok(Self {
            connection: Mutex::new(connection),
            data_dir: None,
            database_path: None,
        })
    }
}

fn apply_embedded_migrations(
    connection: &mut rusqlite::Connection,
    database_path: Option<&Path>,
) -> Result<(), CoreError> {
    let current_version = current_schema_version(connection)?;
    if current_version > LATEST_SCHEMA_VERSION {
        return Err(CoreError::NewerSchema);
    }
    if current_version > 0 && current_version < LATEST_SCHEMA_VERSION {
        let database_path = database_path.ok_or(CoreError::UnsupportedPlatform)?;
        backup_before_migration(connection, database_path, current_version)?;
    }

    for &(version, sql) in EMBEDDED_MIGRATIONS {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_version = applied_schema_version(&transaction)?;
        if current_version >= version {
            continue;
        }
        if current_version + 1 != version {
            return Err(CoreError::Migration(
                "версии встроенных миграций должны идти последовательно".to_owned(),
            ));
        }
        transaction.execute_batch(sql)?;
        let applied_version = applied_schema_version(&transaction)?;
        if applied_version != version {
            return Err(CoreError::Migration(
                "миграция не записала ожидаемую версию схемы".to_owned(),
            ));
        }
        transaction.pragma_update(None, "user_version", version)?;
        transaction.commit()?;
    }

    let migration_version = current_schema_version(connection)?;
    if migration_version != LATEST_SCHEMA_VERSION {
        return Err(CoreError::Migration(
            "не удалось применить все встроенные миграции".to_owned(),
        ));
    }
    connection.pragma_update(None, "user_version", migration_version)?;
    Ok(())
}


fn applied_schema_version(connection: &rusqlite::Connection) -> Result<i64, CoreError> {
    let schema_meta_exists: bool = connection.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM sqlite_master
             WHERE type = 'table' AND name = 'schema_meta'
         )",
        [],
        |row| row.get::<_, i64>(0).map(|exists| exists != 0),
    )?;
    if schema_meta_exists {
        let version: Option<i64> =
            connection.query_row("SELECT MAX(version) FROM schema_meta", [], |row| row.get(0))?;
        if let Some(version) = version {
            return Ok(version);
        }
    }
    let user_version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(user_version)
}

fn current_schema_version(connection: &rusqlite::Connection) -> Result<i64, CoreError> {
    let user_version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let schema_meta_exists: bool = connection.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM sqlite_master
             WHERE type = 'table' AND name = 'schema_meta'
         )",
        [],
        |row| row.get::<_, i64>(0).map(|exists| exists != 0),
    )?;
    let schema_meta_version: Option<i64> = if schema_meta_exists {
        connection.query_row("SELECT MAX(version) FROM schema_meta", [], |row| {
            row.get::<_, Option<i64>>(0)
        })?
    } else {
        None
    };

    if schema_meta_exists && schema_meta_version.is_none() {
        return Err(CoreError::Migration(
            "таблица schema_meta существует без применённых миграций".to_owned(),
        ));
    }
    if user_version > LATEST_SCHEMA_VERSION
        || schema_meta_version.is_some_and(|version| version > LATEST_SCHEMA_VERSION)
    {
        return Err(CoreError::NewerSchema);
    }
    if user_version > 0 && schema_meta_version != Some(user_version) {
        return Err(CoreError::Migration(
            "PRAGMA user_version не совпадает с schema_meta".to_owned(),
        ));
    }
    if user_version > 0 && !schema_meta_exists {
        return Err(CoreError::Migration(
            "schema_meta отсутствует в версионированной базе".to_owned(),
        ));
    }

    Ok(schema_meta_version.unwrap_or(user_version))
}

fn read_feed_file(path: &Path) -> Result<Vec<u8>, CoreError> {
    let mut reader = File::open(path)?.take(MAX_FEED_BYTES as u64 + 1);
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FEED_BYTES {
        return Err(CoreError::Validation(
            "feed import: файл превышает лимит 64 МиБ".to_owned(),
        ));
    }
    Ok(bytes)
}

fn upsert_cve_feed_record(
    transaction: &Transaction<'_>,
    source: FeedSource,
    record: &CveFeedRecord,
    now: i64,
) -> Result<(), CoreError> {
    let existing_references: Option<String> = transaction
        .query_row(
            "SELECT references_json FROM cves WHERE id = ?1",
            [&record.cve_id],
            |row| row.get(0),
        )
        .optional()?;
    let references_json = merge_feed_references(existing_references, record.references.as_deref())?;
    let description = record.description.as_deref().unwrap_or("");
    let in_kev = record.in_kev.unwrap_or(false);

    transaction.execute(
        "INSERT INTO cves
            (id, description, cvss_v3, cvss_v3_vector, cvss_v4, cvss_v4_vector,
             epss, epss_percentile, in_kev, kev_date_added, published_at, modified_at,
             references_json, source, updated_at)
         VALUES
            (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
         ON CONFLICT(id) DO UPDATE SET
            description = CASE
                WHEN excluded.description <> '' THEN excluded.description
                ELSE cves.description
            END,
            cvss_v3 = COALESCE(excluded.cvss_v3, cves.cvss_v3),
            cvss_v3_vector = COALESCE(excluded.cvss_v3_vector, cves.cvss_v3_vector),
            cvss_v4 = COALESCE(excluded.cvss_v4, cves.cvss_v4),
            cvss_v4_vector = COALESCE(excluded.cvss_v4_vector, cves.cvss_v4_vector),
            epss = COALESCE(excluded.epss, cves.epss),
            epss_percentile = COALESCE(excluded.epss_percentile, cves.epss_percentile),
            in_kev = CASE WHEN ?16 != 0 THEN excluded.in_kev ELSE cves.in_kev END,
            kev_date_added = COALESCE(excluded.kev_date_added, cves.kev_date_added),
            published_at = COALESCE(excluded.published_at, cves.published_at),
            modified_at = COALESCE(excluded.modified_at, cves.modified_at),
            references_json = CASE
                WHEN ?17 != 0 THEN excluded.references_json
                ELSE cves.references_json
            END,
            source = excluded.source,
            updated_at = excluded.updated_at",
        params![
            record.cve_id,
            description,
            record.cvss_v3,
            record.cvss_v3_vector,
            record.cvss_v4,
            record.cvss_v4_vector,
            record.epss,
            record.epss_percentile,
            if in_kev { 1_i64 } else { 0_i64 },
            record.kev_date_added,
            record.published_at,
            record.modified_at,
            references_json,
            source.as_str(),
            now,
            if record.in_kev.is_some() {
                1_i64
            } else {
                0_i64
            },
            if record.references.is_some() {
                1_i64
            } else {
                0_i64
            },
        ],
    )?;

    if let Some(cpe_matches) = &record.cpe_matches {
        transaction.execute("DELETE FROM cve_cpe WHERE cve_id = ?1", [&record.cve_id])?;
        for cpe_match in cpe_matches {
            transaction.execute(
                "INSERT OR IGNORE INTO cve_cpe
                    (cve_id, cpe_uri, vulnerable, version_start_including,
                     version_start_excluding, version_end_including, version_end_excluding)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    record.cve_id,
                    cpe_match.cpe_uri,
                    if cpe_match.vulnerable { 1_i64 } else { 0_i64 },
                    cpe_match.versions.start_including,
                    cpe_match.versions.start_excluding,
                    cpe_match.versions.end_including,
                    cpe_match.versions.end_excluding,
                ],
            )?;
        }
    }

    for alias in &record.aliases {
        let alias = alias.trim().to_ascii_uppercase();
        if alias.is_empty() || alias.len() > 256 || alias == record.cve_id {
            return Err(CoreError::Validation(
                "feed import: CVE alias пуст или превышает 256 байт".to_owned(),
            ));
        }
        if alias.chars().any(char::is_control) {
            return Err(CoreError::Validation(
                "feed import: CVE alias содержит управляющий символ".to_owned(),
            ));
        }
        let existing_cve_id: Option<String> = transaction
            .query_row(
                "SELECT cve_id FROM cve_aliases WHERE alias = ?1",
                [&alias],
                |row| row.get(0),
            )
            .optional()?;
        if existing_cve_id
            .as_deref()
            .is_some_and(|existing| existing != record.cve_id)
        {
            return Err(CoreError::Validation(
                "feed import: alias уже связан с другим CVE".to_owned(),
            ));
        }
        transaction.execute(
            "INSERT INTO cve_aliases(alias, cve_id, source)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(alias) DO UPDATE SET source = excluded.source",
            params![alias, record.cve_id, source.as_str()],
        )?;
    }
    Ok(())
}

fn merge_feed_references(
    existing_json: Option<String>,
    incoming: Option<&[String]>,
) -> Result<String, CoreError> {
    let mut references = existing_json
        .map(|value| serde_json::from_str::<Vec<String>>(&value))
        .transpose()?
        .unwrap_or_default();
    let mut seen: HashSet<String> = references.iter().cloned().collect();
    for reference in incoming.into_iter().flatten() {
        if references.len() >= 512 {
            break;
        }
        if seen.insert(reference.clone()) {
            references.push(reference.clone());
        }
    }
    serde_json::to_string(&references).map_err(CoreError::from)
}

fn normalize_client_draft(draft: &ClientDraft) -> Result<ClientDraft, CoreError> {
    let name = normalize_required_text(&draft.name, "название клиента")?;
    let contact = optional_text_limited(&draft.contact, "контактное лицо", 256)?;
    let email = optional_text_limited(&draft.email, "email", 320)?;
    if let Some(value) = &email {
        let mut split = value.split('@');
        let local = split.next().unwrap_or_default();
        let domain = split.next().unwrap_or_default();
        if local.is_empty()
            || domain.is_empty()
            || split.next().is_some()
            || value.chars().any(char::is_whitespace)
        {
            return Err(CoreError::Validation("укажите корректный email".to_owned()));
        }
    }

    let phone = optional_text_limited(&draft.phone, "телефон", 64)?;
    let notes = optional_text_limited(&draft.notes, "заметки", 4096)?;
    let color = if draft.color.trim().is_empty() {
        "#16B8C8".to_owned()
    } else {
        draft.color.trim().to_ascii_uppercase()
    };
    if color.len() != 7
        || !color.starts_with('#')
        || !color[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(CoreError::Validation(
            "цвет должен быть в формате #RRGGBB".to_owned(),
        ));
    }

    Ok(ClientDraft {
        name,
        contact: contact.unwrap_or_default(),
        email: email.unwrap_or_default(),
        phone: phone.unwrap_or_default(),
        notes: notes.unwrap_or_default(),
        color,
    })
}

fn normalize_asset_draft(draft: &AssetDraft) -> Result<AssetDraft, CoreError> {
    if !(1..=5).contains(&draft.criticality) {
        return Err(CoreError::Validation(
            "критичность актива должна быть от 1 до 5".to_owned(),
        ));
    }
    let value = normalize_asset_value(draft.kind, &draft.value)?;
    let display_name = if draft.display_name.trim().is_empty() {
        value.clone()
    } else {
        normalize_required_text(&draft.display_name, "имя актива")?
    };
    let mut unique_tags = std::collections::BTreeMap::<String, String>::new();
    for tag in &draft.tags {
        let tag = tag.trim();
        if tag.is_empty() {
            continue;
        }
        if tag.len() > 64 || tag.chars().any(char::is_control) {
            return Err(CoreError::Validation(
                "тег должен быть не длиннее 64 символов и без управляющих символов".to_owned(),
            ));
        }
        unique_tags
            .entry(tag.to_ascii_lowercase())
            .or_insert_with(|| tag.to_owned());
    }
    if unique_tags.len() > 50 {
        return Err(CoreError::Validation(
            "можно указать не более 50 тегов".to_owned(),
        ));
    }
    Ok(AssetDraft {
        kind: draft.kind,
        value,
        display_name,
        criticality: draft.criticality,
        owner: optional_text_limited(&draft.owner, "владелец актива", 256)?.unwrap_or_default(),
        tags: unique_tags.into_values().collect(),
        exposure: draft.exposure,
    })
}

fn normalize_required_text(value: &str, field: &str) -> Result<String, CoreError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(CoreError::Validation(format!("{field}: поле обязательно")));
    }
    if value.chars().any(char::is_control) {
        return Err(CoreError::Validation(format!(
            "{field}: управляющие символы запрещены"
        )));
    }
    if value.len() > 512 {
        return Err(CoreError::Validation(format!(
            "{field}: превышена максимальная длина"
        )));
    }
    Ok(value.to_owned())
}

fn optional_text_limited(
    value: &str,
    field: &str,
    max_length: usize,
) -> Result<Option<String>, CoreError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > max_length || value.chars().any(char::is_control) {
        return Err(CoreError::Validation(format!(
            "{field}: превышена максимальная длина или есть управляющие символы"
        )));
    }
    Ok(Some(value.to_owned()))
}

fn optional_sql_text(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

fn create_new_output_parent(path: &Path) -> Result<(), CoreError> {
    if path.file_name().is_none() {
        return Err(CoreError::Validation(
            "укажите имя выходного файла".to_owned(),
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    Ok(())
}

fn csv_field(value: &str) -> String {
    if value
        .chars()
        .any(|character| matches!(character, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

fn write_docx_paragraph<W: Write + Seek>(
    archive: &mut zip::ZipWriter<W>,
    text: &str,
) -> Result<(), CoreError> {
    const MAX_FIELD_CHARS: usize = 16 * 1024;

    archive.write_all(b"<w:p><w:r><w:t xml:space=\"preserve\">")?;
    let mut characters = text.chars();
    for character in characters.by_ref().take(MAX_FIELD_CHARS) {
        if !matches!(
            character,
            '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
        ) {
            continue;
        }
        let escaped = match character {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            _ => {
                let mut buffer = [0; 4];
                archive.write_all(character.encode_utf8(&mut buffer).as_bytes())?;
                continue;
            }
        };
        archive.write_all(escaped.as_bytes())?;
    }
    if characters.next().is_some() {
        archive.write_all("… [поле сокращено]".as_bytes())?;
    }
    archive.write_all(b"</w:t></w:r></w:p>\n")?;
    Ok(())
}

fn append_pdf_lines(lines: &mut Vec<String>, text: &str) {
    const MAX_FIELD_CHARS: usize = 4096;
    const LINE_CHARS: usize = 96;

    let mut characters = text.chars();
    let mut bounded = characters
        .by_ref()
        .take(MAX_FIELD_CHARS)
        .filter(|character| !character.is_control() || character.is_whitespace())
        .collect::<String>();
    if characters.next().is_some() {
        bounded.push_str(" [поле сокращено]");
    }

    let mut current = String::new();
    for word in bounded.split_whitespace() {
        let word_len = word.chars().count();
        if word_len > LINE_CHARS {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
            }
            let mut segment = String::new();
            for character in word.chars() {
                if segment.chars().count() == LINE_CHARS {
                    lines.push(std::mem::take(&mut segment));
                }
                segment.push(character);
            }
            current = segment;
            continue;
        }

        if !current.is_empty() && current.chars().count() + 1 + word_len > LINE_CHARS {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}


fn format_rfc3339(timestamp: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(timestamp)
        .ok()
        .and_then(|datetime| {
            datetime
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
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

struct AuditRecord<'a> {
    client_id: Option<&'a str>,
    client_name_snapshot: Option<&'a str>,
    actor: &'a str,
    action: &'a str,
    entity_type: &'a str,
    entity_id: &'a str,
    details: Value,
    created_at: i64,
}

impl<'a> Default for AuditRecord<'a> {
    fn default() -> Self {
        Self {
            client_id: None,
            client_name_snapshot: None,
            actor: "local_user",
            action: "",
            entity_type: "",
            entity_id: "",
            details: Value::Null,
            created_at: now_unix(),
        }
    }
}

fn insert_audit(transaction: &Transaction<'_>, record: AuditRecord<'_>) -> rusqlite::Result<()> {
    transaction.execute(
        "INSERT INTO audit_log
            (id, client_id, client_name_snapshot, actor, action, entity_type, entity_id, details_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            Uuid::new_v4().to_string(),
            record.client_id,
            record.client_name_snapshot,
            record.actor,
            record.action,
            record.entity_type,
            record.entity_id,
            record.details.to_string(),
            record.created_at
        ],
    )?;
    Ok(())
}

fn client_name(transaction: &Transaction<'_>, client_id: &str) -> Result<String, CoreError> {
    transaction
        .query_row(
            "SELECT name FROM clients WHERE id = ?1",
            [client_id],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| CoreError::NotFound("клиент".to_owned()))
}

fn map_client(row: &rusqlite::Row<'_>) -> rusqlite::Result<Client> {
    Ok(Client {
        id: row.get(0)?,
        name: row.get(1)?,
        contact: row.get(2)?,
        email: row.get(3)?,
        phone: row.get(4)?,
        notes: row.get(5)?,
        color: row.get(6)?,
        archived: row.get::<_, i64>(7)? != 0,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn map_project(row: &rusqlite::Row<'_>) -> rusqlite::Result<Project> {
    let kind_value: String = row.get(3)?;
    let kind = ProjectKind::parse(&kind_value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown project kind",
            )),
        )
    })?;
    Ok(Project {
        id: row.get(0)?,
        client_id: row.get(1)?,
        name: row.get(2)?,
        kind,
        archived: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

fn map_scope(row: &rusqlite::Row<'_>) -> rusqlite::Result<Scope> {
    let kind_value: String = row.get(3)?;
    let kind = TargetKind::parse(&kind_value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown scope kind",
            )),
        )
    })?;
    Ok(Scope {
        id: row.get(0)?,
        client_id: row.get(1)?,
        project_id: row.get(2)?,
        kind,
        value: row.get(4)?,
        display_name: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn map_asset(row: &rusqlite::Row<'_>) -> rusqlite::Result<Asset> {
    let kind_value: String = row.get(4)?;
    let kind = AssetKind::parse(&kind_value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown asset kind",
            )),
        )
    })?;
    let tags_json: String = row.get(9)?;
    let tags = serde_json::from_str(&tags_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let exposure_value: String = row.get(10)?;
    let exposure = Exposure::parse(&exposure_value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown exposure",
            )),
        )
    })?;
    let criticality_value: i64 = row.get(7)?;
    let criticality = u8::try_from(criticality_value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    Ok(Asset {
        id: row.get(0)?,
        client_id: row.get(1)?,
        project_id: row.get(2)?,
        parent_asset_id: row.get(3)?,
        kind,
        value: row.get(5)?,
        display_name: row.get(6)?,
        criticality,
        owner: row.get(8)?,
        tags,
        exposure,
        first_seen: row.get(11)?,
        last_seen: row.get(12)?,
        updated_at: row.get(13)?,
    })
}

fn map_authorization(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuthorizationRecord> {
    Ok(AuthorizationRecord {
        id: row.get(0)?,
        client_id: row.get(1)?,
        scope_id: row.get(2)?,
        reference: row.get(3)?,
        note: row.get(4)?,
        granted_at: row.get(5)?,
        expires_at: row.get(6)?,
        acknowledged: row.get::<_, i64>(7)? != 0,
    })
}

fn map_finding(row: &rusqlite::Row<'_>) -> rusqlite::Result<Finding> {
    let status_value: String = row.get(14)?;
    let status = FindingStatus::parse(&status_value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            14,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown finding status",
            )),
        )
    })?;
    let evidence_json: String = row.get(15)?;
    let evidence = serde_json::from_str(&evidence_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(15, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let cve_ids_json: String = row.get(16)?;
    let cve_ids = serde_json::from_str(&cve_ids_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(16, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(Finding {
        id: row.get(0)?,
        client_id: row.get(1)?,
        project_id: row.get(2)?,
        asset_id: row.get(3)?,
        service_id: row.get(4)?,
        check_id: row.get(5)?,
        dedup_key: row.get(6)?,
        discriminator: row.get(7)?,
        title: row.get(8)?,
        description: row.get(9)?,
        remediation: row.get(10)?,
        base_severity: row.get::<_, f64>(11)? as f32,
        risk_score: row.get::<_, f64>(12)? as f32,
        confidence: row.get::<_, f64>(13)? as f32,
        status,
        evidence,
        cve_ids,
        first_seen: row.get(17)?,
        last_seen: row.get(18)?,
        due_at: row.get(19)?,
        last_scan_id: row.get(20)?,
        consecutive_clean_scans: row.get(21)?,
    })
}

fn map_finding_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<FindingEvent> {
    let old_status_value: Option<String> = row.get(5)?;
    let new_status_value: Option<String> = row.get(6)?;
    Ok(FindingEvent {
        id: row.get(0)?,
        client_id: row.get(1)?,
        finding_id: row.get(2)?,
        actor: row.get(3)?,
        event_type: row.get(4)?,
        old_status: parse_optional_finding_status(old_status_value, 5)?,
        new_status: parse_optional_finding_status(new_status_value, 6)?,
        comment: row.get(7)?,
        created_at: row.get(8)?,
    })
}

fn parse_optional_finding_status(
    value: Option<String>,
    column: usize,
) -> rusqlite::Result<Option<FindingStatus>> {
    value
        .map(|value| {
            FindingStatus::parse(&value).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    column,
                    rusqlite::types::Type::Text,
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unknown finding status",
                    )),
                )
            })
        })
        .transpose()
}

fn validate_finding_draft(draft: &FindingDraft) -> Result<(), CoreError> {
    if crate::checks::find_check(&draft.check_id).is_none() {
        return Err(CoreError::Validation("неизвестный check_id".to_owned()));
    }
    for (value, field) in [
        (draft.client_id.as_str(), "client_id"),
        (draft.project_id.as_str(), "project_id"),
        (draft.asset_id.as_str(), "asset_id"),
        (draft.title.as_str(), "заголовок"),
        (draft.description.as_str(), "описание"),
        (draft.remediation.as_str(), "ремедиация"),
    ] {
        if value.trim().is_empty() {
            return Err(CoreError::Validation(format!("{field}: поле обязательно")));
        }
    }
    if !draft.base_severity.is_finite()
        || !(0.0..=10.0).contains(&draft.base_severity)
        || !draft.risk_score.is_finite()
        || !(0.0..=10.0).contains(&draft.risk_score)
        || !draft.confidence.is_finite()
        || !(0.0..=1.0).contains(&draft.confidence)
    {
        return Err(CoreError::Validation(
            "severity, risk и confidence вне допустимого диапазона".to_owned(),
        ));
    }
    if draft.evidence.to_string().len() > 2 * 1024 * 1024 || draft.cve_ids.len() > 1000 {
        return Err(CoreError::Validation(
            "evidence или список CVE превышает допустимый размер".to_owned(),
        ));
    }
    Ok(())
}

fn risk_band_str(risk_score: f32) -> &'static str {
    match crate::risk::risk_band(risk_score) {
        crate::risk::RiskBand::Critical => "critical",
        crate::risk::RiskBand::High => "high",
        crate::risk::RiskBand::Medium => "medium",
        crate::risk::RiskBand::Low => "low",
        crate::risk::RiskBand::Info => "info",
    }
}

struct FindingEventInsert<'a> {
    client_id: &'a str,
    finding_id: &'a str,
    actor: &'a str,
    event_type: &'a str,
    old_status: Option<FindingStatus>,
    new_status: Option<FindingStatus>,
    comment: &'a str,
    created_at: i64,
}

fn insert_finding_event(
    transaction: &Transaction<'_>,
    event: FindingEventInsert<'_>,
) -> rusqlite::Result<()> {
    transaction.execute(
        "INSERT INTO finding_events
            (id, client_id, finding_id, actor, event_type, old_status, new_status, comment, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            Uuid::new_v4().to_string(),
            event.client_id,
            event.finding_id,
            event.actor,
            event.event_type,
            event.old_status.map(FindingStatus::as_str),
            event.new_status.map(FindingStatus::as_str),
            event.comment,
            event.created_at
        ],
    )?;
    Ok(())
}

fn backup_before_migration(
    connection: &rusqlite::Connection,
    database_path: &Path,
    current_version: i64,
) -> Result<(), CoreError> {
    let (busy, _, _): (i64, i64, i64) =
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    if busy != 0 {
        return Err(CoreError::Validation(
            "миграция остановлена: не удалось завершить WAL checkpoint".to_owned(),
        ));
    }
    let data_dir = database_path
        .parent()
        .ok_or_else(|| CoreError::Validation("не удалось определить папку БД".to_owned()))?;
    let backup_root = data_dir.join("backups");
    fs::create_dir_all(&backup_root)?;
    let backup_dir = backup_root.join(format!(
        "pre-migration-v{current_version}-{}",
        Uuid::new_v4()
    ));
    fs::create_dir(&backup_dir)?;
    let mut cleanup = TempDirectoryCleanup::new(backup_dir.clone());
    fs::copy(database_path, backup_dir.join("msp-audit.db"))?;
    fs::copy(data_dir.join("key.bin"), backup_dir.join("key.bin"))?;
    let database_copy = File::options()
        .read(true)
        .write(true)
        .open(backup_dir.join("msp-audit.db"))?;
    database_copy.sync_all()?;
    drop(database_copy);
    let key_copy = File::options()
        .read(true)
        .write(true)
        .open(backup_dir.join("key.bin"))?;
    key_copy.sync_all()?;
    drop(key_copy);
    cleanup.disarm();
    Ok(())
}

struct TempFileCleanup {
    path: PathBuf,
    armed: bool,
}

struct TempDirectoryCleanup {
    path: PathBuf,
    armed: bool,
}

impl TempDirectoryCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirectoryCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

impl TempFileCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn copy_entry_limited<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    declared_size: u64,
    max_size: u64,
) -> Result<u64, CoreError> {
    let mut buffer = [0_u8; 16 * 1024];
    let mut copied = 0_u64;
    loop {
        let bytes_read = match reader.read(&mut buffer) {
            Ok(bytes_read) => bytes_read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(CoreError::Io(error)),
        };
        if bytes_read == 0 {
            break;
        }
        copied = copied.saturating_add(bytes_read as u64);
        if copied > declared_size || copied > max_size {
            return Err(CoreError::Validation(
                "распакованный файл превышает заявленный или допустимый размер".to_owned(),
            ));
        }
        writer.write_all(&buffer[..bytes_read])?;
    }
    Ok(copied)
}

fn add_file_to_archive<W: Write + Seek>(
    archive: &mut zip::ZipWriter<W>,
    source: &Path,
    archive_name: &str,
    total_bytes: &mut u64,
) -> Result<(), CoreError> {
    let metadata = fs::metadata(source)?;
    if !metadata.is_file() || metadata.len() > 2 * 1024 * 1024 * 1024 {
        return Err(CoreError::Validation(
            "резервная копия содержит файл неподдерживаемого размера".to_owned(),
        ));
    }
    *total_bytes = total_bytes.saturating_add(metadata.len());
    if *total_bytes > 2 * 1024 * 1024 * 1024 {
        return Err(CoreError::Validation(
            "общий размер резервной копии превышает 2 ГБ".to_owned(),
        ));
    }
    let compression = if archive_name.ends_with(".db") || archive_name == "key.bin" {
        zip::CompressionMethod::Stored
    } else {
        zip::CompressionMethod::Deflated
    };
    archive.start_file(
        archive_name,
        zip::write::SimpleFileOptions::default().compression_method(compression),
    )?;
    let mut input = File::open(source)?;
    let copied = io::copy(&mut input, archive)?;
    if copied != metadata.len() {
        return Err(CoreError::Validation(
            "файл изменился во время создания резервной копии".to_owned(),
        ));
    }
    Ok(())
}

fn add_directory_to_archive<W: Write + Seek>(
    archive: &mut zip::ZipWriter<W>,
    root: &Path,
    current: &Path,
    prefix: &str,
    total_bytes: &mut u64,
) -> Result<(), CoreError> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains(':')
        {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            add_directory_to_archive(archive, root, &path, prefix, total_bytes)?;
        } else if file_type.is_file() {
            let relative = path.strip_prefix(root).map_err(|_| {
                CoreError::Validation("путь файла выходит за пределы директории".to_owned())
            })?;
            let relative = relative.to_string_lossy().replace('\\', "/");
            add_file_to_archive(archive, &path, &format!("{prefix}/{relative}"), total_bytes)?;
        }
    }
    Ok(())
}

fn extract_backup_archive(archive_path: &Path, destination: &Path) -> Result<(), CoreError> {
    let file = File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)?;
    if archive.len() > 20_000 {
        return Err(CoreError::Validation(
            "в архиве слишком много файлов".to_owned(),
        ));
    }
    let mut total_bytes = 0_u64;
    let mut has_database = false;
    let mut has_key = false;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.enclosed_name().is_none() {
            return Err(CoreError::Validation(
                "в архиве обнаружен путь за пределами папки восстановления".to_owned(),
            ));
        }
        let name = entry.name()?.into_owned();
        if !safe_backup_entry_name(&name) {
            return Err(CoreError::Validation(
                "в архиве обнаружен недопустимый путь".to_owned(),
            ));
        }
        if entry.is_symlink() {
            return Err(CoreError::Validation(
                "символические ссылки в резервной копии запрещены".to_owned(),
            ));
        }
        let output_path = destination.join(&name);
        if entry.is_dir() {
            fs::create_dir_all(&output_path)?;
            continue;
        }
        let entry_size = entry.size();
        total_bytes = total_bytes.saturating_add(entry_size);
        if entry_size > 2 * 1024 * 1024 * 1024 || total_bytes > 2 * 1024 * 1024 * 1024 {
            return Err(CoreError::Validation(
                "размер распакованной резервной копии превышает 2 ГБ".to_owned(),
            ));
        }
        if let Some(parent) = output_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&output_path)?;
        let copied =
            copy_entry_limited(&mut entry, &mut output, entry_size, 2 * 1024 * 1024 * 1024)?;
        output.sync_all()?;
        if copied != entry_size {
            return Err(CoreError::Validation(
                "содержимое файла резервной копии повреждено".to_owned(),
            ));
        }
        has_database |= name == "msp-audit.db";
        has_key |= name == "key.bin";
    }
    if !has_database || !has_key {
        return Err(CoreError::Validation(
            "в ZIP отсутствует зашифрованная БД или DPAPI-ключ".to_owned(),
        ));
    }
    Ok(())
}

fn safe_backup_entry_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 1024
        || name.chars().any(char::is_control)
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.contains(':')
    {
        return false;
    }
    let path = Path::new(name);
    for component in path.components() {
        let Component::Normal(part) = component else {
            return false;
        };
        let part = part.to_string_lossy();
        if part.is_empty()
            || part.ends_with('.')
            || part.ends_with(' ')
            || is_reserved_windows_name(&part)
        {
            return false;
        }
    }
    matches!(
        name,
        "msp-audit.db" | "key.bin" | "config.toml" | "manifest.json"
    ) || name.starts_with("templates/")
        || name.starts_with("logos/")
}

fn is_reserved_windows_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (1..=9).any(|number| stem == format!("COM{number}") || stem == format!("LPT{number}"))
}

type SnapshotItemsByObject = BTreeMap<(String, String), (String, Value)>;

fn snapshot_item_map(
    connection: &rusqlite::Connection,
    client_id: &str,
    snapshot_id: &str,
) -> Result<SnapshotItemsByObject, CoreError> {
    let mut statement = connection.prepare(
        "SELECT object_type, object_key, state_hash, payload_json
         FROM snapshot_items
         WHERE client_id = ?1 AND snapshot_id = ?2
         ORDER BY object_type, object_key",
    )?;
    let rows = statement.query_map(params![client_id, snapshot_id], |row| {
        let object_type: String = row.get(0)?;
        let object_key: String = row.get(1)?;
        let state_hash: String = row.get(2)?;
        let payload_json: String = row.get(3)?;
        let payload = serde_json::from_str(&payload_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
        Ok(((object_type, object_key), (state_hash, payload)))
    })?;
    rows.collect::<Result<BTreeMap<_, _>, _>>()
        .map_err(CoreError::from)
}

fn load_or_create_database_key(data_dir: &Path) -> Result<[u8; 32], CoreError> {
    #[cfg(windows)]
    {
        use rand::rngs::OsRng;

        let key_path = data_dir.join("key.bin");
        let existing_key = match fs::symlink_metadata(&key_path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(CoreError::Io(error)),
        };
        if let Some(metadata) = existing_key {
            if !metadata.file_type().is_file() || metadata.len() < 16 || metadata.len() > 4096 {
                return Err(CoreError::InvalidKey);
            }
            let protected_key = fs::read(key_path)?;
            return dpapi_unprotect(&protected_key);
        }

        let mut key = [0_u8; 32];
        OsRng
            .try_fill_bytes(&mut key)
            .map_err(|_| CoreError::InvalidKey)?;
        let protected_key = dpapi_protect(&key)?;
        let temporary_path = data_dir.join(format!("key.{}.tmp", Uuid::new_v4()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)?;
        file.write_all(&protected_key)?;
        file.sync_all()?;
        match fs::rename(&temporary_path, &key_path) {
            Ok(()) => Ok(key),
            Err(_error) if key_path.exists() => {
                let _ = fs::remove_file(&temporary_path);
                let existing = fs::read(key_path)?;
                dpapi_unprotect(&existing)
            }
            Err(error) => {
                let _ = fs::remove_file(&temporary_path);
                Err(CoreError::Io(error))
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Err(CoreError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let success = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if success == 0 || output.pbData.is_null() || output.cbData == 0 {
        if !output.pbData.is_null() {
            unsafe {
                let _ = LocalFree(output.pbData as HLOCAL);
            }
        }
        return Err(CoreError::Dpapi);
    }
    let protected =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        let _ = LocalFree(output.pbData as HLOCAL);
    }
    Ok(protected)
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> Result<[u8; 32], CoreError> {
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let success = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if success == 0 || output.pbData.is_null() || output.cbData != 32 {
        if !output.pbData.is_null() {
            unsafe {
                if output.cbData <= 4096 {
                    let decrypted =
                        std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
                    decrypted.zeroize();
                }
                let _ = LocalFree(output.pbData as HLOCAL);
            }
        }
        return Err(CoreError::InvalidKey);
    }
    let mut key = [0_u8; 32];
    let decrypted =
        unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
    key.copy_from_slice(decrypted);
    decrypted.zeroize();
    unsafe {
        let _ = LocalFree(output.pbData as HLOCAL);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::{apply_embedded_migrations, csv_field, now_unix, safe_backup_entry_name, Database};
    use crate::error::CoreError;
    use crate::feeds::FeedSource;
    use crate::findings::{FindingDraft, FindingStatus, SnapshotChangeKind};
    use crate::model::{
        AssetDraft, AssetKind, AuthorizationDraft, ClientDraft, Exposure, ProjectDraft,
        ProjectKind, ScopeDraft, TargetKind,
    };
    use crate::snapshots::{SnapshotItemDraft, SnapshotObjectType};
    use rusqlite::params;
    use serde_json::json;
    use uuid::Uuid;

    fn client_draft(name: &str) -> ClientDraft {
        ClientDraft {
            name: name.to_owned(),
            contact: String::new(),
            email: String::new(),
            phone: String::new(),
            notes: String::new(),
            color: "#16B8C8".to_owned(),
        }
    }

    #[test]
    fn embedded_sql_migration_sets_schema_version_and_is_idempotent() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let mut connection = database.lock().expect("connection");
        let user_version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("read user_version");
        let schema_version: i64 = connection
            .query_row("SELECT MAX(version) FROM schema_meta", [], |row| row.get(0))
            .expect("read schema_meta");
        assert_eq!(user_version, 3);
        assert_eq!(schema_version, 3);

        connection
            .pragma_update(None, "user_version", 0)
            .expect("simulate interrupted version stamp");
        apply_embedded_migrations(&mut connection, None).expect("recover migration state");
        let repaired_user_version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("read repaired user_version");
        let migration_rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM schema_meta", [], |row| row.get(0))
            .expect("count migration records");
        assert_eq!(repaired_user_version, 3);
        assert_eq!(migration_rows, 3);
    }

    #[test]
    fn legal_log_chain_is_append_only_and_verifiable() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let first = database
            .legal_log_append(
                "operator",
                "exploit.request",
                "GET /item?id=7' AND 1=1",
                "abc123",
            )
            .expect("append first");
        let second = database
            .legal_log_append(
                "operator",
                "exploit.request",
                "GET /item?id=7' AND 1=2",
                "def456",
            )
            .expect("append second");
        assert_ne!(first, second);
        database
            .legal_log_verify()
            .expect("chain valid after append");
        let tail = database.legal_log_tail(10).expect("tail");
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].entry_hash, second);

        let connection = database.lock().expect("lock");
        assert!(connection.execute("DELETE FROM legal_log", []).is_err());
        assert!(connection
            .execute("UPDATE legal_log SET payload = 'tampered'", [])
            .is_err());
        drop(connection);
        database
            .legal_log_verify()
            .expect("chain valid after tamper attempts");
    }

    #[test]
    fn creates_client_project_scope_and_authorization() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let client = database
            .create_client(&client_draft("Example"), "local_user")
            .expect("create client");
        let project = database
            .create_project(
                &client.id,
                &ProjectDraft {
                    name: "Внешний периметр".to_owned(),
                    kind: ProjectKind::External,
                },
                "local_user",
            )
            .expect("create project");
        let scope = database
            .create_scope(
                &client.id,
                &project.id,
                &ScopeDraft {
                    kind: TargetKind::Domain,
                    value: "Example.ORG.".to_owned(),
                    display_name: String::new(),
                },
                "local_user",
            )
            .expect("create scope");
        assert_eq!(scope.value, "example.org");

        let now = now_unix();
        database
            .record_authorization(
                &client.id,
                &scope.id,
                &AuthorizationDraft {
                    reference: "ticket-123".to_owned(),
                    note: "Разрешение владельца".to_owned(),
                    expires_at: now + 86_400,
                    acknowledged: true,
                },
                "local_user",
            )
            .expect("record authorization");
        database
            .validate_scan_scope(&client.id, &project.id, &scope.id, now, false)
            .expect("active authorization passes local gate");
    }

    #[test]
    fn website_audit_gate_requires_exact_active_authorized_url_scope() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let client = database
            .create_client(&client_draft("Website"), "local_user")
            .expect("create client");
        let project = database
            .create_project(
                &client.id,
                &ProjectDraft {
                    name: "External".to_owned(),
                    kind: ProjectKind::External,
                },
                "local_user",
            )
            .expect("create project");
        let scope = database
            .create_scope(
                &client.id,
                &project.id,
                &ScopeDraft {
                    kind: TargetKind::Url,
                    value: "https://example.org".to_owned(),
                    display_name: String::new(),
                },
                "local_user",
            )
            .expect("create URL scope");
        let now = now_unix();
        database
            .record_authorization(
                &client.id,
                &scope.id,
                &AuthorizationDraft {
                    reference: "ticket-website-1".to_owned(),
                    note: "Owner approval".to_owned(),
                    expires_at: now + 86_400,
                    acknowledged: true,
                },
                "local_user",
            )
            .expect("record active authorization");

        database
            .validate_website_audit_scope(
                &client.id,
                &project.id,
                &scope.id,
                &scope.value,
                now,
                false,
            )
            .expect("exact authorized URL passes");
        assert!(database
            .validate_website_audit_scope(
                &client.id,
                &project.id,
                &scope.id,
                "https://other.example/",
                now,
                false,
            )
            .is_err());
        assert!(database
            .validate_website_audit_scope(
                &client.id,
                &project.id,
                &scope.id,
                "https://example.org/other-path",
                now,
                false,
            )
            .is_err());
        assert!(database
            .validate_website_audit_scope(
                &client.id,
                &project.id,
                &scope.id,
                &scope.value,
                now,
                true,
            )
            .is_err());
    }

    #[test]
    fn client_queries_are_isolated_and_delete_is_audited() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let first = database
            .create_client(&client_draft("Первый"), "local_user")
            .expect("create first");
        let second = database
            .create_client(&client_draft("Второй"), "local_user")
            .expect("create second");
        let project = database
            .create_project(
                &first.id,
                &ProjectDraft {
                    name: "Проект 1".to_owned(),
                    kind: ProjectKind::Internal,
                },
                "local_user",
            )
            .expect("create project");
        assert_eq!(
            database.list_projects(&second.id, true).expect("list"),
            Vec::new()
        );
        assert!(database
            .delete_client(&first.id, "wrong", "local_user")
            .is_err());
        database
            .delete_client(&first.id, "Первый", "local_user")
            .expect("confirmed delete");
        assert!(database.client_by_id(&first.id).expect("query").is_none());
        assert!(database
            .project_by_id(&first.id, &project.id)
            .expect("query")
            .is_none());
        let audit = database
            .list_audit_log(Some(&first.id), 100)
            .expect("audit remains after cascade");
        assert!(audit.iter().any(|entry| entry.action == "client.deleted"));
    }

    #[test]
    fn audit_log_rejects_updates_and_deletes() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        database
            .create_client(&client_draft("Audit"), "local_user")
            .expect("create client");
        let connection = database.lock().expect("connection");
        let update = connection.execute("UPDATE audit_log SET actor = 'changed'", []);
        let delete = connection.execute("DELETE FROM audit_log", []);
        assert!(update.is_err());
        assert!(delete.is_err());
    }

    #[test]
    fn global_settings_are_persisted_and_audited() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        assert_eq!(
            database
                .get_global_setting("disclaimer_accepted")
                .expect("read setting"),
            None
        );
        database
            .set_global_setting(
                "disclaimer_accepted",
                &serde_json::json!(true),
                "local_user",
            )
            .expect("save setting");
        assert_eq!(
            database
                .get_global_setting("disclaimer_accepted")
                .expect("read setting"),
            Some(serde_json::json!(true))
        );
        assert!(database
            .list_audit_log(None, 100)
            .expect("audit")
            .iter()
            .any(|event| event.action == "setting.updated"));
    }

    #[test]
    fn client_input_validation_rejects_bad_email_and_color() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let mut draft = client_draft("Bad email");
        draft.email = "not-an-email".to_owned();
        assert!(matches!(
            database.create_client(&draft, "local_user"),
            Err(CoreError::Validation(_))
        ));
        let mut draft = client_draft("Bad color");
        draft.color = "cyan".to_owned();
        assert!(matches!(
            database.create_client(&draft, "local_user"),
            Err(CoreError::Validation(_))
        ));
    }

    #[test]
    fn assets_are_normalized_client_scoped_and_editable() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let first = database
            .create_client(&client_draft("Asset client"), "local_user")
            .expect("create client");
        let second = database
            .create_client(&client_draft("Other client"), "local_user")
            .expect("create other client");
        let project = database
            .create_project(
                &first.id,
                &ProjectDraft {
                    name: "Inventory".to_owned(),
                    kind: ProjectKind::External,
                },
                "local_user",
            )
            .expect("create project");
        let draft = AssetDraft {
            kind: AssetKind::Domain,
            value: "Exämple.COM.".to_owned(),
            display_name: String::new(),
            criticality: 5,
            owner: "Platform".to_owned(),
            tags: vec!["Prod".to_owned(), "prod".to_owned()],
            exposure: Exposure::Internet,
        };
        let asset = database
            .create_asset(&first.id, &project.id, &draft, "local_user")
            .expect("create asset");
        assert_eq!(asset.value, "xn--exmple-cua.com");
        assert_eq!(asset.tags, vec!["Prod"]);
        assert!(database
            .list_assets(&second.id, &project.id)
            .expect("other tenant gets empty list")
            .is_empty());

        let updated = database
            .update_asset(
                &first.id,
                &asset.id,
                &AssetDraft {
                    criticality: 2,
                    owner: "Network".to_owned(),
                    ..draft
                },
                "local_user",
            )
            .expect("update asset");
        assert_eq!(updated.criticality, 2);
        assert_eq!(updated.first_seen, asset.first_seen);
        assert_eq!(updated.last_seen, asset.last_seen);
        assert!(updated.updated_at >= asset.updated_at);
    }

    fn finding_context() -> (Database, String, String, String) {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let client = database
            .create_client(&client_draft("Findings"), "local_user")
            .expect("create client");
        let project = database
            .create_project(
                &client.id,
                &ProjectDraft {
                    name: "Project".to_owned(),
                    kind: ProjectKind::External,
                },
                "local_user",
            )
            .expect("create project");
        let asset_id = Uuid::new_v4().to_string();
        let now = now_unix();
        let connection = database.lock().expect("connection");
        connection
            .execute(
                "INSERT INTO assets
                    (id, client_id, project_id, kind, canonical_value, display_name,
                     criticality, tags_json, exposure, first_seen, last_seen, updated_at)
                 VALUES (?1, ?2, ?3, 'domain', 'example.org', 'example.org',
                         3, '[]', 'internet', ?4, ?4, ?4)",
                params![asset_id, client.id, project.id, now],
            )
            .expect("insert test asset");
        drop(connection);
        (database, client.id, project.id, asset_id)
    }

    fn finding_draft(client_id: &str, project_id: &str, asset_id: &str) -> FindingDraft {
        FindingDraft {
            client_id: client_id.to_owned(),
            project_id: project_id.to_owned(),
            asset_id: asset_id.to_owned(),
            service_id: None,
            check_id: "EXT-DNS-SPF".to_owned(),
            discriminator: "root-domain".to_owned(),
            title: "SPF не настроен".to_owned(),
            description: "Запись SPF не обнаружена.".to_owned(),
            remediation: "Опубликовать SPF.".to_owned(),
            base_severity: 5.0,
            risk_score: 5.0,
            confidence: 0.9,
            evidence: json!({"record": null}),
            cve_ids: Vec::new(),
            due_at: None,
        }
    }

    fn insert_completed_scan(database: &Database, client_id: &str, project_id: &str) -> String {
        let scan_id = Uuid::new_v4().to_string();
        let now = now_unix();
        let connection = database.lock().expect("connection");
        connection
            .execute(
                "INSERT INTO scans
                    (id, client_id, project_id, status, started_at, ended_at, progress,
                     stats_json, created_at)
                 VALUES (?1, ?2, ?3, 'completed', ?4, ?4, 1.0, '{}', ?4)",
                params![scan_id, client_id, project_id, now],
            )
            .expect("insert completed test scan");
        scan_id
    }

    #[test]
    fn finding_upsert_deduplicates_and_manual_false_positive_is_audited() {
        let (database, client_id, project_id, asset_id) = finding_context();
        let draft = finding_draft(&client_id, &project_id, &asset_id);
        let first = database
            .upsert_finding(&draft, None, "scan_engine")
            .expect("create finding");
        let second = database
            .upsert_finding(&draft, None, "scan_engine")
            .expect("upsert finding");
        assert_eq!(first.id, second.id);
        assert_eq!(first.first_seen, second.first_seen);
        assert_eq!(second.status, FindingStatus::Open);

        let marked = database
            .transition_finding(
                &client_id,
                &first.id,
                FindingStatus::FalsePositive,
                "local_user",
                "Проверено вручную.",
            )
            .expect("mark false positive");
        assert!(marked.status.excluded_from_score());
        assert!(database
            .list_audit_log(Some(&client_id), 100)
            .expect("audit entries")
            .iter()
            .any(|entry| entry.action == "finding.status_changed"));
    }

    #[test]
    fn fixed_requires_two_complete_clean_scans_and_is_reopened_on_match() {
        let (database, client_id, project_id, asset_id) = finding_context();
        let draft = finding_draft(&client_id, &project_id, &asset_id);
        let finding = database
            .upsert_finding(&draft, None, "scan_engine")
            .expect("create finding");

        let first_scan = insert_completed_scan(&database, &client_id, &project_id);
        assert_eq!(
            database
                .apply_clean_scan(
                    &client_id,
                    &project_id,
                    &first_scan,
                    &[],
                    false,
                    "scan_engine"
                )
                .expect("partial scan ignored"),
            0
        );
        assert_eq!(
            database
                .apply_clean_scan(
                    &client_id,
                    &project_id,
                    &first_scan,
                    &[],
                    true,
                    "scan_engine"
                )
                .expect("first clean scan"),
            0
        );
        let after_first = database
            .list_findings(&client_id, Some(&project_id), None, 100)
            .expect("list findings");
        assert_eq!(after_first[0].consecutive_clean_scans, 1);
        assert_eq!(after_first[0].status, FindingStatus::Open);

        let second_scan = insert_completed_scan(&database, &client_id, &project_id);
        assert_eq!(
            database
                .apply_clean_scan(
                    &client_id,
                    &project_id,
                    &second_scan,
                    &[],
                    true,
                    "scan_engine"
                )
                .expect("second clean scan"),
            1
        );
        let fixed = database
            .list_findings(&client_id, Some(&project_id), None, 100)
            .expect("list findings")
            .remove(0);
        assert_eq!(fixed.status, FindingStatus::Fixed);

        let reopened = database
            .upsert_finding(&draft, Some(&second_scan), "scan_engine")
            .expect("finding is seen again");
        assert_eq!(reopened.id, finding.id);
        assert_eq!(reopened.status, FindingStatus::Open);
        assert_eq!(reopened.consecutive_clean_scans, 0);
    }

    #[test]
    fn snapshots_are_client_scoped_and_diff_tracks_new_removed_and_changed() {
        let (database, client_id, project_id, _asset_id) = finding_context();
        let before_scan = insert_completed_scan(&database, &client_id, &project_id);
        let after_scan = insert_completed_scan(&database, &client_id, &project_id);
        let before = database
            .create_snapshot(
                &client_id,
                &project_id,
                &before_scan,
                None,
                &[
                    SnapshotItemDraft {
                        object_type: SnapshotObjectType::Asset,
                        object_key: "asset:1".to_owned(),
                        payload: json!({"name": "before"}),
                    },
                    SnapshotItemDraft {
                        object_type: SnapshotObjectType::Finding,
                        object_key: "finding:2".to_owned(),
                        payload: json!({"status": "open"}),
                    },
                ],
                "scan_engine",
            )
            .expect("create first snapshot");
        let after = database
            .create_snapshot(
                &client_id,
                &project_id,
                &after_scan,
                None,
                &[
                    SnapshotItemDraft {
                        object_type: SnapshotObjectType::Asset,
                        object_key: "asset:1".to_owned(),
                        payload: json!({"name": "after"}),
                    },
                    SnapshotItemDraft {
                        object_type: SnapshotObjectType::Service,
                        object_key: "service:3".to_owned(),
                        payload: json!({"port": 443}),
                    },
                ],
                "scan_engine",
            )
            .expect("create second snapshot");

        let diff = database
            .diff_snapshots(&client_id, &before.id, &after.id)
            .expect("compare snapshots");
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0].change, SnapshotChangeKind::Changed);
        assert_eq!(diff[1].change, SnapshotChangeKind::Removed);
        assert_eq!(diff[2].change, SnapshotChangeKind::New);
        assert!(database
            .diff_snapshots("another-client", &before.id, &after.id)
            .is_err());
    }

    #[test]
    fn backup_restores_to_a_new_directory_without_overwriting_source() {
        let root = std::env::temp_dir().join(format!("msp-audit-backup-{}", Uuid::new_v4()));
        let data_dir = root.join("data");
        let restored_dir = root.join("restored");
        let archive_path = root.join("backup.zip");
        std::fs::create_dir_all(&root).expect("create temporary test directory");
        {
            let database = Database::open(&data_dir).expect("open file SQLCipher database");
            database
                .create_client(&client_draft("Backup client"), "local_user")
                .expect("create client");
            database
                .backup_to_zip(&archive_path)
                .expect("create encrypted zip backup");
            assert!(database.integrity_check().expect("integrity"));
        }

        Database::restore_backup(&archive_path, &restored_dir).expect("restore to new folder");
        let restored = Database::open(&restored_dir).expect("open restored database");
        assert!(restored.integrity_check().expect("restored integrity"));
        assert_eq!(
            restored
                .list_clients(false)
                .expect("read restored clients")
                .first()
                .map(|client| client.name.as_str()),
            Some("Backup client")
        );
        assert!(Database::restore_backup(&archive_path, &restored_dir).is_err());
        drop(restored);
        std::fs::remove_dir_all(root).expect("remove test directory");
    }

    #[test]
    fn backup_restore_rejects_paths_outside_the_allowlist() {
        assert!(safe_backup_entry_name("msp-audit.db"));
        assert!(safe_backup_entry_name("templates/default.typ"));
        assert!(!safe_backup_entry_name("../outside.txt"));
        assert!(!safe_backup_entry_name("C:/outside.txt"));
        assert!(!safe_backup_entry_name("logos/CON.txt"));
        assert!(!safe_backup_entry_name("logos/..\\outside.txt"));
    }

    #[test]
    fn csv_export_quotes_fields_with_delimiters() {
        assert_eq!(csv_field("simple"), "simple");
        assert_eq!(csv_field("with,comma"), "\"with,comma\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

    #[test]
    fn findings_exports_are_explicit_and_do_not_overwrite() {
        let (database, client_id, project_id, asset_id) = finding_context();
        let draft = finding_draft(&client_id, &project_id, &asset_id);
        database
            .upsert_finding(&draft, None, "scan_engine")
            .expect("create finding");
        let root = std::env::temp_dir().join(format!("msp-audit-export-{}", Uuid::new_v4()));
        let csv_path = root.join("findings.csv");
        let json_path = root.join("findings.json");
        let pdf_path = root.join("findings.pdf");
        database
            .export_findings_csv(&client_id, &csv_path)
            .expect("export CSV");
        database
            .export_findings_json(&client_id, &json_path)
            .expect("export JSON");
        database
            .export_findings_pdf(&client_id, &pdf_path)
            .expect("export PDF");
        assert!(std::fs::read_to_string(&csv_path)
            .expect("read CSV")
            .contains("SPF не настроен"));
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&json_path).expect("read JSON"))
                .expect("valid JSON");
        assert_eq!(json.as_array().map(Vec::len), Some(1));
        assert!(std::fs::read(&pdf_path)
            .expect("read PDF")
            .starts_with(b"%PDF-"));
        assert!(database.export_findings_csv(&client_id, &csv_path).is_err());
        assert!(database.export_findings_pdf(&client_id, &pdf_path).is_err());
        std::fs::remove_dir_all(root).expect("remove export test directory");
    }

    #[test]
    fn local_feed_import_merges_sources_and_records_failures() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let root = std::env::temp_dir().join(format!("msp-audit-feeds-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create feed test directory");
        let nvd_path = root.join("nvd.json");
        let kev_path = root.join("kev.json");
        let epss_path = root.join("epss.csv");
        let osv_path = root.join("osv.json");

        std::fs::write(
            &nvd_path,
            br#"{
                "format":"NVD_CVE",
                "version":"2.0",
                "vulnerabilities":[{
                    "cve":{
                        "id":"CVE-2025-12345",
                        "published":"2025-01-01T00:00:00.000",
                        "lastModified":"2025-02-01T00:00:00.000",
                        "descriptions":[{"lang":"en","value":"NVD description"}],
                        "metrics":{"cvssMetricV31":[{
                            "type":"Primary",
                            "cvssData":{
                                "baseScore":7.5,
                                "vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                            }
                        }]},
                        "configurations":[{"nodes":[{"cpeMatch":[{
                            "vulnerable":true,
                            "criteria":"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                            "versionEndExcluding":"1.30.0"
                        }]}]}],
                        "references":[{"url":"https://nvd.nist.gov/vuln/detail/CVE-2025-12345"}]
                    }
                }]
            }"#,
        )
        .expect("write NVD fixture");
        std::fs::write(
            &kev_path,
            br#"{"vulnerabilities":[{
                "cveID":"CVE-2025-12345",
                "dateAdded":"2025-02-03",
                "shortDescription":"Known exploited"
            }]}"#,
        )
        .expect("write KEV fixture");
        std::fs::write(
            &epss_path,
            b"cve,epss,percentile\nCVE-2025-12345,0.12345,0.98765\n",
        )
        .expect("write EPSS fixture");
        std::fs::write(
            &osv_path,
            br#"{
                "id":"GHSA-abcd-1234",
                "aliases":["CVE-2025-12345"],
                "summary":"OSV supplemental description",
                "references":[{"type":"ADVISORY","url":"https://osv.dev/vulnerability/GHSA-abcd-1234"}]
            }"#,
        )
        .expect("write OSV fixture");

        let nvd_report = database
            .import_feed_file(FeedSource::Nvd, &nvd_path, "local_user")
            .expect("import NVD");
        assert_eq!(nvd_report.record_count, 1);
        assert_eq!(nvd_report.cpe_match_count, 1);
        database
            .import_feed_file(FeedSource::Kev, &kev_path, "local_user")
            .expect("import KEV");
        database
            .import_feed_file(FeedSource::Epss, &epss_path, "local_user")
            .expect("import EPSS");
        database
            .import_feed_file(FeedSource::Osv, &osv_path, "local_user")
            .expect("import OSV");

        {
            struct ImportedCveState {
                description: String,
                cvss_v3: Option<f64>,
                epss: Option<f64>,
                percentile: Option<f64>,
                in_kev: i64,
                kev_date: Option<String>,
                source: String,
                references_json: String,
            }

            let connection = database.lock().expect("connection");
            let imported = connection
                .query_row(
                    "SELECT description, cvss_v3, epss, epss_percentile, in_kev,
                            kev_date_added, source, references_json
                     FROM cves WHERE id = 'CVE-2025-12345'",
                    [],
                    |row| {
                        Ok(ImportedCveState {
                            description: row.get(0)?,
                            cvss_v3: row.get(1)?,
                            epss: row.get(2)?,
                            percentile: row.get(3)?,
                            in_kev: row.get(4)?,
                            kev_date: row.get(5)?,
                            source: row.get(6)?,
                            references_json: row.get(7)?,
                        })
                    },
                )
                .expect("read merged CVE");
            assert_eq!(imported.description, "OSV supplemental description");
            assert_eq!(imported.cvss_v3, Some(7.5));
            assert_eq!(imported.epss, Some(0.12345));
            assert_eq!(imported.percentile, Some(0.98765));
            assert_eq!(imported.in_kev, 1);
            assert_eq!(imported.kev_date.as_deref(), Some("2025-02-03"));
            assert_eq!(imported.source, "osv");
            let references: Vec<String> =
                serde_json::from_str(&imported.references_json).expect("valid reference list");
            assert_eq!(references.len(), 2);
            let cpe_count: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM cve_cpe WHERE cve_id = 'CVE-2025-12345'",
                    [],
                    |row| row.get(0),
                )
                .expect("count CPE entries");
            assert_eq!(cpe_count, 1);
            let alias_cve: String = connection
                .query_row(
                    "SELECT cve_id FROM cve_aliases WHERE alias = 'GHSA-ABCD-1234'",
                    [],
                    |row| row.get(0),
                )
                .expect("read OSV alias");
            assert_eq!(alias_cve, "CVE-2025-12345");
            let state_count: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM feed_state WHERE status = 'ok'",
                    [],
                    |row| row.get(0),
                )
                .expect("count successful feeds");
            assert_eq!(state_count, 4);
        }

        std::fs::write(&nvd_path, b"{invalid JSON").expect("write invalid feed fixture");
        assert!(database
            .import_feed_file(FeedSource::Nvd, &nvd_path, "local_user")
            .is_err());
        let connection = database.lock().expect("connection");
        let (status, error_code): (String, Option<String>) = connection
            .query_row(
                "SELECT status, last_error_code FROM feed_state WHERE feed_id = 'nvd'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("read failed import state");
        assert_eq!(status, "error");
        assert_eq!(error_code.as_deref(), Some("DATA-001"));
        let audit_count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE action IN ('feed.imported', 'feed.import_failed')",
                [],
                |row| row.get(0),
            )
            .expect("count feed audit events");
        assert_eq!(audit_count, 5);
        drop(connection);
        std::fs::remove_dir_all(root).expect("remove feed test directory");
    }

    #[test]
    fn hsts_preload_import_and_lookup() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");

        assert_eq!(
            database
                .hsts_preload_contains("example.org")
                .expect("lookup empty list"),
            None
        );
        let inserted = database
            .import_hsts_preload(
                &[
                    ("Example.org".to_owned(), false),
                    (".sub.example.net".to_owned(), true),
                    ("example.org".to_owned(), false),
                ],
                "test",
            )
            .expect("import preload");
        assert_eq!(inserted, 2);

        assert_eq!(
            database
                .hsts_preload_contains("example.org")
                .expect("lookup exact"),
            Some(true)
        );

        assert_eq!(
            database
                .hsts_preload_contains("deep.sub.example.net")
                .expect("lookup subdomain"),
            Some(true)
        );

        assert_eq!(
            database
                .hsts_preload_contains("other.test")
                .expect("lookup missing"),
            Some(false)
        );
    }

    #[test]
    fn match_cves_for_product_matches_known_affected_version() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let root = std::env::temp_dir().join(format!("msp-audit-cve-match-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create cve match test directory");
        let nvd_path = root.join("nvd.json");
        std::fs::write(
            &nvd_path,
            br#"{
                "format":"NVD_CVE",
                "version":"2.0",
                "vulnerabilities":[{
                    "cve":{
                        "id":"CVE-2025-12345",
                        "published":"2025-01-01T00:00:00.000",
                        "lastModified":"2025-02-01T00:00:00.000",
                        "descriptions":[{"lang":"en","value":"Nginx issue"}],
                        "metrics":{"cvssMetricV31":[{
                            "type":"Primary",
                            "cvssData":{"baseScore":7.5,
                                "vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
                        }]},
                        "configurations":[{"nodes":[{"cpeMatch":[{
                            "vulnerable":true,
                            "criteria":"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                            "versionEndExcluding":"1.30.0"
                        }]}]}]
                    }
                }]
            }"#,
        )
        .expect("write NVD fixture");
        database
            .import_feed_file(FeedSource::Nvd, &nvd_path, "local_user")
            .expect("import NVD");


        let affected = database
            .match_cves_for_product(Some("nginx"), "nginx", Some("1.18.0"))
            .expect("match affected version");
        assert!(affected.product_known);
        assert_eq!(affected.cves.len(), 1);
        assert_eq!(affected.cves[0].cve_id, "CVE-2025-12345");
        assert_eq!(affected.cves[0].cvss_v3, Some(7.5));
        assert!(!affected.cves[0].in_kev);


        let clean = database
            .match_cves_for_product(Some("nginx"), "nginx", Some("1.30.0"))
            .expect("match clean version");
        assert!(clean.product_known);
        assert!(clean.cves.is_empty());


        let unknown = database
            .match_cves_for_product(None, "unicorn-httpd", Some("1.0.0"))
            .expect("match unknown product");
        assert!(!unknown.product_known);
        assert!(unknown.cves.is_empty());


        let versionless = database
            .match_cves_for_product(Some("nginx"), "nginx", None)
            .expect("match without version");
        assert!(versionless.product_known);
        assert_eq!(versionless.cves.len(), 1);

        std::fs::remove_dir_all(root).expect("remove cve match test directory");
    }

    #[test]
    fn sbom_components_match_local_cve_cache() {
        let database = Database::in_memory_for_test().expect("in-memory SQLCipher database");
        let root = std::env::temp_dir().join(format!("msp-audit-sbom-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create sbom test directory");
        let nvd_path = root.join("nvd.json");
        std::fs::write(
            &nvd_path,
            br#"{
                "format":"NVD_CVE",
                "version":"2.0",
                "vulnerabilities":[{
                    "cve":{
                        "id":"CVE-2025-12345",
                        "published":"2025-01-01T00:00:00.000",
                        "lastModified":"2025-02-01T00:00:00.000",
                        "descriptions":[{"lang":"en","value":"Nginx issue"}],
                        "metrics":{"cvssMetricV31":[{
                            "type":"Primary",
                            "cvssData":{"baseScore":7.5,
                                "vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
                        }]},
                        "configurations":[{"nodes":[{"cpeMatch":[{
                            "vulnerable":true,
                            "criteria":"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                            "versionEndExcluding":"1.30.0"
                        }]}]}]
                    }
                }]
            }"#,
        )
        .expect("write NVD fixture");
        database
            .import_feed_file(FeedSource::Nvd, &nvd_path, "local_user")
            .expect("import NVD");

        let components = crate::sbom::parse_cyclonedx(
            br#"{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"name": "nginx", "version": "1.18.0",
                     "cpe": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*:*"},
                    {"name": "unicorn-httpd", "version": "1.0.0"}
                ]
            }"#,
        )
        .expect("parse SBOM");
        let matches = crate::sbom::match_sbom(&database, &components).expect("match SBOM");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].component, "nginx@1.18.0");
        assert_eq!(matches[0].cve_id, "CVE-2025-12345");
        assert_eq!(matches[0].cvss_v3, Some(7.5));
        assert!(!matches[0].in_kev);
        assert!(!matches[0].likely);

        std::fs::remove_dir_all(root).expect("remove sbom test directory");
    }
}
