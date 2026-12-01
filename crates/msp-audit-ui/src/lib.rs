

mod analysis;
mod dashboard;
mod design;
mod exploit_analysis;
mod land_mask;
mod web_probe_analysis;
mod website_audit_analysis;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui;
use msp_audit_core::checks::{all_checks, CheckCategory};
use msp_audit_core::cve::{server_product, server_product_mapping};
use msp_audit_core::db::{AuditEntry, Database, ProductCveAssessment};
use msp_audit_core::error::CoreError;
use msp_audit_core::findings::{Finding, FindingEvent, FindingStatus, SnapshotChangeKind};
use msp_audit_core::legal_log::LegalLogEntry;
use msp_audit_core::model::{
    Asset, AssetDraft, AssetKind, AuthorizationDraft, AuthorizationRecord, Client, ClientDraft,
    Exposure, Project, ProjectDraft, ProjectKind, Scope, ScopeDraft, TargetKind,
};
use msp_audit_core::network::{
    bounded_website_audit, check_nvd_connectivity, full_ip_audit_with_progress, IpPortEvidence,
    IpScanProgress, WebsiteAuditEvidence,
};
use msp_audit_core::remediation::RemediationTicket;
use msp_audit_core::snapshots::{Snapshot, SnapshotDiffEntry, SnapshotObjectType};
use msp_audit_core::tls_deep::deep_tls_probe;
use msp_audit_core::validation::normalize_target;
use msp_audit_core::web_probe::run_web_probe;
use msp_audit_win::{
    audit_local_host, installed_software, LocalCheck, LocalCheckStatus, SoftwareEntry,
};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use url::Url;
use web_probe_analysis::analyze_web_probe;
use website_audit_analysis::{
    analyze as analyze_website_audit, analyze_ip as analyze_ip_audit, WebsiteAuditCheck,
    WebsiteAuditStatus,
};

const ACTOR: &str = "local_user";
const MONO_PANEL: egui::Color32 = design::SURFACE;
const MONO_BORDER: egui::Color32 = design::LINE;
const MONO_SUBTLE: egui::Color32 = design::FAINT;
const MONO_MUTED: egui::Color32 = design::MUTED;
const MONO_WHITE: egui::Color32 = design::WHITE;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Dashboard,
    Clients,
    Projects,
    Assets,
    Findings,
    Snapshots,
    WindowsAudit,
    FullAudit,
    WebsiteAudit,
    WebProbe,
    ActiveVerify,
    IpAudit,
    Checks,
    Audit,
    Settings,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Analysis,
    Clients,
    Reports,
    Settings,
}

impl Section {

    pub(crate) const ALL: [Section; 4] = [
        Section::Analysis,
        Section::Clients,
        Section::Reports,
        Section::Settings,
    ];


    pub(crate) fn label(self) -> &'static str {
        match self {
            Section::Analysis => "Анализ",
            Section::Clients => "Клиенты",
            Section::Reports => "Отчёты",
            Section::Settings => "Настройки",
        }
    }


    pub(crate) fn subtitle(self) -> &'static str {
        match self {
            Section::Analysis => "Проверка ресурсов",
            Section::Clients => "Управление",
            Section::Reports => "Результаты",
            Section::Settings => "Конфигурация",
        }
    }


    pub(crate) fn screens(self) -> &'static [(Screen, &'static str)] {
        match self {
            Section::Analysis => &[
                (Screen::FullAudit, "Полный аудит"),
                (Screen::WebsiteAudit, "Анализ URL"),
                (Screen::WebProbe, "Веб-проверки"),
                (Screen::ActiveVerify, "Активная верификация"),
                (Screen::IpAudit, "Аудит IP"),
                (Screen::Dashboard, "Обзор"),
                (Screen::WindowsAudit, "Аудит Windows"),
            ],
            Section::Clients => &[
                (Screen::Clients, "Клиенты"),
                (Screen::Projects, "Проекты и цели"),
                (Screen::Assets, "Активы"),
            ],
            Section::Reports => &[
                (Screen::Findings, "Находки"),
                (Screen::Snapshots, "Снимки и diff"),
                (Screen::Checks, "Каталог проверок"),
                (Screen::Audit, "Журнал действий"),
            ],
            Section::Settings => &[(Screen::Settings, "Настройки")],
        }
    }


    pub(crate) fn primary_screen(self) -> Screen {
        self.screens()[0].0
    }


    pub(crate) fn from_screen(screen: Screen) -> Section {
        match screen {
            Screen::FullAudit
            | Screen::Dashboard
            | Screen::WebsiteAudit
            | Screen::IpAudit
            | Screen::WebProbe
            | Screen::ActiveVerify
            | Screen::WindowsAudit => Section::Analysis,
            Screen::Clients | Screen::Projects | Screen::Assets => Section::Clients,
            Screen::Findings | Screen::Snapshots | Screen::Checks | Screen::Audit => {
                Section::Reports
            }
            Screen::Settings => Section::Settings,
        }
    }
}


pub struct AuditUi {
    database: Arc<Database>,
    onboarding_required: bool,
    onboarding_step: u8,
    disclaimer_acknowledged: bool,
    data_directory_label: String,
    network_check_receiver: Option<Receiver<Result<(), String>>>,
    network_check_running: bool,
    network_check_status: Option<String>,
    screen: Screen,
    clients: Vec<Client>,
    projects: Vec<Project>,
    scopes: Vec<Scope>,
    assets: Vec<Asset>,
    snapshots: Vec<Snapshot>,
    snapshot_before_id: Option<String>,
    snapshot_after_id: Option<String>,
    snapshot_diff: Vec<SnapshotDiffEntry>,
    findings: Vec<Finding>,
    finding_events: Vec<FindingEvent>,
    windows_results: Vec<LocalCheck>,
    windows_software: Vec<SoftwareEntry>,
    windows_audit_receiver: Option<Receiver<(Vec<LocalCheck>, Vec<SoftwareEntry>)>>,
    windows_audit_running: bool,
    website_audit: WebsiteAuditForm,
    website_audit_receiver: Option<Receiver<(String, Result<WebsiteAuditEvidence, String>)>>,
    website_audit_running: bool,
    ip_audit: IpAuditState,
    ip_audit_progress: Option<Arc<IpScanProgress>>,
    ip_audit_receiver: Option<Receiver<IpAuditRun>>,
    ip_audit_running: bool,
    ip_tarpit_threshold: u8,
    web_probe: WebProbeState,
    web_probe_receiver: Option<Receiver<Result<WebProbeRun, String>>>,
    web_probe_running: bool,
    active_verify: ActiveVerifyState,
    active_verify_receiver: Option<Receiver<Result<ActiveVerifyRun, String>>>,
    active_verify_running: bool,
    full_audit: FullAuditState,
    full_audit_receiver: Option<Receiver<FullAuditEvent>>,
    cloudflare_token: String,
    cloudflare_zone: String,
    remediation_receiver: Option<RemediationReceiver>,
    remediation_ticket: Option<RemediationTicket>,
    remediation_status: Option<String>,
    legal_log_entries: Vec<LegalLogEntry>,
    legal_log_status: Option<String>,
    dashboard_period: dashboard::DashPeriod,
    dashboard_project_filter: Option<String>,
    dashboard_check_filter: String,
    nvd_api_key: String,
    feeds_update_receiver: Option<Receiver<String>>,
    feeds_update_running: bool,
    feeds_update_status: Option<String>,
    analysis_details_open: bool,
    show_scope_picker: bool,
    backdrop: design::Backdrop,
    authorizations: HashMap<String, AuthorizationRecord>,
    audit_entries: Vec<AuditEntry>,
    selected_client_id: Option<String>,
    selected_project_id: Option<String>,
    selected_scope_id: Option<String>,
    selected_asset_id: Option<String>,
    selected_finding_id: Option<String>,
    include_archived: bool,
    allow_internal_scope: bool,
    client_search: String,
    asset_search: String,
    backup_output_path: String,
    backup_receiver: Option<Receiver<Result<(), String>>>,
    backup_running: bool,
    restore_archive_path: String,
    restore_destination_path: String,
    restore_receiver: Option<Receiver<Result<(), String>>>,
    restore_running: bool,
    export_receiver: Option<Receiver<Result<PathBuf, String>>>,
    export_running: bool,
    show_client_dialog: bool,
    editing_client_id: Option<String>,
    client_form: ClientForm,
    show_project_dialog: bool,
    project_form: ProjectForm,
    show_scope_dialog: bool,
    scope_form: ScopeForm,
    show_asset_dialog: bool,
    editing_asset_id: Option<String>,
    asset_form: AssetForm,
    authorization_scope_id: Option<String>,
    authorization_form: AuthorizationForm,
    show_delete_dialog: bool,
    delete_confirmation: String,
    error_message: Option<String>,
    success_message: Option<String>,
}

impl AuditUi {

    pub fn new(database: Database) -> Self {
        let database = Arc::new(database);
        let onboarding_complete = database
            .get_global_setting("onboarding_completed")
            .ok()
            .flatten()
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        let disclaimer_acknowledged = database
            .get_global_setting("disclaimer_accepted")
            .ok()
            .flatten()
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        let data_directory_label = database
            .data_directory()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| "не определена".to_owned());
        let backup_output_path = database
            .default_backup_path()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut app = Self {
            database,
            onboarding_required: !onboarding_complete,
            onboarding_step: if onboarding_complete {
                5
            } else if disclaimer_acknowledged {
                1
            } else {
                0
            },
            disclaimer_acknowledged,
            data_directory_label,
            network_check_receiver: None,
            network_check_running: false,
            network_check_status: None,
            screen: Screen::WebsiteAudit,
            clients: Vec::new(),
            projects: Vec::new(),
            scopes: Vec::new(),
            assets: Vec::new(),
            snapshots: Vec::new(),
            snapshot_before_id: None,
            snapshot_after_id: None,
            snapshot_diff: Vec::new(),
            findings: Vec::new(),
            finding_events: Vec::new(),
            windows_results: Vec::new(),
            windows_software: Vec::new(),
            windows_audit_receiver: None,
            windows_audit_running: false,
            website_audit: WebsiteAuditForm::default(),
            website_audit_receiver: None,
            website_audit_running: false,
            ip_audit: IpAuditState::default(),
            ip_audit_progress: None,
            ip_audit_receiver: None,
            ip_audit_running: false,
            ip_tarpit_threshold: msp_audit_core::tarpit::TARPIT_DEFAULT_THRESHOLD,
            web_probe: WebProbeState::default(),
            web_probe_receiver: None,
            web_probe_running: false,
            active_verify: ActiveVerifyState::default(),
            active_verify_receiver: None,
            active_verify_running: false,
            full_audit: FullAuditState::default(),
            full_audit_receiver: None,
            cloudflare_token: String::new(),
            cloudflare_zone: String::new(),
            remediation_receiver: None,
            remediation_ticket: None,
            remediation_status: None,
            legal_log_entries: Vec::new(),
            legal_log_status: None,
            dashboard_period: dashboard::DashPeriod::Days30,
            dashboard_project_filter: None,
            dashboard_check_filter: String::new(),
            nvd_api_key: String::new(),
            feeds_update_receiver: None,
            feeds_update_running: false,
            feeds_update_status: None,
            analysis_details_open: false,
            show_scope_picker: false,
            backdrop: design::Backdrop::default(),
            authorizations: HashMap::new(),
            audit_entries: Vec::new(),
            selected_client_id: None,
            selected_project_id: None,
            selected_scope_id: None,
            selected_asset_id: None,
            selected_finding_id: None,
            include_archived: false,
            allow_internal_scope: false,
            client_search: String::new(),
            asset_search: String::new(),
            backup_output_path,
            backup_receiver: None,
            backup_running: false,
            restore_archive_path: String::new(),
            restore_destination_path: String::new(),
            restore_receiver: None,
            restore_running: false,
            export_receiver: None,
            export_running: false,
            show_client_dialog: false,
            editing_client_id: None,
            client_form: ClientForm::default(),
            show_project_dialog: false,
            project_form: ProjectForm::default(),
            show_scope_dialog: false,
            scope_form: ScopeForm::default(),
            show_asset_dialog: false,
            editing_asset_id: None,
            asset_form: AssetForm::default(),
            authorization_scope_id: None,
            authorization_form: AuthorizationForm::default(),
            show_delete_dialog: false,
            delete_confirmation: String::new(),
            error_message: None,
            success_message: None,
        };
        app.reload_all();
        app
    }


    #[doc(hidden)]
    pub fn preview_select_screen(&mut self, screen: &str) {
        self.screen = match screen {
            "clients" => Screen::Clients,
            "projects" => Screen::Projects,
            "assets" => Screen::Assets,
            "findings" => Screen::Findings,
            "snapshots" => Screen::Snapshots,
            "windows" => Screen::WindowsAudit,
            "website" => Screen::WebsiteAudit,
            "ip" => Screen::IpAudit,
            "full" => Screen::FullAudit,
            "web" => Screen::WebProbe,
            "active" => Screen::ActiveVerify,
            "dashboard" => Screen::Dashboard,
            "checks" => Screen::Checks,
            "audit" => Screen::Audit,
            "settings" => Screen::Settings,
            _ => Screen::WebsiteAudit,
        };
    }


    #[doc(hidden)]
    pub fn preview_demo_result(&mut self) {
        let Some(scope) = self
            .scopes
            .iter()
            .find(|scope| scope.kind == TargetKind::Url)
            .cloned()
        else {
            return;
        };
        self.website_audit.initialized = true;
        self.website_audit.url = scope.value.clone();
        self.website_audit.bound_scope_id = Some(scope.id.clone());
        self.website_audit.result = Some(analysis::demo_result(&scope.id));
    }

    fn reload_all(&mut self) {
        match self.database.list_clients(self.include_archived) {
            Ok(clients) => {
                self.clients = clients;
                let selection_is_valid = self
                    .selected_client_id
                    .as_ref()
                    .is_some_and(|id| self.clients.iter().any(|client| &client.id == id));
                if !selection_is_valid {
                    self.selected_client_id = self.clients.first().map(|client| client.id.clone());
                    self.selected_project_id = None;
                    self.selected_scope_id = None;
                }
            }
            Err(error) => self.set_error(&error),
        }
        self.reload_projects();
        self.reload_findings();
        self.reload_audit();
    }

    fn reload_projects(&mut self) {
        self.projects.clear();
        self.scopes.clear();
        self.assets.clear();
        self.snapshots.clear();
        self.snapshot_diff.clear();
        self.selected_asset_id = None;
        self.authorizations.clear();
        let Some(client_id) = self.selected_client_id.clone() else {
            self.selected_project_id = None;
            self.selected_scope_id = None;
            self.snapshot_before_id = None;
            self.snapshot_after_id = None;
            return;
        };
        match self
            .database
            .list_projects(&client_id, self.include_archived)
        {
            Ok(projects) => {
                self.projects = projects;
                let selection_is_valid = self
                    .selected_project_id
                    .as_ref()
                    .is_some_and(|id| self.projects.iter().any(|project| &project.id == id));
                if !selection_is_valid {
                    self.selected_project_id =
                        self.projects.first().map(|project| project.id.clone());
                }
            }
            Err(error) => {
                self.selected_project_id = None;
                self.set_error(&error);
            }
        }
        self.reload_scopes();
    }

    fn reload_scopes(&mut self) {
        self.scopes.clear();
        self.selected_scope_id = None;
        self.authorizations.clear();
        self.assets.clear();
        self.selected_asset_id = None;
        self.snapshots.clear();
        self.snapshot_diff.clear();
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            self.snapshot_before_id = None;
            self.snapshot_after_id = None;
            return;
        };
        match self.database.list_scopes(&client_id, &project_id) {
            Ok(scopes) => {
                self.selected_scope_id = scopes.first().map(|scope| scope.id.clone());
                self.scopes = scopes;
                match self
                    .database
                    .latest_authorizations_for_project(&client_id, &project_id)
                {
                    Ok(authorizations) => self.authorizations = authorizations,
                    Err(error) => self.set_error(&error),
                }
            }
            Err(error) => self.set_error(&error),
        }
        self.reload_assets();
        self.reload_snapshots();
    }

    fn reload_snapshots(&mut self) {
        self.snapshots.clear();
        self.snapshot_diff.clear();
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            self.snapshot_before_id = None;
            self.snapshot_after_id = None;
            return;
        };
        match self.database.list_snapshots(&client_id, &project_id) {
            Ok(snapshots) => {
                if !self
                    .snapshot_after_id
                    .as_ref()
                    .is_some_and(|id| snapshots.iter().any(|snapshot| &snapshot.id == id))
                {
                    self.snapshot_after_id = snapshots.first().map(|snapshot| snapshot.id.clone());
                }
                if !self
                    .snapshot_before_id
                    .as_ref()
                    .is_some_and(|id| snapshots.iter().any(|snapshot| &snapshot.id == id))
                {
                    self.snapshot_before_id = snapshots.get(1).map(|snapshot| snapshot.id.clone());
                }
                self.snapshots = snapshots;
            }
            Err(error) => self.set_error(&error),
        }
        self.load_snapshot_diff();
    }

    fn load_snapshot_diff(&mut self) {
        self.snapshot_diff.clear();
        let (Some(client_id), Some(before_id), Some(after_id)) = (
            self.selected_client_id.clone(),
            self.snapshot_before_id.clone(),
            self.snapshot_after_id.clone(),
        ) else {
            return;
        };
        match self
            .database
            .diff_snapshots(&client_id, &before_id, &after_id)
        {
            Ok(diff) => self.snapshot_diff = diff,
            Err(error) => self.set_error(&error),
        }
    }

    fn reload_assets(&mut self) {
        self.assets.clear();
        self.selected_asset_id = None;
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            return;
        };
        match self.database.list_assets(&client_id, &project_id) {
            Ok(assets) => {
                self.selected_asset_id = assets.first().map(|asset| asset.id.clone());
                self.assets = assets;
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn reload_audit(&mut self) {
        match self.database.list_audit_log(None, 500) {
            Ok(entries) => self.audit_entries = entries,
            Err(error) => self.set_error(&error),
        }
    }

    fn reload_findings(&mut self) {
        self.findings.clear();
        self.finding_events.clear();
        let Some(client_id) = self.selected_client_id.clone() else {
            self.selected_finding_id = None;
            return;
        };
        match self.database.list_findings(&client_id, None, None, 5000) {
            Ok(findings) => {
                let selection_is_valid = self
                    .selected_finding_id
                    .as_ref()
                    .is_some_and(|id| findings.iter().any(|finding| &finding.id == id));
                if !selection_is_valid {
                    self.selected_finding_id = findings.first().map(|finding| finding.id.clone());
                }
                self.findings = findings;
                self.reload_finding_events();
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn reload_finding_events(&mut self) {
        self.finding_events.clear();
        let (Some(client_id), Some(finding_id)) = (
            self.selected_client_id.clone(),
            self.selected_finding_id.clone(),
        ) else {
            return;
        };
        match self.database.list_finding_events(&client_id, &finding_id) {
            Ok(events) => self.finding_events = events,
            Err(error) => self.set_error(&error),
        }
    }

    fn set_error(&mut self, error: &CoreError) {
        self.error_message = Some(match error {
            CoreError::Validation(message)
            | CoreError::NotFound(message)
            | CoreError::Authorization(message)
            | CoreError::AuthorizationExpired(message) => message.clone(),
            CoreError::Database(_) => {
                "Операция с локальной базой не выполнена. Проверьте данные и попробуйте снова."
                    .to_owned()
            }
            CoreError::Io(_) => {
                "Не удалось прочитать или записать локальные данные. Проверьте доступ к папке."
                    .to_owned()
            }
            CoreError::Serialization(_) => {
                "Не удалось обработать локальную запись. Восстановите базу из резервной копии."
                    .to_owned()
            }
            CoreError::Archive(_) => {
                "Не удалось создать или проверить ZIP-резервную копию.".to_owned()
            }
            CoreError::SqlCipherUnavailable => {
                "Защищённая база данных недоступна; приложение не будет сохранять данные без шифрования."
                    .to_owned()
            }
            CoreError::Dpapi | CoreError::InvalidKey => {
                "Не удалось открыть защищённый ключ базы данных под текущей учётной записью Windows."
                    .to_owned()
            }
            CoreError::UnsupportedPlatform => {
                "Astrion поддерживает только Windows."
                    .to_owned()
            }
            CoreError::NewerSchema => {
                "База создана более новой версией приложения. Обновите Astrion."
                    .to_owned()
            }
            CoreError::Migration(_) => {
                "Не удалось обновить схему базы. Проверьте резервную копию и версию приложения."
                    .to_owned()
            }
            CoreError::DatabaseLock => {
                "Локальная база временно занята. Повторите операцию."
                    .to_owned()
            }
        });
        self.success_message = None;
    }

    fn set_success(&mut self, message: impl Into<String>) {
        self.success_message = Some(message.into());
        self.error_message = None;
    }

    fn selected_client(&self) -> Option<&Client> {
        self.selected_client_id
            .as_deref()
            .and_then(|id| self.clients.iter().find(|client| client.id == id))
    }

    fn selected_project(&self) -> Option<&Project> {
        self.selected_project_id
            .as_deref()
            .and_then(|id| self.projects.iter().find(|project| project.id == id))
    }

    fn selected_asset(&self) -> Option<&Asset> {
        self.selected_asset_id
            .as_deref()
            .and_then(|id| self.assets.iter().find(|asset| asset.id == id))
    }

    fn open_new_client(&mut self) {
        self.editing_client_id = None;
        self.client_form = ClientForm::default();
        self.show_client_dialog = true;
    }

    fn open_edit_client(&mut self) {
        if let Some(client) = self.selected_client().cloned() {
            self.editing_client_id = Some(client.id.clone());
            self.client_form = ClientForm::from(&client);
            self.show_client_dialog = true;
        }
    }

    fn save_client(&mut self) {
        let draft = self.client_form.to_draft();
        let result = match self.editing_client_id.as_deref() {
            Some(id) => self.database.update_client(id, &draft, ACTOR),
            None => self.database.create_client(&draft, ACTOR),
        };
        match result {
            Ok(client) => {
                self.selected_client_id = Some(client.id.clone());
                self.selected_project_id = None;
                self.show_client_dialog = false;
                self.set_success("Данные клиента сохранены.");
                self.reload_all();
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn archive_selected_client(&mut self) {
        let Some(client_id) = self.selected_client_id.clone() else {
            return;
        };
        match self.database.archive_client(&client_id, ACTOR) {
            Ok(()) => {
                self.include_archived = true;
                self.reload_all();
                self.set_success("Клиент архивирован; его данные сохранены.");
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn unarchive_selected_client(&mut self) {
        let Some(client_id) = self.selected_client_id.clone() else {
            return;
        };
        match self.database.unarchive_client(&client_id, ACTOR) {
            Ok(()) => {
                self.reload_all();
                self.set_success("Клиент восстановлен из архива; событие записано в журнал.");
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn delete_selected_client(&mut self) {
        let Some(client_id) = self.selected_client_id.clone() else {
            return;
        };
        match self
            .database
            .delete_client(&client_id, &self.delete_confirmation, ACTOR)
        {
            Ok(()) => {
                self.show_delete_dialog = false;
                self.delete_confirmation.clear();
                self.selected_client_id = None;
                self.selected_project_id = None;
                self.reload_all();
                self.set_success("Клиент удалён; событие сохранено в журнале аудита.");
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn save_project(&mut self) {
        let Some(client_id) = self.selected_client_id.as_deref() else {
            self.error_message = Some("Сначала выберите клиента.".to_owned());
            return;
        };
        let draft = self.project_form.to_draft();
        match self.database.create_project(client_id, &draft, ACTOR) {
            Ok(project) => {
                self.selected_project_id = Some(project.id);
                self.show_project_dialog = false;
                self.set_success("Проект создан.");
                self.reload_projects();
                self.reload_audit();
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn archive_selected_project(&mut self) {
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            return;
        };
        match self
            .database
            .archive_project(&client_id, &project_id, ACTOR)
        {
            Ok(()) => {
                self.include_archived = true;
                self.reload_projects();
                self.reload_audit();
                self.set_success("Проект архивирован.");
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn transition_selected_finding(&mut self, next_status: FindingStatus) {
        let (Some(client_id), Some(finding_id)) = (
            self.selected_client_id.clone(),
            self.selected_finding_id.clone(),
        ) else {
            return;
        };
        match self.database.transition_finding(
            &client_id,
            &finding_id,
            next_status,
            ACTOR,
            "Изменено оператором в UI.",
        ) {
            Ok(_) => {
                self.reload_findings();
                self.reload_audit();
                self.set_success("Статус находки обновлён.");
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn start_windows_audit(&mut self, context: egui::Context) {
        if self.windows_audit_running {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.windows_audit_receiver = Some(receiver);
        self.windows_audit_running = true;
        thread::spawn(move || {
            let result = (audit_local_host(), installed_software());
            let _ = sender.send(result);
            context.request_repaint();
        });
    }

    fn start_website_audit(&mut self, scope: Scope, allow_internal: bool, context: egui::Context) {
        if self.website_audit_running {
            return;
        }
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            self.error_message = Some("Выберите клиента и проект для URL-цели.".to_owned());
            return;
        };
        if let Err(error) = self.database.validate_website_audit_scope(
            &client_id,
            &project_id,
            &scope.id,
            &scope.value,
            now_unix(),
            allow_internal,
        ) {
            self.error_message = Some(error.to_string());
            self.success_message = None;
            return;
        }

        let scope_id = scope.id;
        let target_url = scope.value;
        let before_dns_database = Arc::clone(&self.database);
        let before_http_database = Arc::clone(&self.database);
        let before_dns_client_id = client_id.clone();
        let before_http_client_id = client_id;
        let before_dns_project_id = project_id.clone();
        let before_http_project_id = project_id;
        let before_dns_scope_id = scope_id.clone();
        let before_http_scope_id = scope_id.clone();
        let before_dns_url = target_url.clone();
        let before_http_url = target_url.clone();
        let before_dns = move || {
            before_dns_database
                .validate_website_audit_scope(
                    &before_dns_client_id,
                    &before_dns_project_id,
                    &before_dns_scope_id,
                    &before_dns_url,
                    now_unix(),
                    allow_internal,
                )
                .map_err(|error| error.to_string())
        };
        let before_http = move || {
            before_http_database
                .validate_website_audit_scope(
                    &before_http_client_id,
                    &before_http_project_id,
                    &before_http_scope_id,
                    &before_http_url,
                    now_unix(),
                    allow_internal,
                )
                .map_err(|error| error.to_string())
        };

        let (sender, receiver) = mpsc::channel();
        self.website_audit_receiver = Some(receiver);
        self.website_audit_running = true;
        self.website_audit.result = None;
        self.error_message = None;
        self.success_message = None;
        thread::spawn(move || {
            let mut result = bounded_website_audit(&target_url, before_dns, before_http);

            if result.is_ok() {
                if let Ok(evidence) = result.as_mut() {
                    if evidence.tls.is_some() {
                        if let Some(address) = evidence.pinned_address {
                            evidence.tls_deep = deep_tls_probe(address, 443);
                        }
                    }
                }
            }
            let _ = sender.send((scope_id, result));
            context.request_repaint();
        });
    }

    fn start_ip_audit(&mut self, ip: &str, context: egui::Context) {
        if self.ip_audit_running {
            return;
        }
        let Ok(address) = ip.trim().parse::<std::net::IpAddr>() else {
            self.ip_audit_running = false;
            self.ip_audit.error = Some("Укажите корректный IPv4 или IPv6 адрес.".to_owned());
            return;
        };
        let database = Arc::clone(&self.database);
        let progress = Arc::new(IpScanProgress::new());
        let tarpit_threshold = self.ip_tarpit_threshold.clamp(1, 10);
        let _ = database.set_global_setting(
            "ip_tarpit_threshold",
            &serde_json::json!(tarpit_threshold),
            ACTOR,
        );
        self.ip_audit_progress = Some(Arc::clone(&progress));
        let (sender, receiver) = mpsc::channel();
        self.ip_audit_receiver = Some(receiver);
        self.ip_audit_running = true;
        self.ip_audit.error = None;
        self.ip_audit.checks.clear();
        self.ip_audit.ports.clear();
        self.ip_audit.tarpit_ports.clear();
        thread::spawn(move || {
            let evidence = full_ip_audit_with_progress(address, &progress, tarpit_threshold);
            let now = now_unix();
            let mut assessments: Vec<(u16, ProductCveAssessment)> = Vec::new();
            for port in &evidence.ports {
                let (Some(product), Some(version)) = (&port.product, &port.version) else {
                    continue;
                };
                let Ok(assessment) =
                    database.match_cves_for_product(port.vendor.as_deref(), product, Some(version))
                else {
                    continue;
                };
                assessments.push((port.port, assessment));
            }
            let checks = analyze_ip_audit(&evidence, now, &assessments);
            let _ = sender.send(IpAuditRun {
                ip: address.to_string(),
                ports: evidence.ports.clone(),
                tarpit_ports: evidence.tarpit_ports.clone(),
                checks,
            });
            context.request_repaint();
        });
    }

    fn start_web_probe(&mut self, url: &str, context: egui::Context) {
        if self.web_probe_running {
            return;
        }
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            self.web_probe.error = Some("Выберите клиента и проект для веб-проверок.".to_owned());
            return;
        };
        let Ok(normalized) = normalize_target(TargetKind::Url, url.trim()) else {
            self.web_probe.error = Some("Укажите корректный полный URL (https://…).".to_owned());
            return;
        };
        let Some(scope) = self.scopes.iter().find(|scope| {
            scope.kind == TargetKind::Url
                && normalize_target(TargetKind::Url, &scope.value)
                    .as_deref()
                    .is_ok_and(|normalized_scope| normalized_scope == normalized.as_str())
        }) else {
            self.web_probe.error = Some(
                "URL не совпадает ни с одной URL-целью проекта; проверка заблокирована.".to_owned(),
            );
            return;
        };
        if let Err(error) = self.database.validate_website_audit_scope(
            &client_id,
            &project_id,
            &scope.id,
            &scope.value,
            now_unix(),
            false,
        ) {
            self.web_probe.error = Some(error.to_string());
            return;
        }

        let scope_id = scope.id.clone();
        let target_url = scope.value.clone();
        let before_database = Arc::clone(&self.database);
        let before_client = client_id.clone();
        let before_project = project_id.clone();
        let gate_url = target_url.clone();
        let (sender, receiver) = mpsc::channel();
        self.web_probe_receiver = Some(receiver);
        self.web_probe_running = true;
        self.web_probe.error = None;
        self.web_probe.checks.clear();
        thread::spawn(move || {
            let gate = move || {
                before_database
                    .validate_website_audit_scope(
                        &before_client,
                        &before_project,
                        &scope_id,
                        &gate_url,
                        now_unix(),
                        false,
                    )
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            };
            let result = run_web_probe(&target_url, gate).map(|evidence| WebProbeRun {
                checks: analyze_web_probe(&evidence),
            });
            let _ = sender.send(result);
            context.request_repaint();
        });
    }


    fn start_active_verify(&mut self, url: &str, context: egui::Context) {
        if self.active_verify_running {
            return;
        }
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            self.active_verify.error =
                Some("Выберите клиента и проект для активной верификации.".to_owned());
            return;
        };
        let Ok(normalized) = normalize_target(TargetKind::Url, url.trim()) else {
            self.active_verify.error =
                Some("Укажите корректный полный URL (https://…).".to_owned());
            return;
        };
        let Some(scope) = self.scopes.iter().find(|scope| {
            scope.kind == TargetKind::Url
                && normalize_target(TargetKind::Url, &scope.value)
                    .as_deref()
                    .is_ok_and(|normalized_scope| normalized_scope == normalized.as_str())
        }) else {
            self.active_verify.error = Some(
                "URL не совпадает ни с одной URL-целью проекта; проверка заблокирована.".to_owned(),
            );
            return;
        };
        if let Err(error) = self.database.validate_website_audit_scope(
            &client_id,
            &project_id,
            &scope.id,
            &scope.value,
            now_unix(),
            false,
        ) {
            self.active_verify.error = Some(error.to_string());
            return;
        }
        let Ok(token) = self.database.scope_verification_token(&scope.id) else {
            self.active_verify.error = Some("Не удалось прочитать токен авторизации.".to_owned());
            return;
        };
        let Some(token) = token else {
            self.active_verify.error = Some(
                "Для цели не записан токен Dead Man's Switch. Запишите его в карточке \
                 авторизации (файл /.well-known/security-audit.txt); без подтверждённого \
                 токена активные действия заблокированы."
                    .to_owned(),
            );
            return;
        };

        let scope_id = scope.id.clone();
        let target_url = scope.value.clone();
        let before_database = Arc::clone(&self.database);
        let before_client = client_id.clone();
        let before_project = project_id.clone();
        let gate_url = target_url.clone();
        let legal_database = Arc::clone(&self.database);
        let (sender, receiver) = mpsc::channel();
        self.active_verify_receiver = Some(receiver);
        self.active_verify_running = true;
        self.active_verify.error = None;
        self.active_verify.checks.clear();
        thread::spawn(move || {
            let parsed = match Url::parse(&target_url) {
                Ok(parsed) => parsed,
                Err(_) => {
                    let _ = sender.send(Err("URL больше нельзя разобрать.".to_owned()));
                    context.request_repaint();
                    return;
                }
            };
            let port = parsed.port_or_known_default().unwrap_or(80);
            let host = parsed.host_str().unwrap_or_default().to_owned();
            use std::net::ToSocketAddrs;
            let address = match (host.as_str(), port).to_socket_addrs() {
                Ok(mut addresses) => match addresses.next() {
                    Some(address) => address.ip(),
                    None => {
                        let _ = sender.send(Err("Не удалось разрешить адрес цели.".to_owned()));
                        context.request_repaint();
                        return;
                    }
                },
                Err(_) => {
                    let _ = sender.send(Err("Не удалось разрешить адрес цели.".to_owned()));
                    context.request_repaint();
                    return;
                }
            };
            if before_database
                .validate_website_audit_scope(
                    &before_client,
                    &before_project,
                    &scope_id,
                    &gate_url,
                    now_unix(),
                    false,
                )
                .is_err()
            {
                let _ = sender.send(Err(
                    "Авторизация цели больше не действительна; активные действия заблокированы."
                        .to_owned(),
                ));
                context.request_repaint();
                return;
            }
            let config = msp_audit_core::exploit_safe::ExploitConfig {
                address,
                port,
                host: &host,
                target_url: &target_url,
                token: &token,
                data_dir: before_database.data_directory(),
                sleep_seconds: msp_audit_core::exploit_safe::SLEEP_SECONDS_DEFAULT,
                delay: msp_audit_core::exploit_safe::REQUEST_DELAY,
                database: Some(&legal_database),
            };
            let evidence = msp_audit_core::exploit_safe::run_safe_exploitation(&config);
            let checks = exploit_analysis::analyze_exploit(&evidence);
            let _ = sender.send(Ok(ActiveVerifyRun {
                checks,
                token_status: evidence.token_status.describe().to_owned(),
            }));
            context.request_repaint();
        });
    }


    fn start_full_audit(&mut self, url: &str, context: egui::Context) {
        if self.full_audit.running {
            return;
        }
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            self.full_audit.error =
                Some("Выберите клиента и проект для полного аудита.".to_owned());
            return;
        };
        let Ok(normalized) = normalize_target(TargetKind::Url, url.trim()) else {
            self.full_audit.error = Some("Укажите корректный полный URL (https://…).".to_owned());
            return;
        };
        let Some(scope) = self.scopes.iter().find(|scope| {
            scope.kind == TargetKind::Url
                && normalize_target(TargetKind::Url, &scope.value)
                    .as_deref()
                    .is_ok_and(|normalized_scope| normalized_scope == normalized.as_str())
        }) else {
            self.full_audit.error = Some(
                "URL не совпадает ни с одной URL-целью проекта; конвейер заблокирован.".to_owned(),
            );
            return;
        };
        if let Err(error) = self.database.validate_website_audit_scope(
            &client_id,
            &project_id,
            &scope.id,
            &scope.value,
            now_unix(),
            false,
        ) {
            self.full_audit.error = Some(error.to_string());
            return;
        }

        let scope_id = scope.id.clone();
        let target_url = scope.value.clone();
        let database = Arc::clone(&self.database);
        let gate_database = Arc::clone(&self.database);
        let gate_client = client_id.clone();
        let gate_project = project_id.clone();
        let gate_scope = scope_id.clone();
        let gate_url = target_url.clone();
        let tarpit_threshold = self.ip_tarpit_threshold.clamp(1, 10);
        let (sender, receiver) = mpsc::channel();
        self.full_audit_receiver = Some(receiver);
        self.full_audit.running = true;
        self.full_audit.stage = Some("Подготовка".to_owned());
        self.full_audit.error = None;
        self.full_audit.notes.clear();
        self.full_audit.url_checks.clear();
        self.full_audit.ip_checks.clear();
        self.full_audit.ip_ports.clear();
        self.full_audit.ip_tarpit.clear();
        self.full_audit.web_checks.clear();
        self.full_audit.exploit_checks.clear();
        self.full_audit.exploit_note = None;
        self.full_audit.completed_at = None;
        thread::spawn(move || {

            let _ = sender.send(FullAuditEvent::Stage(
                "URL-аудит: DNS, PTR, HEAD, TLS".to_owned(),
            ));
            let before_dns = || -> Result<(), String> {
                if !msp_audit_core::kill_switch::active_action_allowed(database.data_directory()) {
                    return Err("Kill Switch включён".to_owned());
                }
                gate_database
                    .validate_website_audit_scope(
                        &gate_client,
                        &gate_project,
                        &gate_scope,
                        &gate_url,
                        now_unix(),
                        false,
                    )
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            };
            let before_http = before_dns;
            match bounded_website_audit(&target_url, before_dns, before_http) {
                Ok(evidence) => {
                    let checks = analyze_url_evidence(&database, &evidence, now_unix());
                    let _ = sender.send(FullAuditEvent::UrlChecks(checks));
                }
                Err(error) => {
                    let _ = sender.send(FullAuditEvent::Note(format!(
                        "URL-аудит не выполнен: {error}"
                    )));
                }
            }


            use std::net::ToSocketAddrs;
            let parsed = match Url::parse(&target_url) {
                Ok(parsed) => parsed,
                Err(_) => {
                    let _ = sender.send(FullAuditEvent::Failed(
                        "URL больше нельзя разобрать.".to_owned(),
                    ));
                    context.request_repaint();
                    return;
                }
            };
            let port = parsed.port_or_known_default().unwrap_or(80);
            let host = parsed.host_str().unwrap_or_default().to_owned();
            let address = (host.as_str(), port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut addresses| addresses.next())
                .map(|socket| socket.ip());
            let Some(address) = address else {
                let _ = sender.send(FullAuditEvent::Note(
                    "Адрес цели не разрешён: IP-аудит пропущен.".to_owned(),
                ));
                let _ = sender.send(FullAuditEvent::Done);
                context.request_repaint();
                return;
            };

            if msp_audit_core::kill_switch::active_action_allowed(database.data_directory()) {

                let _ = sender.send(FullAuditEvent::Stage(
                    "IP-аудит: полный скан портов 1–65535".to_owned(),
                ));
                let progress = Arc::new(IpScanProgress::new());
                let _ = sender.send(FullAuditEvent::Progress(Arc::clone(&progress)));
                let ip_evidence = full_ip_audit_with_progress(address, &progress, tarpit_threshold);
                let mut assessments: Vec<(u16, ProductCveAssessment)> = Vec::new();
                for port_evidence in &ip_evidence.ports {
                    let (Some(product), Some(version)) =
                        (&port_evidence.product, &port_evidence.version)
                    else {
                        continue;
                    };
                    if let Ok(assessment) = database.match_cves_for_product(
                        port_evidence.vendor.as_deref(),
                        product,
                        Some(version),
                    ) {
                        assessments.push((port_evidence.port, assessment));
                    }
                }
                let checks = analyze_ip_audit(&ip_evidence, now_unix(), &assessments);
                let _ = sender.send(FullAuditEvent::IpChecks(
                    checks,
                    ip_evidence.ports.clone(),
                    ip_evidence.tarpit_ports.clone(),
                ));
            } else {
                let _ = sender.send(FullAuditEvent::Note(
                    "Kill Switch включён: IP-аудит и следующие стадии остановлены.".to_owned(),
                ));
                let _ = sender.send(FullAuditEvent::Done);
                context.request_repaint();
                return;
            }

            if msp_audit_core::kill_switch::active_action_allowed(database.data_directory()) {

                let _ = sender.send(FullAuditEvent::Stage(
                    "Веб-проверки: SQLi/XSS, открытые файлы, креды".to_owned(),
                ));
                let web_database = Arc::clone(&database);
                let web_client = gate_client.clone();
                let web_project = gate_project.clone();
                let web_scope = gate_scope.clone();
                let web_url = target_url.clone();
                let gate = move || -> Result<(), String> {
                    if !msp_audit_core::kill_switch::active_action_allowed(
                        web_database.data_directory(),
                    ) {
                        return Err("Kill Switch включён".to_owned());
                    }
                    web_database
                        .validate_website_audit_scope(
                            &web_client,
                            &web_project,
                            &web_scope,
                            &web_url,
                            now_unix(),
                            false,
                        )
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                };
                match run_web_probe(&target_url, gate) {
                    Ok(evidence) => {
                        let _ =
                            sender.send(FullAuditEvent::WebChecks(analyze_web_probe(&evidence)));
                    }
                    Err(error) => {
                        let _ = sender.send(FullAuditEvent::Note(format!(
                            "Веб-проверки не выполнены: {error}"
                        )));
                    }
                }
            }


            let token = database.scope_verification_token(&scope_id).ok().flatten();
            match token {
                Some(token) if !token.trim().is_empty() => {
                    if !msp_audit_core::kill_switch::active_action_allowed(
                        database.data_directory(),
                    ) {
                        let _ = sender.send(FullAuditEvent::Note(
                            "Kill Switch включён: активная верификация остановлена.".to_owned(),
                        ));
                    } else {
                        let _ = sender.send(FullAuditEvent::Stage(
                            "Активная верификация: read-only PoC".to_owned(),
                        ));
                        let config = msp_audit_core::exploit_safe::ExploitConfig {
                            address,
                            port,
                            host: &host,
                            target_url: &target_url,
                            token: &token,
                            data_dir: database.data_directory(),
                            sleep_seconds: msp_audit_core::exploit_safe::SLEEP_SECONDS_DEFAULT,
                            delay: msp_audit_core::exploit_safe::REQUEST_DELAY,
                            database: Some(&database),
                        };
                        let evidence = msp_audit_core::exploit_safe::run_safe_exploitation(&config);
                        let checks = exploit_analysis::analyze_exploit(&evidence);
                        let _ = sender.send(FullAuditEvent::ExploitChecks(
                            checks,
                            evidence.token_status.describe().to_owned(),
                        ));
                    }
                }
                _ => {
                    let _ = sender.send(FullAuditEvent::Note(
                        "Активная верификация пропущена: нет токена Dead Man's Switch \
                         (/.well-known/security-audit.txt)."
                            .to_owned(),
                    ));
                }
            }

            let _ = sender.send(FullAuditEvent::Done);
            context.request_repaint();
        });
    }

    fn poll_full_audit(&mut self) {
        while let Some(event) = self
            .full_audit_receiver
            .as_ref()
            .and_then(|receiver| receiver.try_recv().ok())
        {
            match event {
                FullAuditEvent::Stage(stage) => self.full_audit.stage = Some(stage),
                FullAuditEvent::Progress(progress) => self.full_audit.progress = Some(progress),
                FullAuditEvent::UrlChecks(checks) => self.full_audit.url_checks = checks,
                FullAuditEvent::IpChecks(checks, ports, tarpit) => {
                    self.full_audit.ip_checks = checks;
                    self.full_audit.ip_ports = ports;
                    self.full_audit.ip_tarpit = tarpit;
                }
                FullAuditEvent::WebChecks(checks) => self.full_audit.web_checks = checks,
                FullAuditEvent::ExploitChecks(checks, note) => {
                    self.full_audit.exploit_checks = checks;
                    self.full_audit.exploit_note = Some(note);
                }
                FullAuditEvent::Note(note) => self.full_audit.notes.push(note),
                FullAuditEvent::Done => {
                    self.full_audit.running = false;
                    self.full_audit.stage = None;
                    self.full_audit.progress = None;
                    self.full_audit.completed_at = Some(now_unix());
                    self.full_audit_receiver = None;
                    self.set_success("Полный аудит завершён. Результаты только в памяти.");
                }
                FullAuditEvent::Failed(message) => {
                    self.full_audit.running = false;
                    self.full_audit.stage = None;
                    self.full_audit.progress = None;
                    self.full_audit.error = Some(message);
                    self.full_audit_receiver = None;
                }
            }
        }
    }

    fn poll_active_verify(&mut self) {
        let Some(result) = self
            .active_verify_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok(Ok(run)) => {
                self.active_verify.checks = run.checks.clone();
                self.active_verify.token_status = Some(run.token_status.clone());
                self.active_verify.error = None;
                self.active_verify_running = false;
                self.active_verify_receiver = None;
                self.set_success(
                    "Активная верификация завершена. Полный журнал — в юридическом логе.",
                );
            }
            Ok(Err(message)) => {
                self.active_verify_receiver = None;
                self.active_verify_running = false;
                self.active_verify.error = Some(message);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.active_verify_receiver = None;
                self.active_verify_running = false;
                self.active_verify.error =
                    Some("Активная верификация завершилась с внутренней ошибкой.".to_owned());
            }
        }
    }


    fn start_remediation_apply(&mut self, url: &str, context: egui::Context) {
        let api_token = self.cloudflare_token.trim().to_owned();
        let zone_id = self.cloudflare_zone.trim().to_owned();
        if api_token.is_empty() || zone_id.is_empty() {
            self.remediation_status = Some(
                "Укажите Cloudflare API token и Zone ID (выдаются клиентом в договоре).".to_owned(),
            );
            return;
        }

        let Ok(parsed) = Url::parse(url.trim()) else {
            self.remediation_status = Some("Некорректный URL цели.".to_owned());
            return;
        };
        let port = parsed.port_or_known_default().unwrap_or(80);
        let host = parsed.host_str().unwrap_or_default().to_owned();
        let database = Arc::clone(&self.database);
        let (sender, receiver) = mpsc::channel();
        self.remediation_receiver = Some(receiver);
        self.remediation_status = Some("применяется…".to_owned());
        thread::spawn(move || {
            use std::net::ToSocketAddrs;
            let address = (host.as_str(), port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut addresses| addresses.next())
                .map(|socket| socket.ip());
            let remediation = msp_audit_core::remediation::CloudflareRemediation {
                api_token: &api_token,
                zone_id: &zone_id,
                database: Some(&database),
            };
            let result = remediation.apply_admin_block();

            if let Ok(ref ticket) = result {
                for check in [
                    ("health.immediate", Duration::from_secs(15)),
                    (
                        "health.5min",
                        msp_audit_core::remediation::ROLLBACK_CHECK_DELAY,
                    ),
                ] {
                    std::thread::sleep(check.1);
                    if let Some(address) = address {
                        let health =
                            msp_audit_core::remediation::check_health(address, port, &host);
                        if health == msp_audit_core::remediation::HealthStatus::Broken {
                            let _ = remediation.rollback(ticket);
                            let _ = database.legal_log_append(
                                "auto_remediation",
                                "remediation.rollback",
                                &format!("{}: health=5xx; rule deleted", check.0),
                                "",
                            );
                            break;
                        }
                        let _ = database.legal_log_append(
                            "auto_remediation",
                            check.0,
                            "site healthy; rule kept",
                            "",
                        );
                    }
                }
            }
            let _ = sender.send((result, address, port, host));
            context.request_repaint();
        });
    }


    fn start_remediation_rollback(&mut self, context: egui::Context) {
        let Some(ticket) = self.remediation_ticket.clone() else {
            self.remediation_status = Some("Нет применённого правила для отката.".to_owned());
            return;
        };
        let api_token = self.cloudflare_token.trim().to_owned();
        let zone_id = self.cloudflare_zone.trim().to_owned();
        let database = Arc::clone(&self.database);
        let (sender, receiver) = mpsc::channel();
        self.remediation_receiver = Some(receiver);
        self.remediation_status = Some("откат…".to_owned());
        thread::spawn(move || {
            let remediation = msp_audit_core::remediation::CloudflareRemediation {
                api_token: &api_token,
                zone_id: &zone_id,
                database: Some(&database),
            };
            let result = remediation.rollback(&ticket);
            let _ = sender.send((result.map(|()| ticket), None, 0, String::new()));
            context.request_repaint();
        });
    }

    fn poll_remediation(&mut self) {
        let Some(result) = self
            .remediation_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok((Ok(ticket), Some(_), _, _)) => {
                self.remediation_ticket = Some(ticket.clone());
                self.remediation_status = Some(format!(
                    "Правило применено ({}). Контроль здоровья: сразу и через 5 минут.",
                    ticket.rule_id
                ));
                self.remediation_receiver = None;
            }
            Ok((Ok(ticket), None, _, _)) => {
                self.remediation_ticket = Some(ticket);
                self.remediation_status = Some("Правило откатано.".to_owned());
                self.remediation_receiver = None;
            }
            Ok((Err(message), _, _, _)) => {
                self.remediation_receiver = None;
                self.remediation_status = Some(message);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.remediation_receiver = None;
                self.remediation_status =
                    Some("Операция завершилась с внутренней ошибкой.".to_owned());
            }
        }
    }


    fn refresh_legal_log(&mut self) {
        match self.database.legal_log_tail(50) {
            Ok(entries) => self.legal_log_entries = entries,
            Err(error) => {
                self.legal_log_status = Some(format!("Не удалось прочитать лог: {error}"));
                return;
            }
        }
        self.legal_log_status = Some(match self.database.legal_log_verify() {
            Ok(()) => "Цепочка хешей валидна.".to_owned(),
            Err(error) => format!("ЦЕПОЧКА ПОВРЕЖДЕНА: {error}"),
        });
    }

    fn start_backup(&mut self, context: egui::Context) {
        if self.backup_running {
            return;
        }
        let path = PathBuf::from(self.backup_output_path.trim());
        let database = Arc::clone(&self.database);
        let (sender, receiver) = mpsc::channel();
        self.backup_receiver = Some(receiver);
        self.backup_running = true;
        thread::spawn(move || {
            let result = database
                .backup_to_zip(path)
                .map_err(|_| "Не удалось создать резервную копию.".to_owned());
            let _ = sender.send(result);
            context.request_repaint();
        });
    }

    fn start_restore(&mut self, context: egui::Context) {
        if self.restore_running {
            return;
        }
        let archive_path = PathBuf::from(self.restore_archive_path.trim());
        let destination_path = PathBuf::from(self.restore_destination_path.trim());
        if self.restore_archive_path.trim().is_empty()
            || self.restore_destination_path.trim().is_empty()
        {
            self.error_message = Some("Укажите ZIP-архив и новую папку назначения.".to_owned());
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.restore_receiver = Some(receiver);
        self.restore_running = true;
        thread::spawn(move || {
            let result = Database::restore_backup(&archive_path, &destination_path)
                .map_err(|_| "Не удалось восстановить резервную копию.".to_owned());
            let _ = sender.send(result);
            context.request_repaint();
        });
    }

    fn start_findings_export(&mut self, format: &'static str, context: egui::Context) {
        if self.export_running {
            return;
        }
        let Some(client_id) = self.selected_client_id.clone() else {
            self.error_message = Some("Сначала выберите клиента.".to_owned());
            return;
        };
        let Some(path) = self.database.default_export_path(format) else {
            self.error_message = Some("Неизвестный формат экспорта.".to_owned());
            return;
        };
        let database = Arc::clone(&self.database);
        let (sender, receiver) = mpsc::channel();
        self.export_receiver = Some(receiver);
        self.export_running = true;
        thread::spawn(move || {
            let result = match format {
                "csv" => database
                    .export_findings_csv(&client_id, &path)
                    .map(|()| path)
                    .map_err(|_| "Не удалось экспортировать находки.".to_owned()),
                "json" => database
                    .export_findings_json(&client_id, &path)
                    .map(|()| path)
                    .map_err(|_| "Не удалось экспортировать находки.".to_owned()),
                "docx" => database
                    .export_findings_docx(&client_id, &path)
                    .map(|()| path)
                    .map_err(|_| "Не удалось экспортировать отчёт DOCX.".to_owned()),
                "pdf" => database
                    .export_findings_pdf(&client_id, &path)
                    .map(|()| path)
                    .map_err(|_| "Не удалось экспортировать отчёт PDF.".to_owned()),
                "dojo.json" => database
                    .export_findings_defectdojo(&client_id, &path)
                    .map(|()| path)
                    .map_err(|_| "Не удалось экспортировать DefectDojo JSON.".to_owned()),
                _ => Err("Неизвестный формат экспорта.".to_owned()),
            };
            let _ = sender.send(result);
            context.request_repaint();
        });
    }

    fn poll_windows_audit(&mut self) {
        let Some(result) = self
            .windows_audit_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok((results, software)) => {
                self.windows_results = results;
                self.windows_software = software;
                self.windows_audit_receiver = None;
                self.windows_audit_running = false;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.windows_audit_receiver = None;
                self.windows_audit_running = false;
                self.error_message =
                    Some("Локальная проверка завершилась с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn poll_website_audit(&mut self) {
        let Some(result) = self
            .website_audit_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok((scope_id, Ok(evidence))) => {
                let completed_at = now_unix();
                let affected_products = self.database.list_affected_products().unwrap_or_default();

                let server_value = evidence.http.as_ref().and_then(|response| {
                    response
                        .headers
                        .iter()
                        .find(|header| header.name == "server")
                        .map(|header| header.value.clone())
                });
                let mut assessments: Vec<(String, String, ProductCveAssessment)> = Vec::new();
                if let Some(server_value) = &server_value {
                    if let (Some(mapping), Some(observed)) = (
                        server_product_mapping(server_value),
                        server_product(server_value),
                    ) {
                        if let Some(version) = &observed.version {
                            if let Ok(assessment) = self.database.match_cves_for_product(
                                Some(mapping.vendor),
                                mapping.product,
                                Some(version),
                            ) {
                                assessments.push((
                                    mapping.product.to_owned(),
                                    version.clone(),
                                    assessment,
                                ));
                            }
                        }
                    }
                }
                let checks = analyze_website_audit(
                    &evidence,
                    completed_at,
                    &affected_products,
                    &assessments,
                    self.database
                        .hsts_preload_contains(&evidence.host)
                        .ok()
                        .flatten(),
                );
                self.website_audit.result = Some(WebsiteAuditResult {
                    scope_id,
                    evidence,
                    checks,
                    completed_at,
                });
                self.website_audit_receiver = None;
                self.website_audit_running = false;
                self.set_success(
                    "Ограниченная проверка завершена. Результаты находятся только в памяти.",
                );
            }
            Ok((_, Err(message))) => {
                self.website_audit_receiver = None;
                self.website_audit_running = false;
                self.error_message = Some(message);
                self.success_message = None;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.website_audit_receiver = None;
                self.website_audit_running = false;
                self.error_message =
                    Some("Проверка URL завершилась с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn poll_ip_audit(&mut self) {
        let Some(run) = self
            .ip_audit_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match run {
            Ok(run) => {
                self.ip_audit.ip = run.ip.clone();
                self.ip_audit.checks = run.checks.clone();
                self.ip_audit.ports = run.ports.clone();
                self.ip_audit.tarpit_ports = run.tarpit_ports.clone();
                self.ip_audit.error = None;
                self.ip_audit_progress = None;
                self.ip_audit_running = false;
                self.ip_audit_receiver = None;
                self.set_success("IP-проверка завершена. Результаты находятся только в памяти.");
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.ip_audit_receiver = None;
                self.ip_audit_running = false;
                self.ip_audit_progress = None;
                self.ip_audit.error =
                    Some("IP-проверка завершилась с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn poll_web_probe(&mut self) {
        let Some(result) = self
            .web_probe_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok(Ok(run)) => {
                self.web_probe.checks = run.checks.clone();
                self.web_probe.error = None;
                self.web_probe_running = false;
                self.web_probe_receiver = None;
                self.set_success("Веб-проверки завершены. Результаты находятся только в памяти.");
            }
            Ok(Err(message)) => {
                self.web_probe_receiver = None;
                self.web_probe_running = false;
                self.web_probe.error = Some(message);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.web_probe_receiver = None;
                self.web_probe_running = false;
                self.web_probe.error =
                    Some("Веб-проверка завершилась с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn poll_backup(&mut self) {
        let Some(result) = self
            .backup_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok(Ok(())) => {
                self.backup_receiver = None;
                self.backup_running = false;
                self.set_success("Резервная копия создана.");
            }
            Ok(Err(message)) => {
                self.backup_receiver = None;
                self.backup_running = false;
                self.error_message = Some(message);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.backup_receiver = None;
                self.backup_running = false;
                self.error_message =
                    Some("Создание резервной копии завершилось с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn poll_restore(&mut self) {
        let Some(result) = self
            .restore_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok(Ok(())) => {
                self.restore_receiver = None;
                self.restore_running = false;
                self.set_success(
                    "Резервная копия восстановлена. Перезапустите приложение с --data-dir <папка>.",
                );
            }
            Ok(Err(message)) => {
                self.restore_receiver = None;
                self.restore_running = false;
                self.error_message = Some(message);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.restore_receiver = None;
                self.restore_running = false;
                self.error_message =
                    Some("Восстановление завершилось с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn poll_findings_export(&mut self) {
        let Some(result) = self
            .export_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok(Ok(path)) => {
                self.export_receiver = None;
                self.export_running = false;
                self.set_success(format!("Экспорт создан: {}", path.display()));
                self.reload_audit();
            }
            Ok(Err(message)) => {
                self.export_receiver = None;
                self.export_running = false;
                self.error_message = Some(message);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.export_receiver = None;
                self.export_running = false;
                self.error_message = Some("Экспорт завершился с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn start_connectivity_check(&mut self, context: egui::Context) {
        if self.network_check_running {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.network_check_receiver = Some(receiver);
        self.network_check_running = true;
        self.network_check_status = Some("Проверяется TCP-доступ к nvd.nist.gov:443…".to_owned());
        thread::spawn(move || {
            let result =
                check_nvd_connectivity(Duration::from_secs(3)).map_err(|error| match error {
                    msp_audit_core::network::ConnectivityError::Resolve => {
                        "Не удалось разрешить адрес источника фидов.".to_owned()
                    }
                    msp_audit_core::network::ConnectivityError::Unavailable => {
                        "Нет TCP-доступа к nvd.nist.gov:443.".to_owned()
                    }
                });
            let _ = sender.send(result);
            context.request_repaint();
        });
    }

    fn poll_connectivity_check(&mut self) {
        let Some(result) = self
            .network_check_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok(Ok(())) => {
                self.network_check_receiver = None;
                self.network_check_running = false;
                self.network_check_status = Some(
                    "Соединение с NVD доступно; данные приложения не отправлялись.".to_owned(),
                );
            }
            Ok(Err(message)) => {
                self.network_check_receiver = None;
                self.network_check_running = false;
                self.network_check_status = Some(message);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.network_check_receiver = None;
                self.network_check_running = false;
                self.network_check_status =
                    Some("Проверка соединения завершилась с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn draw_onboarding(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("onboarding_header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                draw_astrion_brand(ui, 36.0);
                ui.separator();
                ui.heading("Первый запуск");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(format!("Шаг {} из 5", self.onboarding_step + 1));
                });
            });
        });

        let mut next_clicked = false;
        let mut back_clicked = false;
        let mut check_network_clicked = false;
        let mut finish_client_clicked = false;
        let mut finish_existing_clicked = false;

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(24.0);
            match self.onboarding_step {
                0 => {
                    ui.heading("Добро пожаловать");
                    ui.label("Astrion — локальный инструмент учёта и проверки инфраструктуры.");
                    ui.add_space(12.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.label(egui::RichText::new("Правила безопасного использования").strong());
                        ui.label(
                            "Проверяйте только ресурсы, на которые у вас есть разрешение. \
                             Приложение не выполняет эксплуатацию уязвимостей, подбор паролей, \
                             SYN-сканирование или поиск по всему интернету.",
                        );
                        ui.label(
                            "Сведения остаются локально. Сетевые обращения выполняются только \
                             при явном действии пользователя к источникам фидов или обновлений.",
                        );
                    });
                    ui.add_space(12.0);
                    ui.checkbox(
                        &mut self.disclaimer_acknowledged,
                        "Я прочитал условия и подтверждаю право на аудит добавляемых целей.",
                    );
                    if ui
                        .add_enabled(
                            self.disclaimer_acknowledged,
                            egui::Button::new("Принять и продолжить"),
                        )
                        .clicked()
                    {
                        next_clicked = true;
                    }
                }
                1 => {
                    ui.heading("Папка данных");
                    ui.label("Текущая папка данных:");
                    ui.monospace(self.data_directory_label.as_str());
                    ui.add_space(8.0);
                    ui.label(
                        "Чтобы выбрать другой путь, перезапустите приложение с --data-dir <путь>. \
                         Portable-режим использует папку data рядом с EXE.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Назад").clicked() {
                            back_clicked = true;
                        }
                        if ui.button("Продолжить").clicked() {
                            next_clicked = true;
                        }
                    });
                }
                2 => {
                    ui.heading("Проверка сети");
                    ui.label(
                        "Проверка выполняется только по кнопке и делает TCP-connect к \
                         nvd.nist.gov:443; инвентарь и данные клиента не отправляются.",
                    );
                    if let Some(status) = &self.network_check_status {
                        ui.label(status);
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !self.network_check_running,
                                egui::Button::new("Проверить доступ"),
                            )
                            .clicked()
                        {
                            check_network_clicked = true;
                        }
                        if self.network_check_running {
                            ui.spinner();
                        }
                    });
                    ui.horizontal(|ui| {
                        if ui.button("Назад").clicked() {
                            back_clicked = true;
                        }
                        if ui.button("Продолжить без проверки").clicked() {
                            next_clicked = true;
                        }
                    });
                }
                3 => {
                    ui.heading("Локальные CVE-фиды");
                    ui.label(
                        "В текущем срезе загрузчик фидов ещё не подключён. \
                         Приложение может работать офлайн; отсутствие фидов не означает, \
                         что уязвимостей нет.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Назад").clicked() {
                            back_clicked = true;
                        }
                        if ui.button("Продолжить без фидов").clicked() {
                            next_clicked = true;
                        }
                    });
                }
                _ => {
                    ui.heading("Создайте первого клиента");
                    if !self.clients.is_empty() {
                        ui.label(format!(
                            "В базе уже есть {} клиент(ов); можно продолжить без создания нового.",
                            self.clients.len()
                        ));
                        if ui.button("Завершить с существующими клиентами").clicked()
                        {
                            finish_existing_clicked = true;
                        }
                    }
                    ui.separator();
                    ui.label("Название *");
                    ui.text_edit_singleline(&mut self.client_form.name);
                    ui.label("Контактное лицо");
                    ui.text_edit_singleline(&mut self.client_form.contact);
                    ui.label("Email");
                    ui.text_edit_singleline(&mut self.client_form.email);
                    ui.label("Телефон");
                    ui.text_edit_singleline(&mut self.client_form.phone);
                    ui.horizontal(|ui| {
                        if ui.button("Назад").clicked() {
                            back_clicked = true;
                        }
                        if ui.button("Создать клиента и завершить").clicked()
                        {
                            finish_client_clicked = true;
                        }
                    });
                }
            }
        });

        if back_clicked && self.onboarding_step > 0 {
            self.onboarding_step -= 1;
        }
        if next_clicked {
            if self.onboarding_step == 0 {
                match self.database.set_global_setting(
                    "disclaimer_accepted",
                    &serde_json::json!(true),
                    ACTOR,
                ) {
                    Ok(()) => {
                        self.set_success("Условия использования приняты.");
                        self.onboarding_step = 1;
                    }
                    Err(error) => self.set_error(&error),
                }
            } else {
                self.onboarding_step = (self.onboarding_step + 1).min(4);
            }
        }
        if check_network_clicked {
            self.start_connectivity_check(ctx.clone());
        }
        if finish_existing_clicked {
            self.complete_onboarding();
        }
        if finish_client_clicked {
            self.create_onboarding_client();
        }
    }

    fn complete_onboarding(&mut self) {
        match self.database.set_global_setting(
            "onboarding_completed",
            &serde_json::json!(true),
            ACTOR,
        ) {
            Ok(()) => {
                self.onboarding_required = false;
                self.onboarding_step = 5;
                self.screen = Screen::Dashboard;
                self.reload_all();
                self.set_success("Первичная настройка завершена.");
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn create_onboarding_client(&mut self) {
        let draft = self.client_form.to_draft();
        match self.database.create_client(&draft, ACTOR) {
            Ok(client) => {
                self.selected_client_id = Some(client.id);
                self.selected_project_id = None;
                self.reload_all();
                self.complete_onboarding();
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn save_scope(&mut self) {
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.as_deref(),
            self.selected_project_id.as_deref(),
        ) else {
            self.error_message = Some("Сначала выберите клиента и проект.".to_owned());
            return;
        };
        let draft = self.scope_form.to_draft();
        match self
            .database
            .create_scope(client_id, project_id, &draft, ACTOR)
        {
            Ok(scope) => {
                self.selected_scope_id = Some(scope.id);
                self.show_scope_dialog = false;
                self.set_success("Цель добавлена в инвентарь.");
                self.reload_scopes();
                self.reload_audit();
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn open_new_asset(&mut self) {
        self.editing_asset_id = None;
        self.asset_form = AssetForm::default();
        self.show_asset_dialog = true;
    }

    fn open_edit_asset(&mut self) {
        if let Some(asset) = self.selected_asset().cloned() {
            self.editing_asset_id = Some(asset.id.clone());
            self.asset_form = AssetForm::from(&asset);
            self.show_asset_dialog = true;
        }
    }

    fn save_asset(&mut self) {
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            self.error_message = Some("Сначала выберите клиента и проект.".to_owned());
            return;
        };
        let draft = match self.asset_form.to_draft() {
            Ok(draft) => draft,
            Err(message) => {
                self.error_message = Some(message);
                return;
            }
        };
        let result = match self.editing_asset_id.as_deref() {
            Some(asset_id) => self
                .database
                .update_asset(&client_id, asset_id, &draft, ACTOR),
            None => self
                .database
                .create_asset(&client_id, &project_id, &draft, ACTOR),
        };
        match result {
            Ok(asset) => {
                self.selected_asset_id = Some(asset.id.clone());
                self.show_asset_dialog = false;
                self.set_success("Актив сохранён.");
                self.reload_assets();
                self.reload_audit();
            }
            Err(error) => self.set_error(&error),
        }
    }

    fn save_authorization(&mut self) {
        let (Some(client_id), Some(scope_id)) = (
            self.selected_client_id.as_deref(),
            self.authorization_scope_id.as_deref(),
        ) else {
            self.error_message =
                Some("Выберите цель, для которой записывается разрешение.".to_owned());
            return;
        };
        let days = match self.authorization_form.valid_days() {
            Some(days) => days,
            None => {
                self.error_message =
                    Some("Срок действия должен быть целым числом от 1 до 3650 дней.".to_owned());
                return;
            }
        };
        let now = now_unix();
        let draft = AuthorizationDraft {
            reference: self.authorization_form.reference.clone(),
            note: self.authorization_form.note.clone(),
            expires_at: now.saturating_add(i64::from(days).saturating_mul(86_400)),
            acknowledged: self.authorization_form.acknowledged,
        };
        match self
            .database
            .record_authorization(client_id, scope_id, &draft, ACTOR)
        {
            Ok(_) => {

                let token = self.authorization_form.verification_token.trim();
                if !token.is_empty() {
                    if let Err(error) = self
                        .database
                        .set_scope_verification_token(scope_id, token, ACTOR)
                    {
                        self.set_error(&error);
                        return;
                    }
                }
                self.authorization_scope_id = None;
                self.authorization_form = AuthorizationForm::default();
                self.reload_scopes();
                self.reload_audit();
                self.set_success(
                    "Авторизация сохранена (токен Dead Man's Switch записан). \
                     Доступность цели не проверялась.",
                );
            }
            Err(error) => self.set_error(&error),
        }
    }


    fn draw_web_probe(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  WEB",
            "Веб-проверки",
            "Detection-only: SQLi, XSS-отражения, .git/.env/backup, дефолтные креды",
        );
        if !self.web_probe.initialized {
            self.web_probe.url = self
                .selected_scope_id
                .as_deref()
                .and_then(|scope_id| self.scopes.iter().find(|scope| scope.id == scope_id))
                .filter(|scope| scope.kind == TargetKind::Url)
                .map(|scope| scope.value.clone())
                .unwrap_or_default();
            self.web_probe.initialized = true;
        }
        let mut url_value = self.web_probe.url.clone();
        let probe_running = self.web_probe_running;
        let probe_error = self.web_probe.error.clone();
        egui::Frame::new()
            .fill(MONO_PANEL)
            .stroke(egui::Stroke::new(1.0, MONO_BORDER))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("URL-цель (точное совпадение с авторизованным scope)")
                        .font(design::text(12.0))
                        .color(MONO_MUTED),
                );
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut url_value).desired_width(420.0));
                    let label = if probe_running {
                        "Проверка…"
                    } else {
                        "Запустить веб-проверки"
                    };
                    if ui.add_enabled(!probe_running, egui::Button::new(label)).clicked() {
                        let url = url_value.trim().to_owned();
                        let context = ui.ctx().clone();
                        self.start_web_probe(&url, context);
                    }
                });
                ui.add_space(4.0);
                if probe_running {
                    ui.weak("GET/POST-пробы с чтением тела: exposed-файлы, SQLi/XSS-детект, панели входа (до 300 попыток на панель).");
                } else if let Some(error) = probe_error.as_deref() {
                    ui.weak(error);
                }
            });


        self.web_probe.url = url_value;

        ui.add_space(12.0);
        egui::ScrollArea::vertical()
            .id_salt("astrion_web_probe_checks")
            .show(ui, |ui| {
                if self.web_probe.checks.is_empty() {
                    ui.label("Запустите веб-проверки, чтобы увидеть результаты.");
                }
                for check in &self.web_probe.checks {
                    let label = match check.status {
                        WebsiteAuditStatus::Passed => "PASS",
                        WebsiteAuditStatus::Finding => "FINDING",
                        WebsiteAuditStatus::Unavailable => "NO DATA",
                        WebsiteAuditStatus::Observed => "OBSERVED",
                    };
                    ui.separator();
                    ui.label(format!("{} · {}", check.check_id, label));
                    ui.small(&check.explanation);
                }
            });
    }


    fn draw_active_verify(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  ACTIVE",
            "Активная верификация",
            "Read-only PoC: SQLi (SELECT/SLEEP ≤5), RCE (echo/id), LFI (бело-списковые файлы)",
        );
        if !self.active_verify.initialized {
            self.active_verify.url = self
                .selected_scope_id
                .as_deref()
                .and_then(|scope_id| self.scopes.iter().find(|scope| scope.id == scope_id))
                .filter(|scope| scope.kind == TargetKind::Url)
                .map(|scope| scope.value.clone())
                .unwrap_or_default();
            self.active_verify.initialized = true;
        }
        let mut url_value = self.active_verify.url.clone();
        let running = self.active_verify_running;
        let run_error = self.active_verify.error.clone();
        egui::Frame::new()
            .fill(MONO_PANEL)
            .stroke(egui::Stroke::new(1.0, MONO_BORDER))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("URL-цель (точное совпадение с авторизованным scope + токен)")
                        .font(design::text(12.0))
                        .color(MONO_MUTED),
                );
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut url_value).desired_width(420.0));
                    let label = if running { "Проверка…" } else { "Запустить активную верификацию" };
                    if ui.add_enabled(!running, egui::Button::new(label)).clicked() {
                        let url = url_value.trim().to_owned();
                        let context = ui.ctx().clone();
                        self.start_active_verify(&url, context);
                    }
                });
                ui.horizontal(|ui| {
                    let engaged = msp_audit_core::kill_switch::kill_switch_is_engaged();
                    if engaged {
                        if ui.button("Снять KILL SWITCH").clicked() {
                            msp_audit_core::kill_switch::kill_switch_release();
                            self.set_success("Kill Switch снят.");
                        }
                        ui.label(egui::RichText::new("KILL SWITCH ВКЛЮЧЁН — активные действия остановлены").color(MONO_WHITE));
                    } else {
                        if ui.button("KILL SWITCH: остановить всё").clicked() {
                            msp_audit_core::kill_switch::kill_switch_engage();
                            let _ = self.database.legal_log_append(
                                ACTOR,
                                "kill_switch.engage",
                                "operator pressed kill switch",
                                "",
                            );
                            self.set_success("Kill Switch включён: активные действия остановлены.");
                        }
                        ui.weak("Файл-кран: <папка данных>\\kill-switch — мгновенный внешний стоп.");
                    }
                });
                ui.add_space(4.0);
                if running {
                    ui.weak("Последовательные запросы с задержкой; токен сверяется перед каждым запросом; каждый шаг в юридическом логе.");
                } else if let Some(error) = run_error.as_deref() {
                    ui.weak(error);
                }
            });


        self.active_verify.url = url_value;

        ui.add_space(10.0);
        ui.label(
            egui::RichText::new("АВТО-УСТРАНЕНИЕ (официальные API клиента)")
                .font(design::text(11.0))
                .color(MONO_MUTED),
        );
        ui.horizontal(|ui| {
            ui.label("CF API token:");
            ui.add(
                egui::TextEdit::singleline(&mut self.cloudflare_token)
                    .desired_width(180.0)
                    .password(true),
            );
            ui.label("Zone ID:");
            ui.add(egui::TextEdit::singleline(&mut self.cloudflare_zone).desired_width(140.0));
            if ui
                .add_enabled(
                    self.remediation_receiver.is_none(),
                    egui::Button::new("Фикс: Block /admin"),
                )
                .clicked()
            {
                let url = self.active_verify.url.clone();
                let context = ui.ctx().clone();
                self.start_remediation_apply(&url, context);
            }
            if ui
                .add_enabled(
                    self.remediation_ticket.is_some(),
                    egui::Button::new("Откатить"),
                )
                .clicked()
            {
                let context = ui.ctx().clone();
                self.start_remediation_rollback(context);
            }
        });
        if let Some(status) = &self.remediation_status {
            ui.small(status);
        }
        ui.weak("Rollback: если сайт отдаёт 5xx сразу или через 5 минут — правило удаляется автоматически. Каждый шаг в юридическом логе.");

        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("ЮРИДИЧЕСКИЙ ЛОГ (подписанный, неизменяемый)")
                .font(design::text(11.0))
                .color(MONO_MUTED),
        );
        ui.horizontal(|ui| {
            if ui.button("Показать последние 50 записей").clicked() {
                self.refresh_legal_log();
            }
            if let Some(status) = &self.legal_log_status {
                ui.small(status);
            }
        });
        if !self.legal_log_entries.is_empty() {
            egui::ScrollArea::vertical()
                .id_salt("astrion_legal_log")
                .max_height(160.0)
                .show(ui, |ui| {
                    for entry in &self.legal_log_entries {
                        ui.small(format!(
                            "#{} · {} · {} · {} · hash {}…",
                            entry.seq,
                            entry.ts,
                            entry.action,
                            truncate_text(&entry.payload, 70),
                            &entry.entry_hash[..entry.entry_hash.len().min(12)]
                        ));
                    }
                });
        }

        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("ПРОВЕРКИ")
                .font(design::text(11.0))
                .color(MONO_MUTED),
        );
        if let Some(token_status) = &self.active_verify.token_status {
            ui.small(format!("Dead Man's Switch: {token_status}"));
        }
        egui::ScrollArea::vertical()
            .id_salt("astrion_active_checks")
            .show(ui, |ui| {
                if self.active_verify.checks.is_empty() {
                    ui.label("Запустите активную верификацию, чтобы увидеть результаты.");
                }
                for check in &self.active_verify.checks {
                    let label = match check.status {
                        WebsiteAuditStatus::Passed => "PASS",
                        WebsiteAuditStatus::Finding => "FINDING",
                        WebsiteAuditStatus::Unavailable => "NO DATA",
                        WebsiteAuditStatus::Observed => "OBSERVED",
                    };
                    ui.separator();
                    ui.label(format!("{} · {}", check.check_id, label));
                    ui.small(&check.explanation);
                }
            });
    }


    fn draw_full_audit(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  FULL",
            "Полный аудит",
            "URL-аудит → IP-аудит (скан, сервисы, CVE) → веб-проверки → активная верификация",
        );
        if !self.full_audit.initialized {
            self.full_audit.url = self
                .selected_scope_id
                .as_deref()
                .and_then(|scope_id| self.scopes.iter().find(|scope| scope.id == scope_id))
                .filter(|scope| scope.kind == TargetKind::Url)
                .map(|scope| scope.value.clone())
                .unwrap_or_default();
            self.full_audit.initialized = true;
        }
        let mut url_value = self.full_audit.url.clone();
        let running = self.full_audit.running;
        let stage = self.full_audit.stage.clone();
        let error = self.full_audit.error.clone();
        egui::Frame::new()
            .fill(MONO_PANEL)
            .stroke(egui::Stroke::new(1.0, MONO_BORDER))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("URL-цель (точное совпадение с авторизованным scope)")
                        .font(design::text(12.0))
                        .color(MONO_MUTED),
                );
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut url_value).desired_width(430.0));
                    let label = if running {
                        "Аудит…"
                    } else {
                        "Запустить полный аудит"
                    };
                    if ui.add_enabled(!running, egui::Button::new(label)).clicked() {
                        let url = url_value.trim().to_owned();
                        let context = ui.ctx().clone();
                        self.start_full_audit(&url, context);
                    }
                });
                ui.add_space(4.0);
                if running {
                    if let Some(stage) = &stage {
                        ui.weak(format!("Стадия: {stage}"));
                    }
                    if let Some(progress) = &self.full_audit.progress {
                        ui.weak(format!(
                            "Скан портов: {:.2}% · открытых: {} · анализ сервисов: {}/{}",
                            progress.port_percent(),
                            progress
                                .ports_open
                                .load(std::sync::atomic::Ordering::Relaxed),
                            progress
                                .probes_done
                                .load(std::sync::atomic::Ordering::Relaxed),
                            progress
                                .probes_total
                                .load(std::sync::atomic::Ordering::Relaxed),
                        ));
                    }
                } else if let Some(error) = error.as_deref() {
                    ui.weak(error);
                } else {
                    ui.weak("KILL SWITCH и токен Dead Man's Switch проверяются на каждой стадии.");
                }
            });


        self.full_audit.url = url_value;

        if !self.full_audit.notes.is_empty() {
            ui.add_space(8.0);
            for note in &self.full_audit.notes {
                ui.small(note);
            }
        }

        ui.add_space(10.0);
        let sections: [(&str, &Vec<WebsiteAuditCheck>); 4] = [
            ("URL-АУДИТ", &self.full_audit.url_checks),
            ("IP-АУДИТ", &self.full_audit.ip_checks),
            ("ВЕБ-ПРОВЕРКИ", &self.full_audit.web_checks),
            ("АКТИВНАЯ ВЕРИФИКАЦИЯ", &self.full_audit.exploit_checks),
        ];
        for (title, checks) in sections {
            let has_data = !checks.is_empty();
            egui::CollapsingHeader::new(
                egui::RichText::new(format!(
                    "{title}{}",
                    if has_data {
                        format!(" · {}", checks.len())
                    } else {
                        String::new()
                    }
                ))
                .font(design::text(12.0))
                .color(MONO_MUTED),
            )
            .id_salt(format!("astrion_full_{title}"))
            .default_open(has_data)
            .show(ui, |ui| {
                if checks.is_empty() {
                    ui.label("Нет результатов.");
                    return;
                }
                for check in checks {
                    let label = match check.status {
                        WebsiteAuditStatus::Passed => "PASS",
                        WebsiteAuditStatus::Finding => "FINDING",
                        WebsiteAuditStatus::Unavailable => "NO DATA",
                        WebsiteAuditStatus::Observed => "OBSERVED",
                    };
                    ui.label(format!("{} · {}", check.check_id, label));
                    ui.small(&check.explanation);
                    ui.add_space(2.0);
                }
            });
        }


        if !self.full_audit.ip_ports.is_empty() {
            ui.add_space(8.0);
            egui::CollapsingHeader::new(
                egui::RichText::new(format!(
                    "ОТКРЫТЫЕ ПОРТЫ: {}",
                    self.full_audit.ip_ports.len()
                ))
                .font(design::text(12.0))
                .color(MONO_MUTED),
            )
            .id_salt("astrion_full_ports")
            .default_open(true)
            .show(ui, |ui| {
                egui::Grid::new("astrion_full_ports_grid")
                    .striped(true)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        for port in &self.full_audit.ip_ports {
                            ui.strong(port.port.to_string());
                            ui.label(port.service.clone());
                            ui.label(match (&port.product, &port.version) {
                                (Some(product), Some(version)) => format!("{product} {version}"),
                                (Some(product), None) => product.clone(),
                                _ => "—".to_owned(),
                            });
                            ui.label(port.os_hint.clone().unwrap_or_else(|| "—".to_owned()));
                            ui.label(port.banner.clone().unwrap_or_else(|| "—".to_owned()));
                            ui.end_row();
                        }
                    });
            });
        }
        if !self.full_audit.ip_tarpit.is_empty() {
            ui.small(format!(
                "Скрыто портов-ловушек (Tarpit): {} — см. экран «Аудит IP» или лог.",
                self.full_audit.ip_tarpit.len()
            ));
        }
    }


    fn draw_ip_audit(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  NETWORK",
            "Аудит IP",
            "Полный TCP-scan, сервисы, версии, TLS и CVE по адресу",
        );
        let mut ip_value = self.ip_audit.ip.clone();
        let mut tarpit_value = self.ip_tarpit_threshold.to_string();
        let ip_running = self.ip_audit_running;
        let ip_error = self.ip_audit.error.clone();
        let ip_progress = self.ip_audit_progress.clone();
        egui::Frame::new()
            .fill(MONO_PANEL)
            .stroke(egui::Stroke::new(1.0, MONO_BORDER))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("IP-адрес")
                        .font(design::text(12.0))
                        .color(MONO_MUTED),
                );
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut ip_value).desired_width(320.0));
                    ui.label(
                        egui::RichText::new("Порог Tarpit")
                            .font(design::text(11.0))
                            .color(MONO_MUTED),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut tarpit_value)
                            .desired_width(44.0)
                            .font(design::text(12.0)),
                    );
                    let label = if ip_running {
                        "Сканирование…"
                    } else {
                        "Полное сканирование IP"
                    };
                    if ui
                        .add_enabled(!ip_running, egui::Button::new(label))
                        .clicked()
                    {
                        self.ip_tarpit_threshold = tarpit_value
                            .trim()
                            .parse::<u8>()
                            .unwrap_or(msp_audit_core::tarpit::TARPIT_DEFAULT_THRESHOLD);
                        let ip = ip_value.trim().to_owned();
                        let context = ui.ctx().clone();
                        self.start_ip_audit(&ip, context);
                    }
                });
                ui.add_space(4.0);
                if ip_running {
                    if let Some(progress) = &ip_progress {
                        if progress.aborted_early.load(Ordering::Relaxed) {
                            ui.weak(
                                "Ответов нет ни на одном проверочном порту — хост не отвечает \
                                 или фильтрует весь трафик; сканирование остановлено.",
                            );
                        } else {
                            let probes_total = progress.probes_total.load(Ordering::Relaxed);
                            let probes_done = progress.probes_done.load(Ordering::Relaxed);
                            if probes_total > 0 {
                                ui.weak(format!(
                                    "Порты: {:.2}% · открытых: {} · анализ сервисов: {}/{}",
                                    progress.port_percent(),
                                    progress.ports_open.load(Ordering::Relaxed),
                                    probes_done,
                                    probes_total
                                ));
                            } else {
                                ui.weak(format!(
                                    "Сканирование портов: {:.2}%",
                                    progress.port_percent()
                                ));
                            }
                        }
                    } else {
                        ui.weak("Полное сканирование портов 1–65535 может занять около минуты.");
                    }
                } else if let Some(error) = ip_error.as_deref() {
                    ui.weak(error);
                }
            });




        self.ip_audit.ip = ip_value;
        if let Ok(threshold) = tarpit_value.trim().parse::<u8>() {
            self.ip_tarpit_threshold = threshold.clamp(1, 10);
        }

        if !self.ip_audit.ports.is_empty() {
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(format!("Открытые порты: {}", self.ip_audit.ports.len()))
                    .font(design::text(13.0))
                    .color(MONO_WHITE),
            );
            egui::ScrollArea::vertical()
                .id_salt("astrion_ip_ports")
                .max_height(240.0)
                .show(ui, |ui| {
                    egui::Grid::new("astrion_ip_ports_grid")
                        .striped(true)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            for port in &self.ip_audit.ports {
                                ui.strong(port.port.to_string());
                                ui.label(port.service.clone());
                                ui.label(match (&port.product, &port.version) {
                                    (Some(product), Some(version)) => {
                                        format!("{product} {version}")
                                    }
                                    (Some(product), None) => product.clone(),
                                    _ => "—".to_owned(),
                                });
                                ui.label(port.os_hint.clone().unwrap_or_else(|| "—".to_owned()));
                                ui.label(port.banner.clone().unwrap_or_else(|| "—".to_owned()));
                                ui.end_row();
                            }
                        });
                });
        }


        if !self.ip_audit.tarpit_ports.is_empty() {
            ui.add_space(8.0);
            egui::CollapsingHeader::new(
                egui::RichText::new(format!(
                    "СКРЫТЫЕ ПОРТЫ-ЛОВУШКИ (TARPIT): {}",
                    self.ip_audit.tarpit_ports.len()
                ))
                .font(design::text(12.0))
                .color(MONO_MUTED),
            )
            .id_salt("astrion_ip_tarpit")
            .show(ui, |ui| {
                egui::Grid::new("astrion_ip_tarpit_grid")
                    .striped(true)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        for port in &self.ip_audit.tarpit_ports {
                            ui.strong(port.port.to_string());
                            ui.label(format!("Score {}", port.tarpit_score));
                            ui.small(port.tarpit_reasons.join("; "));
                            ui.end_row();
                        }
                    });
            });
        }

        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("ПРОВЕРКИ")
                .font(design::text(11.0))
                .color(MONO_MUTED),
        );
        egui::ScrollArea::vertical()
            .id_salt("astrion_ip_checks")
            .show(ui, |ui| {
                if self.ip_audit.checks.is_empty() {
                    ui.label("Запросите полное сканирование, чтобы увидеть результаты.");
                }
                for check in &self.ip_audit.checks {
                    let label = match check.status {
                        WebsiteAuditStatus::Passed => "PASS",
                        WebsiteAuditStatus::Finding => "FINDING",
                        WebsiteAuditStatus::Unavailable => "NO DATA",
                        WebsiteAuditStatus::Observed => "OBSERVED",
                    };
                    ui.separator();
                    ui.label(format!("{} · {}", check.check_id, label));
                    ui.small(&check.explanation);
                }
            });
    }


    fn status_line(&self) -> design::StatusLine {
        if self.screen == Screen::WebsiteAudit {
            if self.website_audit_running {
                return design::StatusLine {
                    text: "Проверка выполняется…".to_owned(),
                    detail: None,
                    tone: design::StatusTone::Busy,
                };
            }
            if let Some(error) = &self.error_message {
                return design::StatusLine {
                    text: truncate_text(error, 96),
                    detail: None,
                    tone: design::StatusTone::Failure,
                };
            }
            if let Some(result) = &self.website_audit.result {
                return design::StatusLine {
                    text: "Анализ завершён успешно".to_owned(),
                    detail: Some(format!("UTC  {}", format_unix(result.completed_at))),
                    tone: design::StatusTone::Success,
                };
            }
            return design::StatusLine {
                text: "Готово к проверке".to_owned(),
                detail: None,
                tone: design::StatusTone::Idle,
            };
        }
        if self.screen == Screen::FullAudit {
            if self.full_audit.running {
                let detail = self
                    .full_audit
                    .stage
                    .clone()
                    .unwrap_or_else(|| "конвейер выполняется".to_owned());
                return design::StatusLine {
                    text: "Полный аудит выполняется…".to_owned(),
                    detail: Some(detail),
                    tone: design::StatusTone::Busy,
                };
            }
            if let Some(error) = &self.full_audit.error {
                return design::StatusLine {
                    text: truncate_text(error, 96),
                    detail: None,
                    tone: design::StatusTone::Failure,
                };
            }
            if self.full_audit.completed_at.is_some() {
                return design::StatusLine {
                    text: "Полный аудит завершён".to_owned(),
                    detail: Some(format!(
                        "UTC  {}",
                        format_unix(self.full_audit.completed_at.unwrap_or(0))
                    )),
                    tone: design::StatusTone::Success,
                };
            }
            return design::StatusLine {
                text: "Готово к полному аудиту".to_owned(),
                detail: None,
                tone: design::StatusTone::Idle,
            };
        }
        if self.screen == Screen::IpAudit {
            if self.ip_audit_running {
                let percent = self
                    .ip_audit_progress
                    .as_ref()
                    .map(|progress| progress.port_percent());
                return design::StatusLine {
                    text: match percent {
                        Some(percent) => format!("IP-проверка: {percent:.2}%…"),
                        None => "IP-проверка выполняется…".to_owned(),
                    },
                    detail: None,
                    tone: design::StatusTone::Busy,
                };
            }
            if let Some(error) = &self.ip_audit.error {
                return design::StatusLine {
                    text: truncate_text(error, 96),
                    detail: None,
                    tone: design::StatusTone::Failure,
                };
            }
            return design::StatusLine {
                text: "IP-аудит готов".to_owned(),
                detail: None,
                tone: design::StatusTone::Idle,
            };
        }
        if self.screen == Screen::WebProbe {
            if self.web_probe_running {
                return design::StatusLine {
                    text: "Веб-проверки выполняются…".to_owned(),
                    detail: None,
                    tone: design::StatusTone::Busy,
                };
            }
            if let Some(error) = &self.web_probe.error {
                return design::StatusLine {
                    text: truncate_text(error, 96),
                    detail: None,
                    tone: design::StatusTone::Failure,
                };
            }
            if !self.web_probe.checks.is_empty() {
                return design::StatusLine {
                    text: "Веб-проверки завершены".to_owned(),
                    detail: None,
                    tone: design::StatusTone::Success,
                };
            }
            return design::StatusLine {
                text: "Готово к веб-проверкам".to_owned(),
                detail: None,
                tone: design::StatusTone::Idle,
            };
        }
        if self.screen == Screen::ActiveVerify {
            if self.active_verify_running {
                return design::StatusLine {
                    text: "Активная верификация выполняется…".to_owned(),
                    detail: Some("Токен проверяется перед каждым запросом".to_owned()),
                    tone: design::StatusTone::Busy,
                };
            }
            if let Some(error) = &self.active_verify.error {
                return design::StatusLine {
                    text: truncate_text(error, 96),
                    detail: None,
                    tone: design::StatusTone::Failure,
                };
            }
            return design::StatusLine {
                text: "Активная верификация готова".to_owned(),
                detail: None,
                tone: design::StatusTone::Idle,
            };
        }
        if let Some(error) = &self.error_message {
            return design::StatusLine {
                text: truncate_text(error, 96),
                detail: None,
                tone: design::StatusTone::Failure,
            };
        }
        if let Some(message) = &self.success_message {
            return design::StatusLine {
                text: truncate_text(message, 96),
                detail: None,
                tone: design::StatusTone::Success,
            };
        }
        design::StatusLine {
            text: "Astrion · локальная консоль".to_owned(),
            detail: None,
            tone: design::StatusTone::Idle,
        }
    }


    fn draw_shell(&mut self, ctx: &egui::Context) {
        design::title_bar(ctx);
        if let Some(screen) = design::sidebar(ctx, self.screen) {
            if screen != self.screen {
                self.screen = screen;
                self.error_message = None;
                self.success_message = None;
            }
        }
        let status = self.status_line();
        design::status_bar(ctx, &status);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(design::BG))
            .show(ctx, |ui| {
                self.backdrop.paint(ui);
                let full = ui.max_rect();
                let padded = egui::Rect::from_min_max(
                    egui::pos2(full.left() + 44.0, full.top() + 28.0),
                    egui::pos2(full.right() - 36.0, full.bottom() - 2.0),
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(padded), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("astrion_screen")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            match self.screen {
                                Screen::Dashboard => self.draw_dashboard(ui),
                                Screen::Clients => self.draw_clients(ui),
                                Screen::Projects => self.draw_projects(ui),
                                Screen::Assets => self.draw_assets(ui),
                                Screen::Snapshots => self.draw_snapshots(ui),
                                Screen::Findings => self.draw_findings(ui),
                                Screen::WindowsAudit => self.draw_windows_audit(ui),
                                Screen::WebsiteAudit => analysis::draw(self, ui, ctx),
                                Screen::FullAudit => self.draw_full_audit(ui),
                                Screen::IpAudit => self.draw_ip_audit(ui),
                                Screen::WebProbe => self.draw_web_probe(ui),
                                Screen::ActiveVerify => self.draw_active_verify(ui),
                                Screen::Checks => self.draw_checks(ui),
                                Screen::Audit => self.draw_audit(ui),
                                Screen::Settings => self.draw_settings(ui),
                            }
                            ui.add_space(24.0);
                        });
                });
            });

        self.render_client_dialog(ctx);
        self.render_project_dialog(ctx);
        self.render_scope_dialog(ctx);
        self.render_asset_dialog(ctx);
        self.render_authorization_dialog(ctx);
        self.render_delete_dialog(ctx);
        analysis::render_scope_picker(self, ctx);
    }

    fn draw_dashboard(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  OVERVIEW",
            "Обзор",
            "Управляйте клиентами, проектами и разрешёнными целями в одной базе.",
        );

        let active_clients = self
            .clients
            .iter()
            .filter(|client| !client.archived)
            .count();
        let project_count = self
            .projects
            .iter()
            .filter(|project| !project.archived)
            .count();
        let scope_count = self.scopes.len();
        ui.columns(3, |columns| {
            metric_card(&mut columns[0], "Клиенты", active_clients.to_string());
            metric_card(
                &mut columns[1],
                "Проекты выбранного клиента",
                project_count.to_string(),
            );
            metric_card(
                &mut columns[2],
                "Цели выбранного проекта",
                scope_count.to_string(),
            );
        });
        ui.add_space(18.0);
        dashboard::draw(self, ui);
        ui.add_space(18.0);

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(egui::RichText::new("Безопасность по умолчанию").strong());
            ui.add_space(4.0);
            ui.label(
                "Общие сканеры отключены. Website Audit работает только с точным URL-scope \
                 при действующей авторизации; ASN и облачные аккаунты остаются инвентарём.",
            );
            ui.label(
                "Явный Website Audit ограничен DNS/TXT и одним HTTPS HEAD без редиректов. \
                 Проверка TCP-доступа к nvd.nist.gov доступна отдельно в мастере первого запуска.",
            );
        });

        ui.add_space(18.0);
        ui.horizontal(|ui| {
            if ui.button("Добавить клиента").clicked() {
                self.open_new_client();
                self.screen = Screen::Clients;
            }
            if ui.button("Перейти к проектам").clicked() {
                self.screen = Screen::Projects;
            }
        });
    }

    fn draw_clients(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(ui, "ASTRION  /  REGISTRY", "Клиенты", "");
        let mut add_clicked = false;
        let mut edit_clicked = false;
        let mut archive_clicked = false;
        let mut unarchive_clicked = false;
        let mut delete_clicked = false;
        let mut archived_filter_changed = false;

        ui.horizontal(|ui| {
            if ui.button("＋ Новый клиент").clicked() {
                add_clicked = true;
            }
            archived_filter_changed = ui
                .checkbox(&mut self.include_archived, "Показывать архивные")
                .changed();
            ui.add(
                egui::TextEdit::singleline(&mut self.client_search)
                    .hint_text("Поиск клиента")
                    .desired_width(220.0),
            );
        });

        if add_clicked {
            self.open_new_client();
        }
        if archived_filter_changed {
            self.reload_all();
        }

        let needle = self.client_search.trim().to_lowercase();
        let mut clicked_client_id = None;
        draw_mono_card(ui, 10, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("clients_grid")
                    .striped(true)
                    .min_col_width(110.0)
                    .show(ui, |ui| {
                        ui.strong("Название");
                        ui.strong("Контакт");
                        ui.strong("Email");
                        ui.strong("Статус");
                        ui.end_row();
                        for client in &self.clients {
                            if !needle.is_empty()
                                && !client.name.to_lowercase().contains(&needle)
                                && !client
                                    .email
                                    .as_deref()
                                    .unwrap_or_default()
                                    .to_lowercase()
                                    .contains(&needle)
                            {
                                continue;
                            }
                            let selected =
                                self.selected_client_id.as_deref() == Some(client.id.as_str());
                            if ui
                                .selectable_label(selected, client.name.as_str())
                                .clicked()
                            {
                                clicked_client_id = Some(client.id.clone());
                            }
                            ui.label(client.contact.as_deref().unwrap_or("—"));
                            ui.label(client.email.as_deref().unwrap_or("—"));
                            ui.label(if client.archived {
                                "Архив"
                            } else {
                                "Активен"
                            });
                            ui.end_row();
                        }
                    });
            });
        });

        if let Some(id) = clicked_client_id {
            self.selected_client_id = Some(id);
            self.selected_project_id = None;
            self.reload_projects();
        }

        ui.separator();
        if let Some(client) = self.selected_client() {
            ui.horizontal(|ui| {
                ui.heading(client.name.as_str());
                if client.archived {
                    ui.label(egui::RichText::new("АРХИВ").small().color(MONO_MUTED));
                }
            });
            ui.label(format!(
                "Контакт: {} · Email: {} · Телефон: {}",
                client.contact.as_deref().unwrap_or("—"),
                client.email.as_deref().unwrap_or("—"),
                client.phone.as_deref().unwrap_or("—")
            ));
            if !client.notes.as_deref().unwrap_or_default().is_empty() {
                ui.label(format!(
                    "Заметки: {}",
                    client.notes.as_deref().unwrap_or_default()
                ));
            }
            ui.horizontal(|ui| {
                if ui.button("Редактировать").clicked() {
                    edit_clicked = true;
                }
                if client.archived {
                    if ui.button("Разархивировать").clicked() {
                        unarchive_clicked = true;
                    }
                } else if ui.button("Архивировать").clicked() {
                    archive_clicked = true;
                }
                if ui.button("Удалить…").clicked() {
                    delete_clicked = true;
                }
            });
        } else {
            ui.label("Клиентов пока нет. Создайте первого клиента.");
        }

        if edit_clicked {
            self.open_edit_client();
        }
        if archive_clicked {
            self.archive_selected_client();
        }
        if unarchive_clicked {
            self.unarchive_selected_client();
        }
        if delete_clicked {
            self.delete_confirmation.clear();
            self.show_delete_dialog = true;
        }
    }

    fn draw_projects(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(ui, "ASTRION  /  SCOPE", "Проекты и цели", "");
        let mut selected_client = None;
        ui.horizontal(|ui| {
            ui.label("Клиент:");
            egui::ComboBox::from_label("Выберите клиента")
                .selected_text(
                    self.selected_client()
                        .map(|client| client.name.as_str())
                        .unwrap_or("—"),
                )
                .show_ui(ui, |ui| {
                    for client in &self.clients {
                        if ui
                            .selectable_label(
                                self.selected_client_id.as_deref() == Some(client.id.as_str()),
                                client.name.as_str(),
                            )
                            .clicked()
                        {
                            selected_client = Some(client.id.clone());
                        }
                    }
                });
            if ui
                .add_enabled(
                    self.selected_client().is_some(),
                    egui::Button::new("＋ Проект"),
                )
                .clicked()
            {
                self.project_form = ProjectForm::default();
                self.show_project_dialog = true;
            }
        });
        if let Some(id) = selected_client {
            self.selected_client_id = Some(id);
            self.selected_project_id = None;
            self.reload_projects();
        }

        if self.selected_client().is_none() {
            ui.add_space(12.0);
            ui.label("Сначала создайте или выберите клиента.");
            return;
        }

        ui.separator();
        ui.columns(2, |columns| {
            columns[0].heading("Проекты");
            columns[0].add_space(4.0);
            let mut selected_project = None;
            for project in &self.projects {
                let label = if project.archived {
                    format!("{} · архив", project.name)
                } else {
                    project.name.clone()
                };
                if columns[0]
                    .selectable_label(
                        self.selected_project_id.as_deref() == Some(project.id.as_str()),
                        label,
                    )
                    .clicked()
                {
                    selected_project = Some(project.id.clone());
                }
            }
            if let Some(id) = selected_project {
                self.selected_project_id = Some(id);
                self.reload_scopes();
            }
            if self.projects.is_empty() {
                columns[0].label("Проектов пока нет.");
            }

            columns[1].heading("Цели / инвентарь");
            columns[1].add_space(4.0);
            let mut add_target_clicked = false;
            let mut archive_project_clicked = false;
            columns[1].horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.selected_project()
                            .is_some_and(|project| !project.archived),
                        egui::Button::new("＋ Цель"),
                    )
                    .clicked()
                {
                    add_target_clicked = true;
                }
                if self
                    .selected_project()
                    .is_some_and(|project| !project.archived)
                    && ui.button("Архивировать проект").clicked()
                {
                    archive_project_clicked = true;
                }
            });
            if self.selected_project().is_some_and(|project| {
                matches!(project.kind, ProjectKind::Internal | ProjectKind::Mixed)
            }) {
                columns[1].checkbox(
                    &mut self.allow_internal_scope,
                    "Разрешить внутренние/служебные адреса",
                );
            }
            columns[1].separator();
            let scopes = self.scopes.clone();
            for scope in &scopes {
                let inventory_only = !scope.kind.supports_scanning();
                columns[1].horizontal(|ui| {
                    ui.label(format!(
                        "{} · {}",
                        target_kind_label(scope.kind),
                        scope.value
                    ));
                    if inventory_only {
                        ui.label(
                            egui::RichText::new("только инвентарь")
                                .small()
                                .color(MONO_MUTED),
                        );
                    }
                    let is_selected = self.selected_scope_id.as_deref() == Some(scope.id.as_str());
                    if ui.selectable_label(is_selected, "Выбрать").clicked() {
                        self.selected_scope_id = Some(scope.id.clone());
                    }
                });
                if let Some(auth) = self.authorizations.get(&scope.id).cloned() {
                    let status = if auth.is_active_at(now_unix()) {
                        format!("Разрешение действует до {}", format_unix(auth.expires_at))
                    } else {
                        format!("Разрешение истекло / не подтверждено ({})", auth.reference)
                    };
                    columns[1].label(egui::RichText::new(status).small().weak());
                } else {
                    columns[1].label(egui::RichText::new("Разрешение не записано").small().weak());
                }
                columns[1].horizontal(|ui| {
                    if ui.button("Записать разрешение…").clicked() {
                        self.selected_scope_id = Some(scope.id.clone());
                        self.authorization_scope_id = Some(scope.id.clone());
                        self.authorization_form = AuthorizationForm::default();
                    }
                    if ui.button("Проверить допуск").clicked() {
                        self.check_scope_gate(&scope.id);
                    }
                });
                columns[1].add_space(6.0);
            }
            if self.scopes.is_empty() {
                columns[1].label("Целей пока нет.");
            }

            if add_target_clicked {
                self.scope_form = ScopeForm::default();
                self.show_scope_dialog = true;
            }
            if archive_project_clicked {
                self.archive_selected_project();
            }
        });
    }

    fn check_scope_gate(&mut self, scope_id: &str) {
        let (Some(client_id), Some(project_id)) = (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
        ) else {
            return;
        };
        match self.database.validate_scan_scope(
            &client_id,
            &project_id,
            scope_id,
            now_unix(),
            self.allow_internal_scope,
        ) {
            Ok(()) => self.set_success(
                "Локальная проверка допуска пройдена. Для URL используйте ограниченный экран «Анализ URL».",
            ),
            Err(error) => self.set_error(&error),
        }
    }

    fn draw_checks(&self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  CATALOG",
            "Каталог проверок",
            "Каталог проверок Astrion. Наличие проверки в реестре не означает, что сканер уже её выполняет.",
        );
        draw_mono_card(ui, 10, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("checks_grid")
                    .striped(true)
                    .min_col_width(80.0)
                    .show(ui, |ui| {
                        ui.strong("ID");
                        ui.strong("Категория");
                        ui.strong("Проверка");
                        ui.strong("Base");
                        ui.end_row();
                        for check in all_checks() {
                            ui.monospace(check.id);
                            ui.label(match check.category {
                                CheckCategory::External => "Внешняя",
                                CheckCategory::Windows => "Windows",
                            });
                            ui.label(check.title);
                            ui.label(
                                check
                                    .base_severity
                                    .map(|severity| format!("{severity:.1}"))
                                    .unwrap_or_else(|| "CVSS".to_owned()),
                            );
                            ui.end_row();
                            ui.label("");
                            ui.label("");
                            ui.label(egui::RichText::new(check.remediation).small().weak());
                            ui.label("");
                            ui.end_row();
                        }
                    });
            });
        });
    }

    fn draw_findings(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  FINDINGS",
            "Находки",
            "Находки привязаны к выбранному клиенту; ложные срабатывания отмечаются в истории.",
        );
        if self.selected_client().is_none() {
            ui.label("Сначала выберите клиента.");
            return;
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.export_running, egui::Button::new("Экспорт CSV"))
                .clicked()
            {
                self.start_findings_export("csv", ui.ctx().clone());
            }
            if ui
                .add_enabled(!self.export_running, egui::Button::new("Экспорт JSON"))
                .clicked()
            {
                self.start_findings_export("json", ui.ctx().clone());
            }
            if ui
                .add_enabled(!self.export_running, egui::Button::new("Отчёт DOCX"))
                .clicked()
            {
                self.start_findings_export("docx", ui.ctx().clone());
            }
            if ui
                .add_enabled(!self.export_running, egui::Button::new("Отчёт PDF"))
                .clicked()
            {
                self.start_findings_export("pdf", ui.ctx().clone());
            }
            if ui
                .add_enabled(!self.export_running, egui::Button::new("DefectDojo JSON"))
                .clicked()
            {
                self.start_findings_export("dojo.json", ui.ctx().clone());
            }
            if self.export_running {
                ui.spinner();
                ui.label("Экспорт выполняется…");
            }
        });
        ui.add_space(8.0);
        if self.findings.is_empty() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(egui::RichText::new("Находок пока нет").strong());
                ui.label(
                    "Находки появятся после обработки наблюдений проверками. \
                     Сетевые коллекторы в текущем срезе не запускаются.",
                );
            });
            return;
        }

        let mut clicked_finding = None;
        draw_mono_card(ui, 10, |ui| {
            egui::ScrollArea::vertical()
                .max_height(260.0)
                .show(ui, |ui| {
                    egui::Grid::new("findings_grid")
                        .striped(true)
                        .min_col_width(90.0)
                        .show(ui, |ui| {
                            ui.strong("Риск");
                            ui.strong("Статус");
                            ui.strong("Проверка");
                            ui.strong("Находка");
                            ui.strong("Первое обнаружение");
                            ui.end_row();
                            for finding in &self.findings {
                                let selected = self.selected_finding_id.as_deref()
                                    == Some(finding.id.as_str());
                                if ui
                                    .selectable_label(
                                        selected,
                                        format!("{:.1}", finding.risk_score),
                                    )
                                    .clicked()
                                {
                                    clicked_finding = Some(finding.id.clone());
                                }
                                ui.label(finding_status_label(finding.status));
                                ui.monospace(finding.check_id.as_str());
                                ui.label(finding.title.as_str());
                                ui.label(format_unix(finding.first_seen));
                                ui.end_row();
                            }
                        });
                });
        });
        if let Some(id) = clicked_finding {
            self.selected_finding_id = Some(id);
            self.reload_finding_events();
        }

        let selected = self
            .selected_finding_id
            .as_deref()
            .and_then(|id| self.findings.iter().find(|finding| finding.id == id))
            .cloned();
        if let Some(finding) = selected {
            ui.separator();
            ui.heading(finding.title.as_str());
            ui.label(format!(
                "{} · риск {:.1} · уверенность {:.0}% · статус {}",
                finding.check_id,
                finding.risk_score,
                finding.confidence * 100.0,
                finding_status_label(finding.status)
            ));
            ui.label(finding.description.as_str());
            ui.label(format!("Рекомендация: {}", finding.remediation));
            if !finding.cve_ids.is_empty() {
                ui.label(format!("CVE: {}", finding.cve_ids.join(", ")));
            }
            ui.collapsing("Доказательства", |ui| {
                ui.monospace(finding.evidence.to_string());
            });
            ui.collapsing("История", |ui| {
                for event in &self.finding_events {
                    ui.label(format!(
                        "{} · {} · {}",
                        format_unix(event.created_at),
                        finding_event_label(&event.event_type),
                        event.actor
                    ));
                    if !event.comment.is_empty() {
                        ui.label(egui::RichText::new(&event.comment).small().weak());
                    }
                }
            });
            ui.horizontal(|ui| {
                if finding.status.can_transition_to(FindingStatus::InProgress)
                    && ui.button("В работе").clicked()
                {
                    self.transition_selected_finding(FindingStatus::InProgress);
                }
                if finding
                    .status
                    .can_transition_to(FindingStatus::RiskAccepted)
                    && ui.button("Принять риск").clicked()
                {
                    self.transition_selected_finding(FindingStatus::RiskAccepted);
                }
                if finding
                    .status
                    .can_transition_to(FindingStatus::FalsePositive)
                    && ui.button("Ложное срабатывание").clicked()
                {
                    self.transition_selected_finding(FindingStatus::FalsePositive);
                }
                if finding.status.can_transition_to(FindingStatus::Open)
                    && ui.button("Переоткрыть").clicked()
                {
                    self.transition_selected_finding(FindingStatus::Open);
                }
                if finding.status.can_transition_to(FindingStatus::Fixed)
                    && ui.button("Отметить устранённой").clicked()
                {
                    self.transition_selected_finding(FindingStatus::Fixed);
                }
            });
        }
    }

    fn draw_assets(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(ui, "ASTRION  /  INVENTORY", "Активы", "");
        if self.selected_client().is_none() || self.selected_project().is_none() {
            ui.label("Сначала выберите клиента и проект.");
            return;
        }
        let mut add_clicked = false;
        let mut edit_clicked = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.selected_project()
                        .is_some_and(|project| !project.archived),
                    egui::Button::new("＋ Новый актив"),
                )
                .clicked()
            {
                add_clicked = true;
            }
            if ui
                .add_enabled(
                    self.selected_asset().is_some(),
                    egui::Button::new("Редактировать"),
                )
                .clicked()
            {
                edit_clicked = true;
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.asset_search)
                    .hint_text("Поиск по имени, адресу, тегу")
                    .desired_width(240.0),
            );
        });
        if add_clicked {
            self.open_new_asset();
        }
        if edit_clicked {
            self.open_edit_asset();
        }

        let needle = self.asset_search.trim().to_lowercase();
        let mut selected_asset_id = None;
        draw_mono_card(ui, 10, |ui| {
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    egui::Grid::new("assets_grid")
                        .striped(true)
                        .min_col_width(70.0)
                        .show(ui, |ui| {
                            ui.strong("Критичность");
                            ui.strong("Тип");
                            ui.strong("Актив");
                            ui.strong("Экспозиция");
                            ui.strong("Теги");
                            ui.end_row();
                            for asset in &self.assets {
                                let searchable = format!(
                                    "{} {} {}",
                                    asset.display_name,
                                    asset.value,
                                    asset.tags.join(" ")
                                )
                                .to_lowercase();
                                if !needle.is_empty() && !searchable.contains(&needle) {
                                    continue;
                                }
                                let selected =
                                    self.selected_asset_id.as_deref() == Some(asset.id.as_str());
                                if ui
                                    .selectable_label(selected, asset.criticality.to_string())
                                    .clicked()
                                {
                                    selected_asset_id = Some(asset.id.clone());
                                }
                                ui.label(asset_kind_label(asset.kind));
                                ui.label(asset.display_name.as_str());
                                ui.label(exposure_label(asset.exposure));
                                ui.label(if asset.tags.is_empty() {
                                    "—".to_owned()
                                } else {
                                    asset.tags.join(", ")
                                });
                                ui.end_row();
                            }
                        });
                });
        });
        if let Some(id) = selected_asset_id {
            self.selected_asset_id = Some(id);
        }

        if let Some(asset) = self.selected_asset().cloned() {
            ui.separator();
            ui.heading(asset.display_name.as_str());
            ui.label(format!("Значение: {}", asset.value));
            ui.label(format!(
                "Владелец: {} · Критичность: {} · Экспозиция: {}",
                asset.owner.as_deref().unwrap_or("—"),
                asset.criticality,
                exposure_label(asset.exposure)
            ));
            ui.label(format!(
                "Первое наблюдение: {} · Последнее наблюдение: {}",
                format_unix(asset.first_seen),
                format_unix(asset.last_seen)
            ));
        } else if self.assets.is_empty() {
            ui.label("Активов пока нет. Добавьте актив вручную или дождитесь discovery.");
        }
    }

    fn draw_snapshots(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  HISTORY",
            "Снимки и diff",
            "Снимки доступны после полного успешного скана. Сравнение ограничено выбранным клиентом и проектом.",
        );
        if self.selected_client().is_none() || self.selected_project().is_none() {
            ui.label("Сначала выберите клиента и проект.");
            return;
        }
        if self.snapshots.is_empty() {
            ui.add_space(8.0);
            ui.label("Снимков пока нет. Сетевые сканы в текущем срезе не запускаются.");
            return;
        }

        let mut selected_before = None;
        let mut selected_after = None;
        ui.horizontal(|ui| {
            egui::ComboBox::from_label("Базовый снимок")
                .selected_text(snapshot_label(
                    self.snapshot_before_id.as_deref(),
                    &self.snapshots,
                ))
                .show_ui(ui, |ui| {
                    for snapshot in &self.snapshots {
                        if ui
                            .selectable_label(
                                self.snapshot_before_id.as_deref() == Some(snapshot.id.as_str()),
                                format_unix(snapshot.created_at),
                            )
                            .clicked()
                        {
                            selected_before = Some(snapshot.id.clone());
                        }
                    }
                });
            egui::ComboBox::from_label("Сравнить с")
                .selected_text(snapshot_label(
                    self.snapshot_after_id.as_deref(),
                    &self.snapshots,
                ))
                .show_ui(ui, |ui| {
                    for snapshot in &self.snapshots {
                        if ui
                            .selectable_label(
                                self.snapshot_after_id.as_deref() == Some(snapshot.id.as_str()),
                                format_unix(snapshot.created_at),
                            )
                            .clicked()
                        {
                            selected_after = Some(snapshot.id.clone());
                        }
                    }
                });
        });
        let mut changed = false;
        if let Some(id) = selected_before {
            self.snapshot_before_id = Some(id);
            changed = true;
        }
        if let Some(id) = selected_after {
            self.snapshot_after_id = Some(id);
            changed = true;
        }
        if changed {
            self.load_snapshot_diff();
        }

        if self.snapshot_before_id.is_none()
            || self.snapshot_after_id.is_none()
            || self.snapshot_before_id == self.snapshot_after_id
        {
            ui.label("Выберите два разных снимка.");
            return;
        }
        if self.snapshot_diff.is_empty() {
            ui.label("В выбранных снимках нет элементов для сравнения.");
            return;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("snapshot_diff_grid")
                .striped(true)
                .min_col_width(100.0)
                .show(ui, |ui| {
                    ui.strong("Изменение");
                    ui.strong("Тип");
                    ui.strong("Объект");
                    ui.end_row();
                    for (index, entry) in self.snapshot_diff.iter().enumerate() {
                        ui.label(snapshot_change_label(entry.change));
                        ui.label(snapshot_object_type_label(entry.object_type));
                        ui.monospace(entry.object_key.as_str());
                        ui.end_row();
                        ui.collapsing(format!("Подробности {}", index + 1), |ui| {
                            if let Some(before) = &entry.before {
                                ui.label("До:");
                                ui.monospace(before.to_string());
                            }
                            if let Some(after) = &entry.after {
                                ui.label("После:");
                                ui.monospace(after.to_string());
                            }
                        });
                        ui.end_row();
                    }
                });
        });
    }

    fn draw_windows_audit(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  LOCAL HOST",
            "Аудит Windows",
            "Проверяются только настройки текущего компьютера; данные не отправляются в сеть.",
        );
        let current_host = std::env::var("COMPUTERNAME").ok();
        let matching_scope = current_host.as_deref().and_then(|host| {
            self.scopes.iter().find(|scope| {
                scope.kind == TargetKind::WindowsHost && scope.value.eq_ignore_ascii_case(host)
            })
        });
        let gate_result = match (
            self.selected_client_id.clone(),
            self.selected_project_id.clone(),
            current_host.as_deref(),
            matching_scope,
        ) {
            (Some(client_id), Some(project_id), Some(host), Some(scope)) => self
                .database
                .validate_local_audit_scope(&client_id, &project_id, &scope.id, host, now_unix()),
            _ => Err(CoreError::Authorization(
                "выберите проект с текущим Windows-хостом и запишите действующую авторизацию"
                    .to_owned(),
            )),
        };
        if let Some(host) = current_host.as_deref() {
            ui.label(format!("Текущий компьютер: {host}"));
        } else {
            ui.label("Не удалось определить имя текущего Windows-компьютера.");
        }
        match &gate_result {
            Ok(()) => {
                ui.colored_label(MONO_WHITE, "Авторизация и локальная цель проверены.");
            }
            Err(error) => {
                ui.label(format!("Запуск заблокирован: {error}"));
            }
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !self.windows_audit_running && gate_result.is_ok(),
                    egui::Button::new("Запустить локальную проверку"),
                )
                .clicked()
            {
                self.start_windows_audit(ui.ctx().clone());
            }
            if self.windows_audit_running {
                ui.spinner();
                ui.label("Проверка выполняется…");
            }
        });
        if self.windows_results.is_empty() {
            ui.add_space(8.0);
            ui.label("Проверка ещё не запускалась.");
            return;
        }
        ui.add_space(8.0);
        draw_mono_card(ui, 10, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("windows_audit_grid")
                    .striped(true)
                    .min_col_width(130.0)
                    .show(ui, |ui| {
                        ui.strong("ID");
                        ui.strong("Результат");
                        ui.strong("Пояснение");
                        ui.end_row();
                        for result in &self.windows_results {
                            ui.monospace(result.check_id.as_str());
                            let (label, color) = match result.status {
                                LocalCheckStatus::Passed => ("В НОРМЕ", MONO_WHITE),
                                LocalCheckStatus::Finding => ("FINDING", MONO_WHITE),
                                LocalCheckStatus::Unavailable => ("НЕДОСТУПНО", MONO_MUTED),
                            };
                            ui.colored_label(color, label);
                            ui.label(result.explanation.as_str());
                            ui.end_row();
                        }
                    });
            });
        });
        ui.add_space(8.0);
        ui.collapsing(
            format!("Установленное ПО ({})", self.windows_software.len()),
            |ui| {
                if self.windows_software.is_empty() {
                    ui.label("Список ПО недоступен на этой платформе или пуст.");
                    return;
                }
                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        egui::Grid::new("installed_software_grid")
                            .striped(true)
                            .show(ui, |ui| {
                                ui.strong("Название");
                                ui.strong("Версия");
                                ui.strong("Издатель");
                                ui.strong("Представление");
                                ui.end_row();
                                for software in &self.windows_software {
                                    ui.label(software.name.as_str());
                                    ui.label(software.version.as_deref().unwrap_or("—"));
                                    ui.label(software.publisher.as_deref().unwrap_or("—"));
                                    ui.label(software.registry_view.as_str());
                                    ui.end_row();
                                }
                            });
                    });
            },
        );
    }

    fn draw_audit(&self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  AUDIT LOG",
            "Журнал действий",
            "Журнал доступен только для просмотра; события нельзя редактировать из UI.",
        );
        draw_mono_card(ui, 10, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("audit_grid")
                    .striped(true)
                    .min_col_width(90.0)
                    .show(ui, |ui| {
                        ui.strong("Время UTC");
                        ui.strong("Клиент");
                        ui.strong("Действие");
                        ui.strong("Сущность");
                        ui.strong("Оператор");
                        ui.end_row();
                        for entry in &self.audit_entries {
                            ui.label(format_unix(entry.created_at));
                            ui.label(entry.client_name_snapshot.as_deref().unwrap_or("—"));
                            ui.monospace(entry.action.as_str());
                            ui.label(format!("{} · {}", entry.entity_type, entry.entity_id));
                            ui.label(entry.actor.as_str());
                            ui.end_row();
                            if entry.details_json != "{}" {
                                ui.label("");
                                ui.label("");
                                ui.label(
                                    egui::RichText::new(entry.details_json.as_str())
                                        .small()
                                        .weak(),
                                );
                                ui.label("");
                                ui.label("");
                                ui.end_row();
                            }
                        }
                    });
            });
        });
    }

    fn draw_settings(&mut self, ui: &mut egui::Ui) {
        draw_screen_header(
            ui,
            "ASTRION  /  SYSTEM",
            "Настройки",
            "SQLCipher включён; ключ БД защищается DPAPI текущего Windows-пользователя.",
        );
        ui.label("Телеметрия отключена. Сетевые обновления в этом срезе не выполняются.");
        ui.add_space(12.0);
        ui.label("Путь данных выбирается параметром --portable либо через %LOCALAPPDATA%.");
        ui.add_space(8.0);
        ui.label(
            "ZIP-резервная копия включает зашифрованную БД и DPAPI-ключ текущего пользователя.",
        );
        ui.add_enabled_ui(!self.backup_running && !self.restore_running, |ui| {
            ui.text_edit_singleline(&mut self.backup_output_path);
            if ui.button("Создать резервную копию").clicked() {
                self.start_backup(ui.ctx().clone());
            }
        });
        if self.backup_running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Создание резервной копии…");
            });
        }
        ui.separator();
        ui.label("Восстановление создаёт новую папку и не заменяет текущую базу.");
        ui.add_enabled_ui(!self.backup_running && !self.restore_running, |ui| {
            ui.label("ZIP-файл");
            ui.text_edit_singleline(&mut self.restore_archive_path);
            ui.label("Новая папка назначения");
            ui.text_edit_singleline(&mut self.restore_destination_path);
            if ui.button("Восстановить в новую папку").clicked() {
                self.start_restore(ui.ctx().clone());
            }
        });
        if self.restore_running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Проверка и восстановление архива…");
            });
        }
        ui.label(
            egui::RichText::new(
                "Для запуска восстановленной базы используйте: msp-audit.exe --data-dir <папка>",
            )
            .small()
            .weak(),
        );
        ui.separator();
        ui.label(egui::RichText::new("CVE-фиды онлайн").strong());
        ui.label(
            "Обновление скачивает NVD (инкрементально по lastModified) и CISA KEV \
             напрямую с официальных источников и импортирует их в локальный кэш. \
             EPSS остаётся ручным импортом из файла. Без NVD API-ключа действует \
             лимит 5 запросов за 30 секунд (обновление может занять несколько минут).",
        );
        ui.add_enabled_ui(!self.feeds_update_running, |ui| {
            ui.horizontal(|ui| {
                ui.label("NVD API-ключ (необязательно):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.nvd_api_key)
                        .desired_width(260.0)
                        .password(true),
                );
            });
            if ui.button("Обновить фиды онлайн").clicked() {
                self.start_feeds_update(ui.ctx().clone());
            }
        });
        if self.feeds_update_running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Обновление фидов…");
            });
        } else if let Some(status) = &self.feeds_update_status {
            ui.small(status);
        }
    }


    fn start_feeds_update(&mut self, context: egui::Context) {
        if self.feeds_update_running {
            return;
        }
        let database = Arc::clone(&self.database);
        let api_key = self.nvd_api_key.trim().to_owned();
        let (sender, receiver) = mpsc::channel();
        self.feeds_update_receiver = Some(receiver);
        self.feeds_update_running = true;
        self.feeds_update_status = None;
        thread::spawn(move || {
            let summaries =
                msp_audit_core::feed_update::update_feeds_online(&database, Some(&api_key), ACTOR);
            let message = summaries
                .iter()
                .map(|summary| summary.message.clone())
                .collect::<Vec<_>>()
                .join(" · ");
            let _ = sender.send(message);
            context.request_repaint();
        });
    }

    fn poll_feeds_update(&mut self) {
        let Some(result) = self
            .feeds_update_receiver
            .as_ref()
            .map(|receiver| receiver.try_recv())
        else {
            return;
        };
        match result {
            Ok(message) => {
                self.feeds_update_receiver = None;
                self.feeds_update_running = false;
                self.feeds_update_status = Some(message.clone());
                self.set_success(truncate_text(&message, 140));
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.feeds_update_receiver = None;
                self.feeds_update_running = false;
                self.feeds_update_status =
                    Some("Обновление фидов завершилось с внутренней ошибкой.".to_owned());
            }
        }
    }

    fn render_client_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_client_dialog {
            return;
        }
        let mut open = self.show_client_dialog;
        let mut save_requested = false;
        let title = if self.editing_client_id.is_some() {
            "Редактирование клиента"
        } else {
            "Новый клиент"
        };
        {
            let form = &mut self.client_form;
            egui::Window::new(title)
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label("Название *");
                    ui.text_edit_singleline(&mut form.name);
                    ui.label("Контактное лицо");
                    ui.text_edit_singleline(&mut form.contact);
                    ui.label("Email");
                    ui.text_edit_singleline(&mut form.email);
                    ui.label("Телефон");
                    ui.text_edit_singleline(&mut form.phone);
                    ui.label("Цвет отчётов (#RRGGBB)");
                    ui.text_edit_singleline(&mut form.color);
                    ui.label("Заметки");
                    ui.add(
                        egui::TextEdit::multiline(&mut form.notes)
                            .desired_rows(3)
                            .desired_width(360.0),
                    );
                    ui.add_space(8.0);
                    if ui.button("Сохранить").clicked() {
                        save_requested = true;
                    }
                });
        }
        self.show_client_dialog = open;
        if save_requested {
            self.save_client();
        }
    }

    fn render_project_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_project_dialog {
            return;
        }
        let mut open = self.show_project_dialog;
        let mut save_requested = false;
        {
            let form = &mut self.project_form;
            egui::Window::new("Новый проект")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label("Название проекта *");
                    ui.text_edit_singleline(&mut form.name);
                    egui::ComboBox::from_label("Тип проекта")
                        .selected_text(project_kind_label(form.kind))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut form.kind,
                                ProjectKind::External,
                                project_kind_label(ProjectKind::External),
                            );
                            ui.selectable_value(
                                &mut form.kind,
                                ProjectKind::Internal,
                                project_kind_label(ProjectKind::Internal),
                            );
                            ui.selectable_value(
                                &mut form.kind,
                                ProjectKind::Cloud,
                                project_kind_label(ProjectKind::Cloud),
                            );
                            ui.selectable_value(
                                &mut form.kind,
                                ProjectKind::Mixed,
                                project_kind_label(ProjectKind::Mixed),
                            );
                        });
                    ui.add_space(8.0);
                    if ui.button("Создать проект").clicked() {
                        save_requested = true;
                    }
                });
        }
        self.show_project_dialog = open;
        if save_requested {
            self.save_project();
        }
    }

    fn render_scope_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_scope_dialog {
            return;
        }
        let mut open = self.show_scope_dialog;
        let mut save_requested = false;
        {
            let form = &mut self.scope_form;
            egui::Window::new("Добавить цель")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    egui::ComboBox::from_label("Тип цели")
                        .selected_text(target_kind_label(form.kind))
                        .show_ui(ui, |ui| {
                            for kind in [
                                TargetKind::Domain,
                                TargetKind::Ip,
                                TargetKind::Cidr,
                                TargetKind::Url,
                                TargetKind::WindowsHost,
                                TargetKind::Asn,
                                TargetKind::CloudAccount,
                            ] {
                                ui.selectable_value(&mut form.kind, kind, target_kind_label(kind));
                            }
                        });
                    ui.label("Значение *");
                    ui.text_edit_singleline(&mut form.value);
                    ui.label("Отображаемое имя (необязательно)");
                    ui.text_edit_singleline(&mut form.display_name);
                    if !form.kind.supports_scanning() {
                        ui.colored_label(
                            MONO_MUTED,
                            "Этот тип сохранится только в инвентаре; сканирование отключено.",
                        );
                    }
                    ui.add_space(8.0);
                    if ui.button("Добавить цель").clicked() {
                        save_requested = true;
                    }
                });
        }
        self.show_scope_dialog = open;
        if save_requested {
            self.save_scope();
        }
    }

    fn render_asset_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_asset_dialog {
            return;
        }
        let mut open = self.show_asset_dialog;
        let mut save_requested = false;
        let title = if self.editing_asset_id.is_some() {
            "Редактирование актива"
        } else {
            "Новый актив"
        };
        {
            let form = &mut self.asset_form;
            egui::Window::new(title)
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    egui::ComboBox::from_label("Тип актива")
                        .selected_text(asset_kind_label(form.kind))
                        .show_ui(ui, |ui| {
                            for kind in [
                                AssetKind::Domain,
                                AssetKind::Ip,
                                AssetKind::Url,
                                AssetKind::WindowsHost,
                                AssetKind::CloudResource,
                            ] {
                                ui.selectable_value(&mut form.kind, kind, asset_kind_label(kind));
                            }
                        });
                    ui.label("Адрес / значение *");
                    ui.text_edit_singleline(&mut form.value);
                    ui.label("Отображаемое имя");
                    ui.text_edit_singleline(&mut form.display_name);
                    ui.horizontal(|ui| {
                        ui.label("Критичность (1–5)");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.criticality).desired_width(50.0),
                        );
                    });
                    ui.label("Владелец");
                    ui.text_edit_singleline(&mut form.owner);
                    ui.label("Теги через запятую");
                    ui.text_edit_singleline(&mut form.tags);
                    egui::ComboBox::from_label("Экспозиция")
                        .selected_text(exposure_label(form.exposure))
                        .show_ui(ui, |ui| {
                            for exposure in [
                                Exposure::Internet,
                                Exposure::Dmz,
                                Exposure::Internal,
                                Exposure::Local,
                            ] {
                                ui.selectable_value(
                                    &mut form.exposure,
                                    exposure,
                                    exposure_label(exposure),
                                );
                            }
                        });
                    if form.kind == AssetKind::CloudResource {
                        ui.colored_label(
                            MONO_MUTED,
                            "Облачный ресурс учитывается только в инвентаре.",
                        );
                    }
                    ui.add_space(8.0);
                    if ui.button("Сохранить актив").clicked() {
                        save_requested = true;
                    }
                });
        }
        self.show_asset_dialog = open;
        if save_requested {
            self.save_asset();
        }
    }

    fn render_authorization_dialog(&mut self, ctx: &egui::Context) {
        if self.authorization_scope_id.is_none() {
            return;
        }
        let mut open = true;
        let mut save_requested = false;
        let mut cancel_requested = false;
        {
            let form = &mut self.authorization_form;
            egui::Window::new("Запись авторизации")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label("Ссылка или номер заявки *");
                    ui.text_edit_singleline(&mut form.reference);
                    ui.label("Заметка");
                    ui.text_edit_singleline(&mut form.note);
                    ui.label("Срок действия (дней)");
                    ui.text_edit_singleline(&mut form.duration_days);
                    ui.label("Токен Dead Man's Switch (/.well-known/security-audit.txt)");
                    ui.text_edit_singleline(&mut form.verification_token);
                    ui.checkbox(
                        &mut form.acknowledged,
                        "Подтверждаю, что имею разрешение владельца на аудит этой цели",
                    );
                    ui.label(
                        egui::RichText::new(
                            "Приложение фиксирует подтверждение и срок, но не проверяет подлинность документа. \
                             Токен сверяется перед каждым активным действием.",
                        )
                        .small()
                        .weak(),
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Сохранить авторизацию").clicked() {
                            save_requested = true;
                        }
                        if ui.button("Отмена").clicked() {
                            cancel_requested = true;
                        }
                    });
                });
        }
        if !open || cancel_requested {
            self.authorization_scope_id = None;
            self.authorization_form = AuthorizationForm::default();
        } else if save_requested {
            self.save_authorization();
        }
    }

    fn render_delete_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_delete_dialog {
            return;
        }
        let Some(client_name) = self.selected_client().map(|client| client.name.clone()) else {
            self.show_delete_dialog = false;
            return;
        };
        let mut open = self.show_delete_dialog;
        let mut delete_requested = false;
        egui::Window::new("Удаление клиента")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!(
                    "Будут удалены клиент «{client_name}» и его связанные данные. \
                     Событие удаления останется в журнале аудита."
                ));
                ui.label("Введите точное название клиента для подтверждения:");
                ui.text_edit_singleline(&mut self.delete_confirmation);
                if ui.button("Удалить клиента").clicked() {
                    delete_requested = true;
                }
            });
        self.show_delete_dialog = open;
        if delete_requested {
            self.delete_selected_client();
        }
    }
}

impl eframe::App for AuditUi {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_windows_audit();
        self.poll_website_audit();
        self.poll_ip_audit();
        self.poll_web_probe();
        self.poll_active_verify();
        self.poll_full_audit();
        self.poll_remediation();
        self.poll_backup();
        self.poll_restore();
        self.poll_findings_export();
        self.poll_feeds_update();
        self.poll_connectivity_check();


        if self.ip_audit_running {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        design::resize_edges(ctx);
        if self.onboarding_required {
            self.draw_onboarding(ctx);
        } else {
            self.draw_shell(ctx);
        }
    }
}

#[derive(Debug, Default)]
struct ClientForm {
    name: String,
    contact: String,
    email: String,
    phone: String,
    notes: String,
    color: String,
}

impl ClientForm {
    fn from(client: &Client) -> Self {
        Self {
            name: client.name.clone(),
            contact: client.contact.clone().unwrap_or_default(),
            email: client.email.clone().unwrap_or_default(),
            phone: client.phone.clone().unwrap_or_default(),
            notes: client.notes.clone().unwrap_or_default(),
            color: client.color.clone(),
        }
    }

    fn to_draft(&self) -> ClientDraft {
        ClientDraft {
            name: self.name.clone(),
            contact: self.contact.clone(),
            email: self.email.clone(),
            phone: self.phone.clone(),
            notes: self.notes.clone(),
            color: self.color.clone(),
        }
    }
}

#[derive(Debug)]
struct ProjectForm {
    name: String,
    kind: ProjectKind,
}

impl Default for ProjectForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: ProjectKind::External,
        }
    }
}

impl ProjectForm {
    fn to_draft(&self) -> ProjectDraft {
        ProjectDraft {
            name: self.name.clone(),
            kind: self.kind,
        }
    }
}

#[derive(Debug)]
struct ScopeForm {
    kind: TargetKind,
    value: String,
    display_name: String,
}

impl Default for ScopeForm {
    fn default() -> Self {
        Self {
            kind: TargetKind::Domain,
            value: String::new(),
            display_name: String::new(),
        }
    }
}

impl ScopeForm {
    fn to_draft(&self) -> ScopeDraft {
        ScopeDraft {
            kind: self.kind,
            value: self.value.clone(),
            display_name: self.display_name.clone(),
        }
    }
}

#[derive(Debug)]
struct AssetForm {
    kind: AssetKind,
    value: String,
    display_name: String,
    criticality: String,
    owner: String,
    tags: String,
    exposure: Exposure,
}

impl Default for AssetForm {
    fn default() -> Self {
        Self {
            kind: AssetKind::Domain,
            value: String::new(),
            display_name: String::new(),
            criticality: "3".to_owned(),
            owner: String::new(),
            tags: String::new(),
            exposure: Exposure::Internet,
        }
    }
}

impl AssetForm {
    fn from(asset: &Asset) -> Self {
        Self {
            kind: asset.kind,
            value: asset.value.clone(),
            display_name: asset.display_name.clone(),
            criticality: asset.criticality.to_string(),
            owner: asset.owner.clone().unwrap_or_default(),
            tags: asset.tags.join(", "),
            exposure: asset.exposure,
        }
    }

    fn to_draft(&self) -> Result<AssetDraft, String> {
        let criticality = self
            .criticality
            .trim()
            .parse::<u8>()
            .ok()
            .filter(|value| (1..=5).contains(value))
            .ok_or_else(|| "Критичность должна быть целым числом от 1 до 5.".to_owned())?;
        Ok(AssetDraft {
            kind: self.kind,
            value: self.value.clone(),
            display_name: self.display_name.clone(),
            criticality,
            owner: self.owner.clone(),
            tags: self.tags.split(',').map(str::to_owned).collect(),
            exposure: self.exposure,
        })
    }
}

#[derive(Debug)]
struct AuthorizationForm {
    reference: String,
    note: String,
    duration_days: String,
    acknowledged: bool,
    verification_token: String,
}

impl Default for AuthorizationForm {
    fn default() -> Self {
        Self {
            reference: String::new(),
            note: String::new(),
            duration_days: "30".to_owned(),
            acknowledged: false,
            verification_token: String::new(),
        }
    }
}

impl AuthorizationForm {
    fn valid_days(&self) -> Option<u32> {
        let days = self.duration_days.trim().parse::<u32>().ok()?;
        (1..=3650).contains(&days).then_some(days)
    }
}

#[derive(Debug, Default)]
struct WebsiteAuditForm {
    url: String,
    initialized: bool,
    bound_scope_id: Option<String>,
    allow_internal: bool,
    result: Option<WebsiteAuditResult>,
}

#[derive(Debug)]
struct WebsiteAuditResult {
    scope_id: String,
    evidence: WebsiteAuditEvidence,
    checks: Vec<WebsiteAuditCheck>,
    completed_at: i64,
}



fn analyze_url_evidence(
    database: &Database,
    evidence: &WebsiteAuditEvidence,
    now: i64,
) -> Vec<WebsiteAuditCheck> {
    let affected_products = database.list_affected_products().unwrap_or_default();
    let server_value = evidence.http.as_ref().and_then(|response| {
        response
            .headers
            .iter()
            .find(|header| header.name == "server")
            .map(|header| header.value.clone())
    });
    let mut assessments: Vec<(String, String, ProductCveAssessment)> = Vec::new();
    if let Some(server_value) = &server_value {
        if let (Some(mapping), Some(observed)) = (
            server_product_mapping(server_value),
            server_product(server_value),
        ) {
            if let Some(version) = &observed.version {
                if let Ok(assessment) = database.match_cves_for_product(
                    Some(mapping.vendor),
                    mapping.product,
                    Some(version),
                ) {
                    assessments.push((mapping.product.to_owned(), version.clone(), assessment));
                }
            }
        }
    }
    analyze_website_audit(
        evidence,
        now,
        &affected_products,
        &assessments,
        database
            .hsts_preload_contains(&evidence.host)
            .ok()
            .flatten(),
    )
}


#[derive(Debug, Default)]
pub(crate) struct FullAuditState {
    url: String,
    initialized: bool,
    running: bool,
    stage: Option<String>,
    progress: Option<Arc<IpScanProgress>>,
    url_checks: Vec<WebsiteAuditCheck>,
    ip_checks: Vec<WebsiteAuditCheck>,
    ip_ports: Vec<IpPortEvidence>,
    ip_tarpit: Vec<IpPortEvidence>,
    web_checks: Vec<WebsiteAuditCheck>,
    exploit_checks: Vec<WebsiteAuditCheck>,
    exploit_note: Option<String>,
    notes: Vec<String>,
    error: Option<String>,
    completed_at: Option<i64>,
}


enum FullAuditEvent {
    Stage(String),
    Progress(Arc<IpScanProgress>),
    UrlChecks(Vec<WebsiteAuditCheck>),
    IpChecks(
        Vec<WebsiteAuditCheck>,
        Vec<IpPortEvidence>,
        Vec<IpPortEvidence>,
    ),
    WebChecks(Vec<WebsiteAuditCheck>),
    ExploitChecks(Vec<WebsiteAuditCheck>, String),
    Note(String),
    Done,
    Failed(String),
}

#[derive(Debug, Default)]

pub(crate) struct IpAuditState {
    ip: String,
    error: Option<String>,
    checks: Vec<WebsiteAuditCheck>,
    ports: Vec<IpPortEvidence>,
    tarpit_ports: Vec<IpPortEvidence>,
}


#[derive(Debug, Clone)]
pub(crate) struct IpAuditRun {
    ip: String,
    ports: Vec<IpPortEvidence>,
    tarpit_ports: Vec<IpPortEvidence>,
    checks: Vec<WebsiteAuditCheck>,
}


#[derive(Debug, Default)]
pub(crate) struct WebProbeState {
    url: String,
    initialized: bool,
    error: Option<String>,
    checks: Vec<WebsiteAuditCheck>,
}


#[derive(Debug, Clone)]
pub(crate) struct WebProbeRun {
    checks: Vec<WebsiteAuditCheck>,
}


#[derive(Debug, Default)]
pub(crate) struct ActiveVerifyState {
    url: String,
    initialized: bool,
    error: Option<String>,
    checks: Vec<WebsiteAuditCheck>,
    token_status: Option<String>,
}


#[derive(Debug, Clone)]
pub(crate) struct ActiveVerifyRun {
    checks: Vec<WebsiteAuditCheck>,
    token_status: String,
}


type RemediationReceiver = Receiver<(
    Result<RemediationTicket, String>,
    Option<std::net::IpAddr>,
    u16,
    String,
)>;

fn draw_screen_header(ui: &mut egui::Ui, kicker: &str, title: &str, subtitle: &str) {
    design::screen_header(ui, kicker, title, subtitle);
}

fn draw_astrion_brand(ui: &mut egui::Ui, height: f32) {
    ui.horizontal(|ui| {
        let (rect, _) =
            ui.allocate_exact_size(egui::vec2(height * 1.15, height), egui::Sense::hover());
        design::logo_mark(ui.painter(), rect, MONO_WHITE);
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new("ASTRION")
                .font(design::display(height * 0.46))
                .extra_letter_spacing(2.2)
                .color(MONO_WHITE),
        );
    });
}

fn draw_mono_card(
    ui: &mut egui::Ui,
    margin: i8,
    contents: impl FnOnce(&mut egui::Ui),
) -> egui::InnerResponse<()> {
    egui::Frame::new()
        .fill(MONO_PANEL)
        .stroke(egui::Stroke::new(1.0, MONO_BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::same(margin))
        .show(ui, contents)
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: String) {
    egui::Frame::new()
        .fill(MONO_PANEL)
        .stroke(egui::Stroke::new(1.0, MONO_BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(180.0);
            ui.label(
                egui::RichText::new(value)
                    .font(design::display(30.0))
                    .color(MONO_WHITE),
            );
            ui.label(design::kicker_label(label, MONO_SUBTLE));
        });
}


fn truncate_text(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let shortened: String = text.chars().take(limit).collect();
    match shortened.rfind(' ') {
        Some(index) if index > limit / 2 => format!("{}…", &shortened[..index]),
        _ => format!("{shortened}…"),
    }
}

fn project_kind_label(kind: ProjectKind) -> &'static str {
    match kind {
        ProjectKind::External => "Внешний",
        ProjectKind::Internal => "Внутренний",
        ProjectKind::Cloud => "Облачный",
        ProjectKind::Mixed => "Смешанный",
    }
}

fn finding_status_label(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Open => "Открыта",
        FindingStatus::InProgress => "В работе",
        FindingStatus::RiskAccepted => "Риск принят",
        FindingStatus::FalsePositive => "Ложное",
        FindingStatus::Fixed => "Устранена",
    }
}

fn finding_event_label(event_type: &str) -> &'static str {
    match event_type {
        "created" => "Создана",
        "status_changed" => "Статус изменён",
        "reopened" => "Переоткрыта сканом",
        "auto_fixed" => "Автоматически устранена",
        _ => "Событие",
    }
}

fn target_kind_label(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Domain => "Домен",
        TargetKind::Ip => "IP-адрес",
        TargetKind::Cidr => "CIDR",
        TargetKind::Asn => "ASN",
        TargetKind::Url => "URL",
        TargetKind::WindowsHost => "Windows-хост",
        TargetKind::CloudAccount => "Облачный аккаунт",
    }
}

fn asset_kind_label(kind: AssetKind) -> &'static str {
    match kind {
        AssetKind::Domain => "Домен",
        AssetKind::Ip => "IP-адрес",
        AssetKind::Url => "URL",
        AssetKind::WindowsHost => "Windows-хост",
        AssetKind::CloudResource => "Облачный ресурс",
    }
}

fn exposure_label(exposure: Exposure) -> &'static str {
    match exposure {
        Exposure::Internet => "Интернет",
        Exposure::Dmz => "DMZ",
        Exposure::Internal => "Внутренняя сеть",
        Exposure::Local => "Локальный хост",
    }
}

fn snapshot_label(snapshot_id: Option<&str>, snapshots: &[Snapshot]) -> String {
    snapshot_id
        .and_then(|id| snapshots.iter().find(|snapshot| snapshot.id == id))
        .map(|snapshot| format_unix(snapshot.created_at))
        .unwrap_or_else(|| "Выберите снимок".to_owned())
}

fn snapshot_change_label(change: SnapshotChangeKind) -> &'static str {
    match change {
        SnapshotChangeKind::New => "Новый",
        SnapshotChangeKind::Removed => "Исчез",
        SnapshotChangeKind::Changed => "Изменён",
        SnapshotChangeKind::Unchanged => "Без изменений",
    }
}

fn snapshot_object_type_label(object_type: SnapshotObjectType) -> &'static str {
    match object_type {
        SnapshotObjectType::Asset => "Актив",
        SnapshotObjectType::Service => "Сервис",
        SnapshotObjectType::Finding => "Находка",
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

fn format_unix(timestamp: i64) -> String {
    OffsetDateTime::from_unix_timestamp(timestamp)
        .ok()
        .and_then(|datetime| datetime.format(&Rfc3339).ok())
        .unwrap_or_else(|| "некорректное время".to_owned())
}


fn format_unix_short(timestamp: i64) -> String {
    OffsetDateTime::from_unix_timestamp(timestamp)
        .ok()
        .map(|datetime| format!("{:02}.{:02}", datetime.day(), u8::from(datetime.month())))
        .unwrap_or_default()
}


fn risk_band_label(score: f32) -> String {
    match msp_audit_core::risk::risk_band(score) {
        msp_audit_core::risk::RiskBand::Critical => "Critical".to_owned(),
        msp_audit_core::risk::RiskBand::High => "High".to_owned(),
        msp_audit_core::risk::RiskBand::Medium => "Medium".to_owned(),
        msp_audit_core::risk::RiskBand::Low => "Low".to_owned(),
        msp_audit_core::risk::RiskBand::Info => "Info".to_owned(),
    }
}


pub fn apply_default_theme(context: &egui::Context) {
    design::install_fonts(context);

    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(design::TEXT);
    visuals.panel_fill = design::BG;
    visuals.extreme_bg_color = design::BG;
    visuals.window_fill = design::SURFACE;
    visuals.window_stroke = egui::Stroke::new(1.0, design::LINE);
    visuals.window_corner_radius = egui::CornerRadius::same(10);
    visuals.faint_bg_color = design::SURFACE;
    visuals.code_bg_color = design::SURFACE;
    visuals.hyperlink_color = design::WHITE;
    visuals.warn_fg_color = design::MUTED;
    visuals.error_fg_color = design::WHITE;
    visuals.selection.bg_fill = design::WHITE;
    visuals.selection.stroke = egui::Stroke::new(1.0, design::WHITE);
    visuals.button_frame = true;
    visuals.collapsing_header_frame = false;

    visuals.widgets.noninteractive.bg_fill = design::BG;
    visuals.widgets.noninteractive.weak_bg_fill = design::BG;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, design::LINE);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, design::MUTED);
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(5);

    visuals.widgets.inactive.bg_fill = design::SURFACE;
    visuals.widgets.inactive.weak_bg_fill = design::SURFACE;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, design::LINE);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, design::TEXT);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = design::SURFACE_HOVER;
    visuals.widgets.hovered.weak_bg_fill = design::SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(74, 74, 74));
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, design::WHITE);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(5);

    visuals.widgets.active.bg_fill = design::WHITE;
    visuals.widgets.active.weak_bg_fill = design::WHITE;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, design::WHITE);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, design::INK);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(5);

    visuals.widgets.open.bg_fill = design::SURFACE;
    visuals.widgets.open.weak_bg_fill = design::SURFACE;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0, design::LINE);
    visuals.widgets.open.fg_stroke = egui::Stroke::new(1.0, design::WHITE);
    visuals.widgets.open.corner_radius = egui::CornerRadius::same(5);

    context.set_visuals(visuals);
    context.style_mut(|style| {
        style.text_styles = std::collections::BTreeMap::from([
            (egui::TextStyle::Heading, design::display(22.0)),
            (egui::TextStyle::Body, design::text(13.0)),
            (egui::TextStyle::Button, design::text(12.5)),
            (egui::TextStyle::Small, design::text(10.5)),
            (egui::TextStyle::Monospace, design::mono(11.5)),
        ]);
        style.spacing.item_spacing = egui::vec2(12.0, 10.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        style.spacing.window_margin = egui::Margin::same(18);
        style.interaction.selectable_labels = false;
    });
}
