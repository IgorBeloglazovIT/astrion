use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use msp_audit_core::db::Database;
use msp_audit_core::feeds::FeedSource;

#[derive(Debug, Parser)]
#[command(name = "msp-audit-cli", about = "Локальная диагностика Astrion")]
struct Arguments {

    #[arg(long)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {

    IntegrityCheck,

    Backup {

        #[arg(long)]
        archive: PathBuf,
    },

    Restore {

        #[arg(long)]
        archive: PathBuf,

        #[arg(long)]
        destination: PathBuf,
    },

    ImportFeed {

        #[arg(long, value_enum)]
        source: FeedSourceArg,

        #[arg(long)]
        file: PathBuf,
    },

    ImportSbom {

        #[arg(long)]
        file: PathBuf,

        #[arg(long)]
        client: Option<String>,

        #[arg(long)]
        project: Option<String>,

        #[arg(long)]
        asset: Option<String>,
    },

    ImportHsts {

        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FeedSourceArg {
    Nvd,
    Kev,
    Epss,
    Osv,
}

impl From<FeedSourceArg> for FeedSource {
    fn from(source: FeedSourceArg) -> Self {
        match source {
            FeedSourceArg::Nvd => Self::Nvd,
            FeedSourceArg::Kev => Self::Kev,
            FeedSourceArg::Epss => Self::Epss,
            FeedSourceArg::Osv => Self::Osv,
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let arguments = Arguments::parse();
    let data_dir = match arguments.data_dir {
        Some(path) => path,
        None => std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA недоступен; укажите --data-dir.".to_owned())?

            .join("MSPAudit"),
    };
    match arguments.command {
        Command::IntegrityCheck => {
            let database = Database::open(&data_dir)
                .map_err(|error| format!("Не удалось открыть базу: {error}"))?;
            match database.integrity_check() {
                Ok(true) => {
                    println!("Проверка целостности пройдена.");
                    Ok(())
                }
                Ok(false) => Err("PRAGMA integrity_check обнаружил ошибку.".to_owned()),
                Err(error) => Err(format!("Не удалось проверить базу: {error}")),
            }
        }
        Command::Backup { archive } => {
            let database = Database::open(&data_dir)
                .map_err(|error| format!("Не удалось открыть базу: {error}"))?;
            database
                .backup_to_zip(&archive)
                .map_err(|error| format!("Не удалось создать резервную копию: {error}"))?;
            println!("Резервная копия создана: {}", archive.display());
            Ok(())
        }
        Command::Restore {
            archive,
            destination,
        } => {
            Database::restore_backup(&archive, &destination)
                .map_err(|error| format!("Не удалось восстановить базу: {error}"))?;
            println!("Резервная копия восстановлена в новую папку.");
            Ok(())
        }
        Command::ImportFeed { source, file } => {
            let database = Database::open(&data_dir)
                .map_err(|error| format!("Не удалось открыть базу: {error}"))?;
            let report = database
                .import_feed_file(source.into(), &file, "local_cli")
                .map_err(|error| format!("Не удалось импортировать CVE-фид: {error}"))?;
            println!(
                "Импорт {} завершён: {} CVE, {} CPE-условий.",
                report.source.as_str(),
                report.record_count,
                report.cpe_match_count
            );
            Ok(())
        }
        Command::ImportSbom {
            file,
            client,
            project,
            asset,
        } => {
            let database = Database::open(&data_dir)
                .map_err(|error| format!("Не удалось открыть базу: {error}"))?;
            let bytes = std::fs::read(&file)
                .map_err(|error| format!("Не удалось прочитать SBOM: {error}"))?;
            let components = msp_audit_core::sbom::parse_cyclonedx(&bytes)
                .map_err(|error| format!("Не удалось разобрать SBOM: {error}"))?;
            println!("Компонентов в SBOM: {}", components.len());
            let matches = msp_audit_core::sbom::match_sbom(&database, &components)
                .map_err(|error| format!("Сопоставление не удалось: {error}"))?;
            println!("Совпадений с CVE-кэшем: {}", matches.len());
            for m in &matches {
                println!(
                    "  {} → {} (CVSS {}{}, EPSS {}, KEV: {})",
                    m.component,
                    m.cve_id,
                    m.cvss_v3
                        .map(|score| format!("{score:.1}"))
                        .unwrap_or_else(|| "—".to_owned()),
                    if m.likely {
                        ", вероятно эксплуатируемая"
                    } else {
                        ""
                    },
                    m.epss
                        .map(|score| format!("{score:.3}"))
                        .unwrap_or_else(|| "—".to_owned()),
                    m.in_kev
                );
            }
            if let (Some(client_name), Some(project_name), Some(asset_name)) =
                (client, project, asset)
            {
                let saved = save_sbom_findings_for(
                    &database,
                    &client_name,
                    &project_name,
                    &asset_name,
                    &matches,
                )?;
                println!("Сохранено находок EXT-SBOM-CVE: {saved}");
            }
            Ok(())
        }
        Command::ImportHsts { file } => {
            let database = Database::open(&data_dir)
                .map_err(|error| format!("Не удалось открыть базу: {error}"))?;
            let bytes = std::fs::read(&file)
                .map_err(|error| format!("Не удалось прочитать файл: {error}"))?;
            let entries = parse_hsts_preload(&bytes)
                .map_err(|error| format!("Не удалось разобрать preload-список: {error}"))?;
            let inserted = database
                .import_hsts_preload(&entries, "local_cli")
                .map_err(|error| format!("Не удалось импортировать HSTS preload: {error}"))?;
            println!("Импортировано доменов HSTS preload: {inserted}");
            Ok(())
        }
    }
}


fn parse_hsts_preload(bytes: &[u8]) -> Result<Vec<(String, bool)>, String> {
    #[derive(serde::Deserialize)]
    struct Entry {
        #[serde(rename = "name")]
        name: String,
        #[serde(rename = "include_subdomains", default)]
        include_subdomains: bool,
        #[serde(rename = "mode", default)]
        _mode: String,
    }
    #[derive(serde::Deserialize)]
    struct Document {
        #[serde(default)]
        entries: Vec<Entry>,
    }
    let document: Document = serde_json::from_slice(bytes)
        .map_err(|error| format!("ожидается JSON {{\"entries\": [...]}}: {error}"))?;
    Ok(document
        .entries
        .into_iter()
        .filter(|entry| entry._mode != "force-https-legacy")
        .map(|entry| (entry.name, entry.include_subdomains))
        .collect())
}


fn save_sbom_findings_for(
    database: &Database,
    client_name: &str,
    project_name: &str,
    asset_name: &str,
    matches: &[msp_audit_core::sbom::SbomMatch],
) -> Result<usize, String> {
    let clients = database
        .list_clients(true)
        .map_err(|error| format!("Не удалось прочитать клиентов: {error}"))?;
    let client = clients
        .into_iter()
        .find(|candidate| candidate.id == client_name || candidate.name == client_name)
        .ok_or_else(|| format!("Клиент «{client_name}» не найден"))?;
    let projects = database
        .list_projects(&client.id, true)
        .map_err(|error| format!("Не удалось прочитать проекты: {error}"))?;
    let project = projects
        .into_iter()
        .find(|candidate| candidate.id == project_name || candidate.name == project_name)
        .ok_or_else(|| format!("Проект «{project_name}» не найден"))?;
    let assets = database
        .list_assets(&client.id, &project.id)
        .map_err(|error| format!("Не удалось прочитать активы: {error}"))?;
    let asset = assets
        .into_iter()
        .find(|candidate| candidate.id == asset_name || candidate.display_name == asset_name)
        .ok_or_else(|| format!("Актив «{asset_name}» не найден"))?;
    msp_audit_core::sbom::save_sbom_findings(
        database,
        &client.id,
        &project.id,
        &asset.id,
        matches,
        "local_cli",
    )
    .map_err(|error| format!("Не удалось сохранить находки: {error}"))
}
