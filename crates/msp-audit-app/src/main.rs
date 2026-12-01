use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use msp_audit_core::db::Database;
use msp_audit_ui::{apply_default_theme, AuditUi};
use msp_audit_win::SingleInstanceGuard;
use tracing_appender::non_blocking::WorkerGuard;

#[derive(Debug, Parser)]
#[command(
    name = "msp-audit",
    version,
    about = "Astrion — локальный аудит инфраструктуры"
)]
struct Arguments {

    #[arg(long)]
    portable: bool,

    #[arg(long, value_name = "PATH")]
    data_dir: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments = Arguments::parse();
    let Some(_instance_guard) = SingleInstanceGuard::acquire().map_err(std::io::Error::other)?
    else {
        return Ok(());
    };

    let data_dir = resolve_data_dir(arguments.portable, arguments.data_dir)?;
    let _log_guard = init_logging(&data_dir)?;
    let database = Database::open(&data_dir).inspect_err(|error| {
        tracing::error!(
            error_code = error.code(),
            "Не удалось открыть локальную базу данных"
        );
    })?;
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Astrion")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([900.0, 620.0])

            .with_decorations(false),
        ..Default::default()
    };

    eframe::run_native(
        "Astrion",
        options,
        Box::new(move |creation_context| {
            apply_default_theme(&creation_context.egui_ctx);
            Ok(Box::new(AuditUi::new(database)))
        }),
    )?;
    Ok(())
}

fn init_logging(data_dir: &std::path::Path) -> Result<WorkerGuard, Box<dyn Error>> {
    let log_dir = data_dir.join("logs");
    fs::create_dir_all(&log_dir)?;
    cleanup_old_logs(&log_dir);
    let appender = tracing_appender::rolling::daily(&log_dir, "msp-audit.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_target(false)
        .with_ansi(false)
        .with_writer(writer)
        .try_init()
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    Ok(guard)
}

fn cleanup_old_logs(log_dir: &std::path::Path) {
    let Ok(entries) = fs::read_dir(log_dir) else {
        return;
    };
    let expiration = SystemTime::now()
        .checked_sub(Duration::from_secs(7 * 24 * 60 * 60))
        .unwrap_or(UNIX_EPOCH);
    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        if !file_name.to_string_lossy().starts_with("msp-audit.log") {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_file()
            && metadata
                .modified()
                .is_ok_and(|modified| modified < expiration)
        {
            let _ = fs::remove_file(path);
        }
    }
}

fn resolve_data_dir(
    portable: bool,
    explicit_data_dir: Option<PathBuf>,
) -> Result<PathBuf, Box<dyn Error>> {
    if portable && explicit_data_dir.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "--portable нельзя комбинировать с --data-dir",
        )
        .into());
    }
    if let Some(path) = explicit_data_dir {
        return Ok(path);
    }
    if portable {
        let executable = std::env::current_exe()?;
        let parent = executable.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Не удалось определить папку исполняемого файла",
            )
        })?;
        return Ok(parent.join("data"));
    }

    let local_app_data = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Переменная LOCALAPPDATA недоступна; используйте --portable",
        )
    })?;

    Ok(PathBuf::from(local_app_data).join("MSPAudit"))
}
