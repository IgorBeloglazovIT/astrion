






use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui;
use msp_audit_core::db::Database;
use msp_audit_core::model::{
    AuthorizationDraft, ClientDraft, ProjectDraft, ProjectKind, ScopeDraft, TargetKind,
};
use msp_audit_ui::{apply_default_theme, AuditUi};

struct PreviewApp {
    ui: AuditUi,
    out: PathBuf,
    frames: u32,
    requested: bool,
    saved: bool,
}

impl eframe::App for PreviewApp {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.ui.update(ctx, frame);
        self.frames += 1;
        if self.frames == 5 && !self.requested {
            self.requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
        }
        let mut screenshot = None;
        ctx.input(|input| {
            for event in &input.events {
                if let egui::Event::Screenshot { image, .. } = event {
                    screenshot = Some(Arc::clone(image));
                }
            }
        });
        if let Some(image) = screenshot {
            let [width, height] = image.size;
            let mut rgba = Vec::with_capacity(width * height * 4);
            for pixel in &image.pixels {
                rgba.extend_from_slice(&pixel.to_array());
            }
            if let Some(buffer) = image::RgbaImage::from_raw(width as u32, height as u32, rgba) {
                if let Err(error) = buffer.save(&self.out) {
                    eprintln!("не удалось сохранить скриншот: {error}");
                }
            }
            self.saved = true;
        }
        if self.saved {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut size = (1280.0_f32, 800.0_f32);
    let mut screen = "analysis".to_owned();
    let mut out = PathBuf::from("ui-preview.png");
    let mut demo = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--size" => {
                let value = args.next().ok_or("--size требует WxH")?;
                let (width, height) = value.split_once('x').ok_or("--size требует WxH")?;
                size = (width.parse()?, height.parse()?);
            }
            "--screen" => screen = args.next().ok_or("--screen требует имя экрана")?,
            "--out" => out = PathBuf::from(args.next().ok_or("--out требует путь")?),
            "--demo" => demo = true,
            other => return Err(format!("неизвестный аргумент {other}").into()),
        }
    }

    let data_dir = std::env::temp_dir().join(format!("astrion-ui-preview-{}", std::process::id()));
    std::fs::create_dir_all(&data_dir)?;
    let database = Database::open(&data_dir)?;
    database.set_global_setting("disclaimer_accepted", &serde_json::json!(true), "preview")?;
    database.set_global_setting("onboarding_completed", &serde_json::json!(true), "preview")?;
    let client = database.create_client(
        &ClientDraft {
            name: "Пример Клиент".to_owned(),
            contact: String::new(),
            email: String::new(),
            phone: String::new(),
            notes: String::new(),
            color: "#F8F8F8".to_owned(),
        },
        "preview",
    )?;
    let project = database.create_project(
        &client.id,
        &ProjectDraft {
            name: "Внешний периметр".to_owned(),
            kind: ProjectKind::External,
        },
        "preview",
    )?;
    let scope = database.create_scope(
        &client.id,
        &project.id,
        &ScopeDraft {
            kind: TargetKind::Url,
            value: "https://example.org/".to_owned(),
            display_name: String::new(),
        },
        "preview",
    )?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    database.record_authorization(
        &client.id,
        &scope.id,
        &AuthorizationDraft {
            reference: "REQ-1042".to_owned(),
            note: "Демонстрационное разрешение владельца".to_owned(),
            expires_at: now + 30 * 86_400,
            acknowledged: true,
        },
        "preview",
    )?;

    let mut ui = AuditUi::new(database);
    ui.preview_select_screen(&screen);
    if demo {
        ui.preview_demo_result();
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Astrion UI preview")
            .with_inner_size([size.0, size.1])
            .with_min_inner_size([size.0, size.1])
            .with_decorations(false),
        ..Default::default()
    };
    eframe::run_native(
        "Astrion UI preview",
        options,
        Box::new(move |creation_context| {
            apply_default_theme(&creation_context.egui_ctx);
            Ok(Box::new(PreviewApp {
                ui,
                out,
                frames: 0,
                requested: false,
                saved: false,
            }))
        }),
    )?;
    let _ = std::fs::remove_dir_all(&data_dir);
    Ok(())
}
