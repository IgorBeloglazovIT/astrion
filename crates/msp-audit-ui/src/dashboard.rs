


use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};

use crate::design;
use crate::{AuditUi, WebsiteAuditCheck, WebsiteAuditStatus};


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DashPeriod {

    Days7,

    Days30,

    Days90,

    All,
}

impl DashPeriod {

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Days7 => "7 дней",
            Self::Days30 => "30 дней",
            Self::Days90 => "90 дней",
            Self::All => "Всё время",
        }
    }


    fn since(self, now: i64) -> Option<i64> {
        match self {
            Self::Days7 => Some(now - 7 * 86_400),
            Self::Days30 => Some(now - 30 * 86_400),
            Self::Days90 => Some(now - 90 * 86_400),
            Self::All => None,
        }
    }
}


pub(crate) struct DashItem {

    pub check_id: String,

    pub title: String,

    pub risk_score: f32,

    pub first_seen: i64,

    pub asset_id: Option<String>,

    pub source: DashSource,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DashSource {

    Database,

    Session,
}


pub(crate) struct DashboardData {

    pub items: Vec<DashItem>,

    pub total_db: usize,

    pub total_session: usize,
}


fn session_risk(check_id: &str) -> f32 {
    msp_audit_core::checks::find_check(check_id)
        .and_then(|check| check.base_severity)
        .unwrap_or(6.0)
}





pub(crate) fn collect(app: &AuditUi, now: i64) -> DashboardData {
    let since = app.dashboard_period.since(now);
    let needle = app.dashboard_check_filter.trim().to_lowercase();
    let asset_project: std::collections::HashMap<&str, &str> = app
        .assets
        .iter()
        .map(|asset| (asset.id.as_str(), asset.project_id.as_str()))
        .collect();
    let project_filter = app.dashboard_project_filter.clone();

    let mut items: Vec<DashItem> = Vec::new();


    for finding in &app.findings {
        items.push(DashItem {
            check_id: finding.check_id.clone(),
            title: finding.title.clone(),
            risk_score: finding.risk_score,
            first_seen: finding.first_seen,
            asset_id: Some(finding.asset_id.clone()),
            source: DashSource::Database,
        });
    }


    let mut session_checks: Vec<(String, String, i64)> = Vec::new();
    if let Some(result) = &app.website_audit.result {
        for check in &result.checks {
            if check.status == WebsiteAuditStatus::Finding {
                session_checks.push((
                    check.check_id.to_owned(),
                    check.explanation.clone(),
                    result.completed_at,
                ));
            }
        }
    }
    for check in &app.ip_audit.checks {
        if check.status == WebsiteAuditStatus::Finding {
            session_checks.push((check.check_id.to_owned(), check.explanation.clone(), now));
        }
    }
    for check in &app.web_probe.checks {
        if check.status == WebsiteAuditStatus::Finding {
            session_checks.push((check.check_id.to_owned(), check.explanation.clone(), now));
        }
    }
    for (check_id, explanation, first_seen) in session_checks {
        items.push(DashItem {
            check_id: check_id.clone(),
            title: crate::truncate_text(&explanation, 140),
            risk_score: session_risk(&check_id),
            first_seen,
            asset_id: None,
            source: DashSource::Session,
        });
    }

    let count_session_findings = |checks: &[WebsiteAuditCheck]| {
        checks
            .iter()
            .filter(|check| check.status == WebsiteAuditStatus::Finding)
            .count()
    };
    let total_session = app
        .website_audit
        .result
        .as_ref()
        .map(|result| count_session_findings(&result.checks))
        .unwrap_or(0)
        + count_session_findings(&app.ip_audit.checks)
        + count_session_findings(&app.web_probe.checks);

    let filtered: Vec<DashItem> = items
        .into_iter()
        .filter(|item| since.is_none_or(|since| item.first_seen >= since))
        .filter(|item| {
            needle.is_empty()
                || item.check_id.to_lowercase().contains(&needle)
                || item.title.to_lowercase().contains(&needle)
        })
        .filter(|item| {
            project_filter
                .as_deref()
                .is_none_or(|project_id| match item.source {
                    DashSource::Session => app
                        .selected_project_id
                        .as_deref()
                        .is_some_and(|selected| selected == project_id),
                    DashSource::Database => item
                        .asset_id
                        .as_deref()
                        .and_then(|asset_id| asset_project.get(asset_id))
                        .is_some_and(|project| *project == project_id),
                })
        })
        .collect();
    DashboardData {
        total_db: app.findings.len(),
        total_session,
        items: filtered,
    }
}


pub(crate) fn draw(app: &mut AuditUi, ui: &mut egui::Ui) {
    let now = crate::now_unix();
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("ПЕРИОД")
                .font(design::text(11.0))
                .color(design::MUTED),
        );
        for period in [
            DashPeriod::Days7,
            DashPeriod::Days30,
            DashPeriod::Days90,
            DashPeriod::All,
        ] {
            let selected = app.dashboard_period == period;
            if ui
                .add(egui::Button::new(
                    egui::RichText::new(period.label())
                        .font(design::text(11.5))
                        .color(if selected {
                            design::WHITE
                        } else {
                            design::TEXT
                        }),
                ))
                .clicked()
            {
                app.dashboard_period = period;
            }
        }
        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("ПРОЕКТ")
                .font(design::text(11.0))
                .color(design::MUTED),
        );
        let current = app.dashboard_project_filter.clone();
        egui::ComboBox::from_id_salt("dash_project")
            .selected_text(
                current
                    .as_ref()
                    .and_then(|project_id| {
                        app.projects
                            .iter()
                            .find(|project| &project.id == project_id)
                    })
                    .map(|project| project.name.clone())
                    .unwrap_or_else(|| "Все проекты".to_owned()),
            )
            .show_ui(ui, |ui| {
                if ui
                    .selectable_label(current.is_none(), "Все проекты")
                    .clicked()
                {
                    app.dashboard_project_filter = None;
                }
                for project in &app.projects {
                    if ui
                        .selectable_label(
                            current.as_deref() == Some(project.id.as_str()),
                            &project.name,
                        )
                        .clicked()
                    {
                        app.dashboard_project_filter = Some(project.id.clone());
                    }
                }
            });
        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("CHECK")
                .font(design::text(11.0))
                .color(design::MUTED),
        );
        ui.add(
            egui::TextEdit::singleline(&mut app.dashboard_check_filter)
                .hint_text("EXT-… или часть названия")
                .desired_width(180.0),
        );
    });

    let data = collect(app, now);
    ui.add_space(6.0);
    ui.label(
        egui::RichText::new(format!(
            "Элементов в фильтре: {} (БД: {} из {}, сессия: {} из {})",
            data.items.len(),
            data.items
                .iter()
                .filter(|item| item.source == DashSource::Database)
                .count(),
            data.total_db,
            data.items
                .iter()
                .filter(|item| item.source == DashSource::Session)
                .count(),
            data.total_session
        ))
        .font(design::text(12.0))
        .color(design::MUTED),
    );
    ui.add_space(10.0);


    let mut bands: [(String, usize); 5] = [
        ("Critical".to_owned(), 0),
        ("High".to_owned(), 0),
        ("Medium".to_owned(), 0),
        ("Low".to_owned(), 0),
        ("Info".to_owned(), 0),
    ];
    for item in &data.items {
        let band = crate::risk_band_label(item.risk_score);
        if let Some(slot) = bands.iter_mut().find(|(name, _)| name == &band) {
            slot.1 += 1;
        }
    }
    ui.label(
        egui::RichText::new("По серьёзности")
            .font(design::text(13.0))
            .color(design::WHITE),
    );
    bar_chart(ui, &bands, 560.0, 120.0);

    ui.add_space(14.0);


    ui.label(
        egui::RichText::new("Динамика обнаружения")
            .font(design::text(13.0))
            .color(design::WHITE),
    );
    let buckets = time_buckets(&data.items, now, app.dashboard_period);
    line_chart(ui, &buckets, 560.0, 110.0);

    ui.add_space(14.0);


    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for item in &data.items {
        *counts.entry(item.check_id.clone()).or_default() += 1;
    }
    let mut top: Vec<(String, usize)> = counts.into_iter().collect();
    top.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    top.truncate(8);
    ui.label(
        egui::RichText::new("Топ проверок")
            .font(design::text(13.0))
            .color(design::WHITE),
    );
    horizontal_bars(ui, &top, 560.0, 160.0);
}


fn time_buckets(items: &[DashItem], now: i64, period: DashPeriod) -> Vec<(String, usize)> {
    let step: i64 = if matches!(period, DashPeriod::All) {
        7 * 86_400
    } else {
        86_400
    };
    let since = period.since(now).unwrap_or(now - 26 * step);
    let buckets_count = (((now - since) / step) + 1).max(1) as usize;
    let mut buckets = vec![0usize; buckets_count.min(120)];
    for item in items {
        let index = ((item.first_seen - since) / step).max(0) as usize;
        if let Some(slot) = buckets.get_mut(index) {
            *slot += 1;
        }
    }
    let label_step = (buckets.len() / 6).max(1);
    buckets
        .into_iter()
        .enumerate()
        .map(|(index, count)| {
            let label = if count == 0 && index % label_step != 0 {
                String::new()
            } else {
                crate::format_unix_short(since + index as i64 * step)
            };
            (label, count)
        })
        .collect()
}


fn bar_chart(ui: &mut egui::Ui, entries: &[(String, usize)], width: f32, height: f32) {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 6, design::SURFACE);
    painter.rect_stroke(
        rect,
        6,
        Stroke::new(1.0, design::LINE),
        egui::StrokeKind::Inside,
    );
    let max = entries
        .iter()
        .map(|(_, count)| *count)
        .max()
        .unwrap_or(0)
        .max(1);
    let bar_width = (width / entries.len().max(1) as f32) * 0.55;
    let gap = (width / entries.len().max(1) as f32) * 0.45;
    for (index, (label, count)) in entries.iter().enumerate() {
        let x = rect.left() + gap / 2.0 + index as f32 * (bar_width + gap);
        let bar_height = rect.height() * 0.78 * (*count as f32 / max as f32);
        let top = rect.bottom() - 22.0 - bar_height;
        if *count > 0 {
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(x, top), Vec2::new(bar_width, bar_height)),
                3,
                design::WHITE,
            );
            painter.text(
                Pos2::new(x + bar_width / 2.0, top - 10.0),
                egui::Align2::CENTER_CENTER,
                count.to_string(),
                design::text(10.5),
                design::WHITE,
            );
        } else {
            painter.text(
                Pos2::new(x + bar_width / 2.0, rect.bottom() - 30.0),
                egui::Align2::CENTER_CENTER,
                "0",
                design::text(10.5),
                design::MUTED,
            );
        }
        painter.text(
            Pos2::new(x + bar_width / 2.0, rect.bottom() - 12.0),
            egui::Align2::CENTER_CENTER,
            label,
            design::text(10.5),
            design::MUTED,
        );
    }
    if response.hovered() {
        painter.rect_stroke(
            rect,
            6,
            Stroke::new(1.0, Color32::from_rgb(90, 90, 90)),
            egui::StrokeKind::Inside,
        );
    }
}


fn line_chart(ui: &mut egui::Ui, points: &[(String, usize)], width: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 6, design::SURFACE);
    painter.rect_stroke(
        rect,
        6,
        Stroke::new(1.0, design::LINE),
        egui::StrokeKind::Inside,
    );
    if points.len() < 2 {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "Недостаточно данных",
            design::text(11.0),
            design::MUTED,
        );
        return;
    }
    let max = points
        .iter()
        .map(|(_, count)| *count)
        .max()
        .unwrap_or(0)
        .max(1);
    let plot_height = rect.height() - 30.0;
    let step_x = (rect.width() - 24.0) / (points.len() - 1).max(1) as f32;
    let coords: Vec<Pos2> = points
        .iter()
        .enumerate()
        .map(|(index, (_, count))| {
            Pos2::new(
                rect.left() + 12.0 + index as f32 * step_x,
                rect.top() + plot_height - plot_height * (*count as f32 / max as f32) + 6.0,
            )
        })
        .collect();
    for pair in coords.windows(2) {
        painter.line_segment([pair[0], pair[1]], Stroke::new(1.6, design::WHITE));
    }
    for (point, (label, count)) in coords.iter().zip(points.iter()) {
        painter.circle_filled(*point, 2.2, design::WHITE);
        if *count > 0 && !label.is_empty() {
            painter.text(
                Pos2::new(point.x, rect.top() + 8.0),
                egui::Align2::CENTER_CENTER,
                count.to_string(),
                design::text(9.5),
                design::MUTED,
            );
        }
        if !label.is_empty() {
            painter.text(
                Pos2::new(point.x, rect.bottom() - 12.0),
                egui::Align2::CENTER_CENTER,
                label,
                design::text(9.5),
                design::MUTED,
            );
        }
    }
}


fn horizontal_bars(ui: &mut egui::Ui, entries: &[(String, usize)], width: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 6, design::SURFACE);
    painter.rect_stroke(
        rect,
        6,
        Stroke::new(1.0, design::LINE),
        egui::StrokeKind::Inside,
    );
    let max = entries
        .iter()
        .map(|(_, count)| *count)
        .max()
        .unwrap_or(0)
        .max(1);
    let row_height = (rect.height() - 16.0) / entries.len().max(1) as f32;
    let label_width = 190.0;
    for (index, (label, count)) in entries.iter().enumerate() {
        let y = rect.top() + 8.0 + index as f32 * row_height;
        painter.text(
            Pos2::new(rect.left() + 8.0, y + row_height / 2.0),
            egui::Align2::LEFT_CENTER,
            label,
            design::text(10.0),
            design::TEXT,
        );
        let bar_max = rect.width() - label_width - 30.0;
        let bar_width = bar_max * (*count as f32 / max as f32);
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left() + label_width, y + row_height / 2.0 - 4.5),
                Vec2::new(bar_width.max(2.0), 9.0),
            ),
            3,
            design::WHITE,
        );
        painter.text(
            Pos2::new(
                rect.left() + label_width + bar_width + 8.0,
                y + row_height / 2.0,
            ),
            egui::Align2::LEFT_CENTER,
            count.to_string(),
            design::text(10.0),
            design::MUTED,
        );
    }
}
