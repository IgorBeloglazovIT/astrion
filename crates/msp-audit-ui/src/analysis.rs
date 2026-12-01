

use eframe::egui::{
    self, Align2, Color32, CornerRadius, Margin, Pos2, Rect, Sense, Stroke, UiBuilder, Vec2,
};
use msp_audit_core::model::{Scope, TargetKind};
use msp_audit_core::network::{DnsAddressStatus, WebsiteAuditNotice};
use msp_audit_core::validation::normalize_target;

use crate::design::{self, icons};
use crate::website_audit_analysis::WebsiteAuditStatus;
use crate::{format_unix, now_unix, truncate_text, AuditUi, WebsiteAuditResult};


const CARD_GAP: f32 = 19.0;

const SERVICE_CARD_HEIGHT: f32 = 157.0;

const METRIC_CARD_HEIGHT: f32 = 101.0;


pub(crate) fn draw(app: &mut AuditUi, ui: &mut egui::Ui, context: &egui::Context) {
    if !app.website_audit.initialized {
        app.website_audit.url = app
            .selected_scope_id
            .as_deref()
            .and_then(|scope_id| app.scopes.iter().find(|scope| scope.id == scope_id))
            .filter(|scope| scope.kind == TargetKind::Url)
            .map(|scope| scope.value.clone())
            .unwrap_or_default();
        app.website_audit.initialized = true;
    }

    design::screen_header(
        ui,
        "MAIN CONSOLE",
        "Анализ URL",
        "Проверьте доступность и конфигурацию авторизованной цели",
    );

    let before = evaluate(app);
    let (mut url_changed, start_requested) = url_row(ui, app, before.authorized());

    if url_changed {
        app.website_audit.result = None;
        app.error_message = None;
        app.success_message = None;
    }

    let state = evaluate(app);
    url_changed |= state.scope_changed;
    if url_changed {
        app.website_audit.result = None;
    }


    if state.blocked.is_some()
        || app.website_audit.result.as_ref().is_some_and(|result| {
            state
                .scope
                .as_ref()
                .is_none_or(|scope| scope.id != result.scope_id)
        })
    {
        app.website_audit.result = None;
    }

    auth_row(ui, &state);

    if state.internal_project && state.scope.is_some() {
        let mut allow = app.website_audit.allow_internal;
        ui.add_space(10.0);
        let response = ui.checkbox(
            &mut allow,
            egui::RichText::new("Разрешить private IP только для этой URL-цели")
                .font(design::text(12.0))
                .color(design::MUTED),
        );
        if response.changed() {
            app.website_audit.allow_internal = allow;
            app.website_audit.result = None;
        }
    }

    ui.add_space(26.0);
    let figures = Figures::from(app.website_audit.result.as_ref());
    draw_service_cards(ui, &figures);
    ui.add_space(16.0);
    draw_metric_cards(ui, &figures);

    if let Some(result) = &app.website_audit.result {
        ui.add_space(14.0);
        if design::disclosure_row(ui, "ДЕТАЛИ ПРОВЕРКИ", app.analysis_details_open) {
            app.analysis_details_open = !app.analysis_details_open;
        }
        if app.analysis_details_open {
            ui.add_space(10.0);
            details(ui, result);
        }
    }

    if start_requested {
        if let Some(scope) = state.scope.clone() {
            app.start_website_audit(scope, state.allow_internal, context.clone());
        }
    }
}


fn url_row(ui: &mut egui::Ui, app: &mut AuditUi, authorized: bool) -> (bool, bool) {
    let row_height = 46.0;
    let button_width = 238.0;
    let gap = 22.0;
    let available = ui.available_width();
    let field_width = (available - button_width - gap).max(280.0);
    let running = app.website_audit_running;
    let can_start = authorized && !running;

    let mut changed = false;
    let mut requested = false;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let rect = design::address_field(ui, Vec2::new(field_width, row_height), false);

        let text_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 62.0, rect.top() + 10.0),
            Pos2::new(rect.right() - 64.0, rect.bottom() - 10.0),
        );
        ui.scope_builder(UiBuilder::new().max_rect(text_rect), |ui| {
            ui.spacing_mut().item_spacing = Vec2::ZERO;
            let response = ui.add_sized(
                text_rect.size(),
                egui::TextEdit::singleline(&mut app.website_audit.url)
                    .id_salt("astrion_url_input")
                    .frame(false)
                    .font(design::mono(14.5))
                    .text_color(design::WHITE)
                    .margin(Margin::ZERO)
                    .hint_text(
                        egui::RichText::new("https://example.com")
                            .font(design::mono(14.5))
                            .color(design::DIM),
                    ),
            );
            changed = response.changed();
            if response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) {
                requested = true;
            }
        });

        let chevron_rect = Rect::from_center_size(
            Pos2::new(rect.right() - 26.0, rect.center().y - 4.0),
            Vec2::splat(18.0),
        );
        let chevron = ui.interact(
            chevron_rect,
            egui::Id::new("astrion_scope_picker_toggle"),
            Sense::click(),
        );
        icons::chevron_down(
            ui.painter(),
            chevron_rect,
            if chevron.hovered() {
                design::WHITE
            } else {
                design::MUTED
            },
            false,
        );
        if chevron.clicked() {
            app.show_scope_picker = true;
        }

        ui.add_space(gap);
        let label = if running {
            "Проверка…"
        } else {
            "Запустить проверку"
        };
        let button = design::primary_button(
            ui,
            Vec2::new(button_width, row_height),
            label,
            can_start,
            true,
        );
        if button.clicked() {
            requested = true;
        }
    });

    (changed, requested)
}


fn auth_row(ui: &mut egui::Ui, state: &State) {
    let available = ui.available_width();
    let width = (available * 0.76).clamp(420.0, 820.0);
    let blocked_short = state
        .blocked
        .as_deref()
        .map(|reason| truncate_text(reason, 54));
    let (title, scope) = match &state.blocked {
        None => ("Подтверждена", "Точный URL"),
        Some(_) if state.scope.is_none() => ("Не проверена", "Нет URL-цели"),
        Some(_) => ("Заблокирована", blocked_short.as_deref().unwrap_or("—")),
    };
    let banner = design::auth_banner(ui, width, state.blocked.is_none(), title, scope);
    let detail = state.detail();
    if !detail.is_empty() {
        banner.on_hover_text(detail);
    }
}


struct State {
    scope: Option<Scope>,
    blocked: Option<String>,
    internal_project: bool,
    allow_internal: bool,
    scope_changed: bool,
}

impl State {
    fn authorized(&self) -> bool {
        self.blocked.is_none() && self.scope.is_some()
    }

    fn detail(&self) -> String {
        if let Some(reason) = &self.blocked {
            return reason.clone();
        }
        format!(
            "Проверяется только точное значение URL. DNS A/AAAA и TXT, затем один HTTPS HEAD \
             без редиректов. Scope: {}",
            self.scope
                .as_ref()
                .map(|scope| scope.value.as_str())
                .unwrap_or("—")
        )
    }
}


fn evaluate(app: &mut AuditUi) -> State {
    let internal_project = app.selected_project().is_some_and(|project| {
        matches!(
            project.kind,
            msp_audit_core::model::ProjectKind::Internal
                | msp_audit_core::model::ProjectKind::Mixed
        )
    });
    let normalized = normalize_target(TargetKind::Url, &app.website_audit.url).ok();
    let matching_scope = normalized.as_deref().and_then(|url| {
        app.scopes
            .iter()
            .find(|scope| scope.kind == TargetKind::Url && scope.value == url)
            .cloned()
    });
    let selected_scope_id = matching_scope.as_ref().map(|scope| scope.id.clone());
    let mut scope_changed = false;
    if app.website_audit.bound_scope_id != selected_scope_id {
        app.website_audit.bound_scope_id = selected_scope_id;
        app.website_audit.allow_internal = false;
        app.website_audit.result = None;
        scope_changed = true;
    }

    let blocked = if app.website_audit.url.trim().is_empty() {
        Some("Введите URL или выберите сохранённую URL-цель.".to_owned())
    } else if normalized.is_none() {
        Some("URL некорректен; сетевые запросы не выполняются.".to_owned())
    } else if let Some(scope) = &matching_scope {
        match (
            app.selected_client_id.as_deref(),
            app.selected_project_id.as_deref(),
        ) {
            (Some(client_id), Some(project_id)) => app
                .database
                .validate_website_audit_scope(
                    client_id,
                    project_id,
                    &scope.id,
                    &scope.value,
                    now_unix(),
                    internal_project && app.website_audit.allow_internal,
                )
                .err()
                .map(|error| error.to_string()),
            _ => Some("Сначала выберите клиента и проект.".to_owned()),
        }
    } else {
        Some(
            "Точного совпадения с URL-целью текущего проекта нет. Добавьте и авторизуйте URL \
             в «Проекты и цели»."
                .to_owned(),
        )
    };

    State {
        scope: matching_scope,
        blocked,
        internal_project,
        allow_internal: internal_project && app.website_audit.allow_internal,
        scope_changed,
    }
}


struct Figures {
    dns_lines: [(String, String); 2],
    dns_ok: bool,
    dns_note: String,
    http_lines: [(String, String); 2],
    http_ok: bool,
    http_note: String,
    tls_lines: [(String, String); 2],
    tls_ok: bool,
    tls_note: String,
    findings: usize,
    unavailable: usize,
    observations: usize,
    has_result: bool,
}

impl Figures {
    fn from(result: Option<&WebsiteAuditResult>) -> Self {
        let Some(result) = result else {
            return Self {
                dns_lines: [
                    ("A:".to_owned(), "—".to_owned()),
                    ("AAAA:".to_owned(), "—".to_owned()),
                ],
                dns_ok: false,
                dns_note: "Нет данных о разрешении".to_owned(),
                http_lines: [
                    ("".to_owned(), "—".to_owned()),
                    ("Headers:".to_owned(), "—".to_owned()),
                ],
                http_ok: false,
                http_note: "Проверка не запускалась".to_owned(),
                tls_lines: [
                    ("".to_owned(), "—".to_owned()),
                    ("Issuer:".to_owned(), "—".to_owned()),
                ],
                tls_ok: false,
                tls_note: "TLS не проверялся".to_owned(),
                findings: 0,
                unavailable: 0,
                observations: 0,
                has_result: false,
            };
        };

        let evidence = &result.evidence;
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for address in &evidence.resolved_addresses {
            match address {
                std::net::IpAddr::V4(_) => ipv4.push(address.to_string()),
                std::net::IpAddr::V6(_) => ipv6.push(address.to_string()),
            }
        }
        let short = |addresses: &[String]| match addresses.len() {
            0 => "—".to_owned(),
            1 => truncate_text(&addresses[0], 19),
            count => format!("{}  +{}", truncate_text(&addresses[0], 19), count - 1),
        };
        let dns_lines = if evidence.address_status == DnsAddressStatus::Literal {
            [
                (
                    "IP:".to_owned(),
                    short(
                        &evidence
                            .resolved_addresses
                            .iter()
                            .map(|address| address.to_string())
                            .collect::<Vec<_>>(),
                    ),
                ),
                ("Host:".to_owned(), truncate_text(&evidence.host, 22)),
            ]
        } else {
            [
                ("A:".to_owned(), short(&ipv4)),
                ("AAAA:".to_owned(), short(&ipv6)),
            ]
        };
        let dns_ok = matches!(
            evidence.address_status,
            DnsAddressStatus::Resolved | DnsAddressStatus::Literal
        );
        let dns_note = match evidence.address_status {
            DnsAddressStatus::Resolved => "Резолв успешно",
            DnsAddressStatus::Literal => "IP-литерал в URL",
            DnsAddressStatus::Unavailable => "Адреса не получены",
        }
        .to_owned();

        let (http_ok, http_note) = match &evidence.http {
            Some(response) => (
                true,
                if (300..=399).contains(&response.status) {
                    "Редирект не открывался"
                } else if matches!(response.status, 405 | 501) {
                    "HEAD не поддержан"
                } else {
                    "Без редиректов"
                }
                .to_owned(),
            ),
            None => (false, "Ответ не получен".to_owned()),
        };
        let http_lines = match &evidence.http {
            Some(response) => {
                let hsts = response
                    .headers
                    .iter()
                    .find(|header| header.name == "strict-transport-security")
                    .map(|header| truncate_text(&header.value, 18));
                let csp = response
                    .headers
                    .iter()
                    .any(|header| header.name == "content-security-policy");
                let second = match (hsts, csp) {
                    (Some(value), _) => ("HSTS:".to_owned(), value),
                    (None, true) => ("CSP:".to_owned(), "задан".to_owned()),
                    (None, false) => (
                        "Security:".to_owned(),
                        format!("{} / 7", response.headers.len()),
                    ),
                };
                [
                    (
                        "".to_owned(),
                        format!("{} {}", response.status, reason_phrase(response.status)),
                    ),
                    second,
                ]
            }
            None => [
                ("".to_owned(), "—".to_owned()),
                ("Headers:".to_owned(), "—".to_owned()),
            ],
        };

        let (tls_version, tls_ok, tls_note) = match &evidence.tls {
            Some(tls) => {
                let version = tls.version.clone().unwrap_or_else(|| "TLS".to_owned());
                let expired = tls
                    .certificate
                    .as_ref()
                    .is_some_and(|certificate| certificate.not_after < now_unix());
                (
                    version,
                    !expired,
                    if expired {
                        "Срок действия истёк"
                    } else {
                        "Сертификат действителен"
                    }
                    .to_owned(),
                )
            }
            None => ("—".to_owned(), false, "TLS не подтверждён".to_owned()),
        };
        let tls_lines = match &evidence.tls {
            Some(tls) => {
                let issuer = tls
                    .certificate
                    .as_ref()
                    .map(|certificate| distinct_name(&certificate.issuer))
                    .unwrap_or_else(|| "—".to_owned());
                [
                    ("".to_owned(), tls_version),
                    ("Issuer:".to_owned(), truncate_text(&issuer, 18)),
                ]
            }
            None => [
                ("".to_owned(), "—".to_owned()),
                ("Issuer:".to_owned(), "—".to_owned()),
            ],
        };

        let findings = result
            .checks
            .iter()
            .filter(|check| check.status == WebsiteAuditStatus::Finding)
            .count();
        let unavailable = result
            .checks
            .iter()
            .filter(|check| check.status == WebsiteAuditStatus::Unavailable)
            .count();
        let observations = result
            .checks
            .iter()
            .filter(|check| check.status == WebsiteAuditStatus::Observed)
            .count();

        Self {
            dns_lines,
            dns_ok,
            dns_note,
            http_lines,
            http_ok,
            http_note,
            tls_lines,
            tls_ok,
            tls_note,
            findings,
            unavailable,
            observations,
            has_result: true,
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}


fn distinct_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return "—".to_owned();
    }
    for prefix in ["CN=", "O="] {
        if let Some(index) = trimmed.find(prefix) {
            let rest = &trimmed[index + prefix.len()..];
            let value = rest.split([',', '/']).next().unwrap_or(rest).trim();
            if !value.is_empty() {
                return value.to_owned();
            }
        }
    }
    trimmed.to_owned()
}

fn card_width(ui: &egui::Ui) -> (usize, f32) {
    let width = ui.available_width();
    if width < 820.0 {
        (1, width)
    } else {
        (3, (width - CARD_GAP * 2.0) / 3.0)
    }
}


fn row_height(count: usize, card_height: f32) -> f32 {
    if count == 1 {
        card_height * 3.0 + CARD_GAP * 2.0
    } else {
        card_height
    }
}


fn draw_service_cards(ui: &mut egui::Ui, figures: &Figures) {
    let (count, width) = card_width(ui);
    let (row, _) = ui.allocate_exact_size(
        Vec2::new(
            ui.available_width(),
            SERVICE_CARD_HEIGHT * count as f32 + CARD_GAP * (count as f32 - 1.0),
        ),
        Sense::hover(),
    );
    let cards = [
        ServiceCard {
            title: "DNS",
            icon: icons::cube,
            ok: figures.dns_ok,
            lines: figures.dns_lines.clone(),
            note: figures.dns_note.clone(),
        },
        ServiceCard {
            title: "HTTP",
            icon: icons::globe,
            ok: figures.http_ok,
            lines: figures.http_lines.clone(),
            note: figures.http_note.clone(),
        },
        ServiceCard {
            title: "TLS",
            icon: icons::lock,
            ok: figures.tls_ok,
            lines: figures.tls_lines.clone(),
            note: figures.tls_note.clone(),
        },
    ];
    for (index, card) in cards.iter().enumerate() {
        let y = if count == 1 {
            row.top() + index as f32 * (SERVICE_CARD_HEIGHT + CARD_GAP)
        } else {
            row.top()
        };
        let x = if count == 1 {
            row.left()
        } else {
            row.left() + index as f32 * (width + CARD_GAP)
        };
        let rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(width, SERVICE_CARD_HEIGHT));
        paint_service_card(ui, rect, card);
    }
}

struct ServiceCard {
    title: &'static str,
    icon: fn(&egui::Painter, Rect, Color32),
    ok: bool,
    lines: [(String, String); 2],
    note: String,
}

fn paint_service_card(ui: &mut egui::Ui, rect: Rect, card: &ServiceCard) {
    let painter = ui.painter();
    design::paint_card(
        painter,
        rect,
        [10.0, 10.0, 12.0, 0.0],
        design::SURFACE,
        design::LINE,
    );

    let title_anchor = Pos2::new(rect.left() + 27.0, rect.top() + 27.0);
    let icon_rect = Rect::from_center_size(title_anchor, Vec2::splat(20.0));
    (card.icon)(painter, icon_rect, design::WHITE);
    painter.text(
        Pos2::new(title_anchor.x + 22.0, title_anchor.y),
        Align2::LEFT_CENTER,
        card.title,
        design::text(14.5),
        design::WHITE,
    );

    design::paint_key_value(
        painter,
        Pos2::new(rect.left() + 18.0, rect.top() + 64.0),
        &card.lines[0].0,
        &card.lines[0].1,
        13.0,
    );
    design::paint_key_value(
        painter,
        Pos2::new(rect.left() + 18.0, rect.top() + 87.0),
        &card.lines[1].0,
        &card.lines[1].1,
        13.0,
    );

    design::hairline(
        painter,
        Pos2::new(rect.left() + 1.0, rect.top() + 119.0),
        Pos2::new(rect.right() - 1.0, rect.top() + 119.0),
    );
    design::paint_card_status(
        painter,
        Pos2::new(rect.left() + 25.0, rect.top() + 137.0),
        card.ok,
        &card.note,
    );
}


fn draw_metric_cards(ui: &mut egui::Ui, figures: &Figures) {
    let (count, width) = card_width(ui);
    let total = row_height(count, METRIC_CARD_HEIGHT);
    let (row, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), total), Sense::hover());
    let cards = [
        MetricCard {
            title: "Findings",
            icon: icons::flag,
            value: figures.findings.to_string(),
            caption: if figures.findings == 0 {
                "Нет находок"
            } else {
                "Требуют внимания"
            },
            mark: Watermark::Slashes(4),
            dim: !figures.has_result,
        },
        MetricCard {
            title: "Unavailable",
            icon: icons::info,
            value: figures.unavailable.to_string(),
            caption: if figures.unavailable == 0 {
                "Нет недоступных данных"
            } else {
                "Данных недостаточно"
            },
            mark: Watermark::Slashes(3),
            dim: !figures.has_result,
        },
        MetricCard {
            title: "Observations",
            icon: icons::info,
            value: figures.observations.to_string(),
            caption: "Дополнительные наблюдения",
            mark: Watermark::Bars,
            dim: !figures.has_result,
        },
    ];
    for (index, card) in cards.iter().enumerate() {
        let y = if count == 1 {
            row.top() + index as f32 * (METRIC_CARD_HEIGHT + CARD_GAP)
        } else {
            row.top()
        };
        let x = if count == 1 {
            row.left()
        } else {
            row.left() + index as f32 * (width + CARD_GAP)
        };
        let rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(width, METRIC_CARD_HEIGHT));
        paint_metric_card(ui, rect, card);
    }
}

enum Watermark {
    Slashes(usize),
    Bars,
}

struct MetricCard {
    title: &'static str,
    icon: fn(&egui::Painter, Rect, Color32),
    value: String,
    caption: &'static str,
    mark: Watermark,
    dim: bool,
}

fn paint_metric_card(ui: &mut egui::Ui, rect: Rect, card: &MetricCard) {
    let painter = ui.painter();
    design::paint_card(
        painter,
        rect,
        [10.0, 10.0, 12.0, 12.0],
        design::SURFACE,
        design::LINE,
    );

    let icon_anchor = Pos2::new(rect.left() + 26.0, rect.top() + 24.0);
    let icon_rect = Rect::from_center_size(icon_anchor, Vec2::splat(17.0));
    (card.icon)(painter, icon_rect, design::MUTED);
    painter.text(
        Pos2::new(icon_anchor.x + 20.0, icon_anchor.y),
        Align2::LEFT_CENTER,
        card.title,
        design::text(13.5),
        design::TEXT,
    );
    painter.text(
        Pos2::new(rect.left() + 20.0, rect.top() + 53.0),
        Align2::LEFT_CENTER,
        card.value.as_str(),
        design::display(34.0),
        if card.dim { design::DIM } else { design::WHITE },
    );
    painter.text(
        Pos2::new(rect.left() + 20.0, rect.top() + 81.0),
        Align2::LEFT_CENTER,
        card.caption,
        design::text(10.5),
        design::DIM,
    );

    let mark_rect = Rect::from_min_size(
        Pos2::new(rect.right() - 124.0, rect.bottom() - 44.0),
        Vec2::new(96.0, 30.0),
    );
    match card.mark {
        Watermark::Slashes(count) => {
            for index in 0..count {
                let x = mark_rect.left() + index as f32 * 16.0;
                painter.add(egui::Shape::convex_polygon(
                    vec![
                        Pos2::new(x, mark_rect.bottom()),
                        Pos2::new(x + 11.0, mark_rect.bottom()),
                        Pos2::new(x + 25.0, mark_rect.top()),
                        Pos2::new(x + 14.0, mark_rect.top()),
                    ],
                    Color32::from_rgb(38, 38, 38),
                    Stroke::NONE,
                ));
            }
        }
        Watermark::Bars => {
            let heights = [5.0_f32, 9.0, 14.0, 20.0, 26.0, 33.0, 37.0];
            let base = mark_rect.bottom();
            for (index, height) in heights.iter().enumerate() {
                let x = mark_rect.left() + 22.0 + index as f32 * 11.0;
                let color = if index + 3 >= heights.len() {
                    Color32::from_rgb(112, 112, 112)
                } else if index + 2 >= heights.len() {
                    Color32::from_rgb(70, 70, 70)
                } else {
                    Color32::from_rgb(42, 42, 42)
                };
                painter.rect_filled(
                    Rect::from_min_max(Pos2::new(x, base - height), Pos2::new(x + 5.0, base)),
                    CornerRadius::same(1),
                    color,
                );
            }
        }
    }
}


fn details(ui: &mut egui::Ui, result: &WebsiteAuditResult) {
    let evidence = &result.evidence;
    ui.columns(2, |columns| {
        details_panel(&mut columns[0], "DNS · A/AAAA", |ui| {
            let status = match evidence.address_status {
                DnsAddressStatus::Resolved => "имя разрешено",
                DnsAddressStatus::Literal => "в URL указан IP-литерал",
                DnsAddressStatus::Unavailable => "адрес не подтверждён",
            };
            ui.label(
                egui::RichText::new(format!("{} · {status}", evidence.host))
                    .font(design::mono(11.5))
                    .color(design::TEXT),
            );
            if evidence.resolved_addresses.is_empty() {
                ui.label(egui::RichText::new("Адреса не получены.").color(design::DIM));
            }
            for address in &evidence.resolved_addresses {
                let pinned = if Some(*address) == evidence.pinned_address {
                    " · закреплён"
                } else {
                    ""
                };
                ui.label(
                    egui::RichText::new(format!("{address}{pinned}"))
                        .font(design::mono(11.0))
                        .color(design::MUTED),
                );
            }
            ui.add_space(8.0);
            txt_records(ui, "TXT", &evidence.root_txt);
            txt_records(ui, "DMARC", &evidence.dmarc_txt);
        });

        details_panel(&mut columns[1], "HTTP · HEAD", |ui| {
            if let Some(response) = &evidence.http {
                ui.label(
                    egui::RichText::new(format!("HTTP {} · метод HEAD", response.status))
                        .font(design::mono(11.5))
                        .color(design::TEXT),
                );
                if (300..=399).contains(&response.status) {
                    ui.label(
                        egui::RichText::new("Redirect не открывался; другой URL не запрашивался.")
                            .font(design::text(11.0))
                            .color(design::DIM),
                    );
                }
                for header in &response.headers {
                    let suffix = if header.truncated {
                        " · сокращено"
                    } else {
                        ""
                    };
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!(
                                "{}: {}{}",
                                header.name, header.value, suffix
                            ))
                            .font(design::mono(10.5))
                            .color(design::MUTED),
                        )
                        .wrap(),
                    );
                }
                ui.label(
                    egui::RichText::new(
                        "Показаны только наблюдаемые headers; cookies и тело не сохраняются.",
                    )
                    .font(design::text(10.5))
                    .color(design::FAINT),
                );
            } else {
                ui.label(
                    egui::RichText::new("Подтверждённый HTTPS HEAD-ответ не получен.")
                        .color(design::MUTED),
                );
            }
        });
    });

    ui.add_space(12.0);
    ui.columns(2, |columns| {
        details_panel(&mut columns[0], "TLS · сертификат", |ui| {
            if let Some(tls) = &evidence.tls {
                ui.label(
                    egui::RichText::new(format!(
                        "Версия: {}",
                        tls.version.as_deref().unwrap_or("не предоставлена")
                    ))
                    .font(design::mono(11.0))
                    .color(design::TEXT),
                );
                if let Some(certificate) = &tls.certificate {
                    ui.label(
                        egui::RichText::new(format!("Subject: {}", certificate.subject))
                            .font(design::mono(10.5))
                            .color(design::MUTED),
                    );
                    ui.label(
                        egui::RichText::new(format!("Issuer: {}", certificate.issuer))
                            .font(design::mono(10.5))
                            .color(design::MUTED),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "Действителен: {} — {}",
                            format_unix(certificate.not_before),
                            format_unix(certificate.not_after)
                        ))
                        .font(design::text(10.5))
                        .color(design::DIM),
                    );
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!(
                                "SHA-256: {}",
                                certificate.sha256_fingerprint
                            ))
                            .font(design::mono(9.5))
                            .color(design::FAINT),
                        )
                        .wrap(),
                    );
                } else {
                    ui.label(
                        egui::RichText::new("Leaf-сертификат не получен или не разобран.")
                            .color(design::DIM),
                    );
                }
            } else {
                ui.label(
                    egui::RichText::new("TLS-соединение и сертификат не подтверждены.")
                        .color(design::MUTED),
                );
            }
        });

        details_panel(&mut columns[1], "Матрица проверок", |ui| {
            for check in &result.checks {
                let (label, inverted) = match check.status {
                    WebsiteAuditStatus::Passed => ("PASS", false),
                    WebsiteAuditStatus::Finding => ("FINDING", true),
                    WebsiteAuditStatus::Unavailable => ("NO DATA", false),
                    WebsiteAuditStatus::Observed => ("OBSERVED", false),
                };
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(check.check_id)
                                .font(design::mono(9.5))
                                .color(design::DIM),
                        );
                        ui.label(
                            egui::RichText::new(check.explanation.as_str())
                                .font(design::text(11.0))
                                .color(design::TEXT),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        design::tag(ui, label, inverted)
                    });
                });
                ui.add_space(4.0);
            }
        });
    });

    if let Some(notice) = evidence.notice {
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(notice_label(notice))
                .font(design::text(11.0))
                .color(design::MUTED),
        );
    }
}

fn details_panel(ui: &mut egui::Ui, title: &str, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(design::SURFACE)
        .stroke(Stroke::new(1.0, design::LINE))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.label(design::kicker_label(title, design::DIM));
            ui.add_space(8.0);
            add_contents(ui);
        });
}

fn txt_records(ui: &mut egui::Ui, label: &str, evidence: &msp_audit_core::network::DnsTxtEvidence) {
    ui.label(
        egui::RichText::new(format!("{label}: {}", txt_status(evidence.status)))
            .font(design::text(10.5))
            .color(design::DIM),
    );
    for record in &evidence.records {
        ui.add(
            egui::Label::new(
                egui::RichText::new(truncate_text(record, 96))
                    .font(design::mono(10.0))
                    .color(design::MUTED),
            )
            .wrap(),
        );
    }
}

fn txt_status(status: msp_audit_core::network::DnsTxtStatus) -> &'static str {
    match status {
        msp_audit_core::network::DnsTxtStatus::Records => "записи получены",
        msp_audit_core::network::DnsTxtStatus::NoRecords => "записей нет",
        msp_audit_core::network::DnsTxtStatus::Unavailable => "ответ не подтверждён",
        msp_audit_core::network::DnsTxtStatus::NotApplicable => "не применимо",
    }
}

fn notice_label(notice: WebsiteAuditNotice) -> &'static str {
    match notice {
        WebsiteAuditNotice::AddressResolutionUnavailable => {
            "HTTPS-запрос не выполнялся: A/AAAA-адрес не подтверждён."
        }
        WebsiteAuditNotice::AddressAnswerLimitExceeded => {
            "HTTPS-запрос заблокирован: DNS-ответ превышает лимит адресов."
        }
        WebsiteAuditNotice::RestrictedAddressBlocked => {
            "HTTPS-запрос заблокирован: адрес запрещён политикой проекта."
        }
        WebsiteAuditNotice::HttpsRequired => "HTTP/TLS-часть выполняется только для HTTPS-цели.",
        WebsiteAuditNotice::RequestTimedOut => "HTTPS HEAD превысил лимит времени.",
        WebsiteAuditNotice::HttpsRequestUnavailable => {
            "HTTPS/TLS-ответ не подтверждён; сертификат и headers недоступны."
        }
    }
}





#[doc(hidden)]
pub(crate) fn demo_result(scope_id: &str) -> WebsiteAuditResult {
    use msp_audit_core::network::{
        DnsPtrEvidence, DnsPtrStatus, DnsTxtEvidence, DnsTxtStatus, HttpResponseEvidence,
        ObservedHttpHeader, TlsCertificateEvidence, TlsEvidence, WebsiteAuditEvidence,
    };

    let now = now_unix();
    let evidence = WebsiteAuditEvidence {
        target_url: "https://example.com/".to_owned(),
        host: "example.com".to_owned(),
        address_status: DnsAddressStatus::Resolved,
        resolved_addresses: vec![
            "93.184.216.34".parse().expect("IPv4"),
            "2606:2800:220:1:248:1893:25c8:1946".parse().expect("IPv6"),
        ],
        pinned_address: Some("93.184.216.34".parse().expect("IPv4")),
        root_txt: DnsTxtEvidence {
            query_name: "example.com".to_owned(),
            status: DnsTxtStatus::Records,
            records: vec!["v=spf1 -all".to_owned()],
        },
        dmarc_txt: DnsTxtEvidence {
            query_name: "_dmarc.example.com".to_owned(),
            status: DnsTxtStatus::Records,
            records: vec!["v=DMARC1; p=reject; rua=mailto:dmarc@example.com".to_owned()],
        },
        http: Some(HttpResponseEvidence {
            status: 200,
            headers: vec![
                ObservedHttpHeader {
                    name: "strict-transport-security".to_owned(),
                    value: "max-age=31536000; includeSubDomains".to_owned(),
                    truncated: false,
                },
                ObservedHttpHeader {
                    name: "content-security-policy".to_owned(),
                    value: "default-src 'self'".to_owned(),
                    truncated: false,
                },
            ],
        }),
        tls: Some(TlsEvidence {
            version: Some("TLS 1.3".to_owned()),
            certificate: Some(TlsCertificateEvidence {
                subject: "CN=example.com".to_owned(),
                issuer: "C=US, O=Let's Encrypt, CN=R11".to_owned(),
                not_before: now - 30 * 86_400,
                not_after: now + 60 * 86_400,
                sha256_fingerprint: "A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90".to_owned(),
                self_signed: Some(false),
            }),
        }),
        ptr: DnsPtrEvidence {
            query_name: "93.184.216.34.in-addr.arpa.".to_owned(),
            status: DnsPtrStatus::Resolved,
            names: vec!["example.com".to_owned()],
        },
        tls_deep: None,
        notice: None,
        access_probes: Vec::new(),
    };
    let checks = crate::website_audit_analysis::analyze(&evidence, now, &[], &[], None);
    WebsiteAuditResult {
        scope_id: scope_id.to_owned(),
        evidence,
        checks,
        completed_at: now,
    }
}


pub(crate) fn render_scope_picker(app: &mut AuditUi, context: &egui::Context) {
    if !app.show_scope_picker {
        return;
    }
    let mut open = true;
    let mut selected = None;
    egui::Window::new("Сохранённые URL-цели")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(440.0)
        .show(context, |ui| {
            let scopes: Vec<&Scope> = app
                .scopes
                .iter()
                .filter(|scope| scope.kind == TargetKind::Url)
                .collect();
            if scopes.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "В текущем проекте нет сохранённых URL-целей. Добавьте цель \
                         в разделе «Клиенты → Проекты и цели».",
                    )
                    .color(design::MUTED),
                );
                return;
            }
            for scope in scopes {
                let current = app.website_audit.url == scope.value;
                let label = if current {
                    format!("●  {}", scope.value)
                } else {
                    format!("○  {}", scope.value)
                };
                if ui
                    .add_sized(
                        [ui.available_width(), 30.0],
                        egui::Button::new(
                            egui::RichText::new(label)
                                .font(design::mono(11.5))
                                .color(if current { design::WHITE } else { design::TEXT }),
                        )
                        .fill(if current {
                            design::SURFACE_HOVER
                        } else {
                            design::SURFACE
                        })
                        .stroke(Stroke::new(1.0, design::LINE)),
                    )
                    .clicked()
                {
                    selected = Some(scope.value.clone());
                }
            }
        });
    if let Some(value) = selected {
        app.website_audit.url = value;
        app.website_audit.result = None;
        app.show_scope_picker = false;
    }
    if !open {
        app.show_scope_picker = false;
    }
}
