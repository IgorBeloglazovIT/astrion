




use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontFamily, FontId, Margin, Pos2, Rect, Response, Sense,
    Stroke, StrokeKind, TextureHandle, TextureOptions, Vec2,
};

use crate::Section;






pub(crate) const BG: Color32 = Color32::from_rgb(5, 5, 5);

pub(crate) const BG_DEEP: Color32 = Color32::from_rgb(3, 3, 3);

pub(crate) const SIDEBAR: Color32 = Color32::from_rgb(10, 10, 10);

pub(crate) const SURFACE: Color32 = Color32::from_rgb(11, 11, 11);

pub(crate) const SURFACE_HOVER: Color32 = Color32::from_rgb(20, 20, 20);

pub(crate) const LINE: Color32 = Color32::from_rgb(31, 31, 31);

pub(crate) const LINE_SOFT: Color32 = Color32::from_rgb(23, 23, 23);

pub(crate) const LINE_BRIGHT: Color32 = Color32::from_rgb(62, 62, 62);

pub(crate) const TEXT: Color32 = Color32::from_rgb(214, 214, 214);

pub(crate) const WHITE: Color32 = Color32::from_rgb(244, 244, 244);

pub(crate) const MUTED: Color32 = Color32::from_rgb(150, 150, 150);

pub(crate) const DIM: Color32 = Color32::from_rgb(108, 108, 108);

pub(crate) const FAINT: Color32 = Color32::from_rgb(78, 78, 78);

pub(crate) const INK: Color32 = Color32::from_rgb(9, 9, 9);

pub(crate) const INK_DISABLED: Color32 = Color32::from_rgb(28, 28, 28);

pub(crate) const BUTTON: Color32 = Color32::from_rgb(213, 213, 213);

pub(crate) const BUTTON_HOVER: Color32 = Color32::from_rgb(241, 241, 241);

pub(crate) const BUTTON_OFF: Color32 = Color32::from_rgb(64, 64, 64);

const FONT_TEXT: &str = "astrion-text";
const FONT_DISPLAY: &str = "astrion-display";
const FONT_MONO: &str = "astrion-mono";

static FONTS_LOADED: AtomicBool = AtomicBool::new(false);

fn family_display() -> FontFamily {
    if FONTS_LOADED.load(Ordering::Relaxed) {
        FontFamily::Name("astrion-display".into())
    } else {
        FontFamily::Proportional
    }
}

fn family_text() -> FontFamily {
    FontFamily::Proportional
}

fn family_mono() -> FontFamily {
    FontFamily::Monospace
}


pub(crate) fn text(size: f32) -> FontId {
    FontId::new(size, family_text())
}


pub(crate) fn display(size: f32) -> FontId {
    FontId::new(size, family_display())
}


pub(crate) fn mono(size: f32) -> FontId {
    FontId::new(size, family_mono())
}





pub fn install_fonts(context: &egui::Context) {
    let Some(directory) = system_fonts_directory() else {
        return;
    };
    let semibold =
        read_font(&directory, "seguisb.ttf").or_else(|| read_font(&directory, "segoeuib.ttf"));
    let regular = read_font(&directory, "segoeui.ttf");
    let light = read_font(&directory, "segoeuisl.ttf");
    let mono_regular = read_font(&directory, "consola.ttf");
    let mono_bold = read_font(&directory, "consolab.ttf");

    if regular.is_none() || semibold.is_none() || mono_regular.is_none() {
        return;
    }

    let mut definitions = egui::FontDefinitions::default();
    let fallback_text = definitions
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let fallback_mono = definitions
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    let mut text_stack = Vec::new();
    let mut display_stack = Vec::new();
    let mut mono_stack = Vec::new();

    if let Some(bytes) = light {
        definitions.font_data.insert(
            FONT_TEXT.to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        text_stack.push(FONT_TEXT.to_owned());
    }
    if let Some(bytes) = regular {
        definitions.font_data.insert(
            format!("{FONT_TEXT}-regular"),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        text_stack.push(format!("{FONT_TEXT}-regular"));
    }
    if let Some(bytes) = semibold {
        definitions.font_data.insert(
            FONT_DISPLAY.to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        display_stack.push(FONT_DISPLAY.to_owned());
    }
    if let Some(bytes) = mono_regular {
        definitions.font_data.insert(
            FONT_MONO.to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        mono_stack.push(FONT_MONO.to_owned());
    }
    if let Some(bytes) = mono_bold {
        definitions.font_data.insert(
            format!("{FONT_MONO}-bold"),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        mono_stack.push(format!("{FONT_MONO}-bold"));
    }

    text_stack.extend(fallback_text.iter().cloned());
    display_stack.extend(fallback_text);
    mono_stack.extend(fallback_mono);

    definitions
        .families
        .insert(FontFamily::Proportional, text_stack);
    definitions
        .families
        .insert(FontFamily::Monospace, mono_stack);
    definitions
        .families
        .insert(FontFamily::Name("astrion-display".into()), display_stack);

    context.set_fonts(definitions);
    FONTS_LOADED.store(true, Ordering::Relaxed);
}

fn system_fonts_directory() -> Option<PathBuf> {
    let windows = std::env::var_os("WINDIR")?;
    let directory = PathBuf::from(windows).join("Fonts");
    directory.is_dir().then_some(directory)
}

fn read_font(directory: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    std::fs::read(directory.join(name)).ok()
}









pub(crate) fn chamfered(rect: Rect, cuts: [f32; 4]) -> Vec<Pos2> {
    let [lt, rt, rb, lb] = cuts;
    vec![
        Pos2::new(rect.left() + lt, rect.top()),
        Pos2::new(rect.right() - rt, rect.top()),
        Pos2::new(rect.right(), rect.top() + rt),
        Pos2::new(rect.right(), rect.bottom() - rb),
        Pos2::new(rect.right() - rb, rect.bottom()),
        Pos2::new(rect.left() + lb, rect.bottom()),
        Pos2::new(rect.left(), rect.bottom() - lb),
        Pos2::new(rect.left(), rect.top() + lt),
    ]
}


pub(crate) fn paint_card(
    painter: &egui::Painter,
    rect: Rect,
    cuts: [f32; 4],
    fill: Color32,
    border: Color32,
) {
    let points = chamfered(rect, cuts);
    painter.add(egui::Shape::convex_polygon(
        points.clone(),
        fill,
        Stroke::NONE,
    ));
    painter.add(egui::Shape::closed_line(points, Stroke::new(1.0, border)));
    let [lt, rt, ..] = cuts;
    painter.line_segment(
        [
            Pos2::new(rect.left() + lt, rect.top() + 0.5),
            Pos2::new(rect.right() - rt, rect.top() + 0.5),
        ],
        Stroke::new(1.0, LINE_BRIGHT),
    );
}


pub(crate) fn hairline(painter: &egui::Painter, from: Pos2, to: Pos2) {
    painter.line_segment([from, to], Stroke::new(1.0, LINE_SOFT));
}


fn rotated(vector: Vec2, angle: f32) -> Vec2 {
    let (sin, cos) = angle.sin_cos();
    Vec2::new(
        vector.x * cos - vector.y * sin,
        vector.x * sin + vector.y * cos,
    )
}






pub(crate) fn screen_header(ui: &mut egui::Ui, kicker: &str, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 14.0;
        ui.label(
            egui::RichText::new(kicker)
                .font(text(10.0))
                .extra_letter_spacing(1.7)
                .color(FAINT),
        );
        let (rect, _) = ui.allocate_exact_size(Vec2::new(140.0, 1.0), Sense::hover());
        ui.painter().line_segment(
            [
                Pos2::new(rect.left(), rect.center().y),
                Pos2::new(rect.left() + 120.0, rect.center().y),
            ],
            Stroke::new(1.0, LINE),
        );
    });
    ui.add_space(12.0);
    ui.label(egui::RichText::new(title).font(display(38.0)).color(WHITE));
    if !subtitle.is_empty() {
        ui.add_space(4.0);
        ui.label(egui::RichText::new(subtitle).font(text(14.0)).color(MUTED));
    }
    ui.add_space(22.0);
}


pub(crate) fn kicker_label(text_value: &str, color: Color32) -> egui::RichText {
    egui::RichText::new(text_value)
        .font(text(9.5))
        .extra_letter_spacing(1.5)
        .color(color)
}


pub(crate) fn tag(ui: &mut egui::Ui, label: &str, inverted: bool) {
    let (fill, stroke, color) = if inverted {
        (WHITE, Stroke::new(1.0, WHITE), INK)
    } else {
        (SURFACE, Stroke::new(1.0, LINE), TEXT)
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(label)
                    .font(mono(9.0))
                    .extra_letter_spacing(0.8)
                    .color(color),
            );
        });
}





pub(crate) mod icons {
    use super::*;

    fn strokes(painter: &egui::Painter, points: &[Pos2], color: Color32, width: f32) {
        painter.add(egui::Shape::line(
            points.to_vec(),
            Stroke::new(width, color),
        ));
    }


    pub(crate) fn target(painter: &egui::Painter, rect: Rect, color: Color32) {
        let center = rect.center();
        let radius = rect.width().min(rect.height()) * 0.34;
        let width = (rect.width() * 0.075).max(1.1);
        painter.circle_stroke(center, radius, Stroke::new(width, color));
        painter.circle_stroke(center, radius * 0.42, Stroke::new(width * 0.85, color));
        for index in 0..4 {
            let angle = std::f32::consts::FRAC_PI_2 * index as f32;
            let inner = radius * 0.62;
            let outer = radius * 1.22;
            painter.line_segment(
                [
                    center + Vec2::angled(angle) * inner,
                    center + Vec2::angled(angle) * outer,
                ],
                Stroke::new(width, color),
            );
        }
    }


    pub(crate) fn layers(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.075).max(1.1);
        let half_width = rect.width() * 0.36;
        let half_height = rect.height() * 0.14;
        for index in 0..3 {
            let center = Pos2::new(
                rect.center().x,
                rect.top() + rect.height() * (0.30 + index as f32 * 0.21),
            );
            let points = vec![
                Pos2::new(center.x, center.y - half_height),
                Pos2::new(center.x + half_width, center.y),
                Pos2::new(center.x, center.y + half_height),
                Pos2::new(center.x - half_width, center.y),
                Pos2::new(center.x, center.y - half_height),
            ];
            strokes(painter, &points, color, width);
        }
    }


    pub(crate) fn bars(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.075).max(1.1);
        let left = rect.left() + rect.width() * 0.16;
        let bottom = rect.bottom() - rect.height() * 0.14;
        for (index, height) in [0.34_f32, 0.58, 0.82].iter().enumerate() {
            let x = left + rect.width() * 0.25 * index as f32;
            painter.line_segment(
                [
                    Pos2::new(x, bottom),
                    Pos2::new(x, bottom - rect.height() * height),
                ],
                Stroke::new(width * 1.4, color),
            );
        }
    }


    pub(crate) fn gear(painter: &egui::Painter, rect: Rect, color: Color32) {
        let center = rect.center();
        let radius = rect.width().min(rect.height()) * 0.30;
        let width = (rect.width() * 0.075).max(1.1);
        painter.circle_stroke(center, radius, Stroke::new(width, color));
        painter.circle_stroke(center, radius * 0.36, Stroke::new(width * 0.9, color));
        for index in 0..8 {
            let angle = std::f32::consts::TAU * index as f32 / 8.0;
            painter.line_segment(
                [
                    center + Vec2::angled(angle) * (radius * 1.06),
                    center + Vec2::angled(angle) * (radius * 1.40),
                ],
                Stroke::new(width * 1.25, color),
            );
        }
    }


    pub(crate) fn cube(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.075).max(1.0);
        let center = rect.center();
        let w = rect.width() * 0.34;
        let h = rect.height() * 0.36;
        let top = Pos2::new(center.x, center.y - h);
        let upper = Pos2::new(center.x + w, center.y - h * 0.42);
        let right = Pos2::new(center.x + w, center.y + h * 0.44);
        let bottom = Pos2::new(center.x, center.y + h);
        let left_low = Pos2::new(center.x - w, center.y + h * 0.44);
        let left_up = Pos2::new(center.x - w, center.y - h * 0.42);
        painter.add(egui::Shape::closed_line(
            vec![top, upper, right, bottom, left_low, left_up],
            Stroke::new(width, color),
        ));
        painter.line_segment([top, center], Stroke::new(width * 0.85, color));
        painter.line_segment(
            [center, Pos2::new(center.x + w, center.y - h * 0.42)],
            Stroke::new(width * 0.85, color),
        );
        painter.line_segment(
            [center, Pos2::new(center.x - w, center.y - h * 0.42)],
            Stroke::new(width * 0.85, color),
        );
        painter.line_segment(
            [center, Pos2::new(center.x, center.y + h)],
            Stroke::new(width * 0.85, color),
        );
    }


    pub(crate) fn globe(painter: &egui::Painter, rect: Rect, color: Color32) {
        let center = rect.center();
        let radius = rect.width().min(rect.height()) * 0.38;
        let width = (rect.width() * 0.075).max(1.0);
        painter.circle_stroke(center, radius, Stroke::new(width, color));
        painter.add(egui::Shape::closed_line(
            ellipse_points(center, radius, radius * 0.42, 0.0, 48),
            Stroke::new(width, color),
        ));
        painter.add(egui::Shape::closed_line(
            ellipse_points(center, radius * 0.42, radius, 0.0, 48),
            Stroke::new(width, color),
        ));
    }


    pub(crate) fn lock(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.075).max(1.0);
        let body = Rect::from_center_size(
            Pos2::new(rect.center().x, rect.center().y + rect.height() * 0.12),
            Vec2::new(rect.width() * 0.52, rect.height() * 0.38),
        );
        painter.rect_stroke(
            body,
            CornerRadius::same(2),
            Stroke::new(width, color),
            StrokeKind::Inside,
        );
        let shackle = Rect::from_center_size(
            Pos2::new(rect.center().x, body.top() - rect.height() * 0.10),
            Vec2::new(rect.width() * 0.32, rect.height() * 0.34),
        );
        let points = arc_points(shackle.center(), shackle.width() * 0.5, 0.0, 180.0, 24);
        painter.add(egui::Shape::line(points, Stroke::new(width, color)));
    }


    pub(crate) fn flag(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.08).max(1.0);
        let left = rect.left() + rect.width() * 0.30;
        let top = rect.top() + rect.height() * 0.16;
        let bottom = rect.bottom() - rect.height() * 0.14;
        painter.line_segment(
            [Pos2::new(left, top), Pos2::new(left, bottom)],
            Stroke::new(width * 1.2, color),
        );
        painter.add(egui::Shape::convex_polygon(
            vec![
                Pos2::new(left + width, top),
                Pos2::new(left + rect.width() * 0.48, top + rect.height() * 0.10),
                Pos2::new(left + width, top + rect.height() * 0.26),
            ],
            color,
            Stroke::NONE,
        ));
    }


    pub(crate) fn info(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.075).max(1.0);
        painter.circle_stroke(
            rect.center(),
            rect.width().min(rect.height()) * 0.40,
            Stroke::new(width, color),
        );
        let center = rect.center();
        painter.circle_filled(
            Pos2::new(center.x, center.y - rect.height() * 0.15),
            width * 0.85,
            color,
        );
        painter.line_segment(
            [
                Pos2::new(center.x, center.y - rect.height() * 0.02),
                Pos2::new(center.x, center.y + rect.height() * 0.18),
            ],
            Stroke::new(width * 1.1, color),
        );
    }


    pub(crate) fn link(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.07).max(1.1);
        let center = rect.center();
        let offset = rect.width() * 0.10;
        for mirror in [-1.0_f32, 1.0] {
            let arc_center = center + Vec2::new(offset * mirror, 0.0);
            let points = arc_points(arc_center, rect.width() * 0.24, 40.0, 220.0, 20)
                .into_iter()
                .map(|point| Pos2::new(center.x + (point.x - center.x) * 0.9, point.y))
                .collect();
            painter.add(egui::Shape::line(points, Stroke::new(width, color)));
        }
    }


    pub(crate) fn play(painter: &egui::Painter, rect: Rect, color: Color32) {
        painter.add(egui::Shape::convex_polygon(
            vec![
                Pos2::new(
                    rect.left() + rect.width() * 0.24,
                    rect.top() + rect.height() * 0.18,
                ),
                Pos2::new(rect.left() + rect.width() * 0.82, rect.center().y),
                Pos2::new(
                    rect.left() + rect.width() * 0.24,
                    rect.bottom() - rect.height() * 0.18,
                ),
            ],
            color,
            Stroke::NONE,
        ));
    }


    pub(crate) fn check_circle(painter: &egui::Painter, rect: Rect, color: Color32) {
        painter.circle_filled(rect.center(), rect.width().min(rect.height()) * 0.5, color);
        let check = vec![
            Pos2::new(rect.left() + rect.width() * 0.26, rect.center().y),
            Pos2::new(
                rect.left() + rect.width() * 0.43,
                rect.center().y + rect.height() * 0.17,
            ),
            Pos2::new(
                rect.left() + rect.width() * 0.75,
                rect.center().y - rect.height() * 0.18,
            ),
        ];
        painter.add(egui::Shape::line(check, Stroke::new(1.4, BG)));
    }


    pub(crate) fn empty_circle(painter: &egui::Painter, rect: Rect, color: Color32) {
        painter.circle_stroke(
            rect.center(),
            rect.width().min(rect.height()) * 0.42,
            Stroke::new(1.0, color),
        );
    }


    pub(crate) fn chevron_down(painter: &egui::Painter, rect: Rect, color: Color32, open: bool) {
        let direction = if open { -1.0 } else { 1.0 };
        let width = (rect.width() * 0.09).max(1.1);
        let center = rect.center();
        let half = rect.width() * 0.16;
        painter.add(egui::Shape::line(
            vec![
                Pos2::new(center.x - half, center.y - direction * half * 0.5),
                Pos2::new(center.x, center.y + direction * half * 0.5),
                Pos2::new(center.x + half, center.y - direction * half * 0.5),
            ],
            Stroke::new(width, color),
        ));
    }


    pub(crate) fn warning(painter: &egui::Painter, rect: Rect, color: Color32) {
        let width = (rect.width() * 0.075).max(1.0);
        painter.add(egui::Shape::closed_line(
            vec![
                Pos2::new(rect.center().x, rect.top() + rect.height() * 0.10),
                Pos2::new(
                    rect.right() - rect.width() * 0.12,
                    rect.bottom() - rect.height() * 0.12,
                ),
                Pos2::new(
                    rect.left() + rect.width() * 0.12,
                    rect.bottom() - rect.height() * 0.12,
                ),
            ],
            Stroke::new(width, color),
        ));
        painter.line_segment(
            [
                Pos2::new(rect.center().x, rect.top() + rect.height() * 0.36),
                Pos2::new(rect.center().x, rect.top() + rect.height() * 0.62),
            ],
            Stroke::new(width * 1.1, color),
        );
        painter.circle_filled(
            Pos2::new(rect.center().x, rect.top() + rect.height() * 0.74),
            width * 0.75,
            color,
        );
    }

    fn ellipse_points(
        center: Pos2,
        radius_x: f32,
        radius_y: f32,
        rotation: f32,
        steps: usize,
    ) -> Vec<Pos2> {
        (0..=steps)
            .map(|index| {
                let angle = std::f32::consts::TAU * index as f32 / steps as f32;
                center
                    + rotated(
                        Vec2::new(radius_x * angle.cos(), radius_y * angle.sin()),
                        rotation,
                    )
            })
            .collect()
    }

    fn arc_points(
        center: Pos2,
        radius: f32,
        from_degrees: f32,
        to_degrees: f32,
        steps: usize,
    ) -> Vec<Pos2> {
        (0..=steps)
            .map(|index| {
                let angle = from_degrees.to_radians()
                    + (to_degrees - from_degrees).to_radians() * index as f32 / steps as f32;
                center + Vec2::new(radius * angle.cos(), radius * angle.sin())
            })
            .collect()
    }
}


pub(crate) fn logo_mark(painter: &egui::Painter, rect: Rect, color: Color32) {
    let scale = rect.height() / 100.0;
    let point = |x: f32, y: f32| Pos2::new(rect.left() + x * scale, rect.top() + y * scale);

    let center_x = rect.width() * 0.5;
    let center_y = rect.height() * 0.52;
    let radius_x = rect.width() * 0.47;
    let radius_y = rect.height() * 0.21;
    let rotation = -0.48_f32;
    let orbit: Vec<Pos2> = (0..=48)
        .map(|step| {
            let angle = std::f32::consts::TAU * step as f32 / 48.0 + rotation;
            Pos2::new(
                rect.left() + center_x + radius_x * angle.cos(),
                rect.top() + center_y + radius_y * angle.sin(),
            )
        })
        .collect();
    painter.add(egui::Shape::line(
        orbit,
        Stroke::new((rect.height() * 0.075).max(1.4), color),
    ));

    painter.add(egui::Shape::convex_polygon(
        vec![
            point(11.0, 96.0),
            point(35.0, 8.0),
            point(43.0, 8.0),
            point(23.0, 96.0),
        ],
        color,
        Stroke::NONE,
    ));
    painter.add(egui::Shape::convex_polygon(
        vec![
            point(36.0, 8.0),
            point(44.0, 8.0),
            point(70.0, 96.0),
            point(59.0, 96.0),
        ],
        color,
        Stroke::NONE,
    ));
    painter.add(egui::Shape::convex_polygon(
        vec![
            point(24.0, 62.0),
            point(57.0, 62.0),
            point(57.0, 70.0),
            point(24.0, 70.0),
        ],
        color,
        Stroke::NONE,
    ));
}






pub(crate) fn title_bar(context: &egui::Context) {
    egui::TopBottomPanel::top("astrion_title_bar")
        .exact_height(44.0)
        .frame(egui::Frame::NONE.fill(BG))
        .show_separator_line(false)
        .show(context, |ui| {
            let rect = ui.max_rect();
            let painter = ui.painter();
            painter.line_segment(
                [
                    Pos2::new(rect.left(), rect.bottom() - 0.5),
                    Pos2::new(rect.right(), rect.bottom() - 0.5),
                ],
                Stroke::new(1.0, LINE_SOFT),
            );

            let brand_left = rect.left() + 22.0;
            let mark_rect = Rect::from_min_size(
                Pos2::new(brand_left, rect.top() + 13.0),
                Vec2::new(23.0, 18.0),
            );
            logo_mark(painter, mark_rect, WHITE);
            painter.text(
                Pos2::new(mark_rect.right() + 12.0, rect.center().y),
                Align2::LEFT_CENTER,
                "ASTRION",
                text(12.0),
                TEXT,
            );


            let button_width = 44.0;
            let close_rect = Rect::from_min_size(
                Pos2::new(rect.right() - button_width, rect.top()),
                Vec2::new(button_width, rect.height()),
            );
            let maximize_rect = close_rect.translate(Vec2::new(-button_width, 0.0));
            let minimize_rect = maximize_rect.translate(Vec2::new(-button_width, 0.0));
            let maximized = context
                .input(|input| input.viewport().maximized)
                .unwrap_or(false);

            for (id, button_rect, kind) in [
                ("minimize", minimize_rect, WindowButton::Minimize),
                ("maximize", maximize_rect, WindowButton::Maximize),
                ("close", close_rect, WindowButton::Close),
            ] {
                let response = ui.interact(
                    button_rect,
                    egui::Id::new(("astrion-window-button", id)),
                    Sense::click(),
                );
                if response.hovered() {
                    let color = if kind == WindowButton::Close {
                        Color32::from_rgb(24, 24, 24)
                    } else {
                        Color32::from_rgb(17, 17, 17)
                    };
                    ui.painter()
                        .rect_filled(button_rect, CornerRadius::ZERO, color);
                }
                paint_window_button(
                    ui.painter(),
                    button_rect,
                    kind,
                    maximized,
                    response.hovered(),
                );
                if response.clicked() {
                    match kind {
                        WindowButton::Minimize => {
                            context.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                        WindowButton::Maximize => {
                            context.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                        }
                        WindowButton::Close => {
                            context.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    }
                }
            }


            let drag_rect = Rect::from_min_max(
                Pos2::new(rect.left(), rect.top()),
                Pos2::new(minimize_rect.left(), rect.bottom()),
            );
            let drag = ui.interact(
                drag_rect,
                egui::Id::new("astrion-title-drag"),
                Sense::click_and_drag(),
            );
            if drag.drag_started() {
                context.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
            if drag.double_clicked() {
                context.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
            }
        });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WindowButton {
    Minimize,
    Maximize,
    Close,
}

fn paint_window_button(
    painter: &egui::Painter,
    rect: Rect,
    kind: WindowButton,
    maximized: bool,
    hovered: bool,
) {
    let color = if hovered {
        WHITE
    } else {
        Color32::from_rgb(176, 176, 176)
    };
    let center = rect.center();
    let half = 5.0;
    match kind {
        WindowButton::Minimize => {
            painter.line_segment(
                [
                    Pos2::new(center.x - half, center.y),
                    Pos2::new(center.x + half, center.y),
                ],
                Stroke::new(1.0, color),
            );
        }
        WindowButton::Maximize => {
            if maximized {
                let outer = Rect::from_center_size(center, Vec2::splat(half * 2.0));
                painter.rect_stroke(
                    outer.translate(Vec2::new(1.0, 1.0)),
                    CornerRadius::ZERO,
                    Stroke::new(1.0, color),
                    StrokeKind::Inside,
                );
                painter.rect_stroke(
                    outer.translate(Vec2::new(-1.0, -1.0)),
                    CornerRadius::ZERO,
                    Stroke::new(1.0, color),
                    StrokeKind::Inside,
                );
            } else {
                painter.rect_stroke(
                    Rect::from_center_size(center, Vec2::splat(half * 2.0)),
                    CornerRadius::ZERO,
                    Stroke::new(1.0, color),
                    StrokeKind::Inside,
                );
            }
        }
        WindowButton::Close => {
            painter.line_segment(
                [
                    Pos2::new(center.x - half, center.y - half),
                    Pos2::new(center.x + half, center.y + half),
                ],
                Stroke::new(1.0, color),
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + half, center.y - half),
                    Pos2::new(center.x - half, center.y + half),
                ],
                Stroke::new(1.0, color),
            );
        }
    }
}


pub(crate) fn resize_edges(context: &egui::Context) {
    let maximized = context
        .input(|input| input.viewport().maximized)
        .unwrap_or(false);
    if maximized {
        return;
    }
    let Some(pointer) = context.input(|input| input.pointer.latest_pos()) else {
        return;
    };
    let screen = context.screen_rect();
    let grip = 5.0;
    let near_left = pointer.x <= screen.left() + grip;
    let near_right = pointer.x >= screen.right() - grip;
    let near_top = pointer.y <= screen.top() + grip;
    let near_bottom = pointer.y >= screen.bottom() - grip;
    if !(near_left || near_right || near_top || near_bottom) {
        return;
    }
    let direction = match (near_left, near_right, near_top, near_bottom) {
        (true, _, true, _) => egui::ResizeDirection::NorthWest,
        (_, true, true, _) => egui::ResizeDirection::NorthEast,
        (true, _, _, true) => egui::ResizeDirection::SouthWest,
        (_, true, _, true) => egui::ResizeDirection::SouthEast,
        (true, ..) => egui::ResizeDirection::West,
        (_, true, ..) => egui::ResizeDirection::East,
        (.., true, _) => egui::ResizeDirection::North,
        (.., true) => egui::ResizeDirection::South,
        _ => return,
    };
    context.set_cursor_icon(match direction {
        egui::ResizeDirection::NorthWest | egui::ResizeDirection::SouthEast => {
            egui::CursorIcon::ResizeNwSe
        }
        egui::ResizeDirection::NorthEast | egui::ResizeDirection::SouthWest => {
            egui::CursorIcon::ResizeNeSw
        }
        egui::ResizeDirection::North | egui::ResizeDirection::South => {
            egui::CursorIcon::ResizeVertical
        }
        _ => egui::CursorIcon::ResizeHorizontal,
    });
    if context.input(|input| input.pointer.primary_pressed()) {
        context.send_viewport_cmd(egui::ViewportCommand::BeginResize(direction));
    }
}






pub(crate) fn sidebar(context: &egui::Context, current: crate::Screen) -> Option<crate::Screen> {
    let mut selected = None;
    egui::SidePanel::left("astrion_navigation")
        .resizable(false)
        .exact_width(198.0)
        .frame(egui::Frame::NONE.fill(SIDEBAR))
        .show_separator_line(false)
        .show(context, |ui| {
            let rect = ui.max_rect();
            let painter = ui.painter();
            painter.line_segment(
                [
                    Pos2::new(rect.right() - 0.5, rect.top()),
                    Pos2::new(rect.right() - 0.5, rect.bottom()),
                ],
                Stroke::new(1.0, LINE_SOFT),
            );

            let logo_rect = Rect::from_center_size(
                Pos2::new(rect.center().x, rect.top() + 66.0),
                Vec2::new(108.0, 64.0),
            );
            logo_mark(painter, logo_rect, WHITE);

            let mut y = rect.top() + 148.0;
            let active_section = Section::from_screen(current);
            for section in Section::ALL {
                let item_rect =
                    Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), 54.0));
                let active = section == active_section;
                let response = ui.interact(
                    item_rect,
                    egui::Id::new(("astrion-nav", section.label())),
                    Sense::click(),
                );
                if active {
                    paint_active_nav(painter, item_rect);
                } else if response.hovered() {
                    painter.rect_filled(
                        Rect::from_min_max(
                            Pos2::new(rect.left() + 8.0, item_rect.top()),
                            Pos2::new(rect.right() - 8.0, item_rect.bottom()),
                        ),
                        CornerRadius::same(6),
                        Color32::from_rgb(14, 14, 14),
                    );
                }
                let icon_color = if active { WHITE } else { MUTED };
                let icon_rect = Rect::from_min_size(
                    Pos2::new(rect.left() + 31.0, item_rect.top() + 17.0),
                    Vec2::splat(20.0),
                );
                match section {
                    Section::Analysis => icons::target(painter, icon_rect, icon_color),
                    Section::Clients => icons::layers(painter, icon_rect, icon_color),
                    Section::Reports => icons::bars(painter, icon_rect, icon_color),
                    Section::Settings => icons::gear(painter, icon_rect, icon_color),
                }
                painter.text(
                    Pos2::new(rect.left() + 77.0, item_rect.top() + 21.0),
                    Align2::LEFT_CENTER,
                    section.label(),
                    text(13.5),
                    if active { WHITE } else { TEXT },
                );
                painter.text(
                    Pos2::new(rect.left() + 77.0, item_rect.top() + 38.0),
                    Align2::LEFT_CENTER,
                    section.subtitle(),
                    text(10.5),
                    if active { MUTED } else { DIM },
                );
                if response.clicked() {
                    selected = Some(section.primary_screen());
                }

                y += 60.0;

                if active {
                    let mut sub_y = y;
                    let guide_x = rect.left() + 40.0;
                    let screens = section.screens();
                    painter.line_segment(
                        [
                            Pos2::new(guide_x, sub_y + 2.0),
                            Pos2::new(
                                guide_x,
                                sub_y + 24.0 * (screens.len().saturating_sub(1)) as f32,
                            ),
                        ],
                        Stroke::new(1.0, Color32::from_rgb(28, 28, 28)),
                    );
                    for &(screen, label) in screens {
                        let sub_rect = Rect::from_min_size(
                            Pos2::new(rect.left() + 56.0, sub_y),
                            Vec2::new(rect.width() - 72.0, 24.0),
                        );
                        let sub_response = ui.interact(
                            sub_rect,
                            egui::Id::new(("astrion-nav-sub", label)),
                            Sense::click(),
                        );
                        let is_current = screen == current;
                        if is_current {
                            painter.circle_filled(
                                Pos2::new(guide_x, sub_rect.center().y),
                                2.0,
                                WHITE,
                            );
                        }
                        painter.text(
                            Pos2::new(sub_rect.left(), sub_rect.center().y),
                            Align2::LEFT_CENTER,
                            label,
                            text(11.0),
                            if is_current {
                                WHITE
                            } else if sub_response.hovered() {
                                TEXT
                            } else {
                                DIM
                            },
                        );
                        if sub_response.clicked() {
                            selected = Some(screen);
                        }
                        sub_y += 24.0;
                    }
                    y = sub_y + 6.0;
                }
            }

            let bottom = rect.bottom();
            hairline(
                painter,
                Pos2::new(rect.left() + 28.0, bottom - 96.0),
                Pos2::new(rect.right() - 28.0, bottom - 96.0),
            );
            painter.circle_filled(Pos2::new(rect.left() + 31.0, bottom - 71.0), 2.6, WHITE);
            painter.text(
                Pos2::new(rect.left() + 44.0, bottom - 71.0),
                Align2::LEFT_CENTER,
                "Система",
                text(12.0),
                TEXT,
            );
            painter.text(
                Pos2::new(rect.left() + 31.0, bottom - 53.0),
                Align2::LEFT_CENTER,
                "Онлайн",
                text(11.0),
                DIM,
            );
            painter.text(
                Pos2::new(rect.left() + 31.0, bottom - 27.0),
                Align2::LEFT_CENTER,
                format!("v{}", env!("CARGO_PKG_VERSION")),
                text(9.5),
                FAINT,
            );
        });
    selected
}

fn paint_active_nav(painter: &egui::Painter, rect: Rect) {
    let fill = Rect::from_min_max(
        Pos2::new(rect.left() + 1.0, rect.top()),
        Pos2::new(rect.right() - 7.0, rect.bottom()),
    );
    painter.add(egui::Shape::convex_polygon(
        vec![
            Pos2::new(fill.left(), fill.top()),
            Pos2::new(fill.right() - 10.0, fill.top()),
            Pos2::new(fill.right(), fill.top() + 10.0),
            Pos2::new(fill.right(), fill.bottom() - 10.0),
            Pos2::new(fill.right() - 10.0, fill.bottom()),
            Pos2::new(fill.left(), fill.bottom()),
        ],
        Color32::from_rgb(22, 22, 22),
        Stroke::new(1.0, Color32::from_rgb(34, 34, 34)),
    ));
    painter.rect_filled(
        Rect::from_min_max(
            Pos2::new(rect.left(), rect.top()),
            Pos2::new(rect.left() + 3.0, rect.bottom()),
        ),
        CornerRadius {
            nw: 0,
            ne: 2,
            sw: 0,
            se: 2,
        },
        WHITE,
    );
}






pub(crate) struct StatusLine {
    pub(crate) text: String,
    pub(crate) detail: Option<String>,
    pub(crate) tone: StatusTone,
}


#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusTone {
    Idle,
    Busy,
    Success,
    Failure,
}


pub(crate) fn status_bar(context: &egui::Context, line: &StatusLine) {
    egui::TopBottomPanel::bottom("astrion_status")
        .exact_height(62.0)
        .frame(egui::Frame::NONE.fill(BG))
        .show_separator_line(false)
        .show(context, |ui| {
            let rect = ui.max_rect();
            let strip = Rect::from_min_max(
                Pos2::new(rect.left() + 4.0, rect.bottom() - 46.0),
                Pos2::new(rect.right() - 10.0, rect.bottom() - 16.0),
            );
            let painter = ui.painter();
            let radius = 14.0;
            let step_x = strip.left() + (strip.width() * 0.52).max(360.0);
            let lower_top = strip.top() + 21.0;

            let fill = Color32::from_rgb(7, 7, 7);
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(strip.left(), strip.top()),
                    Pos2::new(step_x, strip.bottom()),
                ),
                CornerRadius {
                    nw: radius as u8,
                    ne: 0,
                    sw: radius as u8,
                    se: 0,
                },
                fill,
            );
            painter.add(egui::Shape::convex_polygon(
                vec![
                    Pos2::new(step_x, strip.top()),
                    Pos2::new((step_x + 26.0).min(strip.right()), lower_top),
                    Pos2::new(strip.right(), lower_top),
                    Pos2::new(strip.right(), strip.bottom()),
                    Pos2::new(step_x, strip.bottom()),
                ],
                fill,
                Stroke::NONE,
            ));

            let outline = Color32::from_rgb(33, 33, 33);
            let mut top_points = arc(
                Pos2::new(strip.left() + radius, strip.top() + radius),
                radius,
                180.0,
                270.0,
                12,
            );
            top_points.push(Pos2::new(step_x, strip.top()));
            top_points.push(Pos2::new((step_x + 26.0).min(strip.right()), lower_top));
            top_points.push(Pos2::new(strip.right(), lower_top));
            painter.add(egui::Shape::line(top_points, Stroke::new(1.0, outline)));
            painter.line_segment(
                [
                    Pos2::new(strip.right(), lower_top),
                    Pos2::new(strip.right(), strip.bottom()),
                ],
                Stroke::new(1.0, outline),
            );
            painter.line_segment(
                [
                    Pos2::new(strip.right(), strip.bottom()),
                    Pos2::new(strip.left() + radius, strip.bottom()),
                ],
                Stroke::new(1.0, outline),
            );
            let left_points = arc(
                Pos2::new(strip.left() + radius, strip.bottom() - radius),
                radius,
                90.0,
                180.0,
                12,
            );
            painter.add(egui::Shape::line(left_points, Stroke::new(1.0, outline)));

            let dot_color = match line.tone {
                StatusTone::Idle => DIM,
                StatusTone::Busy => WHITE,
                StatusTone::Success => WHITE,
                StatusTone::Failure => WHITE,
            };
            let dot_center = Pos2::new(strip.left() + 22.0, strip.top() + 15.0);
            if line.tone == StatusTone::Failure {
                painter.circle_stroke(dot_center, 4.5, Stroke::new(1.0, WHITE));
                painter.circle_filled(dot_center, 1.6, WHITE);
            } else if line.tone == StatusTone::Busy {
                painter.circle_stroke(
                    dot_center,
                    4.0,
                    Stroke::new(1.0, Color32::from_rgb(90, 90, 90)),
                );
                painter.circle_filled(dot_center, 1.8, WHITE);
            } else {
                painter.circle_filled(dot_center, 3.0, dot_color);
            }
            painter.text(
                Pos2::new(strip.left() + 36.0, strip.top() + 15.0),
                Align2::LEFT_CENTER,
                line.text.as_str(),
                text(12.0),
                if line.tone == StatusTone::Idle {
                    MUTED
                } else {
                    TEXT
                },
            );
            if let Some(detail) = &line.detail {
                painter.text(
                    Pos2::new(strip.right() - 22.0, lower_top + 9.0),
                    Align2::RIGHT_CENTER,
                    detail,
                    mono(9.0),
                    FAINT,
                );
            }
            painter.line_segment(
                [
                    Pos2::new(strip.right() - 46.0, strip.bottom() - 5.0),
                    Pos2::new(strip.right() - 22.0, strip.bottom() - 5.0),
                ],
                Stroke::new(1.0, Color32::from_rgb(70, 70, 70)),
            );
        });
}

fn arc(center: Pos2, radius: f32, from: f32, to: f32, steps: usize) -> Vec<Pos2> {
    (0..=steps)
        .map(|index| {
            let angle = (from + (to - from) * index as f32 / steps as f32).to_radians();
            center + Vec2::new(radius * angle.cos(), radius * angle.sin())
        })
        .collect()
}






#[derive(Default)]
pub(crate) struct Backdrop {
    globe: Option<TextureHandle>,
}

impl Backdrop {

    pub(crate) fn paint(&mut self, ui: &egui::Ui) {
        let rect = ui.max_rect();
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::ZERO, BG_DEEP);

        let width = rect.width().max(760.0);
        let radius = (width * 0.30).clamp(240.0, 520.0);
        let center = Pos2::new(rect.right() - radius * 0.16, rect.top() - radius * 0.10);




        let glow = Color32::from_rgba_premultiplied(2, 2, 2, 2);
        for index in 0..12 {
            let factor = index as f32 / 12.0;
            painter.circle_filled(center, radius * (1.02 + factor * 0.55), glow);
        }

        let texture = self
            .globe
            .get_or_insert_with(|| create_globe_texture(ui.ctx()));
        let globe_rect = Rect::from_center_size(center, Vec2::splat(radius * 2.0));
        painter.image(
            texture.id(),
            globe_rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );

        paint_orbits(painter, rect, center, radius);


        let fade_top = rect.top() + rect.height() * 0.38;
        let steps = 24;
        for index in 0..steps {
            let y0 = fade_top + (rect.bottom() - fade_top) * index as f32 / steps as f32;
            let y1 = fade_top + (rect.bottom() - fade_top) * (index + 1) as f32 / steps as f32;
            let alpha = (index as f32 / steps as f32 * 170.0) as u8;
            let value = (5.0 * alpha as f32 / 255.0) as u8;
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(rect.left(), y0), Pos2::new(rect.right(), y1)),
                CornerRadius::ZERO,
                Color32::from_rgba_premultiplied(value, value, value, alpha),
            );
        }
    }
}

fn paint_orbits(painter: &egui::Painter, rect: Rect, center: Pos2, radius: f32) {
    let faint = Color32::from_rgb(26, 26, 26);
    let dim = Color32::from_rgb(40, 40, 40);
    let orbit = |rx: f32, ry: f32, rotation: f32, from: f32, to: f32| -> Vec<Pos2> {
        let steps = 90;
        (0..=steps)
            .map(|index| {
                let angle = (from + (to - from) * index as f32 / steps as f32).to_radians();
                center + rotated(Vec2::new(rx * angle.cos(), ry * angle.sin()), rotation)
            })
            .collect()
    };
    painter.add(egui::Shape::line(
        orbit(radius * 1.18, radius * 0.46, -0.42, 118.0, 246.0),
        Stroke::new(1.0, faint),
    ));
    painter.add(egui::Shape::line(
        orbit(radius * 1.42, radius * 0.62, -0.42, 150.0, 232.0),
        Stroke::new(1.0, Color32::from_rgb(20, 20, 20)),
    ));
    painter.add(egui::Shape::line(
        orbit(radius * 0.52, radius * 1.16, 0.28, 96.0, 246.0),
        Stroke::new(1.0, faint),
    ));
    painter.add(egui::Shape::line(
        orbit(radius * 1.55, radius * 1.05, 0.05, 196.0, 268.0),
        Stroke::new(1.0, Color32::from_rgb(19, 19, 19)),
    ));

    for (position, radius_dot) in [
        (
            Pos2::new(rect.right() - radius * 1.12, rect.top() + radius * 0.24),
            2.6,
        ),
        (
            Pos2::new(rect.right() - radius * 1.22, rect.top() + radius * 0.86),
            1.8,
        ),
        (
            Pos2::new(rect.right() - radius * 0.28, rect.top() + radius * 1.32),
            1.6,
        ),
    ] {
        painter.circle_filled(position, radius_dot, dim);
    }
}


const GLOBE_TEXTURE: usize = 900;

fn create_globe_texture(context: &egui::Context) -> TextureHandle {
    let size = GLOBE_TEXTURE;
    let mut image = egui::ColorImage::new([size, size], Color32::TRANSPARENT);
    let center = size as f32 * 0.5;
    let radius = center * 0.985;


    let light = vec3(-0.55, 0.62, 0.56).normalized();
    let lat0 = 24.0_f32.to_radians();
    let lon0 = (-18.0_f32).to_radians();

    let spacing = 6.0_f32;
    let mut y = 0.0_f32;
    let mut row = 0usize;
    while y < size as f32 {
        let mut x = if row % 2 == 0 { 0.0 } else { spacing * 0.5 };
        while x < size as f32 {
            let nx = (x - center) / radius;
            let ny = -(y - center) / radius;
            let r2 = nx * nx + ny * ny;
            if r2 <= 1.0 {
                let nz = (1.0 - r2).sqrt();
                let normal = vec3(nx, ny, nz);
                let (lat, lon) = sphere_coordinates(normal, lat0, lon0);
                let land = sample_land(lat, lon);
                let diffuse = normal.dot(light).max(0.0);
                let rim = (1.0 - r2).max(0.0);
                let base = 0.10 + 0.90 * diffuse.powf(1.15);
                let brightness = base * (0.55 + 0.45 * rim);
                let alpha = if land {
                    (brightness * 160.0).clamp(0.0, 160.0)
                } else {
                    (brightness * 16.0).clamp(0.0, 16.0)
                };
                if alpha > 2.0 {
                    draw_dot(&mut image, x, y, alpha, if land { 1.05 } else { 0.7 });
                }
            }
            x += spacing;
        }
        y += spacing * 0.87;
        row += 1;
    }


    let mut y = 0.0_f32;
    while y < size as f32 {
        let mut x = 0.0_f32;
        while x < size as f32 {
            let nx = (x - center) / radius;
            let ny = -(y - center) / radius;
            let distance = (nx * nx + ny * ny).sqrt();
            if (0.94..1.06).contains(&distance) {
                let normal_z = (1.0 - (distance.min(1.0)).powi(2)).max(0.0).sqrt();
                let normal = vec3(nx, ny, normal_z).normalized();
                let lit = normal.dot(light).max(0.0).powf(2.2);
                let edge = 1.0 - ((distance - 1.0).abs() / 0.06).min(1.0);
                let alpha = lit * edge * 70.0;
                if alpha > 1.0 {
                    add_pixel(&mut image, x as usize, y as usize, alpha, 1.0);
                }
            }
            x += 1.0;
        }
        y += 1.0;
    }

    context.load_texture("astrion-globe", image, TextureOptions::LINEAR)
}

fn draw_dot(image: &mut egui::ColorImage, x: f32, y: f32, alpha: f32, radius: f32) {
    let extent = radius.ceil() as i32;
    let cx = x.round() as i32;
    let cy = y.round() as i32;
    for dy in -extent..=extent {
        for dx in -extent..=extent {
            let distance = ((dx * dx + dy * dy) as f32).sqrt();
            let weight = (radius + 0.5 - distance).clamp(0.0, 1.0);
            if weight <= 0.0 {
                continue;
            }
            add_pixel(
                image,
                (cx + dx) as usize,
                (cy + dy) as usize,
                alpha * weight,
                weight,
            );
        }
    }
}

fn add_pixel(image: &mut egui::ColorImage, x: usize, y: usize, alpha: f32, _weight: f32) {
    if x >= image.size[0] || y >= image.size[1] {
        return;
    }
    let value = alpha.clamp(0.0, 255.0) as u8;
    if value == 0 {
        return;
    }
    let index = y * image.size[0] + x;
    let previous = image.pixels[index];
    if previous.a() == 0 {
        image.pixels[index] = Color32::from_rgba_premultiplied(value, value, value, value);
    } else {
        let next = (previous.a() as f32 + value as f32 * 0.55).min(255.0) as u8;
        image.pixels[index] = Color32::from_rgba_premultiplied(next, next, next, next);
    }
}

#[derive(Clone, Copy)]
struct Vec3 {
    x: f32,
    y: f32,
    z: f32,
}

fn vec3(x: f32, y: f32, z: f32) -> Vec3 {
    Vec3 { x, y, z }
}

impl Vec3 {
    fn dot(self, other: Vec3) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    fn normalized(self) -> Vec3 {
        let length = (self.x * self.x + self.y * self.y + self.z * self.z).sqrt();
        vec3(self.x / length, self.y / length, self.z / length)
    }
}


fn sphere_coordinates(normal: Vec3, lat0: f32, lon0: f32) -> (f32, f32) {
    let (sin_lat, cos_lat) = lat0.sin_cos();
    let tilt_y = normal.y * cos_lat + normal.z * sin_lat;
    let tilt_z = -normal.y * sin_lat + normal.z * cos_lat;
    let (sin_lon, cos_lon) = lon0.sin_cos();
    let world_x = normal.x * cos_lon + tilt_z * sin_lon;
    let world_z = -normal.x * sin_lon + tilt_z * cos_lon;
    (tilt_y.clamp(-1.0, 1.0).asin(), world_x.atan2(world_z))
}

fn sample_land(lat: f32, lon: f32) -> bool {
    let u = ((lon + std::f32::consts::PI) / std::f32::consts::TAU).rem_euclid(1.0);
    let v = ((std::f32::consts::FRAC_PI_2 - lat) / std::f32::consts::PI).clamp(0.0, 0.999);
    let x = (u * crate::land_mask::WIDTH as f32) as usize;
    let y = (v * crate::land_mask::HEIGHT as f32) as usize;
    crate::land_mask::is_land(x, y)
}






pub(crate) fn primary_button(
    ui: &mut egui::Ui,
    size: Vec2,
    label: &str,
    enabled: bool,
    with_play: bool,
) -> Response {
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hovered = enabled && response.hovered();
    let fill = if !enabled {
        BUTTON_OFF
    } else if hovered {
        BUTTON_HOVER
    } else {
        BUTTON
    };
    let painter = ui.painter();
    painter.add(egui::Shape::convex_polygon(
        vec![
            Pos2::new(rect.left() + 2.0, rect.top()),
            Pos2::new(rect.right() - 14.0, rect.top()),
            Pos2::new(rect.right(), rect.top() + 14.0),
            Pos2::new(rect.right(), rect.bottom() - 14.0),
            Pos2::new(rect.right() - 14.0, rect.bottom()),
            Pos2::new(rect.left() + 2.0, rect.bottom()),
            Pos2::new(rect.left(), rect.bottom() - 2.0),
            Pos2::new(rect.left(), rect.top() + 2.0),
        ],
        fill,
        Stroke::NONE,
    ));

    let text_left = rect.left() + 44.0;
    if with_play {
        let play_rect = Rect::from_center_size(
            Pos2::new(rect.left() + 30.0, rect.center().y),
            Vec2::new(14.0, 15.0),
        );
        icons::play(painter, play_rect, INK);
    }
    painter.text(
        Pos2::new(text_left, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        text(13.5),
        if enabled { INK } else { INK_DISABLED },
    );
    if !enabled {
        painter.add(egui::Shape::convex_polygon(
            vec![
                Pos2::new(rect.left() + 2.0, rect.top()),
                Pos2::new(rect.right() - 14.0, rect.top()),
                Pos2::new(rect.right(), rect.top() + 14.0),
                Pos2::new(rect.right(), rect.bottom() - 14.0),
                Pos2::new(rect.right() - 14.0, rect.bottom()),
                Pos2::new(rect.left() + 2.0, rect.bottom()),
                Pos2::new(rect.left(), rect.bottom() - 2.0),
                Pos2::new(rect.left(), rect.top() + 2.0),
            ],
            Color32::from_rgba_premultiplied(5, 5, 5, 90),
            Stroke::NONE,
        ));
    }
    response
}


pub(crate) fn address_field(ui: &mut egui::Ui, size: Vec2, focused: bool) -> Rect {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    painter.add(egui::Shape::convex_polygon(
        vec![
            Pos2::new(rect.left() + 3.0, rect.top()),
            Pos2::new(rect.right() - 12.0, rect.top()),
            Pos2::new(rect.right(), rect.top() + 12.0),
            Pos2::new(rect.right(), rect.bottom() - 3.0),
            Pos2::new(rect.right() - 3.0, rect.bottom()),
            Pos2::new(rect.left() + 3.0, rect.bottom()),
            Pos2::new(rect.left(), rect.bottom() - 3.0),
            Pos2::new(rect.left(), rect.top() + 3.0),
        ],
        Color32::from_rgb(8, 8, 8),
        Stroke::new(
            1.0,
            if focused {
                Color32::from_rgb(70, 70, 70)
            } else {
                LINE
            },
        ),
    ));
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 26.0, rect.center().y),
        Vec2::splat(18.0),
    );
    icons::link(painter, icon_rect, MUTED);
    painter.line_segment(
        [
            Pos2::new(rect.left() + 50.0, rect.center().y - 12.0),
            Pos2::new(rect.left() + 50.0, rect.center().y + 12.0),
        ],
        Stroke::new(1.0, LINE),
    );

    for index in 0..3 {
        let offset = index as f32 * 7.0;
        let x = rect.right() - 54.0 + offset;
        painter.line_segment(
            [
                Pos2::new(x, rect.bottom() - 6.0),
                Pos2::new(x + 9.0, rect.bottom() - 15.0),
            ],
            Stroke::new(1.2, Color32::from_rgb(46, 46, 46)),
        );
    }
    rect
}


pub(crate) fn auth_banner(
    ui: &mut egui::Ui,
    width: f32,
    authorized: bool,
    title: &str,
    scope: &str,
) -> egui::Response {
    let height = 38.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.add(egui::Shape::convex_polygon(
        vec![
            Pos2::new(rect.left() + 8.0, rect.top()),
            Pos2::new(rect.right() - 26.0, rect.top()),
            Pos2::new(rect.right(), rect.top() + 12.0),
            Pos2::new(rect.right(), rect.bottom() - 6.0),
            Pos2::new(rect.right() - 6.0, rect.bottom()),
            Pos2::new(rect.left() + 8.0, rect.bottom()),
            Pos2::new(rect.left(), rect.bottom() - 8.0),
            Pos2::new(rect.left(), rect.top() + 8.0),
        ],
        Color32::from_rgb(10, 10, 10),
        Stroke::new(1.0, Color32::from_rgb(34, 34, 34)),
    ));
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 22.0, rect.center().y),
        Vec2::splat(17.0),
    );
    if authorized {
        icons::check_circle(painter, icon_rect, WHITE);
    } else {
        icons::warning(painter, icon_rect, MUTED);
    }
    let prefix_color = MUTED;
    let value_color = if authorized { WHITE } else { TEXT };
    let mut x = rect.left() + 40.0;
    for (prefix, value) in [("Авторизация:", title), ("Scope:", scope)] {
        painter.text(
            Pos2::new(x, rect.center().y),
            Align2::LEFT_CENTER,
            prefix,
            text(12.0),
            prefix_color,
        );
        x += measure(painter, prefix, text(12.0)) + 6.0;
        painter.text(
            Pos2::new(x, rect.center().y),
            Align2::LEFT_CENTER,
            value,
            text(12.0),
            value_color,
        );
        x += measure(painter, value, text(12.0)) + 22.0;
        if prefix == "Авторизация:" {
            painter.line_segment(
                [
                    Pos2::new(x - 12.0, rect.center().y - 10.0),
                    Pos2::new(x - 12.0, rect.center().y + 10.0),
                ],
                Stroke::new(1.0, LINE),
            );
        }
    }
    response
}


pub(crate) fn measure(painter: &egui::Painter, text_value: &str, font: FontId) -> f32 {
    painter
        .layout_no_wrap(text_value.to_owned(), font, Color32::PLACEHOLDER)
        .size()
        .x
}


pub(crate) fn paint_key_value(
    painter: &egui::Painter,
    position: Pos2,
    key: &str,
    value: &str,
    size: f32,
) {
    painter.text(position, Align2::LEFT_CENTER, key, mono(size), DIM);
    let offset = measure(painter, key, mono(size)) + 6.0;
    painter.text(
        Pos2::new(position.x + offset, position.y),
        Align2::LEFT_CENTER,
        value,
        mono(size),
        TEXT,
    );
}


pub(crate) fn paint_card_status(painter: &egui::Painter, position: Pos2, ok: bool, label: &str) {
    let icon_rect = Rect::from_center_size(position, Vec2::splat(15.0));
    if ok {
        icons::check_circle(painter, icon_rect, WHITE);
    } else {
        icons::empty_circle(painter, icon_rect, FAINT);
    }
    painter.text(
        Pos2::new(position.x + 13.0, position.y),
        Align2::LEFT_CENTER,
        label,
        text(11.5),
        MUTED,
    );
}


pub(crate) fn disclosure_row(ui: &mut egui::Ui, label: &str, open: bool) -> bool {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 40.0), Sense::click());
    let painter = ui.painter();
    hairline(
        painter,
        Pos2::new(rect.left(), rect.top()),
        Pos2::new(rect.right(), rect.top()),
    );
    painter.text(
        Pos2::new(rect.left() + 4.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        text(10.5),
        if response.hovered() { TEXT } else { MUTED },
    );
    let chevron = Rect::from_center_size(
        Pos2::new(rect.right() - 16.0, rect.center().y),
        Vec2::splat(16.0),
    );
    icons::chevron_down(
        painter,
        chevron,
        if response.hovered() { TEXT } else { DIM },
        open,
    );
    response.clicked()
}
