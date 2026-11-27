//! Adaptive TUI color themes (custom user `theme.toml`, Omarchy sync,
//! pywal/wallust, Onion Midnight, Tokyo Night, Catppuccin, and portable ANSI),
//! styling, log formatting, diagnostics, OSC 52 clipboard, and geometry helpers.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders};

use crate::ipc::{DaemonSnapshot, TunnelState};

use super::state::{LogFilterMode, UiApp};

pub(super) const LEFT_WIDTH: u16 = 43;

pub(super) const BUILTIN_THEME_CHOICES: [&str; 5] = [
    "auto",
    "onion-midnight",
    "tokyo-night",
    "catppuccin",
    "terminal-ansi",
];

#[derive(Debug, Clone)]
pub(super) struct Theme {
    pub label: String,
    pub is_ansi: bool,
    pub bg: Color,
    pub surface: Color,
    pub sel_bg: Color,
    pub fg: Color,
    pub dim: Color,
    pub border: Color,
    pub active_border: Color,
    pub accent: Color,
    pub cyan: Color,
    pub green: Color,
    pub yellow: Color,
    pub red: Color,
    pub badge_fg: Color,
    pub spark_down_low: (u8, u8, u8),
    pub spark_down_high: (u8, u8, u8),
    pub spark_up_low: (u8, u8, u8),
    pub spark_up_high: (u8, u8, u8),
}

impl Theme {
    pub fn base_style(&self) -> Style {
        Style::default().fg(self.fg).bg(self.bg)
    }

    pub fn surface_style(&self) -> Style {
        Style::default().fg(self.fg).bg(self.surface)
    }

    pub fn panel(&self, title: &str) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(format!(" {title} "))
            .style(self.base_style())
            .border_style(Style::default().fg(self.border).bg(self.bg))
            .title_style(
                Style::default()
                    .fg(self.accent)
                    .bg(self.bg)
                    .add_modifier(Modifier::BOLD),
            )
    }

    pub fn panel_focused(&self, title: &str) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(format!(" {title} "))
            .style(self.base_style())
            .border_style(Style::default().fg(self.active_border).bg(self.bg))
            .title_style(
                Style::default()
                    .fg(self.cyan)
                    .bg(self.bg)
                    .add_modifier(Modifier::BOLD),
            )
    }

    pub fn panel_surface(&self, title: &str) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(format!(" {title} "))
            .style(self.surface_style())
            .border_style(Style::default().fg(self.active_border).bg(self.surface))
            .title_style(
                Style::default()
                    .fg(self.cyan)
                    .bg(self.surface)
                    .add_modifier(Modifier::BOLD),
            )
    }

    pub fn onion_midnight() -> Self {
        Self::from_rgb(
            "onion-midnight".into(),
            (0x0B, 0x0E, 0x14),
            (0x12, 0x17, 0x22),
            (0x1B, 0x22, 0x34),
            (0xD8, 0xDE, 0xE9),
            (0x79, 0x86, 0x9E),
            (0x26, 0x30, 0x44),
            (0x56, 0xD4, 0xDD),
            (0xA6, 0x78, 0xF5),
            (0x56, 0xD4, 0xDD),
            (0x4A, 0xDE, 0x80),
            (0xF2, 0xB8, 0x4B),
            (0xF7, 0x76, 0x8E),
        )
    }

    pub fn tokyo_night() -> Self {
        Self::from_rgb(
            "tokyo-night".into(),
            (0x1A, 0x1B, 0x26),
            (0x24, 0x28, 0x3B),
            (0x2F, 0x35, 0x49),
            (0xC0, 0xCA, 0xF5),
            (0x73, 0x7A, 0xA2),
            (0x3B, 0x42, 0x61),
            (0x7A, 0xA2, 0xF7),
            (0xBB, 0x9A, 0xF7),
            (0x7D, 0xCF, 0xFF),
            (0x9E, 0xCE, 0x6A),
            (0xE0, 0xAF, 0x68),
            (0xF7, 0x76, 0x8E),
        )
    }

    pub fn catppuccin() -> Self {
        Self::from_rgb(
            "catppuccin".into(),
            (0x1E, 0x1E, 0x2E),
            (0x25, 0x25, 0x38),
            (0x31, 0x32, 0x44),
            (0xCD, 0xD6, 0xF4),
            (0x7F, 0x84, 0x9C),
            (0x45, 0x47, 0x5A),
            (0x89, 0xB4, 0xFA),
            (0xCB, 0xA6, 0xF7),
            (0x94, 0xE2, 0xD5),
            (0xA6, 0xE3, 0xA1),
            (0xF9, 0xE2, 0xAF),
            (0xF3, 0x8B, 0xA8),
        )
    }

    /// Uses standard 16 terminal colors and `Color::Reset` backgrounds so Torjet
    /// adapts seamlessly to any terminal emulator theme (light or dark) across any Linux distro.
    pub fn terminal_ansi() -> Self {
        Self {
            label: "terminal-ansi".into(),
            is_ansi: true,
            bg: Color::Reset,
            surface: Color::Reset,
            sel_bg: Color::DarkGray,
            fg: Color::Reset,
            dim: Color::DarkGray,
            border: Color::DarkGray,
            active_border: Color::Cyan,
            accent: Color::Magenta,
            cyan: Color::Cyan,
            green: Color::Green,
            yellow: Color::Yellow,
            red: Color::Red,
            badge_fg: Color::Black,
            spark_down_low: (0, 0, 0),
            spark_down_high: (0, 0, 0),
            spark_up_low: (0, 0, 0),
            spark_up_high: (0, 0, 0),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn from_rgb(
        label: String,
        bg: (u8, u8, u8),
        surface: (u8, u8, u8),
        sel_bg: (u8, u8, u8),
        fg: (u8, u8, u8),
        dim: (u8, u8, u8),
        border: (u8, u8, u8),
        active_border: (u8, u8, u8),
        accent: (u8, u8, u8),
        cyan: (u8, u8, u8),
        green: (u8, u8, u8),
        yellow: (u8, u8, u8),
        red: (u8, u8, u8),
    ) -> Self {
        let badge_fg = contrasting_text(cyan);
        Self {
            label,
            is_ansi: false,
            bg: rgb(bg),
            surface: rgb(surface),
            sel_bg: rgb(sel_bg),
            fg: rgb(fg),
            dim: rgb(dim),
            border: rgb(border),
            active_border: rgb(active_border),
            accent: rgb(accent),
            cyan: rgb(cyan),
            green: rgb(green),
            yellow: rgb(yellow),
            red: rgb(red),
            badge_fg,
            spark_down_low: accent,
            spark_down_high: green,
            spark_up_low: accent,
            spark_up_high: yellow,
        }
    }
}

fn rgb(c: (u8, u8, u8)) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

fn luminance(c: (u8, u8, u8)) -> f32 {
    (0.299 * c.0 as f32 + 0.587 * c.1 as f32 + 0.114 * c.2 as f32) / 255.0
}

fn contrasting_text(bg: (u8, u8, u8)) -> Color {
    if luminance(bg) > 0.45 {
        Color::Rgb(0x0B, 0x0E, 0x14)
    } else {
        Color::Rgb(0xF8, 0xFA, 0xFC)
    }
}

/// Resolves the active TUI theme without requiring any specific desktop or distro.
/// In `auto` mode, checks in priority order:
/// 1. `~/.config/torjet/theme.toml` (custom per-user theme on any Linux distro)
/// 2. `~/.config/omarchy/current/theme/colors.toml` (if Omarchy is installed)
/// 3. `~/.cache/wal/colors.json` (if pywal or wallust is used)
/// 4. Built-in `onion-midnight` fallback.
pub(super) fn resolve_theme(requested: &str) -> (Theme, String) {
    let norm = requested.trim().to_ascii_lowercase();
    let cfg_dirs = candidate_user_config_dirs();
    let cache_dirs = candidate_user_cache_dirs();

    let (theme, has_external) = match norm.as_str() {
        "onion-midnight" => (Theme::onion_midnight(), false),
        "tokyo-night" => (Theme::tokyo_night(), false),
        "catppuccin" => (Theme::catppuccin(), false),
        "terminal-ansi" | "ansi" => (Theme::terminal_ansi(), false),
        "custom" => match load_custom_user_theme(&cfg_dirs) {
            Some(t) => (t, true),
            None => (Theme::onion_midnight(), false),
        },
        "omarchy" => match load_omarchy_theme(&cfg_dirs) {
            Some(t) => (t, true),
            None => (Theme::onion_midnight(), false),
        },
        "pywal" | "wallust" => match load_pywal_theme(&cache_dirs) {
            Some(t) => (t, true),
            None => (Theme::onion_midnight(), false),
        },
        _ => {
            if let Some(t) = load_custom_user_theme(&cfg_dirs)
                .or_else(|| load_omarchy_theme(&cfg_dirs))
                .or_else(|| load_pywal_theme(&cache_dirs))
            {
                (t, true)
            } else {
                (Theme::onion_midnight(), false)
            }
        }
    };
    let stamp = if has_external || norm == "auto" || norm.is_empty() {
        external_theme_stamp(&cfg_dirs, &cache_dirs)
    } else {
        String::new()
    };
    (theme, stamp)
}

pub(super) fn auto_theme_stamp() -> String {
    external_theme_stamp(&candidate_user_config_dirs(), &candidate_user_cache_dirs())
}

fn external_theme_stamp(cfg_dirs: &[PathBuf], cache_dirs: &[PathBuf]) -> String {
    let mut parts = Vec::new();
    for dir in cfg_dirs {
        let custom = dir.join("torjet/theme.toml");
        if let Ok(m) = fs::metadata(&custom).and_then(|m| m.modified()) {
            parts.push(format!("custom:{m:?}"));
            break;
        }
    }
    for dir in cfg_dirs {
        let om = dir.join("omarchy/current");
        let gen = om.join("theme.generation");
        let name = om.join("theme.name");
        if gen.exists() || name.exists() {
            let g = fs::read_to_string(&gen).unwrap_or_default();
            let n = fs::read_to_string(&name).unwrap_or_default();
            parts.push(format!("omarchy:{}:{}", n.trim(), g.trim()));
            break;
        }
        if let Ok(m) = fs::metadata(om.join("theme/colors.toml")).and_then(|m| m.modified()) {
            parts.push(format!("omarchy:{m:?}"));
            break;
        }
    }
    for dir in cache_dirs {
        let wal = dir.join("wal/colors.json");
        if let Ok(m) = fs::metadata(&wal).and_then(|m| m.modified()) {
            parts.push(format!("wal:{m:?}"));
            break;
        }
    }
    parts.join("|")
}

fn candidate_user_homes() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            homes.push(PathBuf::from(home));
        }
    }
    // Under `sudo torjet`, include the invoking user's home directory too.
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        if !sudo_user.is_empty() && sudo_user != "root" {
            if let Some(home) = lookup_user_home(&sudo_user) {
                if !homes.contains(&home) {
                    homes.push(home);
                }
            }
        }
    }
    homes
}

fn candidate_user_config_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            dirs.push(PathBuf::from(xdg));
        }
    }
    for home in candidate_user_homes() {
        let p = home.join(".config");
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

fn candidate_user_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            dirs.push(PathBuf::from(xdg));
        }
    }
    for home in candidate_user_homes() {
        let p = home.join(".cache");
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

fn lookup_user_home(username: &str) -> Option<PathBuf> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut fields = line.split(':');
        if fields.next() == Some(username) {
            if let Some(home) = fields.nth(4) {
                if !home.is_empty() {
                    return Some(PathBuf::from(home));
                }
            }
        }
    }
    None
}

fn load_custom_user_theme(cfg_dirs: &[PathBuf]) -> Option<Theme> {
    for dir in cfg_dirs {
        let path = dir.join("torjet/theme.toml");
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Some(theme) = parse_colors_toml(&raw, "custom") {
                return Some(theme);
            }
        }
    }
    None
}

fn load_omarchy_theme(cfg_dirs: &[PathBuf]) -> Option<Theme> {
    for dir in cfg_dirs {
        let colors_path = dir.join("omarchy/current/theme/colors.toml");
        let Ok(raw) = fs::read_to_string(&colors_path) else {
            continue;
        };
        let label = fs::read_to_string(dir.join("omarchy/current/theme.name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|n| format!("omarchy:{n}"))
            .unwrap_or_else(|| "omarchy".to_string());
        if let Some(theme) = parse_colors_toml(&raw, &label) {
            return Some(theme);
        }
    }
    None
}

fn load_pywal_theme(cache_dirs: &[PathBuf]) -> Option<Theme> {
    for dir in cache_dirs {
        let path = dir.join("wal/colors.json");
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Some(theme) = parse_pywal_colors_json(&raw) {
                return Some(theme);
            }
        }
    }
    None
}

/// Parses a `colors.toml` theme definition (compatible with both `~/.config/torjet/theme.toml`
/// and Omarchy's `current/theme/colors.toml`).
pub(super) fn parse_colors_toml(raw: &str, label: &str) -> Option<Theme> {
    let tbl: toml::Value = toml::from_str(raw).ok()?;
    let get = |keys: &[&str]| -> Option<(u8, u8, u8)> {
        for k in keys {
            if let Some(s) = tbl.get(*k).and_then(|v| v.as_str()) {
                if let Some(rgb) = parse_hex_color(s) {
                    return Some(rgb);
                }
            }
        }
        None
    };

    let bg = get(&["background"])?;
    let is_light = tbl
        .get("mode")
        .and_then(|v| v.as_str())
        .is_some_and(|m| m.eq_ignore_ascii_case("light"))
        || luminance(bg) > 0.65;

    let fg = get(&["foreground"]).unwrap_or(if is_light {
        (0x1E, 0x22, 0x2A)
    } else {
        (0xD8, 0xDE, 0xE9)
    });
    let surface =
        get(&["surface", "lighter_background", "selection"]).unwrap_or(shift_luma(bg, is_light, 14));
    let sel_bg = get(&["selection", "lighter_background"]).unwrap_or(shift_luma(bg, is_light, 24));
    let dim = get(&["dim", "muted", "dark_foreground"]).unwrap_or(if is_light {
        (0x5C, 0x63, 0x70)
    } else {
        (0x79, 0x86, 0x9E)
    });
    let border = get(&["border", "hyprland_inactive_border", "selection"]).unwrap_or(sel_bg);
    let active_border =
        get(&["active_border", "accent", "blue", "cyan"]).unwrap_or((0x56, 0xD4, 0xDD));
    let accent = get(&["magenta", "bright_magenta", "accent"]).unwrap_or((0xA6, 0x78, 0xF5));
    let cyan = get(&["cyan", "bright_cyan", "blue", "accent"]).unwrap_or((0x56, 0xD4, 0xDD));
    let green = get(&["green", "bright_green"]).unwrap_or((0x4A, 0xDE, 0x80));
    let yellow = get(&["yellow", "bright_yellow", "orange"]).unwrap_or((0xF2, 0xB8, 0x4B));
    let red = get(&["red", "bright_red"]).unwrap_or((0xF7, 0x76, 0x8E));

    Some(Theme::from_rgb(
        label.to_string(),
        bg,
        surface,
        sel_bg,
        fg,
        dim,
        border,
        active_border,
        accent,
        cyan,
        green,
        yellow,
        red,
    ))
}

/// Parses a standard pywal / wallust `~/.cache/wal/colors.json` palette.
pub(super) fn parse_pywal_colors_json(raw: &str) -> Option<Theme> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let special = v.get("special")?;
    let colors = v.get("colors")?;
    let sp = |k: &str| special.get(k).and_then(|s| s.as_str()).and_then(parse_hex_color);
    let c = |k: &str| colors.get(k).and_then(|s| s.as_str()).and_then(parse_hex_color);

    let bg = sp("background").or_else(|| c("color0"))?;
    let is_light = luminance(bg) > 0.65;
    let fg = sp("foreground").or_else(|| c("color7")).unwrap_or((0xD8, 0xDE, 0xE9));
    let surface = shift_luma(bg, is_light, 12);
    let sel_bg = shift_luma(bg, is_light, 24);
    let dim = c("color8").unwrap_or((0x79, 0x86, 0x9E));
    let border = shift_luma(bg, is_light, 28);
    let red = c("color1").or_else(|| c("color9")).unwrap_or((0xF7, 0x76, 0x8E));
    let green = c("color2").or_else(|| c("color10")).unwrap_or((0x4A, 0xDE, 0x80));
    let yellow = c("color3").or_else(|| c("color11")).unwrap_or((0xF2, 0xB8, 0x4B));
    let blue = c("color4").or_else(|| c("color12")).unwrap_or((0x56, 0xD4, 0xDD));
    let accent = c("color5").or_else(|| c("color13")).unwrap_or((0xA6, 0x78, 0xF5));
    let cyan = c("color6").or_else(|| c("color14")).unwrap_or(blue);

    Some(Theme::from_rgb(
        "pywal".into(),
        bg,
        surface,
        sel_bg,
        fg,
        dim,
        border,
        cyan,
        accent,
        cyan,
        green,
        yellow,
        red,
    ))
}

fn shift_luma(c: (u8, u8, u8), is_light: bool, delta: u8) -> (u8, u8, u8) {
    if is_light {
        (
            c.0.saturating_sub(delta),
            c.1.saturating_sub(delta),
            c.2.saturating_sub(delta),
        )
    } else {
        (
            c.0.saturating_add(delta),
            c.1.saturating_add(delta),
            c.2.saturating_add(delta),
        )
    }
}

fn parse_hex_color(raw: &str) -> Option<(u8, u8, u8)> {
    let hex = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if hex.len() != 6 && hex.len() != 8 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some((r, g, b))
}

pub(super) fn next_theme_name(current: &str) -> &'static str {
    let cfg_dirs = candidate_user_config_dirs();
    let cache_dirs = candidate_user_cache_dirs();
    let mut choices: Vec<&'static str> = BUILTIN_THEME_CHOICES.to_vec();
    if load_custom_user_theme(&cfg_dirs).is_some() {
        choices.push("custom");
    }
    if load_omarchy_theme(&cfg_dirs).is_some() {
        choices.push("omarchy");
    }
    if load_pywal_theme(&cache_dirs).is_some() {
        choices.push("pywal");
    }
    let idx = choices
        .iter()
        .position(|&c| c.eq_ignore_ascii_case(current.trim()))
        .map(|i| (i + 1) % choices.len())
        .unwrap_or(0);
    choices[idx]
}

pub(super) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let keep = max_chars.saturating_sub(1);
        let mut out: String = s.chars().take(keep).collect();
        out.push('…');
        out
    }
}

pub(super) fn wrap_chars(s: &str, width: usize) -> Vec<String> {
    let w = width.max(8);
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars.chunks(w).map(|c| c.iter().collect()).collect()
}

pub(super) fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

pub(super) fn format_rate_kbps(kbps: f64) -> String {
    if kbps >= 1024.0 {
        format!("{:.1} MB/s", kbps / 1024.0)
    } else {
        format!("{kbps:.1} KB/s")
    }
}

pub(super) fn format_ip_info(info: &crate::ipcheck::IpInfo) -> String {
    if info.label.is_empty() || info.label == info.ip {
        info.ip.clone()
    } else if info.label.starts_with(&info.ip) {
        info.label.clone()
    } else {
        format!("{} ({})", info.ip, info.label)
    }
}

pub(super) fn pulse(app: &UiApp) -> bool {
    (app.ui_start.elapsed().as_millis() / 500).is_multiple_of(2)
}

pub(super) fn rect_contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x.saturating_add(r.width) && y >= r.y && y < r.y.saturating_add(r.height)
}

pub(super) fn centered_rect_bounded(
    min_w: u16,
    max_w_pct: u16,
    min_h: u16,
    max_h_pct: u16,
    area: Rect,
) -> Rect {
    let target_w = ((area.width as u32 * max_w_pct as u32) / 100) as u16;
    let width = target_w.max(min_w).min(area.width.saturating_sub(2));
    let target_h = ((area.height as u32 * max_h_pct as u32) / 100) as u16;
    let height = target_h.max(min_h).min(area.height.saturating_sub(2));
    let x = area.x + (area.width.saturating_sub(width)) / 2;
    let y = area.y + (area.height.saturating_sub(height)) / 2;
    Rect { x, y, width, height }
}

fn lerp_color(low: (u8, u8, u8), high: (u8, u8, u8), t: f64) -> Color {
    let t = t.clamp(0.0, 1.0);
    let r = low.0 as f64 + (high.0 as f64 - low.0 as f64) * t;
    let g = low.1 as f64 + (high.1 as f64 - low.1 as f64) * t;
    let b = low.2 as f64 + (high.2 as f64 - low.2 as f64) * t;
    Color::Rgb(r as u8, g as u8, b as u8)
}

/// Renders a fixed-width right-aligned sparkline harmonized with the active theme.
pub(super) fn gradient_sparkline_width(
    data: &[f64],
    width: usize,
    low: (u8, u8, u8),
    high: (u8, u8, u8),
    high_ansi: Color,
    theme: &Theme,
) -> (Line<'static>, f64) {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let w = width.max(1);
    let visible = if data.len() > w {
        &data[data.len() - w..]
    } else {
        data
    };
    let peak = visible.iter().copied().fold(0.0_f64, f64::max);
    let max = peak.max(1.0);
    let pad = w.saturating_sub(visible.len());

    let mut spans = Vec::with_capacity(w);
    if pad > 0 {
        spans.push(Span::styled(
            "▁".repeat(pad),
            Style::default().fg(theme.border).bg(theme.bg),
        ));
    }
    for &v in visible {
        let t = v / max;
        let idx = ((t * (BLOCKS.len() - 1) as f64).round() as usize).min(BLOCKS.len() - 1);
        let col = if v <= 0.01 {
            theme.border
        } else if theme.is_ansi {
            if t >= 0.55 {
                high_ansi
            } else {
                theme.accent
            }
        } else {
            lerp_color(low, high, t)
        };
        spans.push(Span::styled(
            BLOCKS[idx].to_string(),
            Style::default().fg(col).bg(theme.bg),
        ));
    }
    (Line::from(spans), peak)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LogTone {
    Error,
    Warn,
    Success,
    Progress,
    Torjet,
    Notice,
}

pub(super) fn classify_log(line: &str) -> LogTone {
    let upper = line.to_uppercase();
    let is_tor_notice = line.contains(" [notice] ");
    if line.contains(" [err] ")
        || (!is_tor_notice
            && (upper.contains("ERROR")
                || upper.contains("FAILED")
                || upper.contains("LEAK")
                || upper.contains("LOCKDOWN")))
    {
        LogTone::Error
    } else if line.contains(" [warn] ")
        || upper.contains("[DIAG]")
        || upper.contains("WARN")
        || upper.contains("STALLED")
        || upper.contains("OFFLINE")
    {
        LogTone::Warn
    } else if upper.contains("100%")
        || upper.contains("ACTIVE")
        || upper.contains("VERIFIED")
        || upper.contains("DONE")
    {
        LogTone::Success
    } else if upper.contains("BOOTSTRAPPED") {
        LogTone::Progress
    } else if line.trim_start().starts_with("torjet:") {
        LogTone::Torjet
    } else {
        LogTone::Notice
    }
}

/// Renders a wrapped log chunk with structured severity/prefix highlighting so
/// long warnings or `torjet:` status lines remain calm and effortless to scan.
pub(super) fn style_log_chunk(chunk: &str, tone: LogTone, theme: &Theme) -> Line<'static> {
    if let Some(rest) = chunk.strip_prefix("torjet:") {
        return Line::from(vec![
            Span::styled(
                "torjet:",
                Style::default()
                    .fg(theme.accent)
                    .bg(theme.bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(rest.to_string(), Style::default().fg(theme.fg).bg(theme.bg)),
        ]);
    }
    for (tag, col) in [("[warn]", theme.yellow), ("[err]", theme.red)] {
        if let Some((head, tail)) = chunk.split_once(tag) {
            let body_col = if tone == LogTone::Error {
                theme.red
            } else {
                theme.fg
            };
            return Line::from(vec![
                Span::styled(head.to_string(), Style::default().fg(theme.dim).bg(theme.bg)),
                Span::styled(
                    tag,
                    Style::default()
                        .fg(col)
                        .bg(theme.bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(tail.to_string(), Style::default().fg(body_col).bg(theme.bg)),
            ]);
        }
    }
    let col = match tone {
        LogTone::Error => theme.red,
        LogTone::Warn => theme.yellow,
        LogTone::Success => theme.green,
        LogTone::Progress => theme.cyan,
        LogTone::Torjet => theme.fg,
        LogTone::Notice => theme.dim,
    };
    Line::styled(chunk.to_string(), Style::default().fg(col).bg(theme.bg))
}

/// Strips Tor's leading wall-clock timestamp when collapsing consecutive lines.
fn log_dedup_signature(line: &str) -> &str {
    if let Some(idx) = line.find(" [") {
        let prefix = &line[..idx];
        if prefix.len() >= 15 && prefix.chars().any(|c| c.is_ascii_digit()) {
            return &line[idx..];
        }
    }
    line
}

pub(super) fn filter_and_dedup_logs<'a>(
    logs: &'a [String],
    mode: LogFilterMode,
    search_query: &str,
    dedup: bool,
) -> Vec<(String, LogTone)> {
    let q = search_query.trim().to_ascii_lowercase();
    let mut grouped: Vec<(&'a str, usize)> = Vec::new();

    for line in logs {
        let tone = classify_log(line);
        let keep_mode = match mode {
            LogFilterMode::All => true,
            LogFilterMode::Signals => tone != LogTone::Notice,
            LogFilterMode::Errors => tone == LogTone::Error,
        };
        if !keep_mode {
            continue;
        }
        if !q.is_empty() && !line.to_ascii_lowercase().contains(&q) {
            continue;
        }
        if dedup {
            if let Some((prev, count)) = grouped.last_mut() {
                if log_dedup_signature(prev) == log_dedup_signature(line) {
                    *prev = line.as_str();
                    *count += 1;
                    continue;
                }
            }
        }
        grouped.push((line.as_str(), 1));
    }

    grouped
        .into_iter()
        .map(|(line, count)| {
            let tone = classify_log(line);
            let formatted = if count > 1 {
                format!("{line} (×{count})")
            } else {
                line.to_string()
            };
            (formatted, tone)
        })
        .collect()
}

/// Inspects recent daemon logs and runtime state to surface one actionable hint.
pub(super) fn analyze_diagnostic_hint(snap: &DaemonSnapshot) -> Option<&'static str> {
    if matches!(snap.tunnel_state, TunnelState::TorOffline) {
        return Some("Tor down under kill-switch: ctrl+z restarts or ctrl+x disables");
    }
    if matches!(snap.tunnel_state, TunnelState::Lockdown) {
        return Some("Emergency lockdown active: ctrl+x restores normal traffic");
    }
    for line in snap.logs.iter().rev().take(25) {
        if line.contains("ExcludeNodes") && line.contains("bridge") {
            return Some("Bridge skipped by ExcludeNodes: press 'e' or 'b' -> 'r'");
        }
        if line.contains("Clock skew") || line.contains("clock jumped") {
            return Some("Clock skew breaks Tor consensus: verify system time / NTP");
        }
        if line.contains("General SOCKS server failure") || line.contains("Could not bind") {
            return Some("Port conflict or upstream failure: inspect audit ('h')");
        }
    }
    None
}

pub(super) fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(TABLE[(b0 >> 2) & 0x3F] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[b2 & 0x3F] as char
        } else {
            '='
        });
    }
    out
}

/// Writes an OSC 52 clipboard sequence directly to the terminal.
pub(super) fn copy_to_clipboard(text: &str) -> std::io::Result<()> {
    let encoded = encode_base64(text.as_bytes());
    let mut out = std::io::stdout().lock();
    write!(out, "\x1b]52;c;{encoded}\x07")?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_color_notice_not_red() {
        let notice = "Nov 12 12:53:03.000 [notice] Circuit build expiry summary: connection_failed=0";
        assert_ne!(classify_log(notice), LogTone::Error);
        assert_eq!(classify_log("torjet: tunnel verification failed"), LogTone::Error);
    }

    #[test]
    fn test_wrap_chars_handles_utf8() {
        let lines = wrap_chars("Guard → Middle → Exit", 8);
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn test_encode_base64_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
    }

    #[test]
    fn test_filter_and_dedup_logs_collapses_timestamps() {
        let logs = vec![
            "Nov 28 00:18:16.000 [warn] Not using bridge at [scrubbed]: it is in ExcludeNodes.".into(),
            "Nov 28 00:18:17.000 [warn] Not using bridge at [scrubbed]: it is in ExcludeNodes.".into(),
            "Nov 28 00:18:18.000 [warn] Not using bridge at [scrubbed]: it is in ExcludeNodes.".into(),
            "Nov 28 00:18:22.000 [notice] Bootstrapped 100% (done): Done".into(),
        ];
        let out = filter_and_dedup_logs(&logs, LogFilterMode::All, "", true);
        assert_eq!(out.len(), 2);
        assert!(out[0].0.ends_with("(×3)"));
        assert!(out[1].0.contains("100%"));
    }

    #[test]
    fn test_parse_omarchy_colors_toml_dark_and_partial() {
        let shadow = r##"
mode = "dark"
accent = "#d8d3bf"
selection = "#24272e"
muted = "#717883"
background = "#050506"
lighter_background = "#14161a"
foreground = "#c2c6cc"
red = "#c46363"
yellow = "#c7a85d"
green = "#76a382"
cyan = "#74a5ab"
magenta = "#a28ab5"
"##;
        let parsed = parse_colors_toml(shadow, "omarchy:shadow").expect("omarchy theme");
        assert_eq!(parsed.label, "omarchy:shadow");
        assert_eq!(parsed.bg, Color::Rgb(0x05, 0x05, 0x06));
        assert_eq!(parsed.surface, Color::Rgb(0x14, 0x16, 0x1A));
        assert_eq!(parsed.active_border, Color::Rgb(0xD8, 0xD3, 0xBF));
        assert_eq!(parsed.green, Color::Rgb(0x76, 0xA3, 0x82));

        let minimal = "background = \"#101218\"\nforeground = \"#e0e4eb\"\n";
        let min_theme = parse_colors_toml(minimal, "custom").expect("minimal custom theme");
        assert_eq!(min_theme.label, "custom");
        assert_eq!(min_theme.bg, Color::Rgb(0x10, 0x12, 0x18));
    }

    #[test]
    fn test_parse_pywal_colors_json() {
        let wal = r##"{
            "special": { "background": "#121318", "foreground": "#e1e3eb" },
            "colors": {
                "color0": "#121318",
                "color1": "#e06c75",
                "color2": "#98c379",
                "color3": "#e5c07b",
                "color4": "#61afef",
                "color5": "#c678dd",
                "color6": "#56b6c2",
                "color7": "#abb2bf",
                "color8": "#5c6370"
            }
        }"##;
        let parsed = parse_pywal_colors_json(wal).expect("pywal parsed");
        assert_eq!(parsed.label, "pywal");
        assert_eq!(parsed.bg, Color::Rgb(0x12, 0x13, 0x18));
        assert_eq!(parsed.green, Color::Rgb(0x98, 0xC3, 0x79));
        assert_eq!(parsed.accent, Color::Rgb(0xC6, 0x78, 0xDD));
        assert_eq!(parsed.cyan, Color::Rgb(0x56, 0xB6, 0xC2));
    }

    #[test]
    fn test_terminal_ansi_uses_reset_surfaces() {
        let ansi = Theme::terminal_ansi();
        assert!(ansi.is_ansi);
        assert_eq!(ansi.bg, Color::Reset);
        assert_eq!(ansi.surface, Color::Reset);
        assert_eq!(ansi.fg, Color::Reset);
    }

    #[test]
    fn test_non_omarchy_explicit_themes_resolve() {
        let (tokyo, _) = resolve_theme("tokyo-night");
        assert_eq!(tokyo.label, "tokyo-night");
        let (cat, _) = resolve_theme("catppuccin");
        assert_eq!(cat.label, "catppuccin");
        let (mid, _) = resolve_theme("onion-midnight");
        assert_eq!(mid.label, "onion-midnight");
        let (ansi, _) = resolve_theme("terminal-ansi");
        assert_eq!(ansi.label, "terminal-ansi");
    }
}
