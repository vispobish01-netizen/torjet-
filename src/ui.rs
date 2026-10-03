use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Gauge, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, TorState};

const BANNER: &str = r#" _____           _      _
/__   \___  _ __(_) ___| |_
  / /\/ _ \| '__| |/ _ \ __|
 / / | (_) | |  | |  __/ |_
 \/   \___/|_| _/ |\___|\__|
              |__/"#;

// Exact palette.
const BG: Color = Color::Rgb(0x08, 0x0A, 0x10);
const FG: Color = Color::Rgb(0xC8, 0xD2, 0xE6);
const DIM: Color = Color::Rgb(0x46, 0x50, 0x60);
const CYAN: Color = Color::Rgb(0x50, 0xDC, 0xC8);
const PURPLE: Color = Color::Rgb(0x96, 0x64, 0xDC);
const GREEN: Color = Color::Rgb(0x50, 0xC8, 0x78);
const YELLOW: Color = Color::Rgb(0xDC, 0xB4, 0x3C);
const RED: Color = Color::Rgb(0xDC, 0x50, 0x50);
const BORDER: Color = Color::Rgb(0x23, 0x2D, 0x41);
const MATRIX: Color = Color::Rgb(0x39, 0xFF, 0x8C);

const LEFT_WIDTH: u16 = 40;

/// Blink phase for pulsing "alive" indicators — flips every 500ms.

fn human_bytes(bytes: u64) -> String {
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

fn centered_rect(percent_x: u16, percent_y: u16, area: ratatui::layout::Rect) -> ratatui::layout::Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn pulse(app: &App) -> bool {
    (app.app_start.elapsed().as_millis() / 500) % 2 == 0
}

/// Occasional single-character "glitch" substitution for the banner —
/// deterministic from elapsed time, not real randomness, but reads as
/// occasional noise since it only fires on scattered frames. Kept light
/// on purpose — this used to have periodic "burst" windows that turned
/// out to be too much.
fn glitch_char(seed: usize, tick: u128) -> Option<char> {
    const GLITCH_SET: [char; 6] = ['▓', '▒', '░', '╳', '#', '¦'];
    let n = (tick / 90 + seed as u128 * 37) % 90;
    if n == 0 {
        Some(GLITCH_SET[((tick / 90) as usize + seed) % GLITCH_SET.len()])
    } else {
        None
    }
}

fn base_style() -> Style {
    Style::default().fg(FG).bg(BG)
}

/// A rounded, titled panel using the exact border/title colors.
fn panel_at(title: &str, _tick: u128) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(format!(" {title} "))
        .style(base_style())
        .border_style(Style::default().fg(BORDER).bg(BG))
        .title_style(Style::default().fg(PURPLE).bg(BG).add_modifier(Modifier::BOLD))
}

pub fn draw(f: &mut Frame, app: &App) {
    if f.area().width < 60 || f.area().height < 18 {
        let msg = vec![
            Line::styled("Torjet", Style::default().fg(PURPLE).add_modifier(Modifier::BOLD)),
            Line::raw(""),
            Line::styled(format!("Terminal too small ({}x{})", f.area().width, f.area().height), Style::default().fg(YELLOW)),
            Line::styled("Please resize to at least 70x20", Style::default().fg(DIM)),
        ];
        let p = Paragraph::new(msg)
            .style(base_style())
            .alignment(ratatui::layout::Alignment::Center)
            .block(panel_at("Torjet", 0));
        f.render_widget(p, f.area());
        return;
    }

    f.render_widget(Block::default().style(base_style()), f.area());

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8),  // banner
            Constraint::Min(10),    // body
            Constraint::Length(1),  // shortcuts bar
        ])
        .split(f.area());

    draw_banner(f, app, root[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(LEFT_WIDTH), Constraint::Min(20)])
        .split(root[1]);

    draw_left_panel(f, app, body[0]);
    draw_logs(f, app, body[1]);
    draw_shortcuts(f, root[2]);

    if app.show_ip_popup {
        draw_ip_popup(f, app);
    }
    if app.security.show_popup {
        draw_security_popup(f, app);
    }
    if app.health.show_popup {
        draw_health_popup(f, app);
    }
}

fn draw_banner(f: &mut Frame, app: &App, area: Rect) {
    let tick = app.app_start.elapsed().as_millis();
    let mut lines: Vec<Line> = Vec::new();
    for (i, l) in BANNER.lines().enumerate() {
        let color = if i == 0 { MATRIX } else { PURPLE };
        let mut spans = Vec::new();
        for (j, ch) in l.chars().enumerate() {
            let seed = i * 97 + j;
            if ch != ' ' {
                if let Some(g) = glitch_char(seed, tick) {
                    spans.push(Span::styled(g.to_string(), Style::default().fg(MATRIX).bg(BG)));
                    continue;
                }
            }
            spans.push(Span::styled(ch.to_string(), Style::default().fg(color).bg(BG)));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::styled(
        "transparent Tor tunnel · TUI dashboard",
        Style::default().fg(DIM).bg(BG),
    ));
    let p = Paragraph::new(lines)
        .style(base_style())
        .block(Block::default().borders(Borders::BOTTOM).border_style(Style::default().fg(BORDER).bg(BG)).style(base_style()));
    f.render_widget(p, area);
}

fn draw_left_panel(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            // BUG FIX: content can push 17 lines (Tor/Tunnel/Profile/DNS/
            // Leak block/Uptime/Route + identity/blank + before-IP block +
            // public-IP block + blank, plus 2 more once tunnel_verified
            // adds its confirmation line and the easter egg) but the panel
            // border eats 2 rows, so a Length(17) box only had 15 usable
            // rows — exactly the non-verified case, silently clipping the
            // "Tunnel verified" line and the easter egg the moment they'd
            // actually appear. Sized for the true worst case (17 content
            // rows + 2 border rows).
            Constraint::Length(19), // status
            Constraint::Length(6),  // speed
            Constraint::Length(3),  // bootstrap
            Constraint::Min(4),     // bridges
        ])
        .split(area);

    draw_status(f, app, chunks[0]);
    draw_speed(f, app, chunks[1]);
    draw_bootstrap(f, app, chunks[2]);
    draw_bridges(f, app, chunks[3]);
}

fn draw_status(f: &mut Frame, app: &App, area: Rect) {
    let tick = app.app_start.elapsed().as_millis();
    let (tor_txt, tor_color) = match app.tor_state {
        TorState::Running => ("Running", GREEN),
        TorState::Starting => ("Starting", YELLOW),
        TorState::Stopped => ("Stopped", RED),
    };
    let (tun_txt, tun_color) = if app.tunnel_active { ("Active", GREEN) } else { ("Inactive", RED) };

    let uptime = app.tor_started_at.map(|t| {
        let secs = t.elapsed().as_secs();
        format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
    });
    let route: String = app.circuit_route.clone().unwrap_or_else(|| {
        if app.bridges.is_empty() {
            "direct → relay → exit (waiting for circuit...)".to_string()
        } else {
            "obfs4 → relay → exit (waiting for circuit...)".to_string()
        }
    });

    let dot = if pulse(app) { "● " } else { "○ " };
    let tor_dot = if matches!(app.tor_state, TorState::Running) { dot } else { "  " };
    let tun_dot = if app.tunnel_active { dot } else { "  " };

    let mut lines = vec![
        Line::from(vec![Span::styled("Tor:       ", Style::default().fg(FG)), Span::styled(tor_dot, Style::default().fg(tor_color)), Span::styled(tor_txt, Style::default().fg(tor_color).add_modifier(Modifier::BOLD))]),
        Line::from(vec![Span::styled("Tunnel:    ", Style::default().fg(FG)), Span::styled(tun_dot, Style::default().fg(tun_color)), Span::styled(tun_txt, Style::default().fg(tun_color).add_modifier(Modifier::BOLD))]),
        Line::from(vec![Span::styled("Profile:   ", Style::default().fg(FG)), Span::styled(app.profile.clone(), Style::default().fg(CYAN))]),
        Line::from(vec![
            Span::styled("DNS:       ", Style::default().fg(FG)),
            Span::styled(
                if app.tunnel_active { "self-contained (127.0.0.1)" } else { "system default" },
                Style::default().fg(if app.tunnel_active { GREEN } else { DIM }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Leak block:", Style::default().fg(FG)),
            Span::styled(
                if app.tunnel_active { " UDP/ICMP/IPv6 blocked" } else { " inactive" },
                Style::default().fg(if app.tunnel_active { GREEN } else { DIM }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Uptime:    ", Style::default().fg(FG)),
            Span::styled(uptime.unwrap_or_else(|| "--:--:--".to_string()), Style::default().fg(CYAN)),
        ]),
        Line::from(vec![
            Span::styled("Route:     ", Style::default().fg(FG)),
            Span::styled(route, Style::default().fg(PURPLE)),
        ]),
    ];

    if let Some(t) = app.last_identity_request {
        lines.push(Line::styled(
            format!("⏱ New identity requested {}s ago", t.elapsed().as_secs()),
            Style::default().fg(DIM),
        ));
    } else {
        lines.push(Line::raw(""));
    }

    lines.push(Line::raw(""));
    lines.push(Line::styled("Before tunnel:", Style::default().fg(DIM)));
    if let Some(before) = &app.before_ip {
        lines.push(Line::styled(format!("  {} - {}", before.ip, before.label), Style::default().fg(DIM)));
    } else {
        lines.push(Line::raw(""));
    }

    lines.push(Line::raw(""));
    lines.push(Line::styled("Public IP:", Style::default().fg(FG)));
    if let Some(pub_ip) = &app.public_ip {
        lines.push(Line::styled(format!("  {} - {}", pub_ip.ip, pub_ip.label), Style::default().fg(FG)));
    } else {
        lines.push(Line::raw(""));
    }

    lines.push(Line::raw(""));
    if app.tunnel_verified {
        lines.push(Line::styled("✓ Tunnel verified — public IP changed", Style::default().fg(GREEN).add_modifier(Modifier::BOLD)));
        lines.push(Line::styled("  state: you are not here", Style::default().fg(CYAN)));
    }

    let p = Paragraph::new(lines)
        .style(base_style())
        .block(panel_at("Status", tick))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn lerp_color(low: (u8, u8, u8), high: (u8, u8, u8), t: f64) -> Color {
    let t = t.clamp(0.0, 1.0);
    let r = low.0 as f64 + (high.0 as f64 - low.0 as f64) * t;
    let g = low.1 as f64 + (high.1 as f64 - low.1 as f64) * t;
    let b = low.2 as f64 + (high.2 as f64 - low.2 as f64) * t;
    Color::Rgb(r as u8, g as u8, b as u8)
}

/// A sparkline with per-bar color gradient (low value -> `low`, peak ->
/// `high`) — the built-in `Sparkline` widget only takes one flat style
/// for the whole thing, so this builds it bar-by-bar instead.
fn gradient_sparkline(data: &[f64], low: (u8, u8, u8), high: (u8, u8, u8)) -> Line<'static> {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = data.iter().copied().fold(0.0_f64, f64::max).max(1.0);
    let spans: Vec<Span> = data
        .iter()
        .map(|v| {
            let t = v / max;
            let idx = ((t * (BLOCKS.len() - 1) as f64).round() as usize).min(BLOCKS.len() - 1);
            Span::styled(BLOCKS[idx].to_string(), Style::default().fg(lerp_color(low, high, t)).bg(BG))
        })
        .collect();
    Line::from(spans)
}

fn draw_speed(f: &mut Frame, app: &App, area: Rect) {
    let tick = app.app_start.elapsed().as_millis();
    let down_f: Vec<f64> = app.down_kbps_history.iter().copied().collect();
    let up_f: Vec<f64> = app.up_kbps_history.iter().copied().collect();
    let cur_down = down_f.last().copied().unwrap_or(0.0);
    let cur_up = up_f.last().copied().unwrap_or(0.0);

    let block = panel_at("Speed", tick);
    let inner = block.inner(area);
    f.render_widget(block, area);
    f.render_widget(Block::default().style(base_style()), inner);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1), Constraint::Length(1), Constraint::Length(1)])
        .split(inner);

    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("↓  ", Style::default().fg(GREEN)),
            Span::styled(format!("{cur_down:.1} KB/s"), Style::default().fg(GREEN)),
            Span::raw("   "),
            Span::styled(format!("Total: {}", human_bytes(app.total_down_bytes)), Style::default().fg(GREEN)),
        ]))
        .style(base_style()),
        rows[0],
    );
    f.render_widget(Paragraph::new(gradient_sparkline(&down_f, (0x96, 0x64, 0xDC), (0x39, 0xFF, 0x8C))).style(base_style()), rows[1]);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("↑  ", Style::default().fg(YELLOW)),
            Span::styled(format!("{cur_up:.1} KB/s"), Style::default().fg(YELLOW)),
            Span::raw("   "),
            Span::styled(format!("Total: {}", human_bytes(app.total_up_bytes)), Style::default().fg(YELLOW)),
        ]))
        .style(base_style()),
        rows[2],
    );
    f.render_widget(Paragraph::new(gradient_sparkline(&up_f, (0x96, 0x64, 0xDC), (0xDC, 0xB4, 0x3C))).style(base_style()), rows[3]);
}

fn draw_bootstrap(f: &mut Frame, app: &App, area: Rect) {
    let tick = app.app_start.elapsed().as_millis();
    let label = if app.bootstrap_pct == 100 {
        "Bootstrapped 100% — Done".to_string()
    } else {
        format!("Bootstrapped {}% — {}", app.bootstrap_pct, app.bootstrap_msg)
    };
    let color = if app.bootstrap_pct == 100 { GREEN } else { YELLOW };
    let gauge = Gauge::default()
        .block(panel_at("Bootstrap", tick))
        .gauge_style(Style::default().fg(color).bg(BG))
        .use_unicode(true)
        .label(Span::styled(label, Style::default().fg(Color::Black)))
        .percent(app.bootstrap_pct as u16);
    f.render_widget(gauge, area);
}

fn draw_bridges(f: &mut Frame, app: &App, area: Rect) {
    let tick = app.app_start.elapsed().as_millis();
    let items: Vec<ListItem> = if app.bridge_status.is_empty() {
        vec![ListItem::new(Span::styled("No bridges configured (UseBridges 0)", Style::default().fg(DIM).bg(BG)))]
    } else {
        app.bridge_status
            .iter()
            .map(|b| {
                if b.ok {
                    let latency = b.latency_ms.map(|ms| format!("{ms}ms")).unwrap_or_else(|| "--".into());
                    ListItem::new(Line::from(vec![
                        Span::styled("✓ ", Style::default().fg(GREEN).bg(BG)),
                        Span::styled("◆ ", Style::default().fg(MATRIX).bg(BG)),
                        Span::styled(format!("{} ", b.line), Style::default().fg(FG).bg(BG)),
                        Span::styled(format!("[{}]", b.transport), Style::default().fg(PURPLE).bg(BG)),
                        Span::styled(format!(" {latency}"), Style::default().fg(DIM).bg(BG)),
                    ]))
                } else {
                    ListItem::new(Line::from(vec![
                        Span::styled("✗ ", Style::default().fg(RED).bg(BG)),
                        Span::styled(format!("{} ", b.line), Style::default().fg(FG).bg(BG)),
                        Span::styled("unreachable", Style::default().fg(RED).bg(BG)),
                    ]))
                }
            })
            .collect()
    };
    let list = List::new(items).style(base_style()).block(panel_at("Bridges", tick));
    f.render_widget(list, area);
}

/// Priority order matters: a line like "Bootstrapped 100% (done): Done"
/// matches several rules at once, so we check most-severe first.
fn log_color(line: &str) -> Color {
    let upper = line.to_uppercase();
    if upper.contains("ERROR") || upper.contains("FAILED") || upper.contains("KILL SWITCH") {
        RED
    } else if upper.contains("WARN") || upper.contains("STUCK") || upper.contains("DEAD") {
        YELLOW
    } else if upper.contains("100%") || upper.contains("ACTIVE") || upper.contains("DONE") || upper.contains("VERIFIED") {
        GREEN
    } else if upper.contains("BOOTSTRAPPED") {
        CYAN
    } else if line.trim_start().starts_with("torjet:") {
        PURPLE
    } else {
        DIM
    }
}

fn draw_logs(f: &mut Frame, app: &App, area: Rect) {
    let tick = app.app_start.elapsed().as_millis();
    let visible_h = area.height.saturating_sub(2) as usize;
    let all_logs: Vec<&String> = app.logs.iter().collect();
    let total = all_logs.len();
    let max_start = total.saturating_sub(visible_h);
    let start = max_start.saturating_sub(app.log_scroll);
    let end = (start + visible_h).min(total);

    let items: Vec<ListItem> = if total == 0 {
        Vec::new()
    } else {
        all_logs[start..end]
            .iter()
            .map(|l| ListItem::new(Line::styled(l.as_str(), Style::default().fg(log_color(l)).bg(BG))))
            .collect()
    };

    let title = if app.log_scroll > 0 {
        format!("Logs [▲ +{}]", app.log_scroll)
    } else {
        "Logs".to_string()
    };
    let list = List::new(items).style(base_style()).block(panel_at(&title, tick));
    f.render_widget(list, area);
}

fn draw_shortcuts(f: &mut Frame, area: Rect) {
    let entries = [
        ("ctrl+z", "Tor"),
        ("ctrl+x", "tunnel"),
        ("ctrl+n", "new id"),
        ("Tab", "profile"),
        ("ctrl+v", "torrc"),
        ("↑/↓", "scroll"),
        ("i", "IP"),
        ("h", "health"),
        ("p", "security"),
        ("q", "quit"),
    ];
    let mut spans = Vec::new();
    for (key, desc) in entries {
        spans.push(Span::styled(format!(" {key} "), Style::default().fg(Color::Black).bg(PURPLE).add_modifier(Modifier::BOLD)));
        spans.push(Span::styled(format!(" {desc}  "), Style::default().fg(DIM).bg(BG)));
    }
    f.render_widget(Paragraph::new(Line::from(spans)).style(base_style()), area);
}

fn draw_ip_popup(f: &mut Frame, app: &App) {
    let tick = app.app_start.elapsed().as_millis();
    let area = centered_rect(50, 40, f.area());
    let mut lines = vec![Line::raw("")];
    if let Some(b) = &app.before_ip {
        lines.push(Line::styled(format!("Before tunnel: {} ({})", b.ip, b.label), Style::default().fg(DIM)));
    }
    if app.ip_popup_loading {
        let dots = ".".repeat(1 + ((tick / 400) % 3) as usize);
        lines.push(Line::styled(format!("Current:       loading{dots}"), Style::default().fg(CYAN)));
    } else if let Some(p) = &app.public_ip {
        lines.push(Line::styled(format!("Current:       {} ({})", p.ip, p.label), Style::default().fg(FG)));
    } else {
        lines.push(Line::styled("Current:       no data yet", Style::default().fg(DIM)));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("press i to close", Style::default().fg(DIM)));
    let p = Paragraph::new(lines)
        .style(base_style())
        .block(panel_at("IP Info", tick))
        .wrap(Wrap { trim: false });
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}

fn draw_security_popup(f: &mut Frame, app: &App) {
    let tick = app.app_start.elapsed().as_millis();
    let area = centered_rect(78, 72, f.area());
    f.render_widget(Clear, area);

    let mut lines = Vec::new();
    lines.push(Line::styled("AUTHORIZED SECURITY LAB", Style::default().fg(MATRIX).add_modifier(Modifier::BOLD)));
    lines.push(Line::styled("Only localhost / private RFC1918 / link-local IPv4 targets are accepted.", Style::default().fg(DIM)));
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::styled("Target: ", Style::default().fg(FG).add_modifier(Modifier::BOLD)),
        Span::styled(if app.security.input_mode { format!("{}█", app.security.target) } else { app.security.target.clone() }, Style::default().fg(CYAN)),
    ]));
    lines.push(Line::styled("TCP connect · bounded common ports · no exploit/credential actions", Style::default().fg(DIM)));
    lines.push(Line::raw(""));

    if let Some(err) = &app.security.error {
        lines.push(Line::from(vec![Span::styled("✗ ", Style::default().fg(RED)), Span::styled(err.clone(), Style::default().fg(RED))]));
        lines.push(Line::raw(""));
    }

    if app.security.running {
        lines.push(Line::styled("● SCANNING…", Style::default().fg(YELLOW).add_modifier(Modifier::BOLD)));
    } else if app.security.results.is_empty() {
        lines.push(Line::styled("Enter a lab target and press Enter.", Style::default().fg(DIM)));
    } else {
        lines.push(Line::styled(format!("{} OPEN PORT(S)", app.security.results.len()), Style::default().fg(GREEN).add_modifier(Modifier::BOLD)));
        lines.push(Line::raw(""));
        lines.push(Line::styled("PORT     SERVICE         STATE     LATENCY", Style::default().fg(PURPLE).add_modifier(Modifier::BOLD)));
        for r in &app.security.results {
            lines.push(Line::from(vec![
                Span::styled(format!("{:>5}    ", r.port), Style::default().fg(CYAN)),
                Span::styled(format!("{:<15}", r.service), Style::default().fg(FG)),
                Span::styled(format!("{:<9}", r.state), Style::default().fg(GREEN)),
                Span::styled(format!("{}ms", r.latency_ms), Style::default().fg(DIM)),
            ]));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("P: toggle · Enter: scan · Esc: close · scope is enforced", Style::default().fg(PURPLE)));

    let title = if app.security.running { "Security Lab — SCANNING" } else { "Security Lab — READY" };
    let p = Paragraph::new(lines).style(base_style()).block(panel_at(title, tick)).wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn draw_health_popup(f: &mut Frame, app: &App) {
    let tick = app.app_start.elapsed().as_millis();
    let area = centered_rect(90, 88, f.area());
    f.render_widget(Clear, area);

    let total = app.health.results.iter().filter(|c| c.blocking).count();
    let passed = app.health.results.iter().filter(|c| c.blocking && c.passed).count();
    let failed = total.saturating_sub(passed);
    let warnings = app.health.results.iter().filter(|c| !c.blocking && !c.passed).count();
    let leak_total = app.health.results.iter().filter(|c| c.name.starts_with("Leak:")).count();
    let leak_failed = app.health.results.iter().filter(|c| c.name.starts_with("Leak:") && !c.passed).count();

    let title = if app.health.running {
        " Health + Leak Monitor — checking… "
    } else if failed == 0 && total > 0 {
        " Health + Leak Monitor — PROTECTED "
    } else {
        " Health + Leak Monitor — ATTENTION REQUIRED "
    };

    let mut lines = Vec::with_capacity(total + 7);
    let score = if total > 0 { passed * 100 / total } else { 0 };
    lines.push(Line::from(vec![
        Span::styled("STATUS ", Style::default().fg(FG).add_modifier(Modifier::BOLD)),
        Span::styled(
            if app.health.running { "RUNNING" } else if failed == 0 && total > 0 && warnings == 0 { "PROTECTED" } else if failed == 0 && total > 0 { "PROTECTED · WARNINGS" } else { "DEGRADED" },
            Style::default().fg(if app.health.running { YELLOW } else if failed == 0 && warnings == 0 { GREEN } else if failed == 0 { YELLOW } else { RED }).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("   SCORE {score}%   Runtime {passed}/{total}   Leak {}/{}   Warnings {warnings}", leak_total.saturating_sub(leak_failed), leak_total), Style::default().fg(DIM)),
    ]));
    lines.push(Line::styled(
        "Kernel status from `torjet status` is included below; this screen does not trust TUI memory.",
        Style::default().fg(DIM),
    ));
    lines.push(Line::raw(""));

    for check in &app.health.results {
        let is_leak = check.name.starts_with("Leak:");
        let is_state = check.name.starts_with("State:");
        let color = if check.passed { GREEN } else if !check.blocking { YELLOW } else if is_leak { RED } else { YELLOW };
        let mark = if check.passed { "✓" } else if !check.blocking { "!" } else { "✗" };
        let name_color = if is_leak { CYAN } else if is_state { PURPLE } else { FG };
        lines.push(Line::from(vec![
            Span::styled(format!("{mark} "), Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Span::styled(format!("{:<32}", check.name), Style::default().fg(name_color)),
            Span::styled(check.detail.clone(), Style::default().fg(DIM)),
        ]));
    }

    if app.health.results.is_empty() {
        lines.push(Line::styled("Waiting for first live health snapshot…", Style::default().fg(DIM)));
    }
    lines.push(Line::raw(""));

    let p = Paragraph::new(lines)
        .style(base_style())
        .block(panel_at(title.trim(), tick))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

