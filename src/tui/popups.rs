//! Modal popups: IP check, Health + Leak Audit, Bridge Manager, Settings, Profile switcher, and Help.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::ipc::TunnelState;

use super::state::{self, BridgeSubTab, TorrcSubTab, UiApp, PROFILE_CHOICES};
use super::theme::{centered_rect_bounded, format_ip_info, truncate_chars, Theme};

pub(super) fn draw_ip_popup(f: &mut Frame, app: &mut UiApp) {
    let t = &app.theme;
    let area = centered_rect_bounded(58, 60, 12, 50, f.area());
    app.layout.active_popup_rect = Some(area);
    let snap = &app.snapshot;
    let mut lines = vec![Line::raw("")];
    if let Some(ref b) = snap.before_ip {
        lines.push(Line::styled(
            format!("Before tunnel: {}", format_ip_info(b)),
            Style::default().fg(t.dim),
        ));
    }
    if snap.ip_checking {
        lines.push(Line::styled(
            "Current IP:    probing...",
            Style::default().fg(t.cyan),
        ));
    } else if let Some(ref p) = snap.public_ip {
        lines.push(Line::styled(
            format!("Current IP:    {}", format_ip_info(p)),
            Style::default().fg(t.green).add_modifier(Modifier::BOLD),
        ));
    } else {
        lines.push(Line::styled(
            "Current IP:    no data yet",
            Style::default().fg(t.dim),
        ));
    }
    if let Some(ref route) = snap.circuit_route {
        lines.push(Line::styled(
            format!("Active route:  {route}"),
            Style::default().fg(t.accent),
        ));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "r: refresh IP · c: copy IP · ctrl+n: new exit identity · Esc: close",
        Style::default().fg(t.accent),
    ));

    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface("IP & Exit Verification"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

pub(super) fn draw_health_popup(f: &mut Frame, app: &mut UiApp) {
    let t = &app.theme;
    let area = centered_rect_bounded(74, 90, 18, 88, f.area());
    app.layout.active_popup_rect = Some(area);
    f.render_widget(Clear, area);

    let results = &app.snapshot.audit_results;
    let total = results.iter().filter(|c| c.blocking).count();
    let passed = results.iter().filter(|c| c.blocking && c.passed).count();
    let failed = total.saturating_sub(passed);
    let warnings = results.iter().filter(|c| !c.blocking && !c.passed).count();

    let (status_label, status_color, title) = if app.snapshot.audit_running {
        ("SCANNING", t.yellow, "Health + Leak Auditor — running...")
    } else if failed > 0 || total == 0 {
        ("DEGRADED", t.red, "Health + Leak Auditor — ATTENTION")
    } else if matches!(app.snapshot.tunnel_state, TunnelState::Lockdown) {
        ("LOCKDOWN", t.yellow, "Health + Leak Auditor — LOCKDOWN")
    } else if !app.snapshot.tunnel_active {
        ("DISCONNECTED", t.yellow, "Health + Leak Auditor — IDLE")
    } else if warnings == 0 {
        ("PROTECTED", t.green, "Health + Leak Auditor — PROTECTED")
    } else {
        ("PROTECTED (WARN)", t.yellow, "Health + Leak Auditor — WARNINGS")
    };

    let score = (passed * 100).checked_div(total).unwrap_or(0);
    let mut lines = vec![
        Line::from(vec![
            Span::styled("STATUS ", Style::default().fg(t.fg).add_modifier(Modifier::BOLD)),
            Span::styled(
                status_label,
                Style::default().fg(status_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("   SCORE {score}%   Blocking {passed}/{total}   Warnings {warnings}"),
                Style::default().fg(t.dim),
            ),
        ]),
        Line::styled(
            "Reads kernel nftables/iptables, /proc/net/tcp{,6}, DNS state & parallel Tor probes.",
            Style::default().fg(t.dim),
        ),
        Line::raw(""),
    ];

    for check in results {
        let color = if check.passed {
            t.green
        } else if !check.blocking {
            t.yellow
        } else {
            t.red
        };
        let mark = if check.passed {
            "✓"
        } else if !check.blocking {
            "!"
        } else {
            "✗"
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{mark} "),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{:<28} ", check.name), Style::default().fg(t.cyan)),
            Span::styled(check.detail.clone(), Style::default().fg(t.fg)),
        ]));
    }

    if results.is_empty() {
        lines.push(Line::styled(
            "Running initial audit...",
            Style::default().fg(t.dim),
        ));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "r: re-run audit · Esc / h: close",
        Style::default().fg(t.accent),
    ));

    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface(title))
            .wrap(Wrap { trim: false }),
        area,
    );
}

pub(super) fn draw_bridge_popup(f: &mut Frame, app: &mut UiApp) {
    let t = app.theme.clone();
    let area = state::bridge_popup_area(f.area());
    app.layout.active_popup_rect = Some(area);
    f.render_widget(Clear, area);

    let snap = &app.snapshot;
    let mut lines = Vec::new();

    let moat_label = "[1] torproject.org (Moat)".to_string();
    let cfg_label = format!("[2] My Bridges ({})", app.config.tor.bridges.len());
    let tab1_w = (moat_label.chars().count() as u16).saturating_add(2);
    let tab2_w = (cfg_label.chars().count() as u16).saturating_add(2);
    let tab_y = area.y.saturating_add(1);
    app.layout.bridge_tab_rects = [
        Rect::new(area.x.saturating_add(1), tab_y, tab1_w, 1),
        Rect::new(area.x.saturating_add(3 + tab1_w), tab_y, tab2_w, 1),
    ];

    let tab_badge = |active: bool, label: &str| {
        if active {
            Span::styled(
                format!(" {label} "),
                Style::default()
                    .fg(t.badge_fg)
                    .bg(t.cyan)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(format!(" {label} "), Style::default().fg(t.dim))
        }
    };
    let ui = &app.bridge_ui;
    lines.push(Line::from(vec![
        tab_badge(ui.sub_tab == BridgeSubTab::Moat, &moat_label),
        Span::raw("  "),
        tab_badge(ui.sub_tab == BridgeSubTab::Configured, &cfg_label),
        Span::styled(
            if app.config.tor.use_bridges {
                "    UseBridges: ON (u)"
            } else {
                "    UseBridges: OFF (u)"
            },
            Style::default().fg(if app.config.tor.use_bridges { t.green } else { t.yellow }),
        ),
    ]));
    lines.push(Line::raw(""));

    if ui.add_input_mode {
        lines.push(Line::styled(
            "Type or Paste bridge line(s) (e.g. `obfs4 IP:PORT FP cert=...` — Enter to save, Esc to cancel):",
            Style::default().fg(t.cyan),
        ));
        lines.push(Line::styled(
            format!("> {}█", ui.add_input),
            Style::default().fg(t.green).add_modifier(Modifier::BOLD),
        ));
        lines.push(Line::raw(""));
    }

    let max_vis = state::bridge_list_max_visible(area, ui.add_input_mode);

    match ui.sub_tab {
        BridgeSubTab::Configured => {
            let items = &app.config.tor.bridges;
            if items.is_empty() {
                lines.push(Line::styled(
                    "No bridges configured yet. Press 'n' (or Paste) to add custom bridges, or '1' for torproject.org.",
                    Style::default().fg(t.dim),
                ));
            } else {
                lines.push(Line::styled(
                    "   EN   TRANSPORT    ADDRESS                     LATENCY",
                    Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
                ));
                let row_y = area.y + 1 + lines.len() as u16;
                let start = ui.scroll_offset.min(items.len().saturating_sub(1));
                let end = (start + max_vis).min(items.len());
                app.layout.bridge_rows_rect = Some((
                    Rect::new(area.x + 1, row_y, area.width.saturating_sub(2), (end - start) as u16),
                    start,
                ));
                for (idx, entry) in items.iter().enumerate().take(end).skip(start) {
                    let parsed = crate::torrc::parse_bridge_line(&entry.raw);
                    let (tr, addr) = parsed
                        .as_ref()
                        .map(|b| (b.transport.clone(), b.address.clone()))
                        .unwrap_or_else(|| ("unknown".into(), entry.raw.clone()));
                    let lat_span = match snap.bridges.get(idx) {
                        Some(s) if s.active => Span::styled("★ LIVE", Style::default().fg(t.green)),
                        Some(s) if s.ok => Span::styled(
                            s.latency_ms.map(|m| format!("{m}ms")).unwrap_or_else(|| "ok".into()),
                            Style::default().fg(t.green),
                        ),
                        Some(_) => Span::styled("unreachable", Style::default().fg(t.red)),
                        None => Span::styled("--", Style::default().fg(t.dim)),
                    };
                    lines.push(bridge_table_row(
                        &t,
                        idx == ui.cursor,
                        entry.enabled,
                        &tr,
                        &addr,
                        None,
                        lat_span,
                    ));
                }
            }
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "Tab/1: torproject.org · n/Paste: add · Space: toggle · d: del · u: UseBridges · t: test · Enter: reload Tor",
                Style::default().fg(t.accent),
            ));
        }
        BridgeSubTab::Moat => {
            if snap.moat_loading {
                lines.push(Line::styled(
                    "Fetching bridges from bridges.torproject.org...",
                    Style::default().fg(t.cyan),
                ));
            } else if let Some(ref err) = snap.moat_error {
                lines.push(Line::styled(format!("✗ {err}"), Style::default().fg(t.red)));
                lines.push(Line::styled(
                    "Press 'r' to retry, 'n' (or Paste) to add custom bridges, or '2' for My Bridges.",
                    Style::default().fg(t.dim),
                ));
            } else if snap.moat_items.is_empty() {
                lines.push(Line::styled(
                    "Press 'r' to fetch bridges from bridges.torproject.org, or 'n'/Paste to add custom.",
                    Style::default().fg(t.yellow),
                ));
            } else {
                let sel_count = ui.moat_selected.iter().filter(|&&s| s).count();
                let mode_str = if ui.replace_mode { "Replace (m)" } else { "Append (m)" };
                let extra = if ui.auto_best_pending {
                    "   [Auto-Best probing...]"
                } else if snap.moat_testing {
                    "   [Testing...]"
                } else {
                    ""
                };
                lines.push(Line::styled(
                    format!("Selected: {sel_count}/{}   Mode: {mode_str}{extra}", snap.moat_items.len()),
                    Style::default().fg(t.cyan),
                ));
                lines.push(Line::styled(
                    "   SEL  TRANSPORT    HOST / TARGET               SOURCE    LATENCY",
                    Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
                ));
                let row_y = area.y + 1 + lines.len() as u16;
                let start = ui.scroll_offset.min(snap.moat_items.len().saturating_sub(1));
                let end = (start + max_vis).min(snap.moat_items.len());
                app.layout.bridge_rows_rect = Some((
                    Rect::new(area.x + 1, row_y, area.width.saturating_sub(2), (end - start) as u16),
                    start,
                ));
                for (idx, b) in snap.moat_items.iter().enumerate().take(end).skip(start) {
                    let is_sel = ui.moat_selected.get(idx).copied().unwrap_or(false);
                    let is_new = !crate::torrc::is_bridge_in_config(&app.config, &b.raw);
                    let src_badge = if is_new {
                        Span::styled(
                            format!("{:<9} ", truncate_chars(&format!("{}+", b.source), 9)),
                            Style::default().fg(t.green).bg(if idx == ui.cursor { t.sel_bg } else { t.surface }),
                        )
                    } else {
                        Span::styled(
                            "saved     ",
                            Style::default().fg(t.dim).bg(if idx == ui.cursor { t.sel_bg } else { t.surface }),
                        )
                    };
                    let lat_span = match snap.moat_latencies.get(idx).and_then(|o| o.as_ref()) {
                        Some(Ok(ms)) => Span::styled(format!("{ms}ms"), Style::default().fg(t.green)),
                        Some(Err(_)) => Span::styled("unreachable", Style::default().fg(t.red)),
                        None => Span::styled("--", Style::default().fg(t.dim)),
                    };
                    lines.push(bridge_table_row(
                        &t,
                        idx == ui.cursor,
                        is_sel,
                        &b.transport,
                        &b.probe_target(),
                        Some(src_badge),
                        lat_span,
                    ));
                }
            }
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "Tab/2: My Bridges · B: auto-best 3 · n/Paste: add · Space: toggle · a: all · o: ok · t: test · r: fetch · m: mode · Enter: apply",
                Style::default().fg(t.accent),
            ));
        }
    }

    if let Some(ref msg) = ui.status_msg {
        let col = if msg.starts_with('✗') { t.red } else { t.green };
        lines.push(Line::styled(msg.clone(), Style::default().fg(col)));
    }

    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface("Bridge Manager"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn bridge_table_row<'a>(
    t: &Theme,
    selected_row: bool,
    checked: bool,
    transport: &str,
    target: &str,
    source: Option<Span<'a>>,
    lat_span: Span<'a>,
) -> Line<'a> {
    let row_bg = if selected_row { t.sel_bg } else { t.surface };
    let mut spans = vec![
        Span::styled(
            if selected_row { "▶ " } else { "  " },
            Style::default().fg(t.cyan).bg(row_bg),
        ),
        Span::styled(
            if checked { "[✓]  " } else { "[ ]  " },
            Style::default()
                .fg(if checked { t.green } else { t.dim })
                .bg(row_bg),
        ),
        Span::styled(
            format!("[{:<10}] ", transport),
            Style::default().fg(t.accent).bg(row_bg),
        ),
        Span::styled(
            format!("{:<27} ", truncate_chars(target, 26)),
            Style::default().fg(t.fg).bg(row_bg),
        ),
    ];
    if let Some(src_span) = source {
        spans.push(src_span);
    }
    spans.push(lat_span);
    Line::from(spans)
}

pub(super) fn draw_settings_popup(f: &mut Frame, app: &mut UiApp) {
    let t = &app.theme;
    let area = centered_rect_bounded(68, 76, 19, 78, f.area());
    app.layout.active_popup_rect = Some(area);
    f.render_widget(Clear, area);

    let cfg = &app.config;
    let ui = &app.settings_ui;
    let exit_str = if cfg.tor.exit_nodes.is_empty() {
        "Auto (recommended)".to_string()
    } else {
        cfg.tor.exit_nodes.join(", ")
    };
    let proxy_str = if cfg.tor.upstream_proxy.trim().is_empty() {
        "None (direct / bridges)".to_string()
    } else {
        cfg.tor.upstream_proxy.clone()
    };

    let rows = [
        ("Exit Country Nodes (Enter to edit)", exit_str),
        (
            "Strict Exit Enforcement (StrictNodes)",
            if cfg.tor.strict_nodes { "ON" } else { "OFF" }.into(),
        ),
        (
            "Block IPv6 Egress",
            if cfg.firewall.block_ipv6 { "ON" } else { "OFF" }.into(),
        ),
        (
            "Block FORWARD (Docker/VM leak guard)",
            if cfg.firewall.block_forward { "ON" } else { "OFF" }.into(),
        ),
        (
            "Strict LAN Block (untrusted Wi-Fi)",
            if cfg.firewall.block_lan { "ON" } else { "OFF" }.into(),
        ),
        (
            "Auto-Failover Stalled Bridges",
            if cfg.general.auto_failover_bridges { "ON" } else { "OFF" }.into(),
        ),
        ("DNS Mode", cfg.dns.mode.clone()),
        ("Upstream Proxy Chain (socks5/http)", proxy_str),
        (
            "TUI Theme (Space to cycle)",
            format!("{} ({})", cfg.general.theme, t.label),
        ),
        (
            "Raw torrc Overrides (⚠ Expert Only)",
            "Enter to open [E]".into(),
        ),
    ];

    let mut lines = vec![
        Line::styled(
            "Configure routing, exit nodes, firewall guards, theme & proxy chaining:",
            Style::default().fg(t.dim),
        ),
        Line::raw(""),
    ];

    for (idx, (label, val)) in rows.iter().enumerate() {
        let sel = idx == ui.cursor;
        let bg = if sel { t.sel_bg } else { t.surface };
        lines.push(Line::from(vec![
            Span::styled(
                if sel { "▶ " } else { "  " },
                Style::default().fg(t.cyan).bg(bg),
            ),
            Span::styled(format!("{:<42} ", label), Style::default().fg(t.fg).bg(bg)),
            Span::styled(
                val.clone(),
                Style::default()
                    .fg(if val == "ON" { t.green } else { t.cyan })
                    .bg(bg)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }

    if ui.custom_exit_mode {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!(
                "Exit ISO codes (comma-sep, or empty for Auto): {}█",
                ui.custom_exit_input
            ),
            Style::default().fg(t.green),
        ));
    }
    if ui.custom_proxy_mode {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!(
                "Upstream proxy (e.g. socks5://127.0.0.1:10808, empty=none): {}█",
                ui.custom_proxy_input
            ),
            Style::default().fg(t.green),
        ));
    }
    if let Some(ref msg) = ui.status_msg {
        lines.push(Line::raw(""));
        lines.push(Line::styled(msg.clone(), Style::default().fg(t.green)));
    }

    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "↑/↓: select · Space/Enter: toggle or edit · s: save & apply · Esc: close",
        Style::default().fg(t.accent),
    ));

    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface("Exit, Firewall & Theme Settings"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

pub(super) fn draw_profile_popup(f: &mut Frame, app: &mut UiApp) {
    let t = &app.theme;
    let area = centered_rect_bounded(58, 60, 14, 55, f.area());
    app.layout.active_popup_rect = Some(area);
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::styled("Select operating profile or mode:", Style::default().fg(t.dim)),
        Line::raw(""),
    ];
    for (idx, (name, desc)) in PROFILE_CHOICES.iter().enumerate() {
        let sel = idx == app.profile_ui.cursor;
        let active = *name == app.snapshot.active_profile
            || (*name == "lockdown" && matches!(app.snapshot.tunnel_state, TunnelState::Lockdown));
        let bg = if sel { t.sel_bg } else { t.surface };
        lines.push(Line::from(vec![
            Span::styled(
                if sel { "▶ " } else { "  " },
                Style::default().fg(t.cyan).bg(bg),
            ),
            Span::styled(
                format!("{:<13}", name),
                Style::default()
                    .fg(if active { t.green } else { t.accent })
                    .bg(bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(*desc, Style::default().fg(t.fg).bg(bg)),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "↑/↓: choose · Enter: apply · Esc: close",
        Style::default().fg(t.accent),
    ));

    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface("Profiles & Modes"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

pub(super) fn draw_help_popup(f: &mut Frame, app: &mut UiApp) {
    let t = &app.theme;
    let area = centered_rect_bounded(70, 78, 22, 84, f.area());
    app.layout.active_popup_rect = Some(area);
    f.render_widget(Clear, area);

    let sections = [
        ("Core Tunnel Controls", t.cyan, &[
            ("ctrl+z", "Start / Stop Tor engine"),
            ("ctrl+x", "Enable / Disable system-wide transparent tunnel"),
            ("ctrl+n", "Request fresh Tor exit identity (SIGNAL NEWNYM)"),
            ("R", "Rotate to next configured bridge & reload Tor"),
            ("!", "Immediate emergency LOCKDOWN (drops all non-Tor traffic)"),
        ][..]),
        ("Tabs & Navigation (or Mouse Click / Wheel)", t.accent, &[
            ("1 / 2 / 3 / 4", "Switch Logs, Circuits, DNS Monitor, Apps/Cgroups"),
            ("/", "Live search filter inside Logs or DNS Monitor"),
            ("f / d", "Logs: cycle level filter (All/Signals/Errors) / toggle dedup"),
            ("s", "DNS: cycle sort (Recent / Slowest / Cache Hits)"),
            ("↑/↓ / x", "Circuits: select circuit / close & rebuild circuit"),
        ][..]),
        ("Popups, Themes & Clipboard", t.green, &[
            ("b", "Bridge Manager (Moat fetch, B: auto-best 3, n/Paste: add)"),
            ("e / p", "Exit Country & Firewall Settings / Operating Profiles"),
            ("E", "Advanced raw torrc editor/viewer (/etc/torjet/torrc.custom) [⚠ Expert]"),
            ("t", "Cycle theme (auto/custom/Omarchy/pywal, onion, tokyo, catppuccin, ansi)"),
            ("h / i", "Live Leak Audit / Public Exit IP Verification"),
            ("c / ctrl+q", "Copy exit IP/route/.onion (OSC 52) / Force teardown quit"),
        ][..]),
    ];

    let mut lines = Vec::new();
    for (heading, col, items) in sections {
        lines.push(Line::styled(
            heading,
            Style::default().fg(col).add_modifier(Modifier::BOLD),
        ));
        for &(key, desc) in items {
            lines.push(Line::from(vec![
                Span::styled(format!("  {key:<14} "), Style::default().fg(t.cyan)),
                Span::styled(desc, Style::default().fg(t.fg)),
            ]));
        }
        lines.push(Line::raw(""));
    }
    lines.push(Line::styled(
        "Esc / ? / q: close help",
        Style::default().fg(t.accent),
    ));

    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface("Torjet TUI Keybindings & Mouse Guide"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

pub(super) fn draw_torrc_popup(f: &mut Frame, app: &mut UiApp) {
    let t = &app.theme;
    let area = state::torrc_popup_area(f.area());
    app.layout.active_popup_rect = Some(area);
    f.render_widget(Clear, area);

    let ui = &app.torrc_ui;
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                " ⚠ ADVANCED USERS ONLY ",
                Style::default()
                    .fg(t.badge_fg)
                    .bg(t.red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                " Raw directives bypass safety profiles. Do NOT override TransPort/DNSPort/ControlPort/User/DisableNetwork.",
                Style::default().fg(t.yellow),
            ),
        ]),
        Line::raw(""),
    ];

    let badge = |active: bool, label: &str| {
        if active {
            Span::styled(
                format!(" {label} "),
                Style::default()
                    .fg(t.badge_fg)
                    .bg(t.cyan)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(format!(" {label} "), Style::default().fg(t.dim))
        }
    };
    let perm_badge = if ui.can_edit {
        Span::styled("  [ROOT EDIT]", Style::default().fg(t.green))
    } else {
        Span::styled("  [READ-ONLY: sudo]", Style::default().fg(t.yellow))
    };
    lines.push(Line::from(vec![
        badge(
            ui.sub_tab == TorrcSubTab::Custom,
            &format!("[1] custom ({})", ui.lines.len()),
        ),
        Span::raw(" "),
        badge(
            ui.sub_tab == TorrcSubTab::Rendered,
            &format!("[2] effective ({})", ui.rendered_lines.len()),
        ),
        perm_badge,
    ]));

    for w in ui.warnings.iter().take(3) {
        lines.push(Line::styled(format!("⚠ {w}"), Style::default().fg(t.yellow)));
    }
    if ui.add_mode {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "Add raw torrc line (e.g. `NumEntryGuards 2` or `CircuitBuildTimeout 30`):",
            Style::default().fg(t.cyan),
        ));
        lines.push(Line::styled(
            format!("> {}█", ui.add_input),
            Style::default().fg(t.green).add_modifier(Modifier::BOLD),
        ));
    }
    lines.push(Line::raw(""));

    let active_lines = match ui.sub_tab {
        TorrcSubTab::Custom => &ui.lines,
        TorrcSubTab::Rendered => &ui.rendered_lines,
    };
    let max_vis = state::torrc_list_max_visible(area, ui.add_mode, ui.warnings.len());
    if active_lines.is_empty() {
        lines.push(Line::styled(
            match ui.sub_tab {
                TorrcSubTab::Custom => {
                    "(empty — press 'n'/Paste to stage a custom directive or 'e' for $EDITOR)"
                }
                TorrcSubTab::Rendered => "(no rendered torrc snapshot loaded yet)",
            },
            Style::default().fg(t.dim),
        ));
    } else {
        let start = ui.scroll_offset.min(active_lines.len().saturating_sub(1));
        let end = (start + max_vis).min(active_lines.len());
        let width_limit = area.width.saturating_sub(10) as usize;
        for (idx, line) in active_lines.iter().enumerate().take(end).skip(start) {
            let sel = idx == ui.cursor && ui.sub_tab == TorrcSubTab::Custom;
            let bg = if sel { t.sel_bg } else { t.surface };
            let trimmed = line.trim_start();
            let text_spans = if trimmed.starts_with('#') {
                vec![Span::styled(
                    truncate_chars(line, width_limit),
                    Style::default().fg(t.dim).bg(bg),
                )]
            } else {
                let mut parts = trimmed.splitn(2, char::is_whitespace);
                let key = parts.next().unwrap_or("");
                let rest = parts.next().unwrap_or("");
                let key_col = if crate::torrc::is_protected_torrc_key(&key.to_ascii_lowercase()) {
                    t.red
                } else {
                    t.cyan
                };
                vec![
                    Span::styled(
                        key.to_string(),
                        Style::default()
                            .fg(key_col)
                            .bg(bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        truncate_chars(&format!(" {rest}"), width_limit.saturating_sub(key.len())),
                        Style::default().fg(t.fg).bg(bg),
                    ),
                ]
            };
            let mut row = vec![
                Span::styled(
                    if sel { "▶ " } else { "  " },
                    Style::default().fg(t.cyan).bg(bg),
                ),
                Span::styled(
                    format!("{:>3} │ ", idx + 1),
                    Style::default().fg(t.dim).bg(bg),
                ),
            ];
            row.extend(text_spans);
            lines.push(Line::from(row));
        }
    }

    lines.push(Line::raw(""));
    if let Some(ref msg) = ui.status_msg {
        let col = if msg.starts_with('✗') {
            t.red
        } else if msg.starts_with('⚠') {
            t.yellow
        } else {
            t.green
        };
        lines.push(Line::styled(msg.clone(), Style::default().fg(col)));
    }
    lines.push(Line::styled(
        if ui.sub_tab == TorrcSubTab::Custom {
            "Tab/1-2: view · e: $EDITOR · n/Paste: add · d: del · v: verify · Enter/s: save & reload · X: reset · Esc: close"
        } else {
            "Tab/1-2: switch to custom · ↑/↓/PgUp/PgDn: scroll · Esc: close"
        },
        Style::default().fg(t.accent),
    ));

    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface("Advanced Raw torrc (/etc/torjet/torrc.custom)"))
            .wrap(Wrap { trim: false }),
        area,
    );
}
