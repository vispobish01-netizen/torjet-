//! Main TUI dashboard layout, status panes, charts, interactive logs, circuit topology, DNS, and cgroup apps.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::ipc::{AppCgroupMode, TorState, TunnelState};

use super::popups;
use super::state::{DnsSortMode, RightTab, UiApp};
use super::theme::{
    analyze_diagnostic_hint, filter_and_dedup_logs, format_ip_info, format_rate_kbps,
    gradient_sparkline_width, human_bytes, pulse, style_log_chunk, truncate_chars, wrap_chars,
    LEFT_WIDTH,
};

pub(super) fn draw(f: &mut Frame, app: &mut UiApp) {
    app.layout.active_popup_rect = None;
    app.layout.bridge_rows_rect = None;
    let t = app.theme.clone();

    if f.area().width < 70 || f.area().height < 20 {
        let msg = vec![
            Line::styled(
                "Torjet",
                Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
            Line::raw(""),
            Line::styled(
                format!("Terminal too small ({}x{})", f.area().width, f.area().height),
                Style::default().fg(t.yellow),
            ),
            Line::styled("Resize to at least 70x20", Style::default().fg(t.dim)),
        ];
        let p = Paragraph::new(msg)
            .style(t.base_style())
            .alignment(ratatui::layout::Alignment::Center)
            .block(t.panel("Torjet"));
        f.render_widget(p, f.area());
        return;
    }

    f.render_widget(Block::default().style(t.base_style()), f.area());

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // sleek header
            Constraint::Min(12),   // main body
            Constraint::Length(1), // shortcuts bar
        ])
        .split(f.area());

    draw_header(f, app, root[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(LEFT_WIDTH), Constraint::Min(24)])
        .split(root[1]);

    draw_left_panel(f, app, body[0]);
    draw_right_panel(f, app, body[1]);
    draw_shortcuts(f, app, root[2]);

    if app.show_ip_popup {
        popups::draw_ip_popup(f, app);
    }
    if app.show_health_popup {
        popups::draw_health_popup(f, app);
    }
    if app.bridge_ui.show_popup {
        popups::draw_bridge_popup(f, app);
    }
    if app.settings_ui.show_popup {
        popups::draw_settings_popup(f, app);
    }
    if app.profile_ui.show_popup {
        popups::draw_profile_popup(f, app);
    }
    if app.torrc_ui.show_popup {
        popups::draw_torrc_popup(f, app);
    }
    if app.show_help_popup {
        popups::draw_help_popup(f, app);
    }
}

fn draw_header(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let snap = &app.snapshot;
    let is_daemon = app.attached_remote || snap.is_daemon;
    let mode_tag = if is_daemon { "DAEMON" } else { "STANDALONE" };
    let mode_color = if is_daemon { t.cyan } else { t.accent };

    let (shield_tag, shield_fg, shield_bg) = match &snap.tunnel_state {
        TunnelState::Lockdown => (" LOCKDOWN ", t.badge_fg, t.red),
        TunnelState::ActiveVerified => (" PROTECTED ", t.badge_fg, t.green),
        TunnelState::Enabling | TunnelState::Verifying { .. } => {
            (" VERIFYING ", t.badge_fg, t.yellow)
        }
        _ if snap.app_tunnel_active => (" APP-CGROUP ", t.badge_fg, t.cyan),
        _ => (" STANDBY ", t.dim, t.surface),
    };

    let mut spans = vec![
        Span::styled(
            " TORJET v1.0 ",
            Style::default()
                .fg(t.badge_fg)
                .bg(t.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {mode_tag} "),
            Style::default()
                .fg(t.badge_fg)
                .bg(mode_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            shield_tag,
            Style::default()
                .fg(shield_fg)
                .bg(shield_bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "  fw:{}  profile:{}  theme:{}  SOCKS:{}",
                snap.firewall_backend,
                snap.active_profile,
                t.label,
                crate::paths::SOCKS_PORT
            ),
            Style::default().fg(t.dim).bg(t.bg),
        ),
    ];

    if let Some((ref banner, at)) = app.status_banner {
        if at.elapsed().as_secs() < 5 {
            spans.push(Span::styled(
                format!("   · {banner}"),
                Style::default().fg(t.yellow).bg(t.bg),
            ));
        }
    }

    let p = Paragraph::new(vec![Line::from(spans)])
        .style(t.base_style())
        .block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(t.border).bg(t.bg))
                .style(t.base_style()),
        );
    f.render_widget(p, area);
}

fn draw_left_panel(f: &mut Frame, app: &UiApp, area: Rect) {
    let status_h = if area.height >= 34 {
        19
    } else if area.height >= 28 {
        17
    } else {
        14
    };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(status_h), // status
            Constraint::Length(6),        // speed
            Constraint::Length(3),        // bootstrap
            Constraint::Min(4),           // bridges
        ])
        .split(area);

    draw_status(f, app, chunks[0]);
    draw_speed(f, app, chunks[1]);
    draw_bootstrap(f, app, chunks[2]);
    draw_bridges(f, app, chunks[3]);
}

fn draw_status(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let snap = &app.snapshot;
    let dot = if pulse(app) { "● " } else { "○ " };

    let (tor_txt, tor_color, tor_dot) = match snap.tor_state {
        TorState::Running => ("Running", t.green, dot),
        TorState::Starting => ("Starting", t.yellow, dot),
        TorState::Stopped => ("Stopped", t.red, "  "),
    };

    let (tun_txt, tun_color, tun_dot) = match &snap.tunnel_state {
        TunnelState::Inactive => ("Inactive".to_string(), t.red, "  "),
        TunnelState::Enabling => ("Enabling...".to_string(), t.yellow, dot),
        TunnelState::TorOffline => ("Paused (Tor offline)".to_string(), t.yellow, "! "),
        TunnelState::Verifying { attempt, max } => {
            (format!("Verifying ({attempt}/{max})..."), t.cyan, dot)
        }
        TunnelState::ActiveVerified => ("Active (verified)".to_string(), t.green, dot),
        TunnelState::Lockdown => ("LOCKDOWN (fail-closed)".to_string(), t.red, "■ "),
        TunnelState::Failed(reason) => (
            format!("Failed ({})", truncate_chars(reason, 22)),
            t.red,
            "✗ ",
        ),
    };

    let uptime = snap
        .uptime_secs
        .map(|s| format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60))
        .unwrap_or_else(|| "--:--:--".to_string());

    let exit_str = if app.config.tor.exit_nodes.is_empty() {
        "Auto".to_string()
    } else {
        let s = app.config.tor.exit_nodes.join(",");
        if app.config.tor.strict_nodes {
            format!("{s} (strict)")
        } else {
            s
        }
    };

    let route = snap
        .circuit_route
        .as_deref()
        .map(|r| truncate_chars(r, 29))
        .unwrap_or_else(|| "waiting for circuit...".into());

    let dns_label = if snap.tunnel_active {
        if let Some(ref ip) = snap.dns_active_ip {
            format!("Tor DNS ({ip})")
        } else {
            "Tor DNS (NAT :5353)".into()
        }
    } else {
        "system default".into()
    };

    let mut guards = Vec::new();
    if app.config.firewall.block_ipv6 {
        guards.push("IPv6");
    }
    if app.config.firewall.block_forward {
        guards.push("FWD");
    }
    if app.config.firewall.block_lan {
        guards.push("LAN");
    }
    let guard_str = if snap.tunnel_active || matches!(snap.tunnel_state, TunnelState::Lockdown) {
        format!("UDP/ICMP/{}", guards.join("/"))
    } else if snap.app_tunnel_active {
        "App cgroup active".into()
    } else {
        "inactive".into()
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Tor:     ", Style::default().fg(t.dim)),
            Span::styled(tor_dot, Style::default().fg(tor_color)),
            Span::styled(
                tor_txt,
                Style::default().fg(tor_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Tunnel:  ", Style::default().fg(t.dim)),
            Span::styled(tun_dot, Style::default().fg(tun_color)),
            Span::styled(
                tun_txt,
                Style::default().fg(tun_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Guards:  ", Style::default().fg(t.dim)),
            Span::styled(
                guard_str,
                Style::default().fg(
                    if snap.tunnel_active || matches!(snap.tunnel_state, TunnelState::Lockdown) {
                        t.green
                    } else {
                        t.dim
                    },
                ),
            ),
        ]),
        Line::from(vec![
            Span::styled("DNS:     ", Style::default().fg(t.dim)),
            Span::styled(
                dns_label,
                Style::default().fg(if snap.tunnel_active { t.green } else { t.dim }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Exit:    ", Style::default().fg(t.dim)),
            Span::styled(exit_str, Style::default().fg(t.cyan)),
            Span::styled(format!("  Up: {uptime}"), Style::default().fg(t.dim)),
        ]),
        Line::from(vec![
            Span::styled("Route:   ", Style::default().fg(t.dim)),
            Span::styled(route, Style::default().fg(t.accent)),
        ]),
    ];

    if let Some(ref before) = snap.before_ip {
        lines.push(Line::from(vec![
            Span::styled("Before:  ", Style::default().fg(t.dim)),
            Span::styled(
                truncate_chars(&format_ip_info(before), 30),
                Style::default().fg(t.dim),
            ),
        ]));
    }

    if let Some(ref pub_ip) = snap.public_ip {
        lines.push(Line::from(vec![
            Span::styled("Public:  ", Style::default().fg(t.dim)),
            Span::styled(
                truncate_chars(&format_ip_info(pub_ip), 30),
                Style::default().fg(t.fg).add_modifier(Modifier::BOLD),
            ),
        ]));
    } else if snap.tunnel_active {
        lines.push(Line::styled(
            "Public:  verifying...",
            Style::default().fg(t.cyan),
        ));
    } else {
        lines.push(Line::styled(
            "Public:  checking...",
            Style::default().fg(t.dim),
        ));
    }

    if !app.config.tor.upstream_proxy.trim().is_empty() {
        lines.push(Line::styled(
            format!("Chain:   {}", truncate_chars(&app.config.tor.upstream_proxy, 30)),
            Style::default().fg(t.yellow),
        ));
    }

    if let Some(age) = snap.last_identity_age_secs {
        lines.push(Line::styled(
            format!("NEWNYM:  requested {age}s ago"),
            Style::default().fg(t.dim),
        ));
    }

    match &snap.tunnel_state {
        TunnelState::ActiveVerified => {
            lines.push(Line::styled(
                "✓ Tor exit verified · zero-leak active",
                Style::default().fg(t.green).add_modifier(Modifier::BOLD),
            ));
        }
        TunnelState::Failed(_) => {
            lines.push(Line::styled(
                "✗ Rolled back — 'r' retry / 'R' next bridge",
                Style::default().fg(t.yellow),
            ));
        }
        _ => {}
    }

    if let Some(hint) = analyze_diagnostic_hint(snap) {
        lines.push(Line::styled(
            format!("! {hint}"),
            Style::default().fg(t.yellow).add_modifier(Modifier::BOLD),
        ));
    }

    let p = Paragraph::new(lines)
        .style(t.base_style())
        .block(t.panel("Status"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn draw_speed(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let snap = &app.snapshot;
    let cur_down = snap.rx_bps / 1024.0;
    let cur_up = snap.tx_bps / 1024.0;

    let block = t.panel("Throughput");
    let inner = block.inner(area);
    f.render_widget(block, area);
    f.render_widget(Block::default().style(t.base_style()), inner);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);

    let chart_w = inner.width as usize;
    let (down_line, down_peak) = gradient_sparkline_width(
        &snap.down_history,
        chart_w,
        t.spark_down_low,
        t.spark_down_high,
        t.green,
        t,
    );
    let (up_line, up_peak) = gradient_sparkline_width(
        &snap.up_history,
        chart_w,
        t.spark_up_low,
        t.spark_up_high,
        t.yellow,
        t,
    );

    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!("↓ {}", format_rate_kbps(cur_down)),
                Style::default().fg(t.green).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  pk:{}", format_rate_kbps(down_peak)),
                Style::default().fg(t.dim),
            ),
            Span::styled(
                format!("  Σ {}", human_bytes(snap.total_down_bytes)),
                Style::default().fg(t.green),
            ),
        ]))
        .style(t.base_style()),
        rows[0],
    );
    f.render_widget(Paragraph::new(down_line).style(t.base_style()), rows[1]);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!("↑ {}", format_rate_kbps(cur_up)),
                Style::default().fg(t.yellow).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  pk:{}", format_rate_kbps(up_peak)),
                Style::default().fg(t.dim),
            ),
            Span::styled(
                format!("  Σ {}", human_bytes(snap.total_up_bytes)),
                Style::default().fg(t.yellow),
            ),
        ]))
        .style(t.base_style()),
        rows[2],
    );
    f.render_widget(Paragraph::new(up_line).style(t.base_style()), rows[3]);
}

fn draw_bootstrap(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let snap = &app.snapshot;
    let label = if snap.bootstrap_pct == 100 {
        "Bootstrapped 100% — Ready".to_string()
    } else if snap.bootstrap_msg.is_empty() {
        format!("Bootstrapped {}%", snap.bootstrap_pct)
    } else {
        truncate_chars(
            &format!("{}% — {}", snap.bootstrap_pct, snap.bootstrap_msg),
            area.width.saturating_sub(4) as usize,
        )
    };
    let color = if snap.bootstrap_pct == 100 {
        t.green
    } else {
        t.yellow
    };
    let gauge = Gauge::default()
        .block(t.panel("Bootstrap"))
        .gauge_style(Style::default().fg(color).bg(t.bg))
        .use_unicode(true)
        .label(Span::styled(
            label,
            Style::default().fg(t.fg).add_modifier(Modifier::BOLD),
        ))
        .percent(snap.bootstrap_pct as u16);
    f.render_widget(gauge, area);
}

fn draw_bridges(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let snap = &app.snapshot;
    let mode_title = if app.config.tor.use_bridges {
        "Bridges (ON)"
    } else {
        "Bridges (OFF)"
    };

    let items: Vec<ListItem> = if snap.bridges.is_empty() {
        vec![ListItem::new(Span::styled(
            "No bridges (press 'b' to manage)",
            Style::default().fg(t.dim).bg(t.bg),
        ))]
    } else {
        // Pin live active bridge first, then enabled bridges, then disabled entries.
        let mut ordered: Vec<&crate::ipc::BridgeStatus> = snap.bridges.iter().collect();
        ordered.sort_by_key(|b| (!b.active, !b.enabled));
        ordered
            .into_iter()
            .map(|b| {
                let state_tag = if b.active {
                    "★"
                } else if b.enabled {
                    "●"
                } else {
                    "○"
                };
                let state_col = if b.active {
                    t.cyan
                } else if !b.enabled {
                    t.dim
                } else if b.ok {
                    t.green
                } else {
                    t.red
                };
                let lat = if !b.enabled {
                    "disabled".into()
                } else if b.ok {
                    b.latency_ms
                        .map(|ms| format!("{ms}ms"))
                        .unwrap_or_else(|| "ok".into())
                } else {
                    "fail".into()
                };
                let mut row_spans = vec![
                    Span::styled(format!("{state_tag} "), Style::default().fg(state_col).bg(t.bg)),
                    Span::styled(
                        format!("{:<19} ", truncate_chars(&b.line, 19)),
                        Style::default()
                            .fg(if b.active || b.enabled { t.fg } else { t.dim })
                            .bg(t.bg),
                    ),
                    Span::styled(
                        format!("[{}] ", b.transport),
                        Style::default().fg(t.accent).bg(t.bg),
                    ),
                    Span::styled(
                        lat,
                        Style::default()
                            .fg(if b.ok { t.dim } else { t.red })
                            .bg(t.bg),
                    ),
                ];
                if b.active {
                    row_spans.push(Span::styled(
                        " LIVE",
                        Style::default().fg(t.green).add_modifier(Modifier::BOLD),
                    ));
                }
                ListItem::new(Line::from(row_spans))
            })
            .collect()
    };
    f.render_widget(
        List::new(items).style(t.base_style()).block(t.panel(mode_title)),
        area,
    );
}

fn draw_right_panel(f: &mut Frame, app: &mut UiApp, area: Rect) {
    let t = app.theme.clone();
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(6)])
        .split(area);

    let tab_defs = [
        (RightTab::Logs, "[1] Logs".to_string()),
        (
            RightTab::Circuits,
            format!(
                "[2] Circuits ({}) & Streams ({})",
                app.snapshot.circuits.len(),
                app.snapshot.streams.len()
            ),
        ),
        (
            RightTab::Dns,
            format!("[3] DNS ({})", app.snapshot.dns_queries.len()),
        ),
        (
            RightTab::Apps,
            format!("[4] Apps ({})", app.snapshot.app_procs.len()),
        ),
    ];

    let mut spans = Vec::new();
    let mut x = layout[0].x;
    for (idx, (tab, label)) in tab_defs.iter().enumerate() {
        let cell_w = (label.chars().count() as u16).saturating_add(2);
        app.layout.tab_rects[idx] = (Rect::new(x, layout[0].y, cell_w, 1), *tab);
        x = x.saturating_add(cell_w).saturating_add(1);

        if app.right_tab == *tab {
            spans.push(Span::styled(
                format!(" {label} "),
                Style::default()
                    .fg(t.badge_fg)
                    .bg(t.cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            spans.push(Span::styled(
                format!(" {label} "),
                Style::default().fg(t.dim).bg(t.surface),
            ));
        }
        if idx + 1 < tab_defs.len() {
            spans.push(Span::raw(" "));
        }
    }

    f.render_widget(Paragraph::new(Line::from(spans)).style(t.base_style()), layout[0]);

    match app.right_tab {
        RightTab::Logs => draw_logs(f, app, layout[1]),
        RightTab::Circuits => draw_circuits_tab(f, app, layout[1]),
        RightTab::Dns => draw_dns_tab(f, app, layout[1]),
        RightTab::Apps => draw_apps_tab(f, app, layout[1]),
    }
}

fn draw_logs(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let show_search_bar = app.log_search_mode || !app.log_search_query.is_empty();
    let (list_area, search_area_opt) = if show_search_bar && area.height > 4 {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(4), Constraint::Length(1)])
            .split(area);
        (split[0], Some(split[1]))
    } else {
        (area, None)
    };

    let inner_w = list_area.width.saturating_sub(2) as usize;
    let visible_h = list_area.height.saturating_sub(2) as usize;

    let filtered = filter_and_dedup_logs(
        &app.snapshot.logs,
        app.log_filter,
        &app.log_search_query,
        app.log_dedup,
    );

    let mut wrapped_lines = Vec::new();
    for (text, tone) in &filtered {
        for chunk in wrap_chars(text, inner_w) {
            wrapped_lines.push((*tone, chunk));
        }
    }

    let total = wrapped_lines.len();
    let max_start = total.saturating_sub(visible_h);
    let clamped_scroll = app.log_scroll.min(max_start);
    let start = max_start.saturating_sub(clamped_scroll);
    let end = (start + visible_h).min(total);

    let items: Vec<ListItem> = wrapped_lines[start..end]
        .iter()
        .map(|(tone, chunk)| ListItem::new(style_log_chunk(chunk, *tone, t)))
        .collect();

    let mut badges = vec![format!("f:{}", app.log_filter.label())];
    if app.log_dedup {
        badges.push("dedup".into());
    }
    if clamped_scroll > 0 {
        badges.push(format!("PAUSED ▲ +{clamped_scroll}"));
    }
    let title = format!("Logs [{}]  (/ search · f filter · d dedup)", badges.join(" · "));

    f.render_widget(
        List::new(items).style(t.base_style()).block(t.panel_focused(&title)),
        list_area,
    );

    if let Some(s_area) = search_area_opt {
        let prompt = if app.log_search_mode {
            format!(" /{}_  (Enter/Esc to lock or clear)", app.log_search_query)
        } else {
            format!(" Filter: \"{}\"  (/ edit · Esc clear)", app.log_search_query)
        };
        f.render_widget(
            Paragraph::new(Line::styled(prompt, Style::default().fg(t.green).bg(t.sel_bg))),
            s_area,
        );
    }
}

fn draw_circuits_tab(f: &mut Frame, app: &mut UiApp, area: Rect) {
    let t = app.theme.clone();
    let total_circs = app.snapshot.circuits.len();
    if total_circs > 0 && app.circuit_cursor >= total_circs {
        app.circuit_cursor = total_circs - 1;
    }

    let topo_h = if area.height >= 18 { 6 } else { 0 };
    let split = if topo_h > 0 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(topo_h),
                Constraint::Min(6),
                Constraint::Percentage(36),
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(0),
                Constraint::Percentage(55),
                Constraint::Percentage(45),
            ])
            .split(area)
    };

    if topo_h > 0 {
        draw_circuit_topology(f, app, split[0]);
    }

    let circ_items: Vec<ListItem> = if app.snapshot.circuits.is_empty() {
        vec![ListItem::new(Span::styled(
            "No multi-hop Tor circuits established yet.",
            Style::default().fg(t.dim),
        ))]
    } else {
        app.snapshot
            .circuits
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let sel = idx == app.circuit_cursor;
                let bg = if sel { t.sel_bg } else { t.bg };
                let st_col = if c.status == "BUILT" { t.green } else { t.yellow };
                let exit_cc = c
                    .hops
                    .last()
                    .and_then(|h| h.country.as_deref())
                    .map(|cc| format!("[{cc}] "))
                    .unwrap_or_default();
                ListItem::new(Line::from(vec![
                    Span::styled(if sel { "▶ " } else { "  " }, Style::default().fg(t.cyan).bg(bg)),
                    Span::styled(format!("#{:<4} ", c.id), Style::default().fg(t.cyan).bg(bg)),
                    Span::styled(format!("{:<8} ", c.status), Style::default().fg(st_col).bg(bg)),
                    Span::styled(format!("{:<9} ", c.purpose), Style::default().fg(t.dim).bg(bg)),
                    Span::styled(
                        exit_cc,
                        Style::default()
                            .fg(t.green)
                            .bg(bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(c.route.clone(), Style::default().fg(t.fg).bg(bg)),
                ]))
            })
            .collect()
    };
    f.render_widget(
        List::new(circ_items).style(t.base_style()).block(t.panel_focused(
            "Active Circuits (↑/↓: select · x: close/rebuild · c: copy route)",
        )),
        split[1],
    );

    let mut stream_items: Vec<ListItem> = app
        .snapshot
        .streams
        .iter()
        .map(|s| {
            let st_col = if s.status == "SUCCEEDED" { t.green } else { t.yellow };
            ListItem::new(Line::from(vec![
                Span::styled(format!("#{:<4} ", s.id), Style::default().fg(t.cyan)),
                Span::styled(format!("{:<10} ", s.status), Style::default().fg(st_col)),
                Span::styled(format!("circ:{:<4} ", s.circuit_id), Style::default().fg(t.accent)),
                Span::styled(s.target.clone(), Style::default().fg(t.fg)),
            ]))
        })
        .collect();

    if !app.snapshot.onion_hostnames.is_empty() {
        stream_items.push(ListItem::new(Line::styled(
            "--- Onion Services ---",
            Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
        )));
        for (name, host) in &app.snapshot.onion_hostnames {
            stream_items.push(ListItem::new(Line::from(vec![
                Span::styled(format!("{name}: "), Style::default().fg(t.cyan)),
                Span::styled(host.clone(), Style::default().fg(t.green)),
            ])));
        }
    }

    if stream_items.is_empty() {
        stream_items.push(ListItem::new(Span::styled(
            "No active streams right now.",
            Style::default().fg(t.dim),
        )));
    }
    f.render_widget(
        List::new(stream_items)
            .style(t.base_style())
            .block(t.panel("Active Streams & Onion Services")),
        split[2],
    );
}

fn draw_circuit_topology(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let snap = &app.snapshot;
    let selected = snap.circuits.get(app.circuit_cursor).or_else(|| {
        snap.circuits
            .iter()
            .find(|c| c.status == "BUILT" && c.purpose == "GENERAL")
    });

    let active_bridge = snap.bridges.iter().find(|b| b.active);
    let mut lines = Vec::new();

    if let Some(circ) = selected {
        let attached_streams = snap
            .streams
            .iter()
            .filter(|s| s.circuit_id == circ.id)
            .count();
        let entry_badge = if let Some(br) = active_bridge {
            format!("Bridge {} ({})", br.transport, br.line)
        } else {
            format!("Local TransPort :{}", crate::paths::TRANS_PORT)
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("Circ #{} ", circ.id),
                Style::default().fg(t.cyan).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("[{} · {}]  ", circ.status, circ.purpose),
                Style::default().fg(if circ.status == "BUILT" { t.green } else { t.yellow }),
            ),
            Span::styled(entry_badge, Style::default().fg(t.accent)),
            Span::styled(
                format!("   Streams: {attached_streams}"),
                Style::default().fg(t.dim),
            ),
        ]));

        let inner_w = area.width.saturating_sub(4) as usize;
        let hop_count = circ.hops.len().max(1);
        let max_nick = (inner_w.saturating_sub(24) / hop_count).clamp(8, 18);

        let mut chain_spans = vec![Span::styled("[You] ", Style::default().fg(t.dim))];
        for (idx, hop) in circ.hops.iter().enumerate() {
            chain_spans.push(Span::styled("─▶ ", Style::default().fg(t.border)));
            let is_last = idx + 1 == circ.hops.len();
            let role_col = if idx == 0 {
                t.cyan
            } else if is_last {
                t.green
            } else {
                t.accent
            };
            let cc_prefix = hop
                .country
                .as_deref()
                .map(|c| format!("{c}·"))
                .unwrap_or_default();
            let label = truncate_chars(&format!("{cc_prefix}{}", hop.nick), max_nick);
            chain_spans.push(Span::styled(
                format!("[{label}]"),
                Style::default().fg(role_col).add_modifier(Modifier::BOLD),
            ));
        }
        chain_spans.push(Span::styled(" ─▶ [Web]", Style::default().fg(t.fg)));
        lines.push(Line::from(chain_spans));

        let exit_detail = circ
            .hops
            .last()
            .and_then(|h| match (&h.ip, &h.country) {
                (Some(ip), Some(cc)) => Some(format!("Exit IP: {ip} ({cc})")),
                (Some(ip), None) => Some(format!("Exit IP: {ip}")),
                _ => None,
            })
            .unwrap_or_else(|| "Exit IP: resolving via Tor consensus...".into());
        lines.push(Line::styled(exit_detail, Style::default().fg(t.dim)));
    } else {
        lines.push(Line::styled(
            "Waiting for a multi-hop Tor circuit (start Tor with ctrl+z)...",
            Style::default().fg(t.dim),
        ));
    }

    f.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .block(t.panel_surface("Circuit Path Topology"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn draw_dns_tab(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let show_filter_bar = app.dns_filter_mode || !app.dns_filter_query.is_empty();
    let (list_area, filter_area_opt) = if show_filter_bar && area.height > 5 {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(4), Constraint::Length(1)])
            .split(area);
        (split[0], Some(split[1]))
    } else {
        (area, None)
    };

    let all_queries = &app.snapshot.dns_queries;
    let total = all_queries.len();
    let hits = all_queries.iter().filter(|q| q.cached).count();
    let nx = all_queries.iter().filter(|q| q.rcode == "NXDOMAIN").count();
    let onions = all_queries
        .iter()
        .filter(|q| q.qname.ends_with(".onion"))
        .count();
    let hit_pct = (hits * 100).checked_div(total).unwrap_or(0);
    let avg_ms = all_queries
        .iter()
        .map(|q| q.latency_ms)
        .sum::<u64>()
        .checked_div(total as u64)
        .unwrap_or(0);

    let q_filter = app.dns_filter_query.trim().to_ascii_lowercase();
    let mut rows: Vec<&crate::dns::DnsQueryEntry> = all_queries
        .iter()
        .filter(|q| q_filter.is_empty() || q.qname.to_ascii_lowercase().contains(&q_filter))
        .collect();
    match app.dns_sort {
        DnsSortMode::Recent => {}
        DnsSortMode::Slowest => rows.sort_by_key(|a| std::cmp::Reverse(a.latency_ms)),
        DnsSortMode::HitsFirst => rows.sort_by_key(|a| std::cmp::Reverse(a.cached)),
    }

    let mut items = vec![
        ListItem::new(Line::from(vec![
            Span::styled(
                format!("Hits:{hit_pct}%  Avg:{avg_ms}ms  NX:{nx}  .onion:{onions}  "),
                Style::default().fg(t.cyan),
            ),
            Span::styled(
                format!("Sort:{} (s)  (/ filter)", app.dns_sort.label()),
                Style::default().fg(t.dim),
            ),
        ])),
        ListItem::new(Line::styled(
            "AGE    TYPE    RCODE      LATENCY   DOMAIN",
            Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
        )),
    ];

    if rows.is_empty() {
        items.push(ListItem::new(Span::styled(
            if !q_filter.is_empty() {
                "No DNS queries match filter."
            } else if app.snapshot.tunnel_active {
                "Waiting for DNS queries via Torjet forwarder..."
            } else {
                "DNS Monitor activates when the transparent tunnel is enabled."
            },
            Style::default().fg(t.dim),
        )));
    } else {
        for q in rows {
            let rc_col = match q.rcode.as_str() {
                "OK" => t.green,
                "NXDOMAIN" => t.yellow,
                _ => t.red,
            };
            let lat_str = if q.cached {
                format!("{}ms (hit)", q.latency_ms)
            } else {
                format!("{}ms", q.latency_ms)
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(format!("{:>3}s   ", q.age_secs), Style::default().fg(t.dim)),
                Span::styled(format!("{:<7} ", q.qtype), Style::default().fg(t.cyan)),
                Span::styled(format!("{:<10} ", q.rcode), Style::default().fg(rc_col)),
                Span::styled(
                    format!("{:<9} ", lat_str),
                    Style::default().fg(if q.cached { t.green } else { t.fg }),
                ),
                Span::styled(q.qname.clone(), Style::default().fg(t.fg)),
            ])));
        }
    }

    f.render_widget(
        List::new(items)
            .style(t.base_style())
            .block(t.panel_focused("Live Tor DNS Query Monitor (Cached)")),
        list_area,
    );

    if let Some(f_area) = filter_area_opt {
        let prompt = if app.dns_filter_mode {
            format!(" /{}_  (Enter/Esc to finish or clear)", app.dns_filter_query)
        } else {
            format!(" Domain filter: \"{}\"  (/ edit · Esc clear)", app.dns_filter_query)
        };
        f.render_widget(
            Paragraph::new(Line::styled(prompt, Style::default().fg(t.green).bg(t.sel_bg))),
            f_area,
        );
    }
}

fn draw_apps_tab(f: &mut Frame, app: &mut UiApp, area: Rect) {
    let t = app.theme.clone();
    let procs = &app.snapshot.app_procs;
    if !procs.is_empty() && app.apps_cursor >= procs.len() {
        app.apps_cursor = procs.len() - 1;
    }

    let mut items = vec![
        ListItem::new(Line::from(vec![
            Span::styled("Split-Tunnel Cgroup v2 Policy  ", Style::default().fg(t.cyan)),
            Span::styled(
                if app.snapshot.app_tunnel_active {
                    "[nftables torjet_apps ACTIVE]"
                } else {
                    "[run via `torjet run <cmd>` or `torjet bypass <cmd>`]"
                },
                Style::default().fg(if app.snapshot.app_tunnel_active {
                    t.green
                } else {
                    t.dim
                }),
            ),
        ])),
        ListItem::new(Line::styled(
            "   PID      MODE      UID     PROCESS           COMMAND",
            Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
        )),
    ];

    if procs.is_empty() {
        items.push(ListItem::new(Span::styled(
            "No isolated processes in torjet-tunnel / torjet-bypass cgroups right now.",
            Style::default().fg(t.dim),
        )));
        items.push(ListItem::new(Span::styled(
            "Tip: run `torjet run curl https://check.torproject.org/api/ip` or `torjet bypass firefox`.",
            Style::default().fg(t.dim),
        )));
    } else {
        let inner_w = area.width.saturating_sub(42) as usize;
        for (idx, p) in procs.iter().enumerate() {
            let sel = idx == app.apps_cursor;
            let bg = if sel { t.sel_bg } else { t.bg };
            let (mode_txt, mode_col) = match p.mode {
                AppCgroupMode::Tunnel => ("TUNNEL  ", t.green),
                AppCgroupMode::Bypass => ("BYPASS  ", t.yellow),
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(if sel { "▶ " } else { "  " }, Style::default().fg(t.cyan).bg(bg)),
                Span::styled(format!("{:<8} ", p.pid), Style::default().fg(t.cyan).bg(bg)),
                Span::styled(format!("{mode_txt} "), Style::default().fg(mode_col).bg(bg)),
                Span::styled(format!("{:<7} ", p.uid), Style::default().fg(t.dim).bg(bg)),
                Span::styled(
                    format!("{:<17} ", truncate_chars(&p.name, 16)),
                    Style::default()
                        .fg(t.fg)
                        .bg(bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    truncate_chars(&p.cmdline, inner_w.max(12)),
                    Style::default().fg(t.dim).bg(bg),
                ),
            ])));
        }
    }

    f.render_widget(
        List::new(items)
            .style(t.base_style())
            .block(t.panel_focused("Per-App Cgroup Isolation")),
        area,
    );
}

fn draw_shortcuts(f: &mut Frame, app: &UiApp, area: Rect) {
    let t = &app.theme;
    let quit_desc = if app.attached_remote { "detach" } else { "quit" };
    let entries: &[(&str, &str, bool)] = if area.width < 118 {
        &[
            ("ctrl+z", "Tor", false),
            ("ctrl+x", "tunnel", false),
            ("b", "bridges", false),
            ("e", "fw", false),
            ("t", "theme", false),
            ("!", "lock", true),
            ("?", "help", false),
            ("q", quit_desc, false),
        ]
    } else {
        &[
            ("ctrl+z", "Tor", false),
            ("ctrl+x", "tunnel", false),
            ("ctrl+n", "new id", false),
            ("R", "next br", false),
            ("1-4", "tabs", false),
            ("b", "bridges", false),
            ("e", "exit/fw", false),
            ("p", "profile", false),
            ("t", "theme", false),
            ("h", "audit", false),
            ("c", "copy", false),
            ("!", "lockdown", true),
            ("?", "help", false),
            ("q", quit_desc, false),
        ]
    };
    let mut spans = Vec::new();
    for &(key, desc, danger) in entries {
        spans.push(Span::styled(
            format!(" {key} "),
            Style::default()
                .fg(if danger { t.red } else { t.cyan })
                .bg(t.sel_bg)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {desc} "),
            Style::default().fg(t.dim).bg(t.bg),
        ));
    }
    f.render_widget(Paragraph::new(Line::from(spans)).style(t.base_style()), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TorjetConfig;
    use crate::control::{CircuitHop, CircuitInfo};
    use crate::dns::DnsQueryEntry;
    use crate::ipc::{AppCgroupProc, BridgeStatus, DaemonSnapshot};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render_buffer_text(terminal: &mut Terminal<TestBackend>, app: &mut UiApp) -> String {
        terminal.draw(|f| draw(f, app)).expect("draw succeeds");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn test_dashboard_tabs_and_popups_render_cleanly() {
        let snap = DaemonSnapshot {
            tor_state: TorState::Running,
            tunnel_state: TunnelState::ActiveVerified,
            tunnel_active: true,
            tunnel_verified: true,
            bootstrap_pct: 100,
            down_history: vec![12.0, 240.0, 1280.0],
            up_history: vec![5.0, 42.0],
            bridges: vec![BridgeStatus {
                line: "51.222.13.177:80".into(),
                transport: "obfs4".into(),
                enabled: true,
                ok: true,
                latency_ms: Some(115),
                active: true,
            }],
            circuits: vec![CircuitInfo {
                id: "14".into(),
                status: "BUILT".into(),
                route: "GuardA → MidB → ExitC".into(),
                purpose: "GENERAL".into(),
                exit_fingerprint: None,
                hops: vec![
                    CircuitHop {
                        nick: "GuardA".into(),
                        fingerprint: None,
                        ip: Some("51.222.13.177".into()),
                        country: Some("CA".into()),
                    },
                    CircuitHop {
                        nick: "MidB".into(),
                        fingerprint: None,
                        ip: Some("10.0.0.2".into()),
                        country: Some("NL".into()),
                    },
                    CircuitHop {
                        nick: "ExitC".into(),
                        fingerprint: None,
                        ip: Some("23.129.64.212".into()),
                        country: Some("US".into()),
                    },
                ],
            }],
            dns_queries: vec![DnsQueryEntry {
                age_secs: 2,
                qname: "example.onion".into(),
                qtype: "A".into(),
                rcode: "OK".into(),
                latency_ms: 1,
                cached: true,
            }],
            app_procs: vec![AppCgroupProc {
                pid: 4242,
                mode: AppCgroupMode::Tunnel,
                name: "curl".into(),
                cmdline: "curl https://check.torproject.org".into(),
                uid: 1000,
            }],
            logs: vec![
                "Nov 28 00:18:16.000 [warn] dup test".into(),
                "Nov 28 00:18:17.000 [warn] dup test".into(),
            ],
            ..Default::default()
        };

        let mut cfg = TorjetConfig::default();
        cfg.general.theme = "onion-midnight".into();
        let mut app = UiApp::new(snap, cfg, false);
        let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();

        let logs_screen = render_buffer_text(&mut term, &mut app);
        assert!(logs_screen.contains("PROTECTED"));
        assert!(logs_screen.contains("onion-midnight"));
        assert!(logs_screen.contains("(×2)"));
        assert!(logs_screen.contains("LIVE"));

        app.right_tab = RightTab::Circuits;
        let circ_screen = render_buffer_text(&mut term, &mut app);
        assert!(circ_screen.contains("Circuit Path Topology"));
        assert!(circ_screen.contains("CA·GuardA"));
        assert!(circ_screen.contains("23.129.64.212"));

        app.right_tab = RightTab::Dns;
        let dns_screen = render_buffer_text(&mut term, &mut app);
        assert!(dns_screen.contains("Hits:100%"));
        assert!(dns_screen.contains(".onion:1"));

        app.right_tab = RightTab::Apps;
        let apps_screen = render_buffer_text(&mut term, &mut app);
        assert!(apps_screen.contains("4242"));
        assert!(apps_screen.contains("TUNNEL"));

        app.show_help_popup = true;
        let help_screen = render_buffer_text(&mut term, &mut app);
        assert!(help_screen.contains("Keybindings"));

        app.show_help_popup = false;
        app.torrc_ui.show_popup = true;
        app.torrc_ui.lines = vec!["NumEntryGuards 2".into()];
        let torrc_screen = render_buffer_text(&mut term, &mut app);
        assert!(torrc_screen.contains("ADVANCED USERS ONLY"));
        assert!(torrc_screen.contains("NumEntryGuards 2"));

        let mut small_term = Terminal::new(TestBackend::new(72, 22)).unwrap();
        let small_screen = render_buffer_text(&mut small_term, &mut app);
        assert!(small_screen.contains("TORJET"));
        assert!(small_screen.contains("ADVANCED USERS ONLY"));

        let mut tiny_term = Terminal::new(TestBackend::new(60, 16)).unwrap();
        let tiny_screen = render_buffer_text(&mut tiny_term, &mut app);
        assert!(tiny_screen.contains("Terminal too small"));
    }
}
