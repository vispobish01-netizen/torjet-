//! Keyboard, mouse, and bracketed-paste input handlers for the TUI dashboard and popups.

use crossterm::event::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::Rect;

use crate::config::{normalize_bridge_raw, BridgeEntry};
use crate::ipc::{IpcRequest, IpcResponse, TorState, TunnelState};

use super::state::{self, BridgeSubTab, RightTab, TorrcSubTab, UiApp, PROFILE_CHOICES};
use super::theme::{copy_to_clipboard, next_theme_name, rect_contains, truncate_chars};
use super::Backend;

pub(super) enum InputAction {
    Continue,
    OpenTorrcEditor,
    Quit,
    ForceTeardownQuit,
}

pub(super) fn handle_paste(text: &str, app: &mut UiApp, backend: &Backend) {
    if app.torrc_ui.show_popup {
        handle_torrc_paste(text, app);
    } else if app.bridge_ui.show_popup {
        handle_bridge_paste(text, app, backend);
    } else if app.settings_ui.show_popup && app.settings_ui.custom_proxy_mode {
        app.settings_ui.custom_proxy_input.push_str(text.trim());
    } else if app.settings_ui.show_popup && app.settings_ui.custom_exit_mode {
        app.settings_ui.custom_exit_input.push_str(text.trim());
    }
}

pub(super) fn handle_mouse(
    mouse: MouseEvent,
    app: &mut UiApp,
    backend: &Backend,
    term_rect: Rect,
) {
    let col = mouse.column;
    let row = mouse.row;

    match mouse.kind {
        MouseEventKind::ScrollUp => {
            if app.torrc_ui.show_popup {
                app.torrc_ui.move_up(3);
            } else if app.bridge_ui.show_popup {
                app.bridge_ui.move_up(3);
            } else if !app.any_popup_open() {
                match app.right_tab {
                    RightTab::Logs => app.log_scroll = app.log_scroll.saturating_add(3),
                    RightTab::Circuits => app.circuit_cursor = app.circuit_cursor.saturating_sub(1),
                    RightTab::Apps => app.apps_cursor = app.apps_cursor.saturating_sub(1),
                    RightTab::Dns => {}
                }
            }
        }
        MouseEventKind::ScrollDown => {
            if app.torrc_ui.show_popup {
                let popup_area = state::torrc_popup_area(term_rect);
                let max_vis = state::torrc_list_max_visible(
                    popup_area,
                    app.torrc_ui.add_mode,
                    app.torrc_ui.warnings.len(),
                );
                let total = match app.torrc_ui.sub_tab {
                    TorrcSubTab::Custom => app.torrc_ui.lines.len(),
                    TorrcSubTab::Rendered => app.torrc_ui.rendered_lines.len(),
                };
                app.torrc_ui.move_down(3, total, max_vis);
            } else if app.bridge_ui.show_popup {
                let popup_area = state::bridge_popup_area(term_rect);
                let max_vis =
                    state::bridge_list_max_visible(popup_area, app.bridge_ui.add_input_mode);
                let total = match app.bridge_ui.sub_tab {
                    BridgeSubTab::Moat => app.snapshot.moat_items.len(),
                    BridgeSubTab::Configured => app.config.tor.bridges.len(),
                };
                app.bridge_ui.move_down(3, total, max_vis);
            } else if !app.any_popup_open() {
                match app.right_tab {
                    RightTab::Logs => app.log_scroll = app.log_scroll.saturating_sub(3),
                    RightTab::Circuits => {
                        let max_idx = app.snapshot.circuits.len().saturating_sub(1);
                        app.circuit_cursor = (app.circuit_cursor + 1).min(max_idx);
                    }
                    RightTab::Apps => {
                        let max_idx = app.snapshot.app_procs.len().saturating_sub(1);
                        app.apps_cursor = (app.apps_cursor + 1).min(max_idx);
                    }
                    RightTab::Dns => {}
                }
            }
        }
        MouseEventKind::Down(MouseButton::Left) => {
            if let Some(popup_rect) = app.layout.active_popup_rect {
                if !rect_contains(popup_rect, col, row) {
                    app.close_all_popups();
                    return;
                }
                if app.bridge_ui.show_popup {
                    handle_bridge_popup_click(col, row, app, backend);
                }
                return;
            }

            for (rect, tab) in app.layout.tab_rects {
                if rect_contains(rect, col, row) {
                    app.right_tab = tab;
                    return;
                }
            }
        }
        _ => {}
    }
}

fn handle_bridge_popup_click(col: u16, row: u16, app: &mut UiApp, backend: &Backend) {
    if rect_contains(app.layout.bridge_tab_rects[0], col, row) {
        switch_to_moat_tab(app, backend);
        return;
    }
    if rect_contains(app.layout.bridge_tab_rects[1], col, row) {
        app.bridge_ui.sub_tab = BridgeSubTab::Configured;
        app.bridge_ui.cursor = 0;
        app.bridge_ui.scroll_offset = 0;
        return;
    }
    if let Some((rows_rect, start)) = app.layout.bridge_rows_rect {
        if rect_contains(rows_rect, col, row) {
            let idx = start + (row - rows_rect.y) as usize;
            let same_row = idx == app.bridge_ui.cursor;
            match app.bridge_ui.sub_tab {
                BridgeSubTab::Moat if idx < app.snapshot.moat_items.len() => {
                    app.bridge_ui.cursor = idx;
                    if same_row {
                        if let Some(sel) = app.bridge_ui.moat_selected.get_mut(idx) {
                            *sel = !*sel;
                        }
                    }
                }
                BridgeSubTab::Configured if idx < app.config.tor.bridges.len() => {
                    app.bridge_ui.cursor = idx;
                    if same_row {
                        if let Some(b) = app.config.tor.bridges.get_mut(idx) {
                            b.enabled = !b.enabled;
                            save_config(app, backend, false);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

pub(super) fn handle_key(
    key: KeyEvent,
    app: &mut UiApp,
    backend: &Backend,
    term_rect: Rect,
) -> InputAction {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return InputAction::Quit;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('q') {
        return InputAction::ForceTeardownQuit;
    }

    // Active modal popups take input priority.
    if app.show_help_popup {
        match key.code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                app.show_help_popup = false;
            }
            _ => {}
        }
        return InputAction::Continue;
    }
    if app.torrc_ui.show_popup {
        return handle_torrc_popup_key(key.code, app, backend, term_rect);
    }
    if app.bridge_ui.show_popup {
        handle_bridge_popup_key(key.code, app, backend, term_rect);
        return InputAction::Continue;
    }
    if app.settings_ui.show_popup {
        handle_settings_popup_key(key.code, app, backend);
        return InputAction::Continue;
    }
    if app.profile_ui.show_popup {
        handle_profile_popup_key(key.code, app, backend);
        return InputAction::Continue;
    }
    if app.show_health_popup {
        match key.code {
            KeyCode::Esc | KeyCode::Char('h') | KeyCode::Char('H') | KeyCode::Char('q') => {
                app.show_health_popup = false;
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                let _ = backend.send(IpcRequest::RunAudit);
            }
            _ => {}
        }
        return InputAction::Continue;
    }
    if app.show_ip_popup {
        match key.code {
            KeyCode::Esc | KeyCode::Char('i') | KeyCode::Char('I') | KeyCode::Char('q') => {
                app.show_ip_popup = false;
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                let _ = backend.send(IpcRequest::CheckIp);
            }
            KeyCode::Char('n') => {
                let _ = backend.send(IpcRequest::NewIdentity);
            }
            KeyCode::Char('c') => copy_context_value(app),
            _ => {}
        }
        return InputAction::Continue;
    }

    // Active inline search input modes inside Logs / DNS tabs.
    if app.right_tab == RightTab::Logs && app.log_search_mode {
        if handle_inline_search_key(key.code, &mut app.log_search_query) {
            app.log_search_mode = false;
        }
        app.log_scroll = 0;
        return InputAction::Continue;
    }
    if app.right_tab == RightTab::Dns && app.dns_filter_mode {
        if handle_inline_search_key(key.code, &mut app.dns_filter_query) {
            app.dns_filter_mode = false;
        }
        return InputAction::Continue;
    }

    // Main dashboard keybindings.
    let page_step = (term_rect.height as usize).saturating_sub(6).max(4);
    match (key.code, key.modifiers) {
        (KeyCode::Char('q'), _) => return InputAction::Quit,
        (KeyCode::Char('?'), _) => app.show_help_popup = true,
        (KeyCode::Char('!'), _) => {
            let _ = backend.send(IpcRequest::Lockdown);
            app.set_banner("Emergency LOCKDOWN activated!");
        }
        (KeyCode::Char('c'), KeyModifiers::NONE) => copy_context_value(app),
        (KeyCode::Char('z'), KeyModifiers::CONTROL) => {
            if matches!(app.snapshot.tor_state, TorState::Running | TorState::Starting) {
                let _ = backend.send(IpcRequest::StopTor);
            } else {
                let _ = backend.send(IpcRequest::StartTor);
            }
        }
        (KeyCode::Char('x'), KeyModifiers::CONTROL) => {
            if app.snapshot.tunnel_active
                || matches!(
                    app.snapshot.tunnel_state,
                    TunnelState::Enabling
                        | TunnelState::Lockdown
                        | TunnelState::TorOffline
                        | TunnelState::Verifying { .. }
                )
            {
                let _ = backend.send(IpcRequest::TunnelDown);
            } else {
                let _ = backend.send(IpcRequest::TunnelUp);
            }
        }
        (KeyCode::Char('r'), KeyModifiers::NONE) => {
            let _ = backend.send(IpcRequest::TunnelUp);
        }
        (KeyCode::Char('R'), _) | (KeyCode::Char('r'), KeyModifiers::SHIFT) => {
            let _ = backend.send(IpcRequest::RotateBridge);
        }
        (KeyCode::Char('n'), KeyModifiers::CONTROL) => {
            let _ = backend.send(IpcRequest::NewIdentity);
        }
        (KeyCode::Char('1'), _) => app.right_tab = RightTab::Logs,
        (KeyCode::Char('2'), _) => app.right_tab = RightTab::Circuits,
        (KeyCode::Char('3'), _) => app.right_tab = RightTab::Dns,
        (KeyCode::Char('4'), _) => app.right_tab = RightTab::Apps,
        (KeyCode::Char('b'), _) | (KeyCode::Char('B'), _) => {
            app.bridge_ui.show_popup = true;
            app.bridge_ui.add_input_mode = false;
            app.bridge_ui.status_msg = None;
            refresh_config(app, backend);
            switch_to_moat_tab(app, backend);
        }
        (KeyCode::Char('e'), KeyModifiers::NONE) => {
            app.settings_ui.show_popup = true;
            app.settings_ui.cursor = 0;
            app.settings_ui.status_msg = None;
            refresh_config(app, backend);
        }
        (KeyCode::Char('E'), _) => {
            open_torrc_popup(app, backend);
        }
        (KeyCode::Char('p'), _) | (KeyCode::Char('P'), _) => {
            app.profile_ui.show_popup = true;
        }
        (KeyCode::Char('t'), KeyModifiers::NONE) | (KeyCode::Char('T'), _) => {
            let next = next_theme_name(&app.config.general.theme);
            app.config.general.theme = next.to_string();
            app.refresh_theme();
            save_config(app, backend, false);
            app.set_banner(format!("Theme -> {}", app.theme.label));
        }
        (KeyCode::Char('h'), _) | (KeyCode::Char('H'), _) => {
            app.show_health_popup = true;
            let _ = backend.send(IpcRequest::RunAudit);
        }
        (KeyCode::Char('i'), _) | (KeyCode::Char('I'), _) => {
            app.show_ip_popup = true;
            let _ = backend.send(IpcRequest::CheckIp);
        }
        // Tab-specific dashboard actions.
        (KeyCode::Char('/'), _) if app.right_tab == RightTab::Logs => {
            app.log_search_mode = true;
        }
        (KeyCode::Char('f'), _) if app.right_tab == RightTab::Logs => {
            app.log_filter = app.log_filter.next();
            app.log_scroll = 0;
            app.set_banner(format!("Log filter -> {}", app.log_filter.label()));
        }
        (KeyCode::Char('d'), _) if app.right_tab == RightTab::Logs => {
            app.log_dedup = !app.log_dedup;
            app.log_scroll = 0;
            app.set_banner(format!(
                "Log dedup {}",
                if app.log_dedup { "ON" } else { "OFF" }
            ));
        }
        (KeyCode::Char('/'), _) if app.right_tab == RightTab::Dns => {
            app.dns_filter_mode = true;
        }
        (KeyCode::Char('s'), _) if app.right_tab == RightTab::Dns => {
            app.dns_sort = app.dns_sort.next();
            app.set_banner(format!("DNS sort -> {}", app.dns_sort.label()));
        }
        (KeyCode::Char('x'), KeyModifiers::NONE) | (KeyCode::Delete, _)
            if app.right_tab == RightTab::Circuits =>
        {
            if let Some(circ) = app.snapshot.circuits.get(app.circuit_cursor) {
                let id = circ.id.clone();
                let _ = backend.send(IpcRequest::CloseCircuit { id: id.clone() });
                app.set_banner(format!("Closing circuit #{id} for rebuild"));
            }
        }
        (KeyCode::Up, _) | (KeyCode::Char('k'), _) => match app.right_tab {
            RightTab::Logs if key.code == KeyCode::Up => {
                app.log_scroll = app.log_scroll.saturating_add(1);
            }
            RightTab::Circuits => {
                app.circuit_cursor = app.circuit_cursor.saturating_sub(1);
            }
            RightTab::Apps => {
                app.apps_cursor = app.apps_cursor.saturating_sub(1);
            }
            _ => {}
        },
        (KeyCode::Down, _) | (KeyCode::Char('j'), _) => match app.right_tab {
            RightTab::Logs if key.code == KeyCode::Down => {
                app.log_scroll = app.log_scroll.saturating_sub(1);
            }
            RightTab::Circuits => {
                let max_idx = app.snapshot.circuits.len().saturating_sub(1);
                app.circuit_cursor = (app.circuit_cursor + 1).min(max_idx);
            }
            RightTab::Apps => {
                let max_idx = app.snapshot.app_procs.len().saturating_sub(1);
                app.apps_cursor = (app.apps_cursor + 1).min(max_idx);
            }
            _ => {}
        },
        (KeyCode::PageUp, _) => app.log_scroll = app.log_scroll.saturating_add(page_step),
        (KeyCode::PageDown, _) => app.log_scroll = app.log_scroll.saturating_sub(page_step),
        (KeyCode::Home, _) => app.log_scroll = 10_000,
        (KeyCode::End, _) => app.log_scroll = 0,
        (KeyCode::Esc, _) => {
            if app.right_tab == RightTab::Logs && !app.log_search_query.is_empty() {
                app.log_search_query.clear();
            } else if app.right_tab == RightTab::Dns && !app.dns_filter_query.is_empty() {
                app.dns_filter_query.clear();
            } else {
                app.log_scroll = 0;
            }
        }
        _ => {}
    }
    InputAction::Continue
}

/// Returns true when the inline filter prompt should close.
fn handle_inline_search_key(code: KeyCode, buf: &mut String) -> bool {
    match code {
        KeyCode::Esc => {
            buf.clear();
            true
        }
        KeyCode::Enter => true,
        KeyCode::Backspace => {
            buf.pop();
            false
        }
        KeyCode::Char(c) if buf.len() < 64 => {
            buf.push(c);
            false
        }
        _ => false,
    }
}

fn copy_context_value(app: &mut UiApp) {
    let payload: Option<(String, &str)> = if app.right_tab == RightTab::Circuits && !app.show_ip_popup
    {
        app.snapshot
            .circuits
            .get(app.circuit_cursor)
            .map(|c| (c.route.clone(), "circuit route"))
            .or_else(|| {
                app.snapshot
                    .onion_hostnames
                    .first()
                    .map(|(_, h)| (h.clone(), ".onion address"))
            })
    } else {
        app.snapshot
            .public_ip
            .as_ref()
            .map(|p| (p.ip.clone(), "exit IP"))
            .or_else(|| {
                app.snapshot
                    .circuit_route
                    .as_ref()
                    .map(|r| (r.clone(), "circuit route"))
            })
            .or_else(|| {
                app.snapshot
                    .onion_hostnames
                    .first()
                    .map(|(_, h)| (h.clone(), ".onion address"))
            })
    };

    match payload {
        Some((val, label)) => match copy_to_clipboard(&val) {
            Ok(()) => app.set_banner(format!("Copied {label}: {}", truncate_chars(&val, 28))),
            Err(e) => app.set_banner(format!("Clipboard failed: {e}")),
        },
        None => app.set_banner("Nothing to copy yet"),
    }
}

fn switch_to_moat_tab(app: &mut UiApp, backend: &Backend) {
    app.bridge_ui.sub_tab = BridgeSubTab::Moat;
    app.bridge_ui.cursor = 0;
    app.bridge_ui.scroll_offset = 0;
    if app.snapshot.moat_items.is_empty() && !app.snapshot.moat_loading {
        let _ = backend.send(IpcRequest::FetchMoat);
    }
}

fn refresh_config(app: &mut UiApp, backend: &Backend) {
    if let Ok(IpcResponse::Config(c)) = backend.send(IpcRequest::GetConfig) {
        app.config = *c;
    }
}

fn save_config(app: &UiApp, backend: &Backend, restart_tor: bool) {
    let _ = backend.send(IpcRequest::UpdateConfig {
        config: Box::new(app.config.clone()),
        restart_tor,
    });
}

fn add_and_save_bridge_lines(raw_text: &str, app: &mut UiApp, backend: &Backend) -> usize {
    let mut added = 0usize;
    for line in raw_text.lines() {
        let norm = normalize_bridge_raw(line);
        if norm.is_empty() || crate::torrc::parse_bridge_line(&norm).is_none() {
            continue;
        }
        let already = app
            .config
            .tor
            .bridges
            .iter()
            .any(|b| normalize_bridge_raw(&b.raw) == norm);
        if !already {
            app.config.tor.bridges.push(BridgeEntry {
                raw: norm,
                enabled: true,
                label: "custom".into(),
            });
            added += 1;
        }
    }
    if added > 0 {
        app.config.tor.use_bridges = true;
        app.config.normalize();
        save_config(app, backend, true);
    }
    added
}

fn commit_added_bridges(added: usize, app: &mut UiApp) {
    app.bridge_ui.add_input_mode = false;
    app.bridge_ui.add_input.clear();
    app.bridge_ui.sub_tab = BridgeSubTab::Configured;
    app.bridge_ui.cursor = app.config.tor.bridges.len().saturating_sub(1);
    app.bridge_ui.status_msg = Some(format!(
        "Added & saved {added} bridge(s) to config.toml (reloading Tor)"
    ));
}

fn handle_bridge_paste(text: &str, app: &mut UiApp, backend: &Backend) {
    let added = add_and_save_bridge_lines(text, app, backend);
    if added > 0 {
        commit_added_bridges(added, app);
    } else if app.bridge_ui.add_input_mode {
        let cleaned: String = text.chars().filter(|&c| c != '\n' && c != '\r').collect();
        if app.bridge_ui.add_input.len() + cleaned.len() < 4096 {
            app.bridge_ui.add_input.push_str(&cleaned);
        }
    } else {
        app.bridge_ui.status_msg = Some(
            "✗ Pasted text had no valid bridge lines (expected e.g. obfs4 IP:PORT FP cert=...)".into(),
        );
    }
}

/// Picks up to 3 fastest reachable Moat bridges and saves them to `config.toml`.
pub(super) fn finish_auto_best_bridges(app: &mut UiApp, backend: &Backend) {
    app.bridge_ui.auto_best_pending = false;
    let mut ranked: Vec<(bool, usize, u64, String)> = app
        .snapshot
        .moat_items
        .iter()
        .enumerate()
        .filter_map(|(i, b)| {
            let compatible = !b.transport.eq_ignore_ascii_case("snowflake")
                || crate::paths::find_transport_bin("snowflake").is_some();
            if !compatible {
                return None;
            }
            let is_new = !crate::torrc::is_bridge_in_config(&app.config, &b.raw);
            match app.snapshot.moat_latencies.get(i).and_then(|o| o.as_ref()) {
                Some(Ok(ms)) => Some((is_new, i, *ms, b.raw.clone())),
                _ => None,
            }
        })
        .collect();

    if ranked.is_empty() {
        app.bridge_ui.status_msg =
            Some("✗ Auto-Best found no reachable compatible bridges".into());
        return;
    }

    // Prefer bridges the user does NOT already have configured, then lowest latency.
    ranked.sort_by_key(|(is_new, _, ms, _)| (!*is_new, *ms));
    ranked.truncate(3);

    app.bridge_ui.moat_selected.fill(false);
    let mut chosen = Vec::with_capacity(ranked.len());
    let mut latencies = Vec::with_capacity(ranked.len());
    for (_, idx, ms, raw) in ranked {
        if let Some(sel) = app.bridge_ui.moat_selected.get_mut(idx) {
            *sel = true;
        }
        chosen.push(raw);
        latencies.push(format!("{ms}ms"));
    }

    let added = crate::torrc::apply_selected_bridges_to_config(
        &mut app.config,
        &chosen,
        app.bridge_ui.replace_mode,
    );
    save_config(app, backend, true);
    app.bridge_ui.status_msg = Some(format!(
        "Auto-Best applied {added} fastest bridge(s) [{}] & reloading Tor!",
        latencies.join(", ")
    ));
}

fn handle_bridge_popup_key(code: KeyCode, app: &mut UiApp, backend: &Backend, term_rect: Rect) {
    let popup_area = state::bridge_popup_area(term_rect);
    let max_vis = state::bridge_list_max_visible(popup_area, app.bridge_ui.add_input_mode);

    if app.bridge_ui.add_input_mode {
        match code {
            KeyCode::Esc => {
                app.bridge_ui.add_input_mode = false;
                app.bridge_ui.add_input.clear();
            }
            KeyCode::Backspace => {
                app.bridge_ui.add_input.pop();
            }
            KeyCode::Enter => {
                let raw = app.bridge_ui.add_input.trim().to_string();
                let added = add_and_save_bridge_lines(&raw, app, backend);
                if added > 0 {
                    commit_added_bridges(added, app);
                } else if raw.is_empty() {
                    app.bridge_ui.add_input_mode = false;
                } else {
                    app.bridge_ui.status_msg = Some(
                        "✗ Invalid bridge format (expected e.g. `obfs4 IP:PORT FINGERPRINT cert=...`)".into(),
                    );
                }
            }
            KeyCode::Char(c) if app.bridge_ui.add_input.len() < 4096 => {
                app.bridge_ui.add_input.push(c);
            }
            _ => {}
        }
        return;
    }

    match code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('b') => {
            app.bridge_ui.show_popup = false;
        }
        KeyCode::Char('1') => switch_to_moat_tab(app, backend),
        KeyCode::Char('2') => {
            app.bridge_ui.sub_tab = BridgeSubTab::Configured;
            app.bridge_ui.cursor = 0;
            app.bridge_ui.scroll_offset = 0;
        }
        KeyCode::Tab => {
            match app.bridge_ui.sub_tab {
                BridgeSubTab::Moat => {
                    app.bridge_ui.sub_tab = BridgeSubTab::Configured;
                    app.bridge_ui.cursor = 0;
                    app.bridge_ui.scroll_offset = 0;
                }
                BridgeSubTab::Configured => switch_to_moat_tab(app, backend),
            }
        }
        KeyCode::Char('n') | KeyCode::Char('+') => {
            app.bridge_ui.add_input_mode = true;
            app.bridge_ui.add_input.clear();
            app.bridge_ui.status_msg = None;
        }
        KeyCode::Char('u') => {
            app.config.tor.use_bridges = !app.config.tor.use_bridges;
            save_config(app, backend, false);
            app.bridge_ui.status_msg = Some(format!(
                "UseBridges set to {} (press Enter to reload Tor)",
                if app.config.tor.use_bridges { "ON" } else { "OFF" }
            ));
        }
        _ => match app.bridge_ui.sub_tab {
            BridgeSubTab::Configured => handle_configured_bridge_key(code, app, backend, max_vis),
            BridgeSubTab::Moat => handle_moat_bridge_key(code, app, backend, max_vis),
        },
    }
}

fn handle_configured_bridge_key(
    code: KeyCode,
    app: &mut UiApp,
    backend: &Backend,
    max_vis: usize,
) {
    let total = app.config.tor.bridges.len();
    match code {
        KeyCode::Up | KeyCode::Char('k') => app.bridge_ui.move_up(1),
        KeyCode::Down | KeyCode::Char('j') => app.bridge_ui.move_down(1, total, max_vis),
        KeyCode::Char(' ') => {
            if let Some(b) = app.config.tor.bridges.get_mut(app.bridge_ui.cursor) {
                b.enabled = !b.enabled;
                save_config(app, backend, false);
            }
        }
        KeyCode::Char('d') | KeyCode::Delete => {
            if app.bridge_ui.cursor < app.config.tor.bridges.len() {
                app.config.tor.bridges.remove(app.bridge_ui.cursor);
                if app.bridge_ui.cursor >= app.config.tor.bridges.len() && app.bridge_ui.cursor > 0
                {
                    app.bridge_ui.cursor -= 1;
                }
                save_config(app, backend, false);
                app.bridge_ui.status_msg = Some("Deleted bridge from config.toml".into());
            }
        }
        KeyCode::Char('t') => {
            let _ = backend.send(IpcRequest::TestConfiguredBridges);
            app.bridge_ui.status_msg = Some("Testing configured bridges...".into());
        }
        KeyCode::Enter => {
            save_config(app, backend, true);
            app.bridge_ui.status_msg = Some("Saved config & reloading Tor!".into());
        }
        _ => {}
    }
}

fn handle_moat_bridge_key(code: KeyCode, app: &mut UiApp, backend: &Backend, max_vis: usize) {
    let total = app.snapshot.moat_items.len();
    match code {
        KeyCode::Up | KeyCode::Char('k') => app.bridge_ui.move_up(1),
        KeyCode::Down | KeyCode::Char('j') => app.bridge_ui.move_down(1, total, max_vis),
        KeyCode::Char(' ') => {
            if let Some(s) = app.bridge_ui.moat_selected.get_mut(app.bridge_ui.cursor) {
                *s = !*s;
            }
        }
        KeyCode::Char('a') => {
            let all = app.bridge_ui.moat_selected.iter().all(|&s| s);
            app.bridge_ui.moat_selected.fill(!all);
        }
        KeyCode::Char('o') => {
            for (i, lat) in app.snapshot.moat_latencies.iter().enumerate() {
                if let Some(s) = app.bridge_ui.moat_selected.get_mut(i) {
                    *s = matches!(lat, Some(Ok(_)));
                }
            }
            app.bridge_ui.status_msg = Some("Selected reachable bridges only".into());
        }
        KeyCode::Char('B') => {
            if app.snapshot.moat_items.is_empty() {
                app.bridge_ui.status_msg = Some("Fetch Moat bridges first ('r')".into());
            } else if !app.snapshot.moat_testing
                && app.snapshot.moat_latencies.len() == app.snapshot.moat_items.len()
                && app.snapshot.moat_latencies.iter().any(Option::is_some)
            {
                finish_auto_best_bridges(app, backend);
            } else {
                app.bridge_ui.auto_best_pending = true;
                let _ = backend.send(IpcRequest::TestMoatBridges);
                app.bridge_ui.status_msg =
                    Some("Probing Moat bridges for Auto-Best Top 3...".into());
            }
        }
        KeyCode::Char('m') => {
            app.bridge_ui.replace_mode = !app.bridge_ui.replace_mode;
        }
        KeyCode::Char('r') | KeyCode::Char('f') => {
            let _ = backend.send(IpcRequest::FetchMoat);
        }
        KeyCode::Char('t') => {
            let _ = backend.send(IpcRequest::TestMoatBridges);
        }
        KeyCode::Enter => {
            let chosen: Vec<String> = app
                .snapshot
                .moat_items
                .iter()
                .enumerate()
                .filter(|(i, _)| app.bridge_ui.moat_selected.get(*i).copied().unwrap_or(false))
                .map(|(_, b)| b.raw.clone())
                .collect();
            if chosen.is_empty() {
                app.bridge_ui.status_msg = Some("✗ No bridges selected (Space to select)".into());
            } else {
                let added = crate::torrc::apply_selected_bridges_to_config(
                    &mut app.config,
                    &chosen,
                    app.bridge_ui.replace_mode,
                );
                save_config(app, backend, true);
                app.bridge_ui.moat_selected =
                    state::compute_default_moat_selection(&app.config, &app.snapshot.moat_items);
                app.bridge_ui.status_msg = Some(if added > 0 {
                    format!("Added {added} bridge(s) from torproject.org & reloading Tor!")
                } else {
                    "Selected bridges are already in My Bridges (existing list kept).".into()
                });
            }
        }
        _ => {}
    }
}

fn handle_settings_popup_key(code: KeyCode, app: &mut UiApp, backend: &Backend) {
    if app.settings_ui.custom_exit_mode {
        match code {
            KeyCode::Esc => app.settings_ui.custom_exit_mode = false,
            KeyCode::Backspace => {
                app.settings_ui.custom_exit_input.pop();
            }
            KeyCode::Enter => {
                let list: Vec<String> = app
                    .settings_ui
                    .custom_exit_input
                    .split([',', ' '])
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                app.config.tor.exit_nodes = crate::config::normalize_country_list(&list);
                app.settings_ui.custom_exit_mode = false;
            }
            KeyCode::Char(c) if app.settings_ui.custom_exit_input.len() < 40 => {
                app.settings_ui.custom_exit_input.push(c);
            }
            _ => {}
        }
        return;
    }

    if app.settings_ui.custom_proxy_mode {
        match code {
            KeyCode::Esc => app.settings_ui.custom_proxy_mode = false,
            KeyCode::Backspace => {
                app.settings_ui.custom_proxy_input.pop();
            }
            KeyCode::Enter => {
                app.config.tor.upstream_proxy =
                    app.settings_ui.custom_proxy_input.trim().to_string();
                app.settings_ui.custom_proxy_mode = false;
            }
            KeyCode::Char(c) if app.settings_ui.custom_proxy_input.len() < 80 => {
                app.settings_ui.custom_proxy_input.push(c);
            }
            _ => {}
        }
        return;
    }

    const ROWS: usize = 10;
    match code {
        KeyCode::Esc | KeyCode::Char('e') | KeyCode::Char('q') => {
            app.settings_ui.show_popup = false;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.settings_ui.cursor = app.settings_ui.cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.settings_ui.cursor = (app.settings_ui.cursor + 1).min(ROWS - 1);
        }
        KeyCode::Char(' ') | KeyCode::Enter => match app.settings_ui.cursor {
            0 => {
                app.settings_ui.custom_exit_mode = true;
                app.settings_ui.custom_exit_input = app.config.tor.exit_nodes.join(",");
            }
            1 => app.config.tor.strict_nodes = !app.config.tor.strict_nodes,
            2 => app.config.firewall.block_ipv6 = !app.config.firewall.block_ipv6,
            3 => app.config.firewall.block_forward = !app.config.firewall.block_forward,
            4 => app.config.firewall.block_lan = !app.config.firewall.block_lan,
            5 => {
                app.config.general.auto_failover_bridges =
                    !app.config.general.auto_failover_bridges;
            }
            6 => {
                app.config.dns.mode = if app.config.dns.mode == "forwarder" {
                    "redirect".into()
                } else {
                    "forwarder".into()
                };
            }
            7 => {
                app.settings_ui.custom_proxy_mode = true;
                app.settings_ui.custom_proxy_input = app.config.tor.upstream_proxy.clone();
            }
            8 => {
                let next = next_theme_name(&app.config.general.theme);
                app.config.general.theme = next.to_string();
                app.refresh_theme();
            }
            9 => {
                app.settings_ui.show_popup = false;
                open_torrc_popup(app, backend);
            }
            _ => {}
        },
        KeyCode::Char('s') | KeyCode::Char('S') => {
            save_config(app, backend, true);
            app.settings_ui.status_msg = Some("Saved config & applied changes!".into());
        }
        _ => {}
    }
}

fn handle_profile_popup_key(code: KeyCode, app: &mut UiApp, backend: &Backend) {
    match code {
        KeyCode::Esc | KeyCode::Char('p') | KeyCode::Char('q') => {
            app.profile_ui.show_popup = false;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.profile_ui.cursor = app.profile_ui.cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.profile_ui.cursor = (app.profile_ui.cursor + 1).min(PROFILE_CHOICES.len() - 1);
        }
        KeyCode::Enter => {
            let (picked, _) = PROFILE_CHOICES[app.profile_ui.cursor];
            if picked == "lockdown" {
                let _ = backend.send(IpcRequest::Lockdown);
                app.set_banner("Lockdown activated");
            } else {
                let _ = backend.send(IpcRequest::SetProfile {
                    profile: picked.to_string(),
                });
                refresh_config(app, backend);
                app.set_banner(format!("Switched profile -> {picked}"));
            }
            app.profile_ui.show_popup = false;
        }
        _ => {}
    }
}

pub(super) fn open_torrc_popup(app: &mut UiApp, backend: &Backend) {
    app.torrc_ui.show_popup = true;
    app.torrc_ui.add_mode = false;
    app.torrc_ui.add_input.clear();
    app.torrc_ui.confirm_force = false;
    app.torrc_ui.confirm_reset = false;
    app.torrc_ui.status_msg = None;
    refresh_torrc_info(app, backend);
}

pub(super) fn refresh_torrc_info(app: &mut UiApp, backend: &Backend) {
    if let Ok(IpcResponse::Torrc(info)) = backend.send(IpcRequest::GetTorrc) {
        app.torrc_ui.load_info(*info);
    }
}

fn handle_torrc_paste(text: &str, app: &mut UiApp) {
    if !app.torrc_ui.can_edit {
        app.torrc_ui.status_msg = Some("✗ Run `sudo torjet` to modify torrc.custom".into());
        return;
    }
    if app.torrc_ui.add_mode {
        let cleaned: String = text.chars().filter(|&c| c != '\n' && c != '\r').collect();
        if app.torrc_ui.add_input.len() + cleaned.len() < 512 {
            app.torrc_ui.add_input.push_str(&cleaned);
        }
        return;
    }
    let mut added = 0usize;
    for raw in text.lines() {
        let t = raw.trim();
        if !t.is_empty() {
            app.torrc_ui.lines.push(t.to_string());
            added += 1;
        }
    }
    if added > 0 {
        let joined = app.torrc_ui.lines.join("\n");
        app.torrc_ui.warnings = crate::torrc::check_custom_torrc_conflicts(&joined);
        app.torrc_ui.sub_tab = TorrcSubTab::Custom;
        app.torrc_ui.cursor = app.torrc_ui.lines.len().saturating_sub(1);
        app.torrc_ui.status_msg = Some(format!(
            "Staged {added} pasted line(s) — press Enter/s to verify & save"
        ));
    }
}

fn handle_torrc_popup_key(
    code: KeyCode,
    app: &mut UiApp,
    backend: &Backend,
    term_rect: Rect,
) -> InputAction {
    let popup_area = state::torrc_popup_area(term_rect);
    let max_vis = state::torrc_list_max_visible(
        popup_area,
        app.torrc_ui.add_mode,
        app.torrc_ui.warnings.len(),
    );

    if app.torrc_ui.add_mode {
        match code {
            KeyCode::Esc => {
                app.torrc_ui.add_mode = false;
                app.torrc_ui.add_input.clear();
            }
            KeyCode::Backspace => {
                app.torrc_ui.add_input.pop();
            }
            KeyCode::Enter => {
                let line = app.torrc_ui.add_input.trim().to_string();
                app.torrc_ui.add_mode = false;
                app.torrc_ui.add_input.clear();
                if !line.is_empty() {
                    app.torrc_ui.lines.push(line);
                    let joined = app.torrc_ui.lines.join("\n");
                    app.torrc_ui.warnings = crate::torrc::check_custom_torrc_conflicts(&joined);
                    app.torrc_ui.cursor = app.torrc_ui.lines.len().saturating_sub(1);
                    app.torrc_ui.confirm_force = false;
                    app.torrc_ui.status_msg = Some(
                        "Staged custom directive — press 'v' to verify or Enter/s to save & reload".into(),
                    );
                }
            }
            KeyCode::Char(c) if app.torrc_ui.add_input.len() < 512 => {
                app.torrc_ui.add_input.push(c);
            }
            _ => {}
        }
        return InputAction::Continue;
    }

    let total = match app.torrc_ui.sub_tab {
        TorrcSubTab::Custom => app.torrc_ui.lines.len(),
        TorrcSubTab::Rendered => app.torrc_ui.rendered_lines.len(),
    };

    match code {
        KeyCode::Esc | KeyCode::Char('q') => {
            app.torrc_ui.show_popup = false;
        }
        KeyCode::Char('1') => {
            app.torrc_ui.sub_tab = TorrcSubTab::Custom;
            app.torrc_ui.cursor = 0;
            app.torrc_ui.scroll_offset = 0;
        }
        KeyCode::Char('2') => {
            app.torrc_ui.sub_tab = TorrcSubTab::Rendered;
            app.torrc_ui.cursor = 0;
            app.torrc_ui.scroll_offset = 0;
        }
        KeyCode::Tab => {
            app.torrc_ui.sub_tab = match app.torrc_ui.sub_tab {
                TorrcSubTab::Custom => TorrcSubTab::Rendered,
                TorrcSubTab::Rendered => TorrcSubTab::Custom,
            };
            app.torrc_ui.cursor = 0;
            app.torrc_ui.scroll_offset = 0;
        }
        KeyCode::Up | KeyCode::Char('k') => app.torrc_ui.move_up(1),
        KeyCode::Down | KeyCode::Char('j') => app.torrc_ui.move_down(1, total, max_vis),
        KeyCode::PageUp => app.torrc_ui.move_up(max_vis.max(4)),
        KeyCode::PageDown => app.torrc_ui.move_down(max_vis.max(4), total, max_vis),
        KeyCode::Char('n') | KeyCode::Char('+') if app.torrc_ui.sub_tab == TorrcSubTab::Custom => {
            if !app.torrc_ui.can_edit {
                app.torrc_ui.status_msg = Some(
                    "✗ Read-only: run `sudo torjet` or `sudo torjet torrc edit`".into(),
                );
            } else {
                app.torrc_ui.add_mode = true;
                app.torrc_ui.add_input.clear();
                app.torrc_ui.confirm_force = false;
                app.torrc_ui.confirm_reset = false;
                app.torrc_ui.status_msg = None;
            }
        }
        KeyCode::Char('d') | KeyCode::Delete if app.torrc_ui.sub_tab == TorrcSubTab::Custom => {
            if !app.torrc_ui.can_edit {
                app.torrc_ui.status_msg = Some("✗ Root required to modify torrc.custom".into());
            } else if app.torrc_ui.cursor < app.torrc_ui.lines.len() {
                app.torrc_ui.lines.remove(app.torrc_ui.cursor);
                if app.torrc_ui.cursor >= app.torrc_ui.lines.len() && app.torrc_ui.cursor > 0 {
                    app.torrc_ui.cursor -= 1;
                }
                let joined = app.torrc_ui.lines.join("\n");
                app.torrc_ui.warnings = crate::torrc::check_custom_torrc_conflicts(&joined);
                app.torrc_ui.confirm_force = false;
                app.torrc_ui.status_msg =
                    Some("Removed line (press Enter/s to verify & save)".into());
            }
        }
        KeyCode::Char('e') => {
            if !app.torrc_ui.can_edit {
                app.torrc_ui.status_msg = Some(
                    "✗ Root required: exit and run `sudo torjet torrc edit`".into(),
                );
            } else {
                return InputAction::OpenTorrcEditor;
            }
        }
        KeyCode::Char('v') => {
            let content = app.torrc_ui.lines.join("\n");
            app.torrc_ui.warnings = crate::torrc::check_custom_torrc_conflicts(&content);
            match crate::torrc::verify_rendered_torrc(&app.config, Some(&content)) {
                Ok(()) => {
                    if app.torrc_ui.warnings.is_empty() {
                        app.torrc_ui.status_msg =
                            Some("✓ `tor --verify-config` passed with zero conflicts!".into());
                    } else {
                        app.torrc_ui.status_msg = Some(
                            "⚠ Syntax valid by Tor, but protected directive warning above!".into(),
                        );
                    }
                }
                Err(e) => {
                    app.torrc_ui.status_msg = Some(format!(
                        "✗ {}",
                        truncate_chars(&format!("{e:#}").replace('\n', " "), 120)
                    ));
                }
            }
        }
        KeyCode::Char('s') | KeyCode::Char('S') | KeyCode::Enter
            if app.torrc_ui.sub_tab == TorrcSubTab::Custom =>
        {
            if !app.torrc_ui.can_edit {
                app.torrc_ui.status_msg = Some(
                    "✗ Read-only: run `sudo torjet` to apply raw torrc overrides".into(),
                );
            } else {
                let content = app.torrc_ui.lines.join("\n");
                match backend.send(IpcRequest::SaveCustomTorrc {
                    content,
                    force: app.torrc_ui.confirm_force,
                    restart_tor: true,
                }) {
                    Ok(IpcResponse::Ok { message }) => {
                        app.torrc_ui.confirm_force = false;
                        refresh_torrc_info(app, backend);
                        app.torrc_ui.status_msg = Some(format!("✓ {message} & reloading Tor!"));
                    }
                    Ok(IpcResponse::Error(err)) if err.contains("protected directive conflict") => {
                        app.torrc_ui.confirm_force = true;
                        app.torrc_ui.status_msg = Some(
                            "⚠ Protected core directive detected! Press Enter/s again to force-apply".into(),
                        );
                    }
                    Ok(IpcResponse::Error(err)) => {
                        app.torrc_ui.confirm_force = false;
                        app.torrc_ui.status_msg =
                            Some(format!("✗ {}", truncate_chars(&err.replace('\n', " "), 120)));
                    }
                    Err(e) => {
                        app.torrc_ui.status_msg = Some(format!("✗ {e:#}"));
                    }
                    _ => {}
                }
            }
        }
        KeyCode::Char('X') if app.torrc_ui.sub_tab == TorrcSubTab::Custom => {
            if !app.torrc_ui.can_edit {
                app.torrc_ui.status_msg = Some("✗ Root required to reset torrc.custom".into());
            } else if !app.torrc_ui.confirm_reset {
                app.torrc_ui.confirm_reset = true;
                app.torrc_ui.status_msg =
                    Some("⚠ Press 'X' again to clear torrc.custom and reload Tor".into());
            } else {
                app.torrc_ui.confirm_reset = false;
                let _ = backend.send(IpcRequest::SaveCustomTorrc {
                    content: String::new(),
                    force: true,
                    restart_tor: true,
                });
                refresh_torrc_info(app, backend);
                app.torrc_ui.status_msg = Some("✓ Reset torrc.custom & reloading Tor!".into());
            }
        }
        _ => {}
    }
    InputAction::Continue
}
