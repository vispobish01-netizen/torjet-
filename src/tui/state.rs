//! TUI view state, filter/sort modes, and shared modal layout/pagination helpers.

use std::time::Instant;

use ratatui::layout::Rect;

use crate::config::TorjetConfig;
use crate::ipc::DaemonSnapshot;

use super::theme::{centered_rect_bounded, resolve_theme, Theme};

/// Operating profiles selectable in the profile switcher popup.
pub(super) const PROFILE_CHOICES: [(&str, &str); 5] = [
    ("balanced", "Standard transparent Tor + IPv6/FORWARD block (LAN allowed)"),
    ("strict", "Strict anti-leak: also blocks RFC1918 LAN & 5m circuit rotation"),
    ("bridges", "Forces UseBridges + automatic failover on stalled bridges"),
    ("proxy-chain", "Routes Tor through upstream SOCKS5/HTTP proxy (Xray/sing-box)"),
    ("lockdown", "Emergency kill-switch: drops ALL non-Tor traffic & LAN DNS"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum RightTab {
    #[default]
    Logs,
    Circuits,
    Dns,
    Apps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum LogFilterMode {
    #[default]
    All,
    Signals,
    Errors,
}

impl LogFilterMode {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Signals,
            Self::Signals => Self::Errors,
            Self::Errors => Self::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Signals => "Signals",
            Self::Errors => "Errors",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum DnsSortMode {
    #[default]
    Recent,
    Slowest,
    HitsFirst,
}

impl DnsSortMode {
    pub fn next(self) -> Self {
        match self {
            Self::Recent => Self::Slowest,
            Self::Slowest => Self::HitsFirst,
            Self::HitsFirst => Self::Recent,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Recent => "Recent",
            Self::Slowest => "Slowest",
            Self::HitsFirst => "Cache Hits",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum BridgeSubTab {
    #[default]
    Moat,
    Configured,
}

#[derive(Debug, Clone, Default)]
pub(super) struct BridgeManagerUi {
    pub show_popup: bool,
    pub sub_tab: BridgeSubTab,
    pub replace_mode: bool,
    pub moat_selected: Vec<bool>,
    pub last_moat_epoch: u64,
    pub cursor: usize,
    pub scroll_offset: usize,
    pub add_input_mode: bool,
    pub add_input: String,
    pub auto_best_pending: bool,
    pub status_msg: Option<String>,
}

impl BridgeManagerUi {
    pub fn move_up(&mut self, delta: usize) {
        self.cursor = self.cursor.saturating_sub(delta);
        if self.cursor < self.scroll_offset {
            self.scroll_offset = self.cursor;
        }
    }

    pub fn move_down(&mut self, delta: usize, total: usize, max_visible: usize) {
        let vis = max_visible.max(1);
        if total > 0 {
            self.cursor = (self.cursor + delta).min(total - 1);
            if self.cursor >= self.scroll_offset + vis {
                self.scroll_offset = self.cursor + 1 - vis;
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct SettingsPopupUi {
    pub show_popup: bool,
    pub cursor: usize,
    pub custom_exit_mode: bool,
    pub custom_exit_input: String,
    pub custom_proxy_mode: bool,
    pub custom_proxy_input: String,
    pub status_msg: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct ProfilePopupUi {
    pub show_popup: bool,
    pub cursor: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum TorrcSubTab {
    #[default]
    Custom,
    Rendered,
}

#[derive(Debug, Clone, Default)]
pub(super) struct TorrcPopupUi {
    pub show_popup: bool,
    pub sub_tab: TorrcSubTab,
    pub lines: Vec<String>,
    pub rendered_lines: Vec<String>,
    pub can_edit: bool,
    pub warnings: Vec<String>,
    pub cursor: usize,
    pub scroll_offset: usize,
    pub add_mode: bool,
    pub add_input: String,
    pub confirm_force: bool,
    pub confirm_reset: bool,
    pub status_msg: Option<String>,
}

impl TorrcPopupUi {
    pub fn load_info(&mut self, info: crate::ipc::TorrcInfo) {
        self.lines = info
            .custom
            .lines()
            .map(ToString::to_string)
            .collect();
        self.rendered_lines = info
            .rendered
            .lines()
            .map(ToString::to_string)
            .collect();
        self.can_edit = info.can_edit;
        self.warnings = info.warnings;
        self.confirm_force = false;
        self.confirm_reset = false;
        let active_len = match self.sub_tab {
            TorrcSubTab::Custom => self.lines.len(),
            TorrcSubTab::Rendered => self.rendered_lines.len(),
        };
        if active_len == 0 {
            self.cursor = 0;
            self.scroll_offset = 0;
        } else if self.cursor >= active_len {
            self.cursor = active_len - 1;
        }
    }

    pub fn move_up(&mut self, delta: usize) {
        self.cursor = self.cursor.saturating_sub(delta);
        if self.cursor < self.scroll_offset {
            self.scroll_offset = self.cursor;
        }
    }

    pub fn move_down(&mut self, delta: usize, total: usize, max_visible: usize) {
        let vis = max_visible.max(1);
        if total > 0 {
            self.cursor = (self.cursor + delta).min(total - 1);
            if self.cursor >= self.scroll_offset + vis {
                self.scroll_offset = self.cursor + 1 - vis;
            }
        }
    }
}

/// Interactive hitboxes recorded each draw pass for accurate mouse interaction.
#[derive(Debug, Clone, Default)]
pub(super) struct LayoutRegions {
    pub tab_rects: [(Rect, RightTab); 4],
    pub active_popup_rect: Option<Rect>,
    pub bridge_tab_rects: [Rect; 2],
    pub bridge_rows_rect: Option<(Rect, usize)>,
}

/// Complete client-side TUI state backed by daemon snapshots and config.
pub(super) struct UiApp {
    pub snapshot: DaemonSnapshot,
    pub config: TorjetConfig,
    pub attached_remote: bool,
    pub right_tab: RightTab,
    pub log_scroll: usize,
    pub log_filter: LogFilterMode,
    pub log_dedup: bool,
    pub log_search_mode: bool,
    pub log_search_query: String,
    pub circuit_cursor: usize,
    pub dns_sort: DnsSortMode,
    pub dns_filter_mode: bool,
    pub dns_filter_query: String,
    pub apps_cursor: usize,
    pub show_ip_popup: bool,
    pub show_health_popup: bool,
    pub show_help_popup: bool,
    pub bridge_ui: BridgeManagerUi,
    pub settings_ui: SettingsPopupUi,
    pub profile_ui: ProfilePopupUi,
    pub torrc_ui: TorrcPopupUi,
    pub theme: Theme,
    pub theme_stamp: String,
    pub ui_start: Instant,
    pub status_banner: Option<(String, Instant)>,
    pub layout: LayoutRegions,
}

impl UiApp {
    pub fn new(snapshot: DaemonSnapshot, config: TorjetConfig, attached_remote: bool) -> Self {
        let (theme, theme_stamp) = resolve_theme(&config.general.theme);
        let moat_selected = compute_default_moat_selection(&config, &snapshot.moat_items);
        let last_moat_epoch = snapshot.moat_epoch;
        Self {
            snapshot,
            config,
            attached_remote,
            right_tab: RightTab::Logs,
            log_scroll: 0,
            log_filter: LogFilterMode::All,
            log_dedup: true,
            log_search_mode: false,
            log_search_query: String::new(),
            circuit_cursor: 0,
            dns_sort: DnsSortMode::Recent,
            dns_filter_mode: false,
            dns_filter_query: String::new(),
            apps_cursor: 0,
            show_ip_popup: false,
            show_health_popup: false,
            show_help_popup: false,
            bridge_ui: BridgeManagerUi {
                moat_selected,
                last_moat_epoch,
                replace_mode: false,
                ..Default::default()
            },
            settings_ui: SettingsPopupUi::default(),
            profile_ui: ProfilePopupUi::default(),
            torrc_ui: TorrcPopupUi::default(),
            theme,
            theme_stamp,
            ui_start: Instant::now(),
            status_banner: None,
            layout: LayoutRegions::default(),
        }
    }

    pub fn refresh_theme(&mut self) {
        let (t, stamp) = resolve_theme(&self.config.general.theme);
        self.theme = t;
        self.theme_stamp = stamp;
    }

    pub fn set_banner(&mut self, msg: impl Into<String>) {
        self.status_banner = Some((msg.into(), Instant::now()));
    }

    pub fn any_popup_open(&self) -> bool {
        self.show_ip_popup
            || self.show_health_popup
            || self.show_help_popup
            || self.bridge_ui.show_popup
            || self.settings_ui.show_popup
            || self.profile_ui.show_popup
            || self.torrc_ui.show_popup
    }

    pub fn close_all_popups(&mut self) {
        self.show_ip_popup = false;
        self.show_health_popup = false;
        self.show_help_popup = false;
        self.bridge_ui.show_popup = false;
        self.bridge_ui.add_input_mode = false;
        self.settings_ui.show_popup = false;
        self.settings_ui.custom_exit_mode = false;
        self.settings_ui.custom_proxy_mode = false;
        self.profile_ui.show_popup = false;
        self.torrc_ui.show_popup = false;
        self.torrc_ui.add_mode = false;
        self.torrc_ui.confirm_force = false;
        self.torrc_ui.confirm_reset = false;
    }
}

pub(super) fn compute_default_moat_selection(
    cfg: &TorjetConfig,
    items: &[crate::torrc::FetchedBridge],
) -> Vec<bool> {
    items
        .iter()
        .map(|b| {
            let supported = !b.transport.eq_ignore_ascii_case("snowflake")
                || crate::paths::find_transport_bin("snowflake").is_some();
            supported && !crate::torrc::is_bridge_in_config(cfg, &b.raw)
        })
        .collect()
}

/// Compute the centered modal rectangle for the Bridge Manager popup.
pub(super) fn bridge_popup_area(term: Rect) -> Rect {
    centered_rect_bounded(76, 88, 20, 84, term)
}

/// Compute how many bridge rows fit inside the Bridge Manager popup for both
/// rendering and scroll-window pagination.
pub(super) fn bridge_list_max_visible(popup_area: Rect, add_input_mode: bool) -> usize {
    (popup_area
        .height
        .saturating_sub(if add_input_mode { 14 } else { 11 }) as usize)
        .max(4)
}

/// Compute the centered modal rectangle for the Advanced Raw torrc popup.
pub(super) fn torrc_popup_area(term: Rect) -> Rect {
    centered_rect_bounded(76, 90, 22, 86, term)
}

/// Compute how many torrc lines fit inside the Raw torrc popup.
pub(super) fn torrc_list_max_visible(popup_area: Rect, add_mode: bool, warn_count: usize) -> usize {
    let overhead = 11u16
        + if add_mode { 3 } else { 0 }
        + (warn_count.min(3) as u16);
    (popup_area.height.saturating_sub(overhead) as usize).max(4)
}
