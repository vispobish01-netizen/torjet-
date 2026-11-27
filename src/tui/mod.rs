//! Reactive TUI dashboard that attaches to an existing `torjetd` daemon over
//! `/run/torjet/torjet.sock`, or boots an in-process `DaemonCore` standalone.

mod dashboard;
mod input;
mod popups;
mod state;
mod theme;

use std::io::stdout;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::Terminal;

use crate::config::TorjetConfig;
use crate::daemon::DaemonCore;
use crate::ipc::{self, DaemonSnapshot, IpcRequest, IpcResponse};

use input::InputAction;
use state::UiApp;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            stdout(),
            DisableMouseCapture,
            DisableBracketedPaste,
            LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
}

pub(super) enum Backend {
    Remote,
    Local(DaemonCore),
}

impl Backend {
    pub(super) fn send(&self, req: IpcRequest) -> Result<IpcResponse> {
        match self {
            Self::Remote => ipc::send_request(&req),
            Self::Local(core) => Ok(core.dispatch_ipc(req, 0)),
        }
    }
}

pub fn run(profile: Option<String>) -> Result<()> {
    install_signal_handlers();

    let attached_remote = ipc::daemon_alive();
    if !attached_remote && unsafe { libc::geteuid() } != 0 {
        crate::require_root_fn("");
    }

    let backend = if attached_remote {
        Backend::Remote
    } else {
        let core = DaemonCore::boot(false)?;
        if let Some(ref prof) = profile {
            let mut st = core.state.lock().unwrap();
            let _ = st.config.apply_profile(prof);
        }
        Backend::Local(core)
    };

    let core_panic = match &backend {
        Backend::Local(core) => Some(core.clone()),
        Backend::Remote => None,
    };
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(
            stdout(),
            DisableMouseCapture,
            DisableBracketedPaste,
            LeaveAlternateScreen,
            crossterm::cursor::Show
        );
        if let Some(ref core) = core_panic {
            core.cleanup();
        }
        orig_hook(info);
    }));

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(
        out,
        EnterAlternateScreen,
        EnableBracketedPaste,
        EnableMouseCapture
    )?;
    let _guard = TerminalGuard;
    let mut terminal = Terminal::new(CrosstermBackend::new(out))?;

    let res = run_loop(&mut terminal, &backend, attached_remote);

    drop(_guard);
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        DisableMouseCapture,
        DisableBracketedPaste,
        LeaveAlternateScreen
    )?;
    terminal.show_cursor()?;

    if let Backend::Local(core) = backend {
        core.cleanup();
    }

    res
}

fn spawn_snapshot_poller(
    backend: &Backend,
    stop: Arc<AtomicBool>,
) -> std::sync::mpsc::Receiver<(DaemonSnapshot, Option<TorjetConfig>)> {
    let (tx, rx) = channel::<(DaemonSnapshot, Option<TorjetConfig>)>();
    match backend {
        Backend::Remote => {
            thread::spawn(move || {
                let mut ticks = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(snap) = ipc::get_state() {
                        let cfg = if ticks.is_multiple_of(8) {
                            ipc::get_config().ok()
                        } else {
                            None
                        };
                        if tx.send((snap, cfg)).is_err() {
                            break;
                        }
                    }
                    ticks = ticks.wrapping_add(1);
                    thread::sleep(Duration::from_millis(250));
                }
            });
        }
        Backend::Local(core) => {
            let core = core.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let snap = core.snapshot();
                    let cfg = core.state.lock().unwrap().config.clone();
                    if tx.send((snap, Some(cfg))).is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
            });
        }
    }
    rx
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    backend: &Backend,
    attached_remote: bool,
) -> Result<()> {
    let init_snap = match backend.send(IpcRequest::GetState)? {
        IpcResponse::State(s) => *s,
        _ => DaemonSnapshot::default(),
    };
    let init_cfg = match backend.send(IpcRequest::GetConfig)? {
        IpcResponse::Config(c) => *c,
        _ => TorjetConfig::load_or_init().unwrap_or_default(),
    };

    let mut app = UiApp::new(init_snap, init_cfg, attached_remote);
    let stop_poller = Arc::new(AtomicBool::new(false));
    let snap_rx = spawn_snapshot_poller(backend, stop_poller.clone());

    let mut needs_redraw = true;
    let mut last_pulse_draw = Instant::now();
    let mut last_theme_check = Instant::now();
    let mut force_teardown_on_exit = false;

    while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
        if matches!(
            app.config.general.theme.as_str(),
            "auto" | "custom" | "omarchy" | "pywal" | "wallust"
        ) && last_theme_check.elapsed() >= Duration::from_secs(2)
        {
            last_theme_check = Instant::now();
            if theme::auto_theme_stamp() != app.theme_stamp {
                app.refresh_theme();
                needs_redraw = true;
            }
        }

        if needs_redraw || last_pulse_draw.elapsed() >= Duration::from_millis(500) {
            terminal.draw(|f| dashboard::draw(f, &mut app))?;
            needs_redraw = false;
            last_pulse_draw = Instant::now();
        }

        while let Ok((snap, cfg_opt)) = snap_rx.try_recv() {
            if snap.moat_items.len() != app.bridge_ui.moat_selected.len() {
                app.bridge_ui.moat_selected = snap
                    .moat_items
                    .iter()
                    .map(|b| {
                        !b.transport.eq_ignore_ascii_case("snowflake")
                            || crate::paths::find_transport_bin("snowflake").is_some()
                    })
                    .collect();
            }
            app.snapshot = snap;
            if let Some(cfg) = cfg_opt {
                if !app.bridge_ui.show_popup && !app.settings_ui.show_popup {
                    let theme_changed = cfg.general.theme != app.config.general.theme;
                    app.config = cfg;
                    if theme_changed {
                        app.refresh_theme();
                    }
                }
            }
            if app.bridge_ui.auto_best_pending
                && !app.snapshot.moat_testing
                && app.snapshot.moat_latencies.len() == app.snapshot.moat_items.len()
                && app.snapshot.moat_latencies.iter().any(Option::is_some)
            {
                input::finish_auto_best_bridges(&mut app, backend);
            }
            needs_redraw = true;
        }

        if event::poll(Duration::from_millis(120))? {
            let term_rect = terminal
                .size()
                .map(|s| Rect::new(0, 0, s.width, s.height))
                .unwrap_or(Rect::new(0, 0, 80, 24));
            match event::read()? {
                Event::Paste(text) => {
                    needs_redraw = true;
                    input::handle_paste(&text, &mut app, backend);
                }
                Event::Mouse(mouse) => {
                    needs_redraw = true;
                    input::handle_mouse(mouse, &mut app, backend, term_rect);
                }
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    needs_redraw = true;
                    match input::handle_key(key, &mut app, backend, term_rect) {
                        InputAction::Continue => {}
                        InputAction::Quit => break,
                        InputAction::ForceTeardownQuit => {
                            force_teardown_on_exit = true;
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    stop_poller.store(true, Ordering::SeqCst);

    if force_teardown_on_exit && attached_remote {
        let _ = backend.send(IpcRequest::TunnelDown);
        let _ = backend.send(IpcRequest::StopTor);
    }

    Ok(())
}
