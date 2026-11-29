//! Reactive TUI dashboard that attaches to an existing `torjetd` daemon over
//! `/run/torjet/torjet.sock`, or boots an in-process `DaemonCore` standalone.

mod dashboard;
mod input;
mod popups;
mod state;
mod theme;

use std::fs::{File, OpenOptions};
use std::io::stdout;
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, TrySendError};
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
use crate::ipc::{self, DaemonSnapshot, IpcRequest, IpcResponse, TorState, TunnelState};

use input::InputAction;
use state::UiApp;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static WAKE_WRITE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    #[cfg(unix)]
    {
        // POSIX async-signal-safe wakeup so `poll` exits immediately without waiting for timeout.
        let fd = WAKE_WRITE_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            let byte: u8 = 1;
            let _ = unsafe { libc::write(fd, &byte as *const u8 as *const libc::c_void, 1) };
        }
    }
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
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGHUP);
    }
}

#[cfg(unix)]
struct WakePipe {
    read_fd: RawFd,
    write_fd: RawFd,
    signal_slot: bool,
}

#[cfg(unix)]
impl WakePipe {
    fn new(register_signal_slot: bool) -> std::io::Result<Self> {
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        for &fd in &fds {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                let fd_flags = libc::fcntl(fd, libc::F_GETFD);
                if fd_flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
                }
            }
        }
        if register_signal_slot {
            WAKE_WRITE_FD.store(fds[1], Ordering::SeqCst);
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
            signal_slot: register_signal_slot,
        })
    }

    fn wake(&self) {
        let byte: u8 = 1;
        let _ = unsafe { libc::write(self.write_fd, &byte as *const u8 as *const libc::c_void, 1) };
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let rc = unsafe {
                libc::read(
                    self.read_fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if rc <= 0 {
                if rc < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                break;
            }
        }
    }
}

#[cfg(unix)]
impl Drop for WakePipe {
    fn drop(&mut self) {
        if self.signal_slot {
            let _ = WAKE_WRITE_FD.compare_exchange(
                self.write_fd,
                -1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

#[cfg(not(unix))]
struct WakePipe;

#[cfg(not(unix))]
impl WakePipe {
    fn new(_register_signal_slot: bool) -> std::io::Result<Self> {
        Ok(Self)
    }

    fn wake(&self) {}

    fn drain(&self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TtyInputState {
    Idle,
    Ready,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    Disconnected,
    Wakeup { from_signal: bool },
    InputReady,
    Timeout,
}

#[cfg(unix)]
fn fd_hung_up(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return true;
        }
        return (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
    }
}

#[cfg(unix)]
fn probe_tty_input(fd: RawFd) -> TtyInputState {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = loop {
        let r = unsafe { libc::poll(&mut pfd, 1, 0) };
        if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break r;
    };
    if rc < 0 || (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
        return TtyInputState::Disconnected;
    }
    if (pfd.revents & libc::POLLIN) == 0 {
        return TtyInputState::Idle;
    }

    // Confirm real queued bytes before entering crossterm: closed PTY/EOF reports POLLIN
    // with `EIO` or `FIONREAD == 0`, which causes crossterm's mio reader to spin forever.
    let mut avail: libc::c_int = 0;
    let ioctl_rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut avail) };
    if ioctl_rc < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if matches!(errno, libc::EIO | libc::EBADF | libc::ENXIO) {
            return TtyInputState::Disconnected;
        }
        return TtyInputState::Ready;
    }
    if avail <= 0 {
        TtyInputState::Disconnected
    } else {
        TtyInputState::Ready
    }
}

#[cfg(unix)]
fn active_tty_input_fd(tty_probe: Option<&File>) -> Option<RawFd> {
    if unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
        Some(libc::STDIN_FILENO)
    } else {
        tty_probe.map(AsRawFd::as_raw_fd)
    }
}

#[cfg(unix)]
fn terminal_disconnected(tty_probe: Option<&File>) -> bool {
    if fd_hung_up(libc::STDIN_FILENO) || fd_hung_up(libc::STDOUT_FILENO) {
        return true;
    }
    match tty_probe {
        Some(file) => fd_hung_up(file.as_raw_fd()),
        None => unsafe { libc::isatty(libc::STDIN_FILENO) != 1 },
    }
}

#[cfg(not(unix))]
fn terminal_disconnected(_tty_probe: Option<&File>) -> bool {
    false
}

#[cfg(unix)]
fn wait_for_tui_wakeup(
    tty_probe: Option<&File>,
    wake: &WakePipe,
    timeout: Duration,
) -> WaitOutcome {
    if terminal_disconnected(tty_probe) {
        return WaitOutcome::Disconnected;
    }
    let Some(input_fd) = active_tty_input_fd(tty_probe) else {
        return WaitOutcome::Disconnected;
    };

    let mut pfds = vec![
        libc::pollfd {
            fd: wake.read_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: input_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: 0,
            revents: 0,
        },
    ];
    if input_fd != libc::STDIN_FILENO {
        pfds.push(libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: 0,
            revents: 0,
        });
    } else if let Some(file) = tty_probe {
        let probe_fd = file.as_raw_fd();
        if probe_fd != input_fd {
            pfds.push(libc::pollfd {
                fd: probe_fd,
                events: 0,
                revents: 0,
            });
        }
    }

    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            WaitOutcome::Wakeup { from_signal: true }
        } else {
            WaitOutcome::Disconnected
        };
    }
    if rc == 0 {
        return WaitOutcome::Timeout;
    }

    if (pfds[0].revents & libc::POLLIN) != 0 {
        wake.drain();
    }
    for pfd in &pfds[1..] {
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return WaitOutcome::Disconnected;
        }
    }
    if (pfds[1].revents & libc::POLLIN) != 0 {
        return match probe_tty_input(input_fd) {
            TtyInputState::Disconnected => WaitOutcome::Disconnected,
            TtyInputState::Ready => WaitOutcome::InputReady,
            TtyInputState::Idle => {
                if (pfds[0].revents & libc::POLLIN) != 0 {
                    WaitOutcome::Wakeup { from_signal: false }
                } else {
                    WaitOutcome::Timeout
                }
            }
        };
    }
    if (pfds[0].revents & libc::POLLIN) != 0 {
        return WaitOutcome::Wakeup { from_signal: false };
    }
    WaitOutcome::Timeout
}

#[cfg(not(unix))]
fn wait_for_tui_wakeup(
    _tty_probe: Option<&File>,
    _wake: &WakePipe,
    timeout: Duration,
) -> WaitOutcome {
    match event::poll(timeout) {
        Ok(true) => WaitOutcome::InputReady,
        Ok(false) => WaitOutcome::Timeout,
        Err(_) => WaitOutcome::Disconnected,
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
    let _ = disable_raw_mode();
    let _ = execute!(
        terminal.backend_mut(),
        DisableMouseCapture,
        DisableBracketedPaste,
        LeaveAlternateScreen
    );
    let _ = terminal.show_cursor();

    if let Backend::Local(core) = backend {
        core.cleanup();
    }

    res
}

fn is_pulse_animating(snap: &DaemonSnapshot) -> bool {
    snap.tor_state != TorState::Stopped
        || matches!(
            snap.tunnel_state,
            TunnelState::Enabling | TunnelState::Verifying { .. } | TunnelState::ActiveVerified
        )
}

fn snapshot_is_active(snap: &DaemonSnapshot) -> bool {
    is_pulse_animating(snap)
        || snap.audit_running
        || snap.ip_checking
        || snap.moat_loading
        || snap.moat_testing
}

fn poll_snapshot_interval(snap: &DaemonSnapshot) -> Duration {
    if snapshot_is_active(snap) {
        Duration::from_millis(300)
    } else {
        Duration::from_millis(750)
    }
}

fn send_snapshot_if_changed(
    tx: &std::sync::mpsc::SyncSender<(DaemonSnapshot, Option<TorjetConfig>)>,
    wake: &WakePipe,
    last_snap: &mut Option<DaemonSnapshot>,
    last_cfg: &mut Option<TorjetConfig>,
    snap: DaemonSnapshot,
    cfg: Option<TorjetConfig>,
) -> bool {
    let snap_changed = last_snap.as_ref() != Some(&snap);
    let cfg_changed = cfg.is_some() && cfg != *last_cfg;
    if !snap_changed && !cfg_changed {
        return true;
    }

    let cfg_for_cache = cfg.clone();
    match tx.try_send((snap.clone(), cfg)) {
        Ok(()) => {
            *last_snap = Some(snap);
            if cfg_for_cache.is_some() {
                *last_cfg = cfg_for_cache;
            }
            wake.wake();
            true
        }
        Err(TrySendError::Full(_)) => true,
        Err(TrySendError::Disconnected(_)) => false,
    }
}

fn spawn_snapshot_poller(
    backend: &Backend,
    stop: Arc<AtomicBool>,
    wake: Arc<WakePipe>,
) -> Receiver<(DaemonSnapshot, Option<TorjetConfig>)> {
    let (tx, rx) = sync_channel::<(DaemonSnapshot, Option<TorjetConfig>)>(1);
    match backend {
        Backend::Remote => {
            thread::spawn(move || {
                let mut ticks = 0u32;
                let mut last_snap = None;
                let mut last_cfg = None;
                while !stop.load(Ordering::Relaxed) {
                    let mut sleep_for = Duration::from_millis(1000);
                    if let Ok(snap) = ipc::get_state() {
                        sleep_for = poll_snapshot_interval(&snap);
                        let cfg = if ticks.is_multiple_of(4) {
                            ipc::get_config().ok()
                        } else {
                            None
                        };
                        if !send_snapshot_if_changed(
                            &tx,
                            &wake,
                            &mut last_snap,
                            &mut last_cfg,
                            snap,
                            cfg,
                        ) {
                            break;
                        }
                    }
                    ticks = ticks.wrapping_add(1);
                    thread::sleep(sleep_for);
                }
            });
        }
        Backend::Local(core) => {
            let core = core.clone();
            thread::spawn(move || {
                let mut last_snap = None;
                let mut last_cfg = None;
                while !stop.load(Ordering::Relaxed) {
                    let snap = core.snapshot();
                    let cfg = core.state.lock().unwrap().config.clone();
                    let sleep_for = poll_snapshot_interval(&snap);
                    if !send_snapshot_if_changed(
                        &tx,
                        &wake,
                        &mut last_snap,
                        &mut last_cfg,
                        snap,
                        Some(cfg),
                    ) {
                        break;
                    }
                    thread::sleep(sleep_for);
                }
            });
        }
    }
    rx
}

enum LoopControl {
    Continue,
    Quit,
    ForceTeardownQuit,
}

fn drain_crossterm_events(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut UiApp,
    backend: &Backend,
    tty_probe: Option<&File>,
    needs_redraw: &mut bool,
    allow_resize_poll: bool,
) -> Result<(LoopControl, bool)> {
    const MAX_INPUT_BATCH: usize = 128;

    for idx in 0..MAX_INPUT_BATCH {
        if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) || terminal_disconnected(tty_probe) {
            return Ok((LoopControl::Quit, false));
        }

        #[cfg(unix)]
        {
            let Some(input_fd) = active_tty_input_fd(tty_probe) else {
                return Ok((LoopControl::Quit, false));
            };
            match probe_tty_input(input_fd) {
                TtyInputState::Disconnected => return Ok((LoopControl::Quit, false)),
                TtyInputState::Idle if idx == 0 && !allow_resize_poll => {
                    return Ok((LoopControl::Continue, false));
                }
                TtyInputState::Ready | TtyInputState::Idle => {}
            }
        }

        let ready = match event::poll(Duration::from_millis(1)) {
            Ok(r) => r,
            Err(e) => {
                if terminal_disconnected(tty_probe) {
                    return Ok((LoopControl::Quit, false));
                }
                return Err(e.into());
            }
        };
        if !ready {
            return Ok((LoopControl::Continue, false));
        }

        let ev = match event::read() {
            Ok(ev) => ev,
            Err(e) => {
                if terminal_disconnected(tty_probe) {
                    return Ok((LoopControl::Quit, false));
                }
                return Err(e.into());
            }
        };

        let term_rect = terminal
            .size()
            .map(|s| Rect::new(0, 0, s.width, s.height))
            .unwrap_or(Rect::new(0, 0, 80, 24));

        match ev {
            Event::Paste(text) => {
                *needs_redraw = true;
                input::handle_paste(&text, app, backend);
            }
            Event::Mouse(mouse) => {
                *needs_redraw = true;
                input::handle_mouse(mouse, app, backend, term_rect);
            }
            Event::Resize(_, _) => {
                *needs_redraw = true;
            }
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                *needs_redraw = true;
                match input::handle_key(key, app, backend, term_rect) {
                    InputAction::Continue => {}
                    InputAction::OpenTorrcEditor => {
                        let _ = disable_raw_mode();
                        let _ = execute!(
                            terminal.backend_mut(),
                            DisableMouseCapture,
                            DisableBracketedPaste,
                            LeaveAlternateScreen
                        );
                        let _ = terminal.show_cursor();

                        let res = crate::cli_cmds::torrc_edit_with(
                            &app.config,
                            true,
                            false,
                            |candidate, force| match backend.send(IpcRequest::SaveCustomTorrc {
                                content: candidate,
                                force,
                                restart_tor: true,
                            })? {
                                IpcResponse::Ok { message } => Ok(message),
                                IpcResponse::Error(e) => anyhow::bail!("{e}"),
                                _ => Ok("updated custom torrc".into()),
                            },
                        );

                        let _ = enable_raw_mode();
                        let _ = execute!(
                            terminal.backend_mut(),
                            EnterAlternateScreen,
                            EnableBracketedPaste,
                            EnableMouseCapture
                        );
                        let _ = terminal.clear();
                        input::refresh_torrc_info(app, backend);
                        app.torrc_ui.status_msg = Some(match res {
                            Ok(()) => "✓ Returned from $EDITOR & synced torrc.custom".into(),
                            Err(e) => format!("✗ Editor aborted: {e:#}"),
                        });
                        return Ok((LoopControl::Continue, false));
                    }
                    InputAction::Quit => return Ok((LoopControl::Quit, false)),
                    InputAction::ForceTeardownQuit => {
                        return Ok((LoopControl::ForceTeardownQuit, false));
                    }
                }
            }
            _ => {}
        }
    }

    Ok((LoopControl::Continue, true))
}

fn next_wait_timeout(
    app: &UiApp,
    animating: bool,
    last_pulse_draw: Instant,
    last_theme_check: Instant,
) -> Duration {
    if animating {
        Duration::from_millis(500)
            .saturating_sub(last_pulse_draw.elapsed())
            .max(Duration::from_millis(25))
    } else if matches!(
        app.config.general.theme.as_str(),
        "auto" | "custom" | "omarchy" | "pywal" | "wallust"
    ) {
        Duration::from_secs(2)
            .saturating_sub(last_theme_check.elapsed())
            .max(Duration::from_millis(100))
    } else {
        Duration::from_secs(1)
    }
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
    let wake_pipe = Arc::new(WakePipe::new(true)?);
    let snap_rx = spawn_snapshot_poller(backend, stop_poller.clone(), wake_pipe.clone());

    let mut needs_redraw = true;
    let mut pending_input_drain = false;
    let mut last_pulse_draw = Instant::now();
    let mut last_theme_check = Instant::now();
    let mut force_teardown_on_exit = false;
    let tty_probe: Option<File> = OpenOptions::new().read(true).open("/dev/tty").ok();

    // Prime crossterm's SIGWINCH signal pipe cleanly once if TTY is live.
    if !terminal_disconnected(tty_probe.as_ref()) {
        let _ = event::poll(Duration::from_millis(1));
    }

    while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) && !terminal_disconnected(tty_probe.as_ref()) {
        while let Ok((snap, cfg_opt)) = snap_rx.try_recv() {
            if let Some(cfg) = cfg_opt {
                if !app.bridge_ui.show_popup
                    && !app.settings_ui.show_popup
                    && cfg != app.config
                {
                    let theme_changed = cfg.general.theme != app.config.general.theme;
                    app.config = cfg;
                    if theme_changed {
                        app.refresh_theme();
                    }
                    needs_redraw = true;
                }
            }
            if snap.moat_epoch != app.bridge_ui.last_moat_epoch
                || snap.moat_items.len() != app.bridge_ui.moat_selected.len()
            {
                app.bridge_ui.last_moat_epoch = snap.moat_epoch;
                app.bridge_ui.moat_selected =
                    state::compute_default_moat_selection(&app.config, &snap.moat_items);
                needs_redraw = true;
            }
            if snap != app.snapshot {
                app.snapshot = snap;
                needs_redraw = true;
            }
            if app.bridge_ui.auto_best_pending
                && !app.snapshot.moat_testing
                && app.snapshot.moat_latencies.len() == app.snapshot.moat_items.len()
                && app.snapshot.moat_latencies.iter().any(Option::is_some)
            {
                input::finish_auto_best_bridges(&mut app, backend);
                needs_redraw = true;
            }
        }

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

        let animating = is_pulse_animating(&app.snapshot);
        if needs_redraw || (animating && last_pulse_draw.elapsed() >= Duration::from_millis(500)) {
            terminal.draw(|f| dashboard::draw(f, &mut app))?;
            needs_redraw = false;
            last_pulse_draw = Instant::now();
        }

        if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) || terminal_disconnected(tty_probe.as_ref()) {
            break;
        }

        if pending_input_drain {
            let (ctrl, more) = drain_crossterm_events(
                terminal,
                &mut app,
                backend,
                tty_probe.as_ref(),
                &mut needs_redraw,
                true,
            )?;
            pending_input_drain = more;
            match ctrl {
                LoopControl::Continue => continue,
                LoopControl::Quit => break,
                LoopControl::ForceTeardownQuit => {
                    force_teardown_on_exit = true;
                    break;
                }
            }
        }

        let wait_timeout = next_wait_timeout(&app, animating, last_pulse_draw, last_theme_check);
        let outcome = wait_for_tui_wakeup(tty_probe.as_ref(), &wake_pipe, wait_timeout);
        match outcome {
            WaitOutcome::Disconnected => break,
            WaitOutcome::Timeout | WaitOutcome::Wakeup { from_signal: false } => {}
            WaitOutcome::InputReady | WaitOutcome::Wakeup { from_signal: true } => {
                let allow_resize = matches!(outcome, WaitOutcome::Wakeup { from_signal: true });
                let (ctrl, more) = drain_crossterm_events(
                    terminal,
                    &mut app,
                    backend,
                    tty_probe.as_ref(),
                    &mut needs_redraw,
                    allow_resize,
                )?;
                pending_input_drain = more;
                match ctrl {
                    LoopControl::Continue => {}
                    LoopControl::Quit => break,
                    LoopControl::ForceTeardownQuit => {
                        force_teardown_on_exit = true;
                        break;
                    }
                }
            }
        }
    }

    stop_poller.store(true, Ordering::SeqCst);
    drop(snap_rx);

    if force_teardown_on_exit && attached_remote {
        let _ = backend.send(IpcRequest::TunnelDown);
        let _ = backend.send(IpcRequest::StopTor);
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn open_test_pty() -> Option<(RawFd, RawFd)> {
        unsafe {
            let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            if master < 0 {
                return None;
            }
            if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
                libc::close(master);
                return None;
            }
            let ptr = libc::ptsname(master);
            if ptr.is_null() {
                libc::close(master);
                return None;
            }
            let slave_path = CStr::from_ptr(ptr);
            let slave = libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            if slave < 0 {
                libc::close(master);
                return None;
            }
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(slave, &mut term) == 0 {
                libc::cfmakeraw(&mut term);
                let _ = libc::tcsetattr(slave, libc::TCSANOW, &term);
            }
            Some((master, slave))
        }
    }

    #[test]
    fn test_fd_hung_up_detects_closed_peer() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_fd = fds[0];
        let write_fd = fds[1];

        assert!(!fd_hung_up(read_fd));
        unsafe { libc::close(write_fd) };
        assert!(fd_hung_up(read_fd));
        unsafe { libc::close(read_fd) };
    }

    #[test]
    fn test_probe_tty_input_on_live_and_closed_pty() {
        let Some((master, slave)) = open_test_pty() else {
            return;
        };

        assert_eq!(probe_tty_input(slave), TtyInputState::Idle);

        let key = *b"x";
        let written = unsafe {
            libc::write(master, key.as_ptr() as *const libc::c_void, key.len())
        };
        assert_eq!(written, 1);
        assert_eq!(probe_tty_input(slave), TtyInputState::Ready);

        let mut buf = [0u8; 4];
        let read = unsafe { libc::read(slave, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        assert_eq!(read, 1);
        assert_eq!(probe_tty_input(slave), TtyInputState::Idle);

        // Closing PTY master must immediately report Disconnected so crossterm is never
        // invoked on EOF / EIO.
        unsafe { libc::close(master) };
        assert_eq!(probe_tty_input(slave), TtyInputState::Disconnected);
        assert!(fd_hung_up(slave));
        unsafe { libc::close(slave) };
    }

    #[test]
    fn test_wake_pipe_wakes_poll_immediately_and_drains() {
        let wake = WakePipe::new(false).expect("pipe");
        let mut pfd = libc::pollfd {
            fd: wake.read_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);

        wake.wake();
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 50) }, 1);
        assert_ne!(pfd.revents & libc::POLLIN, 0);

        wake.drain();
        pfd.revents = 0;
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);
    }

    #[test]
    fn test_is_pulse_animating_and_change_gating() {
        let idle = DaemonSnapshot::default();
        assert!(!is_pulse_animating(&idle));
        assert!(!snapshot_is_active(&idle));

        let running = DaemonSnapshot {
            tor_state: TorState::Running,
            ..Default::default()
        };
        assert!(is_pulse_animating(&running));
        assert!(snapshot_is_active(&running));

        let wake = WakePipe::new(false).expect("pipe");
        let (tx, rx) = sync_channel(1);
        let mut last_snap = None;
        let mut last_cfg = None;
        assert!(send_snapshot_if_changed(
            &tx,
            &wake,
            &mut last_snap,
            &mut last_cfg,
            idle.clone(),
            None
        ));
        assert!(rx.try_recv().is_ok());

        // Identical snapshot must be suppressed without queueing duplicate frames.
        assert!(send_snapshot_if_changed(
            &tx,
            &wake,
            &mut last_snap,
            &mut last_cfg,
            idle,
            None
        ));
        assert!(rx.try_recv().is_err());
    }
}
