//! Tauri 2 desktop shell around `baseplate-core`, `baseplate-service` and `ui/`.
//!
//! Responsibilities:
//! 1. Start the embedded loopback supervisor and control server (or hand off to a running instance).
//! 2. Sync per-app Desktop and Start Menu / Applications shortcuts on startup.
//! 3. Handle `.nlab` double-clicks (`--open-bundle` / macOS `RunEvent::Opened`) by staging the
//!    signed bundle into `baseplate-core` and opening the window directly on `/#/allow`.
//! 4. Present the system tray menu with every app and its state, NLA Baseplate and Quit.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use baseplate_core::control::{
    serve_control, stage_pending_bundle_over_loopback, ControlHandle, DEFAULT_ADDR,
};
use baseplate_core::supervisor::Supervisor;
use baseplate_core::Home;
use baseplate_service::assoc::{allow_screen_url, parse_open_bundle_arg, parse_open_url_arg};
use baseplate_service::service::Platform;
use baseplate_service::shortcuts::{install_shortcuts, AppShortcutSpec};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, Url};

struct ShellState {
    supervisor: Arc<Supervisor>,
    control_url: String,
    _control: Option<ControlHandle>,
}

fn resolve_user_home() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
    }
}

fn sync_app_shortcuts(supervisor: &Supervisor, control_url: &str) {
    let Some(user_home) = resolve_user_home() else {
        return;
    };
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let platform = Platform::current();
    let _ = install_shortcuts(
        platform,
        &user_home,
        &AppShortcutSpec::baseplate(&exe, control_url),
    );
    if let Ok(apps) = supervisor.home().list() {
        for app in apps {
            let display = app.name.to_uppercase();
            let _ = install_shortcuts(
                platform,
                &user_home,
                &AppShortcutSpec::app(&app.name, &display, &exe, control_url),
            );
        }
    }
}

fn stage_bundle_file(supervisor: &Supervisor, path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let source = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle.nlab".to_string());
    supervisor
        .stage_pending_bundle(bytes, source)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn navigate_main(app: &AppHandle, target_url: &str) {
    if let Some(window) = app.get_webview_window("main") {
        if let Ok(parsed) = Url::parse(target_url) {
            let _ = window.navigate(parsed);
        }
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn build_tray_menu(app: &AppHandle, supervisor: &Supervisor) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::new(app)?;
    if let Ok(apps) = supervisor.status() {
        for st in apps {
            let label = format!("{} - {}", st.entry.name.to_uppercase(), st.state.word());
            let item = MenuItem::with_id(
                app,
                format!("app:{}", st.entry.name),
                label,
                true,
                None::<&str>,
            )?;
            menu.append(&item)?;
        }
        menu.append(&PredefinedMenuItem::separator(app)?)?;
    }
    menu.append(&MenuItem::with_id(
        app,
        "open-baseplate",
        "NLA Baseplate",
        true,
        None::<&str>,
    )?)?;
    menu.append(&MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?)?;
    Ok(menu)
}

/// Launch the NLA Baseplate Tauri 2 shell.
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    let initial_bundle = parse_open_bundle_arg(&args);
    let initial_url = parse_open_url_arg(&args);

    let home = Home::from_env().expect("opening NLA Baseplate home");
    let supervisor = Supervisor::new(home);
    let _ = supervisor.start_all();

    let (control_handle, control_url) = match serve_control(supervisor.clone(), DEFAULT_ADDR) {
        Ok(handle) => {
            let url = format!("http://{}", handle.addr());
            (Some(handle), url)
        }
        Err(_) => (None, format!("http://{DEFAULT_ADDR}")),
    };

    sync_app_shortcuts(&supervisor, &control_url);

    let start_url = if let Some(bundle_path) = initial_bundle {
        if control_handle.is_some() {
            if stage_bundle_file(&supervisor, &bundle_path).is_ok() {
                allow_screen_url(&control_url)
            } else {
                control_url.clone()
            }
        } else if let Ok(allow_url) =
            stage_pending_bundle_over_loopback(supervisor.home().root(), DEFAULT_ADDR, &bundle_path)
        {
            allow_url
        } else {
            control_url.clone()
        }
    } else if let Some(url) = initial_url {
        url
    } else {
        control_url.clone()
    };

    let state = ShellState {
        supervisor: supervisor.clone(),
        control_url: control_url.clone(),
        _control: control_handle,
    };

    let app = tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            let handle = app.handle().clone();
            let tray_menu = build_tray_menu(&handle, &supervisor)?;
            let nav_base = control_url.clone();
            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .on_menu_event(move |app, event| {
                    let id = event.id().as_ref();
                    if id == "quit" {
                        app.exit(0);
                    } else if id == "open-baseplate" {
                        navigate_main(app, &nav_base);
                    } else if let Some(name) = id.strip_prefix("app:") {
                        let url = format!("{}/#/app/{name}", nav_base.trim_end_matches('/'));
                        navigate_main(app, &url);
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _tray = tray_builder.build(app)?;
            navigate_main(&handle, &start_url);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("building NLA Baseplate shell");

    app.run(|app_handle, event| {
        #[cfg(target_os = "macos")]
        if let RunEvent::Opened { urls } = event {
            let state = app_handle.state::<ShellState>();
            for url in urls {
                if let Ok(path) = url.to_file_path() {
                    if stage_bundle_file(&state.supervisor, &path).is_ok() {
                        let allow = allow_screen_url(&state.control_url);
                        navigate_main(app_handle, &allow);
                    }
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (app_handle, event);
    });
}
