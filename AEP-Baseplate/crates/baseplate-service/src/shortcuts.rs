//! Desktop and Start Menu / Applications shortcuts for NLA Baseplate and every installed app.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::assoc::NLAB_MIME_TYPE;
use crate::service::{ps_escape, xml_escape, Platform};
use crate::{validate_id, ServiceError};

/// Specification for one Desktop + Start Menu / Applications shortcut pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppShortcutSpec {
    /// Short lowercase identifier such as `baseplate` or `aep`.
    pub id: String,
    /// Human-visible shortcut label such as `NLA Baseplate` or `AEP`.
    pub display_name: String,
    /// Loopback URL or route opened when the shortcut launches.
    pub target_url: String,
    /// Native shell or CLI binary invoked by the shortcut.
    pub shell_bin: PathBuf,
    /// Optional icon path for the shortcut.
    pub icon_path: Option<PathBuf>,
    /// True for the main Baseplate launcher that also handles `.nlab` double-clicks.
    pub handle_nlab: bool,
}

impl AppShortcutSpec {
    pub fn baseplate(shell_bin: impl Into<PathBuf>, control_url: impl Into<String>) -> Self {
        Self {
            id: "baseplate".into(),
            display_name: "NLA Baseplate".into(),
            target_url: control_url.into(),
            shell_bin: shell_bin.into(),
            icon_path: None,
            handle_nlab: true,
        }
    }

    pub fn app(
        id: impl Into<String>,
        display_name: impl Into<String>,
        shell_bin: impl Into<PathBuf>,
        control_url: &str,
    ) -> Self {
        let id = id.into();
        let base = control_url.trim_end_matches('/');
        Self {
            target_url: format!("{base}/#/app/{id}"),
            id,
            display_name: display_name.into(),
            shell_bin: shell_bin.into(),
            icon_path: None,
            handle_nlab: false,
        }
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        validate_id(&self.id)?;
        if self.display_name.trim().is_empty()
            || self.display_name.contains('/')
            || self.display_name.contains('\\')
        {
            return Err(ServiceError::InvalidConfig(format!(
                "invalid display_name {:?}",
                self.display_name
            )));
        }
        if self.target_url.trim().is_empty() {
            return Err(ServiceError::InvalidConfig(
                "target_url must not be empty".into(),
            ));
        }
        if self.shell_bin.as_os_str().is_empty() {
            return Err(ServiceError::InvalidConfig(
                "shell_bin must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Paths created for one Desktop + Start Menu / Applications shortcut pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutPaths {
    pub desktop_path: PathBuf,
    pub menu_path: PathBuf,
}

/// Resolve the target Desktop and Start Menu / Applications paths for a shortcut.
pub fn shortcut_paths(
    platform: Platform,
    user_home: &Path,
    id: &str,
    display_name: &str,
) -> Result<ShortcutPaths, ServiceError> {
    validate_id(id)?;
    let safe_name = sanitize_filename(display_name)?;
    let paths = match platform {
        Platform::Linux => {
            let file = format!("aep-baseplate-{id}.desktop");
            ShortcutPaths {
                desktop_path: user_home.join("Desktop").join(&file),
                menu_path: user_home
                    .join(".local")
                    .join("share")
                    .join("applications")
                    .join(&file),
            }
        }
        Platform::Windows => ShortcutPaths {
            desktop_path: user_home.join("Desktop").join(format!("{safe_name}.url")),
            menu_path: user_home
                .join("AppData")
                .join("Roaming")
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("NLA Baseplate")
                .join(format!("{safe_name}.url")),
        },
        Platform::MacOs => ShortcutPaths {
            desktop_path: user_home
                .join("Desktop")
                .join(format!("{safe_name}.command")),
            menu_path: user_home
                .join("Applications")
                .join("NLA Baseplate")
                .join(format!("{safe_name}.app")),
        },
    };
    Ok(paths)
}

/// Render a Linux freedesktop `.desktop` entry.
pub fn render_linux_desktop(spec: &AppShortcutSpec) -> Result<String, ServiceError> {
    spec.validate()?;
    let bin = spec.shell_bin.display();
    let exec = if spec.handle_nlab {
        format!("\"{bin}\" --open-bundle %f")
    } else {
        format!("\"{bin}\" --open-url \"{}\"", spec.target_url)
    };
    let icon = spec
        .icon_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "aep-baseplate".into());
    let mime = if spec.handle_nlab {
        format!("MimeType={NLAB_MIME_TYPE};\n")
    } else {
        String::new()
    };
    Ok(format!(
        "[Desktop Entry]\n\
Type=Application\n\
Version=1.0\n\
Name={name}\n\
Exec={exec}\n\
Icon={icon}\n\
Terminal=false\n\
Categories=Utility;Development;\n\
{mime}",
        name = spec.display_name,
    ))
}

/// Render a Windows `.url` launcher pointing at the local Baseplate route.
pub fn render_windows_url_shortcut(spec: &AppShortcutSpec) -> Result<String, ServiceError> {
    spec.validate()?;
    let mut out = format!("[InternetShortcut]\r\nURL={}\r\n", spec.target_url);
    if let Some(icon) = &spec.icon_path {
        out.push_str(&format!("IconFile={}\r\nIconIndex=0\r\n", icon.display()));
    }
    Ok(out)
}

/// Render a Windows PowerShell snippet creating native `.lnk` Desktop and Start Menu shortcuts.
pub fn render_windows_lnk_ps1(spec: &AppShortcutSpec) -> Result<String, ServiceError> {
    spec.validate()?;
    let bin = ps_escape(&spec.shell_bin.display().to_string());
    let name = ps_escape(&spec.display_name);
    let args = if spec.handle_nlab {
        String::new()
    } else {
        ps_escape(&format!("--open-url \"{}\"", spec.target_url))
    };
    Ok(format!(
        "$Wsh = New-Object -ComObject WScript.Shell\n\
$Desktop = [Environment]::GetFolderPath('Desktop')\n\
$StartMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'NLA Baseplate'\n\
New-Item -ItemType Directory -Path $StartMenu -Force | Out-Null\n\
foreach ($Dir in @($Desktop, $StartMenu)) {{\n\
  $Link = $Wsh.CreateShortcut((Join-Path $Dir '{name}.lnk'))\n\
  $Link.TargetPath = '{bin}'\n\
  $Link.Arguments = '{args}'\n\
  $Link.Save()\n\
}}\n"
    ))
}

/// Render a macOS launcher `Info.plist` for an app bundle shortcut.
pub fn render_macos_app_plist(spec: &AppShortcutSpec) -> Result<String, ServiceError> {
    spec.validate()?;
    let name = xml_escape(&spec.display_name);
    let bundle_id = xml_escape(&format!("agency.newlisbon.baseplate.app.{}", spec.id));
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>CFBundleName</key>\n\
  <string>{name}</string>\n\
  <key>CFBundleDisplayName</key>\n\
  <string>{name}</string>\n\
  <key>CFBundleIdentifier</key>\n\
  <string>{bundle_id}</string>\n\
  <key>CFBundleExecutable</key>\n\
  <string>launcher</string>\n\
  <key>CFBundlePackageType</key>\n\
  <string>APPL</string>\n\
  <key>CFBundleVersion</key>\n\
  <string>1</string>\n\
</dict>\n\
</plist>\n"
    ))
}

/// Render a macOS executable launcher script opening the app route via the shell binary.
pub fn render_macos_launcher_script(spec: &AppShortcutSpec) -> Result<String, ServiceError> {
    spec.validate()?;
    let bin = spec.shell_bin.display();
    Ok(format!(
        "#!/usr/bin/env bash\n\
set -euo pipefail\n\
if [ -x \"{bin}\" ]; then\n\
  exec \"{bin}\" --open-url \"{url}\"\n\
fi\n\
exec open \"{url}\"\n",
        url = spec.target_url,
    ))
}

/// Create both Desktop and Start Menu / Applications shortcuts for `spec`.
pub fn install_shortcuts(
    platform: Platform,
    user_home: &Path,
    spec: &AppShortcutSpec,
) -> Result<ShortcutPaths, ServiceError> {
    spec.validate()?;
    let paths = shortcut_paths(platform, user_home, &spec.id, &spec.display_name)?;
    match platform {
        Platform::Linux => {
            let content = render_linux_desktop(spec)?;
            write_file_and_chmod(&paths.desktop_path, content.as_bytes(), true)?;
            write_file_and_chmod(&paths.menu_path, content.as_bytes(), true)?;
        }
        Platform::Windows => {
            let content = render_windows_url_shortcut(spec)?;
            write_file_and_chmod(&paths.desktop_path, content.as_bytes(), false)?;
            write_file_and_chmod(&paths.menu_path, content.as_bytes(), false)?;
            let ps1 = render_windows_lnk_ps1(spec)?;
            let ps1_path = paths
                .menu_path
                .parent()
                .unwrap_or(user_home)
                .join(format!("create-{}-shortcut.ps1", spec.id));
            write_file_and_chmod(&ps1_path, ps1.as_bytes(), false)?;
        }
        Platform::MacOs => {
            let script = render_macos_launcher_script(spec)?;
            write_file_and_chmod(&paths.desktop_path, script.as_bytes(), true)?;
            let contents = paths.menu_path.join("Contents");
            let macos = contents.join("MacOS");
            fs::create_dir_all(&macos)?;
            let plist = render_macos_app_plist(spec)?;
            fs::write(contents.join("Info.plist"), plist)?;
            write_file_and_chmod(&macos.join("launcher"), script.as_bytes(), true)?;
        }
    }
    Ok(paths)
}

/// Remove Desktop and Start Menu / Applications shortcuts for an app.
pub fn remove_shortcuts(
    platform: Platform,
    user_home: &Path,
    id: &str,
    display_name: &str,
) -> Result<(), ServiceError> {
    let paths = shortcut_paths(platform, user_home, id, display_name)?;
    if paths.desktop_path.exists() {
        fs::remove_file(&paths.desktop_path)?;
    }
    if paths.menu_path.is_dir() {
        fs::remove_dir_all(&paths.menu_path)?;
    } else if paths.menu_path.exists() {
        fs::remove_file(&paths.menu_path)?;
    }
    if platform == Platform::Windows {
        let ps1_path = paths
            .menu_path
            .parent()
            .unwrap_or(user_home)
            .join(format!("create-{id}-shortcut.ps1"));
        if ps1_path.exists() {
            fs::remove_file(&ps1_path)?;
        }
    }
    Ok(())
}

/// List all Baseplate shortcut entries currently installed inside `user_home`.
pub fn list_shortcuts(platform: Platform, user_home: &Path) -> Result<Vec<PathBuf>, ServiceError> {
    let mut found = Vec::new();
    let dirs = match platform {
        Platform::Linux => vec![
            user_home.join("Desktop"),
            user_home.join(".local").join("share").join("applications"),
        ],
        Platform::Windows => vec![
            user_home.join("Desktop"),
            user_home
                .join("AppData")
                .join("Roaming")
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("NLA Baseplate"),
        ],
        Platform::MacOs => vec![
            user_home.join("Desktop"),
            user_home.join("Applications").join("NLA Baseplate"),
        ],
    };
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let keep = match platform {
                Platform::Linux => name.starts_with("aep-baseplate-") && name.ends_with(".desktop"),
                Platform::Windows => name.ends_with(".url") || name.ends_with(".lnk"),
                Platform::MacOs => name.ends_with(".app") || name.ends_with(".command"),
            };
            if keep {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

fn sanitize_filename(name: &str) -> Result<String, ServiceError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(ServiceError::InvalidConfig(format!(
            "invalid shortcut display name {name:?}"
        )));
    }
    Ok(trimmed.to_string())
}

fn write_file_and_chmod(path: &Path, bytes: &[u8], executable: bool) -> Result<(), ServiceError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}
