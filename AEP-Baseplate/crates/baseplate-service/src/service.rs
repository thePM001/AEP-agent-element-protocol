//! Background service descriptors for systemd (Linux), launchd (macOS) and Windows.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ServiceError;

pub const DEFAULT_LABEL: &str = "agency.newlisbon.baseplate";
pub const DEFAULT_DISPLAY_NAME: &str = "NLA Baseplate";
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8400";
pub const WINDOWS_UNINSTALL_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NlaBaseplate";

/// Supported desktop and server platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    MacOs,
    Windows,
}

impl Platform {
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Platform::Windows
        }
        #[cfg(target_os = "macos")]
        {
            Platform::MacOs
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Platform::Linux
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Linux => "linux",
            Platform::MacOs => "macos",
            Platform::Windows => "windows",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, ServiceError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Platform::Linux),
            "macos" | "darwin" | "mac" => Ok(Platform::MacOs),
            "windows" | "win" | "win32" => Ok(Platform::Windows),
            other => Err(ServiceError::InvalidConfig(format!(
                "unknown platform {other:?}: expected linux, macos or windows"
            ))),
        }
    }
}

/// Configuration rendered into the platform background service definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub binary_path: PathBuf,
    pub home_dir: PathBuf,
    pub listen_addr: String,
    pub label: String,
    pub display_name: String,
    pub version: String,
}

impl ServiceConfig {
    pub fn new(binary_path: impl Into<PathBuf>, home_dir: impl Into<PathBuf>) -> Self {
        Self {
            binary_path: binary_path.into(),
            home_dir: home_dir.into(),
            listen_addr: DEFAULT_LISTEN_ADDR.to_string(),
            label: DEFAULT_LABEL.to_string(),
            display_name: DEFAULT_DISPLAY_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.binary_path.as_os_str().is_empty() {
            return Err(ServiceError::InvalidConfig(
                "binary_path must not be empty".into(),
            ));
        }
        if self.home_dir.as_os_str().is_empty() {
            return Err(ServiceError::InvalidConfig(
                "home_dir must not be empty".into(),
            ));
        }
        if self.listen_addr.trim().is_empty() {
            return Err(ServiceError::InvalidConfig(
                "listen_addr must not be empty".into(),
            ));
        }
        if self.label.trim().is_empty() {
            return Err(ServiceError::InvalidConfig(
                "label must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Live status of the background service descriptor on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub platform: Platform,
    pub installed: bool,
    pub descriptor_path: PathBuf,
}

/// Return the canonical service descriptor file path inside `user_home`.
pub fn service_descriptor_path(platform: Platform, user_home: &Path) -> PathBuf {
    match platform {
        Platform::Linux => user_home
            .join(".config")
            .join("systemd")
            .join("user")
            .join("aep-baseplate.service"),
        Platform::MacOs => user_home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{DEFAULT_LABEL}.plist")),
        Platform::Windows => user_home
            .join("AppData")
            .join("Local")
            .join("NLA Baseplate")
            .join("service")
            .join("register-baseplate-service.ps1"),
    }
}

/// Render the Linux systemd user service unit.
pub fn render_systemd_unit(cfg: &ServiceConfig) -> Result<String, ServiceError> {
    cfg.validate()?;
    let bin = cfg.binary_path.display();
    let home = cfg.home_dir.display();
    Ok(format!(
        "[Unit]\n\
Description={display}\n\
After=network.target\n\
\n\
[Service]\n\
Type=simple\n\
Environment=BASEPLATE_HOME={home}\n\
ExecStart=\"{bin}\" serve --addr {addr}\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        display = cfg.display_name,
        home = home,
        bin = bin,
        addr = cfg.listen_addr,
    ))
}

/// Render the macOS launchd LaunchAgent XML plist.
pub fn render_launchd_plist(cfg: &ServiceConfig) -> Result<String, ServiceError> {
    cfg.validate()?;
    let bin = xml_escape(&cfg.binary_path.display().to_string());
    let home = xml_escape(&cfg.home_dir.display().to_string());
    let log_dir = cfg.home_dir.join("logs");
    let stdout = xml_escape(
        &log_dir
            .join("baseplate-service.out.log")
            .display()
            .to_string(),
    );
    let stderr = xml_escape(
        &log_dir
            .join("baseplate-service.err.log")
            .display()
            .to_string(),
    );
    let label = xml_escape(&cfg.label);
    let addr = xml_escape(&cfg.listen_addr);
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{label}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{bin}</string>\n\
    <string>serve</string>\n\
    <string>--addr</string>\n\
    <string>{addr}</string>\n\
  </array>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>BASEPLATE_HOME</key>\n\
    <string>{home}</string>\n\
  </dict>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>StandardOutPath</key>\n\
  <string>{stdout}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{stderr}</string>\n\
</dict>\n\
</plist>\n"
    ))
}

/// Render the Windows background service and Apps list uninstall registration PowerShell script.
pub fn render_windows_service_ps1(cfg: &ServiceConfig) -> Result<String, ServiceError> {
    cfg.validate()?;
    let bin = ps_escape(&cfg.binary_path.display().to_string());
    let home = ps_escape(&cfg.home_dir.display().to_string());
    let addr = ps_escape(&cfg.listen_addr);
    let display = ps_escape(&cfg.display_name);
    let version = ps_escape(&cfg.version);
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n\
$Bin = '{bin}'\n\
$InstallDir = Split-Path -Parent $Bin\n\
$ShellBin = Join-Path $InstallDir 'baseplate-shell.exe'\n\
$DisplayIcon = if (Test-Path $ShellBin) {{ $ShellBin }} else {{ $Bin }}\n\
$UninstallExe = Join-Path $InstallDir 'uninstall.exe'\n\
$UninstallCmd = '\"' + $UninstallExe + '\"'\n\
$HomeDir = '{home}'\n\
$Addr = '{addr}'\n\
$Action = New-ScheduledTaskAction -Execute $Bin -Argument \"serve --addr $Addr\" -WorkingDirectory $InstallDir\n\
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME\n\
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3\n\
Register-ScheduledTask -TaskName 'NlaBaseplateService' -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null\n\
$UninstallKey = 'HKCU:\\{WINDOWS_UNINSTALL_KEY}'\n\
New-Item -Path $UninstallKey -Force | Out-Null\n\
Set-ItemProperty -Path $UninstallKey -Name 'DisplayName' -Value '{display}'\n\
Set-ItemProperty -Path $UninstallKey -Name 'DisplayVersion' -Value '{version}'\n\
Set-ItemProperty -Path $UninstallKey -Name 'Publisher' -Value 'New Lisbon Agency'\n\
Set-ItemProperty -Path $UninstallKey -Name 'InstallLocation' -Value $InstallDir\n\
Set-ItemProperty -Path $UninstallKey -Name 'UninstallString' -Value $UninstallCmd\n\
Set-ItemProperty -Path $UninstallKey -Name 'DisplayIcon' -Value $DisplayIcon\n\
Set-ItemProperty -Path $UninstallKey -Name 'BaseplateHome' -Value $HomeDir\n"
    ))
}

/// Render the service descriptor for any supported platform.
pub fn render_service_descriptor(
    platform: Platform,
    cfg: &ServiceConfig,
) -> Result<String, ServiceError> {
    match platform {
        Platform::Linux => render_systemd_unit(cfg),
        Platform::MacOs => render_launchd_plist(cfg),
        Platform::Windows => render_windows_service_ps1(cfg),
    }
}

/// Install the platform background service descriptor into `user_home`.
pub fn install_service_files(
    platform: Platform,
    user_home: &Path,
    cfg: &ServiceConfig,
) -> Result<PathBuf, ServiceError> {
    let content = render_service_descriptor(platform, cfg)?;
    let path = service_descriptor_path(platform, user_home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, content)?;
    Ok(path)
}

/// Remove the platform background service descriptor from `user_home`.
pub fn uninstall_service_files(platform: Platform, user_home: &Path) -> Result<bool, ServiceError> {
    let path = service_descriptor_path(platform, user_home);
    if path.exists() {
        fs::remove_file(&path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Inspect whether the platform background service descriptor is installed.
pub fn service_status(platform: Platform, user_home: &Path) -> ServiceStatus {
    let descriptor_path = service_descriptor_path(platform, user_home);
    ServiceStatus {
        platform,
        installed: descriptor_path.is_file(),
        descriptor_path,
    }
}

pub(crate) fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(crate) fn ps_escape(input: &str) -> String {
    input.replace('\'', "''")
}
