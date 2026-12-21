//! `.nlab` file association definitions and Allow-screen deep-link routing.

use std::fs;
use std::path::{Path, PathBuf};

use crate::service::Platform;
use crate::ServiceError;

pub const NLAB_EXTENSION: &str = "nlab";
pub const NLAB_MIME_TYPE: &str = "application/x-aep-baseplate-bundle";
pub const NLAB_PROG_ID: &str = "NlaBaseplate.Bundle";
pub const NLAB_UTI: &str = "agency.newlisbon.nlab";

/// Return the path where the `.nlab` file association descriptor is written.
pub fn association_descriptor_path(platform: Platform, user_home: &Path) -> PathBuf {
    match platform {
        Platform::Linux => user_home
            .join(".local")
            .join("share")
            .join("mime")
            .join("packages")
            .join("aep-baseplate-nlab.xml"),
        Platform::MacOs => user_home
            .join("Library")
            .join("Application Support")
            .join("NLA Baseplate")
            .join("nlab-document-types.plist"),
        Platform::Windows => user_home
            .join("AppData")
            .join("Local")
            .join("NLA Baseplate")
            .join("nlab-file-association.reg"),
    }
}

/// Render the Windows Registry `.reg` payload associating `.nlab` with NLA Baseplate.
pub fn render_windows_nlab_reg(shell_bin: &Path) -> Result<String, ServiceError> {
    if shell_bin.as_os_str().is_empty() {
        return Err(ServiceError::InvalidConfig(
            "shell_bin must not be empty".into(),
        ));
    }
    let escaped = shell_bin.display().to_string().replace('\\', "\\\\");
    Ok(format!(
        "Windows Registry Editor Version 5.00\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\.{ext}]\r\n\
@=\"{prog}\"\r\n\
\"Content Type\"=\"{mime}\"\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\{prog}]\r\n\
@=\"NLA Baseplate Signed App Bundle\"\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\{prog}\\DefaultIcon]\r\n\
@=\"\\\"{escaped}\\\",0\"\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\{prog}\\shell\\open\\command]\r\n\
@=\"\\\"{escaped}\\\" --open-bundle \\\"%1\\\"\"\r\n",
        ext = NLAB_EXTENSION,
        prog = NLAB_PROG_ID,
        mime = NLAB_MIME_TYPE,
    ))
}

/// Render the macOS `CFBundleDocumentTypes` and `UTExportedTypeDeclarations` fragment for `.nlab`.
pub fn render_macos_document_types_plist() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>CFBundleDocumentTypes</key>\n\
  <array>\n\
    <dict>\n\
      <key>CFBundleTypeName</key>\n\
      <string>NLA Baseplate Bundle</string>\n\
      <key>CFBundleTypeRole</key>\n\
      <string>Viewer</string>\n\
      <key>LSHandlerRank</key>\n\
      <string>Owner</string>\n\
      <key>LSItemContentTypes</key>\n\
      <array>\n\
        <string>{uti}</string>\n\
      </array>\n\
      <key>CFBundleTypeExtensions</key>\n\
      <array>\n\
        <string>{ext}</string>\n\
      </array>\n\
    </dict>\n\
  </array>\n\
  <key>UTExportedTypeDeclarations</key>\n\
  <array>\n\
    <dict>\n\
      <key>UTTypeIdentifier</key>\n\
      <string>{uti}</string>\n\
      <key>UTTypeDescription</key>\n\
      <string>NLA Baseplate Signed App Bundle</string>\n\
      <key>UTTypeConformsTo</key>\n\
      <array>\n\
        <string>public.data</string>\n\
      </array>\n\
      <key>UTTypeTagSpecification</key>\n\
      <dict>\n\
        <key>public.filename-extension</key>\n\
        <array>\n\
          <string>{ext}</string>\n\
        </array>\n\
        <key>public.mime-type</key>\n\
        <array>\n\
          <string>{mime}</string>\n\
        </array>\n\
      </dict>\n\
    </dict>\n\
  </array>\n\
</dict>\n\
</plist>\n",
        uti = NLAB_UTI,
        ext = NLAB_EXTENSION,
        mime = NLAB_MIME_TYPE,
    )
}

/// Render the Linux freedesktop shared-mime-info XML for `.nlab` files.
pub fn render_linux_mime_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n\
  <mime-type type=\"{mime}\">\n\
    <comment>NLA Baseplate Signed App Bundle</comment>\n\
    <glob pattern=\"*.{ext}\"/>\n\
  </mime-type>\n\
</mime-info>\n",
        mime = NLAB_MIME_TYPE,
        ext = NLAB_EXTENSION,
    )
}

/// Write the `.nlab` file association descriptor into `user_home`.
pub fn install_nlab_association(
    platform: Platform,
    user_home: &Path,
    shell_bin: &Path,
) -> Result<PathBuf, ServiceError> {
    let content = match platform {
        Platform::Linux => render_linux_mime_xml(),
        Platform::MacOs => render_macos_document_types_plist(),
        Platform::Windows => render_windows_nlab_reg(shell_bin)?,
    };
    let path = association_descriptor_path(platform, user_home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, content)?;
    Ok(path)
}

/// Parse an `.nlab` bundle path from CLI or OS double-click arguments.
/// Accepts `--open-bundle <path>`, `--open-bundle=<path>` or a bare `<file.nlab>` argument.
pub fn parse_open_bundle_arg(args: &[String]) -> Option<PathBuf> {
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--open-bundle" {
            return iter.next().map(PathBuf::from);
        }
        if let Some(rest) = arg.strip_prefix("--open-bundle=") {
            if !rest.is_empty() {
                return Some(PathBuf::from(rest));
            }
        }
        if !arg.starts_with('-') && has_nlab_extension(Path::new(arg)) {
            return Some(PathBuf::from(arg));
        }
    }
    None
}

/// Parse an explicit `--open-url <url>` argument passed by a per-app shortcut.
pub fn parse_open_url_arg(args: &[String]) -> Option<String> {
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--open-url" {
            return iter.next().cloned();
        }
        if let Some(rest) = arg.strip_prefix("--open-url=") {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

/// True when `path` carries the `.nlab` extension (case-insensitive).
pub fn has_nlab_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case(NLAB_EXTENSION))
        .unwrap_or(false)
}

/// Build the Baseplate UI Allow screen URL after staging a pending `.nlab` bundle.
pub fn allow_screen_url(control_base_url: &str) -> String {
    format!("{}/#/allow", control_base_url.trim_end_matches('/'))
}
