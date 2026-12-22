#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY,
        OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    use super::FilePickerKind;

    const MAX_PATH_UTF16: usize = 32_768;

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn os_str_to_wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn open_file_picker(
        kind: FilePickerKind,
        initial_path: Option<&Path>,
        owner_hwnd: Option<isize>,
    ) -> Result<Option<PathBuf>, String> {
        let initial_owned = initial_path.map(PathBuf::from);
        let handle =
            std::thread::spawn(move || open_file_picker_blocking(kind, initial_owned, owner_hwnd));
        match handle.join() {
            Ok(res) => res,
            Err(_) => Err("file dialog thread panicked unexpectedly".to_string()),
        }
    }

    fn open_file_picker_blocking(
        kind: FilePickerKind,
        initial_path: Option<PathBuf>,
        owner_hwnd: Option<isize>,
    ) -> Result<Option<PathBuf>, String> {
        if kind == FilePickerKind::Folder {
            return open_folder_picker_blocking(initial_path);
        }
        let (title, filter_raw) = match kind {
            FilePickerKind::Exe => (
                "Выберите исполняемый файл (.exe / .cmd / .bat)",
                "Исполняемые файлы (*.exe;*.cmd;*.bat)\0*.exe;*.cmd;*.bat\0Все файлы (*.*)\0*.*\0\0",
            ),
            FilePickerKind::Config => (
                "Выберите файл конфигурации (.json / .xml)",
                "Файлы настроек (*.json;*.xml)\0*.json;*.xml\0Все файлы (*.*)\0*.*\0\0",
            ),
            FilePickerKind::Any | FilePickerKind::Folder => {
                ("Выберите файл", "Все файлы (*.*)\0*.*\0\0")
            }
        };

        let mut file_buf = vec![0u16; MAX_PATH_UTF16];
        let filter_w: Vec<u16> = filter_raw.encode_utf16().collect();
        let title_w = to_wide_null(title);

        let initial_dir_w = initial_path
            .as_deref()
            .and_then(|p| {
                if p.is_dir() {
                    Some(p.to_path_buf())
                } else {
                    p.parent()
                        .filter(|parent| parent.is_dir())
                        .map(PathBuf::from)
                }
            })
            .map(|dir| os_str_to_wide_null(&dir));

        let (ok, dlg_err) = {
            // SAFETY: `OPENFILENAMEW` is zero-initialized POD with `lStructSize` set to exact struct
            // size; `file_buf`, `filter_w`, `title_w`, and `initial_dir_w` remain alive and valid
            // across the synchronous Win32 `GetOpenFileNameW` call.
            #[allow(unsafe_code)]
            unsafe {
                let mut ofn: OPENFILENAMEW = std::mem::zeroed();
                ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
                ofn.hwndOwner = owner_hwnd.map_or(null_mut(), |h| h as HWND);
                ofn.lpstrFilter = filter_w.as_ptr();
                ofn.nFilterIndex = 1;
                ofn.lpstrFile = file_buf.as_mut_ptr();
                ofn.nMaxFile = file_buf.len() as u32;
                ofn.lpstrTitle = title_w.as_ptr();
                ofn.lpstrInitialDir = initial_dir_w
                    .as_ref()
                    .map_or(std::ptr::null(), |v| v.as_ptr());
                ofn.Flags = OFN_EXPLORER
                    | OFN_FILEMUSTEXIST
                    | OFN_PATHMUSTEXIST
                    | OFN_NOCHANGEDIR
                    | OFN_HIDEREADONLY;

                let ok = GetOpenFileNameW(&raw mut ofn);
                let err = if ok == 0 { CommDlgExtendedError() } else { 0 };
                (ok, err)
            }
        };

        if ok == 0 {
            return if dlg_err == 0 {
                Ok(None)
            } else {
                Err(format!(
                    "Windows file dialog failed (CommDlgExtendedError 0x{dlg_err:04X})"
                ))
            };
        }

        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        if end == 0 {
            return Ok(None);
        }
        Ok(Some(PathBuf::from(String::from_utf16_lossy(
            &file_buf[..end],
        ))))
    }

    fn open_folder_picker_blocking(
        initial_path: Option<PathBuf>,
    ) -> Result<Option<PathBuf>, String> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .map(|r| r.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| {
                PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            });

        let initial_dir = initial_path
            .filter(|p| p.is_dir())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let script = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Выберите папку с аккаунтами Antigravity (.json, cloud_accounts.db или профили)'
$dlg.UseDescriptionForTitle = $true
$dlg.ShowNewFolderButton = $false
if (-not [string]::IsNullOrWhiteSpace($env:AGENT_AI_INITIAL_DIR) -and (Test-Path -LiteralPath $env:AGENT_AI_INITIAL_DIR)) {
    $dlg.SelectedPath = $env:AGENT_AI_INITIAL_DIR
}
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    Write-Output $dlg.SelectedPath
}
"#;
        let output = Command::new(&ps)
            .args(["-NoLogo", "-NoProfile", "-STA", "-Command", script])
            .env("AGENT_AI_INITIAL_DIR", &initial_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("failed launching folder picker: {e}"))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("folder picker failed: {}", err.trim()));
        }
        let picked = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if picked.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(picked)))
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::FilePickerKind;

    pub fn open_file_picker(
        kind: FilePickerKind,
        initial_path: Option<&Path>,
        _owner_hwnd: Option<isize>,
    ) -> Result<Option<PathBuf>, String> {
        let initial_dir = initial_path
            .and_then(|p| if p.is_dir() { Some(p) } else { p.parent() })
            .filter(|p| p.is_dir())
            .map(|p| p.to_string_lossy().into_owned());

        let mut zenity = Command::new("zenity");
        zenity.arg("--file-selection");
        match kind {
            FilePickerKind::Folder => {
                zenity.arg("--directory").arg("--title=Выберите папку");
            }
            FilePickerKind::Config => {
                zenity
                    .arg("--title=Выберите файл конфигурации")
                    .arg("--file-filter=Файлы настроек | *.json *.xml")
                    .arg("--file-filter=Все файлы | *");
            }
            FilePickerKind::Exe => {
                zenity.arg("--title=Выберите исполняемый файл");
            }
            FilePickerKind::Any => {
                zenity.arg("--title=Выберите файл");
            }
        }
        if let Some(ref dir) = initial_dir {
            zenity.arg(format!("--filename={dir}/"));
        }
        if let Ok(out) = zenity.output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok((!s.is_empty()).then(|| PathBuf::from(s)));
            }
            if out.status.code() == Some(1) {
                return Ok(None);
            }
        }

        let mut kdialog = Command::new("kdialog");
        let start = initial_dir.as_deref().unwrap_or(".");
        match kind {
            FilePickerKind::Folder => {
                kdialog.args(["--getexistingdirectory", start]);
            }
            FilePickerKind::Config => {
                kdialog.args(["--getopenfilename", start, "*.json *.xml|Файлы настроек"]);
            }
            FilePickerKind::Exe | FilePickerKind::Any => {
                kdialog.args(["--getopenfilename", start]);
            }
        }
        match kdialog.output() {
            Ok(out) if out.status.success() => {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                Ok((!s.is_empty()).then(|| PathBuf::from(s)))
            }
            Ok(out) if out.status.code() == Some(1) => Ok(None),
            Ok(_) => Ok(None),
            Err(err) => Err(format!(
                "не найден zenity или kdialog для выбора файла: {err}"
            )),
        }
    }
}

use std::path::{Path, PathBuf};

/// Filter preset for the native Windows Explorer open-file dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePickerKind {
    Exe,
    Config,
    Any,
    Folder,
}

impl FilePickerKind {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(str::trim)
            .unwrap_or("exe")
            .to_ascii_lowercase()
            .as_str()
        {
            "config" | "json" | "xml" => Self::Config,
            "any" | "all" => Self::Any,
            "folder" | "dir" | "directory" => Self::Folder,
            _ => Self::Exe,
        }
    }
}

/// Opens a Windows Explorer file dialog and returns `Ok(None)` if cancelled.
pub fn pick_file_dialog(
    kind: FilePickerKind,
    initial_path: Option<&Path>,
    owner_hwnd: Option<isize>,
) -> Result<Option<PathBuf>, String> {
    imp::open_file_picker(kind, initial_path, owner_hwnd)
}
