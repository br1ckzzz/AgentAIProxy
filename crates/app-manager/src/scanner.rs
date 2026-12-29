use std::collections::HashSet;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::ptr::null_mut;

use serde::Deserialize;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
#[cfg(windows)]
use windows_sys::Win32::Storage::Packaging::Appx::{
    GetPackagePathByFullName, GetPackagesByPackageFamily,
};

use crate::{AppEntry, AppFamily};

const CODEX_MSIX_PACKAGE_FAMILY: &str = "OpenAI.Codex_2p2nqsd0c76g0";
#[cfg(windows)]
const APPMODEL_ERROR_NO_PACKAGE: u32 = 15700;

/// Environment roots used for discovering installed desktop and CLI applications.
#[derive(Debug, Clone, Default)]
pub struct ScanRoots {
    pub appdata: Option<PathBuf>,
    pub local_appdata: Option<PathBuf>,
    pub program_files: Option<PathBuf>,
    pub program_files_x86: Option<PathBuf>,
    pub user_profile: Option<PathBuf>,
    pub path_dirs: Vec<PathBuf>,
    pub backup_dir: Option<PathBuf>,
}

impl ScanRoots {
    /// Captures standard platform search roots from the current process environment.
    #[cfg(windows)]
    pub fn from_env() -> Self {
        let appdata = env_dir("APPDATA");
        let local_appdata = env_dir("LOCALAPPDATA");
        let program_files = env_dir("ProgramFiles").or_else(|| env_dir("PROGRAMFILES"));
        let program_files_x86 = env_dir("ProgramFiles(x86)");
        let user_profile = env_dir("USERPROFILE");
        let path_dirs = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        let backup_dir = appdata
            .as_ref()
            .map(|d| d.join("AgentAIProxy").join("app-backups"));

        Self {
            appdata,
            local_appdata,
            program_files,
            program_files_x86,
            user_profile,
            path_dirs,
            backup_dir,
        }
    }

    #[cfg(not(windows))]
    pub fn from_env() -> Self {
        let user_profile = env_dir("HOME");
        let appdata =
            env_dir("XDG_CONFIG_HOME").or_else(|| user_profile.as_ref().map(|h| h.join(".config")));
        let local_appdata = env_dir("XDG_DATA_HOME").or_else(|| {
            user_profile
                .as_ref()
                .map(|h| h.join(".local").join("share"))
        });
        let mut path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        for extra in [
            "/usr/bin",
            "/usr/local/bin",
            "/snap/bin",
            "/var/lib/flatpak/exports/bin",
        ] {
            let p = PathBuf::from(extra);
            if !path_dirs.contains(&p) {
                path_dirs.push(p);
            }
        }
        if let Some(ref home) = user_profile {
            for rel in [
                home.join(".local").join("bin"),
                home.join(".local")
                    .join("share")
                    .join("flatpak")
                    .join("exports")
                    .join("bin"),
                home.join(".local").join("share").join("pnpm"),
                home.join(".npm-global").join("bin"),
                home.join(".cargo").join("bin"),
            ] {
                if !path_dirs.contains(&rel) {
                    path_dirs.push(rel);
                }
            }
            // Add newest nvm / fnm Node bin directories so CLI tools installed under Node managers
            // are discovered even when launched from a GUI desktop entry without shell rc PATH.
            for nvm_root in [
                home.join(".nvm").join("versions").join("node"),
                home.join(".local")
                    .join("share")
                    .join("fnm")
                    .join("node-versions"),
            ] {
                if let Ok(entries) = std::fs::read_dir(&nvm_root) {
                    let mut versions: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect();
                    versions.sort();
                    versions.reverse();
                    for ver_dir in versions.into_iter().take(2) {
                        for candidate in [
                            ver_dir.join("bin"),
                            ver_dir.join("installation").join("bin"),
                        ] {
                            if candidate.is_dir() && !path_dirs.contains(&candidate) {
                                path_dirs.push(candidate);
                            }
                        }
                    }
                }
            }
        }
        let backup_dir = appdata
            .as_ref()
            .map(|d| d.join("AgentAIProxy").join("app-backups"));

        Self {
            appdata,
            local_appdata,
            program_files: Some(PathBuf::from("/opt")),
            program_files_x86: None,
            user_profile,
            path_dirs,
            backup_dir,
        }
    }
}

/// Returns `true` if `id` matches one of the built-in application IDs without touching disk.
pub fn is_builtin_app_id(id: &str) -> bool {
    const BUILTIN_IDS: &[&str] = &[
        "google-antigravity",
        "antigravity",
        "antigravity-ide",
        "cursor",
        "vscode",
        "windsurf",
        "claude-desktop",
        "codex-desktop",
        "codex-cli",
        "claude-code",
        "gemini-cli",
        "aider",
        "opencode",
        "jetbrains-idea",
        "jetbrains-pycharm",
        "jetbrains-webstorm",
        "jetbrains-goland",
        "jetbrains-rustrover",
        "jetbrains-rider",
        "jetbrains-clion",
        "jetbrains-phpstorm",
        "jetbrains-datagrip",
        "jetbrains-rubymine",
    ];
    BUILTIN_IDS
        .iter()
        .any(|builtin| builtin.eq_ignore_ascii_case(id.trim()))
}

/// Scans for official AI desktop apps, MSIX packages, CLI tools, JetBrains IDEs,
/// and merges user-defined `custom_apps`.
pub fn scan_installed_apps(custom_apps: &[AppEntry]) -> Vec<AppEntry> {
    let roots = ScanRoots::from_env();
    scan_installed_apps_in(&roots, custom_apps, true)
}

/// Persisted user path override for any discovered or custom application.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppPathOverride {
    pub id: String,
    pub exe_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    #[serde(default)]
    pub clear_exe: bool,
    #[serde(default)]
    pub clear_config: bool,
    #[serde(default)]
    pub chromium_flag_only: Option<bool>,
}

/// Loads user-defined applications from `custom-apps.json`, returning empty on missing/corrupt data.
pub fn load_custom_apps_file(path: &Path) -> Vec<AppEntry> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<AppEntry>>(&raw).unwrap_or_default()
}

/// Loads persisted path overrides from `app-overrides.json`, returning empty on missing/corrupt data.
pub fn load_app_overrides_file(path: &Path) -> Vec<AppPathOverride> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<AppPathOverride>>(&raw).unwrap_or_default()
}

/// Applies persisted user `AppPathOverride` entries onto scanned applications and
/// recomputes each entry's `installed` flag from disk presence.
pub fn apply_app_overrides(
    mut entries: Vec<AppEntry>,
    overrides: &[AppPathOverride],
) -> Vec<AppEntry> {
    for entry in &mut entries {
        if let Some(ov) = overrides
            .iter()
            .find(|o| o.id.eq_ignore_ascii_case(&entry.id))
        {
            if ov.clear_exe {
                entry.exe_path = None;
            } else if let Some(exe) = &ov.exe_path {
                entry.exe_path = Some(exe.clone());
            }
            if ov.clear_config {
                entry.config_path = None;
            } else if let Some(cfg) = &ov.config_path {
                entry.config_path = Some(cfg.clone());
            }
            entry.installed = entry.exe_path.as_ref().is_some_and(|p| p.is_file())
                || entry.config_path.as_ref().is_some_and(|p| p.is_file());
            if let Some(flag_only) = ov.chromium_flag_only {
                entry.chromium_flag_only = flag_only;
            }
        }
    }
    entries
}

/// Scans `roots` for supported applications, optionally querying Win32 MSIX package APIs.
#[doc(hidden)]
pub fn scan_installed_apps_in(
    roots: &ScanRoots,
    custom_apps: &[AppEntry],
    query_msix: bool,
) -> Vec<AppEntry> {
    let mut entries = Vec::new();
    let mut seen_ids = HashSet::new();

    // 1. Official Electron / Chromium AI editors & desktop clients
    push_unique(&mut entries, &mut seen_ids, scan_google_antigravity(roots));
    push_unique(&mut entries, &mut seen_ids, scan_antigravity_ide(roots));
    push_unique(&mut entries, &mut seen_ids, scan_cursor(roots));
    push_unique(&mut entries, &mut seen_ids, scan_vscode(roots));
    push_unique(&mut entries, &mut seen_ids, scan_windsurf(roots));
    push_unique(&mut entries, &mut seen_ids, scan_vscodium(roots));
    push_unique(
        &mut entries,
        &mut seen_ids,
        scan_codex_desktop(roots, query_msix),
    );
    push_unique(&mut entries, &mut seen_ids, scan_claude_desktop(roots));
    push_unique(&mut entries, &mut seen_ids, scan_gemini_desktop(roots));

    // 2. Official AI CLI tools
    push_unique(&mut entries, &mut seen_ids, scan_codex_cli(roots));
    push_unique(&mut entries, &mut seen_ids, scan_claude_code(roots));
    push_unique(&mut entries, &mut seen_ids, scan_gemini_cli(roots));
    push_unique(&mut entries, &mut seen_ids, scan_opencode(roots));

    // 3. JetBrains IDEs discovered via `product-info.json`
    for jb in scan_jetbrains_ides(roots) {
        push_unique(&mut entries, &mut seen_ids, jb);
    }

    // 4. User-added custom apps
    for custom in custom_apps {
        let mut item = custom.clone();
        item.custom = true;
        item.installed = item.exe_path.as_ref().is_some_and(|p| p.is_file());
        item.configured = crate::validate_app_id(&item.id)
            .ok()
            .is_some_and(|clean| is_configured_in_backups(roots, clean));
        push_unique(&mut entries, &mut seen_ids, item);
    }

    #[cfg(not(windows))]
    apply_linux_discovery_overrides(roots, &mut entries);

    entries
}

#[cfg(not(windows))]
type LinuxAppSpec = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    Option<&'static str>,
);

#[cfg(not(windows))]
fn apply_linux_discovery_overrides(roots: &ScanRoots, entries: &mut [AppEntry]) {
    // (app_id, binary/flatpak names, AppImage prefixes, relative config path under XDG_CONFIG_HOME)
    let linux_specs: &[LinuxAppSpec] = &[
        (
            "google-antigravity",
            &["antigravity", "Antigravity"],
            &["antigravity"],
            Some("Antigravity/User/settings.json"),
        ),
        (
            "antigravity-ide",
            &["antigravity-ide", "antigravity"],
            &["antigravity-ide", "antigravity"],
            Some("Antigravity IDE/User/settings.json"),
        ),
        (
            "cursor",
            &["cursor", "Cursor", "com.cursor.Cursor"],
            &["cursor"],
            Some("Cursor/User/settings.json"),
        ),
        (
            "vscode",
            &["code", "code-oss", "com.visualstudio.code"],
            &["vscode", "code"],
            Some("Code/User/settings.json"),
        ),
        (
            "windsurf",
            &["windsurf", "Windsurf"],
            &["windsurf"],
            Some("Windsurf/User/settings.json"),
        ),
        (
            "vscodium",
            &["codium", "vscodium", "com.vscodium.codium"],
            &["vscodium", "codium"],
            Some("VSCodium/User/settings.json"),
        ),
        (
            "codex-desktop",
            &["codex-desktop", "Codex"],
            &["codex"],
            None,
        ),
        (
            "claude-desktop",
            &["claude-desktop", "Claude"],
            &["claude"],
            None,
        ),
        (
            "gemini-desktop",
            &["gemini-desktop", "Gemini"],
            &["gemini"],
            None,
        ),
        ("codex-cli", &["codex"], &[], None),
        ("claude-code", &["claude"], &[], None),
        ("gemini-cli", &["gemini"], &[], None),
        ("opencode", &["opencode"], &[], None),
    ];

    for entry in entries.iter_mut() {
        if entry.custom {
            continue;
        }
        let Some((_, names, appimage_prefixes, config_rel)) =
            linux_specs.iter().find(|(id, _, _, _)| *id == entry.id)
        else {
            continue;
        };
        if !entry.installed
            && let Some(found) = find_linux_binary(roots, names, appimage_prefixes)
        {
            entry.exe_path = Some(found);
            entry.installed = true;
        }
        if let Some(rel) = config_rel
            && let Some(ref cfg_root) = roots.appdata
        {
            entry.config_path = Some(cfg_root.join(rel));
        }
    }
}

#[cfg(not(windows))]
fn find_linux_binary(
    roots: &ScanRoots,
    names: &[&str],
    appimage_prefixes: &[&str],
) -> Option<PathBuf> {
    let found = find_in_path(roots, names);
    if let Some(first) = found.into_iter().next() {
        return Some(first);
    }
    if let Some(ref opt) = roots.program_files {
        for name in names {
            for candidate in [
                opt.join(name).join(name),
                opt.join(name.to_ascii_lowercase()).join(name),
                opt.join(name.to_ascii_lowercase())
                    .join(name.to_ascii_lowercase()),
            ] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    if !appimage_prefixes.is_empty()
        && let Some(ref home) = roots.user_profile
    {
        for dir in [
            home.join("Applications"),
            home.join(".local").join("bin"),
            home.join(".local").join("share").join("AppImage"),
        ] {
            let Ok(read_dir) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut matches: Vec<PathBuf> = read_dir
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name().and_then(|n| n.to_str()).is_some_and(|fname| {
                            let lower = fname.to_ascii_lowercase();
                            lower.ends_with(".appimage")
                                && appimage_prefixes.iter().any(|pref| lower.starts_with(pref))
                        })
                })
                .collect();
            matches.sort();
            if let Some(latest) = matches.pop() {
                return Some(latest);
            }
        }
    }
    None
}

fn push_unique(entries: &mut Vec<AppEntry>, seen: &mut HashSet<String>, entry: AppEntry) {
    if seen.insert(entry.id.to_ascii_lowercase()) {
        entries.push(entry);
    }
}

fn is_configured_in_backups(roots: &ScanRoots, app_id: &str) -> bool {
    let Ok(clean) = crate::validate_app_id(app_id) else {
        return false;
    };
    roots
        .backup_dir
        .as_ref()
        .is_some_and(|dir| dir.join(clean).join("manifest.json").is_file())
}

fn pick_preferred_config(candidates: Vec<PathBuf>) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .or_else(|| candidates.into_iter().next())
}

fn scan_google_antigravity(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (
                RootKind::LocalAppData,
                r"Programs\antigravity\Antigravity.exe",
            ),
            (
                RootKind::LocalAppData,
                r"Programs\Google Antigravity\Antigravity.exe",
            ),
            (
                RootKind::LocalAppData,
                r"Google\Antigravity\Antigravity.exe",
            ),
            (RootKind::LocalAppData, r"antigravity\Antigravity.exe"),
            (RootKind::ProgramFiles, r"Antigravity\Antigravity.exe"),
            (
                RootKind::ProgramFiles,
                r"Google\Antigravity\Antigravity.exe",
            ),
            (
                RootKind::ProgramFiles,
                r"Google Antigravity\Antigravity.exe",
            ),
        ],
    ));
    let mut cfg_candidates = Vec::new();
    if let Some(appdata) = &roots.appdata {
        cfg_candidates.push(
            appdata
                .join("Antigravity")
                .join("User")
                .join("settings.json"),
        );
        cfg_candidates.push(
            appdata
                .join("Google")
                .join("Antigravity")
                .join("User")
                .join("settings.json"),
        );
    }
    let config_path = pick_preferred_config(cfg_candidates);
    let installed = exe_path.is_some() || config_path.as_ref().is_some_and(|p| p.is_file());
    let id = "google-antigravity".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Google Antigravity".to_string(),
        family: AppFamily::Antigravity,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_antigravity_ide(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (
                RootKind::LocalAppData,
                r"Programs\Antigravity IDE\Antigravity IDE.exe",
            ),
            (
                RootKind::LocalAppData,
                r"Programs\Antigravity IDE\Antigravity.exe",
            ),
            (
                RootKind::LocalAppData,
                r"Programs\antigravity-ide\Antigravity IDE.exe",
            ),
            (
                RootKind::ProgramFiles,
                r"Antigravity IDE\Antigravity IDE.exe",
            ),
            (RootKind::ProgramFiles, r"Antigravity IDE\Antigravity.exe"),
        ],
    ));
    let config_path = roots
        .appdata
        .as_ref()
        .map(|d| d.join("Antigravity IDE").join("User").join("settings.json"));
    let installed = exe_path.is_some() || config_path.as_ref().is_some_and(|p| p.is_file());
    let id = "antigravity-ide".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Antigravity IDE".to_string(),
        family: AppFamily::Antigravity,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_cursor(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (RootKind::LocalAppData, r"Programs\cursor\Cursor.exe"),
            (RootKind::LocalAppData, r"Programs\Cursor\Cursor.exe"),
            (RootKind::ProgramFiles, r"Cursor\Cursor.exe"),
        ],
    ));
    let config_path = roots
        .appdata
        .as_ref()
        .map(|d| d.join("Cursor").join("User").join("settings.json"));
    let installed = exe_path.is_some() || config_path.as_ref().is_some_and(|p| p.is_file());
    let id = "cursor".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Cursor".to_string(),
        family: AppFamily::Cursor,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_vscode(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (
                RootKind::LocalAppData,
                r"Programs\Microsoft VS Code\Code.exe",
            ),
            (RootKind::ProgramFiles, r"Microsoft VS Code\Code.exe"),
            (RootKind::ProgramFilesX86, r"Microsoft VS Code\Code.exe"),
        ],
    ));
    let config_path = roots
        .appdata
        .as_ref()
        .map(|d| d.join("Code").join("User").join("settings.json"));
    let installed = exe_path.is_some() || config_path.as_ref().is_some_and(|p| p.is_file());
    let id = "vscode".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "VS Code".to_string(),
        family: AppFamily::VsCode,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_windsurf(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (RootKind::LocalAppData, r"Programs\Windsurf\Windsurf.exe"),
            (RootKind::ProgramFiles, r"Windsurf\Windsurf.exe"),
        ],
    ));
    let config_path = roots
        .appdata
        .as_ref()
        .map(|d| d.join("Windsurf").join("User").join("settings.json"));
    let installed = exe_path.is_some() || config_path.as_ref().is_some_and(|p| p.is_file());
    let id = "windsurf".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Windsurf".to_string(),
        family: AppFamily::Windsurf,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_vscodium(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (RootKind::LocalAppData, r"Programs\VSCodium\VSCodium.exe"),
            (RootKind::ProgramFiles, r"VSCodium\VSCodium.exe"),
        ],
    ));
    let config_path = roots
        .appdata
        .as_ref()
        .map(|d| d.join("VSCodium").join("User").join("settings.json"));
    let installed = exe_path.is_some() || config_path.as_ref().is_some_and(|p| p.is_file());
    let id = "vscodium".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "VSCodium".to_string(),
        family: AppFamily::Vscodium,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_codex_desktop(roots: &ScanRoots, query_msix: bool) -> AppEntry {
    let mut exe_path: Option<PathBuf> = None;
    let mut installed = false;
    let mut is_msix = false;

    if query_msix {
        for family in [
            CODEX_MSIX_PACKAGE_FAMILY,
            "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0",
        ] {
            if let Some(pkg_root) = query_msix_package_path(family) {
                installed = true;
                is_msix = true;
                let manifest_path = pkg_root.join("AppxManifest.xml");
                if let Ok(xml) = std::fs::read_to_string(&manifest_path) {
                    let meta = parse_appx_manifest_metadata(&xml);
                    if let Some(alias) = meta.execution_alias
                        && let Some(local) = &roots.local_appdata
                    {
                        let alias_path = local.join("Microsoft").join("WindowsApps").join(&alias);
                        if alias_path.is_file() {
                            exe_path = Some(alias_path);
                        }
                    }
                    if exe_path.is_none()
                        && let Some(rel_exe) = meta.executable
                    {
                        let normalized_rel = rel_exe.trim_start_matches(['/', '\\']);
                        let candidate = pkg_root.join(normalized_rel);
                        if candidate.is_file() {
                            exe_path = Some(candidate);
                        }
                    }
                }
                if exe_path.is_some() {
                    break;
                }
            }
        }
    }

    if exe_path.is_none()
        && let Some(local) = &roots.local_appdata
    {
        let alias_candidates = [
            local
                .join("Microsoft")
                .join("WindowsApps")
                .join(CODEX_MSIX_PACKAGE_FAMILY)
                .join("Codex.exe"),
            local
                .join("Microsoft")
                .join("WindowsApps")
                .join("Codex.exe"),
            local
                .join("Microsoft")
                .join("WindowsApps")
                .join("ChatGPT.exe"),
        ];
        if let Some(found) = first_existing_file(&alias_candidates) {
            exe_path = Some(found);
            installed = true;
            is_msix = true;
        }
    }

    if exe_path.is_none() {
        let win32_found = first_existing_file(&candidate_paths(
            roots,
            &[
                (RootKind::LocalAppData, r"Programs\ChatGPT\ChatGPT.exe"),
                (
                    RootKind::LocalAppData,
                    r"Programs\ChatGPT Classic\ChatGPT Classic.exe",
                ),
                (RootKind::ProgramFiles, r"ChatGPT\ChatGPT.exe"),
                (
                    RootKind::ProgramFiles,
                    r"ChatGPT Classic\ChatGPT Classic.exe",
                ),
                (RootKind::LocalAppData, r"Programs\Codex\Codex.exe"),
            ],
        ));
        if let Some(found) = win32_found {
            exe_path = Some(found);
            installed = true;
            is_msix = false;
        }
    }

    let id = "codex-desktop".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Codex Desktop".to_string(),
        family: AppFamily::Codex,
        exe_path,
        config_path: None,
        is_cli: false,
        is_msix,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_claude_desktop(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (RootKind::LocalAppData, r"AnthropicClaude\claude.exe"),
            (
                RootKind::LocalAppData,
                r"Programs\claude-desktop\Claude.exe",
            ),
            (RootKind::LocalAppData, r"Programs\Claude\Claude.exe"),
            (RootKind::ProgramFiles, r"Claude\Claude.exe"),
        ],
    ));
    let config_path = roots
        .appdata
        .as_ref()
        .map(|d| d.join("Claude").join("claude_desktop_config.json"));
    let installed = exe_path.is_some();
    let id = "claude-desktop".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Claude Desktop".to_string(),
        family: AppFamily::Claude,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_gemini_desktop(roots: &ScanRoots) -> AppEntry {
    let exe_path = first_existing_file(&candidate_paths(
        roots,
        &[
            (RootKind::LocalAppData, r"Programs\Gemini\Gemini.exe"),
            (RootKind::LocalAppData, r"Google\Gemini\Gemini.exe"),
            (RootKind::ProgramFiles, r"Google\Gemini\Gemini.exe"),
        ],
    ));
    let installed = exe_path.is_some();
    let id = "gemini-desktop".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Gemini Desktop".to_string(),
        family: AppFamily::Gemini,
        exe_path,
        config_path: None,
        is_cli: false,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_codex_cli(roots: &ScanRoots) -> AppEntry {
    let mut candidates = find_in_path(roots, &["codex.exe", "codex.cmd", "codex.bat"]);
    if let Some(profile) = &roots.user_profile {
        candidates.push(profile.join(".codex").join("bin").join("codex.exe"));
        candidates.push(profile.join(".codex").join("codex.exe"));
        candidates.push(profile.join("scoop").join("shims").join("codex.exe"));
        candidates.push(profile.join("scoop").join("shims").join("codex.cmd"));
        candidates.push(profile.join(".bun").join("bin").join("codex.exe"));
    }
    if let Some(local) = &roots.local_appdata {
        candidates.push(
            local
                .join("Microsoft")
                .join("WinGet")
                .join("Links")
                .join("codex.exe"),
        );
        candidates.push(local.join("pnpm").join("codex.cmd"));
        candidates.push(local.join("pnpm").join("codex.exe"));
        let winget_pkgs = local.join("Microsoft").join("WinGet").join("Packages");
        if let Ok(rd) = std::fs::read_dir(&winget_pkgs) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.contains("openai.codex") || name.starts_with("codex") {
                    candidates.push(entry.path().join("codex.exe"));
                    if let Ok(sub) = std::fs::read_dir(entry.path()) {
                        for nested in sub.flatten() {
                            candidates.push(nested.path().join("codex.exe"));
                        }
                    }
                }
            }
        }
    }
    if let Some(appdata) = &roots.appdata {
        candidates.push(appdata.join("npm").join("codex.cmd"));
        candidates.push(appdata.join("npm").join("codex.exe"));
    }
    let exe_path = first_existing_file(&candidates);
    let installed = exe_path.is_some();
    let id = "codex-cli".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Codex CLI".to_string(),
        family: AppFamily::Codex,
        exe_path,
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_claude_code(roots: &ScanRoots) -> AppEntry {
    let mut candidates = find_in_path(roots, &["claude.exe", "claude.cmd", "claude.bat"]);
    if let Some(profile) = &roots.user_profile {
        candidates.push(profile.join(".local").join("bin").join("claude.exe"));
        candidates.push(profile.join(".claude").join("local").join("claude.exe"));
        candidates.push(profile.join("scoop").join("shims").join("claude.exe"));
        candidates.push(profile.join("scoop").join("shims").join("claude.cmd"));
    }
    if let Some(appdata) = &roots.appdata {
        // Embedded Claude Code binary managed by Claude Desktop
        let cc_root = appdata.join("Claude").join("claude-code");
        if let Ok(rd) = std::fs::read_dir(&cc_root) {
            let mut versions: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            versions.sort();
            versions.reverse();
            for ver_dir in versions {
                candidates.push(ver_dir.join("claude.exe"));
            }
        }
        candidates.push(appdata.join("npm").join("claude.cmd"));
        candidates.push(appdata.join("npm").join("claude.exe"));
    }
    if let Some(local) = &roots.local_appdata {
        candidates.push(
            local
                .join("Microsoft")
                .join("WinGet")
                .join("Links")
                .join("claude.exe"),
        );
    }
    let exe_path = first_existing_file(&candidates);
    let installed = exe_path.is_some();
    let id = "claude-code".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Claude Code".to_string(),
        family: AppFamily::Claude,
        exe_path,
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_gemini_cli(roots: &ScanRoots) -> AppEntry {
    let mut candidates = find_in_path(roots, &["gemini.exe", "gemini.cmd", "gemini.bat"]);
    if let Some(appdata) = &roots.appdata {
        candidates.push(appdata.join("npm").join("gemini.cmd"));
        candidates.push(appdata.join("npm").join("gemini.exe"));
    }
    let exe_path = first_existing_file(&candidates);
    let installed = exe_path.is_some();
    let id = "gemini-cli".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "Gemini CLI".to_string(),
        family: AppFamily::Gemini,
        exe_path,
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn scan_opencode(roots: &ScanRoots) -> AppEntry {
    let mut candidates = find_in_path(roots, &["opencode.exe", "opencode.cmd", "opencode.bat"]);
    if let Some(profile) = &roots.user_profile {
        candidates.push(profile.join(".opencode").join("bin").join("opencode.exe"));
    }
    if let Some(appdata) = &roots.appdata {
        candidates.push(appdata.join("npm").join("opencode.cmd"));
    }
    let exe_path = first_existing_file(&candidates);
    let installed = exe_path.is_some();
    let id = "opencode".to_string();
    let configured = is_configured_in_backups(roots, &id);

    AppEntry {
        id,
        display_name: "OpenCode".to_string(),
        family: AppFamily::OpenCode,
        exe_path,
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JetBrainsLaunchEntry {
    #[serde(default)]
    launcher_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JetBrainsProductInfo {
    name: String,
    #[serde(default)]
    data_directory_name: Option<String>,
    #[serde(default)]
    launch: Vec<JetBrainsLaunchEntry>,
}

fn scan_jetbrains_ides(roots: &ScanRoots) -> Vec<AppEntry> {
    let mut search_bases = Vec::new();
    if let Some(local) = &roots.local_appdata {
        search_bases.push(local.join("Programs"));
        search_bases.push(local.join("JetBrains").join("Toolbox").join("apps"));
    }
    if let Some(pf) = &roots.program_files {
        search_bases.push(pf.join("JetBrains"));
    }
    if let Some(pf86) = &roots.program_files_x86 {
        search_bases.push(pf86.join("JetBrains"));
    }

    let mut product_files = Vec::new();
    for base in &search_bases {
        collect_product_info_files(base, 0, 3, &mut product_files);
    }

    let mut out = Vec::new();
    for info_path in product_files {
        let Some(install_root) = info_path.parent() else {
            continue;
        };
        let Ok(raw) = std::fs::read_to_string(&info_path) else {
            continue;
        };
        if let Some(entry) = parse_jetbrains_product_info(&raw, install_root, roots) {
            out.push(entry);
        }
    }
    out
}

/// Parses a JetBrains `product-info.json` payload into an `AppEntry`.
#[doc(hidden)]
pub fn parse_jetbrains_product_info(
    raw_json: &str,
    install_root: &Path,
    roots: &ScanRoots,
) -> Option<AppEntry> {
    let info: JetBrainsProductInfo = serde_json::from_str(raw_json).ok()?;
    let name = info.name.trim();
    if name.is_empty() {
        return None;
    }

    let exe_path = info
        .launch
        .iter()
        .filter_map(|l| l.launcher_path.as_deref())
        .map(|rel| install_root.join(rel.trim_start_matches(['/', '\\'])))
        .find(|p| p.is_file());

    let data_dir = info
        .data_directory_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| name.to_string());

    let config_path = roots.appdata.as_ref().map(|d| {
        d.join("JetBrains")
            .join(data_dir)
            .join("options")
            .join("proxy.settings.xml")
    });

    let slug = slugify_id(name);
    let id = format!("jetbrains-{slug}");
    let configured = is_configured_in_backups(roots, &id);

    Some(AppEntry {
        id,
        display_name: name.to_string(),
        family: AppFamily::JetBrains,
        exe_path,
        config_path,
        is_cli: false,
        is_msix: false,
        installed: true,
        configured,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    })
}

fn collect_product_info_files(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() || depth > max_depth {
        return;
    }
    let direct = dir.join("product-info.json");
    if direct.is_file() {
        out.push(direct);
    }
    if depth == max_depth {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_product_info_files(&path, depth + 1, max_depth, out);
        }
    }
}

/// Extracted metadata from an MSIX `AppxManifest.xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppxManifestMetadata {
    pub executable: Option<String>,
    pub execution_alias: Option<String>,
}

/// Extracts `Application Executable` and `uap5:ExecutionAlias Alias` from `AppxManifest.xml`.
#[doc(hidden)]
pub fn parse_appx_manifest_metadata(xml: &str) -> AppxManifestMetadata {
    let executable = extract_xml_attr(xml, "Application", "Executable");
    let execution_alias = extract_xml_attr(xml, "ExecutionAlias", "Alias");
    AppxManifestMetadata {
        executable,
        execution_alias,
    }
}

fn extract_xml_attr(xml: &str, tag_suffix: &str, attr_name: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(open_rel) = xml[search_from..].find('<') {
        let tag_start = search_from + open_rel + 1;
        let Some(close_rel) = xml[tag_start..].find('>') else {
            break;
        };
        let tag_body = &xml[tag_start..tag_start + close_rel];
        let tag_name = tag_body
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let matches_tag = tag_name == tag_suffix
            || tag_name
                .rsplit_once(':')
                .is_some_and(|(_, local)| local == tag_suffix);
        if matches_tag && let Some(val) = find_attr_in_tag(tag_body, attr_name) {
            return Some(val);
        }
        search_from = tag_start + close_rel + 1;
    }
    None
}

fn find_attr_in_tag(tag_body: &str, attr_name: &str) -> Option<String> {
    let pattern = format!("{attr_name}=");
    let mut idx = 0usize;
    while let Some(pos) = tag_body[idx..].find(&pattern) {
        let abs = idx + pos;
        let prev_ok = abs == 0 || tag_body.as_bytes()[abs - 1].is_ascii_whitespace();
        let after = &tag_body[abs + pattern.len()..];
        let trimmed = after.trim_start();
        if prev_ok && let Some(quote) = trimmed.chars().next().filter(|&c| c == '"' || c == '\'') {
            let rest = &trimmed[1..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_string());
            }
        }
        idx = abs + pattern.len();
    }
    None
}

#[derive(Clone, Copy)]
enum RootKind {
    LocalAppData,
    ProgramFiles,
    ProgramFilesX86,
}

fn candidate_paths(roots: &ScanRoots, specs: &[(RootKind, &str)]) -> Vec<PathBuf> {
    specs
        .iter()
        .filter_map(|(kind, rel)| {
            let base = match kind {
                RootKind::LocalAppData => roots.local_appdata.as_ref(),
                RootKind::ProgramFiles => roots.program_files.as_ref(),
                RootKind::ProgramFilesX86 => roots.program_files_x86.as_ref(),
            }?;
            let mut path = base.clone();
            for part in rel.split(['\\', '/']) {
                if !part.is_empty() {
                    path.push(part);
                }
            }
            Some(path)
        })
        .collect()
}

fn find_in_path(roots: &ScanRoots, names: &[&str]) -> Vec<PathBuf> {
    let own_shims = roots
        .local_appdata
        .as_ref()
        .map(|d| normalize_dir_for_compare(&d.join("AgentAIProxy").join("shims")));
    let mut out = Vec::new();
    for dir in &roots.path_dirs {
        if let Some(ref shims) = own_shims
            && normalize_dir_for_compare(dir) == *shims
        {
            continue;
        }
        for name in names {
            out.push(dir.join(name));
        }
    }
    out
}

fn normalize_dir_for_compare(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_third_party_bypass_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("antigravity-bypass")
        || lower.contains("antigravity_bypass")
        || lower.contains("antigravity-manager")
        || lower.contains("antigravity_manager")
        || lower.contains("antigravity manager")
        || lower.contains("bypass-russia")
}

fn first_existing_file(paths: &[PathBuf]) -> Option<PathBuf> {
    paths
        .iter()
        .find(|p| p.is_file() && !is_third_party_bypass_path(p))
        .cloned()
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn slugify_id(input: &str) -> String {
    let mut slug = String::with_capacity(input.len());
    let mut last_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "app".to_string()
    } else {
        slug
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn query_msix_package_path(package_family_name: &str) -> Option<PathBuf> {
    let family_w: Vec<u16> = package_family_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut count: u32 = 0;
    let mut buf_len: u32 = 0;
    // SAFETY: Probing required array/buffer lengths for `GetPackagesByPackageFamily` with null
    // output pointers per Win32 AppModel specification.
    let probe_err = unsafe {
        GetPackagesByPackageFamily(
            family_w.as_ptr(),
            &raw mut count,
            null_mut(),
            &raw mut buf_len,
            null_mut(),
        )
    };
    if probe_err == APPMODEL_ERROR_NO_PACKAGE || count == 0 || buf_len == 0 {
        return None;
    }
    if probe_err != ERROR_INSUFFICIENT_BUFFER && probe_err != ERROR_SUCCESS {
        return None;
    }

    let mut full_names: Vec<*mut u16> = vec![null_mut(); count as usize];
    let mut buffer: Vec<u16> = vec![0u16; buf_len as usize];
    // SAFETY: `full_names` has capacity `count` and `buffer` has capacity `buf_len` UTF-16 code units.
    let status = unsafe {
        GetPackagesByPackageFamily(
            family_w.as_ptr(),
            &raw mut count,
            full_names.as_mut_ptr(),
            &raw mut buf_len,
            buffer.as_mut_ptr(),
        )
    };
    if status != ERROR_SUCCESS || count == 0 {
        return None;
    }

    let first_name_ptr = full_names[0];
    if first_name_ptr.is_null() {
        return None;
    }

    let mut path_len: u32 = 0;
    // SAFETY: `first_name_ptr` points into `buffer` (alive and NUL-terminated); probing required
    // `path_len` with null destination buffer.
    let path_probe =
        unsafe { GetPackagePathByFullName(first_name_ptr, &raw mut path_len, null_mut()) };
    if (path_probe != ERROR_INSUFFICIENT_BUFFER && path_probe != ERROR_SUCCESS) || path_len == 0 {
        return None;
    }

    let mut path_buf: Vec<u16> = vec![0u16; path_len as usize];
    // SAFETY: `first_name_ptr` remains valid into `buffer`, and `path_buf` has capacity `path_len`.
    let path_status = unsafe {
        GetPackagePathByFullName(first_name_ptr, &raw mut path_len, path_buf.as_mut_ptr())
    };
    if path_status != ERROR_SUCCESS {
        return None;
    }

    let end = path_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(path_buf.len());
    let path = PathBuf::from(String::from_utf16_lossy(&path_buf[..end]));
    path.is_dir().then_some(path)
}

#[cfg(not(windows))]
pub(crate) fn query_msix_package_path(_package_family_name: &str) -> Option<PathBuf> {
    None
}
