use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use agent_ai_proxy_core::AppPaths;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest, Sha256};

use crate::AppEntry;
#[cfg(windows)]
use crate::AppFamily;

/// Maximum size in bytes read for any single extracted or cached icon asset (512 KiB).
pub const MAX_ICON_BYTES: usize = 512 * 1024;
const MAX_RSRC_ENTRIES: usize = 4096;
const MAX_PE_SECTIONS: usize = 256;
const MAX_ICON_DIM: u32 = 512;
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
#[cfg(windows)]
const CODEX_MSIX_FAMILIES: &[&str] = &[
    "OpenAI.Codex_2p2nqsd0c76g0",
    "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IconFormat {
    Png,
    Svg,
}

impl IconFormat {
    fn ext(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Svg => "svg",
        }
    }

    fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Svg => "image/svg+xml",
        }
    }
}

/// Resolves the default disk cache directory (`<data_dir>/icon-cache`).
pub fn default_icon_cache_dir() -> Option<PathBuf> {
    AppPaths::resolve()
        .ok()
        .map(|p| p.data_dir.join("icon-cache"))
}

/// Populates `icon_data_url` in place for installed entries using `cache_dir`.
/// Never fails; apps without extractable icons remain `None`.
pub fn populate_app_icons(entries: &mut [AppEntry], cache_dir: &Path) {
    for entry in entries.iter_mut() {
        if !entry.installed || entry.icon_data_url.is_some() {
            continue;
        }
        entry.icon_data_url = extract_app_icon_data_url(entry, cache_dir);
    }
}

/// Extracts (or loads from disk cache) a local app icon as a `data:image/png;base64,...`
/// or `data:image/svg+xml;base64,...` URL.
///
/// Returns `None` cleanly if no local icon is available or extraction fails.
pub fn extract_app_icon_data_url(app: &AppEntry, cache_dir: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        extract_windows_app_icon(app, cache_dir)
    }

    #[cfg(target_os = "linux")]
    {
        extract_linux_app_icon(app, cache_dir)
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let exe = app.exe_path.as_deref()?;
        extract_icon_from_exe(exe, cache_dir)
    }
}

/// Extracts a PE icon from `exe_path` with disk caching in `cache_dir` keyed by
/// `sha256(exe_path + file mtime + file size)`.
pub fn extract_icon_from_exe(exe_path: &Path, cache_dir: &Path) -> Option<String> {
    let key = file_cache_key(exe_path)?;
    if let Some(cached) = load_cached_icon(cache_dir, &key) {
        return Some(cached);
    }

    let png_bytes = extract_pe_icon_png_from_file(exe_path)?;
    if !is_valid_png(&png_bytes) || png_bytes.len() > MAX_ICON_BYTES {
        return None;
    }
    store_cached_icon(cache_dir, &key, IconFormat::Png, &png_bytes);
    Some(encode_data_url(IconFormat::Png, &png_bytes))
}

#[cfg(windows)]
fn extract_windows_app_icon(app: &AppEntry, cache_dir: &Path) -> Option<String> {
    if let Some(exe) = app.exe_path.as_deref() {
        // 1. Try MSIX AppxManifest.xml logo if this is an MSIX app or lives alongside a manifest.
        if (app.is_msix || is_windows_apps_path(exe))
            && let Some(logo_path) = resolve_msix_logo_for_app(app, Some(exe))
            && let Some(data_url) = load_image_file_cached(&logo_path, cache_dir)
        {
            return Some(data_url);
        }

        // 2. Direct PE .rsrc RT_GROUP_ICON / RT_ICON extraction (pure safe Rust).
        if let Some(data_url) = extract_icon_from_exe(exe, cache_dir) {
            return Some(data_url);
        }

        // 3. Fallback: check for AppxManifest.xml near the exe even if `is_msix` wasn't flagged.
        if !app.is_msix
            && let Some(logo_path) = resolve_msix_logo_near_exe(exe)
            && let Some(data_url) = load_image_file_cached(&logo_path, cache_dir)
        {
            return Some(data_url);
        }
    } else if app.is_msix
        && let Some(logo_path) = resolve_msix_logo_for_app(app, None)
        && let Some(data_url) = load_image_file_cached(&logo_path, cache_dir)
    {
        return Some(data_url);
    }

    None
}

#[cfg(target_os = "linux")]
fn extract_linux_app_icon(app: &AppEntry, cache_dir: &Path) -> Option<String> {
    let desktop_dirs = default_linux_desktop_dirs();
    let icon_dirs = default_linux_icon_dirs();
    let icon_path = resolve_linux_desktop_icon(
        app.exe_path.as_deref(),
        &app.id,
        &app.display_name,
        &desktop_dirs,
        &icon_dirs,
    )?;
    load_image_file_cached(&icon_path, cache_dir)
}

#[cfg(windows)]
fn is_windows_apps_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("\\windowsapps\\") || lower.contains("/windowsapps/")
}

#[cfg(windows)]
fn resolve_msix_logo_for_app(app: &AppEntry, exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(exe_path) = exe
        && let Some(found) = resolve_msix_logo_near_exe(exe_path)
    {
        return Some(found);
    }

    // Extract package family from `%LOCALAPPDATA%\Microsoft\WindowsApps\<PackageFamily>\<exe>`
    if let Some(exe_path) = exe
        && let Some(parent) = exe_path.parent()
        && let Some(grandparent) = parent.parent()
        && grandparent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("WindowsApps"))
        && let Some(family) = parent.file_name().and_then(|n| n.to_str())
        && let Some(pkg_dir) = crate::scanner::query_msix_package_path(family)
        && let Some(logo) = find_msix_manifest_logo(&pkg_dir)
    {
        return Some(logo);
    }

    if app.family == AppFamily::Codex {
        for family in CODEX_MSIX_FAMILIES {
            if let Some(pkg_dir) = crate::scanner::query_msix_package_path(family)
                && let Some(logo) = find_msix_manifest_logo(&pkg_dir)
            {
                return Some(logo);
            }
        }
    }

    None
}

#[cfg(windows)]
fn resolve_msix_logo_near_exe(exe: &Path) -> Option<PathBuf> {
    let mut cur = exe.parent()?;
    for _ in 0..3 {
        if cur.join("AppxManifest.xml").is_file()
            && let Some(logo) = find_msix_manifest_logo(cur)
        {
            return Some(logo);
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    None
}

/// Loads a PNG or SVG icon file from disk with caching in `cache_dir`, enforcing `MAX_ICON_BYTES`.
pub fn load_image_file_cached(icon_path: &Path, cache_dir: &Path) -> Option<String> {
    let key = file_cache_key(icon_path)?;
    if let Some(cached) = load_cached_icon(cache_dir, &key) {
        return Some(cached);
    }

    let bytes = read_capped_file(icon_path, MAX_ICON_BYTES)?;
    let fmt = detect_icon_format(icon_path, &bytes)?;
    store_cached_icon(cache_dir, &key, fmt, &bytes);
    Some(encode_data_url(fmt, &bytes))
}

fn detect_icon_format(path: &Path, bytes: &[u8]) -> Option<IconFormat> {
    if is_valid_png(bytes) {
        return Some(IconFormat::Png);
    }
    let ext_is_svg = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("svg"));
    if ext_is_svg
        && let Ok(text) = std::str::from_utf8(bytes)
        && text.to_ascii_lowercase().contains("<svg")
    {
        return Some(IconFormat::Svg);
    }
    None
}

fn is_valid_png(bytes: &[u8]) -> bool {
    bytes.len() >= 33 && bytes.starts_with(&PNG_SIGNATURE)
}

fn read_capped_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

fn file_cache_key(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let canonical = path.to_string_lossy();
    let mut hasher = Sha256::new();
    hasher.update(b"icon-cache-v1\0");
    hasher.update(canonical.as_bytes());
    hasher.update(b"\0");
    hasher.update(meta.len().to_le_bytes());
    hasher.update(mtime.as_secs().to_le_bytes());
    hasher.update(mtime.subsec_nanos().to_le_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Some(hex)
}

fn load_cached_icon(cache_dir: &Path, key: &str) -> Option<String> {
    for fmt in [IconFormat::Png, IconFormat::Svg] {
        let candidate = cache_dir.join(format!("{key}.{}", fmt.ext()));
        let Some(bytes) = read_capped_file(&candidate, MAX_ICON_BYTES) else {
            continue;
        };
        if fmt == IconFormat::Png && !is_valid_png(&bytes) {
            continue;
        }
        return Some(encode_data_url(fmt, &bytes));
    }
    None
}

fn store_cached_icon(cache_dir: &Path, key: &str, fmt: IconFormat, bytes: &[u8]) {
    if bytes.is_empty() || bytes.len() > MAX_ICON_BYTES {
        return;
    }
    if std::fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let target = cache_dir.join(format!("{key}.{}", fmt.ext()));
    let _ = crate::write_atomic_bytes(&target, bytes);
}

fn encode_data_url(fmt: IconFormat, bytes: &[u8]) -> String {
    format!(
        "data:{};base64,{}",
        fmt.mime(),
        BASE64_STANDARD.encode(bytes)
    )
}

// =============================================================================
// MSIX AppxManifest.xml Logo Lookup (Pure Safe Rust)
// =============================================================================

/// Finds the best PNG logo declared in `<package_dir>/AppxManifest.xml`,
/// resolving Windows MRT scale/targetsize qualifiers (e.g. `Square44x44Logo.targetsize-48.png`).
pub fn find_msix_manifest_logo(package_dir: &Path) -> Option<PathBuf> {
    let manifest_path = package_dir.join("AppxManifest.xml");
    let xml = read_capped_file(&manifest_path, 256 * 1024)?;
    let xml_str = String::from_utf8_lossy(&xml);

    let mut rel_candidates = Vec::new();
    for attr in ["Square44x44Logo", "Square150x150Logo", "Logo"] {
        if let Some(val) = extract_xml_attr(&xml_str, "VisualElements", attr) {
            rel_candidates.push(val);
        }
    }
    if let Some(prop_logo) = extract_xml_element_text(&xml_str, "Logo") {
        rel_candidates.push(prop_logo);
    }

    for rel in rel_candidates {
        if let Some(found) = resolve_msix_qualified_asset(package_dir, &rel) {
            return Some(found);
        }
    }
    None
}

fn resolve_msix_qualified_asset(package_dir: &Path, rel_raw: &str) -> Option<PathBuf> {
    let rel_clean = rel_raw.trim().trim_start_matches(['/', '\\']);
    if rel_clean.is_empty() || rel_clean.contains("..") {
        return None;
    }

    let mut target = package_dir.to_path_buf();
    for part in rel_clean.split(['\\', '/']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        target.push(part);
    }

    let parent = target.parent()?;
    let stem = target.file_stem()?.to_str()?.to_ascii_lowercase();
    let expected_ext = target
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("png")
        .to_ascii_lowercase();

    let mut candidates: Vec<(i32, PathBuf)> = Vec::new();
    if target.is_file()
        && let Ok(meta) = std::fs::metadata(&target)
        && meta.len() > 0
        && meta.len() as usize <= MAX_ICON_BYTES
    {
        candidates.push((50, target.clone()));
    }

    if let Ok(rd) = std::fs::read_dir(parent) {
        let prefix = format!("{stem}.");
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() == 0 || meta.len() as usize > MAX_ICON_BYTES {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = fname.to_ascii_lowercase();
            let ext_ok = lower.ends_with(".png") || lower.ends_with(&format!(".{expected_ext}"));
            if !ext_ok || !lower.starts_with(&prefix) {
                continue;
            }
            let score = score_msix_qualifier(&lower);
            candidates.push((score, path));
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().next().map(|(_, p)| p)
}

fn score_msix_qualifier(lower_filename: &str) -> i32 {
    let mut score = 40;
    if lower_filename.contains("contrast-") || lower_filename.contains("theme-light") {
        score -= 30;
    }
    if lower_filename.contains("altform-unplated") {
        score += 12;
    }
    if lower_filename.contains("targetsize-48") {
        score += 60;
    } else if lower_filename.contains("targetsize-64") {
        score += 58;
    } else if lower_filename.contains("scale-150") {
        score += 55;
    } else if lower_filename.contains("scale-125") {
        score += 52;
    } else if lower_filename.contains("scale-200") {
        score += 48;
    } else if lower_filename.contains("scale-100") {
        score += 45;
    } else if lower_filename.contains("targetsize-96") || lower_filename.contains("targetsize-32") {
        score += 35;
    } else if lower_filename.contains("targetsize-256") {
        score += 25;
    } else if lower_filename.contains("targetsize-16") || lower_filename.contains("targetsize-24") {
        score += 10;
    }
    score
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

fn extract_xml_element_text(xml: &str, tag_name: &str) -> Option<String> {
    let open = format!("<{tag_name}>");
    let close = format!("</{tag_name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

// =============================================================================
// Linux .desktop Icon Resolution (Pure Safe Rust, Cross-Platform Testable)
// =============================================================================

#[cfg(any(target_os = "linux", test))]
fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

#[cfg(any(target_os = "linux", test))]
fn default_linux_desktop_dirs_from(
    home: Option<&Path>,
    xdg_data_home: Option<&Path>,
    xdg_data_dirs: Option<&str>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(xdg_data) = xdg_data_home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_dir(&mut dirs, xdg_data.join("applications"));
    } else if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_dir(
            &mut dirs,
            h.join(".local").join("share").join("applications"),
        );
    }
    if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_dir(
            &mut dirs,
            h.join(".local")
                .join("share")
                .join("flatpak")
                .join("exports")
                .join("share")
                .join("applications"),
        );
    }
    push_unique_dir(
        &mut dirs,
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
    );
    push_unique_dir(
        &mut dirs,
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    );
    push_unique_dir(&mut dirs, PathBuf::from("/usr/local/share/applications"));
    push_unique_dir(&mut dirs, PathBuf::from("/usr/share/applications"));
    if let Some(raw_dirs) = xdg_data_dirs {
        for raw in raw_dirs.split(':') {
            let trimmed = raw.trim();
            if trimmed.starts_with('/') && !trimmed.contains("..") {
                push_unique_dir(&mut dirs, PathBuf::from(trimmed).join("applications"));
            }
        }
    }
    dirs
}

#[cfg(any(target_os = "linux", test))]
fn default_linux_icon_dirs_from(
    home: Option<&Path>,
    xdg_data_home: Option<&Path>,
    xdg_data_dirs: Option<&str>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(xdg_data) = xdg_data_home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_dir(&mut dirs, xdg_data.join("icons"));
    } else if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_dir(&mut dirs, h.join(".local").join("share").join("icons"));
    }
    if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_dir(
            &mut dirs,
            h.join(".local")
                .join("share")
                .join("flatpak")
                .join("exports")
                .join("share")
                .join("icons"),
        );
    }
    push_unique_dir(
        &mut dirs,
        PathBuf::from("/var/lib/flatpak/exports/share/icons"),
    );
    push_unique_dir(&mut dirs, PathBuf::from("/var/lib/snapd/desktop/icons"));
    push_unique_dir(&mut dirs, PathBuf::from("/usr/local/share/icons"));
    push_unique_dir(&mut dirs, PathBuf::from("/usr/share/icons"));
    push_unique_dir(&mut dirs, PathBuf::from("/usr/share/pixmaps"));
    if let Some(raw_dirs) = xdg_data_dirs {
        for raw in raw_dirs.split(':') {
            let trimmed = raw.trim();
            if trimmed.starts_with('/') && !trimmed.contains("..") {
                let base = PathBuf::from(trimmed);
                push_unique_dir(&mut dirs, base.join("icons"));
                push_unique_dir(&mut dirs, base.join("pixmaps"));
            }
        }
    }
    push_unique_dir(&mut dirs, PathBuf::from("/snap"));
    dirs
}

#[cfg(target_os = "linux")]
fn default_linux_desktop_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_data_dirs = std::env::var("XDG_DATA_DIRS").ok();
    default_linux_desktop_dirs_from(
        home.as_deref(),
        xdg_data_home.as_deref(),
        xdg_data_dirs.as_deref(),
    )
}

#[cfg(target_os = "linux")]
fn default_linux_icon_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_data_dirs = std::env::var("XDG_DATA_DIRS").ok();
    default_linux_icon_dirs_from(
        home.as_deref(),
        xdg_data_home.as_deref(),
        xdg_data_dirs.as_deref(),
    )
}

/// Resolves a `.desktop` file's `Icon=` entry (or AppImage/Snap/XDG icon fallback) to an
/// existing PNG or SVG path in `icon_dirs`.
pub fn resolve_linux_desktop_icon(
    exe_path: Option<&Path>,
    app_id: &str,
    display_name: &str,
    desktop_dirs: &[PathBuf],
    icon_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let exe_name = exe_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase());
    let exe_stem = exe_path
        .and_then(|p| p.file_stem())
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase());
    let exe_full = exe_path.map(|p| p.to_string_lossy().to_ascii_lowercase());
    let id_lower = app_id.trim().to_ascii_lowercase();
    let name_lower = display_name.trim().to_ascii_lowercase();
    let snap_from_exe = exe_path.and_then(extract_snap_name_from_exe);

    let mut matches: Vec<(i32, PathBuf, String, Option<String>)> = Vec::new();

    for dir in desktop_dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file()
                || !path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("desktop"))
            {
                continue;
            }
            let Some(raw) = read_capped_file(&path, 64 * 1024) else {
                continue;
            };
            let content = String::from_utf8_lossy(&raw);
            let parsed = parse_desktop_entry(&content);
            let Some(icon_val) = parsed
                .icon
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };

            let mut score = 0i32;
            if let Some(ref exec) = parsed.exec {
                if let Some(exec_bin) = extract_desktop_exec_binary(exec) {
                    let exec_lower = exec_bin.to_ascii_lowercase();
                    let exec_base = Path::new(&exec_bin)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|s| s.to_ascii_lowercase());
                    if exe_full.as_deref() == Some(exec_lower.as_str()) {
                        score = score.max(100);
                    } else if exe_name.is_some() && exec_base == exe_name {
                        score = score.max(85);
                    }
                }
                let (fp_app_id, fp_cmd) = extract_flatpak_exec_targets(exec);
                if let Some(ref fp_id) = fp_app_id {
                    let fp_lower = fp_id.to_ascii_lowercase();
                    if exe_name.as_deref() == Some(fp_lower.as_str())
                        || (!id_lower.is_empty() && fp_lower == id_lower)
                    {
                        score = score.max(95);
                    }
                }
                if let Some(ref cmd) = fp_cmd {
                    let cmd_lower = cmd.to_ascii_lowercase();
                    if exe_name.as_deref() == Some(cmd_lower.as_str()) {
                        score = score.max(85);
                    }
                }
            }
            if let Some(ref fp_id) = parsed.flatpak_id {
                let fp_lower = fp_id.trim().to_ascii_lowercase();
                if exe_name.as_deref() == Some(fp_lower.as_str())
                    || (!id_lower.is_empty() && fp_lower == id_lower)
                {
                    score = score.max(95);
                }
            }

            let desktop_stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase());
            let snap_from_desktop = parsed
                .snap_instance
                .as_deref()
                .map(str::trim)
                .filter(|s| is_safe_icon_segment(s))
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| {
                    desktop_stem
                        .as_deref()
                        .and_then(|s| s.split_once('_').map(|(snap, _)| snap))
                        .filter(|s| is_safe_icon_segment(s))
                        .map(str::to_string)
                });
            if let Some(ref snap_name) = snap_from_desktop
                && (snap_from_exe.as_deref() == Some(snap_name.as_str())
                    || exe_name.as_deref() == Some(snap_name.as_str()))
            {
                score = score.max(85);
            }

            if let Some(ref stem_lower) = desktop_stem
                && ((!id_lower.is_empty() && *stem_lower == id_lower)
                    || exe_name.as_deref().is_some_and(|ex| {
                        *stem_lower == ex || stem_lower.ends_with(&format!(".{ex}"))
                    })
                    || exe_stem
                        .as_deref()
                        .is_some_and(|st| !st.is_empty() && *stem_lower == st))
            {
                score = score.max(70);
            }
            if let Some(ref dname) = parsed.name
                && !name_lower.is_empty()
                && dname.trim().to_ascii_lowercase() == name_lower
            {
                score = score.max(60);
            }

            if score > 0 {
                let snap_hint = snap_from_desktop.or_else(|| snap_from_exe.clone());
                matches.push((score, path, icon_val.to_string(), snap_hint));
            }
        }
    }

    matches.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, _, icon_name, snap_hint) in matches {
        if let Some(found) =
            resolve_icon_name_in_dirs_with_snap(&icon_name, icon_dirs, snap_hint.as_deref())
        {
            return Some(found);
        }
    }

    // Fallback 1: AppImage sidecar PNG/SVG icon next to the `.AppImage` file.
    if let Some(exe) = exe_path
        && let Some(found) = resolve_appimage_sidecar_icon(exe, app_id)
    {
        return Some(found);
    }

    // Fallback 2: Snap package `meta/gui` icon when running from `/snap/bin/<snap>` or `/snap/<snap>/...`.
    if let Some(ref snap) = snap_from_exe {
        if let Some(found) = resolve_snap_icon_in_dirs(snap, snap, icon_dirs) {
            return Some(found);
        }
        if let Some(found) = resolve_icon_name_in_dirs_with_snap(snap, icon_dirs, Some(snap)) {
            return Some(found);
        }
    }

    // Fallback 3: Direct XDG/Flatpak/Snap icon lookup by `app_id` or binary/AppImage stem.
    let mut fallback_names: Vec<String> = Vec::new();
    if !id_lower.is_empty() && is_safe_icon_segment(&id_lower) {
        fallback_names.push(id_lower);
    }
    if let Some(ref ex) = exe_name
        && !ex.ends_with(".appimage")
        && is_safe_icon_segment(ex)
        && !fallback_names.contains(ex)
    {
        fallback_names.push(ex.clone());
    }
    if let Some(exe) = exe_path
        && let Some(prefix) = appimage_name_prefix(exe)
    {
        let lower = prefix.to_ascii_lowercase();
        if is_safe_icon_segment(&lower) && !fallback_names.contains(&lower) {
            fallback_names.push(lower);
        }
    }
    for name in fallback_names {
        if let Some(found) =
            resolve_icon_name_in_dirs_with_snap(&name, icon_dirs, snap_from_exe.as_deref())
        {
            return Some(found);
        }
    }

    None
}

#[derive(Default)]
struct DesktopEntryFields {
    name: Option<String>,
    exec: Option<String>,
    icon: Option<String>,
    flatpak_id: Option<String>,
    snap_instance: Option<String>,
}

fn parse_desktop_entry(content: &str) -> DesktopEntryFields {
    let mut in_main = false;
    let mut out = DesktopEntryFields::default();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main = line == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match k.trim() {
            "Name" if out.name.is_none() => out.name = Some(val.to_string()),
            "Exec" if out.exec.is_none() => out.exec = Some(val.to_string()),
            "Icon" if out.icon.is_none() => out.icon = Some(val.to_string()),
            "X-Flatpak" if out.flatpak_id.is_none() => out.flatpak_id = Some(val.to_string()),
            "X-SnapInstanceName" if out.snap_instance.is_none() => {
                out.snap_instance = Some(val.to_string());
            }
            _ => {}
        }
    }
    out
}

fn extract_desktop_exec_binary(exec_line: &str) -> Option<String> {
    let mut rest = exec_line.trim();
    loop {
        if rest.is_empty() {
            return None;
        }
        let (tok, after) = split_desktop_token(rest);
        if tok == "env" || (tok.contains('=') && !tok.starts_with('/') && !tok.starts_with('.')) {
            rest = after.trim_start();
            continue;
        }
        return (!tok.is_empty()).then_some(tok);
    }
}

/// Extracts `(flatpak_app_id, command)` from `Exec=/usr/bin/flatpak run ... <app_id>`.
fn extract_flatpak_exec_targets(exec_line: &str) -> (Option<String>, Option<String>) {
    let mut rest = exec_line.trim();
    let bin = loop {
        if rest.is_empty() {
            return (None, None);
        }
        let (tok, after) = split_desktop_token(rest);
        rest = after.trim_start();
        if tok == "env" || (tok.contains('=') && !tok.starts_with('/') && !tok.starts_with('.')) {
            continue;
        }
        break tok;
    };

    let is_flatpak = Path::new(&bin)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("flatpak"));
    if !is_flatpak {
        return (None, None);
    }

    let (subcmd, after_sub) = split_desktop_token(rest);
    if subcmd != "run" {
        return (None, None);
    }
    rest = after_sub.trim_start();

    let mut command: Option<String> = None;
    let mut app_id: Option<String> = None;
    let mut expect_flag_value = false;
    let mut expect_command_value = false;

    while !rest.is_empty() {
        let (tok, after) = split_desktop_token(rest);
        rest = after.trim_start();
        if tok.is_empty() {
            break;
        }
        if expect_command_value {
            command = Some(tok);
            expect_command_value = false;
            continue;
        }
        if expect_flag_value {
            expect_flag_value = false;
            continue;
        }
        if let Some(cmd_val) = tok.strip_prefix("--command=") {
            if !cmd_val.is_empty() {
                command = Some(cmd_val.to_string());
            }
            continue;
        }
        if tok == "--command" {
            expect_command_value = true;
            continue;
        }
        if matches!(
            tok.as_str(),
            "--branch"
                | "--arch"
                | "--commit"
                | "--cwd"
                | "--env"
                | "--filesystem"
                | "--talk-name"
                | "--own-name"
                | "--runtime"
                | "--runtime-version"
        ) {
            expect_flag_value = true;
            continue;
        }
        if tok.starts_with('-') || tok.starts_with('%') || tok == "@@" || tok == "@" {
            continue;
        }
        if app_id.is_none() {
            app_id = Some(tok);
            break;
        }
    }

    (app_id, command)
}

fn extract_snap_name_from_exe(exe_path: &Path) -> Option<String> {
    let parts: Vec<String> = exe_path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => os.to_str().map(str::to_string),
            _ => None,
        })
        .collect();

    for (idx, seg) in parts.iter().enumerate() {
        if !seg.eq_ignore_ascii_case("snap") {
            continue;
        }
        let next = parts.get(idx + 1)?;
        if next.eq_ignore_ascii_case("bin") {
            let bin_name = parts.get(idx + 2)?;
            let snap = bin_name.split('.').next().unwrap_or(bin_name);
            if is_safe_icon_segment(snap) {
                return Some(snap.to_ascii_lowercase());
            }
        } else if is_safe_icon_segment(next) {
            return Some(next.to_ascii_lowercase());
        }
    }
    None
}

fn appimage_name_prefix(exe_path: &Path) -> Option<String> {
    let fname = exe_path.file_name()?.to_str()?;
    if !fname.to_ascii_lowercase().ends_with(".appimage") {
        return None;
    }
    let stem = &fname[..fname.len() - ".appimage".len()];
    let prefix = stem.split(['-', '_', ' ']).next().unwrap_or(stem).trim();
    if prefix.len() >= 2 && is_safe_icon_segment(prefix) {
        Some(prefix.to_string())
    } else {
        None
    }
}

fn resolve_appimage_sidecar_icon(exe_path: &Path, app_id: &str) -> Option<PathBuf> {
    let fname = exe_path.file_name()?.to_str()?;
    if !fname.to_ascii_lowercase().ends_with(".appimage") {
        return None;
    }
    let parent = exe_path.parent()?;
    if has_parent_dir_component(parent) {
        return None;
    }

    let mut stems: Vec<String> = Vec::new();
    let full_stem = &fname[..fname.len() - ".appimage".len()];
    if is_safe_icon_segment(full_stem) {
        stems.push(full_stem.to_string());
    }
    let id_clean = app_id.trim();
    if is_safe_icon_segment(id_clean) && !stems.contains(&id_clean.to_string()) {
        stems.push(id_clean.to_string());
    }
    if let Some(prefix) = appimage_name_prefix(exe_path) {
        if !stems.contains(&prefix) {
            stems.push(prefix.clone());
        }
        let lower = prefix.to_ascii_lowercase();
        if !stems.contains(&lower) {
            stems.push(lower);
        }
    }

    for stem in stems {
        for ext in ["png", "svg"] {
            let candidate = parent.join(format!("{stem}.{ext}"));
            if is_usable_icon_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_safe_icon_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains('\0')
        && !seg.chars().any(char::is_control)
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn split_desktop_token(input: &str) -> (String, &str) {
    let s = input.trim_start();
    if let Some(quote) = s.chars().next().filter(|&c| c == '"' || c == '\'') {
        let inner = &s[1..];
        if let Some(end) = inner.find(quote) {
            return (inner[..end].to_string(), &inner[end + 1..]);
        }
        return (inner.to_string(), "");
    }
    match s.find(char::is_whitespace) {
        Some(idx) => (s[..idx].to_string(), &s[idx..]),
        None => (s.to_string(), ""),
    }
}

fn resolve_snap_placeholder_icon(
    rel_tail: &str,
    snap_hint: Option<&str>,
    icon_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let snap = snap_hint.filter(|s| is_safe_icon_segment(s))?;
    let trimmed = rel_tail.trim().trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.contains('\0') {
        return None;
    }
    let mut segs = Vec::new();
    for seg in trimmed.split('/') {
        if !is_safe_icon_segment(seg) {
            return None;
        }
        segs.push(seg);
    }
    for dir in icon_dirs {
        let current = dir.join(snap).join("current");
        if !current.is_dir() {
            continue;
        }
        let mut candidate = current;
        for seg in &segs {
            candidate.push(seg);
        }
        if is_usable_icon_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn resolve_snap_icon_in_dirs(
    snap_name: &str,
    stem: &str,
    icon_dirs: &[PathBuf],
) -> Option<PathBuf> {
    if !is_safe_icon_segment(snap_name) || !is_safe_icon_segment(stem) {
        return None;
    }
    let mut names = vec![stem, "icon"];
    if snap_name != stem {
        names.push(snap_name);
    }
    for dir in icon_dirs {
        let gui_dir = dir.join(snap_name).join("current").join("meta").join("gui");
        if !gui_dir.is_dir() {
            continue;
        }
        for name in &names {
            for ext in ["png", "svg"] {
                let candidate = gui_dir.join(format!("{name}.{ext}"));
                if is_usable_icon_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn resolve_icon_name_in_dirs_with_snap(
    icon_value: &str,
    icon_dirs: &[PathBuf],
    snap_hint: Option<&str>,
) -> Option<PathBuf> {
    let trimmed = icon_value.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }

    if let Some(rel) = trimmed
        .strip_prefix("${SNAP}/")
        .or_else(|| trimmed.strip_prefix("$SNAP/"))
    {
        return resolve_snap_placeholder_icon(rel, snap_hint, icon_dirs);
    }

    let as_path = Path::new(trimmed);
    if as_path.is_absolute() {
        return is_usable_icon_file(as_path).then(|| as_path.to_path_buf());
    }

    let stem = trimmed
        .strip_suffix(".png")
        .or_else(|| trimmed.strip_suffix(".PNG"))
        .or_else(|| trimmed.strip_suffix(".svg"))
        .or_else(|| trimmed.strip_suffix(".SVG"))
        .unwrap_or(trimmed);

    // Reject path traversal in relative icon names.
    if !is_safe_icon_segment(stem) {
        return None;
    }

    // 1. Standard hicolor sizes ordered by visual crispness around 48-64px
    //    (covers XDG icons, Flatpak exports/share/icons, and Snap desktop/icons).
    const HICOLOR_SUBDIRS: &[(&str, &str)] = &[
        ("hicolor/64x64/apps", "png"),
        ("hicolor/48x48/apps", "png"),
        ("hicolor/128x128/apps", "png"),
        ("hicolor/scalable/apps", "svg"),
        ("hicolor/96x96/apps", "png"),
        ("hicolor/256x256/apps", "png"),
        ("hicolor/512x512/apps", "png"),
        ("hicolor/32x32/apps", "png"),
    ];

    for dir in icon_dirs {
        for (sub, ext) in HICOLOR_SUBDIRS {
            let mut p = dir.clone();
            for seg in sub.split('/') {
                p.push(seg);
            }
            p.push(format!("{stem}.{ext}"));
            if is_usable_icon_file(&p) {
                return Some(p);
            }
        }
    }

    // 2. Direct pixmaps / flat icon directory files (`<dir>/<stem>.png` or `.svg`).
    for dir in icon_dirs {
        for ext in ["png", "svg"] {
            let p = dir.join(format!("{stem}.{ext}"));
            if is_usable_icon_file(&p) {
                return Some(p);
            }
        }
    }

    // 3. Snap package GUI icons under `<snap_root>/<snap>/current/meta/gui/`.
    if let Some(snap) = snap_hint
        && let Some(found) = resolve_snap_icon_in_dirs(snap, stem, icon_dirs)
    {
        return Some(found);
    }
    if let Some(found) = resolve_snap_icon_in_dirs(stem, stem, icon_dirs) {
        return Some(found);
    }

    // 4. Fallback: scan top-level theme folders inside each icon_dir (depth 1 theme).
    for dir in icon_dirs {
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("snap"))
        {
            continue;
        }
        let Ok(themes) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut theme_paths: Vec<PathBuf> = themes
            .flatten()
            .map(|t| t.path())
            .filter(|p| p.is_dir())
            .collect();
        theme_paths.sort();
        for theme_path in theme_paths {
            for (size_dir, ext) in [
                ("64x64/apps", "png"),
                ("48x48/apps", "png"),
                ("128x128/apps", "png"),
                ("scalable/apps", "svg"),
                ("256x256/apps", "png"),
            ] {
                let mut p = theme_path.clone();
                for seg in size_dir.split('/') {
                    p.push(seg);
                }
                p.push(format!("{stem}.{ext}"));
                if is_usable_icon_file(&p) {
                    return Some(p);
                }
            }
        }
    }

    None
}

fn is_usable_icon_file(path: &Path) -> bool {
    if has_parent_dir_component(path) {
        return false;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() as usize > MAX_ICON_BYTES {
        return false;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("png") || e.eq_ignore_ascii_case("svg"))
}

// =============================================================================
// Pure Safe Rust PE `.rsrc` RT_GROUP_ICON / RT_ICON Extractor
// =============================================================================

#[derive(Debug, Clone, Copy)]
struct PeSection {
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

#[derive(Debug, Clone, Copy)]
struct RsrcDirEntry {
    name_or_id: u32,
    offset_to_data: u32,
}

impl RsrcDirEntry {
    fn is_named(self) -> bool {
        (self.name_or_id & 0x8000_0000) != 0
    }

    fn id(self) -> Option<u32> {
        (!self.is_named()).then_some(self.name_or_id)
    }

    fn is_subdir(self) -> bool {
        (self.offset_to_data & 0x8000_0000) != 0
    }

    fn child_offset(self) -> u32 {
        self.offset_to_data & 0x7FFF_FFFF
    }
}

#[derive(Debug, Clone, Copy)]
struct GrpIconDirEntry {
    width: u32,
    height: u32,
    bit_count: u16,
    icon_id: u16,
}

/// Extracts the best application icon (near 48x48–64x64) from a PE binary buffer as PNG bytes.
pub fn extract_pe_icon_png(pe_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut cursor = Cursor::new(pe_bytes);
    extract_pe_icon_png_from_reader(&mut cursor)
}

fn extract_pe_icon_png_from_file(path: &Path) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    extract_pe_icon_png_from_reader(&mut file)
}

fn extract_pe_icon_png_from_reader<R: Read + Seek>(reader: &mut R) -> Option<Vec<u8>> {
    // 1. DOS Header
    let mut dos = [0u8; 64];
    read_at(reader, 0, &mut dos)?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = le_u32(&dos, 0x3C)?;
    if !(0x40..=16 * 1024 * 1024).contains(&e_lfanew) {
        return None;
    }

    // 2. PE Signature + COFF Header
    let mut pe_coff = [0u8; 24];
    read_at(reader, u64::from(e_lfanew), &mut pe_coff)?;
    if &pe_coff[0..4] != b"PE\0\0" {
        return None;
    }
    let num_sections = usize::from(le_u16(&pe_coff, 6)?);
    if num_sections == 0 || num_sections > MAX_PE_SECTIONS {
        return None;
    }
    let opt_size = usize::from(le_u16(&pe_coff, 20)?);
    if !(96..=4096).contains(&opt_size) {
        return None;
    }

    // 3. Optional Header -> Resource Data Directory (index 2)
    let opt_offset = u64::from(e_lfanew).checked_add(24)?;
    let mut opt = vec![0u8; opt_size];
    read_at(reader, opt_offset, &mut opt)?;
    let magic = le_u16(&opt, 0)?;
    let (num_rva_off, data_dir_off) = match magic {
        0x10B => (92usize, 96usize),   // PE32
        0x20B => (108usize, 112usize), // PE32+
        _ => return None,
    };
    let num_rva_and_sizes = le_u32(&opt, num_rva_off)?;
    if num_rva_and_sizes <= 2 {
        return None;
    }
    let rsrc_dir_entry_off = data_dir_off + 2 * 8;
    let rsrc_rva = le_u32(&opt, rsrc_dir_entry_off)?;
    let rsrc_size = le_u32(&opt, rsrc_dir_entry_off + 4)?;
    if rsrc_rva == 0 || rsrc_size == 0 {
        return None;
    }

    // 4. Section Table
    let sec_table_offset = opt_offset.checked_add(opt_size as u64)?;
    let mut sec_buf = vec![0u8; num_sections * 40];
    read_at(reader, sec_table_offset, &mut sec_buf)?;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let base = i * 40;
        sections.push(PeSection {
            virtual_address: le_u32(&sec_buf, base + 12)?,
            size_of_raw_data: le_u32(&sec_buf, base + 16)?,
            pointer_to_raw_data: le_u32(&sec_buf, base + 20)?,
        });
    }

    let rsrc_base_file_offset = rva_to_file_offset(&sections, rsrc_rva, 16)?;

    // 5. Walk Resource Directory Level 1 for RT_GROUP_ICON (14) and RT_ICON (3)
    let root_entries = read_rsrc_directory(reader, rsrc_base_file_offset, 0)?;
    let group_type_entry = root_entries
        .iter()
        .find(|e| e.id() == Some(RT_GROUP_ICON) && e.is_subdir())?;
    let icon_type_entry = root_entries
        .iter()
        .find(|e| e.id() == Some(RT_ICON) && e.is_subdir())?;

    let group_entries = read_rsrc_directory(
        reader,
        rsrc_base_file_offset,
        group_type_entry.child_offset(),
    )?;
    let icon_entries = read_rsrc_directory(
        reader,
        rsrc_base_file_offset,
        icon_type_entry.child_offset(),
    )?;

    // Try the primary icon group(s) in order.
    for group_entry in group_entries.iter().take(8) {
        let Some((grp_rva, grp_size)) =
            resolve_first_rsrc_leaf(reader, rsrc_base_file_offset, *group_entry)
        else {
            continue;
        };
        if grp_size < 6 || grp_size as usize > 64 * 1024 {
            continue;
        }
        let Some(grp_file_off) = rva_to_file_offset(&sections, grp_rva, grp_size) else {
            continue;
        };
        let mut grp_bytes = vec![0u8; grp_size as usize];
        if read_at(reader, grp_file_off, &mut grp_bytes).is_none() {
            continue;
        }
        let mut candidates = parse_grp_icon_dir(&grp_bytes);
        candidates.sort_by_key(|a| std::cmp::Reverse(score_icon_candidate(*a)));

        for cand in candidates {
            let Some(icon_entry) = icon_entries
                .iter()
                .find(|e| e.id() == Some(u32::from(cand.icon_id)))
            else {
                continue;
            };
            let Some((icon_rva, icon_size)) =
                resolve_first_rsrc_leaf(reader, rsrc_base_file_offset, *icon_entry)
            else {
                continue;
            };
            if icon_size == 0 || icon_size as usize > MAX_ICON_BYTES {
                continue;
            }
            let Some(icon_file_off) = rva_to_file_offset(&sections, icon_rva, icon_size) else {
                continue;
            };
            let mut icon_bytes = vec![0u8; icon_size as usize];
            if read_at(reader, icon_file_off, &mut icon_bytes).is_none() {
                continue;
            }
            if let Some(png) = decode_rt_icon_to_png(&icon_bytes) {
                return Some(png);
            }
        }
    }

    None
}

fn rva_to_file_offset(sections: &[PeSection], rva: u32, len: u32) -> Option<u64> {
    for sec in sections {
        if rva >= sec.virtual_address {
            let rel = rva - sec.virtual_address;
            if let Some(end) = rel.checked_add(len)
                && end <= sec.size_of_raw_data
            {
                return u64::from(sec.pointer_to_raw_data).checked_add(u64::from(rel));
            }
        }
    }
    None
}

fn read_rsrc_directory<R: Read + Seek>(
    reader: &mut R,
    rsrc_base: u64,
    dir_rel_offset: u32,
) -> Option<Vec<RsrcDirEntry>> {
    let dir_off = rsrc_base.checked_add(u64::from(dir_rel_offset))?;
    let mut header = [0u8; 16];
    read_at(reader, dir_off, &mut header)?;
    let num_named = usize::from(le_u16(&header, 12)?);
    let num_id = usize::from(le_u16(&header, 14)?);
    let total = num_named.checked_add(num_id)?.min(MAX_RSRC_ENTRIES);
    if total == 0 {
        return Some(Vec::new());
    }

    let entries_off = dir_off.checked_add(16)?;
    let mut raw = vec![0u8; total * 8];
    read_at(reader, entries_off, &mut raw)?;

    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let base = i * 8;
        out.push(RsrcDirEntry {
            name_or_id: le_u32(&raw, base)?,
            offset_to_data: le_u32(&raw, base + 4)?,
        });
    }
    Some(out)
}

fn resolve_first_rsrc_leaf<R: Read + Seek>(
    reader: &mut R,
    rsrc_base: u64,
    mut entry: RsrcDirEntry,
) -> Option<(u32, u32)> {
    // Follow at most 3 levels (e.g. Name -> Language -> Data) to prevent cyclic resource trees.
    for _ in 0..3 {
        if !entry.is_subdir() {
            let data_entry_off = rsrc_base.checked_add(u64::from(entry.child_offset()))?;
            let mut leaf = [0u8; 16];
            read_at(reader, data_entry_off, &mut leaf)?;
            let rva = le_u32(&leaf, 0)?;
            let size = le_u32(&leaf, 4)?;
            return Some((rva, size));
        }
        let children = read_rsrc_directory(reader, rsrc_base, entry.child_offset())?;
        entry = *children.first()?;
    }
    None
}

fn parse_grp_icon_dir(bytes: &[u8]) -> Vec<GrpIconDirEntry> {
    if bytes.len() < 6 {
        return Vec::new();
    }
    let reserved = le_u16(bytes, 0).unwrap_or(u16::MAX);
    let res_type = le_u16(bytes, 2).unwrap_or(0);
    let count = usize::from(le_u16(bytes, 4).unwrap_or(0)).min(256);
    if reserved != 0 || res_type != 1 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 6 + i * 14;
        if off + 14 > bytes.len() {
            break;
        }
        let w = if bytes[off] == 0 {
            256
        } else {
            u32::from(bytes[off])
        };
        let h = if bytes[off + 1] == 0 {
            256
        } else {
            u32::from(bytes[off + 1])
        };
        let bit_count = le_u16(bytes, off + 6).unwrap_or(0);
        let bytes_in_res = le_u32(bytes, off + 8).unwrap_or(0);
        let icon_id = le_u16(bytes, off + 12).unwrap_or(0);
        if bytes_in_res > 0 && bytes_in_res as usize <= MAX_ICON_BYTES {
            out.push(GrpIconDirEntry {
                width: w,
                height: h,
                bit_count,
                icon_id,
            });
        }
    }
    out
}

fn score_icon_candidate(entry: GrpIconDirEntry) -> (i32, i32, i32) {
    let dim = entry.width.min(entry.height);
    // Tier 3: ideal crisp UI slot sizes 48..=64
    // Tier 2: medium-high sizes 32..=128
    // Tier 1: large 129..=256 (still crisp when scaled down)
    // Tier 0: small < 32
    let size_tier = if (48..=64).contains(&dim) {
        3
    } else if (32..=128).contains(&dim) {
        2
    } else if (129..=256).contains(&dim) {
        1
    } else {
        0
    };
    let dist_from_target = -((dim as i32 - 56).abs());
    let bpp_score = match entry.bit_count {
        0 | 32 => 32,
        other => i32::from(other),
    };
    (size_tier, bpp_score, dist_from_target)
}

fn decode_rt_icon_to_png(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > MAX_ICON_BYTES {
        return None;
    }
    if is_valid_png(bytes) {
        return Some(bytes.to_vec());
    }
    dib_icon_to_png(bytes)
}

// =============================================================================
// DIB BMP Icon -> RGBA PNG Converter (Pure Safe Rust)
// =============================================================================

/// Converts a Windows `RT_ICON` DIB BMP payload (32-bit BGRA, 24-bit BGR, or 8/4/1-bit
/// paletted + AND mask) into a standard RGBA PNG image.
pub fn dib_icon_to_png(dib: &[u8]) -> Option<Vec<u8>> {
    if dib.len() < 40 || dib.len() > MAX_ICON_BYTES {
        return None;
    }
    let header_size = le_u32(dib, 0)? as usize;
    if header_size < 40 || header_size > dib.len() {
        return None;
    }
    let raw_width = le_i32(dib, 4)?;
    let raw_height = le_i32(dib, 8)?;
    if raw_width <= 0 || raw_height == 0 {
        return None;
    }
    let width = raw_width as u32;
    let top_down = raw_height < 0;
    let abs_height = raw_height.unsigned_abs();
    // Standard ICO/RT_ICON DIBs encode biHeight = 2 * icon_height (XOR + AND mask).
    let height = abs_height / 2;
    if width == 0 || height == 0 || width > MAX_ICON_DIM || height > MAX_ICON_DIM {
        return None;
    }

    let bpp = le_u16(dib, 14)?;
    let compression = le_u32(dib, 16)?;
    if compression != 0 && !(compression == 3 && bpp == 32) {
        return None;
    }
    let colors_used = le_u32(dib, 32)?;

    let palette_entries = match bpp {
        1 | 4 | 8 => {
            let max_entries = 1usize << bpp;
            if colors_used == 0 {
                max_entries
            } else {
                (colors_used as usize).min(max_entries)
            }
        }
        24 | 32 => 0,
        _ => return None,
    };

    let palette_bytes = palette_entries.checked_mul(4)?;
    let pixel_offset = header_size.checked_add(palette_bytes)?;
    if pixel_offset > dib.len() {
        return None;
    }
    let palette = &dib[header_size..pixel_offset];

    let xor_stride = ((width as usize) * usize::from(bpp)).div_ceil(32) * 4;
    let xor_size = xor_stride.checked_mul(height as usize)?;
    let xor_end = pixel_offset.checked_add(xor_size)?;
    if xor_end > dib.len() {
        return None;
    }
    let xor_data = &dib[pixel_offset..xor_end];

    let and_stride = (width as usize).div_ceil(32) * 4;
    let and_size = and_stride.checked_mul(height as usize)?;
    let and_data = if xor_end
        .checked_add(and_size)
        .is_some_and(|e| e <= dib.len())
    {
        Some(&dib[xor_end..xor_end + and_size])
    } else {
        None
    };

    let pixel_count = (width as usize).checked_mul(height as usize)?;
    let mut rgba = vec![0u8; pixel_count.checked_mul(4)?];
    let mut any_32bit_alpha = false;

    for y in 0..height as usize {
        let src_y = if top_down {
            y
        } else {
            (height as usize) - 1 - y
        };
        let row = &xor_data[src_y * xor_stride..(src_y + 1) * xor_stride];
        let mask_row = and_data.map(|m| &m[src_y * and_stride..(src_y + 1) * and_stride]);

        for x in 0..width as usize {
            let dst = (y * (width as usize) + x) * 4;
            let mask_transparent = mask_row.is_some_and(|mr| {
                let byte = mr[x / 8];
                ((byte >> (7 - (x % 8))) & 1) != 0
            });

            match bpp {
                32 => {
                    let b = row[x * 4];
                    let g = row[x * 4 + 1];
                    let r = row[x * 4 + 2];
                    let a = row[x * 4 + 3];
                    if a != 0 {
                        any_32bit_alpha = true;
                    }
                    rgba[dst] = r;
                    rgba[dst + 1] = g;
                    rgba[dst + 2] = b;
                    rgba[dst + 3] = a;
                }
                24 => {
                    let b = row[x * 3];
                    let g = row[x * 3 + 1];
                    let r = row[x * 3 + 2];
                    rgba[dst] = r;
                    rgba[dst + 1] = g;
                    rgba[dst + 2] = b;
                    rgba[dst + 3] = if mask_transparent { 0 } else { 255 };
                }
                8 | 4 | 1 => {
                    let idx = match bpp {
                        8 => usize::from(row[x]),
                        4 => {
                            let byte = row[x / 2];
                            usize::from(if x % 2 == 0 { byte >> 4 } else { byte & 0x0F })
                        }
                        1 => usize::from((row[x / 8] >> (7 - (x % 8))) & 1),
                        _ => 0,
                    };
                    let (r, g, b) = if idx < palette_entries {
                        let p = idx * 4;
                        (palette[p + 2], palette[p + 1], palette[p])
                    } else {
                        (0, 0, 0)
                    };
                    rgba[dst] = r;
                    rgba[dst + 1] = g;
                    rgba[dst + 2] = b;
                    rgba[dst + 3] = if mask_transparent { 0 } else { 255 };
                }
                _ => return None,
            }
        }
    }

    // Some legacy 32-bit DIB icons leave the alpha channel zeroed and rely on the 1-bpp AND mask.
    if bpp == 32 && !any_32bit_alpha {
        for y in 0..height as usize {
            let src_y = if top_down {
                y
            } else {
                (height as usize) - 1 - y
            };
            let mask_row = and_data.map(|m| &m[src_y * and_stride..(src_y + 1) * and_stride]);
            for x in 0..width as usize {
                let dst = (y * (width as usize) + x) * 4;
                let mask_transparent = mask_row.is_some_and(|mr| {
                    let byte = mr[x / 8];
                    ((byte >> (7 - (x % 8))) & 1) != 0
                });
                rgba[dst + 3] = if mask_transparent { 0 } else { 255 };
            }
        }
    }

    encode_rgba_png(width, height, &rgba)
}

/// Encodes an RGBA8 pixel buffer (`width * height * 4` bytes) into a valid PNG image
/// using pure safe Rust (uncompressed stored-block zlib/DEFLATE + IEEE CRC-32 + Adler-32).
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || width > MAX_ICON_DIM || height > MAX_ICON_DIM {
        return None;
    }
    let row_bytes = (width as usize).checked_mul(4)?;
    let expected_len = row_bytes.checked_mul(height as usize)?;
    if rgba.len() != expected_len {
        return None;
    }

    // Build filtered scanlines (filter type 0 = None per row).
    let raw_len = (row_bytes + 1).checked_mul(height as usize)?;
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..height as usize {
        raw.push(0u8);
        let start = y * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    let zlib = encode_zlib_stored(&raw);

    let mut png = Vec::with_capacity(64 + zlib.len());
    png.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    write_png_chunk(&mut png, *b"IHDR", &ihdr);
    write_png_chunk(&mut png, *b"IDAT", &zlib);
    write_png_chunk(&mut png, *b"IEND", &[]);

    if png.len() > MAX_ICON_BYTES {
        return None;
    }
    Some(png)
}

fn encode_zlib_stored(data: &[u8]) -> Vec<u8> {
    let block_count = data.len().div_ceil(65535).max(1);
    let mut out = Vec::with_capacity(2 + data.len() + block_count * 5 + 4);
    // Standard zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (fastest, valid FCHECK).
    out.push(0x78);
    out.push(0x01);

    if data.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(65535);
            let is_last = offset + chunk_len == data.len();
            out.push(if is_last { 0x01 } else { 0x00 });
            let len_u16 = chunk_len as u16;
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&(!len_u16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    let adler = adler32(data);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_two_slices(&chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

fn crc32_two_slices(a: &[u8], b: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in a.iter().chain(b.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

// =============================================================================
// Binary Reading Helpers
// =============================================================================

fn read_at<R: Read + Seek>(reader: &mut R, offset: u64, buf: &mut [u8]) -> Option<()> {
    reader.seek(SeekFrom::Start(offset)).ok()?;
    reader.read_exact(buf).ok()?;
    Some(())
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructs a minimal valid PE32+ image with a `.rsrc` section containing
    /// one `RT_GROUP_ICON` and one or more `RT_ICON` payloads for unit testing.
    fn build_synthetic_pe(icons: &[(u16, u8, u8, u16, Vec<u8>)]) -> Vec<u8> {
        let e_lfanew: u32 = 0x80;
        let rsrc_rva: u32 = 0x2000;
        let rsrc_file_off: u32 = 0x400;

        // Build `.rsrc` bytes relative to rsrc_base = 0.
        // Layout:
        //   0x000: Root dir (2 ID entries: RT_ICON=3, RT_GROUP_ICON=14) => 16 + 16 = 32 bytes
        //   0x020: RT_ICON level-2 dir (N entries) => 16 + 8*N
        //   next:  RT_GROUP_ICON level-2 dir (1 entry: ID=1) => 24 bytes
        //   next:  level-3 lang dirs (N + 1 dirs, each 24 bytes)
        //   next:  IMAGE_RESOURCE_DATA_ENTRY leaves (N + 1 leaves, each 16 bytes)
        //   next:  payloads (GRPICONDIR + each icon payload)
        let n = icons.len();
        let root_off = 0u32;
        let rt_icon_dir_off = root_off + 32;
        let rt_grp_dir_off = rt_icon_dir_off + 16 + (n as u32) * 8;
        let lang_dirs_off = rt_grp_dir_off + 24;
        let leaves_off = lang_dirs_off + ((n + 1) as u32) * 24;
        let mut payload_cursor = leaves_off + ((n + 1) as u32) * 16;

        // Build GRPICONDIR payload
        let mut grp_payload = Vec::new();
        grp_payload.extend_from_slice(&0u16.to_le_bytes()); // reserved
        grp_payload.extend_from_slice(&1u16.to_le_bytes()); // type = icon
        grp_payload.extend_from_slice(&(n as u16).to_le_bytes());
        for (id, w, h, bpp, data) in icons {
            grp_payload.push(*w);
            grp_payload.push(*h);
            grp_payload.push(0); // color count
            grp_payload.push(0); // reserved
            grp_payload.extend_from_slice(&1u16.to_le_bytes()); // planes
            grp_payload.extend_from_slice(&bpp.to_le_bytes());
            grp_payload.extend_from_slice(&(data.len() as u32).to_le_bytes());
            grp_payload.extend_from_slice(&id.to_le_bytes());
        }

        let mut leaf_specs: Vec<(u32, u32)> = Vec::new(); // (rel_off_in_rsrc, len)
        for (_, _, _, _, data) in icons {
            leaf_specs.push((payload_cursor, data.len() as u32));
            payload_cursor += data.len() as u32;
        }
        // Last leaf is GRPICONDIR
        leaf_specs.push((payload_cursor, grp_payload.len() as u32));
        payload_cursor += grp_payload.len() as u32;

        let mut rsrc = vec![0u8; payload_cursor as usize];

        let write_dir_hdr = |buf: &mut [u8], off: usize, id_count: u16| {
            buf[off + 14..off + 16].copy_from_slice(&id_count.to_le_bytes());
        };
        let write_dir_entry =
            |buf: &mut [u8], off: usize, id: u32, child_off: u32, is_dir: bool| {
                buf[off..off + 4].copy_from_slice(&id.to_le_bytes());
                let val = if is_dir {
                    child_off | 0x8000_0000
                } else {
                    child_off
                };
                buf[off + 4..off + 8].copy_from_slice(&val.to_le_bytes());
            };

        // Root dir
        write_dir_hdr(&mut rsrc, root_off as usize, 2);
        write_dir_entry(
            &mut rsrc,
            root_off as usize + 16,
            RT_ICON,
            rt_icon_dir_off,
            true,
        );
        write_dir_entry(
            &mut rsrc,
            root_off as usize + 24,
            RT_GROUP_ICON,
            rt_grp_dir_off,
            true,
        );

        // RT_ICON level-2 dir
        write_dir_hdr(&mut rsrc, rt_icon_dir_off as usize, n as u16);
        for (idx, (id, _, _, _, _)) in icons.iter().enumerate() {
            let lang_off = lang_dirs_off + (idx as u32) * 24;
            write_dir_entry(
                &mut rsrc,
                rt_icon_dir_off as usize + 16 + idx * 8,
                u32::from(*id),
                lang_off,
                true,
            );
            let leaf_off = leaves_off + (idx as u32) * 16;
            write_dir_hdr(&mut rsrc, lang_off as usize, 1);
            write_dir_entry(&mut rsrc, lang_off as usize + 16, 1033, leaf_off, false);
        }

        // RT_GROUP_ICON level-2 dir
        write_dir_hdr(&mut rsrc, rt_grp_dir_off as usize, 1);
        let grp_lang_off = lang_dirs_off + (n as u32) * 24;
        write_dir_entry(
            &mut rsrc,
            rt_grp_dir_off as usize + 16,
            1,
            grp_lang_off,
            true,
        );
        let grp_leaf_off = leaves_off + (n as u32) * 16;
        write_dir_hdr(&mut rsrc, grp_lang_off as usize, 1);
        write_dir_entry(
            &mut rsrc,
            grp_lang_off as usize + 16,
            1033,
            grp_leaf_off,
            false,
        );

        // Leaves
        for (idx, (rel_off, len)) in leaf_specs.iter().enumerate() {
            let off = leaves_off as usize + idx * 16;
            let data_rva = rsrc_rva + *rel_off;
            rsrc[off..off + 4].copy_from_slice(&data_rva.to_le_bytes());
            rsrc[off + 4..off + 8].copy_from_slice(&len.to_le_bytes());
        }

        // Payloads
        for (idx, (_, _, _, _, data)) in icons.iter().enumerate() {
            let off = leaf_specs[idx].0 as usize;
            rsrc[off..off + data.len()].copy_from_slice(data);
        }
        let grp_off = leaf_specs[n].0 as usize;
        rsrc[grp_off..grp_off + grp_payload.len()].copy_from_slice(&grp_payload);

        // Assemble full PE32+ file
        let total_size = rsrc_file_off as usize + rsrc.len();
        let mut pe = vec![0u8; total_size];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());

        let pe_off = e_lfanew as usize;
        pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        let opt_size: u16 = 240;
        pe[pe_off + 20..pe_off + 22].copy_from_slice(&opt_size.to_le_bytes());

        let opt_off = pe_off + 24;
        pe[opt_off..opt_off + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        pe[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes()); // num RVA & sizes
        // DataDirectory[2] = Resource table
        pe[opt_off + 112 + 16..opt_off + 112 + 20].copy_from_slice(&rsrc_rva.to_le_bytes());
        pe[opt_off + 112 + 20..opt_off + 112 + 24]
            .copy_from_slice(&(rsrc.len() as u32).to_le_bytes());

        // Section header `.rsrc`
        let sec_off = opt_off + usize::from(opt_size);
        pe[sec_off..sec_off + 5].copy_from_slice(b".rsrc");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&(rsrc.len() as u32).to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&rsrc_rva.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&(rsrc.len() as u32).to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&rsrc_file_off.to_le_bytes());

        pe[rsrc_file_off as usize..].copy_from_slice(&rsrc);
        pe
    }

    fn build_32bit_dib_icon(width: u32, height: u32, bgra: [u8; 4]) -> Vec<u8> {
        let mut dib = vec![0u8; 40];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&(width as i32).to_le_bytes());
        dib[8..12].copy_from_slice(&((height * 2) as i32).to_le_bytes()); // 2x height for XOR+AND
        dib[12..14].copy_from_slice(&1u16.to_le_bytes()); // planes
        dib[14..16].copy_from_slice(&32u16.to_le_bytes()); // 32 bpp
        for _ in 0..(width * height) {
            dib.extend_from_slice(&bgra);
        }
        let and_stride = (width as usize).div_ceil(32) * 4;
        dib.extend_from_slice(&vec![0u8; and_stride * height as usize]);
        dib
    }

    fn build_24bit_dib_icon(width: u32, height: u32, bgr: [u8; 3]) -> Vec<u8> {
        let mut dib = vec![0u8; 40];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&(width as i32).to_le_bytes());
        dib[8..12].copy_from_slice(&((height * 2) as i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&24u16.to_le_bytes());
        let xor_stride = ((width as usize) * 24).div_ceil(32) * 4;
        for _ in 0..height {
            let mut row = vec![0u8; xor_stride];
            for x in 0..width as usize {
                row[x * 3] = bgr[0];
                row[x * 3 + 1] = bgr[1];
                row[x * 3 + 2] = bgr[2];
            }
            dib.extend_from_slice(&row);
        }
        let and_stride = (width as usize).div_ceil(32) * 4;
        dib.extend_from_slice(&vec![0u8; and_stride * height as usize]);
        dib
    }

    #[test]
    fn pe_extractor_prefers_48_64_embedded_png_icon() {
        let png16 = encode_rgba_png(16, 16, &vec![0x11; 16 * 16 * 4]).unwrap();
        let png48 = encode_rgba_png(48, 48, &vec![0x48; 48 * 48 * 4]).unwrap();
        let png256 = encode_rgba_png(64, 64, &vec![0x64; 64 * 64 * 4]).unwrap();

        let pe = build_synthetic_pe(&[
            (1, 16, 16, 32, png16),
            (2, 48, 48, 32, png48.clone()),
            (3, 0, 0, 32, png256), // 0x0 == 256x256
        ]);

        let extracted = extract_pe_icon_png(&pe).expect("should extract best icon");
        assert_eq!(
            extracted, png48,
            "48x48 icon should outrank 16x16 and 256x256"
        );
    }

    #[test]
    fn pe_extractor_converts_32bit_and_24bit_dib_icons_to_valid_png() {
        let dib32 = build_32bit_dib_icon(48, 48, [0xAA, 0xBB, 0xCC, 0xFF]);
        let pe32 = build_synthetic_pe(&[(10, 48, 48, 32, dib32)]);
        let png32 = extract_pe_icon_png(&pe32).expect("32-bit DIB must convert to PNG");
        assert!(is_valid_png(&png32));
        // Verify IHDR width=48, height=48
        assert_eq!(&png32[16..20], &48u32.to_be_bytes());
        assert_eq!(&png32[20..24], &48u32.to_be_bytes());

        let dib24 = build_24bit_dib_icon(32, 32, [0x10, 0x20, 0x30]);
        let pe24 = build_synthetic_pe(&[(11, 32, 32, 24, dib24)]);
        let png24 = extract_pe_icon_png(&pe24).expect("24-bit DIB must convert to PNG");
        assert!(is_valid_png(&png24));
        assert_eq!(&png24[16..20], &32u32.to_be_bytes());
        assert_eq!(&png24[20..24], &32u32.to_be_bytes());
    }

    #[test]
    fn disk_cache_hits_and_invalidates_on_exe_change() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("icon-cache");
        let exe_path = tmp.path().join("sample.exe");

        let png_a = encode_rgba_png(48, 48, &vec![0xAA; 48 * 48 * 4]).unwrap();
        let pe_a = build_synthetic_pe(&[(1, 48, 48, 32, png_a.clone())]);
        std::fs::write(&exe_path, &pe_a).unwrap();

        let first = extract_icon_from_exe(&exe_path, &cache_dir).expect("first extract");
        assert!(first.starts_with("data:image/png;base64,"));
        let expected_a = encode_data_url(IconFormat::Png, &png_a);
        assert_eq!(first, expected_a);

        // Verify cache file exists on disk
        let cached_files: Vec<_> = std::fs::read_dir(&cache_dir).unwrap().flatten().collect();
        assert_eq!(cached_files.len(), 1);

        // Overwrite cached png with a different valid PNG (without changing exe size/mtime) -> cache hit!
        let sentinel_png = encode_rgba_png(16, 16, &vec![0x55; 16 * 16 * 4]).unwrap();
        std::fs::write(cached_files[0].path(), &sentinel_png).unwrap();
        let hit = extract_icon_from_exe(&exe_path, &cache_dir).expect("cache hit");
        assert_eq!(hit, encode_data_url(IconFormat::Png, &sentinel_png));

        // Now change the exe file (different size -> different cache key -> cache invalidated!)
        let png_b = encode_rgba_png(64, 64, &vec![0xBB; 64 * 64 * 4]).unwrap();
        let pe_b = build_synthetic_pe(&[(1, 64, 64, 32, png_b.clone())]);
        assert_ne!(pe_a.len(), pe_b.len());
        std::fs::write(&exe_path, &pe_b).unwrap();

        let invalidated = extract_icon_from_exe(&exe_path, &cache_dir).expect("re-extracted");
        assert_eq!(invalidated, encode_data_url(IconFormat::Png, &png_b));
    }

    #[test]
    fn msix_manifest_logo_resolves_qualified_scale_and_targetsize_assets() {
        let tmp = tempfile::tempdir().unwrap();
        let assets = tmp.path().join("Assets");
        std::fs::create_dir_all(&assets).unwrap();

        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Properties>
    <Logo>Assets\StoreLogo.png</Logo>
  </Properties>
  <Applications>
    <Application Id="App" Executable="app\Codex.exe">
      <uap:VisualElements DisplayName="Codex" Square44x44Logo="Assets\Square44x44Logo.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(tmp.path().join("AppxManifest.xml"), manifest).unwrap();

        let png = encode_rgba_png(48, 48, &vec![0x77; 48 * 48 * 4]).unwrap();
        std::fs::write(assets.join("Square44x44Logo.scale-100.png"), &png).unwrap();
        let target48 = assets.join("Square44x44Logo.targetsize-48_altform-unplated.png");
        std::fs::write(&target48, &png).unwrap();
        std::fs::write(assets.join("Square44x44Logo.targetsize-16.png"), &png).unwrap();

        let resolved = find_msix_manifest_logo(tmp.path()).expect("should find MSIX logo");
        assert_eq!(resolved, target48);
    }

    #[test]
    fn linux_desktop_icon_resolves_png_and_svg_and_encodes_data_url() {
        let tmp = tempfile::tempdir().unwrap();
        let desktop_dir = tmp.path().join("applications");
        let icon_dir = tmp.path().join("icons");
        let cache_dir = tmp.path().join("icon-cache");
        std::fs::create_dir_all(&desktop_dir).unwrap();
        std::fs::create_dir_all(icon_dir.join("hicolor/64x64/apps")).unwrap();
        std::fs::create_dir_all(icon_dir.join("hicolor/scalable/apps")).unwrap();

        // PNG icon via hicolor
        let png = encode_rgba_png(64, 64, &vec![0x22; 64 * 64 * 4]).unwrap();
        let code_png = icon_dir.join("hicolor/64x64/apps/visual-studio-code.png");
        std::fs::write(&code_png, &png).unwrap();
        std::fs::write(
            desktop_dir.join("code.desktop"),
            "[Desktop Entry]\nName=VS Code\nExec=/usr/bin/code --new-window %F\nIcon=visual-studio-code\n",
        )
        .unwrap();

        let resolved_png = resolve_linux_desktop_icon(
            Some(Path::new("/usr/bin/code")),
            "vscode",
            "VS Code",
            std::slice::from_ref(&desktop_dir),
            std::slice::from_ref(&icon_dir),
        )
        .expect("should resolve hicolor PNG");
        assert_eq!(resolved_png, code_png);
        let url_png = load_image_file_cached(&resolved_png, &cache_dir).unwrap();
        assert!(url_png.starts_with("data:image/png;base64,"));

        // SVG icon via scalable
        let svg_path = icon_dir.join("hicolor/scalable/apps/cursor.svg");
        std::fs::write(
            &svg_path,
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
        )
        .unwrap();
        std::fs::write(
            desktop_dir.join("cursor.desktop"),
            "[Desktop Entry]\nName=Cursor\nExec=/opt/cursor/cursor %U\nIcon=cursor\n",
        )
        .unwrap();

        let resolved_svg = resolve_linux_desktop_icon(
            Some(Path::new("/opt/cursor/cursor")),
            "cursor",
            "Cursor",
            std::slice::from_ref(&desktop_dir),
            std::slice::from_ref(&icon_dir),
        )
        .expect("should resolve scalable SVG");
        assert_eq!(resolved_svg, svg_path);
        let url_svg = load_image_file_cached(&resolved_svg, &cache_dir).unwrap();
        assert!(url_svg.starts_with("data:image/svg+xml;base64,"));
    }

    #[test]
    fn linux_default_dirs_include_flatpak_snap_and_xdg_roots() {
        let home = Path::new("/home/alice");
        let desktop_dirs = default_linux_desktop_dirs_from(
            Some(home),
            None,
            Some("/usr/share:/nix/var/nix/profiles/default/share:relative/ignored"),
        );
        assert!(desktop_dirs.contains(&home.join(".local/share/applications")));
        assert!(
            desktop_dirs.contains(&home.join(".local/share/flatpak/exports/share/applications"))
        );
        assert!(desktop_dirs.contains(&PathBuf::from(
            "/var/lib/flatpak/exports/share/applications"
        )));
        assert!(desktop_dirs.contains(&PathBuf::from("/var/lib/snapd/desktop/applications")));
        assert!(desktop_dirs.contains(&PathBuf::from("/usr/share/applications")));
        assert!(desktop_dirs.contains(&PathBuf::from(
            "/nix/var/nix/profiles/default/share/applications"
        )));
        assert!(
            !desktop_dirs
                .iter()
                .any(|p| p.to_string_lossy().contains("relative"))
        );

        let icon_dirs = default_linux_icon_dirs_from(
            Some(home),
            Some(Path::new("/home/alice/.xdg-data")),
            Some("/opt/share"),
        );
        assert!(icon_dirs.contains(&PathBuf::from("/home/alice/.xdg-data/icons")));
        assert!(icon_dirs.contains(&home.join(".local/share/flatpak/exports/share/icons")));
        assert!(icon_dirs.contains(&PathBuf::from("/var/lib/flatpak/exports/share/icons")));
        assert!(icon_dirs.contains(&PathBuf::from("/var/lib/snapd/desktop/icons")));
        assert!(icon_dirs.contains(&PathBuf::from("/usr/share/icons")));
        assert!(icon_dirs.contains(&PathBuf::from("/usr/share/pixmaps")));
        assert!(icon_dirs.contains(&PathBuf::from("/opt/share/icons")));
        assert!(icon_dirs.contains(&PathBuf::from("/opt/share/pixmaps")));
        assert!(icon_dirs.contains(&PathBuf::from("/snap")));
    }

    #[test]
    fn linux_desktop_icon_resolves_flatpak_snap_appimage_and_rejects_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let png = encode_rgba_png(64, 64, &vec![0x33; 64 * 64 * 4]).unwrap();
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";

        // 1. Flatpak exported .desktop (`Exec=/usr/bin/flatpak run ... com.vscodium.codium`)
        //    resolving into user/system flatpak exports/share/icons/hicolor/128x128/apps/
        let fp_desktop_dir = tmp.path().join("flatpak/exports/share/applications");
        let fp_icon_dir = tmp.path().join("flatpak/exports/share/icons");
        std::fs::create_dir_all(&fp_desktop_dir).unwrap();
        std::fs::create_dir_all(fp_icon_dir.join("hicolor/128x128/apps")).unwrap();
        let fp_icon = fp_icon_dir.join("hicolor/128x128/apps/com.vscodium.codium.png");
        std::fs::write(&fp_icon, &png).unwrap();
        std::fs::write(
            fp_desktop_dir.join("com.vscodium.codium.desktop"),
            "[Desktop Entry]\nName=VSCodium\nExec=/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=codium --file-forwarding com.vscodium.codium @@ %F @@\nIcon=com.vscodium.codium\nX-Flatpak=com.vscodium.codium\n",
        )
        .unwrap();

        let resolved_fp = resolve_linux_desktop_icon(
            Some(Path::new(
                "/var/lib/flatpak/exports/bin/com.vscodium.codium",
            )),
            "vscodium",
            "VSCodium",
            std::slice::from_ref(&fp_desktop_dir),
            std::slice::from_ref(&fp_icon_dir),
        )
        .expect("should resolve Flatpak icon via flatpak run / X-Flatpak");
        assert_eq!(resolved_fp, fp_icon);

        // 2. Snap .desktop with `${SNAP}/meta/gui/...` placeholder and `/var/lib/snapd/desktop/icons`
        let snap_desktop_dir = tmp.path().join("var/lib/snapd/desktop/applications");
        let snap_desktop_icons = tmp.path().join("var/lib/snapd/desktop/icons");
        let snap_root = tmp.path().join("snap");
        std::fs::create_dir_all(&snap_desktop_dir).unwrap();
        std::fs::create_dir_all(&snap_desktop_icons).unwrap();
        std::fs::create_dir_all(snap_root.join("code/current/meta/gui")).unwrap();
        let snap_gui_icon = snap_root.join("code/current/meta/gui/com.visualstudio.code.png");
        std::fs::write(&snap_gui_icon, &png).unwrap();
        std::fs::write(
            snap_desktop_dir.join("code_code.desktop"),
            "[Desktop Entry]\nX-SnapInstanceName=code\nName=Visual Studio Code\nExec=env BAMF_DESKTOP_FILE_HINT=/var/lib/snapd/desktop/applications/code_code.desktop /snap/bin/code %F\nIcon=${SNAP}/meta/gui/com.visualstudio.code.png\n",
        )
        .unwrap();

        let snap_icon_dirs = vec![snap_desktop_icons.clone(), snap_root.clone()];
        let resolved_snap = resolve_linux_desktop_icon(
            Some(Path::new("/snap/bin/code")),
            "vscode",
            "VS Code",
            std::slice::from_ref(&snap_desktop_dir),
            &snap_icon_dirs,
        )
        .expect("should resolve Snap ${SNAP}/meta/gui icon");
        assert_eq!(resolved_snap, snap_gui_icon);

        // 2b. Snap fallback without .desktop file resolving `/snap/<snap>/current/meta/gui/icon.svg`
        std::fs::create_dir_all(snap_root.join("windsurf/current/meta/gui")).unwrap();
        let snap_fallback_icon = snap_root.join("windsurf/current/meta/gui/icon.svg");
        std::fs::write(&snap_fallback_icon, svg).unwrap();
        let resolved_snap_fallback = resolve_linux_desktop_icon(
            Some(Path::new("/snap/bin/windsurf")),
            "windsurf",
            "Windsurf",
            &[],
            &snap_icon_dirs,
        )
        .expect("should resolve Snap meta/gui fallback icon without .desktop");
        assert_eq!(resolved_snap_fallback, snap_fallback_icon);

        // 2c. Snap `/var/lib/snapd/desktop/icons` flat icon lookup
        let snapd_flat_icon = snap_desktop_icons.join("antigravity.png");
        std::fs::write(&snapd_flat_icon, &png).unwrap();
        std::fs::write(
            snap_desktop_dir.join("antigravity_antigravity.desktop"),
            "[Desktop Entry]\nX-SnapInstanceName=antigravity\nName=Antigravity\nExec=/snap/bin/antigravity %U\nIcon=antigravity\n",
        )
        .unwrap();
        let resolved_snapd_icon = resolve_linux_desktop_icon(
            Some(Path::new("/snap/bin/antigravity")),
            "google-antigravity",
            "Google Antigravity",
            std::slice::from_ref(&snap_desktop_dir),
            &snap_icon_dirs,
        )
        .expect("should resolve icon from /var/lib/snapd/desktop/icons");
        assert_eq!(resolved_snapd_icon, snapd_flat_icon);

        // 3. AppImage sidecar icon without .desktop file
        let appimage_dir = tmp.path().join("Applications");
        std::fs::create_dir_all(&appimage_dir).unwrap();
        let appimage_exe = appimage_dir.join("Cursor-0.45.2-x86_64.AppImage");
        std::fs::write(&appimage_exe, b"fake-appimage").unwrap();
        let sidecar_icon = appimage_dir.join("cursor.png");
        std::fs::write(&sidecar_icon, &png).unwrap();

        let resolved_appimage =
            resolve_linux_desktop_icon(Some(&appimage_exe), "cursor", "Cursor", &[], &[])
                .expect("should resolve AppImage sidecar icon");
        assert_eq!(resolved_appimage, sidecar_icon);

        // 4. Path traversal in Icon= (both relative and ${SNAP}/.. and absolute with ..) is rejected
        let evil_desktop_dir = tmp.path().join("evil-desktop");
        std::fs::create_dir_all(&evil_desktop_dir).unwrap();
        let secret_png = tmp.path().join("secret.png");
        std::fs::write(&secret_png, &png).unwrap();
        let traversal_abs = evil_desktop_dir.join("../secret.png");
        std::fs::write(
            evil_desktop_dir.join("evil-rel.desktop"),
            "[Desktop Entry]\nName=EvilRel\nExec=/usr/bin/evilrel\nIcon=../secret.png\n",
        )
        .unwrap();
        std::fs::write(
            evil_desktop_dir.join("evil-snap.desktop"),
            "[Desktop Entry]\nX-SnapInstanceName=code\nName=EvilSnap\nExec=/snap/bin/code\nIcon=${SNAP}/../../secret.png\n",
        )
        .unwrap();
        std::fs::write(
            evil_desktop_dir.join("evil-abs.desktop"),
            format!(
                "[Desktop Entry]\nName=EvilAbs\nExec=/usr/bin/evilabs\nIcon={}\n",
                traversal_abs.display()
            ),
        )
        .unwrap();

        assert!(
            resolve_linux_desktop_icon(
                Some(Path::new("/usr/bin/evilrel")),
                "evilrel",
                "EvilRel",
                std::slice::from_ref(&evil_desktop_dir),
                std::slice::from_ref(&fp_icon_dir),
            )
            .is_none()
        );
        assert!(
            resolve_linux_desktop_icon(
                Some(Path::new("/snap/bin/evilcode")),
                "evilcode",
                "EvilSnap",
                std::slice::from_ref(&evil_desktop_dir),
                &snap_icon_dirs,
            )
            .is_none()
        );
        assert!(
            resolve_linux_desktop_icon(
                Some(Path::new("/usr/bin/evilabs")),
                "evilabs",
                "EvilAbs",
                std::slice::from_ref(&evil_desktop_dir),
                &[],
            )
            .is_none()
        );
    }

    #[test]
    fn corrupt_or_non_pe_files_return_none_cleanly() {
        assert!(extract_pe_icon_png(b"").is_none());
        assert!(extract_pe_icon_png(b"not a pe file").is_none());
        assert!(extract_pe_icon_png(b"MZ\x00\x00truncated").is_none());
        assert!(dib_icon_to_png(b"too short").is_none());
    }
}
