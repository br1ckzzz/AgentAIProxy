# План портирования AgentAIProxy на macOS

Эта ветка (`macos`) предназначена для адаптации `AgentAIProxy` под macOS (Apple Silicon `aarch64` / Intel `x86_64`).

> **Статус:** базовая ветка заложена, для сборки и проверки системных интеграций (`Keychain`, `utun`, `networksetup`, `scutil`) требуется тестирование на реальном устройстве macOS.

## Карта адаптации по крейтам

| Крейт | Windows (текущая реализация) | macOS (целевая реализация) |
| --- | --- | --- |
| `crates/core` | `SecretStore` на Windows DPAPI, `%LOCALAPPDATA%` / `%APPDATA%` | `SecretStore` через macOS Keychain (`security-framework`), пути `~/Library/Application Support/AgentAIProxy` |
| `crates/net-engine` | Кроссплатформенный (Tokio + Xray + Wireproxy) | Имена бинарников `xray` / `wireproxy` без `.exe`, права `chmod +x`, macOS-архивы сайдкаров (`arm64` / `amd64`) с SHA-256 |
| `crates/dns-engine` | DoH/DoT/DoQ/UDP (кроссплатформенный) + Windows NRPT | Split-DNS через `/etc/resolver/<domain>` или `scutil` / `networksetup` (с бэкапом и откатом) |
| `crates/wintun-engine` | Wintun DLL + Fake-IP `198.18.0.0/15` | macOS `utun` (`PF_SYSTEM` / `SYSPROTO_CONTROL`) + `route add -net 198.18.0.0/15 -interface utunX` |
| `crates/elevated-helper` | Windows Named Pipe + UAC | Unix Domain Socket + `SMAppService` / `osascript` (Administrator Privileges) |
| `crates/shim` | `agent-ai-shim.exe` | `agent-ai-shim` (Mach-O), запуск CLI/IDE с переменными прокси и атомарное обновление `.app` бандла |
| `crates/app-manager` | Поиск в Program Files / AppData, ярлыки `.lnk`, реестр `HKCU\Run` | Поиск в `/Applications`, `~/Applications`, Homebrew (`/opt/homebrew/bin`, `/usr/local/bin`); автозапуск через `LaunchAgents` (`~/Library/LaunchAgents/*.plist`); системный PAC через `networksetup -setautoproxyurl` |
| `crates/desktop` | Tauri v2 (WebView2, Windows Mica, `WM_QUERYENDSESSION`) | Tauri v2 (WKWebView, macOS vibrancy/titlebar, меню-бар, обработчики `SIGTERM`/завершения сеанса) |

## Сайдкары для macOS

- `xray-core`: `Xray-macos-arm64-v8a.zip` / `Xray-macos-64.zip`
- `awg-wireproxy`: `awg-wireproxy_2.1.0_darwin_arm64.tar.gz` / `darwin_amd64.tar.gz`
- Wintun на macOS не требуется (используется системный `utun`).
