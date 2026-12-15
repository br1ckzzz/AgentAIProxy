# План портирования AgentAIProxy на Linux

Эта ветка (`linux`) предназначена для адаптации `AgentAIProxy` под Linux (x86_64 / arm64).

## Карта адаптации по крейтам

| Крейт | Windows (текущая реализация) | Linux (целевая реализация) |
| --- | --- | --- |
| `crates/core` | `SecretStore` на Windows DPAPI, пути `%LOCALAPPDATA%` / `%APPDATA%`, `JobObject` | `SecretStore` через Freedesktop Secret Service (`libsecret` / `keyring`) или зашифрованный локальный файл с правами `0600`, XDG (`$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`), `PR_SET_PDEATHSIG` |
| `crates/net-engine` | Кроссплатформенный (Tokio + Xray + Wireproxy) | Минимальные правки: имена бинарников `xray` / `wireproxy` без `.exe`, права `chmod +x`, Linux-архивы сайдкаров с SHA-256 |
| `crates/dns-engine` | DoH/DoT/DoQ/UDP (кроссплатформенный) + Windows NRPT | Настройка split-DNS через `systemd-resolved` (`resolvectl`) или `/etc/resolv.conf` (с бэкапом и откатом) |
| `crates/wintun-engine` | Wintun DLL + Fake-IP `198.18.0.0/15` | Linux `/dev/net/tun` (`tun` + `ip route add 198.18.0.0/15 dev ...`) |
| `crates/elevated-helper` | Windows Named Pipe + UAC | Unix Domain Socket (`/run/agent-ai-proxy/helper.sock`) + `pkexec` (Polkit) или `CAP_NET_ADMIN` |
| `crates/shim` | `agent-ai-shim.exe` | `agent-ai-shim` (ELF), запуск через `execvp` с `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`, атомарная замена бинарников при обновлении |
| `crates/app-manager` | Поиск в Program Files / AppData, ярлыки `.lnk`, реестр `HKCU\Run` | Поиск в `$PATH`, `/usr/bin`, `~/.local/bin`, `/opt`, Flatpak/Snap; `.desktop` в `~/.local/share/applications/`; автозапуск `~/.config/autostart/agentaiproxy.desktop`; системный PAC через `gsettings` (GNOME) / `kwriteconfig` (KDE) |
| `crates/desktop` | Tauri v2 (WebView2, Windows Mica, `WM_QUERYENDSESSION`) | Tauri v2 (WebKitGTK, `libayatana-appindicator3` для трея, обработчики `SIGTERM`/`SIGINT` для очистки прокси) |

## Зависимости для сборки на Linux (Debian/Ubuntu)

```bash
sudo apt update
sudo apt install -y \
  build-essential pkg-config libssl-dev \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev libsecret-1-dev
```

## Сайдкары для Linux

- `xray-core`: `Xray-linux-64.zip` / `Xray-linux-arm64-v8a.zip`
- `awg-wireproxy`: `awg-wireproxy_2.1.0_linux_amd64.tar.gz` / `arm64`
- Wintun на Linux не требуется (используется встроенный ядерный `tun`).
