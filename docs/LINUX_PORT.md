# Порт AgentAIProxy на Linux

Эта ветка (`linux`) синхронизирована с `main` (`v0.6.3`) и содержит нативную сборку Linux-клиента (`x86_64`) без эмуляторов и без патчей сторонних бинарников.

## Статус адаптации по крейтам

| Крейт | Windows | Linux (`v0.6.3-linux.1`) |
| --- | --- | --- |
| `crates/core` | DPAPI, `%APPDATA%` / `%LOCALAPPDATA%`, `JobObject` | `ChaCha20Poly1305` с ключом `.secret.key` (`0600`), XDG (`$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `/var/lib/AgentAIProxy`), `KillOnDropJob` через `SIGKILL` |
| `crates/net-engine` | Tokio + Xray + Wireproxy | Общий код (изоляция туннеля, точечные ИИ-домены, дедупликация логов), временный конфиг `wireproxy` с правами `0600` |
| `crates/dns-engine` | DoH/DoT/DoQ/UDP + Windows NRPT | DoH/DoT/DoQ/UDP + `systemd-resolved` (`resolvectl` только на `agentaiproxy0` с `default-route false` + `flush-caches`), безопасный fallback `/etc/resolv.conf` без поломки symlink-менеджеров |
| `crates/wintun-engine` | Wintun DLL + Fake-IP `198.18.0.0/15` | Ядерный `/dev/net/tun` (`agentaiproxy0`, `IFF_TUN \| IFF_NO_PI`), `ip addr/link/route`, `SO_BINDTODEVICE` для bypass-трафика, кэшированный PID lookup (`/proc/net/tcp`), авто-исключение Linux-браузеров |
| `crates/elevated-helper` | Named Pipe + SDDL + UAC | Unix Domain Socket (`/tmp/agent-ai-proxy-elevated-<pid>.sock`) + проверка `peer_cred().uid()` + `pkexec` |
| `crates/shim` | `agent-ai-shim.exe` | `agent-ai-shim` без `.exe`, ожидание родителя через `kill(pid, 0)`, `chmod 0755` при обновлении |
| `crates/app-manager` | Registry PAC, `.lnk`, `.cmd`, Appx, CredMan | `gsettings` (GNOME с сохранением/восстановлением) / `kwriteconfig` + DBus KIO reload (KDE), `environment.d` + `systemctl --user unset-environment`, `~/.config/autostart/*.desktop`, POSIX shims |
| `crates/desktop` | Tauri v2 (WebView2, Mica, `WM_ENDSESSION`) | Tauri v2 (WebKitGTK, tray, `flock` single-instance, async-signal-safe self-pipe `SIGTERM`/`SIGINT`/`SIGHUP`, `zenity`/`kdialog`, `.tar.gz`/`.zip`, фоновая проверка обновлений) |

## Автопоиск ИИ-программ на Linux

Сканер автоматически ищет установленные официальные ИИ-клиенты и CLI в:
- `$PATH`, `/usr/bin`, `/usr/local/bin`, `/snap/bin`, `/var/lib/flatpak/exports/bin`, `~/.local/share/flatpak/exports/bin`, `~/.local/bin`, `/opt/<app>/`
- `~/Applications/*.AppImage` и `~/.local/bin/*.AppImage`
- менеджерах Node (`~/.nvm/versions/node/*/bin`, `~/.local/share/fnm/...`, `~/.local/share/pnpm`)
- конфигах `$XDG_CONFIG_HOME` / `~/.config/` (`Antigravity`, `Cursor`, `Code`, `Windsurf`, `VSCodium`)

Если программа установлена в нестандартную папку или как AppImage с произвольным именем, путь можно указать вручную на вкладке **«Приложения»** (или через «Добавить приложение»).

## Зависимости для сборки / запуска (Debian / Ubuntu)

Сборка:
```bash
sudo apt update
sudo apt install -y \
  build-essential pkg-config libssl-dev \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev unzip zip
```

Запуск готовой тестовой сборки (`AgentAIProxy-v0.6.3-linux-x64.tar.gz`):
```bash
sudo apt update
sudo apt install -y \
  libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 zenity
```

Опционально: `polkit` (`pkexec`) и `iproute2` (`ip`) для Split-TUN (`agentaiproxy0`) / Split-DNS (`systemd-resolved`).

## Быстрый старт и аварийное восстановление

```bash
tar -xzf AgentAIProxy-v0.6.3-linux-x64.tar.gz
cd AgentAIProxy-v0.6.3-linux-x64
./install.sh            # опционально: добавляет ярлык и иконку в меню приложений
./AgentAIProxy          # запуск
./restore-internet.sh   # аварийное офлайн-восстановление сети и DNS
./AgentAIProxy --recover --dry-run
```

## Сайдкары для Linux (`x86_64`)

- `xray-core` `v26.11.9`: `Xray-linux-64.zip` (архив SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`, бинарник `xray` SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`)
- `awg-wireproxy` `v2.1.0`: `awg-wireproxy_2.1.0_linux_amd64.tar.gz` (архив SHA-256 `aa05dbc67198b56417334e4aa8bfca73cd23ba946eb70e1c7205b2319d618311`, бинарник `wireproxy` SHA-256 `619f3e7b4aa6e9f6af38a826f30578d0e2eca9f932e93f518220884e9b7e10a6`)
- `wintun` на Linux не требуется (используется ядерный `/dev/net/tun` с интерфейсом `agentaiproxy0`).
