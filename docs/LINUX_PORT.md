# Порт AgentAIProxy на Linux

Эта ветка (`linux`) синхронизирована с релизом **`v0.6.4`** и содержит нативную сборку Linux-клиента (`x86_64`) без эмуляторов и без патчей сторонних бинарников.

## Статус адаптации по крейтам

| Крейт | Windows | Linux (`v0.6.4`) |
| --- | --- | --- |
| `crates/core` | DPAPI, `%APPDATA%` / `%LOCALAPPDATA%`, `JobObject` | `ChaCha20Poly1305` с ключом `.secret.key` (`0600` до `rename`), XDG (`$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `/var/lib/AgentAIProxy`), `KillOnDropJob` через `SIGKILL`, `apply_batch` и `network_route_memory` |
| `crates/net-engine` | Tokio + Xray + Wireproxy | Общий код (маршруты по сервисам через 1 порт, изоляция туннеля, точечные ИИ-домены, `Instant`-TTL для «Весь браузер»), временный конфиг `wireproxy` с правами `0600` |
| `crates/dns-engine` | DoH/DoT/DoQ/UDP + Windows NRPT | DoH/DoT/DoQ/UDP + `systemd-resolved` (`resolvectl` только на `agentaiproxy0` с `default-route false`, корректный `revert` + `flush-caches`), безопасный fallback `/etc/resolv.conf` без поломки symlink-менеджеров |
| `crates/wintun-engine` | Wintun DLL + Fake-IP `198.18.0.0/15` | Ядерный `/dev/net/tun` (`agentaiproxy0`, `IFF_TUN \| IFF_NO_PI`), `ip addr/link/route`, `SO_BINDTODEVICE` для bypass-трафика, кэшированный PID lookup (`/proc/net/tcp`), авто-исключение Linux-браузеров, адаптивный `poll_delay_ms()` |
| `crates/elevated-helper` | Named Pipe + SDDL + UAC | Unix Domain Socket в `/run/user/<uid>/` (mode `0600`, `chown` на вызывающего UID, проверка `peer_cred().uid()`) + `pkexec` + `waitpid(WNOHANG)` + async-signal-safe self-pipe |
| `crates/shim` | `agent-ai-shim.exe` | `agent-ai-shim` без `.exe`, ожидание родителя через `kill(pid, 0)`, сохранение прав файлов и гарантированный `0755` (`+x`) на все бинарники и `.sh` при обновлении |
| `crates/app-manager` | Registry PAC, `.lnk`, `.cmd`, Appx, CredMan | `gsettings` (GNOME с сохранением/восстановлением) / `kwriteconfig` + DBus KIO reload (KDE), `environment.d` + `systemctl --user unset-environment`, `~/.config/autostart/*.desktop`, POSIX shims (`0755`), пользовательские `.desktop`-ярлыки в `~/.local/share/applications/` с сохранением `Icon=` и SHA-256 откатом, аккаунты Antigravity через Secret Service (`secret-tool`) + SQLite `state.vscdb`, диагностика конфликтов (`wg*`/`tun*`/`sing-tun`, `/etc/hosts`, `127.0.0.53` vs порт 53, polkit-агент на Hyprland/Sway/i3, Chromium DoH) |
| `crates/desktop` | Tauri v2 (WebView2, `WM_ENDSESSION`, `GetBestRoute`/`SendARP`) | Tauri v2 (WebKitGTK, tray, `flock` single-instance, память маршрутов по `/proc/net/route` + `/proc/net/arp`, маршруты по сервисам, async-signal-safe self-pipe `SIGTERM`/`SIGINT`/`SIGHUP`, `zenity`/`kdialog`, `.tar.gz`/`.zip`, гарантированный `+x` при синхронизации сайдкаров, фоновая проверка обновлений) |
| `crates/recovery` | `AgentAIProxy-Recovery.exe` (без WebView2) | `AgentAIProxy-Recovery` (автономный бинарник без WebKitGTK: остановка процессов, сброс PAC/ENV/DNS, удаление `198.18.0.0/15` и `agentaiproxy0`, `resolvectl revert`, откат бэкапов приложений, `--dry-run`, `--full-uninstall`, `--quiet`, `--json`) |

## Автопоиск ИИ-программ и ярлыки на Linux

Сканер автоматически ищет установленные официальные ИИ-клиенты и CLI в:
- `$PATH`, `/usr/bin`, `/usr/local/bin`, `/snap/bin`, `/var/lib/flatpak/exports/bin`, `~/.local/share/flatpak/exports/bin`, `~/.local/bin`, `/opt/<app>/`
- `~/Applications/*.AppImage` и `~/.local/bin/*.AppImage`
- менеджерах Node (`~/.nvm/versions/node/*/bin`, `~/.local/share/fnm/...`, `~/.local/share/pnpm`)
- конфигах `$XDG_CONFIG_HOME` / `~/.config/` (`Antigravity`, `Cursor`, `Code`, `Windsurf`, `VSCodium`)

Ярлыки `.desktop` создаются и изменяются **только** в пользовательской папке `~/.local/share/applications/` (системный `/usr/share/applications/` читается только для сохранения оригинальной иконки `Icon=` и `StartupWMClass=`), с обязательным SHA-256 бэкапом и полным откатом.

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

Запуск готовой тестовой сборки (`AgentAIProxy-v0.6.4-linux-x64.tar.gz`):
```bash
sudo apt update
sudo apt install -y \
  libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 zenity
```

Опционально:
- `polkit` (`pkexec`) и `iproute2` (`ip`) — для Split-TUN (`agentaiproxy0`) и Split-DNS (`systemd-resolved`)
- `libsecret-tools` (`secret-tool`) — для синхронизации учётных записей Antigravity Classic через GNOME Keyring / KWallet (база `state.vscdb` работает напрямую через SQLite без внешних утилит)

## Быстрый старт и аварийное восстановление

```bash
tar -xzf AgentAIProxy-v0.6.4-linux-x64.tar.gz
cd AgentAIProxy-v0.6.4-linux-x64
./install.sh                            # опционально: добавляет ярлык и иконку в меню приложений
./AgentAIProxy                          # запуск
./AgentAIProxy-Recovery --dry-run       # автономная проверка восстановления (без WebKitGTK)
./AgentAIProxy-Recovery                 # автономное восстановление сети и откат настроек
./AgentAIProxy-Recovery --full-uninstall # полный откат + удаление автозапуска
./restore-internet.sh                   # аварийный shell-скрипт (вызывает Recovery + очистку ОС)
```

## Сайдкары для Linux (`x86_64`)

- `xray-core` `v26.11.9`: `Xray-linux-64.zip` (архив SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`, бинарник `xray` SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`)
- `awg-wireproxy` `v2.1.0`: `awg-wireproxy_2.1.0_linux_amd64.tar.gz` (архив SHA-256 `aa05dbc67198b56417334e4aa8bfca73cd23ba946eb70e1c7205b2319d618311`, бинарник `wireproxy` SHA-256 `619f3e7b4aa6e9f6af38a826f30578d0e2eca9f932e93f518220884e9b7e10a6`)
- `wintun` на Linux не требуется (используется ядерный `/dev/net/tun` с интерфейсом `agentaiproxy0`).
