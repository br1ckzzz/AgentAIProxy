# Порт AgentAIProxy на Linux

Эта ветка (`linux`) синхронизирована с релизом **`v0.7.0`** и содержит нативные сборки Linux-клиента для **`x86_64` (`linux-x64`)** и **`aarch64` (`linux-arm64`)** без эмуляторов и без патчей сторонних бинарников.

## Статус адаптации по крейтам (`v0.7.0`)

| Крейт | Windows | Linux (`v0.7.0`, `x64` + `arm64`) |
| --- | --- | --- |
| `crates/core` | DPAPI, `%APPDATA%` / `%LOCALAPPDATA%`, `JobObject`, пины `x64` | `ChaCha20Poly1305` с ключом `.secret.key` (`0600` до `rename`), XDG (`$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `/var/lib/AgentAIProxy`), `KillOnDropJob` через `SIGKILL`, `apply_batch`, `network_route_memory`, SHA-256 пины сайдкаров (`xray`, `wireproxy`, `usque v5.0.0`) отдельно для `x86_64` и `aarch64` |
| `crates/net-engine` | Tokio + `usque` + Xray + Wireproxy | Общий код: встроенный zero-config `Cloudflare WARP` через `usque v5.0.0` (MASQUE HTTP/3 Post-Quantum `X25519MLKEM768`, без `root`/`pkexec`) с автооткатом на `wireproxy` (AmneziaWG/WireGuard, `DNS = 1.1.1.1`, параллельная гонка портов) и 2-хоповый `WARP-in-WARP` (`wireproxy` + `xray`), раздельные маршруты по ИИ-сервисам (`service_dns_overrides` / `service_dpi_overrides` на одном порту `:18080`), 5-этапный «Глубокий подбор», изолированный Kill Switch по группам, `Instant`-TTL для «Весь браузер», временный конфиг `wireproxy` с правами `0600` |
| `crates/dns-engine` | DoH/DoT/DoQ/UDP + Windows NRPT | DoH/DoT/DoQ/UDP с `bootstrap_ips` и `DpiDesyncStream`, параллельная гонка Smart DNS + `systemd-resolved` (`resolvectl` только на `agentaiproxy0` с `default-route false`, корректный `revert` + `flush-caches`), безопасный fallback `/etc/resolv.conf` без поломки symlink-менеджеров |
| `crates/wintun-engine` | Wintun DLL + Fake-IP `198.18.0.0/15` | Ядерный `/dev/net/tun` (`agentaiproxy0`, `IFF_TUN \| IFF_NO_PI`), `ip addr/link/route`, `SO_BINDTODEVICE` для bypass-трафика, кэшированный PID lookup (`/proc/net/tcp`), авто-исключение Linux-браузеров, адаптивный `poll_delay_ms()` |
| `crates/elevated-helper` | Named Pipe + SDDL + UAC | Unix Domain Socket в `/run/user/<uid>/` (mode `0600`, `chown` на вызывающего UID, проверка `peer_cred().uid()`) + `pkexec` + `waitpid(WNOHANG)` + async-signal-safe self-pipe |
| `crates/shim` | `agent-ai-shim.exe` | `agent-ai-shim` без `.exe`, ожидание родителя через `kill(pid, 0)`, сохранение прав файлов и гарантированный `0755` (`+x`) на все бинарники (`usque`, `xray`, `wireproxy`, `AgentAIProxy-Recovery`) и `.sh` при обновлении |
| `crates/app-manager` | Registry PAC, `.lnk`, `.cmd`, Appx, CredMan, PE/MSIX иконки | `gsettings` (GNOME с сохранением/восстановлением) / `kwriteconfig` + DBus KIO reload (KDE), `environment.d` + `systemctl --user unset-environment`, `~/.config/autostart/*.desktop`, POSIX shims (`0755`), пользовательские `.desktop`-ярлыки в `~/.local/share/applications/` с сохранением `Icon=` и SHA-256 откатом, локальное извлечение иконок `.desktop` (включая **Flatpak**, **Snap** и **AppImage** с дисковым кэшем `data_dir/icon-cache/`), аккаунты Antigravity через Secret Service (`secret-tool`) + SQLite `state.vscdb`, строгая матрица самообновления `(OS, ARCH)` (`linux-x64` vs `linux-arm64`), диагностика конфликтов (`wg*`/`tun*`/`sing-tun`, `/etc/hosts`, `127.0.0.53` vs порт 53, polkit-агент на Hyprland/Sway/i3, Chromium DoH) |
| `crates/desktop` | Tauri v2 (WebView2, `WM_ENDSESSION`, `GetBestRoute`/`SendARP`) | Tauri v2 (WebKitGTK, единая палитра Warm Architectural Sand, Вариант A раздельных маршрутов, 5-этапный Глубокий подбор, `?` `HelpTip`, цветная 32×32 иконка трея + копирование адреса прокси через `wl-copy`/`xclip`/`xsel` с fallback-уведомлением, `power_monitor.rs` — мгновенное восстановление после `suspend`/сна без `unsafe`, фоновая очистка осиротевших `.*.prev.*`/`.part.*`/`updates/`, `flock` single-instance, память маршрутов по `/proc/net/route` + `/proc/net/arp`, async-signal-safe self-pipe `SIGTERM`/`SIGINT`/`SIGHUP`, `zenity`/`kdialog`, `.tar.gz`/`.zip`, гарантированный `+x` при синхронизации сайдкаров, фоновая проверка обновлений) |
| `crates/recovery` | `AgentAIProxy-Recovery.exe` (без WebView2) | `AgentAIProxy-Recovery` (автономный бинарник без WebKitGTK: остановка `AgentAIProxy`/`usque`/`xray`/`wireproxy`/`agent-ai-elevated-helper`, сброс PAC/ENV/DNS, удаление `198.18.0.0/15` и `agentaiproxy0`, `resolvectl revert`, откат бэкапов приложений, автоочистка старых артефактов обновлений и кэшей, `--dry-run`, `--full-uninstall`, `--quiet`, `--json`) |

## Что нового в Linux `v0.7.0`

- **Встроенный zero-config `Cloudflare WARP` (`usque v5.0.0` MASQUE HTTP/3 PQ):** работает полностью в userspace без `root`/`pkexec` и без регистрации, с автоматическим откатом на `wireproxy` (AmneziaWG/WireGuard) и 2-хоповый `WARP-in-WARP` (`wireproxy` + `xray`).
- **Нативная поддержка `linux-arm64` (`aarch64`):** нативные сборки и проверенные по SHA-256 сайдкары (`xray`, `wireproxy`, `usque`) для обеих архитектур (`x86_64` и `aarch64`), строгая проверка архитектуры в автообновляторе.
- **Единый интерфейс Warm Architectural Sand + Вариант A + Глубокий подбор:** средне-тоновая палитра, подсказки `?` (`HelpTip`) с защитой от переполнения на WebKitGTK, раздельная маршрутизация по 4 ИИ-группам в «Простом» и «Расширенном» режимах на одном порту `:18080`, 5-этапный «Глубокий подбор» с автосборкой гибрида и нативные Linux-формулировки (без `UAC`/`DPAPI`/`NRPT`/`HKCU`/`WinDivert`).
- **Иконки `.desktop` для Flatpak / Snap / AppImage:** автоматическое локальное извлечение иконок приложений из XDG/Flatpak/Snap каталогов с дисковым кэшем и безопасным fallback на монограмму.
- **Трей, буфер обмена и выход из сна:** цветной статус трея, пункт «Скопировать адрес прокси (`127.0.0.1:<порт>`)» через `wl-copy` (Wayland) → `xclip` → `xsel` (X11), кроссплатформенный `power_monitor` (сброс зависших сокетов и проверка маршрута сразу после `systemctl suspend`), автоматическая уборка старых артефактов обновлений в приложении и `AgentAIProxy-Recovery --full-uninstall`.

## Автопоиск ИИ-программ и ярлыки на Linux

Сканер автоматически ищет установленные официальные ИИ-клиенты и CLI в:
- `$PATH`, `/usr/bin`, `/usr/local/bin`, `/snap/bin`, `/var/lib/flatpak/exports/bin`, `~/.local/share/flatpak/exports/bin`, `~/.local/bin`, `/opt/<app>/`
- `~/Applications/*.AppImage` и `~/.local/bin/*.AppImage`
- менеджерах Node (`~/.nvm/versions/node/*/bin`, `~/.local/share/fnm/...`, `~/.local/share/pnpm`)
- конфигах `$XDG_CONFIG_HOME` / `~/.config/` (`Antigravity`, `Cursor`, `Code`, `Windsurf`, `VSCodium`)

Ярлыки `.desktop` создаются и изменяются **только** в пользовательской папке `~/.local/share/applications/` (системный `/usr/share/applications/` и каталоги Flatpak/Snap читаются только для сохранения оригинальной иконки `Icon=` и `StartupWMClass=`), с обязательным SHA-256 бэкапом и полным откатом.

Если программа установлена в нестандартную папку или как AppImage с произвольным именем, путь можно указать вручную на вкладке **«Приложения»** (или через «Добавить…»).

## Зависимости для сборки / запуска (Debian / Ubuntu)

Сборка:
```bash
sudo apt update
sudo apt install -y \
  build-essential pkg-config libssl-dev \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev unzip zip
```

Запуск готовой сборки (`AgentAIProxy-v0.7.0-linux-x64.tar.gz` или `AgentAIProxy-v0.7.0-linux-arm64.tar.gz`):
```bash
sudo apt update
sudo apt install -y \
  libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 zenity
```

Опционально:
- `wl-clipboard` (Wayland) или `xclip` / `xsel` (X11) — для пункта трея «Скопировать адрес прокси»
- `polkit` (`pkexec`) и `iproute2` (`ip`) — для Split-TUN (`agentaiproxy0`) и Split-DNS (`systemd-resolved`)
- `libsecret-tools` (`secret-tool`) — для синхронизации учётных записей Antigravity Classic через GNOME Keyring / KWallet (база `state.vscdb` работает напрямую через SQLite без внешних утилит)

## Быстрый старт и аварийное восстановление

```bash
# Для x86_64 (или замените linux-x64 на linux-arm64 для ARM64 / aarch64):
tar -xzf AgentAIProxy-v0.7.0-linux-x64.tar.gz
cd AgentAIProxy-v0.7.0-linux-x64
./install.sh                             # опционально: добавляет ярлык и иконку в меню приложений
./AgentAIProxy                           # запуск
./AgentAIProxy-Recovery --dry-run        # автономная проверка восстановления (без WebKitGTK)
./AgentAIProxy-Recovery                  # автономное восстановление сети и откат настроек
./AgentAIProxy-Recovery --full-uninstall # полный откат + удаление автозапуска и кэшей обновлений
./restore-internet.sh                    # аварийный shell-скрипт (вызывает Recovery + очистку ОС)
```

## Сайдкары для Linux (`x86_64` и `arm64`)

### Linux `x86_64` (`linux-x64`)
- `usque` `v5.0.0` (MIT, WARP MASQUE HTTP/3): `usque_5.0.0_linux_amd64.zip` (архив SHA-256 `5a59df1db181e4bb3b8f362534c033d5a547477656c231b6bea906b01ce7be72`, бинарник `usque` SHA-256 `685eaae54fb08cbc4f4723032801b00ab519ab7216deaa28d9adf403c27f7084`)
- `xray-core` `v26.11.9`: `Xray-linux-64.zip` (архив SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`, бинарник `xray` SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`)
- `awg-wireproxy` `v2.1.0`: `awg-wireproxy_2.1.0_linux_amd64.tar.gz` (архив SHA-256 `aa05dbc67198b56417334e4aa8bfca73cd23ba946eb70e1c7205b2319d618311`, бинарник `wireproxy` SHA-256 `619f3e7b4aa6e9f6af38a826f30578d0e2eca9f932e93f518220884e9b7e10a6`)

### Linux `arm64` / `aarch64` (`linux-arm64`)
- `usque` `v5.0.0` (MIT, WARP MASQUE HTTP/3): `usque_5.0.0_linux_arm64.zip` (архив SHA-256 `8139041c0eaf372c2dd5408c3be0bfee56b736d50aba4d03ef1856b135783531`, бинарник `usque` SHA-256 `4687a8aa4a1a7f897ffffffef8133ee34532b5713c9263601601678f8f320b4a`)
- `xray-core` `v26.11.9`: `Xray-linux-arm64-v8a.zip` (архив SHA-256 `64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be`, бинарник `xray` SHA-256 `c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a`)
- `awg-wireproxy` `v2.1.0`: `awg-wireproxy_2.1.0_linux_arm64.tar.gz` (архив SHA-256 `e5fa9c2b675ba250af475ff84f7ef2cac8f61b0ffdb857e8e542fcf9728c6b60`, бинарник `wireproxy` SHA-256 `1521605241633d55108ddd6c7af323e0b2492d61b6179f7b5a9c83b35a1caa7`)

`wintun` на Linux не требуется (используется ядерный `/dev/net/tun` с интерфейсом `agentaiproxy0`).
