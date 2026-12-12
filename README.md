# AgentAIProxy

Локальный Windows-инструмент для маршрутизации AI-сервисов и CLI-инструментов (OpenAI, ChatGPT, Claude, Anthropic, Google Gemini, Antigravity, Cursor, GitHub Copilot, Windsurf, OpenCode и др.) через собственные прокси, Xray/VLESS-туннели, умный DNS или бесплатные проверенные туннели — без вмешательства в обычный трафик, без телеметрии, без встроенных ключей доступа и без бинарного патчинга сторонних приложений.

## Архитектура

Репозиторий представляет собой Rust workspace из 8 крейтов, десктопный интерфейс на Tauri v2 + React/TypeScript и расширение для Chromium-браузеров:

| Компонент | Назначение |
| --- | --- |
| `crates/core` | Конфигурация, модель маршрутизации и доменов, DPAPI-хранилище секретов (`SecretStore`), редактор логов, манифест проверенных сайдкаров (`sidecars.rs`). |
| `crates/net-engine` | Локальный HTTP/SOCKS5 bridge (`127.0.0.1:18080` / `18081`), генератор PAC, userspace DPI desync, автоподбор маршрута (Auto-Route), парсер VLESS/VMess/Trojan/SS URI и супервизор `xray.exe`, 3-этапный поиск публичных туннелей. |
| `crates/dns-engine` | Унифицированный DoH/DoT/UDP DNS-резолвер, встроенный бенчмарк DNS, импорт `.mobileconfig`, управление Windows NRPT. |
| `crates/wintun-engine` | Опциональный split-tunnel драйвер Wintun с Fake-IP подсетью `198.18.0.0/15` и per-process allowlist. |
| `crates/elevated-helper` | Отдельный elevated-процесс (`agent-ai-elevated-helper.exe`) с аутентифицированным Named Pipe для операций, требующих прав администратора (Split-Tunnel Wintun, NRPT, очистка DNS-кэша). |
| `crates/shim` | Легковесный лаунчер (`agent-ai-shim.exe`) для запуска IDE/CLI через локальный прокси и атомарного применения обновлений (`--apply-update`). |
| `crates/app-manager` | Обратимая настройка приложений с SHA-256 бэкапами, экспорт PAC и браузерного расширения, аудит и диагностика, модуль офлайн-восстановления и клиент GitHub Releases. |
| `crates/desktop` | Tauri v2 бэкенд (`AgentAIProxy.exe`), системный трей, единый координатор состояния и CLI-режим восстановления (`--recover`). |
| `ui/` | 6-вкладочный интерфейс на React 19 + TypeScript + Vite (**Приложения**, **Подключение**, **Аккаунты**, **DNS**, **Журнал**, **Диагностика**). |
| `browser-extension/` | Расширение Manifest V3 для выборочного проксирования AI-доменов в Chromium-браузерах (включая режим «Весь браузер через мост (вход)» и индикатор состояния моста). |

## Основные возможности

- **Гибкие туннели и прокси:** поддержка `VLESS` (Reality, XTLS Vision, gRPC, XHTTP/SplitHTTP, WebSocket, TCP), `VMess`, `Trojan`, `Shadowsocks`, приватных `HTTP(S)` / `SOCKS4` / `SOCKS4a` / `SOCKS5` / `SOCKS5h` / `SOCKS5s` прокси (с учётными данными в Windows DPAPI), а также 3-этапный поиск публичных туннелей с проверкой страны выхода (exit-country geo check, исключая заблокированные юрисдикции).
- **Умный Auto-Route без навязчивого патчинга:** при автоподборе сначала сканируются локальные VPN-клиенты, выбирается рабочий канал по цепочке *Direct -> Userspace DPI Desync -> Private Proxy / Xray -> Public Tunnel Pool*, затем включаются системный PAC Windows, переменные среды прокси (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`), синхронизируется расширение браузера и обновляется Split-TUN/NRPT (если уже активен). Ненастроенные приложения **не патчатся автоматически** — пользователь сам выбирает, что настроить во вкладке **«Приложения»** (уже настроенные приложения проверяются при смене порта).
- **Унифицированный DNS:** встроенный DNS-бенчмарк, поддержка кастомного Bootstrap IP (полезно при блокировке DoH-хоста), импорт профилей `.mobileconfig`, опциональный Windows NRPT для AI-доменов.
- **Безопасный Split-Tunnel Wintun (опционально):** маршрутизирует только Fake-IP диапазон `198.18.0.0/15` (и никогда не перехватывает `0.0.0.0/0`), благодаря чему обычный интернет, локальные сети и RU-сервисы всегда идут напрямую; поддерживается фильтр по исполняемым файлам (`wintun_allowed_exes`).
- **Обратимая настройка приложений:** конфигурация IDE, CLI и браузеров выполняется только через официальные конфиги, переменные окружения, PAC или `agent-ai-shim.exe` с сохранением резервных копий и SHA-256 контрольных сумм. Бинарные файлы сторонних приложений никогда не модифицируются.
- **Приватность и безопасность:** отсутствие телеметрии, аналитики, стороннего брендинга и встроенных ключей. Все секреты (пароли прокси, VLESS/Xray URI, GitHub PAT) шифруются локально через Windows DPAPI и автоматически вырезаются из логов.

## Требования

- Windows 10/11 x64
- Rust toolchain (edition 2024, `cargo`, `clippy`)
- Node.js 20+ и `npm`
- Microsoft Edge WebView2 Runtime (предустановлен в Windows 10/11)

## Сборка и тестирование

### Rust workspace (все 8 крейтов)

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
```

### Frontend (`ui/`)

```powershell
cd ui
npm install
npm test -- --run
npx tsc --noEmit
npm run build
```

## Сайдкары (`xray.exe` и `wintun.dll`)

`AgentAIProxy` не хранит сторонние бинарники в Git. Актуальные версии и их SHA-256 зафиксированы в `crates/core/src/sidecars.rs`:

- `xray-core` `v26.11.9` (`xray.exe`)
- `wintun` `0.14.1` (`wintun.dll`)

Оба файла автоматически включаются в портативный дистрибутив (`bin/xray.exe` и `bin/wintun.dll`) с проверкой SHA-256 и синхронизируются в `%LOCALAPPDATA%\AgentAIProxy\bin` при первом запуске приложения — поэтому релизная сборка работает «из коробки» даже без скачивания сайдкаров вручную.

При необходимости повторной загрузки или ручной проверки используйте скрипт `scripts/fetch-sidecars.ps1`:

```powershell
# Скачать и проверить сайдкары в %LOCALAPPDATA%\AgentAIProxy\bin
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1

# Проверить уже установленные файлы без доступа к сети
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1 -VerifyOnly

# Принудительно перекачать в произвольную папку
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1 -OutDir "C:\Tools\AgentAIProxy\bin" -Force
```

Сайдкары также можно скачать напрямую из UI: вкладка **«Подключение»** → *«Дополнительные настройки (правила доменов, расширение браузера, sidecars)»* — с тем же двойным контролем SHA-256.

## Портативная сборка (`dist/`)

Скрипт `scripts/package-portable.ps1` читает версию из `crates/desktop/tauri.conf.json`, собирает UI и Rust release workspace, проверяет бинарники, подкладывает и сверяет по SHA-256 сайдкары `bin/xray.exe` и `bin/wintun.dll`, проверяет отсутствие личных данных и `config.js` в staging-каталоге, упаковывает плоскую структуру архива (совместимую с `agent-ai-shim.exe --apply-update`) и создаёт `SHA256SUMS.txt` (UTF-8 без BOM):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/package-portable.ps1
```

Результат в `dist/`:

- `dist/AgentAIProxy-v0.5.8-windows-x64.zip` (`AgentAIProxy.exe`, `agent-ai-shim.exe`, `agent-ai-elevated-helper.exe`, `bin/xray.exe`, `bin/wintun.dll`, `bin/wireproxy.exe`, `browser-extension/`)
- `dist/SHA256SUMS.txt`

Для ускорения повторной перепаковки доступны флаги `-SkipUiBuild`, `-SkipRustBuild` и `-OutDir <path>`.

## Офлайн-восстановление (`--recover`)

Если после аварийного завершения нужно вернуть сетевые настройки Windows и конфиги приложений в исходное состояние без запуска GUI:

```powershell
# Предварительный просмотр действий без изменения системы (выводит JSON-отчёт)
.\target\release\AgentAIProxy.exe --recover --dry-run | Out-String

# Выполнить полное восстановление (отключает PAC/Proxy env/NRPT/Wintun и откатывает конфиги по SHA-256 бэкапам)
.\target\release\AgentAIProxy.exe --recover | Out-String
```

> **Примечание для PowerShell:** release-сборка компилируется с `windows_subsystem = "windows"`, поэтому в PowerShell передавайте вывод через конвейер (например, `.\AgentAIProxy.exe --recover --dry-run | Out-String`), чтобы оболочка дождалась завершения процесса и корректно отобразила JSON-отчёт.

## Обновления через приватные GitHub Releases

Встроенный апдейтер проверяет релизы репозитория `br1ckzzz/AgentAIProxy` через GitHub API:

1. Для приватного репозитория укажите персональный токен (GitHub PAT с правом чтения релизов) в окне настроек обновлений (кнопка **⚙** в нижней части боковой панели) — токен сохраняется в зашифрованном DPAPI-хранилище и отправляется только на `api.github.com` / `github.com`.
2. При обновлении скачиваются архив `AgentAIProxy-v<version>-windows-x64.zip` и `SHA256SUMS.txt`, выполняется проверка SHA-256.
3. После проверки архив безопасно распаковывается во временный каталог, запускается `agent-ai-shim.exe --apply-update <staging_dir> <install_dir> <parent_pid>`, который дожидается выхода `AgentAIProxy.exe`, атомарно заменяет файлы (с откатом при ошибке) и перезапускает приложение.
