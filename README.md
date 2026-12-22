# AgentAIProxy

Локальный инструмент для маршрутизации трафика AI-сервисов, IDE и CLI-инструментов (OpenAI, ChatGPT, Claude, Anthropic, Google Gemini, Antigravity, Cursor, GitHub Copilot, Windsurf, OpenCode и др.) через собственные прокси, Xray/VLESS, AmneziaWG/WireGuard, умный DNS или проверенные туннели — без вмешательства в обычный трафик, без телеметрии, без встроенных ключей доступа и **без модификации бинарных файлов** сторонних программ.

Telegram-канал проекта и DNS: [https://t.me/lunemi_dns](https://t.me/lunemi_dns)

## Дисклеймер (Отказ от ответственности)

> **Важно:** `AgentAIProxy` — это исключительно локальный сетевой инструмент, предназначенный для запуска и работы программ в обход географических ограничений (геоблока).
>
> - **Никакие изменения в бинарные файлы сторонних приложений не вносятся.** Инструмент работает только на уровне сетевой маршрутизации (локальный HTTP/SOCKS5-мост, PAC, переменные окружения прокси, DNS, опциональный Split-TUN) и обратимых пользовательских настроек/ярлыков.
> - **Авторы проекта не несут никакой ответственности**, если ваш аккаунт в каком-либо стороннем сервисе будет ограничен, приостановлен или заблокирован.
> - Вы самостоятельно оцениваете правила использования (Terms of Service) выбранных сервисов и используете данный инструмент исключительно на свой страх и риск.

## Платформы и ветки разработки

- **`main`** — Windows 10/11 x64 (основная стабильная ветка, готовые портативные релизы).
- **`linux`** — ветка разработки и портирования под Linux (в работе).
- **`macos`** — ветка разработки и портирования под macOS (в работе; требуется тестирование на реальном macOS-устройстве).

## Архитектура

Репозиторий представляет собой Rust workspace из 8 крейтов, десктопный интерфейс на Tauri v2 + React/TypeScript и расширение для Chromium-браузеров:

| Компонент | Назначение |
| --- | --- |
| `crates/core` | Конфигурация, модель маршрутизации и доменов, DPAPI-хранилище секретов (`SecretStore`), редактор логов, манифест проверенных сайдкаров (`sidecars.rs`). |
| `crates/net-engine` | Локальный HTTP/SOCKS5-мост (`127.0.0.1:18080` / `18081`), генератор PAC, userspace DPI desync, автоподбор маршрута (Auto-Route), парсер `VLESS`/`VMess`/`Trojan`/`SS`/`vpn://`/`AmneziaWG`, супервизор `xray.exe` и `wireproxy.exe`, 3-этапный поиск публичных туннелей. |
| `crates/dns-engine` | Унифицированный DoH/DoT/DoQ/UDP DNS-резолвер, встроенный бенчмарк DNS, импорт `.mobileconfig`, нативное управление Windows NRPT. |
| `crates/wintun-engine` | Опциональный split-tunnel драйвер Wintun с Fake-IP подсетью `198.18.0.0/15` и per-process allowlist. |
| `crates/elevated-helper` | Отдельный elevated-процесс (`agent-ai-elevated-helper.exe`) с аутентифицированным Named Pipe для операций, требующих прав администратора (Split-Tunnel Wintun, NRPT, очистка DNS-кэша). |
| `crates/shim` | Легковесный лаунчер (`agent-ai-shim.exe`) для запуска IDE/CLI через локальный прокси и атомарного применения обновлений (`--apply-update`). |
| `crates/app-manager` | Обратимая настройка приложений с SHA-256 бэкапами, автозапуск Windows, экспорт PAC и браузерного расширения, аудит и диагностика, офлайн-восстановление и клиент GitHub Releases. |
| `crates/desktop` | Tauri v2 бэкенд (`AgentAIProxy.exe`), системный трей, перехватчик завершения сеанса ОС (`WM_QUERYENDSESSION`/`RunOnce`), координатор состояния и CLI-режим восстановления (`--recover`). |
| `ui/` | Интерфейс на React 19 + TypeScript + Vite с переключением режимов **«Простой»** (`780×560`) и **«Расширенный»** (`960×640`), понятными уведомлениями со спойлером технических деталей и 6 разделами (**Приложения**, **Подключение**, **Аккаунты**, **DNS**, **Журнал**, **Диагностика**). |
| `browser-extension/` | Расширение Manifest V3 для выборочного проксирования доменов в Chromium-браузерах (режим «Весь браузер (вход)», индикатор состояния моста) и **автономного снятия гео-блоков** для Google Flow, Flow Music и Google AI Studio с раздельными переключателями. |
| `Восстановить интернет.cmd` | Аварийный скрипт рядом с `AgentAIProxy.exe` (в портативном архиве): быстрый откат (`--recover`), удаление оставшихся правил NRPT `AgentAIProxy` (с UAC) и глубокий сброс стека Windows (`WinHTTP`, `Winsock`, `IP`). |

## Основные возможности

- **Гибкие туннели и прокси:** поддержка `VLESS` (Reality, XTLS Vision, gRPC, XHTTP/SplitHTTP, WebSocket, TCP), `VMess`, `Trojan`, `Shadowsocks`, `AmneziaWG` / `WireGuard` (включая ссылки `vpn://`, `amneziawg://` и `.conf`), приватных `HTTP(S)` / `SOCKS4` / `SOCKS5` прокси (включая сокращённый импорт `ip:port:user:pass`, `user:pass@ip:port`, `ip:port@user:pass`), а также 3-этапный поиск публичных туннелей с проверкой страны выхода.
- **Умный Auto-Route и закрепление маршрута:** автоподбор сканирует локальные VPN-клиенты (`v2rayN`, `Hiddify`, `Clash`, `Happ`, `AmneziaVPN`), проверяет рабочие каналы и включает системный PAC, переменные среды прокси и синхронизацию расширения браузера. Ненастроенные приложения **не изменяются автоматически** — пользователь сам выбирает, что настроить во вкладке **«Приложения»**. Выбранный маршрут можно закрепить (`Закрепить`).
- **Kill Switch (Fail-Closed) и режим «Все зарубежные»:** при обрыве туннеля или выходе через заблокированную страну трафик целевых доменов мгновенно блокируется без закрытия открытых IDE и браузеров. Режим «Все зарубежные сайты» направляет зарубежные ресурсы через мост, оставляя `.ru`, `.su`, `.рф` и локальную сеть напрямую.
- **Унифицированный DNS:** встроенный пул DNS (включая `Lunemi DNS` по `DoH`/`DoT`/`DoQ`), бенчмарк задержек, кастомный Bootstrap IP, импорт `.mobileconfig`, опциональный Windows NRPT.
- **Безопасный Split-Tunnel Wintun (опционально):** маршрутизирует только Fake-IP диапазон `198.18.0.0/15` и никогда не перехватывает `0.0.0.0/0`; поддерживается фильтр по исполняемым файлам (`wintun_allowed_exes`).
- **Автозапуск и безопасное завершение ОС:** нативный автозапуск Windows с выбором режима («Без обхода» или «Сразу с обходом»), мгновенная очистка прокси и NRPT при выключении/перезагрузке ОС и страховка `RunOnce` на случай BSOD или отключения питания.
- **Обратимая настройка приложений без патчинга бинарников:** настройка IDE, CLI и браузеров выполняется только через официальные конфиги, переменные окружения, PAC или `agent-ai-shim.exe` с сохранением резервных копий и SHA-256 контрольных сумм.
- **Приватность и безопасность:** отсутствие телеметрии, аналитики и встроенных ключей. Все секреты (пароли прокси, VLESS/Xray/AmneziaWG конфиги, GitHub PAT) шифруются локально через Windows DPAPI и автоматически вырезаются из логов.

## Требования (Windows)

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

## Сайдкары (`xray.exe`, `wintun.dll`, `wireproxy.exe`)

`AgentAIProxy` не хранит сторонние бинарники в Git. Актуальные версии и их SHA-256 зафиксированы в `crates/core/src/sidecars.rs`:

- `xray-core` `v26.11.9` (`xray.exe`)
- `wintun` `0.14.1` (`wintun.dll`)
- `awg-wireproxy` `v2.1.0` (`wireproxy.exe`)

Все три файла автоматически включаются в портативный дистрибутив (`bin/`) с проверкой SHA-256 и синхронизируются в `%LOCALAPPDATA%\AgentAIProxy\bin` при первом запуске приложения.

При необходимости повторной загрузки или ручной проверки используйте скрипт `scripts/fetch-sidecars.ps1`:

```powershell
# Скачать и проверить сайдкары в %LOCALAPPDATA%\AgentAIProxy\bin
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1

# Проверить уже установленные файлы без доступа к сети
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1 -VerifyOnly

# Принудительно перекачать в произвольную папку
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1 -OutDir "C:\Tools\AgentAIProxy\bin" -Force
```

Сайдкары также можно скачать напрямую из UI: вкладка **«Подключение»** → *«Дополнительные настройки»* — с тем же контролем SHA-256.

## Портативная сборка (`dist/`)

Скрипт `scripts/package-portable.ps1` читает версию из `crates/desktop/tauri.conf.json`, собирает UI и Rust release workspace (с `--remap-path-prefix` для исключения локальных путей сборки), проверяет бинарники, подкладывает и сверяет по SHA-256 сайдкары `bin/xray.exe`, `bin/wintun.dll` и `bin/wireproxy.exe`, проверяет отсутствие личных данных в текстовых и бинарных файлах staging-каталога, упаковывает архив и создаёт `SHA256SUMS.txt` (UTF-8 без BOM):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/package-portable.ps1
```

Результат в `dist/`:

- `dist/AgentAIProxy-v0.5.16-windows-x64.zip` (`AgentAIProxy.exe`, `agent-ai-shim.exe`, `agent-ai-elevated-helper.exe`, `bin/xray.exe`, `bin/wintun.dll`, `bin/wireproxy.exe`, `browser-extension/`)
- `dist/AgentAIProxy-v0.5.16-browser-extension.zip` — отдельный архив браузерного расширения (можно распаковать и установить через `chrome://extensions` автономно без установки десктопного приложения)
- `dist/SHA256SUMS.txt`

Для ускорения повторной перепаковки доступны флаги `-SkipUiBuild`, `-SkipRustBuild`, `-ExtensionOnly` и `-OutDir <path>`.

## Офлайн-восстановление (`--recover`)

Если после аварийного завершения нужно вернуть сетевые настройки Windows и конфиги приложений в исходное состояние без запуска GUI:

```powershell
# Предварительный просмотр действий без изменения системы (выводит JSON-отчёт)
.\target\release\AgentAIProxy.exe --recover --dry-run | Out-String

# Выполнить полное восстановление (отключает PAC/Proxy env/NRPT/Wintun и откатывает конфиги по SHA-256 бэкапам)
.\target\release\AgentAIProxy.exe --recover | Out-String
```

> **Примечание для PowerShell:** release-сборка компилируется с `windows_subsystem = "windows"`, поэтому в PowerShell передавайте вывод через конвейер (например, `.\AgentAIProxy.exe --recover --dry-run | Out-String`), чтобы оболочка дождалась завершения процесса и корректно отобразила JSON-отчёт.

## Обновления через GitHub Releases

Встроенный апдейтер проверяет релизы репозитория `br1ckzzz/AgentAIProxy` через GitHub API:

1. Для публичного репозитория обновления работают без токена. При необходимости (для обхода лимитов GitHub API или приватного форка) можно указать GitHub PAT в окне настроек обновлений (кнопка **⚙** в нижней части боковой панели) — токен сохраняется в зашифрованном DPAPI-хранилище и отправляется только на `api.github.com` / `github.com`.
2. При обновлении скачиваются архив `AgentAIProxy-v<version>-windows-x64.zip` и `SHA256SUMS.txt`, выполняется проверка SHA-256.
3. После проверки архив безопасно распаковывается во временный каталог, запускается `agent-ai-shim.exe --apply-update <staging_dir> <install_dir> <parent_pid>`, который дожидается выхода `AgentAIProxy.exe`, атомарно заменяет файлы (с откатом при ошибке) и перезапускает приложение.

## Контакты и сообщество

- Telegram: [https://t.me/lunemi_dns](https://t.me/lunemi_dns)
- История изменений: [CHANGELOG.md](CHANGELOG.md)
- Лицензия: [MIT](LICENSE)
