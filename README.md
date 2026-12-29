<div align="center">

<img src="browser-extension/icons/icon128.png" alt="AgentAIProxy Logo" width="88" height="88" />

# AgentAIProxy

**Локальный инструмент для точечной маршрутизации ИИ-приложений, IDE и CLI в обход гео-ограничений — без модификации бинарников и без замедления обычного интернета.**

[![Release](https://img.shields.io/badge/version-v0.7.0-2563eb?style=flat-square)](https://github.com/br1ckzzz/AgentAIProxy/releases)
[![Status](https://img.shields.io/badge/status-active_development-f59e0b?style=flat-square)](#статус-проекта)
[![Rust](https://img.shields.io/badge/Rust-2024-000000?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24C8DB?style=flat-square&logo=tauri&logoColor=white)](https://v2.tauri.app/)
[![React](https://img.shields.io/badge/React_19-TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://react.dev/)
[![Windows](https://img.shields.io/badge/Windows-10%2F11_x64-0078D6?style=flat-square&logo=windows&logoColor=white)](#платформы-и-ветки-разработки)
[![Linux](https://img.shields.io/badge/Linux-x64_%7C_arm64-FCC624?style=flat-square&logo=linux&logoColor=black)](#платформы-и-ветки-разработки)
[![License](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)](LICENSE)

[Скачать релиз](https://github.com/br1ckzzz/AgentAIProxy/releases) · [История изменений](CHANGELOG.md) · [Telegram-канал и DNS](https://t.me/lunemi_dns)

</div>

---

## Статус проекта

> **Внимание:** `AgentAIProxy` сейчас находится в активной разработке (ветка `0.7.x`), это ещё не финальный релиз `1.0`. Интерфейс, маршрутизация и поддержка платформ регулярно дорабатываются по обратной связи пользователей.
>
> Новости обновлений, обсуждения и бесплатный DNS: **[https://t.me/lunemi_dns](https://t.me/lunemi_dns)**

## Дисклеймер и принцип работы

- **Никакие бинарные файлы сторонних программ не изменяются.** `AgentAIProxy` не патчит `.exe`, не модифицирует `app.asar` и не внедряется в память IDE или браузеров. Всё работает исключительно на уровне сетевой маршрутизации (локальный HTTP/SOCKS5-мост, селективный PAC, изолированные переменные среды при запуске, зашифрованный DNS и опциональный Split-Tunnel TUN) и полностью обратимых пользовательских настроек/ярлыков с SHA-256 бэкапами.
- **Ответственность за использование остаётся за пользователем.** Вы самостоятельно оцениваете правила (Terms of Service) выбранных сервисов и используете инструмент на свой риск. Авторы проекта не несут ответственности за возможные ограничения или блокировки аккаунтов в сторонних сервисах.
- **Прозрачная работа по факту:** по отзывам пользователей проблем при штатном использовании не наблюдается — программа работает строго так, как описано в документации, без скрытой телеметрии, аналитики и встроенных ключей доступа.

---

## Для каких сервисов и программ

`AgentAIProxy` автоматически обнаруживает официальные ИИ-приложения и работает с:

- **IDE и десктоп-клиенты:** Google Antigravity, Antigravity IDE, ChatGPT / Codex Desktop, Claude Desktop, Cursor, VS Code, Windsurf, VSCodium.
- **CLI-агенты:** Codex CLI, Claude Code, Gemini CLI, OpenCode и пользовательские приложения.
- **Веб-сервисы (через мост и расширение браузера):** ChatGPT, Google Gemini, Google AI Studio, Google Flow, Flow Music, Claude, NotebookLM, Jules и др.

Обычные сайты, банки, `.ru` / `.su` / `.рф` и локальная сеть продолжают идти **напрямую** без падения скорости.

---

## Основные возможности

- **Два режима интерфейса:**
  - **«Простой»** — компактное окно (`800×610`) с автоподбором, живой проверкой ответа установленных ИИ-моделей, закреплением сервера и запуском программ в 1 клик.
  - **«Расширенный»** — полный контроль над узлами, подписками, DPI-обходом, Kill Switch, Split-TUN, аккаунтами, DNS, живым журналом трафика и диагностикой.
- **Гибкие туннели и прокси:** `VLESS` (Reality, XTLS Vision, gRPC, XHTTP/SplitHTTP, WebSocket, TCP), `VMess`, `Trojan`, `Shadowsocks`, `AmneziaWG` / `WireGuard` (`vpn://`, `amneziawg://`, `.conf`), приватные `HTTP(S)` / `SOCKS4` / `SOCKS5` прокси (включая сокращённый формат `ip:port:user:pass`) и 3-этапный поиск рабочих туннелей с проверкой страны выхода.
- **Изоляция трафика и чистый туннель:** точечные ИИ-домены без перехвата общих сервисов Google, авто-исключение браузеров и тяжёлых программ из Split-TUN, а глобальный `Proxy ENV` — строго опционален (запускаемые ИИ-программы получают прокси изолированно).
- **Kill Switch (Fail-Closed):** при обрыве туннеля или попадании в заблокированный регион трафик ИИ-доменов блокируется без закрытия открытых IDE и без утечки реального IP.
- **Живая проверка ответа моделей и справочник ошибок:** проверяет реальный ответ установленных ИИ-сервисов без разрыва соединения; рядом с Гидом доступен краткий справочник, объясняющий разницу между сетевыми проблемами и ограничениями на стороне аккаунта.
- **Зашифрованный DNS (`DoH` / `DoT` / `DoQ`):** встроенный пул (`Lunemi DNS`, `MagicDNS`, `Pereval SmartDNS` и др.), бенчмарк задержек, импорт `.mobileconfig` и опциональный Windows NRPT с диагностикой конфликтов.
- **Управление аккаунтами Antigravity:** переключение аккаунтов (`Classic` / `IDE`) и просмотр лимитов/квот.
- **Расширение браузера (Manifest V3):** выборочный прокси в Chromium-браузерах, изолированный режим входа («Весь браузер (вход)» с прямым `.ru`/`.su`/`.рф`) и автономное снятие гео-ограничений для Google Flow, Flow Music и Google AI Studio.
- **Надёжное восстановление интернета и автообновления:** кнопка «Восстановить интернет» (плюс аварийный `Восстановить интернет.cmd` рядом с `.exe` и CLI `--recover`) мгновенно разрывает активные сокеты, ставит мост на паузу и чистит системный DNS-кэш. Встроенный апдейтер тихо проверяет релизы на GitHub раз в 6 часов и обновляет программу с проверкой `SHA256SUMS`.
- **Локальное шифрование секретов:** пароли прокси, конфиги Xray/AmneziaWG и опциональный GitHub PAT шифруются через Windows DPAPI и автоматически вырезаются из журналов.

---

## Легальная проверка и смена страны Google-аккаунта

Если сетевой обход работает (в проверке моделей регион не ограничен и выходной IP из поддерживаемой страны), но **Google Antigravity**, **Gemini** или **AI Studio** всё равно сообщают о неподдерживаемом регионе — причина обычно в **стране привязки самого Google-аккаунта**, а не в сети.

Google позволяет официально проверить и запросить смену страны привязки аккаунта:

1. **Проверьте текущую страну привязки аккаунта:**
   - Откройте официальную страницу Условий использования Google: **[https://policies.google.com/terms](https://policies.google.com/terms)**
   - Прокрутите в самый низ страницы — там указана текущая страна/регион, к которому привязан ваш аккаунт.
2. **Подайте официальный запрос на смену региона:**
   - Перейдите в официальную форму Google: **[https://policies.google.com/country-association-form](https://policies.google.com/country-association-form)**
   - Выберите новую страну и укажите реальную причину запроса (например, проживание, работа или обучение за границей).
   - Ответ обычно приходит на почту в течение нескольких дней (иногда до 1–2 недель).
3. **Проверьте платёжный профиль (если пользуетесь подписками):**
   - При наличии старого платёжного профиля в другой стране проверьте его в **[https://payments.google.com/](https://payments.google.com/)** → *Настройки* → *Страна/регион* (при необходимости закройте старый неиспользуемый профиль и создайте новый для нужной страны).

> **Примечание:** смена страны аккаунта выполняется исключительно через официальные формы Google и зависит только от решения Google. Эти же ссылки всегда доступны прямо внутри приложения в окне **«Гид → Справочник ошибок»** с копированием в 1 клик.

---

## Стек и языки

| Слой | Технологии и языки | Назначение |
| --- | --- | --- |
| **Ядро и сеть** | **Rust** (Edition 2024, `tokio`, `reqwest`, `smoltcp`, `windows-sys`) | 9 крейтов workspace: конфиг, шифрованные секреты, локальный HTTP/SOCKS5-мост, PAC, DPI desync, автоподбор, DoH/DoT/DoQ/NRPT/`systemd-resolved`, Split-Tunnel TUN, elevated-helper, лаунчер `shim`, автономный `recovery`, аудит и апдейтер. |
| **Десктоп-оболочка** | **Tauri v2** (Rust + WebView2) | Нативное окно (`Mica` на Windows 11), системный трей, единичный экземпляр, перехват `WM_QUERYENDSESSION`, CLI-режим `--recover`. |
| **Интерфейс** | **TypeScript**, **React 19**, **Vite**, **CSS** | Режимы «Простой» и «Расширенный», светлая/тёмная темы, живые события, понятные уведомления и 48+ UI-тестов (`Vitest`). |
| **Расширение браузера** | **JavaScript** (Chrome Manifest V3) | Выборочный PAC в браузере, автономный анлок Flow / Flow Music / AI Studio, синхронизация с локальным мостом. |
| **Сборка и автоматизация** | **PowerShell**, **GitHub Actions** | Портативная упаковка, Privacy Gate, проверка SHA-256 сайдкаров и публикация релизов. |

### Структура Rust workspace

| Компонент | Роль |
| --- | --- |
| `crates/core` | Конфигурация, модель маршрутизации и доменов, DPAPI-хранилище секретов, редактирование логов, манифест сайдкаров (`sidecars.rs`). |
| `crates/net-engine` | Локальный HTTP/SOCKS5-мост (`127.0.0.1:18080` / `18081`), PAC, userspace DPI desync, автоподбор, парсер `VLESS`/`VMess`/`Trojan`/`SS`/`vpn://`/`AmneziaWG`, супервизор `xray`/`wireproxy`, поиск туннелей. |
| `crates/dns-engine` | DoH/DoT/DoQ/UDP DNS-резолвер, бенчмарк DNS, импорт `.mobileconfig`, нативное управление Windows NRPT и диагностика сторонних правил. |
| `crates/wintun-engine` | Опциональный Split-Tunnel драйвер Wintun (`198.18.0.0/15`, без захвата `0.0.0.0/0`) с фильтрацией процессов и исключениями по умолчанию. |
| `crates/elevated-helper` | Изолированный elevated-помощник (`agent-ai-elevated-helper.exe`) по аутентифицированному Named Pipe для Split-TUN и NRPT. |
| `crates/shim` | Легковесный лаунчер (`agent-ai-shim.exe`) для изолированного запуска IDE/CLI и атомарного применения обновлений (`--apply-update`). |
| `crates/recovery` | Автономная мини-утилита аварийного восстановления (`AgentAIProxy-Recovery.exe` / `AgentAIProxy-Recovery`) без WebView/Tauri для безопасного отката сети и чистого удаления (`--full-uninstall`). |
| `crates/app-manager` | Сканер приложений, обратимая настройка с SHA-256 бэкапами, автозапуск, экспорт PAC и расширения, диагностика, офлайн-восстановление и клиент GitHub Releases. |
| `crates/desktop` | Tauri v2 бэкенд (`AgentAIProxy.exe`), системный трей, фоновый проверщик обновлений, перехватчик завершения ОС (`RunOnce`) и `--recover`. |

---

## Платформы и ветки разработки

- **`main`** — **Windows 10/11 x64 + Linux x64 / arm64 (`aarch64`)** (единая основная ветка `v0.7.0`; каждый релиз автоматически включает сборки для Windows x64, Linux x64 и Linux arm64, расширение браузера и общий `SHA256SUMS.txt`).
- **Linux (`x64` и `arm64`):** нативная сборка с `usque v5.0.0` (WARP MASQUE HTTP/3), `xray`, `wireproxy`, Split-TUN (`/dev/net/tun` `agentaiproxy0`) и Split-DNS (`systemd-resolved`). Опциональные системные утилиты: `wl-clipboard` (Wayland) или `xclip`/`xsel` (X11) для копирования адреса прокси из трея, `libsecret-tools` для синхронизации Antigravity Classic через Keyring/KWallet, `polkit` (`pkexec`) и `iproute2` для Split-TUN/Split-DNS. Подробности — в [`docs/LINUX_PORT.md`](docs/LINUX_PORT.md).
- **`macos`** — **macOS** (ветка в планах; требуется тестирование на реальном устройстве).

---

## Сборка из исходников (Windows)

### Требования

- Windows 10/11 x64
- Rust toolchain (Edition 2024, `cargo`, `clippy`)
- Node.js 20+ и `npm`
- Microsoft Edge WebView2 Runtime (предустановлен в Windows 10/11)

### Проверка и сборка

```powershell
# Rust workspace (все 8 крейтов)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace

# Интерфейс (ui/)
cd ui
npm ci
npm run typecheck
npm test -- --run
npm run build
```

### Сайдкары (`xray.exe`, `wintun.dll`, `wireproxy.exe`)

Сторонние бинарники не хранятся в Git. Их версии и SHA-256 закреплены в `crates/core/src/sidecars.rs`:

- `xray-core` `v26.11.9` (`xray.exe`)
- `wintun` `0.14.1` (`wintun.dll`)
- `awg-wireproxy` `v2.1.0` (`wireproxy.exe`)

В портативном релизном архиве все три файла уже лежат в `bin/` и автоматически сверяются по SHA-256 при первом запуске. Для ручной загрузки или проверки:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1 -VerifyOnly
```

### Портативная упаковка (`dist/`)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/package-portable.ps1
```

Скрипт собирает UI и Rust release (с `--remap-path-prefix` и `strip = "symbols"`), проверяет SHA-256 сайдкаров, прогоняет Privacy Gate на отсутствие личных путей/секретов и формирует в `dist/`:

- `AgentAIProxy-v<version>-windows-x64.zip` — полная портативная сборка + `Восстановить интернет.cmd`
- `AgentAIProxy-v<version>-browser-extension.zip` — отдельный архив расширения браузера
- `SHA256SUMS.txt` — контрольные суммы SHA-256

---

## Офлайн-восстановление (`AgentAIProxy-Recovery` и `--recover`)

Если нужно быстро вернуть сетевые настройки и конфиги приложений без запуска интерфейса (в том числе при сбое WebView или перед удалением программы), запустите автономную мини-утилиту **`AgentAIProxy-Recovery.exe`** (в Linux — **`./AgentAIProxy-Recovery`** или `./restore-internet.sh`, флаг `--full-uninstall` дополнительно убирает автозапуск), либо используйте `Восстановить интернет.cmd` / `--recover`:

```powershell
# Посмотреть план восстановления без изменений
.\AgentAIProxy.exe --recover --dry-run | Out-String

# Выполнить полное восстановление сети и конфигов
.\AgentAIProxy.exe --recover | Out-String
```

## Обновления

- Приложение **само тихо проверяет наличие новой версии** на GitHub Releases через 45 секунд после запуска и далее **раз в 6 часов** (ошибки при отсутствии сети не беспокоят всплывающими окнами).
- При выходе новой версии появляется кнопка обновления в верхней панели, однократное уведомление и пункт в меню трея.
- Загрузка и замена файлов выполняются через `SHA256SUMS.txt` и `agent-ai-shim.exe --apply-update` с автоматическим откатом при сбое.

---

## Контакты и ссылки

- **Telegram-канал проекта и DNS:** [https://t.me/lunemi_dns](https://t.me/lunemi_dns)
- **Релизы на GitHub:** [https://github.com/br1ckzzz/AgentAIProxy/releases](https://github.com/br1ckzzz/AgentAIProxy/releases)
- **История изменений:** [CHANGELOG.md](CHANGELOG.md)
- **Лицензия:** [MIT](LICENSE)
