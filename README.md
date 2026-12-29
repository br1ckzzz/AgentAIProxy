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

- **Два режима интерфейса в единой палитре «Тёплый архитектурный песок» и подсказки `?`:**
  - **«Простой»** — компактное окно (`800×610`) с автоподбором, встроенным переключателем **«Один общий / По сервисам»**, живой проверкой ответа установленных ИИ-моделей, закреплением сервера и запуском программ в 1 клик.
  - **«Расширенный»** — полный контроль над узлами, подписками, раздельными маршрутами, DPI-обходом, Kill Switch, Split-TUN, аккаунтами, DNS, статистикой стабильности (`1ч` / `24ч`), живым журналом трафика и диагностикой.
  - Рядом с каждой функцией размещены контекстные подсказки `?` на понятном русском языке, а технические ошибки автоматически переводятся в формат «причина → действие».
- **Встроенный zero-config `Cloudflare WARP` (MASQUE HTTP/3):** бесплатный встроенный туннель без ручной регистрации и импорта конфигов — по умолчанию работает через постквантовый `MASQUE` HTTP/3 (`usque v5.0.0`, без прав администратора / `root`), с автооткатом на `AmneziaWG` / `WireGuard` (`wireproxy`) и 2-хоповый `WARP-in-WARP` при геоблоке выходного узла.
- **Раздельная маршрутизация по ИИ-сервисам через один порт `:18080`:** независимый выбор маршрута, Smart DNS и DPI-стратегии для `Google / Antigravity / Gemini`, `OpenAI / ChatGPT / Codex`, `Anthropic / Claude` и `Cursor`, точечный автоподбор «Авто», живая проверка каждого сервиса и изолированный `Kill Switch` по группам.
- **«Не работает? Глубокий подбор»:** 5-этапный автоматический подбор стратегии обхода (личные узлы → встроенный `WARP MASQUE` / `AWG` → матрица `Smart DNS × DPI` → автосборка гибридной раздельной связки по сервисам → публичный пул) с применением в 1 клик.
- **Гибкие пользовательские туннели и прокси:** `VLESS` (Reality, XTLS Vision, gRPC, XHTTP/SplitHTTP, WebSocket, TCP), `VMess`, `Trojan`, `Shadowsocks`, `AmneziaWG` / `WireGuard` (`vpn://`, `amneziawg://`, `.conf`), приватные `HTTP(S)` / `SOCKS4` / `SOCKS5` прокси (включая формат `ip:port:user:pass`), URL-подписки и локальный порт стороннего VPN-клиента.
- **Изоляция трафика, память сети и выход из сна:** точечные ИИ-домены без перехвата общих сервисов, память лучшего узла по локальному отпечатку сети, мгновенное восстановление соединений после сна/гибернации, авто-исключение браузеров из Split-TUN и защита от запуска ненастроенных клиентов.
- **Зашифрованный DNS (`DoH` / `DoT` / `DoQ`) с параллельной гонкой:** встроенный пул (`Lunemi DNS`, `MagicDNS`, `Pereval SmartDNS` и др.) с `bootstrap_ips` и DPI-десинхронизацией, усиленный бенчмарк с отсевом заглушек, импорт `.mobileconfig`, Windows NRPT и Linux `systemd-resolved` с диагностикой конфликтов.
- **Настоящие иконки приложений, цветной трей и аккаунты Antigravity:** локальное извлечение иконок установленных программ (PE/MSIX на Windows, `.desktop`/Flatpak/Snap/AppImage на Linux) без вшитых чужих логотипов, цветовой индикатор статуса и копирование адреса прокси в трее, переключение аккаунтов Antigravity (`Classic` / `IDE`) и просмотр квот.
- **Расширение браузера (Manifest V3):** выборочный прокси в Chromium-браузерах, изолированный режим входа («Весь браузер (вход)» с 15-минутным автосбросом и прямым `.ru`/`.su`/`.рф`) и автономное снятие гео-ограничений для Google Flow, Flow Music и Google AI Studio.
- **Надёжное восстановление, локальное шифрование и автообновления:** автономная утилита `AgentAIProxy-Recovery` (без WebView), кнопка «Восстановить интернет» и аварийные скрипты (`Восстановить интернет.cmd` / `restore-internet.sh`); локальное шифрование секретов (Windows DPAPI / Linux `ChaCha20Poly1305` `0600`) с вырезанием из логов; тихая проверка обновлений раз в 6 часов со строгой проверкой `(OS, ARCH)` и `SHA256SUMS.txt` и фоновой очисткой старых артефактов.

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
| **Десктоп-оболочка** | **Tauri v2** (Rust + WebView2 / WebKitGTK) | Нативное окно (Windows 10/11 и Linux `x64`/`arm64`), цветной системный трей, единичный экземпляр, мониторинг сна/пробуждения, перехват завершения ОС, CLI-режим `--recover`. |
| **Интерфейс** | **TypeScript**, **React 19**, **Vite**, **CSS** | Режимы «Простой» и «Расширенный», единая палитра «Тёплый архитектурный песок», 5-этапный Глубокий подбор, контекстные подсказки `?`, понятные ошибки и 66+ UI-тестов (`Vitest`). |
| **Расширение браузера** | **JavaScript** (Chrome Manifest V3) | Выборочный PAC в браузере, автономный анлок Flow / Flow Music / AI Studio, синхронизация с локальным мостом. |
| **Сборка и автоматизация** | **PowerShell**, **Bash**, **GitHub Actions** | Портативная упаковка (`windows-x64`, `linux-x64`, `linux-arm64`), Privacy Gate, проверка SHA-256 сайдкаров и единая публикация релизов. |

### Структура Rust workspace

| Компонент | Роль |
| --- | --- |
| `crates/core` | Конфигурация, модель маршрутизации и доменов (включая `BuiltInWarp` и `tspu_assist_domains`), шифрованное хранилище секретов (DPAPI / `ChaCha20Poly1305`), редактирование логов, манифест сайдкаров (`sidecars.rs`) для `x64` и `arm64`. |
| `crates/net-engine` | Локальный HTTP/SOCKS5-мост (`127.0.0.1:18080` / `18081`), раздельные маршруты по сервисам, встроенный `Cloudflare WARP` (`usque` MASQUE + `wireproxy` AWG/2-hop), PAC, DPI desync, 5-этапный Глубокий подбор, парсер `VLESS`/`VMess`/`Trojan`/`SS`/`vpn://`/`AmneziaWG`, супервизор `usque`/`xray`/`wireproxy`. |
| `crates/dns-engine` | DoH/DoT/DoQ/UDP DNS-резолвер с `bootstrap_ips` и DPI-десинхронизацией, параллельная гонка и бенчмарк DNS, импорт `.mobileconfig`, управление Windows NRPT и Linux `systemd-resolved`. |
| `crates/wintun-engine` | Опциональный Split-Tunnel TUN (`Wintun` на Windows, `/dev/net/tun` `agentaiproxy0` на Linux, `198.18.0.0/15` без захвата `0.0.0.0/0`) с фильтрацией процессов и исключениями по умолчанию. |
| `crates/elevated-helper` | Изолированный elevated-помощник (`agent-ai-elevated-helper`) по Named Pipe (Windows) / Unix Domain Socket + `pkexec` (Linux) для Split-TUN и Split-DNS. |
| `crates/shim` | Легковесный лаунчер (`agent-ai-shim`) для изолированного запуска IDE/CLI и атомарного применения обновлений (`--apply-update`) с сохранением прав `+x`. |
| `crates/recovery` | Автономная мини-утилита аварийного восстановления (`AgentAIProxy-Recovery`) без WebView/Tauri для остановки процессов (включая `usque`), отката сети и чистого удаления (`--full-uninstall`). |
| `crates/app-manager` | Сканер приложений, локальное извлечение иконок (PE/MSIX и `.desktop`/Flatpak/Snap/AppImage), обратимая настройка с SHA-256 бэкапами, автозапуск, диагностика конфликтов, офлайн-восстановление и строгий `(OS, ARCH)` апдейтер. |
| `crates/desktop` | Tauri v2 бэкенд (`AgentAIProxy`), цветной трей, статистика стабильности, память сети, мониторинг выхода из сна, фоновая проверка обновлений, автоочистка старых артефактов и `--recover`. |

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
# Rust workspace (все 9 крейтов)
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

### Сайдкары (`usque`, `xray`, `wireproxy`, `wintun.dll`)

Сторонние бинарники не хранятся в Git. Их версии и SHA-256 закреплены в `crates/core/src/sidecars.rs` (для `windows-x64`, `linux-x64` и `linux-arm64`):

- `usque` `v5.0.0` (MIT, WARP MASQUE HTTP/3) — `usque.exe` / `usque`
- `xray-core` `v26.11.9` — `xray.exe` / `xray`
- `awg-wireproxy` `v2.1.0` — `wireproxy.exe` / `wireproxy`
- `wintun` `0.14.1` — `wintun.dll` (только Windows; на Linux используется ядерный `/dev/net/tun`)

В релизных архивах все сайдкары уже лежат в `bin/` и автоматически сверяются по SHA-256 при первом запуске. Для ручной загрузки или проверки `xray.exe` / `wintun.dll` на Windows:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1
powershell -ExecutionPolicy Bypass -File scripts/fetch-sidecars.ps1 -VerifyOnly
```

### Портативная упаковка (`dist/`)

Windows x64:
```powershell
powershell -ExecutionPolicy Bypass -File scripts/package-portable.ps1
```

Linux (`x64` или `arm64`, см. зависимости в [`docs/LINUX_PORT.md`](docs/LINUX_PORT.md)):
```bash
bash scripts/package-linux.sh --arch x64    # или --arch arm64
```

Скрипты собирают UI и Rust release (с `--remap-path-prefix` и `strip = "symbols"`), проверяют SHA-256 сайдкаров, очищают старые архивы в `dist/` (можно сохранить флагом `-KeepOldVersions` / `--keep-old-versions`) и формируют:

- `AgentAIProxy-v<version>-windows-x64.zip` — портативная сборка Windows x64 + `AgentAIProxy-Recovery.exe` + `Восстановить интернет.cmd`
- `AgentAIProxy-v<version>-linux-x64.tar.gz` — нативная сборка Linux x86_64 + `AgentAIProxy-Recovery` + `install.sh` + `restore-internet.sh`
- `AgentAIProxy-v<version>-linux-arm64.tar.gz` — нативная сборка Linux ARM64 (`aarch64`) + `AgentAIProxy-Recovery` + `install.sh` + `restore-internet.sh`
- `AgentAIProxy-v<version>-browser-extension.zip` — отдельный архив расширения браузера
- `SHA256SUMS.txt` — единый файл контрольных сумм SHA-256 для всех сборок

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
- Автообновление строго подбирает архив под текущую пару `(OS, ARCH)` (`windows-x64`, `linux-x64` или `linux-arm64`), сверяет `SHA256SUMS.txt` и применяет обновление через `agent-ai-shim --apply-update` с автоматическим откатом при сбое.
- Устаревшие временные файлы и архивы прошлых обновлений автоматически удаляются в фоне после запуска.

---

## Контакты и ссылки

- **Telegram-канал проекта и DNS:** [https://t.me/lunemi_dns](https://t.me/lunemi_dns)
- **Релизы на GitHub:** [https://github.com/br1ckzzz/AgentAIProxy/releases](https://github.com/br1ckzzz/AgentAIProxy/releases)
- **История изменений:** [CHANGELOG.md](CHANGELOG.md)
- **Лицензия:** [MIT](LICENSE)
