# Changelog

Все заметные изменения проекта `AgentAIProxy` документируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версионирование следует [Semantic Versioning](https://semver.org/).

## [0.5.3] - 2026-12-09

### Добавлено
- **Умный автоподбор с максимальной системной подготовкой (без авто-патчинга программ):**
  - Перед ранжированием маршрутов `Автоподбор` автоматически сканирует локальные VPN-клиенты (`v2rayN`, `Hiddify`, `Clash`, `Happ`).
  - После нахождения рабочего канала `prepare_route_for_launch` автоматически включает системный PAC Windows, переменные среды прокси (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`), синхронизирует `browser-extension` (`config.js` с актуальным портом моста и PAC) и обновляет уже активный Split-TUN / NRPT (без лишних UAC-запросов).
  - В баннере маршрута (`RouteBanner`) добавлен индикатор `Proxy ENV`, в карточке автоприменения уточнён текст опции, а сводка запуска отображает все применённые системные компоненты.
- **Готовый дистрибутив с сайдкарами «из коробки»:**
  - Портативный архив (`scripts/package-portable.ps1`) теперь сразу включает проверенные по SHA-256 бинарники `bin/xray.exe` (`xray-core v26.11.9`) и `bin/wintun.dll` (`wintun v0.14.1`).
  - При запуске приложения (`AppCoordinator::init_internal`) выполняется автоматическая синхронизация комплектных бинарников из `<install_dir>/bin/` в `%LOCALAPPDATA%\AgentAIProxy\bin` с проверкой SHA-256.
  - В `scripts/package-portable.ps1` добавлен Privacy Hygiene Gate: автоматическая блокировка попадания в архив `config.js`, `config.v1.json`, `secrets.dpapi.json`, логов, БД, бэкапов, `.env`, локальных путей пользователей и токенов.
- **Google Flow и режим полного проксирования входа в расширении браузера:**
  - В список доменов AI по умолчанию и авто-миграцию конфига (`ensure_google_flow_domains`) добавлены `labs.google`, `flow.google`, `notebooklm.google.com`, `jules.google.com`, `myaccount.google.com`, `ogs.google.com`, `accounts.youtube.com`, `gds.google.com`.
  - В локальном мосте (`crates/net-engine/src/bridge.rs`) добавлен эндпоинт `/extension-mode?full=1|0` (защищён заголовком `X-AgentAIProxy-Extension: 1`), а в popup расширения — кнопка **«Весь браузер через мост (вход)»** (`ALL`) для прохождения OAuth/выбора аккаунта Google (с сохранением прямого доступа к localhost/LAN и автосбросом при паузе).
- **Поддержка MSIX-приложений:** безопасная настройка и откат приложений из Microsoft Store (MSIX) через ярлыки-лаунчеры с сохранением бэкапов.

### Изменено
- **Автоподбор больше не настраивает неустановленные/невыбранные программы автоматически:** `prepare_route_for_launch` больше не патчит все найденные приложения подряд — уже настроенные пользователем программы продолжают проверяться и восстанавливаться при смене порта моста, а выбор новых приложений полностью остаётся за пользователем во вкладке **«Приложения»**.

### Исправлено
- **Chrome PAC ASCII (`Error: 'pacScript.data' supports only ASCII code`):** генератор PAC (`crates/net-engine/src/pac.rs`) преобразует не-ASCII правила в Punycode (исключая дубли вроде `.рф` и `.xn--p1ai`) и экранирует оставшиеся Unicode-символы, а расширение дополнительно прогоняет PAC через `toAsciiPacScript()` с защитным `try/catch`.

## [0.5.1] - 2026-12-07

### Добавлено
- Индикация активного подключения к мосту и результата перепроверки в popup-окне и иконке расширения браузера (`browser-extension/`).
- Модульная реорганизация `crates/desktop/src/state/` (выделены подмодули `apps`, `profiles`, `accounts`, `routing`, `dns_diag`, `updater_sidecars`, `helpers`, `types`) и декомпозиция `ui/src/pages/ConnectionPage.tsx` (`DpiBypassCard`, `PublicTunnelsCard`, `AdvancedRoutingCard`, `ProfileEditorModal`).

### Исправлено
- Усиление безопасности FFI/IPC, устойчивости DNS (Bootstrap IP и защита от циклов/сбоев резолвинга), доступности интерфейса (a11y) и обработки ошибок по результатам комплексного ревью.

## [0.5.0] - 2026-12-05

### Добавлено
- Первая публичная сборка AgentAIProxy с Rust workspace из 8 крейтов, Tauri v2 + React/TypeScript интерфейсом, 3-этапным пулом публичных туннелей, userspace DPI desync, единым DNS-движком, опциональным Split-Tunnel Wintun + NRPT, DPAPI-хранилищем секретов, режимом офлайн-восстановления `--recover`, CI/CD пайплайном и портативным упаковщиком (`scripts/package-portable.ps1`).
