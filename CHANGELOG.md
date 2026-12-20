# Changelog

Все заметные изменения проекта `AgentAIProxy` документируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версионирование следует [Semantic Versioning](https://semver.org/).

## [0.6.2] - 2026-12-20

### Добавлено
- **Автоматическая защита `Kill Switch` при старте в «Простом» режиме (`ui/src/App.tsx`, `ui/src/pages/SimpleHomePage.tsx`):** кнопка **«Старт»** (и «Автоподбор» в Простом режиме) выполняет живую проверку/подключение маршрута и автоматически включает `Kill Switch` для прокси/VPN-туннелей, чтобы исключить утечку IP при обрыве соединения.
- **Умный `Split-Tunnel TUN` только по необходимости (`appNeedsSplitTunnel` в `ui/src/utils/uiHelpers.ts`, `ui/src/pages/SimpleHomePage.tsx`):** `Split-Tunnel TUN` больше не требуется включать заранее для всех программ — при запуске из «Простого» режима он включается автоматически только для клиентов, которым действительно нужен виртуальный адаптер (`CLI`, `MSIX`, `Codex`), не запрашивая лишний UAC для обычных Chromium/Electron IDE (Antigravity, Cursor, VS Code).

### Исправлено
- **Усилена «защита от дурака» перед запуском программ (`crates/desktop/src/state/mod.rs`, `routing.rs`, `dns_diag.rs`):** добавлен сессионный флаг `route_verified` — устаревший пинг (`last_latency_ms`) из сохранённого конфига больше не разблокирует кнопку «Запуск» до реальной проверки маршрута в текущей сессии; `set_bridge_connected(true)` теперь проверяет маршрут вживую и держит запуск заблокированным при недоступном сервере.
- **Честный статус в шапке и необрезаемые тумблеры в «Расширенном» режиме (`ui/src/App.tsx`, `ui/src/styles/theme.css`):** верхняя плашка больше не пишет «Всё включено само» до проверки маршрута (показывает «Маршрут не проверен» / «Защита активна · Kill Switch» / «Мост на паузе»), а сетка быстрых режимов в Расширенном режиме (`minmax(200px, 1fr)`) теперь отображает полные названия `Kill Switch`, `Все зарубежные`, `Split-Tunnel TUN`, `Закрепить` без обрезки многоточием.

## [0.6.1] - 2026-12-20

### Изменено
- **Упрощение «Простого» режима (`ui/src/pages/SimpleHomePage.tsx`):** убраны кнопка «Открыть Antigravity + Codex» и лишняя надпись «Нужно настроить»; при клике на «Запуск» для ненастроенного приложения автоматически выполняется настройка (`setupApp`) и запуск в 1 клик.

### Добавлено
- **Сохранение ширины и высоты окна в конфиге и профиле настроек (`WindowSize`, `simple_window_size`, `extended_window_size`):** ручные размеры окна запоминаются раздельно для «Простого» и «Расширенного» режимов (с debounce 500 мс и безопасными границами), восстанавливаются при запуске и переключении режима, а также переносятся при экспорте/импорте настроек.

### Исправлено
- **Подрезание нижней панели при переключении режимов (`ui/src/styles/theme.css`, `crates/desktop/tauri.conf.json`, `crates/desktop/src/commands.rs`):** увеличены базовые размеры окон (`800×610` и `980×660`), добавлен `flex-shrink: 0` для карточек и нижней полосы, чтобы кнопка «Восстановить интернет» не обрезалась.

## [0.6.0] - 2026-12-20

### Добавлено
- **Обновлённый интерфейс (по просьбам пользователей):** добавлено переключение между компактным режимом **«Простой»** (`780×560`, Мини-Bento с двумя карточками и быстрым запуском программ) и режимом **«Расширенный»** (`960×640`, компактный Bento с полным доступом к узлам, DNS, журналу и диагностике) с автоматической подстройкой размера окна, узким SVG-рельсом с контурными иконками и обновлённым стартовым Гидом (`OnboardingModal.tsx`).
- **Понятные уведомления и ошибки (`ui/src/utils/humanizeError.ts`):** всплывающие уведомления (конфликт `198.18.0.1`, `401`, `403`/геоблок, таймауты, TLS, UAC, NRPT) теперь объясняются простым русским языком с причиной и следующим шагом, а технические детали спрятаны в сворачиваемый спойлер «Технические детали».
- **Живая проверка ответа модели и отсев геоблока:** добавлена проверка `check_model_response_live` через текущий мост без переподключения и перезапуска Xray (универсально для `Antigravity / Gemini` и `ChatGPT / Codex`), а автоподбор (`TunnelFinder`) жёстко отсеивает серверы с гео-ограничениями (`region not supported`, `not available in your region` и др.).
- **Расширение базы AI-доменов (`crates/core/src/routing.rs`):** в `default_ai_domains()` добавлены 5 категорий доменов (Google AI/Gemini/Flow/IDX/Antigravity, OpenAI & Anthropic включая `oaisidekickupdates.blob.core.windows.net`, AI-кодинг/IDE/веб-билдеры, LLM-чаты/арены/инференс/HuggingFace, музыка/видео/изображения/текст) без дубликатов.
- **Автономное снятие гео-блоков в расширении браузера (`browser-extension/`):** отдельные переключатели для Google Flow, Flow Music и AI Studio (`unlock-hook.js`, `unlock-status.js`), работающие даже когда десктопное приложение выключено или на паузе; добавлен отдельный релизный архив `browser-extension.zip` и защита автообновлятора (`updater.rs`).
- **Экспорт и импорт настроек (`agentaiproxy.bundle.v1`):** добавлены выгрузка и загрузка профилей/правил/DNS с выбором «Без секретов» или «С секретами» (с подтверждением предупреждения и повторным шифрованием в DPAPI при импорте).
- **Аварийный `Восстановить интернет.cmd`:** рядом с `AgentAIProxy.exe` в портативный архив добавлен скрипт с меню быстрого отката (`--recover`), удаления оставшихся правил NRPT `AgentAIProxy` с UAC и глубокого сброса сетевого стека Windows (`WinHTTP`, `Winsock`, `IP`) на случай недоступности GUI/WebView2.
- **Диагностика системного DNS (`NRPT`):** добавлена команда `check_nrpt_effective` и блок проверки во вкладке «Диагностика», проверяющий реальное попадание `api.openai.com` в `198.18.0.0/15`, а также сторонние правила NRPT в групповых политиках (`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`).

### Исправлено
- **Улучшение восстановления интернета и диагностики конфликтов (`crates/dns-engine`, `crates/app-manager`, `scripts/package-portable.ps1`):** добавлена read-only проверка файла `hosts` на сторонние записи от анлокеров и блокировку чтения (без автоматической перезаписи пользовательского файла), проверка второго ключа NRPT в групповых политиках (`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`) и 3-пунктовое меню в `Восстановить интернет.cmd` (`--recover`, очистка оставшихся правил NRPT `AgentAIProxy` с UAC, глубокий сброс `winhttp`/`winsock`/`int ip` с подтверждением).
- **`NODE_USE_ENV_PROXY=1` в системном `Proxy ENV` и предупреждение у `chromium_flag_only`:** `crates/app-manager/src/windows_pac.rs` теперь выставляет и аккуратно откатывает `NODE_USE_ENV_PROXY=1` (не затирая пользовательское значение), чтобы дочерние Node.js-процессы (например, в Codex Desktop) подхватывали прокси; рядом с галочкой «Только флаг Chromium» в UI добавлено предупреждение о поломке дочерних не-Chromium процессов (`codex.exe` и списка проектов).
- **Сохранение родных иконок программ (`crates/app-manager/src/configurator.rs`):** исправлена обработка значения `",0"` в `apply_shortcut_setup` и добавлен поиск реального исполняемого файла внутри MSIX-пакета в `create_launcher_shortcut` для нулевых `AppExecutionAlias`.
- **Квоты и синхронизация аккаунтов Antigravity:** поддержаны оба пути `state.vscdb` (`Antigravity IDE` и `Antigravity`), добавлено чтение активного email из `app_storage.json`, а ответ `HTTP 401` больше не скрывается — отображается статус «Квоты из кэша ({дата}) — токен истёк» (`token_expired = true`) с понятной подсказкой.
- **Конфликт Wintun `198.18.0.1` (`crates/wintun-engine/src/router.rs`):** при ошибке `already exists` / `Этот объект уже существует` выполняется проверка `show addresses` на своём адаптере и возвращается понятный маркер `ADDRESS_CONFLICT_198_18_0_1` при реальном конфликте с другим VPN-клиентом.

## [0.5.16] - 2026-12-17

### Добавлено
- **Отображение лимитов и квот во вкладке «Аккаунты Antigravity» (`ui/src/pages/AccountsPage.tsx`):** для каждого аккаунта добавлен блок **«Лимиты и квоты»** с прогресс-барами по группам (`Gemini` и `Claude / GPT` — окна `5 ч` и `Неделя`), цветовой индикацией остатка, обратным отсчётом до сброса (`Сброс через ...`) и временем последнего обновления, при сохранении чистого списка моделей без лишних процентов на каждой пилюле.

### Исправлено
- **Неразрушающее слияние квот (`merge_quota_snapshots` в `crates/app-manager/src/antigravity.rs` и `crates/desktop/src/state/accounts.rs`):**
  - Обновление квот через REST API (`antigravity/2.41.1`) теперь синтезирует 5-часовые группы квот (`Gemini Models`, `Claude and GPT models`) из живых данных `quotaInfo` и объединяет их с уже сохранёнными недельными бакетами (`weekly`) без их затирания.
  - Деградированный ответ `loadCodeAssist` (`GOOGLE_TOS_NOT_SUPPORTED_BY_CLIENT` для unified-токенов) больше не затирает сохранённый тариф `Pro`, квоты и флагманский список моделей Gemini 4.
  - В `parse_imported_quota_value` учтён `buckets[*].observed_at` и восстановление пропавших групп квот при синхронизации из локальных источников (`cloud_accounts.db`).

## [0.5.15] - 2026-12-17

### Исправлено
- **Переключение и захват аккаунтов Antigravity 2.41+ (`gemini:antigravity-unified`):** в `crates/app-manager/src/antigravity.rs` и `crates/desktop/src/state/accounts.rs` добавлена полная поддержка нового ключа Windows Credential Manager `gemini:antigravity-unified` (`unified: true`, нормализация `auth_method: "consumer"`):
  - `write_classic_credential` теперь атомарно обновляет и проверяет обратным чтением оба ключа — `gemini:antigravity-unified` и совместимый `gemini:antigravity`, устраняя ситуацию, когда после верификации/входа в Antigravity 2.41+ переключение оставляло старый аккаунт.
  - `read_classic_credential` и сканирование ПК (`discover_all_local_accounts`) читают оба ключа с приоритетом `gemini:antigravity-unified` и извлекают email из JWT `token.id_token`, если верхнеуровневое поле `id_token_email` отсутствует.
- **Сравнение коротких 8.3-путей Windows при проверке ярлыков (`crates/app-manager/src/configurator.rs`):** в `paths_equal_ignore_case` добавлена fallback-канонизация путей, устраняющая ложный drift на системах с короткими именами каталогов (`RUNNER~1` и длинные имена пользователей).
- **Гигиена релизных сборок (`Cargo.toml`, `scripts/package-portable.ps1`):** включён `strip = "symbols"`, `--remap-path-prefix` и бинарная проверка Privacy Gate на отсутствие локальных пользовательских путей сборки в `.exe`.

## [0.5.14] - 2026-12-15

### Добавлено
- **Автоочистка прокси и NRPT при перезагрузке/выключении Windows:** добавлен нативный Win32-перехватчик `WM_QUERYENDSESSION` / `WM_ENDSESSION` (`crates/desktop/src/shutdown_hook.rs`, `SetProcessShutdownParameters(0x3FF)`), который синхронно за < 2 мс удаляет `AutoConfigURL` и `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` из `HKCU\Environment` до завершения сеанса ОС.
- **Страховка `RunOnce` на случай BSOD или отключения питания:** при включённом PAC или `Proxy ENV` регистрируется `HKCU\...\RunOnce\AgentAIProxyBootCleanup` (`AgentAIProxy.exe --recover-proxy-on-boot`), который автоматически очищает зависшие настройки прокси при следующем входе в Windows, если приложение не запущено.
- **Нативное Win32-удаление NRPT и обработчик завершения ОС в `elevated-helper`:** добавлены `crates/dns-engine/src/nrpt_native.rs` (`has_owned_nrpt_rules`, `remove_owned_nrpt_native`, сброс кеша через `System32\dnsapi.dll`) и `crates/elevated-helper/src/shutdown.rs` (`CTRL_SHUTDOWN_EVENT` / `CTRL_LOGOFF_EVENT`) — удаление правил NRPT занимает ~1 мс без запуска `powershell.exe`.
- **Обнаружение оставшихся правил NRPT:** `AppCoordinator` при старте и `recover_internet` проверяют `HKLM\...\DnsPolicyConfig` (без прав администратора) и сообщают/очищают «осиротевшие» правила `AgentAIProxy`.

### Исправлено
- **Очистка логов от внутренних полей `log.*` (`crates/core/src/logging.rs`):** в `RedactingLogLayer` исключены `log.file`, `log.line` и `log.module_path`, чтобы пути сборки `.cargo` и имя пользователя Windows не попадали в журнал и экспорт; `log.target` отображается как подсистема вместо `[log]`.
- **Мгновенное восстановление встроенных DNS после удаления дубликата (`crates/desktop/src/state/dns_diag.rs`):** удаление пользовательской DNS-записи, перекрывавшей встроенный сервер (например, `Lunemi DNS`), сразу возвращает встроенный профиль в список без перезапуска.
- **Уточнение поля прямых IP DNS в UI (`ui/src/pages/DnsPage.tsx`):** поле переименовано в «Прямые IP-адреса самого DNS-сервера (опционально)» с подсказкой `?` против ввода `1.1.1.1`/`8.8.8.8` для чужого домена (причина ошибки TLS `NotValidForName`).
- **Ускоренный fallback расширения браузера (`browser-extension/background.js`):** таймаут опроса `127.0.0.1` сокращён с `1.5 с` до `0.6 с` для более быстрого перехода в `DIRECT` при выключенном `AgentAIProxy`.

## [0.5.13] - 2026-12-14

### Добавлено
- **Lunemi DNS (`DoH`, `DoT`, `DoQ`) в встроенном пуле:** добавлены профили `lunemi-doh` (`https://lunemi.ru/dns-query`), `lunemi-dot` (`tls://lunemi.ru:853`) и `lunemi-doq` (`quic://lunemi.ru:853`) с автоматической миграцией существующих `config.v1.json` и канонической дедупликацией.
- **Автозапуск Windows (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`):** нативный Win32-модуль без UAC/PowerShell (`crates/app-manager/src/autostart.rs`), поддержка `--autostart` / `--minimized`, выбор режима старта (**«Без обхода»** в режиме ожидания или **«Сразу с обходом»** с автоподбором/закреплённым маршрутом и PAC) и карточка настроек во вкладке «Подключение».
- **Расширенный Гид и контекстная помощь `?` во всех 6 разделах:** кликабельный обзор всех вкладок в `OnboardingModal.tsx` и подсказки `HelpTip` на каждой вкладке («Приложения», «Подключение», «Аккаунты», «DNS», «Журнал», «Диагностика»).

## [0.5.12] - 2026-12-13

### Добавлено
- **Импорт покупных прокси без схемы (`parse_user_proxy_input`, `extractUrisFromPaste`):** добавлена поддержка популярных форматов из личных кабинетов (`ip:port:user:pass`, `user:pass@ip:port`, `ip:port@user:pass`, `ip:port`, `[ipv6]:port:user:pass`, а также `socks5://ip:port:user:pass` и `socks5:ip:port:user:pass`), включая пароли со спецсимволами `:`, `@`, `#` и многострочную вставку во вкладке «Подключение».
- **Памятка по проверке и смене региона Google-аккаунта:** в Гид новичка (`OnboardingModal.tsx`) добавлен блок со ссылками `policies.google.com/terms` и `policies.google.com/country-association-form` и копированием в 1 клик, а также контекстные подсказки `?` во вкладках «Аккаунты Antigravity» и «Приложения» для Antigravity / Gemini.

## [0.5.11] - 2026-12-13

### Исправлено
- **Пауза в расширении браузера (`browser-extension/background.js`):** ручная кнопка «Поставить на паузу» (`enabled: false`) теперь честно переводит браузер в `{ mode: "direct" }` (`status: "disabled"`) вместо скрытого применения устаревшего `config.js` PAC с `return _PROXY_DIRECTIVE;` при включённом Kill Switch.
- **Отображение режима `Все зарубежные` (`browser-extension/popup.js`, `browser-extension/background.js`):** при активном флаге `proxy_all_foreign` в настольном приложении всплывающее окно расширения теперь явно показывает статус `Все зарубежные` (`Все зарубежные (в приложении)`), обновляет бейдж и корректно классифицирует активную вкладку (`.ru`/`.su`/`.рф` → `Напрямую`, зарубежные домены → `Через мост`).
- **Спам логов и синхронизация `full_proxy` (`browser-extension/background.js`, `crates/net-engine/src/bridge.rs`):** 30-секундный health-чек расширения больше не шлёт повторные `POST /extension-mode?full=0` и не сбрасывает режим другого браузера; `BridgeRuntime::set_full_proxy_mode` пишет запись в журнал только при фактическом изменении состояния флага.

## [0.5.10] - 2026-12-13

### Исправлено
- **Проверка закреплённого маршрута (`route_pinned`):** устранена блокировка с серым статусом при нажатии «Закрепить» до автоподбора или после перезапуска программы — в `RouteBanner.tsx` добавлена кнопка «Проверить маршрут», нажатие «Закрепить» на непроверенном маршруте сразу запускает проверку, а кнопка у активного профиля в `ConnectionPage.tsx` («Проверить») остаётся активной.
- **Иконки окна и панели задач Windows (`Bridge Prism`):** в `crates/desktop/src/main.rs` добавлен явный `window.set_icon(...)` при инициализации окна (корректная установка иконки панели задач), `crates/desktop/icons/icon.ico` пересобран в классическом формате 32bpp DIB (`16/32/48`) + PNG (`256×256`), а в `crates/desktop/build.rs` добавлены `cargo:rerun-if-changed` для файлов иконок.

## [0.5.9] - 2026-12-13

### Добавлено
- **Логотип Bridge Prism и облегчённые иконки:** обновлён `crates/desktop/icons/icon.ico` (~9,4 КБ со слоями `16/24/32/48/64/256` PNG-in-ICO), `icon.png`, векторный SVG-знак в `Sidebar.tsx` и набор иконок расширения браузера `browser-extension/icons/icon{16,32,48,128}.png`.
- **Гид новичка и подсказки `?`:** добавлен пошаговый экран первого запуска (`OnboardingModal.tsx`) и кнопка «Как начать (Гид)» в сайдбаре, а также контекстные подсказки `HelpTip` рядом с ключевыми настройками (автоподбор, быстрые режимы, сброс сети, настройка запуска, PAC, Wintun).
- **Быстрые режимы на главном экране:** в `RouteBanner.tsx` вынесены 4 переключателя (`Kill Switch`, `Все зарубежные`, `Split-Tunnel TUN`, `Закрепить`), а `Селективный PAC` отображается как пассивный статус `PAC активен`.
- **Аккордеон профилей с поиском (`ConnectionPage.tsx`):** активный профиль всегда закреплён сверху, остальные при количестве больше 3 скрываются под сворачиваемым аккордеоном с поиском по имени, стране и протоколу.

### Изменено
- **Минималистичный гибридный интерфейс и лёгкие анимации:** светлая (`Quiet Slate`) и тёмная (`Carbon Graphite`) темы с мягкими тенями и слоями (`theme.css`), нативная рамка Windows 11 `Mica` в `crates/desktop/src/main.rs` (без `unsafe`), композиторные переходы (`transform`/`opacity`/`grid-template-rows`) с поддержкой `prefers-reduced-motion` и удаление `backdrop-filter: blur` с модальной подложки.
- **Редизайн расширения браузера (`browser-extension/`):** минималистичный `popup.html`/`popup.js` с автоматической светлой/тёмной темой (`prefers-color-scheme`), логотипом Bridge Prism, переключателем «Весь браузер (вход)» с подсказкой `?`, понятными инструкциями при офлайне и упаковкой `icons/` через `export_browser_extension` и `scripts/package-portable.ps1`.

## [0.5.8] - 2026-12-13

### Добавлено
- **Закрепление маршрута (`route_pinned`):** добавлен переключатель в `RouteBanner` и `ConnectionPage` (команда `set_route_pinned` + сохранение в `AppConfig`), блокирующий переопределение маршрута через автоподбор/DPI-подбор/watchdog до снятия закрепления или удаления активного профиля.
- **Типизированная диагностика зондов (`ProbeFailureKind`):** разделение обязательных и опциональных (`required: false`, например `chatgpt.com` для Codex и `claude.ai` для Claude) хостов, классификация антибот-вызовов Cloudflare (`cf-mitigated`), блокировок политики/квот и HTML captive-порталов.
- **Надёжность DNS и обнаружения клиентов (Волна 1):**
  - Пакетированная пре- и пост-верификация ручного DNS (`ApplyManualAdapterDns` -> `ManualDnsApplyResult`) с авто-откатом по снимку и маркером аварийного восстановления `manual-dns.active`, а также фильтрацией виртуальных/VPN-адаптеров при пустом списке.
  - Нативное обновление `HKCU\Environment\Path` через `windows-sys` (без запуска `powershell.exe`), восстановление потерянных бэкапов в `app-backups/*/manifest.json`, обнаружение `ChatGPT Classic.exe`, Codex CLI (`WinGet`/`Scoop`/`~/.codex`/`pnpm`/`bun`) и встроенного `Claude Code`, а также расширенная диагностика (`scan_warnings`, `dead_loopback_proxies`, `fake_ip_adapters`).
  - Защита от удаления настроенных пользовательских приложений (`configured`) до отката настроек.

### Исправлено
- **Статус готовности маршрута (`route_ready`):** выровнен со статусом проверки в баннере (`exit_ip` / `last_latency_ms`), чтобы кнопка «Запустить через прокси» и её стили корректно блокировались без реально проверенного маршрута.
- **Белый экран во вкладке DNS (`DnsPage.tsx`):** удалён дублирующийся `useEffect` внутри рендера списка серверов (`orderedServers.map(...)`), который нарушал порядок React-хуков при добавлении или перестановке пользовательского DNS.
- **Маршрутизация, Kill Switch и расширение браузера:** исправлен UDP-обход TCP-проверки для профилей `AmneziaWG`, устранена взаимная блокировка Kill Switch HTTP 503 при `PostStart`, добавлено 90-секундное охлаждение упавших узлов и сериализация обновлений прокси (`applyQueue` / `upstream_ok` / `proxy_all_foreign`) в расширении браузера; устранены гонки `route_op_lock` и блокировки `watchdog`.

## [0.5.7] - 2026-12-12

### Добавлено
- **Поддержка AmneziaWG и ссылок `vpn://`:**
  - Реализован декодер ссылок Amnezia `vpn://...` (Qt `qCompress` + `zlib` + JSON) в `crates/net-engine/src/amnezia.rs` для контейнеров AmneziaWG / WireGuard (`amnezia-awg`, `amnezia-awg2`, `amnezia-wireguard`) и Amnezia Xray (`amnezia-xray` → `vless://`), а также импорт URI `amneziawg://`, `awg://`, `wireguard://`, `wg://` и сырых INI-конфигов `[Interface]`/`[Peer]` с параметрами обфускации (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`).
  - Добавлен пиннованный sidecar `awg-wireproxy` `v2.1.0` (`wireproxy.exe` с проверкой SHA-256), запуск через `XraySupervisor::start_wireproxy` с затиранием временного конфига нулями при остановке, хранение конфигов в DPAPI и маскирование `vpn://`, `PrivateKey` и `PresharedKey` в `redact_secrets`.
  - В `external_proxies.rs` добавлено распознавание процессов `amneziavpn.exe` / `amneziawg.exe` и каталога `%APPDATA%\AmneziaVPN.ORG`.
  - В UI добавлен импорт `vpn://` / `amneziawg://` / `.conf` и карточка/баннер загрузки `wireproxy.exe`; `wireproxy.exe` включён в переносимый архив (`scripts/package-portable.ps1`).
- **Блокировка запуска «Запустить через прокси» без выбранного маршрута:**
  - В `RouteStateSnapshot` добавлено поле `route_ready` (`AppCoordinator::is_route_ready`), а `AppCoordinator::launch_app` отклоняет запуск приложения при отсутствии готового маршрута, на паузе или при сработавшем Kill Switch; кнопка «Запустить через прокси» в `AppsPage.tsx` отключается с подсказкой причины.

### Исправлено
- **Быстрое восстановление интернета (`recover_internet` / `RestoreDns` / `teardown_locked`):**
  - Исправлена причина долгого восстановления сети: `elevated-helper` больше не сбрасывает DNS-настройки всех сетевых адаптеров Windows, если применялся только сессионный NRPT/Wintun (`!state.manual_dns_active`).
  - Восстановление из DNS-снимка (`restore_from_snapshot`) и сброс объединены в один вызов PowerShell вместо отдельного процесса на каждый адаптер; `teardown_elevated_helper` сразу вызывает `client.shutdown()` с короткими таймаутами, а `SendMessageTimeoutW(..., WM_SETTINGCHANGE)` использует таймаут 150 мс вместо 1000 мс.

## [0.5.6] - 2026-12-10

### Добавлено
- **Защитный модуль Kill Switch (плавный Fail-Closed без закрытия программ):**
  - В `AppConfig`, локальном мосте (`crates/net-engine/src/bridge.rs`) и координаторе добавлен режим `kill_switch_enabled` / команда `set_kill_switch`.
  - При обрыве прокси/`xray.exe`, выходе в заблокированную страну, активном `Direct`/`SmartDNS` или отключении моста запросы ИИ-агентов (и зарубежных сайтов в режиме «Все зарубежные») мгновенно блокируются (`HTTP 503 Service Unavailable` / SOCKS5 `0x02`) вместо отката на прямой IP — окна IDE (Antigravity, Cursor, VS Code) и браузера не закрываются и не теряют работу, а `.ru`/локальная сеть продолжают работать напрямую.
  - Фоновый Watchdog (`spawn_kill_switch_watchdog` в `crates/desktop/src/state/mod.rs`) каждые 2 секунды проверяет активность `xray.exe`, TCP-доступность внешнего прокси и `blocked_countries`, синхронизируя статус в баннере и системном трее.
  - `AutoRouter` (`strict_proxy_only`) при включённом Kill Switch запрещает откат на `Direct+DPI` и `SmartDNS+DPI`.
  - В режиме Kill Switch системный `/proxy.pac`, `config.js` и расширение браузера (`browser-extension/background.js`, `popup.js`) работают без `; DIRECT` и без автоперехода в `direct_fallback`, а отключение моста (`set_bridge_connected(false)`) сохраняет PAC/ProxyENV/Wintun направленными на мост для гарантированной блокировки.
  - Во вкладке **«Подключение»** добавлен переключатель **«Kill Switch (защита от утечки IP без закрытия программ)»**, уведомление о срабатывании, а «Восстановить интернет» чисто отключает Kill Switch для аварийного сброса.

## [0.5.5] - 2026-12-10

### Добавлено
- **Быстрое отключение/подключение обхода без сброса настроек приложений:**
  - В локальном мосте (`crates/net-engine/src/bridge.rs`) добавлен мягкий режим паузы (`set_paused`): локальный порт моста продолжает принимать соединения (открытые приложения и браузеры не падают с `ERR_PROXY_CONNECTION_FAILED`), но весь трафик и `/proxy.pac` переходят в `DIRECT` без DPI.
  - В координаторе и Tauri API добавлена команда `set_bridge_connected` (`AppCoordinator::set_bridge_connected`): при отключении останавливает `xray.exe`, `winws`, системный PAC Windows, `Proxy ENV` и `Split-Tunnel Wintun` + `NRPT`, сохраняя ярлыки приложений и настройку `wintun_enabled`. При повторном подключении (или автоподборе маршрута) всё поднимается обратно.
  - Кнопка **«Отключить» / «Подключить»** добавлена в баннер маршрута (`RouteBanner`), карточку *«Режимы маршрутизации»* на вкладке **«Подключение»** и в меню системного трея (`Отключить обход (напрямую)` / `Подключить обход`).
- **Автоподхват `Split-Tunnel Wintun` при автоподборе и подключении:**
  - `prepare_route_for_launch` теперь автоматически поднимает `Split-Tunnel Wintun`, если он был включён пользователем ранее (в текущей или предыдущей сессии), и отображает статус в сводке запуска (`wintun_enabled` / `wintun_note` при отмене UAC).
- **Домен Google AI Studio (`alkalimakersuite-pa.googleapis.com`):** добавлен в миграцию конфига (`ensure_google_flow_domains`) как страховка в дополнение к суффиксу `googleapis.com` и покрыт тестами.

## [0.5.4] - 2026-12-10

### Добавлено
- **Проксирование всех зарубежных сайтов (включая встроенный браузер Antigravity и системный PAC):**
  - В `RoutingConfig` добавлен сохраняемый режим `proxy_all_foreign` и команда `set_proxy_all_foreign`: направляет все зарубежные сайты через мост, оставляя `.ru`, `.su`, `.рф`, `direct_bypass_domains`, `localhost` и локальные подсети напрямую.
  - Во вкладке **«Подключение»** (раздел *«Режимы маршрутизации»*) добавлен переключатель **«Проксировать все зарубежные сайты (включая встроенный браузер Antigravity)»** и бейдж `Все зарубежные` в баннере маршрута; при включении автоматически активируется/обновляется системный PAC Windows и синхронизируется `browser-extension`.

### Исправлено
- **Системный `/proxy.pac` теперь учитывает режим полного проксирования:** `generate_pac_with_options` и живой `/proxy.pac` на мосте возвращают `PROXY 127.0.0.1:<port>` для всех зарубежных доменов при активном `routing.proxy_all_foreign` или временном `/extension-mode?full=1`, сохраняя прямой маршрут для `.ru`/`.su`/`.рф`/LAN — это позволяет встроенному браузеру Antigravity, WebView и браузерам без расширения открывать заблокированные не-AI сайты.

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
