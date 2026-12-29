import { useEffect, useState } from "react";
import type { TabId, UiMode } from "../types/backend";

export const ONBOARDING_STORAGE_KEY = "agentaiproxy.onboarding_done_v1";

interface OnboardingModalProps {
  open: boolean;
  currentMode?: UiMode;
  platform?: string;
  onSelectMode?: (mode: UiMode) => void;
  onClose: (dontShowAgain: boolean) => void;
  onOpenConnection: () => void;
  onSelectTab?: (tab: TabId) => void;
}

function getGuideSections(isLinux: boolean): ReadonlyArray<{ id: TabId; title: string; desc: string }> {
  return [
    {
      id: "apps",
      title: "Приложения",
      desc: "ИИ-программы (Antigravity, Codex, Claude, Cursor, CLI), проверка ответа моделей и запуск.",
    },
    {
      id: "connection",
      title: "Подключение",
      desc: isLinux
        ? "Узлы, подписки, DPI-обход, Kill Switch, Split-TUN и экспорт/импорт настроек."
        : "Узлы, подписки, DPI-обход, Kill Switch, Wintun и экспорт/импорт настроек.",
    },
    {
      id: "accounts",
      title: "Аккаунты",
      desc: "Переключение Google-аккаунтов Antigravity (Classic/IDE) и просмотр квот.",
    },
    {
      id: "dns",
      title: "DNS",
      desc: isLinux
        ? "Выбор зашифрованных DNS (DoH/DoT/DoQ) и системный Split-DNS (systemd-resolved) для ИИ-доменов."
        : "Выбор зашифрованных DNS (DoH/DoT/DoQ) и системный NRPT для ИИ-доменов.",
    },
    {
      id: "logs",
      title: "Журнал",
      desc: "События программы и живой трафик через мост (экспорт без секретов).",
    },
    {
      id: "diagnostics",
      title: "Диагностика",
      desc: isLinux
        ? "Проверка доступности ИИ-сервисов, аудит клиентов и проверка Split-DNS / конфликтов."
        : "Проверка доступности ИИ-сервисов, аудит клиентов и проверка NRPT / конфликтов.",
    },
  ];
}

const GOOGLE_REGION_LINKS = [
  {
    id: "terms",
    label: "Проверить страну Google-аккаунта",
    url: "https://policies.google.com/terms",
  },
  {
    id: "form",
    label: "Форма смены региона Google",
    url: "https://policies.google.com/country-association-form",
  },
] as const;

const SIMPLE_FEATURES = [
  "Компактное окно 800×610 — удобно помещается на экране ноутбука",
  "Проверка ответа моделей, «Закрепить сервер» и выбор маршрута «По сервисам»",
  "Встроенный «Глубокий подбор» и запуск Antigravity, Codex, Claude и Cursor",
  "Обычные сайты и банки идут напрямую без VPN",
];

const EXTENDED_FEATURES = [
  "Kill Switch, Split-Tunnel TUN, DPI Desync, раздельные маршруты по ИИ-сервисам",
  "Опции для отдельных программ, свои домены, подписки и Smart DNS",
  "Импорт и экспорт настроек (с секретами или без)",
  "Живой журнал трафика и понятная диагностика ошибок",
];

const QUICK_HINTS = [
  {
    title: "1. Всё готово сразу",
    desc: "Мост, селективный PAC и защита включаются автоматически.",
  },
  {
    title: "2. Запустите программу",
    desc: "ИИ-приложения получают прокси изолированно, обычные сайты идут напрямую.",
  },
  {
    title: "3. Аварийный откат",
    desc: "Кнопка «Восстановить интернет» сбросит мост, сокеты и DNS-кэш.",
  },
];

const ROUTING_MODES_CARDS = [
  {
    title: "1. Один общий",
    badge: "Проще всего",
    desc: "Все ИИ-программы идут через один выбранный или автоматически подобранный маршрут. Обычные сайты (.ru) и локальная сеть всегда остаются напрямую.",
  },
  {
    title: "2. По сервисам",
    badge: "Гибрид на :18080",
    desc: "У каждой группы (Google / Antigravity, OpenAI / Codex, Claude, Cursor) может быть свой способ обхода на одном порту: например, Google через встроенный WARP MASQUE, а OpenAI через Smart DNS · Lunemi.",
  },
  {
    title: "3. Глубокий подбор",
    badge: "5 этапов",
    desc: "Когда обычный автоподбор не помог: по очереди проверяет личные узлы, встроенный WARP MASQUE, Smart DNS × DPI, автоматически собирает гибрид по сервисам и при необходимости пробует публичный пул.",
  },
] as const;

const MANUAL_VPN_PROTOCOLS = [
  {
    label: "VLESS (Reality, XHTTP, TCP, WS, gRPC), VMess, Trojan, Shadowsocks",
    code: "vless://, vmess://, trojan://, ss://",
  },
  {
    label: "WireGuard / AmneziaWG",
    code: ".conf с параметрами обфускации",
  },
  {
    label: "HTTP / HTTPS и SOCKS4 / SOCKS4a / SOCKS5",
    code: "с логином/паролем или без",
  },
  {
    label: "URL-подписки и локальный порт вашего VPN-клиента",
    code: "v2rayN, Hiddify, NekoRay, Clash, Sing-Box и др.",
  },
] as const;

interface ErrorRefItem {
  code: string;
  title: string;
  scope: "account" | "network";
  cause: string;
  action: string;
}

function getErrorReference(isLinux: boolean): ReadonlyArray<ErrorRefItem> {
  return [
    {
      code: "#3501 · SUBSCRIPTION_REQUIRED",
      title: "Нет доступа или лицензии у аккаунта",
      scope: "account",
      cause: "Сетевой обход уже сработал — ограничение стоит на самом аккаунте сервиса.",
      action: "Проверьте активный план/подписку или переключите аккаунт во вкладке «Аккаунты».",
    },
    {
      code: "Verification Required · Not eligible",
      title: "Требуется подтверждение профиля",
      scope: "account",
      cause: "Сервис принял IP, но просит подтвердить возраст/личность или сменить регион профиля.",
      action: "Пройдите проверку аккаунта Google (ссылки ниже) или войдите в другой аккаунт.",
    },
    {
      code: "Quota exceeded · 429 · Rate limit",
      title: "Исчерпан лимит запросов модели",
      scope: "account",
      cause: "Закончилась доступная квота выбранной модели на текущем аккаунте.",
      action: "Подождите сброса окна лимита, выберите другую модель или переключите аккаунт.",
    },
    {
      code: "Region not supported · 403",
      title: "Сервер выхода в заблокированном регионе",
      scope: "network",
      cause: "Выбранный прокси-узел определяется в неподдерживаемой стране или сайт открыт мимо расширения.",
      action: "Нажмите «Глубокий подбор» / «Автоподбор» или задайте отдельный маршрут для сервиса.",
    },
    {
      code: "Зависание сети · конфликт VPN / DNS",
      title: "Сторонний VPN или старый DNS-кэш",
      scope: "network",
      cause: isLinux
        ? "Чужой VPN или системный DNS (systemd-resolved / /etc/resolv.conf) перехватывает ИИ-домены или в ОС остались старые DNS-записи."
        : "Чужой VPN/NRPT перехватывает ИИ-домены или в ОС остались старые DNS-записи.",
      action: "Откройте «Диагностику» для проверки конфликтов или нажмите «Восстановить интернет».",
    },
  ];
}

function CheckOutlineIcon() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="var(--success)"
      strokeWidth="2.4"
      aria-hidden="true"
      style={{ flex: "0 0 auto", marginTop: 2 }}
    >
      <path d="M5 13l4 4L19 7" />
    </svg>
  );
}

export function OnboardingModal({
  open,
  currentMode = "simple",
  platform,
  onSelectMode,
  onClose,
  onOpenConnection,
  onSelectTab,
}: OnboardingModalProps) {
  const isLinux = platform === "linux";
  const guideSections = getGuideSections(isLinux);
  const errorReference = getErrorReference(isLinux);
  const [dontShowAgain, setDontShowAgain] = useState(true);
  const [selectedMode, setSelectedMode] = useState<UiMode>(currentMode);
  const [activeView, setActiveView] = useState<"modes" | "routing" | "errors">("modes");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setSelectedMode(currentMode);
      setActiveView("modes");
    }
  }, [open, currentMode]);

  const handleCopyLink = async (id: string, url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((curr) => (curr === id ? null : curr));
      }, 1800);
    } catch {
      // Ignore clipboard failures in restricted environments
    }
  };

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose(dontShowAgain);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, dontShowAgain, onClose]);

  if (!open) return null;

  const confirmMode = (mode: UiMode) => {
    onSelectMode?.(mode);
    onClose(dontShowAgain);
  };

  const altMode: UiMode = selectedMode === "simple" ? "extended" : "simple";

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="onboarding-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose(dontShowAgain);
        }
      }}
    >
      <div className="modal onboarding-modal">
        <div className="modal-header">
          <div className="onboarding-head-brand">
            <div className="brand-mark" aria-hidden="true">
              <svg width="28" height="28" viewBox="0 0 32 32">
                <rect
                  x="0.75"
                  y="0.75"
                  width="30.5"
                  height="30.5"
                  rx="7"
                  fill="#ffffff"
                  stroke="#cbd5e1"
                  strokeWidth="1.2"
                />
                <path d="M7.5 20L11.6 9.2H20.4L24.5 20H20.1L18.2 14.2H13.8L11.9 20Z" fill="#2563eb" />
                <rect x="6.8" y="21.6" width="18.4" height="3.2" rx="1.6" fill="#1e293b" />
              </svg>
            </div>
            <div>
              <h2 id="onboarding-modal-title" className="modal-title">
                Добро пожаловать в AgentAIProxy
              </h2>
              <p className="card-subtitle" style={{ marginTop: 2 }}>
                Выберите удобный режим — переключиться можно в любой момент
              </p>
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <div className="segmented" role="tablist" aria-label="Раздел гида">
              <button
                type="button"
                role="tab"
                aria-selected={activeView === "modes"}
                className={`segmented-btn${activeView === "modes" ? " active" : ""}`}
                onClick={() => setActiveView("modes")}
              >
                Режимы
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === "routing"}
                className={`segmented-btn${activeView === "routing" ? " active" : ""}`}
                onClick={() => setActiveView("routing")}
              >
                Подбор и маршруты
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === "errors"}
                className={`segmented-btn${activeView === "errors" ? " active" : ""}`}
                onClick={() => setActiveView("errors")}
              >
                Справочник ошибок
              </button>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              aria-label="Закрыть гид"
              onClick={() => onClose(dontShowAgain)}
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path d="M18 6L6 18" />
                <path d="M6 6l12 12" />
              </svg>
            </button>
          </div>
        </div>

        {activeView === "routing" ? (
          <div className="onboarding-routing-panel" role="tabpanel" aria-label="Подбор и маршруты">
            <div className="onboarding-routing-grid">
              {ROUTING_MODES_CARDS.map((card) => (
                <div key={card.title} className="onboarding-routing-card">
                  <div className="onboarding-mode-head">
                    <span className="onboarding-step-title">{card.title}</span>
                    <span className="pill pill-accent">{card.badge}</span>
                  </div>
                  <p className="onboarding-step-desc" style={{ margin: 0 }}>
                    {card.desc}
                  </p>
                </div>
              ))}
            </div>

            <div className="onboarding-fallback-footnote">
              <div className="onboarding-fallback-head">
                <span className="onboarding-step-title">
                  Если ни один автоматический подбор не помог — добавьте свой VPN или прокси
                </span>
                <button
                  type="button"
                  className="btn btn-gold btn-sm"
                  onClick={() => {
                    onSelectMode?.("extended");
                    onClose(dontShowAgain);
                    onOpenConnection();
                  }}
                >
                  Открыть «Узлы»
                </button>
              </div>
              <ul className="onboarding-protocol-list">
                {MANUAL_VPN_PROTOCOLS.map((proto) => (
                  <li key={proto.label}>
                    <strong>{proto.label}</strong>{" "}
                    <span className="onboarding-protocol-meta">({proto.code})</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        ) : activeView === "errors" ? (
          <div className="error-ref-panel" role="tabpanel" aria-label="Справочник ошибок">
            <p className="card-subtitle" style={{ margin: 0 }}>
              Часть ошибок выставляет сам провайдер на стороне аккаунта — в таких случаях сетевой
              обход уже работает и переустановка программы не требуется.
            </p>
            <div className="error-ref-list">
              {errorReference.map((item) => (
                <div key={item.code} className="error-ref-item">
                  <div className="error-ref-head">
                    <span className="error-ref-title">{item.title}</span>
                    <span
                      className={`pill ${item.scope === "account" ? "pill-warn" : "pill-accent"}`}
                    >
                      {item.scope === "account" ? "Аккаунт" : "Сеть"}
                    </span>
                  </div>
                  <code className="mono error-ref-code">{item.code}</code>
                  <div className="onboarding-step-desc">{item.cause}</div>
                  <div className="error-ref-action">{item.action}</div>
                </div>
              ))}
            </div>
            <div className="onboarding-region-box">
              <div className="onboarding-step-title">Проверка и смена региона Google-аккаунта</div>
              <div className="onboarding-links">
                {GOOGLE_REGION_LINKS.map((item) => (
                  <div key={item.id} className="onboarding-link-row">
                    <div className="onboarding-link-meta">
                      <span className="onboarding-link-label">{item.label}</span>
                      <code className="mono onboarding-link-url">{item.url}</code>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void handleCopyLink(item.id, item.url)}
                    >
                      {copiedId === item.id ? "Скопировано" : "Копировать"}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <>
            {/* Mode selection cards */}
            <div className="onboarding-mode-grid" role="radiogroup" aria-label="Выбор режима интерфейса">
              <button
                type="button"
                role="radio"
                aria-checked={selectedMode === "simple"}
                className={`onboarding-mode-card${selectedMode === "simple" ? " selected" : ""}`}
                onClick={() => setSelectedMode("simple")}
              >
                <div className="onboarding-mode-head">
                  <span className="onboarding-mode-title">Простой</span>
                  <span className="pill pill-accent">Рекомендуется</span>
                </div>
                <p className="onboarding-mode-desc">
                  Компактное окно без лишних кнопок — основные функции включаются сразу сами.
                </p>
                <ul className="onboarding-mode-list">
                  {SIMPLE_FEATURES.map((text) => (
                    <li key={text}>
                      <CheckOutlineIcon />
                      <span>{text}</span>
                    </li>
                  ))}
                </ul>
              </button>

              <button
                type="button"
                role="radio"
                aria-checked={selectedMode === "extended"}
                className={`onboarding-mode-card${selectedMode === "extended" ? " selected" : ""}`}
                onClick={() => setSelectedMode("extended")}
              >
                <div className="onboarding-mode-head">
                  <span className="onboarding-mode-title">Расширенный</span>
                  <span className="pill">Полный контроль</span>
                </div>
                <p className="onboarding-mode-desc">
                  Компактный командный центр (960×640) с тонкими настройками сети и журналом.
                </p>
                <ul className="onboarding-mode-list">
                  {EXTENDED_FEATURES.map((text) => (
                    <li key={text}>
                      <CheckOutlineIcon />
                      <span>{text}</span>
                    </li>
                  ))}
                </ul>
              </button>
            </div>

            {/* 3 short hints */}
            <div className="onboarding-hints-row">
              {QUICK_HINTS.map((hint) => (
                <div key={hint.title} className="onboarding-hint-card">
                  <div className="onboarding-step-title">{hint.title}</div>
                  <div className="onboarding-step-desc">{hint.desc}</div>
                </div>
              ))}
            </div>

            {/* Collapsible reference details: sections & Google region links */}
            <details className="onboarding-more">
              <summary>Разделы программы и проверка региона Google-аккаунта</summary>
              <div className="onboarding-more-body">
                <div className="onboarding-sections-grid">
                  {guideSections.map((sec) => (
                    <button
                      key={sec.id}
                      type="button"
                      className="onboarding-section-card"
                      onClick={() => {
                        onSelectMode?.("extended");
                        onClose(dontShowAgain);
                        if (onSelectTab) {
                          onSelectTab(sec.id);
                        } else if (sec.id === "connection") {
                          onOpenConnection();
                        }
                      }}
                    >
                      <span className="onboarding-section-title">{sec.title}</span>
                      <span className="onboarding-section-desc">{sec.desc}</span>
                    </button>
                  ))}
                </div>

                <div className="onboarding-region-box">
                  <div className="onboarding-step-title">
                    Google / Antigravity пишет «страна не поддерживается»?
                  </div>
                  <div className="onboarding-step-desc">
                    Google проверяет не только IP, но и страну самого аккаунта (возраст 18+):
                  </div>
                  <div className="onboarding-links">
                    {GOOGLE_REGION_LINKS.map((item) => (
                      <div key={item.id} className="onboarding-link-row">
                        <div className="onboarding-link-meta">
                          <span className="onboarding-link-label">{item.label}</span>
                          <code className="mono onboarding-link-url">{item.url}</code>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => void handleCopyLink(item.id, item.url)}
                        >
                          {copiedId === item.id ? "Скопировано" : "Копировать"}
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </details>
          </>
        )}

        <div
          className="modal-footer"
          style={{ justifyContent: "space-between", alignItems: "center" }}
        >
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={dontShowAgain}
              onChange={(e) => setDontShowAgain(e.target.checked)}
            />
            <span>Не показывать этот гид при запуске</span>
          </label>
          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => confirmMode(altMode)}
            >
              {altMode === "extended" ? "Открыть «Расширенный»" : "Открыть «Простой»"}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => confirmMode(selectedMode)}
            >
              {selectedMode === "simple"
                ? "Начать в «Простом» режиме"
                : "Начать в «Расширенном» режиме"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
