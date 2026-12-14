import { useEffect, useState } from "react";
import type { TabId } from "../types/backend";

export const ONBOARDING_STORAGE_KEY = "agentaiproxy.onboarding_done_v1";

interface OnboardingModalProps {
  open: boolean;
  onClose: (dontShowAgain: boolean) => void;
  onOpenConnection: () => void;
  onSelectTab?: (tab: TabId) => void;
}

const GUIDE_SECTIONS: ReadonlyArray<{ id: TabId; title: string; desc: string }> = [
  {
    id: "apps",
    title: "Приложения",
    desc: "Список ваших ИИ-программ (Antigravity, Cursor, VS Code, Claude, Codex, CLI). Настройка запуска без изменения .exe, запуск через прокси, проверка/откат и кнопка «Восстановить интернет».",
  },
  {
    id: "connection",
    title: "Подключение",
    desc: "Добавление ключей, подписок и покупных прокси (vless://, vpn://, ip:port:user:pass), автоподбор маршрута, DPI-обход, Kill Switch / PAC / Wintun, расширение браузера и автозапуск Windows.",
  },
  {
    id: "accounts",
    title: "Аккаунты",
    desc: "Управление несколькими Google-аккаунтами Antigravity (Classic и IDE): поиск на ПК, переключение на лету и просмотр моделей/квот. Токены шифруются через DPAPI.",
  },
  {
    id: "dns",
    title: "DNS",
    desc: "Выбор и замер быстрых зашифрованных DNS (Lunemi DoH/DoT/DoQ, Comss и др.), добавление своего DNS или .mobileconfig, системный DNS только для ИИ-доменов (NRPT).",
  },
  {
    id: "logs",
    title: "Журнал",
    desc: "Живые события программы и монитор трафика: видно, какие домены идут напрямую, а какие через мост. Безопасное копирование и экспорт логов без секретов.",
  },
  {
    id: "diagnostics",
    title: "Диагностика",
    desc: "Проверка доступности ИИ-сервисов и страны выхода, аудит настроек клиентов после обновлений и поиск сетевых конфликтов Windows (чужие VPN, порт 53, DoH).",
  },
];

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

const STEPS = [
  {
    num: 1,
    title: "Откуда брать маршрут",
    desc: "Во вкладке «Подключение» вставьте свой ключ, подписку (vless://, vpn://) или строку покупного прокси (ip:port:user:pass), либо оставьте встроенные «Публичные туннели».",
  },
  {
    num: 2,
    title: "Включите маршрут",
    desc: "Нажмите «Автоподбор маршрута» и дождитесь зелёного статуса — программа сама подберёт обход и активирует локальный мост и PAC.",
  },
  {
    num: 3,
    title: "Запустите нужную программу",
    desc: "Выберите IDE или CLI → «Настроить запуск» → «Запустить через прокси». Для CLI/MSIX-инструментов можно включить «Split-Tunnel TUN».",
  },
  {
    num: 4,
    title: "Аварийный сброс сети",
    desc: "Если что-то перестало открываться, нажмите «Восстановить интернет» — это вернёт обычные сетевые настройки Windows.",
  },
];

export function OnboardingModal({
  open,
  onClose,
  onOpenConnection,
  onSelectTab,
}: OnboardingModalProps) {
  const [dontShowAgain, setDontShowAgain] = useState(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);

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
          <div>
            <h2 id="onboarding-modal-title" className="modal-title">
              Как начать работу с AgentAIProxy
            </h2>
            <p className="card-subtitle" style={{ marginTop: 3 }}>
              4 простых шага — обычный интернет и сайты .ru продолжат работать напрямую.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            aria-label="Закрыть гид"
            onClick={() => onClose(dontShowAgain)}
          >
            ✕
          </button>
        </div>

        <div className="onboarding-steps">
          {STEPS.map((step) => (
            <div key={step.num} className="onboarding-step">
              <span className="onboarding-step-num" aria-hidden="true">
                {step.num}
              </span>
              <div className="onboarding-step-body">
                <div className="onboarding-step-title">{step.title}</div>
                <div className="onboarding-step-desc">{step.desc}</div>
              </div>
            </div>
          ))}
        </div>

        <div className="onboarding-sections-block">
          <div className="onboarding-step-title">Что находится в разделах программы</div>
          <div className="onboarding-sections-grid">
            {GUIDE_SECTIONS.map((sec) => (
              <button
                key={sec.id}
                type="button"
                className="onboarding-section-card"
                onClick={() => {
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
        </div>

        <div className="onboarding-region-box">
          <div className="onboarding-step-title">
            Google / Antigravity пишет «страна не поддерживается»?
          </div>
          <div className="onboarding-step-desc">
            Google проверяет не только IP, но и страну самого аккаунта (возраст 18+). Откройте
            ссылки в браузере с включённым расширением AgentAIProxy и маршрутом нужной страны:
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

        <div className="modal-footer" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={dontShowAgain}
              onChange={(e) => setDontShowAgain(e.target.checked)}
            />
            <span>Не показывать при запуске</span>
          </label>
          <div className="toolbar-group">
            <button
              type="button"
              className="btn"
              onClick={() => {
                onClose(dontShowAgain);
                onOpenConnection();
              }}
            >
              Открыть «Подключение»
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onClose(dontShowAgain)}
            >
              Понятно, начать
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
