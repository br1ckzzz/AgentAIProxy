import { useEffect, useState } from "react";

export const ONBOARDING_STORAGE_KEY = "agentaiproxy.onboarding_done_v1";

interface OnboardingModalProps {
  open: boolean;
  onClose: (dontShowAgain: boolean) => void;
  onOpenConnection: () => void;
}

const STEPS = [
  {
    num: 1,
    title: "Откуда брать маршрут",
    desc: "Во вкладке «Подключение» вставьте свой ключ или подписку (vless://, vpn://) либо оставьте встроенные «Публичные туннели».",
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
}: OnboardingModalProps) {
  const [dontShowAgain, setDontShowAgain] = useState(true);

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
      <div className="modal">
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
