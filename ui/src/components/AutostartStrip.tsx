import type { AutostartBypassMode } from "../types/backend";
import { HelpTip } from "./HelpTip";

export interface AutostartStripProps {
  enabled: boolean;
  bypassMode: AutostartBypassMode;
  minimized: boolean;
  platform?: string;
  disabled?: boolean;
  onUpdate: (next: {
    enabled: boolean;
    bypassMode: AutostartBypassMode;
    minimized: boolean;
  }) => void;
}

export function AutostartStrip({
  enabled,
  bypassMode,
  minimized,
  platform,
  disabled = false,
  onUpdate,
}: AutostartStripProps) {
  const isLinux = platform === "linux";
  const helpText = isLinux
    ? "Создаёт пользовательский файл ~/.config/autostart/agentaiproxy.desktop без прав root. Когда включено, можно выбрать старт в режиме ожидания («Без обхода») или автоматический запуск обхода сразу после входа в систему."
    : "Добавляет AgentAIProxy в автозагрузку текущего пользователя (HKCU\\…\\Run) без прав администратора. Когда включено, можно выбрать старт в режиме ожидания («Без обхода») или автоматический запуск обхода сразу после входа в систему.";

  return (
    <div className="autostart-strip" role="region" aria-label="Автозапуск с системой">
      <div className="autostart-strip-main">
        <label className="checkbox-row autostart-strip-check">
          <input
            type="checkbox"
            checked={enabled}
            disabled={disabled}
            aria-label="Автозапуск с системой"
            onChange={(e) =>
              onUpdate({
                enabled: e.target.checked,
                bypassMode,
                minimized,
              })
            }
          />
          <span className="autostart-strip-label">Автозапуск с системой</span>
        </label>
        <HelpTip label="Как работает автозапуск" text={helpText} placement="top" />
      </div>

      {enabled ? (
        <div className="autostart-strip-options">
          <div className="segmented segmented-compact" role="group" aria-label="Режим обхода при автозапуске">
            <button
              type="button"
              className={`segmented-btn${bypassMode === "without_bypass" ? " active" : ""}`}
              aria-pressed={bypassMode === "without_bypass"}
              disabled={disabled}
              onClick={() =>
                onUpdate({
                  enabled,
                  bypassMode: "without_bypass",
                  minimized,
                })
              }
            >
              Без обхода
            </button>
            <button
              type="button"
              className={`segmented-btn${bypassMode === "with_bypass" ? " active" : ""}`}
              aria-pressed={bypassMode === "with_bypass"}
              disabled={disabled}
              onClick={() =>
                onUpdate({
                  enabled,
                  bypassMode: "with_bypass",
                  minimized,
                })
              }
            >
              Сразу с обходом
            </button>
          </div>
          <label className="checkbox-row autostart-strip-tray">
            <input
              type="checkbox"
              checked={minimized}
              disabled={disabled}
              onChange={(e) =>
                onUpdate({
                  enabled,
                  bypassMode,
                  minimized: e.target.checked,
                })
              }
            />
            <span>В трей</span>
          </label>
        </div>
      ) : (
        <span className="autostart-strip-off">Выключено</span>
      )}
    </div>
  );
}
