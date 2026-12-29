import type {
  AiService,
  AutoRouteProgress,
  DpiProbeReportView,
  DpiStrategy,
} from "../../types/backend";
import { HelpTip } from "../HelpTip";
import {
  formatDpiStrategy,
  formatLatency,
  formatRouteTier,
  formatServiceLabel,
} from "../../utils/uiHelpers";

export interface DpiBypassCardProps {
  selectedService: AiService;
  platform?: string;
  activeStrategy: DpiStrategy;
  dpiMode: DpiStrategy["mode"];
  dpiChunkSize: number;
  dpiDelayMs: number;
  dpiPreset: string;
  autoApplyLaunch: boolean;
  isBusy: boolean;
  busyKey: string | null;
  autoRouteProgress: AutoRouteProgress | null;
  dpiProbeReport: DpiProbeReportView | null;
  onChangeDpiMode: (mode: DpiStrategy["mode"]) => void;
  onChangeDpiChunkSize: (size: number) => void;
  onChangeDpiDelayMs: (delayMs: number) => void;
  onChangeDpiPreset: (preset: string) => void;
  onChangeAutoApplyLaunch: (enabled: boolean) => void;
  onApplyDpiStrategy: () => void;
  onProbeDpi: () => void;
}

export function DpiBypassCard({
  selectedService,
  platform,
  activeStrategy,
  dpiMode,
  dpiChunkSize,
  dpiDelayMs,
  dpiPreset,
  autoApplyLaunch,
  isBusy,
  busyKey,
  autoRouteProgress,
  dpiProbeReport,
  onChangeDpiMode,
  onChangeDpiChunkSize,
  onChangeDpiDelayMs,
  onChangeDpiPreset,
  onChangeAutoApplyLaunch,
  onApplyDpiStrategy,
  onProbeDpi,
}: DpiBypassCardProps) {
  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title field-label-inline">
            <span>DPI-обход и проверка стратегий</span>
            <HelpTip
              label="Когда нужен DPI-обход"
              text="Разбивает TLS/TCP-рукопожатие на фрагменты, чтобы обходить фильтрацию провайдера при прямом подключении или Smart DNS. Для VLESS/AmneziaWG обычно не требуется."
            />
          </h2>
          <p className="card-subtitle">
            Активация стратегии автоматически проверяет способы подключения для{" "}
            <strong>{formatServiceLabel(selectedService)}</strong> и при успехе сразу применяет
            рабочий маршрут к запуску.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-sm"
          disabled={isBusy}
          onClick={onProbeDpi}
        >
          {busyKey === "dpi_probe" ? "Подбор…" : "Подобрать и применить"}
        </button>
      </div>

      <div className="grid-form">
        <div className="field">
          <label htmlFor="dpi-strategy-select">Стратегия</label>
          <select
            id="dpi-strategy-select"
            className="select"
            value={dpiMode}
            onChange={(e) => onChangeDpiMode(e.target.value as DpiStrategy["mode"])}
          >
            <option value="auto_combo">AutoCombo (рекомендуется)</option>
            <option value="tls_record_split">TLS Record Split</option>
            <option value="tls_record_multi_chunk">TLS Multi-Chunk</option>
            <option value="tcp_multi_split">TCP Multi-Split</option>
            <option value="off">Выкл</option>
            {platform !== "linux" && (
              <option value="external_packet_engine" disabled>
                External Packet Engine (WinDivert — недоступно в v1)
              </option>
            )}
          </select>
        </div>

        {dpiMode === "tls_record_multi_chunk" && (
          <div className="field">
            <label htmlFor="dpi-chunk-size">Размер фрагмента (байт)</label>
            <input
              id="dpi-chunk-size"
              type="number"
              min={4}
              max={256}
              className="input"
              value={dpiChunkSize}
              onChange={(e) => onChangeDpiChunkSize(Number(e.target.value))}
            />
          </div>
        )}

        {dpiMode === "tcp_multi_split" && (
          <div className="field">
            <label htmlFor="dpi-delay-ms">Пауза между сегментами (мс)</label>
            <input
              id="dpi-delay-ms"
              type="number"
              min={0}
              max={50}
              className="input"
              value={dpiDelayMs}
              onChange={(e) => onChangeDpiDelayMs(Number(e.target.value))}
            />
          </div>
        )}

        {dpiMode === "external_packet_engine" && platform !== "linux" && (
          <div className="field">
            <label htmlFor="dpi-preset">Пресет WinDivert (winws.exe)</label>
            <select
              id="dpi-preset"
              className="select mono"
              value={dpiPreset === "fake" ? "fake" : "multisplit"}
              onChange={(e) => onChangeDpiPreset(e.target.value)}
              disabled
            >
              <option value="multisplit">multisplit</option>
              <option value="fake">fake</option>
            </select>
            <span className="card-subtitle">
              Недоступно в v1: внешний бинарник winws.exe не закреплён (unpinned) в релизе.
              Используйте встроенные userspace-стратегии выше.
            </span>
          </div>
        )}
      </div>

      <label className="checkbox-row">
        <input
          type="checkbox"
          checked={autoApplyLaunch}
          onChange={(e) => onChangeAutoApplyLaunch(e.target.checked)}
        />
        <span>
          {platform === "linux"
            ? "При удачной проверке сразу включать системный маршрут (системный PAC GNOME/KDE, переменные среды прокси, обновление расширения браузера). Настройка отдельных программ — вручную во вкладке «Приложения»."
            : "При удачной проверке сразу включать системный маршрут (PAC Windows, переменные среды прокси, обновление расширения браузера). Патчинг отдельных программ — вручную во вкладке «Приложения»."}
        </span>
      </label>

      <div className="toolbar-group">
        <button
          type="button"
          className="btn btn-primary btn-sm"
          disabled={isBusy || dpiMode === "external_packet_engine"}
          onClick={onApplyDpiStrategy}
        >
          {busyKey === "dpi_set" ? "Проверка способов…" : "Активировать и проверить"}
        </button>
        <span className="pill">Сейчас: {formatDpiStrategy(activeStrategy)}</span>
      </div>

      {(busyKey === "dpi_set" || busyKey === "dpi_probe") && autoRouteProgress && (
        <div className="progress-strip" role="status" aria-live="polite">
          <div className="toolbar" style={{ fontSize: 12 }}>
            <span>
              <strong>{formatRouteTier(autoRouteProgress.tier)}</strong> —{" "}
              {autoRouteProgress.candidate_label}
            </span>
            <span style={{ color: "var(--muted)" }}>{autoRouteProgress.detail}</span>
          </div>
          <div className="progress-bar-track">
            <div className="progress-bar-fill indeterminate" />
          </div>
        </div>
      )}

      {dpiProbeReport && (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Стратегия</th>
                <th>Статус</th>
                <th>Задержка</th>
              </tr>
            </thead>
            <tbody>
              {dpiProbeReport.results.map((r) => (
                <tr key={r.label}>
                  <td>{r.label}</td>
                  <td>
                    <span className={`pill ${r.success ? "pill-success" : "pill-danger"}`}>
                      {r.success ? "Работает" : r.error ?? "Ошибка"}
                    </span>
                  </td>
                  <td className="mono">{formatLatency(r.latency_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
