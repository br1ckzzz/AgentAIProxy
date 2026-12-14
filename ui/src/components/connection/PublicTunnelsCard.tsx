import type { AiService, ScanProgress, VerifiedTunnel } from "../../types/backend";
import { HelpTip } from "../HelpTip";
import {
  formatCountryBadge,
  formatLatency,
  formatServiceLabel,
} from "../../utils/uiHelpers";

export interface PublicTunnelsCardProps {
  services: readonly AiService[];
  sourceCount: number;
  selectedService: AiService;
  isBusy: boolean;
  busyKey: string | null;
  tunnelScanProgress: ScanProgress | null;
  sortedTunnels: VerifiedTunnel[];
  tunnelSort: "latency" | "country" | "protocol";
  onSelectService: (service: AiService) => void;
  onScanTunnels: (forceFresh: boolean) => void;
  onChangeSort: (sort: "latency" | "country" | "protocol") => void;
  onUseTunnel: (uri: string) => void;
}

export function PublicTunnelsCard({
  services,
  sourceCount,
  selectedService,
  isBusy,
  busyKey,
  tunnelScanProgress,
  sortedTunnels,
  tunnelSort,
  onSelectService,
  onScanTunnels,
  onChangeSort,
  onUseTunnel,
}: PublicTunnelsCardProps) {
  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title field-label-inline">
            <span>Публичные туннели (многоисточниковый сканер)</span>
            <HelpTip
              label="Как работают публичные туннели"
              text="Ищет и проверяет бесплатные публичные прокси как временный резерв, если у вас пока нет личного ключа или подписки. Скорость и стабильность ниже, чем у личного сервера."
            />
          </h2>
          <p className="card-subtitle">
            Источников в списке: {sourceCount}. Трёхэтапная проверка (TCP → Handshake →
            ИИ-сервис + гео-проверка страны выхода).
          </p>
        </div>
        <div className="toolbar-group">
          <select
            aria-label="Сервис для проверки публичных туннелей"
            className="select select-inline"
            value={selectedService}
            onChange={(e) => onSelectService(e.target.value as AiService)}
          >
            {services.map((svc) => (
              <option key={svc} value={svc}>
                {formatServiceLabel(svc)}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            disabled={isBusy}
            onClick={() => onScanTunnels(false)}
          >
            {busyKey === "scan_tunnels" ? "Поиск…" : "Найти быстрые туннели"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={isBusy}
            onClick={() => onScanTunnels(true)}
          >
            Обновить с нуля
          </button>
        </div>
      </div>

      {(busyKey === "scan_tunnels" || tunnelScanProgress) && (
        <div className="progress-strip" role="status" aria-live="polite">
          <div className="toolbar" style={{ fontSize: 12 }}>
            <span>
              Этап: <strong>{tunnelScanProgress?.stage ?? "Загрузка списков"}</strong>
            </span>
            <span className="mono">
              Загружено: {tunnelScanProgress?.fetched ?? 0} · TCP:{" "}
              {tunnelScanProgress?.tcp_alive ?? 0} · Проверено:{" "}
              {tunnelScanProgress?.verified ?? 0} · Лучший:{" "}
              {formatLatency(tunnelScanProgress?.best_ms)}
            </span>
          </div>
          <div className="progress-bar-track">
            <div
              className={`progress-bar-fill${busyKey === "scan_tunnels" ? " indeterminate" : ""}`}
              style={busyKey === "scan_tunnels" ? undefined : { width: "100%" }}
            />
          </div>
        </div>
      )}

      {sortedTunnels.length > 0 && (
        <>
          <div className="toolbar">
            <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
              Найдено: {sortedTunnels.length}
            </span>
            <div className="segmented">
              <button
                type="button"
                className={`segmented-btn${tunnelSort === "latency" ? " active" : ""}`}
                onClick={() => onChangeSort("latency")}
              >
                По пингу
              </button>
              <button
                type="button"
                className={`segmented-btn${tunnelSort === "country" ? " active" : ""}`}
                onClick={() => onChangeSort("country")}
              >
                По стране
              </button>
              <button
                type="button"
                className={`segmented-btn${tunnelSort === "protocol" ? " active" : ""}`}
                onClick={() => onChangeSort("protocol")}
              >
                По протоколу
              </button>
            </div>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Протокол</th>
                  <th>Адрес</th>
                  <th>Страна</th>
                  <th>Задержка</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {sortedTunnels.map((t, idx) => (
                  <tr key={`${t.uri}-${idx}`}>
                    <td>
                      <span className="pill pill-accent">{t.protocol.toUpperCase()}</span>
                    </td>
                    <td
                      className="mono"
                      title={t.uri}
                      style={{
                        maxWidth: 260,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {t.uri}
                    </td>
                    <td>
                      <span className="pill">{formatCountryBadge(t.country)}</span>
                    </td>
                    <td className="mono">{formatLatency(t.latency_ms)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={isBusy}
                        onClick={() => onUseTunnel(t.uri)}
                      >
                        Использовать
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
