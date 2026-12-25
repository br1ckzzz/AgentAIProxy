import { useEffect, useMemo, useRef, useState } from "react";
import { clearLogs, clearTrafficEvents, exportRedactedLogs } from "../api/tauri";
import { HelpTip } from "../components/HelpTip";
import type { LogEntry, LogLevel, RouteAction, TrafficEvent } from "../types/backend";
import { useLiveStreams } from "../utils/liveStreams";
import { filterLogs, formatLatency, formatTimestamp, redactPreviewText } from "../utils/uiHelpers";

interface LogsPageProps {
  logs?: LogEntry[];
  trafficEvents?: TrafficEvent[];
  onClearLocalLogs: () => void;
  onClearLocalTraffic: () => void;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

const LEVELS: Array<LogLevel | "ALL"> = ["ALL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"];
const TRAFFIC_ACTIONS: Array<RouteAction | "ALL"> = [
  "ALL",
  "proxy",
  "direct",
  "smart_dns",
  "block_updater",
];

function formatRouteActionLabel(action: RouteAction): string {
  switch (action) {
    case "proxy":
      return "Прокси";
    case "direct":
      return "Напрямую";
    case "smart_dns":
      return "Smart DNS";
    case "block_updater":
      return "Блок апдейтера";
  }
}

const STANDARD_SUBSYSTEMS = [
  "Proxy",
  "Xray",
  "Tunnel",
  "DNS",
  "Wintun",
  "DPI",
  "Apps",
  "Routing",
  "Recovery",
  "Sidecars",
  "Updater",
];

export function LogsPage({
  logs: propLogs,
  trafficEvents: propTrafficEvents,
  onClearLocalLogs,
  onClearLocalTraffic,
  onNotify,
}: LogsPageProps) {
  const live = useLiveStreams();
  const logs = propLogs ?? live.logs;
  const trafficEvents = propTrafficEvents ?? live.trafficEvents;
  const [viewMode, setViewMode] = useState<"logs" | "traffic">("logs");
  const [level, setLevel] = useState<LogLevel | "ALL">("ALL");
  const [subsystem, setSubsystem] = useState<string>("ALL");
  const [query, setQuery] = useState("");
  const [trafficAction, setTrafficAction] = useState<RouteAction | "ALL">("ALL");
  const [trafficQuery, setTrafficQuery] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const [busy, setBusy] = useState(false);
  const viewerRef = useRef<HTMLDivElement | null>(null);

  const filteredTraffic = useMemo(() => {
    const q = trafficQuery.trim().toLowerCase();
    return [...trafficEvents]
      .reverse()
      .filter((ev) => {
        if (trafficAction !== "ALL" && ev.action !== trafficAction) return false;
        if (!q) return true;
        return (
          ev.host.toLowerCase().includes(q) ||
          ev.protocol.toLowerCase().includes(q) ||
          (ev.detail ?? "").toLowerCase().includes(q)
        );
      });
  }, [trafficEvents, trafficAction, trafficQuery]);

  const handleClearTraffic = async () => {
    setBusy(true);
    try {
      await clearTrafficEvents();
      onClearLocalTraffic();
      onNotify("info", "История трафика очищена.");
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusy(false);
    }
  };

  const subsystems = useMemo(() => {
    const set = new Set<string>(STANDARD_SUBSYSTEMS);
    for (const entry of logs) {
      if (entry.subsystem) set.add(entry.subsystem);
    }
    return ["ALL", ...Array.from(set).sort((a, b) => a.localeCompare(b))];
  }, [logs]);

  const filtered = useMemo(
    () => filterLogs(logs, { level, subsystem, query }),
    [logs, level, subsystem, query],
  );
  const lastFilteredId = filtered.length > 0 ? filtered[filtered.length - 1].id : 0;

  useEffect(() => {
    if (!autoScroll || viewMode !== "logs") return;
    const el = viewerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [lastFilteredId, filtered.length, autoScroll, viewMode]);

  const handleCopyRedacted = async () => {
    const text = filtered
      .map(
        (l) =>
          `[${formatTimestamp(l.timestamp_ms)}] [${l.level}] [${l.subsystem}] ${redactPreviewText(l.message)}`,
      )
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      onNotify("success", `Скопировано строк журнала (с очисткой секретов): ${filtered.length}.`);
    } catch (err) {
      onNotify("error", `Не удалось скопировать в буфер обмена: ${String(err)}`);
    }
  };

  const handleExport = async () => {
    setBusy(true);
    try {
      const path = await exportRedactedLogs();
      onNotify("success", `Журнал без секретов сохранён в: ${path}`);
    } catch (err) {
      onNotify("error", `Ошибка экспорта журнала: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleClear = async () => {
    setBusy(true);
    try {
      await clearLogs();
      onClearLocalLogs();
      onNotify("info", "Журнал очищен.");
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page-fixed">
      <div className="card-header">
        <div>
          <h2 className="card-title field-label-inline">
            <span>Журнал событий и трафик</span>
            <HelpTip
              label="Что показывают журнал и трафик"
              text="Во вкладке «Журнал» видны события подключения, DNS и автозапуска; во вкладке «Трафик» — живой список доменов через локальный мост (Напрямую / Прокси / Заблокировано). При копировании и экспорте пароли, ключи и токены автоматически скрываются."
            />
          </h2>
          <p className="card-subtitle">
            {viewMode === "logs"
              ? `Показано ${filtered.length} из ${logs.length} записей. Секреты автоматически скрываются.`
              : `Последние подключения через локальный мост (${filteredTraffic.length} из ${trafficEvents.length}).`}
          </p>
        </div>

        <div className="toolbar-group">
          <div className="segmented" role="group" aria-label="Режим просмотра">
            <button
              type="button"
              className={`segmented-btn${viewMode === "logs" ? " active" : ""}`}
              onClick={() => setViewMode("logs")}
            >
              Журнал ({logs.length})
            </button>
            <button
              type="button"
              className={`segmented-btn${viewMode === "traffic" ? " active" : ""}`}
              onClick={() => setViewMode("traffic")}
            >
              Трафик ({trafficEvents.length})
            </button>
          </div>
          {viewMode === "logs" ? (
            <>
              <button
                type="button"
                className="btn btn-sm"
                disabled={filtered.length === 0}
                onClick={() => void handleCopyRedacted()}
              >
                Копировать (без секретов)
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={() => void handleExport()}
              >
                Экспорт в файл
              </button>
              <button
                type="button"
                className="btn btn-danger btn-sm"
                disabled={busy || logs.length === 0}
                onClick={() => void handleClear()}
              >
                Очистить
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn btn-danger btn-sm"
              disabled={busy || trafficEvents.length === 0}
              onClick={() => void handleClearTraffic()}
            >
              Очистить трафик
            </button>
          )}
        </div>
      </div>

      {viewMode === "logs" ? (
        <>
          <div className="toolbar">
            <div className="toolbar-group">
              <div className="segmented" role="group" aria-label="Уровень логирования">
                {LEVELS.map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    className={`segmented-btn${level === lvl ? " active" : ""}`}
                    onClick={() => setLevel(lvl)}
                  >
                    {lvl === "ALL" ? "Все" : lvl}
                  </button>
                ))}
              </div>

              <select
                aria-label="Подсистема"
                className="select select-inline"
                value={subsystem}
                onChange={(e) => setSubsystem(e.target.value)}
              >
                {subsystems.map((s) => (
                  <option key={s} value={s}>
                    {s === "ALL" ? "Все подсистемы" : s}
                  </option>
                ))}
              </select>
            </div>

            <div className="toolbar-group">
              <input
                type="search"
                className="input"
                aria-label="Поиск по сообщениям журнала"
                style={{ width: 220 }}
                placeholder="Поиск по сообщениям…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={autoScroll}
                  onChange={(e) => setAutoScroll(e.target.checked)}
                />
                <span>Автопрокрутка</span>
              </label>
            </div>
          </div>

          <div ref={viewerRef} className="log-viewer" role="log" aria-live="polite">
            {filtered.length === 0 ? (
              <div className="empty-state">Нет записей, подходящих под выбранные фильтры.</div>
            ) : (
              filtered.map((entry) => (
                <div key={entry.id} className="log-line">
                  <span style={{ color: "var(--muted)" }}>{formatTimestamp(entry.timestamp_ms)}</span>
                  <span className={`log-lvl-${entry.level}`}>{entry.level}</span>
                  <span
                    style={{
                      color: "var(--text-secondary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                    }}
                  >
                    [{entry.subsystem}]
                  </span>
                  <span>{entry.message}</span>
                </div>
              ))
            )}
          </div>
        </>
      ) : (
        <>
          <div className="toolbar">
            <div className="toolbar-group">
              <div className="segmented" role="group" aria-label="Фильтр решений маршрута">
                {TRAFFIC_ACTIONS.map((act) => (
                  <button
                    key={act}
                    type="button"
                    className={`segmented-btn${trafficAction === act ? " active" : ""}`}
                    onClick={() => setTrafficAction(act)}
                  >
                    {act === "ALL" ? "Все" : formatRouteActionLabel(act)}
                  </button>
                ))}
              </div>
            </div>
            <div className="toolbar-group">
              <input
                type="search"
                className="input"
                aria-label="Фильтр трафика по домену"
                style={{ width: 220 }}
                placeholder="Фильтр по домену…"
                value={trafficQuery}
                onChange={(e) => setTrafficQuery(e.target.value)}
              />
            </div>
          </div>

          <div className="table-wrap" style={{ flex: 1, minHeight: 0, overflowY: "auto" }}>
            {filteredTraffic.length === 0 ? (
              <div className="empty-state">
                Подключений через локальный мост пока нет (или не подходят под фильтр).
              </div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Время</th>
                    <th>Протокол</th>
                    <th>Хост:Порт</th>
                    <th>Решение</th>
                    <th>Задержка</th>
                    <th>Статус</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredTraffic.map((ev) => (
                    <tr key={ev.id}>
                      <td className="mono">{formatTimestamp(ev.timestamp_ms)}</td>
                      <td>
                        <span className="pill">{ev.protocol}</span>
                      </td>
                      <td className="mono">
                        {ev.host}:{ev.port}
                      </td>
                      <td>
                        <span
                          className={`pill ${
                            ev.action === "proxy"
                              ? "pill-accent"
                              : ev.action === "block_updater"
                                ? "pill-warn"
                                : ""
                          }`}
                        >
                          {formatRouteActionLabel(ev.action)}
                        </span>
                      </td>
                      <td className="mono">{formatLatency(ev.latency_ms)}</td>
                      <td>
                        <span className={`pill ${ev.ok ? "pill-success" : "pill-danger"}`}>
                          {ev.ok ? "OK" : ev.detail ?? "Ошибка"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </div>
  );
}
