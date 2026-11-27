import { useEffect, useMemo, useRef, useState } from "react";
import { clearLogs, exportRedactedLogs } from "../api/tauri";
import type { LogEntry, LogLevel } from "../types/backend";
import { filterLogs, formatTimestamp, redactPreviewText } from "../utils/uiHelpers";

interface LogsPageProps {
  logs: LogEntry[];
  onClearLocalLogs: () => void;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

const LEVELS: Array<LogLevel | "ALL"> = ["ALL", "ERROR", "WARN", "INFO", "DEBUG"];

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

export function LogsPage({ logs, onClearLocalLogs, onNotify }: LogsPageProps) {
  const [level, setLevel] = useState<LogLevel | "ALL">("ALL");
  const [subsystem, setSubsystem] = useState<string>("ALL");
  const [query, setQuery] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const [busy, setBusy] = useState(false);
  const viewerRef = useRef<HTMLDivElement | null>(null);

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

  useEffect(() => {
    if (!autoScroll) return;
    const el = viewerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [filtered.length, autoScroll]);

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
          <h2 className="card-title">Журнал событий</h2>
          <p className="card-subtitle">
            Показано {filtered.length} из {logs.length} записей. Все пароли, UUID, ключи REALITY и
            токены автоматически скрываются.
          </p>
        </div>

        <div className="toolbar-group">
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
        </div>
      </div>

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
              <span style={{ color: "var(--text-secondary)", overflow: "hidden", textOverflow: "ellipsis" }}>
                [{entry.subsystem}]
              </span>
              <span>{entry.message}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
