import { useMemo, useState } from "react";
import {
  addCustomApp,
  launchApp,
  recoverInternet,
  removeCustomApp,
  rollbackApp,
  runServiceDiagnostics,
  setBlockUpdaters,
  setupApp,
  verifyRepairApp,
} from "../api/tauri";
import { RouteBanner } from "../components/RouteBanner";
import { SplitPane } from "../components/SplitPane";
import type {
  AiService,
  AppEntry,
  AppFamily,
  AutoRouteProgress,
  RecoveryReport,
  RouteStateSnapshot,
  ServiceProbeResult,
} from "../types/backend";
import { formatAppFamily, formatCountryBadge, formatLatency } from "../utils/uiHelpers";

type AppFilter = "all" | "installed" | "configured";

interface AppsPageProps {
  route: RouteStateSnapshot;
  blockUpdaters: boolean;
  apps: AppEntry[];
  scanningApps: boolean;
  selectedService: AiService;
  onSelectService: (service: AiService) => void;
  autoRouting: boolean;
  autoRouteProgress: AutoRouteProgress | null;
  onRunAutoRoute: () => void;
  onTogglePublicPool: (enabled: boolean) => void;
  onOpenSettings: () => void;
  onScanApps: () => Promise<void>;
  onRefreshState: () => Promise<void>;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

const APP_FAMILIES: AppFamily[] = [
  "antigravity",
  "vs_code",
  "cursor",
  "windsurf",
  "vscodium",
  "codex",
  "claude",
  "gemini",
  "open_code",
  "jet_brains",
  "git",
  "custom",
];

function inferServiceForApp(app: AppEntry, fallback: AiService): AiService {
  switch (app.family) {
    case "antigravity":
      return "antigravity";
    case "gemini":
      return "gemini";
    case "codex":
      return "codex";
    case "claude":
      return "claude";
    case "cursor":
      return "cursor";
    default:
      return fallback;
  }
}

export function AppsPage({
  route,
  blockUpdaters,
  apps,
  scanningApps,
  selectedService,
  onSelectService,
  autoRouting,
  autoRouteProgress,
  onRunAutoRoute,
  onTogglePublicPool,
  onOpenSettings,
  onScanApps,
  onRefreshState,
  onNotify,
}: AppsPageProps) {
  const [filter, setFilter] = useState<AppFilter>("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [lastReportText, setLastReportText] = useState<string | null>(null);
  const [lastProbe, setLastProbe] = useState<ServiceProbeResult | null>(null);

  // Add custom app modal state
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [customName, setCustomName] = useState("");
  const [customFamily, setCustomFamily] = useState<AppFamily>("custom");
  const [customExePath, setCustomExePath] = useState("");
  const [customConfigPath, setCustomConfigPath] = useState("");
  const [customIsCli, setCustomIsCli] = useState(false);

  // Internet recovery preview/confirm modal state
  const [recoveryPreview, setRecoveryPreview] = useState<RecoveryReport | null>(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);

  const filteredApps = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps.filter((a) => {
      if (filter === "installed" && !a.installed) return false;
      if (filter === "configured" && !a.configured) return false;
      if (q) {
        const hay = `${a.display_name} ${a.id} ${a.family} ${a.exe_path ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [apps, filter, search]);

  const selectedApp = useMemo(() => {
    if (selectedId) {
      const found = apps.find((a) => a.id === selectedId);
      if (found) return found;
    }
    return filteredApps[0] ?? apps[0] ?? null;
  }, [apps, filteredApps, selectedId]);

  const handleOpenRecoveryPreview = async () => {
    setRecoveryBusy(true);
    try {
      const preview = await recoverInternet(true);
      setRecoveryPreview(preview);
    } catch (err) {
      onNotify("error", `Не удалось выполнить предпросмотр восстановления: ${String(err)}`);
    } finally {
      setRecoveryBusy(false);
    }
  };

  const handleConfirmRecovery = async () => {
    setRecoveryBusy(true);
    try {
      const report = await recoverInternet(false);
      setRecoveryPreview(null);
      await Promise.all([onRefreshState(), onScanApps()]);
      if (report.succeeded) {
        onNotify(
          "success",
          `Интернет восстановлен (${report.actions.length} действий выполнено без ошибок).`,
        );
      } else {
        onNotify(
          "warn",
          `Восстановление завершено с предупреждениями: ${report.errors.join("; ")}`,
        );
      }
    } catch (err) {
      onNotify("error", `Ошибка восстановления интернета: ${String(err)}`);
    } finally {
      setRecoveryBusy(false);
    }
  };

  const handleAddCustomApp = async () => {
    if (!customName.trim() || !customExePath.trim()) {
      onNotify("warn", "Укажите название приложения и путь к исполняемому файлу.");
      return;
    }
    setBusyAction("add_custom");
    try {
      const created = await addCustomApp({
        id: null,
        display_name: customName.trim(),
        family: customFamily,
        exe_path: customExePath.trim(),
        config_path: customConfigPath.trim() ? customConfigPath.trim() : null,
        is_cli: customIsCli,
      });
      setAddModalOpen(false);
      setCustomName("");
      setCustomExePath("");
      setCustomConfigPath("");
      setCustomIsCli(false);
      await onScanApps();
      setSelectedId(created.id);
      onNotify("success", `Приложение «${created.display_name}» добавлено.`);
    } catch (err) {
      onNotify("error", `Не удалось добавить приложение: ${String(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const runSelectedAction = async (key: string, fn: () => Promise<void>) => {
    setBusyAction(key);
    setLastProbe(null);
    try {
      await fn();
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="page-fixed">
      <RouteBanner
        route={route}
        selectedService={selectedService}
        onSelectService={onSelectService}
        autoRouting={autoRouting}
        autoRouteProgress={autoRouteProgress}
        onRunAutoRoute={onRunAutoRoute}
        onTogglePublicPool={onTogglePublicPool}
        onOpenSettings={onOpenSettings}
      />

      <div className="toolbar">
        <div className="toolbar-group">
          <button
            type="button"
            className="btn btn-warn"
            disabled={recoveryBusy}
            onClick={handleOpenRecoveryPreview}
          >
            {recoveryBusy ? "Подготовка…" : "Восстановить интернет"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={scanningApps}
            onClick={() => void onScanApps()}
          >
            {scanningApps ? "Сканирование…" : "Сканировать"}
          </button>
          <button type="button" className="btn" onClick={() => setAddModalOpen(true)}>
            Добавить…
          </button>
        </div>

        <div className="toolbar-group">
          <div className="segmented" role="group" aria-label="Фильтр приложений">
            <button
              type="button"
              className={`segmented-btn${filter === "all" ? " active" : ""}`}
              onClick={() => setFilter("all")}
            >
              Все ({apps.length})
            </button>
            <button
              type="button"
              className={`segmented-btn${filter === "installed" ? " active" : ""}`}
              onClick={() => setFilter("installed")}
            >
              Установленные ({apps.filter((a) => a.installed).length})
            </button>
            <button
              type="button"
              className={`segmented-btn${filter === "configured" ? " active" : ""}`}
              onClick={() => setFilter("configured")}
            >
              Настроенные ({apps.filter((a) => a.configured).length})
            </button>
          </div>
          <input
            type="search"
            className="input"
            style={{ width: 200 }}
            placeholder="Поиск приложения…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <SplitPane
        direction="horizontal"
        initialPercent={46}
        minPercent={28}
        maxPercent={68}
        ariaLabel="Разделитель списка приложений и карточки настроек"
        first={
          <div className="list-panel" role="listbox" aria-label="Список приложений">
            {filteredApps.length === 0 ? (
              <div className="empty-state">
                Приложения не найдены. Нажмите «Сканировать» или «Добавить…».
              </div>
            ) : (
              filteredApps.map((app) => {
                const isSelected = selectedApp?.id === app.id;
                const initials = app.display_name.slice(0, 2).toUpperCase();
                return (
                  <button
                    key={app.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className={`app-row${isSelected ? " selected" : ""}`}
                    onClick={() => {
                      setSelectedId(app.id);
                      setLastReportText(null);
                      setLastProbe(null);
                    }}
                  >
                    <div className="app-avatar" aria-hidden="true">
                      {initials}
                    </div>
                    <div className="app-meta">
                      <span className="app-name">{app.display_name}</span>
                      <span className="app-sub">
                        {formatAppFamily(app.family)}
                        {app.is_cli ? " · CLI" : ""}
                        {app.is_msix ? " · MSIX" : ""}
                      </span>
                    </div>
                    <div className="toolbar-group" style={{ gap: 5 }}>
                      {app.configured && <span className="pill pill-success">Настроен</span>}
                      {app.installed ? (
                        <span className="pill">Установлен</span>
                      ) : (
                        <span className="pill">Не найден</span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        }
        second={
          <div className="card detail-scroll">
            {!selectedApp ? (
              <div className="empty-state">Выберите приложение слева для управления запуском.</div>
            ) : (
              <>
                <div className="card-header">
                  <div>
                    <h2 className="card-title">{selectedApp.display_name}</h2>
                    <p className="card-subtitle">
                      Семейство: {formatAppFamily(selectedApp.family)} · ID:{" "}
                      <span className="mono">{selectedApp.id}</span>
                    </p>
                  </div>
                  <div className="toolbar-group">
                    {selectedApp.configured ? (
                      <span className="pill pill-success">Запуск настроен</span>
                    ) : (
                      <span className="pill">По умолчанию</span>
                    )}
                    {selectedApp.custom && (
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={busyAction !== null}
                        onClick={() =>
                          void runSelectedAction("remove", async () => {
                            await removeCustomApp(selectedApp.id);
                            setSelectedId(null);
                            await onScanApps();
                            onNotify("info", `Приложение «${selectedApp.display_name}» удалено.`);
                          })
                        }
                      >
                        Удалить
                      </button>
                    )}
                  </div>
                </div>

                <div className="toolbar-group">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busyAction !== null || !selectedApp.installed}
                    onClick={() =>
                      void runSelectedAction("setup", async () => {
                        const rep = await setupApp(selectedApp.id);
                        await onScanApps();
                        const summary = [
                          `Изменено конфигов: ${rep.modified_files.length}`,
                          `Обновлено ярлыков: ${rep.modified_shortcuts.length}`,
                          `Создано CLI-обёрток: ${rep.created_shims.length}`,
                        ].join(" · ");
                        setLastReportText(`Настройка запуска выполнена. ${summary}`);
                        onNotify("success", `Запуск «${selectedApp.display_name}» настроен.`);
                      })
                    }
                  >
                    {busyAction === "setup" ? "Настройка…" : "Настроить запуск"}
                  </button>

                  <button
                    type="button"
                    className="btn btn-success"
                    disabled={busyAction !== null || !selectedApp.installed}
                    onClick={() =>
                      void runSelectedAction("launch", async () => {
                        const pid = await launchApp(selectedApp.id);
                        setLastReportText(
                          `Запущено через локальный мост 127.0.0.1:${route.bridge_port} (PID ${pid}).`,
                        );
                        onNotify("success", `Запущено «${selectedApp.display_name}» (PID ${pid}).`);
                      })
                    }
                  >
                    {busyAction === "launch" ? "Запуск…" : "Запустить через прокси"}
                  </button>

                  <button
                    type="button"
                    className="btn"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runSelectedAction("rollback", async () => {
                        const rep = await rollbackApp(selectedApp.id);
                        await onScanApps();
                        setLastReportText(
                          `Отмена настройки выполнена: восстановлено файлов ${rep.restored_files.length}, удалено обёрток ${rep.removed_files.length}.`,
                        );
                        onNotify("info", `Настройка «${selectedApp.display_name}» отменена.`);
                      })
                    }
                  >
                    {busyAction === "rollback" ? "Отмена…" : "Отменить настройку"}
                  </button>

                  <button
                    type="button"
                    className="btn"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runSelectedAction("verify", async () => {
                        const rep = await verifyRepairApp(selectedApp.id, true);
                        await onScanApps();
                        if (rep.ok) {
                          setLastReportText(
                            rep.repaired
                              ? "Обнаружены отклонения после обновления и успешно восстановлены."
                              : "Проверка пройдена: конфиги, ярлыки и обёртки в порядке.",
                          );
                          onNotify("success", "Проверка и восстановление завершены успешно.");
                        } else {
                          setLastReportText(
                            `Найдены проблемы: ${rep.drifted_items.join("; ") || "см. журнал"}`,
                          );
                          onNotify("warn", "Обнаружены несоответствия конфигурации.");
                        }
                      })
                    }
                  >
                    {busyAction === "verify" ? "Проверка…" : "Проверить и восстановить"}
                  </button>

                  <button
                    type="button"
                    className="btn"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runSelectedAction("probe", async () => {
                        const svc = inferServiceForApp(selectedApp, selectedService);
                        const probe = await runServiceDiagnostics(svc);
                        setLastProbe(probe);
                        if (probe.ok) {
                          onNotify(
                            "success",
                            `Маршрут для ${svc} работает (${formatLatency(probe.latency_ms)}, ${formatCountryBadge(probe.exit_country)}).`,
                          );
                        } else {
                          onNotify("warn", probe.failure || `Маршрут для ${svc} недоступен.`);
                        }
                      })
                    }
                  >
                    {busyAction === "probe" ? "Проверка…" : "Маршрут: проверить"}
                  </button>
                </div>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={blockUpdaters}
                    onChange={async (e) => {
                      const next = e.target.checked;
                      try {
                        await setBlockUpdaters(next);
                        await onRefreshState();
                        onNotify(
                          "info",
                          next
                            ? "Блокировка автообновлений клиентов через локальный мост включена."
                            : "Блокировка автообновлений клиентов выключена.",
                        );
                      } catch (err) {
                        onNotify("error", String(err));
                      }
                    }}
                  />
                  <span>Блокировать обновления приложений через локальный мост</span>
                </label>

                <div className="field">
                  <label>Исполняемый файл</label>
                  <div className="inline-alert mono">
                    {selectedApp.exe_path || "Не обнаружен на диске"}
                  </div>
                </div>

                {selectedApp.config_path && (
                  <div className="field">
                    <label>Файл настроек</label>
                    <div className="inline-alert mono">{selectedApp.config_path}</div>
                  </div>
                )}

                <div className="inline-alert">
                  Настройка изменяет только пользовательские ярлыки (`.lnk`), CLI-обёртки в{" "}
                  <span className="mono">%LOCALAPPDATA%\AgentAIProxy\shims</span> и настройки
                  прокси в конфигах IDE с резервной копией SHA-256. Исполняемые файлы сторонних
                  программ не модифицируются.
                </div>

                {selectedApp.is_msix && (
                  <div className="inline-alert warn">
                    MSIX-приложение: рекомендуется дополнительно включить селективный PAC Windows
                    или Split-Tunnel Wintun на вкладке «Подключение», чтобы дочерние процессы также
                    маршрутизировались корректно.
                  </div>
                )}

                {lastReportText && <div className="inline-alert success">{lastReportText}</div>}

                {lastProbe && (
                  <div className={`inline-alert ${lastProbe.ok ? "success" : "danger"}`}>
                    <div>
                      <strong>
                        {lastProbe.ok ? "Маршрут доступен" : "Проблема с маршрутом"}
                      </strong>{" "}
                      · {formatLatency(lastProbe.latency_ms)} · Выход:{" "}
                      {formatCountryBadge(lastProbe.exit_country)}{" "}
                      {lastProbe.exit_ip ? `(${lastProbe.exit_ip})` : ""}
                    </div>
                    {lastProbe.failure && <div style={{ marginTop: 4 }}>{lastProbe.failure}</div>}
                    {lastProbe.details.length > 0 && (
                      <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                        {lastProbe.details.map((d) => (
                          <li key={d.host} className="mono" style={{ fontSize: 12 }}>
                            {d.ok ? "✓" : "✕"} {d.host}: {d.detail} ({formatLatency(d.latency_ms)})
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        }
      />

      {/* Add Custom App Modal */}
      {addModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Добавить приложение"
          onClick={(e) => {
            if (e.target === e.currentTarget) setAddModalOpen(false);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">Добавить своё приложение</h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setAddModalOpen(false)}
              >
                ✕
              </button>
            </div>

            <div className="grid-form">
              <div className="field">
                <label htmlFor="custom-app-name">Название</label>
                <input
                  id="custom-app-name"
                  className="input"
                  placeholder="Например, My AI IDE"
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                />
              </div>

              <div className="field">
                <label htmlFor="custom-app-family">Семейство</label>
                <select
                  id="custom-app-family"
                  className="select"
                  value={customFamily}
                  onChange={(e) => setCustomFamily(e.target.value as AppFamily)}
                >
                  {APP_FAMILIES.map((fam) => (
                    <option key={fam} value={fam}>
                      {formatAppFamily(fam)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="field">
              <label htmlFor="custom-app-exe">Путь к исполняемому файлу (.exe / .cmd)</label>
              <input
                id="custom-app-exe"
                className="input mono"
                placeholder="C:\Path\To\App.exe"
                value={customExePath}
                onChange={(e) => setCustomExePath(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="custom-app-cfg">Путь к файлу конфигурации (опционально)</label>
              <input
                id="custom-app-cfg"
                className="input mono"
                placeholder="C:\Users\...\settings.json"
                value={customConfigPath}
                onChange={(e) => setCustomConfigPath(e.target.value)}
              />
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={customIsCli}
                onChange={(e) => setCustomIsCli(e.target.checked)}
              />
              <span>Консольное CLI-приложение (сохранять интерактивный терминал через shim)</span>
            </label>

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyAction !== null}
                onClick={() => void handleAddCustomApp()}
              >
                Добавить
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setAddModalOpen(false)}
              >
                Отмена
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Internet Recovery Dry-Run Preview & Confirmation Modal */}
      {recoveryPreview && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Подтверждение восстановления интернета"
          onClick={(e) => {
            if (e.target === e.currentTarget && !recoveryBusy) setRecoveryPreview(null);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">Восстановить интернет — предпросмотр</h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                disabled={recoveryBusy}
                onClick={() => setRecoveryPreview(null)}
              >
                ✕
              </button>
            </div>

            <p className="card-subtitle">
              Операция работает полностью офлайн: отключит селективный PAC Windows, очистит
              переменные прокси AgentAIProxy, остановит Split-Tunnel Wintun / NRPT и откатит
              настройки приложений из резервных копий SHA-256.
            </p>

            {recoveryPreview.actions.length === 0 ? (
              <div className="inline-alert success">
                Активных изменений системы или приложений не обнаружено.
              </div>
            ) : (
              <div className="field">
                <label>Запланированные действия ({recoveryPreview.actions.length}):</label>
                <div className="diag-output" style={{ maxHeight: 200 }}>
                  <pre className="diag-pre">
                    {recoveryPreview.actions.map((a, i) => `${i + 1}. ${a}`).join("\n")}
                  </pre>
                </div>
              </div>
            )}

            {recoveryPreview.errors.length > 0 && (
              <div className="inline-alert danger">{recoveryPreview.errors.join("\n")}</div>
            )}

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-warn"
                disabled={recoveryBusy}
                onClick={() => void handleConfirmRecovery()}
              >
                {recoveryBusy ? "Восстановление…" : "Выполнить восстановление"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                disabled={recoveryBusy}
                onClick={() => setRecoveryPreview(null)}
              >
                Отмена
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
