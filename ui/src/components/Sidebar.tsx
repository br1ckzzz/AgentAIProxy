import React, { useEffect, useState } from "react";
import type { TabId, ThemeMode, UiMode, UpdateStatus } from "../types/backend";

interface SidebarProps {
  uiMode?: UiMode;
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  theme: ThemeMode;
  onChangeTheme: (theme: ThemeMode) => void;
  version: string;
  updateStatus: UpdateStatus | null;
  checkingUpdate: boolean;
  applyingUpdate: boolean;
  includePrereleases: boolean;
  githubPatConfigured: boolean;
  onTogglePrereleases: (enabled: boolean) => void;
  onCheckUpdates: (includePrereleases: boolean) => void;
  onApplyUpdate: () => void;
  onSaveGithubPat: (pat: string | null) => Promise<void>;
  onOpenGuide?: () => void;
  updateModalOpen?: boolean;
  onUpdateModalOpenChange?: (open: boolean) => void;
}

const NAV_ITEMS: Array<{
  id: TabId;
  label: string;
  railLabel: string;
  simpleLabel?: string;
  simpleVisible: boolean;
  icon: React.ReactNode;
}> = [
  {
    id: "apps",
    label: "Приложения",
    railLabel: "Центр",
    simpleLabel: "Старт",
    simpleVisible: true,
    icon: (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <rect x="3" y="3" width="7" height="7" rx="1.5" />
        <rect x="14" y="3" width="7" height="7" rx="1.5" />
        <rect x="3" y="14" width="7" height="7" rx="1.5" />
        <rect x="14" y="14" width="7" height="7" rx="1.5" />
      </svg>
    ),
  },
  {
    id: "connection",
    label: "Подключение",
    railLabel: "Узлы",
    simpleVisible: false,
    icon: (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
        <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
      </svg>
    ),
  },
  {
    id: "accounts",
    label: "Аккаунты",
    railLabel: "Акк.",
    simpleLabel: "Акк.",
    simpleVisible: true,
    icon: (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="8" r="4" />
        <path d="M4 20c1.8-3.8 5-5.5 8-5.5s6.2 1.7 8 5.5" />
      </svg>
    ),
  },
  {
    id: "dns",
    label: "DNS",
    railLabel: "DNS",
    simpleVisible: false,
    icon: (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18" />
        <path d="M12 3a15 15 0 0 1 4 9 15 15 0 0 1-4 9 15 15 0 0 1-4-9 15 15 0 0 1 4-9z" />
      </svg>
    ),
  },
  {
    id: "logs",
    label: "Журнал",
    railLabel: "Журнал",
    simpleVisible: false,
    icon: (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M4 6h16" />
        <path d="M4 12h16" />
        <path d="M4 18h10" />
      </svg>
    ),
  },
  {
    id: "diagnostics",
    label: "Диагностика",
    railLabel: "Диагн.",
    simpleVisible: false,
    icon: (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M3 12h4l3-7 4 14 3-7h4" />
      </svg>
    ),
  },
];

function GuideIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <circle cx="12" cy="12" r="9" />
      <path d="M9.4 9.2a2.7 2.7 0 0 1 5.2 1c0 1.8-2.6 2.2-2.6 3.8" />
      <path d="M12 17.5h.01" />
    </svg>
  );
}

function ThemeToggleIcon({ theme }: { theme: ThemeMode }) {
  if (theme === "light") {
    return (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2v2" />
        <path d="M12 20v2" />
        <path d="M4.93 4.93l1.41 1.41" />
        <path d="M17.66 17.66l1.41 1.41" />
        <path d="M2 12h2" />
        <path d="M20 12h2" />
        <path d="M4.93 19.07l1.41-1.41" />
        <path d="M17.66 6.34l1.41-1.41" />
      </svg>
    );
  }
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
    </svg>
  );
}

export function Sidebar({
  uiMode = "simple",
  activeTab,
  onSelectTab,
  theme,
  onChangeTheme,
  version,
  updateStatus,
  checkingUpdate,
  applyingUpdate,
  includePrereleases,
  githubPatConfigured,
  onTogglePrereleases,
  onCheckUpdates,
  onApplyUpdate,
  onSaveGithubPat,
  onOpenGuide,
  updateModalOpen: controlledUpdateModalOpen,
  onUpdateModalOpenChange,
}: SidebarProps) {
  const [internalUpdateModalOpen, setInternalUpdateModalOpen] = useState(false);
  const updateModalOpen = controlledUpdateModalOpen ?? internalUpdateModalOpen;
  const setUpdateModalOpen = (next: boolean) => {
    if (onUpdateModalOpenChange) {
      onUpdateModalOpenChange(next);
    } else {
      setInternalUpdateModalOpen(next);
    }
  };
  const [patInput, setPatInput] = useState("");
  const [showPat, setShowPat] = useState(false);
  const [savingPat, setSavingPat] = useState(false);

  const hasUpdate = Boolean(updateStatus?.update_available && !updateStatus?.error);
  const lastCheckedLabel =
    updateStatus && updateStatus.checked_at_unix > 0
      ? new Date(updateStatus.checked_at_unix * 1000).toLocaleTimeString("ru-RU", {
          hour: "2-digit",
          minute: "2-digit",
        })
      : null;
  const isSimple = uiMode === "simple";
  const visibleItems = isSimple ? NAV_ITEMS.filter((item) => item.simpleVisible) : NAV_ITEMS;

  useEffect(() => {
    if (!updateModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !savingPat) {
        setUpdateModalOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [updateModalOpen, savingPat]);

  const handleSavePat = async () => {
    setSavingPat(true);
    try {
      await onSaveGithubPat(patInput.trim() ? patInput.trim() : null);
      setPatInput("");
    } finally {
      setSavingPat(false);
    }
  };

  const handleCycleTheme = () => {
    if (theme === "dark") {
      onChangeTheme("light");
    } else if (theme === "light") {
      onChangeTheme("dark");
    } else {
      onChangeTheme("light");
    }
  };

  return (
    <aside className="sidebar rail" aria-label="Навигация">
      <div className="sidebar-brand">
        <div className="brand-mark" aria-hidden="true" title="AgentAIProxy">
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
      </div>

      <nav className="sidebar-nav">
        {visibleItems.map((item) => {
          const shortLabel = isSimple ? item.simpleLabel ?? item.railLabel : item.railLabel;
          return (
            <button
              key={item.id}
              type="button"
              className={`nav-item rail-item${activeTab === item.id ? " active" : ""}`}
              onClick={() => onSelectTab(item.id)}
              title={item.label}
              aria-label={item.label}
              aria-current={activeTab === item.id ? "page" : undefined}
            >
              <span className="nav-icon" aria-hidden="true">
                {item.icon}
              </span>
              <span className="rail-label">{shortLabel}</span>
            </button>
          );
        })}

        {isSimple && onOpenGuide && (
          <button
            type="button"
            className="nav-item rail-item"
            onClick={onOpenGuide}
            title="Открыть гид по запуску и выбору режима"
            aria-label="Гид"
          >
            <span className="nav-icon" aria-hidden="true">
              <GuideIcon />
            </span>
            <span className="rail-label">Гид</span>
          </button>
        )}
      </nav>

      <div className="sidebar-footer rail-footer">
        {!isSimple && onOpenGuide && (
          <button
            type="button"
            className="rail-icon-btn"
            onClick={onOpenGuide}
            title="Открыть гид по запуску"
            aria-label="Открыть гид"
          >
            <GuideIcon />
          </button>
        )}

        <button
          type="button"
          className="rail-icon-btn"
          onClick={handleCycleTheme}
          title={theme === "light" ? "Переключить на тёмную тему" : "Переключить на светлую тему"}
          aria-label={theme === "light" ? "Переключить на тёмную тему" : "Переключить на светлую тему"}
        >
          <ThemeToggleIcon theme={theme} />
        </button>

        <button
          type="button"
          className={`rail-version-btn${hasUpdate ? " has-update" : ""}`}
          onClick={() => setUpdateModalOpen(true)}
          title={
            hasUpdate
              ? `Доступно обновление ${updateStatus?.latest_version ?? ""}`
              : `Версия v${version} — проверить обновления`
          }
          aria-label={`Настройки обновлений GitHub (v${version})`}
        >
          <span className="version-tag">v{version}</span>
          {hasUpdate && <span className="update-dot" aria-hidden="true" />}
        </button>
      </div>

      {updateModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Обновления GitHub"
          onClick={(e) => {
            if (e.target === e.currentTarget && !savingPat) setUpdateModalOpen(false);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">Обновления — br1ckzzz/AgentAIProxy</h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Закрыть"
                disabled={savingPat}
                onClick={() => setUpdateModalOpen(false)}
              >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                  <path d="M18 6L6 18" />
                  <path d="M6 6l12 12" />
                </svg>
              </button>
            </div>

            <div className="toolbar">
              <span className="pill">Текущая: v{version}</span>
              {updateStatus?.latest_version && (
                <span className={`pill ${hasUpdate ? "pill-success" : "pill-accent"}`}>
                  Последняя: {updateStatus.latest_version}
                </span>
              )}
              {githubPatConfigured && (
                <span className="pill pill-success">GitHub PAT сохранён (DPAPI)</span>
              )}
            </div>
            <div style={{ fontSize: "11.5px", color: "var(--muted)", marginTop: -4 }}>
              Автоматическая проверка обновлений выполняется в фоне раз в 6 часов
              {lastCheckedLabel ? ` · последняя проверка в ${lastCheckedLabel}` : ""}.
            </div>

            <div className="field">
              <label>Тема оформления</label>
              <div className="segmented" role="group" aria-label="Тема оформления">
                <button
                  type="button"
                  className={`segmented-btn${theme === "dark" ? " active" : ""}`}
                  onClick={() => onChangeTheme("dark")}
                >
                  Тёмная
                </button>
                <button
                  type="button"
                  className={`segmented-btn${theme === "light" ? " active" : ""}`}
                  onClick={() => onChangeTheme("light")}
                >
                  Светлая
                </button>
                <button
                  type="button"
                  className={`segmented-btn${theme === "system" ? " active" : ""}`}
                  onClick={() => onChangeTheme("system")}
                >
                  Авто
                </button>
              </div>
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={includePrereleases}
                onChange={(e) => onTogglePrereleases(e.target.checked)}
              />
              <span>Проверять предварительные релизы (pre-release)</span>
            </label>

            <div className="field">
              <label htmlFor="github-pat-input">
                Опциональный GitHub PAT (для приватного репозитория или обхода лимита API)
              </label>
              <div className="input-with-btn">
                <input
                  id="github-pat-input"
                  type={showPat ? "text" : "password"}
                  className="input mono"
                  placeholder={
                    githubPatConfigured
                      ? "Токен сохранён — введите новый для замены"
                      : "github_pat_..."
                  }
                  value={patInput}
                  onChange={(e) => setPatInput(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setShowPat((v) => !v)}
                >
                  {showPat ? "Скрыть" : "Показать"}
                </button>
              </div>
              <span style={{ fontSize: "11.5px", color: "var(--muted)" }}>
                Хранится в зашифрованном виде через Windows DPAPI и никогда не отображается обратно.
              </span>
            </div>

            <div className="toolbar-group">
              <button
                type="button"
                className="btn btn-sm"
                disabled={savingPat || !patInput.trim()}
                onClick={handleSavePat}
              >
                {savingPat ? "Сохранение…" : "Сохранить токен"}
              </button>
              {githubPatConfigured && (
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={savingPat}
                  onClick={async () => {
                    setSavingPat(true);
                    try {
                      await onSaveGithubPat(null);
                      setPatInput("");
                    } finally {
                      setSavingPat(false);
                    }
                  }}
                >
                  Удалить токен
                </button>
              )}
            </div>

            {updateStatus?.error && (
              <div className="inline-alert warn">{updateStatus.error}</div>
            )}

            {updateStatus?.release_notes && (
              <div className="field">
                <label>Список изменений</label>
                <div className="diag-output" style={{ maxHeight: 140 }}>
                  <pre className="diag-pre">{updateStatus.release_notes}</pre>
                </div>
              </div>
            )}

            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                disabled={checkingUpdate}
                onClick={() => onCheckUpdates(includePrereleases)}
              >
                {checkingUpdate ? "Проверка…" : "Проверить сейчас"}
              </button>
              {hasUpdate && (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={applyingUpdate}
                  onClick={onApplyUpdate}
                >
                  {applyingUpdate ? "Установка…" : "Скачать и применить"}
                </button>
              )}
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setUpdateModalOpen(false)}
              >
                Закрыть
              </button>
            </div>
          </div>
        </div>
      )}
    </aside>
  );
}
