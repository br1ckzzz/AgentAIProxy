import React, { useEffect, useState } from "react";
import type { TabId, ThemeMode, UpdateStatus } from "../types/backend";

interface SidebarProps {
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
}

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: React.ReactNode }> = [
  {
    id: "apps",
    label: "Приложения",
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
    icon: (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M3 12h4l3-7 4 14 3-7h4" />
      </svg>
    ),
  },
];

export function Sidebar({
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
}: SidebarProps) {
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [patInput, setPatInput] = useState("");
  const [showPat, setShowPat] = useState(false);
  const [savingPat, setSavingPat] = useState(false);

  const hasUpdate = Boolean(updateStatus?.update_available);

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

  return (
    <aside className="sidebar" aria-label="Навигация">
      <div className="sidebar-brand">
        <div className="brand-mark" aria-hidden="true">
          <svg width="28" height="28" viewBox="0 0 32 32">
            <rect x="0.75" y="0.75" width="30.5" height="30.5" rx="7" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.2" />
            <path d="M7.5 20L11.6 9.2H20.4L24.5 20H20.1L18.2 14.2H13.8L11.9 20Z" fill="#2563eb" />
            <rect x="6.8" y="21.6" width="18.4" height="3.2" rx="1.6" fill="#1e293b" />
          </svg>
        </div>
        <div className="brand-text">
          <span className="brand-title">AgentAIProxy</span>
          <span className="brand-subtitle">Split-tunnel ИИ-мост</span>
        </div>
      </div>

      <nav className="sidebar-nav">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item${activeTab === item.id ? " active" : ""}`}
            onClick={() => onSelectTab(item.id)}
            title={item.label}
            aria-current={activeTab === item.id ? "page" : undefined}
          >
            <span className="nav-icon" aria-hidden="true">
              {item.icon}
            </span>
            <span className="nav-label">{item.label}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        {onOpenGuide && (
          <button
            type="button"
            className="sidebar-guide-btn"
            onClick={onOpenGuide}
            title="Открыть пошаговый гид по запуску"
          >
            <span className="sidebar-guide-q" aria-hidden="true">
              ?
            </span>
            <span className="guide-label">Как начать (Гид)</span>
          </button>
        )}

        <div className="theme-switcher" role="group" aria-label="Тема оформления">
          <button
            type="button"
            className={`theme-btn${theme === "dark" ? " active" : ""}`}
            onClick={() => onChangeTheme("dark")}
            title="Тёмная тема"
          >
            <span aria-hidden="true">☾</span>
            <span className="theme-label">Тёмн.</span>
          </button>
          <button
            type="button"
            className={`theme-btn${theme === "light" ? " active" : ""}`}
            onClick={() => onChangeTheme("light")}
            title="Светлая тема"
          >
            <span aria-hidden="true">☀</span>
            <span className="theme-label">Светл.</span>
          </button>
          <button
            type="button"
            className={`theme-btn${theme === "system" ? " active" : ""}`}
            onClick={() => onChangeTheme("system")}
            title="Как в системе"
          >
            <span aria-hidden="true">◐</span>
            <span className="theme-label">Авто</span>
          </button>
        </div>

        <div className="update-card">
          <div className="update-card-row">
            <span className="version-tag" title="Текущая версия">
              v{version}
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              aria-label="Настройки обновлений GitHub"
              onClick={() => setUpdateModalOpen(true)}
              title="Настройки обновлений GitHub (br1ckzzz/AgentAIProxy)"
            >
              ⚙
            </button>
          </div>

          <div className="update-card-details">
            <div style={{ fontSize: "11px", color: "var(--muted)", marginBottom: 6 }}>
              br1ckzzz/AgentAIProxy
            </div>
            {hasUpdate ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="pill pill-success">
                  Доступна {updateStatus?.latest_version ?? "новая версия"}
                </span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={applyingUpdate}
                  onClick={onApplyUpdate}
                >
                  {applyingUpdate ? "Загрузка…" : "Скачать и обновить"}
                </button>
              </div>
            ) : (
              <div className="update-actions">
                <button
                  type="button"
                  className="btn btn-sm"
                  style={{ width: "100%" }}
                  disabled={checkingUpdate}
                  onClick={() => onCheckUpdates(includePrereleases)}
                >
                  {checkingUpdate ? "Проверка…" : "Проверить обновления"}
                </button>
              </div>
            )}
            {updateStatus && !hasUpdate && !updateStatus.error && (
              <div style={{ fontSize: "11px", color: "var(--success)", marginTop: 5 }}>
                Актуальная версия
              </div>
            )}
            {updateStatus?.error && (
              <div
                style={{
                  fontSize: "11px",
                  color: "var(--warn)",
                  marginTop: 5,
                  wordBreak: "break-word",
                }}
              >
                {updateStatus.error}
              </div>
            )}
          </div>
        </div>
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
                ✕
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

            {updateStatus?.release_notes && (
              <div className="field">
                <label>Список изменений</label>
                <div className="diag-output" style={{ maxHeight: 160 }}>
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
