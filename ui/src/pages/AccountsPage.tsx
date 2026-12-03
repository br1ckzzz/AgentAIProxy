import { useEffect, useRef, useState } from "react";
import {
  captureCurrentAntigravityAccount,
  deleteAntigravityAccount,
  importAntigravityAccountsFromPath,
  listAntigravityAccounts,
  pickFile,
  refreshAntigravityQuotas,
  saveAntigravityOauthClient,
  scanAllAntigravityAccounts,
  switchAntigravityAccount,
} from "../api/tauri";
import type { AntigravityAccount, AntigravityModelQuota, AppStateSnapshot } from "../types/backend";

interface AccountsPageProps {
  state: AppStateSnapshot;
  onRefreshState: () => Promise<void>;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

type SwitchTargetOption = "classic" | "ide" | "both";

function formatResetTime(raw: string | null): string {
  if (!raw) return "—";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function quotaBarColor(percent: number): string {
  if (percent >= 50) return "#22c55e";
  if (percent >= 20) return "#f59e0b";
  return "#ef4444";
}

function sourceLabel(source: string): string {
  switch (source) {
    case "classic":
      return "Classic (Credential Manager)";
    case "ide":
      return "Antigravity IDE (SQLite)";
    case "antigravity_manager_db":
      return "AntigravityManager (DB)";
    case "antigravity_tools":
      return "Импорт (.json)";
    default:
      return source;
  }
}

function pickBestCandidate(
  models: AntigravityModelQuota[],
  patterns: RegExp[],
): AntigravityModelQuota | undefined {
  for (const re of patterns) {
    const hit = models.find((m) => re.test(m.model_id));
    if (hit) return hit;
  }
  return undefined;
}

/**
 * Splits full model quota list into crisp flagship primary models (visible right away)
 * and remaining legacy/variant models (collapsed into an accordion).
 */
export function splitQuotaModels(models: AntigravityModelQuota[]): {
  primary: AntigravityModelQuota[];
  secondary: AntigravityModelQuota[];
} {
  if (models.length <= 5) {
    return { primary: models, secondary: [] };
  }

  const chosen = new Set<string>();
  const primary: AntigravityModelQuota[] = [];
  const add = (m: AntigravityModelQuota | undefined) => {
    if (m && !chosen.has(m.model_id)) {
      chosen.add(m.model_id);
      primary.push(m);
    }
  };

  add(
    pickBestCandidate(models, [
      /^claude-opus-5.*-high$/i,
      /^claude-opus-5/i,
      /^claude-opus-4-6-thinking$/i,
      /^claude-opus-4-6/i,
      /^claude-opus/i,
    ]),
  );
  add(
    pickBestCandidate(models, [
      /^claude-sonnet-5.*-high$/i,
      /^claude-sonnet-5/i,
      /^claude-sonnet-4-6$/i,
      /^claude-sonnet-4-6/i,
      /^claude-sonnet/i,
    ]),
  );
  add(
    pickBestCandidate(models, [
      /^gemini-4-.*-high$/i,
      /^gemini-4-/i,
      /^gemini-3\.1-pro-high$/i,
      /^gemini-pro-agent$/i,
      /^gemini-2\.5-pro$/i,
    ]),
  );
  add(
    pickBestCandidate(models, [
      /^gemini-3\.9-flash-high$/i,
      /^gemini-3\.8-flash-high$/i,
      /^gemini-3\.7-flash-high$/i,
      /^gemini-3\.6-flash-high$/i,
      /^gemini-3-flash$/i,
      /^gemini-3\.\d+-flash$/i,
    ]),
  );
  add(pickBestCandidate(models, [/^gpt-oss-120b/i]));

  if (primary.length === 0) {
    const fallback = models.slice(0, 5);
    const fallbackIds = new Set(fallback.map((m) => m.model_id));
    return {
      primary: fallback,
      secondary: models.filter((m) => !fallbackIds.has(m.model_id)),
    };
  }

  const secondary = models.filter((m) => !chosen.has(m.model_id));
  return { primary, secondary };
}

function renderQuotaCard(m: AntigravityModelQuota) {
  return (
    <div
      key={m.model_id}
      style={{
        padding: "8px 10px",
        borderRadius: "8px",
        background: "var(--bg-elevated, rgba(255,255,255,0.03))",
        border: "1px solid var(--border-subtle, rgba(255,255,255,0.08))",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          fontSize: "0.85rem",
          marginBottom: "6px",
          gap: "6px",
        }}
      >
        <span
          title={m.model_id}
          style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
        >
          {m.display_name || m.model_id}
        </span>
        <strong>{m.remaining_percent}%</strong>
      </div>
      <div className="progress-bar-track" style={{ height: "6px" }}>
        <div
          className="progress-bar-fill"
          style={{
            width: `${m.remaining_percent}%`,
            backgroundColor: quotaBarColor(m.remaining_percent),
          }}
        />
      </div>
      <div className="card-subtitle" style={{ fontSize: "0.75rem", marginTop: "4px" }}>
        Сброс: {formatResetTime(m.reset_time)}
      </div>
    </div>
  );
}

export function AccountsPage({ state, onRefreshState, onNotify }: AccountsPageProps) {
  const [accounts, setAccounts] = useState<AntigravityAccount[]>(state.antigravity_accounts);
  const [switchTarget, setSwitchTarget] = useState<SwitchTargetOption>("classic");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [expandedModels, setExpandedModels] = useState<Record<string, boolean>>({});
  const [showOauthSettings, setShowOauthSettings] = useState(false);
  const oauthSectionRef = useRef<HTMLElement | null>(null);
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");

  useEffect(() => {
    setAccounts(state.antigravity_accounts);
  }, [state.antigravity_accounts]);

  const reloadAccounts = async () => {
    const list = await listAntigravityAccounts();
    setAccounts(list);
    await onRefreshState();
  };

  const handleCapture = async () => {
    setBusyKey("capture");
    try {
      const capTarget = switchTarget === "ide" ? "ide" : "auto";
      const saved = await captureCurrentAntigravityAccount(capTarget);
      onNotify("success", `Сохранён активный аккаунт ${saved.email}.`);
      await reloadAccounts();
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleScanAll = async () => {
    setBusyKey("scan");
    try {
      const found = await scanAllAntigravityAccounts();
      setAccounts(found);
      await onRefreshState();
      onNotify("success", `Найдено аккаунтов в системе: ${found.length}.`);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handlePickFolderImport = async () => {
    setBusyKey("folder");
    try {
      const picked = await pickFile("folder");
      if (!picked) return;
      const imported = await importAntigravityAccountsFromPath(picked);
      setAccounts(imported);
      await onRefreshState();
      onNotify("success", `Импорт из папки завершён: всего аккаунтов ${imported.length}.`);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleRefreshQuotas = async (accountId?: string) => {
    setBusyKey(accountId ? `quota:${accountId}` : "quota:all");
    try {
      const updated = await refreshAntigravityQuotas(accountId);
      setAccounts(updated);
      await onRefreshState();
      onNotify("info", "Квоты моделей обновлены.");
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleSwitch = async (acc: AntigravityAccount) => {
    setBusyKey(`switch:${acc.id}`);
    try {
      const res = await switchAntigravityAccount({
        accountId: acc.id,
        target: switchTarget,
        allowRestartFallback: true,
      });
      const notes = [res.classic?.detail, res.ide?.detail].filter(Boolean).join(" | ");
      onNotify("success", notes || `Переключено на ${res.email}.`);
      await reloadAccounts();
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleDelete = async (acc: AntigravityAccount) => {
    setBusyKey(`del:${acc.id}`);
    try {
      await deleteAntigravityAccount(acc.id);
      onNotify("info", `Аккаунт ${acc.email} удалён из хранилища.`);
      await reloadAccounts();
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveOauth = async (clear = false) => {
    setBusyKey("oauth");
    try {
      const configured = await saveAntigravityOauthClient({
        clientId: clear ? null : clientId.trim() || null,
        clientSecret: clear ? null : clientSecret.trim() || null,
      });
      setClientId("");
      setClientSecret("");
      await onRefreshState();
      onNotify(
        "success",
        configured
          ? "OAuth Client ID/Secret сохранены в DPAPI для автообновления просроченных токенов."
          : "OAuth Client ID/Secret удалены.",
      );
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="page-scroll">
      <section className="card" style={{ flexShrink: 0 }}>
        <div className="card-header" style={{ flexWrap: "wrap", gap: "10px" }}>
          <div style={{ minWidth: 0, flex: "1 1 240px" }}>
            <h2 className="card-title">Аккаунты Antigravity и квоты моделей</h2>
            <p className="card-subtitle">
              Смена Google-аккаунта на лету: в Antigravity Classic перезапускается только дочерний{" "}
              <code>language_server</code> (окно не закрывается), в Antigravity IDE база{" "}
              <code>state.vscdb</code> обновляется с безопасным перезапуском. Токены шифруются через DPAPI.
            </p>
          </div>
          <div className="toolbar-group" style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <span className={`pill ${state.antigravity_classic_running ? "pill-success" : ""}`}>
              Classic: {state.antigravity_classic_running ? "запущен" : "не запущен"}
            </span>
            <span className={`pill ${state.antigravity_ide_running ? "pill-success" : ""}`}>
              IDE: {state.antigravity_ide_running ? "запущена" : "не запущена"}
            </span>
          </div>
        </div>

        <div className="toolbar" style={{ flexWrap: "wrap", gap: "10px", marginTop: "10px" }}>
          <div className="toolbar-group" style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey !== null}
              onClick={() => void handleScanAll()}
            >
              {busyKey === "scan" ? "Сканирование..." : "Сканировать ПК на аккаунты"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={busyKey !== null}
              onClick={() => void handlePickFolderImport()}
            >
              {busyKey === "folder" ? "Выбор папки..." : "Сканировать папку…"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={busyKey !== null}
              onClick={() => void handleCapture()}
            >
              {busyKey === "capture" ? "Захват..." : "Захватить текущий"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={busyKey !== null || accounts.length === 0}
              onClick={() => void handleRefreshQuotas()}
            >
              {busyKey === "quota:all" ? "Обновление..." : "Обновить все квоты"}
            </button>
          </div>

          <div className="segmented" role="group" aria-label="Целевой клиент переключения">
            <button
              type="button"
              className={`segmented-btn${switchTarget === "classic" ? " active" : ""}`}
              onClick={() => setSwitchTarget("classic")}
            >
              Classic (на лету)
            </button>
            <button
              type="button"
              className={`segmented-btn${switchTarget === "ide" ? " active" : ""}`}
              onClick={() => setSwitchTarget("ide")}
            >
              IDE (с перезапуском)
            </button>
            <button
              type="button"
              className={`segmented-btn${switchTarget === "both" ? " active" : ""}`}
              onClick={() => setSwitchTarget("both")}
            >
              Оба клиента
            </button>
          </div>
        </div>
      </section>

      {accounts.length === 0 ? (
        <section className="card">
          <p className="card-subtitle">
            Сохранённых аккаунтов пока нет. Нажмите <strong>«Сканировать ПК на аккаунты»</strong> (автоматически
            проверяет <code>.antigravity-agent/cloud_accounts.db</code>, <code>.antigravity_tools</code>, профили
            AntigravityManager, IDE и Classic) или выберите произвольную папку через{" "}
            <strong>«Сканировать папку…»</strong>.
          </p>
        </section>
      ) : (
        <div style={{ display: "grid", gap: "12px", flexShrink: 0, minWidth: 0 }}>
          {accounts.map((acc) => {
            const isActive = state.active_antigravity_account_id === acc.id;
            const quota = acc.quota;
            const { primary, secondary } = splitQuotaModels(quota?.models ?? []);
            const isExpanded = Boolean(expandedModels[acc.id]);
            const groups = quota?.groups ?? [];

            return (
              <section
                key={acc.id}
                className={`card${isActive ? " profile-card active" : ""}`}
                style={{ flexShrink: 0 }}
              >
                <div className="card-header" style={{ flexWrap: "wrap", gap: "10px" }}>
                  <div style={{ minWidth: 0, flex: "1 1 240px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <strong style={{ fontSize: "1rem" }}>{acc.email}</strong>
                      {acc.name && <span className="card-subtitle">({acc.name})</span>}
                      {isActive && <span className="pill pill-success">Активный</span>}
                      {quota?.tier && <span className="pill pill-accent">{quota.tier}</span>}
                      <span className="pill">{sourceLabel(acc.source)}</span>
                    </div>
                    {acc.project_id && (
                      <div className="card-subtitle" style={{ marginTop: "4px" }}>
                        Project: <code>{acc.project_id}</code>
                      </div>
                    )}
                  </div>

                  <div className="toolbar-group" style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busyKey !== null}
                      onClick={() => void handleSwitch(acc)}
                    >
                      {busyKey === `switch:${acc.id}` ? "Переключение..." : "Переключить"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={busyKey !== null}
                      onClick={() => void handleRefreshQuotas(acc.id)}
                    >
                      {busyKey === `quota:${acc.id}` ? "Запрос..." : "Квота"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={busyKey !== null}
                      onClick={() => void handleDelete(acc)}
                    >
                      Удалить
                    </button>
                  </div>
                </div>

                {quota?.error && (
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: "10px",
                      flexWrap: "wrap",
                      marginTop: "8px",
                    }}
                  >
                    <p className="card-subtitle" style={{ color: "#f59e0b", margin: 0, flex: "1 1 260px" }}>
                      Примечание по квоте: {quota.error}
                    </p>
                    {!state.antigravity_oauth_configured && quota.error.includes("401") && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => {
                          setShowOauthSettings(true);
                          window.setTimeout(() => {
                            oauthSectionRef.current?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
                          }, 0);
                        }}
                      >
                        Настроить OAuth
                      </button>
                    )}
                  </div>
                )}

                {groups.length > 0 && (
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginTop: "10px" }}>
                    {groups.map((g, idx) => (
                      <span
                        key={`${g.group_name}-${g.window_label}-${idx}`}
                        className={`pill ${
                          g.remaining_percent >= 50
                            ? "pill-success"
                            : g.remaining_percent >= 20
                              ? "pill-warn"
                              : "pill-danger"
                        }`}
                        title={g.reset_time ? `Сброс: ${formatResetTime(g.reset_time)}` : undefined}
                      >
                        {g.group_name} ({g.window_label}): {g.remaining_percent}%
                      </span>
                    ))}
                  </div>
                )}

                {primary.length > 0 ? (
                  <>
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
                        gap: "10px",
                        marginTop: "12px",
                      }}
                    >
                      {primary.map(renderQuotaCard)}
                    </div>

                    {secondary.length > 0 && (
                      <div style={{ marginTop: "10px" }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() =>
                            setExpandedModels((prev) => ({
                              ...prev,
                              [acc.id]: !prev[acc.id],
                            }))
                          }
                        >
                          {isExpanded
                            ? `▲ Скрыть старые и доп. модели (${secondary.length})`
                            : `▼ Старые и доп. модели (${secondary.length})`}
                        </button>

                        {isExpanded && (
                          <div
                            style={{
                              display: "grid",
                              gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
                              gap: "10px",
                              marginTop: "8px",
                            }}
                          >
                            {secondary.map(renderQuotaCard)}
                          </div>
                        )}
                      </div>
                    )}
                  </>
                ) : (
                  !quota?.error && (
                    <p className="card-subtitle" style={{ marginTop: "8px" }}>
                      Квоты моделей ещё не загружены — нажмите «Квота».
                    </p>
                  )
                )}
              </section>
            );
          })}
        </div>
      )}

      <section ref={oauthSectionRef} className="card" style={{ flexShrink: 0 }}>
        <div className="card-header" style={{ flexWrap: "wrap", gap: "10px" }}>
          <div style={{ minWidth: 0, flex: "1 1 240px" }}>
            <h3 className="card-title">Автообновление OAuth-токенов (необязательно)</h3>
            <p className="card-subtitle">
              Если вы хотите обновлять квоты неактивных аккаунтов с истёкшим{" "}
              <code>access_token</code> прямо из AgentAIProxy, укажите собственный Google OAuth{" "}
              <code>Client ID</code> / <code>Client Secret</code> (шифруются в Windows DPAPI). Статус:{" "}
              <strong>{state.antigravity_oauth_configured ? "настроено" : "не задано"}</strong>.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setShowOauthSettings((v) => !v)}
          >
            {showOauthSettings ? "Скрыть" : "Настроить"}
          </button>
        </div>

        {showOauthSettings && (
          <div style={{ display: "grid", gap: "8px", marginTop: "10px", maxWidth: "520px" }}>
            <input
              type="text"
              className="input"
              placeholder="Google OAuth Client ID"
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
            />
            <input
              type="password"
              className="input"
              placeholder="Google OAuth Client Secret"
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
            />
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busyKey !== null}
                onClick={() => void handleSaveOauth(false)}
              >
                Сохранить в DPAPI
              </button>
              {state.antigravity_oauth_configured && (
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={busyKey !== null}
                  onClick={() => void handleSaveOauth(true)}
                >
                  Очистить
                </button>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
