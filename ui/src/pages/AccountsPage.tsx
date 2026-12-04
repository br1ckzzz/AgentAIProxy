import { useEffect, useState } from "react";
import {
  captureCurrentAntigravityAccount,
  deleteAntigravityAccount,
  importAntigravityAccountsFromPath,
  listAntigravityAccounts,
  pickFile,
  refreshAntigravityQuotas,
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

function formatTierLabel(raw: string): string {
  const clean = raw.trim();
  if (/ultra/i.test(clean)) return "ULTRA";
  if (/pro/i.test(clean)) return "PRO";
  if (/free/i.test(clean)) return "FREE";
  return clean.toUpperCase();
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
 * Splits available models into primary flagship models (shown immediately)
 * and remaining legacy/variant models (collapsed into an accordion).
 */
export function splitAvailableModels(models: AntigravityModelQuota[]): {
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

function renderModelChip(m: AntigravityModelQuota) {
  return (
    <span
      key={m.model_id}
      className="pill"
      title={m.model_id}
      style={{
        background: "var(--bg-elevated, rgba(255,255,255,0.04))",
        border: "1px solid var(--border-subtle, rgba(255,255,255,0.1))",
        color: "inherit",
        fontWeight: 500,
      }}
    >
      {m.display_name || m.model_id}
    </span>
  );
}

export function AccountsPage({ state, onRefreshState, onNotify }: AccountsPageProps) {
  const [accounts, setAccounts] = useState<AntigravityAccount[]>(state.antigravity_accounts);
  const [switchTarget, setSwitchTarget] = useState<SwitchTargetOption>("classic");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [expandedModels, setExpandedModels] = useState<Record<string, boolean>>({});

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

  const handleRefreshModels = async (accountId?: string) => {
    setBusyKey(accountId ? `models:${accountId}` : "models:all");
    const prevTimestamps = new Map(accounts.map((a) => [a.id, a.quota?.fetched_at_ms ?? 0]));
    try {
      const updated = await refreshAntigravityQuotas(accountId);
      setAccounts(updated);
      await onRefreshState();

      if (accountId) {
        const next = updated.find((a) => a.id === accountId);
        const prevTs = prevTimestamps.get(accountId) ?? 0;
        const nextTs = next?.quota?.fetched_at_ms ?? 0;
        if (nextTs > prevTs) {
          onNotify("success", `Подписка и модели для ${next?.email ?? "аккаунта"} обновлены.`);
        } else {
          onNotify(
            "info",
            `Токен ${next?.email ?? "аккаунта"} сейчас неактивен — показаны сохранённые подписка и модели. Для обновления переключитесь на него в Antigravity.`,
          );
        }
      } else {
        const freshCount = updated.filter(
          (a) => (a.quota?.fetched_at_ms ?? 0) > (prevTimestamps.get(a.id) ?? 0),
        ).length;
        if (freshCount === updated.length && updated.length > 0) {
          onNotify("success", "Подписки и доступные модели обновлены.");
        } else if (freshCount > 0) {
          onNotify(
            "info",
            `Обновлено аккаунтов: ${freshCount}; для ${updated.length - freshCount} неактивных оставлены кэшированные данные.`,
          );
        } else {
          onNotify(
            "info",
            "Активных токенов не найдено — оставлены сохранённые подписки и модели. Обновить их можно при активном аккаунте в Antigravity.",
          );
        }
      }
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

  return (
    <div className="page-scroll">
      <section className="card" style={{ flexShrink: 0 }}>
        <div className="card-header" style={{ flexWrap: "wrap", gap: "10px" }}>
          <div style={{ minWidth: 0, flex: "1 1 240px" }}>
            <h2 className="card-title">Аккаунты Antigravity</h2>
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
              onClick={() => void handleRefreshModels()}
            >
              {busyKey === "models:all" ? "Обновление..." : "Обновить подписки и модели"}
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
        <section className="card" style={{ flexShrink: 0 }}>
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
            const info = acc.quota;
            const allModels = info?.models ?? [];
            const { primary, secondary } = splitAvailableModels(allModels);
            const isExpanded = Boolean(expandedModels[acc.id]);
            const visibleError =
              info?.error && !info.error.includes("401") && !info.error.includes("403")
                ? info.error
                : null;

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
                      {info?.tier && (
                        <span className="pill pill-accent">Подписка: {formatTierLabel(info.tier)}</span>
                      )}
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
                      title="Проверить уровень подписки и список доступных моделей для этого аккаунта"
                      onClick={() => void handleRefreshModels(acc.id)}
                    >
                      {busyKey === `models:${acc.id}` ? "Запрос..." : "Модели"}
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

                {visibleError && (
                  <p className="card-subtitle" style={{ color: "#f59e0b", marginTop: "8px" }}>
                    Примечание: {visibleError}
                  </p>
                )}

                {primary.length > 0 ? (
                  <div style={{ marginTop: "10px" }}>
                    <div className="card-subtitle" style={{ fontSize: "0.8rem", marginBottom: "6px" }}>
                      Доступные модели ({allModels.length})
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                      {primary.map(renderModelChip)}
                    </div>

                    {secondary.length > 0 && (
                      <div style={{ marginTop: "8px" }}>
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
                          <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "8px" }}>
                            {secondary.map(renderModelChip)}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ) : (
                  !visibleError && (
                    <p className="card-subtitle" style={{ marginTop: "8px" }}>
                      Подписка и список моделей ещё не получены — нажмите «Модели» при активном аккаунте в
                      Antigravity или «Сканировать ПК на аккаунты».
                    </p>
                  )
                )}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
