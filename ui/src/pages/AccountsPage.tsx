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
import { HelpTip } from "../components/HelpTip";
import type {
  AntigravityAccount,
  AntigravityModelQuota,
  AntigravityQuotaGroup,
  AntigravitySwitchResult,
  AppStateSnapshot,
} from "../types/backend";
import { humanizeError, humanizeMessage } from "../utils/humanizeError";

interface AccountsPageProps {
  state: AppStateSnapshot;
  onRefreshState: () => Promise<void>;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

type SwitchTargetOption = "classic" | "ide" | "both";
export type AntigravityPlanKind =
  | "auto"
  | "free"
  | "pro_basic"
  | "antigravity_pro"
  | "antigravity_ultra";

type ResolvedPlan = Exclude<AntigravityPlanKind, "auto"> | "unknown";

const PLAN_OVERRIDES_STORAGE_KEY = "antigravity_plan_overrides_v1";
const HIDE_LEGACY_STORAGE_KEY = "antigravity_hide_legacy_models_v1";

function loadPlanOverrides(): Record<string, AntigravityPlanKind> {
  try {
    const raw = window.localStorage.getItem(PLAN_OVERRIDES_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const out: Record<string, AntigravityPlanKind> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (
        v === "auto" ||
        v === "free" ||
        v === "pro_basic" ||
        v === "antigravity_pro" ||
        v === "antigravity_ultra"
      ) {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

function savePlanOverrides(map: Record<string, AntigravityPlanKind>) {
  try {
    window.localStorage.setItem(PLAN_OVERRIDES_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage errors in restricted environments
  }
}

function loadHideLegacy(): boolean {
  try {
    const raw = window.localStorage.getItem(HIDE_LEGACY_STORAGE_KEY);
    return raw === null ? true : raw !== "false";
  } catch {
    return true;
  }
}

function saveHideLegacy(val: boolean) {
  try {
    window.localStorage.setItem(HIDE_LEGACY_STORAGE_KEY, val ? "true" : "false");
  } catch {
    // ignore storage errors
  }
}

function sourceLabel(source: string, isLinux = false): string {
  switch (source) {
    case "classic":
      return isLinux ? "Classic (Secret Service)" : "Classic (Credential Manager)";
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

function makeDisplayModel(model_id: string, display_name: string): AntigravityModelQuota {
  return { model_id, display_name, remaining_percent: 0, reset_time: null };
}

export function isRetiredLegacyModel(m: AntigravityModelQuota): boolean {
  const hay = `${m.model_id} ${m.display_name}`;
  return (
    /argon/i.test(hay) ||
    /flash/i.test(hay) ||
    /gpt-oss/i.test(hay) ||
    /^gemini-2\./i.test(m.model_id) ||
    /^claude-(opus|sonnet)-4-/i.test(m.model_id)
  );
}

function hasFullAntigravityEntitlement(models: AntigravityModelQuota[]): boolean {
  return models.some((m) =>
    /^gemini-4-(carbon|neon|argon)|orchestrator|^claude-(opus|sonnet)-5/i.test(m.model_id),
  );
}

function hasModernDec2026Models(models: AntigravityModelQuota[]): boolean {
  return models.some((m) =>
    /^gemini-4-(carbon|neon|hydrogen)|orchestrator/i.test(m.model_id),
  );
}

export function resolveAccountPlan(
  acc: AntigravityAccount,
  override: AntigravityPlanKind = "auto",
): { planKind: ResolvedPlan; label: string; isManual: boolean } {
  if (override !== "auto") {
    switch (override) {
      case "free":
        return { planKind: "free", label: "FREE (только Hydrogen)", isManual: true };
      case "pro_basic":
        return { planKind: "pro_basic", label: "Обычная PRO (только Hydrogen)", isManual: true };
      case "antigravity_pro":
        return { planKind: "antigravity_pro", label: "Antigravity PRO", isManual: true };
      case "antigravity_ultra":
        return { planKind: "antigravity_ultra", label: "Antigravity ULTRA", isManual: true };
    }
  }

  const rawTier = (acc.quota?.tier ?? "").trim();
  const rawModels = acc.quota?.models ?? [];
  const fullSignals = hasFullAntigravityEntitlement(rawModels);

  if (/ultra/i.test(rawTier)) {
    return { planKind: "antigravity_ultra", label: "Antigravity ULTRA", isManual: false };
  }
  if (/pro|standard/i.test(rawTier)) {
    if (fullSignals) {
      return { planKind: "antigravity_pro", label: "Antigravity PRO", isManual: false };
    }
    return { planKind: "pro_basic", label: "Обычная PRO (только Hydrogen)", isManual: false };
  }
  if (/free/i.test(rawTier)) {
    return { planKind: "free", label: "FREE (только Hydrogen)", isManual: false };
  }
  if (fullSignals) {
    return { planKind: "antigravity_pro", label: "Antigravity PRO", isManual: false };
  }
  if (rawModels.some((m) => /hydrogen/i.test(m.model_id))) {
    return { planKind: "free", label: "Базовый (Hydrogen)", isManual: false };
  }
  if (rawTier) {
    return { planKind: "unknown", label: rawTier.toUpperCase(), isManual: false };
  }
  return { planKind: "unknown", label: "", isManual: false };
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

export function splitAvailableModels(models: AntigravityModelQuota[]): {
  primary: AntigravityModelQuota[];
  secondary: AntigravityModelQuota[];
} {
  if (models.length <= 7) {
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

  add(pickBestCandidate(models, [/^gemini-4-carbon-high$/i, /^gemini-4-carbon/i]));
  add(pickBestCandidate(models, [/^gemini-4-neon-high$/i, /^gemini-4-neon/i]));
  add(pickBestCandidate(models, [/^gemini-4-hydrogen-high$/i, /^gemini-4-hydrogen/i]));
  add(pickBestCandidate(models, [/^orchestrator-carbon/i, /^orchestrator/i]));
  add(pickBestCandidate(models, [/^orchestrator-neon/i]));
  add(pickBestCandidate(models, [/^claude-opus-5.*-high$/i, /^claude-opus-5/i, /^claude-opus/i]));
  add(
    pickBestCandidate(models, [/^claude-sonnet-5.*-high$/i, /^claude-sonnet-5/i, /^claude-sonnet/i]),
  );

  if (primary.length === 0) {
    const fallback = models.slice(0, 6);
    const fallbackIds = new Set(fallback.map((m) => m.model_id));
    return {
      primary: fallback,
      secondary: models.filter((m) => !fallbackIds.has(m.model_id)),
    };
  }

  return {
    primary,
    secondary: models.filter((m) => !chosen.has(m.model_id)),
  };
}

function buildDec2026Catalog(
  planKind: ResolvedPlan,
  rawModels: AntigravityModelQuota[],
): AntigravityModelQuota[] {
  if (planKind === "pro_basic" || planKind === "free") {
    return [makeDisplayModel("gemini-4-hydrogen", "Gemini 4 Hydrogen")];
  }
  if (planKind === "antigravity_pro" || planKind === "antigravity_ultra") {
    const opus5 = rawModels.find((m) => /^claude-opus-5.*-high$/i.test(m.model_id)) ??
      rawModels.find((m) => /^claude-opus-5/i.test(m.model_id));
    const sonnet5 = rawModels.find((m) => /^claude-sonnet-5.*-high$/i.test(m.model_id)) ??
      rawModels.find((m) => /^claude-sonnet-5/i.test(m.model_id));
    return [
      makeDisplayModel("gemini-4-carbon", "Gemini 4 Carbon"),
      makeDisplayModel("gemini-4-neon", "Gemini 4 Neon"),
      makeDisplayModel("gemini-4-hydrogen", "Gemini 4 Hydrogen"),
      makeDisplayModel("orchestrator-carbon", "Orchestrator (Carbon)"),
      makeDisplayModel("orchestrator-neon", "Orchestrator (Neon)"),
      makeDisplayModel(
        opus5?.model_id ?? "claude-opus-5-5-high",
        opus5?.display_name ?? "Claude Opus 5.5 (High)",
      ),
      makeDisplayModel(
        sonnet5?.model_id ?? "claude-sonnet-5-5-high",
        sonnet5?.display_name ?? "Claude Sonnet 5.5 (High)",
      ),
    ];
  }
  return [];
}

function resolveDisplayedModels(
  acc: AntigravityAccount,
  planKind: ResolvedPlan,
  isManual: boolean,
  hideLegacy: boolean,
): {
  primary: AntigravityModelQuota[];
  secondary: AntigravityModelQuota[];
  totalCount: number;
  note: string | null;
} {
  const rawModels = acc.quota?.models ?? [];

  if (!hideLegacy && !isManual) {
    const split = splitAvailableModels(rawModels);
    return { ...split, totalCount: rawModels.length, note: null };
  }

  // If the account already has modern Dec 2026 model IDs from live server response
  // and user hasn't forced a different tier manually:
  if (!isManual && hasModernDec2026Models(rawModels)) {
    let filtered = rawModels.filter((m) => !isRetiredLegacyModel(m));
    if (planKind === "pro_basic" || planKind === "free") {
      filtered = filtered.filter((m) => /hydrogen/i.test(m.model_id));
      if (filtered.length === 0) {
        filtered = [makeDisplayModel("gemini-4-hydrogen", "Gemini 4 Hydrogen")];
      }
    } else if (planKind === "antigravity_pro" || planKind === "antigravity_ultra") {
      const hasOrch = filtered.some((m) => /orchestrator/i.test(m.model_id));
      if (!hasOrch) {
        if (filtered.some((m) => /carbon/i.test(m.model_id))) {
          filtered.push(makeDisplayModel("orchestrator-carbon", "Orchestrator (Carbon)"));
        }
        if (filtered.some((m) => /neon/i.test(m.model_id))) {
          filtered.push(makeDisplayModel("orchestrator-neon", "Orchestrator (Neon)"));
        }
      }
    }
    const split = splitAvailableModels(filtered);
    return { ...split, totalCount: filtered.length, note: null };
  }

  // Otherwise either user overrode the tier or local cache is from before Dec 2026 cleanup (e.g. Dec 1):
  if (!acc.quota && !isManual) {
    return { primary: [], secondary: [], totalCount: 0, note: null };
  }

  const normalized = buildDec2026Catalog(planKind, rawModels);
  if (normalized.length > 0) {
    const split = splitAvailableModels(normalized);
    return {
      ...split,
      totalCount: normalized.length,
      note: isManual
        ? "Состав моделей показан по выбранному вами профилю тарифа"
        : "Актуализировано по линейке Dec 2026 (кэш аккаунта до обновления) — для живой сверки откройте аккаунт в Antigravity",
    };
  }

  const remaining = hideLegacy ? rawModels.filter((m) => !isRetiredLegacyModel(m)) : rawModels;
  const split = splitAvailableModels(remaining);
  return { ...split, totalCount: remaining.length, note: null };
}

function formatQuotaGroupName(raw: string): string {
  const low = raw.trim().toLowerCase();
  if (low.includes("gemini")) return "Gemini";
  if (low.includes("claude")) return "Claude / GPT";
  return raw.trim() || "Квота";
}

function formatQuotaWindowLabel(raw: string): string {
  const low = raw.trim().toLowerCase();
  if (low === "5h" || low.includes("five hour") || low.includes("5-hour")) return "5 ч";
  if (low === "weekly" || low.includes("week")) return "Неделя";
  if (low === "daily" || low.includes("day")) return "День";
  if (low === "limit" || !low) return "Лимит";
  return raw.trim();
}

export function formatResetCountdown(resetTime: string | null | undefined, nowMs = Date.now()): string | null {
  if (!resetTime || !resetTime.trim()) return null;
  const targetMs = Date.parse(resetTime);
  if (!Number.isFinite(targetMs)) return null;
  const diffMs = targetMs - nowMs;
  if (diffMs <= 60_000) return "скоро сброс";
  const totalMins = Math.round(diffMs / 60_000);
  const days = Math.floor(totalMins / (60 * 24));
  const hours = Math.floor((totalMins % (60 * 24)) / 60);
  const mins = totalMins % 60;
  if (days > 0) {
    return hours > 0 ? `через ${days} дн ${hours} ч` : `через ${days} дн`;
  }
  if (hours > 0) {
    return mins > 0 ? `через ${hours} ч ${mins} мин` : `через ${hours} ч`;
  }
  return `через ${mins} мин`;
}

function formatUpdatedAgo(fetchedAtMs: number | undefined, nowMs = Date.now()): string | null {
  if (!fetchedAtMs || fetchedAtMs <= 0) return null;
  const diffMs = Math.max(0, nowMs - fetchedAtMs);
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 1) return "обновлено только что";
  if (mins < 60) return `обновлено ${mins} мин назад`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `обновлено ${hours} ч назад`;
  const days = Math.floor(hours / 24);
  return `обновлено ${days} дн назад`;
}

function formatCacheDate(fetchedAtMs: number | undefined): string {
  if (!fetchedAtMs || fetchedAtMs <= 0) return "ранее";
  try {
    return new Date(fetchedAtMs).toLocaleDateString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
    });
  } catch {
    return "ранее";
  }
}

function quotaToneColor(pct: number): string {
  if (pct >= 50) return "var(--success)";
  if (pct >= 20) return "var(--warn)";
  return "var(--danger)";
}

function sortQuotaGroups(groups: AntigravityQuotaGroup[]): AntigravityQuotaGroup[] {
  const rankGroup = (name: string) => {
    const low = name.toLowerCase();
    if (low.includes("gemini")) return 0;
    if (low.includes("claude")) return 1;
    return 2;
  };
  const rankWindow = (win: string) => {
    const low = win.toLowerCase();
    if (low === "5h" || low.includes("five")) return 0;
    if (low === "weekly" || low.includes("week")) return 1;
    return 2;
  };
  return [...groups].sort((a, b) => {
    const gd = rankGroup(a.group_name) - rankGroup(b.group_name);
    if (gd !== 0) return gd;
    return rankWindow(a.window_label) - rankWindow(b.window_label);
  });
}

function renderModelChip(m: AntigravityModelQuota) {
  return (
    <span
      key={m.model_id}
      className="pill"
      title={m.model_id}
      style={{
        background: "var(--surface-elevated)",
        border: "1px solid var(--border)",
        color: "inherit",
        fontWeight: 500,
      }}
    >
      {m.display_name || m.model_id}
    </span>
  );
}

export function isAccountActive(
  acc: AntigravityAccount,
  activeId: string | null | undefined,
  allAccounts?: AntigravityAccount[],
): boolean {
  const needle = activeId?.trim();
  if (!needle) return false;
  if (acc.id === needle) return true;
  if (allAccounts && allAccounts.some((a) => a.id === needle)) {
    return false;
  }
  const lowNeedle = needle.toLowerCase();
  if (acc.id.toLowerCase() === lowNeedle) return true;
  return acc.email.trim().toLowerCase() === lowNeedle;
}

export function formatAccountSwitchToast(res: AntigravitySwitchResult): string {
  const parts: string[] = [];
  if (res.classic) {
    parts.push(
      res.classic.restarted_client
        ? "Classic перезапущен"
        : "Classic обновлён на лету (окно не закрывалось)",
    );
  }
  if (res.ide) {
    parts.push(
      res.ide.restarted_client ? "IDE перезапущена" : "IDE обновлена",
    );
  }
  if (parts.length > 0) {
    return `Аккаунт переключён на ${res.email} (${parts.join("; ")}).`;
  }
  return `Аккаунт переключён на ${res.email}.`;
}

export function AccountsPage({ state, onRefreshState, onNotify }: AccountsPageProps) {
  const [accounts, setAccounts] = useState<AntigravityAccount[]>(state.antigravity_accounts);
  const [switchTarget, setSwitchTarget] = useState<SwitchTargetOption>("classic");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [expandedModels, setExpandedModels] = useState<Record<string, boolean>>({});
  const [planOverrides, setPlanOverrides] = useState<Record<string, AntigravityPlanKind>>(
    loadPlanOverrides,
  );
  const [hideLegacy, setHideLegacy] = useState<boolean>(loadHideLegacy);

  useEffect(() => {
    setAccounts(state.antigravity_accounts);
  }, [state.antigravity_accounts]);

  const reloadAccounts = async () => {
    const list = await listAntigravityAccounts();
    setAccounts(list);
    await onRefreshState();
  };

  const handlePlanOverrideChange = (accountId: string, nextPlan: AntigravityPlanKind) => {
    const updated = { ...planOverrides };
    if (nextPlan === "auto") {
      delete updated[accountId];
    } else {
      updated[accountId] = nextPlan;
    }
    setPlanOverrides(updated);
    savePlanOverrides(updated);
  };

  const handleHideLegacyToggle = (next: boolean) => {
    setHideLegacy(next);
    saveHideLegacy(next);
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
          onNotify("success", `Подписка, квоты и модели для ${next?.email ?? "аккаунта"} обновлены.`);
        } else {
          onNotify(
            "info",
            `Токен ${next?.email ?? "аккаунта"} сейчас неактивен — оставлены сохранённые подписка и квоты. Для живой сверки с сервером откройте аккаунт в Antigravity.`,
          );
        }
      } else {
        const freshCount = updated.filter(
          (a) => (a.quota?.fetched_at_ms ?? 0) > (prevTimestamps.get(a.id) ?? 0),
        ).length;
        if (freshCount === updated.length && updated.length > 0) {
          onNotify("success", "Подписки, квоты и доступные модели обновлены.");
        } else if (freshCount > 0) {
          onNotify(
            "info",
            `Обновлено аккаунтов: ${freshCount}; для ${updated.length - freshCount} неактивных оставлены кэшированные данные.`,
          );
        } else {
          onNotify(
            "info",
            "Активных токенов не найдено — оставлены сохранённые данные. Обновить их можно при активном аккаунте в Antigravity.",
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
      onNotify("success", formatAccountSwitchToast(res));
      await reloadAccounts();
    } catch (err) {
      onNotify("error", humanizeError(err).explanation);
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
            <h2 className="card-title field-label-inline">
              <span>Аккаунты Antigravity</span>
              <HelpTip
                label="Если Google блокирует вход по региону"
                text="Если при рабочем маршруте Google пишет «страна не поддерживается», проверьте привязанную страну аккаунта (policies.google.com/terms) и при необходимости подайте заявку на смену региона (policies.google.com/country-association-form) через браузер с активным маршрутом нужной страны (возраст в профиле 18+)."
              />
            </h2>
            <p className="card-subtitle">
              Смена Google-аккаунта на лету: в Antigravity Classic обновляются ключи{" "}
              <code>gemini:antigravity-unified</code> и <code>gemini:antigravity</code> и
              перезапускается только фоновый <code>language_server</code> (окно не закрывается), в
              Antigravity IDE база <code>state.vscdb</code> обновляется с безопасным перезапуском.{" "}
              {state.platform === "linux"
                ? "Токены шифруются локально (ChaCha20)."
                : "Токены шифруются через DPAPI."}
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
              className="btn"
              disabled={busyKey !== null}
              onClick={() => void handlePickFolderImport()}
            >
              {busyKey === "folder" ? "Выбор папки..." : "Сканировать папку…"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={busyKey !== null}
              onClick={() => void handleCapture()}
            >
              {busyKey === "capture" ? "Захват..." : "Захватить текущий"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={busyKey !== null || accounts.length === 0}
              onClick={() => void handleRefreshModels()}
            >
              {busyKey === "models:all" ? "Обновление..." : "Обновить квоты и модели"}
            </button>
          </div>

          <div className="field-label-inline">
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
            <HelpTip
              align="right"
              label="Как работает переключение аккаунтов"
              text="Classic переключает аккаунт на лету (перезапускается только фоновый language_server, окно остаётся открытым). IDE обновляет state.vscdb с безопасным перезапуском. «Сканировать ПК» ищет сохранённые аккаунты, «Захватить текущий» сохраняет активную сессию."
            />
          </div>
        </div>

        <label
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "8px",
            marginTop: "10px",
            fontSize: "0.84rem",
            cursor: "pointer",
          }}
        >
          <input
            type="checkbox"
            checked={hideLegacy}
            onChange={(e) => handleHideLegacyToggle(e.target.checked)}
          />
          <span>
            Показывать только актуальную линейку (Carbon, Neon, Hydrogen, Orchestrator — скрыть Argon,
            Flash, 2.5 и GPT-OSS)
          </span>
        </label>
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
            const isActive = isAccountActive(acc, state.active_antigravity_account_id, accounts);
            const info = acc.quota;
            const override = planOverrides[acc.id] ?? "auto";
            const plan = resolveAccountPlan(acc, override);
            const { primary, secondary, totalCount, note } = resolveDisplayedModels(
              acc,
              plan.planKind,
              plan.isManual,
              hideLegacy,
            );
            const isExpanded = Boolean(expandedModels[acc.id]);
            const visibleError =
              info?.error && !info.error.includes("401")
                ? humanizeMessage(info.error, "warn").explanation
                : null;
            const quotaGroups = sortQuotaGroups(info?.groups ?? []);
            const updatedLabel = formatUpdatedAgo(info?.fetched_at_ms);

            return (
              <section
                key={acc.id}
                className={`card account-card${isActive ? " profile-card active" : ""}`}
                data-active={isActive ? "true" : "false"}
                aria-current={isActive ? "true" : undefined}
                style={{ flexShrink: 0 }}
              >
                <div className="card-header" style={{ flexWrap: "wrap", gap: "10px" }}>
                  <div style={{ minWidth: 0, flex: "1 1 240px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <strong style={{ fontSize: "1rem" }}>{acc.email}</strong>
                      {acc.name && <span className="card-subtitle">({acc.name})</span>}
                      {isActive && (
                        <span className="pill pill-success pill-active-account">
                          <span className="active-account-dot" aria-hidden="true" />
                          Активный
                        </span>
                      )}
                      {plan.label && <span className="pill pill-accent">Подписка: {plan.label}</span>}
                      {info?.token_expired === true && (
                        <span className="pill pill-warn" role="status">
                          Квоты из кэша ({formatCacheDate(info.fetched_at_ms)}) — токен истёк
                        </span>
                      )}
                      <span className="pill">{sourceLabel(acc.source, state.platform === "linux")}</span>
                    </div>
                    {(acc.project_id || updatedLabel) && (
                      <div
                        className="card-subtitle"
                        style={{
                          marginTop: "4px",
                          display: "flex",
                          gap: "10px",
                          flexWrap: "wrap",
                          alignItems: "center",
                        }}
                      >
                        {acc.project_id && (
                          <span>
                            Project: <code>{acc.project_id}</code>
                          </span>
                        )}
                        {updatedLabel && <span>{updatedLabel}</span>}
                      </div>
                    )}
                  </div>

                  <div
                    className="toolbar-group"
                    style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}
                  >
                    <select
                      className="input"
                      aria-label={`Тариф для ${acc.email}`}
                      title="Можно уточнить тип подписки вручную, если сервер ещё не перепроверен"
                      value={override}
                      onChange={(e) =>
                        handlePlanOverrideChange(acc.id, e.target.value as AntigravityPlanKind)
                      }
                      style={{ width: "auto", minHeight: "30px", padding: "4px 8px", fontSize: "0.82rem" }}
                    >
                      <option value="auto">Тариф: Авто</option>
                      <option value="pro_basic">Обычная PRO (только Hydrogen)</option>
                      <option value="antigravity_pro">Antigravity PRO</option>
                      <option value="antigravity_ultra">Antigravity ULTRA</option>
                      <option value="free">Free (только Hydrogen)</option>
                    </select>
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
                      className="btn btn-sm"
                      disabled={busyKey !== null}
                      title="Проверить подписку, остаток квот и список доступных моделей для этого аккаунта"
                      onClick={() => void handleRefreshModels(acc.id)}
                    >
                      {busyKey === `models:${acc.id}` ? "Запрос..." : "Квоты"}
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

                {info?.token_expired === true && (
                  <div className="inline-alert warn" style={{ fontSize: 12, marginTop: 8 }}>
                    Откройте Antigravity для обновления активной сессии или настройте OAuth-клиент
                  </div>
                )}

                {visibleError && (
                  <p className="card-subtitle" style={{ color: "var(--warn)", marginTop: "8px" }}>
                    Примечание: {visibleError}
                  </p>
                )}

                {quotaGroups.length > 0 && (
                  <div style={{ marginTop: "10px" }}>
                    <div className="card-subtitle" style={{ fontSize: "0.8rem", marginBottom: "6px" }}>
                      Лимиты и квоты
                    </div>
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
                        gap: "8px",
                      }}
                    >
                      {quotaGroups.map((g) => {
                        const pct = Math.max(0, Math.min(100, Math.round(g.remaining_percent)));
                        const color = quotaToneColor(pct);
                        const resetText = formatResetCountdown(g.reset_time);
                        const titleText = g.reset_time
                          ? `${g.group_name} (${g.window_label}) · сброс: ${new Date(g.reset_time).toLocaleString()}`
                          : `${g.group_name} (${g.window_label})`;
                        return (
                          <div
                            key={`${g.group_name}:${g.window_label}`}
                            title={titleText}
                            style={{
                              padding: "8px 10px",
                              borderRadius: "var(--radius-sm)",
                              background: "var(--surface-elevated)",
                              border: "1px solid var(--border)",
                              display: "flex",
                              flexDirection: "column",
                              gap: "5px",
                            }}
                          >
                            <div
                              style={{
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "baseline",
                                gap: "8px",
                                fontSize: "0.82rem",
                              }}
                            >
                              <span style={{ fontWeight: 500 }}>
                                {formatQuotaGroupName(g.group_name)} · {formatQuotaWindowLabel(g.window_label)}
                              </span>
                              <strong style={{ color, fontVariantNumeric: "tabular-nums" }}>
                                {pct}%
                              </strong>
                            </div>
                            <div
                              role="progressbar"
                              aria-label={`${formatQuotaGroupName(g.group_name)} ${formatQuotaWindowLabel(g.window_label)}`}
                              aria-valuenow={pct}
                              aria-valuemin={0}
                              aria-valuemax={100}
                              style={{
                                height: "5px",
                                borderRadius: "var(--radius-pill)",
                                background: "var(--border)",
                                overflow: "hidden",
                              }}
                            >
                              <div
                                style={{
                                  width: `${pct}%`,
                                  height: "100%",
                                  borderRadius: "var(--radius-pill)",
                                  background: color,
                                }}
                              />
                            </div>
                            {resetText && (
                              <div
                                className="card-subtitle"
                                style={{ fontSize: "0.74rem", lineHeight: 1.2 }}
                              >
                                Сброс {resetText}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {primary.length > 0 ? (
                  <div style={{ marginTop: "10px" }}>
                    <div className="card-subtitle" style={{ fontSize: "0.8rem", marginBottom: "6px" }}>
                      Доступные модели ({totalCount})
                      {note ? ` · ${note}` : ""}
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                      {primary.map(renderModelChip)}
                    </div>

                    {secondary.length > 0 && (
                      <div style={{ marginTop: "8px" }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          aria-expanded={isExpanded}
                          onClick={() =>
                            setExpandedModels((prev) => ({
                              ...prev,
                              [acc.id]: !prev[acc.id],
                            }))
                          }
                        >
                          {isExpanded
                            ? `▲ Скрыть доп. модели (${secondary.length})`
                            : `▼ Ещё модели (${secondary.length})`}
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
                      Antigravity или выберите тариф вручную.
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
