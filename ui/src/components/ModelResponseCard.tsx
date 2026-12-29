import type {
  AiService,
  AiServiceGroup,
  AppEntry,
  ModelResponseCheckResult,
  ModelServiceCheckItem,
} from "../types/backend";
import { serviceToGroup } from "../utils/serviceRoutes";
import { formatLatency } from "../utils/uiHelpers";
import { HelpTip } from "./HelpTip";

interface ModelResponseCardProps {
  result: ModelResponseCheckResult | null;
  checking: boolean;
  onCheck: () => void;
  apps?: AppEntry[];
  variant?: "simple" | "compact";
  embedded?: boolean;
  onOpenPerServiceForGroup?: (group: AiServiceGroup) => void;
}

const SERVICE_ORDER: AiService[] = ["antigravity", "gemini", "codex", "claude", "cursor"];

const SERVICE_META: Record<AiService, { title: string; fallbackSub: string }> = {
  antigravity: {
    title: "Antigravity / Gemini",
    fallbackSub: "Реальный ответ Gemini / Claude",
  },
  gemini: {
    title: "Gemini",
    fallbackSub: "Ответ Google Gemini API / CLI",
  },
  codex: {
    title: "ChatGPT / Codex",
    fallbackSub: "Ответ OpenAI и локальные проекты",
  },
  claude: {
    title: "Claude",
    fallbackSub: "Ответ Anthropic Claude",
  },
  cursor: {
    title: "Cursor",
    fallbackSub: "Ответ моделей Cursor IDE",
  },
};

function deriveInstalledServices(apps?: AppEntry[]): AiService[] {
  if (!apps || apps.length === 0) {
    return ["antigravity", "codex"];
  }
  const installedFamilies = new Set(
    apps.filter((app) => app.installed).map((app) => app.family),
  );
  const found = SERVICE_ORDER.filter((svc) => installedFamilies.has(svc));
  return found.length > 0 ? found : ["antigravity", "codex"];
}

function findItem(
  result: ModelResponseCheckResult | null,
  service: AiService,
): ModelServiceCheckItem | null {
  if (!result) return null;
  return result.items.find((item) => item.service === service) ?? null;
}

function StatusGlyph({ status }: { status: "idle" | "checking" | "ok" | "warn" | "error" }) {
  if (status === "ok") {
    return (
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" aria-hidden="true">
        <path d="M5 13l4 4L19 7" />
      </svg>
    );
  }
  if (status === "warn") {
    return (
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" aria-hidden="true">
        <path d="M12 9v4" />
        <path d="M12 17h.01" />
        <path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" />
      </svg>
    );
  }
  if (status === "error") {
    return (
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" aria-hidden="true">
        <path d="M18 6L6 18" />
        <path d="M6 6l12 12" />
      </svg>
    );
  }
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
      <circle cx="12" cy="12" r="8" />
    </svg>
  );
}

function resolveRowStatus(
  item: ModelServiceCheckItem | null,
  checking: boolean,
): { tone: "idle" | "checking" | "ok" | "warn" | "error"; badgeText: string; detailText: string } {
  if (checking) {
    return { tone: "checking", badgeText: "Проверка…", detailText: "Запрос без разрыва моста" };
  }
  if (!item) {
    return { tone: "idle", badgeText: "Не проверялось", detailText: "" };
  }
  if (item.ok) {
    const http = item.http_status ? `HTTP ${item.http_status} · ` : "";
    return {
      tone: "ok",
      badgeText: `${formatLatency(item.latency_ms)}`,
      detailText: `${http}${item.summary_ru || "Отвечает"}`,
    };
  }
  if (item.geo_blocked) {
    return {
      tone: "warn",
      badgeText: "Геоблок",
      detailText: item.summary_ru || "Регион ограничен — нажмите «Автоподбор»",
    };
  }
  const fallbackBadge = item.summary_ru?.toLowerCase().includes("таймаут")
    ? "Таймаут"
    : "Ошибка";
  const http = item.http_status ? `HTTP ${item.http_status}` : fallbackBadge;
  return {
    tone: "error",
    badgeText: http,
    detailText: item.summary_ru || "Модель не ответила",
  };
}

export function ModelResponseCard({
  result,
  checking,
  onCheck,
  apps,
  variant = "simple",
  embedded = false,
  onOpenPerServiceForGroup,
}: ModelResponseCardProps) {
  const installedServices = deriveInstalledServices(apps);
  const displayedServices: AiService[] = [...installedServices];
  if (result?.items) {
    for (const item of result.items) {
      if (!displayedServices.includes(item.service)) {
        displayedServices.push(item.service);
      }
    }
  }

  const anyGeoBlocked = Boolean(result?.items.some((i) => i.geo_blocked));
  const overallText = checking
    ? "Проверяем ответ…"
    : !result
      ? "Проверка установленных ИИ"
      : anyGeoBlocked
        ? "Есть ограничение по региону"
        : result.ok
          ? "Регион не ограничен"
          : "Есть недоступные сервисы";

  const overallTone = checking
    ? "muted"
    : !result
      ? "muted"
      : anyGeoBlocked
        ? "warn"
        : result.ok
          ? "ok"
          : "error";

  return (
    <section
      className={`card model-check-card${variant === "compact" ? " compact" : ""}`}
      aria-label="Проверка ответа модели"
    >
      <div className="bento-card-head">
        <span className="bento-card-label field-label-inline">
          <span>{embedded ? "Проверка ответа модели" : "2. Проверка ответа модели"}</span>
          <HelpTip
            label="Как работает проверка ответа модели"
            text="Отправляет лёгкий проверочный запрос к серверам установленных ИИ без разрыва активного соединения и показывает реальную задержку или региональное ограничение."
          />
        </span>
        <span className={`bento-subtle-tag${variant === "compact" ? " ok-tag" : ""}`}>
          без разрыва
        </span>
      </div>

      <div className={`model-check-list${displayedServices.length >= 3 ? " dense" : ""}`}>
        {displayedServices.map((svc) => {
          const item = findItem(result, svc);
          const status = resolveRowStatus(item, checking);
          const meta = SERVICE_META[svc];
          const showSplitShortcut =
            Boolean(onOpenPerServiceForGroup) &&
            !checking &&
            item !== null &&
            (!item.ok || item.geo_blocked);
          return (
            <div
              key={svc}
              className={`model-check-row tone-${status.tone}`}
              title={item?.technical_detail || undefined}
            >
              <div className="model-check-meta">
                <span className="model-check-name">{item?.label || meta.title}</span>
                <span className="model-check-sub">
                  {status.detailText || meta.fallbackSub}
                </span>
              </div>
              <div className="model-check-right">
                {showSplitShortcut && (
                  <button
                    type="button"
                    className="btn btn-sm btn-gold-soft"
                    onClick={() => onOpenPerServiceForGroup?.(serviceToGroup(svc))}
                  >
                    Отдельный маршрут
                  </button>
                )}
                <span className={`model-check-stat tone-${status.tone}`}>
                  <StatusGlyph status={status.tone} />
                  <span>{status.badgeText}</span>
                </span>
              </div>
            </div>
          );
        })}
      </div>

      <div className="model-check-footer">
        <span className={`model-overall tone-${overallTone}`}>
          {overallTone === "ok" && <StatusGlyph status="ok" />}
          {overallTone === "warn" && <StatusGlyph status="warn" />}
          {overallTone === "error" && <StatusGlyph status="error" />}
          <span>{overallText}</span>
        </span>
        <button
          type="button"
          className="btn btn-primary btn-sm"
          disabled={checking}
          onClick={onCheck}
        >
          {checking ? "Проверка…" : "Проверить ответ"}
        </button>
      </div>
    </section>
  );
}
