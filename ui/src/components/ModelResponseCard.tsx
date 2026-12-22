import type { ModelResponseCheckResult, ModelServiceCheckItem } from "../types/backend";
import { formatLatency } from "../utils/uiHelpers";

interface ModelResponseCardProps {
  result: ModelResponseCheckResult | null;
  checking: boolean;
  onCheck: () => void;
  variant?: "simple" | "compact";
}

function findItem(
  result: ModelResponseCheckResult | null,
  matcher: (item: ModelServiceCheckItem) => boolean,
): ModelServiceCheckItem | null {
  if (!result) return null;
  return result.items.find(matcher) ?? null;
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
  const http = item.http_status ? `HTTP ${item.http_status}` : "Ошибка";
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
  variant = "simple",
}: ModelResponseCardProps) {
  const agItem = findItem(
    result,
    (it) => it.service === "antigravity" || it.service === "gemini",
  );
  const codexItem = findItem(result, (it) => it.service === "codex");

  const agStatus = resolveRowStatus(agItem, checking);
  const codexStatus = resolveRowStatus(codexItem, checking);

  const anyGeoBlocked = Boolean(result?.items.some((i) => i.geo_blocked));
  const overallText = checking
    ? "Проверяем ответ…"
    : !result
      ? "Проверка на лету"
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
        <span className="bento-card-label">
          {variant === "simple" ? "2. Проверка ответа модели" : "2. Проверка ответа модели"}
        </span>
        <span className={`bento-subtle-tag${variant === "compact" ? " ok-tag" : ""}`}>
          без разрыва
        </span>
      </div>

      <div className="model-check-list">
        <div className={`model-check-row tone-${agStatus.tone}`}>
          <div className="model-check-meta">
            <span className="model-check-name">Antigravity / Gemini</span>
            <span className="model-check-sub">
              {agStatus.detailText || "Реальный ответ Gemini / Claude"}
            </span>
          </div>
          <span className={`model-check-stat tone-${agStatus.tone}`}>
            <StatusGlyph status={agStatus.tone} />
            <span>{agStatus.badgeText}</span>
          </span>
        </div>

        <div className={`model-check-row tone-${codexStatus.tone}`}>
          <div className="model-check-meta">
            <span className="model-check-name">ChatGPT / Codex</span>
            <span className="model-check-sub">
              {codexStatus.detailText || "Ответ модели и локальные проекты"}
            </span>
          </div>
          <span className={`model-check-stat tone-${codexStatus.tone}`}>
            <StatusGlyph status={codexStatus.tone} />
            <span>{codexStatus.badgeText}</span>
          </span>
        </div>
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
