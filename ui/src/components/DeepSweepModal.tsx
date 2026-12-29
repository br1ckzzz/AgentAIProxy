import { useCallback, useEffect, useRef, useState } from "react";
import {
  applyDeepSweepResult,
  onDeepSweepProgress,
  runDeepStrategySweep,
} from "../api/tauri";
import type {
  AiServiceGroup,
  DeepSweepProgress,
  DeepSweepResult,
  DeepSweepStepResult,
  DeepSweepStepStatus,
  DnsServerConfig,
  ProxyProfileView,
} from "../types/backend";
import { humanizeError } from "../utils/humanizeError";
import {
  formatRouteIdLabel,
  formatServiceGroupShort,
  SERVICE_GROUPS,
} from "../utils/serviceRoutes";
import { HelpTip } from "./HelpTip";

interface DeepSweepModalProps {
  open: boolean;
  includePublicPoolDefault?: boolean;
  profiles?: ProxyProfileView[];
  dnsServers?: DnsServerConfig[];
  onClose: () => void;
  onApplied: () => Promise<void>;
  onOpenNodes: () => void;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

const DEFAULT_SWEEP_STEPS: DeepSweepStepResult[] = [
  {
    id: "private_profiles",
    title: "Личные узлы",
    status: "pending",
    detail: "Проверка ваших профилей VLESS / AWG / прокси",
    unblocked_groups: [],
  },
  {
    id: "warp_masque",
    title: "Встроенный WARP MASQUE",
    status: "pending",
    detail: "HTTP/3 Post-Quantum туннель без регистрации",
    unblocked_groups: [],
  },
  {
    id: "smart_dns_dpi",
    title: "Smart DNS × DPI",
    status: "pending",
    detail: "Перебор встроенных Smart DNS и стратегий DPI-обхода",
    unblocked_groups: [],
  },
  {
    id: "hybrid_compose",
    title: "Автосборка гибрида",
    status: "pending",
    detail: "Комбинация лучших маршрутов для разных ИИ-сервисов",
    unblocked_groups: [],
  },
  {
    id: "public_pool",
    title: "Публичный пул",
    status: "pending",
    detail: "Резервный поиск открытых туннелей, если нужно",
    unblocked_groups: [],
  },
];

function stepStatusLabel(status: DeepSweepStepStatus): { label: string; pillClass: string } {
  switch (status) {
    case "running":
      return { label: "Проверка…", pillClass: "pill pill-accent" };
    case "succeeded":
      return { label: "Работает", pillClass: "pill pill-success" };
    case "partial":
      return { label: "Частично", pillClass: "pill pill-warn" };
    case "skipped":
      return { label: "Пропущено", pillClass: "pill" };
    case "failed":
      return { label: "Не сработал", pillClass: "pill pill-danger" };
    default:
      return { label: "Ожидание", pillClass: "pill" };
  }
}

function StepGlyph({ status }: { status: DeepSweepStepStatus }) {
  if (status === "succeeded") {
    return (
      <span className="sweep-step-dot tone-ok" aria-hidden="true">
        ✓
      </span>
    );
  }
  if (status === "partial") {
    return (
      <span className="sweep-step-dot tone-warn" aria-hidden="true">
        !
      </span>
    );
  }
  if (status === "failed") {
    return (
      <span className="sweep-step-dot tone-danger" aria-hidden="true">
        ✕
      </span>
    );
  }
  if (status === "running") {
    return (
      <span className="sweep-step-dot tone-running" aria-hidden="true">
        …
      </span>
    );
  }
  return (
    <span className="sweep-step-dot tone-idle" aria-hidden="true">
      •
    </span>
  );
}

export function DeepSweepModal({
  open,
  includePublicPoolDefault = true,
  profiles = [],
  dnsServers = [],
  onClose,
  onApplied,
  onOpenNodes,
  onNotify,
}: DeepSweepModalProps) {
  const [includePublicPool, setIncludePublicPool] = useState(includePublicPoolDefault);
  const [running, setRunning] = useState(false);
  const [applying, setApplying] = useState(false);
  const [progress, setProgress] = useState<DeepSweepProgress | null>(null);
  const [result, setResult] = useState<DeepSweepResult | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);
  const runIdRef = useRef(0);

  const startSweep = useCallback(
    async (usePublicPool: boolean) => {
      const currentRun = ++runIdRef.current;
      setRunning(true);
      setResult(null);
      setErrorText(null);
      setProgress({
        stage_index: 1,
        total_stages: 5,
        elapsed_ms: 0,
        summary: "Запускаем 5-этапную проверку всех способов обхода…",
        steps: DEFAULT_SWEEP_STEPS.map((s, idx) =>
          idx === 0 ? { ...s, status: "running" } : { ...s },
        ),
      });

      try {
        const res = await runDeepStrategySweep(usePublicPool);
        if (runIdRef.current !== currentRun) return;
        setResult(res);
        setProgress({
          stage_index: Math.max(res.steps.length, 5),
          total_stages: Math.max(res.steps.length, 5),
          elapsed_ms: res.elapsed_ms,
          summary: res.recommendation.summary,
          steps: res.steps,
        });
      } catch (err) {
        if (runIdRef.current !== currentRun) return;
        setErrorText(humanizeError(err).explanation);
      } finally {
        if (runIdRef.current === currentRun) {
          setRunning(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    if (!open) {
      runIdRef.current += 1;
      return;
    }
    setIncludePublicPool(includePublicPoolDefault);

    let disposed = false;
    let unlisten: (() => void) | null = null;
    void onDeepSweepProgress((prog) => {
      if (!disposed) {
        setProgress(prog);
      }
    })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {
        // Non-Tauri or unavailable listener fallback
      });

    void startSweep(includePublicPoolDefault);

    return () => {
      disposed = true;
      runIdRef.current += 1;
      if (unlisten) unlisten();
    };
  }, [open, includePublicPoolDefault, startSweep]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !applying) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, applying, onClose]);

  if (!open) return null;

  const steps = result?.steps ?? progress?.steps ?? DEFAULT_SWEEP_STEPS;
  const totalStages = progress?.total_stages ?? Math.max(steps.length, 5);
  const completedStages = result
    ? totalStages
    : Math.min(totalStages, Math.max(0, progress?.stage_index ?? 0));
  const percent = result
    ? 100
    : Math.min(96, Math.max(8, Math.round((completedStages / Math.max(totalStages, 1)) * 100)));

  const rec = result?.recommendation ?? null;
  const canApply = Boolean(rec && rec.mode !== "none");
  const isNoSolution = Boolean(rec && rec.mode === "none");

  const handleApply = async () => {
    if (!rec || rec.mode === "none") return;
    setApplying(true);
    try {
      await applyDeepSweepResult(rec);
      await onApplied();
      onNotify("success", `Связка применена: ${rec.summary}`);
      onClose();
    } catch (err) {
      onNotify("error", `Не удалось применить результат подбора: ${humanizeError(err).explanation}`);
    } finally {
      setApplying(false);
    }
  };

  const hybridEntries: Array<{ group: AiServiceGroup; label: string; routeText: string }> = rec
    ? SERVICE_GROUPS.filter((g) => Boolean(rec.service_profile_overrides[g.id])).map((g) => {
        const pid = rec.service_profile_overrides[g.id] as string;
        const dnsId = rec.service_dns_overrides[g.id] ?? rec.main_dns_server_id;
        return {
          group: g.id,
          label: g.shortLabel,
          routeText: formatRouteIdLabel(pid, dnsId, profiles, dnsServers),
        };
      })
    : [];

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="deep-sweep-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !applying) onClose();
      }}
    >
      <div className="modal deep-sweep-modal">
        <div className="modal-header">
          <div>
            <h2 id="deep-sweep-title" className="modal-title field-label-inline">
              <span>Глубокий подбор обхода</span>
              <HelpTip
                label="Чем глубокий подбор отличается от обычного автоподбора"
                text="Обычный автоподбор останавливается на первом рабочем варианте для одного сервиса. Глубокий подбор проверяет все 5 этапов (личные узлы → WARP MASQUE → Smart DNS × DPI → автосборка гибрида → публичный пул) и собирает готовую связку сразу для всех ИИ-сервисов."
              />
            </h2>
            <p className="card-subtitle" style={{ marginTop: 2 }}>
              Полная проверка всех встроенных обходов и автоматическая сборка гибридной связки
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            aria-label="Закрыть глубокий подбор"
            disabled={applying}
            onClick={onClose}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path d="M18 6L6 18" />
              <path d="M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* 5-stage progress bar */}
        <div className="progress-strip" role="status" aria-live="polite">
          <div className="toolbar" style={{ fontSize: 12 }}>
            <span>
              <strong>
                {running
                  ? `Этап ${Math.min(completedStages || 1, totalStages)} из ${totalStages}`
                  : result
                    ? `Завершено за ${(result.elapsed_ms / 1000).toFixed(1)} с`
                    : "Готово"}
              </strong>
              {progress?.summary ? ` · ${progress.summary}` : ""}
            </span>
            <span className="mono" style={{ color: "var(--muted)" }}>
              {percent}%
            </span>
          </div>
          <div className="progress-bar-track">
            <div
              className={`progress-bar-fill deep-sweep-bar-fill${running && completedStages <= 1 ? " indeterminate" : ""}`}
              style={running && completedStages <= 1 ? undefined : { width: `${percent}%` }}
            />
          </div>
        </div>

        {/* Step-by-step checklist */}
        <div className="sweep-steps-list" aria-label="Этапы глубокого подбора">
          {steps.map((step, idx) => {
            const st = stepStatusLabel(step.status);
            return (
              <div key={step.id || idx} className={`sweep-step-row status-${step.status}`}>
                <StepGlyph status={step.status} />
                <div className="sweep-step-body">
                  <div className="sweep-step-head">
                    <span className="sweep-step-title">
                      {idx + 1}. {step.title}
                    </span>
                    <span className={st.pillClass}>{st.label}</span>
                  </div>
                  {step.detail && <div className="sweep-step-detail">{step.detail}</div>}
                  {step.unblocked_groups.length > 0 && (
                    <div className="sweep-step-groups">
                      {step.unblocked_groups.map((grp) => (
                        <span key={grp} className="pill pill-success sweep-group-pill">
                          {formatServiceGroupShort(grp)}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {errorText && <div className="inline-alert danger">{errorText}</div>}

        {/* Final recommendation banner */}
        {rec && (
          <div
            className={`sweep-recommendation ${
              rec.mode === "none" ? "tone-danger" : "tone-success"
            }`}
            role="region"
            aria-label="Итоговая рекомендация"
          >
            <div className="sweep-rec-head">
              <strong>
                {rec.mode === "hybrid"
                  ? "Найдена гибридная связка по сервисам"
                  : rec.mode === "single"
                    ? "Найден единый рабочий маршрут"
                    : "Автоматические способы заблокированы провайдером"}
              </strong>
              <span
                className={`pill ${
                  rec.mode === "none" ? "pill-danger" : "pill-success"
                }`}
              >
                {rec.mode === "hybrid"
                  ? "Гибрид"
                  : rec.mode === "single"
                    ? "Единый"
                    : "Нужен свой узел"}
              </span>
            </div>
            <p className="sweep-rec-summary">{rec.summary}</p>

            {hybridEntries.length > 0 && (
              <div className="sweep-rec-assignments">
                {hybridEntries.map((item) => (
                  <span key={item.group} className="pill pill-accent">
                    {item.label}: {item.routeText}
                  </span>
                ))}
              </div>
            )}

            {rec.missing_groups.length > 0 && (
              <div className="sweep-rec-missing">
                Не удалось покрыть:{" "}
                {rec.missing_groups.map((g) => formatServiceGroupShort(g)).join(", ")}.
              </div>
            )}

            {isNoSolution && (
              <div className="sweep-rec-fallback">
                Откройте вкладку <strong>«Узлы»</strong> и добавьте личный VLESS / VMess / Trojan /
                Shadowsocks / AmneziaWG / HTTP / SOCKS5 или локальный порт вашего VPN-клиента.
              </div>
            )}
          </div>
        )}

        <div className="modal-footer" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <label className="checkbox-row" style={{ fontSize: 12 }}>
            <input
              type="checkbox"
              checked={includePublicPool}
              disabled={running || applying}
              onChange={(e) => setIncludePublicPool(e.target.checked)}
            />
            <span>Проверять публичный пул (этап 5)</span>
          </label>

          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-sm"
              disabled={running || applying}
              onClick={() => void startSweep(includePublicPool)}
            >
              {running ? "Проверка…" : "Ещё раз"}
            </button>

            {isNoSolution && (
              <button
                type="button"
                className="btn btn-gold btn-sm"
                disabled={applying}
                onClick={() => {
                  onClose();
                  onOpenNodes();
                }}
              >
                Открыть «Узлы»
              </button>
            )}

            {canApply && (
              <button
                type="button"
                className="btn btn-gold btn-sm"
                disabled={running || applying}
                onClick={() => void handleApply()}
              >
                {applying ? "Применение…" : "Применить эту связку"}
              </button>
            )}

            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={applying}
              onClick={onClose}
            >
              Закрыть
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
