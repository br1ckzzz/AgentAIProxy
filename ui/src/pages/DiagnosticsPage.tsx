import { useMemo, useState } from "react";
import {
  checkNrptEffective,
  runClientAudit,
  runServiceDiagnostics,
  runSystemConflictScan,
} from "../api/tauri";
import { SplitPane } from "../components/SplitPane";
import { HelpTip } from "../components/HelpTip";
import type {
  AiService,
  ClientAuditItem,
  NrptHealthStatus,
  ServiceProbeResult,
  SystemConflictReport,
} from "../types/backend";
import {
  formatCountryBadge,
  formatLatency,
  formatProbeFailureKind,
  formatServiceLabel,
  redactPreviewText,
} from "../utils/uiHelpers";

const AI_SERVICES: AiService[] = ["antigravity", "gemini", "codex", "claude", "cursor"];

interface DiagnosticsPageProps {
  selectedService: AiService;
  platform?: string;
  onSelectService: (service: AiService) => void;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

export function DiagnosticsPage({
  selectedService,
  platform,
  onSelectService,
  onNotify,
}: DiagnosticsPageProps) {
  const isLinux = platform === "linux";
  const [busy, setBusy] = useState<string | null>(null);
  const [serviceProbe, setServiceProbe] = useState<ServiceProbeResult | null>(null);
  const [clientAudits, setClientAudits] = useState<ClientAuditItem[] | null>(null);
  const [conflicts, setConflicts] = useState<SystemConflictReport | null>(null);
  const [nrptStatus, setNrptStatus] = useState<NrptHealthStatus | null>(null);

  const formattedReport = useMemo(() => {
    const lines: string[] = [];
    lines.push(`=== AgentAIProxy Диагностика (${formatServiceLabel(selectedService)}) ===`);
    lines.push(`Время: ${new Date().toLocaleString("ru-RU")}`);
    lines.push("");

    if (serviceProbe) {
      lines.push("[1] Проверка маршрута ИИ-сервиса:");
      lines.push(
        `  Статус: ${serviceProbe.ok ? "OK" : "FAIL"} | Задержка: ${formatLatency(serviceProbe.latency_ms)} | Выход: ${formatCountryBadge(serviceProbe.exit_country)} (${serviceProbe.exit_ip ?? "—"})`,
      );
      if (serviceProbe.failure) {
        lines.push(`  Причина: ${serviceProbe.failure}`);
      }
      for (const d of serviceProbe.details) {
        const optTag = d.required === false ? "[опц.] " : "";
        const kindLabel = !d.ok ? formatProbeFailureKind(d.failure_kind) : null;
        const kindTag = kindLabel ? `[${kindLabel}] ` : "";
        lines.push(
          `  - ${d.ok ? "[OK]" : "[ERR]"} ${optTag}${kindTag}${d.host} -> ${d.detail} (${formatLatency(d.latency_ms)})`,
        );
      }
      lines.push("");
    }

    if (clientAudits) {
      lines.push(`[2] Аудит клиентов и ярлыков (${clientAudits.length}):`);
      for (const item of clientAudits) {
        const status = item.report.ok ? "OK" : "DRIFT";
        lines.push(`  - [${status}] ${item.display_name} (${item.app_id})`);
        for (const drift of item.report.drifted_items) {
          lines.push(`      * ${drift}`);
        }
      }
      lines.push("");
    }

    if (conflicts) {
      lines.push("[3] Браузеры, порт 53 и VPN-конфликты:");
      lines.push(`  Итог: ${conflicts.summary}`);
      lines.push(`  Порт 53 занят: ${conflicts.port_53_in_use_by ?? "свободен"}`);
      lines.push(
        `  Активные VPN-адаптеры: ${conflicts.active_vpn_adapters.length > 0 ? conflicts.active_vpn_adapters.join(", ") : "не обнаружены"}`,
      );
      lines.push(`  Fake-IP DNS обнаружен: ${conflicts.has_fake_ip_dns ? "да" : "нет"}`);
      lines.push(`  Петля прокси: ${conflicts.proxy_loop_detected ? "ДА" : "нет"}`);
      if (conflicts.fake_ip_adapters && conflicts.fake_ip_adapters.length > 0) {
        lines.push(`  Fake-IP адаптеры: ${conflicts.fake_ip_adapters.join(", ")}`);
      }
      if (conflicts.dead_loopback_proxies && conflicts.dead_loopback_proxies.length > 0) {
        lines.push(`  Мёртвые loopback-прокси: ${conflicts.dead_loopback_proxies.join(", ")}`);
      }
      if (conflicts.scan_warnings && conflicts.scan_warnings.length > 0) {
        for (const warn of conflicts.scan_warnings) {
          lines.push(`  - Предупреждение сканирования: ${warn}`);
        }
      }
      for (const note of conflicts.browser_doh_notes) {
        lines.push(`  - Браузер DoH: ${note}`);
      }
      lines.push("");
    }

    if (nrptStatus) {
      lines.push(
        isLinux
          ? "[4] Проверка системного Split-DNS (systemd-resolved):"
          : "[4] Проверка системного DNS (NRPT):",
      );
      lines.push(
        isLinux
          ? `  Правила Split-DNS: ${nrptStatus.rules_present ? "есть" : "не найдены"}`
          : `  Правила в реестре: ${nrptStatus.rules_present ? "есть" : "не найдены"}`,
      );
      lines.push(`  Фактически применены (198.18.0.0/15): ${nrptStatus.effective ? "да" : "нет"}`);
      lines.push(
        `  Тест (${nrptStatus.test_domain}): ${nrptStatus.resolved_ips.length > 0 ? nrptStatus.resolved_ips.join(", ") : "—"}`,
      );
      lines.push(`  Итог: ${nrptStatus.summary_ru}`);
      if (nrptStatus.technical_detail) {
        lines.push(`  Детали: ${nrptStatus.technical_detail}`);
      }
      lines.push("");
    }

    if (!serviceProbe && !clientAudits && !conflicts && !nrptStatus) {
      lines.push(
        isLinux
          ? "Нажмите «Проверить маршрут», «Проверить клиенты», «Браузеры, порт 53 и VPN» или «Проверить Split-DNS» для запуска диагностики."
          : "Нажмите «Проверить маршрут», «Проверить клиенты», «Браузеры, порт 53 и VPN» или «Проверить DNS (NRPT)» для запуска диагностики.",
      );
    }

    return redactPreviewText(lines.join("\n"));
  }, [isLinux, selectedService, serviceProbe, clientAudits, conflicts, nrptStatus]);

  const handleRunService = async () => {
    setBusy("service");
    try {
      const res = await runServiceDiagnostics(selectedService);
      setServiceProbe(res);
      onNotify(
        res.ok ? "success" : "warn",
        res.ok
          ? `Маршрут ${formatServiceLabel(selectedService)} доступен (${formatLatency(res.latency_ms)}).`
          : res.failure || "Обнаружены проблемы на маршруте.",
      );
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleRunAudit = async () => {
    setBusy("audit");
    try {
      const res = await runClientAudit();
      setClientAudits(res);
      const okCount = res.filter((r) => r.report.ok).length;
      onNotify("info", `Аудит клиентов завершён: ${okCount} из ${res.length} в порядке.`);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleRunConflicts = async () => {
    setBusy("conflicts");
    try {
      const res = await runSystemConflictScan();
      setConflicts(res);
      onNotify("info", res.summary);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleCheckNrpt = async () => {
    setBusy("nrpt");
    try {
      const res = await checkNrptEffective();
      setNrptStatus(res);
      onNotify(res.effective ? "success" : "warn", res.summary_ru);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(formattedReport);
      onNotify("success", "Отчёт диагностики скопирован в буфер обмена (без секретов).");
    } catch (err) {
      onNotify("error", `Не удалось скопировать отчёт: ${String(err)}`);
    }
  };

  return (
    <div className="page-fixed">
      <div className="card-header">
        <div>
          <h2 className="card-title field-label-inline">
            <span>Диагностика маршрута и системы</span>
            <HelpTip
              label="Как пользоваться проверками диагностики"
              text="«Проверить маршрут» тестирует доступность ИИ-сервиса и реальную страну выхода. «Проверить клиенты» ищет сбитые после обновлений настройки программ. «Браузеры, порт 53 и VPN» выявляет конфликты со сторонними VPN, Fake-IP и встроенным DoH."
            />
          </h2>
          <p className="card-subtitle">
            Проверка конечных точек ИИ-сервисов, страны выхода, целостности ярлыков/конфигов и
            сетевых конфликтов (порт 53, DoH в браузерах, VPN).
          </p>
        </div>

        <button type="button" className="btn btn-sm" onClick={() => void handleCopy()}>
          Копировать отчёт
        </button>
      </div>

      <div className="toolbar">
        <div className="toolbar-group">
          <select
            aria-label="Сервис для диагностики"
            className="select select-inline"
            value={selectedService}
            onChange={(e) => onSelectService(e.target.value as AiService)}
          >
            {AI_SERVICES.map((svc) => (
              <option key={svc} value={svc}>
                {formatServiceLabel(svc)}
              </option>
            ))}
          </select>

          <button
            type="button"
            className="btn btn-primary"
            disabled={busy !== null}
            onClick={() => void handleRunService()}
          >
            {busy === "service" ? "Проверка…" : "Проверить маршрут"}
          </button>

          <button
            type="button"
            className="btn"
            disabled={busy !== null}
            onClick={() => void handleRunAudit()}
          >
            {busy === "audit" ? "Аудит…" : "Проверить клиенты"}
          </button>

          <button
            type="button"
            className="btn"
            disabled={busy !== null}
            onClick={() => void handleRunConflicts()}
          >
            {busy === "conflicts" ? "Сканирование…" : "Браузеры, порт 53 и VPN"}
          </button>

          <button
            type="button"
            className="btn"
            disabled={busy !== null}
            onClick={() => void handleCheckNrpt()}
          >
            {busy === "nrpt"
              ? "Проверка…"
              : isLinux
                ? "Проверить Split-DNS"
                : "Проверить DNS (NRPT)"}
          </button>
        </div>
      </div>

      <SplitPane
        direction="vertical"
        initialPercent={44}
        minPercent={24}
        maxPercent={72}
        stackOnNarrow={false}
        ariaLabel="Разделитель карточек сводки и текстового отчёта диагностики"
        first={
          <div className="detail-scroll" style={{ paddingBottom: 4 }}>
            <div className="grid-2">
              <div className="card">
                <div className="toolbar">
                  <strong>Маршрут ({formatServiceLabel(selectedService)})</strong>
                  {serviceProbe ? (
                    <span className={`pill ${serviceProbe.ok ? "pill-success" : "pill-danger"}`}>
                      {serviceProbe.ok ? "Доступен" : "Ошибка"}
                    </span>
                  ) : (
                    <span className="pill">Не запускалось</span>
                  )}
                </div>
                {serviceProbe && (
                  <div className="toolbar-group">
                    <span className="pill">{formatLatency(serviceProbe.latency_ms)}</span>
                    <span className="pill">
                      Выход: {formatCountryBadge(serviceProbe.exit_country)}
                    </span>
                    {serviceProbe.exit_ip && (
                      <span className="pill mono">{serviceProbe.exit_ip}</span>
                    )}
                  </div>
                )}
                {serviceProbe?.failure && (
                  <div className="inline-alert danger">{serviceProbe.failure}</div>
                )}
                {serviceProbe && serviceProbe.details.length > 0 && (
                  <ul style={{ margin: "6px 0 0 18px", padding: 0, fontSize: 12 }}>
                    {serviceProbe.details.map((d) => {
                      const kindLabel = !d.ok ? formatProbeFailureKind(d.failure_kind) : null;
                      return (
                        <li key={d.host} className="mono">
                          {d.ok ? "✓" : "✕"} {d.host}
                          {d.required === false ? " (опц.)" : ""}: {d.detail}
                          {kindLabel ? ` [${kindLabel}]` : ""} ({formatLatency(d.latency_ms)})
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>

              <div className="card">
                <div className="toolbar">
                  <strong>Системные конфликты</strong>
                  {conflicts ? (
                    <span
                      className={`pill ${
                        conflicts.proxy_loop_detected ||
                        conflicts.port_53_in_use_by ||
                        (conflicts.dead_loopback_proxies?.length ?? 0) > 0 ||
                        (conflicts.scan_warnings?.length ?? 0) > 0
                          ? "pill-warn"
                          : "pill-success"
                      }`}
                    >
                      {conflicts.proxy_loop_detected ? "Петля прокси" : "Проверено"}
                    </span>
                  ) : (
                    <span className="pill">Не запускалось</span>
                  )}
                </div>
                {conflicts && (
                  <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                    <div>Порт 53: {conflicts.port_53_in_use_by ?? "свободен"}</div>
                    <div>
                      VPN-адаптеры:{" "}
                      {conflicts.active_vpn_adapters.length > 0
                        ? conflicts.active_vpn_adapters.join(", ")
                        : "нет"}
                    </div>
                    {conflicts.fake_ip_adapters && conflicts.fake_ip_adapters.length > 0 && (
                      <div>Fake-IP адаптеры: {conflicts.fake_ip_adapters.join(", ")}</div>
                    )}
                    {conflicts.dead_loopback_proxies &&
                      conflicts.dead_loopback_proxies.length > 0 && (
                        <div style={{ color: "var(--warn)" }}>
                          Мёртвые loopback-прокси: {conflicts.dead_loopback_proxies.join(", ")}
                        </div>
                      )}
                    {conflicts.scan_warnings && conflicts.scan_warnings.length > 0 && (
                      <div style={{ color: "var(--warn)" }}>
                        Предупреждения: {conflicts.scan_warnings.join("; ")}
                      </div>
                    )}
                    <div>Заметки DoH браузеров: {conflicts.browser_doh_notes.length}</div>
                  </div>
                )}
              </div>

              <div className="card">
                <div className="toolbar">
                  <strong>
                    {isLinux
                      ? "Проверка системного Split-DNS (systemd-resolved)"
                      : "Проверка системного DNS (NRPT)"}
                  </strong>
                  {nrptStatus ? (
                    <span
                      className={`pill ${
                        nrptStatus.effective
                          ? "pill-success"
                          : nrptStatus.rules_present
                            ? "pill-warn"
                            : "pill-danger"
                      }`}
                    >
                      {nrptStatus.effective
                        ? "Применяется"
                        : nrptStatus.rules_present
                          ? "Не применяется"
                          : "Нет правил"}
                    </span>
                  ) : (
                    <span className="pill">Не запускалось</span>
                  )}
                </div>
                {nrptStatus ? (
                  <div style={{ fontSize: 12.5, color: "var(--text-secondary)", display: "flex", flexDirection: "column", gap: 4 }}>
                    <div>
                      {isLinux ? "Правила Split-DNS:" : "Правила в реестре:"}{" "}
                      <strong>{nrptStatus.rules_present ? "есть" : "не найдены"}</strong>
                    </div>
                    <div>
                      Подсеть 198.18.0.0/15:{" "}
                      <strong>{nrptStatus.effective ? "активна" : "не применяется"}</strong>
                    </div>
                    <div>
                      IP для <span className="mono">{nrptStatus.test_domain}</span>:{" "}
                      <span className="mono">
                        {nrptStatus.resolved_ips.length > 0
                          ? nrptStatus.resolved_ips.join(", ")
                          : "нет ответа"}
                      </span>
                    </div>
                    <div className={`inline-alert ${nrptStatus.effective ? "success" : "warn"}`}>
                      {nrptStatus.summary_ru}
                    </div>
                    {nrptStatus.technical_detail && (
                      <details className="tech-details">
                        <summary>Технические детали</summary>
                        <pre className="diag-pre mono" style={{ fontSize: 11.5, marginTop: 6 }}>
                          {nrptStatus.technical_detail}
                        </pre>
                      </details>
                    )}
                  </div>
                ) : (
                  <div className="card-subtitle">
                    {isLinux
                      ? "Нажмите «Проверить Split-DNS», чтобы убедиться, что правила systemd-resolved работают и направляют ИИ-домены в 198.18.0.0/15."
                      : "Нажмите «Проверить DNS (NRPT)», чтобы убедиться, что правила в реестре реально работают и направляют ИИ-домены в 198.18.0.0/15."}
                  </div>
                )}
              </div>
            </div>
          </div>
        }
        second={
          <div className="diag-output" aria-label="Текстовый отчёт диагностики">
            <pre className="diag-pre">{formattedReport}</pre>
          </div>
        }
      />
    </div>
  );
}
