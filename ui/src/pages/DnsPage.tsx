import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  applyManualAdapterDns,
  deleteCustomDns,
  fullResetDnsNrpt,
  importMobileconfig,
  restoreSystemDns,
  saveCustomDns,
  selectActiveDns,
  toggleSystemNrpt,
} from "../api/tauri";
import { HelpTip } from "../components/HelpTip";
import type {
  DnsBenchRow,
  DnsProtocol,
  DnsServerConfig,
  DnsVerdict,
} from "../types/backend";
import { humanizeError } from "../utils/humanizeError";
import {
  formatDnsScope,
  formatDnsVerdict,
  formatLatency,
  parseLinesOrCsv,
  sortDnsRowsByLatency,
  validateCustomDnsInput,
  validateManualAdapterDnsIps,
} from "../utils/uiHelpers";

interface DnsPageProps {
  servers: DnsServerConfig[];
  activeDnsId: string | null;
  systemNrptEnabled: boolean;
  platform?: string;
  benchRows: Record<string, DnsBenchRow>;
  benchmarking: boolean;
  onStartBenchmark: (serverIds?: string[], verifyApi?: boolean) => Promise<DnsBenchRow[]>;
  onRefreshDns: () => Promise<void>;
  onRefreshState: () => Promise<void>;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

function verdictPillClass(verdict: DnsVerdict): string {
  switch (verdict) {
    case "good":
      return "pill pill-success";
    case "slow":
    case "flaky":
      return "pill pill-warn";
    case "bogus":
    case "dead":
      return "pill pill-danger";
  }
}

export function DnsPage({
  servers,
  activeDnsId,
  systemNrptEnabled,
  platform,
  benchRows,
  benchmarking,
  onStartBenchmark,
  onRefreshDns,
  onRefreshState,
  onNotify,
}: DnsPageProps) {
  const isLinux = platform === "linux";
  const [verifyApi, setVerifyApi] = useState(false);
  const [sortByBench, setSortByBench] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Add / Edit Custom DNS modal
  const [dnsModalOpen, setDnsModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | undefined>(undefined);
  const [name, setName] = useState("");
  const [protocol, setProtocol] = useState<DnsProtocol>("doh");
  const [endpoint, setEndpoint] = useState("");
  const [bootstrapIpsText, setBootstrapIpsText] = useState("");
  const [portText, setPortText] = useState("");
  const [sniOverride, setSniOverride] = useState("");
  const [useDpiDesync, setUseDpiDesync] = useState(true);
  const [scopeKind, setScopeKind] = useState<
    "global_ai_domains" | "specific_domains" | "fallback_only"
  >("global_ai_domains");
  const [scopeDomainsText, setScopeDomainsText] = useState("");
  const [dnsFormError, setDnsFormError] = useState<string | null>(null);

  // Manual Adapter DNS modal
  const [manualModalOpen, setManualModalOpen] = useState(false);
  const [manualAdaptersText, setManualAdaptersText] = useState("");
  const [manualIpv4Text, setManualIpv4Text] = useState("1.1.1.1, 8.8.8.8");
  const [manualIpv6Text, setManualIpv6Text] = useState("");
  const [manualError, setManualError] = useState<string | null>(null);

  // Double-confirmed full reset modal
  const [resetModalOpen, setResetModalOpen] = useState(false);
  const [resetConfirmChecked, setResetConfirmChecked] = useState(false);

  const orderedServers = useMemo(() => {
    if (!sortByBench) return servers;
    const rowsList = Object.values(benchRows);
    if (rowsList.length === 0) return servers;
    const ranked = sortDnsRowsByLatency(rowsList);
    const rankMap = new Map<string, number>();
    ranked.forEach((r, idx) => rankMap.set(r.server_id, idx));
    return [...servers].sort(
      (a, b) => (rankMap.get(a.id) ?? 9999) - (rankMap.get(b.id) ?? 9999),
    );
  }, [servers, benchRows, sortByBench]);

  const openAddDnsModal = () => {
    setEditingId(undefined);
    setName("");
    setProtocol("doh");
    setEndpoint("");
    setBootstrapIpsText("");
    setPortText("443");
    setSniOverride("");
    setUseDpiDesync(true);
    setScopeKind("global_ai_domains");
    setScopeDomainsText("");
    setDnsFormError(null);
    setDnsModalOpen(true);
  };

  const openEditDnsModal = (srv: DnsServerConfig) => {
    setEditingId(srv.id);
    setName(srv.name);
    setProtocol(srv.protocol);
    setEndpoint(srv.endpoint);
    setBootstrapIpsText(srv.bootstrap_ips.join(", "));
    setPortText(srv.port !== null ? String(srv.port) : "");
    setSniOverride(srv.sni_override ?? "");
    setUseDpiDesync(srv.use_dpi_desync);
    setScopeKind(srv.routing_scope.scope);
    setScopeDomainsText(
      srv.routing_scope.scope === "specific_domains" ? srv.routing_scope.domains.join("\n") : "",
    );
    setDnsFormError(null);
    setDnsModalOpen(true);
  };

  const handleSaveCustomDns = async () => {
    setDnsFormError(null);
    const validated = validateCustomDnsInput({
      id: editingId,
      existingIds: servers.map((s) => s.id),
      name,
      protocol,
      endpoint,
      bootstrapIpsText,
      portText,
      sniOverride,
      useDpiDesync,
      scopeKind,
      scopeDomainsText,
    });
    if (!validated.ok) {
      setDnsFormError(validated.error);
      return;
    }

    setBusyKey("save_dns");
    try {
      await saveCustomDns(validated.value);
      setDnsModalOpen(false);
      await onRefreshDns();
      onNotify("success", `DNS-сервер «${validated.value.name}» сохранён.`);
    } catch (err) {
      setDnsFormError(humanizeError(err).explanation);
    } finally {
      setBusyKey(null);
    }
  };

  const handlePickFastest = async () => {
    setBusyKey("fastest");
    try {
      const activeServerIds = new Set(servers.map((s) => s.id));
      let rows = Object.values(benchRows).filter((r) => activeServerIds.has(r.server_id));
      if (rows.length === 0) {
        rows = (await onStartBenchmark(undefined, verifyApi)).filter((r) =>
          activeServerIds.has(r.server_id),
        );
      }
      const sorted = sortDnsRowsByLatency(rows);
      const best = sorted.find(
        (r) => !r.bogus && (r.verdict === "good" || r.verdict === "slow"),
      );
      if (!best) {
        onNotify("warn", "Не найдено исправного DNS-сервера для автоматического выбора.");
        return;
      }
      await selectActiveDns(best.server_id);
      await onRefreshState();
      setSortByBench(true);
      onNotify(
        "success",
        `Выбран самый быстрый DNS: ${best.name} (${formatLatency(best.rtt_median_ms)}).`,
      );
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleMobileconfigFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    setBusyKey("mobileconfig");
    try {
      const base64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(new Error("Не удалось прочитать файл .mobileconfig"));
        reader.onload = () => {
          const res = typeof reader.result === "string" ? reader.result : "";
          const comma = res.indexOf(",");
          resolve(comma >= 0 ? res.slice(comma + 1) : res);
        };
        reader.readAsDataURL(file);
      });
      const imported = await importMobileconfig({ contentBase64: base64 });
      await onRefreshDns();
      onNotify("success", `Импортировано DNS из .mobileconfig: ${imported.length}.`);
    } catch (err) {
      onNotify("error", `Ошибка импорта .mobileconfig: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleApplyManualDns = async () => {
    setManualError(null);
    const v4 = parseLinesOrCsv(manualIpv4Text);
    const v6 = parseLinesOrCsv(manualIpv6Text);
    const validated = validateManualAdapterDnsIps(v4, v6);
    if (!validated.ok) {
      setManualError(validated.error);
      return;
    }

    setBusyKey("manual_dns");
    try {
      const adapters = parseLinesOrCsv(manualAdaptersText);
      const res = await applyManualAdapterDns({
        adapters,
        ipv4: validated.value.ipv4,
        ipv6: validated.value.ipv6,
      });
      if (res.applied) {
        setManualModalOpen(false);
        onNotify(
          "success",
          res.message ||
            `Ручные DNS-адреса применены (${res.applied_adapters.join(", ") || "адаптеры"}).`,
        );
      } else {
        const rollbackNote = res.rolled_back
          ? res.rollback_succeeded
            ? " · Выполнен авто-откат DNS."
            : ` · Ошибка авто-отката: ${res.rollback_error ?? "неизвестно"}`
          : "";
        const fullMsg = `${res.message || "Не удалось применить DNS к адаптерам."}${rollbackNote}`;
        setManualError(fullMsg);
        onNotify("warn", fullMsg);
      }
    } catch (err) {
      setManualError(humanizeError(err).explanation);
    } finally {
      try {
        await onRefreshState();
      } catch {
        // Ignore secondary refresh error
      }
      setBusyKey(null);
    }
  };

  const handleFullReset = async () => {
    setBusyKey("full_reset");
    try {
      const msg = await fullResetDnsNrpt();
      setResetModalOpen(false);
      setResetConfirmChecked(false);
      await onRefreshState();
      onNotify(
        "success",
        msg || (isLinux ? "Полный сброс системного DNS выполнен." : "Полный сброс DNS и NRPT выполнен."),
      );
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  useEffect(() => {
    if (!dnsModalOpen && !manualModalOpen && !resetModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || busyKey !== null) return;
      if (dnsModalOpen) setDnsModalOpen(false);
      if (manualModalOpen) setManualModalOpen(false);
      if (resetModalOpen) setResetModalOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [dnsModalOpen, manualModalOpen, resetModalOpen, busyKey]);

  return (
    <div className="page-scroll">
      {/* Unified DNS + Inline Benchmark Section */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title field-label-inline">
              <span>DNS-серверы и встроенный замер скорости</span>
              <HelpTip
                label="Как используются DNS-серверы из списка"
                text={
                  isLinux
                    ? "Зашифрованные DNS (DoH / DoT / DoQ, включая Lunemi и Comss) используются для режима «Smart DNS + DPI», замера скорости и Split-DNS (systemd-resolved). При работе через VLESS, AmneziaWG или HTTP/SOCKS5h домены резолвятся на удалённом сервере и не нагружают этот список."
                    : "Зашифрованные DNS (DoH / DoT / DoQ, включая Lunemi и Comss) используются для режима «Smart DNS + DPI», замера скорости и NRPT. При работе через VLESS, AmneziaWG или HTTP/SOCKS5h домены резолвятся на удалённом сервере и не нагружают этот список."
                }
              />
            </h2>
            <p className="card-subtitle">
              Встроенные Smart DNS и пользовательские серверы (DoH / DoT / DoQ / UDP / TCP) с
              явными Bootstrap IPv4/IPv6 и проверкой на подмену ответов.
            </p>
          </div>
        </div>

        <div className="toolbar">
          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-primary"
              disabled={benchmarking || busyKey !== null}
              onClick={async () => {
                try {
                  await onStartBenchmark(undefined, verifyApi);
                  setSortByBench(true);
                  onNotify("success", "Проверка всех DNS-серверов завершена.");
                } catch (err) {
                  onNotify("error", String(err));
                }
              }}
            >
              {benchmarking ? "Проверка DNS…" : "Проверить все DNS"}
            </button>

            <button
              type="button"
              className="btn btn-success"
              disabled={benchmarking || busyKey !== null}
              onClick={() => void handlePickFastest()}
            >
              Выбрать самый быстрый
            </button>

            <button type="button" className="btn" onClick={openAddDnsModal}>
              Добавить свой DNS…
            </button>

            <button
              type="button"
              className="btn"
              disabled={busyKey !== null}
              onClick={() => fileInputRef.current?.click()}
            >
              Импорт .mobileconfig
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".mobileconfig,.xml,.plist"
              style={{ display: "none" }}
              onChange={(e) => void handleMobileconfigFile(e)}
            />
          </div>

          <div className="toolbar-group">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={verifyApi}
                onChange={(e) => setVerifyApi(e.target.checked)}
              />
              <span>Проверить API TLS</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={sortByBench}
                onChange={(e) => setSortByBench(e.target.checked)}
              />
              <span>Сортировать по пингу</span>
            </label>
          </div>
        </div>

        {benchmarking && (
          <div className="progress-strip" role="status" aria-live="polite">
            <div className="toolbar" style={{ fontSize: 12 }}>
              <span>Выполняется параллельный замер DNS…</span>
              <span className="mono">
                Готово: {Object.keys(benchRows).length} / {servers.length}
              </span>
            </div>
            <div className="progress-bar-track">
              <div
                className="progress-bar-fill"
                style={{
                  width: `${servers.length > 0 ? Math.min(100, (Object.keys(benchRows).length / servers.length) * 100) : 0}%`,
                }}
              />
            </div>
          </div>
        )}

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Активен</th>
                <th>Название</th>
                <th>Протокол</th>
                <th>Адрес и Bootstrap IP</th>
                <th>Область</th>
                <th>Пинг (RTT)</th>
                <th>TLS</th>
                <th>Доступн.</th>
                <th>Вердикт</th>
                <th>Действия</th>
              </tr>
            </thead>
            <tbody>
              {orderedServers.map((srv) => {
                const isActive = activeDnsId === srv.id;
                const row = benchRows[srv.id];
                return (
                  <tr key={srv.id} className={isActive ? "active-row" : undefined}>
                    <td>
                      <input
                        type="radio"
                        name="active-dns"
                        checked={isActive}
                        aria-label={`Выбрать ${srv.name}`}
                        onChange={async () => {
                          try {
                            await selectActiveDns(srv.id);
                            await onRefreshState();
                            onNotify("success", `Активный DNS: ${srv.name}`);
                          } catch (err) {
                            onNotify("error", String(err));
                          }
                        }}
                      />
                    </td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{srv.name}</div>
                      {srv.use_dpi_desync && (
                        <span style={{ fontSize: 11, color: "var(--muted)" }}>DPI-desync</span>
                      )}
                    </td>
                    <td>
                      <span className="pill pill-accent">{srv.protocol.toUpperCase()}</span>
                    </td>
                    <td>
                      <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>
                        {srv.endpoint}
                      </div>
                      {srv.bootstrap_ips.length > 0 && (
                        <div className="toolbar-group" style={{ gap: 4, marginTop: 4 }}>
                          {srv.bootstrap_ips.map((ip) => (
                            <span key={ip} className="pill mono" style={{ fontSize: 10.5 }}>
                              {ip}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td>{formatDnsScope(srv.routing_scope)}</td>
                    <td className="mono">{formatLatency(row?.rtt_median_ms)}</td>
                    <td className="mono">{formatLatency(row?.tls_ms)}</td>
                    <td className="mono">
                      {row ? `${Math.round(row.availability * 100)}%` : "—"}
                    </td>
                    <td>
                      {row ? (
                        <div>
                          <span className={verdictPillClass(row.verdict)} title={row.detail}>
                            {formatDnsVerdict(row.verdict)}
                          </span>
                          {row.detail && (
                            <div
                              style={{
                                fontSize: 11,
                                color: "var(--muted)",
                                marginTop: 3,
                                maxWidth: 210,
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                              title={row.detail}
                            >
                              {row.detail}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span className="pill">Не проверен</span>
                      )}
                    </td>
                    <td>
                      <div className="toolbar-group" style={{ gap: 4 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={benchmarking || busyKey !== null}
                          onClick={async () => {
                            setBusyKey(`ping_${srv.id}`);
                            try {
                              await onStartBenchmark([srv.id], verifyApi);
                            } catch (err) {
                              onNotify("error", String(err));
                            } finally {
                              setBusyKey(null);
                            }
                          }}
                        >
                          Пинг
                        </button>
                        {!isActive && (
                          <button
                            type="button"
                            className={`btn btn-sm${
                              row && !row.bogus && (row.verdict === "good" || row.verdict === "slow")
                                ? " btn-primary"
                                : ""
                            }`}
                            disabled={
                              busyKey !== null ||
                              (row !== undefined && (row.bogus || row.verdict === "dead"))
                            }
                            title={
                              row?.bogus
                                ? "Сервер возвращает подменный/заглушечный IP"
                                : row?.verdict === "dead"
                                  ? "Сервер не отвечает"
                                  : `Применить ${srv.name} как активный DNS`
                            }
                            onClick={async () => {
                              setBusyKey(`apply_${srv.id}`);
                              try {
                                await selectActiveDns(srv.id);
                                await onRefreshState();
                                onNotify("success", `Применён DNS: ${srv.name}`);
                              } catch (err) {
                                onNotify("error", String(err));
                              } finally {
                                setBusyKey(null);
                              }
                            }}
                          >
                            Применить
                          </button>
                        )}
                        {!srv.built_in && (
                          <>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => openEditDnsModal(srv)}
                            >
                              Изменить
                            </button>
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              disabled={busyKey !== null}
                              onClick={async () => {
                                setBusyKey(`del_dns_${srv.id}`);
                                try {
                                  await deleteCustomDns(srv.id);
                                  await Promise.all([onRefreshDns(), onRefreshState()]);
                                  onNotify("info", `DNS-сервер «${srv.name}» удалён.`);
                                } catch (err) {
                                  onNotify("error", String(err));
                                } finally {
                                  setBusyKey(null);
                                }
                              }}
                            >
                              Удалить
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* System DNS (NRPT / systemd-resolved) Card */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              {isLinux ? "Системный Split-DNS (systemd-resolved)" : "DNS в Windows"}
            </h2>
            <p className="card-subtitle">
              {isLinux
                ? "Сессионный Split-DNS через systemd-resolved (agentaiproxy0) перенаправляет только ИИ-домены и автоматически откатывается при выходе или сбое. Перед изменениями создаётся снимок для отката."
                : "Сессионный NRPT перенаправляет только ИИ-домены и автоматически снимается при выходе или сбое. Перед любыми изменениями создаётся снимок для отката."}
            </p>
          </div>
        </div>

        <div className="switch-card">
          <div className="switch-card-info">
            <span className="switch-card-title field-label-inline">
              <span>
                {isLinux ? "Включить Split-DNS для ИИ (systemd-resolved)" : "Включить DNS для ИИ (NRPT)"}
              </span>
              <HelpTip
                label={
                  isLinux
                    ? "Что делает системный Split-DNS для ИИ"
                    : "Что делает системный DNS для ИИ (NRPT)"
                }
                text={
                  isLinux
                    ? "Настраивает Split-DNS (resolvectl) на интерфейсе agentaiproxy0 только для ИИ-доменов — обычный интернет и DNS вашего Wi-Fi/Ethernet не меняются, а при выходе выполняется revert и сброс кэша."
                    : "Настраивает правила Windows NRPT только для ИИ-доменов — обычный интернет и DNS вашего Wi-Fi/Ethernet не меняются, а при выходе правила удаляются автоматически."
                }
              />
            </span>
            <span className="switch-card-desc">
              {isLinux
                ? "Создаёт правила Split-DNS только для ИИ-доменов (обычный интернет и DNS Wi-Fi/Ethernet не затрагиваются). При закрытии приложения правила откатываются автоматически."
                : "Создаёт правила NRPT только для ИИ-доменов (обычный интернет и DNS Wi-Fi/Ethernet не затрагиваются). При закрытии приложения правила удаляются автоматически."}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={systemNrptEnabled}
            aria-label={
              isLinux ? "Включить Split-DNS для ИИ (systemd-resolved)" : "Включить DNS для ИИ (NRPT)"
            }
            className={`toggle${systemNrptEnabled ? " on" : ""}`}
            disabled={busyKey !== null}
            onClick={async () => {
              setBusyKey("nrpt");
              try {
                const enabled = await toggleSystemNrpt(!systemNrptEnabled);
                await onRefreshState();
                onNotify(
                  "success",
                  enabled
                    ? isLinux
                      ? "Split-DNS для ИИ (systemd-resolved) включён."
                      : "DNS для ИИ (NRPT) включён."
                    : isLinux
                      ? "Split-DNS для ИИ (systemd-resolved) выключен."
                      : "DNS для ИИ (NRPT) выключен.",
                );
              } catch (err) {
                onNotify("error", String(err));
              } finally {
                setBusyKey(null);
              }
            }}
          />
        </div>

        <div className="toolbar-group">
          <button
            type="button"
            className="btn"
            disabled={busyKey !== null}
            onClick={async () => {
              setBusyKey("restore_dns");
              try {
                const msg = await restoreSystemDns();
                await onRefreshState();
                onNotify("success", msg || "Прежние настройки DNS восстановлены.");
              } catch (err) {
                onNotify("error", String(err));
              } finally {
                setBusyKey(null);
              }
            }}
          >
            Восстановить прежний DNS
          </button>

          <button
            type="button"
            className="btn"
            onClick={() => {
              setManualError(null);
              setManualModalOpen(true);
            }}
          >
            Ручная настройка адаптеров…
          </button>

          <button
            type="button"
            className="btn btn-danger"
            onClick={() => {
              setResetConfirmChecked(false);
              setResetModalOpen(true);
            }}
          >
            {isLinux ? "Полный сброс Split-DNS и DNS…" : "Полный сброс DNS и NRPT…"}
          </button>
        </div>
      </section>

      {/* Add / Edit Custom DNS Modal */}
      {dnsModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Настройка своего DNS"
          onClick={(e) => {
            if (e.target === e.currentTarget && busyKey === null) setDnsModalOpen(false);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">
                {editingId ? "Изменить свой DNS" : "Добавить свой DNS"}
              </h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Закрыть"
                disabled={busyKey !== null}
                onClick={() => setDnsModalOpen(false)}
              >
                ✕
              </button>
            </div>

            <div className="grid-form">
              <div className="field">
                <label htmlFor="dns-name">Название</label>
                <input
                  id="dns-name"
                  className="input"
                  placeholder="Мой Smart DNS"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="dns-proto">Протокол</label>
                <select
                  id="dns-proto"
                  className="select"
                  value={protocol}
                  onChange={(e) => {
                    const next = e.target.value as DnsProtocol;
                    setProtocol(next);
                    if (next === "doh") setPortText("443");
                    else if (next === "dot" || next === "doq") setPortText("853");
                    else setPortText("53");
                  }}
                >
                  <option value="doh">DoH (DNS-over-HTTPS)</option>
                  <option value="dot">DoT (DNS-over-TLS)</option>
                  <option value="doq">DoQ (DNS-over-QUIC)</option>
                  <option value="udp">UDP (классический)</option>
                  <option value="tcp">TCP</option>
                </select>
              </div>
            </div>

            <div className="field">
              <label htmlFor="dns-endpoint">Адрес (URL или хост/IP)</label>
              <input
                id="dns-endpoint"
                className="input mono"
                placeholder={
                  protocol === "doh"
                    ? "https://dns.example.com/dns-query"
                    : protocol === "dot"
                      ? "tls://dns.example.com:853"
                      : protocol === "doq"
                        ? "quic://dns.example.com:853"
                        : "1.1.1.1"
                }
                value={endpoint}
                onChange={(e) => setEndpoint(e.target.value)}
              />
            </div>

            <div className="field">
              <div className="field-label-inline">
                <label htmlFor="dns-bootstrap">
                  Прямые IP-адреса самого DNS-сервера (опционально)
                </label>
                <HelpTip
                  label="Что вводить в прямые IP DNS-сервера"
                  text="Указывайте только реальный IP самого этого DNS-сервера (НЕ вводите 1.1.1.1 или 8.8.8.8 для чужого домена — иначе проверка TLS завершится ошибкой NotValidForName). Если оставить поле пустым, IP определится автоматически."
                />
              </div>
              <textarea
                id="dns-bootstrap"
                className="textarea"
                style={{ minHeight: 56 }}
                placeholder="Оставьте пустым (автоопределение) или укажите IP этого сервера"
                value={bootstrapIpsText}
                onChange={(e) => setBootstrapIpsText(e.target.value)}
              />
            </div>

            <div className="grid-form">
              <div className="field">
                <label htmlFor="dns-port">Порт (опционально)</label>
                <input
                  id="dns-port"
                  className="input mono"
                  placeholder="443 / 853 / 53"
                  value={portText}
                  onChange={(e) => setPortText(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="dns-sni">SNI Override (опционально)</label>
                <input
                  id="dns-sni"
                  className="input mono"
                  placeholder="dns.example.com"
                  value={sniOverride}
                  onChange={(e) => setSniOverride(e.target.value)}
                />
              </div>
            </div>

            <div className="field">
              <label htmlFor="dns-scope">Область маршрутизации доменов</label>
              <select
                id="dns-scope"
                className="select"
                value={scopeKind}
                onChange={(e) =>
                  setScopeKind(
                    e.target.value as "global_ai_domains" | "specific_domains" | "fallback_only",
                  )
                }
              >
                <option value="global_ai_domains">Все ИИ-домены</option>
                <option value="specific_domains">Свои домены (указать список)</option>
                <option value="fallback_only">Резервный (Fallback)</option>
              </select>
            </div>

            {scopeKind === "specific_domains" && (
              <div className="field">
                <label htmlFor="dns-scope-domains">Список доменов (через запятую или с новой строки)</label>
                <textarea
                  id="dns-scope-domains"
                  className="textarea"
                  placeholder="openai.com&#10;claude.ai&#10;googleapis.com"
                  value={scopeDomainsText}
                  onChange={(e) => setScopeDomainsText(e.target.value)}
                />
              </div>
            )}

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={useDpiDesync}
                onChange={(e) => setUseDpiDesync(e.target.checked)}
              />
              <span>Использовать DPI-десинхронизацию (TLS split + EDNS0 padding)</span>
            </label>

            {dnsFormError && <div className="inline-alert danger">{dnsFormError}</div>}

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyKey !== null}
                onClick={() => void handleSaveCustomDns()}
              >
                Сохранить DNS
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setDnsModalOpen(false)}
              >
                Отмена
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Manual Adapter DNS Modal */}
      {manualModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Ручная настройка DNS адаптеров"
          onClick={(e) => {
            if (e.target === e.currentTarget && busyKey === null) setManualModalOpen(false);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">
                {isLinux ? "Ручная настройка DNS сетевых интерфейсов" : "Ручная настройка DNS адаптеров Windows"}
              </h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Закрыть"
                disabled={busyKey !== null}
                onClick={() => setManualModalOpen(false)}
              >
                ✕
              </button>
            </div>

            <div className="inline-alert">
              Указывайте только удалённые публичные или Smart DNS IP-адреса. Локальные адреса{" "}
              <span className="mono">127.0.0.1</span> и <span className="mono">::1</span> запрещены,
              чтобы интернет не сломался после закрытия программы.
            </div>

            <div className="field">
              <label htmlFor="manual-adapters">
                Имена адаптеров (пусто = все активные сетевые адаптеры)
              </label>
              <input
                id="manual-adapters"
                className="input"
                placeholder="Ethernet, Wi-Fi"
                value={manualAdaptersText}
                onChange={(e) => setManualAdaptersText(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="manual-ipv4">IPv4 DNS-серверы (через запятую)</label>
              <input
                id="manual-ipv4"
                className="input mono"
                placeholder="1.1.1.1, 8.8.8.8"
                value={manualIpv4Text}
                onChange={(e) => setManualIpv4Text(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="manual-ipv6">IPv6 DNS-серверы (опционально)</label>
              <input
                id="manual-ipv6"
                className="input mono"
                placeholder="2606:4700:4700::1111"
                value={manualIpv6Text}
                onChange={(e) => setManualIpv6Text(e.target.value)}
              />
            </div>

            {manualError && <div className="inline-alert danger">{manualError}</div>}

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyKey !== null}
                onClick={() => void handleApplyManualDns()}
              >
                {busyKey === "manual_dns"
                  ? "Применение…"
                  : isLinux
                    ? "Применить (pkexec)"
                    : "Применить (UAC)"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setManualModalOpen(false)}
              >
                Отмена
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Double-Confirmed Full Reset DNS Modal */}
      {resetModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={
            isLinux
              ? "Подтверждение полного сброса Split-DNS и DNS"
              : "Подтверждение полного сброса DNS и NRPT"
          }
          onClick={(e) => {
            if (e.target === e.currentTarget && busyKey === null) setResetModalOpen(false);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">
                {isLinux ? "Полный сброс Split-DNS и DNS" : "Полный сброс DNS и NRPT"}
              </h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Закрыть"
                disabled={busyKey !== null}
                onClick={() => setResetModalOpen(false)}
              >
                ✕
              </button>
            </div>

            <div className="inline-alert danger">
              {isLinux
                ? "Внимание: эта операция откатит правила Split-DNS (systemd-resolved / resolvectl revert), сбросит кэш DNS и восстановит исходный /etc/resolv.conf (предварительно сохранив снимок)."
                : "Внимание: эта операция сбросит настройки DNS сетевых адаптеров на автоматические (DHCP) и удалит правила NRPT (предварительно сохранив резервный снимок)."}
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={resetConfirmChecked}
                onChange={(e) => setResetConfirmChecked(e.target.checked)}
              />
              <span>
                {isLinux
                  ? "Я понимаю последствия и хочу выполнить полный сброс системного DNS"
                  : "Я понимаю последствия и хочу выполнить полный сброс DNS и NRPT"}
              </span>
            </label>

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-danger"
                disabled={!resetConfirmChecked || busyKey !== null}
                onClick={() => void handleFullReset()}
              >
                {busyKey === "full_reset" ? "Сброс…" : "Подтвердить полный сброс"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setResetModalOpen(false)}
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
