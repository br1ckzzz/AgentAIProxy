import { useEffect, useMemo, useState } from "react";
import {
  activateProfile,
  deleteProfile,
  downloadSidecar,
  exportBrowserExtension,
  importProfileUri,
  probeDpiStrategies,
  saveProfile,
  saveRoutingRules,
  scanPublicTunnels,
  setDpiStrategy,
  toggleSplitWintun,
  toggleWindowsPac,
  toggleWindowsProxyEnv,
} from "../api/tauri";
import type {
  AiService,
  AppStateSnapshot,
  DpiProbeReportView,
  DpiStrategy,
  ProxyProfileView,
  ScanProgress,
  SidecarKind,
  VerifiedTunnel,
} from "../types/backend";
import {
  buildVlessUriFromForm,
  extractUrisFromPaste,
  formatCountryBadge,
  formatDomainRulesText,
  formatDpiStrategy,
  formatLatency,
  formatServiceLabel,
  hasVlessConnectionParamsChanged,
  parseDomainRulesText,
  parseLinesOrCsv,
  type VlessFormInput,
} from "../utils/uiHelpers";

interface ConnectionPageProps {
  state: AppStateSnapshot;
  profiles: ProxyProfileView[];
  selectedService: AiService;
  onSelectService: (service: AiService) => void;
  tunnelScanProgress: ScanProgress | null;
  onRefreshAll: () => Promise<void>;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

type EditorProtocol =
  | "vless"
  | "vmess"
  | "trojan"
  | "ss"
  | "http"
  | "https"
  | "socks4"
  | "socks4a"
  | "socks5"
  | "socks5h"
  | "socks5s";

const EMPTY_VLESS: VlessFormInput = {
  name: "",
  uuid: "",
  host: "",
  port: 443,
  transport: "tcp",
  security: "reality",
  flow: "xtls-rprx-vision",
  sni: "www.microsoft.com",
  fp: "chrome",
  pbk: "",
  sid: "",
  spx: "/",
  alpn: "h2,http/1.1",
  path: "/",
  hostHeader: "",
  xhttpMode: "auto",
  grpcServiceName: "",
  grpcMode: "gun",
  allowInsecure: false,
};

const AI_SERVICES: AiService[] = ["antigravity", "gemini", "codex", "claude", "cursor"];

export function ConnectionPage({
  state,
  profiles,
  selectedService,
  onSelectService,
  tunnelScanProgress,
  onRefreshAll,
  onNotify,
}: ConnectionPageProps) {
  const [pasteUri, setPasteUri] = useState("");
  const [showPasteSecret, setShowPasteSecret] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  // Structured profile editor modal
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingHasSecret, setEditingHasSecret] = useState(false);
  const [editorProtocol, setEditorProtocol] = useState<EditorProtocol>("vless");
  const [profileName, setProfileName] = useState("");
  const [proxyHost, setProxyHost] = useState("");
  const [proxyPort, setProxyPort] = useState("1080");
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [rawXrayUri, setRawXrayUri] = useState("");
  const [showEditorSecrets, setShowEditorSecrets] = useState(false);
  const [vless, setVless] = useState<VlessFormInput>(EMPTY_VLESS);
  const [initialVlessSnapshot, setInitialVlessSnapshot] = useState<VlessFormInput | null>(null);
  const [editorError, setEditorError] = useState<string | null>(null);

  // DPI strategy controls
  const [dpiMode, setDpiMode] = useState<DpiStrategy["mode"]>(state.route.dpi_strategy.mode);
  const [dpiChunkSize, setDpiChunkSize] = useState(
    state.route.dpi_strategy.mode === "tls_record_multi_chunk"
      ? state.route.dpi_strategy.chunk_size
      : 24,
  );
  const [dpiDelayMs, setDpiDelayMs] = useState(
    state.route.dpi_strategy.mode === "tcp_multi_split" ? state.route.dpi_strategy.delay_ms : 2,
  );
  const [dpiPreset, setDpiPreset] = useState(
    state.route.dpi_strategy.mode === "external_packet_engine"
      ? state.route.dpi_strategy.preset === "fake"
        ? "fake"
        : "multisplit"
      : "multisplit",
  );
  const [dpiProbeReport, setDpiProbeReport] = useState<DpiProbeReportView | null>(null);

  // Public tunnels
  const [tunnels, setTunnels] = useState<VerifiedTunnel[]>([]);
  const [tunnelSort, setTunnelSort] = useState<"latency" | "country" | "protocol">("latency");

  // Collapsible Advanced settings
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [aiDomainsText, setAiDomainsText] = useState("");
  const [customProxyDomainsText, setCustomProxyDomainsText] = useState("");
  const [smartDnsDomainsText, setSmartDnsDomainsText] = useState("");
  const [directBypassText, setDirectBypassText] = useState("");
  const [blockedCountriesText, setBlockedCountriesText] = useState("");
  const [wintunExesText, setWintunExesText] = useState("");
  const [publicSourcesText, setPublicSourcesText] = useState("");

  useEffect(() => {
    setDpiMode(state.route.dpi_strategy.mode);
    if (state.route.dpi_strategy.mode === "tls_record_multi_chunk") {
      setDpiChunkSize(state.route.dpi_strategy.chunk_size);
    } else if (state.route.dpi_strategy.mode === "tcp_multi_split") {
      setDpiDelayMs(state.route.dpi_strategy.delay_ms);
    } else if (state.route.dpi_strategy.mode === "external_packet_engine") {
      setDpiPreset(state.route.dpi_strategy.preset);
    }
  }, [state.route.dpi_strategy]);

  useEffect(() => {
    setAiDomainsText(formatDomainRulesText(state.routing.ai_domains));
    setCustomProxyDomainsText(formatDomainRulesText(state.routing.custom_proxy_domains));
    setSmartDnsDomainsText(formatDomainRulesText(state.routing.smart_dns_domains));
    setDirectBypassText(formatDomainRulesText(state.routing.direct_bypass_domains));
    setBlockedCountriesText(state.blocked_countries.join(", "));
    setWintunExesText((state.wintun_allowed_exes ?? []).join("\n"));
    setPublicSourcesText(state.public_sources.join("\n"));
  }, [state.routing, state.blocked_countries, state.wintun_allowed_exes, state.public_sources]);

  const sortedTunnels = useMemo(() => {
    const copy = [...tunnels];
    if (tunnelSort === "latency") {
      copy.sort((a, b) => a.latency_ms - b.latency_ms);
    } else if (tunnelSort === "country") {
      copy.sort((a, b) => (a.country ?? "ZZ").localeCompare(b.country ?? "ZZ"));
    } else {
      copy.sort((a, b) => a.protocol.localeCompare(b.protocol));
    }
    return copy;
  }, [tunnels, tunnelSort]);

  const openNewEditor = (proto: EditorProtocol = "vless") => {
    setEditingId(null);
    setEditingHasSecret(false);
    setEditorProtocol(proto);
    setProfileName("");
    setProxyHost("");
    setProxyPort(proto === "http" ? "8080" : proto === "https" ? "443" : "1080");
    setProxyUser("");
    setProxyPass("");
    setRawXrayUri("");
    setVless(EMPTY_VLESS);
    setInitialVlessSnapshot(null);
    setEditorError(null);
    setShowEditorSecrets(false);
    setEditorOpen(true);
  };

  const openEditProfile = (profile: ProxyProfileView) => {
    const label = profile.kind_label.toLowerCase();
    let proto: EditorProtocol = "socks5";
    if (label.includes("vless")) proto = "vless";
    else if (label.includes("vmess")) proto = "vmess";
    else if (label.includes("trojan")) proto = "trojan";
    else if (label.includes("shadowsocks") || label === "ss") proto = "ss";
    else if (label.includes("https")) proto = "https";
    else if (label.includes("http")) proto = "http";
    else if (label.includes("socks5s")) proto = "socks5s";
    else if (label.includes("socks5h")) proto = "socks5h";
    else if (label.includes("socks4a")) proto = "socks4a";
    else if (label.includes("socks4")) proto = "socks4";

    setEditingId(profile.id);
    setEditingHasSecret(profile.has_secret);
    setEditorProtocol(proto);
    setProfileName(profile.name);
    setProxyHost(profile.host ?? "");
    setProxyPort(profile.port ? String(profile.port) : "443");
    // Never echo previously stored DPAPI secrets
    setProxyUser("");
    setProxyPass("");
    setRawXrayUri("");
    const initialVless: VlessFormInput = {
      ...EMPTY_VLESS,
      name: profile.name,
      host: profile.host ?? "",
      port: profile.port ?? 443,
      transport:
        (profile.transport as VlessFormInput["transport"] | null) &&
        ["tcp", "grpc", "xhttp", "ws", "httpupgrade"].includes(profile.transport ?? "")
          ? (profile.transport as VlessFormInput["transport"])
          : "tcp",
      security:
        profile.security === "tls" || profile.security === "none" ? profile.security : "reality",
      sni: profile.sni ?? "www.microsoft.com",
    };
    setVless(initialVless);
    setInitialVlessSnapshot(proto === "vless" ? initialVless : null);
    setEditorError(null);
    setShowEditorSecrets(false);
    setEditorOpen(true);
  };

  const handleImportPaste = async () => {
    const uris = extractUrisFromPaste(pasteUri);
    if (uris.length === 0) {
      onNotify("warn", "Вставьте ссылку профиля (vless://, vmess://, trojan://, ss://, socks5://, http://) или base64-подписку.");
      return;
    }
    setBusyKey("import");
    let imported = 0;
    try {
      for (const uri of uris) {
        await importProfileUri(uri);
        imported += 1;
      }
      setPasteUri("");
      onNotify("success", `Импортировано профилей: ${imported}.`);
    } catch (err) {
      onNotify(
        "error",
        imported > 0
          ? `Импортировано ${imported}, затем ошибка импорта URI: ${String(err)}`
          : `Ошибка импорта URI: ${String(err)}`,
      );
    } finally {
      if (imported > 0) {
        try {
          await onRefreshAll();
        } catch {
          // Non-fatal refresh error
        }
      }
      setBusyKey(null);
    }
  };

  const handleSaveEditor = async () => {
    setEditorError(null);
    const name = profileName.trim();
    if (!name) {
      setEditorError("Укажите название профиля.");
      return;
    }

    setBusyKey("save_profile");
    try {
      if (editorProtocol === "vless") {
        let finalUri: string | null = null;
        if (rawXrayUri.trim()) {
          finalUri = rawXrayUri.trim();
        } else if (editingId && initialVlessSnapshot && !vless.uuid.trim()) {
          if (hasVlessConnectionParamsChanged(vless, initialVlessSnapshot)) {
            setEditorError(
              "Чтобы изменить параметры подключения VLESS, заново введите UUID (и Public Key pbk для REALITY) для пересборки зашифрованного URI. Без UUID можно изменить только название профиля.",
            );
            setBusyKey(null);
            return;
          }
          // Rename-only edit: keep existing DPAPI-encrypted URI intact
          finalUri = null;
        } else {
          const built = buildVlessUriFromForm({ ...vless, name });
          if (!built.ok) {
            setEditorError(built.error);
            setBusyKey(null);
            return;
          }
          finalUri = built.uri;
        }
        await saveProfile({
          id: editingId,
          name,
          protocol: "vless",
          host: vless.host.trim() || null,
          port: vless.port || null,
          username: null,
          password: null,
          raw_uri: finalUri,
          enabled: true,
        });
      } else if (
        editorProtocol === "vmess" ||
        editorProtocol === "trojan" ||
        editorProtocol === "ss"
      ) {
        if (!editingId && !rawXrayUri.trim()) {
          setEditorError(`Вставьте полную ссылку ${editorProtocol}:// для сохранения профиля.`);
          setBusyKey(null);
          return;
        }
        await saveProfile({
          id: editingId,
          name,
          protocol: editorProtocol,
          host: proxyHost.trim() || null,
          port: Number(proxyPort) || null,
          username: null,
          password: null,
          raw_uri: rawXrayUri.trim() || null,
          enabled: true,
        });
      } else {
        const portNum = Number(proxyPort);
        if (!proxyHost.trim() || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          setEditorError("Укажите корректный хост и порт (1–65535).");
          setBusyKey(null);
          return;
        }
        await saveProfile({
          id: editingId,
          name,
          protocol: editorProtocol,
          host: proxyHost.trim(),
          port: portNum,
          username: proxyUser.trim() ? proxyUser.trim() : null,
          password: proxyPass.trim() ? proxyPass.trim() : null,
          raw_uri: null,
          enabled: true,
        });
      }

      setEditorOpen(false);
      await onRefreshAll();
      onNotify("success", `Профиль «${name}» сохранён (секреты зашифрованы через DPAPI).`);
    } catch (err) {
      setEditorError(String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const buildSelectedDpiStrategy = (): DpiStrategy => {
    switch (dpiMode) {
      case "off":
        return { mode: "off" };
      case "tls_record_split":
        return { mode: "tls_record_split" };
      case "tls_record_multi_chunk":
        return { mode: "tls_record_multi_chunk", chunk_size: Math.max(4, Number(dpiChunkSize) || 24) };
      case "tcp_multi_split":
        return { mode: "tcp_multi_split", delay_ms: Math.max(0, Number(dpiDelayMs) || 2) };
      case "external_packet_engine":
        return {
          mode: "external_packet_engine",
          preset: dpiPreset === "fake" ? "fake" : "multisplit",
        };
      default:
        return { mode: "auto_combo" };
    }
  };

  const handleApplyDpiStrategy = async () => {
    setBusyKey("dpi_set");
    try {
      const strat = await setDpiStrategy(buildSelectedDpiStrategy());
      await onRefreshAll();
      onNotify("success", `Стратегия DPI-обхода применена: ${formatDpiStrategy(strat)}.`);
    } catch (err) {
      onNotify("error", `Не удалось применить DPI-стратегию: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleProbeDpi = async () => {
    setBusyKey("dpi_probe");
    try {
      const rep = await probeDpiStrategies();
      setDpiProbeReport(rep);
      if (rep.best_strategy) {
        await setDpiStrategy(rep.best_strategy);
        await onRefreshAll();
        onNotify(
          "success",
          `Подобрана лучшая DPI-стратегия для ${rep.host}: ${formatDpiStrategy(rep.best_strategy)}.`,
        );
      } else {
        onNotify("warn", `Ни одна userspace DPI-стратегия не прошла проверку для ${rep.host}.`);
      }
    } catch (err) {
      onNotify("error", `Ошибка подбора DPI-стратегии: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleScanTunnels = async (forceFresh: boolean) => {
    setBusyKey("scan_tunnels");
    try {
      const found = await scanPublicTunnels(selectedService, forceFresh);
      setTunnels(found);
      onNotify(
        found.length > 0 ? "success" : "warn",
        found.length > 0
          ? `Найдено проверенных публичных туннелей: ${found.length}.`
          : "Рабочих публичных туннелей сейчас не найдено — попробуйте позже или используйте приватный профиль.",
      );
    } catch (err) {
      onNotify("error", `Ошибка сканирования публичных туннелей: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveAdvanced = async () => {
    setBusyKey("save_rules");
    try {
      const allowedExes = parseLinesOrCsv(wintunExesText);
      await saveRoutingRules({
        routing: {
          ...state.routing,
          ai_domains: parseDomainRulesText(aiDomainsText),
          custom_proxy_domains: parseDomainRulesText(customProxyDomainsText),
          smart_dns_domains: parseDomainRulesText(smartDnsDomainsText),
          direct_bypass_domains: parseDomainRulesText(directBypassText),
        },
        publicSources: parseLinesOrCsv(publicSourcesText),
        blockedCountries: parseLinesOrCsv(blockedCountriesText).map((c) => c.toUpperCase()),
        wintunAllowedExes: allowedExes,
      });
      await onRefreshAll();
      onNotify("success", "Правила маршрутизации и списки источников сохранены.");
    } catch (err) {
      onNotify("error", `Ошибка сохранения правил: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleDownloadSidecar = async (kind: SidecarKind) => {
    setBusyKey(`sidecar_${kind}`);
    try {
      const status = await downloadSidecar(kind);
      await onRefreshAll();
      onNotify(
        "success",
        `Компонент ${status.file_name} (${status.version}) загружен и прошёл проверку SHA-256.`,
      );
    } catch (err) {
      onNotify("error", `Не удалось скачать компонент ${kind}: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const XRAY_KIND_LABELS = new Set(["vless", "vmess", "trojan", "ss", "shadowsocks"]);
  const xraySidecar = state.sidecars.find((s) => s.kind === "xray");
  const xrayReady = Boolean(xraySidecar?.installed && xraySidecar?.verified);
  const hasXrayProfile = profiles.some((p) => XRAY_KIND_LABELS.has(p.kind_label.toLowerCase()));

  return (
    <div className="page-scroll">
      {/* Section 1: Private & Xray Profiles */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Профили подключения и протоколы</h2>
            <p className="card-subtitle">
              VLESS (Vision / REALITY / TLS / gRPC / XHTTP / WS), VMess, Trojan, Shadowsocks,
              HTTP/HTTPS и SOCKS4/5/5s. Секреты шифруются через Windows DPAPI.
            </p>
          </div>
          <div className="toolbar-group">
            <button type="button" className="btn btn-primary" onClick={() => openNewEditor("vless")}>
              + Новый VLESS / Прокси
            </button>
          </div>
        </div>

        <div className="field">
          <label htmlFor="quick-uri-paste">
            Быстрый импорт URI или base64-подписки (vless://, vmess://, trojan://, ss://, socks5://, http://)
          </label>
          <div className="input-with-btn">
            <input
              id="quick-uri-paste"
              type={showPasteSecret ? "text" : "password"}
              className="input mono"
              placeholder="Вставьте vless://... или base64-подписку"
              value={pasteUri}
              onChange={(e) => setPasteUri(e.target.value)}
            />
            <button
              type="button"
              className="btn"
              onClick={() => setShowPasteSecret((v) => !v)}
            >
              {showPasteSecret ? "Скрыть" : "Показать"}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey !== null || !pasteUri.trim()}
              onClick={() => void handleImportPaste()}
            >
              {busyKey === "import" ? "Импорт…" : "Импортировать"}
            </button>
          </div>
        </div>

        {hasXrayProfile && !xrayReady && (
          <div className="inline-alert warn toolbar">
            <span>
              Для запуска VLESS / VMess / Trojan / Shadowsocks нужен{" "}
              <span className="mono">xray.exe</span>: при нажатии «Активировать» он загрузится и
              проверится по SHA-256 автоматически, либо скачайте его заранее.
            </span>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busyKey !== null}
              onClick={() => void handleDownloadSidecar("xray")}
            >
              {busyKey === "sidecar_xray" ? "Загрузка xray.exe…" : "Скачать xray.exe"}
            </button>
          </div>
        )}

        <div className="profile-grid">
          {profiles.map((p) => {
            const isBuiltin =
              p.id === "public-pool" || p.id === "smart-dns-only" || p.id === "direct";
            const isXrayKind = XRAY_KIND_LABELS.has(p.kind_label.toLowerCase());
            return (
              <div key={p.id} className={`profile-card${p.active ? " active" : ""}`}>
                <div className="toolbar">
                  <strong style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{p.name}</strong>
                  {p.active && <span className="pill pill-success">Активен</span>}
                </div>
                <div className="toolbar-group" style={{ gap: 6 }}>
                  <span className="pill pill-accent">{p.kind_label}</span>
                  {p.transport && <span className="pill">{p.transport}</span>}
                  {p.security && <span className="pill">{p.security}</span>}
                  {p.has_secret && <span className="pill">DPAPI</span>}
                  {p.last_country && (
                    <span className="pill">{formatCountryBadge(p.last_country)}</span>
                  )}
                  {p.last_latency_ms !== null && (
                    <span className="pill">{formatLatency(p.last_latency_ms)}</span>
                  )}
                </div>
                {p.host && (
                  <div className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>
                    {p.host}:{p.port ?? ""}
                    {p.sni ? ` · SNI: ${p.sni}` : ""}
                  </div>
                )}
                <div className="toolbar-group" style={{ marginTop: "auto", paddingTop: 4 }}>
                  <button
                    type="button"
                    className={`btn btn-sm ${p.active ? "btn-success" : "btn-primary"}`}
                    disabled={busyKey !== null || p.active}
                    onClick={async () => {
                      setBusyKey(`act_${p.id}`);
                      try {
                        await activateProfile(p.id);
                        await onRefreshAll();
                        onNotify("success", `Профиль «${p.name}» активирован.`);
                      } catch (err) {
                        onNotify("error", String(err));
                      } finally {
                        setBusyKey(null);
                      }
                    }}
                  >
                    {p.active
                      ? "Выбран"
                      : busyKey === `act_${p.id}`
                        ? isXrayKind && !xrayReady
                          ? "Загрузка Xray…"
                          : "Активация…"
                        : "Активировать"}
                  </button>
                  {!isBuiltin && (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => openEditProfile(p)}
                      >
                        Изменить
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={busyKey !== null}
                        onClick={async () => {
                          setBusyKey(`del_${p.id}`);
                          try {
                            await deleteProfile(p.id);
                            await onRefreshAll();
                            onNotify("info", `Профиль «${p.name}» удалён.`);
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
              </div>
            );
          })}
        </div>
      </section>

      {/* Section 2: Split-Tunnel Routing Modes & DPI Bypass */}
      <div className="grid-2">
        <section className="card">
          <h2 className="card-title">Режимы маршрутизации (Split-Tunnel)</h2>
          <p className="card-subtitle">
            Обычный интернет, локальная сеть и российские домены (.ru/.su/.рф) всегда идут напрямую.
          </p>

          <div className="switch-card">
            <div className="switch-card-info">
              <span className="switch-card-title">Селективный PAC Windows</span>
              <span className="switch-card-desc">
                Записывает WinINET <span className="mono">AutoConfigURL</span> на локальный{" "}
                <span className="mono">http://127.0.0.1:{state.route.bridge_port}/proxy.pac</span>.
                Браузеры и системные клиенты отправляют через прокси только ИИ-домены.
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={state.route.windows_pac_enabled}
              aria-label="Селективный PAC Windows"
              className={`toggle${state.route.windows_pac_enabled ? " on" : ""}`}
              disabled={busyKey !== null}
              onClick={async () => {
                setBusyKey("pac");
                try {
                  const enabled = await toggleWindowsPac(!state.route.windows_pac_enabled);
                  await onRefreshAll();
                  onNotify(
                    "success",
                    enabled
                      ? "Селективный PAC Windows включён."
                      : "Селективный PAC Windows отключён.",
                  );
                } catch (err) {
                  onNotify("error", String(err));
                } finally {
                  setBusyKey(null);
                }
              }}
            />
          </div>

          <div className="switch-card">
            <div className="switch-card-info">
              <span className="switch-card-title">
                Split-Tunnel Wintun (Fake-IP 198.18.0.0/15 — остальной интернет напрямую)
              </span>
              <span className="switch-card-desc">
                Перехватывает только ИИ-домены через виртуальный адаптер (подходит для CLI, Go/Rust
                и MSIX-приложений, игнорирующих системный прокси). Маршрут <span className="mono">0.0.0.0/0</span>{" "}
                не создаётся — остальной интернет, игры и RU-сайты работают на 100% напрямую.
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={state.route.split_wintun_enabled}
              aria-label="Split-Tunnel Wintun"
              className={`toggle${state.route.split_wintun_enabled ? " on" : ""}`}
              disabled={busyKey !== null}
              onClick={async () => {
                setBusyKey("wintun");
                try {
                  const enabled = await toggleSplitWintun(!state.route.split_wintun_enabled);
                  await onRefreshAll();
                  onNotify(
                    "success",
                    enabled
                      ? "Split-Tunnel Wintun (Fake-IP 198.18.0.0/15) включён."
                      : "Split-Tunnel Wintun отключён.",
                  );
                } catch (err) {
                  onNotify("error", String(err));
                } finally {
                  setBusyKey(null);
                }
              }}
            />
          </div>
        </section>

        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">DPI-обход</h2>
              <p className="card-subtitle">
                Встроенная фрагментация TLS/TCP в userspace без прав администратора или внешний
                пакетный режим WinDivert.
              </p>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busyKey !== null}
              onClick={() => void handleProbeDpi()}
            >
              {busyKey === "dpi_probe" ? "Подбор…" : "Подобрать стратегию"}
            </button>
          </div>

          <div className="grid-form">
            <div className="field">
              <label htmlFor="dpi-strategy-select">Стратегия</label>
              <select
                id="dpi-strategy-select"
                className="select"
                value={dpiMode}
                onChange={(e) => setDpiMode(e.target.value as DpiStrategy["mode"])}
              >
                <option value="auto_combo">AutoCombo (рекомендуется)</option>
                <option value="tls_record_split">TLS Record Split</option>
                <option value="tls_record_multi_chunk">TLS Multi-Chunk</option>
                <option value="tcp_multi_split">TCP Multi-Split</option>
                <option value="off">Выкл</option>
                <option value="external_packet_engine" disabled>
                  External Packet Engine (WinDivert — недоступно в v1)
                </option>
              </select>
            </div>

            {dpiMode === "tls_record_multi_chunk" && (
              <div className="field">
                <label htmlFor="dpi-chunk-size">Размер фрагмента (байт)</label>
                <input
                  id="dpi-chunk-size"
                  type="number"
                  min={4}
                  max={256}
                  className="input"
                  value={dpiChunkSize}
                  onChange={(e) => setDpiChunkSize(Number(e.target.value))}
                />
              </div>
            )}

            {dpiMode === "tcp_multi_split" && (
              <div className="field">
                <label htmlFor="dpi-delay-ms">Пауза между сегментами (мс)</label>
                <input
                  id="dpi-delay-ms"
                  type="number"
                  min={0}
                  max={50}
                  className="input"
                  value={dpiDelayMs}
                  onChange={(e) => setDpiDelayMs(Number(e.target.value))}
                />
              </div>
            )}

            {dpiMode === "external_packet_engine" && (
              <div className="field">
                <label htmlFor="dpi-preset">Пресет WinDivert (winws.exe)</label>
                <select
                  id="dpi-preset"
                  className="select mono"
                  value={dpiPreset === "fake" ? "fake" : "multisplit"}
                  onChange={(e) => setDpiPreset(e.target.value)}
                  disabled
                >
                  <option value="multisplit">multisplit</option>
                  <option value="fake">fake</option>
                </select>
                <span className="card-subtitle">
                  Недоступно в v1: внешний бинарник winws.exe не закреплён (unpinned) в релизе.
                  Используйте встроенные userspace-стратегии выше.
                </span>
              </div>
            )}
          </div>

          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busyKey !== null || dpiMode === "external_packet_engine"}
              onClick={() => void handleApplyDpiStrategy()}
            >
              Применить стратегию
            </button>
            <span className="pill">
              Сейчас: {formatDpiStrategy(state.route.dpi_strategy)}
            </span>
          </div>

          {dpiProbeReport && (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Стратегия</th>
                    <th>Статус</th>
                    <th>Задержка</th>
                  </tr>
                </thead>
                <tbody>
                  {dpiProbeReport.results.map((r) => (
                    <tr key={r.label}>
                      <td>{r.label}</td>
                      <td>
                        <span className={`pill ${r.success ? "pill-success" : "pill-danger"}`}>
                          {r.success ? "Работает" : r.error ?? "Ошибка"}
                        </span>
                      </td>
                      <td className="mono">{formatLatency(r.latency_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Section 3: Public Tunnels Multi-Source Scanner */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Публичные туннели (многоисточниковый сканер)</h2>
            <p className="card-subtitle">
              Источников в списке: {state.public_sources.length}. Трёхэтапная проверка (TCP →
              Handshake → ИИ-сервис + гео-проверка страны выхода).
            </p>
          </div>
          <div className="toolbar-group">
            <select
              aria-label="Сервис для проверки публичных туннелей"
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
              disabled={busyKey !== null}
              onClick={() => void handleScanTunnels(false)}
            >
              {busyKey === "scan_tunnels" ? "Поиск…" : "Найти быстрые туннели"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={busyKey !== null}
              onClick={() => void handleScanTunnels(true)}
            >
              Обновить с нуля
            </button>
          </div>
        </div>

        {(busyKey === "scan_tunnels" || tunnelScanProgress) && (
          <div className="progress-strip" role="status" aria-live="polite">
            <div className="toolbar" style={{ fontSize: 12 }}>
              <span>
                Этап: <strong>{tunnelScanProgress?.stage ?? "Загрузка списков"}</strong>
              </span>
              <span className="mono">
                Загружено: {tunnelScanProgress?.fetched ?? 0} · TCP:{" "}
                {tunnelScanProgress?.tcp_alive ?? 0} · Проверено:{" "}
                {tunnelScanProgress?.verified ?? 0} · Лучший:{" "}
                {formatLatency(tunnelScanProgress?.best_ms)}
              </span>
            </div>
            <div className="progress-bar-track">
              <div
                className={`progress-bar-fill${busyKey === "scan_tunnels" ? " indeterminate" : ""}`}
                style={busyKey === "scan_tunnels" ? undefined : { width: "100%" }}
              />
            </div>
          </div>
        )}

        {sortedTunnels.length > 0 && (
          <>
            <div className="toolbar">
              <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                Найдено: {sortedTunnels.length}
              </span>
              <div className="segmented">
                <button
                  type="button"
                  className={`segmented-btn${tunnelSort === "latency" ? " active" : ""}`}
                  onClick={() => setTunnelSort("latency")}
                >
                  По пингу
                </button>
                <button
                  type="button"
                  className={`segmented-btn${tunnelSort === "country" ? " active" : ""}`}
                  onClick={() => setTunnelSort("country")}
                >
                  По стране
                </button>
                <button
                  type="button"
                  className={`segmented-btn${tunnelSort === "protocol" ? " active" : ""}`}
                  onClick={() => setTunnelSort("protocol")}
                >
                  По протоколу
                </button>
              </div>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Протокол</th>
                    <th>Адрес</th>
                    <th>Страна</th>
                    <th>Задержка</th>
                    <th>Действие</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedTunnels.map((t) => (
                    <tr key={t.uri}>
                      <td>
                        <span className="pill pill-accent">{t.protocol.toUpperCase()}</span>
                      </td>
                      <td className="mono">{t.uri}</td>
                      <td>
                        <span className="pill">{formatCountryBadge(t.country)}</span>
                      </td>
                      <td className="mono">{formatLatency(t.latency_ms)}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busyKey !== null}
                          onClick={async () => {
                            setBusyKey(`use_${t.uri}`);
                            try {
                              const id = await importProfileUri(t.uri);
                              await activateProfile(id);
                              await onRefreshAll();
                              onNotify("success", `Туннель ${t.uri} импортирован и активирован.`);
                            } catch (err) {
                              onNotify("error", String(err));
                            } finally {
                              setBusyKey(null);
                            }
                          }}
                        >
                          Использовать
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>

      {/* Section 4: Collapsible Advanced Settings */}
      <section className="card">
        <button
          type="button"
          className="collapsible-trigger"
          aria-expanded={advancedOpen}
          onClick={() => setAdvancedOpen((v) => !v)}
        >
          <span>Дополнительные настройки (правила доменов, расширение браузера, sidecars)</span>
          <span>{advancedOpen ? "▲" : "▼"}</span>
        </button>

        {advancedOpen && (
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            {/* Sidecars */}
            <div>
              <h3 style={{ margin: "0 0 8px", fontSize: 14 }}>
                Вспомогательные компоненты (проверка SHA-256)
              </h3>
              <div className="grid-2">
                {state.sidecars.map((sc) => (
                  <div key={sc.id} className="switch-card">
                    <div className="switch-card-info">
                      <span className="switch-card-title">
                        {sc.file_name} <span className="pill">{sc.version}</span>
                      </span>
                      <span className="switch-card-desc mono" style={{ wordBreak: "break-all" }}>
                        {sc.path}
                      </span>
                      <div className="toolbar-group" style={{ marginTop: 4 }}>
                        {sc.installed ? (
                          <span className={`pill ${sc.verified ? "pill-success" : "pill-danger"}`}>
                            {sc.verified ? "Установлен · SHA-256 OK" : "Хеш не совпадает"}
                          </span>
                        ) : (
                          <span className="pill pill-warn">Не установлен</span>
                        )}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busyKey !== null}
                      onClick={() => void handleDownloadSidecar(sc.kind)}
                    >
                      {busyKey === `sidecar_${sc.kind}`
                        ? "Загрузка…"
                        : sc.installed && sc.verified
                          ? "Перепроверить"
                          : "Скачать"}
                    </button>
                  </div>
                ))}
              </div>
            </div>

            {/* Browser Extension & Proxy Env */}
            <div className="grid-2">
              <div className="switch-card">
                <div className="switch-card-info">
                  <span className="switch-card-title">Расширение для браузера (Manifest V3)</span>
                  <span className="switch-card-desc">
                    Экспортирует папку расширения для Chrome/Edge/Brave с селективным проксированием
                    только ИИ-доменов.
                  </span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busyKey !== null}
                  onClick={async () => {
                    setBusyKey("ext");
                    try {
                      const dir = await exportBrowserExtension();
                      onNotify("success", `Расширение экспортировано в: ${dir}`);
                    } catch (err) {
                      onNotify("error", String(err));
                    } finally {
                      setBusyKey(null);
                    }
                  }}
                >
                  Экспортировать
                </button>
              </div>

              <div className="switch-card">
                <div className="switch-card-info">
                  <span className="switch-card-title">Переменные среды прокси Windows</span>
                  <span className="switch-card-desc">
                    Записывает пользовательские <span className="mono">HTTP_PROXY</span> /{" "}
                    <span className="mono">HTTPS_PROXY</span> в{" "}
                    <span className="mono">HKCU\Environment</span>.
                  </span>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={state.route.windows_proxy_env_enabled}
                  aria-label="Переменные среды прокси Windows"
                  className={`toggle${state.route.windows_proxy_env_enabled ? " on" : ""}`}
                  disabled={busyKey !== null}
                  onClick={async () => {
                    setBusyKey("env");
                    try {
                      const enabled = await toggleWindowsProxyEnv(
                        !state.route.windows_proxy_env_enabled,
                      );
                      await onRefreshAll();
                      onNotify(
                        "success",
                        enabled
                          ? "Пользовательские переменные прокси Windows записаны."
                          : "Переменные прокси Windows очищены.",
                      );
                    } catch (err) {
                      onNotify("error", String(err));
                    } finally {
                      setBusyKey(null);
                    }
                  }}
                />
              </div>
            </div>

            {/* Domain Rules & Direct Bypass */}
            <div className="grid-2">
              <div className="field">
                <label htmlFor="rules-ai">ИИ-домены (через прокси/туннель, по строке)</label>
                <textarea
                  id="rules-ai"
                  className="textarea"
                  value={aiDomainsText}
                  onChange={(e) => setAiDomainsText(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="rules-direct">
                  Исключения DIRECT (всегда напрямую — RU/LAN/локальные)
                </label>
                <textarea
                  id="rules-direct"
                  className="textarea"
                  value={directBypassText}
                  onChange={(e) => setDirectBypassText(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="rules-custom-proxy">
                  Пользовательские домены для прокси (exact: / keyword: / суффикс)
                </label>
                <textarea
                  id="rules-custom-proxy"
                  className="textarea"
                  value={customProxyDomainsText}
                  onChange={(e) => setCustomProxyDomainsText(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="rules-smart-dns">Домены Smart DNS (без прокси)</label>
                <textarea
                  id="rules-smart-dns"
                  className="textarea"
                  value={smartDnsDomainsText}
                  onChange={(e) => setSmartDnsDomainsText(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="rules-countries">
                  Запрещённые страны выхода (ISO-коды через запятую)
                </label>
                <input
                  id="rules-countries"
                  className="input mono"
                  value={blockedCountriesText}
                  onChange={(e) => setBlockedCountriesText(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="rules-wintun-exes">
                  Фильтр .exe для Split-Tunnel Wintun (пусто = все приложения на ИИ-доменах)
                </label>
                <textarea
                  id="rules-wintun-exes"
                  className="textarea"
                  placeholder="codex.exe&#10;claude.exe"
                  value={wintunExesText}
                  onChange={(e) => setWintunExesText(e.target.value)}
                />
              </div>
            </div>

            <div className="field">
              <label htmlFor="rules-public-sources">URL-источники публичных прокси</label>
              <textarea
                id="rules-public-sources"
                className="textarea"
                value={publicSourcesText}
                onChange={(e) => setPublicSourcesText(e.target.value)}
              />
            </div>

            <div className="toolbar-group">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyKey !== null}
                onClick={() => void handleSaveAdvanced()}
              >
                {busyKey === "save_rules" ? "Сохранение…" : "Сохранить правила маршрутизации"}
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Structured VLESS / Private Proxy Editor Modal */}
      {editorOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Редактор профиля прокси"
          onClick={(e) => {
            if (e.target === e.currentTarget) setEditorOpen(false);
          }}
        >
          <div className="modal" style={{ width: "min(640px, 100%)" }}>
            <div className="modal-header">
              <h3 className="modal-title">
                {editingId ? "Изменить профиль" : "Новый профиль подключения"}
              </h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setEditorOpen(false)}
              >
                ✕
              </button>
            </div>

            {editingHasSecret && (
              <div className="inline-alert">
                Секрет профиля сохранён в DPAPI и не отображается. Оставьте поля секретов пустыми,
                чтобы сохранить текущий ключ/пароль, или введите новые данные для замены.
              </div>
            )}

            <div className="grid-form">
              <div className="field">
                <label htmlFor="prof-name">Название</label>
                <input
                  id="prof-name"
                  className="input"
                  placeholder="Например, NL VLESS Reality"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="prof-proto">Протокол</label>
                <select
                  id="prof-proto"
                  className="select"
                  value={editorProtocol}
                  onChange={(e) => setEditorProtocol(e.target.value as EditorProtocol)}
                >
                  <option value="vless">VLESS (Xray: Reality / TLS / gRPC / XHTTP / WS)</option>
                  <option value="vmess">VMess (Xray URI)</option>
                  <option value="trojan">Trojan (Xray URI)</option>
                  <option value="ss">Shadowsocks (SIP002 URI)</option>
                  <option value="socks5">SOCKS5</option>
                  <option value="socks5h">SOCKS5h (удалённый DNS)</option>
                  <option value="socks5s">SOCKS5s (SOCKS5 поверх TLS)</option>
                  <option value="socks4">SOCKS4</option>
                  <option value="socks4a">SOCKS4a</option>
                  <option value="http">HTTP CONNECT</option>
                  <option value="https">HTTPS CONNECT (TLS)</option>
                </select>
              </div>
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={showEditorSecrets}
                onChange={(e) => setShowEditorSecrets(e.target.checked)}
              />
              <span>Показать вводимые секреты (UUID / pbk / пароль / URI)</span>
            </label>

            {editorProtocol === "vless" ? (
              <>
                <div className="grid-form">
                  <div className="field">
                    <label htmlFor="vless-host">Сервер (хост или IP)</label>
                    <input
                      id="vless-host"
                      className="input mono"
                      placeholder="vpn.example.com"
                      value={vless.host}
                      onChange={(e) => setVless((s) => ({ ...s, host: e.target.value }))}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="vless-port">Порт</label>
                    <input
                      id="vless-port"
                      type="number"
                      min={1}
                      max={65535}
                      className="input mono"
                      value={vless.port}
                      onChange={(e) => setVless((s) => ({ ...s, port: Number(e.target.value) }))}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="vless-uuid">UUID</label>
                    <input
                      id="vless-uuid"
                      type={showEditorSecrets ? "text" : "password"}
                      className="input mono"
                      placeholder={editingHasSecret ? "Сохранён в DPAPI" : "xxxxxxxx-xxxx-..."}
                      value={vless.uuid}
                      onChange={(e) => setVless((s) => ({ ...s, uuid: e.target.value }))}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="vless-transport">Транспорт</label>
                    <select
                      id="vless-transport"
                      className="select"
                      value={vless.transport}
                      onChange={(e) =>
                        setVless((s) => ({
                          ...s,
                          transport: e.target.value as VlessFormInput["transport"],
                        }))
                      }
                    >
                      <option value="tcp">TCP / XTLS-Vision</option>
                      <option value="xhttp">XHTTP / SplitHTTP</option>
                      <option value="grpc">gRPC</option>
                      <option value="ws">WebSocket (WS)</option>
                      <option value="httpupgrade">HTTPUpgrade</option>
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="vless-security">Безопасность</label>
                    <select
                      id="vless-security"
                      className="select"
                      value={vless.security}
                      onChange={(e) =>
                        setVless((s) => ({
                          ...s,
                          security: e.target.value as VlessFormInput["security"],
                        }))
                      }
                    >
                      <option value="reality">REALITY</option>
                      <option value="tls">TLS</option>
                      <option value="none">Нет</option>
                    </select>
                  </div>
                  {vless.transport === "tcp" &&
                    (vless.security === "tls" || vless.security === "reality") && (
                    <div className="field">
                      <label htmlFor="vless-flow">Flow</label>
                      <select
                        id="vless-flow"
                        className="select"
                        value={vless.flow}
                        onChange={(e) => setVless((s) => ({ ...s, flow: e.target.value }))}
                      >
                        <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                        <option value="xtls-rprx-vision-udp443">xtls-rprx-vision-udp443</option>
                        <option value="">Без flow</option>
                      </select>
                    </div>
                  )}
                </div>

                {(vless.security === "tls" || vless.security === "reality") && (
                  <div className="grid-form">
                    <div className="field">
                      <label htmlFor="vless-sni">SNI</label>
                      <input
                        id="vless-sni"
                        className="input mono"
                        value={vless.sni}
                        onChange={(e) => setVless((s) => ({ ...s, sni: e.target.value }))}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-fp">uTLS Fingerprint (fp)</label>
                      <select
                        id="vless-fp"
                        className="select"
                        value={vless.fp}
                        onChange={(e) => setVless((s) => ({ ...s, fp: e.target.value }))}
                      >
                        <option value="chrome">chrome</option>
                        <option value="firefox">firefox</option>
                        <option value="safari">safari</option>
                        <option value="edge">edge</option>
                        <option value="ios">ios</option>
                        <option value="android">android</option>
                        <option value="random">random</option>
                        <option value="randomized">randomized</option>
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="vless-alpn">ALPN</label>
                      <input
                        id="vless-alpn"
                        className="input mono"
                        placeholder="h2,http/1.1"
                        value={vless.alpn}
                        onChange={(e) => setVless((s) => ({ ...s, alpn: e.target.value }))}
                      />
                    </div>
                  </div>
                )}

                {vless.security === "reality" && (
                  <div className="grid-form">
                    <div className="field">
                      <label htmlFor="vless-pbk">Public Key (pbk) *</label>
                      <input
                        id="vless-pbk"
                        type={showEditorSecrets ? "text" : "password"}
                        className="input mono"
                        value={vless.pbk}
                        onChange={(e) => setVless((s) => ({ ...s, pbk: e.target.value }))}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-sid">Short ID (sid)</label>
                      <input
                        id="vless-sid"
                        type={showEditorSecrets ? "text" : "password"}
                        className="input mono"
                        value={vless.sid}
                        onChange={(e) => setVless((s) => ({ ...s, sid: e.target.value }))}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-spx">SpiderX (spx)</label>
                      <input
                        id="vless-spx"
                        className="input mono"
                        value={vless.spx}
                        onChange={(e) => setVless((s) => ({ ...s, spx: e.target.value }))}
                      />
                    </div>
                  </div>
                )}

                {vless.transport === "grpc" && (
                  <div className="grid-form">
                    <div className="field">
                      <label htmlFor="vless-grpc-svc">gRPC serviceName</label>
                      <input
                        id="vless-grpc-svc"
                        className="input mono"
                        value={vless.grpcServiceName}
                        onChange={(e) =>
                          setVless((s) => ({ ...s, grpcServiceName: e.target.value }))
                        }
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-grpc-mode">gRPC mode</label>
                      <select
                        id="vless-grpc-mode"
                        className="select"
                        value={vless.grpcMode}
                        onChange={(e) =>
                          setVless((s) => ({
                            ...s,
                            grpcMode: e.target.value as "gun" | "multi",
                          }))
                        }
                      >
                        <option value="gun">gun</option>
                        <option value="multi">multi</option>
                      </select>
                    </div>
                  </div>
                )}

                {(vless.transport === "xhttp" ||
                  vless.transport === "ws" ||
                  vless.transport === "httpupgrade") && (
                  <div className="grid-form">
                    <div className="field">
                      <label htmlFor="vless-path">Путь (path)</label>
                      <input
                        id="vless-path"
                        className="input mono"
                        placeholder="/xhttp"
                        value={vless.path}
                        onChange={(e) => setVless((s) => ({ ...s, path: e.target.value }))}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-host-hdr">Заголовок Host</label>
                      <input
                        id="vless-host-hdr"
                        className="input mono"
                        value={vless.hostHeader}
                        onChange={(e) => setVless((s) => ({ ...s, hostHeader: e.target.value }))}
                      />
                    </div>
                    {vless.transport === "xhttp" && (
                      <div className="field">
                        <label htmlFor="vless-xhttp-mode">Режим XHTTP</label>
                        <select
                          id="vless-xhttp-mode"
                          className="select"
                          value={vless.xhttpMode}
                          onChange={(e) =>
                            setVless((s) => ({
                              ...s,
                              xhttpMode: e.target.value as VlessFormInput["xhttpMode"],
                            }))
                          }
                        >
                          <option value="auto">auto</option>
                          <option value="packet-up">packet-up</option>
                          <option value="stream-up">stream-up</option>
                          <option value="stream-one">stream-one</option>
                        </select>
                      </div>
                    )}
                  </div>
                )}

                {vless.security === "tls" && (
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={vless.allowInsecure}
                      onChange={(e) =>
                        setVless((s) => ({ ...s, allowInsecure: e.target.checked }))
                      }
                    />
                    <span>Разрешить непроверяемый TLS-сертификат (allowInsecure — не рекомендуется)</span>
                  </label>
                )}
              </>
            ) : editorProtocol === "vmess" ||
              editorProtocol === "trojan" ||
              editorProtocol === "ss" ? (
              <div className="field">
                <label htmlFor="raw-xray-uri">Полная ссылка {editorProtocol}://</label>
                <input
                  id="raw-xray-uri"
                  type={showEditorSecrets ? "text" : "password"}
                  className="input mono"
                  placeholder={`${editorProtocol}://...`}
                  value={rawXrayUri}
                  onChange={(e) => setRawXrayUri(e.target.value)}
                />
              </div>
            ) : (
              <div className="grid-form">
                <div className="field">
                  <label htmlFor="proxy-host">Хост / IP</label>
                  <input
                    id="proxy-host"
                    className="input mono"
                    placeholder="proxy.example.com"
                    value={proxyHost}
                    onChange={(e) => setProxyHost(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="proxy-port">Порт</label>
                  <input
                    id="proxy-port"
                    type="number"
                    min={1}
                    max={65535}
                    className="input mono"
                    value={proxyPort}
                    onChange={(e) => setProxyPort(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="proxy-user">Логин (опционально)</label>
                  <input
                    id="proxy-user"
                    className="input mono"
                    placeholder={editingHasSecret ? "Сохранён в DPAPI" : ""}
                    value={proxyUser}
                    onChange={(e) => setProxyUser(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="proxy-pass">Пароль (опционально)</label>
                  <input
                    id="proxy-pass"
                    type={showEditorSecrets ? "text" : "password"}
                    className="input mono"
                    placeholder={editingHasSecret ? "Сохранён в DPAPI" : ""}
                    value={proxyPass}
                    onChange={(e) => setProxyPass(e.target.value)}
                  />
                </div>
              </div>
            )}

            {editorError && <div className="inline-alert danger">{editorError}</div>}

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyKey !== null}
                onClick={() => void handleSaveEditor()}
              >
                {busyKey === "save_profile" ? "Сохранение…" : "Сохранить профиль"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setEditorOpen(false)}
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
