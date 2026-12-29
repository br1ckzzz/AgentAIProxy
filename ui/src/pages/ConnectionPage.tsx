import { useEffect, useMemo, useState } from "react";
import {
  activateAndVerifyProfile,
  addSubscription,
  applyStrategyAndScan,
  autoRouteServiceGroup,
  deleteProfile,
  deleteSubscription,
  downloadSidecar,
  exportBrowserExtension,
  exportSettingsBundle,
  importProfileUri,
  importSettingsBundle,
  listSubscriptions,
  pickFile,
  pingAllProfiles,
  probeAndApplyDpi,
  probeServiceRoute,
  refreshSubscription,
  saveBridgePorts,
  saveProfile,
  saveRoutingRules,
  scanExternalVpnProxies,
  scanPublicTunnels,
  setBridgeConnected,
  setKillSwitch,
  setProxyAllForeign,
  setRoutePinned,
  setServiceRouteConfig,
  setServiceRouteOverride,
  toggleSplitWintun,
  toggleWindowsPac,
  toggleWindowsProxyEnv,
} from "../api/tauri";
import { HelpTip } from "../components/HelpTip";
import { AdvancedRoutingCard } from "../components/connection/AdvancedRoutingCard";
import { DpiBypassCard } from "../components/connection/DpiBypassCard";
import {
  type EditorProtocol,
  ProfileEditorModal,
} from "../components/connection/ProfileEditorModal";
import { PublicTunnelsCard } from "../components/connection/PublicTunnelsCard";
import { ServiceRoutesCard } from "../components/connection/ServiceRoutesCard";
import type {
  ActionRouteResult,
  AiService,
  AiServiceGroup,
  AppEntry,
  AppStateSnapshot,
  AutoRouteProgress,
  DnsServerConfig,
  DpiProbeReportView,
  DpiStrategy,
  NodeStabilityEntry,
  ProfilePingResult,
  ProxyProfileView,
  ScanProgress,
  ServiceRouteStatusEntry,
  SidecarKind,
  SubscriptionView,
  VerifiedTunnel,
} from "../types/backend";
import { humanizeError } from "../utils/humanizeError";
import {
  buildVlessUriFromForm,
  extractUrisFromPaste,
  formatCountryBadge,
  formatDomainRulesText,
  formatLatency,
  formatNodeStability,
  formatProbeFailureKind,
  formatRouteTier,
  hasVlessConnectionParamsChanged,
  isBuiltInWarpProfile,
  parseDomainRulesText,
  parseLinesOrCsv,
  type VlessFormInput,
} from "../utils/uiHelpers";

interface ConnectionPageProps {
  state: AppStateSnapshot;
  profiles: ProxyProfileView[];
  dnsServers?: DnsServerConfig[];
  apps?: AppEntry[];
  selectedService: AiService;
  onSelectService: (service: AiService) => void;
  autoApplyLaunch: boolean;
  onChangeAutoApplyLaunch: (enabled: boolean) => void;
  globalBusy?: boolean;
  autoRouteProgress: AutoRouteProgress | null;
  onClearAutoRouteProgress: () => void;
  tunnelScanProgress: ScanProgress | null;
  onClearTunnelScanProgress?: () => void;
  onRefreshApps: () => Promise<void>;
  onRefreshAll: () => Promise<void>;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
}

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
  dnsServers,
  apps,
  selectedService,
  onSelectService,
  autoApplyLaunch,
  onChangeAutoApplyLaunch,
  globalBusy,
  autoRouteProgress,
  onClearAutoRouteProgress,
  tunnelScanProgress,
  onClearTunnelScanProgress,
  onRefreshApps,
  onRefreshAll,
  onNotify,
}: ConnectionPageProps) {
  const [pasteUri, setPasteUri] = useState("");
  const [showPasteSecret, setShowPasteSecret] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const isBusy = busyKey !== null || Boolean(globalBusy);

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
  const [lastActionResult, setLastActionResult] = useState<ActionRouteResult | null>(null);

  // Public tunnels
  const [tunnels, setTunnels] = useState<VerifiedTunnel[]>([]);
  const [tunnelSort, setTunnelSort] = useState<"latency" | "country" | "protocol">("latency");
  const [confirmSecretExportOpen, setConfirmSecretExportOpen] = useState(false);

  // Subscriptions, profiles accordion & bulk TCP ping
  const [subscriptions, setSubscriptions] = useState<SubscriptionView[]>([]);
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [pingResults, setPingResults] = useState<Record<string, ProfilePingResult>>({});
  const [probingServiceGroup, setProbingServiceGroup] = useState<AiServiceGroup | null>(null);
  const [autoRoutingServiceGroup, setAutoRoutingServiceGroup] = useState<AiServiceGroup | null>(
    null,
  );
  const [probedServiceStatuses, setProbedServiceStatuses] = useState<
    Partial<Record<AiServiceGroup, ServiceRouteStatusEntry>>
  >({});
  const [profilesExpandedOverride, setProfilesExpandedOverride] = useState<boolean | null>(null);
  const [profileSearch, setProfileSearch] = useState("");

  // Collapsible Advanced settings
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [advancedDirty, setAdvancedDirty] = useState(false);
  const [portsDirty, setPortsDirty] = useState(false);
  const [prefHttpPort, setPrefHttpPort] = useState(
    String(state.preferred_bridge_port ?? 18080),
  );
  const [prefSocksPort, setPrefSocksPort] = useState(
    String(state.preferred_socks_port ?? 18081),
  );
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
    if (advancedDirty) return;
    setAiDomainsText(formatDomainRulesText(state.routing.ai_domains));
    setCustomProxyDomainsText(formatDomainRulesText(state.routing.custom_proxy_domains));
    setSmartDnsDomainsText(formatDomainRulesText(state.routing.smart_dns_domains));
    setDirectBypassText(formatDomainRulesText(state.routing.direct_bypass_domains));
    setBlockedCountriesText(state.blocked_countries.join(", "));
    setWintunExesText((state.wintun_allowed_exes ?? []).join("\n"));
    setPublicSourcesText(state.public_sources.join("\n"));
  }, [
    advancedDirty,
    state.routing,
    state.blocked_countries,
    state.wintun_allowed_exes,
    state.public_sources,
  ]);

  useEffect(() => {
    if (portsDirty) return;
    setPrefHttpPort(String(state.preferred_bridge_port ?? 18080));
    setPrefSocksPort(String(state.preferred_socks_port ?? 18081));
  }, [portsDirty, state.preferred_bridge_port, state.preferred_socks_port]);

  useEffect(() => {
    if (!editorOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && busyKey === null) {
        setEditorOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [editorOpen, busyKey]);

  useEffect(() => {
    let cancelled = false;
    void listSubscriptions()
      .then((list) => {
        if (!cancelled) setSubscriptions(list);
      })
      .catch(() => {
        // Ignore preview or transient hydration failures
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handlePingAllProfiles = async () => {
    setBusyKey("ping_all");
    try {
      const results = await pingAllProfiles();
      const map: Record<string, ProfilePingResult> = {};
      let okCount = 0;
      for (const r of results) {
        map[r.profile_id] = r;
        if (r.ok) okCount += 1;
      }
      setPingResults(map);
      await onRefreshAll();
      onNotify(
        okCount > 0 ? "success" : "warn",
        `Проверка узлов завершена: доступны ${okCount} из ${results.length}.`,
      );
    } catch (err) {
      onNotify("error", `Ошибка проверки узлов: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleScanExternalVpnProxies = async () => {
    setBusyKey("scan_external");
    try {
      const res = await scanExternalVpnProxies();
      await onRefreshAll();
      if (res.discovered.length === 0) {
        onNotify(
          "info",
          "Работающие локальные VPN-клиенты (Happ, v2rayN, Hiddify, Mihomo / Clash, sing-box, Xray) не обнаружены.",
        );
      } else {
        onNotify(
          "success",
          `Найдено локальных VPN-прокси: ${res.discovered.length} (+${res.added_count} добавлено, ${res.updated_count} обновлено).`,
        );
      }
    } catch (err) {
      onNotify("error", `Ошибка поиска VPN-клиентов: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddSubscription = async () => {
    const name = subName.trim();
    const url = subUrl.trim();
    if (!name || !url) {
      onNotify("warn", "Укажите название и HTTPS-ссылку подписки.");
      return;
    }
    setBusyKey("sub_add");
    try {
      const res = await addSubscription(name, url);
      setSubName("");
      setSubUrl("");
      setSubscriptions(await listSubscriptions());
      await onRefreshAll();
      onNotify(
        "success",
        `Подписка «${res.subscription.name}» добавлена (импортировано узлов: ${res.imported_count}).`,
      );
    } catch (err) {
      onNotify("error", `Ошибка подписки: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleRefreshSubscription = async (subId: string) => {
    setBusyKey(`sub_ref_${subId}`);
    try {
      const res = await refreshSubscription(subId);
      setSubscriptions(await listSubscriptions());
      await onRefreshAll();
      onNotify(
        "success",
        `Подписка «${res.subscription.name}» обновлена (узлов: ${res.imported_count}).`,
      );
    } catch (err) {
      try {
        setSubscriptions(await listSubscriptions());
      } catch {
        // Keep current subscriptions if refresh also fails
      }
      onNotify("error", `Не удалось обновить подписку: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteSubscription = async (subId: string) => {
    setBusyKey(`sub_del_${subId}`);
    try {
      await deleteSubscription(subId, true);
      setSubscriptions(await listSubscriptions());
      await onRefreshAll();
      onNotify("info", "Подписка и связанные с ней узлы удалены.");
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const isLinux = state.platform === "linux";

  const handleExportBundle = async (includeSecrets: boolean) => {
    setBusyKey(includeSecrets ? "export_secrets" : "export_safe");
    setConfirmSecretExportOpen(false);
    try {
      const path = await exportSettingsBundle(includeSecrets, null);
      onNotify(
        "success",
        includeSecrets
          ? `Файл настроек (с секретами) сохранён: ${path}`
          : `Файл настроек (без секретов) сохранён: ${path}`,
      );
    } catch (err) {
      onNotify("error", `Не удалось экспортировать настройки: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleImportBundle = async () => {
    setBusyKey("import_bundle");
    try {
      const picked = await pickFile("any");
      if (!picked) return;
      const rep = await importSettingsBundle(picked);
      await onRefreshAll();
      onNotify(
        "success",
        `Импорт завершён: добавлено профилей ${rep.imported_profiles}, обновлено ${rep.updated_profiles}, доменов ${rep.imported_domains}${rep.included_secrets ? " (с секретами)" : ""}.`,
      );
    } catch (err) {
      onNotify("error", `Не удалось импортировать файл настроек: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveBridgePorts = async () => {
    const httpNum = Number(prefHttpPort.trim());
    const socksNum = Number(prefSocksPort.trim());
    if (
      !Number.isInteger(httpNum) ||
      httpNum < 1024 ||
      httpNum > 65535 ||
      !Number.isInteger(socksNum) ||
      socksNum < 1024 ||
      socksNum > 65535
    ) {
      onNotify("warn", "Укажите порты в диапазоне 1024–65535.");
      return;
    }
    if (httpNum === socksNum) {
      onNotify("warn", "Порты HTTP и SOCKS5 должны отличаться.");
      return;
    }
    setBusyKey("save_ports");
    try {
      await saveBridgePorts(httpNum, socksNum);
      setPortsDirty(false);
      await onRefreshAll();
      onNotify(
        "success",
        `Порты ${httpNum} (HTTP) и ${socksNum} (SOCKS5) сохранены — применятся после перезапуска приложения.`,
      );
    } catch (err) {
      onNotify("error", `Ошибка сохранения портов: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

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
    else if (label.includes("amneziawg") || label.includes("wireguard")) proto = "amneziawg";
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
      onNotify(
        "warn",
        "Вставьте ссылку профиля (vpn://, amneziawg://, vless://, vmess://, trojan://, ss://, socks5://, http://), строку ip:port:user:pass, WireGuard .conf или base64-подписку.",
      );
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
        editorProtocol === "amneziawg" ||
        editorProtocol === "vmess" ||
        editorProtocol === "trojan" ||
        editorProtocol === "ss"
      ) {
        if (!editingId && !rawXrayUri.trim()) {
          setEditorError(
            editorProtocol === "amneziawg"
              ? "Вставьте ссылку vpn://, amneziawg:// или конфиг [Interface]/[Peer]."
              : `Вставьте полную ссылку ${editorProtocol}:// для сохранения профиля.`,
          );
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
      onNotify(
        "success",
        isLinux
          ? `Профиль «${name}» сохранён (секреты зашифрованы локально через ChaCha20).`
          : `Профиль «${name}» сохранён (секреты зашифрованы через DPAPI).`,
      );
    } catch (err) {
      setEditorError(humanizeError(err).explanation);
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

  const finishRouteAction = async (res: ActionRouteResult) => {
    setLastActionResult(res);
    if (res.dpi_report) {
      setDpiProbeReport(res.dpi_report);
    }
    setDpiMode(res.route.dpi_strategy.mode);
    await onRefreshAll();
    if (res.launch_prep && res.launch_prep.configured_apps.length > 0) {
      await onRefreshApps();
    }
    onNotify(res.probe.ok ? "success" : "warn", res.summary_message);
  };

  const handleApplyDpiStrategy = async () => {
    setBusyKey("dpi_set");
    setLastActionResult(null);
    setDpiProbeReport(null);
    try {
      const res = await applyStrategyAndScan(
        buildSelectedDpiStrategy(),
        selectedService,
        autoApplyLaunch,
      );
      await finishRouteAction(res);
    } catch (err) {
      onNotify("error", `Не удалось применить и проверить стратегию: ${String(err)}`);
    } finally {
      setBusyKey(null);
      onClearAutoRouteProgress();
    }
  };

  const handleProbeDpi = async () => {
    setBusyKey("dpi_probe");
    setLastActionResult(null);
    setDpiProbeReport(null);
    try {
      const res = await probeAndApplyDpi(selectedService, autoApplyLaunch);
      await finishRouteAction(res);
    } catch (err) {
      onNotify("error", `Ошибка подбора стратегии: ${String(err)}`);
    } finally {
      setBusyKey(null);
      onClearAutoRouteProgress();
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
      onClearTunnelScanProgress?.();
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
      setAdvancedDirty(false);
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
  const AWG_KIND_LABELS = new Set(["amneziawg", "wireguard"]);
  const xraySidecar = state.sidecars.find((s) => s.kind === "xray");
  const xrayReady = Boolean(xraySidecar?.installed && xraySidecar?.verified);
  const hasXrayProfile = profiles.some((p) => XRAY_KIND_LABELS.has(p.kind_label.toLowerCase()));
  const wireproxySidecar = state.sidecars.find((s) => s.kind === "wireproxy");
  const wireproxyReady = Boolean(wireproxySidecar?.installed && wireproxySidecar?.verified);
  const hasAwgProfile = profiles.some((p) => AWG_KIND_LABELS.has(p.kind_label.toLowerCase()));

  const activeProfile = profiles.find((p) => p.active) ?? null;
  const otherProfiles = activeProfile ? profiles.filter((p) => p.id !== activeProfile.id) : profiles;
  const profilesExpanded = profilesExpandedOverride ?? profiles.length <= 3;
  const normalizedProfileQuery = profileSearch.trim().toLowerCase();
  const filteredOtherProfiles = normalizedProfileQuery
    ? otherProfiles.filter((p) => {
        const hay = [
          p.name,
          p.kind_label,
          p.transport ?? "",
          p.security ?? "",
          p.last_country ?? "",
          p.host ?? "",
        ]
          .join(" ")
          .toLowerCase();
        return hay.includes(normalizedProfileQuery);
      })
    : otherProfiles;

  const stabilityByProfileId = useMemo(() => {
    const map = new Map<string, NodeStabilityEntry>();
    for (const entry of state.node_stability ?? []) {
      map.set(entry.profile_id, entry);
    }
    return map;
  }, [state.node_stability]);

  const mergedServiceStatuses = useMemo(() => {
    const map = new Map<AiServiceGroup, ServiceRouteStatusEntry>();
    for (const s of state.service_route_statuses ?? []) {
      map.set(s.group, s);
    }
    for (const [grp, s] of Object.entries(probedServiceStatuses)) {
      if (s) map.set(grp as AiServiceGroup, s);
    }
    return Array.from(map.values());
  }, [state.service_route_statuses, probedServiceStatuses]);

  const handleProbeServiceGroup = async (group: AiServiceGroup) => {
    setProbingServiceGroup(group);
    try {
      const status = await probeServiceRoute(group);
      setProbedServiceStatuses((prev) => ({ ...prev, [group]: status }));
      await onRefreshAll();
      if (status.state === "healthy" || status.state === "smart_dns" || status.state === "following_main") {
        onNotify(
          "success",
          `Маршрут сервиса проверен (${status.profile_name}${
            status.latency_ms !== null && status.latency_ms !== undefined
              ? `, ${formatLatency(status.latency_ms)}`
              : ""
          }).`,
        );
      } else if (status.state === "degraded" || status.state === "failed") {
        onNotify(
          "warn",
          status.detail || `Маршрут сервиса (${status.profile_name}) не прошёл проверку.`,
        );
      }
    } catch (err) {
      onNotify("error", `Не удалось проверить маршрут сервиса: ${humanizeError(err).explanation}`);
    } finally {
      setProbingServiceGroup(null);
    }
  };

  const renderProfileCard = (p: ProxyProfileView, featured = false) => {
    const isBuiltInWarp = isBuiltInWarpProfile(p);
    const isBuiltin =
      p.id === "public-pool" ||
      p.id === "smart-dns-only" ||
      p.id === "direct" ||
      isBuiltInWarp;
    const kindLower = p.kind_label.toLowerCase();
    const isXrayKind = XRAY_KIND_LABELS.has(kindLower);
    const isAwgKind = AWG_KIND_LABELS.has(kindLower) || isBuiltInWarp;
    const stability = formatNodeStability(stabilityByProfileId.get(p.id));
    const metaParts = [
      isBuiltInWarp ? "Cloudflare WARP" : p.kind_label,
      p.transport,
      p.security,
      p.last_country ? formatCountryBadge(p.last_country) : null,
      p.last_latency_ms !== null ? formatLatency(p.last_latency_ms) : null,
      p.has_secret ? (isLinux ? "ChaCha20" : "DPAPI") : null,
    ].filter(Boolean);
    const ping = pingResults[p.id];

    return (
      <div
        key={p.id}
        className={`profile-card${p.active ? " active" : ""}${featured ? " profile-active-banner" : ""}`}
      >
        <div className="toolbar">
          <strong style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{p.name}</strong>
          <div className="toolbar-group" style={{ gap: 6 }}>
            {isBuiltInWarp && (
              <span className="pill pill-accent">AmneziaWG · Бесплатный</span>
            )}
            {stability && (
              <span className={`pill pill-${stability.tone}`} title={stability.title}>
                {stability.label}
              </span>
            )}
            {ping && (
              <span className={`pill ${ping.ok ? "pill-success" : "pill-danger"}`}>
                {ping.ok ? `TCP: ${ping.detail}` : "TCP: недоступен"}
              </span>
            )}
            {p.active && <span className="pill pill-success">Активен</span>}
          </div>
        </div>
        <div className="profile-meta-line" title={metaParts.join(" · ")}>
          {metaParts.join(" · ")}
        </div>
        {isBuiltInWarp && (
          <div style={{ fontSize: 11.5, color: "var(--muted)", lineHeight: 1.35 }}>
            Встроенный бесплатный туннель: 1-hop обход ТСПУ или автоматический 2-hop при геоблоке ИИ-сервисов.
          </div>
        )}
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
            disabled={isBusy}
            title={
              p.active
                ? "Проверить активный маршрут и обновить статус подключения"
                : undefined
            }
            onClick={async () => {
              setBusyKey(`act_${p.id}`);
              setLastActionResult(null);
              setDpiProbeReport(null);
              try {
                const res = await activateAndVerifyProfile(
                  p.id,
                  selectedService,
                  autoApplyLaunch,
                );
                await finishRouteAction(res);
              } catch (err) {
                onNotify("error", String(err));
              } finally {
                setBusyKey(null);
              }
            }}
          >
            {busyKey === `act_${p.id}`
              ? isXrayKind && !xrayReady
                ? "Загрузка Xray…"
                : isAwgKind && !wireproxyReady
                  ? "Загрузка wireproxy…"
                  : "Проверка…"
              : p.active
                ? "Проверить"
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
  };

  const prepSummaryParts: string[] = [];
  if (lastActionResult?.launch_prep) {
    if (lastActionResult.launch_prep.pac_enabled) {
      prepSummaryParts.push("✓ Селективный PAC включён");
    }
    if (lastActionResult.launch_prep.proxy_env_enabled) {
      prepSummaryParts.push("✓ Переменные среды прокси");
    }
    if (lastActionResult.launch_prep.extension_synced) {
      prepSummaryParts.push("✓ Расширение обновлено");
    }
    if (lastActionResult.launch_prep.wintun_enabled) {
      prepSummaryParts.push(
        isLinux ? "✓ Split-Tunnel TUN включён" : "✓ Split-Tunnel Wintun включён",
      );
    }
    if (lastActionResult.launch_prep.configured_apps.length > 0) {
      prepSummaryParts.push(
        `✓ Обновлены настроенные: ${lastActionResult.launch_prep.configured_apps.join(", ")}`,
      );
    }
    if (lastActionResult.launch_prep.pac_note) {
      prepSummaryParts.push(`⚠ PAC: ${lastActionResult.launch_prep.pac_note}`);
    }
    if (lastActionResult.launch_prep.proxy_env_note) {
      prepSummaryParts.push(`⚠ Proxy ENV: ${lastActionResult.launch_prep.proxy_env_note}`);
    }
    if (lastActionResult.launch_prep.wintun_note) {
      prepSummaryParts.push(`⚠ Split-TUN: ${lastActionResult.launch_prep.wintun_note}`);
    }
  }

  return (
    <div className="page-scroll">
      {lastActionResult && (
        <div className={`inline-alert ${lastActionResult.probe.ok ? "success" : "danger"}`}>
          <div className="toolbar" style={{ alignItems: "flex-start" }}>
            <div style={{ fontWeight: 600 }}>{lastActionResult.summary_message}</div>
            <button
              type="button"
              className="btn btn-sm"
              aria-label="Скрыть результат проверки"
              onClick={() => setLastActionResult(null)}
            >
              ✕
            </button>
          </div>
          {prepSummaryParts.length > 0 && (
            <div style={{ marginTop: 4, fontSize: 12 }}>{prepSummaryParts.join(" · ")}</div>
          )}
          {lastActionResult.launch_prep && lastActionResult.launch_prep.failed_apps.length > 0 && (
            <div style={{ marginTop: 4, fontSize: 12, color: "var(--warn)" }}>
              ⚠ Не удалось настроить приложения:{" "}
              {lastActionResult.launch_prep.failed_apps.join("; ")}
            </div>
          )}
          {lastActionResult.launch_prep &&
            lastActionResult.launch_prep.running_app_warnings.length > 0 && (
              <div style={{ marginTop: 4, fontSize: 12, color: "var(--warn)" }}>
                ⚠ Приложения уже запущены:{" "}
                {lastActionResult.launch_prep.running_app_warnings.join(", ")} — перезапустите их
                (или нажмите «Запустить через прокси»), чтобы применился новый прокси.
              </div>
            )}
          {lastActionResult.attempts.length > 0 && (
            <ul style={{ margin: "6px 0 0 18px", padding: 0, fontSize: 12 }}>
              {lastActionResult.attempts.map((a, idx) => (
                <li key={`${a.tier}_${a.candidate_label}_${idx}`} className="mono">
                  {a.ok ? "✓" : "✕"} [{formatRouteTier(a.tier)}] {a.candidate_label}: {a.detail}
                </li>
              ))}
            </ul>
          )}
          {lastActionResult.probe.details.length > 0 && (
            <ul style={{ margin: "6px 0 0 18px", padding: 0, fontSize: 12 }}>
              {lastActionResult.probe.details.map((d) => {
                const kindLabel = formatProbeFailureKind(d.failure_kind);
                return (
                  <li key={d.host} className="mono">
                    {d.ok ? "✓" : "✕"} {d.host}
                    {d.required === false ? " (опц.)" : ""}: {d.detail}
                    {!d.ok && kindLabel ? ` [${kindLabel}]` : ""} (
                    {formatLatency(d.latency_ms)})
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}

      {/* Section 1: Private & Xray Profiles */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title field-label-inline">
              <span>Профили подключения и протоколы</span>
              <HelpTip
                label="Как выбирать профиль подключения"
                text="Список маршрутов обхода. Личные ключи (VLESS, AmneziaWG, подписки, покупные прокси) работают быстрее и стабильнее; встроенные профили служат резервом."
              />
            </h2>
            <p className="card-subtitle">
              VLESS (Vision / REALITY / TLS / gRPC / XHTTP / WS), VMess, Trojan, Shadowsocks,
              HTTP/HTTPS и SOCKS4/5/5s.{" "}
              {isLinux
                ? "Секреты шифруются локально (ChaCha20)."
                : "Секреты шифруются через Windows DPAPI."}
            </p>
          </div>
          <div className="toolbar-group">
            <button
              type="button"
              className="btn"
              disabled={isBusy}
              onClick={() => void handleScanExternalVpnProxies()}
            >
              {busyKey === "scan_external" ? "Поиск VPN…" : "Найти VPN-клиенты"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={isBusy}
              onClick={() => void handlePingAllProfiles()}
            >
              {busyKey === "ping_all" ? "Проверка узлов…" : "Проверить все узлы"}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => openNewEditor("vless")}>
              + Новый VLESS / Прокси
            </button>
          </div>
        </div>

        <div className="field">
          <label htmlFor="quick-uri-paste" className="field-label-inline">
            <span>
              Быстрый импорт URI, покупного прокси, .conf или base64 (vless://, vpn://, ip:port:user:pass)
            </span>
            <HelpTip
              label="Поддерживаемые форматы импорта"
              text="Поддерживаются ссылки vless://, vmess://, trojan://, ss://, vpn://, amneziawg://, http://, socks5://, конфиги WireGuard (.conf) и строки из кабинетов прокси вида ip:port:user:pass, user:pass@ip:port или ip:port (по умолчанию HTTP; для SOCKS5 добавьте префикс socks5://)."
            />
          </label>
          <div className="input-with-btn">
            <input
              id="quick-uri-paste"
              type={showPasteSecret ? "text" : "password"}
              className="input mono"
              placeholder="vless://..., vpn://..., ip:port:user:pass, [Interface]... или base64"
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
              disabled={isBusy || !pasteUri.trim()}
              onClick={() => void handleImportPaste()}
            >
              {busyKey === "import" ? "Импорт…" : "Импортировать"}
            </button>
          </div>
        </div>

        <div className="field">
          <label htmlFor="sub-url-input">Подписки по URL (автоимпорт и обновление)</label>
          <div className="toolbar-group">
            <input
              aria-label="Название подписки"
              className="input"
              style={{ flex: "1 1 140px" }}
              placeholder="Название (например, MyVPN)"
              value={subName}
              onChange={(e) => setSubName(e.target.value)}
            />
            <input
              id="sub-url-input"
              className="input mono"
              style={{ flex: "2 1 260px" }}
              placeholder="https://example.com/sub"
              value={subUrl}
              onChange={(e) => setSubUrl(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={isBusy || !subName.trim() || !subUrl.trim()}
              onClick={() => void handleAddSubscription()}
            >
              {busyKey === "sub_add" ? "Загрузка…" : "Добавить и загрузить"}
            </button>
          </div>
          {subscriptions.length > 0 && (
            <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 8 }}>
              {subscriptions.map((sub) => (
                <div key={sub.id} className="switch-card" style={{ padding: "8px 12px" }}>
                  <div className="switch-card-info">
                    <span className="switch-card-title">
                      {sub.name}{" "}
                      <span className="pill">Узлов: {sub.last_node_count}</span>
                      {sub.last_error && (
                        <span className="pill pill-danger">Ошибка: {sub.last_error}</span>
                      )}
                    </span>
                    <span className="switch-card-desc mono">{sub.url_preview}</span>
                  </div>
                  <div className="toolbar-group">
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={isBusy}
                      onClick={() => void handleRefreshSubscription(sub.id)}
                    >
                      {busyKey === `sub_ref_${sub.id}` ? "Обновление…" : "Обновить"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={isBusy}
                      onClick={() => void handleDeleteSubscription(sub.id)}
                    >
                      Удалить
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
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

        {hasAwgProfile && !wireproxyReady && (
          <div className="inline-alert warn toolbar">
            <span>
              Для запуска AmneziaWG / WireGuard нужен{" "}
              <span className="mono">wireproxy.exe</span>: при нажатии «Активировать» он загрузится
              и проверится по SHA-256 автоматически, либо скачайте его заранее.
            </span>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busyKey !== null}
              onClick={() => void handleDownloadSidecar("wireproxy")}
            >
              {busyKey === "sidecar_wireproxy" ? "Загрузка wireproxy.exe…" : "Скачать wireproxy.exe"}
            </button>
          </div>
        )}

        {activeProfile && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 600, color: "var(--muted)" }}>
              Активный маршрут
            </span>
            {renderProfileCard(activeProfile, true)}
          </div>
        )}

        {otherProfiles.length > 0 && (
          <div className="profiles-accordion">
            <button
              type="button"
              className="collapsible-trigger"
              aria-expanded={profilesExpanded}
              onClick={() => setProfilesExpandedOverride(!profilesExpanded)}
            >
              <span>Все профили и подписки ({otherProfiles.length})</span>
              <span style={{ color: "var(--muted)", fontSize: 12 }}>
                {profilesExpanded ? "▾ Свернуть" : "▸ Раскрыть"}
              </span>
            </button>

            <div className={`profiles-accordion-body${profilesExpanded ? " open" : ""}`}>
              <div className="profiles-accordion-inner" hidden={!profilesExpanded}>
                <input
                  type="search"
                  className="input"
                  aria-label="Поиск профилей"
                  placeholder="Поиск по имени, стране или протоколу…"
                  value={profileSearch}
                  onChange={(e) => setProfileSearch(e.target.value)}
                />
                {filteredOtherProfiles.length === 0 ? (
                  <div className="empty-state">
                    По запросу «{profileSearch.trim()}» профили не найдены.
                  </div>
                ) : (
                  <div className="profile-grid">
                    {filteredOtherProfiles.map((p) => renderProfileCard(p, false))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Section 2: Split-Tunnel Routing Modes & DPI Bypass */}
      <div className="grid-2">
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Режимы маршрутизации (Split-Tunnel)</h2>
              <p className="card-subtitle">
                Обычный интернет (по умолчанию), локальная сеть и российские домены (.ru/.su/.рф)
                идут напрямую.
              </p>
            </div>
            <div className="toolbar-group">
              {state.route.bridge_paused && <span className="pill pill-danger">Отключён</span>}
              <button
                type="button"
                className={`btn btn-sm ${state.route.bridge_paused ? "btn-success" : "btn-danger"}`}
                disabled={isBusy}
                onClick={async () => {
                  const wantConnected = Boolean(state.route.bridge_paused);
                  setBusyKey("bridge_conn");
                  try {
                    const next = await setBridgeConnected(wantConnected);
                    await onRefreshAll();
                    onNotify(
                      wantConnected ? "success" : "info",
                      wantConnected
                        ? next.split_wintun_enabled
                          ? "Обход подключён (селективный PAC и Split-Tunnel TUN активны)."
                          : "Обход подключён (селективный PAC активен)."
                        : "Соединение с мостом остановлено — весь трафик идёт напрямую.",
                    );
                  } catch (err) {
                    onNotify("error", String(err));
                  } finally {
                    setBusyKey(null);
                  }
                }}
              >
                {busyKey === "bridge_conn"
                  ? state.route.bridge_paused
                    ? "Подключение…"
                    : "Отключение…"
                  : state.route.bridge_paused
                    ? "Подключить"
                    : "Отключить обход"}
              </button>
            </div>
          </div>

          {state.route.kill_switch_tripped && (
            <div className="inline-alert danger" role="alert" style={{ marginBottom: 12 }}>
              <strong>Kill Switch активирован:</strong> связь с зарубежным туннелем отсутствует
              или прервана. Запросы ИИ-агентов и зарубежных сайтов временно блокируются (HTTP 503),
              чтобы не засветить ваш реальный IP и локацию — открытые программы и чаты не
              закрываются. Нажмите «Подключить» или «Автоподбор маршрута» для возобновления.
            </div>
          )}

          <div className="switch-card">
            <div className="switch-card-info">
              <span className="switch-card-title field-label-inline">
                <span>Закрепить текущий маршрут (Pin Route)</span>
                <HelpTip
                  label="Зачем закреплять маршрут"
                  text="Фиксирует выбранный профиль: автоподбор и watchdog не переключат его на другой узел, пока вы не снимете закрепление."
                />
              </span>
              <span className="switch-card-desc">
                Блокирует автоподбор маршрута, автоподбор DPI и автоматический сброс на резервный
                маршрут, пока закрепление не снято или выбранный профиль не удалён.
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={Boolean(state.route.route_pinned)}
              aria-label="Закрепить текущий маршрут"
              className={`toggle${state.route.route_pinned ? " on" : ""}`}
              disabled={isBusy}
              onClick={async () => {
                setBusyKey("route_pinned");
                try {
                  const next = await setRoutePinned(!state.route.route_pinned);
                  await onRefreshAll();
                  onNotify(
                    next.route_pinned ? "info" : "success",
                    next.route_pinned
                      ? "Текущий маршрут закреплён."
                      : "Закрепление маршрута снято.",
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
              <span className="switch-card-title field-label-inline">
                <span>Kill Switch (защита от утечки IP без закрытия программ)</span>
                <HelpTip
                  label="Как работает Kill Switch"
                  text="Если туннель пропадёт, локальный мост остановит запросы к ИИ-доменам вместо отправки напрямую — ваш реальный IP не засветится, а программы не закроются."
                />
              </span>
              <span className="switch-card-desc">
                Если прокси или <span className="mono">xray.exe</span> оборвётся, мост и{" "}
                <span className="mono">proxy.pac</span> мгновенно заблокируют запросы ИИ-агентов
                вместо перехода на прямой IP — IDE и чаты останутся открыты и сохранят работу.{" "}
                <span className="mono">.ru</span> и локальная сеть продолжают работать напрямую.
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={Boolean(state.route.kill_switch_enabled)}
              aria-label="Kill Switch — защита от утечки IP"
              className={`toggle${state.route.kill_switch_enabled ? " on" : ""}`}
              disabled={isBusy}
              onClick={async () => {
                setBusyKey("kill_switch");
                try {
                  const next = await setKillSwitch(!state.route.kill_switch_enabled);
                  await onRefreshAll();
                  onNotify(
                    next.kill_switch_tripped ? "warn" : "success",
                    next.kill_switch_enabled
                      ? next.kill_switch_tripped
                        ? "Kill Switch включён — ИИ-трафик заблокирован, пока не подключён рабочий прокси/туннель."
                        : "Kill Switch включён: при обрыве обхода запросы агентов будут заблокированы без утечки IP."
                      : "Kill Switch отключён.",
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
              <span className="switch-card-title field-label-inline">
                <span>Проксировать все зарубежные сайты (включая встроенный браузер Antigravity)</span>
                <HelpTip
                  label="Когда включать «Все зарубежные сайты»"
                  text="Направляет через мост все иностранные сайты (включая встроенный браузер Antigravity), оставляя .ru/.su/.рф и локальные адреса напрямую. Выключите, если нужны только ИИ-домены."
                />
              </span>
              <span className="switch-card-desc">
                Открывает через мост и <span className="mono">proxy.pac</span> любые зарубежные
                сайты во встроенном браузере Antigravity, WebView и браузерах с системным PAC.
                Домены <span className="mono">.ru</span>, <span className="mono">.su</span>,{" "}
                <span className="mono">.рф</span>, локальная сеть и ваши исключения по-прежнему
                идут напрямую.
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={Boolean(state.route.proxy_all_foreign)}
              aria-label="Проксировать все зарубежные сайты"
              className={`toggle${state.route.proxy_all_foreign ? " on" : ""}`}
              disabled={isBusy}
              onClick={async () => {
                setBusyKey("proxy_all_foreign");
                try {
                  const next = await setProxyAllForeign(!state.route.proxy_all_foreign);
                  await onRefreshAll();
                  onNotify(
                    "success",
                    next.proxy_all_foreign
                      ? "Все зарубежные сайты (включая встроенный браузер Antigravity) направлены через мост."
                      : "Включён выборочный режим: проксируются только ИИ-домены.",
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
              <span className="switch-card-title toolbar-group" style={{ gap: 6 }}>
                <span>{isLinux ? "Системный PAC (GNOME / KDE)" : "Селективный PAC Windows"}</span>
                <HelpTip
                  label="Когда нужно менять Селективный PAC"
                  text="Включается автоматически при подключении и автоподборе маршрута. Вручную требуется только для редкой отладки системного прокси."
                />
              </span>
              <span className="switch-card-desc">
                {isLinux ? (
                  <>
                    Настраивает системный PAC в GNOME (<span className="mono">gsettings</span>) и
                    KDE (<span className="mono">kioslaverc</span>) на локальный{" "}
                    <span className="mono">
                      http://127.0.0.1:{state.route.bridge_port}/proxy.pac
                    </span>
                    .{" "}
                  </>
                ) : (
                  <>
                    Записывает WinINET <span className="mono">AutoConfigURL</span> на локальный{" "}
                    <span className="mono">
                      http://127.0.0.1:{state.route.bridge_port}/proxy.pac
                    </span>
                    .{" "}
                  </>
                )}
                {state.route.proxy_all_foreign
                  ? "Сейчас через мост идут все зарубежные сайты (кроме .ru и локальных)."
                  : "Браузеры и системные клиенты отправляют через прокси только ИИ-домены."}
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={state.route.windows_pac_enabled}
              aria-label={isLinux ? "Системный PAC (GNOME / KDE)" : "Селективный PAC Windows"}
              className={`toggle${state.route.windows_pac_enabled ? " on" : ""}`}
              disabled={isBusy}
              onClick={async () => {
                setBusyKey("pac");
                try {
                  const enabled = await toggleWindowsPac(!state.route.windows_pac_enabled);
                  await onRefreshAll();
                  onNotify(
                    "success",
                    enabled
                      ? isLinux
                        ? "Системный PAC включён."
                        : "Селективный PAC Windows включён."
                      : isLinux
                        ? "Системный PAC отключён."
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
              <span className="switch-card-title toolbar-group" style={{ gap: 6 }}>
                <span>
                  {isLinux
                    ? "Split-Tunnel TUN (agentaiproxy0, Fake-IP 198.18.0.0/15 — остальной интернет напрямую)"
                    : "Split-Tunnel Wintun (Fake-IP 198.18.0.0/15 — остальной интернет напрямую)"}
                </span>
                <HelpTip
                  label={isLinux ? "Когда включать Split-Tunnel TUN" : "Когда включать Split-Tunnel Wintun"}
                  text={
                    isLinux
                      ? "Поднимает ядерный /dev/net/tun интерфейс agentaiproxy0 через pkexec и настраивает Split-DNS (systemd-resolved) только для ИИ-доменов."
                      : "Поднимает лёгкий виртуальный адаптер только для ИИ-доменов — помогает CLI-агентам и программам, которые игнорируют системный PAC."
                  }
                />
              </span>
              <span className="switch-card-desc">
                Перехватывает только ИИ-домены через виртуальный адаптер (подходит для CLI, Go/Rust
                {isLinux ? " и Electron-приложений" : " и MSIX-приложений"}, игнорирующих системный
                прокси). Маршрут <span className="mono">0.0.0.0/0</span> не создаётся — остальной
                интернет, игры и RU-сайты работают на 100% напрямую.
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={state.route.split_wintun_enabled}
              aria-label={isLinux ? "Split-Tunnel TUN" : "Split-Tunnel Wintun"}
              className={`toggle${state.route.split_wintun_enabled ? " on" : ""}`}
              disabled={isBusy}
              onClick={async () => {
                setBusyKey("wintun");
                try {
                  const enabled = await toggleSplitWintun(!state.route.split_wintun_enabled);
                  await onRefreshAll();
                  onNotify(
                    "success",
                    enabled
                      ? isLinux
                        ? "Split-Tunnel TUN (agentaiproxy0, Fake-IP 198.18.0.0/15) включён."
                        : "Split-Tunnel Wintun (Fake-IP 198.18.0.0/15) включён."
                      : isLinux
                        ? "Split-Tunnel TUN отключён."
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

        <DpiBypassCard
          selectedService={selectedService}
          platform={state.platform}
          activeStrategy={state.route.dpi_strategy}
          dpiMode={dpiMode}
          dpiChunkSize={dpiChunkSize}
          dpiDelayMs={dpiDelayMs}
          dpiPreset={dpiPreset}
          autoApplyLaunch={autoApplyLaunch}
          isBusy={isBusy}
          busyKey={busyKey}
          autoRouteProgress={autoRouteProgress}
          dpiProbeReport={dpiProbeReport}
          onChangeDpiMode={setDpiMode}
          onChangeDpiChunkSize={setDpiChunkSize}
          onChangeDpiDelayMs={setDpiDelayMs}
          onChangeDpiPreset={setDpiPreset}
          onChangeAutoApplyLaunch={onChangeAutoApplyLaunch}
          onApplyDpiStrategy={() => void handleApplyDpiStrategy()}
          onProbeDpi={() => void handleProbeDpi()}
        />
      </div>

      {/* Per-service independent routes via one bridge port */}
      <ServiceRoutesCard
        profiles={profiles}
        dnsServers={dnsServers}
        overrides={state.service_route_overrides ?? {}}
        dnsOverrides={state.routing.service_dns_overrides ?? {}}
        statuses={mergedServiceStatuses}
        apps={apps}
        bridgePaused={Boolean(state.route.bridge_paused)}
        isBusy={isBusy}
        busyKey={busyKey}
        probingGroup={probingServiceGroup}
        autoRoutingGroup={autoRoutingServiceGroup}
        onProbeGroup={(group) => void handleProbeServiceGroup(group)}
        onAutoRouteGroup={(group) => {
          void (async () => {
            setAutoRoutingServiceGroup(group);
            try {
              const status = await autoRouteServiceGroup(group);
              setProbedServiceStatuses((prev) => ({ ...prev, [group]: status }));
              await onRefreshAll();
              onNotify(
                status.state === "failed" || status.state === "degraded" ? "warn" : "success",
                `Автоподбор группы завершён: ${status.profile_name}.`,
              );
            } catch (err) {
              onNotify(
                "error",
                `Не удалось подобрать маршрут для группы: ${humanizeError(err).explanation}`,
              );
            } finally {
              setAutoRoutingServiceGroup(null);
            }
          })();
        }}
        onChangeRouteConfig={(group, profileId, dnsServerId, dpiStrategy) => {
          void (async () => {
            setBusyKey(`svc_route_${group}`);
            try {
              const status = await setServiceRouteConfig(
                group,
                profileId,
                dnsServerId,
                dpiStrategy ?? null,
              );
              setProbedServiceStatuses((prev) => ({ ...prev, [group]: status }));
              await onRefreshAll();
              onNotify(
                "success",
                profileId
                  ? `Отдельный маршрут для сервиса применён (${status.profile_name}).`
                  : "Сервис возвращён на основной активный профиль.",
              );
            } catch (err) {
              onNotify("error", `Не удалось обновить маршрут сервиса: ${String(err)}`);
            } finally {
              setBusyKey(null);
            }
          })();
        }}
        onChangeOverride={(group: AiServiceGroup, profileId: string | null) => {
          void (async () => {
            setBusyKey(`svc_route_${group}`);
            try {
              await setServiceRouteOverride(group, profileId);
              setProbedServiceStatuses((prev) => {
                const next = { ...prev };
                delete next[group];
                return next;
              });
              await onRefreshAll();
              onNotify(
                "success",
                profileId
                  ? "Отдельный маршрут для сервиса применён (через тот же локальный порт)."
                  : "Сервис возвращён на основной активный профиль.",
              );
            } catch (err) {
              onNotify("error", `Не удалось обновить маршрут сервиса: ${String(err)}`);
            } finally {
              setBusyKey(null);
            }
          })();
        }}
      />

      {/* Section 3: Public Tunnels Multi-Source Scanner */}
      <PublicTunnelsCard
        services={AI_SERVICES}
        sourceCount={state.public_sources.length}
        selectedService={selectedService}
        isBusy={isBusy}
        busyKey={busyKey}
        tunnelScanProgress={tunnelScanProgress}
        sortedTunnels={sortedTunnels}
        tunnelSort={tunnelSort}
        onSelectService={onSelectService}
        onScanTunnels={(forceFresh) => void handleScanTunnels(forceFresh)}
        onChangeSort={setTunnelSort}
        onUseTunnel={(uri) => {
          void (async () => {
            setBusyKey(`use_${uri}`);
            setLastActionResult(null);
            setDpiProbeReport(null);
            try {
              const id = await importProfileUri(uri);
              const res = await activateAndVerifyProfile(id, selectedService, autoApplyLaunch);
              await finishRouteAction(res);
            } catch (err) {
              onNotify("error", String(err));
            } finally {
              setBusyKey(null);
            }
          })();
        }}
      />

      {/* Export / Import Settings Bundle */}
      <section className="card" aria-label="Экспорт и импорт настроек">
        <div className="toolbar">
          <div>
            <h3 className="card-title" style={{ fontSize: 14 }}>
              Экспорт / Импорт настроек
            </h3>
            <p className="card-subtitle">
              Перенос профилей и правил маршрутизации на другой ПК
            </p>
          </div>
          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-sm"
              disabled={isBusy}
              onClick={() => void handleExportBundle(false)}
            >
              {busyKey === "export_safe" ? "Экспорт…" : "Экспорт без секретов"}
            </button>
            <button
              type="button"
              className="btn btn-warn btn-sm"
              disabled={isBusy}
              onClick={() => setConfirmSecretExportOpen(true)}
            >
              {busyKey === "export_secrets" ? "Экспорт…" : "Экспорт с секретами"}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={isBusy}
              onClick={() => void handleImportBundle()}
            >
              {busyKey === "import_bundle" ? "Импорт…" : "Импорт файла"}
            </button>
          </div>
        </div>
      </section>

      {confirmSecretExportOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Подтверждение экспорта с секретами"
          onClick={(e) => {
            if (e.target === e.currentTarget) setConfirmSecretExportOpen(false);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">Экспорт с секретами</h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Закрыть"
                onClick={() => setConfirmSecretExportOpen(false)}
              >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                  <path d="M18 6L6 18" />
                  <path d="M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div className="inline-alert warn">
              Внимание: файл будет содержать расшифрованные ключи VLESS, пароли прокси и ссылки.
              Храните его только в надёжном месте и не отправляйте посторонним.
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-warn"
                disabled={isBusy}
                onClick={() => void handleExportBundle(true)}
              >
                Да, экспортировать с секретами
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setConfirmSecretExportOpen(false)}
              >
                Отмена
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Section 4: Collapsible Advanced Settings */}
      <AdvancedRoutingCard
        platform={state.platform}
        advancedOpen={advancedOpen}
        onToggleOpen={() => setAdvancedOpen((v) => !v)}
        sidecars={state.sidecars}
        bridgePort={state.route.bridge_port}
        windowsProxyEnvEnabled={state.route.windows_proxy_env_enabled}
        isBusy={isBusy}
        busyKey={busyKey}
        aiDomainsText={aiDomainsText}
        directBypassText={directBypassText}
        customProxyDomainsText={customProxyDomainsText}
        smartDnsDomainsText={smartDnsDomainsText}
        blockedCountriesText={blockedCountriesText}
        wintunExesText={wintunExesText}
        prefHttpPort={prefHttpPort}
        prefSocksPort={prefSocksPort}
        publicSourcesText={publicSourcesText}
        onChangeAiDomainsText={(val) => {
          setAiDomainsText(val);
          setAdvancedDirty(true);
        }}
        onChangeDirectBypassText={(val) => {
          setDirectBypassText(val);
          setAdvancedDirty(true);
        }}
        onChangeCustomProxyDomainsText={(val) => {
          setCustomProxyDomainsText(val);
          setAdvancedDirty(true);
        }}
        onChangeSmartDnsDomainsText={(val) => {
          setSmartDnsDomainsText(val);
          setAdvancedDirty(true);
        }}
        onChangeBlockedCountriesText={(val) => {
          setBlockedCountriesText(val);
          setAdvancedDirty(true);
        }}
        onChangeWintunExesText={(val) => {
          setWintunExesText(val);
          setAdvancedDirty(true);
        }}
        onChangePrefHttpPort={(val) => {
          setPrefHttpPort(val);
          setPortsDirty(true);
        }}
        onChangePrefSocksPort={(val) => {
          setPrefSocksPort(val);
          setPortsDirty(true);
        }}
        onChangePublicSourcesText={(val) => {
          setPublicSourcesText(val);
          setAdvancedDirty(true);
        }}
        onDownloadSidecar={(kind) => void handleDownloadSidecar(kind)}
        onExportExtension={() => {
          void (async () => {
            setBusyKey("ext");
            try {
              const dir = await exportBrowserExtension();
              onNotify("success", `Расширение экспортировано в: ${dir}`);
            } catch (err) {
              onNotify("error", String(err));
            } finally {
              setBusyKey(null);
            }
          })();
        }}
        onToggleWindowsProxyEnv={() => {
          void (async () => {
            setBusyKey("env");
            try {
              const enabled = await toggleWindowsProxyEnv(!state.route.windows_proxy_env_enabled);
              await onRefreshAll();
              onNotify(
                "success",
                enabled
                  ? isLinux
                    ? "Переменные прокси (~/.config/environment.d) записаны."
                    : "Пользовательские переменные прокси Windows записаны."
                  : isLinux
                    ? "Переменные прокси (~/.config/environment.d) очищены."
                    : "Переменные прокси Windows очищены.",
              );
            } catch (err) {
              onNotify("error", String(err));
            } finally {
              setBusyKey(null);
            }
          })();
        }}
        onSaveBridgePorts={() => void handleSaveBridgePorts()}
        onSaveAdvanced={() => void handleSaveAdvanced()}
      />

      {/* Structured VLESS / Private Proxy Editor Modal */}
      <ProfileEditorModal
        platform={state.platform}
        open={editorOpen}
        editingId={editingId}
        editingHasSecret={editingHasSecret}
        editorProtocol={editorProtocol}
        profileName={profileName}
        proxyHost={proxyHost}
        proxyPort={proxyPort}
        proxyUser={proxyUser}
        proxyPass={proxyPass}
        rawXrayUri={rawXrayUri}
        showEditorSecrets={showEditorSecrets}
        vless={vless}
        editorError={editorError}
        busyKey={busyKey}
        onClose={() => setEditorOpen(false)}
        onChangeProfileName={setProfileName}
        onChangeEditorProtocol={setEditorProtocol}
        onChangeShowEditorSecrets={setShowEditorSecrets}
        onChangeVless={setVless}
        onChangeRawXrayUri={setRawXrayUri}
        onChangeProxyHost={setProxyHost}
        onChangeProxyPort={setProxyPort}
        onChangeProxyUser={setProxyUser}
        onChangeProxyPass={setProxyPass}
        onSave={() => void handleSaveEditor()}
      />
    </div>
  );
}
