/* global chrome */

function normalizeHost(host) {
  let h = (host || "").toLowerCase();
  if (h.startsWith("[")) {
    const end = h.indexOf("]");
    if (end !== -1) {
      h = h.substring(1, end);
    }
  } else {
    const colon = h.indexOf(":");
    if (colon !== -1) {
      h = h.substring(0, colon);
    }
  }
  while (h.length > 0 && h.charAt(h.length - 1) === ".") {
    h = h.substring(0, h.length - 1);
  }
  return h;
}

function isLocalOrPrivateHost(h) {
  if (!h) {
    return true;
  }
  if (
    !h.includes(".") ||
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".lan") ||
    h.endsWith(".internal")
  ) {
    return true;
  }
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) {
    return false;
  }
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 127 || a === 10) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  return false;
}

function matchesRules(h, rules) {
  if (!Array.isArray(rules)) {
    return false;
  }
  for (let i = 0; i < rules.length; i += 1) {
    const r = rules[i];
    if (!Array.isArray(r) || r.length < 2) {
      continue;
    }
    const kind = r[0];
    const p = r[1];
    if (!p) {
      continue;
    }
    if (kind === 0 && h === p) {
      return true;
    }
    if (kind === 1 && (h === p || (h.length > p.length && h.slice(-p.length - 1) === "." + p))) {
      return true;
    }
    if (kind === 2 && h.includes(p)) {
      return true;
    }
  }
  return false;
}

function classifyTabHost(urlStr, state) {
  if (!urlStr || (!urlStr.startsWith("http://") && !urlStr.startsWith("https://"))) {
    return { host: "Системная страница", route: "system" };
  }
  let host = "";
  try {
    host = normalizeHost(new URL(urlStr).hostname);
  } catch (_err) {
    return { host: "Системная страница", route: "system" };
  }
  if (!host) {
    return { host: "Системная страница", route: "system" };
  }
  if (state.status === "proxy_conflict") {
    return { host, route: "conflict" };
  }
  if (state.status !== "pac_active" && state.status !== "kill_switch_blocked") {
    return { host, route: "direct" };
  }
  if (isLocalOrPrivateHost(host)) {
    return { host, route: "direct" };
  }
  const blockedMode = state.status === "kill_switch_blocked";
  const rules = state.activePacRules || {};
  if (state.fullProxyMode) {
    return { host, route: blockedMode ? "blocked" : "bridge" };
  }
  if (matchesRules(host, rules.direct)) {
    return { host, route: "direct" };
  }
  if (state.proxyAllForeign || matchesRules(host, rules.updater) || matchesRules(host, rules.proxy)) {
    return { host, route: blockedMode ? "blocked" : "bridge" };
  }
  return { host, route: "direct" };
}

function formatCheckTime(ts) {
  if (!ts) {
    return "Ещё не проверялось";
  }
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) {
    return "Ещё не проверялось";
  }
  return d.toLocaleTimeString("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
}

const UNLOCK_SITE_META = {
  flow: {
    id: "flow",
    label: "Google Flow",
    origins: ["https://flow.google.com"],
    homeUrl: "https://flow.google.com/"
  },
  flowmusic: {
    id: "flowmusic",
    label: "Flow Music",
    origins: ["https://www.flowmusic.app", "https://flowmusic.app"],
    homeUrl: "https://www.flowmusic.app/"
  },
  aistudio: {
    id: "aistudio",
    label: "AI Studio",
    origins: ["https://aistudio.google.com"],
    homeUrl: "https://aistudio.google.com/"
  }
};

function detectUnlockSite(urlStr) {
  if (!urlStr) {
    return null;
  }
  try {
    const origin = new URL(urlStr).origin;
    return Object.values(UNLOCK_SITE_META).find((site) => site.origins.includes(origin)) || null;
  } catch (_err) {
    return null;
  }
}

function buildCleanUnlockRefreshUrl(site, rawUrl) {
  const url = new URL(rawUrl);
  if (site.id === "flow") {
    if (url.pathname.endsWith("/unsupported-country")) {
      url.pathname = url.pathname.replace(/unsupported-country$/, "");
      return url.href;
    }
    return null;
  }
  if (site.id === "flowmusic") {
    if (url.hostname === "flowmusic.app") {
      url.hostname = "www.flowmusic.app";
      if (url.pathname.endsWith("/unsupported-country")) {
        url.pathname = "/";
      }
      return url.href;
    }
    if (url.pathname.endsWith("/unsupported-country")) {
      url.pathname = "/";
      return url.href;
    }
    return null;
  }
  if (site.id === "aistudio") {
    if (
      url.pathname === "/docs/available-regions" ||
      url.pathname.startsWith("/docs/available-regions/") ||
      url.pathname === "/available-regions" ||
      url.pathname === "/403"
    ) {
      return "https://aistudio.google.com/prompts/new_chat";
    }
    return null;
  }
  return null;
}

async function getActiveTab() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs && tabs[0] ? tabs[0] : null;
  } catch (_err) {
    return null;
  }
}

async function getActiveTabUrl() {
  const tab = await getActiveTab();
  return tab && tab.url ? tab.url : "";
}

function setFeedback(message, kind) {
  const el = document.getElementById("feedback");
  if (!message) {
    el.textContent = "";
    el.className = "feedback";
    return;
  }
  el.textContent = message;
  el.className = `feedback visible ${kind || "neutral"}`;
}

function setBusy(buttonKind, busy) {
  const toggleBtn = document.getElementById("toggleBtn");
  const fullModeBtn = document.getElementById("fullModeBtn");
  const refreshBtn = document.getElementById("refreshBtn");
  const refreshLabel = document.getElementById("refreshLabel");
  const statusPill = document.getElementById("statusPill");
  const statusText = document.getElementById("statusText");

  toggleBtn.disabled = busy;
  if (fullModeBtn) {
    fullModeBtn.disabled = busy;
  }
  refreshBtn.disabled = busy;

  if (busy && buttonKind === "refresh") {
    refreshBtn.classList.add("is-loading");
    refreshLabel.textContent = "Проверка...";
    statusPill.className = "pill checking";
    statusText.textContent = "Проверка...";
  } else {
    refreshBtn.classList.remove("is-loading");
    refreshLabel.textContent = "Проверить мост";
  }
}

async function renderState(overrideState, feedbackMessage, feedbackKind) {
  const state =
    overrideState ||
    (await chrome.storage.local.get({
      enabled: true,
      fullProxyMode: false,
      fullProxyExpiresAt: null,
      status: "unknown",
      bridgePort: 18080,
      bridgeReachable: null,
      latencyMs: null,
      lastCheckedAt: null,
      proxyRuleCount: 0,
      error: null,
      activePacRules: { direct: [], updater: [], proxy: [] }
    }));

  const statusPill = document.getElementById("statusPill");
  const statusText = document.getElementById("statusText");
  const bridgeVal = document.getElementById("bridgeVal");
  const modeVal = document.getElementById("modeVal");
  const tabHost = document.getElementById("tabHost");
  const tabRoute = document.getElementById("tabRoute");
  const checkedVal = document.getElementById("checkedVal");
  const toggleBtn = document.getElementById("toggleBtn");
  const fullModeBtn = document.getElementById("fullModeBtn");
  const fullModeBox = document.getElementById("fullModeBox");
  const fullModeSub = document.getElementById("fullModeSub");

  const pillMap = {
    pac_active: state.fullProxyMode
      ? { cls: "full", text: "Весь браузер" }
      : state.proxyAllForeign
        ? { cls: "full", text: "Все зарубежные" }
        : { cls: "ok", text: "Мост активен" },
    proxy_conflict: { cls: "warn", text: "Конфликт прокси" },
    kill_switch_blocked: { cls: "err", text: "Kill Switch" },
    direct_fallback: { cls: "err", text: "Мост офлайн" },
    disabled: { cls: "paused", text: "Пауза" },
    unknown: { cls: "checking", text: "Проверка..." }
  };
  const pill = pillMap[state.status] || pillMap.unknown;
  statusPill.className = `pill ${pill.cls}`;
  statusText.textContent = pill.text;

  const addr = `127.0.0.1:${state.bridgePort || 18080}`;
  if (state.bridgeReachable === true) {
    const latency = typeof state.latencyMs === "number" ? ` · ${state.latencyMs} мс` : "";
    bridgeVal.textContent = `${addr}${latency}`;
    bridgeVal.className = "val ok";
  } else if (state.bridgeReachable === false) {
    bridgeVal.textContent = `${addr} · нет ответа`;
    bridgeVal.className = "val err";
  } else {
    bridgeVal.textContent = state.status === "disabled" ? `${addr} · пауза` : addr;
    bridgeVal.className = "val muted";
  }

  if (state.status === "pac_active") {
    if (state.fullProxyMode) {
      modeVal.textContent = "Весь браузер (вход)";
      modeVal.className = "val full";
    } else if (state.proxyAllForeign) {
      modeVal.textContent = "Все зарубежные (в приложении)";
      modeVal.className = "val full";
    } else {
      const count = Number(state.proxyRuleCount || 0);
      modeVal.textContent = count > 0 ? `Выборочный PAC (${count} правил)` : "Выборочный PAC";
      modeVal.className = "val ok";
    }
  } else if (state.status === "proxy_conflict") {
    modeVal.textContent = "Конфликт прокси";
    modeVal.className = "val warn";
  } else if (state.status === "kill_switch_blocked") {
    modeVal.textContent = "Kill Switch (Fail-Closed)";
    modeVal.className = "val err";
  } else if (state.status === "direct_fallback") {
    modeVal.textContent = "Прямой fallback";
    modeVal.className = "val err";
  } else if (state.status === "disabled") {
    modeVal.textContent = "Пауза (напрямую)";
    modeVal.className = "val muted";
  } else {
    modeVal.textContent = "Проверка...";
    modeVal.className = "val muted";
  }

  const activeUrl = await getActiveTabUrl();
  const tabInfo = classifyTabHost(activeUrl, state);
  tabHost.textContent = tabInfo.host;
  tabHost.title = tabInfo.host;

  const routeMap = {
    bridge: { cls: "bridge", text: "Через мост" },
    blocked: { cls: "conflict", text: "Блок (KS)" },
    direct: { cls: "direct", text: "Напрямую" },
    conflict: { cls: "conflict", text: "Конфликт" },
    system: { cls: "system", text: "Системная" }
  };
  const routeBadge = routeMap[tabInfo.route] || routeMap.system;
  tabRoute.className = `route-tag ${routeBadge.cls}`;
  tabRoute.textContent = routeBadge.text;

  checkedVal.textContent = formatCheckTime(state.lastCheckedAt);
  checkedVal.className = state.lastCheckedAt ? "val" : "val muted";

  toggleBtn.textContent = state.enabled ? "Пауза" : "Включить мост";
  if (fullModeBtn) {
    const fullActive = Boolean(state.enabled && state.fullProxyMode);
    fullModeBtn.setAttribute("aria-checked", fullActive ? "true" : "false");
    if (fullModeBox) {
      fullModeBox.classList.toggle("is-active", fullActive);
    }
    if (fullModeSub) {
      if (fullActive) {
        const remMin =
          typeof state.fullProxyExpiresAt === "number"
            ? Math.max(1, Math.ceil((state.fullProxyExpiresAt - Date.now()) / 60000))
            : null;
        fullModeSub.textContent = remMin
          ? `Включён · автосброс через ${remMin} мин · .ru напрямую`
          : "Включён · сайты .ru и localhost напрямую";
      } else {
        fullModeSub.textContent = "Для смены Google-аккаунта (автосброс 15 мин)";
      }
    }
  }

  if (feedbackMessage) {
    setFeedback(feedbackMessage, feedbackKind);
  } else if (state.error) {
    const autoKind =
      state.status === "proxy_conflict" || state.status === "pac_active" ? "warn" : "err";
    setFeedback(state.error, autoKind);
  } else {
    setFeedback("", "neutral");
  }

  return state;
}

function buildRecheckFeedback(state) {
  const addr = `127.0.0.1:${state.bridgePort || 18080}`;
  if (state.status === "pac_active") {
    const latency = typeof state.latencyMs === "number" ? ` · ${state.latencyMs} мс` : "";
    if (state.error) {
      return {
        message: `Мост отвечает (${addr}${latency}): ${state.error}`,
        kind: "warn"
      };
    }
    return {
      message: `Мост отвечает (${addr}${latency})`,
      kind: "ok"
    };
  }
  if (state.status === "proxy_conflict") {
    return {
      message: "Мост отвечает, но прокси занят другим расширением",
      kind: "warn"
    };
  }
  if (state.status === "kill_switch_blocked") {
    return {
      message: "Kill Switch активен — ИИ-запросы заблокированы без утечки IP",
      kind: "err"
    };
  }
  if (state.status === "direct_fallback") {
    const detail = state.error ? ` (${state.error})` : "";
    return {
      message: `Мост ${addr} недоступен${detail}. Откройте программу AgentAIProxy и нажмите «Автоподбор маршрута», затем проверьте снова.`,
      kind: "err"
    };
  }
  return {
    message: "Маршрутизация на паузе — нажмите «Включить мост»",
    kind: "neutral"
  };
}

document.getElementById("toggleBtn").addEventListener("click", async () => {
  setBusy("toggle", true);
  try {
    const resp = await chrome.runtime.sendMessage({ type: "toggle" });
    if (!resp || !resp.ok || !resp.state) {
      setFeedback((resp && resp.error) || "Не удалось переключить режим", "err");
      await renderState();
      return;
    }
    const st = resp.state;
    if (!st.enabled) {
      await renderState(st, "Маршрутизация на паузе", "neutral");
    } else if (st.status === "pac_active") {
      await renderState(st, "Мост включён", "ok");
    } else {
      const fb = buildRecheckFeedback(st);
      await renderState(st, fb.message, fb.kind);
    }
  } catch (err) {
    setFeedback(String(err), "err");
  } finally {
    setBusy("toggle", false);
  }
});

document.getElementById("fullModeBtn").addEventListener("click", async () => {
  setBusy("full", true);
  try {
    const resp = await chrome.runtime.sendMessage({ type: "setFullProxyMode" });
    if (!resp || !resp.ok || !resp.state) {
      setFeedback((resp && resp.error) || "Не удалось переключить режим браузера", "err");
      await renderState();
      return;
    }
    const st = resp.state;
    if (st.error) {
      await renderState(st, st.error, st.status === "pac_active" ? "warn" : "err");
    } else if (st.status === "pac_active" && st.fullProxyMode) {
      await renderState(
        st,
        "Временный режим: весь трафик браузера (кроме LAN) идёт через мост",
        "ok"
      );
    } else if (st.status === "pac_active") {
      await renderState(st, "Возвращён выборочный режим (только ИИ-домены)", "ok");
    } else {
      const fb = buildRecheckFeedback(st);
      await renderState(st, fb.message, fb.kind);
    }
  } catch (err) {
    setFeedback(String(err), "err");
  } finally {
    setBusy("full", false);
  }
});

document.getElementById("refreshBtn").addEventListener("click", async () => {
  setBusy("refresh", true);
  try {
    const resp = await chrome.runtime.sendMessage({ type: "refresh" });
    if (!resp || !resp.ok || !resp.state) {
      await renderState(
        null,
        (resp && resp.error) || "Ошибка при проверке моста",
        "err"
      );
      return;
    }
    const fb = buildRecheckFeedback(resp.state);
    await renderState(resp.state, fb.message, fb.kind);
  } catch (err) {
    await renderState(null, String(err), "err");
  } finally {
    setBusy("refresh", false);
  }
});

async function renderUnlockSection(overrideSettings, activeTabOpt) {
  let settings = overrideSettings;
  let unlockError = null;
  if (!settings) {
    try {
      const resp = await chrome.runtime.sendMessage({ type: "getUnlockState" });
      if (resp && resp.ok && resp.unlockSettings) {
        settings = resp.unlockSettings;
        unlockError = resp.unlockError || null;
      }
    } catch (_err) {
      // Fallback to storage directly if service worker is waking up.
    }
  }
  if (!settings) {
    const stored = await chrome.storage.local.get({
      unlockSettings: { flow: true, flowmusic: true, aistudio: true },
      unlockError: null
    });
    settings = stored.unlockSettings || { flow: true, flowmusic: true, aistudio: true };
    unlockError = stored.unlockError || null;
  }

  const activeTab = activeTabOpt !== undefined ? activeTabOpt : await getActiveTab();
  const activeSite = detectUnlockSite(activeTab && activeTab.url ? activeTab.url : "");

  for (const btn of document.querySelectorAll(".unlock-switch")) {
    const siteKey = btn.dataset.unlockSite;
    const isOn = Boolean(settings[siteKey]);
    btn.setAttribute("aria-checked", isOn ? "true" : "false");
  }

  for (const row of document.querySelectorAll("[data-unlock-row]")) {
    const isCurrent = Boolean(activeSite && row.dataset.unlockRow === activeSite.id);
    row.classList.toggle("is-current", isCurrent);
  }

  const tag = document.getElementById("unlockStatusTag");
  const refreshBtn = document.getElementById("unlockRefreshBtn");
  if (refreshBtn) {
    refreshBtn.hidden = !activeSite;
    if (activeSite) {
      refreshBtn.textContent = `Обновить ${activeSite.label}`;
    }
  }

  if (!tag) {
    return { settings, activeSite, diagnostic: null, unlockError };
  }

  if (!activeSite) {
    const anyOn = Boolean(settings.flow || settings.flowmusic || settings.aistudio);
    tag.className = anyOn ? "route-tag bridge" : "route-tag direct";
    tag.textContent = anyOn ? "Автономно" : "Выключено";
    return { settings, activeSite: null, diagnostic: null, unlockError };
  }

  if (!settings[activeSite.id]) {
    tag.className = "route-tag direct";
    tag.textContent = "Выкл. на сайте";
    return { settings, activeSite, diagnostic: null, unlockError };
  }

  let diagnostic = null;
  try {
    if (activeTab && typeof activeTab.id === "number") {
      diagnostic = await chrome.tabs.sendMessage(activeTab.id, { type: "unlockStatus" });
    }
  } catch (_err) {
    diagnostic = null;
  }

  const stateMap = {
    applied: { cls: "bridge", text: "Разблокировано" },
    "already-enabled": { cls: "bridge", text: "Доступ открыт" },
    armed: { cls: "direct", text: "Ожидание..." },
    "no-config-entry": { cls: "direct", text: "Обновите вкладку" },
    "schema-mismatch": { cls: "conflict", text: "Схема изменена" },
    "frame-length-mismatch": { cls: "conflict", text: "Ошибка фрейма" },
    "server-geo-blocked": { cls: "conflict", text: "403 на сервере" },
    "not-loaded": { cls: "direct", text: "Обновите вкладку" }
  };

  const stateKey = diagnostic && diagnostic.state ? diagnostic.state : "not-loaded";
  const mapped = stateMap[stateKey] || stateMap["not-loaded"];
  tag.className = `route-tag ${mapped.cls}`;
  tag.textContent = mapped.text;

  return { settings, activeSite, diagnostic, unlockError };
}

async function initPopup() {
  setBusy("toggle", true);
  let cached = null;
  try {
    const activeTab = await getActiveTab();
    cached = await renderState();
    const unlockInfo = await renderUnlockSection(null, activeTab);
    let unlockWarning = null;
    if (
      unlockInfo &&
      unlockInfo.diagnostic &&
      unlockInfo.diagnostic.state === "server-geo-blocked"
    ) {
      unlockWarning =
        "AI Studio: редирект снят, но сервер Google вернул 403 — включите мост AgentAIProxy или смените сервер VPN.";
      setFeedback(unlockWarning, "warn");
    } else if (unlockInfo && unlockInfo.unlockError) {
      setFeedback(`Анлокер: ${unlockInfo.unlockError}`, "err");
    }

    if (cached && cached.enabled !== false) {
      setBusy("refresh", true);
      try {
        const resp = await chrome.runtime.sendMessage({ type: "refresh" });
        if (resp && resp.ok && resp.state) {
          if (unlockWarning && !resp.state.error) {
            await renderState(resp.state, unlockWarning, "warn");
          } else {
            await renderState(resp.state);
          }
        } else {
          await renderState(
            cached,
            (resp && resp.error) || undefined,
            resp && resp.error ? "err" : "neutral"
          );
        }
      } catch (err) {
        await renderState(cached, String(err), "err");
      } finally {
        setBusy("refresh", false);
      }
    }
  } finally {
    setBusy("toggle", false);
  }
}

for (const btn of document.querySelectorAll(".unlock-switch")) {
  btn.addEventListener("click", async () => {
    const siteKey = btn.dataset.unlockSite;
    const siteMeta = UNLOCK_SITE_META[siteKey];
    btn.disabled = true;
    try {
      const resp = await chrome.runtime.sendMessage({ type: "setUnlockSite", site: siteKey });
      if (!resp || !resp.ok || !resp.unlockSettings) {
        setFeedback((resp && resp.error) || "Не удалось переключить разблокировку", "err");
        await renderUnlockSection();
        return;
      }
      const isOn = Boolean(resp.unlockSettings[siteKey]);
      await renderUnlockSection(resp.unlockSettings);
      const label = siteMeta ? siteMeta.label : siteKey;
      setFeedback(
        isOn
          ? `${label}: разблокировка включена — обновите вкладку`
          : `${label}: разблокировка выключена — обновите вкладку`,
        isOn ? "ok" : "neutral"
      );
    } catch (err) {
      setFeedback(String(err), "err");
    } finally {
      btn.disabled = false;
    }
  });
}

for (const linkBtn of document.querySelectorAll("[data-open-site]")) {
  linkBtn.addEventListener("click", () => {
    const site = UNLOCK_SITE_META[linkBtn.dataset.openSite];
    if (site) {
      chrome.tabs.create({ url: site.homeUrl });
    }
  });
}

const unlockRefreshBtn = document.getElementById("unlockRefreshBtn");
if (unlockRefreshBtn) {
  unlockRefreshBtn.addEventListener("click", async () => {
    try {
      const activeTab = await getActiveTab();
      const site = detectUnlockSite(activeTab && activeTab.url ? activeTab.url : "");
      if (!site || typeof activeTab.id !== "number") {
        setFeedback("Откройте вкладку Flow, Flow Music или AI Studio", "warn");
        return;
      }
      const cleanUrl = buildCleanUnlockRefreshUrl(site, activeTab.url);
      if (cleanUrl) {
        await chrome.tabs.update(activeTab.id, { url: cleanUrl });
      } else {
        await chrome.tabs.reload(activeTab.id);
      }
      window.close();
    } catch (err) {
      setFeedback(String(err), "err");
    }
  });
}

const unlockHelpBtn = document.getElementById("unlockHelpBtn");
const unlockHint = document.getElementById("unlockHint");
if (unlockHelpBtn && unlockHint) {
  unlockHelpBtn.addEventListener("click", () => {
    const nextOpen = !unlockHint.classList.contains("visible");
    unlockHint.classList.toggle("visible", nextOpen);
    unlockHelpBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && unlockHint.classList.contains("visible")) {
      unlockHint.classList.remove("visible");
      unlockHelpBtn.setAttribute("aria-expanded", "false");
    }
  });
}

const fullModeHelpBtn = document.getElementById("fullModeHelpBtn");
const fullModeHint = document.getElementById("fullModeHint");
if (fullModeHelpBtn && fullModeHint) {
  fullModeHelpBtn.addEventListener("click", () => {
    const nextOpen = !fullModeHint.classList.contains("visible");
    fullModeHint.classList.toggle("visible", nextOpen);
    fullModeHelpBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && fullModeHint.classList.contains("visible")) {
      fullModeHint.classList.remove("visible");
      fullModeHelpBtn.setAttribute("aria-expanded", "false");
    }
  });
}

void initPopup();
