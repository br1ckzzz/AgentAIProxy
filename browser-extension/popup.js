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

async function getActiveTabUrl() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs && tabs[0] && tabs[0].url ? tabs[0].url : "";
  } catch (_err) {
    return "";
  }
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
      fullModeSub.textContent = fullActive
        ? "Включён · сайты .ru и localhost напрямую"
        : "Для смены Google-аккаунта (.ru напрямую)";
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

async function initPopup() {
  setBusy("toggle", true);
  let cached = null;
  try {
    cached = await renderState();
    if (cached && cached.enabled !== false) {
      setBusy("refresh", true);
      try {
        const resp = await chrome.runtime.sendMessage({ type: "refresh" });
        if (resp && resp.ok && resp.state) {
          await renderState(resp.state);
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
