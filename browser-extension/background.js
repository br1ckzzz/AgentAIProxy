/* global importScripts, chrome */

const DEFAULT_CONFIG = {
  bridgePort: 18080,
  pacScript: "function FindProxyForURL(url, host) { return 'DIRECT'; }"
};

// Temporary "All browser (login)" mode auto-expires after 15 minutes and never persists across browser restarts.
const FULL_PROXY_TTL_MS = 15 * 60 * 1000;

try {
  importScripts("config.js");
} catch (_err) {
  // config.js is generated when exporting from AgentAIProxy; fall back to defaults.
}

function activeConfig() {
  if (typeof self !== "undefined" && self.AGENT_AI_PROXY_CONFIG) {
    return self.AGENT_AI_PROXY_CONFIG;
  }
  return DEFAULT_CONFIG;
}

function buildAllBrowserPac(port, failClosed) {
  const safePort = Number(port) || 18080;
  const proxyDirective = failClosed
    ? `PROXY 127.0.0.1:${safePort}`
    : `PROXY 127.0.0.1:${safePort}; DIRECT`;
  return [
    "function FindProxyForURL(url, host) {",
    "  var h = (host || '').toLowerCase();",
    "  var colon = h.indexOf(':');",
    "  if (h.indexOf('[') === 0) {",
    "    var end = h.indexOf(']');",
    "    if (end !== -1) h = h.substring(1, end);",
    "  } else if (colon !== -1) {",
    "    h = h.substring(0, colon);",
    "  }",
    "  if (!h) return 'DIRECT';",
    "  if (isPlainHostName(h) || h === 'localhost' ||",
    "      dnsDomainIs(h, '.localhost') || dnsDomainIs(h, '.local') ||",
    "      dnsDomainIs(h, '.lan') || dnsDomainIs(h, '.internal') ||",
    "      dnsDomainIs(h, '.ru') || dnsDomainIs(h, '.su') || dnsDomainIs(h, '.xn--p1ai')) {",
    "    return 'DIRECT';",
    "  }",
    "  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(h)) {",
    "    if (isInNet(h, '127.0.0.0', '255.0.0.0') ||",
    "        isInNet(h, '10.0.0.0', '255.0.0.0') ||",
    "        isInNet(h, '172.16.0.0', '255.240.0.0') ||",
    "        isInNet(h, '192.168.0.0', '255.255.0.0') ||",
    "        isInNet(h, '169.254.0.0', '255.255.0.0') ||",
    "        isInNet(h, '100.64.0.0', '255.192.0.0')) {",
    "      return 'DIRECT';",
    "    }",
    "  }",
    `  return '${proxyDirective}';`,
    "}"
  ].join("\n");
}

async function fetchBridgeMode(port) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1200);
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/extension-mode`, {
      method: "GET",
      cache: "no-store",
      signal: controller.signal
    });
    if (!resp.ok) {
      return null;
    }
    return await resp.json();
  } catch (_err) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function syncBridgeFullMode(port, enabled) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    const resp = await fetch(
      `http://127.0.0.1:${port}/extension-mode?full=${enabled ? "1" : "0"}`,
      {
        method: "POST",
        headers: { "X-AgentAIProxy-Extension": "1" },
        cache: "no-store",
        signal: controller.signal
      }
    );
    return resp.ok;
  } catch (_err) {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

function toAsciiPacScript(pacText) {
  if (typeof pacText !== "string") {
    return "";
  }
  return pacText.replace(/[^\x00-\x7F]/g, (ch) => {
    return "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0");
  });
}

function extractPacRuleArray(pacText, varName) {
  if (typeof pacText !== "string" || !pacText) {
    return [];
  }
  const re = new RegExp("^var\\s+" + varName + "\\s*=\\s*(\\[.*\\]);\\s*$", "m");
  const match = pacText.match(re);
  if (!match) {
    return [];
  }
  try {
    const parsed = JSON.parse(match[1]);
    return Array.isArray(parsed) ? parsed : [];
  } catch (_err) {
    return [];
  }
}

async function probeSinglePort(port) {
  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 600);
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/proxy.pac?probe=1&fallback=1`, {
      method: "GET",
      cache: "no-store",
      signal: controller.signal
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);
    if (!resp.ok) {
      return {
        reachable: false,
        port,
        latencyMs,
        pacText: null,
        error: `HTTP ${resp.status}`
      };
    }
    const pacText = await resp.text();
    if (!pacText.includes("FindProxyForURL")) {
      return {
        reachable: false,
        port,
        latencyMs,
        pacText: null,
        error: "Некорректный ответ /proxy.pac"
      };
    }
    return {
      reachable: true,
      port,
      latencyMs,
      pacText,
      error: null
    };
  } catch (err) {
    const latencyMs = Math.max(0, Date.now() - startedAt);
    const isAbort = err && err.name === "AbortError";
    return {
      reachable: false,
      port,
      latencyMs,
      pacText: null,
      error: isAbort ? "Таймаут (0.6 с)" : "Мост не запущен"
    };
  } finally {
    clearTimeout(timer);
  }
}

async function probeBridge(preferredPort) {
  const primary = await probeSinglePort(preferredPort);
  if (primary.reachable) {
    return primary;
  }

  const fallbackPorts = [];
  for (let offset = 1; offset <= 9; offset += 1) {
    const candidate = preferredPort + offset;
    if (candidate >= 1 && candidate <= 65535) {
      fallbackPorts.push(candidate);
    }
  }
  if (fallbackPorts.length === 0) {
    return primary;
  }

  const results = await Promise.all(fallbackPorts.map((port) => probeSinglePort(port)));
  const reachableFallback = results.find((res) => res.reachable);
  return reachableFallback || primary;
}

async function updateBadge(status, port, fullProxyMode) {
  if (!chrome.action) {
    return;
  }
  const badgeMap = {
    pac_active: fullProxyMode
      ? {
          text: "ALL",
          color: "#7c3aed",
          title: `AgentAIProxy — Весь браузер через мост (127.0.0.1:${port})`
        }
      : {
          text: "ON",
          color: "#16a34a",
          title: `AgentAIProxy — Мост активен (127.0.0.1:${port})`
        },
    kill_switch_blocked: {
      text: "KS",
      color: "#dc2626",
      title: "AgentAIProxy — Kill Switch: запросы заблокированы до восстановления моста"
    },
    proxy_conflict: {
      text: "!",
      color: "#d97706",
      title: "AgentAIProxy — Конфликт прокси с другим расширением"
    },
    direct_fallback: {
      text: "OFF",
      color: "#dc2626",
      title: "AgentAIProxy — Мост недоступен (напрямую)"
    },
    disabled: {
      text: "||",
      color: "#64748b",
      title: "AgentAIProxy — Пауза (напрямую)"
    },
    checking: {
      text: "...",
      color: "#2563eb",
      title: "AgentAIProxy — Проверка моста..."
    }
  };
  const cfg = badgeMap[status] || badgeMap.direct_fallback;
  await chrome.action.setBadgeText({ text: cfg.text });
  await chrome.action.setBadgeBackgroundColor({ color: cfg.color });
  if (typeof chrome.action.setBadgeTextColor === "function") {
    await chrome.action.setBadgeTextColor({ color: "#ffffff" });
  }
  await chrome.action.setTitle({ title: cfg.title });
}

async function applyChromeProxySettings(proxyValue) {
  await chrome.proxy.settings.set({
    value: proxyValue,
    scope: "regular"
  });
  const proxyInfo = await chrome.proxy.settings.get({ incognito: false });
  const levelOfControl = proxyInfo ? proxyInfo.levelOfControl : null;
  if (levelOfControl && levelOfControl !== "controlled_by_this_extension") {
    return { ok: false, levelOfControl, conflict: true };
  }
  return { ok: true, levelOfControl, conflict: false };
}

function makeStrictPac(pacScript, port, wantFull) {
  const candidate = wantFull ? buildAllBrowserPac(port, true) : pacScript;
  if (typeof candidate === "string" && candidate.includes("PROXY 127.0.0.1:")) {
    return candidate.replace(/;\s*DIRECT/g, "");
  }
  return buildAllBrowserPac(port, true);
}

let applyQueue = Promise.resolve();
let stateVersion = 0;

function enqueueProxyTask(mutator, syncFullMode = false) {
  const version = ++stateVersion;
  const run = applyQueue.then(async () => {
    if (typeof mutator === "function") {
      await mutator();
    }
    return applyProxyStateInner(version, syncFullMode);
  });
  applyQueue = run.catch(() => {});
  return run;
}

function applyProxyState(syncFullMode = false) {
  return enqueueProxyTask(null, syncFullMode);
}

async function applyPausedState(cfg, hadFullProxy) {
  if (hadFullProxy) {
    await syncBridgeFullMode(cfg.bridgePort, false);
  }
  let status = "disabled";
  let error = null;
  let levelOfControl = null;

  try {
    const res = await applyChromeProxySettings({ mode: "direct" });
    levelOfControl = res.levelOfControl;
    if (res.conflict) {
      status = "proxy_conflict";
      error = "Прокси перехвачен другим расширением или политикой";
    }
  } catch (err) {
    error = err && err.message ? err.message : String(err);
  }

  const nextState = {
    enabled: false,
    fullProxyMode: false,
    fullProxyExpiresAt: null,
    proxyAllForeign: false,
    killSwitchMode: false,
    status,
    bridgePort: cfg.bridgePort,
    bridgeReachable: null,
    latencyMs: null,
    lastCheckedAt: Date.now(),
    proxyRuleCount: 0,
    pacSource: "none",
    levelOfControl,
    error,
    activePacRules: { direct: [], updater: [], proxy: [] }
  };
  await updateBadge(status, cfg.bridgePort, false);
  await chrome.storage.local.set(nextState);
  return nextState;
}

async function applyProxyStateInner(expectedVersion, syncFullMode = false) {
  const cfg = activeConfig();
  const stored = await chrome.storage.local.get({
    enabled: true,
    fullProxyMode: false,
    fullProxyExpiresAt: null,
    killSwitchMode: false,
    proxyAllForeign: false
  });

  if (!stored.enabled) {
    return applyPausedState(cfg, Boolean(stored.fullProxyMode));
  }

  const now = Date.now();
  let wantFull = Boolean(stored.fullProxyMode);
  let fullProxyExpiresAt =
    typeof stored.fullProxyExpiresAt === "number" ? stored.fullProxyExpiresAt : null;
  let expiredNow = false;
  if (wantFull && (!fullProxyExpiresAt || fullProxyExpiresAt <= now)) {
    // Auto-expire missing (legacy stuck flag) or elapsed temporary login mode.
    wantFull = false;
    fullProxyExpiresAt = null;
    expiredNow = true;
  }

  await updateBadge("checking", cfg.bridgePort, false);
  let nextState;
  try {
    let probe = await probeBridge(cfg.bridgePort);
    const resolvedPort = probe.port || cfg.bridgePort;

    if (stateVersion !== expectedVersion) {
      return await chrome.storage.local.get(null);
    }

    let synced = true;
    let bridgeMode = null;
    if (probe.reachable) {
      bridgeMode = await fetchBridgeMode(resolvedPort);
      // If desktop bridge is paused, never push full_proxy=1 from background extension.
      if (bridgeMode && bridgeMode.paused && wantFull) {
        wantFull = false;
        fullProxyExpiresAt = null;
      }
      const shouldPushFull =
        (expiredNow && bridgeMode && bridgeMode.full_proxy) ||
        (syncFullMode &&
          (wantFull
            ? !bridgeMode || !bridgeMode.paused
            : !bridgeMode || Boolean(bridgeMode.full_proxy))) ||
        (wantFull && bridgeMode && !bridgeMode.paused && !bridgeMode.full_proxy);
      if (shouldPushFull) {
        synced = await syncBridgeFullMode(resolvedPort, wantFull);
        bridgeMode = await fetchBridgeMode(resolvedPort);
        // Re-fetch live /proxy.pac AFTER syncing full mode so entering/exiting full mode
        // picks up the updated rules immediately.
        const refreshed = await probeSinglePort(resolvedPort);
        if (refreshed.reachable && refreshed.pacText) {
          probe = refreshed;
        }
      }
    }

    if (stateVersion !== expectedVersion) {
      return await chrome.storage.local.get(null);
    }

    const effectivePac = probe.pacText || cfg.pacScript;
    const pacSource = probe.pacText ? "live" : "bundled";
    const activePacRules = {
      direct: extractPacRuleArray(effectivePac, "_DIRECT_RULES"),
      updater: extractPacRuleArray(effectivePac, "_UPDATER_RULES"),
      proxy: extractPacRuleArray(effectivePac, "_PROXY_RULES")
    };
    const proxyRuleCount = activePacRules.proxy.length + activePacRules.updater.length;

    let status = "direct_fallback";
    let error = probe.error;
    let levelOfControl = null;
    let killSwitchMode = Boolean(stored.killSwitchMode);
    let proxyAllForeign = Boolean(stored.proxyAllForeign);

    if (probe.reachable) {
      if (bridgeMode && typeof bridgeMode.kill_switch === "boolean") {
        killSwitchMode = bridgeMode.kill_switch;
      }
      if (bridgeMode && typeof bridgeMode.proxy_all_foreign === "boolean") {
        proxyAllForeign = bridgeMode.proxy_all_foreign;
      }

      if (bridgeMode && bridgeMode.paused && !killSwitchMode) {
        try {
          const res = await applyChromeProxySettings({ mode: "direct" });
          levelOfControl = res.levelOfControl;
          status = res.conflict ? "proxy_conflict" : "disabled";
          error = res.conflict
            ? "Прокси перехвачен другим расширением или политикой"
            : "Мост в AgentAIProxy отключён (режим напрямую)";
        } catch (setErr) {
          status = "direct_fallback";
          error = setErr && setErr.message ? setErr.message : String(setErr);
        }
      } else {
        const basePac = wantFull
          ? buildAllBrowserPac(resolvedPort, killSwitchMode)
          : effectivePac;
        const pacToApply = killSwitchMode
          ? makeStrictPac(basePac, resolvedPort, wantFull)
          : basePac;
        try {
          const res = await applyChromeProxySettings({
            mode: "pac_script",
            pacScript: { data: toAsciiPacScript(pacToApply) }
          });
          levelOfControl = res.levelOfControl;
          if (res.conflict) {
            status = "proxy_conflict";
            error = "Прокси перехвачен другим расширением или политикой";
          } else if (killSwitchMode && bridgeMode && (bridgeMode.tripped || bridgeMode.paused)) {
            status = "kill_switch_blocked";
            error = "Kill Switch сработал: связь с обходом потеряна";
          } else if (bridgeMode && bridgeMode.upstream_ok === false && bridgeMode.upstream_kind === "direct") {
            status = "pac_active";
            error = "Мост отвечает, но активен Direct (выберите прокси/VPN в AgentAIProxy)";
          } else if (wantFull && !synced) {
            status = "pac_active";
            error = "Перезапустите обновлённый AgentAIProxy, чтобы мост пропускал все домены";
          } else if (!bridgeMode) {
            status = "pac_active";
            error = "Мост ответил, но статус транспорта (/extension-mode) не получен";
          } else {
            status = "pac_active";
            error = null;
          }
        } catch (setErr) {
          status = "direct_fallback";
          error = setErr && setErr.message ? setErr.message : String(setErr);
        }
      }
    } else if (killSwitchMode) {
      const strictPac = makeStrictPac(effectivePac, resolvedPort, wantFull);
      try {
        const res = await applyChromeProxySettings({
          mode: "pac_script",
          pacScript: { data: toAsciiPacScript(strictPac) }
        });
        levelOfControl = res.levelOfControl;
        if (res.conflict) {
          status = "proxy_conflict";
          error = "Прокси перехвачен другим расширением (Kill Switch не применён)";
        } else {
          status = "kill_switch_blocked";
          error = "Мост недоступен — Kill Switch блокирует запросы без утечки IP";
        }
      } catch (setErr) {
        status = "kill_switch_blocked";
        error = setErr && setErr.message ? setErr.message : String(setErr);
      }
    } else {
      try {
        const res = await applyChromeProxySettings({ mode: "direct" });
        levelOfControl = res.levelOfControl;
        if (res.conflict) {
          status = "proxy_conflict";
          error = "Прокси перехвачен другим расширением или политикой";
        } else {
          status = "direct_fallback";
        }
      } catch (setErr) {
        status = "direct_fallback";
        error = setErr && setErr.message ? setErr.message : String(setErr);
      }
    }

    nextState = {
      enabled: true,
      fullProxyMode: wantFull,
      fullProxyExpiresAt: wantFull ? fullProxyExpiresAt : null,
      proxyAllForeign,
      killSwitchMode,
      status,
      bridgePort: resolvedPort,
      bridgeReachable: probe.reachable,
      latencyMs: probe.latencyMs,
      lastCheckedAt: Date.now(),
      proxyRuleCount,
      pacSource: wantFull ? "full" : pacSource,
      levelOfControl,
      error,
      activePacRules
    };
  } catch (unexpectedErr) {
    nextState = {
      enabled: true,
      fullProxyMode: wantFull,
      fullProxyExpiresAt: wantFull ? fullProxyExpiresAt : null,
      proxyAllForeign: Boolean(stored.proxyAllForeign),
      killSwitchMode: Boolean(stored.killSwitchMode),
      status: "direct_fallback",
      bridgePort: cfg.bridgePort,
      bridgeReachable: false,
      latencyMs: null,
      lastCheckedAt: Date.now(),
      proxyRuleCount: 0,
      pacSource: "none",
      levelOfControl: null,
      error: unexpectedErr && unexpectedErr.message ? unexpectedErr.message : String(unexpectedErr),
      activePacRules: { direct: [], updater: [], proxy: [] }
    };
  }

  await updateBadge(
    nextState.status,
    nextState.bridgePort,
    Boolean(nextState.fullProxyMode || nextState.proxyAllForeign)
  );
  await chrome.storage.local.set(nextState);
  return nextState;
}

/* ============================================================================
 * Standalone geo-unlock manager (works independently of AgentAIProxy bridge).
 * Registers MAIN-world `unlock-hook.js` per enabled site via chrome.scripting.
 * ========================================================================== */

const DEFAULT_UNLOCK_SETTINGS = {
  flow: true,
  flowmusic: true,
  aistudio: true
};

const UNLOCK_SITES = {
  flow: {
    id: "aap-unlock-flow",
    matches: ["https://flow.google.com/*"]
  },
  flowmusic: {
    id: "aap-unlock-flowmusic",
    matches: ["https://flowmusic.app/*", "https://www.flowmusic.app/*"]
  },
  aistudio: {
    id: "aap-unlock-aistudio",
    matches: ["https://aistudio.google.com/*"]
  }
};

function normalizeUnlockSettings(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  return {
    flow: typeof src.flow === "boolean" ? src.flow : DEFAULT_UNLOCK_SETTINGS.flow,
    flowmusic: typeof src.flowmusic === "boolean" ? src.flowmusic : DEFAULT_UNLOCK_SETTINGS.flowmusic,
    aistudio: typeof src.aistudio === "boolean" ? src.aistudio : DEFAULT_UNLOCK_SETTINGS.aistudio
  };
}

function unlockMatchesEqual(actual, expected) {
  if (!Array.isArray(actual) || actual.length !== expected.length) {
    return false;
  }
  const a = [...actual].sort();
  const b = [...expected].sort();
  return a.every((v, i) => v === b[i]);
}

function buildUnlockRegistration(siteKey) {
  const cfg = UNLOCK_SITES[siteKey];
  return {
    id: cfg.id,
    matches: cfg.matches,
    js: ["unlock-hook.js"],
    runAt: "document_start",
    world: "MAIN",
    persistAcrossSessions: true
  };
}

let unlockQueue = Promise.resolve();

function enqueueUnlockTask(fn) {
  const run = unlockQueue.then(fn);
  unlockQueue = run.catch(() => {});
  return run;
}

async function applyUnlockSettingsInner(settings, forceRefresh = false) {
  if (!chrome.scripting || typeof chrome.scripting.getRegisteredContentScripts !== "function") {
    return {
      ok: false,
      unlockSettings: settings,
      error: "API chrome.scripting недоступно в этом браузере"
    };
  }

  const allIds = Object.values(UNLOCK_SITES).map((s) => s.id);
  let existing = [];
  try {
    existing = await chrome.scripting.getRegisteredContentScripts({ ids: allIds });
  } catch (err) {
    return {
      ok: false,
      unlockSettings: settings,
      error: err && err.message ? err.message : String(err)
    };
  }

  const existingById = new Map(existing.map((item) => [item.id, item]));
  const toUnregister = [];
  const toRegister = [];
  const toUpdate = [];

  for (const [siteKey, cfg] of Object.entries(UNLOCK_SITES)) {
    const want = Boolean(settings[siteKey]);
    const current = existingById.get(cfg.id);

    if (!want) {
      if (current) {
        toUnregister.push(cfg.id);
      }
      continue;
    }

    const descriptor = buildUnlockRegistration(siteKey);
    if (!current) {
      toRegister.push(descriptor);
    } else if (forceRefresh || !unlockMatchesEqual(current.matches, cfg.matches)) {
      toUpdate.push(descriptor);
    }
  }

  try {
    if (toUnregister.length > 0) {
      await chrome.scripting.unregisterContentScripts({ ids: toUnregister });
    }
    if (toUpdate.length > 0) {
      try {
        await chrome.scripting.updateContentScripts(toUpdate);
      } catch (_updateErr) {
        await chrome.scripting.unregisterContentScripts({
          ids: toUpdate.map((d) => d.id)
        });
        await chrome.scripting.registerContentScripts(toUpdate);
      }
    }
    if (toRegister.length > 0) {
      await chrome.scripting.registerContentScripts(toRegister);
    }
    await chrome.storage.local.set({
      unlockSettings: settings,
      unlockError: null
    });
    return { ok: true, unlockSettings: settings, error: null };
  } catch (err) {
    const message = err && err.message ? err.message : String(err);
    await chrome.storage.local.set({
      unlockSettings: settings,
      unlockError: message
    });
    return { ok: false, unlockSettings: settings, error: message };
  }
}

function reconcileUnlockScripts(forceRefresh = false) {
  return enqueueUnlockTask(async () => {
    const stored = await chrome.storage.local.get({ unlockSettings: DEFAULT_UNLOCK_SETTINGS });
    const settings = normalizeUnlockSettings(stored.unlockSettings);
    return applyUnlockSettingsInner(settings, forceRefresh);
  });
}

function setUnlockSite(siteKey, enabled) {
  if (!Object.prototype.hasOwnProperty.call(UNLOCK_SITES, siteKey)) {
    return Promise.resolve({ ok: false, error: `Неизвестный сервис: ${siteKey}` });
  }
  return enqueueUnlockTask(async () => {
    const stored = await chrome.storage.local.get({ unlockSettings: DEFAULT_UNLOCK_SETTINGS });
    const settings = normalizeUnlockSettings(stored.unlockSettings);
    settings[siteKey] = typeof enabled === "boolean" ? enabled : !settings[siteKey];
    return applyUnlockSettingsInner(settings, false);
  });
}

function ensureHealthAlarm() {
  chrome.alarms.get("agent-ai-proxy-health", (alarm) => {
    if (!alarm) {
      chrome.alarms.create("agent-ai-proxy-health", { periodInMinutes: 0.5 });
    }
  });
}

chrome.runtime.onInstalled.addListener((details) => {
  ensureHealthAlarm();
  void applyProxyState();
  void reconcileUnlockScripts(Boolean(details && details.reason === "update"));
});

chrome.runtime.onStartup.addListener(() => {
  ensureHealthAlarm();
  // Always clear temporary login full-browser mode when the browser starts fresh,
  // and push full=0 to the desktop bridge if it still had full_proxy active.
  void enqueueProxyTask(async () => {
    await chrome.storage.local.set({ fullProxyMode: false, fullProxyExpiresAt: null });
  }, true);
  void reconcileUnlockScripts(false);
});

ensureHealthAlarm();
void reconcileUnlockScripts(false);

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "agent-ai-proxy-health") {
    void applyProxyState();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "refresh") {
    applyProxyState()
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg && msg.type === "toggle") {
    let hadFullBeforePause = false;
    enqueueProxyTask(async () => {
      const current = await chrome.storage.local.get({ enabled: true, fullProxyMode: false });
      const enabled = typeof msg.enabled === "boolean" ? msg.enabled : !current.enabled;
      hadFullBeforePause = !enabled && Boolean(current.fullProxyMode);
      const patch = enabled
        ? { enabled: true }
        : { enabled: false, fullProxyMode: false, fullProxyExpiresAt: null };
      await chrome.storage.local.set(patch);
      if (hadFullBeforePause) {
        await syncBridgeFullMode(activeConfig().bridgePort, false);
      }
    }, false)
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg && msg.type === "setFullProxyMode") {
    enqueueProxyTask(async () => {
      const fullProxyMode = typeof msg.fullProxyMode === "boolean"
        ? msg.fullProxyMode
        : !(await chrome.storage.local.get({ fullProxyMode: false })).fullProxyMode;
      await chrome.storage.local.set({
        enabled: true,
        fullProxyMode,
        fullProxyExpiresAt: fullProxyMode ? Date.now() + FULL_PROXY_TTL_MS : null
      });
    }, true)
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg && msg.type === "getUnlockState") {
    chrome.storage.local
      .get({ unlockSettings: DEFAULT_UNLOCK_SETTINGS, unlockError: null })
      .then((stored) =>
        sendResponse({
          ok: true,
          unlockSettings: normalizeUnlockSettings(stored.unlockSettings),
          unlockError: stored.unlockError || null
        })
      )
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg && msg.type === "setUnlockSite") {
    setUnlockSite(msg.site, msg.enabled)
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  return false;
});
