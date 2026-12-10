/* global importScripts, chrome */

const DEFAULT_CONFIG = {
  bridgePort: 18080,
  pacScript: "function FindProxyForURL(url, host) { return 'DIRECT'; }"
};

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
    "      dnsDomainIs(h, '.lan') || dnsDomainIs(h, '.internal')) {",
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
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/proxy.pac?probe=1`, {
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
      error: isAbort ? "Таймаут (1.5 с)" : "Мост не запущен"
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

let applyQueue = Promise.resolve();
let stateVersion = 0;

function applyProxyState() {
  const targetVersion = stateVersion;
  const run = applyQueue.then(() => applyProxyStateInner(targetVersion));
  applyQueue = run.catch(() => {});
  return run;
}

async function applyPausedState(cfg) {
  await syncBridgeFullMode(cfg.bridgePort, false);
  await chrome.proxy.settings.set({
    value: { mode: "direct" },
    scope: "regular"
  });
  const nextState = {
    enabled: false,
    fullProxyMode: false,
    status: "disabled",
    bridgePort: cfg.bridgePort,
    bridgeReachable: null,
    latencyMs: null,
    lastCheckedAt: Date.now(),
    proxyRuleCount: 0,
    pacSource: "none",
    levelOfControl: "controlled_by_this_extension",
    error: null,
    activePacRules: { direct: [], updater: [], proxy: [] }
  };
  await updateBadge("disabled", cfg.bridgePort, false);
  await chrome.storage.local.set(nextState);
  return nextState;
}

async function applyProxyStateInner(expectedVersion) {
  const cfg = activeConfig();
  const stored = await chrome.storage.local.get({
    enabled: true,
    fullProxyMode: false,
    killSwitchMode: false
  });

  if (!stored.enabled) {
    return applyPausedState(cfg);
  }

  await updateBadge("checking", cfg.bridgePort, false);
  const probe = await probeBridge(cfg.bridgePort);

  const latest = await chrome.storage.local.get({
    enabled: true,
    fullProxyMode: false,
    killSwitchMode: false
  });
  if (!latest.enabled) {
    return applyPausedState(cfg);
  }
  if (stateVersion !== expectedVersion) {
    return latest;
  }

  const effectivePac = probe.pacText || cfg.pacScript;
  const pacSource = probe.pacText ? "live" : "bundled";
  const activePacRules = {
    direct: extractPacRuleArray(effectivePac, "_DIRECT_RULES"),
    updater: extractPacRuleArray(effectivePac, "_UPDATER_RULES"),
    proxy: extractPacRuleArray(effectivePac, "_PROXY_RULES")
  };
  const proxyRuleCount = activePacRules.proxy.length + activePacRules.updater.length;
  const wantFull = Boolean(latest.fullProxyMode);
  const resolvedPort = probe.port || cfg.bridgePort;

  let status;
  let error = probe.error;
  let levelOfControl = null;
  let killSwitchMode = Boolean(latest.killSwitchMode);

  if (probe.reachable) {
    const [synced, bridgeMode] = await Promise.all([
      syncBridgeFullMode(resolvedPort, wantFull),
      fetchBridgeMode(resolvedPort)
    ]);
    if (bridgeMode && typeof bridgeMode.kill_switch === "boolean") {
      killSwitchMode = bridgeMode.kill_switch;
    }
    const basePac = wantFull ? buildAllBrowserPac(resolvedPort, killSwitchMode) : effectivePac;
    const pacToApply = killSwitchMode ? basePac.replace(/;\s*DIRECT/g, "") : basePac;
    try {
      await chrome.proxy.settings.set({
        value: {
          mode: "pac_script",
          pacScript: { data: toAsciiPacScript(pacToApply) }
        },
        scope: "regular"
      });
      const proxyInfo = await chrome.proxy.settings.get({ incognito: false });
      levelOfControl = proxyInfo ? proxyInfo.levelOfControl : null;
      if (levelOfControl && levelOfControl !== "controlled_by_this_extension") {
        status = "proxy_conflict";
        error = "Прокси перехвачен другим расширением или политикой";
      } else if (killSwitchMode && bridgeMode && bridgeMode.tripped) {
        status = "kill_switch_blocked";
        error = "Kill Switch сработал: связь с обходом потеряна";
      } else {
        status = "pac_active";
        error =
          wantFull && !synced
            ? "Перезапустите обновлённый AgentAIProxy, чтобы мост пропускал все домены"
            : null;
      }
    } catch (setErr) {
      status = "direct_fallback";
      error = setErr && setErr.message ? setErr.message : String(setErr);
    }
  } else if (killSwitchMode) {
    const strictBase = wantFull ? buildAllBrowserPac(resolvedPort, true) : effectivePac;
    const strictPac = strictBase.replace(/;\s*DIRECT/g, "");
    await chrome.proxy.settings.set({
      value: {
        mode: "pac_script",
        pacScript: { data: toAsciiPacScript(strictPac) }
      },
      scope: "regular"
    });
    status = "kill_switch_blocked";
    error = "Мост недоступен — Kill Switch блокирует запросы без утечки IP";
  } else {
    await chrome.proxy.settings.set({
      value: { mode: "direct" },
      scope: "regular"
    });
    status = "direct_fallback";
  }

  const nextState = {
    enabled: true,
    fullProxyMode: wantFull,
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

  await updateBadge(status, resolvedPort, wantFull);
  await chrome.storage.local.set(nextState);
  return nextState;
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("agent-ai-proxy-health", { periodInMinutes: 0.5 });
  void applyProxyState();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create("agent-ai-proxy-health", { periodInMinutes: 0.5 });
  void applyProxyState();
});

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
    stateVersion += 1;
    const enabled = Boolean(msg.enabled);
    const patch = enabled ? { enabled: true } : { enabled: false, fullProxyMode: false };
    chrome.storage.local
      .set(patch)
      .then(() => applyProxyState())
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg && msg.type === "setFullProxyMode") {
    stateVersion += 1;
    chrome.storage.local
      .set({ enabled: true, fullProxyMode: Boolean(msg.fullProxyMode) })
      .then(() => applyProxyState())
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  return false;
});
