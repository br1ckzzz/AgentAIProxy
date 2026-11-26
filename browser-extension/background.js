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

async function isBridgeReachable(port) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/proxy.pac?probe=1`, {
      method: "GET",
      cache: "no-store",
      signal: controller.signal
    });
    return resp.ok;
  } catch (_err) {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

async function applyProxyState() {
  const cfg = activeConfig();
  const stored = await chrome.storage.local.get({ enabled: true });
  if (!stored.enabled) {
    await chrome.proxy.settings.set({
      value: { mode: "direct" },
      scope: "regular"
    });
    await chrome.storage.local.set({
      status: "disabled",
      bridgePort: cfg.bridgePort
    });
    return;
  }

  const reachable = await isBridgeReachable(cfg.bridgePort);
  if (reachable) {
    await chrome.proxy.settings.set({
      value: {
        mode: "pac_script",
        pacScript: { data: cfg.pacScript }
      },
      scope: "regular"
    });
    await chrome.storage.local.set({
      status: "pac_active",
      bridgePort: cfg.bridgePort
    });
  } else {
    await chrome.proxy.settings.set({
      value: { mode: "direct" },
      scope: "regular"
    });
    await chrome.storage.local.set({
      status: "direct_fallback",
      bridgePort: cfg.bridgePort
    });
  }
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
    applyProxyState().then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg && msg.type === "toggle") {
    chrome.storage.local.set({ enabled: Boolean(msg.enabled) }).then(() => {
      applyProxyState().then(() => sendResponse({ ok: true }));
    });
    return true;
  }
  return false;
});
