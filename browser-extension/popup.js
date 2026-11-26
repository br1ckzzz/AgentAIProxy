/* global chrome */

async function renderState() {
  const statusEl = document.getElementById("status");
  const toggleBtn = document.getElementById("toggleBtn");
  const state = await chrome.storage.local.get({
    enabled: true,
    status: "unknown",
    bridgePort: 18080
  });

  const labelMap = {
    pac_active: `Selective PAC active (127.0.0.1:${state.bridgePort})`,
    direct_fallback: `Bridge offline — Direct fallback`,
    disabled: "Paused — Direct mode",
    unknown: "Checking bridge..."
  };

  statusEl.textContent = labelMap[state.status] || state.status;
  toggleBtn.textContent = state.enabled ? "Pause Proxy Routing" : "Enable Proxy Routing";
}

document.getElementById("toggleBtn").addEventListener("click", async () => {
  const state = await chrome.storage.local.get({ enabled: true });
  await chrome.runtime.sendMessage({ type: "toggle", enabled: !state.enabled });
  await renderState();
});

document.getElementById("refreshBtn").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "refresh" });
  await renderState();
});

void renderState();
