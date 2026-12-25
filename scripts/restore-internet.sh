#!/usr/bin/env bash
# Emergency offline internet recovery for AgentAIProxy on Linux.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> AgentAIProxy emergency internet recovery (Linux)"

# 1. Run standalone Recovery binary (no WebKitGTK needed) or fallback to main binary --recover.
if [[ -x "$SCRIPT_DIR/AgentAIProxy-Recovery" ]]; then
  echo "--> Running $SCRIPT_DIR/AgentAIProxy-Recovery --quiet"
  "$SCRIPT_DIR/AgentAIProxy-Recovery" --quiet || true
elif [[ -x "$SCRIPT_DIR/AgentAIProxy" ]]; then
  echo "--> Running $SCRIPT_DIR/AgentAIProxy --recover"
  "$SCRIPT_DIR/AgentAIProxy" --recover || true
fi

# 1b. Clean up stale agentaiproxy0 TUN route/interface if left behind.
if command -v ip >/dev/null 2>&1; then
  ip route del 198.18.0.0/15 dev agentaiproxy0 >/dev/null 2>&1 || true
  ip link del agentaiproxy0 >/dev/null 2>&1 || true
fi

# 2. Revert systemd-resolved DNS rules on agentaiproxy0 & flush caches.
if command -v resolvectl >/dev/null 2>&1; then
  echo "--> Reverting systemd-resolved rules on agentaiproxy0 and flushing caches"
  resolvectl revert agentaiproxy0 >/dev/null 2>&1 || true
  resolvectl flush-caches >/dev/null 2>&1 || true
fi

# 3. Restore /etc/resolv.conf backup ONLY if it contains the AgentAIProxy marker.
if [[ -f /etc/resolv.conf.agentaiproxy.bak ]] && [[ -f /etc/resolv.conf ]] && grep -q "# AgentAIProxy managed" /etc/resolv.conf 2>/dev/null; then
  echo "--> Restoring /etc/resolv.conf from /etc/resolv.conf.agentaiproxy.bak"
  if [[ "$EUID" -eq 0 ]]; then
    mv /etc/resolv.conf.agentaiproxy.bak /etc/resolv.conf || true
  elif command -v pkexec >/dev/null 2>&1; then
    pkexec mv /etc/resolv.conf.agentaiproxy.bak /etc/resolv.conf || true
  else
    echo "    (run with sudo to restore /etc/resolv.conf)"
  fi
fi

# 4. Reset GNOME system proxy ONLY if it points to AgentAIProxy localhost PAC.
if command -v gsettings >/dev/null 2>&1; then
  CUR_URL="$(gsettings get org.gnome.system.proxy autoconfig-url 2>/dev/null || true)"
  if [[ "$CUR_URL" == *"127.0.0.1:"*"/proxy.pac"* ]]; then
    echo "--> Resetting GNOME system proxy"
    gsettings set org.gnome.system.proxy mode 'none' || true
    gsettings set org.gnome.system.proxy autoconfig-url '' || true
  fi
fi

# 5. Reset KDE Plasma proxy and trigger KIO reload.
for kw in kwriteconfig6 kwriteconfig5; do
  if command -v "$kw" >/dev/null 2>&1; then
    CUR_KDE="$("${kw/write/read}" --file kioslaverc --group "Proxy Settings" --key "Proxy Config Script" 2>/dev/null || true)"
    if [[ "$CUR_KDE" == *"127.0.0.1:"*"/proxy.pac"* ]]; then
      echo "--> Resetting KDE Plasma system proxy ($kw)"
      "$kw" --file kioslaverc --group "Proxy Settings" --key ProxyType 0 || true
      if command -v dbus-send >/dev/null 2>&1; then
        dbus-send --type=signal /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration string:"" >/dev/null 2>&1 || true
      fi
    fi
    break
  fi
done

# 6. Remove AgentAIProxy systemd user environment file & unset live user env vars.
ENV_CONF="${XDG_CONFIG_HOME:-$HOME/.config}/environment.d/99-agentaiproxy.conf"
if [[ -f "$ENV_CONF" ]]; then
  echo "--> Removing $ENV_CONF"
  rm -f "$ENV_CONF"
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl --user unset-environment \
    HTTP_PROXY HTTPS_PROXY ALL_PROXY \
    http_proxy https_proxy all_proxy \
    NO_PROXY no_proxy NODE_USE_ENV_PROXY >/dev/null 2>&1 || true
fi

echo "==> Done. Normal internet settings have been restored."
