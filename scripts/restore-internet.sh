#!/usr/bin/env bash
# Emergency offline internet recovery for AgentAIProxy on Linux.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

stop_owned_processes() {
  local recovery_ran="$1"
  local data_bin_dir="${XDG_DATA_HOME:-$HOME/.local/share}/AgentAIProxy/bin"
  local script_bin_dir="${SCRIPT_DIR}/bin"
  local pids=()

  if [[ -d /proc ]]; then
    local proc_dir pid exe base cmd
    for proc_dir in /proc/[0-9]*; do
      pid="${proc_dir#/proc/}"
      [[ "$pid" == "$$" ]] && continue
      if [[ "$EUID" -ne 0 && ! -O "$proc_dir" ]]; then
        continue
      fi
      exe="$(readlink "$proc_dir/exe" 2>/dev/null || true)"
      exe="${exe% (deleted)}"
      [[ -n "$exe" ]] || continue
      base="${exe##*/}"
      cmd="$(tr '\0' ' ' < "$proc_dir/cmdline" 2>/dev/null || true)"

      case "$base" in
        AgentAIProxy|agent-ai-elevated-helper)
          if [[ "$recovery_ran" -eq 0 ]]; then
            pids+=("$pid")
          fi
          ;;
        usque|xray|wireproxy)
          if [[ "$exe" == "$script_bin_dir/"* || "$exe" == "$data_bin_dir/"* \
             || "$exe" == *AgentAIProxy* || "$exe" == *agentaiproxy* \
             || "$cmd" == *AgentAIProxy* || "$cmd" == *agentaiproxy* ]]; then
            pids+=("$pid")
          fi
          ;;
      esac
    done
  elif [[ "$recovery_ran" -eq 0 ]] && command -v pkill >/dev/null 2>&1; then
    for name in AgentAIProxy agent-ai-elevated-helper; do
      pkill -x "$name" >/dev/null 2>&1 || true
    done
    for name in usque xray wireproxy; do
      pkill -f "${script_bin_dir}/${name}" >/dev/null 2>&1 || true
      pkill -f "${data_bin_dir}/${name}" >/dev/null 2>&1 || true
    done
    return 0
  fi

  if [[ "${#pids[@]}" -gt 0 ]]; then
    echo "--> Stopping AgentAIProxy-owned background processes (${pids[*]})"
    kill "${pids[@]}" >/dev/null 2>&1 || true
    sleep 0.2
    for pid in "${pids[@]}"; do
      if kill -0 "$pid" >/dev/null 2>&1; then
        kill -9 "$pid" >/dev/null 2>&1 || true
      fi
    done
  fi
}

echo "==> AgentAIProxy emergency internet recovery (Linux)"

# 1. Run standalone Recovery binary (no WebKitGTK needed) or fallback to main binary --recover.
RECOVERY_RAN=0
if [[ -x "$SCRIPT_DIR/AgentAIProxy-Recovery" ]]; then
  echo "--> Running $SCRIPT_DIR/AgentAIProxy-Recovery --quiet"
  "$SCRIPT_DIR/AgentAIProxy-Recovery" --quiet || true
  RECOVERY_RAN=1
elif [[ -x "$SCRIPT_DIR/AgentAIProxy" ]]; then
  echo "--> Running $SCRIPT_DIR/AgentAIProxy --recover"
  "$SCRIPT_DIR/AgentAIProxy" --recover || true
  RECOVERY_RAN=1
fi

# 1a. Best-effort scoped fallback cleanup for AgentAIProxy-owned sidecars (usque, xray, wireproxy)
#     and main/helper binaries when AgentAIProxy-Recovery is unavailable.
stop_owned_processes "$RECOVERY_RAN"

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
