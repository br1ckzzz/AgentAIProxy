#!/usr/bin/env bash
set -euo pipefail

SKIP_UI_BUILD=0
SKIP_SIDECARS=0
KEEP_OLD_VERSIONS=0
ARCH_ARG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-ui-build) SKIP_UI_BUILD=1 ;;
    --skip-sidecars) SKIP_SIDECARS=1 ;;
    --keep-old-versions) KEEP_OLD_VERSIONS=1 ;;
    --arch)
      if [[ $# -lt 2 ]]; then
        echo "Missing value for --arch (expected x64 or arm64)" >&2
        exit 2
      fi
      ARCH_ARG="$2"
      shift
      ;;
    --arch=*)
      ARCH_ARG="${1#*=}"
      ;;
    *)
      echo "Unknown flag: $1" >&2
      echo "Usage: $0 [--arch x64|arm64] [--skip-ui-build] [--skip-sidecars] [--keep-old-versions]" >&2
      exit 2
      ;;
  esac
  shift
done

ARCH_RAW="${ARCH_ARG:-${TARGET_ARCH:-$(uname -m)}}"
case "$ARCH_RAW" in
  x86_64|amd64|x64)
    ARCH_LABEL="x64"
    README_ARCH="x86_64"
    ;;
  aarch64|arm64)
    ARCH_LABEL="arm64"
    README_ARCH="arm64"
    ;;
  *)
    echo "Unsupported Linux architecture: ${ARCH_RAW} (expected x64/x86_64/amd64 or arm64/aarch64)" >&2
    exit 2
    ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(node -p "require('./crates/desktop/tauri.conf.json').version")"
PKG_NAME="AgentAIProxy-v${VERSION}-linux-${ARCH_LABEL}"
EXT_NAME="AgentAIProxy-v${VERSION}-browser-extension.zip"
STAGE_ROOT="${ROOT_DIR}/target/package-linux-${ARCH_LABEL}"
STAGE_DIR="${STAGE_ROOT}/${PKG_NAME}"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}/dist}"
DIST_DIR="${OUT_DIR}"

echo "==> Packaging ${PKG_NAME}"

if [[ "$SKIP_UI_BUILD" -eq 0 ]]; then
  echo "==> Building UI"
  (cd ui && npm ci && npm run build)
fi

echo "==> Building Rust release workspace"
cargo build --release --workspace

rm -rf "$STAGE_ROOT"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/icons" "$STAGE_DIR/browser-extension" "$DIST_DIR"

if [[ "$KEEP_OLD_VERSIONS" -eq 0 ]]; then
  shopt -s nullglob
  for old_archive in \
    "${DIST_DIR}"/AgentAIProxy-v*-linux-"${ARCH_LABEL}".tar.gz \
    "${DIST_DIR}"/AgentAIProxy-v*-browser-extension.zip; do
    base="$(basename "$old_archive")"
    if [[ "$base" != "${PKG_NAME}.tar.gz" && "$base" != "${EXT_NAME}" ]]; then
      echo "==> Removing old archive ${base}"
      rm -f "$old_archive"
    fi
  done
  shopt -u nullglob
fi

cp target/release/AgentAIProxy "$STAGE_DIR/AgentAIProxy"
cp target/release/AgentAIProxy-Recovery "$STAGE_DIR/AgentAIProxy-Recovery"
cp target/release/agent-ai-elevated-helper "$STAGE_DIR/agent-ai-elevated-helper"
cp target/release/agent-ai-shim "$STAGE_DIR/agent-ai-shim"
chmod 755 "$STAGE_DIR/AgentAIProxy" "$STAGE_DIR/AgentAIProxy-Recovery" "$STAGE_DIR/agent-ai-elevated-helper" "$STAGE_DIR/agent-ai-shim"

cp crates/desktop/icons/icon.png "$STAGE_DIR/icons/icon.png"
cp -r browser-extension/* "$STAGE_DIR/browser-extension/"

if [[ "$SKIP_SIDECARS" -eq 0 ]]; then
  echo "==> Downloading and verifying pinned Linux ${ARCH_LABEL} sidecars"
  TMP_DL="$(mktemp -d)"
  trap 'rm -rf "$TMP_DL"' EXIT

  case "$ARCH_LABEL" in
    x64)
      XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
      XRAY_ARCHIVE_SHA256="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
      XRAY_BIN_SHA256="e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"

      WP_URL="https://github.com/bropines/awg-wireproxy/releases/download/v2.1.0/awg-wireproxy_2.1.0_linux_amd64.tar.gz"
      WP_ARCHIVE_SHA256="aa05dbc67198b56417334e4aa8bfca73cd23ba946eb70e1c7205b2319d618311"
      WP_BIN_SHA256="619f3e7b4aa6e9f6af38a826f30578d0e2eca9f932e93f518220884e9b7e10a6"

      USQUE_URL="https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_linux_amd64.zip"
      USQUE_ARCHIVE_SHA256="5a59df1db181e4bb3b8f362534c033d5a547477656c231b6bea906b01ce7be72"
      USQUE_BIN_SHA256="685eaae54fb08cbc4f4723032801b00ab519ab7216deaa28d9adf403c27f7084"
      ;;
    arm64)
      XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip"
      XRAY_ARCHIVE_SHA256="64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"
      XRAY_BIN_SHA256="c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a"

      WP_URL="https://github.com/bropines/awg-wireproxy/releases/download/v2.1.0/awg-wireproxy_2.1.0_linux_arm64.tar.gz"
      WP_ARCHIVE_SHA256="e5fa9c2b675ba250af475ff84f7ef2cac8f61b0ffdb857e8e542fcf9728c6b60"
      WP_BIN_SHA256="1521605241633d55108ddd6c7af7323e0b2492d61b6179f7b5a9c83b35a1caa7"

      USQUE_URL="https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_linux_arm64.zip"
      USQUE_ARCHIVE_SHA256="8139041c0eaf372c2dd5408c3be0bfee56b736d50aba4d03ef1856b135783531"
      USQUE_BIN_SHA256="4687a8aa4a1a7f897ffffffef8133ee34532b5713c9263601601678f8f320b4a"
      ;;
  esac

  curl -fsSL "$XRAY_URL" -o "$TMP_DL/xray.zip"
  ACTUAL_XRAY_ARCHIVE="$(sha256sum "$TMP_DL/xray.zip" | awk '{print $1}')"
  if [[ "$ACTUAL_XRAY_ARCHIVE" != "$XRAY_ARCHIVE_SHA256" ]]; then
    echo "Xray archive SHA-256 mismatch: expected $XRAY_ARCHIVE_SHA256 got $ACTUAL_XRAY_ARCHIVE" >&2
    exit 1
  fi
  unzip -q -j "$TMP_DL/xray.zip" xray -d "$STAGE_DIR/bin"
  ACTUAL_XRAY_BIN="$(sha256sum "$STAGE_DIR/bin/xray" | awk '{print $1}')"
  if [[ "$ACTUAL_XRAY_BIN" != "$XRAY_BIN_SHA256" ]]; then
    echo "Xray binary SHA-256 mismatch: expected $XRAY_BIN_SHA256 got $ACTUAL_XRAY_BIN" >&2
    exit 1
  fi
  chmod 755 "$STAGE_DIR/bin/xray"

  curl -fsSL "$WP_URL" -o "$TMP_DL/wp.tar.gz"
  ACTUAL_WP_ARCHIVE="$(sha256sum "$TMP_DL/wp.tar.gz" | awk '{print $1}')"
  if [[ "$ACTUAL_WP_ARCHIVE" != "$WP_ARCHIVE_SHA256" ]]; then
    echo "wireproxy archive SHA-256 mismatch: expected $WP_ARCHIVE_SHA256 got $ACTUAL_WP_ARCHIVE" >&2
    exit 1
  fi
  tar -xzf "$TMP_DL/wp.tar.gz" -C "$TMP_DL" wireproxy
  ACTUAL_WP_BIN="$(sha256sum "$TMP_DL/wireproxy" | awk '{print $1}')"
  if [[ "$ACTUAL_WP_BIN" != "$WP_BIN_SHA256" ]]; then
    echo "wireproxy binary SHA-256 mismatch: expected $WP_BIN_SHA256 got $ACTUAL_WP_BIN" >&2
    exit 1
  fi
  mv "$TMP_DL/wireproxy" "$STAGE_DIR/bin/wireproxy"
  chmod 755 "$STAGE_DIR/bin/wireproxy"

  USQUE_CACHED=""
  for candidate in \
    "${XDG_DATA_HOME:-$HOME/.local/share}/AgentAIProxy/bin/usque" \
    "${ROOT_DIR}/crates/desktop/resources/bin/usque" \
    "${ROOT_DIR}/target/sidecar-cache/${ARCH_LABEL}/usque" \
    "${ROOT_DIR}/target/sidecar-cache/usque"; do
    if [[ -f "$candidate" ]]; then
      ACTUAL_CACHED_USQUE="$(sha256sum "$candidate" | awk '{print $1}')"
      if [[ "$ACTUAL_CACHED_USQUE" == "$USQUE_BIN_SHA256" ]]; then
        USQUE_CACHED="$candidate"
        break
      fi
    fi
  done

  if [[ -n "$USQUE_CACHED" ]]; then
    echo "  Sidecar usque: verified cache hit (${USQUE_CACHED})"
    cp "$USQUE_CACHED" "$STAGE_DIR/bin/usque"
    chmod 755 "$STAGE_DIR/bin/usque"
  elif curl -fsSL "$USQUE_URL" -o "$TMP_DL/usque.zip"; then
    ACTUAL_USQUE_ARCHIVE="$(sha256sum "$TMP_DL/usque.zip" | awk '{print $1}')"
    if [[ "$ACTUAL_USQUE_ARCHIVE" != "$USQUE_ARCHIVE_SHA256" ]]; then
      echo "usque archive SHA-256 mismatch: expected $USQUE_ARCHIVE_SHA256 got $ACTUAL_USQUE_ARCHIVE" >&2
      exit 1
    fi
    unzip -q -j "$TMP_DL/usque.zip" usque -d "$STAGE_DIR/bin"
    ACTUAL_USQUE_BIN="$(sha256sum "$STAGE_DIR/bin/usque" | awk '{print $1}')"
    if [[ "$ACTUAL_USQUE_BIN" != "$USQUE_BIN_SHA256" ]]; then
      echo "usque binary SHA-256 mismatch: expected $USQUE_BIN_SHA256 got $ACTUAL_USQUE_BIN" >&2
      exit 1
    fi
    chmod 755 "$STAGE_DIR/bin/usque"
    mkdir -p "${ROOT_DIR}/target/sidecar-cache/${ARCH_LABEL}"
    cp "$STAGE_DIR/bin/usque" "${ROOT_DIR}/target/sidecar-cache/${ARCH_LABEL}/usque"
  else
    if [[ -n "${CI:-}" ]]; then
      echo "Failed to download pinned usque archive: $USQUE_URL" >&2
      exit 1
    fi
    echo "WARNING: Failed to download optional usque sidecar (offline?); continuing without bin/usque." >&2
  fi
fi

cat > "$STAGE_DIR/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"
APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$ICON_DIR" "$APPS_DIR"
cp "$APP_DIR/icons/icon.png" "$ICON_DIR/agentaiproxy.png"
cat > "$APPS_DIR/agentaiproxy.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=AgentAIProxy
Comment=Local AI proxy and split-tunnel manager
Exec="$APP_DIR/AgentAIProxy"
Icon=$ICON_DIR/agentaiproxy.png
Terminal=false
Categories=Network;Utility;
DESK
echo "Installed desktop entry at $APPS_DIR/agentaiproxy.desktop"
echo "Run directly: $APP_DIR/AgentAIProxy"
EOF
chmod 755 "$STAGE_DIR/install.sh"

cp "$ROOT_DIR/scripts/restore-internet.sh" "$STAGE_DIR/restore-internet.sh"
chmod 755 "$STAGE_DIR/restore-internet.sh"

cat > "$STAGE_DIR/README-LINUX.txt" <<EOF
AgentAIProxy v${VERSION} (Linux ${README_ARCH})

System dependencies (Debian / Ubuntu):
  sudo apt update
  sudo apt install -y libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 zenity

Optional dependencies:
  - polkit (pkexec) for Split-TUN (/dev/net/tun, interface agentaiproxy0) and Split-DNS (systemd-resolved / resolvectl)
  - iproute2 (ip) for Split-TUN interface routing
  - libsecret-tools (secret-tool) for GNOME Keyring / KWallet Antigravity Classic account sync
  - wl-clipboard (wl-copy) or xclip for system tray clipboard copy support

Bundled sidecars (bin/):
  - xray      (Xray-core v26.11.9 for VLESS/VMess/Trojan/Shadowsocks/Hysteria2)
  - wireproxy (awg-wireproxy v2.1.0 for AmneziaWG and Cloudflare WARP)
  - usque     (Diniboy1123/usque v5.0.0 for Cloudflare WARP MASQUE over HTTP/3)

Auto-discovery of AI apps:
  AgentAIProxy automatically scans \$PATH, /usr/bin, /usr/local/bin, /snap/bin, Flatpak exports,
  /opt, ~/Applications (*.AppImage), ~/.local/bin, nvm/fnm/pnpm CLI directories, and ~/.config/*.
  User .desktop shortcut trampolines are written only to ~/.local/share/applications/ with SHA-256 backup.
  If a custom or versioned binary is installed elsewhere, attach it manually in the Apps tab.

Quick start:
  1. Optional: ./install.sh          (adds desktop menu entry and icon)
  2. Run:      ./AgentAIProxy
  3. Recovery: ./AgentAIProxy-Recovery (supports --dry-run, --full-uninstall, --quiet, --json)
               or ./restore-internet.sh
EOF

echo "==> Creating archive ${DIST_DIR}/${PKG_NAME}.tar.gz"
tar -czf "${DIST_DIR}/${PKG_NAME}.tar.gz" -C "$STAGE_ROOT" "$PKG_NAME"

echo "==> Packaging browser extension zip ${DIST_DIR}/${EXT_NAME}"
rm -f "${DIST_DIR}/${EXT_NAME}"
(cd browser-extension && zip -q -r "${DIST_DIR}/${EXT_NAME}" .)

echo "==> Writing SHA256SUMS.txt"
(cd "$DIST_DIR" && sha256sum "${PKG_NAME}.tar.gz" "${EXT_NAME}" > SHA256SUMS.txt)
cat "${DIST_DIR}/SHA256SUMS.txt"
