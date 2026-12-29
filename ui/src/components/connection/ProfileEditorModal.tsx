import type { Dispatch, SetStateAction } from "react";
import type { VlessFormInput } from "../../utils/uiHelpers";

export type EditorProtocol =
  | "vless"
  | "vmess"
  | "trojan"
  | "ss"
  | "amneziawg"
  | "http"
  | "https"
  | "socks4"
  | "socks4a"
  | "socks5"
  | "socks5h"
  | "socks5s";

export interface ProfileEditorModalProps {
  platform?: string;
  open: boolean;
  editingId: string | null;
  editingHasSecret: boolean;
  editorProtocol: EditorProtocol;
  profileName: string;
  proxyHost: string;
  proxyPort: string;
  proxyUser: string;
  proxyPass: string;
  rawXrayUri: string;
  showEditorSecrets: boolean;
  vless: VlessFormInput;
  editorError: string | null;
  busyKey: string | null;
  onClose: () => void;
  onChangeProfileName: (val: string) => void;
  onChangeEditorProtocol: (proto: EditorProtocol) => void;
  onChangeShowEditorSecrets: (show: boolean) => void;
  onChangeVless: Dispatch<SetStateAction<VlessFormInput>>;
  onChangeRawXrayUri: (val: string) => void;
  onChangeProxyHost: (val: string) => void;
  onChangeProxyPort: (val: string) => void;
  onChangeProxyUser: (val: string) => void;
  onChangeProxyPass: (val: string) => void;
  onSave: () => void;
}

export function ProfileEditorModal({
  platform,
  open,
  editingId,
  editingHasSecret,
  editorProtocol,
  profileName,
  proxyHost,
  proxyPort,
  proxyUser,
  proxyPass,
  rawXrayUri,
  showEditorSecrets,
  vless,
  editorError,
  busyKey,
  onClose,
  onChangeProfileName,
  onChangeEditorProtocol,
  onChangeShowEditorSecrets,
  onChangeVless,
  onChangeRawXrayUri,
  onChangeProxyHost,
  onChangeProxyPort,
  onChangeProxyUser,
  onChangeProxyPass,
  onSave,
}: ProfileEditorModalProps) {
  if (!open) {
    return null;
  }
  const isLinux = platform === "linux";
  const secretStorageLabel = isLinux ? "локальном хранилище (ChaCha20)" : "DPAPI";
  const secretPlaceholder = isLinux ? "Сохранён (ChaCha20)" : "Сохранён в DPAPI";

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Редактор профиля прокси"
      onClick={(e) => {
        if (e.target === e.currentTarget && busyKey === null) onClose();
      }}
    >
      <div className="modal" style={{ width: "min(640px, 100%)" }}>
        <div className="modal-header">
          <h3 className="modal-title">
            {editingId ? "Изменить профиль" : "Новый профиль подключения"}
          </h3>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            aria-label="Закрыть"
            disabled={busyKey !== null}
            onClick={onClose}
          >
            ✕
          </button>
        </div>

        {editingHasSecret && (
          <div className="inline-alert">
            Секрет профиля сохранён в {secretStorageLabel} и не отображается. Оставьте поля секретов
            пустыми, чтобы сохранить текущий ключ/пароль, или введите новые данные для замены.
          </div>
        )}

        <div className="grid-form">
          <div className="field">
            <label htmlFor="prof-name">Название</label>
            <input
              id="prof-name"
              className="input"
              placeholder="Например, NL VLESS Reality"
              value={profileName}
              onChange={(e) => onChangeProfileName(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="prof-proto">Протокол</label>
            <select
              id="prof-proto"
              className="select"
              value={editorProtocol}
              onChange={(e) => onChangeEditorProtocol(e.target.value as EditorProtocol)}
            >
              <option value="vless">VLESS (Xray: Reality / TLS / gRPC / XHTTP / WS)</option>
              <option value="amneziawg">AmneziaWG / WireGuard (vpn://, amneziawg://, .conf)</option>
              <option value="vmess">VMess (Xray URI)</option>
              <option value="trojan">Trojan (Xray URI)</option>
              <option value="ss">Shadowsocks (SIP002 URI)</option>
              <option value="socks5">SOCKS5</option>
              <option value="socks5h">SOCKS5h (удалённый DNS)</option>
              <option value="socks5s">SOCKS5s (SOCKS5 поверх TLS)</option>
              <option value="socks4">SOCKS4</option>
              <option value="socks4a">SOCKS4a</option>
              <option value="http">HTTP CONNECT</option>
              <option value="https">HTTPS CONNECT (TLS)</option>
            </select>
          </div>
        </div>

        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={showEditorSecrets}
            onChange={(e) => onChangeShowEditorSecrets(e.target.checked)}
          />
          <span>Показать вводимые секреты (UUID / pbk / пароль / URI)</span>
        </label>

        {editorProtocol === "vless" ? (
          <>
            <div className="grid-form">
              <div className="field">
                <label htmlFor="vless-host">Сервер (хост или IP)</label>
                <input
                  id="vless-host"
                  className="input mono"
                  placeholder="vpn.example.com"
                  value={vless.host}
                  onChange={(e) => onChangeVless((s) => ({ ...s, host: e.target.value }))}
                />
              </div>
              <div className="field">
                <label htmlFor="vless-port">Порт</label>
                <input
                  id="vless-port"
                  type="number"
                  min={1}
                  max={65535}
                  className="input mono"
                  value={vless.port}
                  onChange={(e) => onChangeVless((s) => ({ ...s, port: Number(e.target.value) }))}
                />
              </div>
              <div className="field">
                <label htmlFor="vless-uuid">UUID</label>
                <input
                  id="vless-uuid"
                  type={showEditorSecrets ? "text" : "password"}
                  className="input mono"
                  placeholder={editingHasSecret ? secretPlaceholder : "xxxxxxxx-xxxx-..."}
                  value={vless.uuid}
                  onChange={(e) => onChangeVless((s) => ({ ...s, uuid: e.target.value }))}
                />
              </div>
              <div className="field">
                <label htmlFor="vless-transport">Транспорт</label>
                <select
                  id="vless-transport"
                  className="select"
                  value={vless.transport}
                  onChange={(e) =>
                    onChangeVless((s) => ({
                      ...s,
                      transport: e.target.value as VlessFormInput["transport"],
                    }))
                  }
                >
                  <option value="tcp">TCP / XTLS-Vision</option>
                  <option value="xhttp">XHTTP / SplitHTTP</option>
                  <option value="grpc">gRPC</option>
                  <option value="ws">WebSocket (WS)</option>
                  <option value="httpupgrade">HTTPUpgrade</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="vless-security">Безопасность</label>
                <select
                  id="vless-security"
                  className="select"
                  value={vless.security}
                  onChange={(e) =>
                    onChangeVless((s) => ({
                      ...s,
                      security: e.target.value as VlessFormInput["security"],
                    }))
                  }
                >
                  <option value="reality">REALITY</option>
                  <option value="tls">TLS</option>
                  <option value="none">Нет</option>
                </select>
              </div>
              {vless.transport === "tcp" &&
                (vless.security === "tls" || vless.security === "reality") && (
                  <div className="field">
                    <label htmlFor="vless-flow">Flow</label>
                    <select
                      id="vless-flow"
                      className="select"
                      value={vless.flow}
                      onChange={(e) => onChangeVless((s) => ({ ...s, flow: e.target.value }))}
                    >
                      <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                      <option value="xtls-rprx-vision-udp443">xtls-rprx-vision-udp443</option>
                      <option value="">Без flow</option>
                    </select>
                  </div>
                )}
            </div>

            {(vless.security === "tls" || vless.security === "reality") && (
              <div className="grid-form">
                <div className="field">
                  <label htmlFor="vless-sni">SNI</label>
                  <input
                    id="vless-sni"
                    className="input mono"
                    value={vless.sni}
                    onChange={(e) => onChangeVless((s) => ({ ...s, sni: e.target.value }))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="vless-fp">uTLS Fingerprint (fp)</label>
                  <select
                    id="vless-fp"
                    className="select"
                    value={vless.fp}
                    onChange={(e) => onChangeVless((s) => ({ ...s, fp: e.target.value }))}
                  >
                    <option value="chrome">chrome</option>
                    <option value="firefox">firefox</option>
                    <option value="safari">safari</option>
                    <option value="edge">edge</option>
                    <option value="ios">ios</option>
                    <option value="android">android</option>
                    <option value="random">random</option>
                    <option value="randomized">randomized</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="vless-alpn">ALPN</label>
                  <input
                    id="vless-alpn"
                    className="input mono"
                    placeholder="h2,http/1.1"
                    value={vless.alpn}
                    onChange={(e) => onChangeVless((s) => ({ ...s, alpn: e.target.value }))}
                  />
                </div>
              </div>
            )}

            {vless.security === "reality" && (
              <div className="grid-form">
                <div className="field">
                  <label htmlFor="vless-pbk">Public Key (pbk) *</label>
                  <input
                    id="vless-pbk"
                    type={showEditorSecrets ? "text" : "password"}
                    className="input mono"
                    value={vless.pbk}
                    onChange={(e) => onChangeVless((s) => ({ ...s, pbk: e.target.value }))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="vless-sid">Short ID (sid)</label>
                  <input
                    id="vless-sid"
                    type={showEditorSecrets ? "text" : "password"}
                    className="input mono"
                    value={vless.sid}
                    onChange={(e) => onChangeVless((s) => ({ ...s, sid: e.target.value }))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="vless-spx">SpiderX (spx)</label>
                  <input
                    id="vless-spx"
                    className="input mono"
                    value={vless.spx}
                    onChange={(e) => onChangeVless((s) => ({ ...s, spx: e.target.value }))}
                  />
                </div>
              </div>
            )}

            {vless.transport === "grpc" && (
              <div className="grid-form">
                <div className="field">
                  <label htmlFor="vless-grpc-svc">gRPC serviceName</label>
                  <input
                    id="vless-grpc-svc"
                    className="input mono"
                    value={vless.grpcServiceName}
                    onChange={(e) =>
                      onChangeVless((s) => ({ ...s, grpcServiceName: e.target.value }))
                    }
                  />
                </div>
                <div className="field">
                  <label htmlFor="vless-grpc-mode">gRPC mode</label>
                  <select
                    id="vless-grpc-mode"
                    className="select"
                    value={vless.grpcMode}
                    onChange={(e) =>
                      onChangeVless((s) => ({
                        ...s,
                        grpcMode: e.target.value as "gun" | "multi",
                      }))
                    }
                  >
                    <option value="gun">gun</option>
                    <option value="multi">multi</option>
                  </select>
                </div>
              </div>
            )}

            {(vless.transport === "xhttp" ||
              vless.transport === "ws" ||
              vless.transport === "httpupgrade") && (
              <div className="grid-form">
                <div className="field">
                  <label htmlFor="vless-path">Путь (path)</label>
                  <input
                    id="vless-path"
                    className="input mono"
                    placeholder="/xhttp"
                    value={vless.path}
                    onChange={(e) => onChangeVless((s) => ({ ...s, path: e.target.value }))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="vless-host-hdr">Заголовок Host</label>
                  <input
                    id="vless-host-hdr"
                    className="input mono"
                    value={vless.hostHeader}
                    onChange={(e) => onChangeVless((s) => ({ ...s, hostHeader: e.target.value }))}
                  />
                </div>
                {vless.transport === "xhttp" && (
                  <div className="field">
                    <label htmlFor="vless-xhttp-mode">Режим XHTTP</label>
                    <select
                      id="vless-xhttp-mode"
                      className="select"
                      value={vless.xhttpMode}
                      onChange={(e) =>
                        onChangeVless((s) => ({
                          ...s,
                          xhttpMode: e.target.value as VlessFormInput["xhttpMode"],
                        }))
                      }
                    >
                      <option value="auto">auto</option>
                      <option value="packet-up">packet-up</option>
                      <option value="stream-up">stream-up</option>
                      <option value="stream-one">stream-one</option>
                    </select>
                  </div>
                )}
              </div>
            )}

            {vless.security === "tls" && (
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={vless.allowInsecure}
                  onChange={(e) =>
                    onChangeVless((s) => ({ ...s, allowInsecure: e.target.checked }))
                  }
                />
                <span>Разрешить непроверяемый TLS-сертификат (allowInsecure — не рекомендуется)</span>
              </label>
            )}
          </>
        ) : editorProtocol === "amneziawg" ? (
          <div className="field">
            <label htmlFor="raw-xray-uri">
              Ссылка vpn:// / amneziawg:// / wireguard:// или содержимое .conf
            </label>
            <textarea
              id="raw-xray-uri"
              rows={7}
              className="textarea mono"
              style={showEditorSecrets ? undefined : ({ WebkitTextSecurity: "disc" } as React.CSSProperties)}
              placeholder={"vpn://... или\n[Interface]\nPrivateKey = ...\nAddress = ...\n\n[Peer]\nPublicKey = ...\nEndpoint = host:port"}
              value={rawXrayUri}
              onChange={(e) => onChangeRawXrayUri(e.target.value)}
            />
          </div>
        ) : editorProtocol === "vmess" ||
          editorProtocol === "trojan" ||
          editorProtocol === "ss" ? (
          <div className="field">
            <label htmlFor="raw-xray-uri">Полная ссылка {editorProtocol}://</label>
            <input
              id="raw-xray-uri"
              type={showEditorSecrets ? "text" : "password"}
              className="input mono"
              placeholder={`${editorProtocol}://...`}
              value={rawXrayUri}
              onChange={(e) => onChangeRawXrayUri(e.target.value)}
            />
          </div>
        ) : (
          <div className="grid-form">
            <div className="field">
              <label htmlFor="proxy-host">Хост / IP</label>
              <input
                id="proxy-host"
                className="input mono"
                placeholder="proxy.example.com"
                value={proxyHost}
                onChange={(e) => onChangeProxyHost(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="proxy-port">Порт</label>
              <input
                id="proxy-port"
                type="number"
                min={1}
                max={65535}
                className="input mono"
                value={proxyPort}
                onChange={(e) => onChangeProxyPort(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="proxy-user">Логин (опционально)</label>
              <input
                id="proxy-user"
                className="input mono"
                placeholder={editingHasSecret ? secretPlaceholder : ""}
                value={proxyUser}
                onChange={(e) => onChangeProxyUser(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="proxy-pass">Пароль (опционально)</label>
              <input
                id="proxy-pass"
                type={showEditorSecrets ? "text" : "password"}
                className="input mono"
                placeholder={editingHasSecret ? secretPlaceholder : ""}
                value={proxyPass}
                onChange={(e) => onChangeProxyPass(e.target.value)}
              />
            </div>
          </div>
        )}

        {editorError && <div className="inline-alert danger">{editorError}</div>}

        <div className="modal-footer">
          <button
            type="button"
            className="btn btn-primary"
            disabled={busyKey !== null}
            onClick={onSave}
          >
            {busyKey === "save_profile" ? "Сохранение…" : "Сохранить профиль"}
          </button>
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Отмена
          </button>
        </div>
      </div>
    </div>
  );
}
