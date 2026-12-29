import type { SidecarKind, SidecarStatus } from "../../types/backend";
import { HelpTip } from "../HelpTip";

export interface AdvancedRoutingCardProps {
  platform?: string;
  advancedOpen: boolean;
  onToggleOpen: () => void;
  sidecars: SidecarStatus[];
  bridgePort: number;
  windowsProxyEnvEnabled: boolean;
  isBusy: boolean;
  busyKey: string | null;
  aiDomainsText: string;
  directBypassText: string;
  customProxyDomainsText: string;
  smartDnsDomainsText: string;
  blockedCountriesText: string;
  wintunExesText: string;
  prefHttpPort: string;
  prefSocksPort: string;
  publicSourcesText: string;
  onChangeAiDomainsText: (val: string) => void;
  onChangeDirectBypassText: (val: string) => void;
  onChangeCustomProxyDomainsText: (val: string) => void;
  onChangeSmartDnsDomainsText: (val: string) => void;
  onChangeBlockedCountriesText: (val: string) => void;
  onChangeWintunExesText: (val: string) => void;
  onChangePrefHttpPort: (val: string) => void;
  onChangePrefSocksPort: (val: string) => void;
  onChangePublicSourcesText: (val: string) => void;
  onDownloadSidecar: (kind: SidecarKind) => void;
  onExportExtension: () => void;
  onToggleWindowsProxyEnv: () => void;
  onSaveBridgePorts: () => void;
  onSaveAdvanced: () => void;
}

export function AdvancedRoutingCard({
  platform,
  advancedOpen,
  onToggleOpen,
  sidecars,
  bridgePort,
  windowsProxyEnvEnabled,
  isBusy,
  busyKey,
  aiDomainsText,
  directBypassText,
  customProxyDomainsText,
  smartDnsDomainsText,
  blockedCountriesText,
  wintunExesText,
  prefHttpPort,
  prefSocksPort,
  publicSourcesText,
  onChangeAiDomainsText,
  onChangeDirectBypassText,
  onChangeCustomProxyDomainsText,
  onChangeSmartDnsDomainsText,
  onChangeBlockedCountriesText,
  onChangeWintunExesText,
  onChangePrefHttpPort,
  onChangePrefSocksPort,
  onChangePublicSourcesText,
  onDownloadSidecar,
  onExportExtension,
  onToggleWindowsProxyEnv,
  onSaveBridgePorts,
  onSaveAdvanced,
}: AdvancedRoutingCardProps) {
  const isLinux = platform === "linux";
  return (
    <section className="card">
      <button
        type="button"
        className="collapsible-trigger"
        aria-expanded={advancedOpen}
        onClick={onToggleOpen}
      >
        <span>Дополнительные настройки (правила доменов, расширение браузера, sidecars)</span>
        <span>{advancedOpen ? "▲" : "▼"}</span>
      </button>

      {advancedOpen && (
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {/* Sidecars */}
          <div>
            <h3 style={{ margin: "0 0 8px", fontSize: 14 }}>
              Вспомогательные компоненты (проверка SHA-256)
            </h3>
            <div className="grid-2">
              {sidecars.map((sc) => (
                <div key={sc.id} className="switch-card">
                  <div className="switch-card-info">
                    <span className="switch-card-title">
                      {sc.file_name} <span className="pill">{sc.version}</span>
                    </span>
                    <span className="switch-card-desc mono" style={{ wordBreak: "break-all" }}>
                      {sc.path}
                    </span>
                    <div className="toolbar-group" style={{ marginTop: 4 }}>
                      {sc.installed ? (
                        <span className={`pill ${sc.verified ? "pill-success" : "pill-danger"}`}>
                          {sc.verified ? "Установлен · SHA-256 OK" : "Хеш не совпадает"}
                        </span>
                      ) : (
                        <span className="pill pill-warn">Не установлен</span>
                      )}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={isBusy}
                    onClick={() => onDownloadSidecar(sc.kind)}
                  >
                    {busyKey === `sidecar_${sc.kind}`
                      ? "Загрузка…"
                      : sc.installed && sc.verified
                        ? "Перепроверить"
                        : "Скачать"}
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Browser Extension & Proxy Env */}
          <div className="grid-2">
            <div className="switch-card">
              <div className="switch-card-info">
                <span className="switch-card-title field-label-inline">
                  <span>Расширение для браузера (Manifest V3)</span>
                  <HelpTip
                    label="Как установить расширение в браузер"
                    text="Сохраняет папку расширения. В Chrome/Edge/Opera откройте chrome://extensions, включите «Режим разработчика» и нажмите «Загрузить распакованное расширение»."
                  />
                </span>
                <span className="switch-card-desc">
                  Экспортирует папку расширения для Chrome/Edge/Brave с селективным проксированием
                  только ИИ-доменов.
                </span>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                disabled={isBusy}
                onClick={onExportExtension}
              >
                Экспортировать
              </button>
            </div>

            <div className="switch-card">
              <div className="switch-card-info">
                <span className="switch-card-title field-label-inline">
                  <span>
                    {isLinux
                      ? "Переменные среды прокси (~/.config/environment.d, опционально)"
                      : "Переменные среды прокси Windows (опционально)"}
                  </span>
                  <HelpTip
                    label="Зачем нужны глобальные переменные HTTP_PROXY/HTTPS_PROXY"
                    text={
                      isLinux
                        ? "Выключено по умолчанию: программы, запущенные через AgentAIProxy, получают прокси изолированно. Включайте только для консольных ИИ-утилит, запускаемых вручную без AgentAIProxy — глобальный Proxy ENV затрагивает новые программы в пользовательской сессии Linux."
                        : "Выключено по умолчанию: программы, запущенные через AgentAIProxy, получают прокси изолированно. Включайте только для консольных ИИ-утилит, запускаемых вручную без AgentAIProxy — глобальный Proxy ENV затрагивает все новые программы в Windows."
                    }
                  />
                </span>
                <span className="switch-card-desc">
                  По умолчанию выкл., чтобы браузеры и лишние программы не шли в мост. Включение
                  запишет <span className="mono">HTTP_PROXY</span> /{" "}
                  <span className="mono">HTTPS_PROXY</span> в{" "}
                  <span className="mono">
                    {isLinux ? "~/.config/environment.d/99-agentaiproxy.conf" : "HKCU\\Environment"}
                  </span>
                  .
                </span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={windowsProxyEnvEnabled}
                aria-label={
                  isLinux ? "Переменные среды прокси Linux" : "Переменные среды прокси Windows"
                }
                className={`toggle${windowsProxyEnvEnabled ? " on" : ""}`}
                disabled={isBusy}
                onClick={onToggleWindowsProxyEnv}
              />
            </div>
          </div>

          {/* Domain Rules & Direct Bypass */}
          <div className="grid-2">
            <div className="field">
              <label htmlFor="rules-ai">ИИ-домены (через прокси/туннель, по строке)</label>
              <textarea
                id="rules-ai"
                className="textarea"
                value={aiDomainsText}
                onChange={(e) => onChangeAiDomainsText(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="rules-direct">
                Исключения DIRECT (всегда напрямую — RU/LAN/локальные)
              </label>
              <textarea
                id="rules-direct"
                className="textarea"
                value={directBypassText}
                onChange={(e) => onChangeDirectBypassText(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="rules-custom-proxy">
                Пользовательские домены для прокси (exact: / keyword: / суффикс)
              </label>
              <textarea
                id="rules-custom-proxy"
                className="textarea"
                value={customProxyDomainsText}
                onChange={(e) => onChangeCustomProxyDomainsText(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="rules-smart-dns">Домены Smart DNS (без прокси)</label>
              <textarea
                id="rules-smart-dns"
                className="textarea"
                value={smartDnsDomainsText}
                onChange={(e) => onChangeSmartDnsDomainsText(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="rules-countries">
                Запрещённые страны выхода (ISO-коды через запятую)
              </label>
              <input
                id="rules-countries"
                className="input mono"
                value={blockedCountriesText}
                onChange={(e) => onChangeBlockedCountriesText(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="rules-wintun-exes">
                Фильтр процессов Split-Tunnel TUN (пусто = все, кроме браузеров; поддержка * и !исключений)
              </label>
              <textarea
                id="rules-wintun-exes"
                className="textarea"
                placeholder={
                  isLinux
                    ? "Пусто: все ИИ-программы (браузеры, Steam, Discord, Telegram обходят TUN напрямую)\nИли укажите список: codex*, claude*, !docker"
                    : "Пусто: все ИИ-программы (браузеры, Steam, Discord, Telegram обходят TUN напрямую)\nИли укажите список: codex*.exe, claude*.exe, !docker.exe"
                }
                value={wintunExesText}
                onChange={(e) => onChangeWintunExesText(e.target.value)}
              />
              <div className="toolbar-group" style={{ marginTop: 6 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={isBusy}
                  onClick={() =>
                    onChangeWintunExesText(
                      (isLinux
                        ? [
                            "codex*",
                            "chatgpt",
                            "antigravity",
                            "language_server*",
                            "claude*",
                            "cursor",
                            "code",
                            "windsurf",
                            "vscodium",
                            "node",
                            "python3",
                            "git",
                            "gemini",
                          ]
                        : [
                            "codex*.exe",
                            "ChatGPT.exe",
                            "Antigravity.exe",
                            "language_server*.exe",
                            "claude*.exe",
                            "Cursor.exe",
                            "Code.exe",
                            "Windsurf.exe",
                            "VSCodium.exe",
                            "msedgewebview2.exe",
                            "node.exe",
                            "python.exe",
                            "git.exe",
                            "gemini.exe",
                          ]
                      ).join("\n"),
                    )
                  }
                >
                  Только ИИ-программы
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  disabled={isBusy}
                  onClick={() => onChangeWintunExesText("")}
                >
                  Авто (без браузеров)
                </button>
              </div>
            </div>
          </div>

          <div className="switch-card">
            <div className="switch-card-info" style={{ flex: 1 }}>
              <span className="switch-card-title">
                Локальные порты моста (текущий HTTP: {bridgePort})
              </span>
              <span className="switch-card-desc">
                По умолчанию HTTP 18080 и SOCKS5 18081 (+9 запасных при занятости). Новые порты
                вступят в силу после перезапуска AgentAIProxy.
              </span>
              <div className="toolbar-group" style={{ marginTop: 8 }}>
                <label className="field" style={{ maxWidth: 140 }}>
                  <span>HTTP / PAC</span>
                  <input
                    aria-label="HTTP порт моста"
                    type="number"
                    min={1024}
                    max={65535}
                    className="input mono"
                    value={prefHttpPort}
                    onChange={(e) => onChangePrefHttpPort(e.target.value)}
                  />
                </label>
                <label className="field" style={{ maxWidth: 140 }}>
                  <span>SOCKS5</span>
                  <input
                    aria-label="SOCKS5 порт моста"
                    type="number"
                    min={1024}
                    max={65535}
                    className="input mono"
                    value={prefSocksPort}
                    onChange={(e) => onChangePrefSocksPort(e.target.value)}
                  />
                </label>
              </div>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              disabled={isBusy}
              onClick={onSaveBridgePorts}
            >
              {busyKey === "save_ports" ? "Сохранение…" : "Сохранить порты"}
            </button>
          </div>

          <div className="field">
            <label htmlFor="rules-public-sources">URL-источники публичных прокси</label>
            <textarea
              id="rules-public-sources"
              className="textarea"
              value={publicSourcesText}
              onChange={(e) => onChangePublicSourcesText(e.target.value)}
            />
          </div>

          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-primary"
              disabled={isBusy}
              onClick={onSaveAdvanced}
            >
              {busyKey === "save_rules" ? "Сохранение…" : "Сохранить правила маршрутизации"}
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
