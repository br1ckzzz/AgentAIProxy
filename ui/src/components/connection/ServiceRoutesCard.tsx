import { HelpTip } from "../HelpTip";
import type { AiServiceGroup, ProxyProfileView } from "../../types/backend";

const SERVICE_GROUPS: Array<{
  id: AiServiceGroup;
  label: string;
  hint: string;
}> = [
  {
    id: "google",
    label: "Google / Antigravity / Gemini",
    hint: "Antigravity, Gemini, AI Studio, Flow и домены входа Google",
  },
  {
    id: "open_ai",
    label: "OpenAI / ChatGPT / Codex",
    hint: "api.openai.com, chatgpt.com и авторизация OpenAI",
  },
  {
    id: "anthropic",
    label: "Anthropic / Claude",
    hint: "api.anthropic.com и claude.ai",
  },
  {
    id: "cursor",
    label: "Cursor",
    hint: "api2.cursor.sh и cursor.com",
  },
];

interface ServiceRoutesCardProps {
  profiles: ProxyProfileView[];
  overrides: Partial<Record<AiServiceGroup, string>>;
  isBusy: boolean;
  busyKey: string | null;
  onChangeOverride: (group: AiServiceGroup, profileId: string | null) => void;
}

export function ServiceRoutesCard({
  profiles,
  overrides,
  isBusy,
  busyKey,
  onChangeOverride,
}: ServiceRoutesCardProps) {
  const selectableProfiles = profiles.filter((p) => p.id !== "public-pool");
  const activeCount = SERVICE_GROUPS.filter((g) => Boolean(overrides[g.id])).length;

  return (
    <section className="card" aria-label="Маршрут по сервисам">
      <div className="card-header">
        <div>
          <h3 className="card-title field-label-inline" style={{ fontSize: 14 }}>
            <span>Маршрут по ИИ-сервисам (один порт моста)</span>
            <HelpTip
              label="Как работают независимые маршруты по сервисам"
              text="Позволяет пустить, например, Google / Antigravity через один сервер, а OpenAI / Codex — через другой, не меняя порты в приложениях. Домены входа автоматически привязываются к маршруту своего провайдера."
            />
          </h3>
          <p className="card-subtitle">
            По умолчанию все сервисы идут через основной активный профиль.{" "}
            {activeCount > 0 ? `Задано отдельных маршрутов: ${activeCount}.` : ""}
          </p>
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))",
          gap: 10,
          marginTop: 8,
        }}
      >
        {SERVICE_GROUPS.map((grp) => {
          const currentVal = overrides[grp.id] ?? "";
          return (
            <label
              key={grp.id}
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 4,
                padding: "8px 10px",
                borderRadius: 8,
                border: "1px solid var(--border)",
                background: "var(--surface-2, transparent)",
              }}
            >
              <span style={{ fontSize: 12.5, fontWeight: 600 }}>{grp.label}</span>
              <span style={{ fontSize: 11, color: "var(--muted)" }}>{grp.hint}</span>
              <select
                className="select"
                aria-label={`Маршрут для ${grp.label}`}
                value={currentVal}
                disabled={isBusy || busyKey === `svc_route_${grp.id}`}
                onChange={(e) => onChangeOverride(grp.id, e.target.value || null)}
              >
                <option value="">Как основной профиль</option>
                {selectableProfiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.kind_label})
                  </option>
                ))}
              </select>
            </label>
          );
        })}
      </div>
    </section>
  );
}
