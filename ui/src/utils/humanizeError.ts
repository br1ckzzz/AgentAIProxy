export type ToastKind = "info" | "success" | "warn" | "error";

export interface HumanizedMessage {
  title: string;
  explanation: string;
  technical?: string;
}

interface ErrorPatternRule {
  test: (low: string, raw: string) => boolean;
  title: string;
  explanation: string;
}

const ERROR_RULES: readonly ErrorPatternRule[] = [
  {
    test: (low) =>
      low.includes("address_conflict_198_18_0_1") ||
      low.includes("этот объект уже существует") ||
      low.includes("object already exists") ||
      (low.includes("198.18.0.1") &&
        (low.includes("конфликт") ||
          low.includes("занят") ||
          low.includes("exists") ||
          low.includes("failed"))),
    title: "Конфликт адреса Split-Tunnel TUN",
    explanation:
      "Не удалось включить Split-Tunnel TUN: адрес 198.18.0.1 уже занят другим VPN-клиентом (Clash, Hiddify, v2rayN и др.) или предыдущим адаптером. Отключите TUN в другом VPN или нажмите «Восстановить интернет» и попробуйте снова.",
  },
  {
    test: (low) =>
      low.includes("token_expired") ||
      low.includes("http 401") ||
      low.includes("status 401") ||
      low.includes("(401)") ||
      low.includes("токен доступа истёк") ||
      low.includes("токен доступа устарел"),
    title: "Токен доступа устарел",
    explanation:
      "Токен доступа устарел — данные показаны из кэша. Откройте Antigravity или подключите OAuth-клиент.",
  },
  {
    test: (low) =>
      low.includes("region not supported") ||
      low.includes("unsupported_country") ||
      low.includes("geo-blocked") ||
      low.includes("geo_blocked") ||
      low.includes("геоблок") ||
      low.includes("региональн") ||
      low.includes("страна не поддерживается") ||
      /\bhttp\s*403\b/.test(low) ||
      /\bstatus\s*403\b/.test(low) ||
      /\(403\)/.test(low),
    title: "Региональное ограничение",
    explanation:
      "Сервер попал под региональное ограничение ИИ-сервиса. Нажмите «Автоподбор», чтобы найти другой маршрут.",
  },
  {
    test: (low) =>
      low.includes("timed out") ||
      low.includes("timeout") ||
      low.includes("таймаут") ||
      low.includes("время ожидания"),
    title: "Превышено время ожидания",
    explanation: "Сервер не ответил вовремя. Проверьте интернет или выберите другой узел.",
  },
  {
    test: (low) =>
      low.includes("notvalidforname") ||
      low.includes("certificate") ||
      /\btls\b/.test(low) ||
      low.includes("сертификат"),
    title: "Ошибка защищённого соединения (TLS)",
    explanation:
      "Ошибка защищённого соединения (TLS). Возможно, вмешивается антивирус, провайдер или сторонний DNS.",
  },
  {
    test: (low) =>
      /\buac\b/.test(low) ||
      low.includes("elevation") ||
      ((low.includes("cancelled") || low.includes("canceled") || low.includes("отмен")) &&
        (low.includes("администр") ||
          low.includes("прав") ||
          low.includes("elevation") ||
          low.includes("uac") ||
          low.includes("user"))),
    title: "Запрос прав администратора отменён",
    explanation: "Запрос прав администратора отменён — системные настройки не изменены.",
  },
  {
    test: (low) =>
      /\bnrpt\b/.test(low) &&
      (low.includes("не применил") ||
        low.includes("ошибк") ||
        low.includes("fail") ||
        low.includes("error") ||
        low.includes("conflict") ||
        low.includes("конфликт") ||
        low.includes("сбой") ||
        low.includes("denied")),
    title: "Ошибка системных правил DNS (NRPT)",
    explanation:
      "Системные правила DNS не применились. Проверьте конфликт со сторонними DNS/VPN в разделе «Диагностика».",
  },
];

const DEFAULT_TITLES: Record<ToastKind, string> = {
  info: "Информация",
  success: "Готово",
  warn: "Предупреждение",
  error: "Ошибка",
};

function stripLeadingErrorPrefix(raw: string): string {
  return raw.replace(/^\s*(Error|Ошибка):\s*/i, "").trim();
}

export function humanizeMessage(raw: string, kind: ToastKind): HumanizedMessage {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      title: DEFAULT_TITLES[kind],
      explanation: "",
    };
  }

  const low = trimmed.toLowerCase();

  // Apply friendly translation rules primarily to error/warn, and also for explicit known codes
  const shouldMatch =
    kind === "error" ||
    kind === "warn" ||
    low.includes("address_conflict_198_18_0_1") ||
    low.includes("token_expired");

  if (shouldMatch) {
    for (const rule of ERROR_RULES) {
      if (rule.test(low, trimmed)) {
        return {
          title: rule.title,
          explanation: rule.explanation,
          technical: trimmed !== rule.explanation ? trimmed : undefined,
        };
      }
    }
  }

  const cleaned = stripLeadingErrorPrefix(trimmed);
  return {
    title: DEFAULT_TITLES[kind],
    explanation: cleaned || trimmed,
  };
}
