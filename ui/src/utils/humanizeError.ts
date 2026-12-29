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
          low.includes("failed") ||
          low.includes("netsh"))) ||
      (low.includes("wintun") &&
        (low.includes("conflict") ||
          low.includes("конфликт") ||
          low.includes("already exists") ||
          low.includes("занят") ||
          low.includes("netsh"))),
    title: "Конфликт адреса Split-Tunnel TUN",
    explanation:
      "Адрес 198.18.0.1 занят другим VPN-клиентом (Clash, Hiddify, v2rayN и др.) или зависшим адаптером. Отключите TUN в другом VPN или нажмите «Восстановить интернет» и попробуйте снова.",
  },
  {
    test: (low) =>
      low.includes("no authentication agent") ||
      (low.includes("polkit") &&
        (low.includes("not found") ||
          low.includes("no agent") ||
          low.includes("unavailable") ||
          low.includes("failed") ||
          low.includes("отсутств"))),
    title: "Нет агента аутентификации Polkit",
    explanation:
      "В системе не запущен графический агент прав администратора (polkit) для pkexec. Установите/запустите polkit-агент или используйте режим системного PAC без TUN.",
  },
  {
    test: (low) =>
      /\buac\b/.test(low) ||
      low.includes("pkexec") ||
      low.includes("elevation") ||
      low.includes("error 126") ||
      low.includes("exit code 126") ||
      low.includes("exit code: 126") ||
      low.includes("not authorized") ||
      ((low.includes("cancelled") ||
        low.includes("canceled") ||
        low.includes("dismissed") ||
        low.includes("отмен")) &&
        (low.includes("администр") ||
          low.includes("прав") ||
          low.includes("elevation") ||
          low.includes("uac") ||
          low.includes("pkexec") ||
          low.includes("polkit") ||
          low.includes("user"))),
    title: "Запрос прав администратора отменён",
    explanation:
      "Запрос прав администратора отменён — системные настройки не изменены. Нажмите кнопку ещё раз и подтвердите запрос, чтобы применить изменение.",
  },
  {
    test: (low) =>
      low.includes("autoroutefailed") ||
      low.includes("auto_route_failed") ||
      low.includes("all routes failed") ||
      low.includes("no working route") ||
      low.includes("не удалось подобрать рабочий маршрут") ||
      (low.includes("kill switch") && (low.includes("503") || low.includes("заблокирован"))) ||
      (low.includes("автоподбор") &&
        (low.includes("не удал") || low.includes("не нашёл") || low.includes("не найден"))),
    title: "Не удалось подобрать рабочий маршрут",
    explanation:
      "Ни один туннель сейчас не прошёл проверку (при включённом Kill Switch трафик блокируется). Попробуйте профиль «Smart DNS + DPI», встроенный Cloudflare WARP или добавьте личный узел во вкладке «Узлы».",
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
      "Токен доступа устарел — данные показаны из кэша. Откройте Antigravity для обновления сессии или подключите OAuth-клиент.",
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
      low.includes("notvalidforname") ||
      low.includes("invalid peer certificate") ||
      low.includes("certificate verify failed") ||
      low.includes("certificate") ||
      /\btls\b/.test(low) ||
      low.includes("сертификат"),
    title: "Ошибка сертификата / TLS",
    explanation:
      "Ошибка защищённого соединения (TLS): имя сервера не совпало с сертификатом либо вмешивается антивирус/провайдер. Для своего DNS оставьте поле Bootstrap IP пустым или выберите другой DNS-сервер.",
  },
  {
    test: (low) =>
      low.includes("timed out") ||
      low.includes("timeout") ||
      low.includes("таймаут") ||
      low.includes("время ожидания"),
    title: "Превышено время ожидания",
    explanation:
      "Сервер не ответил вовремя. Проверьте интернет, выберите другой узел или нажмите «Автоподбор».",
  },
  {
    test: (low) =>
      (low.includes("resolvectl") || low.includes("systemd-resolved")) &&
      (low.includes("fail") ||
        low.includes("error") ||
        low.includes("ошибк") ||
        low.includes("denied") ||
        low.includes("not found") ||
        low.includes("inactive") ||
        low.includes("не применил") ||
        low.includes("сбой")),
    title: "Ошибка системного Split-DNS (systemd-resolved)",
    explanation:
      "Правила Split-DNS не применились через systemd-resolved. Проверьте конфликт со сторонним DNS/VPN в разделе «Диагностика» или используйте режим системного PAC без TUN.",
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
      "Системные правила DNS не применились. Проверьте конфликт со сторонними DNS/VPN в разделе «Диагностика» или нажмите «Полный сброс DNS и NRPT».",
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

export function extractErrorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error && err.message) return err.message;
  if (err && typeof err === "object" && "message" in err && typeof (err as { message: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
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
    low.includes("token_expired") ||
    low.includes("autoroutefailed");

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

export function humanizeError(err: unknown, kind: ToastKind = "error"): HumanizedMessage {
  return humanizeMessage(extractErrorMessage(err), kind);
}
