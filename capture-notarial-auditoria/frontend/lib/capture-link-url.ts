const PRODUCTION_CAPTURE_ORIGIN = "https://www.trace-hub.com";
const HONEYPOT_HOSTS = new Set(["iscas.trace-hub.com"]);

/**
 * Gera a URL pública do Capture Notarial.
 *
 * O painel do operador pode ser servido por um host técnico/isolado (como
 * iscas.trace-hub.com), mas o link compartilhado com a vítima precisa apontar
 * para a aplicação pública do módulo forense.
 */
export function getCaptureLinkUrl(token: string, runtimeOrigin?: string): string {
  const configuredOrigin = import.meta.env.VITE_CAPTURE_LINK_BASE_URL?.trim();
  const currentOrigin = runtimeOrigin ?? (typeof window !== "undefined" ? window.location.origin : "");
  const origin = configuredOrigin || currentOrigin;

  try {
    const parsed = new URL(origin || PRODUCTION_CAPTURE_ORIGIN);
    const isProduction = parsed.hostname === "trace-hub.com" || parsed.hostname.endsWith(".trace-hub.com");

    if (!configuredOrigin && isProduction && HONEYPOT_HOSTS.has(parsed.hostname)) {
      return `${PRODUCTION_CAPTURE_ORIGIN}/capture-link/${encodeURIComponent(token)}`;
    }

    return `${parsed.origin}/capture-link/${encodeURIComponent(token)}`;
  } catch {
    return `${PRODUCTION_CAPTURE_ORIGIN}/capture-link/${encodeURIComponent(token)}`;
  }
}
