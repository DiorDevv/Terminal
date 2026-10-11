// Connecting devices (see backend/internal/squid/clients.go).

export interface ClientConfig {
  proxies: string[];
  bypass_domains: string[];
  bypass_private: boolean;
  direct_fallback: boolean;
  pac_enabled: boolean;
}

export type Decision = "allow" | "deny" | "auth_required" | "unknown";

export interface Probe {
  label: string;
  network: string;
  server: string;
  sample: string;
  virtual: boolean;
  decision: Decision;
  rule: string;
}

export interface AccessOverview {
  networks: Probe[];
  internet: Probe;
  localhost: Probe;
  ports: number[];
  local_net: string[];
  lan_rule: boolean;
  login: boolean;
}

export interface ClientsResponse {
  config: ClientConfig;
  saved: boolean;
  pac: string;
  pac_url: string;
  wpad_url: string;
  overview: AccessOverview;
}

export const decisionLabels: Record<Decision, { label: string; tone: "green" | "blue" | "gray" | "red" }> = {
  allow: { label: "Ruxsat (login'siz)", tone: "green" },
  auth_required: { label: "Login bilan", tone: "blue" },
  deny: { label: "Ruxsat yo'q", tone: "gray" },
  unknown: { label: "Aniqlab bo'lmadi", tone: "gray" },
};

/**
 * How the proxy answers a client from the internet: "open" (no login, anyone
 * can use it), "login" (asks for a password: not open, but the port should
 * not be reachable from outside) or "closed".
 */
export function internetExposure(o: AccessOverview): "open" | "login" | "closed" {
  if (o.internet.decision === "allow") return "open";
  if (o.internet.decision === "auth_required") return "login";
  return "closed";
}

/** Text area content <-> list (one entry per line, blanks dropped). */
export function toLines(list: string[]): string {
  return list.join("\n");
}
export function fromLines(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** The first proxy, split for "manual" instructions. */
export function firstProxy(c: ClientConfig): { host: string; port: string } {
  const p = c.proxies[0] ?? "";
  const i = p.lastIndexOf(":");
  return i > 0 ? { host: p.slice(0, i).replace(/^\[|\]$/g, ""), port: p.slice(i + 1) } : { host: p, port: "3128" };
}

/** Kerberos (AD single sign-on) needs the proxy named by DNS name, not address. */
export function usesIPAddress(c: ClientConfig): boolean {
  return c.proxies.some((p) => /^\[?[\d.:]+\]?:\d+$/.test(p));
}
