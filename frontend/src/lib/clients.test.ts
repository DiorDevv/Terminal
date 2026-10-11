import { describe, expect, it } from "vitest";
import { type AccessOverview, type ClientConfig, firstProxy, fromLines, internetExposure, usesIPAddress } from "./clients";

const probe = (decision: AccessOverview["internet"]["decision"]) => ({
  label: "internet", network: "", server: "", sample: "203.0.113.50", virtual: false, decision, rule: "",
});
const overview = (d: AccessOverview["internet"]["decision"]): AccessOverview => ({
  networks: [], internet: probe(d), localhost: probe("allow"), ports: [3128], local_net: [], lan_rule: false, login: false,
});
const cfg = (proxies: string[]): ClientConfig => ({ proxies, bypass_domains: [], bypass_private: true, direct_fallback: false, pac_enabled: true });

describe("internetExposure", () => {
  it("tells an open proxy from one that asks for a login", () => {
    expect(internetExposure(overview("allow"))).toBe("open");
    expect(internetExposure(overview("auth_required"))).toBe("login");
    expect(internetExposure(overview("deny"))).toBe("closed");
    expect(internetExposure(overview("unknown"))).toBe("closed");
  });
});

describe("fromLines", () => {
  it("accepts lines or commas and drops blanks", () => {
    expect(fromLines(" a:1 \n\n b:2, c:3 ")).toEqual(["a:1", "b:2", "c:3"]);
  });
});

describe("firstProxy / usesIPAddress", () => {
  it("splits host and port and spots addresses that break Kerberos", () => {
    expect(firstProxy(cfg(["proxy.corp.local:3128"]))).toEqual({ host: "proxy.corp.local", port: "3128" });
    expect(firstProxy(cfg(["[2001:db8::1]:3128"]))).toEqual({ host: "2001:db8::1", port: "3128" });
    expect(usesIPAddress(cfg(["proxy.corp.local:3128"]))).toBe(false);
    expect(usesIPAddress(cfg(["proxy.corp.local:3128", "10.0.0.6:3128"]))).toBe(true);
  });
});
