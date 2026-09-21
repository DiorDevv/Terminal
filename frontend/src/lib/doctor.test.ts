import { describe, expect, it } from "vitest";
// The Go source as text (Vite's ?raw), so the checks can be compared without Node typings.
import goSource from "../../../backend/internal/doctor/doctor.go?raw";
import { attentionCount, checkInfo, detailLines, groupTitles, infoFor, passedByGroup, problems, verdict, type Check, type Report } from "./doctor";

const c = (id: string, status: Check["status"], group = "files", detail = ""): Check => ({ id, group, status, detail });

function report(checks: Check[]): Report {
  const summary = { ok: 0, warn: 0, fail: 0, skip: 0 };
  for (const x of checks) summary[x.status]++;
  const status = summary.fail ? "fail" : summary.warn ? "warn" : "ok";
  return { status, summary, checks, generated_at: 1 };
}

describe("problems", () => {
  it("lists failures before warnings and keeps the server order inside each", () => {
    const r = report([c("a", "warn"), c("b", "fail"), c("c", "ok"), c("d", "warn"), c("e", "fail"), c("f", "skip")]);
    expect(problems(r).map((x) => x.id)).toEqual(["b", "e", "a", "d"]);
  });
  it("is empty when everything passes or does not apply", () => {
    expect(problems(report([c("a", "ok"), c("b", "skip")]))).toEqual([]);
  });
});

describe("passedByGroup", () => {
  it("groups ok and skipped checks in the order the groups first appear", () => {
    const r = report([c("a", "ok", "squid"), c("b", "fail", "squid"), c("c", "skip", "files"), c("d", "ok", "squid"), c("e", "ok", "weird")]);
    const g = passedByGroup(r);
    expect(g.map((x) => x.group)).toEqual(["squid", "files", "weird"]);
    expect(g[0].checks.map((x) => x.id)).toEqual(["a", "d"]);
    expect(g[0].title).toBe("Squid");
    expect(g[2].title).toBe("weird"); // unknown group: shown as is
  });
});

describe("verdict", () => {
  it("is red with the failure count, and mentions warnings too", () => {
    expect(verdict(report([c("a", "fail"), c("b", "fail")]))).toMatchObject({ tone: "red", title: "2 ta muammo bor" });
    expect(verdict(report([c("a", "fail"), c("b", "warn")])).text).toContain("1 ta ogohlantirish");
  });
  it("is amber when there are only warnings", () => {
    expect(verdict(report([c("a", "warn"), c("b", "ok")]))).toMatchObject({ tone: "amber", title: "1 ta e'tibor talab qiladi" });
  });
  it("is green when all is well, skipped checks included", () => {
    expect(verdict(report([c("a", "ok"), c("b", "skip")])).tone).toBe("green");
  });
});

describe("attentionCount", () => {
  it("counts failures and warnings, not skips", () => {
    expect(attentionCount(report([c("a", "fail"), c("b", "warn"), c("c", "skip"), c("d", "ok")]))).toBe(2);
  });
});

describe("infoFor", () => {
  it("has words for every check the backend can send", () => {
    // Keep in step with specs() in backend/internal/doctor/doctor.go.
    const ids = [
      "squid_binary", "squid_running", "config_parses", "config_blocks", "config_drift", "auth_cache_ttl", "sudo_rules", "autostart_writable", "panel_user",
      "config_writable", "blacklist_file", "blocklist_dir", "passwd_file", "access_log", "data_dir", "htpasswd_bin",
      "auth_helper", "disk_space", "cache_manager", "panel_https",
    ];
    for (const id of ids) {
      const info = checkInfo[id];
      expect(info, id).toBeTruthy();
      expect(info.title.length, id).toBeGreaterThan(3);
      expect(info.why.endsWith("."), id).toBe(true);
      expect(info.fix.length, id).toBeGreaterThan(10);
    }
    expect(Object.keys(checkInfo).sort()).toEqual([...ids].sort());
  });
  it("links a problem to the page that fixes it, only where there is one", () => {
    expect(checkInfo.config_drift.link).toEqual({ to: "/history", label: expect.any(String) });
    for (const [id, info] of Object.entries(checkInfo)) {
      if (info.link) expect(info.link.to.startsWith("/"), id).toBe(true);
    }
  });
  it("falls back for an id from a newer server instead of showing nothing", () => {
    expect(infoFor(c("brand_new", "warn")).title).toBe("brand_new");
  });
  it("names every group the backend uses", () => {
    for (const g of ["squid", "access", "files", "tools", "runtime", "panel"]) expect(groupTitles[g]).toBeTruthy();
  });
});

describe("detailLines", () => {
  it("splits the sudo check into one line per missing command", () => {
    expect(detailLines(c("sudo_rules", "fail", "access", "a x (no); b y (no)"))).toEqual(["a x (no)", "b y (no)"]);
  });
  it("keeps other details whole and returns nothing for an empty detail", () => {
    expect(detailLines(c("data_dir", "warn", "files", "x; y"))).toEqual(["x; y"]);
    expect(detailLines(c("data_dir", "ok"))).toEqual([]);
  });
});

describe("backend and interface agree", () => {
  // Reads the Go source, so adding a check there without wording here (or the reverse) fails.
  const go = goSource;
  const specs = [...go.matchAll(/\{"([a-z_]+)", "([a-z]+)", check\w+\}/g)].map((m) => ({ id: m[1], group: m[2] }));

  it("finds the checks in the Go source", () => {
    expect(specs.length).toBeGreaterThanOrEqual(15);
  });
  it("has interface text for exactly the checks the backend runs", () => {
    expect(specs.map((s) => s.id).sort()).toEqual(Object.keys(checkInfo).sort());
  });
  it("has a title for every group the backend uses", () => {
    for (const s of specs) expect(groupTitles[s.group], s.group).toBeTruthy();
  });
});
