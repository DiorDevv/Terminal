import { describe, expect, it } from "vitest";
import { type BackupCounts, type BackupPreview, changedRows, confDelta, countRows } from "./backup";

const zero: BackupCounts = {
  proxy_users: 0, access_rules: 0, acls: 0, restrictions: 0, blocklists: 0, limits: 0,
  user_groups: 0, ip_groups: 0, blocked_domains: 0, panel_users: 1, stats_rows: 0,
};

function preview(backup: Partial<BackupCounts>): BackupPreview {
  return {
    manifest: { created_at: 0, kind: "manual", panel_version: "x", hostname: "h" },
    current: zero,
    backup: { ...zero, ...backup },
    conf_added: 0,
    conf_removed: 0,
    problems: [],
  };
}

describe("changedRows", () => {
  it("lists only what differs", () => {
    const rows = changedRows(preview({ proxy_users: 3, access_rules: 2 }), { panel_accounts: false, stats: false });
    expect(rows.map((r) => r.key)).toEqual(["proxy_users", "access_rules"]);
  });

  it("leaves out optional parts that are switched off", () => {
    const p = preview({ panel_users: 2, stats_rows: 500 });
    expect(changedRows(p, { panel_accounts: false, stats: false })).toEqual([]);
    expect(changedRows(p, { panel_accounts: true, stats: true }).map((r) => r.key)).toEqual(["panel_users", "stats_rows"]);
  });
});

describe("countRows", () => {
  it("covers every count the backend sends", () => {
    expect(countRows.map((r) => r.key).sort()).toEqual(Object.keys(zero).sort());
  });
});

describe("confDelta", () => {
  it("says when nothing changes", () => {
    expect(confDelta({ conf_added: 0, conf_removed: 0 })).toBe("o'zgarmaydi");
    expect(confDelta({ conf_added: 3, conf_removed: 12 })).toBe("+3 / −12 qator");
  });
});
