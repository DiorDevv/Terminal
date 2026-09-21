import * as fs from "node:fs";
import { AUTH_FILE, api, confirmDialog, expect, seeToast, test } from "./helpers";

// squid.conf is edited straight on disk, the way a person with a terminal (or a package upgrade)
// would, then the panel must notice, explain, and let the administrator accept or revert it.
// Needs write access to the config file: run against a panel whose config this user can write
// (see e2e/README.md); otherwise the tests are skipped.
const CONF = process.env.E2E_SQUID_CONF ?? "/etc/squid/squid.conf";
const writable = (() => {
  try {
    fs.accessSync(CONF, fs.constants.R_OK | fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
})();

test.skip(!writable, `${CONF} is not writable by this user (set E2E_SQUID_CONF)`);
test.use({ storageState: AUTH_FILE });
test.describe.configure({ mode: "serial" });

const MARK = "# e2e: edited outside the panel";
type Drift = { detected: boolean; known_id: number; added: number; removed: number };
const drift = async (page: import("@playwright/test").Page) => (await api(page, "GET", "/squid/drift")).json as Drift;

let original = "";

test.beforeAll(() => {
  original = fs.readFileSync(CONF, "utf8");
});

test.afterAll(async ({ browser }) => {
  // Leave the file and the panel's idea of it exactly as found.
  fs.writeFileSync(CONF, original);
  const ctx = await browser.newContext({ storageState: AUTH_FILE });
  const page = await ctx.newPage();
  await api(page, "POST", "/squid/drift/accept");
  await ctx.close();
});

test("a panel with a settled config reports no drift", async ({ page }) => {
  await page.goto("/history");
  if ((await drift(page)).detected) await api(page, "POST", "/squid/drift/accept");
  expect((await drift(page)).detected).toBe(false);
  await page.reload();
  await expect(page.getByTestId("drift-banner")).toHaveCount(0);
  await expect(page.getByText("joriy", { exact: true })).toBeVisible();
});

test("an edit made on disk is noticed and shown in the history, the system check and the dashboard", async ({ page }) => {
  fs.appendFileSync(CONF, `\n${MARK}\n`);

  const d = await drift(page);
  expect(d.detected).toBe(true);
  expect(d.added).toBeGreaterThanOrEqual(1);

  await page.goto("/history");
  const banner = page.getByTestId("drift-banner");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("panel tashqarisida o'zgartirilgan");
  await expect(banner).toContainText(`${d.added} qator qo'shilgan`);
  // while the file is not what the panel knows, no version may claim to be "current"
  await expect(page.getByText("joriy", { exact: true })).toHaveCount(0);

  await page.goto("/system");
  const card = page.getByTestId("check-config_drift");
  await expect(card).toHaveAttribute("data-status", "warn");
  await expect(card).toContainText("squid.conf panel tashqarisida o'zgarmagan");
  await card.getByRole("link", { name: "Farqni ko'rish" }).click();
  await expect(page).toHaveURL(/\/history$/);

  await page.goto("/");
  await expect(page.getByTestId("doctor-notice")).toBeVisible();
});

test("'Farqni ko'rish' shows exactly what reverting would remove", async ({ page }) => {
  await page.goto("/history");
  await page.getByTestId("drift-banner").getByRole("button", { name: "Farqni ko'rish" }).click();
  await expect(page.getByText("Bu panel oxirgi bilgan versiya")).toBeVisible();
  // the marker line is shown as removed (current -> known)
  const removed = page.locator("div.bg-red-500\\/10", { hasText: MARK });
  await expect(removed).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Shu versiyaga qaytarish" })).toBeEnabled();
});

test("accepting keeps the file as it is and clears the notice", async ({ page }) => {
  await page.goto("/history");
  await page.getByTestId("drift-banner").getByRole("button", { name: "Qabul qilish" }).click();
  await seeToast(page, "O'zgarish qabul qilindi");
  await expect(page.getByTestId("drift-banner")).toHaveCount(0);

  expect(fs.readFileSync(CONF, "utf8")).toContain(MARK); // nothing on disk changed
  expect((await drift(page)).detected).toBe(false);
  await expect(page.getByText("tashqaridan").first()).toBeVisible(); // the accepted entry is marked

  await page.goto("/system");
  await expect(page.getByTestId("check-config_drift")).toHaveAttribute("data-status", "ok");
});

test("reverting an outside edit brings back the known version and keeps the edit in the history", async ({ page }) => {
  const known = fs.readFileSync(CONF, "utf8"); // what the panel knows now (the accepted state)
  fs.appendFileSync(CONF, "# e2e: a second outside edit\n");
  await page.goto("/history");
  await expect(page.getByTestId("drift-banner")).toBeVisible();

  await page.getByTestId("drift-banner").getByRole("button", { name: "Farqni ko'rish" }).click();
  await page.getByRole("button", { name: "Shu versiyaga qaytarish" }).click();
  await confirmDialog(page, "Qaytarish");
  await expect(page.getByText(/versiya tiklandi/)).toBeVisible();

  await expect(page.getByTestId("drift-banner")).toHaveCount(0);
  expect(fs.readFileSync(CONF, "utf8")).toBe(known);
  expect((await drift(page)).detected).toBe(false);

  // the reverted edit is still in the history, marked, and can be looked at
  const outside = page.locator("li", { hasText: "tashqaridan" });
  await expect(outside.first()).toBeVisible();
  const list = (await api(page, "GET", "/squid/history")).json.versions as { id: number; comment: string }[];
  const entry = list.find((v) => v.comment.startsWith("changed outside the panel"));
  expect(entry, "the outside change should be recorded before the revert").toBeTruthy();
  const saved = (await api(page, "GET", `/squid/history/${entry!.id}`)).json.version.content as string;
  expect(saved).toContain("# e2e: a second outside edit");
});

test("a change made through the panel after an outside edit keeps the edit and records it first", async ({ page }) => {
  fs.appendFileSync(CONF, "# e2e: edit before a panel change\n");
  await page.goto("/history");
  await expect(page.getByTestId("drift-banner")).toBeVisible();

  // a change that writes squid.conf (the raw editor) on top of the file as it is on disk
  const onDisk = (await api(page, "GET", "/squid/config")).json.content as string;
  expect((await api(page, "PUT", "/squid/config", { content: onDisk + "# e2e: by the panel\n" })).status).toBe(200);

  // the panel built on the file as it was: the outside edit is still there ...
  const now = fs.readFileSync(CONF, "utf8");
  expect(now).toContain("# e2e: edit before a panel change");
  expect(now).toContain("# e2e: by the panel");
  // ... and nothing is left to accept, because the panel recorded it as its own entry first
  expect((await drift(page)).detected).toBe(false);
  const list = (await api(page, "GET", "/squid/history")).json.versions as { id: number; comment: string }[];
  const entry = list.find((v) => v.comment.startsWith("changed outside the panel"));
  expect(entry).toBeTruthy();
  const saved = (await api(page, "GET", `/squid/history/${entry!.id}`)).json.version.content as string;
  expect(saved).toContain("# e2e: edit before a panel change");
  expect(saved).not.toContain("# e2e: by the panel"); // the outside edit is not credited to the panel change
});
