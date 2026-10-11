import * as fs from "node:fs";
import { AUTH_FILE, api, confirmDialog, expect, seeToast, test } from "./helpers";

test.use({ storageState: AUTH_FILE });
test.describe.configure({ mode: "serial" });

const DOMAIN = "e2e-backup.example";
const made: string[] = [];

type Stored = { name: string; kind: string };
const list = async (page: import("@playwright/test").Page) => (await api(page, "GET", "/system/backups")).json.backups as Stored[];
const blocked = async (page: import("@playwright/test").Page) => JSON.stringify((await api(page, "GET", "/squid/blacklist")).json);

test.afterAll(async ({ browser }) => {
  const page = await browser.newPage({ storageState: AUTH_FILE });
  await api(page, "DELETE", `/squid/blacklist/${DOMAIN}`);
  for (const name of made) await api(page, "DELETE", `/system/backups/${name}`);
  await page.close();
});

test("the menu opens the page and 'Hozir zaxira olish' makes a backup that is listed", async ({ page }) => {
  await page.goto("/");
  await page.locator("nav").getByRole("link", { name: "Zaxira nusxalar", exact: true }).click();
  await expect(page).toHaveURL(/\/backups$/);
  const before = (await list(page)).length;

  await page.getByTestId("backup-create").click();
  await seeToast(page, /Zaxira olindi/);
  const after = await list(page);
  expect(after.length).toBe(before + 1);
  expect(after[0].kind).toBe("manual");
  made.push(after[0].name);
  await expect(page.getByTestId("backup-row").first()).toContainText("Qo'lda");
});

test("'Yuklab olish' saves the archive under its own name", async ({ page }) => {
  await page.goto("/backups");
  const download = page.waitForEvent("download");
  await page.getByTestId("backup-row").first().getByRole("button", { name: "Yuklab olish" }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe(made[0]);
  const bytes = fs.readFileSync(await file.path());
  expect(bytes[0]).toBe(0x1f); // gzip
  expect(bytes[1]).toBe(0x8b);
});

test("restoring shows what changes, puts the old state back and keeps a backup of the state before", async ({ page }) => {
  await page.goto("/backups");
  // A change made after the backup.
  expect((await api(page, "POST", "/squid/blacklist", { domain: DOMAIN })).status).toBe(200);
  expect(await blocked(page)).toContain(DOMAIN);

  const row = page.getByTestId("backup-row").filter({ hasText: "Qo'lda" }).first();
  await row.getByRole("button", { name: "Tiklash" }).click();
  const preview = page.getByTestId("restore-preview");
  await expect(preview).toBeVisible();
  // The blocked-domains row differs and is highlighted.
  const domains = preview.locator("tr", { hasText: "Bloklangan domenlar" });
  await expect(domains.locator("td").last()).toHaveClass(/text-amber-300/);

  await page.getByTestId("restore-confirm").click();
  await seeToast(page, /Tiklandi va Squid qayta yuklandi/);
  expect(await blocked(page)).not.toContain(DOMAIN);

  const now = await list(page);
  expect(now[0].kind).toBe("pre-restore");
  made.push(now[0].name);
  await expect(page.getByTestId("backup-row").first()).toContainText("Tiklashdan oldin");
});

test("a file that is not a backup is refused with a plain reason", async ({ page }) => {
  await page.goto("/backups");
  await page.getByTestId("backup-file").setInputFiles({ name: "photo.tar.gz", mimeType: "application/gzip", buffer: Buffer.from("not a backup") });
  await expect(page.getByRole("alert")).toContainText("not a usable backup");
  await expect(page.getByTestId("restore-confirm")).toHaveCount(0);
});

test("deleting a backup asks first and removes it", async ({ page }) => {
  await page.goto("/backups");
  const name = made[0];
  const before = (await list(page)).length;
  const row = page.getByTestId("backup-row").filter({ hasText: "Qo'lda" }).first();
  await row.getByRole("button", { name: "O'chirish" }).click();
  await confirmDialog(page, "O'chirish");
  await expect.poll(async () => (await list(page)).length).toBe(before - 1);
  expect((await list(page)).map((b) => b.name)).not.toContain(name);
});
