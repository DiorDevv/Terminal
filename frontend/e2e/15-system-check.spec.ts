import { AUTH_FILE, api, expect, test } from "./helpers";

test.use({ storageState: AUTH_FILE });
test.describe.configure({ mode: "serial" });

type Check = { id: string; status: string; detail: string };
const report = async (page: import("@playwright/test").Page) => (await api(page, "GET", "/system/check")).json as { status: string; summary: Record<string, number>; checks: Check[] };
const nav = (page: import("@playwright/test").Page) => page.locator("nav");

test("the menu opens the system check and every server check is shown with its real status", async ({ page }) => {
  await page.goto("/");
  await nav(page).getByRole("link", { name: "Tizim tekshiruvi", exact: true }).click();
  await expect(page).toHaveURL(/\/system$/);
  await expect(page.getByRole("heading", { name: "Tizim tekshiruvi" })).toBeVisible();
  await expect(page.getByTestId("verdict")).toBeVisible();

  const r = await report(page);
  expect(r.checks.length).toBeGreaterThanOrEqual(15);
  // the passed list is collapsed when there are problems: open it so every check is in the page
  const passed = page.locator("details");
  if ((await passed.count()) > 0 && !(await passed.first().evaluate((d) => (d as HTMLDetailsElement).open))) {
    await passed.first().locator("summary").click();
  }
  for (const c of r.checks) {
    const row = page.getByTestId(`check-${c.id}`);
    await expect(row, `check ${c.id}`).toHaveCount(1);
    const shown = await row.getAttribute("data-status");
    expect(shown, `${c.id}: page vs server`).toBe(c.status);
  }
});

test("the verdict matches the server's overall status", async ({ page }) => {
  await page.goto("/system");
  const r = await report(page);
  const tone = { ok: "green", warn: "amber", fail: "red" }[r.status];
  await expect(page.getByTestId("verdict")).toHaveAttribute("data-tone", tone!);
});

test("nothing raw reaches the screen: every problem has a plain title, a reason and a fix", async ({ page }) => {
  await page.goto("/system");
  const r = await report(page);
  for (const c of r.checks.filter((x) => x.status === "fail" || x.status === "warn")) {
    const card = page.getByTestId(`check-${c.id}`);
    await expect(card).toContainText("Nima qilish kerak");
    // the heading is the interface's own wording, never the raw id like "config_writable"
    const heading = await card.locator("h3").innerText();
    expect(heading).not.toMatch(/^[a-z]+(_[a-z]+)+$/);
    expect(heading.length).toBeGreaterThan(8);
  }
  await expect(page.locator("body")).not.toContainText(/undefined|\[object Object\]|NaN/);
});

test("'Qayta tekshirish' asks the server again", async ({ page }) => {
  await page.goto("/system");
  await expect(page.getByTestId("verdict")).toBeVisible();
  const again = page.waitForResponse((res) => res.url().endsWith("/api/system/check") && res.status() === 200);
  await page.getByRole("button", { name: "Qayta tekshirish" }).click();
  await again;
  await expect(page.getByTestId("verdict")).toBeVisible();
});

test("the dashboard shows a notice exactly when there is something to look at, and it leads to the page", async ({ page }) => {
  const r = await report(page);
  const attention = r.summary.fail + r.summary.warn;
  await page.goto("/");
  const notice = page.getByTestId("doctor-notice");
  if (attention > 0) {
    await expect(notice).toBeVisible();
    await expect(notice).toContainText(`${attention} ta`);
    await notice.click();
    await expect(page).toHaveURL(/\/system$/);
  } else {
    await expect(page.getByTestId("verdict")).toHaveCount(0); // (dashboard has no verdict)
    await expect(notice).toHaveCount(0);
  }
});

// A real fault, made through the panel's own API and undone afterwards: a start marker
// with no end marker. The doctor must see it, the page must explain it, and restoring the
// config must make it go away.
test("a broken marker block is detected, explained, and clears once fixed", async ({ page }) => {
  await page.goto("/system");
  const original = (await api(page, "GET", "/squid/config")).json.content as string;
  try {
    const broken = original + "\n# --- squidadmin: e2e broken block ---\n";
    expect((await api(page, "PUT", "/squid/config", { content: broken })).status).toBe(200);

    await page.getByRole("button", { name: "Qayta tekshirish" }).click();
    const card = page.getByTestId("check-config_blocks");
    await expect(card).toHaveAttribute("data-status", "fail");
    await expect(card).toContainText("Panel bo'limlari butun");
    await expect(card).toContainText("block is never closed"); // the technical detail is there for support
    await expect(page.getByTestId("verdict")).toHaveAttribute("data-tone", "red");

    // and the dashboard raises the alarm
    await page.goto("/");
    await expect(page.getByTestId("doctor-notice")).toContainText("muammo");
  } finally {
    expect((await api(page, "PUT", "/squid/config", { content: original })).status).toBe(200);
  }
  await page.goto("/system");
  await expect(page.getByTestId("check-config_blocks")).toHaveAttribute("data-status", "ok");
});
