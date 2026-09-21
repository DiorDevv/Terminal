import { AUTH_FILE, api, expect, seeToast, test } from "./helpers";

// Two administrators editing the raw squid.conf: the second save must not silently overwrite
// the first one's work, and the second person's text must not be thrown away either.
test.use({ storageState: AUTH_FILE });
test.describe.configure({ mode: "serial" });

const OTHER = "# e2e: written by the other administrator";
const MINE = "# e2e: written by me in the editor";
const AFTER = "# e2e: written after reloading";

let original = "";
const serverConfig = async (page: import("@playwright/test").Page) => (await api(page, "GET", "/squid/config")).json.content as string;

test.afterAll(async ({ browser }) => {
  if (!original) return;
  const ctx = await browser.newContext({ storageState: AUTH_FILE });
  const page = await ctx.newPage();
  await api(page, "PUT", "/squid/config", { content: original }); // no revision: unconditional, puts everything back
  await ctx.close();
});

test("a save from an outdated editor is refused, keeps the other change and keeps my text", async ({ page }) => {
  await page.goto("/config");
  const editor = page.locator("textarea");
  await expect(editor).toBeVisible();
  original = await serverConfig(page);

  // the other administrator saves while my editor is open
  expect((await api(page, "PUT", "/squid/config", { content: original + `\n${OTHER}\n` })).status).toBe(200);

  await editor.click();
  await page.keyboard.press("Control+End");
  await page.keyboard.type(`\n${MINE}\n`);
  await page.getByRole("button", { name: "Saqlash va qo'llash" }).click();

  await expect(page.getByTestId("conflict-banner")).toBeVisible();
  await seeToast(page, "saqlanmadi");
  const onServer = await serverConfig(page);
  expect(onServer).toContain(OTHER); // their work is intact
  expect(onServer).not.toContain(MINE); // mine was refused, not merged behind their back
  await expect(editor).toHaveValue(new RegExp(MINE)); // and it is still on my screen
});

test("reloading shows their change, and then saving works", async ({ page }) => {
  await page.goto("/config");
  const editor = page.locator("textarea");
  await expect(editor).toHaveValue(new RegExp(OTHER)); // a fresh page starts from the current file

  // provoke the conflict again, then use the button
  expect((await api(page, "PUT", "/squid/config", { content: (await serverConfig(page)) + "\n# e2e: another change\n" })).status).toBe(200);
  await editor.click();
  await page.keyboard.press("Control+End");
  await page.keyboard.type(`\n${MINE}\n`);
  await page.getByRole("button", { name: "Saqlash va qo'llash" }).click();
  await expect(page.getByTestId("conflict-banner")).toBeVisible();

  await page.getByRole("button", { name: /Yangisini yuklash/ }).click();
  await expect(page.getByTestId("conflict-banner")).toHaveCount(0);
  await expect(editor).toHaveValue(/e2e: another change/);
  await expect(editor).not.toHaveValue(new RegExp(MINE));

  await editor.click();
  await page.keyboard.press("Control+End");
  await page.keyboard.type(`\n${AFTER}\n`);
  await page.getByRole("button", { name: "Saqlash va qo'llash" }).click();
  await seeToast(page, "squid.conf saqlandi");
  expect(await serverConfig(page)).toContain(AFTER);

  // saving twice in a row from the same page works: the page keeps the new revision
  await editor.click(); // the button had the focus
  await page.keyboard.press("Control+End");
  await page.keyboard.type("\n# e2e: second save from the same page\n");
  await page.getByRole("button", { name: "Saqlash va qo'llash" }).click();
  await expect(page.getByTestId("conflict-banner")).toHaveCount(0);
  await expect.poll(async () => await serverConfig(page)).toContain("second save from the same page");
});
