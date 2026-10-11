import { AUTH_FILE, api, expect, seeToast, test } from "./helpers";

test.use({ storageState: AUTH_FILE });
test.describe.configure({ mode: "serial" });

let original: unknown;

test.beforeAll(async ({ browser }) => {
  const page = await browser.newPage({ storageState: AUTH_FILE });
  original = (await api(page, "GET", "/squid/clients")).json.config;
  await page.close();
});

test.afterAll(async ({ browser }) => {
  const page = await browser.newPage({ storageState: AUTH_FILE });
  await api(page, "PUT", "/squid/clients", original);
  await page.close();
});

test("the page shows who may use the proxy, the same as the server says", async ({ page }) => {
  await page.goto("/");
  await page.locator("nav").getByRole("link", { name: "Qurilmalarni ulash", exact: true }).click();
  await expect(page).toHaveURL(/\/connect$/);
  const o = (await api(page, "GET", "/squid/clients")).json.overview;
  const table = page.getByTestId("access-table");
  await expect(table).toContainText("Internet");
  for (const n of o.networks.filter((x: { virtual: boolean }) => !x.virtual)) {
    await expect(table).toContainText(n.network);
  }
  // The PAC link is never this machine's loopback: devices could not use it.
  await expect(page.getByTestId("pac-url")).not.toContainText(/localhost|127\.0\.0\.1/);
});

test("saving proxies changes the PAC file devices download", async ({ page, request }) => {
  await page.goto("/connect");
  await page.getByTestId("pac-proxies").fill("proxy1.e2e.local:3128\nproxy2.e2e.local:3128");
  await page.getByTestId("pac-save").click();
  await seeToast(page, /Saqlandi/);
  await expect(page.getByTestId("pac-text")).toContainText("PROXY proxy1.e2e.local:3128; PROXY proxy2.e2e.local:3128");

  // What a device gets: no login, over plain HTTP.
  const pac = await request.get("/proxy.pac");
  expect(pac.status()).toBe(200);
  expect(pac.headers()["content-type"]).toContain("application/x-ns-proxy-autoconfig");
  expect(await pac.text()).toContain('return "PROXY proxy1.e2e.local:3128; PROXY proxy2.e2e.local:3128";');
});

test("an invalid proxy is refused with the reason", async ({ page }) => {
  await page.goto("/connect");
  await page.getByTestId("pac-proxies").fill("no-port-here");
  await page.getByTestId("pac-save").click();
  await seeToast(page, /host:port/);
});
