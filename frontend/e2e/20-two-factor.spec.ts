import { createHmac } from "node:crypto";
import { AUTH_FILE, api, expect, signIn, test } from "./helpers";

// A separate admin account, so the shared admin session of the other files never
// gets a second factor (and is removed at the end even if a test fails).
const USER = "e2e_2fa";
const TEMP = "Temp-Pass-2fa-9931x";
const PASS = "Real-Pass-2fa-9931y";

test.describe.configure({ mode: "serial" });

function base32(s: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/=+$/, "").toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const out: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

/** The code an authenticator app shows for this secret at time t. */
function totp(secret: string, t = Date.now()): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(t / 1000 / 30)));
  const h = createHmac("sha1", base32(secret)).update(counter).digest();
  const off = h[h.length - 1] & 0xf;
  return String((h.readUInt32BE(off) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** Waits for the next 30-second period: a code works only once. */
async function nextPeriod() {
  const ms = 30_000 - (Date.now() % 30_000) + 500;
  await new Promise((r) => setTimeout(r, ms));
}

let secret = "";
let recovery: string[] = [];

test.beforeAll(async ({ browser }) => {
  const page = await browser.newPage({ storageState: AUTH_FILE });
  const users = (await api(page, "GET", "/panel/users")).json.users as { id: number; username: string }[];
  const old = users.find((u) => u.username === USER);
  if (old) await api(page, "DELETE", `/panel/users/${old.id}`);
  expect((await api(page, "POST", "/panel/users", { username: USER, password: TEMP, role: "admin" })).status).toBe(200);
  await page.close();
});

test.afterAll(async ({ browser }) => {
  const page = await browser.newPage({ storageState: AUTH_FILE });
  const users = (await api(page, "GET", "/panel/users")).json.users as { id: number; username: string }[];
  const u = users.find((x) => x.username === USER);
  if (u) await api(page, "DELETE", `/panel/users/${u.id}`);
  await page.close();
});

test("an admin turns on two-factor login with the QR code and keeps the recovery codes", async ({ page }) => {
  test.setTimeout(60_000);
  await signIn(page, USER, TEMP);
  await expect(page).toHaveURL(/change-password/);
  await page.locator('input[type="password"]').nth(0).fill(TEMP);
  await page.locator('input[type="password"]').nth(1).fill(PASS);
  await page.locator('input[type="password"]').nth(2).fill(PASS);
  await page.getByRole("button", { name: "Parolni yangilash" }).click();
  await expect(page).toHaveURL(/\/$/);

  await page.goto("/settings");
  await page.getByTestId("2fa-begin").click();
  await expect(page.getByTestId("2fa-qr")).toBeVisible();
  secret = (await page.getByTestId("2fa-secret").innerText()).trim();
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);

  await page.getByTestId("2fa-code").fill("000000");
  await page.getByTestId("2fa-enable").click();
  await expect(page.getByText(/Kod noto'g'ri|not correct/).first()).toBeVisible();

  await page.getByTestId("2fa-code").fill(totp(secret));
  await page.getByTestId("2fa-enable").click();
  const box = page.getByTestId("recovery-codes");
  await expect(box).toBeVisible();
  recovery = (await box.locator(".font-mono span").allInnerTexts()).map((s) => s.trim());
  expect(recovery).toHaveLength(10);
  await page.getByTestId("codes-saved").click();
  await expect(page.getByText("Yoqilgan")).toBeVisible();
});

test("the password alone no longer signs in; a recovery code does, once", async ({ page }) => {
  await signIn(page, USER, PASS);
  await expect(page.getByTestId("login-code")).toBeVisible();
  await expect(page).toHaveURL(/login/);

  await page.getByTestId("login-code").fill("123456");
  await page.getByRole("button", { name: "Kirish" }).click();
  await expect(page.getByText(/Kod noto'g'ri/)).toBeVisible();

  await page.getByTestId("login-code").fill(recovery[0]);
  await page.getByRole("button", { name: "Kirish" }).click();
  await expect(page.getByText(/Zaxira kod ishlatildi\. 9 ta qoldi/)).toBeVisible();
  await expect(page).not.toHaveURL(/login/, { timeout: 10_000 });
});

test("the code from the app signs in", async ({ page }) => {
  test.setTimeout(60_000);
  await nextPeriod(); // the enrolment used this period's code
  await signIn(page, USER, PASS);
  await page.getByTestId("login-code").fill(totp(secret));
  await page.getByRole("button", { name: "Kirish" }).click();
  await expect(page).not.toHaveURL(/login/);
  const me = (await api(page, "GET", "/auth/me")).json.user;
  expect(me.username).toBe(USER);
  expect(me.two_factor).toBe(true);
});

test("the shared admin sees the account's 2FA and cannot require it before having it", async ({ browser }) => {
  const page = await browser.newPage({ storageState: AUTH_FILE });
  await page.goto("/panel-users");
  const row = page.locator("li", { hasText: USER });
  await expect(row.getByText("2FA", { exact: true })).toBeVisible();
  const me = (await api(page, "GET", "/auth/me")).json.user;
  if (!me.two_factor) {
    await expect(page.getByTestId("require-2fa").getByRole("button")).toBeDisabled();
  }
  await page.close();
});
