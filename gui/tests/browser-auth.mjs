// Run via core/tests/browser_auth.py. Core serves the real build on ephemeral loopback.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright";
import { modelChoice } from "../screenshots/fixtures.ts";

const { url, setup, passphrase, engagement } = JSON.parse(readFileSync(0, "utf8"));
const origin = new URL(url);
assert.equal(origin.hostname, "127.0.0.1");
const browser = await chromium.launch({ channel: process.env.CORVUS_TEST_BROWSER || undefined });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(10_000);
  const errors = [];
  const earlyReads = [];
  let signedIn = false;
  page.on("pageerror", error => errors.push(error.message));
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (!signedIn && path.startsWith("/api/") && !["/api/auth", "/api/setup", "/api/login"].includes(path)) {
      earlyReads.push(path);
    }
  });
  page.on("response", response => {
    if (new URL(response.url()).pathname === "/api/login" && response.ok()) signedIn = true;
  });

  const login = page.getByPlaceholder("operator passphrase", { exact: true });
  const logout = page.getByRole("button", { name: "Log out", exact: true });
  const workspace = page.locator(".eng-switch-trigger").filter({ hasText: engagement });
  async function checkPrivateDataGone() {
    await page.locator(".app").waitFor({ state: "detached" });
    assert.equal((await page.locator("body").innerText()).includes(engagement), false);
  }
  async function signIn() {
    await login.fill(passphrase);
    await page.getByRole("button", { name: "Log in", exact: true }).click();
    await workspace.waitFor();
  }

  await page.goto(url);
  await page.getByPlaceholder("one-time setup token").fill(setup);
  await checkPrivateDataGone();
  await page.getByPlaceholder("passphrase (12+ characters)").fill(passphrase);
  await page.getByPlaceholder("repeat passphrase").fill(passphrase);
  await page.getByRole("button", { name: "Set passphrase" }).click();
  await workspace.waitFor();
  assert.deepEqual(earlyReads, []);

  // The production build must let the signed-in operator withdraw an obsolete approval.
  await page.locator(".rail-item").filter({ has: page.getByText("Scope", { exact: true }) }).click();
  await page.getByRole("tab", { name: "Basics & Reset" }).click();
  const approvals = page.getByRole("region", { name: "Plugin approvals" });
  await approvals.getByText("ab".repeat(32)).waitFor();
  await approvals.getByRole("button", { name: "Revoke approval" }).click();
  const revokedApproval = page.waitForResponse("**/api/plugins/retired/revoke");
  await approvals.getByRole("button", { name: "Confirm revocation" }).click();
  assert.equal((await revokedApproval).status(), 200);
  await approvals.getByText("No plugin directory configured.").waitFor();
  assert.equal(await approvals.getByText("ab".repeat(32)).count(), 0);

  // Supply the absent model provider's catalog. Host settings still go to the temporary core.
  await page.route("**/api/assistant/model", route => route.fulfill({ json: modelChoice }));
  // Return a temporary, closed override to the equally closed stack defaults.
  await page.locator(".rail-item").filter({ has: page.getByText("Assistant", { exact: true }) }).click();
  await page.locator(".assistant-subnav button").filter({ hasText: "Local Engine" }).click();
  const host = page.locator(".host-models-card");
  await host.getByRole("button", { name: "Restore environment defaults" }).click();
  await host.getByText("Close host access?", { exact: true }).waitFor();
  const reset = page.waitForResponse("**/api/assistant/host-llm/reset");
  await host.getByRole("button", { name: "Confirm restore" }).click();
  assert.equal((await reset).status(), 200);
  await host.getByText(/environment variables decide/).waitFor();
  assert.equal(await host.getByRole("textbox").inputValue(), "8000");
  await page.unroute("**/api/assistant/model");

  // Create a real same-origin history entry while signed in. Back must require login.
  await page.goto(new URL("/?second", origin).href);
  await workspace.waitFor();
  const allowLogout = Promise.withResolvers();
  await page.route("**/api/logout", async route => {
    await allowLogout.promise;
    await route.continue();
  });
  const logoutSent = page.waitForRequest("**/api/logout");
  const logoutDone = page.waitForResponse("**/api/logout", { timeout: 20_000 });
  try {
    await logout.click();
    await logoutSent;
    await checkPrivateDataGone();
    assert.equal(await page.evaluate(() => sessionStorage.getItem("turboharness.session") === null), true);
  } finally {
    allowLogout.resolve();
    await page.unrouteAll({ behavior: "wait" });
  }
  assert.equal((await logoutDone).ok(), true);
  await login.waitFor();
  await page.goBack();
  await login.waitFor();
  await checkPrivateDataGone();
  await signIn();

  // Revoke this tab's session on the real server. Hold the next auth refresh
  // until the private view disappears. No response body or status is fabricated.
  const release = Promise.withResolvers();
  await page.route("**/api/auth", async route => {
    await release.promise;
    await route.continue();
  });
  try {
    const refresh = page.waitForRequest("**/api/auth");
    const rejected = page.waitForResponse(r => r.status() === 401 && new URL(r.url()).pathname.startsWith("/api/"));
    const revoked = await page.evaluate(async () => {
      const token = sessionStorage.getItem("turboharness.session");
      if (!token) throw new Error("Missing operator session");
      const response = await fetch("/api/logout", { method: "POST", headers: { "X-Operator-Token": token } });
      return response.ok;
    });
    assert.equal(revoked, true);
    await Promise.all([rejected, refresh]);
    await checkPrivateDataGone();
  } finally {
    release.resolve();
    await page.unrouteAll({ behavior: "wait" });
  }
  await login.waitFor();
  await signIn();

  // A network outage prevents server confirmation, but local logout still wins.
  await page.route("**/api/logout", route => route.abort("failed"));
  await logout.click();
  await login.waitFor();
  await checkPrivateDataGone();
  const warning = page.getByRole("alert");
  await warning.waitFor();
  assert.match(await warning.innerText(), /could not confirm session revocation/);
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
