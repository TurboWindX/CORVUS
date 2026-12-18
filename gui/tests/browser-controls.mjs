// Run the real GUI against local fixtures. No provider, operator session or plugin is used.
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
import react from "@vitejs/plugin-react";
import { ANSWERS } from "../screenshots/fixtures.ts";
import { shot as roles } from "../screenshots/views/assistant-roles.ts";
import { shot as scope } from "../screenshots/views/scope.ts";

const server = await createServer({
  root: fileURLToPath(new URL("../", import.meta.url)), logLevel: "error",
  configFile: false, plugins: [react()], server: { host: "127.0.0.1", port: 0 },
});
let browser;
try {
  await server.listen();
  const base = server.resolvedUrls.local[0];
  browser = await chromium.launch({ channel: process.env.CORVUS_TEST_BROWSER || undefined });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  page.setDefaultTimeout(10000);
  const problems = [];
  const posts = [];
  const answers = { ...ANSWERS, ...roles.answers, ...scope.answers };
  const environment = { allow: true, ports: [8000] };
  const engagement = answers["/engagements"].active;
  const digest = "ab".repeat(32);
  const plugin = { id: "fixture", version: "1.0.0", digest, action_class: "read", trust: "lab_unpinned" };
  answers["/plugins/review"] = {
    engagement, configured: true, plugins: [plugin], approvals: [], rejected: {},
  };
  let refreshed = false;
  page.on("pageerror", e => problems.push(e.message));
  await page.route("**/*", route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== new URL(base).origin) return route.abort();
    if (!url.pathname.startsWith("/api/")) return route.continue();
    const path = url.pathname.slice(4);
    if (request.method() === "GET" && Object.hasOwn(answers, path)) {
      const answer = answers[path];
      const json = typeof answer === "function" ? answer(url) : answer;
      if (path === "/assistant/models" && url.searchParams.get("refresh") === "true") {
        refreshed = true;
        return route.fulfill({ json: { ...json, models: [...json.models, { id: "fixture-model", label: null }] } });
      }
      return route.fulfill({ json });
    }
    if (request.method() === "POST") {
      const body = request.postDataJSON();
      posts.push({ path, body });
      if (["/assistant/model", "/murder/role"].includes(path)) {
        answers[path] = { ...answers[path], model: body.model };
        return route.fulfill({ json: answers[path] });
      }
      if (path === "/assistant/host-llm") {
        answers[path] = { ...answers[path], allowed: body.allow, ports: body.ports, environment };
        return route.fulfill({ json: answers[path] });
      }
      if (path === "/assistant/host-llm/reset") {
        const state = { ...answers["/assistant/host-llm"], allowed: environment.allow,
          ports: environment.ports, source: "environment", environment: undefined };
        answers["/assistant/host-llm"] = state;
        return route.fulfill({ json: state });
      }
      if (path === "/local-llm/keep-alive") {
        const status = answers["/local-llm/status"];
        answers["/local-llm/status"] = { ...status, keep_alive: { ...status.keep_alive, seconds: body.seconds } };
        return route.fulfill({ json: {} });
      }
      if (["/plugins/fixture/approve", "/plugins/fixture/revoke"].includes(path)) {
        const approved = path.endsWith("/approve");
        plugin.trust = approved ? "pinned" : "lab_unpinned";
        answers["/plugins/review"].approvals = approved ? [plugin] : [];
        return route.fulfill({ json: {} });
      }
    }
    problems.push(request.method() + " " + path);
    return route.fulfill({ status: 404, json: { detail: "No fixture" } });
  });
  await page.goto(base);
  const visit = name => page.locator(".rail-item").filter({ has: page.getByText(name, { exact: true }) }).click();
  const click = name => page.getByRole("button", { name, exact: true }).click();
  await visit("Assistant");
  const raven = page.locator(".assistant-role-card:not(.murder-role-card) .model-field");
  const workers = page.locator(".murder-role-card .model-field");
  await raven.locator("select").selectOption("haiku");
  await click("Save Raven");
  await page.getByText(/Saved Raven:.*haiku/).first().waitFor();
  assert.equal(posts[0].body.model, "haiku");
  assert.equal(posts[0].body.override, false);
  assert.ok(await workers.locator("select").isDisabled(), "active workers must lock the model");
  answers["/murder/role"] = { ...answers["/murder/role"], active: 0, queued: 0 };
  await workers.getByText("Refresh list").click();
  await workers.locator("select").selectOption("fixture-model");
  assert.ok(refreshed);
  await click("Save Workers");
  await page.getByText(/Saved Murder of Crows:.*fixture-model/).first().waitFor();
  assert.equal(posts[1].path, "/murder/role");
  assert.equal(posts[1].body.model, "fixture-model");
  assert.equal(await raven.locator("select").inputValue(), "haiku");
  await visit("Scope");
  await page.getByRole("tab", { name: "Basics & Reset" }).click();
  await page.getByText(digest).waitFor();
  await click("Approve digest");
  await page.locator(".plugin-confirm").getByText("Cancel").click();
  assert.equal(posts.length, 2);
  await click("Approve digest");
  await click("Confirm approval");
  await click("Revoke approval");
  await click("Confirm revocation");
  await page.getByRole("button", { name: "Approve digest" }).waitFor();
  assert.deepEqual(posts.slice(2), ["approve", "revoke"].map(action => ({
    path: "/plugins/fixture/" + action, body: { digest, engagement },
  })));
  await visit("Assistant");
  await page.locator(".assistant-subnav button").filter({ hasText: "Local Engine" }).click();
  const host = page.locator(".host-models-card");
  const ports = host.getByRole("textbox");
  const hostButton = name => host.getByRole("button", { name, exact: true });
  await hostButton("Close").click();
  await host.getByText(/^Closed:/).waitFor();
  await ports.fill("80");
  assert.ok(await hostButton("Open").isDisabled());
  await ports.fill("11434, 1234, 11434");
  await hostButton("Open").click();
  await host.getByText(/on ports 1234, 11434/).waitFor();
  await ports.fill("1234");
  await hostButton("Change ports").click();
  await host.getByText(/on ports 1234\./).waitFor();
  await hostButton("Close").click();
  await host.getByText(/^Closed:/).waitFor();
  await hostButton("Restore environment defaults").click();
  await host.getByText("Allow host access on ports 8000?").waitFor();
  await hostButton("Cancel").click();
  assert.equal(posts.length, 8);
  await hostButton("Restore environment defaults").click();
  await hostButton("Confirm restore").click();
  await host.getByText(/environment variables decide/).waitFor();
  assert.equal(await ports.inputValue(), "8000");
  assert.equal(await hostButton("Restore environment defaults").count(), 0);
  const keep = page.locator(".local-keep-alive select");
  await keep.selectOption("300");
  await page.getByText(/Local models now stay loaded for 5 min/).first().waitFor();
  await keep.selectOption("");
  await page.getByText(/Local models stay loaded for the engine's own time/).first().waitFor();
  assert.deepEqual(posts.slice(4), [
    { path: "/assistant/host-llm", body: { allow: false, ports: [11434] } },
    { path: "/assistant/host-llm", body: { allow: true, ports: [1234, 11434] } },
    { path: "/assistant/host-llm", body: { allow: true, ports: [1234] } },
    { path: "/assistant/host-llm", body: { allow: false, ports: [1234] } },
    { path: "/assistant/host-llm/reset", body: { previous: { allow: false, ports: [1234] }, environment } },
    { path: "/local-llm/keep-alive", body: { seconds: 300 } },
    { path: "/local-llm/keep-alive", body: { seconds: null } },
  ]);
  assert.deepEqual(problems, []);
  console.log("Passed model selection, plugin approvals, host port controls and local keep-alive.");
} finally {
  await browser?.close();
  await server.close();
}
