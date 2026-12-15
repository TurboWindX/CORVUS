/*
 * Takes the README screenshots: `npm run screenshots` (from gui/).
 *
 * The GUI is served by Vite and opened in headless Chromium. No core runs: every /api request the
 * page makes is answered here from fixtures.ts, an invented lab engagement, and never leaves the
 * browser. A request the fixtures do not answer, an error on the page or a view that failed to
 * render fails the run, and no picture is written unless all of them were taken: a screenshot is
 * never of a broken page, and the set is never half old and half new.
 *
 * Once per machine: `npx playwright install chromium --only-shell`.
 * To look before replacing the tracked pictures: `npm run screenshots -- --out <folder>`.
 * To add a picture: one entry in SHOTS, and in fixtures.ts the answers its view asks for.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
import { ANSWERS, NOW } from "./fixtures.ts";

const GUI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outFlag = process.argv.indexOf("--out");
const OUT = outFlag > 0 ? path.resolve(process.argv[outFlag + 1] ?? "") : path.resolve(GUI, "..", "assets");

// 1440x900 at twice the density: 2880x1800 pictures, sharp on a high-density screen.
const VIEWPORT = { width: 1440, height: 900 };

/** The page to open from the rail, and what must be on it before the picture is taken. */
const SHOTS = [
  {
    file: "screenshot-workspace.png",
    view: "Workspace",
    ready: [".react-flow__node.host", ".react-flow__node.finding", ".console .chat-msg.assistant", ".plan-mini", ".mission .host"],
  },
  {
    file: "screenshot-chat.png",
    view: "Chat",
    ready: [".chat-bubble.assistant", ".crow-filter-pill.running", ".chat-approval-bar", ".chat-thread-item.active"],
  },
  {
    file: "screenshot-assistant.png",
    view: "Assistant",
    ready: [".assistant-role-card.murder-role-card", ".assistant-role-card .model-field select", ".assistant-budget-strip"],
  },
];

/** Answer one /api request from the fixtures; note it when they have nothing for it. */
function answer(route, unanswered) {
  const request = route.request();
  const url = new URL(request.url());
  const apiPath = url.pathname.replace(/^\/api/, "");
  const found = request.method() === "GET" ? ANSWERS[apiPath] : undefined;
  if (found === undefined) {
    unanswered.add(`${request.method()} ${apiPath}${url.search}`);
    return route.fulfill({ status: 404, json: { detail: "not in the screenshot fixtures" } });
  }
  return route.fulfill({ json: typeof found === "function" ? found(url) : found });
}

async function capture(browser, base, shot) {
  const context = await browser.newContext({
    viewport: VIEWPORT,
    deviceScaleFactor: 2,
    locale: "en-US",
    timezoneId: "UTC",
    colorScheme: "dark",
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  const problems = new Set();
  const unanswered = new Set();
  page.on("pageerror", (error) => problems.add(`page error: ${error.message}`));
  page.on("console", (message) => {
    // a request the fixtures do not answer is reported once, by name, below
    if (message.type() === "error" && !message.text().includes("404")) problems.add(`console: ${message.text()}`);
  });
  await page.route("**/api/**", (route) => answer(route, unanswered));
  // The clock starts at the fixtures' moment and runs on: the graph's fit animation needs time to pass.
  await page.clock.install({ time: new Date(NOW) });

  await page.goto(base);
  if (shot.view !== "Workspace") {
    await page.locator(".rail-item").filter({ has: page.getByText(shot.view, { exact: true }) }).click();
    await page.mouse.move(VIEWPORT.width / 2, 2); // off the rail: no hover state in the picture
  }
  try {
    for (const selector of shot.ready) await page.locator(selector).first().waitFor({ state: "visible", timeout: 15000 });
    await page.evaluate(() => document.fonts.ready);
    // The graph fits itself shortly after its nodes are measured, and the polls come round once.
    await page.waitForTimeout(1500);
  } catch (error) {
    problems.add(`not ready: ${error instanceof Error ? error.message.split("\n")[0] : error}`);
  }

  for (const banner of await page.locator(".banner.error").allTextContents()) problems.add(`error banner: ${banner}`);
  for (const request of unanswered) problems.add(`no fixture for ${request}`);
  if (problems.size > 0) {
    await context.close();
    throw new Error(`${shot.file} was not taken:\n  ${[...problems].join("\n  ")}`);
  }
  const picture = await page.screenshot({ animations: "disabled" });
  await context.close();
  return picture;
}

const server = await createServer({ root: GUI, logLevel: "error", server: { port: 5199, host: "127.0.0.1" } });
await server.listen();
const base = server.resolvedUrls?.local[0];
let browser;
let failed = false;
try {
  if (!base) throw new Error("Vite gave no address to open");
  browser = await chromium.launch();
  const pictures = [];
  for (const shot of SHOTS) pictures.push([path.join(OUT, shot.file), await capture(browser, base, shot)]);
  mkdirSync(OUT, { recursive: true });
  for (const [file, picture] of pictures) {
    writeFileSync(file, picture);
    console.log(`wrote ${file}`);
  }
} catch (error) {
  failed = true;
  console.error(error instanceof Error ? error.message : error);
} finally {
  await browser?.close();
  await server.close();
}
process.exit(failed ? 1 : 0);
