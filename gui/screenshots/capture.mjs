/*
 * Takes the screenshots of assets/screenshots/, some of which the README shows, and writes the page
 * that lists them all (README.md in that folder): `npm run screenshots` (from gui/).
 *
 * The GUI is served by Vite and opened in headless Chromium. No core runs: every /api request the
 * page makes is answered here from the fixtures, an invented lab engagement, and never leaves the
 * browser. A request the fixtures do not answer, an error on the page or a view that failed to
 * render fails the run, and no picture is written unless all of them were taken: a screenshot is
 * never of a broken page, and the set is never half old and half new.
 *
 * Once per machine: `npx playwright install chromium --only-shell`.
 * To look before replacing the tracked pictures: `npm run screenshots -- --out <folder>`.
 * To take some of them only: `npm run screenshots -- --only depot,relay --out <folder>`.
 *
 * To add a picture: a file in views/ that exports `shot` (shot.ts says what it holds), with the
 * answers its page asks for, and its name in shots.ts. fixtures.ts is what all pictures share.
 * The page of all pictures follows shots.ts; the README names its few by hand.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
import { ANSWERS, NOW } from "./fixtures.ts";
import { SHOTS } from "./shots.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const GUI = path.resolve(HERE, "..");
const flag = (name) => {
  const at = process.argv.indexOf(name);
  return at > 0 ? (process.argv[at + 1] ?? "") : "";
};
const OUT = flag("--out") ? path.resolve(flag("--out")) : path.resolve(GUI, "..", "assets", "screenshots");
// With --only, a name need not be in shots.ts yet: a picture can be tried before it is listed.
const NAMES = flag("--only") ? flag("--only").split(",").filter(Boolean) : SHOTS;

// 1440x900 at twice the density: 2880x1800 pictures, sharp on a high-density screen.
// A shot whose page is longer than that names its own height.
const VIEWPORT = { width: 1440, height: 900 };

/** The page that shows every picture, in the order of shots.ts, each under its title and caption. */
function gallery(shots) {
  const lines = [
    "# CORVUS in pictures",
    "",
    "Every page of the GUI. The pictures are taken by a script from an invented lab engagement, so none",
    "shows a real network: `npm run screenshots` in `gui/` retakes them and rewrites this page.",
    "",
  ];
  for (const shot of shots) lines.push(`## ${shot.title}`, "", shot.caption, "", `![${shot.title}](${shot.file})`, "");
  return lines.join("\n");
}

/** Answer one /api request from the fixtures; note it when they have nothing for it. */
function answer(route, answers, unanswered) {
  const request = route.request();
  const url = new URL(request.url());
  const apiPath = url.pathname.replace(/^\/api/, "");
  const found = request.method() === "GET" ? answers[apiPath] : undefined;
  if (found === undefined) {
    unanswered.add(`${request.method()} ${apiPath}${url.search}`);
    return route.fulfill({ status: 404, json: { detail: "not in the screenshot fixtures" } });
  }
  return route.fulfill({ json: typeof found === "function" ? found(url) : found });
}

async function capture(browser, base, shot) {
  const context = await browser.newContext({
    viewport: { ...VIEWPORT, height: shot.height ?? VIEWPORT.height },
    deviceScaleFactor: 2,
    locale: "en-US",
    timezoneId: "UTC",
    colorScheme: "dark",
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  const problems = new Set();
  const unanswered = new Set();
  const answers = { ...ANSWERS, ...shot.answers };
  page.on("pageerror", (error) => problems.add(`page error: ${error.message}`));
  page.on("console", (message) => {
    // a request the fixtures do not answer is reported once, by name, below
    if (message.type() === "error" && !message.text().includes("404")) problems.add(`console: ${message.text()}`);
  });
  await page.route("**/api/**", (route) => answer(route, answers, unanswered));
  // The clock starts at the fixtures' moment and runs on: the graph's fit animation needs time to pass.
  await page.clock.install({ time: new Date(NOW) });

  const offThePage = () => page.mouse.move(VIEWPORT.width / 2, 2); // no hover state in the picture
  try {
    await page.goto(base);
    if (shot.view !== "Workspace") {
      await page.locator(".rail-item").filter({ has: page.getByText(shot.view, { exact: true }) }).click();
    }
    for (const selector of shot.steps ?? []) await page.locator(selector).first().click({ timeout: 15000 });
    await offThePage();
    for (const selector of shot.ready) await page.locator(selector).first().waitFor({ state: "visible", timeout: 15000 });
    await page.evaluate(() => document.fonts.ready);
    // The graph fits itself shortly after its nodes are measured, and the polls come round once.
    await page.waitForTimeout(1500);
  } catch (error) {
    problems.add(`not ready: ${error instanceof Error ? error.message.split("\n")[0] : error}`);
  }

  for (const banner of await page.locator(".banner.error").allTextContents()) problems.add(`error banner: ${banner}`);
  for (const request of unanswered) problems.add(`no fixture for ${request}`);
  const picture = await page.screenshot({ animations: "disabled" });
  await context.close();
  if (problems.size > 0) {
    // Only ever beside pictures asked for with --out: what the page looked like when it failed.
    if (flag("--out")) {
      mkdirSync(OUT, { recursive: true });
      writeFileSync(path.join(OUT, shot.file.replace(/\.png$/, ".failed.png")), picture);
    }
    throw new Error(`${shot.file} was not taken:\n  ${[...problems].join("\n  ")}`);
  }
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
  const shots = [];
  const pictures = [];
  for (const name of NAMES) {
    const { shot } = await import(pathToFileURL(path.join(HERE, "views", `${name}.ts`)).href);
    shots.push(shot);
    pictures.push([path.join(OUT, shot.file), await capture(browser, base, shot)]);
  }
  mkdirSync(OUT, { recursive: true });
  for (const [file, picture] of pictures) {
    writeFileSync(file, picture);
    console.log(`wrote ${file}`);
  }
  // The page lists the whole set, so a run of some pictures only leaves it as it is.
  if (!flag("--only")) {
    writeFileSync(path.join(OUT, "README.md"), gallery(shots));
    console.log(`wrote ${path.join(OUT, "README.md")}`);
  }
} catch (error) {
  failed = true;
  console.error(error instanceof Error ? error.message : error);
} finally {
  await browser?.close();
  await server.close();
}
process.exit(failed ? 1 : 0);
