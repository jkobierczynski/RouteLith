// Browser test of "Trace now" (architecture doc §21.9 P12): a real
// `routelith server` with one target traced on alert (127.0.0.1, no alert
// rules, so only by hand) and an operator. Logged in, the path view says
// the trace is not running; "Trace now" starts it for ten minutes, the
// hop table fills, and the press shows up as a pinned capture whose
// sweeps download as JSON; with no script errors or CSP violations.
//
//   node tests/ui/trace-now.mjs target/debug/routelith [screenshot-dir]
//
// Needs the `playwright` package and its Chromium, and unprivileged ICMP
// (net.ipv4.ping_group_range covering this user on Linux).

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const bin = resolve(process.argv[2] || "target/debug/routelith");
const shots = process.argv[3];
const port = 22000 + Math.floor(Math.random() * 1000);
const base = `http://127.0.0.1:${port}`;
const dir = mkdtempSync(join(tmpdir(), "routelith-trace-now-"));
const cfg = join(dir, "routelith.toml");
const password = "trace-now-password";
writeFileSync(
  cfg,
  `[server]
data_dir = ${JSON.stringify(join(dir, "data"))}
vantage = "ci"
listen_ui = "127.0.0.1:${port}"

[[group]]
name = "local"

[[group.target]]
name = "loop"
host = "127.0.0.1"
step = "5s"
pings = 2
trace = "on_alert"
trace_interval = "500ms"
trace_step = "5s"
max_ttl = 4
`
);

let failed = false;
function check(cond, msg) {
  if (!cond) {
    failed = true;
    console.error("FAIL: " + msg);
  } else {
    console.log("ok: " + msg);
  }
}

const add = spawnSync(bin, ["ctl", "user", "add", "olga", "--role", "operator", "--password-stdin", "-c", cfg], {
  input: password + "\n",
  encoding: "utf8",
});
check(add.status === 0, "ctl user add: " + (add.stdout + add.stderr).trim());

let spawnError = null;
const server = spawn(bin, ["server", "-c", cfg, "--stats-interval", "0"], { stdio: ["ignore", "inherit", "inherit"] });
server.once("error", (e) => (spawnError = e));

async function waitFor(fn, what, ms = 20000) {
  const end = Date.now() + ms;
  for (;;) {
    if (spawnError) throw new Error("the server did not start: " + spawnError.message);
    try {
      if (await fn()) return;
    } catch (_) {
      /* not yet */
    }
    if (Date.now() > end) throw new Error("timed out waiting for " + what);
    await new Promise((r) => setTimeout(r, 250));
  }
}

let browser;
try {
  await waitFor(async () => (await fetch(base + "/healthz")).ok, "the server");
  browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1200, height: 900 }, deviceScaleFactor: 2 });
  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));

  await page.goto(base + "/#/path/loop");
  await page.waitForSelector("form.login");
  await page.fill("#login-name", "olga");
  await page.fill("#login-password", password);
  await page.click("form.login button[type=submit]");
  await page.waitForSelector(".trace-run button");
  check(/not tracing now/.test(await page.textContent(".trace-run")), "the path view says the trace is not running");
  check(await page.locator(".pins-list").count() === 0, "no pinned captures yet");

  await page.click(".trace-run button");
  // Polled from here: an in-page predicate would be evaluated as a string,
  // which the page's CSP refuses in some Playwright versions.
  await waitFor(async () => /Tracing since .* for trace now, until/.test(await page.textContent(".trace-run")), "the trace to run");
  check(true, "Trace now starts the trace for ten minutes");
  check((await page.textContent(".trace-run button")) === "Trace 10 more minutes", "the button now extends it");
  await page.waitForSelector(".pins-list li");
  const pin = await page.textContent(".pins-list li");
  check(/Trace now by olga/.test(pin) && /tracing/.test(pin), "the press is a pinned capture (" + pin + ")");

  // The sweeps arrive: the hop table shows the destination.
  await waitFor(
    async () => {
      await page.reload();
      await page.waitForSelector(".hops-panel table.hops tbody tr, .hops-panel p.muted", { timeout: 5000 });
      return (await page.locator("table.hops tbody tr").count()) === 1;
    },
    "sweeps in the hop table",
    30000
  );
  check(/◎/.test(await page.textContent("table.hops tbody tr")), "the hop table has the destination");
  if (shots) await page.screenshot({ path: join(shots, "trace-now.png"), fullPage: true });

  // The download has the pin and its sweeps so far.
  const href = await page.getAttribute(".pins-list li a", "href");
  const r = await page.request.get(base + href);
  const body = await r.json();
  check(r.ok() && /attachment/.test(r.headers()["content-disposition"] || ""), "the sweeps download as an attachment");
  check(body.pin.by === "olga" && body.sweeps.length > 0 && body.sweeps[0].hops[0].kind === "reply", "it holds the pin and its sweeps (" + body.sweeps.length + ")");

  check(problems.length === 0, "no script errors or CSP violations" + (problems.length ? ": " + problems.join(" | ") : ""));
} catch (e) {
  failed = true;
  console.error("FAIL: " + e.message);
} finally {
  if (browser) await browser.close();
  if (server.pid !== undefined && server.exitCode === null && server.signalCode === null) {
    const exited = new Promise((r) => server.once("exit", r));
    server.kill("SIGINT");
    await exited;
  }
  rmSync(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
