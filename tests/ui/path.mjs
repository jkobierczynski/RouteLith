// Browser test of the path view (architecture doc §21.9 P14): a real
// `routelith server` traces 127.0.0.1 (one hop, the destination), with two
// path versions stored for it beforehand. In Chromium the target view
// links to the path view, which shows the hop table, the destination's
// timeline with the route change marked, the versions with what changed,
// the diagnosis banner and labels, the evidence report (HTML, anonymised,
// PDF), a hop's own timeline on click, and a focus window dragged on the
// graph that ends up in the address and can be undone; with no script
// errors or CSP violations.
//
//   node tests/ui/path.mjs target/debug/routelith [screenshot-dir]
//
// Needs the `playwright` package and its Chromium, and unprivileged ICMP
// (net.ipv4.ping_group_range covering this user on Linux).

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const bin = resolve(process.argv[2] || "target/debug/routelith");
const shots = process.argv[3];
const port = 21000 + Math.floor(Math.random() * 1000);
const base = `http://127.0.0.1:${port}`;
const dir = mkdtempSync(join(tmpdir(), "routelith-path-"));
const data = join(dir, "data");
const cfg = join(dir, "routelith.toml");
writeFileSync(
  cfg,
  `[server]
data_dir = ${JSON.stringify(data)}
vantage = "ci"
listen_ui = "127.0.0.1:${port}"

[[group]]
name = "local"

[[group.target]]
name = "loop"
host = "127.0.0.1"
step = "5s"
pings = 2
trace = "continuous"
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

let spawnError = null;
let server = null;
function startServer() {
  server = spawn(bin, ["server", "-c", cfg, "--stats-interval", "0"], { stdio: ["ignore", "inherit", "inherit"] });
  server.once("error", (e) => (spawnError = e));
}
async function stopServer() {
  // Without a pid it never started, and no `exit` will come.
  if (server && server.pid !== undefined && server.exitCode === null && server.signalCode === null) {
    const exited = new Promise((r) => server.once("exit", r));
    server.kill("SIGINT");
    await exited;
  }
}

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

async function json(path) {
  const r = await fetch(base + path);
  if (!r.ok) throw new Error(path + ": " + r.status);
  return r.json();
}

let browser;
try {
  // First run: learn the trace's raw series id.
  startServer();
  await waitFor(async () => (await fetch(base + "/healthz")).ok, "the server");
  const raw = (await json("/api/v1/paths")).paths.find((t) => t.target === "loop").raw_series;
  await stopServer();

  // Two stored versions: the route came through 10.0.0.1 until twenty
  // minutes ago. The server carries on from version 2.
  const now = Date.now();
  mkdirSync(join(data, "paths"), { recursive: true });
  writeFileSync(
    join(data, "paths", raw + ".jsonl"),
    [
      { version: 1, first_ms: now - 40 * 60e3, last_ms: now - 20 * 60e3 - 5000, hops: [["10.0.0.1"], ["127.0.0.1"]], complete: true },
      { version: 2, first_ms: now - 20 * 60e3, last_ms: now - 60e3, hops: [["127.0.0.1"]], complete: true },
    ]
      .map((v) => JSON.stringify(v) + "\n")
      .join("")
  );
  startServer();
  await waitFor(async () => (await fetch(base + "/healthz")).ok, "the server again");
  await waitFor(async () => (await json("/api/v1/paths/loop")).hops.some((h) => h.sent >= 10), "sweeps of 127.0.0.1", 30000);
  // A round of the hop series, for the timelines.
  await waitFor(async () => {
    const hop = (await json("/api/v1/paths")).paths[0].hop_series[0];
    return (await json("/api/v1/series/" + hop + "/data?range=3h")).points.length > 0;
  }, "a hop round", 30000);
  // And a round of the target's own pings, which the evidence report draws
  // as the destination's timeline.
  await waitFor(async () => {
    const hop = (await json("/api/v1/paths")).paths[0].hop_series;
    const ping = (await json("/api/v1/series")).series.find((s) => s.target === "loop" && !hop.includes(s.id));
    return (await json("/api/v1/series/" + ping.id + "/data?range=3h")).points.length > 0;
  }, "a ping round", 30000);

  browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1200, height: 900 }, deviceScaleFactor: 2 });
  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));

  // The target view links to the path.
  await page.goto(base + "/#/target/loop");
  await page.waitForSelector(".path-links a");
  check((await page.textContent(".path-links")).includes("v4 from ci"), "the target view links to the path view");
  await page.click(".path-links a");
  await page.waitForSelector("table.hops tbody tr");
  check(/^#\/path\/loop/.test(await page.evaluate(() => location.hash)), "the link opens #/path/loop");

  // The hop table: one hop, the destination, a loopback address.
  const rows = await page.$$eval("table.hops tbody tr", (l) => l.map((r) => [...r.cells].map((c) => c.textContent)));
  check(rows.length === 1, "one hop (" + JSON.stringify(rows) + ")");
  const [hop, who, , loss, sent] = rows[0];
  check(hop.includes("1") && hop.includes("◎"), "hop 1 is the destination");
  check(/127\.0\.0\.1/.test(who) && /loopback/.test(who), "its responder is 127.0.0.1, marked loopback (" + who + ")");
  check(loss.trim() === "0 %" && Number(sent) >= 5, "no loss over the sweeps (" + loss + ", " + sent + " sent)");
  check(/the last 10 minutes/.test(await page.textContent(".hops-head span")), "the table covers the last ten minutes");
  // The diagnosis (§21.11 H2): nothing wrong with loopback.
  check(rows[0][11] === "ok", "hop 1 is labelled ok (" + rows[0][11] + ")");
  const banner = await page.textContent(".diagnosis");
  check(/^Diagnosis: No problem found: loss 0 % and median .* at the destination\.$/.test(banner), "the banner finds no problem (" + banner + ")");
  check((await page.getAttribute(".diagnosis", "data-first-bad")) === "0", "and names no bad hop");

  // The destination's timeline, with the change to version 2 marked.
  const dest = ".graph.dest canvas";
  await page.waitForFunction((s) => Number(document.querySelector(s)?.dataset.points) > 0, dest);
  check(true, "the destination's timeline draws");
  check((await page.getAttribute(dest, "data-markers")) === "1", "the route change is marked on it");

  // The versions, newest first, with what changed.
  await page.waitForSelector(".versions-list li");
  const vs = await page.$$eval(".versions-list li", (l) => l.map((x) => x.textContent));
  check(vs.length === 2 && /Version 2 \(current\)/.test(vs[0]) && /Version 1/.test(vs[1]), "both versions, the current first");
  check(/hop 1: 10\.0\.0\.1 → 127\.0\.0\.1; hop 2: 127\.0\.0\.1 → none/.test(vs[0]), "version 2 says what changed (" + vs[0] + ")");
  if (shots) await page.screenshot({ path: join(shots, "path.png"), fullPage: true });

  // The evidence report of the shown range (§21.11 H4): HTML that loads
  // nothing and runs nothing, and a PDF; anonymised hides 10.0.0.1.
  const evLinks = await page.$$eval(".evidence-links a", (l) => l.map((a) => a.href));
  check(evLinks.length === 4 && evLinks.every((h) => h.includes("range=3h")), "evidence links for the last 3h (" + evLinks.length + ")");
  const report = await browser.newPage({ viewport: { width: 1000, height: 900 } });
  const reportProblems = [];
  report.on("console", (m) => {
    if (m.type() === "error") reportProblems.push(m.text());
  });
  report.on("request", (r) => {
    if (!r.url().startsWith(base + "/api/v1/reports/evidence/")) reportProblems.push("fetched " + r.url());
  });
  await report.goto(evLinks[0]);
  const evText = await report.textContent("body");
  check(/Path evidence: loop/.test(evText) && /127\.0\.0\.1/.test(evText), "the HTML report names the target and hop");
  check(/10\.0\.0\.1/.test(evText), "and lists the older route through 10.0.0.1");
  check((await report.$$("svg")).length >= 1, "with the destination's timeline");
  if (shots) await report.screenshot({ path: join(shots, "evidence.png"), fullPage: true });
  await report.goto(evLinks[2]);
  const anonText = await report.textContent("body");
  check(!/10\.0\.0\.1/.test(anonText) && /private hop 1/.test(anonText), "anonymised, 10.0.0.1 is a private hop");
  check(reportProblems.length === 0, "the report loads nothing else and logs no errors" + (reportProblems.length ? ": " + reportProblems.join(" | ") : ""));
  await report.close();
  const pdf = await page.request.get(evLinks[1]);
  const pdfBody = await pdf.body();
  check(
    pdf.status() === 200 && pdf.headers()["content-type"] === "application/pdf" && pdfBody.subarray(0, 5).toString() === "%PDF-",
    "the PDF link gives a PDF (" + pdf.status() + ", " + pdfBody.length + " bytes)"
  );

  // A click on the hop adds its timeline, and the address keeps it.
  await page.click("table.hops tbody tr[data-ttl='1']");
  await page.waitForFunction(() => Number(document.querySelector(".hop-graphs .graph[data-ttl='1'] canvas")?.dataset.points) > 0);
  check((await page.evaluate(() => location.hash)).includes("hops=1"), "hop 1's timeline is shown and in the address");
  check((await page.getAttribute("table.hops tbody tr[data-ttl='1']", "aria-pressed")) === "true", "its row is marked");

  // Drag a focus window over the last hour: the table follows, and the
  // address has it.
  const box = await page.locator(dest).boundingBox();
  await page.mouse.move(box.x + box.width * 0.7, box.y + box.height / 2);
  await page.mouse.down();
  // Past the plot's right edge: up to now.
  await page.mouse.move(box.x + box.width - 1, box.y + box.height / 2, { steps: 5 });
  await page.mouse.up();
  await page.waitForSelector(".hops-head button");
  const hash = await page.evaluate(() => location.hash);
  check(/from=\d+&to=\d+/.test(hash), "the focus window is in the address (" + hash + ")");
  check(!/the last 10 minutes/.test(await page.textContent(".hops-head span")), "the table is for the dragged window");
  await page.waitForSelector("table.hops tbody tr");
  check(true, "the table has the window's hops");
  check((await page.getAttribute(".evidence-links a", "href")).includes("from="), "the evidence links follow the window");
  if (shots) await page.screenshot({ path: join(shots, "path-focus.png"), fullPage: true });

  // A reload keeps the window and the hop; "back" ends the window.
  await page.reload();
  await page.waitForSelector(".hops-head button");
  await page.waitForSelector(".hop-graphs .graph[data-ttl='1']");
  check(true, "a reload keeps the window and the hop's timeline");
  await page.click(".hops-head button");
  await page.waitForFunction(() => /the last 10 minutes/.test(document.querySelector(".hops-head span")?.textContent));
  check(!(await page.evaluate(() => location.hash)).includes("from="), "back to the last ten minutes");

  check(problems.length === 0, "no script errors or CSP violations" + (problems.length ? ": " + problems.join(" | ") : ""));
} catch (e) {
  failed = true;
  console.error("FAIL: " + e.message);
} finally {
  if (browser) await browser.close();
  await stopServer();
  rmSync(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
