// Browser test of a UDP reflector target (architecture doc §21.11 H5, H6):
// start a real `routelith server` with its own TWAMP-Light reflector and a
// target measuring against it, then check the API lists the target's
// one-way delay series and has data for them, that /metrics counts the
// answered test packets, and that the target view draws the forward and
// return graphs under the round-trip one, with no script errors.
//
//   node tests/ui/oneway.mjs target/debug/routelith [screenshot-dir]
//
// Needs the `playwright` package and its Chromium.

import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const bin = resolve(process.argv[2] || "target/debug/routelith");
const shots = process.argv[3];
const port = 18000 + Math.floor(Math.random() * 1000);
const reflectorPort = port + 1000;
const base = `http://127.0.0.1:${port}`;
const dir = mkdtempSync(join(tmpdir(), "routelith-ui-"));
const cfg = join(dir, "routelith.toml");
writeFileSync(
  cfg,
  `[server]
data_dir = ${JSON.stringify(join(dir, "data"))}
vantage = "ci"
listen_ui = "127.0.0.1:${port}"

[reflector]
listen = "127.0.0.1:${reflectorPort}"

[[group]]
name = "local"

[[group.target]]
name = "twamp"
host = "127.0.0.1"
probe = "udp"
port = ${reflectorPort}
dscp = "ef"
step = "2s"
pings = 5
spread = "500ms"
timeout = "500ms"
`
);

const server = spawn(bin, ["server", "-c", cfg, "--stats-interval", "0"], { stdio: ["ignore", "inherit", "inherit"] });
let spawnError = null;
server.once("error", (e) => (spawnError = e));
let failed = false;
function check(cond, msg) {
  if (!cond) {
    failed = true;
    console.error("FAIL: " + msg);
  } else {
    console.log("ok: " + msg);
  }
}

async function waitFor(fn, what, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) {
    if (spawnError) throw new Error("the server did not start: " + spawnError.message);
    try {
      const v = await fn();
      if (v) return v;
    } catch (_) {
      /* not yet */
    }
    if (Date.now() > end) throw new Error("timed out waiting for " + what);
    await new Promise((r) => setTimeout(r, 250));
  }
}

function waitInPage(page, fn, arg, ms = 30000) {
  return waitFor(() => page.evaluate(fn, arg), "the page", ms);
}

const json = async (path) => (await fetch(base + path)).json();

let browser;
try {
  await waitFor(async () => (await fetch(base + "/healthz")).ok, "the server");
  const list = (await json("/api/v1/series")).series;
  check(list.length === 1, "one series is listed, the one-way ones under it");
  const s = list[0];
  check(s.probe === "udp" && s.one_way && s.one_way.fwd && s.one_way.rev, "the series names its one-way series " + JSON.stringify(s.one_way));
  // A few rounds, so the graphs have something to draw.
  const rounds = (d) => d.points.reduce((n, p) => n + p.n, 0);
  await waitFor(async () => rounds(await json("/api/v1/series/" + s.one_way.fwd + "/data?range=3h&points=100")) >= 3, "one-way rounds");
  const fwd = await json("/api/v1/series/" + s.one_way.fwd + "/data?range=3h&points=100");
  const rev = await json("/api/v1/series/" + s.one_way.rev + "/data?range=3h&points=100");
  const rtt = await json("/api/v1/series/" + s.id + "/data?range=3h&points=100");
  check(fwd.points.every((p) => p.sent === 5 * p.n && p.recv === p.sent), "the forward series has a delay per answered sample");
  check(rounds(rev) >= 3, "the return series has rounds too");
  check(rounds(rtt) >= 3 && rtt.points[0].q.length > 0, "the round trips are stored");
  const metrics = await (await fetch(base + "/metrics")).text();
  const answered = /routelith_reflector_packets_total\{result="answered"\} (\d+)/.exec(metrics);
  check(answered && Number(answered[1]) >= 10, "/metrics counts answered test packets (" + (answered && answered[1]) + ")");
  check(/routelith_reflector_packets_total\{result="rate_limited"\} 0/.test(metrics), "nothing was over the rate");

  browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1000, height: 1200 }, deviceScaleFactor: 2 });
  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));
  await page.goto(base + "/#/target/twamp");
  await waitInPage(page, () => {
    const g = [...document.querySelectorAll("section.graph .summary")];
    return g.length === 3 && g.every((x) => x.textContent && x.textContent !== "Loading…");
  });
  const titles = await page.$$eval("section.graph .head strong", (s) => s.map((e) => e.textContent));
  check(
    titles.length === 3 && /^Forward one-way delay, v4 from ci$/.test(titles[1]) && /^Return one-way delay, v4 from ci$/.test(titles[2]),
    "the round-trip graph is followed by forward and return " + JSON.stringify(titles)
  );
  const ids = await page.$$eval("section.graph", (s) => s.map((e) => Number(e.dataset.series)));
  check(ids[1] === s.one_way.fwd && ids[2] === s.one_way.rev, "the graphs show the one-way series");
  const sums = await page.$$eval("section.graph .summary", (s) => s.map((e) => e.textContent));
  check(/MOS/.test(sums[0]) && !/MOS/.test(sums[1]) && !/MOS/.test(sums[2]), "only the round trip has a MOS");
  const note = await page.textContent("p.note");
  check(/only as good as the two clocks/.test(note || ""), "the view says what the clocks mean");
  const drawn = await page.$$eval("section.graph canvas", (cs) => cs.map((c) => c.width > 0 && c.height > 0));
  check(drawn.length === 3 && drawn.every(Boolean), "every canvas is drawn");
  if (shots) await page.screenshot({ path: join(shots, "oneway.png"), fullPage: true });
  check(problems.length === 0, "no script errors " + JSON.stringify(problems));
} catch (e) {
  failed = true;
  console.error("FAIL: " + e.message);
} finally {
  if (browser) await browser.close();
  // Without a pid it never started, and no `exit` will come.
  if (server.pid !== undefined && server.exitCode === null && server.signalCode === null) {
    const exited = new Promise((r) => server.once("exit", r));
    server.kill("SIGINT");
    await exited;
  }
  rmSync(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
