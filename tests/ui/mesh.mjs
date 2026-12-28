// Browser test of an agent mesh (architecture doc §9.4, M4 step 4) with
// three real agents, each running a TWAMP-Light reflector on loopback:
// the overview draws the mesh as a from × to matrix, pairs to an agent
// that has not connected yet show as refused with why, an agent that
// connects later is measured by the others without restarting anything,
// and once it is revoked they stop measuring it. The event log says where
// each agent is measured (mesh_peer_moved).
//
//   node tests/ui/mesh.mjs target/debug/routelith [screenshot-dir]
//
// Needs the `playwright` package and its Chromium.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const bin = resolve(process.argv[2] || "target/debug/routelith");
const shots = process.argv[3];
const port = 21000 + Math.floor(Math.random() * 1000);
const agentPort = port + 1000;
const base = `http://127.0.0.1:${port}`;
const dir = mkdtempSync(join(tmpdir(), "routelith-mesh-"));
const cfg = join(dir, "routelith.toml");
const sites = ["genk", "gent", "hasselt"];
const reflector = (i) => port + 2000 + i;

writeFileSync(
  cfg,
  `[server]
data_dir = ${JSON.stringify(join(dir, "data"))}
vantage = "home"
listen_ui = "127.0.0.1:${port}"
listen_agents = "127.0.0.1:${agentPort}"

[[group]]
name = "sites"
vantages = ${JSON.stringify(sites)}

[[mesh]]
name = "wan"
group = "sites"
probe = "udp"
dscp = "af41"
step = "2s"
pings = 5
spread = "500ms"
timeout = "500ms"
`
);
sites.forEach((s, i) =>
  writeFileSync(
    join(dir, s + ".toml"),
    `server = "127.0.0.1:${agentPort}"
data_dir = ${JSON.stringify(join(dir, s))}

[reflector]
listen = "127.0.0.1:${reflector(i)}"
`
  )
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

const procs = [];
let spawnError = null;
function start(args) {
  const p = spawn(bin, args, { stdio: ["ignore", "inherit", "inherit"] });
  p.once("error", (e) => (spawnError = e));
  procs.push(p);
  return p;
}

async function waitFor(fn, what, ms = 30000) {
  const end = Date.now() + ms;
  for (;;) {
    if (spawnError) throw new Error("a process did not start: " + spawnError.message);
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

let browser;
try {
  for (const s of sites) {
    const tok = spawnSync(bin, ["ctl", "agent", "add", s, "-c", cfg], { encoding: "utf8" });
    const token = (tok.stdout.match(/rlt1-\S+/) || [])[0];
    check(tok.status === 0 && token, "ctl agent add " + s);
    // Enrolling needs the server; remember the token.
    sites[s] = token;
  }
  start(["server", "-c", cfg, "--stats-interval", "0"]);
  await waitFor(async () => (await fetch(base + "/healthz")).ok, "the server");
  for (const s of sites) {
    const enroll = spawnSync(bin, ["agent", "enroll", "-c", join(dir, s + ".toml"), "--token", sites[s]], { encoding: "utf8" });
    check(enroll.status === 0, "agent enroll " + s + ": " + (enroll.stdout + enroll.stderr).trim());
  }
  const agent = {};
  for (const s of ["genk", "gent"]) agent[s] = start(["agent", "run", "-c", join(dir, s + ".toml")]);

  // Every ordered pair is a series, named mesh:<mesh>/<peer>.
  const series = (await (await fetch(base + "/api/v1/series")).json()).series.filter((s) => s.mesh);
  check(series.length === 6, "six ordered pairs for three agents (" + series.length + ")");
  check(
    series.every((s) => s.target === "mesh:wan/" + s.mesh.peer && s.mesh.name === "wan" && s.vantage !== s.mesh.peer && s.probe === "udp"),
    "pairs are named after their peer and measured by the others"
  );
  const pair = (from, to) => series.find((s) => s.vantage === from && s.mesh.peer === to);

  browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1100, height: 760 }, deviceScaleFactor: 2 });
  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));
  await page.goto(base + "/");
  await page.waitForSelector("table.matrix.mesh");
  check(/Mesh wan/.test(await page.textContent("h2.mesh-title")), "the overview has a matrix for the mesh");
  const heads = await page.$$eval("table.matrix.mesh thead th", (t) => t.map((x) => x.textContent));
  check(JSON.stringify(heads.slice(1)) === JSON.stringify(["genk", "gent", "hasselt"]), "one column per agent (" + heads.join(", ") + ")");
  const cell = (from, to) => `table.matrix.mesh tbody tr:nth-child(${["genk", "gent", "hasselt"].indexOf(from) + 1}) td:nth-child(${["genk", "gent", "hasselt"].indexOf(to) + 2})`;
  check((await page.textContent(cell("gent", "gent"))).trim() === "—", "the diagonal is empty");

  // Two agents up: they measure each other; the third is not known yet.
  await waitFor(async () => /ms/.test(await page.textContent(cell("genk", "gent"))) && /ms/.test(await page.textContent(cell("gent", "genk"))), "genk and gent to measure each other");
  check(true, "genk and gent measure each other's reflector");
  await waitFor(async () => /refused/.test(await page.textContent(cell("genk", "hasselt"))), "the pair to hasselt to show refused");
  const why = await page.getAttribute(cell("genk", "hasselt") + " span", "title");
  check(/hasselt has not connected/.test(why), "a pair to an agent not seen yet says why (" + why + ")");
  if (shots) await page.screenshot({ path: join(shots, "mesh-two.png"), fullPage: true });

  // The third connects: the others measure it without a restart.
  agent.hasselt = start(["agent", "run", "-c", join(dir, "hasselt.toml")]);
  await waitFor(
    async () => /ms/.test(await page.textContent(cell("genk", "hasselt"))) && /ms/.test(await page.textContent(cell("gent", "hasselt"))) && /ms/.test(await page.textContent(cell("hasselt", "genk"))),
    "the late agent to join the mesh",
    40000
  );
  check(true, "an agent that connects later is measured by the others, and measures them");
  // One-way delays come along, as for any reflector target.
  check(pair("genk", "hasselt").one_way && pair("genk", "hasselt").one_way.fwd > 0, "mesh pairs have one-way delay series");
  const ev = await (await fetch(base + "/api/v1/events?limit=500")).json();
  const moved = ev.events.filter((e) => e.kind === "mesh_peer_moved");
  check(
    sites.every((s) => moved.some((e) => e.vantage === s && /^127\.0\.0\.1:\d+ \(where it connects from\)$/.test(e.to))),
    "the event log says where each agent is measured (" + moved.map((e) => e.vantage + " " + e.to).join("; ") + ")"
  );
  if (shots) await page.screenshot({ path: join(shots, "mesh-overview.png"), fullPage: true });

  // Revoked: the others stop measuring it.
  const rev = spawnSync(bin, ["ctl", "agent", "revoke", "hasselt", "-c", cfg], { encoding: "utf8" });
  check(rev.status === 0, "ctl agent revoke hasselt");
  await waitFor(
    async () => /refused/.test(await page.textContent(cell("genk", "hasselt"))) && /revoked/.test(await page.getAttribute(cell("genk", "hasselt") + " span", "title")),
    "the pair to the revoked agent to show refused",
    40000
  );
  check(true, "a revoked agent leaves its peers' snapshots");
  check(problems.length === 0, "no script errors or CSP violations" + (problems.length ? ": " + problems.join(" | ") : ""));
} catch (e) {
  failed = true;
  console.error("FAIL: " + e.message);
} finally {
  if (browser) await browser.close();
  for (const p of procs.reverse()) {
    if (p.pid !== undefined && p.exitCode === null && p.signalCode === null) {
      const exited = new Promise((r) => p.once("exit", r));
      p.kill("SIGINT");
      await exited;
    }
  }
  rmSync(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
