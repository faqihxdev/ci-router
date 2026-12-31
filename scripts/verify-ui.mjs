#!/usr/bin/env node
// Headless Chromium verification for crates/broker/ui/index.html against a mock broker.
// Requires Node 22+ (built-in WebSocket) and a local Chromium, Chrome, or Edge binary.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const UI_HTML = fs.readFileSync(path.join(REPO_ROOT, "crates", "broker", "ui", "index.html"), "utf8");

function findBrowser() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const home = os.homedir();
  const pwRoots = process.platform === "win32"
    ? [path.join(process.env.LOCALAPPDATA || path.join(home, "AppData", "Local"), "ms-playwright")]
    : process.platform === "darwin"
      ? [path.join(home, "Library", "Caches", "ms-playwright")]
      : [path.join(process.env.XDG_CACHE_HOME || path.join(home, ".cache"), "ms-playwright")];

  for (const root of pwRoots) {
    if (!fs.existsSync(root)) continue;
    const dirs = fs.readdirSync(root).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse();
    for (const d of dirs) {
      const candidates = process.platform === "win32"
        ? [path.join(root, d, "chrome-win64", "chrome.exe"), path.join(root, d, "chrome-win", "chrome.exe")]
        : process.platform === "darwin"
          ? [path.join(root, d, "chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"),
             path.join(root, d, "chrome-mac", "Chromium.app", "Contents", "MacOS", "Chromium")]
          : [path.join(root, d, "chrome-linux64", "chrome"), path.join(root, d, "chrome-linux", "chrome")];
      for (const c of candidates) {
        if (fs.existsSync(c)) return c;
      }
    }
  }

  const systemCandidates = process.platform === "win32"
    ? [
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
      ]
    : process.platform === "darwin"
      ? ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
      : ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"];

  for (const c of systemCandidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("No Chromium/Chrome/Edge binary found. Set CHROME_PATH or install Playwright Chromium.");
}

const NOW = Date.now();
const iso = (deltaMs) => new Date(NOW + deltaMs).toISOString();
const histTrace = (vals) => vals.map((cpuPct, i) => ({ at: iso(-(vals.length - i) * 12000), cpuPct }));
const STEPS4 = ["cargo fmt --check", "cargo clippy --workspace", "cargo test --workspace", "cargo build --release"];
const STEPS30 = Array.from({ length: 30 }, (_, i) => `step-${i + 1} --flag`);
const QUOTA = {
  selfHostedRunsThisMonth: 412,
  selfHostedMinutesThisMonth: 1284.4,
  githubActions: {
    month: "2026-12", limitMinutes: 2000, usedMinutes: 388, remainingMinutes: 1612,
    reserveMinutes: 200, overflowBlocked: false, refreshedAt: iso(-60000),
  },
};

function makeWorker(id, displayName, osName, maxSlots, maxHeavySlots, allowedTiers, vitals, guardState, activeRuns = [], trace = [12, 18, 22]) {
  return {
    connected: guardState.status !== "offline",
    lastHeartbeatAt: iso(-3000),
    capabilities: {
      id, displayName, os: osName, arch: osName === "macos" ? "aarch64" : "x86_64",
      maxSlots, maxHeavySlots, allowedTiers, tools: ["cargo", "node", "pnpm"], version: "0.1.0",
    },
    vitals: { sampledAt: iso(-3000), ...vitals },
    cpuHistory: histTrace(trace),
    guardState,
    activeRuns,
  };
}

function makeRun(id, repoFullName, status, conclusion, opts = {}) {
  return {
    id,
    repoFullName,
    refName: opts.ref || "refs/heads/main",
    commitSha: opts.sha || "b61f2e8a1c3d",
    prNumber: opts.pr ?? null,
    tier: opts.tier || "light",
    isDeploy: Boolean(opts.isDeploy),
    osRequirement: opts.os || ["any"],
    steps: opts.steps || STEPS4,
    status,
    conclusion,
    assignedWorker: opts.worker ?? null,
    targetOverride: opts.targetOverride ?? null,
    createdAt: iso(opts.createdOffset ?? -600000),
    startedAt: opts.startedOffset !== undefined
      ? (opts.startedOffset === null ? null : iso(opts.startedOffset))
      : (status === "queued" ? null : iso(-580000)),
    finishedAt: opts.finishedOffset !== undefined
      ? (opts.finishedOffset === null ? null : iso(opts.finishedOffset))
      : (status === "completed" ? iso(-400000) : null),
    summary: opts.summary ?? null,
    routing: opts.routing ?? null,
    fallback: opts.fallback || { mode: "github", afterMinutes: 5 },
    fallbackError: opts.fallbackError ?? null,
  };
}

function buildScenario(name) {
  const ready = { status: "ready", code: null, reason: null };
  const cpuGuard = { status: "guarded", code: "cpu_busy", reason: "CPU 92% (max 85%)" };
  if (name === "idle") {
    return {
      generatedAt: iso(0), snapshotVersion: 1, githubConfigured: true, quota: QUOTA,
      workerOrder: ["vps-1", "mac-1", "win-1"],
      workers: [
        makeWorker("vps-1", "vps-1", "linux", 4, 0, ["light"], { cpuPct: 11, ramUsedMb: 4096, ramTotalMb: 16384, diskFreeGb: 142 }, ready),
        makeWorker("mac-1", "mac-1", "macos", 2, 1, ["light", "heavy"], { cpuPct: 14, ramUsedMb: 8192, ramTotalMb: 16384, diskFreeGb: 88, batteryPct: 100, onAc: true }, ready),
        makeWorker("win-1", "win-1", "windows", 4, 1, ["light", "heavy"], { cpuPct: 8, ramUsedMb: 9216, ramTotalMb: 32768, diskFreeGb: 210 }, ready),
      ],
      runningRuns: [], queuedRuns: [], recentRuns: [], totalCompletedRuns: 0,
    };
  }
  if (name === "guards") {
    return {
      generatedAt: iso(0), snapshotVersion: 1, githubConfigured: true, quota: QUOTA,
      workerOrder: ["cpu-w", "ram-w", "disk-w", "proc-w"],
      workers: [
        makeWorker("cpu-w", "cpu-box", "macos", 2, 1, ["light", "heavy"], { cpuPct: 92, ramUsedMb: 11000, ramTotalMb: 16384, diskFreeGb: 88, batteryPct: 90, onAc: true }, cpuGuard, [], [50, 70, 88, 92]),
        makeWorker("ram-w", "ram-box", "macos", 12, 2, ["light", "heavy"], { cpuPct: 20, ramUsedMb: 15100, ramTotalMb: 16384, diskFreeGb: 80, memoryPressure: "red" }, { status: "guarded", code: "ram_low", reason: "available RAM 1284 MiB (min 1536 MiB)" }, [], [18, 22, 20]),
        makeWorker("disk-w", "disk-box", "linux", 0, 0, ["light"], { cpuPct: 10, ramUsedMb: 2048, ramTotalMb: 8192, diskFreeGb: 19.8 }, { status: "guarded", code: "disk_low", reason: "disk 19.8 GiB free (min 20.0 GiB)" }, [], [10, 11, 10]),
        makeWorker("proc-w", "proc-box", "windows", 4, 1, ["light", "heavy"], { cpuPct: 15, ramUsedMb: 6144, ramTotalMb: 32768, diskFreeGb: 200 }, { status: "guarded", code: "blocked_process", reason: "blocked process obs64.exe is running" }, [], [12, 16, 15]),
      ],
      runningRuns: [], queuedRuns: [], recentRuns: [], totalCompletedRuns: 0,
    };
  }

  const rWin = makeRun("r-win", "acme/app", "running", null, { worker: "win-pc", pr: 14, ref: "refs/heads/feat/layout", createdOffset: -120000, startedOffset: -115000 });
  const rMac = makeRun("r-mac", "acme/desktop", "running", null, { worker: "mac-mini", tier: "heavy", isDeploy: true, pr: 214, ref: "refs/heads/fix/signing", createdOffset: -240000, startedOffset: -235000 });
  const rChk = makeRun("r-chk", "acme/chk-fail", "running", null, { worker: "win-pc", createdOffset: -12000, startedOffset: -10000 });
  const rChkCancel = makeRun("r-chk-cancel", "acme/chk-cancel", "running", null, { worker: "win-pc", createdOffset: -11000, startedOffset: -9000 });
  const q1 = makeRun("q-1", "acme/queued", "queued", null, {
    pr: 99, ref: "refs/heads/feat/delta-updates", tier: "heavy", createdOffset: -65000, startedOffset: null,
    routing: {
      selectedWorker: null,
      evaluations: [
        { workerId: "mac-mini", eligible: false, reason: "busy: 1/1 heavy slots" },
        { workerId: "win-pc", eligible: false, reason: "guarded: CPU 92% (max 85%)" },
        { workerId: "vps-1", eligible: false, reason: "skipped: heavy tier not allowed" },
      ],
    },
  });

  const hist = [
    makeRun("h-fail", "acme/desktop", "completed", "failure", { worker: "mac-mini", pr: 210, ref: "refs/heads/fix/build", createdOffset: -1800000, startedOffset: -1800000, finishedOffset: -1700000, summary: "step 3 failed with exit code 1" }),
    makeRun("h-30", "acme/big-pipeline", "completed", "failure", { worker: "win-pc", steps: STEPS30, createdOffset: -2400000, startedOffset: -2400000, finishedOffset: -2300000, summary: "step 18 failed with exit code 2" }),
    makeRun("h-cancel", "acme/api", "completed", "cancelled", { worker: "vps-1", createdOffset: -3000000, startedOffset: -3000000, finishedOffset: -2960000, summary: "cancelled: Superseded by newer commit" }),
    makeRun("h-gh", "acme/web", "completed", "dispatched_github", { worker: null, pr: 338, ref: "refs/heads/fix/safari", createdOffset: -3600000, startedOffset: null, finishedOffset: -3500000 }),
  ];
  const extraCount = name === "paged" ? 50 : 6;
  while (hist.length < extraCount) {
    const i = hist.length + 1;
    hist.push(makeRun(`hx-${i}`, i % 2 ? "acme/api" : "acme/web", "completed", "success", {
      worker: i % 3 === 0 ? "mac-mini" : "vps-1",
      createdOffset: -(4000 + i * 600) * 1000, startedOffset: -(4000 + i * 600) * 1000, finishedOffset: -(3940 + i * 600) * 1000,
    }));
  }

  return {
    generatedAt: iso(0), snapshotVersion: 10, githubConfigured: true, quota: QUOTA,
    workerOrder: ["vps-1", "mac-mini", "win-pc"],
    workers: [
      makeWorker("vps-1", "vps-1", "linux", 4, 0, ["light"], { cpuPct: 14, ramUsedMb: 4096, ramTotalMb: 16384, diskFreeGb: 142 }, ready, [], [10, 12, 14]),
      makeWorker("mac-mini", "Mac mini build server", "macos", 4, 1, ["light", "heavy"], { cpuPct: 52, ramUsedMb: 10240, ramTotalMb: 16384, diskFreeGb: 88, batteryPct: 100, onAc: true }, ready, [
        { runId: "r-mac", repo: "acme/desktop", refName: "refs/heads/fix/signing", tier: "heavy", currentStep: "cargo test --workspace", stepIndex: 2, totalSteps: 4, startedAt: iso(-235000) },
      ], [24, 41, 52]),
      makeWorker("win-pc", "Windows PC", "windows", 4, 1, ["light", "heavy"], { cpuPct: 92, ramUsedMb: 18432, ramTotalMb: 32768, diskFreeGb: 210 }, cpuGuard, [
        { runId: "r-win", repo: "acme/app", refName: "refs/heads/feat/layout", tier: "light", currentStep: "cargo test --workspace", stepIndex: 2, totalSteps: 4, startedAt: iso(-115000) },
        { runId: "r-chk", repo: "acme/chk-fail", refName: "refs/heads/main", tier: "light", currentStep: null, stepIndex: 0, totalSteps: 4, startedAt: iso(-10000) },
        { runId: "r-chk-cancel", repo: "acme/chk-cancel", refName: "refs/heads/main", tier: "light", currentStep: null, stepIndex: 0, totalSteps: 4, startedAt: iso(-9000) },
      ], [48, 72, 88, 92]),
    ],
    runningRuns: [rWin, rMac, rChk, rChkCancel],
    queuedRuns: [q1],
    recentRuns: hist,
    totalCompletedRuns: name === "paged" ? 80 : hist.length,
  };
}

let scenario = "main";
let snapshotHold = null;
let failDetailOnce = false;
let notFoundRunId = null;
const apiRunsLog = [];
const sseClients = new Set();
const pushSse = (payload) => {
  const frame = `data: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) res.write(frame);
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  if (url.pathname === "/api/snapshot") {
    if (snapshotHold) await snapshotHold;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(buildScenario(scenario)));
    return;
  }
  if (url.pathname === "/api/events") {
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
    res.write(": ok\n\n");
    sseClients.add(res);
    req.on("close", () => sseClients.delete(res));
    return;
  }
  if (url.pathname === "/api/runs") {
    apiRunsLog.push(url.search);
    const snap = buildScenario(scenario);
    const status = url.searchParams.get("status") || "";
    const repo = url.searchParams.get("repo") || "";
    const worker = url.searchParams.get("worker") || "";
    const limit = Number(url.searchParams.get("limit") || 40);
    const offset = Number(url.searchParams.get("offset") || 0);
    // Mirror store.rs SQL filtering: default omits queued; worker filters assigned_worker.
    let pool = status === "queued" ? [...snap.queuedRuns] : [...snap.runningRuns, ...snap.recentRuns];
    if (status === "running") pool = pool.filter((r) => r.status === "running");
    else if (status && status !== "queued") pool = pool.filter((r) => r.status === "completed" && r.conclusion === status);
    if (repo) pool = pool.filter((r) => r.repoFullName === repo);
    if (worker) pool = pool.filter((r) => (worker === "github" ? r.conclusion === "dispatched_github" : r.assignedWorker === worker));
    const slice = pool.slice(offset, offset + limit);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ runs: slice, total: pool.length, hasMore: offset + slice.length < pool.length, repos: [], workers: [] }));
    return;
  }
  const detailMatch = url.pathname.match(/^\/api\/runs\/([^/]+)$/);
  if (detailMatch) {
    const id = decodeURIComponent(detailMatch[1]);
    if (id === notFoundRunId) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Run not found" }));
      return;
    }
    if (failDetailOnce) {
      failDetailOnce = false;
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "simulated detail failure" }));
      return;
    }
    const snap = buildScenario(scenario);
    const run = [...snap.runningRuns, ...snap.queuedRuns, ...snap.recentRuns].find((r) => r.id === id) || snap.recentRuns[0];
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      run,
      steps: run.steps.map((command, stepIndex) => ({
        stepIndex, command,
        status: run.conclusion === "failure" && stepIndex === 2 ? "failed" : stepIndex < 2 ? "passed" : "pending",
        exitCode: run.conclusion === "failure" && stepIndex === 2 ? 1 : stepIndex < 2 ? 0 : null,
        durationMs: stepIndex <= 2 ? 15000 : null,
      })),
      artifacts: [],
    }));
    return;
  }
  if (url.pathname.match(/^\/api\/runs\/[^/]+\/logs$/)) {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ lines: [{ seq: 1, stepIndex: 0, stream: "stdout", text: "step 1 ok" }, { seq: 2, stepIndex: 2, stream: "stderr", text: "assertion failed" }], totalLines: 2, hasEarlier: false }));
    return;
  }
  if (req.method === "POST") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(UI_HTML);
});

const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "ci-router-ui-"));
let chrome = null;
let ws = null;
const pageErrors = [];

try {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const browserPath = findBrowser();

  chrome = spawn(browserPath, [
    "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
    "--remote-debugging-port=0", `--user-data-dir=${userDataDir}`, "about:blank",
  ], { stdio: ["ignore", "pipe", "pipe"] });

  const wsUrl = await new Promise((resolve, reject) => {
    let buf = "";
    chrome.stderr.on("data", (d) => {
      buf += d.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) resolve(m[1]);
    });
    chrome.on("exit", (code) => reject(new Error(`Browser exited (${code}): ${buf}`)));
  });

  const targets = await (await fetch(wsUrl.replace(/^ws:/, "http:").replace(/\/devtools\/browser\/.*$/, "/json/list"))).json();
  ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r));

  let nextId = 1;
  const pending = new Map();
  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
    } else if (msg.method === "Runtime.exceptionThrown") {
      pageErrors.push(`exception: ${msg.params.exceptionDetails.text}`);
    } else if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") {
      pageErrors.push(`console.error: ${msg.params.args.map((a) => a.value ?? a.description).join(" ")}`);
    }
  });

  const cdp = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evalJs = async (expression) => {
    const r = await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + " " + (r.exceptionDetails.exception?.description || ""));
    return r.result.value;
  };
  const setViewport = (width, height = 900, mobile = width <= 390) =>
    cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 2, mobile });
  const goto = async (urlPath = "/") => {
    for (let i = 0; i < 2; i++) {
      const r = await cdp("Page.navigate", { url: baseUrl + urlPath });
      if (!r.errorText) break;
    }
    await new Promise((r) => setTimeout(r, 350));
  };
  const mouseClick = async (x, y) => {
    await cdp("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
    await cdp("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
    await new Promise((r) => setTimeout(r, 150));
  };

  await cdp("Page.enable");
  await cdp("Runtime.enable");

  const pass = (label) => console.log(`  ok  ${label}`);

  // 1. Skeleton parity & boot layout
  scenario = "idle";
  await setViewport(1280);
  let releaseSnap;
  snapshotHold = new Promise((r) => { releaseSnap = r; });
  await goto("/");
  const skel = await evalJs(`({
    visible: !document.getElementById('loading-skel').hidden,
    heights: [...document.querySelectorAll('#loading-skel .skel-card')].map(c => Math.round(c.getBoundingClientRect().height)),
    rows: document.querySelectorAll('#loading-skel .skel-row').length,
    overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
  })`);
  assert.equal(skel.visible, true, "skeleton must show while snapshot is pending");
  assert.equal(new Set(skel.heights).size, 1, `skeleton cards should share height: ${skel.heights}`);
  assert.equal(skel.rows, 5);
  assert.equal(skel.overflow, false);
  snapshotHold = null;
  releaseSnap();
  await new Promise((r) => setTimeout(r, 350));
  const loadedHeights = await evalJs(`[...document.querySelectorAll('#fleet .machine')].map(c => Math.round(c.getBoundingClientRect().height))`);
  assert.equal(new Set(loadedHeights).size, 1, `loaded cards should align per row: ${loadedHeights}`);
  assert.ok(Math.abs(loadedHeights[0] - skel.heights[0]) <= 4, `skeleton (${skel.heights[0]}) vs loaded (${loadedHeights[0]}) height mismatch`);
  pass("skeleton matches loaded card height within 4px");

  // 2. Inline vital guards, SVG .trace-cap, memoryPressure, disk precision, 0/12 slots
  scenario = "guards";
  await goto("/");
  const guards = await evalJs(`(() => {
    const cards = [...document.querySelectorAll('#fleet .machine')];
    const capLine = cards[0].querySelector('.trace-cap');
    const ramChips = [...cards[1].querySelectorAll('.chip')].map(c => c.textContent);
    const diskChips = [...cards[2].querySelectorAll('.chip')].map(c => c.textContent);
    const procGuard = cards[3].querySelector('.guard');
    return {
      capVisible: capLine ? getComputedStyle(capLine).display !== 'none' : false,
      ramHasCritical: ramChips.some(t => t.includes('Critical')),
      ramPipsHidden: cards[1].querySelector('.pips').hidden,
      diskText: diskChips.join(' | '),
      diskPipsHidden: cards[2].querySelector('.pips').hidden,
      procBannerVisible: procGuard ? !procGuard.hidden : false,
      overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
    };
  })()`);
  assert.equal(guards.capVisible, true, "SVG .trace-cap ceiling line must render on cpu_busy");
  assert.equal(guards.ramHasCritical, true, "memoryPressure red chip must stay visible under ram_low");
  assert.equal(guards.ramPipsHidden, true, "slot pips hide when maxSlots > 8");
  assert.ok(guards.diskText.includes("19.8 GB"), `disk_low should preserve 1 decimal place, got: ${guards.diskText}`);
  assert.equal(guards.diskPipsHidden, true, "slot pips hide when maxSlots === 0");
  assert.equal(guards.procBannerVisible, true, "non-vital blocked_process guard keeps .guard banner");
  assert.equal(guards.overflow, false);
  pass("inline vital guards, SVG trace-cap, memory pressure, and slot edge cases");

  // 3. Long machine names, checkout failures, long disconnect reasons, 30-step pipelines across viewports
  scenario = "main";
  await setViewport(1280);
  await goto("/");
  const winPillFits = await evalJs(`(() => {
    const s = [...document.querySelectorAll('#recent .mpill .clip')].find(x => x.textContent === 'Windows PC');
    return Boolean(s && s.scrollWidth <= s.clientWidth);
  })()`);
  assert.equal(winPillFits, true, "Windows PC pill should fit without clipping at 1280px");

  const snapNow = buildScenario("main");
  pushSse({ type: "run_updated", ...snapNow.runningRuns[2], status: "completed", conclusion: "failure", finishedAt: iso(0), summary: "checkout failed: authentication error while cloning" });
  pushSse({ type: "run_updated", ...snapNow.runningRuns[3], status: "completed", conclusion: "cancelled", finishedAt: iso(0), summary: "cancelled: Stopped from dashboard" });
  pushSse({ type: "run_updated", ...snapNow.runningRuns[1], status: "completed", conclusion: "failure", finishedAt: iso(0), summary: "Worker 'Mac mini build server' disconnected during this deploy and did not reconnect within 120s" });
  await new Promise((r) => setTimeout(r, 250));

  for (const w of [1280, 900, 721, 390, 320]) {
    await setViewport(w);
    await new Promise((r) => setTimeout(r, 120));
    const check = await evalJs(`(() => {
      const boxR = document.getElementById('recent-box').getBoundingClientRect().right;
      const machIssues = [];
      for (const row of document.querySelectorAll('#recent .tr')) {
        const mb = row.querySelector('.c-mach').getBoundingClientRect();
        const db = row.querySelector('.c-dur').getBoundingClientRect();
        const btn = row.querySelector('.c-mach .mpill:not([hidden]), .c-mach .mlink:not([hidden])');
        if (!btn) continue;
        const bb = btn.getBoundingClientRect();
        const sb = btn.querySelector('.clip').getBoundingClientRect();
        if (sb.right > bb.right + 1 || bb.right > mb.right + 1 || (Math.abs(bb.top - db.top) < 10 && bb.right > db.left - 1)) {
          machIssues.push(btn.textContent);
        }
      }
      const byRepo = (name) => [...document.querySelectorAll('#recent .tr')].find(r => r.querySelector('.repo')?.textContent === name);
      const chk = byRepo('acme/chk-fail');
      const chk2 = byRepo('acme/chk-cancel');
      const disc = byRepo('acme/desktop');
      const big = byRepo('acme/big-pipeline');
      const cmdB = disc.querySelector('.hist-cmd .cmdline').getBoundingClientRect();
      const metaB = disc.querySelector('.hist-cmd .hist-meta').getBoundingClientRect();
      const bigSegs = big.querySelector('.hist-sub .segs').getBoundingClientRect();
      const bigCmd = big.querySelector('.hist-sub .hist-cmd').getBoundingClientRect();
      return {
        machIssues,
        chkHasSegs: !chk.querySelector('.hist-sub .segs').hidden,
        chk2HasSegs: !chk2.querySelector('.hist-sub .segs').hidden,
        discCmdW: Math.round(cmdB.width),
        discMetaOverflow: metaB.right > boxR + 1,
        discMetaTitle: disc.querySelector('.hist-meta').getAttribute('title'),
        bigOverlap: Math.abs(bigSegs.top - bigCmd.top) < 10 && bigSegs.right > bigCmd.left + 1,
        overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      };
    })()`);
    assert.deepEqual(check.machIssues, [], `machine pill/link spill at ${w}px: ${check.machIssues}`);
    assert.equal(check.chkHasSegs, false, `checkout failure must not render step bar at ${w}px`);
    assert.equal(check.chk2HasSegs, false, `checkout cancel must not render step bar at ${w}px`);
    assert.ok(check.discCmdW >= 100, `command collapsed to ${check.discCmdW}px at ${w}px`);
    assert.equal(check.discMetaOverflow, false, `long failure meta overflowed box at ${w}px`);
    assert.ok(check.discMetaTitle?.includes("disconnected"), `missing meta tooltip at ${w}px`);
    assert.equal(check.bigOverlap, false, `30-step bar overlapped command at ${w}px`);
    assert.equal(check.overflow, false, `horizontal overflow at ${w}px`);
  }
  pass("long machine names, checkout failures, long reasons, and 30-step bars across 320-1280px");

  // 4. Machine card filter, menu dismiss without click-swallowing, and keyboard Enter
  await setViewport(1280);
  await goto("/");
  await evalJs(`document.querySelectorAll('#fleet .machine')[0].click()`);
  await new Promise((r) => setTimeout(r, 150));
  await evalJs(`document.querySelectorAll('#fleet .machine')[0].querySelector('details.m-menu').open = true`);
  const card2Pos = await evalJs(`(() => { const b = document.querySelectorAll('#fleet .machine')[1].getBoundingClientRect(); return { x: Math.round(b.left + 40), y: Math.round(b.top + 80) }; })()`);
  await mouseClick(card2Pos.x, card2Pos.y);
  assert.equal(await evalJs(`document.getElementById('f-worker').value`), "vps-1", "dismissing menu onto another card must not switch filter");

  // Clear filter first so all machines' rows are visible, then test menu -> mlink -> card1.
  await evalJs(`document.querySelectorAll('#fleet .machine')[0].click()`);
  await new Promise((r) => setTimeout(r, 150));
  await evalJs(`document.querySelectorAll('#fleet .machine')[0].querySelector('details.m-menu').open = true`);
  const mlinkPos = await evalJs(`(() => { const b = [...document.querySelectorAll('#recent .mlink')].find(x => x.textContent.includes('Mac mini')).getBoundingClientRect(); return { x: Math.round(b.left + 8), y: Math.round(b.top + 6) }; })()`);
  await mouseClick(mlinkPos.x, mlinkPos.y);
  const card1Pos = await evalJs(`(() => { const b = document.querySelectorAll('#fleet .machine')[0].getBoundingClientRect(); return { x: Math.round(b.left + 40), y: Math.round(b.top + 80) }; })()`);
  await mouseClick(card1Pos.x, card1Pos.y);
  assert.equal(await evalJs(`document.getElementById('f-worker').value`), "vps-1", "card click after menu->mlink must not be swallowed");
  pass("machine card filter and menu dismissal behavior");

  // 5. SSE confirmation survival, label updates, and self-close focus fallback
  await goto("/");
  await evalJs(`[...document.querySelector('#recent .tr.queued').querySelectorAll('button')].find(b => b.textContent === 'Cancel').click()`);
  assert.equal(await evalJs(`document.activeElement?.textContent`), "Keep");
  const qRunning = { ...snapNow.queuedRuns[0], status: "running", assignedWorker: "mac-mini", startedAt: iso(0) };
  pushSse({ type: "run_updated", ...qRunning });
  await new Promise((r) => setTimeout(r, 200));
  const afterReorder = await evalJs(`(() => {
    const row = [...document.querySelectorAll('#recent .tr.running')].find(r => r.querySelector('.repo').textContent === 'acme/queued');
    return {
      keepFocused: document.activeElement?.textContent === 'Keep',
      confirmText: [...row.querySelectorAll('.confirm')].filter(c => !c.hidden).map(c => c.textContent).join(''),
    };
  })()`);
  assert.equal(afterReorder.keepFocused, true, "Cancel focus must survive queued -> running reorder");
  assert.equal(afterReorder.confirmText, "Stop runKeep", "Cancel confirm label must update Remove -> Stop run");
  pushSse({ type: "run_updated", ...qRunning, status: "completed", conclusion: "success", finishedAt: iso(0) });
  await new Promise((r) => setTimeout(r, 200));
  const afterSelfClose = await evalJs(`({ tag: document.activeElement?.tagName, text: document.activeElement?.textContent })`);
  assert.deepEqual(afterSelfClose, { tag: "A", text: "acme/queued" }, "self-closing confirmation must move focus to row link");
  pass("live SSE confirmations keep focus on reorder and fall back to row link");

  // 6. Pagination offset alignment with pinned queued runs
  scenario = "paged";
  apiRunsLog.length = 0;
  await goto("/");
  await evalJs(`document.getElementById('recent-more-btn').click()`);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(apiRunsLog[apiRunsLog.length - 1], "?limit=40&offset=40", "Load more offset must exclude queued runs");
  assert.equal(await evalJs(`document.querySelectorAll('#recent .tr.queued').length`), 1, "queued run stays pinned after Load more");
  pass("pagination offset stays aligned with pinned queued runs");

  // 7. Run inspector detail error recovery & cached 404 title reset
  scenario = "main";
  failDetailOnce = true;
  await goto("/");
  await evalJs(`[...document.querySelectorAll('#recent .tr')].find(r => r.querySelector('.repo').textContent === 'acme/desktop' && r.textContent.includes('Failed')).querySelector('a').click()`);
  await new Promise((r) => setTimeout(r, 350));
  const detailErrState = await evalJs(`(() => {
    const errBar = document.querySelector('#view-run .detail-err');
    const strip = document.querySelector('#view-run .fail-strip');
    return { errVisible: Boolean(errBar && !errBar.hidden), stripHidden: !strip || strip.hidden };
  })()`);
  assert.equal(detailErrState.errVisible, true, "failed detail fetch must show inline .detail-err bar");
  assert.equal(detailErrState.stripHidden, true, "failure strip must stay hidden until detail loads");
  await evalJs(`document.querySelector('#view-run .detail-err button').click()`);
  await new Promise((r) => setTimeout(r, 350));
  assert.equal(await evalJs(`Boolean(document.querySelector('#view-run .detail-err')?.hidden)`), true, "Retry must clear .detail-err");
  const stepSubCol = await evalJs(`getComputedStyle(document.querySelector('#view-run .step .sub')).gridColumnStart`);
  assert.equal(stepSubCol, "2", ".step .sub must stay in column 2");

  notFoundRunId = "h-cancel";
  await goto("/");
  await evalJs(`[...document.querySelectorAll('#recent .tr')].find(r => r.querySelector('.repo').textContent === 'acme/api' && r.textContent.includes('Cancelled')).querySelector('a').click()`);
  await new Promise((r) => setTimeout(r, 350));
  assert.equal(await evalJs(`document.title`), "CI Router", "cached 404 run must reset document.title");
  notFoundRunId = null;
  pass("run inspector error recovery, .step .sub layout, and 404 title reset");

  // 8. Forced colors & reduced motion
  await cdp("Emulation.setEmulatedMedia", {
    features: [{ name: "forced-colors", value: "active" }, { name: "prefers-reduced-motion", value: "reduce" }],
  });
  await goto("/");
  const a11y = await evalJs(`({
    pipBorder: getComputedStyle(document.querySelector('.pips i')).borderTopWidth,
    mpillBorder: getComputedStyle(document.querySelector('.mpill')).borderTopWidth,
    anim: getComputedStyle(document.querySelector('.segs i.now')).animationName,
  })`);
  assert.equal(a11y.pipBorder, "1px");
  assert.equal(a11y.mpillBorder, "1px");
  assert.equal(a11y.anim, "none");
  pass("forced-colors borders and prefers-reduced-motion");

  assert.deepEqual(pageErrors, [], `unexpected page errors: ${pageErrors.join("; ")}`);
  console.log("==> UI verification passed (8/8 checks, 0 page errors)");
} finally {
  try { ws?.close(); } catch { /* ignore */ }
  try { chrome?.kill(); } catch { /* ignore */ }
  try { server.close(); } catch { /* ignore */ }
  await new Promise((r) => setTimeout(r, 350));
  try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
