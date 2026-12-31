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
    concurrencyGroup: opts.concurrencyGroup || `${repoFullName}:${opts.ref || "refs/heads/main"}`,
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
  const qHold = makeRun("q-hold", "acme/win-app", "queued", null, {
    ref: "refs/heads/master", tier: "heavy", os: ["windows"], createdOffset: -54000, startedOffset: null,
    routing: {
      selectedWorker: null,
      holdReason: "waiting for earlier master run to finish",
      evaluations: [
        { workerId: "mac-mini", eligible: false, reason: "skipped: os macos does not match requirement" },
        { workerId: "win-pc", eligible: true, reason: "ready (1/4 slots)" },
        { workerId: "vps-1", eligible: false, reason: "skipped: heavy tier not allowed" },
      ],
    },
  });
  const qWinOnly = makeRun("q-win", "acme/win-pr", "queued", null, {
    pr: 44, ref: "refs/heads/fix/tray", tier: "heavy", os: ["windows"], createdOffset: -45000, startedOffset: null,
    routing: {
      selectedWorker: null,
      evaluations: [
        // Simulate an older broker snapshot where an unrelated macOS worker reported a CPU guard.
        { workerId: "mac-mini", eligible: false, reason: "guarded: CPU 94% (max 85%)" },
        { workerId: "win-pc", eligible: false, reason: "busy: 1/1 heavy slots" },
        { workerId: "vps-1", eligible: false, reason: "skipped: heavy tier not allowed" },
      ],
    },
  });

  const hist = [
    makeRun("h-fail", "acme/desktop", "completed", "failure", { worker: "mac-mini", pr: 210, ref: "refs/heads/fix/build", createdOffset: -1800000, startedOffset: -1800000, finishedOffset: -1700000, summary: "step 3 failed with exit code 1" }),
    makeRun("h-win-exit", "acme/win-crash", "completed", "failure", { worker: "win-pc", steps: Array.from({ length: 8 }, (_, i) => `step-${i + 1}`), createdOffset: -2100000, startedOffset: -2100000, finishedOffset: -2050000, summary: "step 7 failed with exit code -1073741819" }),
    makeRun("h-cached", "acme/api", "completed", "success", { worker: null, createdOffset: -2200000, startedOffset: null, finishedOffset: -2200000, summary: "Skipped via tested-tree cache; identical tree abc1234 already passed on PR run 42" }),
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
    queuedRuns: [q1, qHold, qWinOnly],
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
    // Mirror store.rs SQL filtering: default returns running before completed and omits queued.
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
    const run = id === "h-pass"
      ? makeRun("h-pass", "acme/api", "completed", "success", { worker: "vps-1", summary: "all 4 steps passed" })
      : ([...snap.runningRuns, ...snap.queuedRuns, ...snap.recentRuns].find((r) => r.id === id) || snap.recentRuns[0]);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      run,
      steps: run.steps.map((command, stepIndex) => ({
        stepIndex, command,
        status: run.conclusion === "failure" && stepIndex === 2 ? "failed" : (run.conclusion === "success" || stepIndex < 2) ? "passed" : "pending",
        exitCode: run.conclusion === "failure" && stepIndex === 2 ? 1 : (run.conclusion === "success" || stepIndex < 2) ? 0 : null,
        durationMs: (run.conclusion === "success" || stepIndex <= 2) ? 15000 : null,
      })),
      artifacts: [],
    }));
    return;
  }
  const logsMatch = url.pathname.match(/^\/api\/runs\/([^/]+)\/logs$/);
  if (logsMatch) {
    const id = decodeURIComponent(logsMatch[1]);
    if (id === "h-pass") {
      const lines = Array.from({ length: 250 }, (_, i) => ({
        seq: i,
        stepIndex: Math.min(3, Math.floor(i / 65)),
        stream: "stdout",
        text: `step output line ${i + 1}${i === 2 || i === 92 || i === 222 ? " (line 3 match)" : ""}`,
      }));
      res.writeHead(200, {
        "Content-Type": "application/json",
        "x-total-log-lines": String(lines.length),
        "x-has-earlier-logs": "false",
      });
      res.end(JSON.stringify(lines));
      return;
    }
    const ansi16 = Array.from({ length: 8 }, (_, i) => `\u001b[${30 + i}mS${i}\u001b[0m \u001b[${90 + i}mB${i}\u001b[0m`).join(" ");
    const lines = [
      { seq: 0, stepIndex: 0, stream: "system", text: "initializing checkout for acme/desktop" },
      { seq: 1, stepIndex: 2, stream: "stdout", text: `ansi16: ${ansi16}` },
      { seq: 2, stepIndex: 2, stream: "stdout", text: "ansi256: \u001b[38;5;226mYELLOW256\u001b[0m \u001b[38;5;255mWHITE256\u001b[0m \u001b[38;2;255;250;120mBRIGHTRGB\u001b[0m \u001b[38;2;15;15;60mDARKRGB\u001b[0m \u001b[2;96mDIMCYAN\u001b[0m" },
      { seq: 3, stepIndex: 2, stream: "stderr", text: "npm warn deprecated glob@7.2.3" },
      { seq: 4, stepIndex: 2, stream: "stderr", text: "AssertionError: expected 200 to equal 500" },
    ];
    res.writeHead(200, {
      "Content-Type": "application/json",
      "x-total-log-lines": String(lines.length),
      "x-has-earlier-logs": "false",
    });
    res.end(JSON.stringify(lines));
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
    for (const res of sseClients) { try { res.end(); } catch { /* ignore */ } }
    sseClients.clear();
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

  // 1. Skeleton parity, 7-column header, and idle Active hiding
  scenario = "idle";
  await setViewport(1280);
  let releaseSnap;
  snapshotHold = new Promise((r) => { releaseSnap = r; });
  await goto("/");
  const skel = await evalJs(`({
    visible: !document.getElementById('loading-skel').hidden,
    heights: [...document.querySelectorAll('#loading-skel .skel-card')].map(c => Math.round(c.getBoundingClientRect().height)),
    cols: [...document.querySelectorAll('#loading-skel .tr.th > span')].map(s => s.textContent),
    rows: document.querySelectorAll('#loading-skel .skel-row').length,
    hasPips: document.querySelectorAll('#loading-skel .skel-sp').length === 5,
    overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
  })`);
  assert.equal(skel.visible, true, "skeleton must show while snapshot is pending");
  assert.equal(new Set(skel.heights).size, 1, `skeleton cards should share height: ${skel.heights}`);
  assert.deepEqual(skel.cols, ["Result", "Repository", "Branch or PR", "Steps", "Machine", "Duration", "Age"]);
  assert.equal(skel.rows, 5);
  assert.equal(skel.hasPips, true);
  assert.equal(skel.overflow, false);
  snapshotHold = null;
  releaseSnap();
  await new Promise((r) => setTimeout(r, 350));
  const idleState = await evalJs(`({
    heights: [...document.querySelectorAll('#fleet .machine')].map(c => Math.round(c.getBoundingClientRect().height)),
    activeHidden: document.getElementById('active-sec').hidden,
  })`);
  assert.equal(new Set(idleState.heights).size, 1, `loaded cards should align per row: ${idleState.heights}`);
  assert.ok(Math.abs(idleState.heights[0] - skel.heights[0]) <= 4, `skeleton (${skel.heights[0]}) vs loaded (${idleState.heights[0]}) height mismatch`);
  assert.equal(idleState.activeHidden, true, "Active section must hide when no runs are running or queued");
  pass("skeleton matches loaded card height and 7-col table, Active hides when idle");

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

  // 3. Separate Active panel, queue-wait accuracy, 1-line 48px history table, step pips + popover, viewports 320-1280px
  scenario = "main";
  await setViewport(1280);
  await goto("/");
  const mainCheck = await evalJs(`(() => {
    const activeSec = document.getElementById('active-sec');
    const activeCount = document.getElementById('active-count').textContent;
    const activeRoutePills = document.querySelectorAll('#active .route').length;
    const byActId = (id) => document.querySelector('#active li[data-run-id="' + id + '"]');
    const qHold = byActId('q-hold');
    const qWin = byActId('q-win');
    const q1 = byActId('q-1');
    const statusOpts = [...document.getElementById('f-status').options].map(o => o.value);
    const winPill = [...document.querySelectorAll('#active .mpill .clip')].find(x => x.textContent === 'Windows PC');
    const histHeights = [...document.querySelectorAll('#recent .tr')].map(r => Math.round(r.getBoundingClientRect().height));
    const hFail = document.querySelector('#recent li[data-run-id="h-fail"]');
    const h30 = document.querySelector('#recent li[data-run-id="h-30"]');
    return {
      activeVisible: !activeSec.hidden,
      activeCount,
      activeRoutePills,
      qHoldLead: qHold.querySelector('.lead').textContent,
      qHoldNoteHidden: qHold.querySelector('.note').hidden,
      qHoldGithubHidden: [...qHold.querySelectorAll('.confirm')][0].hidden,
      qWinLead: qWin.querySelector('.lead').textContent,
      qWinNoteVisible: !qWin.querySelector('.note').hidden,
      q1Lead: q1.querySelector('.lead').textContent,
      statusOpts,
      winPillFits: Boolean(winPill && winPill.scrollWidth <= winPill.clientWidth),
      histHeights,
      hFailPips: hFail.querySelectorAll('.pip').length,
      hFailLabel: hFail.querySelector('.sb .lbl').textContent,
      h30HasMini: Boolean(h30.querySelector('.mini')),
      h30Pips: h30.querySelectorAll('.pip').length,
      h30Label: h30.querySelector('.sb .lbl').textContent,
    };
  })()`);
  assert.equal(mainCheck.activeVisible, true);
  assert.equal(mainCheck.activeCount, "4 running, 3 queued");
  assert.equal(mainCheck.activeRoutePills, 0, "Active queue rows must not render per-machine .route pills");
  assert.equal(mainCheck.qHoldLead, "Waiting for earlier master run to finish");
  assert.equal(mainCheck.qHoldNoteHidden, true, "concurrency hold must hide GitHub overflow countdown");
  assert.equal(mainCheck.qHoldGithubHidden, true, "concurrency hold must hide Use GitHub button");
  assert.equal(mainCheck.qWinLead, "Waiting for Windows PC (heavy slot busy)", "Windows-only queue wait must ignore unrelated macOS/Linux workers");
  assert.equal(mainCheck.qWinNoteVisible, true, "non-held queued run keeps GitHub overflow countdown");
  assert.equal(mainCheck.q1Lead, "Mac mini build server heavy slot busy · Windows PC CPU 92% (max 85%)", "multi-machine queue wait combines only capable blocked workers");
  assert.equal(mainCheck.statusOpts.includes("running") || mainCheck.statusOpts.includes("queued"), false, "history filter must exclude running and queued");
  assert.equal(mainCheck.winPillFits, true, "Windows PC pill should fit without clipping at 1280px");
  assert.equal(new Set(mainCheck.histHeights).size, 1, `history rows must share 1-line height: ${mainCheck.histHeights}`);
  assert.equal(mainCheck.histHeights[0], 48, `desktop history row height should be 48px, got ${mainCheck.histHeights[0]}`);
  assert.equal(mainCheck.hFailPips, 4);
  assert.equal(mainCheck.hFailLabel, "3/4 · exit 1");
  assert.equal(mainCheck.h30HasMini, true, "30-step pipeline must use proportional .mini strip");
  assert.equal(mainCheck.h30Pips, 0);
  assert.equal(mainCheck.h30Label, "18/30 · exit 2");

  // Tested-tree-cache success row shows Cached chip + popover reason (never fake passed pips),
  // and popover text selection survives unrelated worker_updated SSE events.
  const cachedCheck = await evalJs(`(() => {
    const row = document.querySelector('#recent li[data-run-id="h-cached"]');
    row.querySelector('.sb').click();
    const pop = document.getElementById('step-pop');
    const note = pop.querySelector('.pop-note');
    const range = document.createRange();
    range.selectNodeContents(note);
    const sel = getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    return {
      hasPips: Boolean(row.querySelector('.pip, .mini')),
      chip: row.querySelector('.lchip')?.textContent,
      selectedBefore: sel.toString(),
    };
  })()`);
  assert.equal(cachedCheck.hasPips, false, "tested-tree-cache success must not show fake step pips");
  assert.equal(cachedCheck.chip, "Cached");
  assert.ok(cachedCheck.selectedBefore.includes("tested-tree cache"));
  const snapForUpdate = buildScenario("main");
  pushSse({ type: "worker_updated", ...snapForUpdate.workers[0] });
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(await evalJs(`getSelection().toString()`), cachedCheck.selectedBefore, "unrelated worker_updated must not wipe popover text selection");
  await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });

  // Pinning a running row's step popover then opening Cancel confirmation must close the popover instead of jumping to (12, 12).
  await evalJs(`(() => {
    const act = document.querySelector('#active li[data-run-id="r-win"]');
    act.querySelector('.sb').click();
    [...act.querySelectorAll('button')].find(b => b.textContent === 'Cancel').click();
  })()`);
  pushSse({ type: "worker_updated", ...snapForUpdate.workers[2] });
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(await evalJs(`document.getElementById('step-pop').matches(':popover-open') || document.getElementById('step-pop').classList.contains('is-open')`), false, "opening Active confirmation must close its pinned step popover");
  await evalJs(`[...document.querySelector('#active li[data-run-id="r-win"]').querySelectorAll('button')].find(b => b.textContent === 'Keep').click()`);

  // Popover interaction on 30-step pipeline: click opens without navigating, shows folded steps, Escape closes.
  await evalJs(`document.querySelector('#recent li[data-run-id="h-30"] .sb').click()`);
  await new Promise((r) => setTimeout(r, 120));
  const pop30 = await evalJs(`(() => {
    const pop = document.getElementById('step-pop');
    const r = pop.getBoundingClientRect();
    const rows = [...pop.querySelectorAll('.plist li')];
    const hotH = Math.round(pop.querySelector('.plist li.hot').getBoundingClientRect().height);
    const plainH = Math.round(rows.find((li) => !li.classList.contains('hot')).getBoundingClientRect().height);
    return {
      path: location.pathname,
      open: pop.matches(':popover-open') || pop.classList.contains('is-open'),
      text: pop.textContent,
      inBounds: r.left >= 0 && r.right <= document.documentElement.clientWidth + 1 && r.top >= 0 && r.bottom <= window.innerHeight + 1,
      hotH,
      plainH,
    };
  })()`);
  assert.equal(pop30.path, "/", "clicking step pips must not navigate away");
  assert.equal(pop30.open, true, "step popover must open on click");
  assert.ok(pop30.text.includes("earlier steps") && pop30.text.includes("step-18 --flag") && pop30.text.includes("later steps"), `unexpected popover text: ${pop30.text}`);
  assert.equal(pop30.inBounds, true, "step popover must fit inside viewport");
  assert.ok(Math.abs(pop30.hotH - pop30.plainH) <= 2, `failed popover row height (${pop30.hotH}px) must match normal row (${pop30.plainH}px)`);
  await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(await evalJs(`document.getElementById('step-pop').matches(':popover-open') || document.getElementById('step-pop').classList.contains('is-open')`), false, "Escape must close step popover");

  // SSE transitions: checkout failure (currentStep: null), checkout cancel, and long disconnect failure.
  const snapNow = buildScenario("main");
  pushSse({ type: "run_updated", ...snapNow.runningRuns[2], status: "completed", conclusion: "failure", finishedAt: iso(0), summary: "checkout failed: authentication error while cloning" });
  pushSse({ type: "run_updated", ...snapNow.runningRuns[3], status: "completed", conclusion: "cancelled", finishedAt: iso(0), summary: "cancelled: Stopped from dashboard" });
  pushSse({ type: "run_updated", ...snapNow.runningRuns[1], status: "completed", conclusion: "failure", finishedAt: iso(0), summary: "Worker 'Mac mini build server' disconnected during this deploy and did not reconnect within 120s" });
  await new Promise((r) => setTimeout(r, 250));

  const postSsePop = await evalJs(`(() => {
    const chk = document.querySelector('#recent li[data-run-id="r-chk"]');
    const chk2 = document.querySelector('#recent li[data-run-id="r-chk-cancel"]');
    const disc = document.querySelector('#recent li[data-run-id="r-mac"]');
    disc.querySelector('.sb').click();
    const popText = document.getElementById('step-pop').textContent;
    chk.querySelector('.sb').click();
    const chkPopText = document.getElementById('step-pop').textContent;
    return {
      chkHasPips: Boolean(chk.querySelector('.pip, .mini')),
      chkChip: chk.querySelector('.lchip')?.textContent,
      chk2HasPips: Boolean(chk2.querySelector('.pip, .mini')),
      chk2Chip: chk2.querySelector('.lchip')?.textContent,
      discPips: disc.querySelectorAll('.pip').length,
      discChip: disc.querySelector('.lchip')?.textContent,
      popText,
      chkPopText,
    };
  })()`);
  assert.equal(postSsePop.chkHasPips, false, "checkout failure must not render step pips");
  assert.equal(postSsePop.chkChip, "Checkout failed");
  assert.equal(postSsePop.chk2HasPips, false, "checkout cancel must not render step pips");
  assert.equal(postSsePop.chk2Chip, "Stopped");
  assert.equal(postSsePop.discPips, 4, "step-3 worker disconnect keeps 4 pips");
  assert.equal(postSsePop.discChip, "Disconnected");
  assert.ok(postSsePop.popText.includes("disconnected during this deploy"), "popover must expose full disconnect message");
  assert.ok(postSsePop.chkPopText.includes("authentication error while cloning"), "popover must expose full checkout failure message");
  await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });

  for (const w of [1280, 900, 721, 390, 320]) {
    await setViewport(w);
    await new Promise((r) => setTimeout(r, 120));
    const check = await evalJs(`(() => {
      const machIssues = [];
      for (const row of document.querySelectorAll('#recent .tr, #active .act')) {
        const mc = row.querySelector('.c-mach');
        if (!mc || getComputedStyle(mc).display === 'none') continue;
        const mb = mc.getBoundingClientRect();
        const db = row.querySelector('.c-dur').getBoundingClientRect();
        const btn = mc.querySelector('.mpill:not([hidden]), .mlink:not([hidden])');
        if (!btn) continue;
        const bb = btn.getBoundingClientRect();
        const sb = btn.querySelector('.clip').getBoundingClientRect();
        if (sb.right > bb.right + 1 || bb.right > mb.right + 1 || (Math.abs(bb.top - db.top) < 10 && bb.right > db.left - 1)) {
          machIssues.push(btn.textContent);
        }
      }
      const stepIssues = [];
      for (const row of document.querySelectorAll('#recent .tr')) {
        const sc = row.querySelector('.c-steps');
        const sb = sc?.querySelector('.sb:not([hidden])');
        if (!sb) continue;
        const scb = sc.getBoundingClientRect();
        const sbb = sb.getBoundingClientRect();
        if (sbb.right > scb.right + 7) stepIssues.push(row.dataset.runId + ':' + Math.round(sbb.right - scb.right) + 'px');
      }
      const activeRepoIssues = [];
      for (const act of document.querySelectorAll('#active .act')) {
        const repoB = act.querySelector('.repo').getBoundingClientRect();
        const durB = act.querySelector('.c-dur').getBoundingClientRect();
        const progB = act.querySelector('.prog').getBoundingClientRect();
        if (repoB.width < 80) activeRepoIssues.push(act.dataset.runId + ':repo=' + Math.round(repoB.width) + 'px');
        if (window.innerWidth <= 720 && (durB.top >= progB.top || durB.width < 36)) {
          activeRepoIssues.push(act.dataset.runId + ':dur=' + Math.round(durB.width) + 'px@' + Math.round(durB.top));
        }
      }
      return {
        machIssues,
        stepIssues,
        activeRepoIssues,
        overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      };
    })()`);
    assert.deepEqual(check.machIssues, [], `machine pill/link spill at ${w}px: ${check.machIssues}`);
    assert.deepEqual(check.stepIssues, [], `step button spill at ${w}px: ${check.stepIssues}`);
    assert.deepEqual(check.activeRepoIssues, [], `Active repo column crushed at ${w}px: ${check.activeRepoIssues}`);
    assert.equal(check.overflow, false, `horizontal overflow at ${w}px`);
  }
  pass("separate Active, clean queue wait, 1-line 48px history with step pips/popover across 320-1280px");

  // 4. Machine card filter (leaves Active visible!), menu dismiss without click-swallowing
  await setViewport(1280);
  await goto("/");
  await evalJs(`document.querySelectorAll('#fleet .machine')[0].click()`);
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(await evalJs(`document.querySelectorAll('#active .act').length`), 7, "history worker filter must not hide Active runs");
  await evalJs(`document.querySelectorAll('#fleet .machine')[0].querySelector('details.m-menu').open = true`);
  const card2Pos = await evalJs(`(() => { const b = document.querySelectorAll('#fleet .machine')[1].getBoundingClientRect(); return { x: Math.round(b.left + 40), y: Math.round(b.top + 80) }; })()`);
  await mouseClick(card2Pos.x, card2Pos.y);
  assert.equal(await evalJs(`document.getElementById('f-worker').value`), "vps-1", "dismissing menu onto another card must not switch filter");

  await evalJs(`document.querySelectorAll('#fleet .machine')[0].click()`);
  await new Promise((r) => setTimeout(r, 150));
  await evalJs(`document.querySelectorAll('#fleet .machine')[0].querySelector('details.m-menu').open = true`);
  const mlinkPos = await evalJs(`(() => { const b = [...document.querySelectorAll('#recent .mlink')].find(x => x.textContent.includes('Mac mini')).getBoundingClientRect(); return { x: Math.round(b.left + 8), y: Math.round(b.top + 6) }; })()`);
  await mouseClick(mlinkPos.x, mlinkPos.y);
  const card1Pos = await evalJs(`(() => { const b = document.querySelectorAll('#fleet .machine')[0].getBoundingClientRect(); return { x: Math.round(b.left + 40), y: Math.round(b.top + 80) }; })()`);
  await mouseClick(card1Pos.x, card1Pos.y);
  assert.equal(await evalJs(`document.getElementById('f-worker').value`), "vps-1", "card click after menu->mlink must not be swallowed");
  pass("machine card filter preserves Active and menu dismissal works cleanly");

  // 5. SSE confirmation survival in Active, label update, and focus handoff Active -> Runs on completion
  await goto("/");
  await evalJs(`[...document.querySelector('#active li[data-run-id="q-1"]').querySelectorAll('button')].find(b => b.textContent === 'Cancel').click()`);
  assert.equal(await evalJs(`document.activeElement?.textContent`), "Keep");
  assert.equal(await evalJs(`document.querySelector('#active li[data-run-id="q-1"]').dataset.asking`), "true");
  const qRunning = { ...snapNow.queuedRuns[0], status: "running", assignedWorker: "mac-mini", startedAt: iso(0) };
  pushSse({ type: "run_updated", ...qRunning });
  await new Promise((r) => setTimeout(r, 200));
  const afterReorder = await evalJs(`(() => {
    const row = document.querySelector('#active li[data-run-id="q-1"]');
    return {
      isRunning: row.classList.contains('running'),
      keepFocused: document.activeElement?.textContent === 'Keep',
      confirmText: [...row.querySelectorAll('.confirm')].filter(c => !c.hidden).map(c => c.textContent).join(''),
    };
  })()`);
  assert.equal(afterReorder.isRunning, true);
  assert.equal(afterReorder.keepFocused, true, "Cancel focus must survive queued -> running reorder in Active");
  assert.equal(afterReorder.confirmText, "Stop runKeep", "Cancel confirm label must update Remove -> Stop run");
  pushSse({ type: "run_updated", ...qRunning, status: "completed", conclusion: "success", finishedAt: iso(0) });
  await new Promise((r) => setTimeout(r, 200));
  const afterMoveToHistory = await evalJs(`({ tag: document.activeElement?.tagName, text: document.activeElement?.textContent, inRecent: Boolean(document.activeElement?.closest('#recent')) })`);
  assert.deepEqual(afterMoveToHistory, { tag: "A", text: "acme/queued", inRecent: true }, "completing a focused Active row must hand focus to its link in Runs");
  pass("live SSE confirmations survive reorder in Active and hand focus to Runs on completion");

  // 6. Pagination offset alignment when Active holds running runs
  scenario = "paged";
  apiRunsLog.length = 0;
  await goto("/");
  const beforeMore = await evalJs(`({ meta: document.getElementById('recent-meta').textContent, recentCount: document.querySelectorAll('#recent .tr').length, activeCount: document.querySelectorAll('#active .act').length })`);
  assert.equal(beforeMore.meta, "Showing 40 of 80 runs", "history total must count completed runs only");
  assert.equal(beforeMore.recentCount, 40);
  assert.equal(beforeMore.activeCount, 7);
  await evalJs(`document.getElementById('recent-more-btn').click()`);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(apiRunsLog[apiRunsLog.length - 1], "?limit=40&offset=44", "Load more offset must account for 4 running + 40 completed runs in /api/runs");
  const afterMore = await evalJs(`({
    recentCount: document.querySelectorAll('#recent .tr').length,
    uniqueIds: new Set([...document.querySelectorAll('#recent .tr')].map(r => r.dataset.runId)).size,
    activeCount: document.querySelectorAll('#active .act').length,
  })`);
  assert.equal(afterMore.recentCount, afterMore.uniqueIds, "Load more must not create duplicate history rows");
  assert.ok(afterMore.recentCount > 40, `expected > 40 rows after Load more, got ${afterMore.recentCount}`);
  assert.equal(afterMore.activeCount, 7, "Active section stays intact after Load more");
  pass("pagination offset stays aligned with separate Active running runs");

  // 7. Run inspector detail error recovery, queued panel routing pills, .step .sub, and cached 404 title reset
  scenario = "main";
  failDetailOnce = true;
  await goto("/");
  await evalJs(`document.querySelector('#recent li[data-run-id="h-fail"] a.repo').click()`);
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

  // Check queued run inspector keeps full routing trace pills alongside the clean hold summary.
  await goto("/");
  await evalJs(`document.querySelector('#active li[data-run-id="q-hold"] a.repo').click()`);
  await new Promise((r) => setTimeout(r, 350));
  const qPanel = await evalJs(`({
    lead: document.querySelector('#view-run .queued-panel h2')?.textContent,
    routePills: document.querySelectorAll('#view-run .queued-panel .route li').length,
  })`);
  assert.equal(qPanel.lead, "Waiting for earlier master run to finish");
  assert.equal(qPanel.routePills, 3, "Run Inspector queued panel keeps full routing trace for debugging");

  notFoundRunId = "h-cancel";
  await goto("/");
  await evalJs(`document.querySelector('#recent li[data-run-id="h-cancel"] a.repo').click()`);
  await new Promise((r) => setTimeout(r, 350));
  assert.equal(await evalJs(`document.title`), "CI Router", "cached 404 run must reset document.title");
  notFoundRunId = null;
  pass("run inspector error recovery, queued routing trace, .step .sub layout, and 404 title reset");

  // 8. Forced colors & reduced motion
  await cdp("Emulation.setEmulatedMedia", {
    features: [{ name: "forced-colors", value: "active" }, { name: "prefers-reduced-motion", value: "reduce" }],
  });
  await goto("/");
  const a11y = await evalJs(`({
    pipBorder: getComputedStyle(document.querySelector('.pips i')).borderTopWidth,
    mpillBorder: getComputedStyle(document.querySelector('.mpill')).borderTopWidth,
    lchipBorder: getComputedStyle(document.querySelector('.lchip')).borderTopWidth,
    anim: getComputedStyle(document.querySelector('.pip.now')).animationName,
  })`);
  assert.equal(a11y.pipBorder, "1px");
  assert.equal(a11y.mpillBorder, "1px");
  assert.equal(a11y.lchipBorder, "1px");
  assert.equal(a11y.anim, "none");
  pass("forced-colors borders and prefers-reduced-motion");

  // 9. Light/Dark terminal theme parity, ANSI 16/256/truecolor contrast, inline Back layout, and full-width navbar divider
  await cdp("Emulation.setEmulatedMedia", { features: [] });
  await setViewport(1280);
  await evalJs(`localStorage.setItem('ci-router-theme', 'light')`);
  await goto("/?worker=mac-mini");
  await evalJs(`document.querySelector('#recent li[data-run-id="h-fail"] a.repo').click()`);
  for (let i = 0; i < 20; i += 1) {
    if (await evalJs(`Boolean(document.querySelector('#view-run > .r-body .log-step > h3'))`)) break;
    await new Promise((r) => setTimeout(r, 100));
  }

  const measureTerminalTheme = async () => evalJs(`(() => {
    const parseColor = (css) => {
      const m = css.match(/rgba?\\(([\\d.]+)[,\\s]+([\\d.]+)[,\\s]+([\\d.]+)(?:[,\\s/]+([\\d.]+))?/);
      if (m) return [+m[1], +m[2], +m[3], m[4] !== undefined ? +m[4] : 1];
      const c = document.createElement('canvas');
      c.width = c.height = 1;
      const ctx = c.getContext('2d');
      ctx.fillStyle = css;
      ctx.fillRect(0, 0, 1, 1);
      const d = ctx.getImageData(0, 0, 1, 1).data;
      return [d[0], d[1], d[2], d[3] / 255];
    };
    const composite = (fg, bg, alpha) => [
      fg[0] * alpha + bg[0] * (1 - alpha),
      fg[1] * alpha + bg[1] * (1 - alpha),
      fg[2] * alpha + bg[2] * (1 - alpha),
    ];
    const lin = (v) => { const s = v / 255; return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
    const lum = ([r, g, b]) => 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    const ratio = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    const pane = document.querySelector('#view-run > .r-body .log-pane');
    const paneStyle = getComputedStyle(pane);
    const paneBg = parseColor(paneStyle.backgroundColor);
    const bgLum = lum(paneBg);
    const head = document.querySelector('#view-run > .r-body .log-step > h3');
    const fail = document.querySelector('#view-run > .r-body .fail-strip');
    if (!head || !fail) throw new Error('missing log elements: ' + JSON.stringify({ path: location.pathname, runHidden: document.getElementById('view-run')?.hidden, paneHtml: pane?.innerHTML?.slice(0, 200) }));
    const headBgLum = lum(parseColor(getComputedStyle(head).backgroundColor));
    const failBgLum = lum(parseColor(getComputedStyle(fail).backgroundColor));
    const spans = [...pane.querySelectorAll('span[class*="c"], span.ac')];
    const failures = [];
    for (const s of spans) {
      const row = s.closest('.ln');
      const rowBgRgba = row ? parseColor(getComputedStyle(row).backgroundColor) : [0, 0, 0, 0];
      const effBg = rowBgRgba[3] > 0 ? composite(rowBgRgba, paneBg, rowBgRgba[3]) : paneBg;
      const st = getComputedStyle(s);
      const op = Number(st.opacity) || 1;
      const fgRgba = parseColor(st.color);
      const effFg = op < 1 ? composite(fgRgba, effBg, op) : fgRgba;
      const cr = ratio(lum(effBg), lum(effFg));
      if (cr < 4.5) failures.push({ cls: s.className, text: s.textContent, cr: Number(cr.toFixed(2)) });
    }
    const bar = document.querySelector('header.bar').getBoundingClientRect();
    const back = document.querySelector('#view-run > .r-head .btn.back').getBoundingClientRect();
    const h1 = document.querySelector('#view-run > .r-head h1').getBoundingClientRect();
    return {
      theme: document.documentElement.dataset.theme,
      colorScheme: paneStyle.colorScheme,
      bgLum: Number(bgLum.toFixed(3)),
      headBgLum: Number(headBgLum.toFixed(3)),
      failBgLum: Number(failBgLum.toFixed(3)),
      spanCount: spans.length,
      failures,
      barRightGap: Math.round(window.innerWidth - bar.right),
      backInline: back.right <= h1.left && back.top < h1.bottom && back.bottom > h1.top,
    };
  })()`);

  await evalJs(`document.querySelector('#view-run > .r-body .ln[data-n="3"]')?.classList.add('selected')`);
  const lightTerm = await measureTerminalTheme();
  assert.equal(lightTerm.theme, "light");
  assert.equal(lightTerm.colorScheme, "light", "light mode terminal must inherit light color-scheme");
  assert.ok(lightTerm.bgLum > 0.85, `expected light log pane bg, got lum=${lightTerm.bgLum}`);
  assert.ok(lightTerm.headBgLum > 0.75, `expected light step header bg, got lum=${lightTerm.headBgLum}`);
  assert.ok(lightTerm.failBgLum > 0.70, `expected light fail strip bg, got lum=${lightTerm.failBgLum}`);
  assert.equal(lightTerm.spanCount, 21, "expected 16 ANSI + 4 256/truecolor + 1 dimmed cyan span");
  assert.deepEqual(lightTerm.failures, [], `light mode ANSI contrast < 4.5: ${JSON.stringify(lightTerm.failures)}`);
  assert.ok(Math.abs(lightTerm.barRightGap) <= 1, `navbar divider must reach right edge with no reserved gutter, gap=${lightTerm.barRightGap}`);
  assert.equal(lightTerm.backInline, true, "Back button must sit inline to the left of the repo heading");

  // Toggle to Dark mode live and verify terminal + ANSI contrast update cleanly with no re-render
  await evalJs(`document.getElementById('theme').click()`);
  await new Promise((r) => setTimeout(r, 320));
  const darkTerm = await measureTerminalTheme();
  assert.equal(darkTerm.theme, "dark");
  assert.equal(darkTerm.colorScheme, "dark");
  assert.ok(darkTerm.bgLum < 0.05, `expected dark log pane bg, got lum=${darkTerm.bgLum}`);
  assert.deepEqual(darkTerm.failures, [], `dark mode ANSI contrast < 4.5: ${JSON.stringify(darkTerm.failures)}`);

  // Narrow mobile (320px): heading must stay beside inline Back button without dropping underneath
  await setViewport(320);
  await new Promise((r) => setTimeout(r, 120));
  const narrowBack = await evalJs(`(() => {
    const back = document.querySelector('#view-run > .r-head .btn.back').getBoundingClientRect();
    const h1 = document.querySelector('#view-run > .r-head h1').getBoundingClientRect();
    return { backRight: back.right, h1Left: h1.left, backTop: back.top, h1Bottom: h1.bottom, backBottom: back.bottom, h1Top: h1.top };
  })()`);
  assert.ok(narrowBack.backRight <= narrowBack.h1Left + 1, "at 320px h1 must stay to the right of inline Back");
  assert.ok(narrowBack.backTop < narrowBack.h1Bottom && narrowBack.backBottom > narrowBack.h1Top, "at 320px Back must align vertically with h1");

  // Clicking inline Back preserves fleet query params
  await evalJs(`document.querySelector('#view-run > .r-head .btn.back').click()`);
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(await evalJs(`location.pathname + location.search`), "/?worker=mac-mini", "inline Back must preserve fleet filter query");
  await evalJs(`localStorage.removeItem('ci-router-theme')`);

  // Combined ?q= and #L<n> deep link (Issue #8) scrolls to the selected line, and redundant "all N steps passed" summary stays hidden
  await setViewport(1280, 760);
  await goto("/runs/h-pass?q=line%203#L95");
  for (let i = 0; i < 20; i += 1) {
    if (await evalJs(`Boolean(document.querySelector('#view-run > .r-body .ln[data-n="95"].selected'))`)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  await new Promise((r) => setTimeout(r, 150));
  const deepLink = await evalJs(`(() => {
    const pane = document.querySelector('#view-run > .r-body .log-pane');
    const target = pane.querySelector('.ln[data-n="95"]');
    const pr = pane.getBoundingClientRect();
    const tr = target.getBoundingClientRect();
    const summaryEl = document.querySelector('#view-run > .r-head .r-title p');
    return {
      selected: target.classList.contains('selected'),
      scrollTop: Math.round(pane.scrollTop),
      inView: tr.top >= pr.top && tr.bottom <= pr.bottom,
      marks: pane.querySelectorAll('mark').length,
      summaryHidden: Boolean(summaryEl?.hidden),
    };
  })()`);
  assert.equal(deepLink.selected, true, "deep link #L95 must select line 95");
  assert.ok(deepLink.scrollTop > 0, `expected scrolled log pane for ?q= + #L95, got scrollTop=${deepLink.scrollTop}`);
  assert.equal(deepLink.inView, true, "line 95 must be scrolled into the visible log pane when ?q= and #L95 are combined");
  assert.ok(deepLink.marks >= 1, "search query marks must render alongside #L95");
  assert.equal(deepLink.summaryHidden, true, 'redundant "all 4 steps passed" summary must stay hidden on run header');

  // Changing #L hash across chunks while ?q= is active must leave only the new line selected and in view
  await evalJs(`location.hash = 'L225'`);
  await new Promise((r) => setTimeout(r, 200));
  const hashJump = await evalJs(`(() => {
    const pane = document.querySelector('#view-run > .r-body .log-pane');
    const selected = [...pane.querySelectorAll('.ln.selected')].map((el) => el.dataset.n);
    const target = pane.querySelector('.ln[data-n="225"]');
    const pr = pane.getBoundingClientRect();
    const tr = target.getBoundingClientRect();
    return { selected, inView: tr.top >= pr.top && tr.bottom <= pr.bottom };
  })()`);
  assert.deepEqual(hashJump.selected, ["225"], "cross-chunk hash change with ?q= must clear the previous selection");
  assert.equal(hashJump.inView, true, "cross-chunk hash change must scroll new target line into view");

  // Non-redundant failure summary stays visible on run header
  await goto("/runs/h-fail");
  for (let i = 0; i < 20; i += 1) {
    if (await evalJs(`Boolean(document.querySelector('#view-run > .r-head h1')?.textContent.includes('acme/desktop'))`)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  const failSummary = await evalJs(`(() => {
    const p = document.querySelector('#view-run > .r-head .r-title p');
    const acts = document.querySelector('#view-run > .r-head .r-actions');
    const rerunBtn = [...acts.querySelectorAll('button')].find((b) => b.textContent.includes('Re-run'));
    return {
      hidden: Boolean(p?.hidden),
      text: p?.textContent || '',
      selectCount: acts.querySelectorAll('select').length,
      rerunQuiet: Boolean(rerunBtn && rerunBtn.classList.contains('quiet') && !rerunBtn.classList.contains('main')),
    };
  })()`);
  assert.equal(failSummary.hidden, false, "informative failure summary must stay visible on run header");
  assert.equal(failSummary.text, "step 3 failed with exit code 1");
  assert.equal(failSummary.selectCount, 0, "run header actions must not render a Re-run machine dropdown");
  assert.equal(failSummary.rerunQuiet, true, "Re-run button must use quiet secondary styling");

  pass("light/dark terminal themes, ANSI 16/256/truecolor contrast, inline Back, edge-to-edge divider, ?q=+#L deep link, and summary/popover fixes");

  assert.deepEqual(pageErrors, [], `unexpected page errors: ${pageErrors.join("; ")}`);
  console.log("==> UI verification passed (9/9 checks, 0 page errors)");
} finally {
  try { ws?.close(); } catch { /* ignore */ }
  try { chrome?.kill(); } catch { /* ignore */ }
  try { server.close(); } catch { /* ignore */ }
  await new Promise((r) => setTimeout(r, 350));
  try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
