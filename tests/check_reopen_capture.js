#!/usr/bin/env node
// Reopening the same capture after the synthetic sample must load that capture
// again. The page is served from the repository root so web/ can fetch the
// sample. Captures are generated here and are not committed.
//
//   node tests/check_reopen_capture.js

const {spawn, spawnSync} = require("child_process");
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");

function fail(message) {
  console.error(message);
  process.exit(1);
}

function findChrome() {
  const names = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"];
  for (const name of names) {
    const found = spawnSync("which", [name], {encoding: "utf8"});
    if (found.status === 0 && found.stdout.trim()) return found.stdout.trim();
  }
  return "";
}

function run(command, args) {
  const result = spawnSync(command, args, {cwd: ROOT, encoding: "utf8"});
  if (result.status !== 0) {
    fail((result.stderr || result.stdout || command + " failed").trim());
  }
}

function contentType(filePath) {
  if (filePath.endsWith(".html")) return "text/html";
  if (filePath.endsWith(".js")) return "text/javascript";
  if (filePath.endsWith(".css")) return "text/css";
  if (filePath.endsWith(".json")) return "application/json";
  if (filePath.endsWith(".wasm")) return "application/wasm";
  return "application/octet-stream";
}

function startServer() {
  const server = http.createServer((request, response) => {
    const urlPath = decodeURIComponent((request.url || "/").split("?")[0]);
    const relative = urlPath === "/" ? "/web/index.html" : urlPath;
    const filePath = path.normalize(path.join(ROOT, relative));
    if (!filePath.startsWith(ROOT)) {
      response.writeHead(403);
      response.end();
      return;
    }
    fs.stat(filePath, (statError, stat) => {
      const resolved = !statError && stat.isDirectory() ? path.join(filePath, "index.html") : filePath;
      fs.readFile(resolved, (error, data) => {
        if (error) {
          response.writeHead(404);
          response.end();
          return;
        }
        response.writeHead(200, {"content-type": contentType(resolved)});
        response.end(data);
      });
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

async function connect(port) {
  const version = await fetch("http://127.0.0.1:" + port + "/json/version").then((response) => response.json());
  const ws = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  let next = 1;
  const pending = new Map();
  ws.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (!message.id || !pending.has(message.id)) return;
    const waiter = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) waiter.reject(new Error(JSON.stringify(message.error)));
    else waiter.resolve(message.result);
  };
  function send(method, params, sessionId) {
    const id = next++;
    ws.send(JSON.stringify({id, method, params: params || {}, sessionId}));
    return new Promise((resolve, reject) => pending.set(id, {resolve, reject}));
  }
  return {send, ws};
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function main() {
  const chrome = findChrome();
  if (!chrome) fail("google-chrome or chromium is required to reopen a capture");

  run("python3", ["tests/data/make_synthetic_call.py"]);
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "tests/data/synthetic_call.json"), "utf8"));
  const scenario = manifest.scenarios && manifest.scenarios.pcmu_clean;
  if (!scenario || typeof scenario.path !== "string" || !scenario.path) {
    fail("tests/data/synthetic_call.json is missing the pcmu_clean capture path");
  }
  const generated = fs.mkdtempSync(path.join(os.tmpdir(), "reopen-capture-"));
  run("python3", ["tests/data/generate_scenario.py", "tests/data/scenarios/pcmu_clean.json", "--out", generated]);
  const capture = path.join(generated, scenario.path);
  if (!fs.existsSync(capture)) fail(scenario.path + " was not generated");

  const server = await startServer();
  const pagePort = server.address().port;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "reopen-chrome-"));
  const portFile = path.join(profile, "DevToolsActivePort");
  let chromeLog = "";
  const browser = spawn(chrome, [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--remote-debugging-port=0",
    "--user-data-dir=" + profile,
    "about:blank",
  ], {stdio: ["ignore", "ignore", "pipe"]});
  browser.stderr.on("data", (chunk) => {
    chromeLog += chunk.toString();
    if (chromeLog.length > 4000) chromeLog = chromeLog.slice(-4000);
  });

  let session;
  try {
    let debugPort = 0;
    for (let attempt = 0; attempt < 100; attempt++) {
      if (fs.existsSync(portFile)) {
        const portText = fs.readFileSync(portFile, "utf8").split(/\r?\n/)[0];
        debugPort = Number(portText);
        if (debugPort > 0) {
          try {
            session = await connect(debugPort);
            break;
          } catch (error) {
            session = null;
          }
        }
      }
      await sleep(200);
    }
    if (!session) {
      fail("chrome did not open a debugging port" + (chromeLog ? "\n" + chromeLog.trim() : ""));
    }

    const created = await session.send("Target.createTarget", {url: "about:blank"});
    const attached = await session.send("Target.attachToTarget", {targetId: created.targetId, flatten: true});
    const sessionId = attached.sessionId;
    await session.send("Page.enable", {}, sessionId);
    await session.send("Runtime.enable", {}, sessionId);
    await session.send("DOM.enable", {}, sessionId);
    await session.send("Page.navigate", {url: "http://127.0.0.1:" + pagePort + "/web/"}, sessionId);
    for (let attempt = 0; attempt < 50; attempt++) {
      const loaded = await session.send("Runtime.evaluate", {
        expression: "document.readyState",
        returnByValue: true,
      }, sessionId);
      if (loaded.result && loaded.result.value === "complete") break;
      await sleep(100);
    }

    async function evaluate(expression) {
      const result = await session.send("Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise: true,
      }, sessionId);
      if (result.exceptionDetails) {
        const detail = result.exceptionDetails.exception && result.exceptionDetails.exception.description;
        fail(detail || result.exceptionDetails.text || "page evaluation failed");
      }
      return result.result.value;
    }

    let ready = false;
    for (let attempt = 0; attempt < 50; attempt++) {
      const status = await evaluate("document.querySelector('#status').textContent");
      if (status && status.indexOf("Loading") !== 0) {
        ready = true;
        break;
      }
      await sleep(200);
    }
    if (!ready) fail("the detect engine did not become ready");

    async function snapshot() {
      return evaluate(`({
        status: document.querySelector('#status').textContent,
        summary: document.querySelector('#summary').textContent,
        rows: document.querySelectorAll('#rows tr').length,
        results: document.querySelector('#results').textContent
      })`);
    }

    async function choose(filePath) {
      const documentNode = await session.send("DOM.getDocument", {}, sessionId);
      const input = await session.send("DOM.querySelector", {
        nodeId: documentNode.root.nodeId,
        selector: "#file",
      }, sessionId);
      await session.send("DOM.setFileInputFiles", {nodeId: input.nodeId, files: [filePath]}, sessionId);
    }

    async function waitFor(predicate, label) {
      for (let attempt = 0; attempt < 40; attempt++) {
        const state = await snapshot();
        if (predicate(state)) return state;
        await sleep(150);
      }
      fail(label + ": " + JSON.stringify(await snapshot()));
    }

    await choose(capture);
    const opened = await waitFor((state) => state.summary.indexOf("10 packets") === 0 && state.rows === 1, "first open");
    await evaluate("document.querySelector('#process').click()");
    await waitFor((state) => state.results.indexOf("Each stream has charts") === 0, "first process");

    await evaluate("document.querySelector('#sample').click()");
    const sample = await waitFor((state) => state.rows === 4 && state.summary !== opened.summary, "sample load");
    await evaluate("document.querySelector('#process').click()");
    const sampleProcessed = await waitFor(
      (state) => state.results.indexOf("Each stream has charts") === 0 && state.summary === sample.summary,
      "sample process",
    );

    await choose(capture);
    const reopened = await waitFor(
      (state) => state.summary === opened.summary && state.rows === 1 && state.results === "",
      "same file after the sample",
    );
    if (reopened.summary === sampleProcessed.summary) {
      fail("reopening the same capture left the synthetic sample on screen");
    }
    console.log("reopen capture ok");
  } finally {
    browser.kill("SIGTERM");
    server.close();
    if (session) session.ws.close();
  }
}

main().catch((error) => fail(error && error.stack ? error.stack : String(error)));
