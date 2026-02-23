import { chromium } from "playwright-core";
import { writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

function truncate(s, maxLen = 200) {
  const str = String(s ?? "");
  if (str.length <= maxLen) return str;
  return `${str.slice(0, maxLen)}…`;
}

function normalizeDomain(s) {
  return String(s ?? "")
    .trim()
    .replace(/\.+$/, "")
    .toLowerCase();
}

function domainMatchesPattern(domain, pattern) {
  const d = normalizeDomain(domain);
  const p = normalizeDomain(pattern);
  if (p.startsWith("*.")) {
    const suffix = p.slice(2);
    if (!suffix || !suffix.includes(".")) return false; // avoid patterns like `*.com`
    if (!d.endsWith(`.${suffix}`)) return false;
    const prefix = d.slice(0, d.length - suffix.length - 1);
    if (!prefix) return false;
    // Single-label wildcard semantics: `*.example.com` matches `a.example.com` but not
    // `a.b.example.com`.
    return !prefix.includes(".");
  }
  return d === p;
}

function isDomainAllowed(domain, patterns) {
  const d = normalizeDomain(domain);
  return patterns.some((p) => domainMatchesPattern(d, p));
}

function hostnameFromUrl(url) {
  try {
    const u = new URL(String(url));
    return u.hostname || null;
  } catch {
    return null;
  }
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf-8");
}

function rpcOk(id, result) {
  process.stdout.write(`${JSON.stringify({ id, result })}\n`);
}

function rpcErr(id, err) {
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  process.stdout.write(`${JSON.stringify({ id, error: { message: truncate(msg, 800) } })}\n`);
}

function parseAction(raw) {
  if (typeof raw === "string") return { kind: raw, params: {} };
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const keys = Object.keys(raw);
    if (keys.length !== 1) throw new Error("action object must have exactly one key");
    const kind = keys[0];
    const params = raw[kind] ?? {};
    if (params && typeof params !== "object") throw new Error("action params must be an object");
    return { kind, params };
  }
  throw new Error("invalid action encoding");
}

function parseOnErrorPolicy(raw) {
  if (!raw) return null;
  if (typeof raw === "string") {
    const v = raw.trim().toLowerCase();
    if (v === "skip" || v === "abort") return { kind: v };
    return null;
  }
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    if (Object.prototype.hasOwnProperty.call(raw, "retry")) {
      const n = Number(raw.retry);
      if (Number.isFinite(n) && n >= 0) return { kind: "retry", retry: Math.floor(n) };
    }
  }
  return null;
}

function parsePlanStep(raw) {
  if (
    raw &&
    typeof raw === "object" &&
    !Array.isArray(raw) &&
    Object.prototype.hasOwnProperty.call(raw, "action")
  ) {
    const action = raw.action;
    const onError = parseOnErrorPolicy(raw.on_error);
    const parsed = parseAction(action);
    return { rawAction: action, onError, kind: parsed.kind, params: parsed.params };
  }
  const parsed = parseAction(raw);
  return { rawAction: raw, onError: null, kind: parsed.kind, params: parsed.params };
}

function okOutcome(action, summary, extra = {}) {
  return { action, ok: true, summary: String(summary), ...extra };
}

function errOutcome(action, err) {
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  return { action, ok: false, summary: truncate(msg, 500) };
}

function actionTimeoutMs(params, fallback) {
  const t = Number.isFinite(params?.timeout_ms) ? Number(params.timeout_ms) : fallback;
  if (!Number.isFinite(t) || t <= 0) return fallback;
  return t;
}

function withAttempt(summary, attempt, total) {
  if (!total || total <= 1) return String(summary);
  return `${String(summary)} (attempt ${attempt}/${total})`;
}

function isDomainBlockError(err) {
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  return msg.includes("not allowlisted");
}

function shouldAbortAfterFailure(onError, defaultAbort) {
  if (!onError) return defaultAbort;
  if (onError.kind === "abort") return true;
  if (onError.kind === "skip") return false;
  return defaultAbort; // retry uses the default
}

function enforceDomain(page, allowedDomains) {
  if (!allowedDomains) return;
  const host = hostnameFromUrl(page.url());
  if (!host) return;
  if (!isDomainAllowed(host, allowedDomains)) {
    throw new Error(`blocked: current domain not allowlisted: ${host}`);
  }
}

async function executeAction({ kind, params, timeoutMs, tmpDir, allowedDomains, context, page }) {
  if (kind === "Open") {
    const url = String(params.url || "");
    const t = actionTimeoutMs(params, timeoutMs);
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: t });
    enforceDomain(page, allowedDomains);
    return { summary: `navigated to ${url}` };
  }
  if (kind === "Snapshot") {
    const title = await page.title();
    const url = page.url();
    // NOTE: This uses Playwright's locator APIs (no user-supplied JS), so it stays within
    // Layer A "read-only" semantics unlike `page.evaluate(...)`.
    const interactive = await page.locator("a,button,input,select,textarea").count();
    enforceDomain(page, allowedDomains);
    return {
      summary: `snapshot captured (title="${truncate(title)}" url=${url} interactive=${interactive})`,
    };
  }
  if (kind === "ListElements") {
    // NOTE: Locator APIs avoid executing user-controlled JS. Keep this read-only.
    const count = await page.locator("a,button,input,select,textarea").count();
    enforceDomain(page, allowedDomains);
    return { summary: `list elements: ${count} interactive nodes` };
  }
  if (kind === "GetTitle") {
    const title = await page.title();
    enforceDomain(page, allowedDomains);
    return { summary: `title="${truncate(title)}"` };
  }
  if (kind === "GetUrl") {
    enforceDomain(page, allowedDomains);
    return { summary: `url=${page.url()}` };
  }
  if (kind === "GetCookies") {
    const url = page.url();
    const cookies =
      url && url !== "about:blank"
        ? await context.cookies([url]).catch(async () => await context.cookies())
        : await context.cookies();
    const names = Array.from(new Set(cookies.map((c) => c.name))).slice(0, 8);
    const namesText = names.length
      ? ` names=${names.join(",")}${cookies.length > names.length ? ",…" : ""}`
      : "";
    enforceDomain(page, allowedDomains);
    return { summary: `cookies captured (${cookies.length} cookies${namesText})` };
  }
  if (kind === "GetText") {
    const selector = String(params.selector || "");
    const t = actionTimeoutMs(params, timeoutMs);
    const loc = page.locator(selector).first();
    await loc.waitFor({ timeout: t });
    const text = await loc.innerText().catch(async () => await loc.textContent());
    enforceDomain(page, allowedDomains);
    return { summary: `text(${selector})="${truncate(text)}"` };
  }
  if (kind === "GetAttribute") {
    const selector = String(params.selector || "");
    const name = String(params.name || "");
    const t = actionTimeoutMs(params, timeoutMs);
    const loc = page.locator(selector).first();
    await loc.waitFor({ timeout: t });
    const val = await loc.getAttribute(name);
    enforceDomain(page, allowedDomains);
    return { summary: `attr(${selector},${name})="${truncate(val)}"` };
  }
  if (kind === "Screenshot") {
    const fullPage = params.full_page === true;
    let clip = undefined;
    if (params.clip !== undefined && params.clip !== null) {
      if (!params.clip || typeof params.clip !== "object" || Array.isArray(params.clip)) {
        throw new Error("Screenshot.clip must be an object");
      }
      const x = Number(params.clip.x);
      const y = Number(params.clip.y);
      const width = Number(params.clip.width);
      const height = Number(params.clip.height);
      if (![x, y, width, height].every((n) => Number.isFinite(n))) {
        throw new Error("Screenshot.clip must contain finite x/y/width/height numbers");
      }
      if (x < 0 || y < 0 || width <= 0 || height <= 0) {
        throw new Error("Screenshot.clip must have x/y >= 0 and width/height > 0");
      }
      if (fullPage) {
        throw new Error("Screenshot.clip and full_page are mutually exclusive");
      }
      clip = { x, y, width, height };
    }

    const bytes = await page.screenshot({ fullPage, clip, type: "png" });
    const file = path.join(tmpDir, `clawmesh-shot-${randomUUID()}.png`);
    await writeFile(file, bytes);
    enforceDomain(page, allowedDomains);
    const clipText = clip ? ` clip=(${clip.x},${clip.y},${clip.width},${clip.height})` : "";
    return {
      summary: `screenshot captured full_page=${fullPage}${clipText}`,
      extra: { screenshot_png_path: file },
    };
  }
  if (kind === "Click") {
    const selector = String(params.selector || "");
    const t = actionTimeoutMs(params, timeoutMs);
    await page.click(selector, { timeout: t });
    await page.waitForLoadState("domcontentloaded", { timeout: 5_000 }).catch(() => undefined);
    enforceDomain(page, allowedDomains);
    return { summary: `clicked ${selector}` };
  }
  if (kind === "Type") {
    const selector = String(params.selector || "");
    const text = String(params.text || "");
    const t = actionTimeoutMs(params, timeoutMs);
    await page.fill(selector, text, { timeout: t });
    enforceDomain(page, allowedDomains);
    return { summary: `filled ${selector} (${text.length} chars)` };
  }
  if (kind === "WaitForSelector") {
    const selector = String(params.selector || "");
    const t = actionTimeoutMs(params, timeoutMs);
    await page.waitForSelector(selector, { timeout: t });
    enforceDomain(page, allowedDomains);
    return { summary: `waited for ${selector}` };
  }
  if (kind === "Scroll") {
    const x = Number(params.x || 0);
    const y = Number(params.y || 0);
    await page.mouse.wheel(x, y);
    enforceDomain(page, allowedDomains);
    return { summary: `scrolled by (${x},${y})` };
  }
  if (kind === "Select") {
    const selector = String(params.selector || "");
    const value = String(params.value || "");
    const t = actionTimeoutMs(params, timeoutMs);
    await page.selectOption(selector, value, { timeout: t });
    enforceDomain(page, allowedDomains);
    return { summary: `selected ${value} on ${selector}` };
  }
  if (kind === "Hover") {
    const selector = String(params.selector || "");
    const t = actionTimeoutMs(params, timeoutMs);
    await page.hover(selector, { timeout: t });
    enforceDomain(page, allowedDomains);
    return { summary: `hovered ${selector}` };
  }
  if (kind === "GoBack") {
    const t = actionTimeoutMs(params, timeoutMs);
    await page.goBack({ timeout: t });
    enforceDomain(page, allowedDomains);
    return { summary: "history back" };
  }
  if (kind === "GoForward") {
    const t = actionTimeoutMs(params, timeoutMs);
    await page.goForward({ timeout: t });
    enforceDomain(page, allowedDomains);
    return { summary: "history forward" };
  }
  if (kind === "WaitForNavigation") {
    const t = actionTimeoutMs(params, timeoutMs);
    const raw = String(params.wait_until || "").trim().toLowerCase();
    const waitUntil = raw || "load";
    if (!["load", "domcontentloaded", "networkidle"].includes(waitUntil)) {
      throw new Error(`invalid wait_until (expected load/domcontentloaded/networkidle): ${raw}`);
    }
    await page.waitForNavigation({ timeout: t, waitUntil });
    enforceDomain(page, allowedDomains);
    return { summary: `waited for navigation wait_until=${waitUntil}` };
  }
  if (kind === "EvaluateScript" || kind === "CustomPlaywright") {
    throw new Error("blocked: Layer C must be rejected before execution");
  }
  if (kind === "GetLocalStorage") {
    const key = params.key === undefined || params.key === null ? null : String(params.key);
    if (key !== null && key.length > 512) throw new Error("GetLocalStorage.key is too large");

    if (key !== null) {
      const value = await page.evaluate((k) => localStorage.getItem(k), key);
      enforceDomain(page, allowedDomains);
      return { summary: `localStorage[${key}]=${truncate(value, 200)}` };
    }

    const info = await page.evaluate(() => {
      const keys = [];
      for (let i = 0; i < localStorage.length; i += 1) {
        const k = localStorage.key(i);
        if (k) keys.push(k);
      }
      return { count: localStorage.length, keys: keys.slice(0, 8) };
    });
    enforceDomain(page, allowedDomains);
    const keysText = Array.isArray(info?.keys) && info.keys.length ? ` keys=${info.keys.join(",")}` : "";
    return { summary: `localStorage captured (${Number(info?.count || 0)} items${keysText})` };
  }

  throw new Error(`unsupported action: ${kind}`);
}

async function executeSteps({ browser, timeoutMs, tmpDir, actions, allowedDomains, continueOnError }) {
  const defaultAbort = !continueOnError;
  const context = await browser.newContext();
  const page = await context.newPage();
  const outcomes = [];

  try {
    for (const rawStep of actions) {
      const { rawAction, onError, kind, params } = parsePlanStep(rawStep);
      const retries = onError?.kind === "retry" ? Number(onError.retry || 0) : 0;
      const total = Math.max(1, retries + 1);

      let attempt = 0;
      let outcome;
      for (;;) {
        attempt += 1;
        try {
          const res = await executeAction({
            kind,
            params,
            timeoutMs,
            tmpDir,
            allowedDomains,
            context,
            page,
          });
          outcome = okOutcome(rawAction, withAttempt(res.summary, attempt, total), res.extra || {});
          break;
        } catch (e) {
          if (!isDomainBlockError(e) && attempt <= retries) continue;
          outcome = errOutcome(rawAction, withAttempt(e, attempt, total));
          break;
        }
      }

      outcomes.push(outcome);
      if (!outcome.ok) {
        if (isDomainBlockError(outcome.summary)) break;
        if (shouldAbortAfterFailure(onError, defaultAbort)) break;
      }
    }
  } finally {
    await context.close().catch(() => undefined);
  }

  return outcomes;
}

async function oneshotMain() {
  const raw = await readStdin();
  const input = raw.trim() ? JSON.parse(raw) : {};

  const browserPath = String(input.browser_path || "").trim();
  if (!browserPath) throw new Error("missing browser_path");

  const headless = input.headless !== false;
  const timeoutMs = Number.isFinite(input.timeout_ms) ? Number(input.timeout_ms) : 30_000;
  const tmpDir = String(input.tmp_dir || os.tmpdir());
  const actions = Array.isArray(input.actions) ? input.actions : [];
  const continueOnError = input.continue_on_error !== false;
  const allowedDomains = Array.isArray(input.allowed_domains)
    ? input.allowed_domains.map((d) => String(d))
    : null;

  const browser = await chromium.launch({
    executablePath: browserPath,
    headless,
  });

  try {
    const outcomes = await executeSteps({
      browser,
      timeoutMs,
      tmpDir,
      actions,
      allowedDomains,
      continueOnError,
    });
    process.stdout.write(JSON.stringify({ outcomes }));
  } finally {
    await browser.close().catch(() => undefined);
  }
}

async function rpcMain() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  let browser = null;
  let browserPath = null;
  let headless = true;

  try {
    for await (const line of rl) {
      const trimmed = String(line ?? "").trim();
      if (!trimmed) continue;

      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch (e) {
        // Can't correlate without an id. Log and ignore.
        console.error("rpc parse error:", e);
        continue;
      }

      const id = msg?.id ?? null;
      const method = String(msg?.method ?? "");
      const params = msg?.params ?? {};

      if (!id) {
        console.error("rpc message missing id");
        continue;
      }

      try {
        if (method === "init") {
          const bp = String(params?.browser_path || "").trim();
          if (!bp) throw new Error("missing browser_path");
          const hl = params?.headless !== false;

          if (browser) {
            if (browserPath !== bp || headless !== hl) {
              throw new Error("runner already initialized with different settings");
            }
            rpcOk(id, { ok: true, reused: true });
            continue;
          }

          browserPath = bp;
          headless = hl;
          browser = await chromium.launch({ executablePath: browserPath, headless });
          rpcOk(id, { ok: true });
          continue;
        }

        if (method === "execute") {
          if (!browser) throw new Error("runner not initialized (call init first)");

          const timeoutMs = Number.isFinite(params?.timeout_ms) ? Number(params.timeout_ms) : 30_000;
          const tmpDir = String(params?.tmp_dir || os.tmpdir());
          const actions = Array.isArray(params?.actions) ? params.actions : [];
          const continueOnError = params?.continue_on_error !== false;
          const allowedDomains = Array.isArray(params?.allowed_domains)
            ? params.allowed_domains.map((d) => String(d))
            : null;

          const outcomes = await executeSteps({
            browser,
            timeoutMs,
            tmpDir,
            actions,
            allowedDomains,
            continueOnError,
          });

          rpcOk(id, { outcomes });
          continue;
        }

        if (method === "ping") {
          if (!browser) throw new Error("runner not initialized (call init first)");
          rpcOk(id, { ok: true });
          continue;
        }

        if (method === "shutdown") {
          if (browser) {
            await browser.close().catch(() => undefined);
            browser = null;
          }
          rpcOk(id, { ok: true });
          // Give stdout a chance to flush.
          await new Promise((r) => setTimeout(r, 10));
          process.exit(0);
        }

        throw new Error(`unknown rpc method: ${method}`);
      } catch (err) {
        rpcErr(id, err);
      }
    }
  } finally {
    if (browser) {
      await browser.close().catch(() => undefined);
    }
    rl.close();
  }
}

const rpcMode = process.argv.includes("--rpc");
(rpcMode ? rpcMain : oneshotMain)().catch((err) => {
  console.error(err);
  if (!rpcMode) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    process.stdout.write(JSON.stringify({ fatal_error: truncate(msg, 800), outcomes: [] }));
  }
  process.exit(1);
});
