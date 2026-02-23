import YAML from "yaml";
import type { PlanRequest, PlanStep } from "@clawmesh/sdk";

type RawStep = Record<string, unknown>;

function parseOnError(raw: unknown): unknown | null {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim();
  if (!s) return null;
  if (s === "skip") return "skip";
  if (s === "abort") return "abort";
  const m = /^retry\\((\\d+)\\)$/.exec(s);
  if (m) return { retry: Number(m[1]) };
  throw new Error(`invalid on_error: ${s}`);
}

function toTimeoutMs(raw: unknown): number | undefined {
  if (raw === undefined || raw === null) return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) throw new Error(`invalid timeout: ${raw}`);
  return Math.floor(n);
}

function applyVars(s: string, vars: Record<string, string>): string {
  // {{ VAR }} substitution
  const out = s.replace(/\\{\\{\\s*([a-zA-Z_][a-zA-Z0-9_]*)\\s*\\}\\}/g, (_m, k) => {
    if (!(k in vars)) throw new Error(`undefined variable: ${k}`);
    return vars[k];
  });

  // ${ENV_VAR} placeholders are supported by the Python CLI; in the browser we treat
  // them as required and ask the user to provide overrides.
  const env = out.match(/\\$\\{[A-Z0-9_]+\\}/g);
  if (env && env.length) {
    throw new Error(`job uses env placeholders (${env.join(", ")}); provide explicit variables in UI`);
  }
  return out;
}

export function parseJobYaml(
  yamlText: string,
  varsOverride?: Record<string, string>,
): { name: string; request: PlanRequest } {
  const doc = YAML.parse(yamlText) as Record<string, unknown>;
  if (!doc || typeof doc !== "object") throw new Error("invalid YAML: expected object");

  const name = String(doc["name"] ?? "job").trim() || "job";
  const target = doc["target"];
  if (!target || typeof target !== "object") throw new Error("missing target.url");
  const targetUrl = String((target as any)["url"] ?? "").trim();
  if (!targetUrl) throw new Error("missing target.url");

  const vars: Record<string, string> = {};
  const rawVars = doc["variables"];
  if (rawVars && typeof rawVars === "object") {
    for (const [k, v] of Object.entries(rawVars as Record<string, unknown>)) {
      vars[k] = String(v ?? "");
    }
  }
  if (varsOverride) {
    for (const [k, v] of Object.entries(varsOverride)) vars[k] = String(v);
  }

  const whitelist = doc["whitelist"];
  const whitelistDomains =
    whitelist && typeof whitelist === "object" ? (whitelist as any)["domains"] : undefined;

  const continueOnErrorRaw = doc["continue_on_error"];
  const continueOnError =
    continueOnErrorRaw === undefined ? undefined : Boolean(continueOnErrorRaw);

  const stepsRaw = doc["steps"];
  if (!Array.isArray(stepsRaw) || stepsRaw.length === 0) {
    throw new Error("missing steps[]");
  }

  const actions: PlanStep[] = [];

  for (const raw of stepsRaw as RawStep[]) {
    if (!raw || typeof raw !== "object") throw new Error("invalid step (expected object)");
    const action = String(raw["action"] ?? "").trim();
    if (!action) throw new Error("step.action is required");
    const onError = parseOnError(raw["on_error"]);
    const timeoutMs = toTimeoutMs(raw["timeout"]);

    const withOnError = (a: any) =>
      onError ? ({ action: a, on_error: onError } as any) : (a as any);

    if (action === "navigate") {
      const url = applyVars(String(raw["url"] ?? ""), vars);
      actions.push(withOnError({ Open: { url, timeout_ms: timeoutMs } }));
      continue;
    }
    if (action === "snapshot") {
      actions.push(withOnError("Snapshot"));
      continue;
    }
    if (action === "screenshot") {
      const fullPageRaw = raw["full_page"];
      const fullPage = fullPageRaw === undefined ? undefined : Boolean(fullPageRaw);
      actions.push(withOnError({ Screenshot: { full_page: fullPage } }));
      continue;
    }
    if (action === "click") {
      const selector = applyVars(String(raw["selector"] ?? ""), vars);
      actions.push(withOnError({ Click: { selector, timeout_ms: timeoutMs } }));
      continue;
    }
    if (action === "type" || action === "fill") {
      const selector = applyVars(String(raw["selector"] ?? ""), vars);
      const value = applyVars(String(raw["value"] ?? ""), vars);
      actions.push(withOnError({ Type: { selector, text: value, timeout_ms: timeoutMs } }));
      continue;
    }
    if (action === "wait") {
      const selector = applyVars(String(raw["selector"] ?? ""), vars);
      actions.push(withOnError({ WaitForSelector: { selector, timeout_ms: timeoutMs } }));
      continue;
    }
    if (action === "hover") {
      const selector = applyVars(String(raw["selector"] ?? ""), vars);
      actions.push(withOnError({ Hover: { selector, timeout_ms: timeoutMs } }));
      continue;
    }
    if (action === "select") {
      const selector = applyVars(String(raw["selector"] ?? ""), vars);
      const value = applyVars(String(raw["value"] ?? ""), vars);
      actions.push(withOnError({ Select: { selector, value, timeout_ms: timeoutMs } }));
      continue;
    }
    if (action === "go_back") {
      actions.push(withOnError("GoBack"));
      continue;
    }
    if (action === "go_forward") {
      actions.push(withOnError("GoForward"));
      continue;
    }

    throw new Error(`unsupported action: ${action}`);
  }

  const req: PlanRequest = {
    schema_version: 1,
    target_url: applyVars(targetUrl, vars),
    actions,
    whitelist: whitelistDomains ? { domains: whitelistDomains as string[] } : undefined,
    continue_on_error: continueOnError,
  };

  return { name, request: req };
}

