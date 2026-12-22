import { createHash } from "node:crypto";
import proofDelta from "./proof-delta.cjs";
export const comparisonCoverage = proofDelta.comparisonCoverage;
export const DEFAULT_API_URL = "http://127.0.0.1:8787";
export const HOSTED_API_URL = "https://scopereveal.io";
export const PACKAGE_VERSION = "0.2.1";

const BLOCKING_SEVERITIES = new Set(["CRITICAL", "HIGH"]);

export function hasBlockingFindings(findings) {
  if (!Array.isArray(findings)) return false;
  return findings.some((f) =>
    BLOCKING_SEVERITIES.has(String(f?.severity ?? "").toUpperCase()),
  );
}

function hasParseErrors(val) {
  if (Array.isArray(val)) return val.length > 0;
  if (typeof val === "number") return val > 0;
  return false;
}

export function extractDiffRegressions(result) {
  if (!result || typeof result !== "object") return [];
  for (const key of ["new_findings", "regressions", "added_findings"]) {
    if (Array.isArray(result[key]) && result[key].length > 0) {
      return result[key];
    }
  }
  return [];
}

export function computeVerifyExitCode(
  result,
  proveRequested = false,
  expectedConfigSha256 = null,
) {
  if (!result || typeof result !== "object") {
    return 2;
  }
  if (hasParseErrors(result.parse_errors)) {
    return 2;
  }
  if (expectedConfigSha256 && result.applied_config_sha256 !== expectedConfigSha256) {
    return 2;
  }
  const tablesChecked = Number(result.tables_checked ?? 0);
  const viewsChecked = Number(result.views_checked ?? 0);
  if (
    !Number.isFinite(tablesChecked) ||
    !Number.isFinite(viewsChecked) ||
    (tablesChecked === 0 && viewsChecked === 0)
  ) {
    return 2;
  }
  if (result.passed === false || hasBlockingFindings(result.findings)) {
    return 1;
  }
  if (proveRequested) {
    if (!result.lean_proofs || typeof result.lean_proofs !== "object") {
      return 1;
    }
    const lp = result.lean_proofs;
    const failed = Number(lp.failed ?? lp.failed_count ?? 0);
    if (
      lp.lean_available !== true ||
      Boolean(lp.error) ||
      (Number.isFinite(failed) && failed > 0)
    ) {
      return 1;
    }
  }
  return 0;
}

export function computeDiffExitCode(
  result,
  proveRequested = false,
  expectedConfigSha256 = null,
  failOnIncomplete = false,
) {
  if (!result || typeof result !== "object") {
    return 2;
  }
  const hasContractFields =
    typeof result.passed === "boolean" ||
    Array.isArray(result.new_findings) ||
    Array.isArray(result.regressions) ||
    Array.isArray(result.added_findings) ||
    typeof result.has_blocking_regressions === "boolean" ||
    typeof result.has_regressions === "boolean" ||
    (result.semantic_diff && typeof result.semantic_diff === "object");
  if (!hasContractFields) {
    return 2;
  }
  const coverage = comparisonCoverage(result.semantic_diff);
  if (coverage === "invalid") return 2;
  if (expectedConfigSha256 && result.applied_config_sha256 !== expectedConfigSha256) {
    return 2;
  }
  if (
    hasParseErrors(result.parse_errors) ||
    hasParseErrors(result.base_parse_errors) ||
    hasParseErrors(result.head_parse_errors) ||
    hasParseErrors(result.base?.parse_errors) ||
    hasParseErrors(result.head?.parse_errors)
  ) {
    return 2;
  }
  if (
    result.base &&
    typeof result.base === "object" &&
    result.head &&
    typeof result.head === "object" &&
    ("tables_checked" in result.base || "views_checked" in result.base) &&
    ("tables_checked" in result.head || "views_checked" in result.head)
  ) {
    const baseTables = Number(result.base.tables_checked ?? 0);
    const baseViews = Number(result.base.views_checked ?? 0);
    const headTables = Number(result.head.tables_checked ?? 0);
    const headViews = Number(result.head.views_checked ?? 0);
    if (
      !Number.isFinite(baseTables) ||
      !Number.isFinite(baseViews) ||
      !Number.isFinite(headTables) ||
      !Number.isFinite(headViews) ||
      headTables + headViews === 0
    ) {
      return 2;
    }
  }
  if (proveRequested) {
    const sem = result.semantic_diff && typeof result.semantic_diff === "object"
      ? result.semantic_diff
      : null;
    if (!proofDelta.validProofDelta(sem)) return 2;
    if (
      !sem ||
      sem.lean_available !== true ||
      Boolean(sem.lean_error) ||
      sem.head_lean_failed > 0 ||
      (Array.isArray(sem.proof_changes) && sem.proof_changes.some((c) => c.review_required)) ||
      (Array.isArray(sem.lost_proofs) && sem.lost_proofs.length > 0)
    ) {
      return 1;
    }
  }
  if (
    result.has_blocking_regressions === true ||
    result.has_regressions === true ||
    result.semantic_diff?.has_blocking_regressions === true ||
    result.semantic_diff?.has_regressions === true ||
    result.invariants?.all_passed === false
  ) {
    return 1;
  }
  for (const key of ["new_findings", "regressions", "added_findings"]) {
    if (hasBlockingFindings(result[key])) {
      return 1;
    }
  }
  if (result.passed === false) {
    return failOnIncomplete && result.exit_code === 3 && coverage === "incomplete" ? 3 : 1;
  }
  if (failOnIncomplete) {
    if (coverage === "incomplete") return 3;
    if (coverage !== "complete") return 2;
  }
  return 0;
}

export class ApiError extends Error {
  constructor(message, { status = null, cause = null } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = "ApiError";
    this.status = status;
  }
}

export function resolveApiUrl(overrideUrl, env = process.env) {
  const raw =
    overrideUrl !== undefined && overrideUrl !== null && String(overrideUrl).trim() !== ""
      ? String(overrideUrl).trim()
      : env?.RLS_VERIFY_API_URL && String(env.RLS_VERIFY_API_URL).trim() !== ""
        ? String(env.RLS_VERIFY_API_URL).trim()
        : DEFAULT_API_URL;

  let parsed;
  try {
    parsed = new URL(raw);
  } catch (err) {
    throw new ApiError(`Invalid API URL: ${raw}`, { cause: err });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ApiError(`API URL must use http:// or https:// (got ${parsed.protocol})`);
  }
  return raw.replace(/\/+$/, "");
}

export function resolveApiKey(overrideKey, env = process.env) {
  const candidate =
    overrideKey !== undefined && overrideKey !== null && String(overrideKey).trim() !== ""
      ? String(overrideKey).trim()
      : overrideKey === undefined &&
          env?.RLS_VERIFY_API_KEY &&
          String(env.RLS_VERIFY_API_KEY).trim() !== ""
        ? String(env.RLS_VERIFY_API_KEY).trim()
        : null;

  if (candidate !== null && /[\r\n]/.test(candidate)) {
    throw new ApiError("Invalid API key: must not contain newline characters");
  }
  return candidate;
}

async function postJson(
  apiUrl,
  endpoint,
  payload,
  { apiKey, env = process.env, fetchImpl = globalThis.fetch, channel = "cli", timeoutMs = 60_000 } = {},
) {
  const baseUrl = resolveApiUrl(apiUrl);
  const resolvedApiKey = resolveApiKey(apiKey, env);
  let route = endpoint;
  if (baseUrl === HOSTED_API_URL && endpoint === "/api/diff") {
    if (!["cli","demo","mcp","action"].includes(channel)) throw new ApiError("Invalid hosted channel");
    route += "-" + (env?.SCOPEREVEAL_INTERNAL_TEST === "1" ? "internal" : channel);
  }
  const url = `${baseUrl}${route}`;
  const headers = {
    "content-type": "application/json",
    accept: "application/json",
    "user-agent": `rls-verify/${PACKAGE_VERSION}`,
  };
  if (baseUrl === HOSTED_API_URL && (endpoint !== "/api/diff" || payload.prove)) {
    throw new ApiError("ScopeReveal hosted mode supports static diff only. Use a configured verifier for this command.");
  }
  if (resolvedApiKey && baseUrl !== HOSTED_API_URL) {
    headers.authorization = `Bearer ${resolvedApiKey}`;
  }
  let response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      redirect: "error",
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ApiError(`Failed to reach rls-verify API at ${url}: ${msg}`, { cause: err });
  }

  const rawText = await response.text();
  if (!response.ok) {
    const snippet = rawText.trim().slice(0, 500);
    throw new ApiError(
      `API request to ${endpoint} failed with HTTP ${response.status}${snippet ? `: ${snippet}` : ""}`,
      { status: response.status },
    );
  }

  let data;
  try {
    data = JSON.parse(rawText);
  } catch (err) {
    throw new ApiError(`API returned invalid JSON from ${endpoint}`, { status: response.status, cause: err });
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new ApiError(`API returned unexpected non-object response from ${endpoint}`, { status: response.status });
  }

  return data;
}

async function postAnalysis(apiUrl, endpoint, payload, options, configs) {
  const keys = Object.keys(configs).filter(key => configs[key] != null);
  for (const key of keys) payload[key] = configs[key];
  if (options.dryRun) return payload;
  const result = await postJson(apiUrl, endpoint, payload, options);
  if (payload.config_toml && createHash("sha256").update(payload.config_toml).digest("hex") !== result.applied_config_sha256) {
    throw new Error("Verification server did not acknowledge the supplied project configuration");
  }
  if (keys.some(key => !Array.isArray(result.applied_platform_configs) || !result.applied_platform_configs.includes(key))) {
    throw new Error("Verification server did not acknowledge the supplied Supabase configuration");
  }
  return result;
}

export async function verifyFiles({
  apiUrl,
  apiKey,
  env,
  files,
  sql,
  prove = false,
  configToml = null,
  supabaseConfig = null,
  fetchImpl,
  timeoutMs,
}) {
  const payload = { prove: Boolean(prove) };
  if (Array.isArray(files) && files.length > 0) {
    payload.files = files;
  } else if (typeof sql === "string") {
    payload.sql = sql;
  }
  if (typeof configToml === "string" && configToml.trim() !== "") {
    payload.config_toml = configToml;
  }
  return postAnalysis(apiUrl, "/api/verify", payload, { apiKey, env, fetchImpl, timeoutMs }, { supabase_config: supabaseConfig });
}

export async function diffFiles({
  channel = "cli",
  apiUrl,
  apiKey,
  env,
  baseFiles,
  headFiles,
  prove = false,
  configToml = null,
  failOnIncomplete = false,
  dryRun = false,
  baseSupabaseConfig = null,
  headSupabaseConfig = null,
  fetchImpl,
  timeoutMs,
}) {
  const payload = {
    base_files: baseFiles,
    head_files: headFiles,
  };
  if (failOnIncomplete) payload.fail_on_incomplete = true;
  if (prove) {
    payload.prove = true;
  }
  if (typeof configToml === "string" && configToml.trim() !== "") {
    payload.config_toml = configToml;
  }
  return postAnalysis(apiUrl, "/api/diff", payload, { apiKey, env, fetchImpl, timeoutMs, dryRun, channel }, {
    base_supabase_config: baseSupabaseConfig, head_supabase_config: headSupabaseConfig,
  });
}

export async function fixFiles({ apiUrl, apiKey, env, files, sql, prove = false, fetchImpl, timeoutMs }) {
  const payload = { prove: Boolean(prove) };
  if (Array.isArray(files) && files.length > 0) {
    payload.files = files;
  } else if (typeof sql === "string") {
    payload.sql = sql;
  }
  return postJson(apiUrl, "/api/fix", payload, { apiKey, env, fetchImpl, timeoutMs });
}
