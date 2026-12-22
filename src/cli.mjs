import { platformConfig, projectConfig } from "./platform_config.mjs";
import crypto from "node:crypto";
import fs from "node:fs";
import {
  DEFAULT_API_URL,
  HOSTED_API_URL,
  PACKAGE_VERSION,
  comparisonCoverage,
  computeDiffExitCode,
  computeVerifyExitCode,
  diffFiles,
  extractDiffRegressions,
  fixFiles,
  resolveApiKey,
  resolveApiUrl,
  verifyFiles,
} from "./client.mjs";
import { collectSqlFiles } from "./ddl_extract.mjs";
import { runMcpServer } from "./mcp_server.mjs";

export { computeDiffExitCode, computeVerifyExitCode };

export function formatVerifyReport(result, target) {
  const lines = [];
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const parseErrors = Array.isArray(result.parse_errors) ? result.parse_errors : [];
  const tables = result.tables_checked ?? 0;
  const views = result.views_checked ?? 0;
  const policies = result.policies_checked ?? 0;

  const opaquePolicies = result.opaque_policies ?? 0;
  const opaqueTables = Array.isArray(result.opaque_tables) ? result.opaque_tables : [];
  const incompleteAnalysis = Array.isArray(result.incomplete_analysis) ? result.incomplete_analysis : [];

  lines.push("rls-verify report");
  lines.push(`Target:   ${target}`);
  lines.push(
    `Checked:  ${tables} tables, ${views} views, ${policies} policies | Findings: ${findings.length}`,
  );
  if (opaquePolicies > 0) {
    const rels = opaqueTables.length > 0 ? ` (${opaqueTables.join(", ")})` : "";
    lines.push(
      `Not fully analysed: ${opaquePolicies} distinct policy/policies across ${opaqueTables.length} relation(s)${rels}.`,
    );
  }
  for (const item of incompleteAnalysis) {
    if (item && typeof item === "object" && item.reason) {
      lines.push(`  - ${item.reason}`);
    }
  }

  if (parseErrors.length > 0) {
    lines.push(`Parse errors (${parseErrors.length}):`);
    for (const err of parseErrors) {
      if (Array.isArray(err)) {
        lines.push(`  - ${err.join(": ")}`);
      } else if (err && typeof err === "object") {
        lines.push(`  - ${err.file ?? err.source_file ?? "<sql>"}: ${err.message ?? JSON.stringify(err)}`);
      } else {
        lines.push(`  - ${String(err)}`);
      }
    }
  }

  if (findings.length === 0) {
    if (!tables && !views) {
      lines.push("No tables or views were in scope for analysis.");
      if (result.skipped_relations?.length) {
        lines.push(`Outside configured API schemas: ${result.skipped_relations.join(", ")}`);
      }
    } else if (parseErrors.length || incompleteAnalysis.length) {
      lines.push("No findings in the analyzed portion. Coverage is incomplete.");
    } else {
      lines.push("No RLS counterexamples found.");
    }
  } else {
    lines.push("");
    for (const f of findings) {
      const sev = String(f.severity ?? "UNKNOWN").toUpperCase();
      const rule = f.rule_id ?? "UNKNOWN_RULE";
      const table = f.table ?? "<unknown>";
      const scopeParts = [f.command, f.role].filter(Boolean);
      const scope = scopeParts.length > 0 ? ` (${scopeParts.join(" / ")})` : "";
      lines.push(`[${sev}] ${rule} on ${table}${scope}`);
      if (f.title) lines.push(`  ${f.title}`);
      if (f.explanation) lines.push(`  ${f.explanation}`);
      if (f.reproducer_sql) {
        lines.push(`  Reproducer SQL: ${f.reproducer_sql}`);
      }
      if (f.suggested_fix_sql) {
        lines.push(`  Suggested fix: ${f.suggested_fix_sql}`);
      }
    }
  }

  if (result.lean_proofs && typeof result.lean_proofs === "object") {
    const lp = result.lean_proofs;
    lines.push("");
    if (lp.error) {
      lines.push(`Lean 4 Proof Error: ${lp.error}`);
    } else if (lp.lean_available === false) {
      lines.push("Lean 4: not available on verification server (skipped).");
    } else {
      const proved = lp.proved ?? lp.proved_count ?? 0;
      const failed = lp.failed ?? lp.failed_count ?? 0;
      const skipped = Array.isArray(lp.skipped_tables) ? lp.skipped_tables.length : 0;
      lines.push(
        `Lean 4 Proofs: ${proved} kernel-verified, ${failed} unproved, ${skipped} skipped tables`,
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatDiffReport(result, basePath, headPath, exitCode = computeDiffExitCode(result)) {
  const lines = [];
  const regressions = extractDiffRegressions(result);
  const fixed = Array.isArray(result?.fixed_findings)
    ? result.fixed_findings
    : Array.isArray(result?.resolved_findings)
      ? result.resolved_findings
      : [];
  if (exitCode === 2) return "rls-verify diff\nStatus: INCOMPLETE (invalid or unsupported diff response)\n";
  const incomplete = comparisonCoverage(result.semantic_diff) !== "complete";
  const losses = result.semantic_diff?.comparisons?.some(row => row.directions.includes("narrowed"));
  lines.push("rls-verify diff");
  lines.push(`Base: ${basePath}`);
  lines.push(`Head: ${headPath}`);
  lines.push(
    exitCode === 1
      ? `Status: BLOCKING REGRESSIONS DETECTED (${regressions.length} new, ${fixed.length} resolved)`
      : incomplete ? "Status: INCOMPLETE COVERAGE" : losses ? "Status: REVIEW LOST ACCESS" : `Status: OK (${regressions.length} new, ${fixed.length} resolved)`,
  );

  for (const limit of result?.semantic_diff?.scope_limits ?? []) lines.push("  " + limit);
  for (const row of result?.semantic_diff?.comparisons ?? []) {
    if (row.coverage === "complete" && !row.directions.length) continue;
    lines.push(`  ${row.table} · ${row.role} · ${row.command}: ${row.directions.join(", ") || "unresolved"}; coverage ${row.coverage}`);
    if (row.schema_coverage === "partial") lines.push("    Schema reconstruction is partial.");
    if (row.predicate_coverage === "single_membership_row") lines.push("    Modeled using a single membership row.");
    if (Array.isArray(row.reasons) && row.reasons.includes("unsupported_membership_helper")) {
      lines.push("    Membership predicate relies on an unsupported helper.");
    }
    if (Array.isArray(row.reasons) && row.reasons.includes("unmodeled_membership_correlation")) {
      lines.push("    Room/tenant membership correlation is unmodeled.");
    }
    if (row.changed_helpers.length) lines.push(`    Changed helpers: ${row.changed_helpers.join(", ")}`);
  }
  const semantic = result?.semantic_diff;
  if (semantic?.access_summary) {
    const { gained, lost, incomplete } = semantic.access_summary;
    lines.push(`Access changes · Gained ${gained} · Lost ${lost} · Incomplete comparisons ${incomplete}`);
  }
  if (semantic?.head_lean_failed > 0) lines.push(`  Failed head theorem candidates: ${semantic.head_lean_failed}`);
  if (semantic?.lean_error) lines.push(`  Lean: ${semantic.lean_error}`);
  if (Array.isArray(semantic?.lost_proofs)) {
    for (const proof of semantic.lost_proofs) lines.push(`  Lost proof: ${proof}`);
  }
  const changes = semantic?.proof_changes;
  if (Array.isArray(changes)) {
    for (const c of changes) {
      if (typeof c?.proof === "string") lines.push(`  ${c.proof} — ${c.field}: ${JSON.stringify(c.before)} → ${JSON.stringify(c.after)}`);
    }
  }

  if (regressions.length > 0) {
    lines.push("");
    lines.push("New findings / regressions:");
    for (const f of regressions) {
      const sev = String(f.severity ?? "UNKNOWN").toUpperCase();
      const rule = f.rule_id ?? "UNKNOWN_RULE";
      const table = f.table ?? "<unknown>";
      lines.push(`  [${sev}] ${rule} on ${table}${f.title ? ` — ${f.title}` : ""}`);
      if (f.explanation) lines.push(`    ${f.explanation}`);
      if (f.reproducer_sql) lines.push(`    Reproducer SQL: ${f.reproducer_sql}`);
      if (f.suggested_fix_sql) lines.push(`    Suggested fix: ${f.suggested_fix_sql}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

const USAGE_TEXT = `rls-verify v${PACKAGE_VERSION} — Zero-dependency DDL-only RLS verification CLI & MCP server

Usage:
  rls-verify demo     Send only a built-in catalog example to scopereveal.io
  rls-verify check <path> [--config <rls-verify.toml>] [--api-url <url>] [--api-key <token>] [--prove] [--json] [--dry-run-payload]
  rls-verify diff <basePath> <headPath> [--dry-run-payload] [--hosted] [--fail-on-incomplete] [--config <rls-verify.toml>] [--api-url <url>] [--api-key <token>] [--prove] [--json]
  rls-verify fix <path> [--api-url <url>] [--api-key <token>] [--prove] [--json]
  rls-verify mcp [--api-url <url>] [--api-key <token>]
  rls-verify --help | --version

Environment:
  RLS_VERIFY_API_URL   Base URL for the verification API (default: ${DEFAULT_API_URL})
  RLS_VERIFY_API_KEY   Optional Bearer API key for authenticated SaaS verification
`;

function parseArgs(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    return { command: "help" };
  }

  const first = argv[0];
  if (first === "-h" || first === "--help" || first === "help") {
    return { command: "help" };
  }
  if (first === "-v" || first === "--version") {
    return { command: "version" };
  }

  const command = first;
  if (command !== "check" && command !== "diff" && command !== "fix" && command !== "mcp") {
    return { error: `Unknown command: ${command}` };
  }

  const options = {
    apiUrl: undefined,
    apiKey: undefined,
    configPath: undefined,
    prove: false,
    json: false,
    dryRunPayload: false,
    help: false,
  };
  const positionals = [];

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      options.help = true;
      continue;
    }
    if (arg === "--hosted") {
      options.apiUrl = HOSTED_API_URL;
      continue;
    }
    if (arg === "--api-url") {
      const val = argv[i + 1];
      if (!val?.trim() || val.startsWith("--")) {
        return { error: "Missing value for --api-url" };
      }
      options.apiUrl = val;
      i += 1;
      continue;
    }
    if (arg.startsWith("--api-url=")) {
      const val = arg.slice("--api-url=".length);
      if (!val.trim()) {
        return { error: "Missing value for --api-url" };
      }
      options.apiUrl = val;
      continue;
    }
    if (arg === "--api-key") {
      const val = argv[i + 1];
      if (!val || val.startsWith("--")) {
        return { error: "Missing value for --api-key" };
      }
      options.apiKey = val;
      i += 1;
      continue;
    }
    if (arg.startsWith("--api-key=")) {
      const val = arg.slice("--api-key=".length);
      if (!val) {
        return { error: "Missing value for --api-key" };
      }
      options.apiKey = val;
      continue;
    }
    if (arg === "--config" && (command === "check" || command === "diff")) {
      const val = argv[i + 1];
      if (!val || val.startsWith("--")) {
        return { error: "Missing value for --config" };
      }
      options.configPath = val;
      i += 1;
      continue;
    }
    if (arg.startsWith("--config=") && (command === "check" || command === "diff")) {
      const val = arg.slice("--config=".length);
      if (!val) {
        return { error: "Missing value for --config" };
      }
      options.configPath = val;
      continue;
    }
    if (arg === "--fail-on-incomplete" && command === "diff") {
      options.failOnIncomplete = true;
      continue;
    }
    if (arg === "--prove" && (command === "check" || command === "diff" || command === "fix")) {
      options.prove = true;
      continue;
    }
    if (arg === "--json" && (command === "check" || command === "diff" || command === "fix")) {
      options.json = true;
      continue;
    }
    if (arg === "--dry-run-payload" && (command === "check" || command === "diff")) {
      options.dryRunPayload = true;
      continue;
    }
    if (arg.startsWith("-")) {
      return { error: `Unknown option for '${command}': ${arg}` };
    }
    positionals.push(arg);
  }

  if (options.help) {
    return { command: "help" };
  }

  if (command === "check" && positionals.length !== 1) {
    return {
      error:
        "Usage: rls-verify check <path> [--api-url <url>] [--api-key <token>] [--prove] [--json] [--dry-run-payload]",
    };
  }
  if (command === "diff" && positionals.length !== 2) {
    return {
      error: "Usage: rls-verify diff <basePath> <headPath> [--fail-on-incomplete] [--api-url <url>] [--api-key <token>] [--json]",
    };
  }
  if (command === "fix" && positionals.length !== 1) {
    return {
      error: "Usage: rls-verify fix <path> [--api-url <url>] [--api-key <token>] [--prove] [--json]",
    };
  }
  if (command === "mcp" && positionals.length !== 0) {
    return { error: "Usage: rls-verify mcp [--api-url <url>] [--api-key <token>]" };
  }

  return { command, positionals, options };
}

export async function runCli(
  argv,
  {
    stdout = process.stdout,
    stderr = process.stderr,
    stdin = process.stdin,
    env = process.env,
    fetchImpl = globalThis.fetch,
  } = {},
) {
  if (argv?.[0] === "demo") {
    if (argv.length !== 1) {
      stderr.write("Usage: rls-verify demo (no files or options)\n");
      return 2;
    }
    stdout.write("ScopeReveal demo · Sending only the built-in catalog SQL to scopereveal.io.\n");
    try {
      const example = {
        "base_files": [
          {
            "name": "base.sql",
            "sql": "CREATE TABLE public.catalog (id integer, season text);\nALTER TABLE public.catalog ENABLE ROW LEVEL SECURITY;\nGRANT SELECT ON public.catalog TO authenticated;\n\nCREATE FUNCTION public.in_current_catalog(issue_season text)\nRETURNS boolean LANGUAGE sql STABLE AS $$\n  SELECT issue_season = 'spring' OR issue_season = 'summer'\n$$;\n\nCREATE POLICY main_list ON public.catalog FOR SELECT TO authenticated\nUSING (public.in_current_catalog(season));\n"
          }
        ],
        "head_files": [
          {
            "name": "head.sql",
            "sql": "CREATE TABLE public.catalog (id integer, season text);\nALTER TABLE public.catalog ENABLE ROW LEVEL SECURITY;\nGRANT SELECT ON public.catalog TO authenticated;\n\nCREATE FUNCTION public.in_current_catalog(issue_season text)\nRETURNS boolean LANGUAGE sql STABLE AS $$\n  SELECT issue_season = 'spring' OR issue_season = 'summer'\n$$;\n\nCREATE POLICY main_list ON public.catalog FOR SELECT TO authenticated\nUSING (public.in_current_catalog(season));\nCREATE OR REPLACE FUNCTION public.in_current_catalog(issue_season text)\nRETURNS boolean LANGUAGE sql STABLE AS $$\n  SELECT issue_season = 'spring'\n$$;\n"
          }
        ],
        "fail_on_incomplete": true
      };
      const result = await diffFiles({
        channel: "demo", apiUrl: HOSTED_API_URL, apiKey: null,
        env: {SCOPEREVEAL_INTERNAL_TEST: env.SCOPEREVEAL_INTERNAL_TEST},
        baseFiles: example.base_files, headFiles: example.head_files,
        failOnIncomplete: true, fetchImpl
      });
      const summary = result.semantic_diff?.access_summary;
      if (summary?.coverage !== "complete" || summary.lost !== 1 || summary.gained !== 0 ||
          computeDiffExitCode(result, false, null, true) !== 0) {
        stderr.write("The verifier did not confirm the expected access change.\n");
        return 3;
      }
      stdout.write("Access lost · authenticated SELECT on public.catalog\n" +
        "Before   Spring and summer issues visible\nAfter    Only spring visible\n" +
        "The policy stayed the same. Its helper function stopped including summer.\n\n" +
        "Preview your own SQL locally with rls-verify diff before/ after/ --dry-run-payload\n" +
        "Review sensitive content before sharing. https://scopereveal.io/docs/privacy/\n");
      return 0;
    } catch (error) {
      stderr.write("Demo failed: " + error.message + "\n");
      return 2;
    }
  }
  const parsed = parseArgs(argv);

  if (parsed.error) {
    stderr.write(`rls-verify: ${parsed.error}\n`);
    return 2;
  }

  if (parsed.command === "help") {
    stdout.write(USAGE_TEXT);
    return 0;
  }

  if (parsed.command === "version") {
    stdout.write(`${PACKAGE_VERSION}\n`);
    return 0;
  }

  if (parsed.command === "check") {
    const [targetPath] = parsed.positionals;
    let files;
    try {
      files = collectSqlFiles(targetPath);
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }

    if (files.length === 0) {
      stderr.write(`rls-verify: No .sql files found at ${targetPath}\n`);
      return 2;
    }

    let configToml = null;
    if (parsed.options.configPath) {
      try {
        configToml = fs.readFileSync(parsed.options.configPath, "utf8");
      } catch (err) {
        stderr.write(
          `rls-verify: Failed to read config file ${parsed.options.configPath}: ${err instanceof Error ? err.message : String(err)}\n`,
        );
        return 2;
      }
    }

    let supabaseConfig;
    try {
      configToml ??= projectConfig(targetPath);
      supabaseConfig = platformConfig(targetPath);
    } catch (err) {
      stderr.write(String(err) + "\n");
      return 2;
    }

    if (parsed.options.dryRunPayload) {
      const payload = { files, prove: Boolean(parsed.options.prove) };
      if (supabaseConfig !== null) payload.supabase_config = supabaseConfig;
      if (configToml !== null) {
        payload.config_toml = configToml;
      }
      stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
      return 0;
    }

    let apiUrl;
    let apiKey;
    try {
      apiUrl = resolveApiUrl(parsed.options.apiUrl, env);
      apiKey = resolveApiKey(parsed.options.apiKey, env);
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }

    let result;
    try {
      result = await verifyFiles({
        apiUrl,
        apiKey,
        files,
        supabaseConfig,
        prove: parsed.options.prove,
        configToml,
        fetchImpl,
      });
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }

    if (parsed.options.json) {
      stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      stdout.write(formatVerifyReport(result, targetPath));
    }

    const expectedConfigSha256 =
      configToml && configToml.trim()
        ? crypto.createHash("sha256").update(configToml, "utf8").digest("hex")
        : null;
    return computeVerifyExitCode(result, parsed.options.prove, expectedConfigSha256);
  }

  if (parsed.command === "diff") {
    const [basePath, headPath] = parsed.positionals;
    let baseFiles;
    let headFiles;
    try {
      baseFiles = collectSqlFiles(basePath);
      headFiles = collectSqlFiles(headPath);
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }

    if (headFiles.length === 0) {
      stderr.write(`rls-verify: No .sql files found at head path ${headPath}\n`);
      return 2;
    }

    let configToml = null;
    if (parsed.options.configPath) {
      try {
        configToml = fs.readFileSync(parsed.options.configPath, "utf8");
      } catch (err) {
        stderr.write(
          `rls-verify: Failed to read config file ${parsed.options.configPath}: ${err instanceof Error ? err.message : String(err)}\n`,
        );
        return 2;
      }
    }

    let apiUrl;
    let apiKey;
    try {
      apiUrl = resolveApiUrl(parsed.options.apiUrl, env);
      apiKey = resolveApiKey(parsed.options.apiKey, env);
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }

    let result;
    try {
      configToml ??= projectConfig(headPath);
      result = await diffFiles({
        apiUrl,
        apiKey,
        baseFiles,
        headFiles,
        dryRun: parsed.options.dryRunPayload,
        failOnIncomplete: parsed.options.failOnIncomplete,
        baseSupabaseConfig: platformConfig(basePath),
        headSupabaseConfig: platformConfig(headPath),
        prove: parsed.options.prove,
        configToml,
        fetchImpl,
      });
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }

    if (parsed.options.dryRunPayload) {
      stdout.write(JSON.stringify(result, null, 2) + "\n");
      return 0;
    }
    const expectedConfigSha256 =
      configToml && configToml.trim()
        ? crypto.createHash("sha256").update(configToml, "utf8").digest("hex")
        : null;
    const exitCode = computeDiffExitCode(result, parsed.options.prove, expectedConfigSha256, parsed.options.failOnIncomplete);
    if (parsed.options.json) {
      stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      stdout.write(formatDiffReport(result, basePath, headPath, exitCode));
    }

    return exitCode;
  }

  if (parsed.command === "fix") {
    const [targetPath] = parsed.positionals;
    let files;
    try {
      files = collectSqlFiles(targetPath);
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }
    if (files.length === 0) {
      stderr.write(`rls-verify: No .sql files found at ${targetPath}\n`);
      return 2;
    }
    let apiUrl;
    let apiKey;
    try {
      apiUrl = resolveApiUrl(parsed.options.apiUrl, env);
      apiKey = resolveApiKey(parsed.options.apiKey, env);
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }
    let result;
    try {
      result = await fixFiles({
        apiUrl,
        apiKey,
        files,
        prove: parsed.options.prove,
        fetchImpl,
      });
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }
    if (parsed.options.json) {
      stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      stdout.write(
        `rls-verify auto-fix: ${result.resolved_count ?? 0}/${result.findings_before ?? 0} resolved (Z3 verified: ${Boolean(result.all_verified)})\n`,
      );
      if (result.combined_migration_sql) {
        stdout.write(`\n${result.combined_migration_sql}\n`);
      }
    }
    if (Array.isArray(result.parse_errors) && result.parse_errors.length > 0) {
      return 2;
    }
    return result.all_verified === false ? 1 : 0;
  }

  if (parsed.command === "mcp") {
    let apiUrl;
    let apiKey;
    try {
      apiUrl = resolveApiUrl(parsed.options.apiUrl, env);
      apiKey = resolveApiKey(parsed.options.apiKey, env);
    } catch (err) {
      stderr.write(`rls-verify: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }

    await runMcpServer({
      apiUrl,
      apiKey,
      env,
      stdin,
      stdout,
      stderr,
      fetchImpl,
    });
    return 0;
  }

  return 2;
}
