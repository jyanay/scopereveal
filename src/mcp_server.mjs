import { platformConfig, projectConfig } from "./platform_config.mjs";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  PACKAGE_VERSION,
  HOSTED_API_URL,
  comparisonCoverage,
  computeDiffExitCode,
  computeVerifyExitCode,
  diffFiles,
  fixFiles,
  resolveApiKey,
  resolveApiUrl,
  verifyFiles,
} from "./client.mjs";
import { collectSqlFiles, sanitizeDdlOnly } from "./ddl_extract.mjs";

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const MCP_SERVER_INFO = {
  name: "rls-verify",
  version: PACKAGE_VERSION,
};

export const MCP_TOOLS = [
  {
    name: "rls_verify_sql",
    description:
      "Verify an inline PostgreSQL / Supabase RLS SQL snippet via the rls-verify API. Strips bulk data INSERTs (except storage.buckets) before transmission.",
    inputSchema: {
      type: "object",
      properties: {
        sql: {
          type: "string",
          description: "PostgreSQL / Supabase DDL SQL snippet to verify.",
        },
        prove: {
          type: "boolean",
          description: "Also run Lean 4 kernel isolation proofs if available.",
          default: false,
        },
      },
      required: ["sql"],
      additionalProperties: false,
    },
  },
  {
    name: "rls_verify_directory",
    description:
      "Collect and sanitize DDL-only .sql files from a local file or migrations directory and verify RLS policies via the rls-verify API.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Path to a local .sql file or migrations directory.",
        },
        prove: {
          type: "boolean",
          description: "Also run Lean 4 kernel isolation proofs if available.",
          default: false,
        },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "rls_verify_diff",
    description:
      "Compare two local SQL migration paths (base vs head) for RLS regressions via the rls-verify API.",
    inputSchema: {
      type: "object",
      properties: {
        prove: {
          type: "boolean",
          description: "Require verified proof comparison for both revisions.",
        },
        fail_on_incomplete: {
          type: "boolean",
          description: "Require complete comparison coverage in the configured scope.",
        },
        base_path: {
          type: "string",
          description: "Base .sql file or migrations directory.",
        },
        head_path: {
          type: "string",
          description: "Head .sql file or migrations directory.",
        },
      },
      required: ["base_path", "head_path"],
      additionalProperties: false,
    },
  },
  {
    name: "rls_propose_verified_fix",
    description:
      "Synthesize and mathematically re-verify (via Z3 and optional Lean 4) an idiomatic PostgreSQL remediation migration for RLS vulnerabilities in inline SQL or a local migrations path.",
    inputSchema: {
      type: "object",
      properties: {
        sql: {
          type: "string",
          description: "Inline PostgreSQL / Supabase DDL SQL snippet to remediate.",
        },
        path: {
          type: "string",
          description: "Optional path to a local .sql file or migrations directory to remediate.",
        },
        prove: {
          type: "boolean",
          description: "Also check Lean 4 theorem count increase on the patched schema.",
          default: false,
        },
      },
      required: [],
      additionalProperties: false,
    },
  },
];

class JsonRpcError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function isPlainObject(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function deriveVerifyPassed(result, proveRequested) {
  if (typeof result.passed === "boolean") {
    return result.passed;
  }
  return computeVerifyExitCode(result, proveRequested) === 0;
}

function mcpTextResult(payload, isError) {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(payload, null, 2),
      },
    ],
    isError: Boolean(isError),
  };
}

function assertPathWithinWorkspace(targetPath, workspaceRoot) {
  const rawRoot =
    workspaceRoot || process.env.RLS_VERIFY_WORKSPACE_ROOT || process.cwd();
  let canonicalRoot;
  try {
    canonicalRoot = fs.realpathSync(path.resolve(rawRoot));
  } catch (err) {
    throw new Error(`Invalid workspace root: ${rawRoot}`, { cause: err });
  }

  const resolvedTarget = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(canonicalRoot, targetPath);

  let lstat;
  try {
    lstat = fs.lstatSync(resolvedTarget);
  } catch (err) {
    throw new Error(`Path does not exist: ${targetPath}`, { cause: err });
  }
  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing to follow symlink: ${targetPath}`);
  }

  let canonicalTarget;
  try {
    canonicalTarget = fs.realpathSync(resolvedTarget);
  } catch (err) {
    throw new Error(`Path does not exist: ${targetPath}`, { cause: err });
  }

  const rel = path.relative(canonicalRoot, canonicalTarget);
  if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error(
      `Refusing to access path outside allowed workspace root (${canonicalRoot}): ${targetPath}`,
    );
  }
  return canonicalTarget;
}

async function executeTool(
  name,
  args,
  { apiUrl, apiKey = null, workspaceRoot = null, fetchImpl },
) {
  if (name === "rls_verify_sql") {
    if (typeof args.sql !== "string" || args.sql.trim() === "") {
      throw new JsonRpcError(-32602, "Invalid params: 'sql' must be a non-empty string.");
    }
    if (args.prove !== undefined && typeof args.prove !== "boolean") {
      throw new JsonRpcError(-32602, "Invalid params: 'prove' must be a boolean.");
    }
    const prove = Boolean(args.prove);
    const sanitized = sanitizeDdlOnly(args.sql);
    try {
      const result = await verifyFiles({
        apiUrl,
        apiKey,
        sql: sanitized,
        prove,
        fetchImpl,
      });
      const passed = deriveVerifyPassed(result, prove);
      return mcpTextResult(result, !passed);
    } catch (err) {
      return mcpTextResult(
        { error: err instanceof Error ? err.message : String(err) },
        true,
      );
    }
  }

  if (name === "rls_verify_directory") {
    if (typeof args.path !== "string" || args.path.trim() === "") {
      throw new JsonRpcError(-32602, "Invalid params: 'path' must be a non-empty string.");
    }
    if (args.prove !== undefined && typeof args.prove !== "boolean") {
      throw new JsonRpcError(-32602, "Invalid params: 'prove' must be a boolean.");
    }
    const prove = Boolean(args.prove);
    try {
      const safePath = assertPathWithinWorkspace(args.path, workspaceRoot);
      const files = collectSqlFiles(safePath);
      if (files.length === 0) {
        return mcpTextResult(
          { error: `No .sql files found at ${args.path}` },
          true,
        );
      }
      const boundary = workspaceRoot || process.env.RLS_VERIFY_WORKSPACE_ROOT || process.cwd();
      const result = await verifyFiles({
        configToml: projectConfig(safePath, boundary),
        apiUrl,
        apiKey,
        files,
        supabaseConfig: platformConfig(safePath, boundary),
        prove,
        fetchImpl,
      });
      const passed = deriveVerifyPassed(result, prove);
      return mcpTextResult(result, !passed);
    } catch (err) {
      return mcpTextResult(
        { error: err instanceof Error ? err.message : String(err) },
        true,
      );
    }
  }

  if (name === "rls_verify_diff") {
    if (typeof args.base_path !== "string" || args.base_path.trim() === "") {
      throw new JsonRpcError(-32602, "Invalid params: 'base_path' must be a non-empty string.");
    }
    if (typeof args.head_path !== "string" || args.head_path.trim() === "") {
      throw new JsonRpcError(-32602, "Invalid params: 'head_path' must be a non-empty string.");
    }
    for (const key of ["prove", "fail_on_incomplete"]) {
      if (args[key] !== undefined && typeof args[key] !== "boolean") {
        throw new JsonRpcError(-32602, "Invalid params: " + key + " must be a boolean.");
      }
    }
    try {
      const safeBasePath = assertPathWithinWorkspace(args.base_path, workspaceRoot);
      const safeHeadPath = assertPathWithinWorkspace(args.head_path, workspaceRoot);
      const baseFiles = collectSqlFiles(safeBasePath);
      const headFiles = collectSqlFiles(safeHeadPath);
      if (headFiles.length === 0) {
        return mcpTextResult(
          { error: `No .sql files found at head_path ${args.head_path}` },
          true,
        );
      }
      const boundary = workspaceRoot || process.env.RLS_VERIFY_WORKSPACE_ROOT || process.cwd();
      const configToml = projectConfig(safeHeadPath, boundary);
      const expectedHash = configToml?.trim()
        ? crypto.createHash("sha256").update(configToml, "utf8").digest("hex")
        : null;
      const result = await diffFiles({
        channel: "mcp",
        configToml,
        apiUrl,
        apiKey,
        baseFiles,
        headFiles,
        baseSupabaseConfig: platformConfig(safeBasePath, boundary),
        headSupabaseConfig: platformConfig(safeHeadPath, boundary),
        prove: args.prove === true,
        fetchImpl,
      });
      const code = computeDiffExitCode(result, args.prove === true, expectedHash, args.fail_on_incomplete === true);
      const sem = result?.semantic_diff;
      const coverage = comparisonCoverage(sem);
      return mcpTextResult({
        ...result,
        passed: code === 0,
        review_gate: ["passed", "review", "incomplete", "incomplete"][code],
        policy_coverage: coverage === "complete" ? "complete" : "incomplete",
      }, code !== 0);
    } catch (err) {
      return mcpTextResult(
        { error: err instanceof Error ? err.message : String(err) },
        true,
      );
    }
  }

  if (name === "rls_propose_verified_fix") {
    const hasSql = typeof args.sql === "string" && args.sql.trim() !== "";
    const hasPath = typeof args.path === "string" && args.path.trim() !== "";
    if (!hasSql && !hasPath) {
      throw new JsonRpcError(-32602, "Invalid params: provide a non-empty 'sql' or 'path'.");
    }
    if (args.prove !== undefined && typeof args.prove !== "boolean") {
      throw new JsonRpcError(-32602, "Invalid params: 'prove' must be a boolean.");
    }
    const prove = Boolean(args.prove);
    try {
      let files;
      let sanitizedSql;
      if (hasPath) {
        const safePath = assertPathWithinWorkspace(args.path, workspaceRoot);
        files = collectSqlFiles(safePath);
        if (files.length === 0) {
          return mcpTextResult({ error: `No .sql files found at ${args.path}` }, true);
        }
        if (hasSql) {
          files = [...files, { name: "inline.sql", sql: sanitizeDdlOnly(args.sql) }];
        }
      } else if (hasSql) {
        sanitizedSql = sanitizeDdlOnly(args.sql);
      }
      const result = await fixFiles({
        apiUrl,
        apiKey,
        ...(files ? { files } : { sql: sanitizedSql }),
        prove,
        fetchImpl,
      });
      const hasParseErr = Array.isArray(result.parse_errors) && result.parse_errors.length > 0;
      return mcpTextResult(result, result.all_verified === false || hasParseErr);
    } catch (err) {
      return mcpTextResult(
        { error: err instanceof Error ? err.message : String(err) },
        true,
      );
    }
  }

  throw new JsonRpcError(-32602, `Unknown tool: ${name}`);
}

export async function handleJsonRpcMessage(msg, ctx) {
  if (!isPlainObject(msg) || typeof msg.method !== "string") {
    const id = isPlainObject(msg) && Object.prototype.hasOwnProperty.call(msg, "id")
      ? msg.id
      : null;
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid Request" },
    };
  }

  // Notifications have no id field and must never receive a response.
  const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
  if (!hasId) {
    return null;
  }

  const { id, method, params } = msg;

  try {
    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: MCP_SERVER_INFO,
        },
      };
    }

    if (method === "ping") {
      return {
        jsonrpc: "2.0",
        id,
        result: {},
      };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: ctx.apiUrl === HOSTED_API_URL
          ? MCP_TOOLS.filter(t => t.name === "rls_verify_diff").map(t => {
              const tool = structuredClone(t);
              delete tool.inputSchema.properties.prove;
              tool.description = "Compare sanitized SQL with ScopeReveal. Sends both SQL inputs and settings to scopereveal.io. Get permission before transmitting files.";
              return tool;
            })
          : MCP_TOOLS },
      };
    }

    if (method === "tools/call") {
      if (!isPlainObject(params) || typeof params.name !== "string") {
        throw new JsonRpcError(-32602, "Invalid params: expected { name, arguments? }.");
      }
      const toolArgs = params.arguments === undefined ? {} : params.arguments;
      if (!isPlainObject(toolArgs)) {
        throw new JsonRpcError(-32602, "Invalid params: 'arguments' must be an object.");
      }
      if (ctx.apiUrl === HOSTED_API_URL && (params.name !== "rls_verify_diff" || toolArgs.prove)) {
        throw new JsonRpcError(-32602, "Hosted mode supports static diff only.");
      }
      const toolResult = await executeTool(params.name, toolArgs, ctx);
      return {
        jsonrpc: "2.0",
        id,
        result: toolResult,
      };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32601,
        message: `Method not found: ${method}`,
      },
    };
  } catch (err) {
    if (err instanceof JsonRpcError) {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: err.code,
          message: err.message,
        },
      };
    }
    const detail = err instanceof Error ? err.message : String(err);
    ctx.stderr?.write(`rls-verify mcp error: ${detail}\n`);
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32603,
        message: "Internal error",
      },
    };
  }
}

export async function runMcpServer({
  apiUrl,
  apiKey,
  workspaceRoot,
  env = process.env,
  stdin = process.stdin,
  stdout = process.stdout,
  stderr = process.stderr,
  fetchImpl = globalThis.fetch,
} = {}) {
  const resolvedApiUrl = resolveApiUrl(apiUrl, env);
  const resolvedApiKey = resolveApiKey(apiKey, env);
  const resolvedWorkspaceRoot =
    workspaceRoot || env?.RLS_VERIFY_WORKSPACE_ROOT || process.cwd();
  const ctx = {
    apiUrl: resolvedApiUrl,
    apiKey: resolvedApiKey,
    workspaceRoot: resolvedWorkspaceRoot,
    stderr,
    fetchImpl,
  };

  const rl = readline.createInterface({
    input: stdin,
    crlfDelay: Infinity,
  });

  const writeResponse = (obj) => {
    stdout.write(`${JSON.stringify(obj)}\n`);
  };

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      stderr.write(
        `rls-verify mcp parse error: ${err instanceof Error ? err.message : String(err)}\n`,
      );
      writeResponse({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      continue;
    }

    const response = await handleJsonRpcMessage(parsed, ctx);
    if (response !== null) {
      writeResponse(response);
    }
  }
}
