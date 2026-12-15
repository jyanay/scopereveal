import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set(["node_modules", ".git", "archive", "archived", "old_migrations", "backup", "bak", "deprecated", "seed", "seeds"]);
const DOLLAR_TAG_RE = /\$([A-Za-z_\u0080-\uffff][A-Za-z0-9_\u0080-\uffff]*)?\$/y;
const IDENT_RE = /[A-Za-z_\u0080-\uffff][A-Za-z0-9_$\u0080-\uffff]*/y;
const IDENT_CHAR_RE = /[A-Za-z0-9_$]/;

/**
 * Natural numeric comparator matching Python's:
 *   [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", rel_path)]
 */
export function naturalCompare(a, b) {
  const partsA = String(a).split(/(\d+)/);
  const partsB = String(b).split(/(\d+)/);
  const len = Math.min(partsA.length, partsB.length);

  for (let i = 0; i < len; i += 1) {
    const pa = partsA[i];
    const pb = partsB[i];
    if (pa === pb) continue;

    const aIsNum = /^\d+$/.test(pa);
    const bIsNum = /^\d+$/.test(pb);
    if (aIsNum && bIsNum) {
      const na = BigInt(pa);
      const nb = BigInt(pb);
      if (na < nb) return -1;
      if (na > nb) return 1;
      continue;
    }

    const la = pa.toLowerCase();
    const lb = pb.toLowerCase();
    if (la < lb) return -1;
    if (la > lb) return 1;
  }

  if (partsA.length !== partsB.length) {
    return partsA.length - partsB.length;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Split PostgreSQL SQL text into top-level statements while respecting:
 * - single-quoted strings ('...' with '' escapes, and E'...' with \' / \\ escapes)
 * - double-quoted identifiers ("..." with "" escapes)
 * - dollar-quoted strings ($$ ... $$ and $tag$ ... $tag$)
 * - line comments (-- ... \n) and nested block comments (/* ... * /)
 * - parenthesis nesting
 */
export function splitSqlStatements(sql) {
  const text = String(sql ?? "");
  const statements = [];
  const len = text.length;
  let stmtStart = 0;
  let parenDepth = 0;
  let i = 0;

  while (i < len) {
    const ch = text[i];
    const next = i + 1 < len ? text[i + 1] : "";

    // Line comment
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < len && text[i] !== "\n") i += 1;
      continue;
    }

    // Nested block comment
    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (text[i] === "/" && text[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (text[i] === "*" && text[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      continue;
    }

    // Escape string literal E'...' / e'...'
    if (
      (ch === "E" || ch === "e") &&
      next === "'" &&
      (i === 0 || !IDENT_CHAR_RE.test(text[i - 1]))
    ) {
      i += 2;
      while (i < len) {
        if (text[i] === "\\") {
          i += 2;
        } else if (text[i] === "'") {
          if (text[i + 1] === "'") {
            i += 2;
          } else {
            i += 1;
            break;
          }
        } else {
          i += 1;
        }
      }
      continue;
    }

    // Standard single-quoted string literal
    if (ch === "'") {
      i += 1;
      while (i < len) {
        if (text[i] === "'") {
          if (text[i + 1] === "'") {
            i += 2;
          } else {
            i += 1;
            break;
          }
        } else {
          i += 1;
        }
      }
      continue;
    }

    // Double-quoted identifier
    if (ch === '"') {
      i += 1;
      while (i < len) {
        if (text[i] === '"') {
          if (text[i + 1] === '"') {
            i += 2;
          } else {
            i += 1;
            break;
          }
        } else {
          i += 1;
        }
      }
      continue;
    }

    // Dollar-quoted string literal ($$ ... $$ or $tag$ ... $tag$)
    if (ch === "$") {
      DOLLAR_TAG_RE.lastIndex = i;
      const match = DOLLAR_TAG_RE.exec(text);
      if (match) {
        const tag = match[0];
        i += tag.length;
        const closeIdx = text.indexOf(tag, i);
        if (closeIdx === -1) {
          i = len;
        } else {
          i = closeIdx + tag.length;
        }
        continue;
      }
    }

    if (ch === "(") {
      parenDepth += 1;
      i += 1;
      continue;
    }

    if (ch === ")") {
      if (parenDepth > 0) parenDepth -= 1;
      i += 1;
      continue;
    }

    if (ch === ";" && parenDepth === 0) {
      const stmtEnd = i + 1;
      const candidate = text.slice(stmtStart, stmtEnd);
      i = stmtEnd;
      if (isCopyFromStdinStatement(candidate)) {
        // Consume COPY ... FROM stdin; data block line-by-line up to `\.` (or EOF fail-closed).
        while (i < len && (text[i] === " " || text[i] === "\t")) i += 1;
        if (i < len && text[i] === "\r") i += 1;
        if (i < len && text[i] === "\n") i += 1;
        while (i < len) {
          const lineStart = i;
          const nlIdx = text.indexOf("\n", lineStart);
          const lineEnd = nlIdx === -1 ? len : nlIdx;
          const rawLine = text.slice(lineStart, lineEnd).replace(/\r$/, "");
          i = nlIdx === -1 ? len : nlIdx + 1;
          if (rawLine === "\\.") {
            break;
          }
        }
        statements.push(text.slice(stmtStart, i));
        stmtStart = i;
        continue;
      }
      statements.push(candidate);
      stmtStart = i;
      continue;
    }

    i += 1;
  }

  if (stmtStart < len) {
    statements.push(text.slice(stmtStart));
  }

  return statements;
}

/**
 * Tokenize a single statement, stripping comments and tracking parenthesis depth.
 */
function tokenizeStatement(stmt) {
  const tokens = [];
  const len = stmt.length;
  let parenDepth = 0;
  let i = 0;

  while (i < len) {
    const ch = stmt[i];
    const next = i + 1 < len ? stmt[i + 1] : "";

    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    if (ch === "-" && next === "-") {
      i += 2;
      while (i < len && stmt[i] !== "\n") i += 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (stmt[i] === "/" && stmt[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (stmt[i] === "*" && stmt[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      continue;
    }

    if (
      (ch === "E" || ch === "e") &&
      next === "'" &&
      (i === 0 || !IDENT_CHAR_RE.test(stmt[i - 1]))
    ) {
      i += 2;
      while (i < len) {
        if (stmt[i] === "\\") {
          i += 2;
        } else if (stmt[i] === "'") {
          if (stmt[i + 1] === "'") {
            i += 2;
          } else {
            i += 1;
            break;
          }
        } else {
          i += 1;
        }
      }
      tokens.push({ type: "other", value: "", upper: "", parenDepth });
      continue;
    }

    if (ch === "'") {
      i += 1;
      while (i < len) {
        if (stmt[i] === "'") {
          if (stmt[i + 1] === "'") {
            i += 2;
          } else {
            i += 1;
            break;
          }
        } else {
          i += 1;
        }
      }
      tokens.push({ type: "other", value: "", upper: "", parenDepth });
      continue;
    }

    if (ch === '"') {
      i += 1;
      let val = "";
      while (i < len) {
        if (stmt[i] === '"') {
          if (stmt[i + 1] === '"') {
            val += '"';
            i += 2;
          } else {
            i += 1;
            break;
          }
        } else {
          val += stmt[i];
          i += 1;
        }
      }
      tokens.push({ type: "quoted", value: val, upper: val.toUpperCase(), parenDepth });
      continue;
    }

    if (ch === "$") {
      DOLLAR_TAG_RE.lastIndex = i;
      const match = DOLLAR_TAG_RE.exec(stmt);
      if (match) {
        const tag = match[0];
        i += tag.length;
        const closeIdx = stmt.indexOf(tag, i);
        i = closeIdx === -1 ? len : closeIdx + tag.length;
        tokens.push({ type: "other", value: "", upper: "", parenDepth });
        continue;
      }
    }

    if (ch === "(") {
      tokens.push({ type: "punct", value: "(", upper: "(", parenDepth });
      parenDepth += 1;
      i += 1;
      continue;
    }

    if (ch === ")") {
      if (parenDepth > 0) parenDepth -= 1;
      tokens.push({ type: "punct", value: ")", upper: ")", parenDepth });
      i += 1;
      continue;
    }

    if (ch === "." || ch === "," || ch === ";") {
      tokens.push({ type: "punct", value: ch, upper: ch, parenDepth });
      i += 1;
      continue;
    }

    IDENT_RE.lastIndex = i;
    const ident = IDENT_RE.exec(stmt);
    if (ident) {
      const val = ident[0];
      tokens.push({ type: "word", value: val, upper: val.toUpperCase(), parenDepth });
      i += val.length;
      continue;
    }

    tokens.push({ type: "other", value: ch, upper: ch, parenDepth });
    i += 1;
  }

  return tokens;
}

function isIdentToken(tok) {
  return Boolean(tok && (tok.type === "word" || tok.type === "quoted"));
}

/**
 * Checks whether tokens starting at `insertIdx` represent `INSERT INTO storage.buckets`.
 */
function isInsertIntoStorageBuckets(tokens, insertIdx) {
  const intoTok = tokens[insertIdx + 1];
  if (!intoTok || intoTok.type !== "word" || intoTok.upper !== "INTO") {
    return false;
  }
  const schemaTok = tokens[insertIdx + 2];
  const dotTok = tokens[insertIdx + 3];
  const tableTok = tokens[insertIdx + 4];
  const afterTok = tokens[insertIdx + 5];

  if (
    isIdentToken(schemaTok) &&
    dotTok?.type === "punct" &&
    dotTok.value === "." &&
    isIdentToken(tableTok) &&
    !(afterTok?.type === "punct" && afterTok.value === ".")
  ) {
    return (
      schemaTok.value.toLowerCase() === "storage" &&
      tableTok.value.toLowerCase() === "buckets"
    );
  }
  return false;
}

function isCopyFromStdinStatement(stmt) {
  const tokens = tokenizeStatement(stmt);
  if (tokens.length < 3) return false;
  if (tokens[0].type !== "word" || tokens[0].upper !== "COPY") {
    return false;
  }
  for (let i = 1; i + 1 < tokens.length; i += 1) {
    if (
      tokens[i].parenDepth === 0 &&
      tokens[i].type === "word" &&
      tokens[i].upper === "FROM" &&
      tokens[i + 1].parenDepth === 0 &&
      tokens[i + 1].type === "word" &&
      tokens[i + 1].upper === "STDIN"
    ) {
      return true;
    }
  }
  return false;
}

function shouldStripStatement(stmt) {
  const tokens = tokenizeStatement(stmt);
  if (tokens.length === 0) return false;

  const first = tokens[0];
  if (first.type === "word" && first.upper === "INSERT") {
    return !isInsertIntoStorageBuckets(tokens, 0);
  }

  if (
    first.type === "word" &&
    (first.upper === "UPDATE" ||
      first.upper === "DELETE" ||
      first.upper === "TRUNCATE" ||
      first.upper === "COPY")
  ) {
    return true;
  }

  if (first.type === "word" && first.upper === "WITH") {
    for (let i = 1; i < tokens.length; i += 1) {
      if (tokens[i].type !== "word") continue;
      if (tokens[i].parenDepth === 0) {
        if (tokens[i].upper === "INSERT") {
          return !isInsertIntoStorageBuckets(tokens, i);
        }
        if (tokens[i].upper === "UPDATE" || tokens[i].upper === "DELETE") {
          return true;
        }
      } else if (
        (tokens[i].upper === "INSERT" ||
          tokens[i].upper === "UPDATE" ||
          tokens[i].upper === "DELETE") &&
        tokens[i - 1]?.type === "punct" &&
        tokens[i - 1].value === "("
      ) {
        if (tokens[i].upper === "INSERT") {
          if (!isInsertIntoStorageBuckets(tokens, i)) return true;
        } else {
          return true;
        }
      }
    }
  }

  return false;
}

/**
 * Privacy guardrail: strips standalone bulk data `INSERT INTO ...` statements
 * except `INSERT INTO storage.buckets`, while preserving all DDL statements
 * (CREATE, ALTER, DROP, GRANT, REVOKE, COMMENT, DO, etc.) and respecting
 * dollar-quoted function bodies ($$ ... $$ / $tag$ ... $tag$) and string literals.
 */
export function sanitizeDdlOnly(sql) {
  if (typeof sql !== "string" || sql.length === 0) {
    return "";
  }
  const stmts = splitSqlStatements(sql);
  const kept = [];
  for (const stmt of stmts) {
    if (!shouldStripStatement(stmt)) {
      kept.push(stmt);
    }
  }
  const joined = kept.join("").replace(/\n{3,}/g, "\n\n").trim();
  return joined.length > 0 ? `${joined}\n` : "";
}

function isSqlFilename(filename) {
  return filename.toLowerCase().endsWith(".sql");
}

function shouldSkipSqlFile(filename) {
  const lower = filename.toLowerCase();
  return !lower.endsWith(".sql") || lower.endsWith(".down.sql") || lower === "seed.sql" || lower === "down.sql";
}

function walkSqlFiles(rootDir, currentDir, relPaths) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name.toLowerCase())) continue;
      walkSqlFiles(rootDir, path.join(currentDir, entry.name), relPaths);
    } else if (entry.isFile()) {
      if (shouldSkipSqlFile(entry.name)) continue;
      const absPath = path.join(currentDir, entry.name);
      const relPath = path.relative(rootDir, absPath).split(path.sep).join("/");
      relPaths.push({ relPath, absPath });
    }
  }
}

/**
 * Collect and sanitize SQL files from a single .sql file or directory.
 * Never reads .env or non-.sql files. Sorts files in natural numeric order.
 *
 * @param {string} targetPath
 * @returns {Array<{ name: string, sql: string }>}
 */
export function collectSqlFiles(targetPath) {
  if (typeof targetPath !== "string" || targetPath.trim() === "") {
    throw new Error("Target path must be a non-empty string.");
  }

  const resolved = path.resolve(targetPath);
  let lstat;
  try {
    lstat = fs.lstatSync(resolved);
  } catch (err) {
    throw new Error(`Path does not exist: ${targetPath}`, { cause: err });
  }
  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing to follow symlink: ${targetPath}`);
  }

  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch (err) {
    throw new Error(`Path does not exist: ${targetPath}`, { cause: err });
  }

  if (stat.isFile()) {
    const baseName = path.basename(resolved);
    if (!isSqlFilename(baseName)) {
      throw new Error(`Refusing to read non-.sql file: ${baseName}`);
    }
    const raw = fs.readFileSync(resolved, "utf8");
    return [{ name: baseName, sql: sanitizeDdlOnly(raw) }];
  }

  if (!stat.isDirectory()) {
    throw new Error(`Unsupported file type at path: ${targetPath}`);
  }

  const found = [];
  walkSqlFiles(resolved, resolved, found);
  const deployRoots = new Set();
  for (const {relPath} of found) {
    const parts = relPath.split("/");
    parts.slice(0, -1).forEach((part, i) => {
      if (part.toLowerCase() === "deploy") deployRoots.add(parts.slice(0, i).join("/"));
    });
  }
  const selected = found.filter(({relPath}) => {
    const parts = relPath.split("/");
    return !parts.slice(0, -1).some((part, i) =>
      ["revert", "verify"].includes(part.toLowerCase()) && deployRoots.has(parts.slice(0, i).join("/")));
  });
  const version = /^V(\d[\d._]*)__.*\.sql$/;
  const flyway = selected.some(({relPath}) => version.test(path.basename(relPath)));
  const ordered = selected.filter(({relPath}) => !flyway || !/^U\d[\d._]*__.*\.sql$/.test(path.basename(relPath)));
  ordered.sort((a, b) => {
    if (flyway) {
      const rank = n => version.test(n) ? 1 : /^R__.*\.sql$/.test(n) ? 2 : 0;
      const left = path.basename(a.relPath), right = path.basename(b.relPath);
      const group = rank(left) - rank(right);
      if (group) return group;
      if (rank(left) === 1) {
        const av = left.match(version)[1].split(/[._]/).filter(Boolean).map(BigInt);
        const bv = right.match(version)[1].split(/[._]/).filter(Boolean).map(BigInt);
        for (let i = 0; i < Math.min(av.length, bv.length); i++) {
          if (av[i] !== bv[i]) return av[i] < bv[i] ? -1 : 1;
        }
        if (av.length !== bv.length) return av.length - bv.length;
      }
      const ls = (rank(left) ? left : a.relPath).toLowerCase(), rs = (rank(right) ? right : b.relPath).toLowerCase();
      if (ls !== rs) return ls < rs ? -1 : 1;
    }
    return naturalCompare(a.relPath, b.relPath);
  });

  return ordered.map(({ relPath, absPath }) => ({
    name: relPath,
    sql: sanitizeDdlOnly(fs.readFileSync(absPath, "utf8")),
  }));
}
