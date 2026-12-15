#!/usr/bin/env node
import { runCli } from "../src/cli.mjs";

try {
  const code = await runCli(process.argv.slice(2));
  process.exitCode = code;
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`rls-verify: fatal error: ${message}\n`);
  process.exitCode = 2;
}
