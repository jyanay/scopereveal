import fs from "node:fs";
import path from "node:path";
// Vendored distribution of smol-toml 1.9.1. License in vendor/smol-toml/.
import { parse } from "./vendor/smol-toml/parse.js";

import { stringify } from "./vendor/smol-toml/stringify.js";

function projectFields(value, keys) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid rls-verify.toml section");
  return Object.fromEntries(keys.filter(key => Object.hasOwn(value, key)).map(key => [key, value[key]]));
}

export function projectConfig(target, workspaceRoot) {
  const canonical = fs.realpathSync(target);
  let dir = fs.statSync(canonical).isDirectory() ? canonical : path.dirname(canonical);
  const boundary = workspaceRoot ? fs.realpathSync(workspaceRoot) : null;
  while (true) {
    const file = path.join(dir, "rls-verify.toml");
    if (fs.existsSync(file)) {
      if (fs.realpathSync(file) !== file) throw new Error("Refusing symlinked project config");
      const config = parse(fs.readFileSync(file, "utf8"));
      const projected = {};
      if (config.review) projected.review = projectFields(config.review, ["migrations_path"]);
      if (config.tables) {
        projected.tables = Object.fromEntries(Object.entries(config.tables).map(([name, settings]) =>
          [name, projectFields(settings, ["public_read", "tenant_column", "protected_columns"])]));
      }
      if (config.ignore) projected.ignore = config.ignore.map(item => projectFields(item, ["rule", "table", "command", "role"]));
      if (config.invariants) projected.invariants = config.invariants.map(item => projectFields(item,
        ["name", "kind", "table", "roles", "commands", "where", "must_satisfy", "columns", "severity"]));
      return stringify(projected);
    }
    if (dir === boundary || fs.existsSync(path.join(dir, ".git")) || dir === path.dirname(dir)) return null;
    dir = path.dirname(dir);
  }
}

const fields = {
  api: ["enabled", "schemas", "extra_search_path"],
  auth: ["enable_anonymous_sign_ins", "enable_signup"],
  db: ["major_version"],
  realtime: ["enabled"],
  storage: ["enabled"],
};

export function platformConfig(target, workspaceRoot) {
  const canonical = fs.realpathSync(target);
  let dir = fs.statSync(canonical).isDirectory() ? canonical : path.dirname(canonical);
  const boundary = workspaceRoot ? fs.realpathSync(workspaceRoot) : null;
  for (let depth = 0; depth <= 5; depth++) {
    const candidates = [path.join(dir, "supabase", "config.toml")];
    if (!depth || path.basename(dir) === "supabase") candidates.unshift(path.join(dir, "config.toml"));
    for (const file of candidates) {
      if (!fs.existsSync(file)) continue;
      if (fs.realpathSync(file) !== file) throw new Error("Refusing symlinked Supabase config");
      let config;
      try {
        config = parse(fs.readFileSync(file, "utf8"));
      } catch {
        throw new Error("Cannot parse Supabase config: " + file);
      }
      const projected = {};
      for (const [section, keys] of Object.entries(fields)) {
        if (Object.hasOwn(config, section) && (typeof config[section] !== "object" || Array.isArray(config[section]))) {
          throw new Error("Invalid Supabase config section: " + section);
        }
        for (const key of keys) {
          if (!Object.hasOwn(config[section] ?? {}, key)) continue;
          const value = config[section][key];
          const valid = key === "major_version" ? Number.isInteger(value) :
            ["schemas", "extra_search_path"].includes(key) ? Array.isArray(value) && value.every(v => typeof v === "string") :
            typeof value === "boolean";
          if (!valid) throw new Error("Invalid Supabase setting: " + section + "." + key);
          (projected[section] ??= {})[key] = value;
        }
      }
      return projected;
    }
    if (dir === boundary || fs.existsSync(path.join(dir, ".git")) || dir === path.dirname(dir)) break;
    dir = path.dirname(dir);
  }
  return null;
}
