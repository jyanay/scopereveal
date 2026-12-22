# ScopeReveal · SQL access review

Compare two Postgres or Supabase SQL revisions. See which modeled operations gain or lose access and which comparisons remain unresolved. [Compare SQL without an account](https://scopereveal.io/compare/) or [run the catalog in your browser](https://scopereveal.io/demos/#loss).

[npm client](https://www.npmjs.com/package/rls-verify) · [GitHub Marketplace](https://github.com/marketplace/actions/scopereveal-sql-access-review) · [Codex, Claude Code and Cursor setup](https://scopereveal.io/docs/agents/)

## Run the demo

With Node.js 20 or newer, run this from any directory.

```sh
npx --yes https://scopereveal.io/downloads/rls-verify-0.2.1.tgz demo
```

The demo sends only two built-in SQL snapshots to ScopeReveal. A reader loses access to the summer catalog after a helper changes. No database or project files are needed. The demo exits successfully only when the hosted check confirms the expected loss.

Hosted comparisons use separate paths for demo, CLI, MCP and GitHub Action calls. Aggregate counts can include automation. There is no installation ID. Dry runs and local verifier requests stay off the hosted service.

## Try a migration

With Node.js 20 or newer, run the first command anywhere. The next two use this repository’s public examples. Preview the payload locally before sending the synthetic SQL to scopereveal.io.

```sh
npx --yes https://scopereveal.io/downloads/rls-verify-0.2.1.tgz --version
npx --yes https://scopereveal.io/downloads/rls-verify-0.2.1.tgz diff examples/base.sql examples/head.sql --dry-run-payload --fail-on-incomplete
npx --yes https://scopereveal.io/downloads/rls-verify-0.2.1.tgz diff examples/base.sql examples/head.sql --hosted --fail-on-incomplete
```

Both files contain the same policy. A helper changed. Look for a loss of authenticated SELECT access to the summer issue. Reverse the files to see access gained. Use complete, ordered snapshots on each side. For two migration directories, give their paths in place of the filenames.

## Install the client

```sh
npm install -g https://scopereveal.io/downloads/rls-verify-0.2.1.tgz
rls-verify diff before/ after/ --dry-run-payload --fail-on-incomplete
rls-verify diff before/ after/ --hosted --fail-on-incomplete --json
```

The default verifier runs at 127.0.0.1:8787 and must be supplied separately. The free hosted service supports **static diff only** and accepts up to 128 KiB of JSON per request. It cannot run Lean proofs, verify a live database or guarantee application behaviour. The local agent and CLI can use a separately configured verifier for other features. This repository contains the client only.

The gate returns 0 when checks pass, 1 for review, 2 for errors or missing required evidence and 3 for incomplete coverage in strict mode. Read `semantic_diff.policy_changes`, `semantic_diff.comparisons` and `semantic_diff.scope_limits`. A nonblocking loss can still break an application. No reported change does not establish equivalence.

## What leaves your machine

Use only public or sanitized migrations you have permission to transmit. Hosted mode sends filenames, SQL and relevant project settings over HTTPS to scopereveal.io. Directory scans omit seeds named seed.sql, down migrations named *.down.sql and some standalone inserts. SQL literals, function bodies, comments, passwords and tokens can remain. An explicit config file is sent as written. Inspect the dry run privately, outside CI logs. The service processes inputs in memory without intentionally saving SQL, and the hosting provider can log request metadata. [Data handling and limits](https://scopereveal.io/docs/privacy/).

## GitHub Action

Copy [the example workflow](examples/review.yml) after reviewing the upload scope. Use full Git history, a read-only token, a trusted action version and committed SQL. Pin the action to a reviewed commit for production use.

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
    persist-credentials: false
- uses: jyanay/scopereveal@v0.2.1
  with:
    migrations-path: supabase/migrations
    send-sql: 'true'
    fail-on-incomplete: 'true'
```

The Action reads the two PR commits from Git and sends the selected SQL directory from both. It excludes *.down.sql and seed.sql and sorts names naturally. It does not apply project or platform settings. Use the CLI for those settings. For another event, provide full base-sha and head-sha values. The job summary shows counts only. Never enable automatic transmission on repositories where migrations might contain private data.

## Coding agents

Install [the skill](skills/scopereveal/SKILL.md) in your agent's skill directory. To register the stdio server, install the client above, launch from the intended workspace and use the following MCP configuration. Set RLS_VERIFY_WORKSPACE_ROOT to a single absolute project directory if the client launches elsewhere.

```json
{"mcpServers":{"scopereveal":{"command":"rls-verify","args":["mcp","--hosted"]}}}
```

The hosted tool is `rls_verify_diff` with `base_path`, `head_path` and optional `fail_on_incomplete`. Require approval before file transmission. The tool returns `review_gate` separately from `policy_coverage`. Calls require two paths inside the workspace. Review [the integration guide](https://scopereveal.io/docs/agents/) for a worked example.
