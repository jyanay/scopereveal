import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawnSync} from 'node:child_process';
import {handleJsonRpcMessage} from '../src/mcp_server.mjs';
import {HOSTED_API_URL} from '../src/client.mjs';

test('Inspect both catalog revisions locally', () => {
  const run=spawnSync(process.execPath,['bin/rls-verify.mjs','diff','examples/base.sql','examples/head.sql',
    '--api-url','http://127.0.0.1:1','--dry-run-payload','--fail-on-incomplete'],{encoding:'utf8'});
  assert.equal(run.status,0);
  const data=JSON.parse(run.stdout);
  assert.equal(data.fail_on_incomplete,true);
  assert.equal(data.base_files.length,1);
  assert.equal(data.head_files.length,1);
  assert.match(data.head_files[0].sql,/CREATE OR REPLACE FUNCTION/);
});

test('Public MCP exposes only the hosted comparison', async () => {
  const ctx={apiUrl:HOSTED_API_URL};
  const msg={method:'tools/list',id:1,jsonrpc:'2.0'};
  const answer=await handleJsonRpcMessage(msg,ctx);
  assert.deepEqual(answer.result.tools.map(t=>t.name),['rls_verify_diff']);
  assert.equal(answer.result.tools[0].inputSchema.properties.prove,undefined);
  const blocked=await handleJsonRpcMessage({...msg,method:'tools/call',params:{name:'rls_verify_directory',arguments:{}}},ctx);
  assert.ok(blocked.error);
});

test('Action refuses to transmit without consent',()=>{
  const run=spawnSync(process.execPath,['action.mjs'],{env:{PATH:process.env.PATH},encoding:'utf8'});
  assert.equal(run.status,2);
  assert.match(run.stderr,/consent/);
});
