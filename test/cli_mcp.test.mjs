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

import {runCli} from '../src/cli.mjs';
import {diffFiles} from '../src/client.mjs';

test('demo accepts no input, ignores local configuration and checks the result',async()=>{
  const requests=[];
  let coverage='complete';
  const output={write(){}};
  const options={stdout:output,stderr:output,env:{RLS_VERIFY_API_KEY:'private',RLS_VERIFY_API_URL:'http://localhost'},
    fetchImpl:async(url,opts)=>{
      requests.push({url,opts});
      return Response.json({semantic_diff:{
        comparison_coverage:'complete',comparisons:[{table:'public.catalog',role:'authenticated',
          command:'select',directions:['narrowed'],coverage:'complete',changed_helpers:['public.in_current_catalog'],reasons:[]}],
        access_summary:{coverage,lost:1,gained:0,incomplete:0}
      }});
    }};
  assert.equal(await runCli(['demo','secret.sql'],options),2);
  assert.equal(requests.length,0);
  assert.equal(await runCli(['demo'],options),0);
  assert.equal(requests.length,1);
  assert.equal(requests[0].url,HOSTED_API_URL+'/api/diff-demo');
  assert.doesNotMatch(JSON.stringify(requests),/private/);
  assert.match(JSON.parse(requests[0].opts.body).head_files[0].sql,/public.catalog/);
  coverage='partial';
  assert.equal(await runCli(['demo'],options),3);
});

test('comparison paths distinguish hosted clients while preserving custom servers',async()=>{
  for(const channel of ['cli','mcp','action','demo']){
    for(const [apiUrl,env,path] of [[HOSTED_API_URL,{},'/api/diff-'+channel],
        [HOSTED_API_URL,{SCOPEREVEAL_INTERNAL_TEST:'1'},'/api/diff-internal'],
        ['http://localhost:8787',{},'/api/diff']]){
      let sent;
      await diffFiles({channel,apiUrl,env,baseFiles:[],headFiles:[],fetchImpl:async url=>{
        sent=url;return Response.json({});
      }});
      assert.equal(sent,apiUrl+path);
    }
  }
});
