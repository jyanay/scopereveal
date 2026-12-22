import {execFileSync} from 'node:child_process';
import {appendFileSync, readFileSync} from 'node:fs';
import {diffFiles, computeDiffExitCode, HOSTED_API_URL, comparisonCoverage} from './src/client.mjs';
import {sanitizeDdlOnly, naturalCompare} from './src/ddl_extract.mjs';

const input = name => process.env['INPUT_' + name.toUpperCase()] || '';
function git(...args) {
  return execFileSync('git', args, {encoding:'utf8', stdio:['ignore','pipe','pipe'],maxBuffer:1024*1024});
}

function snapshot(sha, dir) {
  if (!/^[a-f0-9]{40}$/.test(sha)) throw Error('Missing commit');
  const paths = git('ls-tree','-r','-z',sha,'--',dir+'/').split('\0').filter(Boolean);
  const files = [];
  for (const entry of paths) {
    const name = entry.slice(entry.indexOf('\t')+1);
    if (!/^100(644|755) blob /.test(entry)) throw Error('Unexpected Git object');
    if (!name.endsWith('.sql') || /(?:^|\/)seed\.sql$|\.down\.sql$/.test(name)) continue;
    files.push({name:name.slice(dir.length+1),sql:sanitizeDdlOnly(git('show',sha+':'+name))});
  }
  if (!files.length) throw Error('No SQL');
  return files.sort((a,b)=>naturalCompare(a.name,b.name));
}
try {
  if (input('send-sql') !== 'true') throw Error('No consent');
  const dir = input('migrations-path') || 'supabase/migrations';
  if (!/^[\w-]+(?:\/[\w.-]+)*$/.test(dir) || dir.split('/').some(s=>s==='..'||s==='.')) throw Error('Directory');
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH,'utf8'));
  const baseFiles = snapshot(input('base-sha') || event.pull_request?.base.sha,dir);
  const headFiles = snapshot(input('head-sha') || event.pull_request?.head.sha || git('rev-parse','HEAD').trim(),dir);
  const strict = input('fail-on-incomplete') !== 'false';
  const result = await diffFiles({channel:"action",apiUrl:HOSTED_API_URL, apiKey:null, baseFiles,headFiles,failOnIncomplete:strict});
  const sem = result.semantic_diff;
  const {gained,lost,incomplete} = sem.access_summary;
  if (![gained,lost,incomplete].every(n=>Number.isSafeInteger(n)&&n>=0)) throw Error('Missing summary');
  const code=computeDiffExitCode(result,false,null,strict);
  const summary = ['## ScopeReveal · '+['Gate passed','Review required','No verdict','Incomplete'][code],
    'SQL-only comparison · '+comparisonCoverage(sem)+' coverage',
    'Access gained: '+gained+' · Lost: '+lost+' · Incomplete comparisons: '+incomplete,
    'Check any losses against expected behaviour. Use the CLI for details.'].join('\n\n');
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY,summary+'\n');
  process.exitCode=code;
} catch {
  console.error('No review. Check send-sql consent, full Git history, migration paths, service availability and the 128 KiB request limit.');
  process.exitCode=2;
}
