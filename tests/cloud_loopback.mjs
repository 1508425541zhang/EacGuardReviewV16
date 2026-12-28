// Run from verify_sdk.cmd with vcvars64, cjson.obj and fresh cloud-fixtures.
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { testCli } from './moderation_cli.mjs';
import { testOpsCli } from './ops_cli.mjs';

const root = fs.realpathSync(fileURLToPath(new URL('../', import.meta.url)));
const verify = path.join(root, '.verify');
const fixtures = path.join(verify, 'cloud-fixtures');
const host = '127.0.0.1';
const runtime = [
  'server.mjs', 'http_selftest.mjs', 'heuristic_engine.mjs', 'feature_summary.mjs',
  'feature_catalog.json', 'policy.json', 'policy_baseline.json',
  'tpm2_quote.mjs', 'tpm2_quote_testkit.mjs','diagnostics.mjs','moderation.mjs','moderation_db.mjs',
  'engine_context.mjs','operations.mjs','live_metrics.mjs','dual_engine.mjs','lab_bridge.mjs',
  'review_store.mjs','review.html','review.js','review.css',
  'lab_schema.mjs','labv9_worker.py','play_schema.mjs','play_input.mjs','play_analysis.mjs','play_model.json',
  'range_lab.mjs','range_judgment.mjs','evaluation_export.mjs','eval_features.mjs','automatic_response.mjs'
];

function requireLocalDir(dir) {
  if (!fs.lstatSync(dir).isDirectory() || fs.realpathSync(dir) !== dir)
    throw new Error('Unexpected directory or link');
}

function prepare(dir) {
  const cloud = path.join(root, 'cloud');
  requireLocalDir(cloud);
  const sdk = path.join(root, 'sdk', 'cloud');
  requireLocalDir(sdk);
  function copy(source, name) {
    const src = path.join(source, name);
    if (!fs.lstatSync(src).isFile()) throw new Error('Expected a regular file');
    fs.copyFileSync(src, path.join(dir, name), fs.constants.COPYFILE_EXCL);
  }
  for (const name of runtime) copy(cloud, name);
  copy(sdk, 'eac_guard_cloud_sdk.cpp');
  copy(sdk, 'eac_guard_cloud_sdk.h');
  copy(sdk, 'diagnostics.inl');
  copy(sdk, 'moderation.inl');
  copy(sdk, 'operations.inl');
  copy(sdk, 'relations.inl');
  copy(sdk, 'gameplay.inl');
  copy(sdk, 'play_input.hpp');
  copy(path.join(root,'tests'),'play_http.mjs');
  copy(path.join(root,'tests'),'reviews_http.mjs');
  copy(path.join(root,'tests'),'auto_http.mjs');
  copy(path.join(root,'tests'),'play_cases.mjs');
  copy(path.join(root,'tests'),'relations_http.mjs');
  copy(path.join(root,'tests'),'relations_schema.mjs');
  copy(path.join(root,'tests'),'ops_http.mjs');
  copy(path.join(root, 'tests'), 'moderation_http.mjs');
  copy(path.join(root, 'tests'), 'diagnostics_http.mjs');
  copy(path.join(root, 'tests'), 'native_loopback.cpp');
  copy(path.join(root,'game'),'game_session.hpp');
  copy(path.join(root,'game'),'game_session.cpp');
  copy(path.join(root,'game'),'range_relations.hpp');
  copy(path.join(root,'game'),'driver_status.hpp');
  copy(path.join(root,'tests'),'range_relations.cpp');
  copy(path.join(root,'tools'),'receipt.hpp');
  copy(path.join(root,'tests'),'game_loopback.cpp');
  copy(path.join(root, 'tests'), 'cloud_json_smoke.cpp');
  const header = ['#pragma once', '#define EG_CLOUD_UPLOAD_KEY_ID 1u'];
  const keys = path.join(dir, 'keys');
  fs.mkdirSync(keys, { mode: 0o700 });
  for (const role of ['upload', 'policy']) {
    const pair = generateKeyPairSync('rsa', { modulusLength: 3072 });
    const { n, e } = pair.publicKey.export({ format: 'jwk' });
    for (const [field, bytes] of [['MODULUS', n], ['EXPONENT', e]]) {
      const name = 'EG_CLOUD_' + role.toUpperCase() + '_' + field + '_B64';
      header.push('#define ' + name + ' "' + Buffer.from(bytes, 'base64url').toString('base64') + '"');
    }
    for (const [part, key, type] of [
      ['public', pair.publicKey, 'spki'], ['private', pair.privateKey, 'pkcs8']
    ]) {
      fs.writeFileSync(path.join(keys, role + '_' + part + '.pem'),
        key.export({ format: 'pem', type }), { mode: 0o600, flag: 'wx' });
    }
  }
  fs.writeFileSync(path.join(dir, 'eg_cloud_public_keys.h'), header.join('\n') + '\n',
    { mode: 0o600, flag: 'wx' });
  // http_selftest creates additional loopback servers for synthetic TPM tests.
  // They normally stop in its finally block. Stop them on interrupted runs too.
  fs.writeFileSync(path.join(dir, 'live'), '', { flag: 'wx' });
  fs.writeFileSync(path.join(dir, 'watch.mjs'), [
    "import { existsSync } from 'node:fs';",
    "const marker = new URL('./live', import.meta.url);",
    'setInterval(() => { if (!existsSync(marker)) process.exit(125); }, 100).unref();',
    'setTimeout(() => process.exit(124), 120000).unref();'
  ].join('\n'), { flag: 'wx' });
}

async function freePort() {
  const probe = net.createServer();
  probe.listen(0, host);
  await once(probe, 'listening');
  const port = probe.address().port;
  await new Promise(resolve => probe.close(resolve));
  return port;
}

async function run(dir) {
  const port = await freePort();
  const base = 'http://' + host + ':' + port;
  // No inherited credentials, proxies, NODE_OPTIONS, TLS settings or test URL.
  const env = {
    EG_HOST: host, EG_PORT: String(port), EG_TEST_URL: base, EG_V7_FIXTURES: fixtures, EG_V14_CHECK:'1',
    EG_CLOUD_USERS:JSON.stringify({dev:'dev-pass',v9other:{password:'other-pass',player_id:'v9+other'}}),
    EG_CLOUD_MODERATION_DB:path.join(dir,'synthetic-moderation.sqlite'),
    EG_CLOUD_PERSIST_LEGACY_BANS:'1',
    EG_CLOUD_MODERATOR_TOKEN: randomBytes(32).toString('hex'),
    EG_CLOUD_AUDITOR_TOKEN: randomBytes(32).toString('hex'),
    TEMP: dir, TMP: dir, TMPDIR: dir, NODE_OPTIONS: '--import=./watch.mjs'
  };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  if (process.argv.includes('--labv9')) {
    for (const key of ['EG_LABV9_ROOT','EG_LABV9_PYTHON','EG_LABV9_DEPS','TEMP','TMP','LOCALAPPDATA','USERPROFILE'])
      if (process.env[key]) env[key]=process.env[key];
    if (!env.EG_LABV9_ROOT || !env.EG_LABV9_PYTHON) throw new Error('LabV9 config missing');
    env.EG_LABV9_PRELOAD='1';
  }
  env.EG_CLOUD_STAFF=JSON.stringify(['supervisor','operator','analyst','auditor','peer'].map(id=>{
    const token=randomBytes(32).toString('hex');
    env['EG_TEST_'+id.toUpperCase()]=token;
    return {id:'staff-'+id,role:id==='peer' ? 'supervisor' : id,token};
  }));
  const children = [];
  let interrupted = false;
  const cancel = () => {
    interrupted = true;
    for (const { proc } of children) {
      if (proc.exitCode === null && proc.signalCode === null) proc.kill();
    }
  };
  function launch(args, onLine, executable = process.execPath, childEnv = env) {
    const proc = spawn(executable, args, {
      cwd: dir, env: childEnv, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore']
    });
    const done = new Promise(resolve => {
      proc.once('error', () => resolve(-1));
      proc.once('close', code => resolve(code === null ? -1 : code));
    });
    children.push({ proc, done });
    createInterface({ input: proc.stdout, crlfDelay: Infinity }).on('line', onLine);
    return done;
  }
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  const timeout = setTimeout(cancel, 150000);
  try {
    const obj = path.join(verify, 'cjson.obj');
    if (!fs.lstatSync(obj).isFile()) throw new Error('Missing cJSON object');
    const compilerEnv = { SystemRoot: env.SystemRoot, TEMP: dir, TMP: dir };
    for (const name of ['PATH', 'INCLUDE', 'LIB', 'LIBPATH'])
      if (process.env[name]) compilerEnv[name] = process.env[name];
    const errors = new Set();
    // Copying the SDK into the scratch directory resolves its quoted key header
    // there. Only device declarations are needed, never a local SDK object.
    const compiled = await launch([
      '/nologo', '/W4', '/WX', '/utf-8', '/std:c++17', '/EHsc', '/Gy', '/O2',
      '/I' + path.join(root, 'src'), '/I' + path.join(root, 'sdk', 'local'),
      '/I' + path.join(root, 'sdk', 'cloud', 'cjson'),
      'native_loopback.cpp', obj, '/Fe:native_loopback.exe', '/link', '/OPT:REF'
    ], line => {
      const diagnostic = line.match(/\b(?:C|D|LNK)\d{4}\b/);
      if (diagnostic && diagnostic[0]==='LNK2019')
        console.error('Missing SDK symbol', (line.match(/\b(?:EgLocal|EgCloud|WinHttp|BCrypt|Crypt|cJSON_)\w+/g) || []).join(' '));
      if (diagnostic) errors.add(diagnostic[0] + (line.match(/\(\d+(?:,\d+)?\)/)?.[0] ?? ''));
    }, 'cl.exe', compilerEnv);
    if (compiled !== 0 || interrupted) {
      console.error('FAIL V9 native SDK build ' + compiled + ' ' + [...errors].join(' '));
      throw new Error('Native build failed');
    }
    let listening = false;
    const hostCompiled=await launch([
      '/nologo','/W4','/WX','/utf-8','/std:c++17','/EHsc','/Gy','/O2',
      '/I'+path.join(root,'src'),'/I'+path.join(root,'sdk','local'),
      '/I'+path.join(root,'sdk','cloud','cjson'),
      'game_loopback.cpp','game_session.cpp',obj,'/Fe:game_loopback.exe','/link','/OPT:REF'
    ],line=>{ if (/\b(?:C|D|LNK)\d{4}\b/.test(line)) console.log(line.slice(0,240)); },'cl.exe',compilerEnv);
    if (hostCompiled!==0 || interrupted) throw new Error('Game worker build failed');
    const evalFile=path.join(dir,'temporary-synthetic-evaluation.jsonl');
    const service = launch(['server.mjs'], line => {
      if (line === '[eacguard-cloud] listening on ' + base) listening = true;
    },process.execPath,{...env,EG_CLOUD_EVAL_FILE:evalFile,EG_CLOUD_EVAL_KEY:randomBytes(32).toString('hex')});
    // Only send requests after this exact child confirms it bound the port.
    for (let i = 0; i < 150 && !listening && !interrupted; ++i) {
      if (await Promise.race([service.then(() => true), delay(50, false)])) break;
    }
    if (!listening || interrupted) throw new Error('Local service unavailable');
    await testCli(env,dir,base);
    await testOpsCli(env,dir,base);
    const native = launch([String(port)], () => {}, path.join(dir, 'native_loopback.exe'));
    const status = await Promise.race([native, service.then(() => -1)]);
    if (interrupted || status !== 0) {
      console.error('FAIL V9 native SDK loopback step ' + status);
      throw new Error('Native loopback failed');
    }
    console.log('PASS V7 native SDK seals, posts and verifies the same receipt, 2 restored rows and 14 features');
    console.log('PASS V7 native SDK performs one attempt each for HTTP 400 and 409');
    console.log('PASS V8 native WinHTTP: 15 encrypted group combinations, retry, receipt list, summary, deletion, task views');
    console.log('PASS V9 native WinHTTP: 10 moderation APIs, preview, idempotency, observation, challenge and revocation');
    console.log('PASS V10 native SDK: 15 operations and page metrics calls, local counters never uploaded');
    console.log('PASS V11 native SDK: encrypted relation submission, query, deletion and engine status');
    console.log('PASS V12 native SDK: encrypted gameplay frames, strict ten-action ceiling, summary and deletion');
    for (const [asset,mime] of [['/review','text/html'],['/review.js','text/javascript'],['/review.css','text/css']]) {
      const r=await fetch(base+asset,{redirect:'error'});
      if (!r.ok || !r.headers.get('content-type')?.startsWith(mime) ||
          !r.headers.get('content-security-policy')?.includes("frame-ancestors 'none'") ||
          (await r.text()).length<100) throw new Error('Review assets unavailable');
    }
    let passed = 0, failed = 0, ok = false;
    const suite = launch(['http_selftest.mjs', base], line => {
      if (line === 'HTTP SELFTEST OK') ok = true;
      if (line.startsWith('PASS ')) ++passed;
      if (line.startsWith('FAIL ')) ++failed;
      if (/^PASS V(?:[789]|10|11|12|13|14)/.test(line) || line.startsWith('FAIL '))
        console.log(line.split(' :: ', 1)[0].slice(0, 180));
    });
    const code = await Promise.race([suite, service.then(() => -1)]);
    console.log('Local HTTP checks passed=' + passed + ' failed=' + failed);
    if (interrupted || code !== 0 || failed || !passed || !ok) throw new Error('HTTP checks failed');
    const stats=async()=> (await (await fetch(base+'/v1/admin/ops/engine',{redirect:'error',
      headers:{Authorization:'Bearer '+env.EG_TEST_SUPERVISOR}})).json()).engine;
    const before=await stats();
    const game=await launch([],line=>{if (/^(?:PASS )?V1[34] /.test(line)) console.log(line);},
      path.join(dir,'game_loopback.exe'),{SystemRoot:env.SystemRoot,TEMP:dir,TMP:dir,
      EG_GAME_URL:base,EG_GAME_USER:'dev',EG_GAME_PASSWORD:'dev-pass',EG_GAME_DRIVER:'1',EG_GAME_TPM:'1',EG_GAME_METRICS:'1'});
    if (game!==0) throw new Error('Game worker loopback step '+game);
    const after=await stats();
    const rows=fs.readFileSync(evalFile,'utf8').trim().split('\n').map(line=>JSON.parse(line));
    if (before.evaluation.written!==2 || after.evaluation.written!==2 || rows.length!==2 ||
        rows[0].subject!==rows[1].subject || rows[0].sample===rows[1].sample ||
        rows.some(r=>Object.keys(r).sort().join(',')!=='consent,features,sample,schema,source,subject'))
      throw new Error('Evaluation export isolation failed');
    console.log('PASS V14 study opt-in saved two synthetic aggregates, ordinary sessions saved none');
    const delta=(key,name)=>after[key][name]-before[key][name];
    const predictions=delta('range','predictions'),judgments=delta('judgment','evaluated');
    if (delta('automatic','suspensions')!==1) throw new Error('Native moderation chain incomplete');
    console.log('V14 game graphs='+delta('range','submitted')+' ready='+predictions+' judgments='+judgments);
    if (delta('range','submitted')!==3 || delta('range','callback_errors') ||
        (env.EG_LABV9_ROOT ? predictions!==3 || judgments!==3 : delta('range','disabled')!==3))
      throw new Error('Game-model integration mismatch');
    console.log('PASS V14 '+(env.EG_LABV9_ROOT?'three real LabV9 inferences and three joint decisions':'disabled worker isolated from game input'));
  } finally {
    clearTimeout(timeout);
    process.off('SIGINT', cancel);
    process.off('SIGTERM', cancel);
    cancel();
    await Promise.all(children.map(child => child.done));
  }
}

async function main() {
  if (Number(process.versions.node.split('.')[0]) < 24) throw new Error('Node 24 required');
  requireLocalDir(verify);
  requireLocalDir(fixtures);
  const dir = fs.mkdtempSync(path.join(verify, 'loopback-'));
  try {
    requireLocalDir(dir);
    prepare(dir);
    await run(dir);
  } finally {
    // Do not remove an existing directory, a link, the fixtures, or .verify.
    requireLocalDir(verify);
    requireLocalDir(dir);
    if (path.dirname(dir) !== verify || !/^loopback-[a-zA-Z0-9]{6}$/.test(path.basename(dir)))
      throw new Error('Cleanup scope mismatch');
    fs.rmSync(path.join(dir, 'live'), { force: true });
    await delay(250);
    fs.rmSync(dir, { recursive: true, maxRetries: 5, retryDelay: 100 });
  }
  console.log('HTTP SELFTEST OK (loopback, disposable keys, scratch removed)');
}

main().catch(err => {
  // Node errors can carry report bodies or environment values. Log no payload.
  const code = typeof err?.code === 'string' && /^[A-Z0-9_]+$/.test(err.code) ? err.code : 'CHECK_FAILED';
  console.error('Local HTTP selftest failed [' + code + ']');
  process.exitCode = 1;
});
