// Windows, Node 24, PowerShell and VS 2022. Run with --check for a headless test.
import {spawn} from 'node:child_process';
import {generateKeyPairSync, randomBytes} from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';

const options = process.argv.slice(2);
const check = options.includes('--check');
const requireLab = options.includes('--labv9');
const disableLab = options.includes('--no-labv9');
const host = '127.0.0.1';
const prefix = 'eg14-tideline-';
const source = path.resolve(fileURLToPath(new URL('../', import.meta.url)));
const webFiles = [
  'server.mjs','heuristic_engine.mjs','engine_context.mjs','feature_summary.mjs','feature_catalog.json',
  'policy.json','policy_baseline.json','tpm2_quote.mjs','diagnostics.mjs','moderation.mjs','moderation_db.mjs',
  'operations.mjs','live_metrics.mjs','dual_engine.mjs','lab_bridge.mjs','lab_schema.mjs','review_store.mjs',
  'automatic_response.mjs','range_lab.mjs','range_judgment.mjs','eval_features.mjs','evaluation_export.mjs',
  'review.html','review.css','review.js','play_schema.mjs','play_input.mjs','play_analysis.mjs','play_model.json'
];
const buildFiles = [
  'tools/stage_game_build.ps1','build_sdk.cmd','src/eac_guard_ioctl.h',
  'game/integrity16.hpp','game/integrity16.cpp','tools/New-GameManifest.ps1',
  'game/range.cpp','game/game_session.cpp','game/game_session.hpp','game/attestation.cpp',
  'game/driver_status.hpp','game/range_relations.hpp','DRIVER-V14.md',
  'tools/eac_guard_cloud_agent.cpp','tools/collect_session.inl','tools/receipt.hpp','tools/tpm_quote.cpp',
  'sdk/local/eac_guard_local_sdk.cpp','sdk/local/eac_guard_local_sdk.h',
  'sdk/cloud/eac_guard_cloud_sdk.cpp','sdk/cloud/eac_guard_cloud_sdk.h',
  'sdk/cloud/diagnostics.inl','sdk/cloud/moderation.inl','sdk/cloud/operations.inl',
  'sdk/cloud/relations.inl','sdk/cloud/gameplay.inl','sdk/cloud/play_input.hpp',
  'sdk/cloud/cjson/cJSON.c','sdk/cloud/cjson/cJSON.h','sdk/cloud/cjson/LICENSE'
];

class DemoError extends Error {}
function expect(ok, message) {
  if (!ok) throw new DemoError(message);
}
const nonce = () => randomBytes(32).toString('hex');
const same = (a,b) => a.toLowerCase() === b.toLowerCase();
function local(name) {
  expect(typeof name === 'string' && /^[a-z]:[\\/]/i.test(name) && !name.slice(2).includes(':'),
    '需要本地 Windows 路径。');
  const absolute = path.resolve(name);
  const parsed = path.parse(absolute);
  let current = parsed.root;
  for (const segment of absolute.slice(current.length).split(path.sep)) {
    current = path.join(current,segment);
    expect(!fs.lstatSync(current).isSymbolicLink(),'演示目录和依赖不能使用链接。');
  }
  const real = fs.realpathSync.native(absolute);
  expect(same(absolute,real),'检测到路径重定向。');
  return real;
}
function copyFiles(from, to, names) {
  for (const name of names) {
    const input = local(path.join(from,name));
    const stat = fs.lstatSync(input);
    expect(stat.isFile() && stat.nlink === 1,'演示依赖必须是普通文件。');
    const output = path.join(to,name);
    fs.mkdirSync(path.dirname(output), {recursive:true,mode:0o700});
    if (name === 'sdk/cloud/eac_guard_cloud_sdk.cpp') {
      // A system proxy must never be used for this disposable loopback client.
      const text = fs.readFileSync(input,'utf8');
      const before = 'WinHttpOpen(L"EacGuardCloudSDK/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,';
      expect(text.split(before).length === 2,'SDK 代理设置已变更，已停止构建。');
      const after = before.replace('DEFAULT_PROXY','NO_PROXY');
      fs.writeFileSync(output,text.replace(before,after),{flag:'wx'});
    } else if (check && name==='game/range.cpp') {
      fs.writeFileSync(output,'#define EG14_DEMO_CHECK\n'+fs.readFileSync(input,'utf8').replace(/^\uFEFF/,''),{flag:'wx'});
    } else fs.copyFileSync(input,output,fs.constants.COPYFILE_EXCL);
  }
}

// Keep LabV9 paths in the loopback service only. Check its configured inputs
// before building. The existing worker validates hashes and loads on first use.
function labEnvironment() {
  if (disableLab) return {};
  const {EG_LABV9_ROOT:root,EG_LABV9_PYTHON:python,EG_LABV9_DEPS:deps} = process.env;
  try {
    const config = {EG_LABV9_ROOT:local(root),EG_LABV9_PYTHON:local(python)};
    expect(fs.statSync(config.EG_LABV9_PYTHON).isFile() && /\.exe$/i.test(python),'Python 路径无效。');
    const worker = fs.statSync(local(path.join(source,'cloud/labv9_worker.py')));
    expect(worker.isFile() && worker.size>0 && worker.nlink===1,'LabV9 工作进程脚本不可用。');
    if (deps) {
      config.EG_LABV9_DEPS = local(deps);
      expect(fs.statSync(config.EG_LABV9_DEPS).isDirectory(),'Python 依赖目录无效。');
    }
    for (const file of ['EacGuardLabV9/match9.py','EacGuardLabV9/out/m01/match.pt',
      'EacGuardLabV9/out/m01/choice.json','EacGuardLabV9/out/m01/lock.json','EacGuardLabV9/out/a01/local.pt',
      'EacGuardLabV8/out/local01/local.pt','EacGuardLabV7/out/run02b/dual.pt','EacGuardLabV3/out/run02/shadow.pt']) {
      const stat = fs.statSync(local(path.join(config.EG_LABV9_ROOT,file)));
      expect(stat.isFile() && stat.size>0,'缺少 LabV9 模型文件。');
    }
    return {...config,EG_LABV9_PRELOAD:'1'};
  } catch {
    if (requireLab) throw new DemoError('LabV9 配置不完整。请在当前 PowerShell 运行 .\\tools\\enable_labv9.ps1 并检查本地模型文件。');
    console.warn('未找到完整的 LabV9 本地配置，继续运行规则和行为分析。');
    return {};
  }
}

// No inherited player, cloud, proxy, device or compiler configuration.
function environment(tmp,windows) {
  const system = path.join(windows,'System32');
  return {
    SystemRoot:windows,windir:windows,SystemDrive:path.parse(windows).root.slice(0,2),
    ComSpec:path.join(system,'cmd.exe'),PATHEXT:'.COM;.EXE;.BAT;.CMD',
    Path:[path.dirname(process.execPath),system,windows,path.join(system,'WindowsPowerShell/v1.0')].join(';'),
    TMP:tmp,TEMP:tmp,TMPDIR:tmp,USERPROFILE:tmp,APPDATA:tmp,LOCALAPPDATA:tmp,
    POWERSHELL_TELEMETRY_OPTOUT:'1',POWERSHELL_UPDATECHECK:'Off',DOTNET_CLI_TELEMETRY_OPTOUT:'1',
    EG_GAME_DRIVER:'0',EG_GAME_METRICS:'0',EG_GAME_TPM:'0'
  };
}
function powershell(windows) {
  const ps7 = path.join(path.parse(windows).root,'Program Files/PowerShell/7/pwsh.exe');
  return local(fs.existsSync(ps7) ? ps7 : path.join(windows,'System32/WindowsPowerShell/v1.0/powershell.exe'));
}

const children = new Set();
let cancelled = false;
function cancel() {
  cancelled = true;
  // Let an in-progress compiler finish. Killing only its PowerShell parent
  // could leave a writer in the temporary tree during cleanup.
  for (const job of children) if (job.kind !== 'build') job.proc.kill();
}
function launch(kind,exe,args,cwd,env) {
  expect(!cancelled,'已取消。');
  const proc = spawn(exe,args,{
    cwd,env,windowsHide:kind !== 'game' || check,shell:false,
    stdio:['ignore',kind === 'server' ? 'pipe' : 'ignore','ignore']
  });
  const job = {kind,proc};
  job.done = new Promise(resolve=>{
    proc.once('error',()=>resolve(-1));
    proc.once('close',code=>resolve(code ?? -1));
  }).finally(()=>children.delete(job));
  children.add(job);
  return job;
}
async function listen(dir,env) {
  const server = launch('server',process.execPath,['server.mjs'],dir,env);
  const lines = createInterface({input:server.proc.stdout,crlfDelay:Infinity});
  let timeout;
  const ready = new Promise(resolve=>{
    timeout = setTimeout(()=>resolve(0),15000);
    lines.on('line',line=>{
      const match = /^\[eacguard-cloud\] listening on http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/.exec(line);
      if (match) resolve(Number(match[1]));
    });
  });
  const port = await Promise.race([ready,server.done.then(()=>0)]);
  clearTimeout(timeout);
  expect(port > 0 && port <= 65535,'本地服务未能在回环地址启动。');
  return {server,port};
}

function request(port,route,token) {
  // Numeric IPv4 only. No redirect handling, global agent or proxy environment.
  return new Promise((resolve,reject)=>{
    const req = http.get({host,port,path:route,agent:false,family:4,signal:AbortSignal.timeout(5000),
      headers:token ? {Authorization:'Bearer '+token} : {}},res=>{
      const chunks = [];
      let size = 0;
      res.on('data',part=>{
        size += part.length;
        if (size > 1024*1024) res.destroy(new DemoError('本地响应过大。'));
        else chunks.push(part);
      });
      res.on('error',reject);
      res.on('end',()=>res.statusCode === 200 ? resolve(Buffer.concat(chunks)) :
        reject(new DemoError('本地服务检查失败。')));
    });
    req.on('error',reject);
  });
}
async function health(dir,port,auditor,player) {
  const health = JSON.parse(await request(port,'/health'));
  expect(health.ok && health.service === 'eacguard-cloud','服务健康检查失败。');
  for (const [url,file] of [['/review','review.html'],['/review.css','review.css'],['/review.js','review.js']]) {
    const actual = await request(port,url);
    expect(actual.length && actual.equals(fs.readFileSync(path.join(dir,file))),'审查台资源不匹配。');
  }
  const actor = JSON.parse(await request(port,'/v1/admin/ops/me',auditor)).actor;
  const readonly = ['me','roles','account','audit','queue','reviews'];
  expect(actor?.role === 'auditor' && actor.players?.length === 1 && actor.players[0] === player &&
    actor.permissions?.includes('reviews') && actor.permissions.every(op=>readonly.includes(op)),
    '未能确认只读审计权限。');
  const list = JSON.parse(await request(port,'/v1/admin/ops/reviews',auditor));
  expect(Array.isArray(list.reviews),'审查台工单接口不可用。');
}

async function run(dir,windows,lab) {
  const clone = path.join(dir,'source'), cloud = path.join(dir,'cloud'), output = path.join(dir,'client');
  const pub = path.join(dir,'public'), keys = path.join(cloud,'keys');
  const env = environment(dir,windows);
  copyFiles(source,clone,buildFiles);
  copyFiles(path.join(source,'cloud'),cloud,webFiles);
  if (lab.EG_LABV9_ROOT) copyFiles(path.join(source,'cloud'),cloud,['labv9_worker.py']);
  fs.mkdirSync(pub,{mode:0o700});
  const pairs = ['upload','policy'].map(role=>{
    const {publicKey,privateKey} = generateKeyPairSync('rsa',{modulusLength:3072});
    fs.writeFileSync(path.join(pub,role+'_public.pem'),publicKey.export({type:'spki',format:'pem'}),
      {flag:'wx',mode:0o600});
    return {role,privateKey};
  });
  console.log('正在构建临时游戏副本…');
  const build = launch('build',powershell(windows),['-NoLogo','-NoProfile','-NonInteractive','-File',
    path.join(clone,'tools/stage_game_build.ps1'),'-PublicKeyDirectory',pub,'-Destination',output],clone,env);
  expect(await build.done === 0,'临时构建失败。请检查 PowerShell 脚本权限和 VS 2022 C++ 工具。');
  expect(!cancelled,'已取消。');
  const exe = local(path.join(output,'out/eac_guard_range.exe'));
  const sdk = fs.readFileSync(path.join(output,'sdk/cloud/eac_guard_cloud_sdk.cpp'),'utf8');
  expect(sdk.includes('WinHttpOpen(L"EacGuardCloudSDK/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,'),
    '演示副本没有关闭代理。');
  fs.mkdirSync(keys,{mode:0o700});
  for (const {role,privateKey} of pairs) {
    fs.writeFileSync(path.join(keys,role+'_private.pem'),privateKey.export({type:'pkcs8',format:'pem'}),
      {flag:'wx',mode:0o600});
  }
  pairs.length = 0;
  const user = 'pilot-'+nonce().slice(0,12), password = nonce(), auditor = nonce(), analyst = nonce();
  const {server,port} = await listen(cloud,{
    ...env,...lab,EG_HOST:host,EG_PORT:'0',EG_CLOUD_ADMIN_TOKEN:nonce(),EG_CLOUD_TOKENS:nonce(),
    EG_CLOUD_USERS:JSON.stringify({[user]:{password,player_id:user}}),
    EG_CLOUD_STAFF:JSON.stringify([{id:'demo-reader',role:'auditor',token:auditor,players:[user]},
      {id:'demo-analysis',role:'analyst',token:analyst,players:[user]}])
  });
  // The service has imported the two private keys. Leave no PEM on disk while playing.
  for (const role of ['upload','policy']) {
    fs.unlinkSync(path.join(keys,role+'_private.pem'));
    fs.unlinkSync(path.join(pub,role+'_public.pem'));
  }
  await health(cloud,port,auditor,user);
  const engine=async()=>JSON.parse(await request(port,'/v1/admin/ops/engine',analyst)).engine;
  if (lab.EG_LABV9_ROOT) {
    console.log('正在校验和加载 LabV9 权重。');
    const limit=Date.now()+65000;
    let state;
    do {
      state=(await engine()).state;
      if (state!=='loading') break;
      await new Promise(resolve=>setTimeout(resolve,1000));
    } while (!cancelled && Date.now()<limit);
    if (requireLab) expect(state==='ready','LabV9 加载失败，请检查权重、PyTorch 和 CUDA BF16 支持。');
    if (state==='ready') console.log('LabV9-m01 已就绪，等待本局实际观测。');
    else console.warn('LabV9 当前状态 '+state+'，规则与行为分析可用。');
  }
  const base = 'http://'+host+':'+port;
  if (!check) {
    console.log('审查台  '+base+'/review');
    console.log('本次演示的只读审计凭证  '+auditor);
    console.log('本次演示的分析员凭证（可查引擎和处理本局工单）  '+analyst);
    console.log('本次演示的会话查询账号  '+user);
    console.log('游戏默认离线。勾选本局上传并开始练习后才会登录本机服务。关闭游戏即结束演示。');
  }
  const game = launch('game',exe,check ? ['--loopback-test'] : [],path.dirname(exe),
    {...env,EG_GAME_URL:base,EG_GAME_USER:user,EG_GAME_PASSWORD:password,
      EG14_EXPECT_INFERENCE:check && requireLab?'1':'0'});
  const code = await Promise.race([game.done,server.done.then(()=>-1)]);
  const stats=await engine();
  console.log('靶场提交 '+stats.range.submitted+' 张图，完成 LabV9 推理 '+stats.range.predictions+
    ' 次，联合判定 '+stats.judgment.evaluated+' 次。');
  console.log('三视图高置信且与距离候选一致 '+stats.judgment.aligned+' 次，其他结果 '+
    stats.judgment.uncertain+' 次，优先核验 '+stats.judgment.priority_checks+' 次。');
  expect(code === 0,'游戏运行或回环服务异常退出，代码 '+code+'。');
  if (check) {
    expect(stats.range.submitted===6 && !stats.evaluation.written && !stats.automatic.suspensions,
      '靶场合成测试计数异常。');
    if (requireLab || stats.state==='ready') expect(stats.range.predictions===6 && stats.judgment.evaluated===6,
      '并非所有靶场关系图均完成推理及联合判定。');
    console.log('PASS V14 game host, 9 offscreen render/fire events, 9 encrypted batches, 6 rolling graphs.');
    if (requireLab) {
      const second=launch('game',exe,['--loopback-flagged'],path.dirname(exe),
        {...env,EG_GAME_URL:base,EG_GAME_USER:user,EG_GAME_PASSWORD:password,EG14_EXPECT_INFERENCE:'1'});
      const result=await Promise.race([second.done,server.done.then(()=>-1)]);
      const end=await engine();
      console.log('复测局来源一致 '+(end.judgment.aligned-stats.judgment.aligned)+' 次，行为提示 '+
        (end.judgment.behavior_flags-stats.judgment.behavior_flags)+' 次，快速命中提示 '+
        (end.judgment.rapid_flags-stats.judgment.rapid_flags)+' 次。');
      console.log('复测局推理 '+(end.range.predictions-stats.range.predictions)+' 次，联合判定 '+
        (end.judgment.evaluated-stats.judgment.evaluated)+' 次，优先核验 '+end.judgment.priority_checks+
        ' 次，限时停权 '+end.automatic.suspensions+' 次。');
      expect(result===0 && end.judgment.evaluated===12 && end.judgment.priority_checks===1 &&
        end.automatic.challenges===1 && !end.automatic.suspensions && !end.evaluation.written,
        '合成异常行为联合核验未达到预期，进程代码 '+result+'。');
      console.log('PASS V14 LabV9-assisted proof on flagged gameplay, no account suspension.');
    }
  }
}

async function main() {
  expect(options.every(arg=>['--check','--labv9','--no-labv9'].includes(arg)) &&
    new Set(options).size===options.length && !(requireLab && disableLab),
    '用法  node tools/local_range_demo.mjs [--check] [--labv9 | --no-labv9]');
  expect(process.platform === 'win32' && Number(process.versions.node.split('.')[0]) >= 24,
    '需要 Windows 和 Node.js 24 或更高版本。');
  const lab = labEnvironment();
  const windows = local(process.env.SystemRoot);
  const tmp = local(os.tmpdir());
  expect(same(path.parse(windows).root,path.parse(tmp).root) &&
    !tmp.toLowerCase().startsWith(source.toLowerCase()+path.sep) && !same(tmp,source),
    '请使用系统盘上的独立本地临时目录。');
  const dir = fs.mkdtempSync(path.join(tmp,prefix));
  const id = fs.lstatSync(dir,{bigint:true});
  const signals = ['SIGINT','SIGTERM','SIGHUP','SIGBREAK'];
  try {
    for (const signal of signals) process.on(signal,cancel);
    await run(dir,windows,lab);
  } finally {
    for (const {proc} of children) proc.kill();
    await Promise.allSettled([...children].map(job=>job.done));
    const now = fs.lstatSync(dir,{bigint:true});
    expect(same(path.dirname(dir),tmp) && path.basename(dir).startsWith(prefix) && same(local(dir),dir) &&
      now.isDirectory() && id.dev === now.dev && id.ino === now.ino,'临时目录身份异常，已停止清理。');
    fs.rmSync(dir,{recursive:true,force:true,maxRetries:8,retryDelay:180});
    expect(!fs.existsSync(dir),'临时目录清理失败。');
    for (const signal of signals) process.off(signal,cancel);
  }
  if (!cancelled && check) console.log('PASS isolated build, game self-test, loopback health, review assets, read-only auditor and cleanup.');
}
// Importing this file from a utility or test must never open a game window.
if (process.argv[1] && same(path.resolve(process.argv[1]), fileURLToPath(import.meta.url))) {
  try { await main(); }
  catch (error) {
    console.error(error instanceof DemoError ? error.message : '演示未完成，请检查运行依赖、临时目录权限和本机服务。');
    process.exitCode = cancelled ? 130 : 1;
  }
}
