import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {createServer} from 'node:http';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';

const exec = promisify(execFile);
const file = fileURLToPath(new URL('../tools/operations.mjs',import.meta.url));
const id = () => randomBytes(16).toString('hex');

export async function testOpsCli(env,dir,base) {
  assert(/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(base),'Expected the loopback test server');
  const operator = env.EG_TEST_OPERATOR;
  const supervisor = env.EG_TEST_SUPERVISOR;
  assert(operator && supervisor && operator!==supervisor,'Expected two test identities');
  const player = 'v9+other';
  const synthetic = id();
  async function cli(token,args,expected,endpoint=base) {
    // Do not copy the server environment, staff registry or sibling tokens.
    // process.execPath and the script path are absolute, so no PATH is needed.
    const child = {};
    const systemRoot = env.SystemRoot || env.SYSTEMROOT;
    if (systemRoot) child.SystemRoot = systemRoot;
    if (endpoint) child.EG_MODERATION_URL = endpoint;
    if (token) child.EG_CLOUD_STAFF_TOKEN = token;
    let exit = 0, stdout, stderr;
    try {
      ({stdout,stderr} = await exec(process.execPath,[file,...args],{
        env:child,cwd:dir,windowsHide:true,timeout:10000,maxBuffer:300000
      }));
    } catch (error) {
      if (error.code!==1) throw new Error('Ops CLI subprocess failed');
      exit = 1;
      ({stdout,stderr} = error);
    }
    for (const secret of [operator,supervisor,synthetic]) {
      const escaped = JSON.stringify(secret).slice(1,-1);
      assert(!stdout.includes(escaped) && !stderr.includes(escaped),'CLI disclosed a credential');
    }
    assert.equal(exit,expected ? 1 : 0,'Unexpected exit for '+args[0]);
    assert(expected ? !stdout : !stderr,'Unexpected output stream for '+args[0]);
    const text = (expected ? stderr : stdout).trim();
    if (args[0]==='request-id' && !expected) {
      assert(/^[a-f0-9]{32}$/.test(text));
      return text;
    }
    let data;
    try { data = JSON.parse(text); }
    catch { throw new Error('Ops CLI did not return JSON'); }
    assert.equal(data.ok,!expected);
    if (expected) assert.equal(data.error,expected);
    return data;
  }

  const request = await cli(null,['request-id'],null,null);
  const propose = ['propose',player,'restrict','120000','TEST',request,'new_sessions'];
  await cli(null,['me'],'invalid_staff_credentials');
  await cli(null,['me'],'invalid_moderation_url',base+'/other');
  await cli(null,['me'],'invalid_moderation_url','http://192.0.2.1');
  await cli(null,['apply',...propose.slice(1)],'invalid_arguments');
  await cli(null,propose.slice(0,-1),'invalid_scope');
  await cli(null,['propose',player,'observe','1e4','TEST',id()],'invalid_duration_ms');
  await cli(null,['approve','invalid','TEST',id()],'invalid_proposal_id');
  await cli(null,['revoke',player,'invalid','TEST',id()],'invalid_action_id');
  const author = (await cli(operator,['me'])).actor;
  const reviewer = (await cli(supervisor,['me'])).actor;
  assert.equal(author.role,'operator');
  assert.equal(reviewer.role,'supervisor');
  assert.notEqual(author.id,reviewer.id);
  const {roles} = await cli(operator,['roles']);
  assert(roles.operator.includes('propose') && !roles.operator.includes('approve'));
  assert(roles.supervisor.includes('approve'));
  await cli(operator,['audit'],'role_forbidden');
  await cli(operator,['context',player],'role_forbidden');
  assert(Object.hasOwn(await cli(supervisor,['context',player]),'context'));
  const state = async () => (await cli(operator,['account',player])).state;
  assert(!(await state()).restrictions.includes('new_sessions'));

  const pending = new Set();
  async function submit(args) {
    const data = await cli(operator,args);
    const key = data.proposal.proposal_id;
    pending.add(key);
    assert(/^pr_[0-9a-f]{24}$/.test(key));
    return key;
  }
  let action;
  try {
    const key = await submit(propose);
    const retry = await cli(operator,propose);
    assert(retry.duplicate && retry.proposal.proposal_id===key);
    const queue = await cli(supervisor,['queue']);
    assert.equal(queue.proposals.filter(p=>p.proposal_id===key && p.player_id===player).length,1);
    assert(!(await state()).restrictions.includes('new_sessions'));
    await cli(operator,['approve',key,'TEST',id()],'role_forbidden');
    const approval = ['approve',key,'TEST',id()];
    const accepted = await cli(supervisor,approval);
    action = accepted.action.action_id;
    pending.delete(key);
    const again = await cli(supervisor,approval);
    assert(again.duplicate && again.action.action_id===action);
    assert((await state()).restrictions.includes('new_sessions'));
    const revoke = ['revoke',player,action,'TEST',id()];
    await cli(supervisor,revoke);
    action = undefined;
    assert((await cli(supervisor,revoke)).duplicate);
    assert(!(await state()).restrictions.includes('new_sessions'));
    for (const op of ['reject','cancel']) {
      const proposal = await submit(['propose',player,'observe','60000','TEST',id()]);
      await cli(op==='reject' ? supervisor : operator,[op,proposal,'TEST',id()]);
      pending.delete(proposal);
      const remaining = (await cli(operator,['queue'])).proposals;
      assert(!remaining.some(p=>p.proposal_id===proposal));
    }
    const audit = await cli(supervisor,['audit']);
    assert(audit.events.some(e=>e.actor_id===reviewer.id && e.operation==='approve' &&
      e.proposal_id===key && e.outcome==='success'));
  } finally {
    if (action) await cli(supervisor,['revoke',player,action,'TEST',id()]);
    for (const key of pending) await cli(operator,['cancel',key,'TEST',id()]);
  }

  // Only the disposable test token is sent to this local protocol fixture.
  let visits = 0;
  const fixture = createServer((req,res)=>{
    ++visits;
    req.resume();
    if (req.method==='POST') res.writeHead(307,{Location:'/redirected'});
    else res.writeHead(200,{'Content-Type':'application/json'});
    res.end(JSON.stringify({ok:true,reflected:req.headers.authorization}));
  });
  fixture.listen(0,'127.0.0.1');
  await once(fixture,'listening');
  try {
    const origin = 'http://127.0.0.1:'+fixture.address().port;
    await cli(synthetic,propose,'redirect_refused',origin);
    assert.equal(visits,1);
    await cli(synthetic,['me'],'unsafe_response',origin);
    assert.equal(visits,2);
  } finally {
    await new Promise(resolve=>fixture.close(resolve));
  }
  console.log('PASS V10 operations CLI, per-role credentials, approvals, cleanup and redirect checks');
}
