import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createServer} from 'node:http';
import {once} from 'node:events';

const run=promisify(execFile);
const file=fileURLToPath(new URL('../tools/moderation.mjs',import.meta.url));

// The harness supplies its own synthetic environment and real loopback child.
export async function testCli(env,dir,base) {
  assert.match(base,/^http:\/\/127\.0\.0\.1:\d+$/);
  const player='v9+other';
  const common={...env,EG_MODERATION_URL:base};
  const auditorOnly={...common,EG_CLOUD_MODERATOR_TOKEN:''};
  async function cli(args,settings=common,expected=null) {
    let text;
    try {
      const result=await run(process.execPath,[file,...args],{cwd:dir,env:settings,windowsHide:true,
        maxBuffer:300000,timeout:8000});
      assert.equal(result.stderr,'');
      assert.equal(expected,null);
      text=result.stdout.trim();
    } catch(err) {
      if (!expected || err.code!==1 || err.stdout) throw new Error('Unexpected CLI result');
      text=err.stderr.trim();
    }
    assert(!text.includes(env.EG_CLOUD_MODERATOR_TOKEN) && !text.includes(env.EG_CLOUD_AUDITOR_TOKEN));
    if (args[0]==='request-id') {
      assert.match(text,/^[0-9a-f]{32}$/);
      return text;
    }
    const data=JSON.parse(text);
    if (expected) assert.equal(data.error,expected);
    else assert.equal(data.ok,true);
    return data;
  }
  const request=await cli(['request-id'],{SystemRoot:env.SystemRoot});
  const fields=[player,'require_feature','30000','CHECK',request,'heartbeat_challenge'];
  assert.equal((await cli(['catalog'],auditorOnly)).catalog.kinds.length,5);
  await cli(['apply',...fields],auditorOnly,'invalid_role_credentials');
  await cli(['apply',...fields.slice(0,-1),'unsupported'],common,'invalid_scope');
  await cli(['catalog'],{...common,EG_MODERATION_URL:base+'/other'},'invalid_moderation_url');
  await cli(['catalog'],{...common,EG_MODERATION_URL:'http://192.0.2.1'},'invalid_moderation_url');
  const preview=await cli(['preview',...fields]);
  assert.equal(preview.preview,true);
  assert.equal(preview.action.action_id,null);
  assert.equal((await cli(['state',player])).state.actions.length,0);
  const applied=await cli(['apply',...fields]);
  assert.equal(applied.duplicate,false);
  const id=applied.action.action_id;
  try {
    const retry=await cli(['apply',...fields]);
    assert.equal(retry.duplicate,true);
    assert.equal(retry.action.action_id,id);
    const state=(await cli(['state',player],auditorOnly)).state;
    assert.deepEqual(state.required_features,['heartbeat_challenge']);
    assert.equal((await cli(['observation',player])).active,false);
  } finally {
    const undo=await cli(['request-id']);
    await cli(['revoke',player,id,'FINISHED',undo]);
  }
  const audit=await cli(['history',player],auditorOnly);
  assert.deepEqual(audit.events.filter(row=>row.action_id===id).map(row=>row.event),['revoked','applied']);
  assert.equal((await cli(['state',player])).state.actions.length,0);

  let visits=0;
  const redirect=createServer((req,res)=>{
    ++visits;
    req.resume();
    res.writeHead(307,{Location:'/denied'});
    res.end();
  });
  redirect.listen(0,'127.0.0.1');
  await once(redirect,'listening');
  try {
    await cli(['apply',...fields],{...common,EG_MODERATION_URL:'http://127.0.0.1:'+redirect.address().port},
      'redirect_refused');
    assert.equal(visits,1);
  } finally {
    await new Promise(resolve=>redirect.close(resolve));
  }
  console.log('PASS V9 CLI: request ID, 7 operations, escaped player, role checks, single write, redirect refusal');
}
