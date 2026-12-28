// Synthetic inputs, kept separate from the server validator.
export function makePlay(session_id,request_id,sent_at_ms,sequence=1) {
  const frames = [];
  let heldMouse = 0, heldActions = 0;
  for (let i=0; i<25; ++i) {
    const mouse = i%3===1 ? 1<<(i%5) : 0;
    const actions = i===0 ? 0 : 1<<((i-1)%10);
    frames.push({
      t:(i+1)*40,dx:i%7-3,dy:2-i%5,wheel:i===8 ? 1 : 0,
      mouse, mouse_pressed:mouse & ~heldMouse, mouse_released:heldMouse & ~mouse,
      actions, actions_pressed:actions & ~heldActions, actions_released:heldActions & ~actions
    });
    heldMouse = mouse;
    heldActions = actions;
  }
  return {schema:'eacguard.play.v1',session_id,request_id,sent_at_ms,sequence,action_count:10,hz:25,frames};
}

if (import.meta.main) {
  const {default:assert} = await import('node:assert/strict');
  const {validatePlay} = await import('../cloud/play_schema.mjs');
  const {ModerationError} = await import('../cloud/moderation.mjs');
  const now = 1_800_000_000_000;
  const fixture = sequence => makePlay('sess_'+'1'.repeat(32),'a'.repeat(32),now,sequence);
  const one = () => {
    const body = fixture();
    body.frames.length=1;
    return body;
  };
  let cases = 0;
  function valid(body) {
    const before = structuredClone(body);
    assert.equal(validatePlay(body,now),body);
    assert.deepEqual(body,before);
    ++cases;
  }
  function invalid(body,label,code='invalid_play') {
    assert.throws(()=>validatePlay(body,now),error=>error instanceof ModerationError &&
      error.status===400 && error.code===code,label);
    ++cases;
  }

  valid(fixture());
  valid(fixture(Number.MAX_SAFE_INTEGER));
  assert.equal(fixture().sequence,1);
  assert.equal(fixture().frames[24].t,1000);
  assert.notEqual(fixture().frames[0],fixture().frames[0]);
  for (const offset of [-300000,300000]) valid({...one(),sent_at_ms:now+offset});
  for (const sent_at_ms of [now-300001,now+300001,now+0.5,null,String(now),Infinity])
    invalid({...one(),sent_at_ms},'clock','stale_or_invalid_timestamp');
  for (const session_id of ['',null,1,[]])
    invalid({...one(),session_id},'session','missing_session_id');
  for (const request_id of ['a'.repeat(31),'a'.repeat(33),'A'.repeat(32),'x'.repeat(32),null,1])
    invalid({...one(),request_id},'request ID');
  for (const [key,values] of Object.entries({
    schema:['eacguard.play.v2','',null],hz:[0,24,26,'25',true],
    sequence:[0,-1,1.5,2**53,'1',true,NaN],action_count:[-1,11,1.5,'1',null],
    frames:[null,{},[],Array(26).fill(one().frames[0]),[null],Array(1)]
  })) {
    for (const value of values) invalid({...one(),[key]:value},key);
  }
  for (const body of [null,undefined,[],{},'bad',true]) invalid(body,'root type');
  for (const key of Object.keys(one())) {
    const b = one();
    delete b[key];
    invalid(b,'missing '+key);
  }
  for (const key of Object.keys(one().frames[0])) {
    const b = one();
    delete b.frames[0][key];
    invalid(b,'missing '+key);
  }
  for (const key of ['keyboard','key_code','character','scan_code','text','system_mouse','bindings']) {
    invalid({...one(),[key]:0},'unexpected report property');
    const b = one();
    b.frames[0][key]=0;
    invalid(b,'unexpected frame property');
  }
  const hidden = one();
  Object.defineProperty(hidden.frames[0],'extra',{value:1});
  invalid(hidden,'non-enumerable key');
  const accessor = one();
  Object.defineProperty(accessor.frames[0],'dx',{enumerable:true,get(){throw new Error('unexpected getter');}});
  invalid(accessor,'accessor rejected without reading it');
  const sparse = fixture();
  delete sparse.frames[23];
  sparse.frames.extra=0;
  invalid(sparse,'sparse array with hidden replacement');
  const wrongTime = fixture();
  wrongTime.frames[24].t=999;
  invalid(wrongTime,'incorrect final offset');
  for (const key of ['dx','dy','wheel']) {
    for (const value of [-32768,32767,-32769,32768,0.5,'1',null,NaN,Infinity]) {
      const b = one();
      b.frames[0][key]=value;
      if (value===-32768 || value===32767) valid(b);
      else invalid(b,'invalid '+key);
    }
  }
  for (let width=0; width<=10; ++width) {
    const b = one();
    b.action_count=width;
    const mask = 2**width-1;
    Object.assign(b.frames[0],{actions:mask,actions_pressed:mask,actions_released:mask});
    valid(b);
    for (const key of ['actions','actions_pressed','actions_released']) {
      const bad = structuredClone(b);
      bad.frames[0][key]=2**width;
      invalid(bad,'unassigned action bit in '+key);
    }
  }

  // Independent truth table for every possible transition of one button.
  // Use the highest permitted bit in each domain to also exercise its width.
  for (const [key,bit] of [['mouse',16],['actions',512]]) {
    const press = key+'_pressed', release = key+'_released';
    for (const field of [key,press,release]) {
      for (const value of [-1,bit*2,2**32,2**32+1,0.5,true,'0',NaN]) {
        const b = one();
        b.frames[0][field]=value;
        invalid(b,'invalid or truncated mask '+field);
      }
    }
    for (const prior of [undefined,0,1]) for (const held of [0,1])
      for (const down of [0,1]) for (const up of [0,1]) {
        const b = one();
        if (prior!==undefined) {
          b.frames.push({...b.frames[0],t:80});
          b.frames[0][key]=prior*bit;
        }
        Object.assign(b.frames.at(-1),{[key]:held*bit,[press]:down*bit,[release]:up*bit});
        const allowed = down && up ? true :
          down ? held===1 && prior!==1 :
          up ? held===0 && prior!==0 : prior===undefined || prior===held;
        if (allowed) valid(b);
        else invalid(b,'inconsistent '+key+' transition');
      }
  }
  const mixed = one();
  Object.assign(mixed.frames[0],{mouse:31,actions:1023});
  mixed.frames.push({...mixed.frames[0],t:80,mouse:7,mouse_pressed:1,mouse_released:25,
    actions:511,actions_pressed:4,actions_released:516});
  valid(mixed);
  mixed.frames[1].actions_released=4;
  invalid(mixed,'another bit with both edges cannot hide a missing release');
  console.log('PASS V12 play schema, '+cases+' offline cases');
}
