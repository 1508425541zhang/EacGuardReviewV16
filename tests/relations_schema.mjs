import assert from 'node:assert/strict';

const list = (n,make) => Array.from({length:n},(_,i)=>make(i));
function layer(senders, count, dt = 1) {
  const row = index => list(32,i=>i===index ? 40 : i===16+index ? -20 : 0);
  return {
    dt, tx:list(senders,row),
    nodes:list(count,i=>list(i===0 ? 2 : 1,j=>{
      const candidate = (i+j)%senders;
      return {
        mode:(i+j)%3, rx:row(candidate),
        window:{
          times:[0,9,21,39], severity:[0,1,2,3], candidate,
          owner:j===0 ? candidate : -1, thread:1000+2*i+j, tail:[42,45,48][i%3]
        }
      };
    }))
  };
}

// Fresh, independent synthetic data for each HTTP test. Importing this file
// does not run the unit suite, start a service or access test credentials.
export function makeRelations(session_id,request_id,sent_at_ms) {
  return {schema:'eacguard.labv9.v1',session_id,request_id,sent_at_ms,query:0,layers:[layer(3,3)]};
}

function run(validateRelations) {
  const now = 1_800_000_000_000;
  const fixture = () => makeRelations('sess_'+'1'.repeat(32),'a'.repeat(32),now);
  let passed = 0;
  function accept(data) {
    const before = structuredClone(data);
    assert.equal(validateRelations(data,now),data);
    assert.deepEqual(data,before);
    ++passed;
  }
  function reject(name,data,code='invalid_relations') {
    assert.throws(()=>validateRelations(data,now),
      error=>error instanceof Error && error.status===400 && error.code===code,name);
    ++passed;
  }
  function change(name,mutate,code) {
    const body = fixture();
    const l = body.layers[0];
    const p = l.nodes[0][0];
    mutate(body,l,p,p.window);
    reject(name,body,code);
  }
  const minimal = fixture();
  for (const epoch_sec of [10000000,20000000,29999999]) accept({...fixture(),epoch_sec});
  for (const epoch_sec of [9999999,30000000,10000000.25,'10000000',null])
    reject('synthetic epoch out of range',{...fixture(),epoch_sec});
  for (const node of minimal.layers[0].nodes) node.length=1;
  accept(minimal);
  const limit = fixture();
  limit.query = 5;
  limit.layers = list(16,i=>layer(i===0 ? 6 : 9,i===15 ? 6 : 9,604800));
  limit.layers[0].tx[0].splice(0,2,-120,120);
  const last = limit.layers[15].nodes[5][0];
  last.rx.splice(0,2,-95,95);
  Object.assign(last.window,{candidate:8,owner:8,thread:7999});
  accept(limit);
  const varying = fixture();
  varying.layers = [layer(3,8),layer(8,4),layer(4,3)];
  varying.layers[1].nodes[0][0].window.owner=7;
  varying.query=2;
  accept(varying);
  for (const offset of [-300000,0,300000]) accept({...fixture(),sent_at_ms:now+offset});
  assert.notEqual(fixture().layers[0].nodes[0][0].rx,fixture().layers[0].nodes[0][0].rx);

  for (const body of [null,undefined,[],{},false,1,'invalid']) reject('bad root',body);
  change('schema mismatch',b=>{b.schema='eacguard.labv9.v2';});
  for (const value of [null,'',1,[]])
    change('invalid session',b=>{b.session_id=value;},'missing_session_id');
  for (const value of ['A'.repeat(32),'a'.repeat(31),'a'.repeat(33),'x'.repeat(32),123])
    change('invalid request',b=>{b.request_id=value;});
  for (const value of [now-300001,now+300001,now+0.5,String(now),null,NaN,Infinity])
    change('invalid clock',b=>{b.sent_at_ms=value;},'stale_or_invalid_timestamp');
  for (const value of [-1,3,1.5,true,'0',null])
    change('invalid query',b=>{b.query=value;});
  change('no layers',b=>{b.layers=[];});
  change('too many layers',b=>{b.layers=list(17,()=>layer(3,3));});
  change('too few senders',b=>{b.layers=[layer(2,2)];});
  change('too many senders',b=>{b.layers=[layer(7,7)];});
  change('intermediate layer loses roots',b=>{b.layers=[layer(3,2),layer(2,3)];});
  change('intermediate over nine nodes',b=>{b.layers=[layer(3,10),layer(10,3)];});
  change('later sender count mismatch',b=>{b.layers=[layer(3,6),layer(5,3)];});
  change('final node count mismatch',b=>{b.layers=[layer(3,4),layer(4,4)];});
  change('query outside final nodes',b=>{b.layers=[layer(3,6),layer(6,3)]; b.query=3;});
  for (const dt of [0,604801,0.5,false,'1']) change('invalid dt',(_,l)=>{l.dt=dt;});
  change('empty node',(_,l)=>{l.nodes[0]=[];});
  change('third port',(_,l,p)=>{l.nodes[0].push(p);});
  change('invalid port',(_,l)=>{l.nodes[0][0]=null;});
  for (const mode of [-1,3,1.5,'0']) change('invalid mode',(_,l,p)=>{p.mode=mode;});

  for (const [label,select,max] of [
    ['tx',l=>l.tx[0],120],['rx',l=>l.nodes[0][0].rx,95]
  ]) {
    change(label+' too short',(_,l)=>{select(l).pop();});
    change(label+' too long',(_,l)=>{select(l).push(0);});
    change(label+' sparse',(_,l)=>{delete select(l)[31];});
    change(label+' extra property',(_,l)=>{select(l).label=1;});
    for (const value of [-max-1,max+1,true,0.5,'1',NaN,Infinity,null])
      change(label+' invalid sample',(_,l)=>{select(l)[31]=value;});
  }
  for (const [key,values] of Object.entries({
    times:[[0,1,2],[0,1,2,3,4],[-1,2,3,4],[0,1,2,40],[0,1,1,2],[0,3,2,4],[0,1.5,2,3]],
    severity:[[0,1,2],[0,1,2,3,0],[-1,0,1,2],[0,1,2,4],[0,1,true,3]],
    candidate:[-1,3,0.5,'1'], owner:[-2,3,0.5,null],
    thread:[999,8000,1234.5,'2000'], tail:[41,43,49,'42',null]
  })) {
    for (const value of values) change('bad '+key,(_,l,p,w)=>{w[key]=value;});
  }
  change('candidate indexed against senders, not nodes',b=>{
    b.layers=[layer(3,7),layer(7,3)];
    b.layers[0].nodes[6][0].window.candidate=3;
  });
  for (const [index,extra] of ['labels','logits','pid','thread_id'].entries()) {
    change('extra '+extra,(...parts)=>{parts[index][extra]=1;});
    change('missing field at depth '+index,(...parts)=>{
      const part=parts[index];
      delete part[Object.keys(part)[0]];
    });
  }
  change('hidden property',b=>{Object.defineProperty(b,'label',{value:1});});
  change('inherited fields',b=>{Object.setPrototypeOf(b,{raw_id:'fixture'});});
  change('getter not executed',b=>{
    Object.defineProperty(b,'query',{enumerable:true,get(){ throw new Error('unexpected getter'); }});
  });
  change('late invalid request',b=>{
    b.layers=list(16,()=>layer(3,3));
    b.layers[15].nodes[2][0].window.thread=8000;
  });
  console.log('PASS V11 relations schema, '+passed+' standalone cases');
}

if (import.meta.main) run((await import('../cloud/lab_schema.mjs')).validateRelations);
