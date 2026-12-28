import {readFileSync} from 'node:fs';
export const read=name=>JSON.parse(readFileSync(new URL('./out/'+name+'.json',import.meta.url),'utf8'));
export const schema=read('snapshot');
export const critical=[8,11,12,21,22,27,28,38];
export const eligible=[3,9,12,21,25,28,38];
export const features=[...schema.families,'has_strong','two_strong','two_high','critical','eligible_high',
  'three_strong','self_inconclusive','self_mismatch','capture_running','dma_missing_or_old','capture_dropped',
  'deep','module_medium','physical_handle','thread_medium','process_medium'];
const bit=n=>n===0||n===1;
const uint=n=>Number.isSafeInteger(n)&&n>=0&&n<=4294967295;
const hex=n=>typeof n==='string'&&/^0x[0-9a-f]{1,16}$/i.test(n);
// DMA status is read before EgLocalScan. It may describe a different scan.
// Include freshness as an observation only. Never invent a second family from cached DMA counts.
export function extract(e) {
  const scan=e?.scan, s=e?.status, d=e?.dma, cap=e?.capture;
  if(e?.schema!=='eacguard.cloud.evidence.v1'||!scan||!s||!Array.isArray(scan.findings)||
    !hex(scan.timestamp)||!uint(scan.target_pid)||scan.target_pid!==s.protected_pid||
    !uint(scan.flags)||scan.finding_count!==scan.findings.length||scan.finding_count>=schema.max||
    !bit(s.self_result_valid)||!bit(s.self_check_completed)||!bit(s.self_environment_skipped)||
    !uint(s.self_overall_result)||s.self_overall_result>3||
    (d!=null&&!hex(d.last_check_time))||(cap!=null&&(!uint(cap.running_count)||!uint(cap.dropped_events)))) return null;
  const best=new Map(), highIds=new Set();
  for(const f of scan.findings) {
    if(!uint(f?.id)||!Object.hasOwn(schema.ids,f.id)||!uint(f.severity)||f.severity>3) return null;
    const fam=schema.family[f.id];
    best.set(fam,Math.max(best.get(fam)??-1,f.severity));
    if(f.severity===3) highIds.add(f.id);
  }
  const strong=[...best].filter(([fam,sev])=>fam!=='other'&&!schema.weak.includes(fam)&&sev>=2);
  const n=strong.length, high=strong.filter(([,v])=>v===3).length;
  const key=critical.some(i=>highIds.has(i)), match=eligible.some(i=>highIds.has(i));
  const age=d?BigInt(scan.timestamp)-BigInt(d.last_check_time):null;
  const stale=age===null||age<0n||age>300000000n||BigInt(d.last_check_time)===0n;
  const known=s.self_check_completed&&s.self_result_valid&&!s.self_environment_skipped;
  const mismatch=!!known&&s.self_overall_result===2;
  const x=schema.families.map(f=>best.has(f)?[.1,.4,.7,1][best.get(f)]:0);
  x.push(...[n>=1,n>=2,high>=2,key,match,n>=3,!known||s.self_overall_result===3,mismatch,
    cap?.running_count>0,stale,cap?.dropped_events>0,(scan.flags&1)!==0,best.get('module_provenance')===2,
    highIds.has(13),best.get('kernel_execution')===2,best.get('process_memory')===2].map(Number));
  return {x,n,high,key,match,highIds,mismatch};
}
