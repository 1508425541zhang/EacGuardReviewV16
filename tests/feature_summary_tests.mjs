import assert from 'node:assert/strict';
import fs from 'node:fs';
import {catalog, summarize, CollectionError, restoreRows, standardSchema, compactSchema} from '../cloud/feature_summary.mjs';
import {evaluate} from '../cloud/heuristic_engine.mjs';

const read = name => fs.readFileSync(new URL('../'+name,import.meta.url),'utf8');
const data = name => read('.verify/cloud-fixtures/'+name+'.json');
const load = name => JSON.parse(data(name));
const policy=JSON.parse(read('cloud/policy.json'));
const full=load('dups'), packed=load('compact');
assert.equal(packed.schema,compactSchema);
assert.equal(load('compact-single').schema,standardSchema);
assert.equal(restoreRows(packed),2);
assert.equal(restoreRows(full),0);
for (const key of ['sent_at_ms','request_id','collected_utc']) packed[key]=full[key];
assert.deepEqual(packed,full);
const original=structuredClone(full);
const s=summarize(full);
assert.deepEqual(JSON.parse(read('cloud/sample-summary.json')),{...s,restored_rows:2});
assert.deepEqual(full,original);
assert.equal(s.duplicate_rows,2);
assert.equal(s.lists.processes.unique,2);
assert.deepEqual(s.finding_types[38],{count:3,unique:2,max_severity:3});
assert.deepEqual(s.diagnostics, {overwritten:'18446744073709551615',peak_deferred:2,
  allocation_failures:3,omitted_findings:4,full_reports:5});
assert.deepEqual(s.capabilities,['DMA_GUARD']);
assert.deepEqual(s.flags.dma,['PCIE_ANOMALY']);
assert.equal(s.metrics.status.self_result_valid,1);
assert.equal(s.metrics.dma.dma_risk_score,25);
assert.deepEqual(s.inconsistent,['capabilities']);
for(const raw of ['pid','tid','address','fingerprint','path','game.exe','pci.sys',
  'deadbeef','last_reason"','test detail',full.hwid.mac_sha256[0],full.request_id]) {
  assert(!JSON.stringify(s).includes(raw), 'Unexpected raw field in summary '+raw);
}
const reorder=structuredClone(full);
reorder.processes[1]=Object.fromEntries(Object.entries(reorder.processes[1]).reverse());
assert.deepEqual(summarize(reorder),s);
const prior=structuredClone(full);
delete prior.collection;
assert.deepEqual(evaluate(prior,policy),evaluate(full,policy));
assert.deepEqual(evaluate(prior,policy),evaluate(packed,policy));
const empty=load('empty'), failed=load('failed');
assert.equal(summarize(empty).empty,5);
assert.equal(summarize(failed).failed,9);
assert.equal(summarize(load('no-pid')).skipped,2);
assert.equal(summarize(load('skipped')).skipped,2);
delete empty.collection;
assert.equal(summarize(empty).unknown,5);
assert.equal(summarize({}).unknown,10);
const all=load('ok');
const row=all.scan.findings[0];
all.scan.findings=Object.keys(catalog.findings).map(id=>({...row,id:Number(id)}));
all.scan.findings.push({...row,id:99999});
all.scan.finding_count=all.scan.findings.length;
const hist=summarize(all).finding_types;
assert.equal(Object.keys(hist).length,56);
for (const k of [...Object.keys(catalog.findings),'unknown']) assert.equal(hist[k].unique,1);
const max=load('ok');
max.scan.findings=Array(128).fill(row);
max.scan.finding_count=128;
for (const [list,n] of [[max.processes,1024],[max.modules,2048],[max.target.modules,64],[max.target.threads,256]]) {
  const item=list[0];
  list.length=n;
  list.fill(item);
}
const atMax=summarize(max);
for (const key of ['processes','modules','target_modules','target_threads','scan']) {
  assert(atMax.lists[key].at_limit);
  assert.equal(atMax.lists[key].unique,1);
}
max.processes.push(max.processes[0]);
assert.throws(()=>summarize(max),CollectionError);
delete max.collection;
assert.equal(summarize(max).lists.processes.omitted,1);
const bad=[
  e=>delete e.collection.sources.ping, e=>e.collection.sources.extra='ok',
  e=>e.collection.sources.scan='empty', e=>e.collection.sources.status='failed',
  e=>e.collection.version=2, e=>e.status.protected_pid=-1, e=>e.target.pid++,
  e=>e.target=null, e=>e.target.threads=null, e=>e.modules='bad', e=>e.status=null,
  e=>e.hwid.mac_count++, e=>e.capture.event_count++, e=>e.capture.running_count++,
  e=>e.scan.finding_count++, e=>e.scan.findings[0].severity=4,
  e=>e.processes[0].pid='1', e=>e.processes[0].name='A'.repeat(1025),
  e=>e.dma.flags='0', e=>e.scan.findings=Array(129).fill(e.scan.findings[0]),
  e=>e.target.threads=Array(257).fill(e.target.threads[0])
];
for (const mutate of bad) {
  const e=load('ok');
  mutate(e);
  assert.throws(()=>summarize(e),CollectionError);
}
for (const mutate of [
  e=>e.processes[0]=0, e=>e.processes[1]=1, e=>e.processes[1]=-1, e=>e.processes[1]=2,
  e=>e.processes[1]=0.5, e=>e.processes[2]=1, e=>delete e.collection,
  e=>e.processes=Array(1025).fill({}), e=>e.hwid.mac_sha256=[{},0]
]) {
  const e=load('compact');
  mutate(e);
  assert.throws(()=>restoreRows(e),CollectionError);
}
const each=load('ok');
const allLists=load('all-arrays');
assert.equal(restoreRows(allLists),8);
for(const counts of Object.values(summarize(allLists).lists)) assert.equal(counts.duplicates,1);
each.schema=compactSchema;
for (const rows of [each.hwid.mac_sha256, each.scan.findings,each.processes,each.modules,
  each.capture.events,each.capture.running,each.target.modules,each.target.threads]) rows.push(0);
++each.scan.finding_count;
++each.hwid.mac_count;
++each.capture.event_count;
++each.capture.running_count;
assert.equal(restoreRows(each),8);
assert.equal(summarize(each).duplicate_rows,8);
const complete=load('ok');
complete.scan.flags=3;
complete.scan.timestamp='0x1000000000002710';
complete.dma.last_check_time='0x1000000000000000';
complete.scan.target_pid=1234;
complete.scan.findings[0]={...row,id:0,severity:0,name:'eac_guard',
  detail:'scan complete: 48 processes, 21 kernel modules, target PID 1234, flags=0x3'};
const context=summarize(complete).scan_context;
assert.equal(context.scanned_processes,48);
assert.equal(context.scanned_modules,21);
assert.equal(context.dma_age_ms,1);
assert.deepEqual(Object.keys(context.conditions).sort(),Object.keys(catalog.scan_stage_groups).sort());
assert(Object.values(context.conditions).every(v=>v===true));
assert.equal(summarize(complete).lists.processes.count,1);
complete.scan.target_pid=0;
assert.equal(summarize(complete).scan_context.completion_seen,false);
complete.scan.findings[0].detail='scan complete: 0 processes, 0 kernel modules, target PID 0, flags=0x3';
const zero=summarize(complete).scan_context;
assert.equal(zero.conditions.selected_target,false);
assert.equal(zero.conditions.process_snapshot,null);
assert.equal(zero.conditions.module_snapshot,null);
assert.equal(zero.conditions.process_module_scan,null);
assert.equal(summarize(load('empty')).scan_context.conditions.scan_body,null);
console.log('PASS scan marker, distinct scan/page counts, 64-bit DMA time, unknown and conditional stages');
const bytes=name=>Buffer.byteLength(data(name));
assert(bytes('compact')<bytes('dups'));
console.log('PASS summary: all 55 types and unknown, 8 arrays, bounds, legacy, privacy and original scoring');
console.log('PASS compact roundtrip (synthetic JSON bytes): full='+bytes('dups')+' compact='+bytes('compact')+' restored=2');
