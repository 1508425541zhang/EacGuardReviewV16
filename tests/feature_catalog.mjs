// Build the public metadata catalog from the checked-in headers, without
// querying a device or obtaining any runtime identifier.
import fs from 'node:fs';
import assert from 'node:assert/strict';

const file = p => new URL('../' + p, import.meta.url);
const read = p => fs.readFileSync(file(p), 'utf8');
const abi = read('src/eac_guard_ioctl.h');
const driver = read('src/EacGuard.cpp');
const symbols = (p, prefix) => [...read(p).matchAll(new RegExp('^(?:int|BOOL|VOID) ('+prefix+'\\w+)\\(', 'gm'))].map(m => m[1]);
const local = symbols('sdk/local/eac_guard_local_sdk.h','EgLocal');
const cloud = symbols('sdk/cloud/eac_guard_cloud_sdk.h','EgCloud');
const map = {
  PING:['Ping','ping'], STATUS:['Status','status'], SCAN:['Scan','scan'],
  DMA_STATUS:['DmaStatus','dma'], CAPTURE_STATUS:['CaptureStatus','capture'],
  HWID:['Hwid','hwid'], PROCESS_LIST:['GetProcesses','processes'],
  MODULE_LIST:['GetKernelModules','modules'],
  PROCESS_MODULES:['GetProcessModules','target_modules'],
  PROCESS_THREADS:['GetProcessThreads','target_threads'],
  PROTECT:['Protect',null], ENFORCE:['Enforce',null],
  PHYS_RW:[null,null], READ_PROCESS:[null,null]
};
const features = [...abi.matchAll(/^#define IOCTL_EAC_(\w+)\s+CTL_CODE/gm)].map(([,name])=>{
  const [method,source] = map[name];
  const api = method ? 'EgLocal'+method : null;
  if (api) assert(local.includes(api), api);
  const scope = source ? (source.startsWith('target_') ? 'optional' : 'query') :
                api ? 'local_control' : 'outside_sdk';
  const implemented=!['ENFORCE','PHYS_RW','READ_PROCESS'].includes(name);
  return {name,api,source,scope,implemented};
});
assert.equal(features.length,Object.keys(map).length);
const findings = Object.fromEntries([...abi.matchAll(/^\s*EacFinding(\w+)\s*=\s*(\d+)/gm)].map(([,name,id]) => [id,name]));
const capabilities = Object.fromEntries([...abi.matchAll(/^#define EAC_CAP_(\w+)\s+(0x[\da-f]+)u/gmi)].map(([,n,v])=>[n,Number(v)]));
const scan = driver.match(/^VOID EgRunScan\([^{]+\{.*?^\}/ms)[0];
const stages = [...new Set([...scan.matchAll(/\b(Eg(?:Check|Flush|Scan)\w+)\(/g)].map(m=>m[1]))];
// Public metadata on the top-level branch conditions. A matching branch
// never means that a sub-check completed or passed.
const stageGroups = {};
for (const [name, guard] of Object.entries({
  process_snapshot:'if (NT_SUCCESS(EgGetProcessList(',
  selected_target:'if (Input->TargetPid != 0)',
  module_snapshot:'if (NT_SUCCESS(EgGetKernelModules(',
  process_module_scan:'if ((Input->Flags & EAC_SCAN_FLAG_SCAN_ALL)'
})) {
  const start=scan.indexOf(guard);
  const end=scan.indexOf('\n    }',start);
  assert(start>=0 && end>start, 'Review scan stage conditions');
  const block=scan.slice(start,end);
  stageGroups[name]=stages.filter(fn=>block.includes(fn+'('));
  assert(stageGroups[name].length);
}
const guarded=Object.values(stageGroups).flat();
assert.equal(guarded.length,new Set(guarded).size);
stageGroups.scan_body=stages.filter(fn=>!guarded.includes(fn));
const flags = {};
for (const [,kind,name,value] of abi.matchAll(/^#define EAC_(DMA|CAPTURE|SCAN|AUTH)_FLAG_(\w+)\s+(0x[\da-f]+)u/gmi)) {
  const source = kind === 'AUTH' ? 'status' : kind.toLowerCase();
  (flags[source] ??= {})[name]=Number(value);
}
const data = {version:1,features,capabilities,flags,findings,scan_stages:stages,
  scan_stage_groups:stageGroups,local_api:local,cloud_api:cloud};
const dest=file('cloud/feature_catalog.json');
if (process.argv.includes('--write')) fs.writeFileSync(dest,JSON.stringify(data,null,2)+'\n');
else assert.deepEqual(JSON.parse(fs.readFileSync(dest,'utf8')),data, 'Regenerate cloud catalog after ABI changes');
console.log('PASS catalog:', features.length,'IOCTLs,',Object.keys(findings).length,'finding types,',
            Object.keys(capabilities).length,'capabilities,',stages.length,'scan stage names,',
            local.length,'local and',cloud.length,'cloud SDK exports');
