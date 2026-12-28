import fs from 'node:fs';
import assert from 'node:assert/strict';
const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url),'utf8');
const catalog=JSON.parse(read('cloud/feature_catalog.json'));
const getSymbols=(name,prefix)=>{
  const text=read('.verify/'+name+'-exports.txt');
  return [...text.matchAll(new RegExp('^[ \\t]*[A-Fa-f0-9]+[ \\t]+('+prefix+'\\w+)[ \\t]*\\r?$','gm'))]
    .map(m=>m[1]).sort();
};
const cloud=getSymbols('cloud','EgCloud');
const local=getSymbols('local','EgLocal');
assert.deepEqual(cloud,[...catalog.cloud_api].sort());
assert.deepEqual(local,[...catalog.local_api].sort());
assert.equal(cloud.length,74);
assert.equal(local.length,15);
console.log('PASS V12 public headers match static library symbols: 74 cloud APIs and 15 local APIs');
