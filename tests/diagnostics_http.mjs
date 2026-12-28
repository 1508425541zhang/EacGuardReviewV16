// Called by the loopback HTTP suite. All input is synthetic. The suite owns
// the transport, temporary key pair, and authentication lifecycle.
import {randomUUID} from 'node:crypto';

export async function testDiagnostics({call, sealEvidence, check, access}) {
  const dev = 'dev-token';
  const path = '/v1/diagnostics';
  const canary = 'SYNTHETIC_V8_TEXT_MUST_NOT_BE_ECHOED';
  const groups = {
    platform: {architecture:'x64', cpu_bucket:8, ram_gib_bucket:16},
    memory: {load_percent:40, available_gib_bucket:8},
    performance: {collection_ms:111, upload_ms:222, queue_depth:3},
    reliability: {successful:10, failed:1, retries:2, last_error:13}
  };
  const report = (changes = {}) => ({
    schema:'eacguard.diagnostics.v1', request_id:randomUUID().replaceAll('-', ''),
    sent_at_ms:Date.now(), groups, ...changes
  });
  const expect = (name, ok) => check('V8 ' + name, Boolean(ok));
  const seal = data => sealEvidence(data).envelope;
  const post = (token, raw) => call('POST', path, {token, raw});
  const list = token => call('GET', path + '/receipts', {token});
  const get = (token, id) => call('GET', path + '/receipt?id=' + encodeURIComponent(id), {token});
  const remove = (token, id) => call('POST', path + '/delete', {token, body:{report_id:id}});
  const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const allowed = ['accepted','duplicate','report_id','groups','received_at_ms','expires_at_ms'];
  const values = Object.values(groups).flatMap(g => Object.keys(g));
  const privateFields = ['request_id','sent_at_ms', ...values];
  const clean = r => !r.buf.includes(canary) && !privateFields.some(k => r.buf.includes('"' + k + '"'));
  const receipt = (row, expected) => object(row) &&
    Object.keys(row).every(k => allowed.includes(k)) &&
    typeof row.report_id === 'string' && /^[0-9a-f]{32}$/.test(row.report_id) &&
    Number.isSafeInteger(row.received_at_ms) && row.received_at_ms > 0 &&
    Number.isSafeInteger(row.expires_at_ms) && row.expires_at_ms > row.received_at_ms &&
    Array.isArray(row.groups) && row.groups.length === expected.length &&
    expected.every(k => row.groups.includes(k));
  const matches = (row, original) => receipt(row, original.groups) &&
    row.report_id === original.report_id && row.received_at_ms === original.received_at_ms &&
    row.expires_at_ms === original.expires_at_ms;
  const listed = r => r.status === 200 && r.json?.ok === true && Array.isArray(r.json.receipts) &&
    r.json.receipts.every(row => Array.isArray(row?.groups) && receipt(row, row.groups) &&
      row.groups.every(k => Object.hasOwn(groups, k))) && clean(r);

  for (const [url, field, token] of [
    ['/v1/features/catalog', 'feature_catalog', dev],
    [path + '/catalog', 'diagnostic_catalog', access]
  ]) {
    const r = await call('GET', url, {token});
    expect(field + ' available', r.status === 200 && r.json?.ok === true && object(r.json[field]));
    if (field === 'diagnostic_catalog') {
      const catalog = r.json?.diagnostic_catalog;
      expect('catalog describes four closed groups', catalog?.schema === 'eacguard.diagnostics.v1' &&
        catalog.additional_fields === false && catalog.all_group_fields_required === true &&
        object(catalog.groups) && Object.keys(catalog.groups).length === 4 &&
        Object.keys(groups).every(k => Object.hasOwn(catalog.groups, k)));
    }
  }

  const data = report();
  const sealed = seal(data);
  const unauth = await post(undefined, sealed);
  expect('anonymous upload denied', unauth.status === 401 && clean(unauth));
  const plain = await post(dev, Buffer.from(JSON.stringify(data)));
  expect('plaintext report rejected', plain.status === 400 && clean(plain));
  const over=await post(dev,Buffer.alloc(16385));
  expect('oversize report rejected',over.status===413 && clean(over));
  const bad = [
    ['invalid schema', {schema:canary}],
    ['invalid request ID', {request_id:canary}],
    ['uppercase request ID', {request_id:'A'.repeat(32)}],
    ['expired report', {sent_at_ms:Date.now() - 86_400_000}],
    ['future report', {sent_at_ms:Date.now() + 86_400_000}],
    ['fractional timestamp', {sent_at_ms:Date.now() + 0.5}],
    ['extra top-level field', {note:canary}],
    ['empty group map', {groups:{}}],
    ['group array', {groups:[]}],
    ['unknown group', {groups:{...groups, other:{note:canary}}}],
    ['nested free text', {groups:{memory:{...groups.memory, label:canary}}}],
    ['free-text architecture', {groups:{platform:{...groups.platform, architecture:canary}}}],
    ['invalid CPU bucket', {groups:{platform:{...groups.platform, cpu_bucket:3}}}],
    ['incomplete group', {groups:{memory:{load_percent:40}}}],
    ['invalid percentage', {groups:{memory:{...groups.memory, load_percent:101}}}],
    ['unbucketed percentage', {groups:{memory:{...groups.memory, load_percent:47}}}],
    ['invalid available RAM bucket', {groups:{memory:{...groups.memory, available_gib_bucket:7}}}],
    ['negative queue depth', {groups:{performance:{...groups.performance, queue_depth:-1}}}],
    ['error code overflow', {groups:{reliability:{...groups.reliability, last_error:65536}}}],
    ['boolean counter', {groups:{reliability:{...groups.reliability, failed:true}}}]
  ];
  for (const [name, changes] of bad) {
    const r = await post(dev, seal(report(changes)));
    expect(name + ' rejected without echo', r.status === 400 && r.json?.accepted !== true && clean(r));
  }

  const sent = await post(dev, sealed);
  const first = sent.json;
  const valid = sent.status === 200 && clean(sent) && first?.accepted === true &&
    first.duplicate === false && receipt(first, Object.keys(groups)) && !sent.buf.includes(data.request_id);
  expect('four groups accepted with metadata only', valid);
  if (!valid) return;

  for (const [label, raw] of [['identical envelope', sealed], ['resealed report', seal(data)]]) {
    const r = await post(dev, raw);
    expect(label + ' reuses original receipt', r.status === 200 && clean(r) &&
      r.json?.accepted === true && r.json.duplicate === true && matches(r.json, first));
  }
  const single = {...data, groups:{memory:groups.memory}};
  const conflict = await post(dev, seal(single));
  expect('changed report conflicts', conflict.status === 409 && clean(conflict));
  const sentOther = await post(access, seal(single));
  const other = sentOther.json;
  const isolated = sentOther.status === 200 && clean(sentOther) && other?.accepted === true &&
    other.duplicate === false && receipt(other, ['memory']) && first.report_id !== other.report_id &&
    !sentOther.buf.includes(data.request_id);
  expect('second identity has independent request IDs and single group support', isolated);
  if (!isolated) return;
  const status=await call('GET',path+'/summary',{token:access});
  expect('summary includes only selected groups within authenticated scope',status.status===200 &&
    status.json.summary?.reports===1 && status.json.summary.groups.memory===1 &&
    status.json.summary.groups.platform===0 && status.json.summary.reports_with_failures===0 && clean(status));
  const all=await call('GET',path+'/summary',{token:dev});
  expect('summary counts deduplicated reports with errors and queue activity',all.status===200 &&
    all.json.summary.reports_with_failures===1 && all.json.summary.reports_with_retries===1 &&
    all.json.summary.reports_with_queued_work===1 && clean(all));

  for (const [name, r] of [
    ['list', await list(undefined)], ['read', await get(undefined, first.report_id)],
    ['delete', await remove(undefined, first.report_id)]
  ]) expect('anonymous ' + name + ' denied', r.status === 401 && clean(r));

  for (const [name, token, own, foreign] of [
    ['dev', dev, first, other], ['access', access, other, first]
  ]) {
    const rows = await list(token);
    expect(name + ' list contains one own receipt, no foreign receipt', listed(rows) &&
      rows.json.receipts.filter(row => matches(row, own)).length === 1 &&
      !rows.buf.includes(foreign.report_id));
    const r = await get(token, own.report_id);
    expect(name + ' reads own metadata only', r.status === 200 && clean(r) &&
      r.json?.ok === true && matches(r.json.receipt, own));
    const denied = await get(token, foreign.report_id);
    expect(name + ' cannot read another receipt', denied.status === 404 && clean(denied) &&
      !denied.buf.includes(foreign.report_id));
    const deniedDelete = await remove(token, foreign.report_id);
    expect(name + ' cannot delete another receipt', deniedDelete.status === 404 && clean(deniedDelete) &&
      !deniedDelete.buf.includes(foreign.report_id));
  }

  const invalid = await remove(access, canary);
  expect('invalid deletion ID rejected without echo', invalid.status === 400 && clean(invalid));
  for (const [name, token, own] of [['dev', dev, first], ['access', access, other]]) {
    const id = own.report_id;
    const deleted = await remove(token, id);
    expect(name + ' deletes own receipt', deleted.status === 200 && clean(deleted) &&
      deleted.json?.ok === true && deleted.json.deleted === true);
    const retried = await post(token,seal(name==='dev' ? data : single));
    expect(name + ' deleted data cannot be restored by late retry',retried.status===410 && clean(retried));
    const activity=await call('GET',path+'/summary',{token});
    expect(name + ' activity summary drops deleted rows',activity.json?.summary?.reports===0);
    const rows = await list(token);
    expect(name + ' deleted receipt absent from list', listed(rows) && !rows.buf.includes(id));
    const gone = await get(token, id);
    const again = await remove(token, id);
    expect(name + ' deleted receipt unavailable', gone.status === 404 && again.status === 404 &&
      clean(gone) && clean(again));
  }
}
