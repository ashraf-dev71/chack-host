// v2.5.0 services audit fixes. Run: node tests/v250.test.mjs
import assert from 'node:assert';
import * as proLogic from '../src/services/proLogic.ts';
import * as proService from '../src/services/proService.ts';
import * as ipService from '../src/services/ipService.ts';
import * as dnsLabLogic from '../src/services/dnsLabLogic.ts';
import * as dnsLabService from '../src/services/dnsLabService.ts';
import * as reportExport from '../src/services/reportExport.ts';
import * as watchlist from '../src/services/watchlist.ts';

const {
  classifyIpAddress, isPrivateIpAddress, parseSpf, parseDmarc, parseDkimRecord,
  emailScore, normalizeAnswerSet, csvCell, parseAsnNumber, parseRdapDomain,
  refreshSslInfo, propagationSummary,
} = proLogic;
const {
  dohJsonQuery, fetchRdap, fetchSslInfo, fetchSubdomains, getCachedCt,
  fetchWithTimeout, fetchDnsSecurity, clearDohCache, clearRdapCache, clearCtCache,
} = proService;
const { fetchIPDetails, fetchBulkLite, fetchCloudflareTrace, clearIPDetailsCache } = ipService;
const { parseDohResponse, isBlockedResolverHost, caaRestrictsIssuance } = dnsLabLogic;
const { fetchDnsLab, fetchReverse } = dnsLabService;
const { buildMarkdownReport, reportCsvCell } = reportExport;
const { worstDays, statusForEntry } = watchlist;

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log('ok -', name); };
const acheck = async (name, fn) => { await fn(); pass++; console.log('ok -', name); };

/* storage mocks (browser caches live in session/local storage) */
const makeStorage = () => {
  const m = new Map();
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: (k) => m.delete(k),
    _map: m,
  };
};
globalThis.sessionStorage = makeStorage();
globalThis.localStorage = makeStorage();

const realFetch = globalThis.fetch;
const jsonRes = (body, status = 200) => ({
  ok: status >= 200 && status < 300, status,
  headers: { get: () => null },
  json: async () => body,
  text: async () => JSON.stringify(body),
});
const doh = (answers = [], status = 0, extra = {}) => jsonRes({ Status: status, ...extra, Answer: answers });
const ans = (name, type, data) => ({ name: `${name}.`, type, TTL: 300, data });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const resetCaches = () => { clearDohCache?.(); clearRdapCache?.(); };

/* ---------- (4) expanded IPv6 classification ---------- */
check('expanded IPv6 classify on numeric groups', () => {
  assert.equal(classifyIpAddress('2001:0db8:0000:0000:0000:0000:0000:0001'), 'documentation');
  assert.equal(classifyIpAddress('0000:0000:0000:0000:0000:0000:0000:0001'), 'loopback');
  assert.equal(classifyIpAddress('0000:0000:0000:0000:0000:0000:0000:0000'), 'unspecified');
  assert.equal(classifyIpAddress('fe80:0000:0000:0000:0000:0000:0000:0001'), 'link-local');
  assert.equal(classifyIpAddress('fd00:0000:0000:0000:0000:0000:0000:0001'), 'private');
  assert.equal(classifyIpAddress('ff02:0000:0000:0000:0000:0000:0000:0001'), 'multicast');
  assert.equal(classifyIpAddress('0100:0000:0000:0000:0000:0000:0000:0001'), 'reserved');
  assert.equal(classifyIpAddress('0064:ff9b:0000:0000:0000:0000:0a00:0001'), 'reserved');
  assert.equal(classifyIpAddress('2001:4860:4860:0000:0000:0000:0000:8888'), 'public');
  assert.equal(classifyIpAddress('3fff:0000:0000:0000:0000:0000:0000:0001'), 'documentation');
  assert.equal(isPrivateIpAddress('fd00:0000:0000:0000:0000:0000:0000:0001'), true);
  assert.equal(isPrivateIpAddress('fe80:0000:0000:0000:0000:0000:0000:0001'), true);
  assert.equal(isBlockedResolverHost('2001:0db8:0000:0000:0000:0000:0000:0001'), true);
  assert.equal(isBlockedResolverHost('0100:0000:0000:0000:0000:0000:0000:0001'), true);
});

/* ---------- (5) SPF macros / redirect / exp-after-all / emailScore ---------- */
check('SPF macros legal, redirect terminator, exp/redirect after all', () => {
  assert.equal(parseSpf(['v=spf1 exists:%{ir}.%{v}._spf.example.com -all']).status, 'pass');
  assert.equal(parseSpf(['v=spf1 include:%{d}._spf.example.com -all']).status, 'pass');
  assert.equal(parseSpf(['v=spf1 a:%{d} mx -all']).status, 'pass');
  assert.equal(parseSpf(['v=spf1 redirect=_spf.example.com']).status, 'pass');
  assert.equal(parseSpf(['v=spf1 -all exp=explain.example.com']).status, 'pass');
  assert.equal(parseSpf(['v=spf1 -all redirect=_spf.example.com']).status, 'pass');
  assert.equal(parseSpf(['v=spf1 -all include:example.com']).status, 'warn');
  assert.equal(parseSpf(['v=spf1 exists:%{zz}.example.com -all']).status, 'warn');
  assert.equal(parseSpf(['v=spf1 a: -all']).status, 'warn');
  const scored = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 redirect=_spf.example.com',
    dmarcRecord: 'v=DMARC1; p=reject', dkimFound: true, ptrOk: true,
  });
  const spfItem = scored.items.find((i) => i.label === 'SPF');
  assert.ok(spfItem.points >= 18, `redirect SPF points ${spfItem.points}`);
  assert.doesNotMatch(spfItem.fix || '', /\+all/);
  const noAll = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 include:example.com',
    dmarcRecord: 'v=DMARC1; p=reject', dkimFound: true, ptrOk: true,
  });
  assert.doesNotMatch(noAll.items.find((i) => i.label === 'SPF').fix || '', /\+all lets anyone/);
});

/* ---------- (6) DKIM v= / p= base64 ---------- */
check('DKIM v must be DKIM1 if present, p base64 well-formed', () => {
  const key = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7';
  assert.ok(parseDkimRecord([`v=DKIM1; k=rsa; p=${key}`]));
  assert.ok(parseDkimRecord([`k=rsa; p=${key}`])); // v optional
  assert.equal(parseDkimRecord([`v=FOO1; k=rsa; p=${key}`]), null);
  assert.equal(parseDkimRecord(['v=DKIM1; p=ABCDEFGHIJKLMNOPQRSTU']), null); // len %4 == 1
  assert.equal(parseDkimRecord(['v=DKIM1; p=AB=CDEFGHIJKLMNOPQRSTUV']), null); // padding mid-value
  assert.equal(parseDkimRecord(['v=DKIM1; p=ABCDEFGHIJKLMNOPQRSTUV===']), null);
});

/* ---------- (16) DMARC sp, CAA ";", normalizeAnswerSet ---------- */
check('DMARC sp weaker warns; normalizeAnswerSet JSON key + SvcParams sort', () => {
  assert.equal(parseDmarc(['v=DMARC1; p=reject; sp=none']).status, 'warn');
  assert.equal(parseDmarc(['v=DMARC1; p=reject; sp=quarantine']).status, 'warn');
  assert.equal(parseDmarc(['v=DMARC1; p=reject; sp=reject']).status, 'pass');
  assert.equal(parseDmarc(['v=DMARC1; p=quarantine; sp=reject']).status, 'pass');
  assert.equal(parseDmarc(['v=DMARC1; p=reject; sp=banana']).status, 'warn');
  assert.deepEqual(JSON.parse(normalizeAnswerSet(['b.example.com', 'a.example.com'])),
    ['a.example.com', 'b.example.com']);
  assert.notEqual(normalizeAnswerSet(['a|b']), normalizeAnswerSet(['a', 'b']));
  assert.equal(
    normalizeAnswerSet(['1 svc.example.com. port=443 alpn=h2,h3 ipv4hint=192.0.2.1']),
    normalizeAnswerSet(['1 svc.example.com port=443 ipv4hint=192.0.2.1 alpn=h2,h3']),
  );
  const s = propagationSummary([
    { resolver: 'A', answers: ['a|b'] }, { resolver: 'B', answers: ['a|b'] },
    { resolver: 'C', answers: ['a', 'b'] },
  ]);
  assert.deepEqual(s.majority, ['a|b']);
  assert.equal(caaRestrictsIssuance(['0 issue ";"']).restricts, true);
});

await acheck('CAA issue ";" = no CA authorized (detail)', async () => {
  globalThis.fetch = async () => doh([]);
  const sec = await fetchDnsSecurity('caa-semi.example', ['v=spf1 -all'], ['0 issue ";"']);
  assert.equal(sec.caa.status, 'pass');
  assert.match(sec.caa.detail, /no (certificate authority|CA)/i);
});

/* ---------- (15) mdCell / CSV guards ---------- */
check('mdCell escapes <>&[]`; CSV guards leading-space formula', () => {
  const md = buildMarkdownReport({
    queriedDomain: 'x.example', ip: '1.2.3.4',
    city: '<script>alert(1)</script> & [link](http://evil) `code` | pipe',
  });
  assert.doesNotMatch(md, /<script>/);
  assert.match(md, /&lt;script&gt;/);
  assert.match(md, /\\\[link\\\]/);
  assert.match(md, /\\`code\\`/);
  assert.equal(csvCell('  =2+5'), `"\'  =2+5"`);
  assert.equal(csvCell('\t@SUM(A1)'), `"\'\t@SUM(A1)"`);
  assert.equal(reportCsvCell(' +2+5'), `"\' +2+5"`);
  assert.equal(csvCell('plain'), '"plain"');
});

/* ---------- (14) ASN parse/drop ---------- */
check('parseAsnNumber range/shape', () => {
  assert.equal(parseAsnNumber('AS15169'), 15169);
  assert.equal(parseAsnNumber(15169), 15169);
  assert.equal(parseAsnNumber('garbage'), null);
  assert.equal(parseAsnNumber(0), null);
  assert.equal(parseAsnNumber(-5), null);
  assert.equal(parseAsnNumber(1.5), null);
  assert.equal(parseAsnNumber(4294967296), null);
});

/* ---------- (8) SSL refresh + watchlist elapsed ---------- */
check('SSL daysRemaining recomputed; watchlist subtracts elapsed days', () => {
  assert.equal(typeof refreshSslInfo, 'function');
  const now = new Date('2026-12-30T00:00:00Z');
  const refreshed = refreshSslInfo({
    domain: 'x.example', issuer: 'CA', notBefore: '2026-12-01T00:00:00Z',
    notAfter: '2027-01-04T00:00:00Z', daysRemaining: 99, state: 'valid',
    dnsNames: [], source: 'test',
  }, now);
  assert.equal(refreshed.daysRemaining, 5);
  assert.equal(refreshed.state, 'expiring-soon');

  const t0 = Date.UTC(2026, 11, 1);
  const entry = {
    query: 'x.example', addedAt: t0, lastChecked: t0,
    expiryDays: 35, sslDays: null, status: 'ok',
  };
  assert.equal(worstDays(entry, t0 + 40 * 86400000), -5);
  assert.equal(statusForEntry(entry, t0 + 40 * 86400000), 'expired');
  assert.equal(worstDays({ expiryDays: 90, sslDays: 10 }), 10); // legacy shape unchanged
});

check('CT cache read recomputes SSL days (v2 prefix)', () => {
  clearCtCache?.();
  const at = Date.now() - 11 * 3600000; // within 12h TTL, across a day boundary
  const notAfter = new Date(Date.now() + 5 * 86400000 + 3600000).toISOString();
  globalThis.localStorage.setItem('checkhost_ct_v2:ssl-age.example', JSON.stringify({
    at,
    ssl: {
      domain: 'ssl-age.example', issuer: 'CA',
      notBefore: new Date(Date.now() - 30 * 86400000).toISOString(),
      notAfter, daysRemaining: 6, state: 'valid', dnsNames: [], source: 'test',
    },
  }));
  const cached = getCachedCt('ssl-age.example');
  assert.ok(cached?.ssl, 'cached ssl present');
  assert.equal(cached.ssl.daysRemaining, 5);
});

/* ---------- (3)+(9) DoH status/TC fallback, dedupe+cache, resolver health ---------- */
await acheck('DoH only Status 0/3 ok; 1/4/TC fall to next resolver', async () => {
  resetCaches();
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('cloudflare-dns.com')) return doh([], 1);
    if (u.includes('dns.google')) return doh([ans('status1.example', 1, '192.0.2.1')]);
    throw new Error('unexpected ' + u);
  };
  const r1 = await dohJsonQuery('status1.example', 'A');
  assert.equal(r1.ok, true);
  assert.equal(r1.resolver, 'Google');

  resetCaches();
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('cloudflare-dns.com')) return doh([ans('tc.example', 1, '192.0.2.1')], 0, { TC: true });
    if (u.includes('dns.google')) return doh([ans('tc.example', 1, '192.0.2.2')]);
    throw new Error('unexpected ' + u);
  };
  const r2 = await dohJsonQuery('tc.example', 'A');
  assert.equal(r2.ok, true);
  assert.equal(r2.data.Answer[0].data, '192.0.2.2');

  resetCaches();
  globalThis.fetch = async () => doh([], 4);
  const r3 = await dohJsonQuery('notimp.example', 'A');
  assert.equal(r3.ok, false);

  assert.equal(parseDohResponse({ Status: 0, TC: true, Answer: [] }, 'x.example', 'A').status, 'error');
  assert.equal(parseDohResponse({ Status: 1 }, 'x.example', 'A').status, 'error');
});

await acheck('dohJsonQuery in-flight dedupe + 45s cache', async () => {
  resetCaches();
  let calls = 0;
  globalThis.fetch = async () => { calls++; await sleep(30); return doh([ans('dedupe.example', 1, '192.0.2.9')]); };
  const [a, b] = await Promise.all([
    dohJsonQuery('dedupe.example', 'A'), dohJsonQuery('dedupe.example', 'A'),
  ]);
  assert.equal(a.ok, true); assert.equal(b.ok, true);
  assert.equal(calls, 1);
  const c = await dohJsonQuery('dedupe.example', 'A');
  assert.equal(c.ok, true);
  assert.equal(calls, 1, 'second query served from cache');
});

await acheck('resolver health: failed resolver skipped ~60s', async () => {
  resetCaches();
  const seen = [];
  globalThis.fetch = async (url) => {
    const u = String(url); seen.push(u);
    if (u.includes('cloudflare-dns.com')) throw new Error('cf down');
    return doh([]);
  };
  await dohJsonQuery('health1.example', 'A');
  seen.length = 0;
  const r = await dohJsonQuery('health2.example', 'A');
  assert.equal(r.ok, true);
  assert.ok(!seen.some((u) => u.includes('cloudflare-dns.com')), `cloudflare skipped: ${seen}`);
  resetCaches();
});

/* ---------- (7)+(10) RDAP ldhName, source label, cache, dedupe ---------- */
await acheck('RDAP ldhName mismatch rejected, fallback source label actual', async () => {
  resetCaches();
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('rdap.org')) return jsonRes({ ldhName: 'other.example', entities: [], events: [], status: [], nameservers: [] });
    if (u.includes('data.iana.org')) return jsonRes({ services: [[['example'], ['https://rdap.registry.example/']]] });
    if (u.includes('rdap.registry.example')) return jsonRes({ ldhName: 'match.example', entities: [], events: [], status: [], nameservers: [] });
    throw new Error('unexpected ' + u);
  };
  const info = await fetchRdap('match.example', false);
  assert.equal(info.name, 'match.example');
  assert.match(info.source, /rdap\.registry\.example/);
  assert.doesNotMatch(info.source, /rdap\.org/);
  assert.throws(() => parseRdapDomain({ ldhName: 'nope.example' }, 'match.example'));
});

await acheck('RDAP cache 1h positive / negative + in-flight dedupe', async () => {
  resetCaches();
  let calls = 0;
  globalThis.fetch = async () => {
    calls++; await sleep(20);
    return jsonRes({ ldhName: 'cached.example', entities: [], events: [], status: [], nameservers: [] });
  };
  const [a, b] = await Promise.all([fetchRdap('cached.example', false), fetchRdap('cached.example', false)]);
  assert.equal(a.name, 'cached.example'); assert.equal(b.name, 'cached.example');
  assert.equal(calls, 1, 'concurrent RDAP deduped');
  await fetchRdap('cached.example', false);
  assert.equal(calls, 1, 'RDAP served from cache');

  resetCaches();
  let calls404 = 0;
  globalThis.fetch = async () => { calls404++; return jsonRes({}, 404); };
  await assert.rejects(fetchRdap('gone.example', false), (e) => e.code === 'not-found');
  await assert.rejects(fetchRdap('gone.example', false), (e) => e.code === 'not-found');
  assert.equal(calls404, 1, 'RDAP negative cached');
});

/* ---------- (2)+(13) CT cache poisoning, subdomain cap ---------- */
await acheck('CT empty subdomains never poison cache; both-empty negative only', async () => {
  clearCtCache?.();
  // Spotter empty, crt.sh has names -> crt names win and cache.
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('certspotter')) return jsonRes([]);
    if (u.includes('crt.sh')) return jsonRes([{ name_value: 'www.poison.example\nmail.poison.example', issuer_name: 'CA', not_before: '2026-01-01 00:00:00', not_after: '2027-01-01 00:00:00' }]);
    throw new Error('unexpected ' + u);
  };
  assert.deepEqual(await fetchSubdomains('poison.example'),
    ['mail.poison.example', 'www.poison.example']);

  // Spotter empty + crt failure = unknown, and a later retry can succeed.
  let crtDown = true;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('certspotter')) return jsonRes([]);
    if (u.includes('crt.sh')) {
      if (crtDown) throw new Error('crt down');
      return jsonRes([{ name_value: 'www.retry.example', issuer_name: 'CA', not_before: '2026-01-01 00:00:00', not_after: '2027-01-01 00:00:00' }]);
    }
    throw new Error('unexpected ' + u);
  };
  await assert.rejects(fetchSubdomains('retry.example'), /unknown/i);
  crtDown = false;
  assert.deepEqual(await fetchSubdomains('retry.example'), ['www.retry.example']);

  // Both empty = negative cached: second call makes no fetch.
  let calls = 0;
  globalThis.fetch = async (url) => {
    calls++;
    return jsonRes([]);
  };
  assert.deepEqual(await fetchSubdomains('both-empty.example'), []);
  const afterFirst = calls;
  assert.deepEqual(await fetchSubdomains('both-empty.example'), []);
  assert.equal(calls, afterFirst, 'both-empty negative cached');
});

await acheck('subdomains capped at 2000 with truncated flag', async () => {
  clearCtCache?.();
  const names = Array.from({ length: 2500 }, (_, i) => `h${i}.many.example`).join('\n');
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('certspotter')) throw new Error('spotter down');
    if (u.includes('crt.sh')) return jsonRes([{ name_value: names, issuer_name: 'CA', not_before: '2026-01-01 00:00:00', not_after: '2027-01-01 00:00:00' }]);
    throw new Error('unexpected ' + u);
  };
  const subs = await fetchSubdomains('many.example');
  assert.equal(subs.length, 2000);
  assert.equal(subs.truncated, true);
  assert.equal(getCachedCt('many.example')?.subdomainsTruncated, true);
});

/* ---------- (13) response size cap ---------- */
await acheck('fetchWithTimeout caps response size', async () => {
  globalThis.fetch = async () => new Response('x'.repeat(5000), { status: 200 });
  await assert.rejects(fetchWithTimeout('https://x.example/', 4000, undefined, undefined, 1024)
    .then((r) => r.text()), /too large/i);
  globalThis.fetch = async () => ({
    ok: true, status: 200, headers: { get: (h) => (h === 'content-length' ? '99999999' : null) },
    json: async () => ({}), text: async () => '',
  });
  await assert.rejects(fetchWithTimeout('https://x.example/', 4000, undefined, undefined, 1024), /too large/i);
});

/* ---------- (1) domain -> private IP: no geo, no probe; bulk same ---------- */
await acheck('domain resolving to private IP: DNS-only partial, no geo/probe leak', async () => {
  resetCaches(); clearIPDetailsCache();
  const urls = [];
  globalThis.fetch = async (url) => {
    const u = String(url); urls.push(u);
    const parsed = new URL(u);
    const name = parsed.searchParams.get('name') || '';
    const type = parsed.searchParams.get('type');
    if (name === 'lan.example' && type === 'A') return doh([ans(name, 1, '192.168.1.50')]);
    return doh([]);
  };
  const details = await fetchIPDetails('lan.example');
  assert.equal(details.ip, '192.168.1.50');
  assert.equal(details.geoKnown, false);
  assert.ok(details.dnsData, 'DNS data kept');
  assert.ok(!urls.some((u) => u.includes('ipwho.is') || u.includes('freeipapi.com')), urls.join(' | '));
  assert.ok(!urls.some((u) => u.includes('lan.example/favicon') || u === 'https://lan.example/'), urls.join(' | '));
});

await acheck('bulk domain resolving to private IP: no geo call', async () => {
  resetCaches();
  const urls = [];
  globalThis.fetch = async (url) => {
    const u = String(url); urls.push(u);
    if (u.includes('rdap.org')) return jsonRes({ ldhName: 'lanbulk.example', entities: [], events: [], status: [], nameservers: [] });
    const parsed = new URL(u);
    const name = parsed.searchParams.get('name') || '';
    const type = parsed.searchParams.get('type');
    if (name === 'lanbulk.example' && type === 'A') return doh([ans(name, 1, '10.0.0.7')]);
    return doh([]);
  };
  const row = await fetchBulkLite('lanbulk.example');
  assert.equal(row.ip, '10.0.0.7');
  assert.equal(row.geoKnown, false);
  assert.match(row.geoError || row.error || '', /private/i);
  assert.ok(!urls.some((u) => u.includes('ipwho.is') || u.includes('freeipapi.com')), urls.join(' | '));
});

/* ---------- (7)+(14) geo normalized compare, flag/ASN validation ---------- */
await acheck('geo IP compare normalized; bad flag URL / ASN dropped', async () => {
  clearIPDetailsCache();
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('ipwho.is')) return jsonRes({
      success: true, ip: '2001:4860:4860::8888', city: 'X', country: 'Y', country_code: 'US',
      latitude: 1, longitude: 2, timezone: { id: 'UTC' },
      flag: { img: 'https://127.0.0.1/flag.svg' },
      connection: { asn: 'garbage', org: 'Org' },
    });
    throw new Error('unexpected ' + u);
  };
  const details = await fetchIPDetails('2001:4860:4860:0000:0000:0000:0000:8888');
  assert.equal(details.ip, '2001:4860:4860::8888');
  assert.equal(details.countryFlagSvg, undefined);
  assert.equal(details.connection.asn, undefined);
});

/* ---------- (9) geo hedge ---------- */
await acheck('geo hedge: fast primary = no fallback request; slow primary hedges ~800ms', async () => {
  clearIPDetailsCache();
  const urls = [];
  globalThis.fetch = async (url) => {
    const u = String(url); urls.push(u);
    if (u.includes('ipwho.is')) return jsonRes({
      success: true, ip: '203.0.113.10'.replace('203.0.113', '45.33.32'), city: 'X', country: 'Y',
      country_code: 'US', latitude: 1, longitude: 2, timezone: { id: 'UTC' }, connection: {},
    });
    throw new Error('fallback must not be called: ' + u);
  };
  const fast = await fetchIPDetails('45.33.32.10');
  assert.equal(fast.source, 'ipwho.is');
  assert.ok(!urls.some((u) => u.includes('freeipapi.com')));

  clearIPDetailsCache();
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.includes('ipwho.is')) {
      await sleep(1500);
      return jsonRes({
        success: true, ip: '45.33.32.11', city: 'Slow', country: 'Y', country_code: 'US',
        latitude: 1, longitude: 2, timezone: { id: 'UTC' }, connection: {},
      });
    }
    if (u.includes('freeipapi.com')) return jsonRes({
      ipAddress: '45.33.32.11', cityName: 'Fast', countryName: 'Y', countryCode: 'US',
      latitude: 1, longitude: 2,
    });
    throw new Error('unexpected ' + u);
  };
  const t0 = Date.now();
  const slow = await fetchIPDetails('45.33.32.11');
  const elapsed = Date.now() - t0;
  assert.equal(slow.city, 'Fast');
  assert.ok(elapsed >= 700 && elapsed < 1400, `hedge elapsed ${elapsed}ms`);
});

/* ---------- (10)+(11) dedupe fetchIPDetails/trace; partial DNS not cached ---------- */
await acheck('fetchIPDetails concurrent dedupe', async () => {
  clearIPDetailsCache();
  let geoCalls = 0;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('ipwho.is')) {
      geoCalls++; await sleep(30);
      return jsonRes({
        success: true, ip: '45.33.32.12', city: 'X', country: 'Y', country_code: 'US',
        latitude: 1, longitude: 2, timezone: { id: 'UTC' }, connection: {},
      });
    }
    throw new Error('unexpected ' + u);
  };
  const [a, b] = await Promise.all([fetchIPDetails('45.33.32.12'), fetchIPDetails('45.33.32.12')]);
  assert.equal(a.ip, '45.33.32.12'); assert.equal(b.ip, '45.33.32.12');
  assert.equal(geoCalls, 1);
});

await acheck('partial DNS (unknownTypes>0) result is not cached', async () => {
  resetCaches(); clearIPDetailsCache();
  let geoCalls = 0;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('ipwho.is')) {
      geoCalls++;
      return jsonRes({
        success: true, ip: '93.184.216.34', city: 'X', country: 'Y', country_code: 'US',
        latitude: 1, longitude: 2, timezone: { id: 'UTC' }, connection: {},
      });
    }
    if (u.includes('favicon.ico') || u === 'https://partial-dns.example/') throw new Error('no probe');
    const parsed = new URL(u);
    const name = parsed.searchParams.get('name') || '';
    const type = parsed.searchParams.get('type');
    if (type === 'TXT') throw new Error('txt down');
    if (name === 'partial-dns.example' && type === 'A') return doh([ans(name, 1, '93.184.216.34')]);
    return doh([]);
  };
  const first = await fetchIPDetails('partial-dns.example');
  assert.ok(first.dnsData.unknownTypes.includes('TXT'));
  resetCaches(); // DoH cache must not mask the IP-details cache check
  await fetchIPDetails('partial-dns.example');
  assert.equal(geoCalls, 2, 'partial result re-fetched, not served from cache');
});

await acheck('fetchCloudflareTrace concurrent dedupe', async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls++; await sleep(30);
    return {
      ok: true, status: 200, headers: { get: () => null },
      text: async () => 'fl=1\nh=cloudflare.com\nip=45.33.32.1\ncolo=DHK\nloc=BD\n',
      json: async () => ({}),
    };
  };
  const [a, b] = await Promise.all([
    fetchCloudflareTrace({ force: true }), fetchCloudflareTrace({ force: true }),
  ]);
  assert.equal(a.ip, '45.33.32.1'); assert.equal(b.ip, '45.33.32.1');
  assert.equal(calls, 1);
});

/* ---------- (12) reverse / dangling partial error = unknown ---------- */
await acheck('reverse: forward error + no match = unknown, not mismatch', async () => {
  resetCaches();
  globalThis.fetch = async (url) => {
    const parsed = new URL(String(url));
    const name = parsed.searchParams.get('name') || '';
    const type = parsed.searchParams.get('type');
    if (type === 'PTR') return doh([ans(name, 12, 'host.rev.example.')]);
    if (type === 'A') throw new Error('a down');
    return doh([]);
  };
  const row = await fetchReverse('45.33.32.20');
  assert.equal(row.verdict, 'unknown');
});

await acheck('dangling: target A error + AAAA nodata = unknown risk', async () => {
  resetCaches();
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (!u.includes('name=')) return doh([]); // propagation/speed direct resolvers also carry name=
    const parsed = new URL(u);
    const name = parsed.searchParams.get('name') || '';
    const type = parsed.searchParams.get('type');
    if (name === 'dangle2.example' && type === 'CNAME') return doh([ans(name, 5, 'gone.github.io.')]);
    if (name === 'gone.github.io' && type === 'A') throw new Error('a down');
    return doh([]);
  };
  const lab = await fetchDnsLab('dangle2.example');
  assert.equal(lab.dangling.length, 1);
  assert.equal(lab.dangling[0].risk, 'unknown');
});

/* ---------- (9) DNS Lab NXDOMAIN skips email/host-compare/speed ---------- */
await acheck('DNS Lab NXDOMAIN skips email, host-compare and speed queries', async () => {
  resetCaches();
  const names = [];
  globalThis.fetch = async (url) => {
    const parsed = new URL(String(url));
    names.push(parsed.searchParams.get('name') || '');
    return doh([], 3);
  };
  const lab = await fetchDnsLab('nx-skip.example');
  assert.equal(lab.nxdomain, true);
  assert.deepEqual(lab.speed, []);
  assert.ok(lab.hostCompare.every((r) => r.a === null && r.aaaa === null && r.cname === null));
  assert.ok(!names.some((n) => n.includes('_dmarc') || n.includes('_domainkey') ||
    n.startsWith('www.') || n.startsWith('mail.') || n.includes('checkhost-wildcard')),
    names.join(' | '));
  assert.equal(lab.email.spf.status, 'unknown');
});

globalThis.fetch = realFetch;
console.log(`\nAll ${pass} v2.5.0 services tests passed`);
