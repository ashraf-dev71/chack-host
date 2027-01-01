/* v2.6.1 DNS Resolver Check (s5-final) ship gate.
   Recorded-style Cloudflare + Google DoH JSON fixtures, classifier
   precedence, hostname/value validation, fetch retry + SERVFAIL cd=1,
   and source checks (button in DomainDNSCard, lazy panel).
   Contract: src/services/resolverCheck.ts exports normalizeHostname,
   validateValue, parseDohResponse(resolver, json, name, type, latencyMs),
   classify(samples, { name, type, newValue, oldValue, checkedAt }),
   fetchResolverCheck(name, type, fetchImpl).
   Accessors tolerate field-name variants (kind/status, values/records)
   but verdict semantics are asserted exactly. */
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import {
  normalizeHostname, validateValue, parseDohResponse, classify, fetchResolverCheck,
} from '../src/services/resolverCheck.ts';

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log('ok -', name); };
const acheck = async (name, fn) => { await fn(); pass++; console.log('ok -', name); };
const src = (rel) => readFileSync(new URL('../' + rel, import.meta.url), 'utf8');

/* ---------- shape-tolerant accessors ---------- */
const normKind = (raw) => {
  if (raw == null) return null;
  const k = String(raw).toLowerCase().replace(/[_\s]+/g, '-');
  const map = {
    ok: 'ok', answered: 'ok', answer: 'ok', success: 'ok', records: 'ok',
    nodata: 'nodata', 'no-data': 'nodata', empty: 'nodata',
    nxdomain: 'nxdomain', partial: 'partial', truncated: 'partial',
    unknown: 'unknown', error: 'unknown', servfail: 'unknown', failed: 'unknown',
    exact: 'exact', 'exact-new': 'exact', 'exact-match': 'exact', match: 'exact',
    'new-plus-extras': 'new-plus-extras', extras: 'new-plus-extras',
    'new-with-extras': 'new-plus-extras', 'present-with-extras': 'new-plus-extras',
    'old-served': 'old-served', old: 'old-served', 'old-still-served': 'old-served',
    mixed: 'mixed', none: 'none', 'none-match': 'none', 'no-match': 'none', absent: 'none',
    agree: 'agree', agreed: 'agree', differ: 'differ', different: 'differ',
    disagree: 'differ',
  };
  return map[k] ?? k;
};
const rawKind = (o) => o?.kind ?? o?.verdict ?? o?.status ?? o?.outcome ?? o?.state ?? o?.type;
const sampleKind = (s) => {
  if (s?.partial === true || s?.isPartial === true) return 'partial';
  const k = normKind(rawKind(s));
  if (k) return k;
  return valuesOf(s).length ? 'ok' : 'unknown';
};
const verdictKind = (v) => normKind(typeof v === 'string' ? v : rawKind(v));

function valuesOf(s) {
  const arr = s?.values ?? s?.records ?? s?.answers ?? s?.data ?? s?.value ?? [];
  const list = Array.isArray(arr) ? arr : [arr];
  const out = list.filter((x) => x != null && x !== '').map((x) => {
    if (typeof x === 'string') return x;
    const host = x.exchange ?? x.host ?? x.target ?? x.value ?? x.data ?? x.name;
    if (x.priority != null && host != null && !/^\d+\s/.test(String(host)))
      return `${x.priority} ${host}`;
    return String(host ?? x);
  });
  if (!out.length) {
    const t = s?.cnameTarget ?? s?.target ?? s?.chain?.at?.(-1);
    if (typeof t === 'string' && t) out.push(t);
  }
  return out;
}
const sorted = (a) => [...a].sort();
const sameSet = (a, b) => assert.deepEqual(sorted(a), sorted(b));

/* normalizeHostname: string|null or { ok, value|hostname|name, error } */
const normHost = (input) => {
  let r;
  try { r = normalizeHostname(input); } catch { return null; }
  if (typeof r === 'string') return r || null;
  if (!r || typeof r !== 'object') return null;
  if (r.ok === false || r.valid === false || r.error) return null;
  return r.value ?? r.hostname ?? r.name ?? r.host ?? null;
};

/* validateValue: (type, value) or (value, type); boolean | canonical
   string|null | { ok|valid, value|canonical, error }. Detect arg order
   once from a known-valid A value, then test semantics in that order. */
const validResult = (r) => {
  if (typeof r === 'boolean') return r;
  if (typeof r === 'string') return r.length > 0;
  if (!r || typeof r !== 'object') return false;
  if (typeof r.ok === 'boolean') return r.ok;
  if (typeof r.valid === 'boolean') return r.valid;
  if (typeof r.isValid === 'boolean') return r.isValid;
  if (r.error) return false;
  return r.value != null || r.canonical != null;
};
const tryValidate = (a, b) => { try { return validateValue(a, b); } catch { return null; } };
const typeFirst = validResult(tryValidate('A', '192.0.2.1'));
const validate = (type, value) =>
  typeFirst ? tryValidate(type, value) : tryValidate(value, type);
const isValid = (type, value) => validResult(validate(type, value));

/* ---------- recorded-style DoH JSON fixtures ---------- */
const TYPE_NUM = { A: 1, AAAA: 28, CNAME: 5, MX: 15, TXT: 16, SOA: 6 };
const ans = (name, type, TTL, data) => ({ name, type: TYPE_NUM[type], TTL, data });
const soa = (name) => ans(name, 'SOA', 300,
  'ns1.example.com. hostmaster.example.com. 2027010101 7200 3600 1209600 300');
const cfJson = (name, type, over = {}) => ({
  Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false,
  Question: [{ name, type: TYPE_NUM[type] }], ...over,
});
const googJson = (name, type, over = {}) => ({
  Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false,
  Question: [{ name, type: TYPE_NUM[type] }],
  Comment: 'Response from 192.0.2.53.', ...over,
});
const parse = (resolver, json, name, type) =>
  parseDohResponse(resolver, json, name, type, 42);
const pair = (name, type, cfOver, googOver) => [
  parse('cloudflare', cfJson(name, type, cfOver), name, type),
  parse('google', googJson(name, type, googOver), name, type),
];
const aPair = (cfIps, googIps, name = 'example.com') => pair(name, 'A',
  { Answer: cfIps.map((ip) => ans(`${name}.`, 'A', 300, ip)) },
  { Answer: googIps.map((ip) => ans(`${name}.`, 'A', 240, ip)) });
const CHECKED_AT = 1_767_225_600_000;
const verdict = (samples, opts = {}) => classify(samples, {
  name: 'example.com', type: 'A', newValue: undefined, oldValue: undefined,
  checkedAt: CHECKED_AT, ...opts,
});

/* ---------- fixture ship gate: cross-provider equality ---------- */

check('fixture: long chunked TXT >255 chars, different chunk splits, equal', () => {
  const full = 'v=DKIM1; k=rsa; p=' + 'Ab1+/xY9'.repeat(40); // 338 chars
  assert.ok(full.length > 255);
  const chunk = (s, n) => {
    const parts = [];
    for (let i = 0; i < s.length; i += n) parts.push(`"${s.slice(i, i + n)}"`);
    return parts.join(' ');
  };
  const [cf, goog] = pair('sel._domainkey.example.com', 'TXT',
    { Answer: [ans('sel._domainkey.example.com.', 'TXT', 3600, chunk(full, 255))] },
    { Answer: [ans('sel._domainkey.example.com.', 'TXT', 3600, chunk(full, 100))] });
  assert.equal(sampleKind(cf), 'ok');
  assert.deepEqual(valuesOf(cf), [full]);
  assert.deepEqual(valuesOf(goog), [full]);
  assert.equal(verdictKind(verdict([cf, goog],
    { name: 'sel._domainkey.example.com', type: 'TXT', newValue: full })), 'exact');
});

check('fixture: escaped TXT (\\" \\\\ \\DDD) decoded, chunked variant equal', () => {
  const expected = 'v=spf1 include:_spf.example.com "quoted" back\\slash space end -all';
  const cfData = '"v=spf1 include:_spf.example.com \\"quoted\\" back\\\\slash\\032space end -all"';
  const googData = '"v=spf1 include:_spf.example.com \\"quoted\\" " "back\\\\slash\\032space end -all"';
  const [cf, goog] = pair('example.com', 'TXT',
    { Answer: [ans('example.com.', 'TXT', 300, cfData)] },
    { Answer: [ans('example.com.', 'TXT', 300, googData)] });
  assert.deepEqual(valuesOf(cf), [expected]);
  assert.deepEqual(valuesOf(goog), [expected]);
  // Quoted paste of the full record also matches exactly.
  assert.equal(verdictKind(verdict([cf, goog],
    { type: 'TXT', newValue: `"${expected}"` })), 'exact');
});

check('fixture: AAAA compressed vs expanded equal; embedded-IPv4 equal', () => {
  const [cf, goog] = pair('example.com', 'AAAA',
    { Answer: [ans('example.com.', 'AAAA', 300, '2606:4700:4700::1111')] },
    { Answer: [ans('example.com.', 'AAAA', 300, '2606:4700:4700:0000:0000:0000:0000:1111')] });
  sameSet(valuesOf(cf), valuesOf(goog));
  assert.equal(verdictKind(verdict([cf, goog],
    { type: 'AAAA', newValue: '2606:4700:4700:0:0:0:0:1111' })), 'exact');
  const [cf2, goog2] = pair('example.com', 'AAAA',
    { Answer: [ans('example.com.', 'AAAA', 300, '::ffff:192.0.2.1')] },
    { Answer: [ans('example.com.', 'AAAA', 300, '0:0:0:0:0:ffff:c000:0201')] });
  sameSet(valuesOf(cf2), valuesOf(goog2));
});

check('fixture: MX same priority, case/trailing-dot differ, equal', () => {
  const [cf, goog] = pair('example.com', 'MX',
    { Answer: [ans('example.com.', 'MX', 300, '10 Mail.Example.COM.'),
               ans('example.com.', 'MX', 300, '20 mail2.example.com.')] },
    { Answer: [ans('example.com.', 'MX', 300, '20 mail2.example.com'),
               ans('example.com.', 'MX', 300, '10 mail.example.com')] });
  sameSet(valuesOf(cf).map((v) => v.toLowerCase().replace(/\.$/, '')),
          valuesOf(goog).map((v) => v.toLowerCase().replace(/\.$/, '')));
  assert.equal(verdictKind(verdict([cf, goog], { type: 'MX' })), 'agree');
});

check('fixture: MX priority differ => unequal, differ; pinned priority not exact', () => {
  const [cf, goog] = pair('example.com', 'MX',
    { Answer: [ans('example.com.', 'MX', 300, '10 mail.example.com.')] },
    { Answer: [ans('example.com.', 'MX', 300, '20 mail.example.com.')] });
  assert.notDeepEqual(sorted(valuesOf(cf)), sorted(valuesOf(goog)));
  assert.equal(verdictKind(verdict([cf, goog], { type: 'MX' })), 'differ');
  // Hostname-only expectation ignores priority...
  assert.equal(verdictKind(verdict([cf, goog],
    { type: 'MX', newValue: 'mail.example.com' })), 'exact');
  // ...but "10 mail.example.com" pins it: Google's 20 is not exact.
  assert.notEqual(verdictKind(verdict([cf, goog],
    { type: 'MX', newValue: '10 mail.example.com' })), 'exact');
});

check('fixture: CNAME chain to terminal A (order differs) => ok + exact', () => {
  const chain = (rev) => {
    const rows = [
      ans('www.example.com.', 'CNAME', 300, 'target.example.net.'),
      ans('target.example.net.', 'A', 120, '192.0.2.10'),
    ];
    return { Answer: rev ? rows.reverse() : rows };
  };
  const [cf, goog] = pair('www.example.com', 'A', chain(false), chain(true));
  assert.equal(sampleKind(cf), 'ok');
  assert.deepEqual(valuesOf(cf), ['192.0.2.10']);
  assert.deepEqual(valuesOf(goog), ['192.0.2.10']);
  assert.equal(verdictKind(verdict([cf, goog],
    { name: 'www.example.com', newValue: '192.0.2.10' })), 'exact');
  // For a CNAME query the target itself is the answer, not partial.
  const [c1, c2] = pair('www.example.com', 'CNAME',
    { Answer: [ans('www.example.com.', 'CNAME', 300, 'Target.Example.NET.')] },
    { Answer: [ans('www.example.com.', 'CNAME', 300, 'target.example.net')] });
  assert.equal(sampleKind(c1), 'ok');
  assert.equal(verdictKind(verdict([c1, c2],
    { name: 'www.example.com', type: 'CNAME', newValue: 'TARGET.example.net.' })), 'exact');
});

check('fixture: CNAME-only answer for A query is partial, blocks exact', () => {
  const [cf, goog] = pair('www.example.com', 'A',
    { Answer: [ans('www.example.com.', 'A', 300, '192.0.2.10')] },
    { Answer: [ans('www.example.com.', 'CNAME', 300, 'elsewhere.example.net.')] });
  assert.equal(sampleKind(goog), 'partial');
  const v = verdict([cf, goog], { name: 'www.example.com', newValue: '192.0.2.10' });
  assert.notEqual(verdictKind(v), 'exact');
  assert.equal(verdictKind(v), 'new-plus-extras'); // partial dissent named, not silenced
});

check('fixture: NODATA both (NOERROR + SOA authority) => nodata kind', () => {
  const [cf, goog] = pair('example.com', 'MX',
    { Authority: [soa('example.com.')] }, { Authority: [soa('example.com.')] });
  assert.equal(sampleKind(cf), 'nodata');
  assert.equal(sampleKind(goog), 'nodata');
  assert.deepEqual(valuesOf(cf), []); // Authority SOA is not a record
  assert.equal(verdictKind(verdict([cf, goog], { type: 'MX' })), 'nodata');
  // Precedence: nodata beats none even when a new value was given.
  assert.equal(verdictKind(verdict([cf, goog],
    { type: 'MX', newValue: '10 mail.example.com' })), 'nodata');
});

check('fixture: NXDOMAIN both => nxdomain kind, beats none', () => {
  const [cf, goog] = pair('nope.example.com', 'A',
    { Status: 3, Authority: [soa('example.com.')] },
    { Status: 3, Authority: [soa('example.com.')] });
  assert.equal(sampleKind(cf), 'nxdomain');
  assert.equal(sampleKind(goog), 'nxdomain');
  assert.equal(verdictKind(verdict([cf, goog], { name: 'nope.example.com' })), 'nxdomain');
  assert.equal(verdictKind(verdict([cf, goog],
    { name: 'nope.example.com', newValue: '192.0.2.1' })), 'nxdomain');
});

check('fixture: TC=1 is partial (with and without answers), never exact', () => {
  const [cf, goog] = pair('example.com', 'TXT',
    { TC: true, Answer: [ans('example.com.', 'TXT', 300, '"v=spf1 -all"')] },
    { Answer: [ans('example.com.', 'TXT', 300, '"v=spf1 -all"')] });
  assert.equal(sampleKind(cf), 'partial');
  const v = verdict([cf, goog], { type: 'TXT', newValue: 'v=spf1 -all' });
  assert.notEqual(verdictKind(v), 'exact');
  assert.ok(['unknown', 'new-plus-extras'].includes(verdictKind(v)), verdictKind(v));
  const [tcEmpty] = pair('example.com', 'A', { TC: true }, {});
  assert.equal(sampleKind(tcEmpty), 'partial'); // not nodata
});

check('fixture: DKIM TXT case-differ => unequal, differ, not exact', () => {
  const upper = 'v=DKIM1; k=rsa; p=AbCdEfGhIjKlMnOp';
  const lower = 'v=DKIM1; k=rsa; p=abcdefghijklmnop';
  const [cf, goog] = pair('sel._domainkey.example.com', 'TXT',
    { Answer: [ans('sel._domainkey.example.com.', 'TXT', 3600, `"${upper}"`)] },
    { Answer: [ans('sel._domainkey.example.com.', 'TXT', 3600, `"${lower}"`)] });
  assert.notDeepEqual(valuesOf(cf), valuesOf(goog)); // TXT case preserved
  assert.equal(verdictKind(verdict([cf, goog],
    { name: 'sel._domainkey.example.com', type: 'TXT' })), 'differ');
  assert.equal(verdictKind(verdict([cf, goog],
    { name: 'sel._domainkey.example.com', type: 'TXT', newValue: upper })), 'mixed');
  // Substring is not a match.
  assert.equal(verdictKind(verdict([cf, cf],
    { name: 'sel._domainkey.example.com', type: 'TXT', newValue: 'v=DKIM1; k=rsa' })), 'none');
});

/* ---------- classifier precedence ---------- */
const NEW = '192.0.2.10';
const OLD = '198.51.100.7';
const OTHER = '203.0.113.9';

check('classify: exact set everywhere => exact', () => {
  assert.equal(verdictKind(verdict(aPair([NEW], [NEW]), { newValue: NEW })), 'exact');
});

check('classify: {new, old} everywhere, new only given => new-plus-extras, never exact', () => {
  const v = verdict(aPair([NEW, OLD], [OLD, NEW]), { newValue: NEW });
  assert.equal(verdictKind(v), 'new-plus-extras');
  const extras = v?.extras ?? v?.extraValues ?? v?.others;
  if (extras) assert.ok(JSON.stringify(extras).includes(OLD), 'extras names the old value');
});

check('classify: old present anywhere => old-served outranks extras/mixed/none', () => {
  // Both serve {new, old} and old is named: old-served, not new-plus-extras.
  assert.equal(verdictKind(verdict(aPair([NEW, OLD], [NEW, OLD]),
    { newValue: NEW, oldValue: OLD })), 'old-served');
  // Only one resolver still serves old, other is exact-new: still old-served.
  assert.equal(verdictKind(verdict(aPair([NEW], [OLD]),
    { newValue: NEW, oldValue: OLD })), 'old-served');
  // New nowhere, old present: old-served, not none.
  assert.equal(verdictKind(verdict(aPair([OLD], [OTHER]),
    { newValue: NEW, oldValue: OLD })), 'old-served');
  // Old named but absent, exact new everywhere: exact (no false alarm).
  assert.equal(verdictKind(verdict(aPair([NEW], [NEW]),
    { newValue: NEW, oldValue: OLD })), 'exact');
});

check('classify: mixed / none with a new value', () => {
  assert.equal(verdictKind(verdict(aPair([NEW], [OTHER]), { newValue: NEW })), 'mixed');
  assert.equal(verdictKind(verdict(aPair([OTHER], [OTHER]), { newValue: NEW })), 'none');
  assert.equal(verdictKind(verdict(aPair([OTHER], [OLD]), { newValue: NEW })), 'none');
  // NODATA on one side + exact on the other is mixed, not exact/nodata.
  const [cf] = aPair([NEW], [NEW]);
  const [, googNodata] = pair('example.com', 'A',
    {}, { Authority: [soa('example.com.')] });
  assert.equal(verdictKind(verdict([cf, googNodata], { newValue: NEW })), 'mixed');
});

check('classify: agree / differ with no values given (set order ignored)', () => {
  assert.equal(verdictKind(verdict(aPair([NEW, OTHER], [OTHER, NEW]))), 'agree');
  assert.equal(verdictKind(verdict(aPair([NEW], [OTHER]))), 'differ');
  assert.equal(verdictKind(verdict(aPair([NEW, OTHER], [NEW]))), 'differ');
});

check('classify: one core unknown => unknown, outranks exact and old-served', () => {
  const [cf] = aPair([NEW], [NEW]);
  const googBad = parse('google', { Status: 2 }, 'example.com', 'A'); // SERVFAIL
  assert.equal(sampleKind(googBad), 'unknown');
  assert.equal(verdictKind(verdict([cf, googBad], { newValue: NEW })), 'unknown');
  const [cfOld] = aPair([OLD], [OLD]);
  assert.equal(verdictKind(verdict([cfOld, googBad],
    { newValue: NEW, oldValue: OLD })), 'unknown');
  // Malformed JSON / garbage is unknown, never a guessed verdict.
  for (const junk of [null, 'html', { nope: 1 }, { Status: 'x' }]) {
    const s = parse('google', junk, 'example.com', 'A');
    assert.equal(sampleKind(s), 'unknown', JSON.stringify(junk));
  }
});

/* ---------- normalizeHostname ---------- */

check('normalizeHostname: _dmarc / DKIM selector underscore labels kept', () => {
  assert.equal(normHost('_dmarc.example.com'), '_dmarc.example.com');
  assert.equal(normHost('selector._domainkey.example.com'),
    'selector._domainkey.example.com');
  assert.equal(normHost('_DMARC.Example.COM.'), '_dmarc.example.com');
});

check('normalizeHostname: URL with scheme/port/path/query stripped', () => {
  assert.equal(normHost('https://www.Example.COM:8443/some/path?q=1#frag'),
    'www.example.com');
  assert.equal(normHost('http://example.com./'), 'example.com');
  assert.equal(normHost('  EXAMPLE.com.  '), 'example.com');
  assert.equal(normHost('münchen.de'), 'xn--mnchen-3ya.de'); // IDN -> punycode
});

check('normalizeHostname: invalid inputs rejected', () => {
  for (const bad of ['', '   ', 'exa mple.com', 'a..b.com', '-bad.com',
                     'bad-.com', 'http://', '.example.com', 'exam ple'])
    assert.equal(normHost(bad), null, JSON.stringify(bad));
});

/* ---------- validateValue ---------- */

check('validateValue: valid value per type accepted', () => {
  assert.ok(isValid('A', '192.0.2.1'));
  assert.ok(isValid('AAAA', '2606:4700:4700::1111'));
  assert.ok(isValid('AAAA', '::ffff:192.0.2.1'));
  assert.ok(isValid('CNAME', 'target.example.net'));
  assert.ok(isValid('CNAME', 'Target.Example.NET.'));
  assert.ok(isValid('MX', 'mail.example.com'));
  assert.ok(isValid('MX', '10 mail.example.com'));
  assert.ok(isValid('MX', '0 mail.example.com.'));
  assert.ok(isValid('TXT', 'v=spf1 include:_spf.example.com -all'));
  assert.ok(isValid('TXT', '"v=spf1 -all"'));
});

check('validateValue: invalid value per type rejected', () => {
  const bad = [
    ['A', '999.1.1.1'], ['A', '1.2.3'], ['A', 'example.com'], ['A', ''],
    ['A', '2606:4700::1111'],
    ['AAAA', '192.0.2.1'], ['AAAA', 'gggg::1'], ['AAAA', 'example.com'],
    ['AAAA', '12345::1'],
    ['CNAME', '192.0.2.1'], ['CNAME', 'not a host'], ['CNAME', ''],
    ['MX', '10 192.0.2.1'], ['MX', 'abc mail.example.com'],
    ['MX', '70000 mail.example.com'], ['MX', '-1 mail.example.com'], ['MX', ''],
    ['TXT', ''], ['TXT', '   '],
  ];
  for (const [type, value] of bad)
    assert.equal(isValid(type, value), false, `${type} ${JSON.stringify(value)}`);
});

/* ---------- fetchResolverCheck: fake fetch ---------- */
const jsonResponse = (json, status = 200) => ({
  ok: status >= 200 && status < 300, status,
  json: async () => json,
  text: async () => JSON.stringify(json),
  headers: { get: () => 'application/dns-json' },
});
const samplesOf = (r) => (Array.isArray(r) ? r : r?.samples ?? r?.results ?? []);
const byResolver = (samples, id) =>
  samples.find((s) => String(s?.resolver ?? s?.name ?? s?.provider ?? s?.id ?? '')
    .toLowerCase().includes(id));

await acheck('fetch: both core resolvers queried, no-store, samples parsed', async () => {
  const calls = [];
  const fake = async (url, opts) => {
    calls.push({ url: String(url), opts });
    return jsonResponse(String(url).includes('dns.google')
      ? googJson('example.com', 'A', { Answer: [ans('example.com.', 'A', 240, NEW)] })
      : cfJson('example.com', 'A', { Answer: [ans('example.com.', 'A', 300, NEW)] }));
  };
  const samples = samplesOf(await fetchResolverCheck('example.com', 'A', fake));
  assert.equal(samples.length, 2);
  assert.equal(sampleKind(byResolver(samples, 'cloudflare')), 'ok');
  assert.equal(sampleKind(byResolver(samples, 'google')), 'ok');
  assert.equal(verdictKind(verdict(samples, { newValue: NEW })), 'exact');
  assert.ok(calls.some((c) => c.url.includes('cloudflare-dns.com/dns-query')));
  assert.ok(calls.some((c) => c.url.includes('dns.google/resolve')));
  for (const c of calls) {
    assert.match(c.url, /[?&]name=example\.com/);
    assert.match(c.url, /[?&]type=A\b/);
    assert.equal(c.opts?.cache, 'no-store', c.url);
  }
});

await acheck('fetch: network failure retried exactly once, then answers', async () => {
  const counts = { cloudflare: 0, google: 0 };
  const fake = async (url) => {
    const id = String(url).includes('dns.google') ? 'google' : 'cloudflare';
    counts[id]++;
    if (id === 'google' && counts.google === 1) throw new TypeError('network down');
    return jsonResponse(id === 'google'
      ? googJson('example.com', 'A', { Answer: [ans('example.com.', 'A', 240, NEW)] })
      : cfJson('example.com', 'A', { Answer: [ans('example.com.', 'A', 300, NEW)] }));
  };
  const samples = samplesOf(await fetchResolverCheck('example.com', 'A', fake));
  assert.equal(counts.google, 2, 'one retry');
  assert.equal(counts.cloudflare, 1, 'answering resolver not retried');
  assert.equal(sampleKind(byResolver(samples, 'google')), 'ok');
  assert.equal(verdictKind(verdict(samples, { newValue: NEW })), 'exact');
});

await acheck('fetch: both down after one retry each => unknown samples, no retry storm', async () => {
  let calls = 0;
  const fake = async () => { calls++; return jsonResponse({ error: 'x' }, 503); };
  const samples = samplesOf(await fetchResolverCheck('example.com', 'A', fake));
  assert.equal(calls, 4, '2 resolvers x (1 try + 1 retry)');
  assert.equal(samples.length, 2);
  assert.ok(samples.every((s) => sampleKind(s) === 'unknown'));
  assert.equal(verdictKind(verdict(samples, { newValue: NEW })), 'unknown');
});

await acheck('fetch: SERVFAIL triggers cd=1 follow-up; answer => dnssecLikely', async () => {
  const cfUrls = [];
  const fake = async (url) => {
    const u = String(url);
    if (u.includes('dns.google'))
      return jsonResponse(googJson('example.com', 'A',
        { Answer: [ans('example.com.', 'A', 240, NEW)] }));
    cfUrls.push(u);
    if (!/[?&]cd=1\b/.test(u))
      return jsonResponse(cfJson('example.com', 'A', { Status: 2 })); // SERVFAIL
    return jsonResponse(cfJson('example.com', 'A',
      { CD: true, Answer: [ans('example.com.', 'A', 300, NEW)] }));
  };
  const samples = samplesOf(await fetchResolverCheck('example.com', 'A', fake));
  assert.equal(cfUrls.length, 2, 'initial + cd=1 follow-up only');
  assert.match(cfUrls[1], /[?&]cd=1\b/);
  const cf = byResolver(samples, 'cloudflare');
  assert.equal(sampleKind(cf), 'ok');
  const flagged = cf?.dnssecLikely === true || cf?.likelyDnssec === true ||
    cf?.dnssec === 'likely' || /dnssec/i.test(JSON.stringify(cf));
  assert.ok(flagged, 'dnssecLikely flag on the cd=1 sample');
});

await acheck('fetch: SERVFAIL even with cd=1 => unknown, no third attempt', async () => {
  let cfCalls = 0;
  const fake = async (url) => {
    if (String(url).includes('dns.google'))
      return jsonResponse(googJson('example.com', 'A',
        { Answer: [ans('example.com.', 'A', 240, NEW)] }));
    cfCalls++;
    return jsonResponse(cfJson('example.com', 'A', { Status: 2 }));
  };
  const samples = samplesOf(await fetchResolverCheck('example.com', 'A', fake));
  assert.equal(cfCalls, 2);
  assert.equal(sampleKind(byResolver(samples, 'cloudflare')), 'unknown');
  assert.equal(verdictKind(verdict(samples, { newValue: NEW })), 'unknown');
});

/* ---------- source checks: placement + lazy panel ---------- */
const allSrc = readdirSync(new URL('../src', import.meta.url),
  { recursive: true })
  .filter((f) => /\.(ts|tsx)$/.test(String(f)))
  .map((f) => { try { return src('src/' + f); } catch { return ''; } })
  .join('\n');
const dnsCard = src('src/components/DomainDNSCard.tsx');
const app = src('src/App.tsx');

check('source: Check resolvers button lives in DomainDNSCard', () => {
  assert.match(dnsCard, /<button/);
  assert.match(dnsCard, /Check resolvers|রিজলভারগুলো দেখুন|checkResolvers|resolverCheck/);
  assert.match(dnsCard, /aria-expanded/);
  assert.ok(allSrc.includes('Check resolvers'), 'EN label');
  assert.ok(allSrc.includes('রিজলভার'), 'BN label');
});

check('source: panel lazy-loaded, service not statically imported by card/App', () => {
  assert.match(dnsCard + app, /(lazy\s*\(|import\s*\()[^)]*[Rr]esolver/,
    'dynamic import of resolver panel/service');
  for (const [label, text] of [['DomainDNSCard', dnsCard], ['App', app]])
    assert.ok(!/from\s+['"][^'"]*resolverCheck['"]/.test(text),
      `${label} must not static-import resolverCheck (0 bytes until tap)`);
});

check('source: panel has aria-live verdict + all 5 record types', () => {
  assert.match(allSrc, /aria-live=["']polite["']/);
  for (const t of ['A', 'AAAA', 'CNAME', 'MX', 'TXT'])
    assert.ok(allSrc.includes(`'${t}'`) || allSrc.includes(`"${t}"`), t);
  assert.ok(existsSync(new URL('../src/services/resolverCheck.ts', import.meta.url)));
});

console.log(`\nv261: ${pass} ok`);
