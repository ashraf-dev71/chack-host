// DNS Lab logic tests (v2.4.1). Run: node tests/dns-lab.test.mjs
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { fetchDnsLab, fetchEmailDeep } from '../src/services/dnsLabService.ts';
import {
  DNS_RECORD_TYPES, parseDohResponse, digCommand, ttlRemaining, formatTtl,
  dnsHealthScore, dnssecVerdict, wildcardVerdict, wildcardVerdictMulti, caaRestrictsIssuance, randomLabel,
  takeoverService, danglingCnameRisk, spfLookupMechanisms, findSpfRecord,
  countSpfLookups, parseTagRecord, wwwConsistency, reverseDnsName,
  fcrdnsVerdict, median, rankSpeed, makeSnapshot, parseSnapshots,
  diffSnapshots, validateCustomResolver, customResolverUrl,
  DNS_LAB_LAST_DOMAIN_KEY, parseStoredDnsLabDomain, resolveDnsLabInitial,
} from '../src/services/dnsLabLogic.ts';

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log('ok -', name); };
const acheck = async (name, fn) => { await fn(); pass++; console.log('ok -', name); };

check('all 17 record types present', () => {
  assert.deepEqual([...DNS_RECORD_TYPES], [
    'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV', 'CAA', 'PTR',
    'HTTPS', 'SVCB', 'DS', 'DNSKEY', 'TLSA', 'SSHFP', 'NAPTR',
  ]);
});

check('parseDohResponse ok / nodata / nxdomain / servfail / garbage', () => {
  const ok = parseDohResponse({
    Status: 0, AD: true,
    Answer: [
      { name: 'google.com.', type: 1, TTL: 300, data: '142.251.1.1' },
      { name: 'google.com.', type: 46, TTL: 300, data: 'A 13 2 300 sig' },
    ],
  }, 'google.com', 'A', 'Cloudflare', 1000);
  assert.equal(ok.status, 'ok');
  assert.equal(ok.ad, true);
  assert.equal(ok.answers.length, 1);
  assert.equal(ok.rrsigCount, 1);
  assert.equal(ok.answers[0].name, 'google.com');

  assert.equal(parseDohResponse({ Status: 0 }, 'x.com', 'MX').status, 'nodata');
  assert.equal(parseDohResponse({ Status: 3 }, 'nope.example', 'A').status, 'nxdomain');
  const sf = parseDohResponse({ Status: 2 }, 'x.com', 'A');
  assert.equal(sf.status, 'error');
  assert.match(sf.error, /SERVFAIL/);
  assert.equal(parseDohResponse(null, 'x.com', 'A').status, 'error');
  assert.equal(parseDohResponse({ nope: 1 }, 'x.com', 'A').status, 'error');
  assert.equal(parseDohResponse('html', 'x.com', 'A').status, 'error');
});

check('parseDohResponse TXT unquoting + CNAME chain kept in allAnswers', () => {
  const txt = parseDohResponse({
    Status: 0, Answer: [{ name: 'x.com.', type: 16, TTL: 60, data: '"v=spf1 -all" "extra"' }],
  }, 'x.com', 'TXT');
  assert.equal(txt.answers[0].data, 'v=spf1 -allextra'); // joined chunks, quotes stripped
  const chain = parseDohResponse({
    Status: 0,
    Answer: [
      { name: 'www.x.com.', type: 5, TTL: 60, data: 'x.com.' },
      { name: 'x.com.', type: 1, TTL: 60, data: '1.2.3.4' },
    ],
  }, 'www.x.com', 'A');
  assert.equal(chain.answers.length, 1);
  assert.equal(chain.allAnswers.length, 2);
});

check('dig command + TTL countdown never negative', () => {
  assert.equal(digCommand('google.com', 'MX'), 'dig google.com MX +noall +answer');
  assert.equal(ttlRemaining(300, 1000, 61000), 240);
  assert.equal(ttlRemaining(10, 1000, 999999), 0);
  assert.equal(formatTtl(45), '45s');
  assert.equal(formatTtl(3661), '1h 1m');
});

check('health score: perfect domain = 100', () => {
  const h = dnsHealthScore({
    nsCount: 4, soaPresent: true, ttls: [300, 3600], ipv6Present: true,
    dnssec: 'validated', caaPresent: true, spfStatus: 'pass',
    dmarcStatus: 'pass', wwwStatus: 'pass', wildcard: false,
  });
  assert.equal(h.score, 100);
  assert.equal(h.unknownCount, 0);
  assert.equal(h.available, 100);
});

check('health score: unknown excluded, never counts as pass', () => {
  const h = dnsHealthScore({
    nsCount: null, soaPresent: null, ttls: null, ipv6Present: null,
    dnssec: 'unknown', caaPresent: null, spfStatus: 'unknown',
    dmarcStatus: 'unknown', wwwStatus: 'unknown', wildcard: null,
  });
  assert.equal(h.score, null);
  assert.equal(h.available, 0);
  assert.equal(h.unknownCount, 10);

  const partial = dnsHealthScore({
    nsCount: 2, soaPresent: true, ttls: [300], ipv6Present: false,
    dnssec: 'not-signed', caaPresent: false, spfStatus: 'fail',
    dmarcStatus: 'warn', wwwStatus: 'pass', wildcard: true,
  });
  // earned: ns15+soa10+ttl10+ipv6 5+dnssec0+caa5+spf0+dmarc5+www5+wildcard 3(round 2.5)=58
  assert.equal(partial.earned, 58);
  assert.equal(partial.score, 58);
});

check('dnssec verdict needs AD + DS/DNSKEY for validated', () => {
  assert.equal(dnssecVerdict({ dsCount: 1, dnskeyCount: 2, ad: true }), 'validated');
  assert.equal(dnssecVerdict({ dsCount: 1, dnskeyCount: 0, ad: false }), 'signed');
  assert.equal(dnssecVerdict({ dsCount: 0, dnskeyCount: 0, ad: false }), 'not-signed');
  assert.equal(dnssecVerdict({ dsCount: null, dnskeyCount: null, ad: null }), 'unknown');
  assert.equal(dnssecVerdict({ dsCount: null, dnskeyCount: 0, ad: false }), 'unknown');
  assert.equal(dnssecVerdict({ dsCount: 0, dnskeyCount: 1, ad: null }), 'signed');
});

check('wildcard verdict from random-label probe', () => {
  const mk = (data) => parseDohResponse(data, 'rand.x.com', 'A');
  assert.equal(wildcardVerdict(mk({ Status: 3 })), false);
  assert.equal(wildcardVerdict(mk({ Status: 0 })), false);
  assert.equal(wildcardVerdict(mk({
    Status: 0, Answer: [{ name: 'rand.x.com.', type: 1, TTL: 60, data: '1.2.3.4' }],
  })), true);
  assert.equal(wildcardVerdict(mk({
    Status: 0, Answer: [{ name: 'rand.x.com.', type: 5, TTL: 60, data: 'x.com.' }],
  })), true);
  assert.equal(wildcardVerdict(mk({ Status: 2 })), null);
  assert.equal(wildcardVerdict(null), null);
  assert.match(randomLabel(() => 0.5), /^checkhost-wildcard-[a-z0-9]{16}$/);
});

check('takeover fingerprints + dangling risk levels', () => {
  assert.equal(takeoverService('user.github.io'), 'GitHub Pages');
  assert.equal(takeoverService('app.herokuapp.com'), 'Heroku');
  assert.equal(takeoverService('bucket.s3-website-us-east-1.amazonaws.com'), 'Amazon S3 website');
  assert.equal(takeoverService('evilgithub.io'), null);
  assert.equal(takeoverService('example.com'), null);
  assert.equal(danglingCnameRisk('user.github.io', 'nxdomain').risk, 'high');
  assert.equal(danglingCnameRisk('gone.example.net', 'nxdomain').risk, 'medium');
  assert.equal(danglingCnameRisk('user.github.io', 'nodata').risk, 'medium');
  assert.equal(danglingCnameRisk('user.github.io', 'ok').risk, 'low');
  assert.equal(danglingCnameRisk('user.github.io', 'error').risk, 'unknown');
  assert.match(danglingCnameRisk('user.github.io', 'nxdomain').detail, /not proof/);
});

check('SPF mechanism extraction', () => {
  const mechs = spfLookupMechanisms('v=spf1 include:_spf.google.com a mx:mail.x.com exists:%{i}.x.com ip4:1.2.3.4 -all');
  assert.deepEqual(mechs.map((m) => m.kind), ['include', 'a', 'mx', 'exists']);
  assert.equal(mechs[0].domain, '_spf.google.com');
  assert.equal(mechs[2].domain, 'mail.x.com');
  assert.equal(spfLookupMechanisms('v=spf1 redirect=_spf.x.com')[0].kind, 'redirect');
  assert.equal(findSpfRecord(['other', 'v=spf1 -all']), 'v=spf1 -all');
  assert.equal(findSpfRecord(['other']), null);
});

await acheck('SPF recursive count, over-limit, loop guard, unknown', async () => {
  const zones = {
    '_spf.a.com': ['v=spf1 include:_spf.b.com a mx -all'],
    '_spf.b.com': ['v=spf1 include:_spf.a.com exists:x.com -all'],
  };
  const counted = await countSpfLookups(
    'v=spf1 include:_spf.a.com -all',
    async (d) => zones[d] ?? [],
  );
  // root include(1) + a.com: include,a,mx(3) + b.com: include(loop),exists(2) = 6
  assert.equal(counted.count, 6);
  assert.equal(counted.overLimit, false);
  assert.deepEqual(counted.loops, ['_spf.a.com']);

  const many = 'v=spf1 ' + Array.from({ length: 11 }, (_, i) => `include:i${i}.com`).join(' ') + ' -all';
  const over = await countSpfLookups(many, async () => ['v=spf1 -all']);
  assert.equal(over.count, 11);
  assert.equal(over.overLimit, true);

  const unknown = await countSpfLookups('v=spf1 include:gone.com -all', async () => null);
  assert.equal(unknown.unknown, true);
  assert.equal(unknown.count, 1);
});

check('tag record parsing (DMARC/BIMI/MTA-STS/TLS-RPT)', () => {
  assert.deepEqual(parseTagRecord('v=DMARC1; p=reject; rua=mailto:a@x.com'),
    { v: 'DMARC1', p: 'reject', rua: 'mailto:a@x.com' });
  assert.deepEqual(parseTagRecord('v=STSv1; id=20260101'), { v: 'STSv1', id: '20260101' });
  assert.deepEqual(parseTagRecord('garbage'), {});
});

check('www consistency', () => {
  assert.equal(wwwConsistency({ rootA: ['1.2.3.4'], wwwA: [], wwwCname: ['x.com.'], domain: 'x.com' }), 'pass');
  assert.equal(wwwConsistency({ rootA: ['1.2.3.4'], wwwA: ['1.2.3.4'], wwwCname: [], domain: 'x.com' }), 'pass');
  assert.equal(wwwConsistency({ rootA: ['1.2.3.4'], wwwA: ['5.6.7.8'], wwwCname: [], domain: 'x.com' }), 'warn');
  assert.equal(wwwConsistency({ rootA: ['1.2.3.4'], wwwA: [], wwwCname: [], domain: 'x.com' }), 'fail');
  assert.equal(wwwConsistency({ rootA: null, wwwA: null, wwwCname: null, domain: 'x.com' }), 'unknown');
});

check('reverse DNS names v4/v6 + invalid', () => {
  assert.equal(reverseDnsName('8.8.8.8'), '8.8.8.8.in-addr.arpa');
  assert.equal(reverseDnsName('1.2.3.4'), '4.3.2.1.in-addr.arpa');
  assert.equal(reverseDnsName('999.1.1.1'), null);
  assert.equal(
    reverseDnsName('2001:4860:4860::8888'),
    '8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa',
  );
  assert.equal(reverseDnsName('not-an-ip'), null);
});

check('FCrDNS verdicts incl IPv6 normalisation', () => {
  assert.equal(fcrdnsVerdict('8.8.8.8', ['dns.google'], ['8.8.8.8', '8.8.4.4']), 'match');
  assert.equal(fcrdnsVerdict('8.8.8.8', ['dns.google'], ['1.1.1.1']), 'mismatch');
  assert.equal(fcrdnsVerdict('8.8.8.8', [], null), 'no-ptr');
  assert.equal(fcrdnsVerdict('8.8.8.8', null, null), 'unknown');
  assert.equal(fcrdnsVerdict('2001:4860:4860::8888', ['dns.google'], ['2001:4860:4860:0:0:0:0:8888']), 'match');
});

check('median + speed ranking with failures last', () => {
  assert.equal(median([30, 10, 20]), 20);
  assert.equal(median([10, 20]), 15);
  assert.equal(median([]), null);
  const ranked = rankSpeed([
    { resolver: 'Slow', samples: [90], errors: 0, medianMs: 90 },
    { resolver: 'Down', samples: [], errors: 3, medianMs: null },
    { resolver: 'Fast', samples: [10], errors: 0, medianMs: 10 },
  ]);
  assert.deepEqual(ranked.map((r) => r.resolver), ['Fast', 'Slow', 'Down']);
});

check('snapshots: make/parse corrupt-safe/diff', () => {
  const snap = makeSnapshot('X.com', { A: ['1.2.3.4', '1.2.3.4'], MX: ['10 mail.x.com.'], TXT: [] }, 1000);
  assert.equal(snap.domain, 'x.com');
  assert.deepEqual(snap.records.A, ['1.2.3.4']);
  assert.equal(snap.records.TXT, undefined);

  assert.deepEqual(parseSnapshots(null), []);
  assert.deepEqual(parseSnapshots('not json'), []);
  assert.deepEqual(parseSnapshots('{"a":1}'), []);
  const parsed = parseSnapshots(JSON.stringify([snap, { junk: true }, null]));
  assert.equal(parsed.length, 1);

  const newer = makeSnapshot('x.com', { A: ['5.6.7.8'], MX: ['10 mail.x.com.'], AAAA: ['::1'] }, 2000);
  const diff = diffSnapshots(snap, newer);
  assert.equal(diff.identical, false);
  assert.equal(diff.changedTypes, 2);
  const aRow = diff.rows.find((r) => r.type === 'A');
  assert.deepEqual(aRow.added, ['5.6.7.8']);
  assert.deepEqual(aRow.removed, ['1.2.3.4']);
  assert.equal(diffSnapshots(snap, snap).identical, true);
});

check('custom resolver validation + URL building', () => {
  assert.equal(validateCustomResolver('https://dns.google/resolve').ok, true);
  assert.equal(validateCustomResolver('http://dns.google/resolve').ok, false);
  assert.equal(validateCustomResolver('not a url').ok, false);
  assert.equal(validateCustomResolver('https://user:pass@dns.google/resolve').ok, false);
  assert.equal(validateCustomResolver('').ok, false);
  assert.equal(
    customResolverUrl('https://dns.google/resolve?x=1', 'google.com', 'MX'),
    'https://dns.google/resolve?x=1&name=google.com&type=MX',
  );
});

check('v2.4.1 wiring: separate page route, nav, English-only lab, version sync', () => {
  const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const sidebar = readFileSync(new URL('../src/components/Sidebar.tsx', import.meta.url), 'utf8');
  const page = readFileSync(new URL('../src/components/DnsLabPage.tsx', import.meta.url), 'utf8');
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const sw = readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');
  // Derived from package.json so a version bump (pkg + sw cache + README
  // changelog together) never requires editing this test.
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.ok(sw.includes(`checkhost-v${pkg.version}-shell`), 'sw cache version');
  assert.match(app, /#\/dns-lab/);
  assert.match(app, /<DnsLabPage/);
  assert.match(app, /Open DNS Lab/);
  assert.match(sidebar, /FlaskConical/);
  assert.match(sidebar, /'dns-lab'/);
  // bottom nav includes Lab
  assert.match(sidebar, /'dashboard', 'ip-lookup', 'dns-lab', 'ssl-whois', 'compare', 'bulk'/);
  // English only: no Bangla characters in the lab page, no pick()/t() i18n calls
  assert.ok(!/[\u0980-\u09FF]/.test(page), 'DnsLabPage must be English only');
  assert.ok(!page.includes("from '../i18n'"));
  // modal clamped like v2.3.5 fix, tabs + primary action present
  assert.match(page, /max-w-\[min\(48rem,calc\(100vw-24px\)\)\]/);
  assert.match(page, /max-h-\[calc\(100dvh-24px\)\]/);
  assert.match(page, /Run DNS Test/);
  for (const label of ['All Records', 'Health Score', 'DNSSEC & Security', 'Email DNS',
    'Speed Race', 'Propagation', 'Reverse DNS', 'Custom Resolver']) {
    assert.ok(page.includes(label), label);
  }
  // honest limits stated, no Quad9 claim, snapshot key
  assert.match(page, /AXFR/);
  assert.ok(!/Quad9/.test(page));
  const logic = readFileSync(new URL('../src/services/dnsLabLogic.ts', import.meta.url), 'utf8');
  assert.match(logic, /checkhost_dns_snapshots_v1/);
});

await acheck('dohQuery: resolver timeout falls back, user cancel does not', async () => {
  const { dohQuery } = await import('../src/services/dnsLabService.ts');
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      if (String(url).includes('cloudflare-dns.com')) {
        const e = new Error('aborted'); e.name = 'AbortError'; throw e;
      }
      return {
        ok: true,
        json: async () => ({
          Status: 0, AD: false,
          Answer: [{ name: 'x.com.', type: 1, TTL: 60, data: '1.2.3.4' }],
        }),
      };
    };
    const r = await dohQuery('x.com', 'A');
    assert.equal(r.status, 'ok');
    assert.equal(r.resolver, 'Google');
    assert.equal(r.answers[0].data, '1.2.3.4');

    const controller = new AbortController();
    controller.abort();
    await assert.rejects(() => dohQuery('x.com', 'A', controller.signal));
  } finally {
    globalThis.fetch = realFetch;
  }
});

await acheck('dohQuery: SERVFAIL retries Google, NXDOMAIN does not', async () => {
  const { dohQuery } = await import('../src/services/dnsLabService.ts');
  const realFetch = globalThis.fetch;
  let googleCalls = 0;
  try {
    globalThis.fetch = async (url) => {
      if (String(url).includes('cloudflare-dns.com')) {
        return { ok: true, json: async () => ({ Status: 2 }) };
      }
      googleCalls++;
      return { ok: true, json: async () => ({
        Status: 0, Answer: [{ name: 'x.com.', type: 1, TTL: 60, data: '9.9.9.9' }],
      }) };
    };
    const r = await dohQuery('x.com', 'A');
    assert.equal(r.status, 'ok');
    assert.equal(r.resolver, 'Google');
    assert.equal(googleCalls, 1);

    googleCalls = 0;
    globalThis.fetch = async (url) => {
      if (String(url).includes('dns.google')) googleCalls++;
      return { ok: true, json: async () => ({ Status: 3 }) };
    };
    const nx = await dohQuery('nope.example', 'A');
    assert.equal(nx.status, 'nxdomain');
    assert.ok(googleCalls <= 1); // v2.5.0: resolver health-skip may route via Google
  } finally {
    globalThis.fetch = realFetch;
  }
});

check('audit fixes present: snapshot dedupe, SRV/TLSA hint, IP deep link', () => {
  const page = readFileSync(new URL('../src/components/DnsLabPage.tsx', import.meta.url), 'utf8');
  const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.match(page, /deduped/);
  assert.match(page, /_sip\._tcp/);
  assert.match(page, /_443\._tcp/);
  assert.match(page, /check\.isIP/);
  assert.match(app, /ip-search-input/);
});

check('last-domain restore: explicit wins, stored restores, corrupt-safe (v2.4.1)', () => {
  assert.equal(DNS_LAB_LAST_DOMAIN_KEY, 'checkhost_dns_lab_last_domain_v1');
  assert.equal(parseStoredDnsLabDomain('google.com'), 'google.com');
  assert.equal(parseStoredDnsLabDomain('  Google.COM. '), 'google.com');
  assert.equal(parseStoredDnsLabDomain('"example.com"'), 'example.com');
  assert.equal(parseStoredDnsLabDomain('{"domain":"example.com"}'), 'example.com');
  assert.equal(parseStoredDnsLabDomain('{"domain":'), '');
  assert.equal(parseStoredDnsLabDomain('not a domain!!'), '');
  assert.equal(parseStoredDnsLabDomain('8.8.8.8'), ''); // stored is domain-only
  assert.equal(parseStoredDnsLabDomain(null), '');
  assert.equal(parseStoredDnsLabDomain(''), '');
  // Explicit ?domain= beats stored + fallback.
  assert.deepEqual(
    resolveDnsLabInitial({ explicit: 'example.com', stored: 'google.com', fallback: 'x.com' }),
    { value: 'example.com', source: 'explicit', autoRun: true });
  // Invalid explicit never silently swaps in the stored domain.
  const bad = resolveDnsLabInitial({ explicit: 'bad domain!!', stored: 'google.com' });
  assert.equal(bad.source, 'explicit');
  assert.equal(bad.autoRun, false);
  assert.notEqual(bad.value, 'google.com');
  // No param: last tested domain restores (prefill + auto-run).
  assert.deepEqual(
    resolveDnsLabInitial({ explicit: '', stored: 'google.com', fallback: 'x.com' }),
    { value: 'google.com', source: 'stored', autoRun: true });
  // Corrupt stored falls through to dashboard fallback, then to empty.
  assert.deepEqual(
    resolveDnsLabInitial({ explicit: '', stored: '{corrupt', fallback: 'x.com' }),
    { value: 'x.com', source: 'fallback', autoRun: true });
  assert.deepEqual(
    resolveDnsLabInitial({ explicit: '', stored: null, fallback: '' }),
    { value: '', source: 'none', autoRun: false });
  // Explicit IP still opens reverse DNS.
  assert.deepEqual(
    resolveDnsLabInitial({ explicit: '8.8.8.8', stored: 'google.com' }),
    { value: '8.8.8.8', source: 'explicit', autoRun: true });
  // Wiring: page reads/writes session storage, App splits explicit/fallback.
  const page = readFileSync(new URL('../src/components/DnsLabPage.tsx', import.meta.url), 'utf8');
  const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.match(page, /sessionStorage\.getItem\(DNS_LAB_LAST_DOMAIN_KEY\)/);
  assert.match(page, /sessionStorage\.setItem\(DNS_LAB_LAST_DOMAIN_KEY, clean\)/);
  assert.match(page, /resolveDnsLabInitial/);
  assert.match(app, /initialDomain=\{route\.domain\}/);
  assert.match(app, /fallbackDomain=/);
  // Propagation wording wiring: headline helper, no raw "% agree" in page.
  assert.match(page, /propagationHeadline\(result\.propagation\)/);
  assert.match(page, /propagationHeadline\(propagation\)/);
  assert.ok(!page.includes('% agree'), 'lab must not hardcode % agree');
  assert.match(page, /hasMajority \? `\$\{result\.propagation\.percent\}%`/);
});

await acheck('speed race resolver set is exactly 4, no AdGuard (v2.4.1 truth check)', async () => {
  const { LAB_RESOLVERS } = await import('../src/services/dnsLabService.ts');
  assert.deepEqual(LAB_RESOLVERS.map((r) => r.name),
    ['Google', 'Cloudflare', 'AliDNS', 'DNS.SB']);
  const svc = readFileSync(new URL('../src/services/dnsLabService.ts', import.meta.url), 'utf8');
  assert.ok(!/adguard/i.test(svc), 'no AdGuard resolver in shipped lab service');
});

check('tab pills never shrink/overlap on phone width (v2.4.1 problem 3)', () => {
  const page = readFileSync(new URL('../src/components/DnsLabPage.tsx', import.meta.url), 'utf8');
  const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
  const dnsCard = readFileSync(new URL('../src/components/DomainDNSCard.tsx', import.meta.url), 'utf8');
  // Lab tab buttons: flex-none + shrink-0 + nowrap + >=40px height.
  assert.match(page, /lab-tab-btn flex-none shrink-0 snap-start min-h-11 px-4 rounded-full text-sm font-bold whitespace-nowrap/);
  // Strip scrolls horizontally at full width, active pill auto-scrolls in.
  assert.match(page, /dns-tabs flex gap-1\.5 overflow-x-auto lg:flex-wrap lg:overflow-x-visible w-full min-w-0 flex-1/);
  assert.match(page, /tabStripRef/);
  assert.match(page, /strip\.scrollTo/);
  // Record-type filter chips + intro chips get the same protection.
  assert.match(page, /flex-none shrink-0 whitespace-nowrap min-h-11 px-3 rounded-lg/);
  assert.match(page, /flex-none shrink-0 whitespace-nowrap text-xs font-mono/);
  // CSS belt protects every .dns-tabs strip, dashboard included.
  assert.match(css, /\.dns-tabs > button \{ flex: 0 0 auto; \}/);
  // Dashboard DNS record tabs already had shrink-0 + nowrap (audited safe).
  assert.match(dnsCard, /shrink-0[^"]*whitespace-nowrap/);
});


/* ---- v2.4.2 DNS Lab logic regressions (slices B/E/F) ---- */
import {
  findSpfRecords, isLikelySubdomain, snapshotHasRecords, isBlockedResolverHost,
} from '../src/services/dnsLabLogic.ts';

check('v2.4.2 TTL unknown honesty (E10)', () => {
  assert.equal(formatTtl(NaN), 'unknown');
  assert.equal(formatTtl(Infinity), 'unknown');
  assert.equal(formatTtl(null), 'unknown');
  assert.equal(ttlRemaining(null, 1000, 2000), null);
  assert.equal(ttlRemaining(60, NaN, 2000), null);
  assert.equal(ttlRemaining(60, 999999, 1000), 60); // future fetchedAt cannot inflate
  const noTtl = parseDohResponse(
    { Status: 0, Answer: [{ name: 'x.com.', type: 1, data: '1.2.3.4' }] }, 'x.com', 'A',
  );
  assert.equal(noTtl.answers[0].ttl, null);
});

check('v2.4.2 health: NXDOMAIN no score, tiny subset null, subdomain caveat (B-P1/P2, E5)', () => {
  const nx = dnsHealthScore({
    nxdomain: true, domain: 'zzqqxx-nonexistent-12345.com',
    nsCount: 0, soaPresent: false, ttls: [], ipv6Present: false,
    dnssec: 'not-signed', caaPresent: false, spfStatus: 'fail',
    dmarcStatus: 'fail', wwwStatus: 'fail', wildcard: false,
  });
  assert.equal(nx.score, null);
  assert.match(nx.caveat, /NXDOMAIN/);
  assert.ok(nx.checks.every((c) => c.status === 'unknown'));
  const tiny = dnsHealthScore({
    nsCount: 2, soaPresent: null, ttls: null, ipv6Present: null,
    dnssec: 'unknown', caaPresent: null, spfStatus: 'unknown',
    dmarcStatus: 'unknown', wwwStatus: 'unknown', wildcard: null,
  });
  assert.equal(tiny.score, null);
  assert.equal(tiny.partial, true);
  const sub = dnsHealthScore({
    domain: 'www.google.com',
    nsCount: 0, soaPresent: false, ttls: [300], ipv6Present: true,
    dnssec: 'not-signed', caaPresent: false, spfStatus: 'fail',
    dmarcStatus: 'fail', wwwStatus: 'warn', wildcard: false,
  });
  assert.match(sub.caveat, /apex/);
  assert.equal(isLikelySubdomain('www.google.com'), true);
  assert.equal(isLikelySubdomain('google.com'), false);
  assert.equal(isLikelySubdomain('example.co.uk'), false);
  assert.equal(isLikelySubdomain('www.example.co.uk'), true);
  // TTL detail dedupes repeated values (B-P9)
  const ttl = dnsHealthScore({
    nsCount: 4, soaPresent: true, ttls: [333000, 333000, 333000, 333000],
    ipv6Present: true, dnssec: 'validated', caaPresent: true,
    spfStatus: 'pass', dmarcStatus: 'pass', wwwStatus: 'pass', wildcard: false,
  });
  const ttlCheck = ttl.checks.find((c) => c.id === 'ttl');
  assert.equal((ttlCheck.detail.match(/3d 20h/g) || []).length, 1);
});

await (async () => {
  // SPF self-include loop seeded by root domain (E15)
  const self = await countSpfLookups(
    'v=spf1 include:self.example.com -all',
    async () => ['v=spf1 include:self.example.com -all'],
    { rootDomain: 'self.example.com' },
  );
  assert.equal(self.count, 1);
  assert.deepEqual(self.loops, ['self.example.com']);
  pass++; console.log('ok - v2.4.2 SPF self-include loop (E15)');

  // Duplicate SPF: worst count wins, flagged unknown (E15)
  const dup = await countSpfLookups(
    'v=spf1 -all',
    async () => ['v=spf1 include:a.com include:b.com -all'],
    { rootDomain: 'dup.example.com', extraRecords: ['v=spf1 include:x.com -all'] },
  );
  assert.equal(dup.unknown, true);
  assert.ok(dup.count >= 2);
  assert.equal(findSpfRecords(['v=spf1 -all', 'v=spf1 ~all']).length, 2);
  pass++; console.log('ok - v2.4.2 SPF duplicate records (E15)');
})();

check('v2.4.2 snapshots salvage + cap + diff dedupe + empty guard (E11/B-P4/P7)', () => {
  const good = makeSnapshot('google.com', { A: ['1.2.3.4'] }, 1000);
  const corrupt = { domain: 'bad.com', at: 2000, records: { A: '1.1.1.1', MX: ['10 mail.bad.com'] } };
  const many = Array.from({ length: 30 }, (_, i) => makeSnapshot(`d${i}.com`, { A: ['1.1.1.1'] }, i + 1));
  const parsed = parseSnapshots(JSON.stringify([good, corrupt, ...many]));
  assert.equal(parsed.length, 20);
  assert.equal(parsed[0].domain, 'google.com');
  assert.deepEqual(parsed[1].records, { MX: ['10 mail.bad.com'] });
  const older = { domain: 'x.com', at: 1, records: { A: ['1.1.1.1', '1.1.1.1'] } };
  const newer = { domain: 'x.com', at: 2, records: { A: ['2.2.2.2', '2.2.2.2'] } };
  const diff = diffSnapshots(older, newer);
  assert.deepEqual(diff.rows[0].added, ['2.2.2.2']);
  assert.deepEqual(diff.rows[0].removed, ['1.1.1.1']);
  assert.equal(snapshotHasRecords({}), false);
  assert.equal(snapshotHasRecords({ A: [] }), false);
  assert.equal(snapshotHasRecords({ A: ['1.2.3.4'] }), true);
});

check('v2.4.2 custom resolver blocks loopback/LAN/private (F-P12)', () => {
  for (const bad of [
    'https://127.0.0.1:8443/dns-query', 'https://192.168.1.1/dns-query',
    'https://[::1]/dns-query', 'https://localhost/dns-query',
    'https://10.0.0.5/dns-query', 'https://[fd00::1]/dns-query',
    'https://169.254.169.254/dns-query', 'https://printer.local/dns-query',
  ]) {
    assert.equal(validateCustomResolver(bad).ok, false, bad);
  }
  assert.equal(validateCustomResolver('https://dns.google/resolve').ok, true);
  assert.equal(isBlockedResolverHost('8.8.8.8'), false);
  assert.equal(isBlockedResolverHost('::ffff:127.0.0.1'), true);
});

check('FIX2 TEAM-10 P3/P6/P8 health: iodef-only CAA warn, ~all not strict, AAAA wildcard', () => {
  assert.deepEqual(caaRestrictsIssuance(['0 iodef "mailto:a@b.com"']),
    { restricts: false, iodefOnly: true, tags: ['iodef'] });
  assert.equal(caaRestrictsIssuance(['0 issue "letsencrypt.org"']).restricts, true);
  assert.equal(caaRestrictsIssuance(null).restricts, null);
  const h = dnsHealthScore({
    nsCount: 2, soaPresent: true, ttls: [300], ipv6Present: true,
    dnssec: 'validated', caaPresent: false,
    caaDetail: 'CAA has only an iodef reporting address — it restricts nothing, any CA may still issue certificates.',
    spfStatus: 'pass', spfDetail: 'SPF present, ends with ~all (softfail — not strict).',
    dmarcStatus: 'pass', wwwStatus: 'pass', wildcard: false,
  });
  const caa = h.checks.find((c) => c.id === 'caa');
  assert.equal(caa.status, 'warn');
  assert.match(caa.detail, /iodef/);
  assert.doesNotMatch(h.checks.find((c) => c.id === 'spf').detail, /strict \(-all\)/);
  const nodata = parseDohResponse({ Status: 0 }, 'rand.x.com', 'A');
  const aaaa = parseDohResponse({
    Status: 0, Answer: [{ name: 'rand.x.com.', type: 28, TTL: 60, data: '2001:db8::1' }],
  }, 'rand.x.com', 'AAAA');
  const err = parseDohResponse({ Status: 2 }, 'rand.x.com', 'AAAA');
  assert.equal(wildcardVerdictMulti([nodata, aaaa]), true);
  assert.equal(wildcardVerdictMulti([nodata, err]), null);
  assert.equal(wildcardVerdictMulti([nodata, nodata]), false);
});

await (async () => {
  const realFetch = globalThis.fetch;
  const txt = (name, values) => ({
    Status: 0,
    Answer: values.map((data) => ({ name: `${name}.`, type: 16, TTL: 60, data: `"${data}"` })),
  });
  try {
    // P2/P4/P5: nested SPF include fails, incomplete tag records,
    // 2 DKIM selectors fail -> SPF warn (never pass), tags incomplete,
    // DKIM known=false (never definitive not-found).
    globalThis.fetch = async (url) => {
      const u = new URL(String(url));
      const name = u.searchParams.get('name') || '';
      if (name === '_spf.nested.example' || name.startsWith('google._domainkey') ||
          name.startsWith('selector1._domainkey')) throw new Error('doh down');
      const map = {
        '_dmarc.partial.example': ['v=DMARC1; p=reject'],
        'default._bimi.partial.example': ['v=BIMI1'],
        '_mta-sts.partial.example': ['v=STSv1'],
        '_smtp._tls.partial.example': ['v=TLSRPTv1'],
      };
      return { ok: true, status: 200, json: async () => txt(name, map[name] || []) };
    };
    const email = await fetchEmailDeep(
      'partial.example', ['v=spf1 include:_spf.nested.example -all']);
    assert.equal(email.spf.status, 'warn');
    assert.equal(email.spf.countUnknown, true);
    assert.match(email.spf.detail, /count is incomplete/);
    assert.equal(email.bimi.status, 'incomplete');
    assert.equal(email.mtaSts.status, 'incomplete');
    assert.equal(email.tlsRpt.status, 'incomplete');
    assert.equal(email.dkim.known, false);
    assert.deepEqual(email.dkim.foundSelectors, []);
    pass++; console.log('ok - FIX2 TEAM-10 P2/P4/P5 email deep partial-unknown honesty');

    // Complete tag records still present; testing DKIM separated.
    globalThis.fetch = async (url) => {
      const u = new URL(String(url));
      const name = u.searchParams.get('name') || '';
      const map = {
        '_dmarc.good.example': ['v=DMARC1; p=reject'],
        'default._bimi.good.example': ['v=BIMI1; l=https://good.example/logo.svg'],
        '_mta-sts.good.example': ['v=STSv1; id=20260101'],
        '_smtp._tls.good.example': ['v=TLSRPTv1; rua=mailto:tls@good.example'],
        'google._domainkey.good.example': ['v=DKIM1; t=y; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7'],
      };
      return { ok: true, status: 200, json: async () => txt(name, map[name] || []) };
    };
    const good = await fetchEmailDeep('good.example', ['v=spf1 -all']);
    assert.equal(good.bimi.status, 'present');
    assert.equal(good.mtaSts.status, 'present');
    assert.equal(good.tlsRpt.status, 'present');
    assert.deepEqual(good.dkim.foundSelectors, []);
    assert.deepEqual(good.dkim.testingSelectors, ['google']);
    assert.equal(good.dkim.known, true);
    pass++; console.log('ok - FIX2 TEAM-10 P4/P9 complete tags present, t=y testing separated');

    // P1: NXDOMAIN nulls every residual verdict.
    globalThis.fetch = async () => ({
      ok: true, status: 200, json: async () => ({ Status: 3 }),
    });
    const nx = await fetchDnsLab('nx.example');
    assert.equal(nx.nxdomain, true);
    assert.equal(nx.health.score, null);
    assert.equal(nx.email.spf.status, 'unknown');
    assert.equal(nx.email.dmarc.status, 'unknown');
    assert.equal(nx.email.dkim.known, false);
    assert.equal(nx.email.bimi.status, 'unknown');
    assert.equal(nx.email.mtaSts.status, 'unknown');
    assert.equal(nx.email.tlsRpt.status, 'unknown');
    assert.equal(nx.wildcard, null);
    assert.equal(nx.dnssec.verdict, 'unknown');
    assert.equal(nx.dnssec.dsCount, null);
    assert.equal(nx.dnssec.dnskeyCount, null);
    assert.equal(nx.dnssec.ad, null);
    pass++; console.log('ok - FIX2 TEAM-10 P1 NXDOMAIN residual verdicts unknown/NA');
  } finally {
    globalThis.fetch = realFetch;
  }
})();


console.log(`\nAll ${pass} DNS Lab tests passed (v2.4.1)`);
