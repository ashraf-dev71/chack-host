// Logic tests for the pro-upgrade parsers. Run: node tests/pro.test.mjs
import assert from 'node:assert';
import { readFileSync, readdirSync } from 'node:fs';
import {
  daysUntil, parseRdapDomain, parseRdapIp, selectSslCert, selectCrtShCert,
  parseSoaRecord, parseSrvRecord, parseCaaRecord,
  parseSpf, parseDmarc, parseDkimRecord, parseShareQuery, buildShareUrl,
  scoreRingPercent, sparklineBars, rdapBootstrapBase,
} from '../src/services/proLogic.ts';
import { fetchRdap } from '../src/services/proService.ts';
import { readFileSync as readSrc } from 'node:fs';

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log('ok -', name); };
const NOW = new Date('2026-12-12T00:00:00Z');

check('daysUntil future/past/invalid', () => {
  assert.equal(daysUntil('2026-12-22T00:00:00Z', NOW), 10);
  assert.equal(daysUntil('2026-12-02T00:00:00Z', NOW), -10);
  assert.equal(daysUntil('not-a-date', NOW), null);
});

check('parseRdapDomain extracts registrar/dates/ns/dnssec', () => {
  const info = parseRdapDomain({
    ldhName: 'GOOGLE.COM', handle: '2138514_DOMAIN_COM-VRSN',
    status: ['client transfer prohibited'],
    events: [
      { eventAction: 'registration', eventDate: '1997-09-15T04:00:00Z' },
      { eventAction: 'expiration', eventDate: '2028-09-14T04:00:00Z' },
      { eventAction: 'last changed', eventDate: '2019-09-09T15:39:04Z' },
    ],
    nameservers: [{ ldhName: 'NS1.GOOGLE.COM' }, { ldhName: 'NS2.GOOGLE.COM' }],
    secureDNS: { delegationSigned: false },
    entities: [{ roles: ['registrar'], handle: '292', vcardArray: ['vcard', [['fn', {}, 'text', 'MarkMonitor Inc.']]] }],
  }, 'google.com', NOW);
  assert.equal(info.registrar, 'MarkMonitor Inc.');
  assert.equal(info.name, 'google.com');
  assert.deepEqual(info.nameservers, ['ns1.google.com', 'ns2.google.com']);
  assert.equal(info.dnssec, false);
  assert.ok(info.daysToExpiry > 600);
});

check('parseRdapDomain registrar fallback to IANA id, missing fields safe', () => {
  const info = parseRdapDomain({ entities: [{ roles: ['registrar'], handle: '292' }] }, 'x.com', NOW);
  assert.match(info.registrar, /292/);
  assert.equal(info.daysToExpiry, null);
  assert.deepEqual(info.nameservers, []);
});

check('parseRdapIp extracts network/range/org', () => {
  const info = parseRdapIp({
    name: 'GOGL', handle: 'NET-8-8-8-0-2', startAddress: '8.8.8.0', endAddress: '8.8.8.255',
    status: ['active'],
    entities: [{ roles: ['registrant'], handle: 'GOGL', vcardArray: ['vcard', [['fn', {}, 'text', 'Google LLC']]] }],
  }, '8.8.8.8');
  assert.equal(info.networkRange, '8.8.8.0 – 8.8.8.255');
  assert.equal(info.registrantOrg, 'Google LLC');
});

check('selectSslCert picks valid over expired, latest expiry', () => {
  const cert = selectSslCert([
    { dns_names: ['example.com'], issuer: { friendly_name: 'Old CA' }, not_before: '2024-01-01T00:00:00Z', not_after: '2025-01-01T00:00:00Z' },
    { dns_names: ['example.com', 'www.example.com'], issuer: { friendly_name: 'New CA' }, not_before: '2026-11-01T00:00:00Z', not_after: '2027-02-01T00:00:00Z' },
    { dns_names: ['example.com'], issuer: { friendly_name: 'Revoked CA' }, not_before: '2026-12-01T00:00:00Z', not_after: '2027-12-01T00:00:00Z', revoked: true },
  ], 'example.com', NOW);
  assert.equal(cert.issuer, 'New CA');
  assert.equal(cert.state, 'valid');
  assert.equal(cert.daysRemaining, 51);
});

check('selectSslCert expiring-soon / expired / empty', () => {
  const soon = selectSslCert([{ dns_names: ['a.com'], not_before: '2026-10-01T00:00:00Z', not_after: '2026-12-20T00:00:00Z', issuer: { name: 'CA' } }], 'a.com', NOW);
  assert.equal(soon.state, 'expiring-soon');
  const expired = selectSslCert([{ dns_names: ['a.com'], not_before: '2025-01-01T00:00:00Z', not_after: '2026-01-01T00:00:00Z', issuer: { name: 'CA' } }], 'a.com', NOW);
  assert.equal(expired.state, 'expired');
  assert.equal(selectSslCert([], 'a.com', NOW), null);
});

check('selectCrtShCert parses crt.sh format', () => {
  const cert = selectCrtShCert([
    { issuer_name: 'C=US, O=Test CA', name_value: 'example.com\nwww.example.com', not_before: '2026-11-01T00:00:00', not_after: '2027-11-01T00:00:00' },
  ], 'example.com', NOW);
  assert.equal(cert.issuer, 'C=US, O=Test CA');
  assert.deepEqual(cert.dnsNames, ['example.com', 'www.example.com']);
  assert.match(cert.source, /crt\.sh/);
});

check('parseSoa/Srv/Caa', () => {
  const soa = parseSoaRecord('ns1.example.com. hostmaster.example.com. 2026121201 7200 3600 1209600 3600');
  assert.equal(soa.mname, 'ns1.example.com');
  assert.equal(soa.serial, 2026121201);
  const srv = parseSrvRecord('10 5 5060 sip.example.com.');
  assert.deepEqual([srv.priority, srv.weight, srv.port, srv.target], [10, 5, 5060, 'sip.example.com']);
  const caa = parseCaaRecord('0 issue "letsencrypt.org"');
  assert.deepEqual([caa.flags, caa.tag, caa.value], [0, 'issue', 'letsencrypt.org']);
});

check('parseSpf pass/warn/missing', () => {
  assert.equal(parseSpf(['v=spf1 include:_spf.google.com -all']).status, 'pass');
  assert.equal(parseSpf(['v=spf1 +all']).status, 'warn');
  assert.equal(parseSpf(['v=spf1 -all', 'v=spf1 ~all']).status, 'warn');
  assert.equal(parseSpf(['google-site-verification=abc']).status, 'missing');
});

check('parseDmarc pass/warn/missing', () => {
  assert.equal(parseDmarc(['v=DMARC1; p=reject; rua=mailto:a@b.com']).status, 'pass');
  assert.equal(parseDmarc(['v=DMARC1; p=none']).status, 'warn');
  assert.equal(parseDmarc([]).status, 'missing');
});

check('parseDkimRecord found / not found', () => {
  assert.ok(parseDkimRecord(['v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7']));
  assert.equal(parseDkimRecord(['v=spf1 -all']), null);
});

check('share query parse/build round-trip', () => {
  assert.equal(parseShareQuery('?q=google.com'), 'google.com');
  assert.equal(parseShareQuery('?q=8.8.8.8&x=1'), '8.8.8.8');
  assert.equal(parseShareQuery(''), '');
  assert.equal(buildShareUrl('https://ip-checker.ashraf-dev71.tech/', 'google.com'),
    'https://ip-checker.ashraf-dev71.tech/?q=google.com');
  assert.equal(buildShareUrl('https://x.me/?q=google.com', ''), 'https://x.me/');
});

console.log(`\n${pass} tests passed`);

import {
  propagationSummary, propagationHeadline, extractSubdomains, emailScore, parseBulkInput,
} from '../src/services/proLogic.ts';
import { STRINGS } from '../src/i18n.ts';

check('propagation majority math', () => {
  const s = propagationSummary([
    { resolver: 'Google', answers: ['1.2.3.4'] },
    { resolver: 'Cloudflare', answers: ['1.2.3.4'] },
    { resolver: 'AliDNS', answers: ['5.6.7.8'] },
    { resolver: 'DNS.SB', answers: null, error: 'Timed out' },
  ]);
  assert.equal(s.responded, 3);
  assert.equal(s.percent, 67);
  assert.deepEqual(s.matches, [true, true, false, false]);
  assert.deepEqual(s.majority, ['1.2.3.4']);
  assert.equal(propagationSummary([{ resolver: 'X', answers: null }]).percent, 0);
});

check('propagation headline: no "% agree" without a real majority (v2.4.1)', () => {
  // Four different anycast answers: largest group 1/4 = 25% share, NOT agreement.
  const anycast = propagationSummary([
    { resolver: 'Google', answers: ['142.251.1.1'] },
    { resolver: 'Cloudflare', answers: ['142.251.2.2'] },
    { resolver: 'AliDNS', answers: ['142.251.3.3'] },
    { resolver: 'DNS.SB', answers: ['142.251.4.4'] },
  ]);
  assert.equal(anycast.percent, 25);
  assert.equal(anycast.hasMajority, false);
  assert.equal(anycast.largestCount, 1);
  assert.equal(anycast.distinctCount, 4);
  assert.deepEqual(anycast.matches, [false, false, false, false]);
  const h = propagationHeadline(anycast);
  assert.match(h, /^No majority — answers differ \(largest group 1\/4, 25% share/);
  assert.ok(!/agree/.test(h), h);
  assert.match(propagationHeadline(anycast, 'bn'), /সংখ্যাগরিষ্ঠ উত্তর নেই/);
  assert.ok(!/একমত/.test(propagationHeadline(anycast, 'bn')));
  // Plurality 2-1-1 is not a majority either.
  const plurality = propagationSummary([
    { resolver: 'A', answers: ['1.1.1.1'] }, { resolver: 'B', answers: ['1.1.1.1'] },
    { resolver: 'C', answers: ['8.8.8.8'] }, { resolver: 'D', answers: ['9.9.9.9'] },
  ]);
  assert.equal(plurality.hasMajority, false);
  assert.deepEqual(plurality.matches, [false, false, false, false]);
  assert.deepEqual(plurality.majority, []);
  assert.match(propagationHeadline(plurality), /^No majority/);
  // Real majority 3-1 may say "% agree"; unanimous says all agree.
  const maj = propagationSummary([
    { resolver: 'A', answers: ['1.1.1.1'] }, { resolver: 'B', answers: ['1.1.1.1'] },
    { resolver: 'C', answers: ['1.1.1.1'] }, { resolver: 'D', answers: ['8.8.8.8'] },
  ]);
  assert.equal(maj.hasMajority, true);
  assert.equal(propagationHeadline(maj), '75% of resolvers agree (3/4)');
  const all = propagationSummary([
    { resolver: 'A', answers: ['1.1.1.1'] }, { resolver: 'B', answers: ['1.1.1.1'] },
  ]);
  assert.equal(propagationHeadline(all), 'All resolvers agree (2/2)');
  // All-empty / nobody answered: no percent, no agreement claim.
  const empty = propagationSummary([
    { resolver: 'A', answers: [] }, { resolver: 'B', answers: [] },
  ]);
  assert.equal(empty.hasRecords, false);
  assert.match(propagationHeadline(empty), /^No records found/);
  assert.equal(propagationHeadline(propagationSummary([
    { resolver: 'A', answers: null },
  ])), 'No resolvers responded');
});

check('extractSubdomains dedupe/sort/wildcard/root excluded', () => {
  assert.deepEqual(
    extractSubdomains(
      ['www.google.com', '*.mail.google.com', 'google.com', 'WWW.google.com', 'evilgoogle.com', 'api.google.com.'],
      'google.com',
    ),
    ['api.google.com', 'mail.google.com', 'www.google.com'],
  );
});

check('emailScore weights', () => {
  const full = emailScore({
    mxCount: 2, spfRecord: 'v=spf1 -all', dmarcRecord: 'v=DMARC1; p=reject',
    dkimFound: true, ptrOk: true,
  });
  assert.equal(full.score, 100);
  const none = emailScore({ mxCount: 0, dkimFound: false, ptrOk: false });
  assert.equal(none.score, 0);
  const partial = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 ~all', dmarcRecord: 'v=DMARC1; p=none',
    dkimFound: false, ptrOk: null,
  });
  // (20+18+10+0)/90 = 53.3 -> 53, PTR excluded from denominator
  assert.equal(partial.score, 53);
  assert.ok(partial.items.every((i) => i.label !== 'PTR / reverse DNS'));
});

check('parseBulkInput dedupe/cap/split', () => {
  assert.deepEqual(parseBulkInput('a.com\nb.com, a.com; 8.8.8.8'), ['a.com', 'b.com', '8.8.8.8']);
  assert.equal(parseBulkInput(Array.from({ length: 30 }, (_, i) => `h${i}.com`).join('\n')).length, 20);
  assert.deepEqual(parseBulkInput('  \n '), []);
});

check('i18n bn/en key coverage', () => {
  assert.deepEqual(Object.keys(STRINGS.bn).sort(), Object.keys(STRINGS.en).sort());
  assert.ok(Object.values(STRINGS.bn).every((v) => v.trim().length > 0));
});


check('v2.3.2 WHOIS resilience (map tiles, dark bar, wrapping, bento)', () => {
  const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
  const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const navbar = readFileSync(new URL('../src/components/Navbar.tsx', import.meta.url), 'utf8');
  const sidebar = readFileSync(new URL('../src/components/Sidebar.tsx', import.meta.url), 'utf8');
  const map = readFileSync(new URL('../src/components/InteractiveMap.tsx', import.meta.url), 'utf8');
  const main = readFileSync(new URL('../src/components/MainIPCard.tsx', import.meta.url), 'utf8');
  const dns = readFileSync(new URL('../src/components/DomainDNSCard.tsx', import.meta.url), 'utf8');
  // 1 map tiles exempt from preflight img max-width + tileerror fallback, pin kept
  assert.match(css, /img\.leaflet-tile \{[\s\S]*?max-width: none !important/);
  assert.match(map, /tileerror/);
  assert.match(map, /setActiveTile\('esri_street'\)/);
  assert.match(map, /pinGradient/);
  // 2 dark top bar / pills / chips
  assert.match(css, /html\.dark header#settings-bar/);
  assert.match(css, /html\.dark \.bg-white\\\/70/);
  assert.match(css, /html\.dark \.bg-white\\\/80/);
  // 3 no mid-token wrapping: span removed from anywhere rule, nowrap on IP/badge/ms
  assert.ok(!css.includes(':where(p, span, code, pre, td, th)'));
  assert.match(main, /whitespace-nowrap">\s*\{latencyResult\.cloudflareLatency\} ms/);
  assert.match(dns, /whitespace-nowrap">\{ip\}/);
  assert.match(dns, /dns-tabs/);
  assert.ok(!dns.includes('no-scrollbar'));
  assert.match(css, /\.dns-tabs::?-webkit-scrollbar/);
  // 4 bento rebalance + no stretched blank card
  assert.match(app, /dnsData \? 'xl:col-span-3'/);
  assert.match(css, /\.bento-grid \{ align-items: start; \}/);
  assert.ok(!main.includes('xl:grid-cols-4'));
  // 5 top bar spread on desktop
  assert.match(navbar, /hidden lg:flex/);
  assert.match(navbar, /ml-auto/);
  // 6 sidebar footer version matches package
  assert.match(sidebar, /LIVE · \{APP_VERSION_LABEL\}/);
});




/* ---------- v2.1 bug-fix regressions ---------- */
import {
  certCoversDomain, parseSearchHistory, csvCell, isPrivateIpAddress,
} from '../src/services/proLogic.ts';
import { sanitizeInput, isValidIpv6 } from '../src/services/proLogic.ts';

check('SSL: subdomain-only cert is not shown for the root domain', () => {
  const cert = selectSslCert([
    { dns_names: ['mail.example.com'], issuer: { friendly_name: 'Mail CA' }, not_before: '2026-11-01T00:00:00Z', not_after: '2027-11-01T00:00:00Z' },
    { dns_names: ['example.com'], issuer: { friendly_name: 'Root CA' }, not_before: '2026-01-01T00:00:00Z', not_after: '2027-01-01T00:00:00Z' },
  ], 'example.com', NOW);
  assert.equal(cert.issuer, 'Root CA');
  assert.equal(selectSslCert([
    { dns_names: ['mail.example.com'], not_before: '2026-11-01T00:00:00Z', not_after: '2027-11-01T00:00:00Z' },
  ], 'example.com', NOW), null);
  assert.equal(certCoversDomain(['*.example.com'], 'www.example.com'), true);
  assert.equal(certCoversDomain(['*.example.com'], 'example.com'), false);
  assert.equal(certCoversDomain(['*.example.com'], 'a.b.example.com'), false);
  assert.equal(certCoversDomain(['EXAMPLE.com.'], 'example.com'), true);
  // invalid dates excluded
  assert.equal(selectSslCert([
    { dns_names: ['a.com'], not_before: 'junk', not_after: '2027-01-01T00:00:00Z' },
  ], 'a.com', NOW), null);
});

check('DKIM revoked (empty p=) is not a pass; SPF ?all warns; DMARC duplicates warn', () => {
  assert.equal(parseDkimRecord(['v=DKIM1; k=rsa; p=']), null);
  assert.equal(parseDkimRecord(['v=DKIM1; p=']), null);
  assert.equal(parseSpf(['v=spf1 ?all']).status, 'warn');
  assert.equal(parseDmarc(['v=DMARC1; p=reject', 'v=DMARC1; p=none']).status, 'warn');
});

check('propagation: all-empty is not 100%, TXT quoting normalised', () => {
  const empty = propagationSummary([
    { resolver: 'A', answers: [] }, { resolver: 'B', answers: [] },
  ]);
  assert.equal(empty.percent, 0);
  assert.deepEqual(empty.matches, [false, false]);
  const txt = propagationSummary([
    { resolver: 'A', answers: ['"v=spf1 -all"'] },
    { resolver: 'B', answers: ['v=spf1 -all'] },
  ]);
  assert.equal(txt.percent, 100);
});

check('subdomain extraction rejects junk names', () => {
  assert.deepEqual(
    extractSubdomains(['ok.example.com', 'bad name.example.com', 'a@b.example.com', '-bad.example.com'], 'example.com'),
    ['ok.example.com'],
  );
});

check('history parsing survives corrupt storage', () => {
  assert.deepEqual(parseSearchHistory(null), []);
  assert.deepEqual(parseSearchHistory('not json'), []);
  assert.deepEqual(parseSearchHistory('{"x":1}'), []);
  assert.deepEqual(parseSearchHistory('[1,"x",null,{"query":5}]'), []);
  const ok = parseSearchHistory(JSON.stringify([
    { query: ' google.com ', ip: '1.2.3.4', location: 'US', timestamp: 5 },
    { query: 'bad' },
  ]));
  assert.equal(ok.length, 1);
  assert.equal(ok[0].query, 'google.com');
});

check('csvCell quoting + formula injection', () => {
  assert.equal(csvCell('a"b'), '"a""b"');
  assert.equal(csvCell('=2+5'), `"'=2+5"`);
  assert.equal(csvCell('@SUM(A1)'), `"'@SUM(A1)"`);
  assert.equal(csvCell('plain'), '"plain"');
  assert.equal(csvCell(null), '""');
});

check('private IP classification incl CGNAT/ULA/link-local', () => {
  for (const ip of ['10.0.0.1', '192.168.1.1', '172.16.0.1', '172.31.255.1', '100.64.0.1',
                    '169.254.1.1', '127.0.0.1', 'fd00::1', 'fe80::1', '::1', 'host.local']) {
    assert.equal(isPrivateIpAddress(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '172.32.0.1', '100.128.0.1', '2606:4700:4700::1111', '1.1.1.1']) {
    assert.equal(isPrivateIpAddress(ip), false, ip);
  }
});

check('sanitizeInput validation', () => {
  assert.deepEqual(sanitizeInput('https://Google.COM/path?q=1'),
    { clean: 'google.com', isIP: false, isDomain: true });
  assert.deepEqual(sanitizeInput('google.com:443'),
    { clean: 'google.com', isIP: false, isDomain: true });
  assert.deepEqual(sanitizeInput('https://user:pass@example.com/path'),
    { clean: 'example.com', isIP: false, isDomain: true });
  assert.deepEqual(sanitizeInput('[2001:db8::1]:443'),
    { clean: '2001:db8::1', isIP: true, isDomain: false });
  assert.equal(sanitizeInput('8.8.8.8').isIP, true);
  assert.equal(sanitizeInput('999.999.999.999').isDomain, false);
  assert.equal(sanitizeInput('999.999.999.999').isIP, false);
  assert.equal(sanitizeInput('hello').isDomain, false);
  assert.equal(sanitizeInput('a:b').isIP, false);
  assert.equal(sanitizeInput('bad_domain.com').isDomain, false);
  assert.equal(sanitizeInput('example.com.').clean, 'example.com');
  assert.equal(isValidIpv6('::1'), true);
  assert.equal(isValidIpv6('2001:db8::1'), true);
  assert.equal(isValidIpv6('::ffff:1.2.3.4'), true);
  assert.equal(isValidIpv6('1:2:3:4:5:6:7:8'), true);
  assert.equal(isValidIpv6('1:2:3'), false);
  assert.equal(isValidIpv6('gggg::1'), false);
});

check('share query hardening', () => {
  assert.equal(parseShareQuery('?q=%20google.com%20'), 'google.com');
  assert.equal(parseShareQuery('?q='), '');
  assert.equal(parseShareQuery('?x=1'), '');
  assert.ok(parseShareQuery(`?q=${'a'.repeat(400)}`).length <= 253);
});


console.log(`\nAll ${pass} tests passed (with v2.1 regressions)`);

/* ---------- v2.1.1 follow-up audit regressions ---------- */
import { normalizeIpAddress, parseUserAgent } from '../src/services/proLogic.ts';

check('SSL no-SAN fallback, crt.sh timezone dates, daysUntil truncation', () => {
  const noSan = selectSslCert([
    { issuer: { name: 'No SAN CA' }, not_before: '2026-11-01T00:00:00Z', not_after: '2027-11-01T00:00:00Z' },
  ], 'a.com', NOW);
  assert.equal(noSan.issuer, 'No SAN CA');
  const coveringWins = selectSslCert([
    { issuer: { name: 'No SAN CA' }, not_before: '2026-11-01T00:00:00Z', not_after: '2028-11-01T00:00:00Z' },
    { dns_names: ['a.com'], issuer: { name: 'Covering CA' }, not_before: '2026-11-01T00:00:00Z', not_after: '2027-11-01T00:00:00Z' },
  ], 'a.com', NOW);
  assert.equal(coveringWins.issuer, 'Covering CA');
  const crt = selectCrtShCert([
    { issuer_name: 'Offset CA', name_value: 'a.com', not_before: '2026-01-01T00:00:00+00:00', not_after: '2027-01-01T00:00:00+00:00' },
  ], 'a.com', NOW);
  assert.equal(crt.issuer, 'Offset CA');
  assert.equal(daysUntil('2026-12-12T12:00:00Z', NOW), 0);
  assert.equal(daysUntil('2026-12-11T12:00:00Z', NOW), 0);
});

check('RDAP malformed payloads do not crash or leak objects', () => {
  const domain = parseRdapDomain({
    ldhName: 123, handle: { bad: true }, status: ['active', 42, null],
    nameservers: [{ ldhName: 'NS1.EXAMPLE.COM' }, { ldhName: 9 }, null],
    entities: [{ roles: 'registrar', handle: 292 }],
  }, 'example.com', NOW);
  assert.equal(domain.name, 'example.com');
  assert.equal(domain.handle, undefined);
  assert.deepEqual(domain.status, ['active']);
  assert.deepEqual(domain.nameservers, ['ns1.example.com']);
  const ip = parseRdapIp({
    name: {}, handle: 1, country: [], startAddress: '8.8.8.0', endAddress: 8,
    status: ['active', {}], entities: [{ roles: ['registrant'], handle: {} }],
  }, '8.8.8.8');
  assert.equal(ip.name, undefined);
  assert.equal(ip.networkRange, undefined);
  assert.deepEqual(ip.status, ['active']);
});

check('invalid/duplicate SPF and DMARC cannot earn full email marks', () => {
  assert.equal(parseDmarc(['v=DMARC1; p=banana']).status, 'warn');
  assert.equal(parseDmarc(['v=DMARC1; p=reject; p=none']).status, 'warn');
  assert.equal(parseSpf(['v=spf1 -all +all']).status, 'warn');
  assert.equal(parseSpf(['v=spf1 -all include:example.com']).status, 'warn');
  const score = emailScore({
    mxCount: 1,
    spfRecord: 'v=spf1 -all | v=spf1 +all',
    dmarcRecord: 'v=DMARC1; p=reject | v=DMARC1; p=none',
    dkimFound: true,
    ptrOk: true,
  });
  assert.ok(score.score < 100, `score was ${score.score}`);
  const bn = emailScore({ mxCount: 0, dkimFound: false, ptrOk: false, lang: 'bn' });
  assert.match(bn.items[0].label, /রেকর্ড/);
  assert.match(bn.items[0].fix, /যোগ করুন/);
});

check('propagation tie and IPv6/TXT normalisation', () => {
  const tie = propagationSummary([
    { resolver: 'A', answers: ['1.1.1.1'] },
    { resolver: 'B', answers: ['1.1.1.1'] },
    { resolver: 'C', answers: ['8.8.8.8'] },
    { resolver: 'D', answers: ['8.8.8.8'] },
  ]);
  assert.equal(tie.percent, 50);
  assert.equal(tie.tied, true);
  assert.deepEqual(tie.matches, [false, false, false, false]);
  const v6 = propagationSummary([
    { resolver: 'A', answers: ['2001:0db8:0000:0000:0000:0000:0000:0001'] },
    { resolver: 'B', answers: ['2001:db8::1'] },
  ]);
  assert.equal(v6.percent, 100);
  const txt = propagationSummary([
    { resolver: 'A', answers: ['"Token=AbC"'] },
    { resolver: 'B', answers: ['Token=abc'] },
  ]);
  assert.equal(txt.percent, 50);
  assert.equal(normalizeIpAddress('::ffff:192.168.1.1'), '192.168.1.1');
  assert.equal(isPrivateIpAddress('::ffff:192.168.1.1'), true);
  assert.equal(isPrivateIpAddress('::ffff:c0a8:0101'), true);
});

check('input hardening: IDN, email, spaces, bad port, bulk zero', () => {
  assert.equal(sanitizeInput('münchen.de').clean, 'xn--mnchen-3ya.de');
  assert.equal(sanitizeInput('münchen.de').isDomain, true);
  assert.equal(sanitizeInput('user@example.com').isDomain, false);
  assert.equal(sanitizeInput('https://user:pass@example.com/path').clean, 'example.com');
  assert.equal(sanitizeInput('goo gle.com').isDomain, false);
  assert.equal(sanitizeInput('example.com:99999').isDomain, false);
  assert.deepEqual(parseBulkInput('a.com', 0), []);
  assert.deepEqual(extractSubdomains([`${'a'.repeat(64)}.example.com`], 'example.com'), []);
});

check('user-agent order: iOS, Opera, Samsung', () => {
  const ios = parseUserAgent('Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Version/17.2 Mobile/15E148 Safari/604.1');
  assert.match(ios.os, /iOS 17\.2/);
  const opera = parseUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 OPR/106.0');
  assert.match(opera.browser, /^Opera/);
  const samsung = parseUserAgent('Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 SamsungBrowser/25.0 Chrome/121.0 Mobile Safari/537.36');
  assert.match(samsung.browser, /^Samsung Internet/);
  assert.match(samsung.os, /^Android 14/);
});

check('v2.3 ultra-modern sidebar/aurora/command, no sample data', () => {
  const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
  const i18n = readFileSync(new URL('../src/i18n.ts', import.meta.url), 'utf8');
  const sw = readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');
  const sidebar = readFileSync(new URL('../src/components/Sidebar.tsx', import.meta.url), 'utf8');
  const search = readFileSync(new URL('../src/components/SearchHeader.tsx', import.meta.url), 'utf8');
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  // bento + all-device preserved
  assert.match(app, /bento-grid/);
  assert.match(app, /xl:col-span-4/);
  assert.match(app, /max-w-\[1440px\]/);
  assert.match(css, /@media \(min-width: 1280px\)/);
  assert.match(css, /pointer: coarse/);
  assert.match(css, /overflow-x: clip/);
  assert.match(css, /prefers-reduced-motion/);
  assert.match(app, /hero-glow pointer-events-none/);
  // aurora tokens
  for (const tok of ['#06b6d4', '#8b5cf6', '#ec4899', 'rgba(168,85,247,.28)', 'rgba(6,182,212,.28)'])
    assert.ok(css.includes(tok), tok);
  assert.match(css, /--card-radius: 18px/);
  // sidebar nav targets all exist as section ids in App/Navbar
  const navbar = readFileSync(new URL('../src/components/Navbar.tsx', import.meta.url), 'utf8');
  for (const id of ['dashboard', 'ip-lookup', 'dns', 'ssl-whois', 'compare', 'bulk'])
    assert.ok(app.includes(`id="${id}"`), id);
  assert.ok(navbar.includes('id="settings-bar"'));
  for (const id of ['dashboard', 'ip-lookup', 'dns', 'ssl-whois', 'compare', 'bulk', 'settings-bar'])
    assert.ok(sidebar.includes(`'${id}'`), id);
  assert.match(sidebar, /IntersectionObserver/);
  assert.match(css, /\.bottom-nav/);
  assert.match(css, /@media print \{[\s\S]*\.sidebar, \.bottom-nav \{ display: none/);
  // Ctrl/Cmd+K command search
  assert.match(search, /ctrlKey \|\| e\.metaKey/);
  assert.match(search, /ip-search-input/);
  assert.match(search, /Ctrl K/);
  // i18n EN+BN for new strings
  for (const k of ['heroKicker', 'heroTitle', 'heroTitleAccent', 'heroSubtitle', 'navDashboard', 'navSettings', 'latencyNoSamples'])
    assert.equal((i18n.match(new RegExp(k + ':', 'g')) || []).length, 2, k);
  assert.equal(pkg.version, '2.4.1');
  assert.match(sw, /checkhost-v2\.4\.1-shell/);
  for (const fake of ['103.86', '142 din', '86/100']) assert.ok(!app.includes(fake) && !sidebar.includes(fake), fake);
});

check('score ring + sparkline math (real/empty data)', () => {
  assert.equal(scoreRingPercent(86), 86);
  assert.equal(scoreRingPercent(140), 100);
  assert.equal(scoreRingPercent(-5), 0);
  assert.equal(scoreRingPercent(NaN), 0);
  assert.deepEqual(sparklineBars([]), []);
  assert.deepEqual(sparklineBars([null, undefined, 0, NaN]), []);
  assert.deepEqual(sparklineBars([50]), [100]);
  const bars = sparklineBars([10, 20, 40]);
  assert.deepEqual(bars, [25, 50, 100]);
});

check('rdapBootstrapBase resolves domain TLD + IPv4/IPv6 prefixes, https preferred', () => {
  const dns = [[['com', 'net'], ['https://rdap.verisign.com/com/v1/']], [['me'], ['http://rdap.example.me/', 'https://rdap.example.me/']]];
  assert.equal(rdapBootstrapBase(dns, 'google.com', false), 'https://rdap.verisign.com/com/v1/');
  assert.equal(rdapBootstrapBase(dns, 'x.me', false), 'https://rdap.example.me/');
  assert.equal(rdapBootstrapBase(dns, 'x.zzz', false), null);
  const v4 = [[['8.0.0.0/8'], ['https://rdap.arin.net/registry/']]];
  assert.equal(rdapBootstrapBase(v4, '8.8.8.8', true), 'https://rdap.arin.net/registry/');
  assert.equal(rdapBootstrapBase(v4, '9.9.9.9', true), null);
  const v6 = [[['2001:4860::/32'], ['https://rdap.arin.net/registry/']]];
  assert.equal(rdapBootstrapBase(v6, '2001:4860:4860::8888', true), 'https://rdap.arin.net/registry/');
  assert.equal(rdapBootstrapBase(v6, '2606:4700:4700::1111', true), null);
  assert.equal(rdapBootstrapBase(null, 'google.com', false), null);
});

check('WHOIS card has retry button + abort race guard (source)', () => {
  const src = readSrc(new URL('../src/components/ProInsights.tsx', import.meta.url), 'utf8');
  assert.match(src, /Retry WHOIS/);
  assert.match(src, /WHOIS আবার চেষ্টা করুন/);
  assert.match(src, /new AbortController\(\)/);
  assert.match(src, /controller\.abort\(\)/);
  assert.match(src, /setRdapRetry/);
});

// Async RDAP resilience checks with mocked fetch.
{
  const realFetch = globalThis.fetch;
  const domainJson = { ldhName: 'GOOGLE.COM', status: [], events: [], nameservers: [] };
  const okRes = (body) => ({ ok: true, status: 200, json: async () => body });
  try {
    // 1) Transient network failure -> retry succeeds.
    let calls = 0;
    globalThis.fetch = async () => { calls++; if (calls === 1) throw new TypeError('Failed to fetch'); return okRes(domainJson); };
    const info1 = await fetchRdap('google.com', false);
    assert.equal(info1.kind, 'domain'); assert.equal(calls, 2);
    pass++; console.log('ok - fetchRdap retries once on network failure');

    // 2) rdap.org down twice -> IANA bootstrap fallback to registry.
    const urls = [];
    globalThis.fetch = async (url) => {
      urls.push(String(url));
      if (String(url).includes('rdap.org')) throw new TypeError('Failed to fetch');
      if (String(url).includes('data.iana.org/rdap/dns.json'))
        return okRes({ services: [[['com'], ['https://rdap.verisign.com/com/v1/']]] });
      if (String(url).includes('rdap.verisign.com')) return okRes(domainJson);
      throw new Error('unexpected ' + url);
    };
    const info2 = await fetchRdap('google.com', false);
    assert.equal(info2.kind, 'domain');
    assert.ok(urls.some((u) => u.includes('data.iana.org/rdap/dns.json')), urls.join(' | '));
    assert.ok(urls.some((u) => u === 'https://rdap.verisign.com/com/v1/domain/google.com'));
    pass++; console.log('ok - fetchRdap falls back via IANA bootstrap');

    // 3) 404 is not retried and stays honest not-found.
    let calls3 = 0;
    globalThis.fetch = async () => { calls3++; return { ok: false, status: 404, json: async () => ({}) }; };
    await assert.rejects(fetchRdap('nope.example', false), (e) => e.code === 'not-found');
    assert.equal(calls3, 1);
    pass++; console.log('ok - fetchRdap 404 not-found, no retry');

    // 4) Aborted signal: no fetch, AbortError (stale search cannot win).
    let calls4 = 0;
    globalThis.fetch = async () => { calls4++; return okRes(domainJson); };
    const ac = new AbortController(); ac.abort();
    await assert.rejects(fetchRdap('google.com', false, ac.signal), (e) => e.name === 'AbortError');
    assert.equal(calls4, 0);
    pass++; console.log('ok - fetchRdap respects abort signal');
  } finally {
    globalThis.fetch = realFetch;
  }
}


check('version single source of truth, no hardcoded version labels in src', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const viteCfg = readFileSync(new URL('../vite.config.ts', import.meta.url), 'utf8');
  const versionTs = readFileSync(new URL('../src/version.ts', import.meta.url), 'utf8');
  const navbar = readFileSync(new URL('../src/components/Navbar.tsx', import.meta.url), 'utf8');
  const sidebar = readFileSync(new URL('../src/components/Sidebar.tsx', import.meta.url), 'utf8');
  const sw = readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.match(viteCfg, /__APP_VERSION__/);
  assert.match(viteCfg, /package\.json/);
  assert.match(versionTs, /__APP_VERSION__/);
  for (const ui of [navbar, sidebar]) assert.match(ui, /APP_VERSION_LABEL/);
  assert.ok(sw.includes(`checkhost-v${pkg.version}-shell`), 'sw cache version');
  assert.ok(readme.includes(`**v${pkg.version}**`), 'readme changelog version');
  const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(new URL(e.name + '/', dir)) : [new URL(e.name, dir)]);
  for (const file of walk(new URL('../src/', import.meta.url))) {
    assert.ok(!/v\d+\.\d+\.\d+/.test(readFileSync(file, 'utf8')),
      `hardcoded version in ${file.pathname}`);
  }
});



check('v2.3.4 mobile clipping: layer menu/popup/topbar/bottom-nav fit phone widths', () => {
  const map = readFileSync(new URL('../src/components/InteractiveMap.tsx', import.meta.url), 'utf8');
  const sidebar = readFileSync(new URL('../src/components/Sidebar.tsx', import.meta.url), 'utf8');
  const navbar = readFileSync(new URL('../src/components/Navbar.tsx', import.meta.url), 'utf8');
  const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
  assert.match(map, /left-0 sm:left-auto sm:right-0/);
  assert.match(map, /w-\[min\(15rem,calc\(100vw-2\.5rem\)\)\]/);
  assert.match(map, /autoPanPadding/);
  assert.match(map, /keepInView: true/);
  assert.ok(!map.includes('min-width: 200px'));
  for (const s of ["'Home'", "'IP'", "'SSL'", "'Compare'", "'Bulk'"]) assert.ok(sidebar.includes(s), s);
  assert.match(sidebar, /aria-label=\{label\}/);
  assert.ok(!css.includes('.bottom-nav-item span { max-width: 100%; overflow: hidden'));
  assert.match(css, /\.leaflet-popup \{ max-width: calc\(100vw - 24px\)/);
  assert.match(navbar, /max-\[380px\]:hidden/);
  assert.match(navbar, /h-10 w-10 grid place-items-center/);
});
check('v2.3.5 raw JSON modal clamped to phone viewport, header wraps', () => {
  const modal = readFileSync(new URL('../src/components/RawJsonModal.tsx', import.meta.url), 'utf8');
  assert.match(modal, /fixed inset-0 z-50 flex items-center justify-center p-3 box-border/);
  assert.match(modal, /min-w-0 w-full max-w-\[min\(48rem,calc\(100vw-24px\)\)\]/);
  assert.match(modal, /max-h-\[calc\(100dvh-24px\)\]/);
  assert.match(modal, /flex flex-wrap items-center justify-between gap-3/);
  assert.match(modal, /min-h-10/);
  assert.match(modal, /h-10 w-10 shrink-0/);
  assert.match(modal, /whitespace-pre-wrap break-words/);
  assert.ok(!modal.includes('max-w-3xl'));
  assert.ok(!modal.includes('max-h-[85vh]'));
});
check('v2.3.6 shield check logo everywhere, old globe mark gone from brand', () => {
  const logo = readFileSync(new URL('../src/components/Logo.tsx', import.meta.url), 'utf8');
  const icon = readFileSync(new URL('../public/icon.svg', import.meta.url), 'utf8');
  const mask = readFileSync(new URL('../public/icon-maskable.svg', import.meta.url), 'utf8');
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  for (const src of [logo, icon, mask]) {
    assert.match(src, /M32 7l20 7v15c0 14-8\.5 23-20 28C20\.5 52 12 43 12 29V14z/);
    assert.match(src, /M22 32l7 7 14-15/);
    assert.match(src, /#06b6d4/); assert.match(src, /#7c3aed/); assert.match(src, /#111827/);
  }
  assert.match(icon, /rx="16"/);
  for (const f of ['../src/components/Navbar.tsx','../src/components/Sidebar.tsx','../src/App.tsx']) {
    const src = readFileSync(new URL(f, import.meta.url), 'utf8');
    assert.match(src, /<Logo /, f); assert.match(src, /brand-host/, f);
  }
  assert.ok(!readFileSync(new URL('../src/components/Navbar.tsx', import.meta.url), 'utf8').includes('Globe2'));
  assert.match(html, /apple-touch-icon/); assert.match(html, /og:image/); assert.match(html, /twitter:image/);
  assert.match(readme, /public\/icon\.svg/);
  const css2 = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
  assert.match(css2, /\.brand-host \{ color: #8b5cf6; \}/);
  assert.ok(!css2.includes('.sidebar-tile'));
});
check('v2.3.7 SEO meta, robots, sitemap, llms, JSON-LD, static fallback', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const robots = readFileSync(new URL('../public/robots.txt', import.meta.url), 'utf8');
  const sitemap = readFileSync(new URL('../public/sitemap.xml', import.meta.url), 'utf8');
  const llms = readFileSync(new URL('../public/llms.txt', import.meta.url), 'utf8');
  assert.match(html, /<title>CheckHost — IP Checker, DNS, WHOIS & SSL Lookup<\/title>/);
  assert.match(html, /rel="canonical" href="https:\/\/ip-checker\.ashraf-dev71\.tech\//);
  assert.match(html, /name="robots" content="index, follow/);
  assert.match(html, /hreflang="bn"/); assert.match(html, /og:image/); assert.match(html, /twitter:image/);
  assert.match(html, /"@type": "WebApplication"/);
  assert.ok(!/aggregateRating|ratingValue/.test(html));
  assert.match(html, /<h1>CheckHost/);
  assert.match(robots, /Sitemap: https:\/\/ip-checker\.ashraf-dev71\.tech\/sitemap\.xml/);
  assert.match(sitemap, /<loc>https:\/\/ip-checker\.ashraf-dev71\.tech\/<\/loc>/);
  assert.match(llms, /# CheckHost/);
});
console.log(`\nAll ${pass} tests passed (v2.4.1 DNS Lab included)`);
