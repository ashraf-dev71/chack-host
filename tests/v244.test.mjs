// v2.4.4 pure-logic tests (team E). Run standalone: node tests/v244.test.mjs
// Same harness pattern as tests/pro.test.mjs: Node >= 22.6 strips types, so
// the .mjs test imports the .ts sources directly — no build step, no deps.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import {
  parseSubnet, ipv4ToBigInt, bigIntToIpv4, ipv6ToBigInt, bigIntToIpv6,
  netmaskToPrefix, formatGroupedCount, powerOfTwoLabel, formatSubnetSummary,
} from '../src/services/subnet.ts';
import {
  COUNTRY_CURRENCY, COUNTRY_CALLING_CODE, currencyCodeForCountry,
  callingCodeForCountry, isTxtJunkFragment, normalizeTxtRecord,
  normalizeTxtRecords, normalizeAnswerSet, emailScore, propagationSummary,
  propagationHeadline, propagationVerdict, PROPAGATION_RESOLVER_NAMES,
} from '../src/services/proLogic.ts';
import {
  WATCHLIST_KEY, WATCHLIST_MAX, expiryWarning, worstDays, statusForEntry,
  normalizeWatchQuery, parseWatchlist, serializeWatchlist, listWatchlist,
  isWatched, addToWatchlist, removeFromWatchlist, updateWatchlistEntry,
  clearWatchlist,
} from '../src/services/watchlist.ts';
import {
  buildReportRows, buildMarkdownReport, buildCsvReport, reportCsvCell,
  reportFilename, reportSubject,
} from '../src/services/reportExport.ts';

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log('ok -', name); };

/* ================= subnet calculator (team D) ================= */

check('subnet IPv4 /24 full result', () => {
  const r = parseSubnet('192.168.1.10/24');
  assert.equal(r.ok, true);
  assert.equal(r.version, 4);
  assert.equal(r.address, '192.168.1.10');
  assert.equal(r.prefix, 24);
  assert.equal(r.hostBits, 8);
  assert.equal(r.network, '192.168.1.0');
  assert.equal(r.cidr, '192.168.1.0/24');
  assert.equal(r.broadcast, '192.168.1.255');
  assert.equal(r.firstHost, '192.168.1.1');
  assert.equal(r.lastHost, '192.168.1.254');
  assert.equal(r.totalAddresses, '256');
  assert.equal(r.usableHosts, '254');
  assert.equal(r.netmask, '255.255.255.0');
  assert.equal(r.wildcard, '0.0.0.255');
});

check('subnet IPv4 /30, /31 (RFC 3021), /32 + bare host route', () => {
  const r30 = parseSubnet('10.0.0.5/30');
  assert.deepEqual(
    [r30.network, r30.broadcast, r30.firstHost, r30.lastHost, r30.totalAddresses, r30.usableHosts],
    ['10.0.0.4', '10.0.0.7', '10.0.0.5', '10.0.0.6', '4', '2'],
  );
  const r31 = parseSubnet('192.168.1.0/31');
  assert.deepEqual(
    [r31.firstHost, r31.lastHost, r31.totalAddresses, r31.usableHosts, r31.netmask, r31.wildcard],
    ['192.168.1.0', '192.168.1.1', '2', '2', '255.255.255.254', '0.0.0.1'],
  );
  const bare = parseSubnet('8.8.8.8');
  assert.equal(bare.prefix, 32);
  assert.deepEqual(
    [bare.network, bare.broadcast, bare.firstHost, bare.lastHost, bare.totalAddresses, bare.usableHosts, bare.netmask, bare.wildcard],
    ['8.8.8.8', '8.8.8.8', '8.8.8.8', '8.8.8.8', '1', '1', '255.255.255.255', '0.0.0.0'],
  );
  assert.equal(parseSubnet('  8.8.8.8/32  ').ok, true); // outer trim ok
});

check('subnet IPv4 /0 and dotted netmask input', () => {
  const r0 = parseSubnet('1.2.3.4/0');
  assert.deepEqual(
    [r0.network, r0.broadcast, r0.firstHost, r0.lastHost, r0.totalAddresses, r0.usableHosts, r0.netmask, r0.wildcard],
    ['0.0.0.0', '255.255.255.255', '0.0.0.1', '255.255.255.254', '4294967296', '4294967294', '0.0.0.0', '255.255.255.255'],
  );
  const dotted = parseSubnet('192.168.1.10/255.255.255.128');
  assert.equal(dotted.prefix, 25);
  assert.equal(dotted.network, '192.168.1.0');
  assert.equal(dotted.broadcast, '192.168.1.127');
  assert.equal(dotted.usableHosts, '126');
  assert.equal(netmaskToPrefix('255.255.0.0'), 16);
  assert.equal(netmaskToPrefix('0.0.0.0'), 0);
  assert.equal(netmaskToPrefix('255.255.255.255'), 32);
  assert.equal(netmaskToPrefix('255.0.255.0'), null); // non-contiguous
  assert.equal(netmaskToPrefix('999.0.0.0'), null);
});

check('subnet IPv4 rejects garbage with typed errors, never guesses', () => {
  const code = (s) => { const r = parseSubnet(s); assert.equal(r.ok, false, s); return r.errorCode; };
  assert.equal(code(''), 'empty');
  assert.equal(code('   '), 'empty');
  assert.equal(code('192.168.1.10 /24'), 'invalid-format'); // inner space
  assert.equal(code('192.168.1.10/24/1'), 'invalid-format');
  assert.equal(code('192.168.1.10/'), 'invalid-prefix');
  assert.equal(code('192.168.1.10/abc'), 'invalid-prefix');
  assert.equal(code('192.168.1.10/-1'), 'invalid-prefix');
  assert.equal(code('192.168.1.10/33'), 'prefix-out-of-range');
  assert.equal(code('192.168.1.10/255.0.255.0'), 'invalid-netmask');
  assert.equal(code('999.1.1.1/24'), 'invalid-ipv4');
  assert.equal(code('010.0.0.1/24'), 'invalid-ipv4'); // octal-ambiguous leading zero
  assert.equal(code('192.168.1/24'), 'invalid-ipv4');
  assert.equal(code('example.com/24'), 'invalid-ipv4');
  assert.match(parseSubnet('192.168.1.10/33').error, /\/0 and \/32/);
});

check('subnet IPv6 /64 exact BigInt counts, no broadcast/netmask', () => {
  const r = parseSubnet('2001:db8::1/64');
  assert.equal(r.ok, true);
  assert.equal(r.version, 6);
  assert.equal(r.network, '2001:db8::');
  assert.equal(r.cidr, '2001:db8::/64');
  assert.equal(r.firstHost, '2001:db8::'); // no broadcast reservation in v6
  assert.equal(r.lastHost, '2001:db8::ffff:ffff:ffff:ffff');
  assert.equal(r.totalAddresses, '18446744073709551616'); // 2^64 digit-exact
  assert.equal(r.usableHosts, '18446744073709551616');
  assert.equal(r.broadcast, undefined);
  assert.equal(r.netmask, undefined);
  assert.equal(r.wildcard, undefined);
});

check('subnet IPv6 bare /128, /0, bracketed, embedded IPv4 tail', () => {
  const lo = parseSubnet('::1');
  assert.deepEqual([lo.prefix, lo.network, lo.firstHost, lo.lastHost, lo.totalAddresses],
    [128, '::1', '::1', '::1', '1']);
  const all = parseSubnet('2001:db8::1/0');
  assert.equal(all.network, '::');
  assert.equal(all.lastHost, 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');
  assert.equal(all.totalAddresses, (2n ** 128n).toString());
  assert.equal(parseSubnet('[2001:db8::1]/64').cidr, '2001:db8::/64');
  const mapped = parseSubnet('::ffff:192.0.2.1/120');
  assert.equal(mapped.network, '::ffff:c000:200');
  assert.equal(mapped.totalAddresses, '256');
  assert.equal(mapped.lastHost, '::ffff:c000:2ff');
});

check('subnet IPv6 RFC 5952 canonicalisation (longest run, tie, single zero)', () => {
  assert.equal(parseSubnet('2001:0db8:0000:0000:0000:ff00:0042:8329/64').address,
    '2001:db8::ff00:42:8329');
  assert.equal(bigIntToIpv6(ipv6ToBigInt('2001:0:0:1:0:0:0:1')), '2001:0:0:1::1'); // longest wins
  assert.equal(bigIntToIpv6(ipv6ToBigInt('2001:0:0:1:1:0:0:1')), '2001::1:1:0:0:1'); // tie: first
  assert.equal(bigIntToIpv6(ipv6ToBigInt('2001:db8:0:1:1:1:1:1')), '2001:db8:0:1:1:1:1:1'); // 1 zero: no ::
  assert.equal(bigIntToIpv6(0n), '::');
  assert.equal(bigIntToIpv6((1n << 128n) - 1n), 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');
});

check('subnet IPv6 rejects garbage with typed errors', () => {
  const code = (s) => { const r = parseSubnet(s); assert.equal(r.ok, false, s); return r.errorCode; };
  assert.equal(code('2001:db8::1/129'), 'prefix-out-of-range');
  assert.equal(code('2001:db8::1/abc'), 'invalid-prefix');
  assert.equal(code('fe80::1%eth0/64'), 'invalid-ipv6'); // zone id meaningless here
  assert.equal(code('2001:::1/64'), 'invalid-ipv6');
  assert.equal(code('gggg::1/64'), 'invalid-ipv6');
  assert.equal(code('1:2:3:4:5:6:7:8:9/64'), 'invalid-ipv6');
  assert.equal(code('1:2:3:4:5:6:7::8/64'), 'invalid-ipv6'); // :: compresses nothing
  assert.equal(code('::ffff:999.1.1.1/120'), 'invalid-ipv6');
  assert.match(parseSubnet('2001:db8::1/129').error, /\/0 and \/128/);
});

check('subnet bigint round-trips + format helpers (en/bn)', () => {
  assert.equal(bigIntToIpv4(ipv4ToBigInt('203.0.113.7')), '203.0.113.7');
  assert.equal(ipv4ToBigInt('0.0.0.0'), 0n);
  assert.equal(ipv4ToBigInt('255.255.255.255'), 4294967295n);
  assert.equal(ipv4ToBigInt('1.2.3'), null);
  assert.equal(ipv6ToBigInt('::'), 0n);
  assert.equal(formatGroupedCount('18446744073709551616'), '18,446,744,073,709,551,616');
  assert.equal(formatGroupedCount(1000n), '1,000');
  assert.equal(formatGroupedCount('-1234567'), '-1,234,567');
  assert.equal(formatGroupedCount('not-a-number'), 'not-a-number');
  assert.equal(formatGroupedCount('1000', 'bn'), '১,০০০');
  assert.ok(!/[0-9]/.test(formatGroupedCount('18446744073709551616', 'bn')));
  assert.equal(powerOfTwoLabel('256'), '2^8');
  assert.equal(powerOfTwoLabel(1n), '2^0');
  assert.equal(powerOfTwoLabel('18446744073709551616'), '2^64');
  assert.equal(powerOfTwoLabel('254'), null);
  assert.equal(powerOfTwoLabel('0'), null);
  assert.equal(powerOfTwoLabel('-8'), null);
  assert.equal(powerOfTwoLabel('abc'), null);
});

check('subnet summary text en/bn, error result is empty string', () => {
  const en = formatSubnetSummary(parseSubnet('192.168.1.10/24'));
  assert.match(en, /Subnet: 192\.168\.1\.0\/24 \(IPv4\)/);
  assert.match(en, /Broadcast: 192\.168\.1\.255/);
  assert.match(en, /Usable hosts: 254/);
  assert.match(en, /Netmask: 255\.255\.255\.0/);
  const bn = formatSubnetSummary(parseSubnet('2001:db8::1/64'), 'bn');
  assert.match(bn, /সাবনেট: 2001:db8::\/64 \(IPv6\)/);
  assert.ok(!/Broadcast|ব্রডকাস্ট/.test(bn)); // v6 has no broadcast line
  assert.match(bn, /মোট ঠিকানা: ১৮,৪৪৬/);
  assert.equal(formatSubnetSummary(parseSubnet('junk')), '');
});

/* ================= currency / calling-code fallback map ================= */

check('currency fallback: known countries, case/space tolerant', () => {
  assert.equal(currencyCodeForCountry('BD'), 'BDT');
  assert.equal(currencyCodeForCountry('bd'), 'BDT');
  assert.equal(currencyCodeForCountry(' us '), 'USD');
  assert.equal(currencyCodeForCountry('GB'), 'GBP');
  assert.equal(currencyCodeForCountry('DE'), 'EUR');
  assert.equal(currencyCodeForCountry('FR'), 'EUR');
  assert.equal(currencyCodeForCountry('IN'), 'INR');
  assert.equal(callingCodeForCountry('BD'), '880');
  assert.equal(callingCodeForCountry('US'), '1');
  assert.equal(callingCodeForCountry('gb'), '44');
  assert.equal(callingCodeForCountry('IN'), '91');
});

check('currency fallback: unknown/malformed country = undefined, never invented', () => {
  for (const bad of ['XX', 'ZZ', '', '   ', 'BGD', null, undefined, 880, {}, []]) {
    assert.equal(currencyCodeForCountry(bad), undefined, JSON.stringify(bad));
    assert.equal(callingCodeForCountry(bad), undefined, JSON.stringify(bad));
  }
});

check('currency fallback maps are well-formed reference data', () => {
  for (const [cc, cur] of Object.entries(COUNTRY_CURRENCY)) {
    assert.match(cc, /^[A-Z]{2}$/, cc);
    assert.match(cur, /^[A-Z]{3}$/, `${cc}=${cur}`);
  }
  for (const [cc, code] of Object.entries(COUNTRY_CALLING_CODE)) {
    assert.match(cc, /^[A-Z]{2}$/, cc);
    assert.match(code, /^\d{1,4}$/, `${cc}=${code}`); // no leading '+'
    assert.ok(cc in COUNTRY_CURRENCY, `${cc} calling code without currency entry`);
  }
  assert.ok(Object.keys(COUNTRY_CURRENCY).length >= 100);
});

/* ================= TXT fragment filter ================= */

check('TXT junk fragment: stray short base64 dropped, real records kept', () => {
  assert.equal(isTxtJunkFragment('Z29vZ2xl'), true); // base64 "google"
  assert.equal(isTxtJunkFragment('aGVsbG8='), true); // base64 "hello"
  // Real records always carry marks or length — never dropped.
  for (const real of [
    'v=spf1 -all', 'v=DMARC1; p=reject', 'google-site-verification=abc123',
    'MS=ms12345678', 'a1b2c3d4e5f6g7h8', 'hello-world', 'mail.example.com',
    'abcd', 'ABCD', 'Ab1', '', '   ',
  ]) {
    assert.equal(isTxtJunkFragment(real), false, real);
  }
  assert.equal(isTxtJunkFragment('1234'), false); // decodes to non-printable
  assert.equal(isTxtJunkFragment(null), false);
  assert.equal(isTxtJunkFragment(undefined), false);
});

check('normalizeTxtRecord(s): quoted chunks joined, junk/empty -> null, dedupe', () => {
  assert.equal(normalizeTxtRecord('"v=spf1 " "-all"'), 'v=spf1 -all');
  assert.equal(normalizeTxtRecord('"v=DKIM1; p=MIGf" "MA0G"'), 'v=DKIM1; p=MIGfMA0G');
  assert.equal(normalizeTxtRecord('  v=spf1 -all  '), 'v=spf1 -all');
  assert.equal(normalizeTxtRecord('Z29vZ2xl'), null);
  assert.equal(normalizeTxtRecord(''), null);
  assert.equal(normalizeTxtRecord('""'), null);
  assert.equal(normalizeTxtRecord(null), null);
  assert.deepEqual(
    normalizeTxtRecords(['"v=spf1 -all"', 'v=spf1 -all', 'Z29vZ2xl', 'google-site-verification=x']),
    ['v=spf1 -all', 'google-site-verification=x'],
  );
  assert.deepEqual(normalizeTxtRecords(null), []);
  // Junk fragment must not split an otherwise-equal propagation answer set.
  assert.equal(
    normalizeAnswerSet(['v=spf1 -all', 'Z29vZ2xl']),
    normalizeAnswerSet(['v=spf1 -all']),
  );
});

/* ================= DKIM scoring soften ================= */

const dkimItem = (r) => r.items.find((i) => i.label.startsWith('DKIM'));

check('DKIM soften: SPF+DMARC pass => missing DKIM is warn at half points', () => {
  const r = emailScore({
    mxCount: 2, spfRecord: 'v=spf1 -all', dmarcRecord: 'v=DMARC1; p=reject',
    dkimFound: false, ptrOk: true,
  });
  assert.equal(r.dkimSoftened, true);
  assert.equal(dkimItem(r).points, 10);
  assert.equal(dkimItem(r).max, 20);
  assert.equal(dkimItem(r).status, 'warn');
  assert.match(dkimItem(r).fix, /warning, not a failure/);
  assert.equal(r.score, 90); // 20+25+25+10+10
  assert.match(r.headline, /warning only/);
  // ~all (18) + quarantine (20) also clears both pass bars.
  const soft = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 ~all', dmarcRecord: 'v=DMARC1; p=quarantine',
    dkimFound: false, ptrOk: true,
  });
  assert.equal(soft.dkimSoftened, true);
  assert.equal(soft.score, 78); // 20+18+20+10+10
});

check('DKIM soften: no soften when SPF or DMARC does not pass', () => {
  const dmarcWeak = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 -all', dmarcRecord: 'v=DMARC1; p=none',
    dkimFound: false, ptrOk: true,
  });
  assert.equal(dmarcWeak.dkimSoftened, false);
  assert.equal(dkimItem(dmarcWeak).points, 0);
  assert.equal(dkimItem(dmarcWeak).status, 'fail');
  const spfWeak = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 +all', dmarcRecord: 'v=DMARC1; p=reject',
    dkimFound: false, ptrOk: true,
  });
  assert.equal(spfWeak.dkimSoftened, false);
  assert.equal(dkimItem(spfWeak).points, 0);
  const bothMissing = emailScore({ mxCount: 1, dkimFound: false, ptrOk: false });
  assert.equal(bothMissing.dkimSoftened, false);
  assert.equal(dkimItem(bothMissing).status, 'fail');
});

check('DKIM soften: found = full pass; unknown/null-MX = no DKIM item at all', () => {
  const found = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 -all', dmarcRecord: 'v=DMARC1; p=reject',
    dkimFound: true, ptrOk: true,
  });
  assert.equal(found.dkimSoftened, false);
  assert.equal(dkimItem(found).points, 20);
  assert.equal(dkimItem(found).status, 'pass');
  assert.equal(found.score, 100);
  const unknown = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 -all', dmarcRecord: 'v=DMARC1; p=reject',
    dkimFound: null, ptrOk: true,
  });
  assert.equal(unknown.dkimSoftened, false);
  assert.equal(dkimItem(unknown), undefined); // unknown excluded, not zeroed
  const nullMx = emailScore({
    mxCount: 1, nullMx: true, spfRecord: 'v=spf1 -all',
    dmarcRecord: 'v=DMARC1; p=reject', dkimFound: false, ptrOk: false,
  });
  assert.equal(nullMx.dkimSoftened, false);
  assert.equal(dkimItem(nullMx), undefined);
  // Bangla surface for the softened warning.
  const bn = emailScore({
    mxCount: 1, spfRecord: 'v=spf1 -all', dmarcRecord: 'v=DMARC1; p=reject',
    dkimFound: false, ptrOk: true, lang: 'bn',
  });
  assert.match(bn.headline, /সতর্কতা/);
  assert.match(bn.items.find((i) => i.label.includes('DKIM')).fix, /সতর্কতা/);
});

/* ================= propagation verdict ================= */

check('propagationVerdict: unanimous / majority / anycast no-majority', () => {
  const all = propagationVerdict([
    { resolver: 'Google', answers: ['1.1.1.1'] },
    { resolver: 'Cloudflare', answers: ['1.1.1.1'] },
    { resolver: 'AliDNS', answers: ['1.1.1.1'] },
    { resolver: 'DNS.SB', answers: ['1.1.1.1'] },
  ]);
  assert.equal(all.summary.hasMajority, true);
  assert.equal(all.headline, 'All resolvers agree (4/4)');

  const maj = propagationVerdict([
    { resolver: 'Google', answers: ['1.1.1.1'] },
    { resolver: 'Cloudflare', answers: ['1.1.1.1'] },
    { resolver: 'AliDNS', answers: ['1.1.1.1'] },
    { resolver: 'DNS.SB', answers: ['8.8.8.8'] },
  ]);
  assert.equal(maj.headline, '75% of resolvers agree (3/4)');
  assert.deepEqual(maj.summary.matches, [true, true, true, false]);

  const anycast = propagationVerdict([
    { resolver: 'Google', answers: ['142.251.1.1'] },
    { resolver: 'Cloudflare', answers: ['142.251.2.2'] },
    { resolver: 'AliDNS', answers: ['142.251.3.3'] },
    { resolver: 'DNS.SB', answers: ['142.251.4.4'] },
  ]);
  assert.equal(anycast.summary.hasMajority, false);
  assert.match(anycast.headline, /^No majority — answers differ \(largest group 1\/4, 25% share/);
  assert.ok(!/agree/.test(anycast.headline), anycast.headline);
});

check('propagationVerdict: tie, empty group, nobody responded, bn, consistency', () => {
  const tie = propagationVerdict([
    { resolver: 'A', answers: ['1.1.1.1'] }, { resolver: 'B', answers: ['1.1.1.1'] },
    { resolver: 'C', answers: ['8.8.8.8'] }, { resolver: 'D', answers: ['8.8.8.8'] },
  ]);
  assert.equal(tie.summary.tied, true);
  assert.equal(tie.summary.hasMajority, false);
  assert.match(tie.headline, /^No majority/);

  // 2 empty + 2 answering mid-propagation: empty group never "wins".
  const partial = propagationVerdict([
    { resolver: 'A', answers: [] }, { resolver: 'B', answers: [] },
    { resolver: 'C', answers: ['1.1.1.1'] }, { resolver: 'D', answers: ['1.1.1.1'] },
  ]);
  assert.equal(partial.summary.hasRecords, true);
  assert.equal(partial.summary.percent, 50);
  assert.match(partial.headline, /^No majority/);

  const empty = propagationVerdict([
    { resolver: 'A', answers: [] }, { resolver: 'B', answers: [] },
  ]);
  assert.equal(empty.summary.hasRecords, false);
  assert.match(empty.headline, /^No records found/);

  const down = propagationVerdict([
    { resolver: 'A', answers: null, error: 'Timed out' },
    { resolver: 'B', answers: null, error: 'Timed out' },
  ]);
  assert.equal(down.headline, 'No resolvers responded');
  assert.equal(down.summary.percent, 0);

  const bn = propagationVerdict([
    { resolver: 'A', answers: ['1.1.1.1'] }, { resolver: 'B', answers: ['8.8.8.8'] },
  ], 'bn');
  assert.match(bn.headline, /সংখ্যাগরিষ্ঠ উত্তর নেই/);
  assert.ok(!/একমত/.test(bn.headline));

  // Verdict is exactly summary + headline of the shared helpers (one truth).
  const results = [
    { resolver: 'A', answers: ['1.1.1.1'] }, { resolver: 'B', answers: ['1.1.1.1'] },
    { resolver: 'C', answers: ['8.8.8.8'] },
  ];
  const v = propagationVerdict(results);
  assert.deepEqual(v.summary, propagationSummary(results));
  assert.equal(v.headline, propagationHeadline(v.summary));
  assert.deepEqual([...PROPAGATION_RESOLVER_NAMES],
    ['Google', 'Cloudflare', 'AliDNS', 'DNS.SB']);
});

/* ================= watchlist helpers ================= */

check('watchlist expiryWarning boundaries, unknown never reads as ok', () => {
  assert.equal(expiryWarning(-1), 'expired');
  assert.equal(expiryWarning(0), 'critical');
  assert.equal(expiryWarning(7), 'critical');
  assert.equal(expiryWarning(8), 'warning');
  assert.equal(expiryWarning(30), 'warning');
  assert.equal(expiryWarning(31), 'ok');
  assert.equal(expiryWarning(null), 'unknown');
  assert.equal(expiryWarning(undefined), 'unknown');
  assert.equal(expiryWarning(NaN), 'unknown');
  assert.equal(expiryWarning(Infinity), 'unknown');
});

check('watchlist worstDays + statusForEntry (unknown/error sticky)', () => {
  assert.equal(worstDays({ expiryDays: 90, sslDays: 10 }), 10);
  assert.equal(worstDays({ expiryDays: null, sslDays: 10 }), 10);
  assert.equal(worstDays({ expiryDays: null, sslDays: null }), null);
  assert.equal(worstDays({}), null);
  const base = { query: 'example.com', addedAt: 1, lastChecked: null, status: 'unknown' };
  assert.equal(statusForEntry(base), 'unknown'); // never checked != ok
  assert.equal(statusForEntry({ ...base, expiryDays: 90, sslDays: 60 }), 'ok');
  assert.equal(statusForEntry({ ...base, expiryDays: 90, sslDays: 20 }), 'warning');
  assert.equal(statusForEntry({ ...base, expiryDays: -2, sslDays: 60 }), 'expired');
  assert.equal(statusForEntry({ ...base, status: 'error', expiryDays: 90 }), 'error');
});

check('watchlist normalizeWatchQuery scheme/path/port/bracket/garbage', () => {
  assert.equal(normalizeWatchQuery('  Example.COM '), 'example.com');
  assert.equal(normalizeWatchQuery('https://Example.com/path?q=1#x'), 'example.com');
  assert.equal(normalizeWatchQuery('example.com:443'), 'example.com');
  assert.equal(normalizeWatchQuery('8.8.8.8:53'), '8.8.8.8');
  assert.equal(normalizeWatchQuery('[2001:db8::1]:443'), '2001:db8::1');
  assert.equal(normalizeWatchQuery('example.com.'), 'example.com');
  assert.equal(normalizeWatchQuery(''), '');
  assert.equal(normalizeWatchQuery('   '), '');
  assert.equal(normalizeWatchQuery('bad domain.com'), '');
  assert.equal(normalizeWatchQuery('ab'), '');
  assert.equal(normalizeWatchQuery(null), '');
  assert.equal(normalizeWatchQuery(undefined), '');
});

check('watchlist parseWatchlist corrupt-safe, dedupe, cap, field salvage', () => {
  assert.deepEqual(parseWatchlist(null), []);
  assert.deepEqual(parseWatchlist('not json'), []);
  assert.deepEqual(parseWatchlist('{"x":1}'), []);
  assert.deepEqual(parseWatchlist('[1,"x",null]'), []);
  const parsed = parseWatchlist(JSON.stringify([
    { query: 'https://Example.com/x', addedAt: 5, lastChecked: 6, ip: '1.2.3.4', expiryDays: 40, sslDays: null, status: 'ok' },
    { query: 'example.com', addedAt: 7 }, // duplicate after normalise
    { query: 'bad domain', addedAt: 8 },
    { query: 'other.com', addedAt: 'junk', status: 'banana', expiryDays: 'soon' },
  ]));
  assert.equal(parsed.length, 2);
  assert.deepEqual(parsed[0], {
    query: 'example.com', addedAt: 5, lastChecked: 6, ip: '1.2.3.4',
    expiryDays: 40, sslDays: null, status: 'ok',
  });
  assert.equal(parsed[1].query, 'other.com');
  assert.equal(parsed[1].addedAt, 0);
  assert.equal(parsed[1].status, 'unknown'); // invalid status never becomes ok
  assert.equal(parsed[1].expiryDays, null);
  const many = Array.from({ length: WATCHLIST_MAX + 10 }, (_, i) => ({ query: `d${i}.com` }));
  assert.equal(parseWatchlist(JSON.stringify(many)).length, WATCHLIST_MAX);
  assert.equal(JSON.parse(serializeWatchlist(many)).length, WATCHLIST_MAX);
});

check('watchlist storage helpers with injected storage', () => {
  const store = new Map();
  const storage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
  assert.deepEqual(listWatchlist(storage), []);
  let list = addToWatchlist('https://Example.com/', storage, 1000);
  assert.equal(list.length, 1);
  assert.deepEqual(list[0], {
    query: 'example.com', addedAt: 1000, lastChecked: null,
    expiryDays: null, sslDays: null, status: 'unknown',
  });
  assert.ok(store.has(WATCHLIST_KEY));
  list = addToWatchlist('example.com', storage, 2000); // duplicate: no-op
  assert.equal(list.length, 1);
  assert.equal(list[0].addedAt, 1000);
  list = addToWatchlist('other.com', storage, 3000); // newest first
  assert.deepEqual(list.map((e) => e.query), ['other.com', 'example.com']);
  assert.equal(isWatched('EXAMPLE.com', storage), true);
  assert.equal(isWatched('nope.com', storage), false);
  assert.equal(isWatched('bad domain', storage), false);
  list = updateWatchlistEntry('example.com',
    { lastChecked: 4000, expiryDays: 12, sslDays: 90, status: 'warning', query: 'evil.com', addedAt: 9 },
    storage);
  const updated = list.find((e) => e.query === 'example.com');
  assert.equal(updated.expiryDays, 12);
  assert.equal(updated.addedAt, 1000); // identity fields never overwritten
  assert.equal(list.some((e) => e.query === 'evil.com'), false);
  list = removeFromWatchlist('other.com', storage);
  assert.deepEqual(list.map((e) => e.query), ['example.com']);
  assert.deepEqual(clearWatchlist(storage), []);
  assert.deepEqual(listWatchlist(storage), []);
  // Blocked/throwing storage and no storage: never crash.
  const throwing = {
    getItem: () => { throw new Error('blocked'); },
    setItem: () => { throw new Error('quota'); },
    removeItem: () => { throw new Error('blocked'); },
  };
  assert.deepEqual(listWatchlist(throwing), []);
  assert.equal(addToWatchlist('example.com', throwing, 1).length, 1);
  assert.deepEqual(clearWatchlist(throwing), []);
  assert.deepEqual(listWatchlist(null), []);
  assert.equal(addToWatchlist('example.com', null, 1).length, 1);
  assert.deepEqual(addToWatchlist('bad domain', storage, 1), []);
});

/* ================= report markdown / csv unknown labelling ================= */

const rowOf = (rows, field) => rows.find((r) => r.field === field);

check('report rows: empty details = Unknown everywhere, never blank/invented', () => {
  const rows = buildReportRows({});
  assert.ok(rows.length >= 20);
  assert.ok(rows.every((r) => r.value.trim().length > 0), 'no blank values');
  assert.equal(rowOf(rows, 'IP').value, 'Unknown');
  assert.equal(rowOf(rows, 'City').value, 'Unknown');
  assert.equal(rowOf(rows, 'Currency').value, 'Unknown');
  assert.equal(rowOf(rows, 'Proxy').value, 'Unknown');
  assert.equal(rowOf(rows, 'Records').value, 'Unknown'); // DNS not checked
  assert.equal(rowOf(rows, 'SPF / DMARC / DKIM / CAA').value, 'Unknown');
  assert.equal(rowOf(rows, 'Registration').value, 'Unknown');
  assert.equal(rowOf(rows, 'Certificate').value, 'Unknown');
  assert.deepEqual(buildReportRows(null), buildReportRows({}));
  assert.deepEqual(buildReportRows('junk'), buildReportRows({}));
  // Provider's own "Unknown" token passes through as the label, not data.
  assert.equal(rowOf(buildReportRows({ city: 'Unknown' }), 'City').value, 'Unknown');
  assert.equal(rowOf(buildReportRows({ city: '—' }), 'City').value, 'Unknown');
});

check('report rows: real values kept, false flags are "No" not Unknown', () => {
  const rows = buildReportRows({
    queriedDomain: 'example.com', ip: '93.184.216.34', type: 'IPv4',
    city: 'Dhaka', country: 'Bangladesh', countryCode: 'BD',
    latitude: 0, longitude: 0, // 0,0 is a real value, not missing
    timezone: { id: 'Asia/Dhaka' }, capital: 'Dhaka',
    currency: { code: 'BDT', name: 'Bangladeshi Taka', symbol: '৳' },
    callingCode: '880',
    connection: { asn: 'AS13335', isp: 'Example ISP', org: 'Example Org' },
    security: { isProxy: false, isVpn: true, isTor: false }, // isHosting absent
    fetchedAt: '2026-12-25T00:00:00.000Z', source: 'ipwho.is',
  });
  assert.equal(rowOf(rows, 'Query').value, 'example.com');
  assert.equal(rowOf(rows, 'Coordinates').value, '0, 0');
  assert.equal(rowOf(rows, 'Currency').value, 'BDT · Bangladeshi Taka · ৳');
  assert.equal(rowOf(rows, 'ASN').value, 'AS13335'); // no double AS prefix
  assert.equal(rowOf(rows, 'Proxy').value, 'No');
  assert.equal(rowOf(rows, 'VPN').value, 'Yes');
  assert.equal(rowOf(rows, 'Hosting / datacentre').value, 'Unknown');
  const geoDown = buildReportRows({ ip: '1.2.3.4', geoKnown: false });
  assert.match(rowOf(geoDown, 'Status').value, /^Unknown — geolocation/);
});

check('report rows: DNS checked-empty = None found, failed type = Unknown', () => {
  const rows = buildReportRows({
    dnsData: {
      a: ['93.184.216.34'], aaaa: [], mx: [{ priority: 10, host: 'mail.example.com' }],
      ns: ['ns1.example.com'], cname: [], txt: [], unknownTypes: ['TXT'],
    },
  });
  assert.equal(rowOf(rows, 'A').value, '93.184.216.34');
  assert.equal(rowOf(rows, 'AAAA').value, 'None found'); // checked, empty
  assert.equal(rowOf(rows, 'MX').value, '10 mail.example.com');
  assert.equal(rowOf(rows, 'TXT').value, 'Unknown'); // lookup failed
  const nullMx = buildReportRows({ dnsData: { a: [], mx: [], nullMx: true } });
  assert.match(rowOf(nullMx, 'MX').value, /^Null MX/);
  const nx = buildReportRows({ dnsData: { nxdomain: true, a: [] } });
  assert.match(rowOf(nx, 'Status').value, /^NXDOMAIN/);
});

check('report rows: email score unknown/partial, WHOIS + SSL sections', () => {
  const noScore = buildReportRows({ emailScore: { score: null, partial: true } });
  assert.equal(rowOf(noScore, 'Email score').value, 'Unknown — not enough data');
  const partial = buildReportRows({ emailScore: { score: 78, partial: true } });
  assert.equal(rowOf(partial, 'Email score').value, '78/100 (partial data)');
  const full = buildReportRows({
    dnsSecurity: {
      spf: { status: 'pass', record: 'v=spf1 -all' },
      dmarc: { status: 'unknown' },
      dkim: { status: 'warn' },
      // caa absent entirely
    },
    rdap: { registrar: 'Example Registrar', daysToExpiry: 400, dnssec: false, nameservers: ['ns1.example.com'] },
    ssl: { issuer: 'Example CA', daysRemaining: 60, state: 'valid', dnsNames: ['example.com'] },
  });
  assert.equal(rowOf(full, 'SPF').value, 'pass — v=spf1 -all');
  assert.equal(rowOf(full, 'DMARC').value, 'unknown');
  assert.equal(rowOf(full, 'CAA').value, 'Unknown');
  assert.equal(rowOf(full, 'Days to expiry').value, '400');
  assert.equal(rowOf(full, 'DNSSEC').value, 'No');
  assert.equal(rowOf(full, 'Days remaining').value, '60');
  assert.equal(rowOf(full, 'Valid until').value, 'Unknown');
});

check('report markdown: title/sections/escaping/unknown footnote, bn labels', () => {
  const md = buildMarkdownReport({
    queriedDomain: 'example.com', ip: '93.184.216.34',
    city: 'A|B\nC', fetchedAt: '2026-12-25T00:00:00.000Z',
  });
  assert.match(md, /^# CheckHost report — example\.com\n/);
  assert.match(md, /## Geolocation/);
  assert.match(md, /\| City \| A\\\|B C \|/); // pipe escaped, newline flattened
  assert.match(md, /\| Currency \| Unknown \|/);
  assert.match(md, /Unknown means the data could not be fetched/);
  const bn = buildMarkdownReport({ queriedDomain: 'example.com' }, 'bn');
  assert.match(bn, /^# CheckHost রিপোর্ট — example\.com/);
  assert.match(bn, /অজানা/);
  assert.ok(!bn.includes('| Unknown |'), 'bn report must not leak English Unknown cells');
});

check('report csv: header/CRLF/quoting/formula-injection guard, rows agree with md', () => {
  const details = {
    queriedDomain: 'example.com', ip: '93.184.216.34',
    city: '=2+5', isp: 'Say "hi", then go',
    connection: { isp: 'Say "hi", then go' },
  };
  const csv = buildCsvReport(details);
  const lines = csv.split('\r\n');
  assert.equal(lines[0], '"Section","Field","Value"');
  assert.ok(csv.endsWith('\r\n'));
  assert.ok(lines.some((l) => l.includes(`"'=2+5"`)), 'formula cell guarded');
  assert.ok(lines.some((l) => l.includes('"Say ""hi"", then go"')), 'quotes doubled');
  assert.ok(lines.some((l) => l === '"Geolocation","Currency","Unknown"'));
  // CSV data rows == shared row builder (md/csv can never disagree).
  assert.equal(lines.filter(Boolean).length - 1, buildReportRows(details).length);
  const bnCsv = buildCsvReport(details, 'bn');
  assert.equal(bnCsv.split('\r\n')[0], '"বিভাগ","বিষয়","মান"');
  assert.equal(reportCsvCell('plain'), '"plain"');
  assert.equal(reportCsvCell('@SUM(A1)'), `"'@SUM(A1)"`);
  assert.equal(reportCsvCell(null), '""');
  assert.equal(reportCsvCell(undefined), '""');
});

check('report subject + filename sanitising', () => {
  assert.equal(reportSubject({ queriedDomain: 'example.com', ip: '1.2.3.4' }), 'example.com');
  assert.equal(reportSubject({ ip: '1.2.3.4' }), '1.2.3.4');
  assert.equal(reportSubject({}), 'Unknown');
  assert.equal(reportSubject({}, 'bn'), 'অজানা');
  assert.equal(
    reportFilename({ queriedDomain: 'Example.COM', fetchedAt: '2026-12-25T10:00:00.000Z' }, 'md'),
    'checkhost-example.com-2026-12-25.md',
  );
  assert.equal(reportFilename({ ip: '2001:db8::1' }, 'csv'), 'checkhost-2001-db8-1.csv');
  assert.equal(reportFilename({}, 'md'), 'checkhost-report.md');
  assert.equal(reportFilename({ queriedDomain: '../../etc/passwd' }, 'md'),
    'checkhost-..-..-etc-passwd.md');
});

// Version derived from package.json so bumps never stale this line.
const pkgVersion = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
console.log(`\nAll ${pass} v244 tests passed (package v${pkgVersion})`);
