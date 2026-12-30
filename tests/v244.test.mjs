// v2.4.4 pure-logic tests (team E). Run standalone: node tests/v244.test.mjs
// Same harness pattern as tests/pro.test.mjs: Node >= 22.6 strips types, so
// the .mjs test imports the .ts sources directly — no build step, no deps.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import {
  COUNTRY_CURRENCY, COUNTRY_CALLING_CODE, currencyCodeForCountry,
  callingCodeForCountry, isTxtJunkFragment, normalizeTxtRecord,
  normalizeTxtRecords, normalizeAnswerSet, propagationSummary,
  propagationHeadline, propagationVerdict, PROPAGATION_RESOLVER_NAMES,
} from '../src/services/proLogic.ts';
import {
  WATCHLIST_KEY, WATCHLIST_MAX, expiryWarning, worstDays, statusForEntry,
  normalizeWatchQuery, parseWatchlist, serializeWatchlist, listWatchlist,
  isWatched, addToWatchlist, removeFromWatchlist, updateWatchlistEntry,
  clearWatchlist,
} from '../src/services/watchlist.ts';

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log('ok -', name); };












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








// Version derived from package.json so bumps never stale this line.
const pkgVersion = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
console.log(`\nAll ${pass} v244 tests passed (package v${pkgVersion})`);
