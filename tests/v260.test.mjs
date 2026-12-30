/* v2.6.0 lean cleanup: removed features stay removed, Advanced collapsed
   by default, new nav, responsive/glass guards (source checks). */
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log('ok -', name); };
const src = (rel) => readFileSync(new URL('../' + rel, import.meta.url), 'utf8');
const app = src('src/App.tsx');
const sidebar = src('src/components/Sidebar.tsx');
const css = src('src/index.css');

check('removed component/service files are deleted', () => {
  for (const f of [
    'src/components/SubnetCalculator.tsx', 'src/services/subnet.ts',
    'src/components/DeviceDiagnosticsCard.tsx',
    'src/components/CloudflareEdgeCard.tsx',
    'src/components/NetworkDetails.tsx',
    'src/components/ReportExport.tsx', 'src/services/reportExport.ts',
  ]) assert.equal(existsSync(new URL('../' + f, import.meta.url)), false, f);
});

check('App has no removed imports/labels/state', () => {
  for (const gone of [
    'SubnetCalculator', 'DeviceDiagnostics', 'CloudflareEdgeCard',
    'NetworkDetails', 'ReportExport', 'PropagationCard', 'SubdomainCard',
    'EmailScoreCard', 'latencySamples', 'propagationSummary', 'fetchSubdomains',
  ]) assert.ok(!app.includes(gone), gone);
});

check('Advanced tools collapsed by default, lazy/manual only', () => {
  assert.match(app, /const \[advancedOpen, setAdvancedOpen\] = useState\(false\)/);
  assert.match(app, /aria-expanded=\{advancedOpen\}/);
  assert.match(app, /aria-controls="advanced-tools-panel"/);
  const panelAt = app.indexOf('{advancedOpen && (');
  assert.ok(panelAt > 0);
  // Demoted tools render only inside the conditional panel.
  for (const tool of ['<CompareCard', '<BulkCheckCard', '<WatchlistCard', '<LeakCheckCard'])
    assert.ok(app.indexOf(tool) > panelAt, tool);
  // Lazy chunks: not in the eager bundle, no requests while closed.
  for (const lazy of ['CompareCard', 'BulkCheckCard', 'WatchlistCard', 'LeakCheckCard'])
    assert.match(app, new RegExp(`const ${lazy} = lazy\\(`), lazy);
});

check('core order: Main -> Map -> Geo -> DNS -> ProInsights -> Advanced', () => {
  const order = ['<MainIPCard', '<InteractiveMap', '<GeolocationDetails',
    '<DomainDNSCard', '<ProInsights', 'id="advanced"'];
  const pos = order.map((m) => app.indexOf(m));
  assert.ok(pos.every((p) => p > 0), order.join(','));
  assert.deepEqual([...pos].sort((a, b) => a - b), pos);
});

check('desktop nav order Home/IP/DNS/SSL-WHOIS/Lab/Advanced/Settings', () => {
  const items = sidebar.slice(sidebar.indexOf('const items = ['));
  const ids = ['dashboard', 'ip-lookup', 'dns', 'ssl-whois', 'dns-lab', 'advanced', 'settings'];
  const pos = ids.map((id) => items.indexOf(`id: '${id}'`));
  assert.ok(pos.every((p) => p >= 0), ids.join(','));
  assert.deepEqual([...pos].sort((a, b) => a - b), pos);
  assert.ok(!sidebar.includes('subnet'), 'no subnet nav');
});

check('mobile bottom nav is exactly Home/IP/DNS/Lab/Advanced', () => {
  assert.match(sidebar,
    /\['dashboard', 'ip-lookup', 'dns', 'dns-lab', 'advanced'\]\.includes\(i\.id\)/);
});

check('palette: Advanced + demoted tools open Advanced, no subnet', () => {
  for (const id of ['advanced', 'compare', 'bulk', 'watchlist', 'leak'])
    assert.ok(app.includes(`openAdvanced('${id}')`), id);
  assert.ok(!/subnet/i.test(app), 'no subnet palette entry');
});

check('request diet: no Google probe/favicon, no maps embed/switcher', () => {
  const ip = src('src/services/ipService.ts');
  assert.ok(!ip.includes('googleLatency') && !ip.includes('dns.google/resolve'), 'google probe');
  const dns = src('src/components/DomainDNSCard.tsx');
  assert.ok(!dns.includes('favicon') && !dns.includes('google.com/s2'), 'favicon img');
  const map = src('src/components/InteractiveMap.tsx');
  assert.ok(!map.includes('maps/embed') && !map.includes('output=embed'), 'maps embed');
  assert.ok(!map.includes('map-layers-menu'), 'style switcher');
  const navbar = src('src/components/Navbar.tsx');
  assert.ok(!navbar.includes('latency'), 'navbar latency chip');
  const search = src('src/components/SearchHeader.tsx');
  assert.ok(!search.includes('PRESETS'), 'hero preset chips');
});

check('DNS Lab keeps core tabs, removed tabs stay removed', () => {
  const lab = src('src/components/DnsLabPage.tsx');
  for (const keep of ['All Records', 'Health Score', 'DNSSEC & Security',
    'Email DNS', 'Propagation', 'Reverse DNS'])
    assert.ok(lab.includes(keep), keep);
  for (const gone of ['Speed Race', 'Custom Resolver', 'Snapshots', 'Root vs www'])
    assert.ok(!lab.includes(gone), gone);
});

check('responsive + glass guards (360 / 768 / wide, dark + light)', () => {
  assert.match(css, /\.glass-card \{/);
  assert.match(css, /html\.dark \.glass-card \{/);
  assert.match(css, /html, body \{ overflow-x: clip; \}/);
  assert.match(css, /button, \[role='tab'\] \{ min-height: 44px; \}/);
  assert.match(css, /@media \(max-width: 480px\)/);
  assert.match(css, /@media \(max-width: 380px\)/);
  assert.match(css, /@media \(min-width: 768px\) and \(max-width: 1279px\)/);
  assert.match(css, /\.bento-item, \.glass-card \{ min-width: 0; max-width: 100%; \}/);
  // Primary Check action: 44px+ target in the hero search row.
  const search = src('src/components/SearchHeader.tsx');
  assert.match(search, /btn-gradient min-h-11/);
  // Bento spans: full-width rows on tablet, balanced 6-col on wide.
  assert.match(app, /md:col-span-2 xl:col-span-3/);
  assert.match(app, /md:col-span-1 xl:col-span-3/);
  assert.match(app, /md:col-span-2 xl:col-span-6/);
});

check('version 2.6.0 everywhere, SEO files present', () => {
  const pkg = JSON.parse(src('package.json'));
  assert.equal(pkg.version, '2.6.0');
  assert.ok(pkg.scripts.test.includes('tests/v260.test.mjs'));
  assert.ok(src('public/sw.js').includes('checkhost-v2.6.0-shell'));
  assert.ok(src('README.md').includes('**v2.6.0**'));
  assert.ok(src('index.html').includes('<title>CheckHost'));
});

console.log(`\nAll ${pass} v2.6.0 lean tests passed`);
