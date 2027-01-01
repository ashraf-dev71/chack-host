<p align="center"><img src="public/icon.svg" alt="CheckHost Shield Check logo" width="96" height="96" /></p>

# Check<span>Host</span>

### A fast, visual toolkit for understanding hosts, domains, and networks.

[![Live site](https://img.shields.io/badge/Live%20site-ip--checker.ashraf-dev71.tech-0f766e?style=flat-square)](https://ip-checker.ashraf-dev71.tech)
[![Built with React](https://img.shields.io/badge/React-19-149eca?style=flat-square&logo=react&logoColor=white)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178c6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-111827?style=flat-square)](LICENSE)

CheckHost is a client-side network intelligence dashboard for developers, sysadmins, network engineers, and curious builders. Enter a hostname, domain, IPv4 address, or IPv6 address and get a clear view of what's happening behind the scenes.

<p align="center">
  <a href="https://ip-checker.ashraf-dev71.tech/"><strong>Open the live dashboard →</strong></a>
</p>

## What you can inspect

| Area | What CheckHost reveals |
| --- | --- |
| **IP intelligence** | Location, timezone, ISP, ASN, organization, CIDR, reverse DNS, and routing details |
| **DNS records** | A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, and CAA records resolved through public DNS-over-HTTPS providers |
| **WHOIS / RDAP** | Registrar, registration/expiry/last-changed dates with days-to-expiry warning, domain status, nameservers, and DNSSEC via RDAP (rdap.org); IP network handle/range/organization for IP searches |
| **SSL certificate** | Issuer, validity window, days remaining, and covered names from public certificate-transparency logs (Cert Spotter, crt.sh fallback) — browsers cannot read a site's live certificate |
| **DNS security** | SPF, DMARC, DKIM (common selectors checked: default, google, selector1/2, k1, mail, dkim, s1, s2), and CAA pass/warning/missing summary |
| **Share & compare** | Shareable `?q=<host>` links that auto-run the lookup, plus side-by-side comparison of two hosts/IPs |
| **DNS Lab** | Dedicated page (`#/dns-lab`, English): all 17 record types (A, AAAA, CNAME, MX, TXT, NS, SOA, SRV, CAA, PTR, HTTPS, SVCB, DS, DNSKEY, TLSA, SSHFP, NAPTR) with live TTL countdown, copy/dig/raw JSON, DNS health score with transparent breakdown, DNSSEC validation, wildcard + dangling-CNAME takeover-risk checks, email DNS deep dive (SPF lookup count vs the 10 limit, DMARC, DKIM common selectors, BIMI, MTA-STS, TLS-RPT), propagation across four resolvers, and reverse DNS with FCrDNS |
| **Advanced tools** | Collapsed by default, lazy/manual only: side-by-side compare, bulk check (up to 20 hosts, CSV/JSON export), watchlist with expiry warnings, and IPv6/WebRTC leak check |
| **Dark mode & Bangla UI** | Light/dark/system theme and English/বাংলা interface switch, both persisted |
| **PWA & PDF report** | Installable manifest (PNG 192/512 + maskable icons) + careful service worker (network-first navigations, app shell and lazy map chunks precached for first-visit offline use, API never cached); Print / Save PDF report of the current lookup |
| **Connectivity** | Client-side latency measurements and HTTP/HTTPS reachability checks |
| **Security signals** | Proxy, VPN, Tor, hosting, and datacenter indicators where data is available |
| **Geography** | Interactive Leaflet map (single OpenStreetMap style, Esri fallback if tiles fail) with fullscreen, recenter, and copy-coordinates controls |
| **Exports** | Copy individual values, download DNS zone-style output, or inspect the raw JSON response |

## Why it is useful

- **No account and no backend to maintain:** the dashboard runs in the browser and calls public HTTPS APIs directly.
- **Designed for scanning:** related information is grouped into focused cards instead of buried in a raw response.
- **Useful in real workflows:** copy values, check a record, and print or copy a summary without leaving the page.
- **Privacy-minded by design:** this project does not run a private query database or require an application server.

## Built with

- [React 19](https://react.dev/) and [TypeScript](https://www.typescriptlang.org/)
- [Vite](https://vitejs.dev/) with [Tailwind CSS](https://tailwindcss.com/)
- [Leaflet](https://leafletjs.com/) for interactive maps, with OpenStreetMap tiles (Esri street fallback)
- [Lucide](https://lucide.dev/) for interface icons
- Public DNS-over-HTTPS services from [Google](https://dns.google/) and [Cloudflare](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/)
- GitHub Actions and GitHub Pages for continuous deployment

## Run locally

### Requirements

- Node.js 22.18 or newer
- npm 10 or newer

```bash
git clone https://github.com/ashraf-dev71/chack-host.git
cd chack-host
npm install
npm run dev
```

The development server runs at [http://localhost:3000](http://localhost:3000).

### Production checks

```bash
npm test       # Logic tests: pro + DNS Lab + lean-cleanup suites
npm run lint   # TypeScript check
npm run build  # Production bundle in dist/
npm run preview
```

## Project map

```text
src/
├── components/       Dashboard cards, search, map, navigation, and modals
├── services/         IP, DNS, geolocation, edge, and latency integrations
├── App.tsx           Main dashboard composition
├── index.css         Application and Leaflet styles
└── types.ts          Shared data models

.github/workflows/
└── deploy.yml        GitHub Pages build and deployment workflow
```

## Deployment

Pushes to `main` automatically run the workflow in [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml). The workflow installs dependencies with `npm ci`, runs the typecheck and logic tests, runs the Vite production build, uploads `dist/`, and deploys to GitHub Pages.

npm is the canonical package manager (`package-lock.json`, used by CI with `npm ci`). A legacy `bun.lock` from the project's AI-Studio origin is still in the repo root and is not used — ignore it (removal is a manual GitHub-web cleanup, like the stale root `script.js`/`style.css`, the old zip and `docs/`).

The production site uses the custom domain [ip-checker.ashraf-dev71.tech](https://ip-checker.ashraf-dev71.tech/), configured through [`public/CNAME`](public/CNAME).

## Data and privacy

Honest limits: the DNS Lab runs in the browser, so it cannot do AXFR zone transfers or query authoritative servers directly, propagation is resolver-based (not per-country), and DKIM is probed on common selectors only; SSL and subdomain data come from public certificate-transparency logs (browsers cannot read a live certificate, and CT subdomains are not exhaustive); DKIM is checked only for common selectors, so a custom selector can exist unseen; the email score is a heuristic; port scanning and uptime monitoring need a server and are not offered.

CheckHost is a diagnostic interface, not a guarantee of ownership, safety, or availability. Results depend on the public services and third-party APIs used at request time. Do not use the tool to submit abuse reports to third parties without verification.

## Changelog

- **v2.6.1** — DNS Resolver Check (arena winner): one compact "Check resolvers" button under the DNS card records (0 requests until tap, lazy panel) asks Cloudflare + Google DoH JSON in parallel and gives a timestamped verdict — exact new set, new+old/extras still served (amber), old value still served, mixed/none, NXDOMAIN/NODATA, DNSSEC-likely (cd=1), or UNKNOWN; never a percentage/global claim. Editable hostname, A/AAAA/CNAME/MX/TXT, new/old value inputs, EN/BN. SEO unchanged.
- **v2.6.0** — Lean cleanup: removed Subnet Calculator, Device Diagnostics, Cloudflare Edge card (colo/latency one-liner stays in Main), NetworkDetails (ISP/ASN/VPN classification merged into Main), CT Subdomain Finder, dashboard Propagation + Email Score cards (DNS Lab propagation/email stay), Report Export (Print/PDF + Copy Summary + Raw JSON stay), hero preset chips + hero DNS Lab CTA, latency sparkline + navbar latency chip, Google Maps embed + map style switcher (single Leaflet style), DNS Lab Speed Race / Snapshots / Custom DoH resolver / root-vs-www-vs-mail table, Google latency probe + favicon image. Compare, Bulk, Watchlist, and Leak/WebRTC demoted to one collapsed "Advanced tools" section (closed by default, lazy/manual, no requests while closed); nav is now Home/IP/DNS/SSL-WHOIS/DNS Lab/Advanced/Settings (mobile bottom: Home/IP/DNS/Lab/Advanced). Consistent aurora glass cards, 44px touch targets, responsive guards for 360px phone → 768px tablet → laptop → wide desktop, dark + light. Fewer automatic requests (dashboard propagation, email PTR chain, subdomain CT fetch, Google probe gone). SEO unchanged (index.html meta, robots.txt, sitemap.xml, llms.txt untouched).

- **v2.5.0** — Build/perf pass: CI now runs Node 22 (tests import `.ts` sources directly, which needs ≥22.18 — Node 20 could not run them); `tsconfig` scoped to `src` + `vite.config.ts` so the typecheck no longer scans `dist`/`docs`/`tests`/legacy files; React runtime (`react` + `react-dom` + `scheduler`) split into its own cacheable `vendor` chunk via function-form `manualChunks` (the old object form left `react-dom` in the main bundle); service worker update race fixed — the previous release's cache is kept on activate so a still-open old page can still load its lazy chunks after an update, `waitUntil` is registered synchronously in stale-while-revalidate so cache writes cannot be lost, precache is shell + main/vendor/CSS only (lazy chunks runtime-cache on first use), the shell is no longer fetched twice at install, and the cache is bumped to `checkhost-v2.5.0-shell`; tests derive the expected version from `package.json` instead of hardcoding it. Also: full audit fixes — private-IP domain leak/probe blocked, CT cache poisoning, DoH rcode/TC honesty, SPF macro/redirect + DKIM validation, expanded-IPv6 classification, RDAP identity/source, stale day-counts, DoH dedupe+45s cache + resolver health-skip + geo hedge (far fewer requests per lookup), response size caps, export escaping; UI: dark-mode contrast, desktop sidebar scroll, Ctrl+K palette trap/scroll, Settings trap + live map-style, map touch/wheel cooperative gestures, IPv6 chip wrap, single h1, BN error localization.

- **v2.4.4** — PC fix pass: real Settings panel, Ctrl+K command palette, Refresh re-runs active lookup, map scroll-wheel no longer hijacks page, DoH fallback everywhere, CT cache shared (SSL/subdomain/bulk), currency/calling-code fallback by country, WHOIS country parsing, security ASN-type signals (heuristic labelled, no fake VPN verdict), geo race + 5-min result cache, bulk-lite + real cancel, clipboard fallback + toasts, flag SVG on Windows, propagation/speed-race honesty, DKIM-missing softened. New: Watchlist (expiry/SSL recheck), full report export (Markdown/CSV/copy), Subnet/CIDR calculator (IPv4+IPv6). SEO/meta unchanged by owner decision. Tests 107 → 139.

- **v2.4.3** — Fallback provider fields fixed: when the primary IP provider fails, the freeipapi fallback now maps currency (code + name/symbol via Intl), calling code, capital, continent/region codes, ASN/org and proxy flag from its own response fields instead of showing N/A; timezone is set only for single-zone countries (e.g. Bangladesh → Asia/Dhaka) and stays honestly Unknown for multi-zone countries. Empty currency name no longer renders " (USD)".
- **v2.4.2** — In-depth bug-test fix pass (full problem list in the release notes): service worker now precaches the lazy map/leaflet chunks too, so the map works offline after the first visit (cache bumped to `checkhost-v2.4.2-shell` — the SW cache name is bumped by hand each release, it cannot import `package.json`); real PNG PWA icons generated from the Shield Check logo (192/512/maskable, Apple touch 180); SEO/meta unchanged by owner decision; Content-Security-Policy + referrer-policy meta added (script-src locked to self + theme-script hash; connect/img allow https: for user-chosen DoH resolvers, searched-host favicons and map tiles; stripped automatically in `vite dev` so HMR keeps working); Google Fonts preconnect moved up + stylesheet preloaded (`display=swap` kept); `vite`/build tools moved out of `dependencies` into `devDependencies` (duplicate `vite` removed, lockfile root version corrected from stale 2.3.1); stale AI-Studio `metadata.json`/`.env.example` Gemini claims removed — the app needs no env vars or API keys. Logic fixes: stalled response bodies no longer hang forever (timeout covers body + cancel), RDAP timeout/IPv6 encoding fixed (WHOIS works for IPv6), propagation empty-answer group can no longer fake "no records", unknown SPF/CAA/SSL/subdomain/leak states are honest UNKNOWN instead of false "missing/none", all invented fallback data removed (no fake ISP/city/coordinates/connection type), NXDOMAIN gets no health score, Null MX no longer inflates the email score, DMARC pct/spacing handled, strict IPv6 parsing, snapshot salvage + cap on load, bulk canonical dedupe, custom resolver blocks loopback/LAN. UI fixes: stale previous-host results are labelled after a failed lookup, browser Back returns to the previous lookup, Enter works during a running lookup, map layer menu no longer clips at 390px, Bulk/Compare tables fit phones, ≥40px touch targets, Bangla strings completed, contrast raised, modal focus trap + return, ErrorBoundary retry everywhere incl. app shell, DNS Lab lazy-loaded (main bundle 447→412 kB), Lab NXDOMAIN/subdomain honesty, sticky Lab tab strip, aria-live announcements, animated score rings/tab underline/skeleton shimmer polish (reduced-motion safe). Tests 72 → 106.

- **v2.4.1** — DNS Lab test-out fixes (3 problems found, 3 fixed): DNS Lab tab pills overlapped/clipped on phone width (flex shrink + coarse-pointer 40px min-width) — pills are now flex-none/nowrap in a clean horizontal scroll strip with the active pill auto-scrolled into view, same protection audited/applied to record-type chips and dashboard DNS tabs; propagation no longer shows a misleading "% agree" when there is no majority (e.g. four different anycast answers now read "No majority — answers differ (largest group 1/4, 25% share…)"; "% agree" only with a real >50% majority — fixed in the lab summary card, propagation tab, dashboard propagation card and print summary, EN + Bangla); returning to `#/dns-lab` without `?domain=` now restores the last domain tested this session (prefilled + auto-run with fresh results; explicit `?domain=` still wins). Speed race resolver set confirmed as 4 (Google/Cloudflare/AliDNS/DNS.SB). Service-worker cache bumped.

- **v2.4.0** — DNS Lab: dedicated English page at `#/dns-lab` (sidebar + mobile bottom-nav "Lab" + dashboard entry, deep-linkable with `?domain=`). All 17 record types via live DoH with TTL countdown/copy/dig/raw-JSON (viewport-clamped modal), transparent DNS health score (unknown checks excluded, never counted as pass), DNSSEC verdict (validated only with AD flag + DS/DNSKEY), wildcard probe, dangling-CNAME/subdomain-takeover risk warnings, email DNS deep dive (recursive SPF lookup count vs RFC 7208 limit of 10 with loop guard, DMARC tags, DKIM common selectors, BIMI, MTA-STS, TLS-RPT), real resolver speed race (Google/Cloudflare/AliDNS/DNS.SB, median of 3, HTTP overhead labelled), propagation with TTL per resolver + local snapshots and before/after change compare, root vs www vs mail compare, reverse DNS with FCrDNS for resolved and manual IPs, custom DoH JSON resolver with honest CORS errors. Dashboard and all existing features/settings preserved; Bangla UI unchanged outside the English-only lab. Service-worker cache bumped.

- **v2.3.7** — Full SEO: natural title/description, canonical, robots meta + robots.txt, sitemap.xml, llms.txt, hreflang en/bn, OG/Twitter cards with Shield Check logo, JSON-LD WebApplication (true facts, no fake ratings), crawler-visible static fallback with semantic H1 and project links.

- **v2.3.6** — Shield Check logo everywhere: sidebar, mobile top bar, footer, print report header, favicon, PWA/maskable icons, Apple touch icon, OG/Twitter share image and README header (cyan→violet shield with white tick on dark tile; "Host" in violet).

- **v2.3.5** — Raw JSON modal mobile fix: panel clamped to viewport (min-w-0, max-w calc(100vw-24px), max-h 100dvh-24px), header wraps with 40px Copy/Download/close targets, JSON wraps inside the panel, footer breaks; all modals/popovers audited (only dialog in app; map layer menu + Leaflet popup already clamped in v2.3.4).
- **v2.3.4** — Mobile map/top-bar/bottom-nav clipping fixes: map layer menu opens inside the viewport on phones (was clipped off the left edge), Leaflet popup auto-pans with responsive max width so coords/Open-in stay visible, top-bar controls are 40px tappable without squeezing (brand text hides under 380px), bottom-nav uses short labels (Home/IP/DNS/SSL/Compare/Bulk, full names in aria-labels) with no truncation at 320–430px.
- **v2.3.3** — Version labels unified: sidebar and top bar now read the version from `package.json` at build time (single source of truth), fixing the top bar showing a stale version; regression test blocks hardcoded version strings in `src/`.
- **v2.3.2** — WHOIS/RDAP resilience: transient rdap.org failures retry once with backoff, then fall back to the registry RDAP server resolved via IANA bootstrap (domain + IPv4/IPv6); WHOIS card gets an honest EN/BN error with a working Retry button; stale searches are aborted so old results never overwrite new ones.
- **v2.3.1** — Live PC-check fixes: map tiles render again (Tailwind preflight was collapsing Leaflet tiles), dark top bar/pills/chips, no mid-token IP/badge wrapping, DNS tabs scroll visibly, bento rebalanced (no giant blank card), top bar spread on desktop.
- **v2.3.0** — Ultra-modern redesign: desktop sidebar dashboard (icon rail on laptop, full labels on wide screens, bottom nav on phone/tablet) with scroll-to-section navigation, aurora cyan/violet/pink hero with gradient heading, Ctrl/Cmd+K command search, glass 18px-radius bento cards, animated email-score ring, real-sample latency sparkline (honest empty state, never fake data), glowing gradient map pin — in light/dark and English/বাংলা, all-device (320px phone → ultrawide), print stays a clean report without sidebar/aurora. All v2.2.0 features and saved settings preserved.
- **v2.2.0** — Modern desktop redesign: full-width (1440px) bento dashboard on PC (6-column grid, map/WHOIS/SSL/email/propagation cards side by side instead of one long column), sky/teal gradient hero + glass search bar, unified 16px-radius cards with hover lift and reduced-motion support, in both light/dark and English/বাংলা. All v2.1.1 features and saved settings preserved.
- **v2.1.1** — Follow-up audit fixes: shared-link failure now falls back to my-IP cards; Retry re-runs the failed query; pasted URL paths/credentials are no longer stored in history or share links; malformed RDAP/geo/DNS payloads cannot crash cards; duplicate/invalid SPF and DMARC no longer earn full email-score marks; PTR is checked on the mail host (not the website IP) with a checking state; DNS security details and email-score fixes are Bangla in Bangla mode; WebRTC leak check handles unavailable WebRTC, normalised IPv6 and unknown public IP honestly; iOS/Opera/Samsung user agents are identified correctly; IDN domains are converted to punycode; bulk CSV has a UTF-8 BOM; copy failures are shown instead of failing silently.
- **v2.1.0** — Bug-fix pass: search race conditions and stale card results fixed; corrupt saved history no longer breaks the page; SSL card only shows certificates that actually cover the searched domain; revoked DKIM keys and `?all` SPF no longer pass; propagation no longer reports 100% when no records exist; bulk-check cancel now stops immediately and CSV export is formula-injection safe; dark-mode printing produces a readable report with controls hidden; Bangla mode now covers card body labels, buttons and titles (not only headings); service worker precaches the app bundle for first-visit offline use; map code is lazy-loaded; invalid IPs/domains are rejected with a clear message instead of being sent to the APIs; a failed lookup can no longer silently show the visitor's own IP as the result.
- **v2.0.0** — WHOIS/RDAP, SSL (CT logs), DNS security (SPF/DMARC/DKIM/CAA/SOA/SRV), shareable `?q=` links, compare, DNS propagation, subdomain finder, email score, IPv6/WebRTC leak check, bulk check, dark mode, Bangla/English UI, PWA, print/PDF report.

## License

Released under the [MIT License](LICENSE).

<!-- deploy retrigger: DNS Lab release -->
