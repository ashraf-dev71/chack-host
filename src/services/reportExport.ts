/**
 * Pure report builders (Markdown + CSV) from a lookup result.
 *
 * Input is the app's IPDetails object, optionally augmented by the
 * coordinator with any of:
 *   details.rdap        RdapInfo  (WHOIS)
 *   details.ssl         SslInfo   (certificate)
 *   details.emailScore  result of proLogic.emailScore()
 *   details.dnsSecurity DnsSecurityData (else dnsData.security is used)
 *
 * Honesty rules: a field we do not have is labelled "Unknown" (অজানা),
 * never blank-as-if-fine and never invented. An empty DNS list that was
 * actually checked is "None found"; a record type whose lookup failed
 * (dnsData.unknownTypes) is "Unknown". No wall-clock is read here — the
 * only timestamp printed is details.fetchedAt, so output is deterministic.
 */

export type ReportLang = 'en' | 'bn';

export interface ReportRow {
  section: string;
  field: string;
  value: string;
}

const isObj = (v: unknown): v is Record<string, any> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v);

const has = (v: unknown): boolean =>
  v !== undefined && v !== null && !(typeof v === 'string' && v.trim() === '');

/** Values the geo layer itself uses for "we don't know" — pass them
 *  through as the localised Unknown label instead of printing English
 *  "Unknown" inside a Bangla report (or vice versa). */
const UNKNOWN_TOKENS = new Set(['unknown', 'অজানা', '—', '-']);

/** Flatten a lookup result into ordered section/field/value rows.
 *  Shared by the Markdown and CSV builders so they can never disagree. */
export function buildReportRows(details: any, lang: ReportLang = 'en'): ReportRow[] {
  const bn = lang === 'bn';
  const L = (en: string, bnText: string) => (bn ? bnText : en);
  const UNKNOWN = L('Unknown', 'অজানা');
  const NONE = L('None found', 'কিছু পাওয়া যায়নি');
  const rows: ReportRow[] = [];
  const d: Record<string, any> = isObj(details) ? details : {};

  const val = (v: unknown): string => {
    if (!has(v)) return UNKNOWN;
    if (typeof v === 'boolean') return v ? L('Yes', 'হ্যাঁ') : L('No', 'না');
    const s = String(v).trim();
    return UNKNOWN_TOKENS.has(s.toLowerCase()) ? UNKNOWN : s;
  };
  const list = (v: unknown): string => {
    if (!Array.isArray(v)) return UNKNOWN;
    const items = v.map((x) => String(x ?? '').trim()).filter(Boolean);
    return items.length ? items.join(', ') : NONE;
  };
  const add = (section: string, field: string, value: string) =>
    rows.push({ section, field, value });

  /* ---- Identity / IP ---- */
  const S_ID = L('Host', 'হোস্ট');
  add(S_ID, L('Query', 'অনুসন্ধান'), val(d.queriedDomain ?? d.query));
  add(S_ID, 'IP', val(d.ip));
  add(S_ID, L('IP type', 'IP-এর ধরন'), val(d.type));
  add(S_ID, L('Hostname', 'হোস্টনেম'), val(d.hostname));
  if (Array.isArray(d.resolvedIPs) && d.resolvedIPs.length) {
    add(S_ID, L('Resolved IPs', 'প্রাপ্ত IPসমূহ'), list(d.resolvedIPs));
  }
  add(S_ID, L('Fetched at', 'তথ্য নেওয়ার সময়'), val(d.fetchedAt));
  add(S_ID, L('Data source', 'তথ্যের উৎস'), val(d.source));

  /* ---- Geolocation ---- */
  const S_GEO = L('Geolocation', 'অবস্থান');
  if (d.geoKnown === false) {
    add(S_GEO, L('Status', 'অবস্থা'), L('Unknown — geolocation providers unreachable', 'অজানা — অবস্থান-সেবা পাওয়া যায়নি'));
  }
  add(S_GEO, L('City', 'শহর'), val(d.city));
  add(S_GEO, L('Region', 'অঞ্চল'), val(d.region));
  add(S_GEO, L('Country', 'দেশ'), val(d.country));
  add(S_GEO, L('Country code', 'দেশের কোড'), val(d.countryCode));
  add(S_GEO, L('Continent', 'মহাদেশ'), val(d.continent));
  add(S_GEO, L('Postal code', 'পোস্টাল কোড'), val(d.postal));
  add(
    S_GEO,
    L('Coordinates', 'স্থানাঙ্ক'),
    typeof d.latitude === 'number' && typeof d.longitude === 'number'
      ? `${d.latitude}, ${d.longitude}`
      : UNKNOWN,
  );
  const tz = isObj(d.timezone) ? d.timezone : {};
  add(S_GEO, L('Timezone', 'সময় অঞ্চল'), val(tz.id));
  add(S_GEO, L('Capital', 'রাজধানী'), val(d.capital));
  const cur = isObj(d.currency) ? d.currency : {};
  add(
    S_GEO,
    L('Currency', 'মুদ্রা'),
    has(cur.code) ? [cur.code, cur.name, cur.symbol].filter(has).join(' · ') : UNKNOWN,
  );
  add(S_GEO, L('Calling code', 'কলিং কোড'), val(d.callingCode));

  /* ---- Connection / security flags ---- */
  const S_NET = L('Connection', 'কানেকশন');
  const conn = isObj(d.connection) ? d.connection : {};
  add(S_NET, 'ASN', has(conn.asn) ? `AS${String(conn.asn).replace(/^AS/i, '')}` : UNKNOWN);
  add(S_NET, 'ISP', val(conn.isp));
  add(S_NET, L('Organisation', 'সংস্থা'), val(conn.org));
  const sec = isObj(d.security) ? d.security : {};
  const flag = (v: unknown) => (typeof v === 'boolean' ? val(v) : UNKNOWN);
  add(S_NET, L('Proxy', 'প্রক্সি'), flag(sec.isProxy));
  add(S_NET, 'VPN', flag(sec.isVpn));
  add(S_NET, 'Tor', flag(sec.isTor));
  add(S_NET, L('Hosting / datacentre', 'হোস্টিং / ডেটাসেন্টার'), flag(sec.isHosting));

  /* ---- DNS ---- */
  const S_DNS = 'DNS';
  const dns = isObj(d.dnsData) ? d.dnsData : null;
  if (!dns) {
    add(S_DNS, L('Records', 'রেকর্ড'), UNKNOWN);
  } else {
    if (dns.nxdomain) {
      add(S_DNS, L('Status', 'অবস্থা'), L('NXDOMAIN — domain does not exist', 'NXDOMAIN — ডোমেইনটির অস্তিত্ব নেই'));
    }
    const unknownTypes = new Set(
      (Array.isArray(dns.unknownTypes) ? dns.unknownTypes : []).map((t: unknown) =>
        String(t).toUpperCase(),
      ),
    );
    const dnsList = (type: string, v: unknown): string =>
      unknownTypes.has(type) && (!Array.isArray(v) || v.length === 0) ? UNKNOWN : list(v);
    add(S_DNS, 'A', dnsList('A', dns.a));
    add(S_DNS, 'AAAA', dnsList('AAAA', dns.aaaa));
    add(
      S_DNS,
      'MX',
      dns.nullMx
        ? L('Null MX — accepts no mail by design', 'নাল MX — ইচ্ছাকৃতভাবে মেইল গ্রহণ করে না')
        : dnsList(
            'MX',
            Array.isArray(dns.mx)
              ? dns.mx.map((m: any) =>
                  isObj(m) ? `${has(m.priority) ? `${m.priority} ` : ''}${m.host ?? ''}`.trim() : String(m),
                )
              : dns.mx,
          ),
    );
    add(S_DNS, 'NS', dnsList('NS', dns.ns));
    add(S_DNS, 'CNAME', dnsList('CNAME', dns.cname));
    add(S_DNS, 'TXT', dnsList('TXT', dns.txt));
    const rawList = (v: unknown) =>
      Array.isArray(v) ? v.map((r: any) => (isObj(r) ? r.raw ?? '' : String(r))) : v;
    if (Array.isArray(dns.soa) && dns.soa.length) add(S_DNS, 'SOA', list(rawList(dns.soa)));
    if (Array.isArray(dns.srv) && dns.srv.length) add(S_DNS, 'SRV', list(rawList(dns.srv)));
    if (Array.isArray(dns.caa) && dns.caa.length) add(S_DNS, 'CAA', list(rawList(dns.caa)));
    const http = isObj(dns.httpStatus) ? dns.httpStatus : null;
    if (http) {
      const state =
        http.state === 'responded'
          ? L('Responded', 'সাড়া দিয়েছে')
          : http.state === 'unreachable'
            ? L('Unreachable', 'পৌঁছানো যায়নি')
            : UNKNOWN;
      add(
        S_DNS,
        L('HTTP probe', 'HTTP পরীক্ষা'),
        has(http.latencyMs) ? `${state} · ${http.latencyMs} ms` : state,
      );
    }
  }

  /* ---- Email security ---- */
  const S_MAIL = L('Email security', 'ইমেইল নিরাপত্তা');
  const mail = isObj(d.dnsSecurity)
    ? d.dnsSecurity
    : dns && isObj(dns.security)
      ? dns.security
      : null;
  if (!mail) {
    add(S_MAIL, 'SPF / DMARC / DKIM / CAA', UNKNOWN);
  } else {
    const item = (name: string, it: unknown) => {
      if (!isObj(it)) {
        add(S_MAIL, name, UNKNOWN);
        return;
      }
      const status = has(it.status) ? String(it.status) : 'unknown';
      add(S_MAIL, name, has(it.record) ? `${status} — ${it.record}` : status);
    };
    item('SPF', mail.spf);
    item('DMARC', mail.dmarc);
    item('DKIM', mail.dkim);
    item('CAA', mail.caa);
  }
  const score = isObj(d.emailScore) ? d.emailScore : isObj(d.email) ? d.email : null;
  if (score) {
    add(
      S_MAIL,
      L('Email score', 'ইমেইল স্কোর'),
      typeof score.score === 'number'
        ? `${score.score}/100${score.partial ? L(' (partial data)', ' (আংশিক তথ্য)') : ''}`
        : L('Unknown — not enough data', 'অজানা — যথেষ্ট তথ্য নেই'),
    );
  }

  /* ---- WHOIS / RDAP ---- */
  const S_WHOIS = 'WHOIS / RDAP';
  const rdap = isObj(d.rdap) ? d.rdap : null;
  if (!rdap) {
    add(S_WHOIS, L('Registration', 'নিবন্ধন'), UNKNOWN);
  } else {
    add(S_WHOIS, L('Registrar', 'রেজিস্ট্রার'), val(rdap.registrar));
    add(S_WHOIS, L('Registrant organisation', 'নিবন্ধনকারী সংস্থা'), val(rdap.registrantOrg));
    add(S_WHOIS, L('Registered', 'নিবন্ধনের তারিখ'), val(rdap.registeredAt));
    add(S_WHOIS, L('Expires', 'মেয়াদ শেষ'), val(rdap.expiresAt));
    add(
      S_WHOIS,
      L('Days to expiry', 'মেয়াদ শেষ হতে বাকি দিন'),
      typeof rdap.daysToExpiry === 'number' ? String(rdap.daysToExpiry) : UNKNOWN,
    );
    add(S_WHOIS, L('Status', 'অবস্থা'), list(rdap.status));
    add(S_WHOIS, L('Nameservers', 'নেমসার্ভার'), list(rdap.nameservers));
    add(
      S_WHOIS,
      'DNSSEC',
      typeof rdap.dnssec === 'boolean' ? val(rdap.dnssec) : UNKNOWN,
    );
    if (has(rdap.networkRange)) add(S_WHOIS, L('Network range', 'নেটওয়ার্ক রেঞ্জ'), val(rdap.networkRange));
    add(S_WHOIS, L('Source', 'উৎস'), val(rdap.source));
  }

  /* ---- SSL ---- */
  const S_SSL = L('SSL certificate', 'SSL সার্টিফিকেট');
  const ssl = isObj(d.ssl) ? d.ssl : null;
  if (!ssl) {
    add(S_SSL, L('Certificate', 'সার্টিফিকেট'), UNKNOWN);
  } else {
    add(S_SSL, L('Issuer', 'ইস্যুকারী'), val(ssl.issuer));
    add(S_SSL, L('Valid from', 'কার্যকর শুরু'), val(ssl.notBefore));
    add(S_SSL, L('Valid until', 'কার্যকর শেষ'), val(ssl.notAfter));
    add(
      S_SSL,
      L('Days remaining', 'বাকি দিন'),
      typeof ssl.daysRemaining === 'number' ? String(ssl.daysRemaining) : UNKNOWN,
    );
    add(S_SSL, L('State', 'অবস্থা'), val(ssl.state));
    add(S_SSL, L('Covered names', 'আওতাভুক্ত নাম'), list(ssl.dnsNames));
    add(S_SSL, L('Source', 'উৎস'), val(ssl.source));
  }

  return rows;
}

/** Report title subject: domain if we have one, else IP, else Unknown. */
export function reportSubject(details: any, lang: ReportLang = 'en'): string {
  const d: Record<string, any> = isObj(details) ? details : {};
  const subject = d.queriedDomain ?? d.query ?? d.ip;
  return has(subject) ? String(subject) : lang === 'bn' ? 'অজানা' : 'Unknown';
}

const mdCell = (s: string): string =>
  s.replace(/\r?\n/g, ' ')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|').replace(/\[/g, '\\[').replace(/\]/g, '\\]')
    .replace(/`/g, '\\`')
    .trim();

export function buildMarkdownReport(details: any, lang: ReportLang = 'en'): string {
  const bn = lang === 'bn';
  const L = (en: string, bnText: string) => (bn ? bnText : en);
  const rows = buildReportRows(details, lang);
  const lines: string[] = [
    `# ${L('CheckHost report', 'CheckHost রিপোর্ট')} — ${mdCell(reportSubject(details, lang))}`,
    '',
  ];
  let section = '';
  for (const row of rows) {
    if (row.section !== section) {
      section = row.section;
      lines.push(`## ${mdCell(section)}`, '', `| ${L('Field', 'বিষয়')} | ${L('Value', 'মান')} |`, '| --- | --- |');
    }
    lines.push(`| ${mdCell(row.field)} | ${mdCell(row.value)} |`);
  }
  lines.push(
    '',
    `_${L(
      'Unknown means the data could not be fetched or was not checked — it is not a claim that the value is empty or safe.',
      'অজানা মানে তথ্যটি পাওয়া যায়নি বা চেক করা হয়নি — এর মানে এই নয় যে মানটি খালি বা নিরাপদ।',
    )}_`,
    '',
  );
  return lines.join('\n');
}

/** CSV cell with quoting + spreadsheet formula-injection guard
 *  (same rule as proLogic.csvCell). */
export function reportCsvCell(value: unknown): string {
  let v = String(value ?? '');
  if (/^\s*[=+\-@\t\r]/.test(v)) v = `'${v}`;
  return `"${v.replace(/"/g, '""')}"`;
}

export function buildCsvReport(details: any, lang: ReportLang = 'en'): string {
  const bn = lang === 'bn';
  const header = bn ? ['বিভাগ', 'বিষয়', 'মান'] : ['Section', 'Field', 'Value'];
  const lines = [header.map(reportCsvCell).join(',')];
  for (const row of buildReportRows(details, lang)) {
    lines.push([row.section, row.field, row.value].map(reportCsvCell).join(','));
  }
  return lines.join('\r\n') + '\r\n';
}

/** Safe download filename, e.g. checkhost-example.com-2026-12-25.md.
 *  Date comes from details.fetchedAt when parseable, else omitted. */
export function reportFilename(details: any, ext: 'md' | 'csv'): string {
  const d: Record<string, any> = isObj(details) ? details : {};
  const subject = String(d.queriedDomain ?? d.query ?? d.ip ?? 'report')
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80) || 'report';
  let date = '';
  if (has(d.fetchedAt)) {
    const t = new Date(d.fetchedAt);
    if (!Number.isNaN(t.getTime())) date = `-${t.toISOString().slice(0, 10)}`;
  }
  return `checkhost-${subject}${date}.${ext}`;
}
