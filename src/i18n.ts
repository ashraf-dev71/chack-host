export type Lang = 'en' | 'bn';

const en = {
  refresh: 'Refresh',
  current: 'Current',
  lookup: 'Check',
  heroKicker: 'Network Intelligence',
  heroTitle: 'Check anything.',
  heroTitleAccent: 'Instantly.',
  heroSubtitle: 'IP, domain, WHOIS, SSL, DNS, propagation, email score and leak checks — one search, full picture.',
  navDashboard: 'Dashboard',
  navIpLookup: 'IP Lookup',
  navDns: 'DNS',
  navDnsLab: 'DNS Lab',
  navSslWhois: 'SSL / WHOIS',
  navCompare: 'Compare',
  navBulk: 'Bulk',
  navSettings: 'Settings',
  navWatchlist: 'Watchlist',
  navSubnet: 'Subnet Calc',
  settings: 'Settings',
  commandPalette: 'Command palette',
  copiedToast: 'Copied to clipboard',
  copyFailedToast: 'Copy failed — browser blocked clipboard access',
  latencyHistory: 'Latency history (real samples)',
  latencyNoSamples: 'No latency samples yet — retest to collect real samples.',
  share: 'Share',
  copied: 'Copied!',
  myIp: 'My IP',
  searchPlaceholder: 'IP or domain…',
  searchAria: 'Search any IP address or domain, for example 1.1.1.1 or google.com',
  whois: 'WHOIS / RDAP',
  ssl: 'SSL Certificate',
  compare: 'Compare with another host',
  propagation: 'DNS Propagation Checker',
  subdomains: 'Subdomain Finder (CT logs)',
  emailScore: 'Email Deliverability Score',
  leakCheck: 'IPv6 & WebRTC Leak Check',
  bulk: 'Bulk Check',
  printPdf: 'Print / Save PDF',
  run: 'Run',
  checking: 'Checking…',
  cancel: 'Cancel',
  copyAll: 'Copy all',
  showAll: 'Show all',
  exportCsv: 'Export CSV',
  exportJson: 'Export JSON',
  heuristic: 'Heuristic score — not a guarantee of inbox delivery.',
  ctNote: 'Discovered from certificate-transparency logs — not exhaustive, no brute-force.',
  propagationNote: 'Anycast/CDN domains may legitimately return different answers per resolver.',
  yourConnection: 'Checks your own browser connection only.',
  bulkPlaceholder: 'One domain or IP per line (max 20)',
  theme: 'Theme',
  language: 'Language',
};

const bn: typeof en = {
  refresh: 'রিফ্রেশ',
  current: 'বর্তমান',
  lookup: 'চেক করুন',
  heroKicker: 'নেটওয়ার্ক ইন্টেলিজেন্স',
  heroTitle: 'যেকোনো কিছু চেক করুন।',
  heroTitleAccent: 'মুহূর্তেই।',
  heroSubtitle: 'IP, ডোমেইন, WHOIS, SSL, DNS, প্রোপাগেশন, ইমেইল স্কোর আর লিক চেক — এক অনুসন্ধানেই পুরো ছবি।',
  navDashboard: 'ড্যাশবোর্ড',
  navIpLookup: 'IP অনুসন্ধান',
  navDns: 'DNS',
  navDnsLab: 'DNS ল্যাব',
  navSslWhois: 'SSL / WHOIS',
  navCompare: 'তুলনা',
  navBulk: 'বাল্ক',
  navSettings: 'সেটিংস',
  navWatchlist: 'ওয়াচলিস্ট',
  navSubnet: 'সাবনেট ক্যালক',
  settings: 'সেটিংস',
  commandPalette: 'কমান্ড প্যালেট',
  copiedToast: 'ক্লিপবোর্ডে কপি হয়েছে',
  copyFailedToast: 'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড অ্যাক্সেস আটকে দিয়েছে',
  latencyHistory: 'লেটেন্সি ইতিহাস (আসল নমুনা)',
  latencyNoSamples: 'এখনো লেটেন্সির নমুনা নেই — আসল নমুনা পেতে আবার পরীক্ষা করুন।',
  share: 'শেয়ার',
  copied: 'কপি হয়েছে!',
  myIp: 'আমার IP',
  searchPlaceholder: 'IP বা ডোমেইন…',
  searchAria: 'যেকোনো IP ঠিকানা বা ডোমেইন খুঁজুন, যেমন 1.1.1.1 বা google.com',
  whois: 'WHOIS / RDAP',
  ssl: 'SSL সার্টিফিকেট',
  compare: 'অন্য হোস্টের সাথে তুলনা',
  propagation: 'DNS প্রোপাগেশন চেকার',
  subdomains: 'সাবডোমেইন ফাইন্ডার (CT লগ)',
  emailScore: 'ইমেইল ডেলিভারেবিলিটি স্কোর',
  leakCheck: 'IPv6 ও WebRTC লিক চেক',
  bulk: 'বাল্ক চেক',
  printPdf: 'প্রিন্ট / PDF সেভ',
  run: 'চালান',
  checking: 'চেক হচ্ছে…',
  cancel: 'বাতিল',
  copyAll: 'সব কপি',
  showAll: 'সব দেখুন',
  exportCsv: 'CSV এক্সপোর্ট',
  exportJson: 'JSON এক্সপোর্ট',
  heuristic: 'হিউরিস্টিক স্কোর — ইনবক্সে পৌঁছানোর গ্যারান্টি নয়।',
  ctNote: 'সার্টিফিকেট-ট্রান্সপারেন্সি লগ থেকে পাওয়া — সম্পূর্ণ তালিকা নয়, ব্রুট-ফোর্স নয়।',
  propagationNote: 'Anycast/CDN ডোমেইনে রিজলভারভেদে আলাদা উত্তর আসা স্বাভাবিক হতে পারে।',
  yourConnection: 'শুধু আপনার নিজের ব্রাউজার কানেকশন চেক করে।',
  bulkPlaceholder: 'প্রতি লাইনে একটি ডোমেইন বা IP (সর্বোচ্চ ২০)',
  theme: 'থিম',
  language: 'ভাষা',
};

export const STRINGS: Record<Lang, typeof en> = { en, bn };
export type StringKey = keyof typeof en;
export function t(lang: Lang, key: StringKey): string {
  return STRINGS[lang][key] || STRINGS.en[key] || key;
}

/** Locale-aware date: Bangla mode gets bn-BD month names + Bangla digits,
 *  never English-locale dates inside a Bangla UI. */
export function formatDate(lang: Lang, iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(lang === 'bn' ? 'bn-BD' : undefined, {
    year: 'numeric', month: 'short', day: 'numeric',
  });
}

/** Number in the UI language's digits (Bangla digits in bn mode). */
export function formatNumber(lang: Lang, n: number): string {
  return n.toLocaleString(lang === 'bn' ? 'bn-BD' : undefined);
}

/** Inline bilingual label: pick(lang, 'English', 'বাংলা'). Used for card-body
 *  strings so Bangla mode never mixes English labels into the UI. */
export function pick(lang: Lang, en: string, bn: string): string {
  return lang === 'bn' ? bn : en;
}

/** Decode one punycode label (RFC 3492) — browsers have no built-in decoder,
 *  and IDN results must show the Unicode name the user typed, not only xn--. */
function decodePunycodeLabel(label: string): string {
  const input = label.slice(4);
  const output: number[] = [];
  let n = 128;
  let i = 0;
  let bias = 72;
  const adapt = (delta: number, numPoints: number, first: boolean) => {
    delta = first ? Math.floor(delta / 700) : Math.floor(delta / 2);
    delta += Math.floor(delta / numPoints);
    let k = 0;
    while (delta > 455) { delta = Math.floor(delta / 35); k += 36; }
    return k + Math.floor((36 * delta) / (delta + 38));
  };
  const digitValue = (cp: number) =>
    cp >= 48 && cp <= 57 ? cp - 22 : cp >= 65 && cp <= 90 ? cp - 65 : cp >= 97 && cp <= 122 ? cp - 97 : 36;
  const lastDelim = input.lastIndexOf('-');
  const basic = lastDelim >= 0 ? input.slice(0, lastDelim) : '';
  for (const ch of basic) output.push(ch.codePointAt(0)!);
  let index = lastDelim >= 0 ? lastDelim + 1 : 0;
  while (index < input.length) {
    const oldi = i;
    let w = 1;
    for (let k = 36; ; k += 36) {
      if (index >= input.length) return label;
      const digit = digitValue(input.codePointAt(index++)!);
      if (digit >= 36) return label;
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      w *= 36 - t;
    }
    const outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i++;
  }
  try {
    return String.fromCodePoint(...output);
  } catch {
    return label;
  }
}

/** Unicode display form of a (possibly punycode) domain; canonical stays xn--. */
export function displayDomain(domain: string): string {
  if (!domain || !domain.toLowerCase().includes('xn--')) return domain;
  return domain
    .split('.')
    .map((label) => (label.toLowerCase().startsWith('xn--') ? decodePunycodeLabel(label.toLowerCase()) : label))
    .join('.');
}

/** Localize a raw service/provider error. Bangla mode must never surface a
 *  raw English provider message; English keeps a concise version of it. */
export function localizeRawError(lang: Lang, raw: unknown, fallbackEn: string, fallbackBn: string): string {
  const msg = raw instanceof Error ? raw.message : typeof raw === 'string' ? raw : '';
  if (lang !== 'bn') {
    const clean = msg.trim();
    return clean ? (clean.length > 160 ? `${clean.slice(0, 157)}…` : clean) : fallbackEn;
  }
  if (/nxdomain|does not resolve|unable to resolve|no a\/aaaa|not found/i.test(msg)) {
    return 'খুঁজে পাওয়া যায়নি — নামটি ভুল হতে পারে বা কোনো রেকর্ড নেই (NXDOMAIN)।';
  }
  if (/invalid|verify the ip or domain|malformed/i.test(msg)) {
    return 'সঠিক IP বা ডোমেইন নয়। বানান দেখে আবার চেষ্টা করুন।';
  }
  if (/rate.?limit|too many|429/i.test(msg)) {
    return 'অনেক বেশি অনুরোধ হয়ে গেছে — কিছুক্ষণ অপেক্ষা করে আবার চেষ্টা করুন।';
  }
  if (/timeout|timed out|abort/i.test(msg)) {
    return 'সময় শেষ হয়ে গেছে — কানেকশন দেখে আবার চেষ্টা করুন।';
  }
  if (/network|connection|fetch|unreachable|offline|dns/i.test(msg)) {
    return 'নেটওয়ার্ক সংযোগে সমস্যা হয়েছে। কানেকশন দেখে আবার চেষ্টা করুন।';
  }
  return fallbackBn;
}

