export type Lang = 'en' | 'bn';

const en = {
  refresh: 'Refresh',
  current: 'Current',
  lookup: 'Check',
  heroKicker: 'Network Intelligence',
  heroTitle: 'Check anything.',
  heroTitleAccent: 'Instantly.',
  heroSubtitle: 'IP, domain, WHOIS, SSL and DNS — one search, full picture.',
  navDashboard: 'Dashboard',
  navIpLookup: 'IP Lookup',
  navDns: 'DNS',
  navDnsLab: 'DNS Lab',
  navSslWhois: 'SSL / WHOIS',
  navCompare: 'Compare',
  navBulk: 'Bulk',
  navSettings: 'Settings',
  navWatchlist: 'Watchlist',
  navAdvanced: 'Advanced tools',
  settings: 'Settings',
  commandPalette: 'Command palette',
  copiedToast: 'Copied to clipboard',
  copyFailedToast: 'Copy failed — browser blocked clipboard access',
  share: 'Share',
  copied: 'Copied!',
  myIp: 'My IP',
  searchPlaceholder: 'IP or domain…',
  searchAria: 'Search any IP address or domain, for example 1.1.1.1 or google.com',
  whois: 'WHOIS / RDAP',
  ssl: 'SSL Certificate',
  compare: 'Compare with another host',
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
  yourConnection: 'Checks your own browser connection only.',
  bulkPlaceholder: 'One domain or IP per line (max 20)',
  theme: 'Theme',
  language: 'Language',
  resolverCheckBtn: 'Check resolvers',
  resolverCheckHint: 'Asks Cloudflare + Google · only when you tap',
  resolverHostnameLabel: 'Hostname to check',
  resolverHostnameHint: 'Try _dmarc.… , selector._domainkey.… or www.… if that is where the record lives.',
  resolverTypeLabel: 'Record type',
  resolverNewValueLabel: 'New value (optional)',
  resolverOldValueToggle: 'Also check an old value',
  resolverRecheck: 'Recheck',
  resolverCheckedAt: 'Checked at {time} · {name} · {type}',
  resolverRecheckAfter: 'Last sampled old/non-matching entry expires ~{time} — recheck after that.',
  resolverScopeNote: 'Sample of public resolvers from your connection/region — not a global percentage. Resolvers differ in client-subnet (ECS) handling, so GeoDNS answers may differ by design. The hostname is sent to them only when you tap.',
  resolverExpiredNote: 'Sample may have expired (minimum TTL passed) — Recheck for current answers.',
  resolverStaleNote: 'Stale sample — Recheck for current answers.',
  resolverPendingChange: 'Hostname/type changed — tap Recheck to ask the resolvers again. The verdict below is for the previous sample.',
  resolverCounts: '{answering} of {total} answering ({partial} partial, {unknown} unknown)',
  resolverMoreValues: '+{count} more',
  resolverVerdictUnknown: 'UNKNOWN — only {answering} of {total} resolvers answered. No verdict guessed.',
  resolverVerdictNxdomain: 'Resolvers say {name} does not exist. Check the spelling/hostname above — this is not a propagation wait.',
  resolverVerdictNodata: 'No {type} record exists for {name} in this sample. Check the type/hostname, or the record has not been created/published yet.',
  resolverVerdictOld: 'Old value still being served at {time} — traffic can still reach the old destination. If it persists past the sampled expiry below, something upstream still publishes it.',
  resolverVerdictExact: 'At {time}, Cloudflare and Google returned exactly your new value for {type} on {name}.',
  resolverVerdictExtras: 'New value is being served, but so are other values: {extras}. If those are the old records, delete them — traffic may still go there. If they are an intentional pool, this is fine.',
  resolverVerdictMixed: 'Mixed sample — some resolvers returned your new value, others returned something else. This fits propagation lag and also GeoDNS/ECS/CDN rotation; they cannot be distinguished from here.',
  resolverVerdictNone: 'No answering resolver returned your new value in this sample. Causes can include propagation lag, a mistyped expected value, GeoDNS/ECS returning a different valid answer, or CDN rotation.',
  resolverVerdictAgree: 'Resolvers agreed on {value} at {time}. Agreement alone does not prove it is the new value — add it above to check.',
  resolverVerdictDisagree: 'Answers differ — propagation lag, GeoDNS/CDN rotation, ECS differences, or filtering cannot be distinguished from here.',
  resolverUnchecked: 'Not checked: {types}, HTTPS/SVCB, {sibling}, browser/app/hosts cache, server content/certificate.',
  resolverDnssecLikely: 'Likely DNSSEC validation failure at {resolvers} — it rejected the signed answer; check DS/DNSKEY at your registrar.',
  resolverErrInvalidName: 'That hostname is not valid — check it and try again.',
  resolverErrSameValue: 'New and old values are the same — change one of them.',
  resolverErrHostnameForIp: "That's a hostname — switch to CNAME, or paste an IP address.",
  resolverErrIpForHostname: "That's an IP address — paste a hostname instead.",
  resolverErrTxtFull: 'Paste the full TXT record — partial matches do not count.',
  resolverErrInvalidValue: 'That value is not valid for this record type.',
  resolverStatusAnswered: 'Answered',
  resolverStatusNodata: 'No record',
  resolverStatusNxdomain: 'Name does not exist',
  resolverStatusPartial: 'Partial',
  resolverStatusUnknown: 'No answer',
};

const bn: typeof en = {
  refresh: 'রিফ্রেশ',
  current: 'বর্তমান',
  lookup: 'চেক করুন',
  heroKicker: 'নেটওয়ার্ক ইন্টেলিজেন্স',
  heroTitle: 'যেকোনো কিছু চেক করুন।',
  heroTitleAccent: 'মুহূর্তেই।',
  heroSubtitle: 'IP, ডোমেইন, WHOIS, SSL আর DNS — এক অনুসন্ধানেই পুরো ছবি।',
  navDashboard: 'ড্যাশবোর্ড',
  navIpLookup: 'IP অনুসন্ধান',
  navDns: 'DNS',
  navDnsLab: 'DNS ল্যাব',
  navSslWhois: 'SSL / WHOIS',
  navCompare: 'তুলনা',
  navBulk: 'বাল্ক',
  navSettings: 'সেটিংস',
  navWatchlist: 'ওয়াচলিস্ট',
  navAdvanced: 'অ্যাডভান্সড টুলস',
  settings: 'সেটিংস',
  commandPalette: 'কমান্ড প্যালেট',
  copiedToast: 'ক্লিপবোর্ডে কপি হয়েছে',
  copyFailedToast: 'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড অ্যাক্সেস আটকে দিয়েছে',
  share: 'শেয়ার',
  copied: 'কপি হয়েছে!',
  myIp: 'আমার IP',
  searchPlaceholder: 'IP বা ডোমেইন…',
  searchAria: 'যেকোনো IP ঠিকানা বা ডোমেইন খুঁজুন, যেমন 1.1.1.1 বা google.com',
  whois: 'WHOIS / RDAP',
  ssl: 'SSL সার্টিফিকেট',
  compare: 'অন্য হোস্টের সাথে তুলনা',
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
  yourConnection: 'শুধু আপনার নিজের ব্রাউজার কানেকশন চেক করে।',
  bulkPlaceholder: 'প্রতি লাইনে একটি ডোমেইন বা IP (সর্বোচ্চ ২০)',
  theme: 'থিম',
  language: 'ভাষা',
  resolverCheckBtn: 'রিজলভারগুলো দেখুন',
  resolverCheckHint: 'Cloudflare + Google-কে জিজ্ঞেস করে · শুধু ট্যাপ করলেই',
  resolverHostnameLabel: 'যে হোস্টনাম চেক হবে',
  resolverHostnameHint: 'রেকর্ডটি যেখানে আছে অনুযায়ী _dmarc.… , selector._domainkey.… বা www.… দিয়ে চেষ্টা করুন।',
  resolverTypeLabel: 'রেকর্ডের ধরন',
  resolverNewValueLabel: 'নতুন মান (ঐচ্ছিক)',
  resolverOldValueToggle: 'পুরনো মানও চেক করুন',
  resolverRecheck: 'আবার চেক করুন',
  resolverCheckedAt: 'চেক হয়েছে {time}-এ · {name} · {type}',
  resolverRecheckAfter: 'নমুনায় থাকা শেষ পুরনো/অমিল এন্ট্রির মেয়াদ শেষ ~{time} — তারপর আবার চেক করুন।',
  resolverScopeNote: 'আপনার কানেকশন/অঞ্চল থেকে পাবলিক রিজলভারদের নমুনা — বিশ্বব্যাপী শতাংশ নয়। রিজলভারদের client-subnet (ECS) আচরণ আলাদা, তাই GeoDNS উত্তর ইচ্ছাকৃতভাবেই ভিন্ন হতে পারে। হোস্টনাম শুধু ট্যাপ করলেই তাদের কাছে যায়।',
  resolverExpiredNote: 'নমুনার মেয়াদ শেষ হয়ে থাকতে পারে (সর্বনিম্ন TTL পেরিয়ে গেছে) — বর্তমান উত্তরের জন্য আবার চেক করুন।',
  resolverStaleNote: 'পুরনো নমুনা — বর্তমান উত্তরের জন্য আবার চেক করুন।',
  resolverPendingChange: 'হোস্টনাম/ধরন বদলেছে — রিজলভারদের আবার জিজ্ঞেস করতে আবার চেক করুন ট্যাপ করুন। নিচের রায়টি আগের নমুনার।',
  resolverCounts: '{total}টির মধ্যে {answering}টি উত্তর দিয়েছে ({partial}টি আংশিক, {unknown}টি অজানা)',
  resolverMoreValues: 'আরও {count}টি',
  resolverVerdictUnknown: 'অজানা — {total}টির মধ্যে মাত্র {answering}টি রিজলভার উত্তর দিয়েছে। কোনো রায় অনুমান করা হয়নি।',
  resolverVerdictNxdomain: 'রিজলভাররা বলছে {name} নেই। উপরের বানান/হোস্টনাম দেখুন — এটা প্রোপাগেশন অপেক্ষার বিষয় নয়।',
  resolverVerdictNodata: 'এই নমুনায় {name}-এর কোনো {type} রেকর্ড নেই। ধরন/হোস্টনাম দেখুন, অথবা রেকর্ডটি এখনো তৈরি/প্রকাশ হয়নি।',
  resolverVerdictOld: '{time}-এও পুরনো মানটাই দেওয়া হচ্ছে — ট্রাফিক এখনো পুরনো গন্তব্যে যেতে পারে। নিচের নমুনা-মেয়াদের পরেও থাকলে, উপরের দিকে কিছু এখনো তা প্রকাশ করছে।',
  resolverVerdictExact: '{time}-এ Cloudflare ও Google {name}-এর {type}-এর জন্য ঠিক আপনার নতুন মানটাই দিয়েছে।',
  resolverVerdictExtras: 'নতুন মান দেওয়া হচ্ছে, কিন্তু অন্য মানও আছে: {extras}। সেগুলো পুরনো রেকর্ড হলে মুছে দিন — ট্রাফিক এখনো সেখানে যেতে পারে। ইচ্ছাকৃত পুল হলে এটা ঠিক আছে।',
  resolverVerdictMixed: 'মিশ্র নমুনা — কিছু রিজলভার আপনার নতুন মান দিয়েছে, অন্যরা অন্য কিছু দিয়েছে। এটা প্রোপাগেশন দেরি হতে পারে, আবার GeoDNS/ECS/CDN ঘূর্ণনও হতে পারে; এখান থেকে আলাদা করা যায় না।',
  resolverVerdictNone: 'এই নমুনায় উত্তর দেওয়া কোনো রিজলভারই আপনার নতুন মান দেয়নি। কারণ হতে পারে প্রোপাগেশন দেরি, প্রত্যাশিত মানের বানান ভুল, GeoDNS/ECS-এর ভিন্ন বৈধ উত্তর, বা CDN ঘূর্ণন।',
  resolverVerdictAgree: '{time}-এ রিজলভাররা {value}-তে একমত হয়েছে। একমত হওয়া মানেই এটা নতুন মান প্রমাণ হয় না — যাচাই করতে উপরে নতুন মানটি দিন।',
  resolverVerdictDisagree: 'উত্তরগুলো ভিন্ন — প্রোপাগেশন দেরি, GeoDNS/CDN ঘূর্ণন, ECS পার্থক্য, বা ফিল্টারিং এখান থেকে আলাদা করা যায় না।',
  resolverUnchecked: 'চেক হয়নি: {types}, HTTPS/SVCB, {sibling}, ব্রাউজার/অ্যাপ/hosts ক্যাশ, সার্ভারের কনটেন্ট/সার্টিফিকেট।',
  resolverDnssecLikely: '{resolvers}-এ সম্ভবত DNSSEC যাচাই ব্যর্থ হয়েছে — এটি সাইন করা উত্তর বাতিল করেছে; রেজিস্ট্রারে DS/DNSKEY দেখুন।',
  resolverErrInvalidName: 'ওই হোস্টনামটি বৈধ নয় — দেখে আবার চেষ্টা করুন।',
  resolverErrSameValue: 'নতুন ও পুরনো মান একই — একটি বদলান।',
  resolverErrHostnameForIp: 'এটা হোস্টনাম — CNAME-এ যান, অথবা IP ঠিকানা বসান।',
  resolverErrIpForHostname: 'এটা IP ঠিকানা — বদলে হোস্টনাম বসান।',
  resolverErrTxtFull: 'পুরো TXT রেকর্ডটি বসান — আংশিক মিল গণনা হয় না।',
  resolverErrInvalidValue: 'এই রেকর্ডের ধরনের জন্য ওই মানটি বৈধ নয়।',
  resolverStatusAnswered: 'উত্তর দিয়েছে',
  resolverStatusNodata: 'রেকর্ড নেই',
  resolverStatusNxdomain: 'নামটি নেই',
  resolverStatusPartial: 'আংশিক',
  resolverStatusUnknown: 'উত্তর পাওয়া যায়নি',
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

