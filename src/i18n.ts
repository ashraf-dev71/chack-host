export type Lang = 'en' | 'bn';

const en = {
  refresh: 'Refresh',
  current: 'Current',
  lookup: 'Check',
  heroTitle: 'IP, Domain & DNS — all in one place',
  heroSubtitle: 'WHOIS, SSL, DNS records, propagation, email score and leak checks — one search, full picture.',
  share: 'Share',
  copied: 'Copied!',
  myIp: 'My IP',
  searchPlaceholder: 'Search any IP address or domain (e.g., 1.1.1.1, google.com)...',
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
  heroTitle: 'IP, ডোমেইন ও DNS — সব এক জায়গায়',
  heroSubtitle: 'WHOIS, SSL, DNS রেকর্ড, প্রোপাগেশন, ইমেইল স্কোর আর লিক চেক — এক খোঁজেই পুরো ছবি।',
  share: 'শেয়ার',
  copied: 'কপি হয়েছে!',
  myIp: 'আমার IP',
  searchPlaceholder: 'যেকোনো IP বা ডোমেইন খুঁজুন (যেমন 1.1.1.1, google.com)...',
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

/** Inline bilingual label: pick(lang, 'English', 'বাংলা'). Used for card-body
 *  strings so Bangla mode never mixes English labels into the UI. */
export function pick(lang: Lang, en: string, bn: string): string {
  return lang === 'bn' ? bn : en;
}
