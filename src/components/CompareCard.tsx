import { useEffect, useRef, useState, type FormEvent } from 'react';
import { displayDomain, formatDate, formatNumber, pick, type Lang } from '../i18n';
import { AlertTriangle, Check, Copy, GitCompareArrows } from 'lucide-react';
import { copyText } from './copyText';
import type { IPDetails, RdapInfo, SslInfo } from '../types';
import { fetchIPDetails, sanitizeInput } from '../services/ipService';
import { fetchRdap, fetchSslInfo } from '../services/proService';

interface CompareCardProps {
  current: IPDetails;
  currentQuery: string;
  lang?: Lang;
}

interface SideData {
  label: string;
  details: IPDetails;
  rdap?: RdapInfo | null;
  ssl?: SslInfo | null;
  /** true = lookup failed, so the value is unknown (not absent). */
  rdapUnknown?: boolean;
  sslUnknown?: boolean;
}

const COMPARE_STORAGE_KEY = 'checkhost_compare_v1';
interface PersistedCompare {
  currentKey: string;
  input: string;
  left: SideData | null;
  right: SideData | null;
}
function loadPersistedCompare(currentKey: string): PersistedCompare {
  const empty: PersistedCompare = { currentKey, input: '', left: null, right: null };
  try {
    const raw = sessionStorage.getItem(COMPARE_STORAGE_KEY);
    if (!raw) return empty;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return empty;
    const input = typeof parsed.input === 'string' ? parsed.input.slice(0, 300) : '';
    // Results only restore for the same current host they were compared
    // against; the typed second host always restores.
    if (parsed.currentKey !== currentKey) return { ...empty, input };
    const side = (v: any): SideData | null =>
      v && typeof v.label === 'string' && v.details && typeof v.details.ip === 'string' ? v : null;
    return { currentKey, input, left: side(parsed.left), right: side(parsed.right) };
  } catch {
    return empty;
  }
}

async function loadSide(query: string, details?: IPDetails): Promise<SideData> {
  const d = details ?? (await fetchIPDetails(query));
  const domain = d.queriedDomain;
  let rdap: RdapInfo | null = null;
  let ssl: SslInfo | null = null;
  let rdapUnknown = false;
  let sslUnknown = false;
  if (domain) {
    const [r, s] = await Promise.allSettled([fetchRdap(domain, false), fetchSslInfo(domain)]);
    if (r.status === 'fulfilled') rdap = r.value; else rdapUnknown = true;
    if (s.status === 'fulfilled') ssl = s.value; else sslUnknown = true;
  }
  return { label: domain || query || d.ip, details: d, rdap, ssl, rdapUnknown, sslUnknown };
}


export function CompareCard({ current, currentQuery, lang = 'en' }: CompareCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const currentKey = current.queriedDomain || currentQuery || current.ip;
  // Restored from sessionStorage so returning from DNS Lab keeps the
  // typed host and the last comparison table.
  const [initialCompare] = useState(() => loadPersistedCompare(currentKey));
  const [input, setInput] = useState(initialCompare.input);
  const [left, setLeft] = useState<SideData | null>(initialCompare.left);
  const [right, setRight] = useState<SideData | null>(initialCompare.right);
  const [toast, setToast] = useState('');
  const toastTimer = useRef<number | undefined>(undefined);
  const showToast = (msg: string) => {
    setToast(msg);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(''), 2600);
  };
  useEffect(() => () => window.clearTimeout(toastTimer.current), []);
  useEffect(() => {
    try {
      sessionStorage.setItem(COMPARE_STORAGE_KEY,
        JSON.stringify({ currentKey, input, left, right } satisfies PersistedCompare));
    } catch { /* quota */ }
  }, [currentKey, input, left, right]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [failedQuery, setFailedQuery] = useState('');
  const runSeq = useRef(0);

  const handleCompare = async (e: FormEvent) => {
    e.preventDefault();
    const query = input.trim();
    if (!query) return;
    const parsed = sanitizeInput(query);
    if (!parsed.isIP && !parsed.isDomain) {
      setFailedQuery(query.slice(0, 80));
      setError(L('Enter a valid domain or IP to compare.', 'তুলনার জন্য সঠিক ডোমেইন বা IP দিন।'));
      return;
    }
    setFailedQuery('');
    const seq = ++runSeq.current;
    setLoading(true);
    setError(null);
    // Keep the previous table until a new comparison fully succeeds, so a
    // failed compare shows it labelled "previous" instead of vanishing.
    try {
      const [l, r] = await Promise.allSettled([
        loadSide(currentQuery || current.ip, current),
        loadSide(query),
      ]);
      if (seq !== runSeq.current) return;
      if (l.status === 'fulfilled' && r.status === 'fulfilled') {
        setLeft(l.value);
        setRight(r.value);
      } else if (l.status !== 'fulfilled') {
        setFailedQuery(query.slice(0, 80));
        setError(l.reason?.message || L('Could not load the current host for comparison.', 'তুলনার জন্য বর্তমান হোস্ট লোড করা যায়নি।'));
      } else if (r.status !== 'fulfilled') {
        setFailedQuery(query.slice(0, 80));
        setError(r.reason?.message || L(`Could not look up "${query.slice(0, 80)}".`, `"${query.slice(0, 80)}" খোঁজা যায়নি।`));
      }
    } finally {
      if (seq === runSeq.current) setLoading(false);
    }
  };

  const rows: { label: string; get: (s: SideData) => string }[] = [
    { label: L('Host', 'হোস্ট'), get: (s) => s.label },
    { label: L('Resolved IP', 'প্রাপ্ত IP'), get: (s) => s.details.ip },
    { label: L('Location', 'অবস্থান'), get: (s) => [s.details.city, s.details.country].filter(Boolean).join(', ') || L('Unknown', 'অজানা') },
    { label: L('ISP', 'ISP'), get: (s) => s.details.connection.isp || s.details.connection.org || '—' },
    { label: L('ASN', 'ASN'), get: (s) => (s.details.connection.asn ? `AS${s.details.connection.asn}` : '—') },
    {
      label: L('HTTP latency', 'HTTP লেটেন্সি'),
      get: (s) => {
        const http = s.details.dnsData?.httpStatus;
        if (!http || http.latencyMs === undefined || http.latencyMs === null) {
          return http ? L('Unknown', 'অজানা') : '—';
        }
        return `${http.latencyMs} ms${http.protocol ? ` (${http.protocol})` : ''}`;
      },
    },
    {
      label: L('DNS A records', 'DNS A রেকর্ড'),
      get: (s) => (s.details.dnsData ? `${s.details.dnsData.a.length}: ${s.details.dnsData.a.join(', ') || L('none', 'নেই')}` : '—'),
    },
    {
      label: L('DNS MX records', 'DNS MX রেকর্ড'),
      get: (s) =>
        s.details.dnsData
          ? `${s.details.dnsData.mx.length}: ${s.details.dnsData.mx.map((m) => m.host).join(', ') || L('none', 'নেই')}`
          : '—',
    },
    {
      label: L('DNS NS records', 'DNS NS রেকর্ড'),
      get: (s) => (s.details.dnsData ? `${s.details.dnsData.ns.length}: ${s.details.dnsData.ns.join(', ') || L('none', 'নেই')}` : '—'),
    },
    { label: L('Registrar', 'রেজিস্ট্রার'), get: (s) => s.rdap?.registrar || (s.rdapUnknown ? L('Unknown — RDAP lookup failed', 'অজানা — RDAP খোঁজ ব্যর্থ হয়েছে') : '—') },
    {
      label: L('Domain expiry', 'ডোমেইনের মেয়াদ'),
      get: (s) =>
        s.rdap?.expiresAt
          ? `${formatDate(lang, s.rdap.expiresAt)}${s.rdap.daysToExpiry !== null && s.rdap.daysToExpiry !== undefined && Number.isFinite(s.rdap.daysToExpiry) ? ` (${formatNumber(lang, s.rdap.daysToExpiry)} ${L('days', 'দিন')})` : ''}`
          : s.rdapUnknown
            ? L('Unknown — RDAP lookup failed', 'অজানা — RDAP খোঁজ ব্যর্থ হয়েছে')
            : '—',
    },
    {
      label: L('SSL days remaining', 'SSL বাকি দিন'),
      get: (s) => {
        if (!s.ssl) {
          return s.sslUnknown
            ? L('Unknown — certificate lookup failed (not “no certificate”)', 'অজানা — সার্টিফিকেট খোঁজ ব্যর্থ হয়েছে (“সার্টিফিকেট নেই” নয়)')
            : '—';
        }
        const days = (s.ssl as { daysRemaining?: number | null }).daysRemaining;
        if (days === null || days === undefined || !Number.isFinite(days)) {
          return L('Unknown — expiry date not reported', 'অজানা — মেয়াদের তারিখ জানানো হয়নি');
        }
        if (days < 0) {
          return lang === 'bn'
            ? `মেয়াদ শেষ ${formatNumber(lang, Math.abs(days))} দিন আগে`
            : `Expired ${formatNumber(lang, Math.abs(days))} days ago`;
        }
        return `${formatNumber(lang, days)} ${L('days', 'দিন')}`;
      },
    },
    {
      label: L('SSL status', 'SSL অবস্থা'),
      get: (s) => {
        if (!s.ssl) return s.sslUnknown ? L('Unknown', 'অজানা') : '—';
        const state = s.ssl.state === 'valid' ? L('Valid', 'বৈধ')
          : s.ssl.state === 'expiring-soon' ? L('Expiring soon', 'শীঘ্রই মেয়াদ শেষ')
          : s.ssl.state === 'expired' ? L('Expired', 'মেয়াদ শেষ')
          : s.ssl.state === 'not-yet-valid' ? L('Not yet valid', 'এখনো বৈধ নয়')
          : L('Unknown', 'অজানা');
        return s.ssl.notAfter
          ? `${state} · ${L('until', 'পর্যন্ত')} ${formatDate(lang, s.ssl.notAfter)}`
          : state;
      },
    },
    { label: L('SSL issuer', 'SSL ইস্যুকারী'), get: (s) => s.ssl?.issuer || (s.sslUnknown ? L('Unknown', 'অজানা') : '—') },
    {
      label: L('SSL covers (SANs)', 'SSL কভারেজ (SAN)'),
      get: (s) => {
        if (!s.ssl) return s.sslUnknown ? L('Unknown', 'অজানা') : '—';
        const names = Array.isArray(s.ssl.dnsNames) ? s.ssl.dnsNames.filter(Boolean) : [];
        if (names.length === 0) return L('Unknown — no SAN list reported', 'অজানা — SAN তালিকা জানানো হয়নি');
        return `${formatNumber(lang, names.length)}: ${names.join(', ')}`;
      },
    },
  ];

  const copyComparison = async () => {
    if (!left || !right) return;
    const text = [
      `${L('Field', 'ক্ষেত্র')}\t${left.label}\t${right.label}`,
      ...rows.map((row) => `${row.label}\t${row.get(left)}\t${row.get(right)}`),
    ].join('\n');
    const ok = await copyText(text);
    showToast(ok
      ? L('Comparison copied', 'তুলনা কপি হয়েছে')
      : L('Copy failed — browser blocked clipboard access', 'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড আটকে দিয়েছে'));
  };

  return (
    <section className={`rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6 ${left && right ? '' : 'no-print'}`}>
      <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
        <GitCompareArrows className="h-5 w-5 text-indigo-600" />
        {L('Compare with another host', 'অন্য হোস্টের সাথে তুলনা')}
      </h2>
      <p className="text-xs text-slate-500 mt-1">
        {L('Compare', 'তুলনা করুন')} <span className="font-mono font-semibold text-slate-700">{current.queriedDomain || currentQuery || current.ip}</span>{' '}
        {L('side by side with a second domain or IP.', 'দ্বিতীয় ডোমেইন বা IP-এর সাথে পাশাপাশি।')}
      </p>

      <form onSubmit={handleCompare} className="mt-3 flex gap-2">
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={L('Second host, e.g. cloudflare.com or 8.8.8.8', 'দ্বিতীয় হোস্ট, যেমন cloudflare.com বা 8.8.8.8')}
          className="flex-1 min-w-0 px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm font-mono text-slate-800 placeholder-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-600/10 outline-none"
          aria-label={L('Second host to compare', 'তুলনার দ্বিতীয় হোস্ট')}
        />
        <button
          type="submit"
          disabled={loading || !input.trim()}
          className="inline-flex min-h-11 items-center px-4 py-2.5 rounded-xl bg-indigo-700 hover:bg-indigo-800 text-white text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer shrink-0"
        >
          {loading ? L('Comparing…', 'তুলনা হচ্ছে…') : L('Compare', 'তুলনা')}
        </button>
      </form>

      {error && (
        <p className="mt-3 text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" /> {error}
        </p>
      )}

      {loading && (
        <div className="mt-4 animate-pulse space-y-2" aria-label={L('Loading comparison', 'তুলনা লোড হচ্ছে')}>
          <div className="h-4 bg-slate-100 rounded w-full" />
          <div className="h-4 bg-slate-100 rounded w-5/6" />
          <div className="h-4 bg-slate-100 rounded w-4/6" />
        </div>
      )}

      {!loading && left && right && failedQuery && (
        <p role="note" className="mt-3 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 rounded-lg p-3 break-words">
          {lang === 'bn'
            ? `নিচের টেবিলটি আগের তুলনা — "${failedQuery}"-এর তুলনা ব্যর্থ হয়েছে।`
            : `The table below is the previous comparison — comparing "${failedQuery}" failed.`}
        </p>
      )}
      {!loading && left && right && (
        <div className="mt-3 flex flex-wrap gap-2 no-print">
          <button type="button" onClick={() => void copyComparison()}
            className="inline-flex min-h-10 items-center gap-1.5 px-3 rounded-lg bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 border border-slate-200 cursor-pointer">
            <Copy className="h-3.5 w-3.5" /> {L('Copy comparison', 'তুলনা কপি করুন')}
          </button>
        </div>
      )}
      {!loading && left && right && (
        <div className="mt-4 -mx-1 px-1">
          <table className="w-full table-fixed text-[11px] sm:text-xs border-collapse">
            <colgroup><col className="w-[27%]" /><col className="w-[36.5%]" /><col className="w-[36.5%]" /></colgroup>
            <thead>
              <tr className="border-b border-slate-200">
                <th className="text-left py-2 pr-2 text-slate-600 font-semibold uppercase tracking-wide">{L('Field', 'ক্ষেত্র')}</th>
                <th className="text-left py-2 pr-2 font-mono font-bold text-slate-900 break-all">{displayDomain(left.label)}</th>
                <th className="text-left py-2 font-mono font-bold text-slate-900 break-all">{displayDomain(right.label)}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.label} className="border-b border-slate-100 last:border-0">
                  <td className="py-2 pr-2 text-slate-600 font-semibold break-words align-top">{row.label}</td>
                  <td className="py-2 pr-2 text-slate-800 break-words [overflow-wrap:anywhere] align-top">{row.get(left)}</td>
                  <td className="py-2 text-slate-800 break-words [overflow-wrap:anywhere] align-top">{row.get(right)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {toast && (
        <div role="status" aria-live="polite"
          className="no-print fixed bottom-20 sm:bottom-6 left-1/2 -translate-x-1/2 z-[60] max-w-[calc(100vw-2rem)] px-4 py-2.5 rounded-xl bg-slate-900 text-white text-xs font-semibold shadow-xl flex items-center gap-2">
          <Check className="h-4 w-4 text-emerald-400 shrink-0" />
          <span className="break-words">{toast}</span>
        </div>
      )}
    </section>
  );
}
