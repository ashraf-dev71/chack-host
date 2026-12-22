import { useRef, useState, type FormEvent } from 'react';
import { displayDomain, formatDate, formatNumber, pick, type Lang } from '../i18n';
import { AlertTriangle, GitCompareArrows } from 'lucide-react';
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
}

async function loadSide(query: string, details?: IPDetails): Promise<SideData> {
  const d = details ?? (await fetchIPDetails(query));
  const domain = d.queriedDomain;
  let rdap: RdapInfo | null = null;
  let ssl: SslInfo | null = null;
  if (domain) {
    const [r, s] = await Promise.allSettled([fetchRdap(domain, false), fetchSslInfo(domain)]);
    if (r.status === 'fulfilled') rdap = r.value;
    if (s.status === 'fulfilled') ssl = s.value;
  }
  return { label: domain || query || d.ip, details: d, rdap, ssl };
}


export function CompareCard({ current, currentQuery, lang = 'en' }: CompareCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [input, setInput] = useState('');
  const [left, setLeft] = useState<SideData | null>(null);
  const [right, setRight] = useState<SideData | null>(null);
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
    { label: L('Location', 'অবস্থান'), get: (s) => `${s.details.city}, ${s.details.country}` },
    { label: L('ISP', 'ISP'), get: (s) => s.details.connection.isp || s.details.connection.org || '—' },
    { label: L('ASN', 'ASN'), get: (s) => (s.details.connection.asn ? `AS${s.details.connection.asn}` : '—') },
    {
      label: L('HTTP latency', 'HTTP লেটেন্সি'),
      get: (s) =>
        s.details.dnsData?.httpStatus?.latencyMs !== undefined
          ? `${s.details.dnsData.httpStatus.latencyMs} ms (${s.details.dnsData.httpStatus.protocol || ''})`
          : '—',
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
    { label: L('Registrar', 'রেজিস্ট্রার'), get: (s) => s.rdap?.registrar || '—' },
    {
      label: L('Domain expiry', 'ডোমেইনের মেয়াদ'),
      get: (s) =>
        s.rdap?.expiresAt
          ? `${formatDate(lang, s.rdap.expiresAt)}${s.rdap.daysToExpiry !== null && s.rdap.daysToExpiry !== undefined ? ` (${formatNumber(lang, s.rdap.daysToExpiry)} ${L('days', 'দিন')})` : ''}`
          : '—',
    },
    {
      label: L('SSL days remaining', 'SSL বাকি দিন'),
      get: (s) => (s.ssl ? `${formatNumber(lang, s.ssl.daysRemaining)} ${L('days', 'দিন')} (${s.ssl.issuer})` : '—'),
    },
  ];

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
    </section>
  );
}
