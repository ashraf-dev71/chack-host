import { useEffect, useState } from 'react';
import { AlertTriangle, CalendarClock, Lock, RefreshCw, ScrollText, ShieldCheck } from 'lucide-react';
import type { RdapInfo, SslInfo } from '../types';
import { fetchRdap, fetchSslInfo } from '../services/proService';
import { formatDate, formatNumber, pick, t, type Lang } from '../i18n';
import { copyWithToast } from './copyText';
import { ChevronDown, Copy } from 'lucide-react';

interface ProInsightsProps {
  /** Domain when a domain was searched, otherwise the IP being shown. */
  target: string;
  isDomain: boolean;
  lang?: Lang;
}

type LoadState<T> =
  | { status: 'loading' }
  | { status: 'ok'; data: T }
  | { status: 'error'; message: string };

/** RDAP/EPP status tokens in Bangla; unknown tokens stay raw (registry data). */
const RDAP_STATUS_BN: Record<string, string> = {
  active: 'সক্রিয়', inactive: 'নিষ্ক্রিয়', ok: 'ঠিক আছে',
  clienttransferprohibited: 'ক্লায়েন্ট-ট্রান্সফার নিষিদ্ধ',
  clientdeleteprohibited: 'ক্লায়েন্ট-মুছে ফেলা নিষিদ্ধ',
  clientupdateprohibited: 'ক্লায়েন্ট-আপডেট নিষিদ্ধ',
  clienthold: 'ক্লায়েন্ট হোল্ড', serverhold: 'সার্ভার হোল্ড',
  servertransferprohibited: 'সার্ভার-ট্রান্সফার নিষিদ্ধ',
  serverdeleteprohibited: 'সার্ভার-মুছে ফেলা নিষিদ্ধ',
  serverupdateprohibited: 'সার্ভার-আপডেট নিষিদ্ধ',
  pendingdelete: 'মুছে ফেলা অপেক্ষমাণ', pendingtransfer: 'ট্রান্সফার অপেক্ষমাণ',
  redemptionperiod: 'রিডেম্পশন সময়কাল', renewperiod: 'নবায়ন সময়কাল',
  transferperiod: 'ট্রান্সফার সময়কাল', addperiod: 'যোগের সময়কাল',
  autorenewperiod: 'অটো-নবায়ন সময়কাল',
};
function localizeRdapStatus(lang: Lang, statuses: string[]): string | undefined {
  if (!statuses.length) return undefined;
  if (lang !== 'bn') return statuses.join(', ');
  return statuses
    .map((s) => RDAP_STATUS_BN[s.toLowerCase().replace(/[^a-z]/g, '')] || s)
    .join(', ');
}

function Row({ label, value }: { label: string; value?: string | null }) {
  return (
    <div className="flex items-start justify-between gap-3 py-1.5 border-b border-slate-100 last:border-0">
      <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 shrink-0">{label}</span>
      <span className="text-xs font-medium text-slate-800 text-right break-all">{value || '—'}</span>
    </div>
  );
}

function Skeleton({ lang = 'en' }: { lang?: Lang }) {
  return (
    <div className="animate-pulse space-y-2 py-1" role="status" aria-label={pick(lang, 'Loading', 'লোড হচ্ছে')}>
      <span className="sr-only">{pick(lang, 'Loading…', 'লোড হচ্ছে…')}</span>
      <div className="h-3.5 bg-slate-100 rounded w-3/4" />
      <div className="h-3.5 bg-slate-100 rounded w-1/2" />
      <div className="h-3.5 bg-slate-100 rounded w-2/3" />
      <div className="h-3.5 bg-slate-100 rounded w-1/3" />
    </div>
  );
}

export function ProInsights({ target, isDomain, lang = 'en' }: ProInsightsProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [rdap, setRdap] = useState<LoadState<RdapInfo>>({ status: 'loading' });
  const [ssl, setSsl] = useState<LoadState<SslInfo>>({ status: 'loading' });
  const [rdapRetry, setRdapRetry] = useState(0);
  const [sslRetry, setSslRetry] = useState(0);
  const [coversExpanded, setCoversExpanded] = useState(false);
  useEffect(() => { setCoversExpanded(false); }, [target]);

  useEffect(() => {
    const controller = new AbortController();
    setRdap({ status: 'loading' });
    fetchRdap(target, !isDomain, controller.signal)
      .then((data) => !controller.signal.aborted && setRdap({ status: 'ok', data }))
      .catch((e: any) => {
        if (controller.signal.aborted || e?.name === 'AbortError') return;
        const message =
          e?.code === 'not-found'
            ? L('No RDAP record found — this TLD may not publish RDAP, or it is not registered.', 'কোনো RDAP রেকর্ড পাওয়া যায়নি — এই TLD হয়তো RDAP প্রকাশ করে না, অথবা এটি নিবন্ধিত নয়।')
            : e?.code === 'unreachable'
              ? L('WHOIS lookup failed — RDAP servers are unreachable right now. Please retry.', 'WHOIS খোঁজা ব্যর্থ হয়েছে — RDAP সার্ভারে এখন পৌঁছানো যাচ্ছে না। আবার চেষ্টা করুন।')
              : L('WHOIS lookup failed. Please retry.', 'WHOIS খোঁজা ব্যর্থ হয়েছে। আবার চেষ্টা করুন।');
        setRdap({ status: 'error', message });
      });
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target, isDomain, rdapRetry]);

  useEffect(() => {
    if (!isDomain) return;
    let cancelled = false;
    setSsl({ status: 'loading' });
    fetchSslInfo(target)
      .then((data) => !cancelled && setSsl({ status: 'ok', data }))
      .catch((e: any) => !cancelled && setSsl({ status: 'error', message: e?.message || 'Certificate lookup failed.' }));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target, isDomain, sslRetry]);

  const expiryWarn =
    rdap.status === 'ok' &&
    rdap.data.daysToExpiry !== null &&
    rdap.data.daysToExpiry !== undefined &&
    rdap.data.daysToExpiry <= 60;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 sm:gap-5 h-full">
      {/* WHOIS / RDAP */}
      <section className="glass-card rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6 min-w-0">
        <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
          <ScrollText className="h-5 w-5 text-blue-600" />
          {t(lang, 'whois')}
          <span className="font-mono text-xs font-medium text-slate-500 break-all">{target}</span>
        </h2>
        <div className="mt-3">
          {rdap.status === 'loading' && <Skeleton lang={lang} />}
          {rdap.status === 'error' && (
            <div className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3">
              <p className="flex gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" /> {rdap.message}
              </p>
              <button
                type="button"
                onClick={() => setRdapRetry((n) => n + 1)}
                className="mt-2.5 inline-flex min-h-[40px] items-center gap-1.5 rounded-lg bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-rose-600"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {L('Retry WHOIS', 'WHOIS আবার চেষ্টা করুন')}
              </button>
            </div>
          )}
          {rdap.status === 'ok' && rdap.data.kind === 'domain' && (
            <>
              <Row label={L('Registrar', 'রেজিস্ট্রার')} value={rdap.data.registrar} />
              <Row label={L('Registered', 'নিবন্ধিত')} value={formatDate(lang, rdap.data.registeredAt)} />
              <Row label={L('Expires', 'মেয়াদ শেষ')} value={formatDate(lang, rdap.data.expiresAt)} />
              <Row label={L('Last changed', 'শেষ পরিবর্তন')} value={formatDate(lang, rdap.data.lastChangedAt)} />
              <Row
                label="DNSSEC"
                value={rdap.data.dnssec === null || rdap.data.dnssec === undefined ? L('Not reported', 'জানানো হয়নি') : rdap.data.dnssec ? L('Signed', 'স্বাক্ষরিত') : L('Not signed', 'স্বাক্ষরিত নয়')}
              />
              <Row label={L('Status', 'অবস্থা')} value={localizeRdapStatus(lang, rdap.data.status)} />
              <Row label={L('Nameservers', 'নেমসার্ভার')} value={rdap.data.nameservers.join(', ') || undefined} />
              {rdap.data.daysToExpiry !== null && rdap.data.daysToExpiry !== undefined && (
                <p
                  className={`mt-3 text-xs font-semibold rounded-lg p-2.5 flex items-center gap-2 ${
                    expiryWarn
                      ? 'bg-amber-50 text-amber-800 border border-amber-200'
                      : 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                  }`}
                >
                  <CalendarClock className="h-4 w-4 shrink-0" />
                  {rdap.data.daysToExpiry < 0
                    ? (lang === 'bn' ? `ডোমেইনের মেয়াদ ${formatNumber(lang, Math.abs(rdap.data.daysToExpiry))} দিন আগে শেষ হয়েছে!` : `Domain expired ${Math.abs(rdap.data.daysToExpiry)} days ago!`)
                    : (lang === 'bn' ? `মেয়াদ শেষ হতে ${formatNumber(lang, rdap.data.daysToExpiry)} দিন বাকি${expiryWarn ? ' — শীঘ্রই নবায়ন করুন' : ''}` : `${rdap.data.daysToExpiry} days until expiry${expiryWarn ? ' — renew soon' : ''}`)}
                </p>
              )}
            </>
          )}
          {rdap.status === 'ok' && rdap.data.kind === 'ip' && (
            <>
              <Row label={L('Network', 'নেটওয়ার্ক')} value={rdap.data.name} />
              <Row label={L('Handle', 'হ্যান্ডল')} value={rdap.data.handle} />
              <Row label={L('Range', 'রেঞ্জ')} value={rdap.data.networkRange} />
              <Row label={L('Organization', 'প্রতিষ্ঠান')} value={rdap.data.registrantOrg} />
              <Row label={L('Country', 'দেশ')} value={rdap.data.country} />
              <Row label={L('Registered', 'নিবন্ধিত')} value={formatDate(lang, rdap.data.registeredAt)} />
              <Row label={L('Last changed', 'শেষ পরিবর্তন')} value={formatDate(lang, rdap.data.lastChangedAt)} />
              <Row label={L('Status', 'অবস্থা')} value={localizeRdapStatus(lang, rdap.data.status)} />
            </>
          )}
          <p className="text-[11px] text-slate-400 mt-3">{L('Source: RDAP registry data via rdap.org, with IANA-bootstrap fallback.', 'উৎস: rdap.org হয়ে RDAP রেজিস্ট্রি ডেটা, IANA-বুটস্ট্র্যাপ ফলব্যাকসহ।')}</p>
        </div>
      </section>

      {/* SSL certificate */}
      <section className="glass-card rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6 min-w-0">
        <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
          <Lock className="h-5 w-5 text-emerald-600" />
          {t(lang, 'ssl')}
          {isDomain && <span className="font-mono text-xs font-medium text-slate-500 break-all">{target}</span>}
        </h2>
        <div className="mt-3">
          {!isDomain && (
            <p className="text-xs text-slate-500 bg-slate-50 border border-slate-200 rounded-lg p-3">
              {L('SSL certificates belong to domain names. Search a domain (e.g. google.com) to see its certificate.', 'SSL সার্টিফিকেট ডোমেইন নামের জন্য হয়। সার্টিফিকেট দেখতে ডোমেইন খুঁজুন (যেমন google.com)।')}
            </p>
          )}
          {isDomain && ssl.status === 'loading' && <Skeleton lang={lang} />}
          {isDomain && ssl.status === 'error' && (
            <div role="alert" className="text-xs text-rose-800 bg-rose-50 border border-rose-200 rounded-lg p-3">
              <p className="flex gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                {lang === 'bn' ? 'সার্টিফিকেটের তথ্য পাওয়া যায়নি — অবস্থা অজানা। আবার চেষ্টা করুন।' : ssl.message}
              </p>
              <button
                type="button"
                onClick={() => setSslRetry((n) => n + 1)}
                className="mt-2.5 inline-flex min-h-10 items-center gap-1.5 rounded-lg bg-rose-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-800 cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {L('Retry SSL', 'SSL আবার চেষ্টা করুন')}
              </button>
            </div>
          )}
          {isDomain && ssl.status === 'ok' && (
            <>
              <Row label={L('Issuer', 'ইস্যুকারী')} value={ssl.data.issuer} />
              <Row label={L('Valid from', 'কার্যকর শুরু')} value={formatDate(lang, ssl.data.notBefore)} />
              <Row label={L('Valid until', 'কার্যকর শেষ')} value={formatDate(lang, ssl.data.notAfter)} />
              <div className="py-1.5 border-b border-slate-100">
                <div className="flex items-start justify-between gap-3">
                  <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 shrink-0 pt-1">
                    {L('Covers', 'কভার করে')}
                    {ssl.data.dnsNames.length > 0 && ` (${formatNumber(lang, ssl.data.dnsNames.length)})`}
                  </span>
                  <span className="flex items-center gap-1.5 shrink-0">
                    {ssl.data.dnsNames.length > 0 && (
                      <button
                        type="button"
                        onClick={() => void copyWithToast(ssl.data.dnsNames.join('\n'), L('Covered names copied', 'কভার করা নাম কপি হয়েছে'), t(lang, 'copyFailedToast'))}
                        className="inline-flex min-h-10 items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 text-[11px] font-bold text-slate-700 hover:bg-slate-100 cursor-pointer"
                        title={L('Copy all covered names', 'কভার করা সব নাম কপি করুন')}
                      >
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        {L('Copy', 'কপি')}
                      </button>
                    )}
                    {ssl.data.dnsNames.length > 6 && (
                      <button
                        type="button"
                        aria-expanded={coversExpanded}
                        onClick={() => setCoversExpanded((v) => !v)}
                        className="inline-flex min-h-10 items-center gap-1 rounded-lg border border-violet-200 bg-violet-50 px-2.5 text-[11px] font-bold text-violet-700 hover:bg-violet-100 cursor-pointer"
                      >
                        {coversExpanded
                          ? L('Show less', 'কম দেখুন')
                          : `${L('Show all', 'সব দেখুন')} +${formatNumber(lang, ssl.data.dnsNames.length - 6)}`}
                        <ChevronDown className={`h-3.5 w-3.5 transition-transform ${coversExpanded ? 'rotate-180' : ''}`} aria-hidden="true" />
                      </button>
                    )}
                  </span>
                </div>
                {ssl.data.dnsNames.length === 0 ? (
                  <p className="text-xs font-medium text-slate-800 text-right">—</p>
                ) : coversExpanded ? (
                  <ul className="mt-1.5 flex flex-wrap gap-1.5" aria-label={L('All covered names', 'কভার করা সব নাম')}>
                    {ssl.data.dnsNames.map((name) => (
                      <li key={name} className="rounded-md bg-slate-50 border border-slate-200 px-2 py-1 font-mono text-[11px] text-slate-700 break-all">{name}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-1 text-xs font-medium text-slate-800 text-right break-all">
                    {ssl.data.dnsNames.length > 6
                      ? `${ssl.data.dnsNames.slice(0, 6).join(', ')} +${formatNumber(lang, ssl.data.dnsNames.length - 6)} ${L('more', 'আরও')}`
                      : ssl.data.dnsNames.join(', ')}
                  </p>
                )}
              </div>
              <p
                className={`mt-3 text-xs font-semibold rounded-lg p-2.5 flex items-center gap-2 ${
                  ssl.data.state === 'valid'
                    ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                    : ssl.data.state === 'expiring-soon'
                      ? 'bg-amber-50 text-amber-800 border border-amber-200'
                      : 'bg-rose-50 text-rose-800 border border-rose-200'
                }`}
              >
                <ShieldCheck className="h-4 w-4 shrink-0" />
                {ssl.data.state === 'expired'
                  ? (lang === 'bn' ? `সর্বশেষ লগ করা সার্টিফিকেটের মেয়াদ ${formatNumber(lang, Math.abs(ssl.data.daysRemaining))} দিন আগে শেষ হয়েছে।` : `Newest logged certificate expired ${Math.abs(ssl.data.daysRemaining)} days ago.`)
                  : ssl.data.state === 'not-yet-valid'
                    ? L('Newest logged certificate is not valid yet.', 'সর্বশেষ লগ করা সার্টিফিকেট এখনো কার্যকর হয়নি।')
                    : (lang === 'bn' ? `${formatNumber(lang, ssl.data.daysRemaining)} দিন বাকি${ssl.data.state === 'expiring-soon' ? ' — শীঘ্রই মেয়াদ শেষ' : ''}` : `${ssl.data.daysRemaining} days remaining${ssl.data.state === 'expiring-soon' ? ' — expiring soon' : ''}`)}
              </p>
              <p className="text-[11px] text-slate-400 mt-3">
                {`${L('Source', 'উৎস')}: ${lang === 'bn' ? ssl.data.source.replace('(certificate-transparency logs)', '(সার্টিফিকেট-ট্রান্সপারেন্সি লগ)') : ssl.data.source}. `}
                {L("Browsers cannot read a site's live certificate, so this is the newest publicly logged certificate for the domain.", 'ব্রাউজার সাইটের লাইভ সার্টিফিকেট পড়তে পারে না, তাই এটি ডোমেইনের সর্বশেষ প্রকাশ্যে লগ করা সার্টিফিকেট।')}
              </p>
            </>
          )}
        </div>
      </section>
    </div>
  );
}
