import { useEffect, useState } from 'react';
import { AlertTriangle, CalendarClock, Lock, ScrollText, ShieldCheck } from 'lucide-react';
import type { RdapInfo, SslInfo } from '../types';
import { fetchRdap, fetchSslInfo } from '../services/proService';
import { pick, t, type Lang } from '../i18n';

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

function fmtDate(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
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
    <div className="animate-pulse space-y-2 py-1" aria-label={pick(lang, 'Loading', 'লোড হচ্ছে')}>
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

  useEffect(() => {
    let cancelled = false;
    setRdap({ status: 'loading' });
    fetchRdap(target, !isDomain)
      .then((data) => !cancelled && setRdap({ status: 'ok', data }))
      .catch((e: any) => !cancelled && setRdap({ status: 'error', message: e?.message || 'RDAP lookup failed.' }));
    return () => {
      cancelled = true;
    };
  }, [target, isDomain]);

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
  }, [target, isDomain]);

  const expiryWarn =
    rdap.status === 'ok' &&
    rdap.data.daysToExpiry !== null &&
    rdap.data.daysToExpiry !== undefined &&
    rdap.data.daysToExpiry <= 60;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 sm:gap-5 h-full">
      {/* WHOIS / RDAP */}
      <section className="rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6">
        <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
          <ScrollText className="h-5 w-5 text-blue-600" />
          {t(lang, 'whois')}
          <span className="font-mono text-xs font-medium text-slate-500 break-all">{target}</span>
        </h2>
        <div className="mt-3">
          {rdap.status === 'loading' && <Skeleton lang={lang} />}
          {rdap.status === 'error' && (
            <p className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" /> {rdap.message}
            </p>
          )}
          {rdap.status === 'ok' && rdap.data.kind === 'domain' && (
            <>
              <Row label={L('Registrar', 'রেজিস্ট্রার')} value={rdap.data.registrar} />
              <Row label={L('Registered', 'নিবন্ধিত')} value={fmtDate(rdap.data.registeredAt)} />
              <Row label={L('Expires', 'মেয়াদ শেষ')} value={fmtDate(rdap.data.expiresAt)} />
              <Row label={L('Last changed', 'শেষ পরিবর্তন')} value={fmtDate(rdap.data.lastChangedAt)} />
              <Row
                label="DNSSEC"
                value={rdap.data.dnssec === null || rdap.data.dnssec === undefined ? L('Not reported', 'জানানো হয়নি') : rdap.data.dnssec ? L('Signed', 'স্বাক্ষরিত') : L('Not signed', 'স্বাক্ষরিত নয়')}
              />
              <Row label={L('Status', 'অবস্থা')} value={rdap.data.status.join(', ') || undefined} />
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
                    ? (lang === 'bn' ? `ডোমেইনের মেয়াদ ${Math.abs(rdap.data.daysToExpiry)} দিন আগে শেষ হয়েছে!` : `Domain expired ${Math.abs(rdap.data.daysToExpiry)} days ago!`)
                    : (lang === 'bn' ? `মেয়াদ শেষ হতে ${rdap.data.daysToExpiry} দিন বাকি${expiryWarn ? ' — শীঘ্রই নবায়ন করুন' : ''}` : `${rdap.data.daysToExpiry} days until expiry${expiryWarn ? ' — renew soon' : ''}`)}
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
              <Row label={L('Registered', 'নিবন্ধিত')} value={fmtDate(rdap.data.registeredAt)} />
              <Row label={L('Last changed', 'শেষ পরিবর্তন')} value={fmtDate(rdap.data.lastChangedAt)} />
              <Row label={L('Status', 'অবস্থা')} value={rdap.data.status.join(', ') || undefined} />
            </>
          )}
          <p className="text-[11px] text-slate-400 mt-3">{L('Source: RDAP via rdap.org (registry data).', 'উৎস: rdap.org হয়ে RDAP (রেজিস্ট্রি ডেটা)।')}</p>
        </div>
      </section>

      {/* SSL certificate */}
      <section className="rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6">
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
            <p className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" /> {ssl.message}
            </p>
          )}
          {isDomain && ssl.status === 'ok' && (
            <>
              <Row label={L('Issuer', 'ইস্যুকারী')} value={ssl.data.issuer} />
              <Row label={L('Valid from', 'কার্যকর শুরু')} value={fmtDate(ssl.data.notBefore)} />
              <Row label={L('Valid until', 'কার্যকর শেষ')} value={fmtDate(ssl.data.notAfter)} />
              <Row
                label={L('Covers', 'কভার করে')}
                value={
                  ssl.data.dnsNames.length > 6
                    ? `${ssl.data.dnsNames.slice(0, 6).join(', ')} +${ssl.data.dnsNames.length - 6} more`
                    : ssl.data.dnsNames.join(', ') || undefined
                }
              />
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
                  ? (lang === 'bn' ? `সর্বশেষ লগ করা সার্টিফিকেটের মেয়াদ ${Math.abs(ssl.data.daysRemaining)} দিন আগে শেষ হয়েছে।` : `Newest logged certificate expired ${Math.abs(ssl.data.daysRemaining)} days ago.`)
                  : ssl.data.state === 'not-yet-valid'
                    ? L('Newest logged certificate is not valid yet.', 'সর্বশেষ লগ করা সার্টিফিকেট এখনো কার্যকর হয়নি।')
                    : (lang === 'bn' ? `${ssl.data.daysRemaining} দিন বাকি${ssl.data.state === 'expiring-soon' ? ' — শীঘ্রই মেয়াদ শেষ' : ''}` : `${ssl.data.daysRemaining} days remaining${ssl.data.state === 'expiring-soon' ? ' — expiring soon' : ''}`)}
              </p>
              <p className="text-[11px] text-slate-400 mt-3">
                {L('Source', 'উৎস')}: {ssl.data.source}. {L("Browsers cannot read a site's live certificate, so this is the newest publicly logged certificate for the domain.", 'ব্রাউজার সাইটের লাইভ সার্টিফিকেট পড়তে পারে না, তাই এটি ডোমেইনের সর্বশেষ প্রকাশ্যে লগ করা সার্টিফিকেট।')}
              </p>
            </>
          )}
        </div>
      </section>
    </div>
  );
}
