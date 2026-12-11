import { useEffect, useState } from 'react';
import { AlertTriangle, CalendarClock, Lock, ScrollText, ShieldCheck } from 'lucide-react';
import type { RdapInfo, SslInfo } from '../types';
import { fetchRdap, fetchSslInfo } from '../services/proService';
import { t, type Lang } from '../i18n';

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

function Skeleton() {
  return (
    <div className="animate-pulse space-y-2 py-1" aria-label="Loading">
      <div className="h-3.5 bg-slate-100 rounded w-3/4" />
      <div className="h-3.5 bg-slate-100 rounded w-1/2" />
      <div className="h-3.5 bg-slate-100 rounded w-2/3" />
      <div className="h-3.5 bg-slate-100 rounded w-1/3" />
    </div>
  );
}

export function ProInsights({ target, isDomain, lang = 'en' }: ProInsightsProps) {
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
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* WHOIS / RDAP */}
      <section className="rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6">
        <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
          <ScrollText className="h-5 w-5 text-blue-600" />
          {t(lang, 'whois')}
          <span className="font-mono text-xs font-medium text-slate-500 break-all">{target}</span>
        </h2>
        <div className="mt-3">
          {rdap.status === 'loading' && <Skeleton />}
          {rdap.status === 'error' && (
            <p className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" /> {rdap.message}
            </p>
          )}
          {rdap.status === 'ok' && rdap.data.kind === 'domain' && (
            <>
              <Row label="Registrar" value={rdap.data.registrar} />
              <Row label="Registered" value={fmtDate(rdap.data.registeredAt)} />
              <Row label="Expires" value={fmtDate(rdap.data.expiresAt)} />
              <Row label="Last changed" value={fmtDate(rdap.data.lastChangedAt)} />
              <Row
                label="DNSSEC"
                value={rdap.data.dnssec === null || rdap.data.dnssec === undefined ? 'Not reported' : rdap.data.dnssec ? 'Signed' : 'Not signed'}
              />
              <Row label="Status" value={rdap.data.status.join(', ') || undefined} />
              <Row label="Nameservers" value={rdap.data.nameservers.join(', ') || undefined} />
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
                    ? `Domain expired ${Math.abs(rdap.data.daysToExpiry)} days ago!`
                    : `${rdap.data.daysToExpiry} days until expiry${expiryWarn ? ' — renew soon' : ''}`}
                </p>
              )}
            </>
          )}
          {rdap.status === 'ok' && rdap.data.kind === 'ip' && (
            <>
              <Row label="Network" value={rdap.data.name} />
              <Row label="Handle" value={rdap.data.handle} />
              <Row label="Range" value={rdap.data.networkRange} />
              <Row label="Organization" value={rdap.data.registrantOrg} />
              <Row label="Country" value={rdap.data.country} />
              <Row label="Registered" value={fmtDate(rdap.data.registeredAt)} />
              <Row label="Last changed" value={fmtDate(rdap.data.lastChangedAt)} />
              <Row label="Status" value={rdap.data.status.join(', ') || undefined} />
            </>
          )}
          <p className="text-[11px] text-slate-400 mt-3">Source: RDAP via rdap.org (registry data).</p>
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
              SSL certificates belong to domain names. Search a domain (e.g. google.com) to see its certificate.
            </p>
          )}
          {isDomain && ssl.status === 'loading' && <Skeleton />}
          {isDomain && ssl.status === 'error' && (
            <p className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" /> {ssl.message}
            </p>
          )}
          {isDomain && ssl.status === 'ok' && (
            <>
              <Row label="Issuer" value={ssl.data.issuer} />
              <Row label="Valid from" value={fmtDate(ssl.data.notBefore)} />
              <Row label="Valid until" value={fmtDate(ssl.data.notAfter)} />
              <Row
                label="Covers"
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
                  ? `Newest logged certificate expired ${Math.abs(ssl.data.daysRemaining)} days ago.`
                  : ssl.data.state === 'not-yet-valid'
                    ? 'Newest logged certificate is not valid yet.'
                    : `${ssl.data.daysRemaining} days remaining${ssl.data.state === 'expiring-soon' ? ' — expiring soon' : ''}`}
              </p>
              <p className="text-[11px] text-slate-400 mt-3">
                Source: {ssl.data.source}. Browsers cannot read a site's live certificate, so this is the newest
                publicly logged certificate for the domain.
              </p>
            </>
          )}
        </div>
      </section>
    </div>
  );
}
