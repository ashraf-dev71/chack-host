import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import {
  Globe2,
  Server,
  Mail,
  ShieldCheck,
  Copy,
  Check,
  ExternalLink,
  Activity,
  Layers,
  ArrowRight,
  Radar,
  ChevronDown
} from 'lucide-react';

// Lazy AND only mounted after the "Check resolvers" tap: closed = no chunk
// download, no requests.
const ResolverCheckPanel = lazy(() => import('./ResolverCheckPanel'));
import type { DomainDNSData, DnsSecurityItem } from '../types';
import { displayDomain, pick, t, type Lang } from '../i18n';
import { copyText, showToast } from './copyText';

interface DomainDNSCardProps {
  dnsData: DomainDNSData;
  primaryIP: string;
  onSelectIP?: (ip: string) => void;
  lang?: Lang;
}

type RecordTab = 'all' | 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT' | 'CNAME' | 'SOA' | 'SRV' | 'CAA';

export function DomainDNSCard({
  dnsData,
  primaryIP,
  onSelectIP,
  lang = 'en',
}: DomainDNSCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [activeTab, setActiveTab] = useState<RecordTab>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copyFailedKey, setCopyFailedKey] = useState<string | null>(null);
  const [resolverOpen, setResolverOpen] = useState(false);
  const [resolverMounted, setResolverMounted] = useState(false);
  const [copiedZone, setCopiedZone] = useState(false);
  const [zoneCopyFailed, setZoneCopyFailed] = useState(false);
  const copyTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(copyTimer.current), []);

  const handleCopy = async (text: string, key: string) => {
    window.clearTimeout(copyTimer.current);
    const ok = await copyText(text);
    if (ok) {
      setCopiedKey(key);
      setCopyFailedKey(null);
      showToast(t(lang, 'copiedToast'));
    } else {
      setCopiedKey(null);
      setCopyFailedKey(key);
      showToast(t(lang, 'copyFailedToast'), { kind: 'error' });
    }
    copyTimer.current = window.setTimeout(() => { setCopiedKey(null); setCopyFailedKey(null); }, 2500);
  };

  const handleCopyZoneFile = async () => {
    const lines: string[] = [
      `; DNS Records for ${dnsData.domain}`,
      `; Exported on ${new Date().toUTCString()}`,
      '',
    ];

    dnsData.a.forEach((ip) => lines.push(`${dnsData.domain}.\tIN\tA\t${ip}`));
    dnsData.aaaa.forEach((ip) => lines.push(`${dnsData.domain}.\tIN\tAAAA\t${ip}`));
    dnsData.cname.forEach((alias) => lines.push(`${dnsData.domain}.\tIN\tCNAME\t${alias}`));
    dnsData.mx.forEach((m) => lines.push(`${dnsData.domain}.\tIN\tMX\t${m.priority ?? 10}\t${m.host}`));
    dnsData.ns.forEach((ns) => lines.push(`${dnsData.domain}.\tIN\tNS\t${ns}`));
    dnsData.txt.forEach((txt) => lines.push(`${dnsData.domain}.\tIN\tTXT\t"${txt.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`));
    (dnsData.soa || []).forEach((r) => lines.push(`${dnsData.domain}.\tIN\tSOA\t${r.raw}`));
    (dnsData.srv || []).forEach((r) => lines.push(`${dnsData.domain}.\tIN\tSRV\t${r.raw}`));
    (dnsData.caa || []).forEach((r) => lines.push(`${dnsData.domain}.\tIN\tCAA\t${r.raw}`));
    if (dnsData.security?.dmarc.record) lines.push(`_dmarc.${dnsData.domain}.\tIN\tTXT\t"${dnsData.security.dmarc.record.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
    if (dnsData.security?.dkim.record && dnsData.security.dkim.foundSelectors[0]) {
      lines.push(`${dnsData.security.dkim.foundSelectors[0]}._domainkey.${dnsData.domain}.\tIN\tTXT\t"${dnsData.security.dkim.record.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
    }

    window.clearTimeout(copyTimer.current);
    const ok = await copyText(lines.join('\n'));
    setCopiedZone(ok);
    setZoneCopyFailed(!ok);
    showToast(
      ok ? L('DNS zone copied to clipboard', 'DNS জোন ক্লিপবোর্ডে কপি হয়েছে') : t(lang, 'copyFailedToast'),
      { kind: ok ? 'success' : 'error' },
    );
    copyTimer.current = window.setTimeout(() => { setCopiedZone(false); setZoneCopyFailed(false); }, 2500);
  };

  const totalRecords = 
    dnsData.a.length + 
    dnsData.aaaa.length + 
    dnsData.mx.length + 
    dnsData.ns.length + 
    dnsData.txt.length + 
    dnsData.cname.length +
    (dnsData.soa?.length || 0) +
    (dnsData.srv?.length || 0) +
    (dnsData.caa?.length || 0);

  const unknownTypes = new Set((dnsData.unknownTypes || []).map((x) => x.toUpperCase()));
  const tabs: { id: RecordTab; label: string; count: number }[] = [
    { id: 'all', label: L('All Records', 'সব রেকর্ড'), count: totalRecords },
    { id: 'A', label: L('A (IPv4)', 'A (IPv4)'), count: dnsData.a.length },
    { id: 'AAAA', label: L('AAAA (IPv6)', 'AAAA (IPv6)'), count: dnsData.aaaa.length },
    { id: 'MX', label: L('MX (Mail)', 'MX (মেইল)'), count: dnsData.mx.length },
    { id: 'NS', label: L('NS (Nameservers)', 'NS (নেমসার্ভার)'), count: dnsData.ns.length },
    { id: 'TXT', label: 'TXT', count: dnsData.txt.length },
    { id: 'CNAME', label: 'CNAME', count: dnsData.cname.length },
    { id: 'SOA', label: 'SOA', count: dnsData.soa?.length || 0 },
    { id: 'SRV', label: 'SRV', count: dnsData.srv?.length || 0 },
    { id: 'CAA', label: 'CAA', count: dnsData.caa?.length || 0 },
  ];

  const securityItems = dnsData.security
    ? [
        { label: 'SPF', item: dnsData.security.spf },
        { label: 'DMARC', item: dnsData.security.dmarc },
        { label: L('DKIM (common selectors checked)', 'DKIM (সাধারণ সিলেক্টর চেক করা)'), item: dnsData.security.dkim },
        { label: 'CAA', item: dnsData.security.caa },
      ]
    : [];

  const securityDetail = (item: DnsSecurityItem): string => {
    if (lang !== 'bn') return item.detail;
    const value = item.detailValue || '';
    switch (item.detailKey) {
      case 'spf-missing': return 'TXT রেকর্ডে SPF রেকর্ড (v=spf1) পাওয়া যায়নি।';
      case 'spf-duplicate': return `${value}টি SPF রেকর্ড পাওয়া গেছে — মাত্র একটি অনুমোদিত, গ্রহণকারী সার্ভার মেইল বাতিল করতে পারে।`;
      case 'spf-multiple-all': return 'SPF-এ একাধিক "all" মেকানিজম আছে — রেকর্ডটি অবৈধ।';
      case 'spf-all-not-last': return 'SPF "all" মেকানিজম শেষে নেই — বাকি অংশ উপেক্ষা করা হতে পারে।';
      case 'spf-no-all': return 'SPF আছে, কিন্তু শেষে "all" মেকানিজম নেই।';
      case 'spf-plus-all': return 'SPF +all দিয়ে শেষ হয়েছে — যেকোনো সার্ভার এই ডোমেইনের নামে মেইল পাঠাতে পারে।';
      case 'spf-neutral-all': return 'SPF ?all (নিরপেক্ষ) দিয়ে শেষ হয়েছে — জাল মেইল বাতিলের নির্দেশ দেয় না।';
      case 'spf-pass': return `SPF আছে, ${value} দিয়ে শেষ হয়েছে।`;
      case 'dmarc-missing': return '_dmarc-এ DMARC রেকর্ড পাওয়া যায়নি।';
      case 'dmarc-duplicate': return `${value}টি DMARC রেকর্ড পাওয়া গেছে — মাত্র একটি অনুমোদিত, সবগুলো উপেক্ষা করা হতে পারে।`;
      case 'dmarc-no-policy': return 'DMARC আছে, কিন্তু p= নীতির ট্যাগ নেই।';
      case 'dmarc-multiple-policy': return 'DMARC-এ একাধিক p= নীতির ট্যাগ আছে — রেকর্ডটি অবৈধ।';
      case 'dmarc-invalid-policy': return `DMARC নীতি p=${value} বৈধ নয় (none, quarantine বা reject ব্যবহার করুন)।`;
      case 'dmarc-none': return 'DMARC নীতি p=none (শুধু পর্যবেক্ষণ, কার্যকর নয়)।';
      case 'dmarc-pass': return `DMARC আছে, নীতি p=${value}।`;
      case 'dmarc-unknown': return 'DMARC খোঁজ ব্যর্থ হয়েছে — অবস্থা অজানা।';
      case 'spf-unknown': return 'TXT খোঁজ ব্যর্থ হয়েছে — SPF অবস্থা অজানা।';
      case 'caa-unknown': return 'CAA খোঁজ ব্যর্থ হয়েছে — অবস্থা অজানা।';
      case 'dmarc-partial-pct': return `DMARC আছে, কিন্তু pct=${value} — নীতি শুধু কিছু মেইলে প্রযোজ্য।`;
      case 'dkim-pass': return `সিলেক্টরে DKIM কী পাওয়া গেছে: ${value}।`;
      case 'dkim-missing': return `সাধারণ সিলেক্টরে (${value}) DKIM কী পাওয়া যায়নি। কাস্টম সিলেক্টর থাকতে পারে।`;
      case 'dkim-unknown': return 'DKIM খোঁজ ব্যর্থ হয়েছে — অবস্থা অজানা।';
      case 'dkim-testing': return 'DKIM কী শুধু t=y পরীক্ষামূলক মোডে পাওয়া গেছে — গ্রহণকারী সার্ভার এটিকে প্রোডাকশন সাইনিং হিসেবে ধরবে না।';
      case 'caa-iodef-only': return 'CAA রেকর্ড আছে, কিন্তু কোনোটিই ইস্যু সীমাবদ্ধ করে না (issue/issuewild নেই — iodef শুধু রিপোর্ট করে) — যেকোনো CA ইস্যু করতে পারে।';
      case 'caa-restricted': return `CAA সার্টিফিকেট ইস্যু সীমাবদ্ধ করেছে: ${value}।`;
      case 'caa-present': return 'CAA রেকর্ড আছে।';
      case 'caa-missing': return 'CAA রেকর্ড নেই — যেকোনো সার্টিফিকেট অথরিটি এই ডোমেইনের জন্য ইস্যু করতে পারে।';
      default: return item.detail;
    }
  };

  return (
    <div 
      id="domain-dns-card"
      className="glass-card rounded-2xl bg-white border border-slate-200/90 shadow-sm overflow-hidden flex flex-col transition-all hover:shadow-md min-w-0"
    >
      {/* Top Header */}
      <div className="p-5 sm:p-6 bg-slate-50/70 border-b border-slate-200/80 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="btn-gradient grid h-11 w-11 shrink-0 place-items-center rounded-xl text-white shadow-md shadow-violet-500/25" aria-hidden="true">
            <Globe2 className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-lg sm:text-xl font-bold text-slate-900 font-mono tracking-tight break-all">
                {displayDomain(dnsData.domain)}
                {displayDomain(dnsData.domain) !== dnsData.domain && (
                  <span className="block text-[11px] font-semibold text-slate-500">{dnsData.domain}</span>
                )}
              </h2>
              {dnsData.httpStatus?.online && (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse"></span>
                  {L('Responded', 'সাড়া দিয়েছে')}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500 mt-1">
              <span className="flex items-center gap-1">
                <Server className="h-3.5 w-3.5 text-blue-600" />
                {L('Primary IP', 'প্রধান IP')}: <b className="font-mono text-slate-800">{primaryIP}</b>
              </span>
              {dnsData.httpStatus && typeof dnsData.httpStatus.latencyMs === 'number' && (
                <span className="flex items-center gap-1" title={L('Measured from your browser to this site — your connection speed to it, not the server\'s own speed', 'আপনার ব্রাউজার থেকে এই সাইট পর্যন্ত মাপা — সাইটে আপনার কানেকশনের গতি, সার্ভারের নিজের গতি নয়')}>
                  <Activity className="h-3.5 w-3.5 text-emerald-600" />
                  <span>{`${dnsData.httpStatus.protocol || 'HTTPS'} ${L('latency from your browser', 'লেটেন্সি (আপনার ব্রাউজার থেকে)')}: `}</span>
                  <b className="font-mono text-emerald-700">{`${dnsData.httpStatus.latencyMs} ms`}</b>
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Action buttons */}
        <div className="flex items-center gap-2">
          <button
            id="copy-zone-file-btn"
            onClick={handleCopyZoneFile}
            className="inline-flex min-h-11 items-center gap-1.5 px-3 rounded-lg bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 border border-slate-200 shadow-xs transition-colors cursor-pointer"
            title={L('Copy formatted DNS records', 'সাজানো DNS রেকর্ড কপি করুন')}
          >
            {copiedZone ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-slate-500" />}
            <span>{zoneCopyFailed ? L('Copy failed', 'কপি ব্যর্থ') : copiedZone ? L('Zone Copied!', 'জোন কপি হয়েছে!') : L('Copy DNS Zone', 'DNS জোন কপি')}</span>
          </button>

          <a
            href={`https://${dnsData.domain}`}
            target="_blank"
            rel="noopener noreferrer"
            className="print-link inline-flex min-h-11 items-center gap-1 px-3 rounded-lg bg-blue-600 hover:bg-blue-700 text-xs font-semibold text-white shadow-xs transition-colors"
          >
            <span>{L('Visit Site', 'সাইটে যান')}</span>
            <ExternalLink className="h-3.5 w-3.5 text-white/80" />
          </a>
        </div>
      </div>

      {/* Record filter tabs */}
      <div role="tablist" aria-label={L('DNS record types', 'DNS রেকর্ডের ধরন')} className="dns-tabs px-4 sm:px-5 pt-3 pb-1 border-b border-slate-100 bg-white flex items-center gap-1 overflow-x-auto">
        {tabs.map((t, tabIdx) => (
          <button
            key={t.id}
            role="tab"
            data-dns-tab={t.id}
            tabIndex={activeTab === t.id ? 0 : -1}
            aria-selected={activeTab === t.id}
            onClick={() => setActiveTab(t.id)}
            onKeyDown={(e) => {
              let next: number | null = null;
              if (e.key === 'ArrowRight') next = (tabIdx + 1) % tabs.length;
              else if (e.key === 'ArrowLeft') next = (tabIdx - 1 + tabs.length) % tabs.length;
              else if (e.key === 'Home') next = 0;
              else if (e.key === 'End') next = tabs.length - 1;
              if (next === null) return;
              e.preventDefault();
              setActiveTab(tabs[next].id);
              document.querySelector<HTMLElement>(`[data-dns-tab="${tabs[next].id}"]`)?.focus();
            }}
            className={`px-2.5 min-h-11 text-xs font-medium rounded-t-lg shrink-0 transition-all border-b-2 whitespace-nowrap cursor-pointer flex items-center gap-1.5 ${
              activeTab === t.id
                ? 'border-blue-600 text-blue-600 font-bold bg-blue-50/50'
                : 'border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-50'
            }`}
          >
            <span>{t.label}</span>
            <span className={`px-1.5 py-0.2 rounded-full text-[10px] ${
              activeTab === t.id ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600'
            }`}>
              {(t.id !== 'all' && unknownTypes.has(t.id)) || (t.id === 'all' && totalRecords === 0 && unknownTypes.size > 0) ? '?' : t.count}
            </span>
          </button>
        ))}
      </div>

      {copyFailedKey && <p role="alert" className="mx-5 mt-3 text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-2.5">{L('Copy failed — your browser blocked clipboard access.', 'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড অ্যাক্সেস আটকে দিয়েছে।')}</p>}
      {/* Records table/grid */}
      <div className="p-5 sm:p-6 space-y-4">
        {totalRecords === 0 ? (
          <div className="py-8 text-center text-slate-600 text-xs">
            {unknownTypes.size > 0
              ? <>{L('DNS record lookup failed for', 'DNS রেকর্ড খোঁজ ব্যর্থ হয়েছে:')} {displayDomain(dnsData.domain)} — {L('status unknown, not “no records”. Failed types:', 'অবস্থা অজানা, “রেকর্ড নেই” নয়। ব্যর্থ ধরন:')} {[...unknownTypes].join(', ')}. {L('Re-run the lookup to retry.', 'আবার খুঁজে চেষ্টা করুন।')}</>
              : <>{L('No DNS records could be discovered for', 'কোনো DNS রেকর্ড পাওয়া যায়নি:')} {displayDomain(dnsData.domain)}.</>}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3">
            {activeTab !== 'all' && (tabs.find((t) => t.id === activeTab)?.count || 0) === 0 && (
              <div className="py-8 text-center text-slate-600 text-xs">
                {unknownTypes.has(activeTab)
                  ? L(`${activeTab} lookup failed — status unknown, not "no records".`, `${activeTab} খোঁজ ব্যর্থ হয়েছে — অবস্থা অজানা, "রেকর্ড নেই" নয়।`)
                  : <>{L(`No ${activeTab} records for`, `${activeTab} রেকর্ড নেই:`)} {displayDomain(dnsData.domain)}.</>}
              </div>
            )}
            {/* A Records */}
            {(activeTab === 'all' || activeTab === 'A') && dnsData.a.length > 0 && (
              <div className="space-y-1.5">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-blue-100 text-blue-800 text-[10px] font-mono">A</span>
                  {L('IPv4 Addresses', 'IPv4 ঠিকানা')} ({dnsData.a.length})
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {dnsData.a.map((ip, idx) => (
                    <div 
                      key={`${ip}-${idx}`}
                      className="p-3 rounded-xl bg-slate-50 hover:bg-slate-100/80 border border-slate-200/80 flex items-center justify-between gap-2 transition-colors"
                    >
                      <div className="flex items-center gap-2 font-mono text-[13px] sm:text-sm font-semibold text-slate-800 min-w-0">
                        <span className="whitespace-nowrap">{ip}</span>
                        {ip === primaryIP && (
                          <span className="px-2 py-0.5 rounded-md bg-blue-600 text-white text-[10px] font-sans font-medium whitespace-nowrap shrink-0">
                            {L('Active', 'সক্রিয়')}
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-1">
                        <button
                          onClick={() => handleCopy(ip, `a-${idx}`)}
                          className="grid h-11 w-11 shrink-0 place-items-center rounded-lg hover:bg-white text-slate-500 hover:text-slate-800 border border-transparent hover:border-slate-200 transition-all cursor-pointer"
                          title={L('Copy IP', 'IP কপি করুন')} aria-label={L('Copy IP', 'IP কপি করুন')}
                        >
                          {copiedKey === `a-${idx}` ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                        </button>
                        {onSelectIP && ip !== primaryIP && (
                          <button
                            onClick={() => onSelectIP(ip)}
                            className="p-1.5 rounded-lg hover:bg-blue-50 text-blue-600 border border-transparent hover:border-blue-200 transition-all cursor-pointer"
                            title={L('Inspect this IP', 'এই IP পরীক্ষা করুন')} aria-label={L('Inspect this IP', 'এই IP পরীক্ষা করুন')}
                          >
                            <ArrowRight className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* AAAA Records */}
            {(activeTab === 'all' || activeTab === 'AAAA') && dnsData.aaaa.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 text-[10px] font-mono">AAAA</span>
                  {L('IPv6 Addresses', 'IPv6 ঠিকানা')} ({dnsData.aaaa.length})
                </span>
                <div className="grid grid-cols-1 gap-2">
                  {dnsData.aaaa.map((ip, idx) => (
                    <div 
                      key={`${ip}-${idx}`}
                      className="p-3 rounded-xl bg-slate-50 hover:bg-slate-100/80 border border-slate-200/80 flex items-center justify-between gap-2 font-mono text-xs text-slate-800 break-all"
                    >
                      <span className="break-all min-w-0">{ip}</span>
                      <button
                        onClick={() => handleCopy(ip, `aaaa-${idx}`)}
                        className="grid h-11 w-11 shrink-0 place-items-center rounded-lg hover:bg-white text-slate-500 hover:text-slate-800 border border-transparent hover:border-slate-200 transition-all cursor-pointer shrink-0"
                        title={L('Copy IPv6', 'IPv6 কপি করুন')} aria-label={L('Copy IPv6', 'IPv6 কপি করুন')}
                      >
                        {copiedKey === `aaaa-${idx}` ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* MX Records */}
            {(activeTab === 'all' || activeTab === 'MX') && dnsData.mx.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[10px] font-mono">MX</span>
                  {L('Mail Exchange Servers', 'মেইল এক্সচেঞ্জ সার্ভার')} ({dnsData.mx.length})
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {dnsData.mx.map((m, idx) => (
                    <div 
                      key={`${m.host}-${idx}`}
                      className="p-3 rounded-xl bg-slate-50 hover:bg-slate-100/80 border border-slate-200/80 flex items-center justify-between gap-2"
                    >
                      <div className="flex items-center gap-2 min-w-0 flex-1">
                        <Mail className="h-3.5 w-3.5 text-amber-600 shrink-0" />
                        <div>
                          <span className="font-mono text-xs font-semibold text-slate-800 block break-all min-w-0" title={m.host}>
                            {m.host}
                          </span>
                          {m.priority !== undefined && (
                            <span className="text-[10px] text-slate-500">
                              {L('Priority', 'অগ্রাধিকার')}: <b className="text-amber-700">{m.priority}</b>
                            </span>
                          )}
                        </div>
                      </div>
                      <button
                        onClick={() => handleCopy(m.host, `mx-${idx}`)}
                        className="grid h-11 w-11 shrink-0 place-items-center rounded-lg hover:bg-white text-slate-500 hover:text-slate-800 border border-transparent hover:border-slate-200 transition-all cursor-pointer"
                        title={L('Copy Mail Server', 'মেইল সার্ভার কপি করুন')} aria-label={L('Copy Mail Server', 'মেইল সার্ভার কপি করুন')}
                      >
                        {copiedKey === `mx-${idx}` ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* NS Records */}
            {(activeTab === 'all' || activeTab === 'NS') && dnsData.ns.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-800 text-[10px] font-mono">NS</span>
                  {L('Authoritative Nameservers', 'অথরিটেটিভ নেমসার্ভার')} ({dnsData.ns.length})
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {dnsData.ns.map((ns, idx) => (
                    <div 
                      key={`${ns}-${idx}`}
                      className="p-3 rounded-xl bg-slate-50 hover:bg-slate-100/80 border border-slate-200/80 flex items-center justify-between gap-2"
                    >
                      <div className="flex items-center gap-2 font-mono text-xs font-semibold text-slate-800 min-w-0 flex-1">
                        <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                        <span className="break-all min-w-0" title={ns}>{ns}</span>
                      </div>
                      <button
                        onClick={() => handleCopy(ns, `ns-${idx}`)}
                        className="grid h-11 w-11 shrink-0 place-items-center rounded-lg hover:bg-white text-slate-500 hover:text-slate-800 border border-transparent hover:border-slate-200 transition-all cursor-pointer"
                        title={L('Copy Nameserver', 'নেমসার্ভার কপি করুন')} aria-label={L('Copy Nameserver', 'নেমসার্ভার কপি করুন')}
                      >
                        {copiedKey === `ns-${idx}` ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* TXT Records */}
            {(activeTab === 'all' || activeTab === 'TXT') && dnsData.txt.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-slate-200 text-slate-800 text-[10px] font-mono">TXT</span>
                  {L('TXT Records / Verification', 'TXT রেকর্ড / যাচাই')} ({dnsData.txt.length})
                </span>
                <div className="space-y-2">
                  {dnsData.txt.map((txt, idx) => (
                    <div 
                      key={idx}
                      className="p-3 rounded-xl bg-slate-50 hover:bg-slate-100/80 border border-slate-200/80 flex items-start justify-between gap-3 text-xs font-mono text-slate-700 break-all"
                    >
                      <span className="break-all min-w-0">{txt}</span>
                      <button
                        onClick={() => handleCopy(txt, `txt-${idx}`)}
                        className="grid h-11 w-11 shrink-0 place-items-center rounded-lg hover:bg-white text-slate-500 hover:text-slate-800 border border-transparent hover:border-slate-200 transition-all cursor-pointer shrink-0 mt-0.5"
                        title={L('Copy TXT record', 'TXT রেকর্ড কপি করুন')} aria-label={L('Copy TXT record', 'TXT রেকর্ড কপি করুন')}
                      >
                        {copiedKey === `txt-${idx}` ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* CNAME Records */}
            {(activeTab === 'all' || activeTab === 'CNAME') && dnsData.cname.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-indigo-100 text-indigo-800 text-[10px] font-mono">CNAME</span>
                  {L('Canonical Aliases', 'ক্যানোনিকাল অ্যালিয়াস')} ({dnsData.cname.length})
                </span>
                <div className="space-y-2">
                  {dnsData.cname.map((alias, idx) => (
                    <div 
                      key={idx}
                      className="p-3 rounded-xl bg-slate-50 hover:bg-slate-100/80 border border-slate-200/80 flex items-center justify-between gap-3 text-xs font-mono text-slate-700 break-all"
                    >
                      <span className="break-all min-w-0">{alias}</span>
                      <button
                        onClick={() => handleCopy(alias, `cname-${idx}`)}
                        className="grid h-11 w-11 shrink-0 place-items-center rounded-lg hover:bg-white text-slate-500 hover:text-slate-800 border border-transparent hover:border-slate-200 transition-all cursor-pointer shrink-0"
                        title={L('Copy alias', 'অ্যালিয়াস কপি করুন')} aria-label={L('Copy alias', 'অ্যালিয়াস কপি করুন')}
                      >
                        {copiedKey === `cname-${idx}` ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* SOA Records */}
            {(activeTab === 'all' || activeTab === 'SOA') && (dnsData.soa?.length || 0) > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-teal-100 text-teal-800 text-[10px] font-mono">SOA</span>
                  {L('Start of Authority', 'স্টার্ট অব অথরিটি')} ({dnsData.soa!.length})
                </span>
                {dnsData.soa!.map((r, idx) => (
                  <div key={idx} className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 text-xs font-mono text-slate-700 break-all">
                    <div>{L('Primary NS', 'প্রধান NS')}: <b>{r.mname}</b> · {L('Admin', 'অ্যাডমিন')}: {r.rname}</div>
                    <div className="text-slate-500 mt-1">{L('Serial', 'সিরিয়াল')} {r.serial ?? '—'} · {L('Refresh', 'রিফ্রেশ')} {r.refresh ?? '—'}{L('s', 'সে.')} · {L('Retry', 'আবার চেষ্টা')} {r.retry ?? '—'}{L('s', 'সে.')} · {L('Expire', 'মেয়াদ')} {r.expire ?? '—'}{L('s', 'সে.')} · {L('Minimum TTL', 'সর্বনিম্ন TTL')} {r.minimum ?? '—'}{L('s', 'সে.')}</div>
                  </div>
                ))}
              </div>
            )}

            {/* SRV Records */}
            {(activeTab === 'all' || activeTab === 'SRV') && (dnsData.srv?.length || 0) > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-800 text-[10px] font-mono">SRV</span>
                  {L('Service Records', 'সার্ভিস রেকর্ড')} ({dnsData.srv!.length})
                </span>
                {dnsData.srv!.map((r, idx) => (
                  <div key={idx} className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 text-xs font-mono text-slate-700 break-all">
                    {r.target}:{r.port ?? '—'} <span className="text-slate-500">({L('priority', 'অগ্রাধিকার')} {r.priority ?? '—'}, {L('weight', 'ওজন')} {r.weight ?? '—'})</span>
                  </div>
                ))}
              </div>
            )}

            {(activeTab === 'SRV') && (dnsData.srv?.length || 0) === 0 && (
              <p className="text-xs text-slate-500">{L('No SRV record at the domain apex. SRV records usually live under names such as _sip._tcp.example.com, so an empty apex result is normal.', 'ডোমেইনের মূল নামে SRV রেকর্ড নেই। SRV সাধারণত _sip._tcp.example.com-এর মতো নামে থাকে, তাই মূল নামে খালি ফল স্বাভাবিক।')}</p>
            )}
            {/* CAA Records */}
            {(activeTab === 'all' || activeTab === 'CAA') && (dnsData.caa?.length || 0) > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-cyan-100 text-cyan-800 text-[10px] font-mono">CAA</span>
                  {L('Certificate Authority Authorization', 'সার্টিফিকেট অথরিটি অনুমোদন')} ({dnsData.caa!.length})
                </span>
                {dnsData.caa!.map((r, idx) => (
                  <div key={idx} className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 text-xs font-mono text-slate-700 break-all">
                    {r.flags ?? 0} {r.tag} "{r.value}"
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* DNS security summary */}
        {securityItems.length > 0 && (
          <div className="mt-5 pt-4 border-t border-slate-100">
            <h3 className="text-xs font-bold text-slate-700 uppercase tracking-wider flex items-center gap-1.5 mb-2.5">
              <ShieldCheck className="h-4 w-4 text-emerald-600" /> {L('Email & Issuance Security', 'ইমেইল ও ইস্যু নিরাপত্তা')}
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {securityItems.map(({ label, item }) => (
                <div key={label} className="p-3 rounded-xl bg-slate-50 border border-slate-200/80">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-slate-800">{label}</span>
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                      item.status === 'pass'
                        ? 'bg-emerald-100 text-emerald-800'
                        : item.status === 'warn' || item.status === 'unknown' || item.detailKey === 'dkim-testing' || (item.status as string) === 'incomplete'
                          ? 'bg-amber-100 text-amber-800'
                          : 'bg-rose-100 text-rose-800'
                    }`}>
                      {item.detailKey === 'dkim-testing' ? L('Testing only', 'শুধু পরীক্ষামূলক') : (item.status as string) === 'incomplete' ? L('Incomplete', 'অসম্পূর্ণ') : item.status === 'pass' ? L('Pass', 'পাস') : item.status === 'warn' ? L('Warning', 'সতর্কতা') : item.status === 'unknown' ? L('Unknown', 'অজানা') : L('Missing', 'নেই')}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 mt-1">{securityDetail(item)}</p>
                  {item.record && (
                    <p className="text-[11px] font-mono text-slate-600 mt-1.5 break-all">{item.record}</p>
                  )}
                </div>
              ))}
            </div>
            <p className="text-[11px] text-slate-400 mt-2">{L(dnsData.security!.dnssecNote, 'DNSSEC ডেলিগেশন অবস্থার জন্য WHOIS / RDAP কার্ড দেখুন।')}</p>
          </div>
        )}

        {/* Resolver check — one compact button below the records; the panel
            (and its requests) exist only after the tap. */}
        <div className="mt-5 pt-4 border-t border-slate-100">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <button
              type="button"
              aria-expanded={resolverOpen}
              aria-controls="resolver-check-panel"
              onClick={() => {
                setResolverMounted(true);
                setResolverOpen((v) => !v);
              }}
              className="inline-flex min-h-11 items-center gap-2 px-4 rounded-xl bg-white hover:bg-slate-100 text-sm font-bold text-slate-800 border border-slate-200 shadow-sm transition-colors cursor-pointer"
            >
              <Radar className="h-4 w-4 shrink-0 text-blue-600" aria-hidden="true" />
              <span>{t(lang, 'resolverCheckBtn')}</span>
              <ChevronDown
                className={`h-4 w-4 shrink-0 text-slate-500 transition-transform ${resolverOpen ? 'rotate-180' : ''}`}
                aria-hidden="true"
              />
            </button>
            <span className="text-xs text-slate-500">{t(lang, 'resolverCheckHint')}</span>
          </div>
          {resolverMounted && (
            <div id="resolver-check-panel" hidden={!resolverOpen}>
              <Suspense
                fallback={(
                  <div
                    className="mt-4 h-40 rounded-2xl bg-slate-50 border border-slate-200 animate-pulse"
                    aria-label={t(lang, 'checking')}
                  />
                )}
              >
                <ResolverCheckPanel key={dnsData.domain} lang={lang} domain={dnsData.domain} />
              </Suspense>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
