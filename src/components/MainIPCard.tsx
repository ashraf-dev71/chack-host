import { useEffect, useRef, useState } from 'react';
import { 
  Copy, 
  Check, 
  MapPin, 
  Network, 
  Clock, 
  Activity, 
  FileJson, 
  Shield, 
  Share2, 
  CheckCircle2, 
  AlertTriangle,
  Globe
} from 'lucide-react';
import { IPDetails, LatencyTestResult } from '../types';
import { displayDomain, pick, t, type Lang } from '../i18n';
import { sparklineBars } from '../services/proLogic';

interface MainIPCardProps {
  details: IPDetails;
  isMyIP: boolean;
  latencyResult: LatencyTestResult;
  latencySamples?: number[];
  onOpenRawJson: () => void;
  onRetestLatency: () => void;
  lang?: Lang;
}

export function MainIPCard({
  details,
  isMyIP,
  latencyResult,
  latencySamples = [],
  onOpenRawJson,
  onRetestLatency,
  lang = 'en',
}: MainIPCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [copiedIP, setCopiedIP] = useState(false);
  const [copiedDomain, setCopiedDomain] = useState(false);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const copyTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(copyTimer.current), []);
  const markCopied = (setter: (value: boolean) => void) => {
    window.clearTimeout(copyTimer.current);
    setCopiedIP(false); setCopiedDomain(false); setCopiedSummary(false); setCopyFailed(false);
    setter(true);
    copyTimer.current = window.setTimeout(() => setter(false), 2000);
  };
  const markCopyFailed = () => {
    window.clearTimeout(copyTimer.current);
    setCopiedIP(false); setCopiedDomain(false); setCopiedSummary(false); setCopyFailed(true);
    copyTimer.current = window.setTimeout(() => setCopyFailed(false), 2500);
  };

  const handleCopyIP = async () => {
    try {
      await navigator.clipboard.writeText(details.ip);
      markCopied(setCopiedIP);
    } catch {
      markCopyFailed();
    }
  };

  const handleCopySummary = async () => {
    const summary = `${details.queriedDomain ? `${L('Queried Domain', 'খোঁজা ডোমেইন')}: ${details.queriedDomain}\n` : ''}${L('IP Address', 'IP ঠিকানা')}: ${details.ip} (${details.type})
${L('Location', 'অবস্থান')}: ${details.city}, ${details.region}, ${details.country} (${details.countryCode})
${L('Coordinates', 'স্থানাঙ্ক')}: ${details.latitude}, ${details.longitude}
ISP / ${L('Org', 'প্রতিষ্ঠান')}: ${details.connection.isp || details.connection.org || L('Unknown', 'অজানা')}
ASN: ${details.connection.asn || L('N/A', 'প্রযোজ্য নয়')}
${L('Timezone', 'টাইমজোন')}: ${details.timezone.id} (${details.timezone.utc || 'UTC'})
${L('Source', 'উৎস')}: ${details.source}`;
    try {
      await navigator.clipboard.writeText(summary);
      markCopied(setCopiedSummary);
    } catch {
      markCopyFailed();
    }
  };

  const hasSecurityThreat = details.security?.isProxy || details.security?.isVpn || details.security?.isTor;
  const securityKnown = details.security !== undefined &&
    [details.security.isProxy, details.security.isVpn, details.security.isTor].some((v) => v !== undefined);

  return (
    <div 
      id="main-ip-hero-card"
      className="relative overflow-hidden rounded-xl bg-white border border-slate-200 p-6 sm:p-8 shadow-sm"
    >
      <div className="relative z-10 flex flex-col md:flex-row md:items-center justify-between gap-6 pb-6 border-b border-slate-100">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-slate-400">
              {isMyIP ? L('Your Public IP Address', 'আপনার পাবলিক IP ঠিকানা') : details.queriedDomain ? L('Domain Lookup', 'ডোমেইন খোঁজ') : L('Lookup IP Address', 'IP ঠিকানা খোঁজ')}
            </span>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-50 text-blue-700 border border-blue-200 whitespace-nowrap shrink-0">
              {details.type}
            </span>
            {details.queriedDomain && (
              <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-purple-50 text-purple-700 border border-purple-200 flex items-center gap-1">
                <Globe className="h-3 w-3" />
                {details.queriedDomain}
              </span>
            )}
            {isMyIP && (
              <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                {L('Current Client', 'বর্তমান ক্লায়েন্ট')}
              </span>
            )}
            <span className="text-xs text-slate-400 font-mono">
              {lang === 'bn' ? `উৎস: ${details.source}` : `via ${details.source}`}
            </span>
          </div>

          {/* Big IP or Domain address display */}
          {details.queriedDomain ? (
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-3">
                <h1
                  id="display-domain-name"
                  className="text-3xl sm:text-4xl md:text-5xl font-extrabold text-slate-900 font-mono tracking-tight break-all select-all"
                >
                  {displayDomain(details.queriedDomain)}
                  {displayDomain(details.queriedDomain) !== details.queriedDomain && (
                    <span className="block text-xs sm:text-sm font-semibold text-slate-500 mt-1">{details.queriedDomain}</span>
                  )}
                </h1>
                <button
                  id="copy-domain-btn"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(details.queriedDomain || '');
                      markCopied(setCopiedDomain);
                    } catch { markCopyFailed(); }
                  }}
                  className={`grid h-11 w-11 place-items-center rounded-xl border transition-all cursor-pointer ${
                    copiedDomain
                      ? 'bg-emerald-50 border-emerald-300 text-emerald-700 ring-2 ring-emerald-500/20'
                      : 'bg-slate-50 hover:bg-slate-100 border-slate-200 text-slate-700'
                  }`}
                  title={L('Copy domain name', 'ডোমেইন নাম কপি করুন')} aria-label={L('Copy domain name', 'ডোমেইন নাম কপি করুন')}
                >
                  {copiedDomain ? <Check className="h-5 w-5 text-emerald-600" /> : <Copy className="h-5 w-5" />}
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="text-xs text-slate-500 font-semibold uppercase tracking-wider">{L('Primary Resolved IP:', 'প্রধান প্রাপ্ত IP:')}</span>
                <span className="px-2.5 py-1 rounded-lg bg-blue-50 text-blue-800 border border-blue-200 font-mono text-sm font-bold flex items-center gap-1.5 whitespace-nowrap">
                  <span className="h-2 w-2 rounded-full bg-blue-600"></span>
                  {details.ip}
                </span>
                <button
                  id="copy-primary-ip-btn"
                  onClick={handleCopyIP}
                  className="grid h-10 w-10 place-items-center rounded-md hover:bg-slate-100 text-slate-600 hover:text-slate-800 transition-colors cursor-pointer"
                  title={L('Copy resolved IP', 'প্রাপ্ত IP কপি করুন')} aria-label={L('Copy resolved IP', 'প্রাপ্ত IP কপি করুন')}
                >
                  {copiedIP ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <h1 
                id="display-ip-address"
                className="text-3xl sm:text-4xl md:text-5xl font-extrabold text-slate-800 font-mono tracking-tight break-all select-all"
              >
                {details.ip}
              </h1>
              <button
                id="copy-ip-btn"
                onClick={handleCopyIP}
                className={`grid h-11 w-11 place-items-center rounded-xl border transition-all cursor-pointer ${
                  copiedIP
                    ? 'bg-emerald-50 border-emerald-300 text-emerald-700 ring-2 ring-emerald-500/20'
                    : 'bg-slate-50 hover:bg-slate-100 border-slate-200 text-slate-700'
                }`}
                title={L('Copy IP address to clipboard', 'IP ঠিকানা ক্লিপবোর্ডে কপি করুন')} aria-label={L('Copy IP address to clipboard', 'IP ঠিকানা ক্লিপবোর্ডে কপি করুন')}
              >
                {copiedIP ? <Check className="h-5 w-5 text-emerald-600" /> : <Copy className="h-5 w-5" />}
              </button>
            </div>
          )}

          {/* Hostname or Domain resolution info */}
          {details.queriedDomain && details.resolvedIPs && details.resolvedIPs.length > 1 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1 text-xs text-slate-600 font-mono">
              <span className="text-slate-400 font-sans font-medium">{L('All A-Records', 'সব A-রেকর্ড')} ({details.resolvedIPs.length}):</span>
              {details.resolvedIPs.map((ip) => (
                <span
                  key={ip}
                  className={`px-2 py-0.5 rounded-md text-[11px] border ${
                    ip === details.ip
                      ? 'bg-blue-100/70 border-blue-300 text-blue-800 font-bold'
                      : 'bg-slate-50 border-slate-200 text-slate-600'
                  }`}
                >
                  {ip}
                </span>
              ))}
            </div>
          )}

          {details.hostname && !details.queriedDomain && (
            <p className="text-sm font-mono text-slate-500 truncate max-w-xl">
              {isMyIP ? L('ISP domain', 'ISP ডোমেইন') : L('Host', 'হোস্ট')}: {details.hostname}
            </p>
          )}
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center gap-2 self-start md:self-center">
          <button
            id="copy-summary-btn"
            onClick={handleCopySummary}
            className="flex min-h-10 items-center gap-2 px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 transition-all cursor-pointer active:scale-95 shadow-xs hover:border-slate-300"
            title={L('Copy formatted text summary', 'সাজানো টেক্সট সারাংশ কপি করুন')}
          >
            {copiedSummary ? (
              <Check className="h-4 w-4 text-emerald-600" />
            ) : (
              <Share2 className="h-4 w-4 text-blue-600" />
            )}
            <span>{copyFailed ? L('Copy failed', 'কপি ব্যর্থ') : copiedSummary ? L('Summary Copied!', 'সারাংশ কপি হয়েছে!') : L('Copy Summary', 'সারাংশ কপি')}</span>
          </button>

          <button
            id="open-raw-json-btn"
            onClick={onOpenRawJson}
            className="flex min-h-10 items-center gap-2 px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 transition-all cursor-pointer active:scale-95 shadow-xs hover:border-slate-300 font-mono"
            title={L('Inspect raw JSON API payload', 'কাঁচা JSON API ডেটা দেখুন')}
          >
            <FileJson className="h-4 w-4 text-slate-500" />
            <span>{L('Raw JSON', 'কাঁচা JSON')}</span>
          </button>
        </div>
      </div>

      {details.geoKnown === false && (
        <p role="note" className="mt-4 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 rounded-lg p-3">
          {lang === 'bn'
            ? 'জিওলোকেশন অজানা — প্রদানকারীদের কাছে পৌঁছানো যায়নি, তাই অবস্থান/ISP/নিরাপত্তা জানা নেই। নিচের DNS/ডোমেইন তথ্য আসল।'
            : (details.geoError || 'Geolocation unknown — providers unreachable, so location, ISP and security are unknown. DNS/domain data below is real.')}
        </p>
      )}

      {/* Quick Status Sub-grid */}
      <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 gap-4">
        {/* Location snippet */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 flex items-start gap-3.5">
          <div className="p-2 rounded-lg bg-blue-50 text-blue-600 shrink-0">
            <MapPin className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider block">{L('Location', 'অবস্থান')}</span>
            <div className="flex items-center gap-2 mt-0.5">
              <span className="text-xl shrink-0" role="img" aria-label={details.country}>
                {details.countryFlag || '🌐'}
              </span>
              <p className="text-sm font-semibold text-slate-800 break-words" title={`${details.city}, ${details.country}`}>
                {details.city}, {details.countryCode || details.country}
              </p>
            </div>
            <p className="text-xs text-slate-500 break-words mt-0.5">
              {details.region} {details.postal ? `• ${details.postal}` : ''}
            </p>
          </div>
        </div>

        {/* Network & ISP snippet */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 flex items-start gap-3.5">
          <div className="p-2 rounded-lg bg-indigo-50 text-indigo-600 shrink-0">
            <Network className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider block">{L('ISP / Network', 'ISP / নেটওয়ার্ক')}</span>
            <p className="text-sm font-semibold text-slate-800 truncate mt-0.5" title={details.connection.isp || details.connection.org || L('Unknown ISP', 'অজানা ISP')}>
              {details.connection.isp || details.connection.org || L('Unknown ISP', 'অজানা ISP')}
            </p>
            <p className="text-xs font-mono text-slate-500 truncate mt-0.5">
              {details.connection.asn ? `AS${details.connection.asn}` : L('ASN Unknown', 'ASN অজানা')}
            </p>
          </div>
        </div>

        {/* Timezone snippet */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 flex items-start gap-3.5">
          <div className="p-2 rounded-lg bg-purple-50 text-purple-600 shrink-0">
            <Clock className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider block">{L('Local Timezone', 'স্থানীয় টাইমজোন')}</span>
            <p className="text-[13px] font-semibold text-slate-800 break-words mt-0.5" title={details.timezone.id}>
              {details.timezone.id}
            </p>
            <p className="text-xs font-mono text-slate-500 truncate mt-0.5">
              {details.timezone.currentTime ? details.timezone.currentTime : `UTC ${details.timezone.utc || '+00:00'}`}
            </p>
          </div>
        </div>

        {/* Latency / Security snippet */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 flex items-start gap-3.5">
          <div className="p-2 rounded-lg bg-blue-50 text-blue-600 shrink-0">
            <Activity className="h-5 w-5" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">{L('Edge Latency', 'Edge লেটেন্সি')}</span>
              <button
                onClick={onRetestLatency}
                className="inline-flex min-h-10 items-center px-2 -mr-2 text-[11px] text-blue-700 hover:underline cursor-pointer font-semibold"
                title={L('Retest ping latency', 'পিং লেটেন্সি আবার পরীক্ষা')}
              >
                {L('Retest', 'আবার পরীক্ষা')}
              </button>
            </div>
            <div className="flex items-center gap-2 mt-0.5">
              {latencyResult.cloudflareLatency !== null ? (
                <span className="text-sm font-bold text-emerald-600 font-mono whitespace-nowrap">
                  {latencyResult.cloudflareLatency} ms
                </span>
              ) : latencyResult.status === 'testing' ? (
                <span className="text-xs text-amber-600 animate-pulse font-mono">{L('Testing...', 'পরীক্ষা হচ্ছে...')}</span>
              ) : (
                <span className="text-xs text-slate-500 font-mono">{L('Check below', 'নিচে দেখুন')}</span>
              )}
              <span className="text-[11px] text-slate-500 whitespace-nowrap">Cloudflare Edge</span>
            </div>
            {sparklineBars(latencySamples).length > 1 ? (
              <div className="latency-spark" role="img" aria-label={`${t(lang, 'latencyHistory')}: ${latencySamples.join(', ')} ms`}>
                {sparklineBars(latencySamples).map((h, i) => (
                  <i key={i} style={{ height: `${h}%` }} title={`${latencySamples[i]} ms`} />
                ))}
              </div>
            ) : (
              <p className="text-[11px] text-slate-600 mt-1">
                {latencySamples.length === 1
                  ? pick(lang, '1 real sample — retest to build the trend.', '১টি আসল নমুনা — ট্রেন্ড দেখতে আবার পরীক্ষা করুন।')
                  : latencyResult.cloudflareLatency !== null
                    ? pick(lang, 'Latency measured — retest to collect trend samples.', 'লেটেন্সি মাপা হয়েছে — ট্রেন্ডের নমুনা পেতে আবার পরীক্ষা করুন।')
                    : t(lang, 'latencyNoSamples')}
              </p>
            )}
            <div className="flex items-center gap-1.5 mt-0.5">
              {hasSecurityThreat ? (
                <span className="inline-flex items-center gap-1 text-[11px] text-amber-700 font-medium">
                  <AlertTriangle className="h-3 w-3 text-amber-600" /> {L('VPN/Proxy detected', 'VPN/Proxy শনাক্ত হয়েছে')}
                </span>
              ) : securityKnown ? (
                <span className="inline-flex items-center gap-1 text-[11px] text-emerald-700 font-medium">
                  <CheckCircle2 className="h-3 w-3 text-emerald-600" /> {L('Direct connection', 'সরাসরি কানেকশন')}
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-[11px] text-slate-500 font-medium">
                  {L('VPN/Proxy status unknown', 'VPN/Proxy অবস্থা অজানা')}
                </span>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
