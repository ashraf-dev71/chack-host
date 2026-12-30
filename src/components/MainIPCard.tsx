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
  Globe,
  Globe2
} from 'lucide-react';
import { IPDetails, LatencyTestResult } from '../types';
import { displayDomain, pick, t, type Lang } from '../i18n';
import { copyWithToast } from './copyText';

interface MainIPCardProps {
  details: IPDetails;
  isMyIP: boolean;
  latencyResult: LatencyTestResult;
  /** Cloudflare edge colo (city) for the one-line edge note, if measured. */
  edgeColo?: string;
  onOpenRawJson: () => void;
  onRetestLatency: () => void;
  isRetestingLatency?: boolean;
  lang?: Lang;
}

export function MainIPCard({
  details,
  isMyIP,
  latencyResult,
  edgeColo,
  onOpenRawJson,
  onRetestLatency,
  isRetestingLatency = false,
  lang = 'en',
}: MainIPCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [copiedIP, setCopiedIP] = useState(false);
  const [copiedDomain, setCopiedDomain] = useState(false);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const copyTimer = useRef<number | undefined>(undefined);
  const [flagImgFailed, setFlagImgFailed] = useState(false);
  useEffect(() => { setFlagImgFailed(false); }, [details.countryFlagSvg]);
  // Live clock in the result's timezone (ticks every second).
  const [clockNow, setClockNow] = useState(() => new Date());
  useEffect(() => {
    const id = window.setInterval(() => setClockNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);
  const liveLocalTime = (() => {
    try {
      if (!details.timezone.id) return '';
      return new Intl.DateTimeFormat(lang === 'bn' ? 'bn-BD' : 'en-US', {
        timeZone: details.timezone.id,
        hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true,
      }).format(clockNow);
    } catch { return ''; }
  })();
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

  const copyToast = async (text: string, setter: (v: boolean) => void, what: string) => {
    const ok = await copyWithToast(text, `${what} ${L('copied', 'কপি হয়েছে')}`, t(lang, 'copyFailedToast'));
    if (ok) markCopied(setter); else markCopyFailed();
  };
  const handleCopyIP = () => void copyToast(details.ip, setCopiedIP, L('IP address', 'IP ঠিকানা'));

  const handleCopySummary = async () => {
    const unknown = L('Unknown', 'অজানা');
    const coords = details.latitude !== null && details.longitude !== null &&
      !(details.latitude === 0 && details.longitude === 0)
      ? `${details.latitude}, ${details.longitude}`
      : unknown;
    const place = [details.city, details.region, details.country]
      .map((v) => (v && v.trim() ? v : unknown)).join(', ');
    const summary = `${details.queriedDomain ? `${L('Queried Domain', 'খোঁজা ডোমেইন')}: ${details.queriedDomain}\n` : ''}${L('IP Address', 'IP ঠিকানা')}: ${details.ip} (${details.type})
${L('Location', 'অবস্থান')}: ${place}${details.countryCode ? ` (${details.countryCode})` : ''}
${L('Coordinates', 'স্থানাঙ্ক')}: ${coords}
ISP / ${L('Org', 'প্রতিষ্ঠান')}: ${details.connection.isp || details.connection.org || unknown}
ASN: ${details.connection.asn ? `AS${details.connection.asn}` : unknown}
${L('Timezone', 'টাইমজোন')}: ${details.timezone.id || unknown} (${details.timezone.utc || 'UTC'})
${L('Source', 'উৎস')}: ${details.source}`;
    await copyToast(summary, setCopiedSummary, L('Summary', 'সারাংশ'));
  };

  const hasSecurityThreat = details.security?.isProxy || details.security?.isVpn || details.security?.isTor;
  const securityKnown = details.security !== undefined &&
    [details.security.isProxy, details.security.isVpn, details.security.isTor].some((v) => v !== undefined);

  return (
    <div 
      id="main-ip-hero-card"
      className="glass-card relative overflow-hidden rounded-2xl bg-white border border-slate-200 p-5 sm:p-8 shadow-sm min-w-0"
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
              <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-purple-50 text-purple-700 border border-purple-200 flex items-center gap-1 min-w-0 max-w-full break-all">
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
                <h2
                  id="display-domain-name"
                  className="text-3xl sm:text-4xl md:text-5xl font-extrabold text-slate-900 font-mono tracking-tight break-all select-all"
                >
                  {displayDomain(details.queriedDomain)}
                  {displayDomain(details.queriedDomain) !== details.queriedDomain && (
                    <span className="block text-xs sm:text-sm font-semibold text-slate-500 mt-1">{details.queriedDomain}</span>
                  )}
                </h2>
                <button
                  id="copy-domain-btn"
                  onClick={() => void copyToast(details.queriedDomain || '', setCopiedDomain, L('Domain', 'ডোমেইন'))}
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
                <span className="inline-flex items-stretch overflow-hidden rounded-lg bg-blue-50 text-blue-800 border border-blue-200 font-mono text-sm font-bold min-w-0 max-w-full">
                  <span className="flex items-center gap-1.5 px-2.5 py-1 min-w-0 break-all">
                    <span className="h-2 w-2 rounded-full bg-blue-600" aria-hidden="true"></span>
                    {details.ip}
                  </span>
                  <button
                    id="copy-primary-ip-btn"
                    type="button"
                    onClick={handleCopyIP}
                    className="flex min-h-11 items-center gap-1 border-l border-blue-200 bg-white/60 px-2.5 font-sans text-[11px] font-bold text-blue-700 hover:bg-white transition-colors cursor-pointer"
                    title={L('Copy resolved IP', 'প্রাপ্ত IP কপি করুন')} aria-label={L('Copy resolved IP', 'প্রাপ্ত IP কপি করুন')}
                  >
                    {copiedIP ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedIP ? L('Copied', 'কপি হয়েছে') : L('Copy', 'কপি')}
                  </button>
                </span>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <h2
                id="display-ip-address"
                className="text-3xl sm:text-4xl md:text-5xl font-extrabold text-slate-800 font-mono tracking-tight break-all select-all"
              >
                {details.ip}
              </h2>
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
                      ? 'bg-blue-100/70 border-blue-300 text-blue-800 font-bold break-all min-w-0'
                      : 'bg-slate-50 border-slate-200 text-slate-600 break-all min-w-0'
                  }`}
                >
                  {ip}
                </span>
              ))}
            </div>
          )}

          {details.hostname && !details.queriedDomain && (
            <p className="text-sm font-mono text-slate-500 break-all min-w-0 max-w-xl">
              {isMyIP ? L('ISP domain', 'ISP ডোমেইন') : L('Host', 'হোস্ট')}: {details.hostname}
            </p>
          )}
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center gap-2 self-start md:self-center">
          <button
            id="copy-summary-btn"
            onClick={handleCopySummary}
            className="flex min-h-11 items-center gap-2 px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 transition-all cursor-pointer active:scale-95 shadow-xs hover:border-slate-300"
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
            className="flex min-h-11 items-center gap-2 px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 transition-all cursor-pointer active:scale-95 shadow-xs hover:border-slate-300 font-mono"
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
              {details.countryFlagSvg && !flagImgFailed ? (
                <img
                  src={details.countryFlagSvg}
                  alt={details.country || details.countryCode || ''}
                  className="flag-img shrink-0"
                  loading="lazy"
                  onError={() => setFlagImgFailed(true)}
                />
              ) : (
                details.countryFlag && details.countryFlag !== '🌐' ? (
                  <span className="text-xl shrink-0" role="img" aria-label={details.country}>
                    {details.countryFlag}
                  </span>
                ) : (
                  <Globe2 className="h-6 w-6 shrink-0 text-violet-600" role="img" aria-label={details.country} />
                )
              )}
              <p className="text-sm font-semibold text-slate-800 break-words" title={`${details.city || L('Unknown', 'অজানা')}, ${details.country || L('Unknown', 'অজানা')}`}>
                {details.city || L('Unknown', 'অজানা')}, {details.countryCode || details.country || L('Unknown', 'অজানা')}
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
            <p className="text-xs font-mono text-slate-500 break-words mt-0.5">
              {details.connection.asn ? `AS${details.connection.asn}` : L('ASN Unknown', 'ASN অজানা')}
              {details.connection.org && details.connection.org !== details.connection.isp
                ? ` · ${details.connection.org}` : ''}
              {details.connection.domain ? ` · ${details.connection.domain}` : ''}
            </p>
            <div className="flex flex-wrap gap-1.5 mt-2">
              {([
                [L('VPN', 'VPN'), details.security?.isVpn],
                [L('Proxy', 'Proxy'), details.security?.isProxy],
                [L('Tor', 'Tor'), details.security?.isTor],
                [L('Datacenter / Hosting', 'ডেটাসেন্টার / হোস্টিং'), details.security?.isHosting],
              ] as const).map(([label, active]) => (
                <span key={label} className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${active ? 'bg-amber-50 text-amber-700 border-amber-200' : 'bg-white text-slate-600 border-slate-200'}`}>
                  {label}: {active === undefined ? L('UNKNOWN', 'অজানা') : active ? L('YES', 'হ্যাঁ') : L('NO', 'না')}
                </span>
              ))}
            </div>
            {(details.security?.asnTypeLabel || (details.security?.signals?.length ?? 0) > 0) && (
              <p className="text-[11px] text-slate-500 break-words mt-1.5">
                {details.security?.asnTypeLabel
                  ? `${L('Network type', 'নেটওয়ার্ক ধরন')}: ${details.security.asnTypeLabel}${details.security.hostingSignalSource ? ` (${details.security.hostingSignalSource})` : ''}. `
                  : ''}
                {details.security?.signals?.join(' · ')}
                {' '}{L('Heuristic signals only — not a VPN/proxy verdict.', 'শুধু হিউরিস্টিক সংকেত — VPN/proxy রায় নয়।')}
              </p>
            )}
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
            <p className="text-xs font-mono text-slate-500 truncate mt-0.5" aria-live="off">
              {liveLocalTime
                ? `${liveLocalTime} · UTC ${details.timezone.utc || '+00:00'}`
                : details.timezone.currentTime
                  ? details.timezone.currentTime
                  : `UTC ${details.timezone.utc || '+00:00'}`}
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
              <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                {details.queriedDomain
                  ? L('Your connection latency', 'আপনার কানেকশনের লেটেন্সি')
                  : L('Edge Latency', 'Edge লেটেন্সি')}
              </span>
              <button
                type="button"
                onClick={onRetestLatency}
                disabled={isRetestingLatency}
                aria-busy={isRetestingLatency || undefined}
                className="inline-flex min-h-11 items-center gap-1.5 px-2.5 -mr-2 rounded-lg text-[11px] text-blue-700 bg-blue-50 hover:bg-blue-100 border border-blue-100 cursor-pointer font-bold disabled:opacity-70 disabled:cursor-wait"
                title={L('Retest ping latency', 'পিং লেটেন্সি আবার পরীক্ষা')}
              >
                {isRetestingLatency && (
                  <span className="h-3 w-3 border-2 border-blue-600 border-t-transparent rounded-full animate-spin" aria-hidden="true" />
                )}
                {isRetestingLatency ? L('Testing…', 'পরীক্ষা হচ্ছে…') : L('Retest', 'আবার পরীক্ষা')}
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
                <span className="text-xs text-slate-500 font-mono">{L('Unknown — retest', 'অজানা — আবার পরীক্ষা করুন')}</span>
              )}
              <span className="text-[11px] text-slate-500">
                {details.queriedDomain
                  ? L(`from your browser to Cloudflare — not ${displayDomain(details.queriedDomain)}'s speed`, `আপনার ব্রাউজার থেকে Cloudflare পর্যন্ত — ${displayDomain(details.queriedDomain)}-এর গতি নয়`)
                  : L('Cloudflare Edge', 'Cloudflare Edge')}
              </span>
            </div>
            {edgeColo && (
              <p className="text-[11px] text-slate-500 mt-1 break-words">
                {L('Cloudflare edge', 'Cloudflare edge')}: {edgeColo}
                {latencyResult.cloudflareLatency !== null ? ` · ${latencyResult.cloudflareLatency} ms` : ''}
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
