import { useState } from 'react';
import { 
  Cloud, 
  Zap, 
  Activity, 
  Server, 
  Lock, 
  Shield, 
  RefreshCw, 
  CheckCircle2, 
  ArrowUpRight 
} from 'lucide-react';
import { CloudflareTrace, LatencyTestResult } from '../types';
import { pick, type Lang } from '../i18n';

interface CloudflareEdgeCardProps {
  trace: CloudflareTrace | null;
  latency: LatencyTestResult;
  onRetest: () => void;
  isRetesting: boolean;
  lang?: Lang;
}

export function CloudflareEdgeCard({
  trace,
  latency,
  onRetest,
  isRetesting,
  lang = 'en',
}: CloudflareEdgeCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const cfLatency = latency.cloudflareLatency;
  const googleLatency = latency.googleLatency;

  const getLatencyQuality = (ms: number | null) => {
    if (ms === null) return { label: L('Unknown', 'অজানা'), color: 'text-slate-500', bg: 'bg-slate-100 border-slate-200' };
    if (ms < 35) return { label: L('Ultra Fast', 'অতি দ্রুত'), color: 'text-emerald-700', bg: 'bg-emerald-50 border-emerald-200' };
    if (ms < 85) return { label: L('Good', 'ভালো'), color: 'text-blue-700', bg: 'bg-blue-50 border-blue-200' };
    if (ms < 160) return { label: L('Moderate', 'মাঝারি'), color: 'text-amber-700', bg: 'bg-amber-50 border-amber-200' };
    return { label: L('High Latency', 'বেশি লেটেন্সি'), color: 'text-rose-700', bg: 'bg-rose-50 border-rose-200' };
  };

  const cfQuality = getLatencyQuality(cfLatency);
  const googleQuality = getLatencyQuality(googleLatency);

  return (
    <div id="cloudflare-edge-card" className="rounded-xl bg-white border border-slate-200 p-5 sm:p-6 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-100">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-orange-50 text-orange-600">
            <Cloud className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base sm:text-lg font-bold text-slate-800">{L('Cloudflare Edge & Latency', 'Cloudflare Edge ও লেটেন্সি')}</h2>
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-orange-50 text-orange-700 border border-orange-200">
                {L('CDN-CGI Trace', 'CDN-CGI ট্রেস')}
              </span>
            </div>
            <p className="text-xs text-slate-500">{L('Direct edge server diagnostics, TLS negotiation, and live ping', 'সরাসরি edge সার্ভার ডায়াগনস্টিক্স, TLS নেগোসিয়েশন ও লাইভ পিং')}</p>
          </div>
        </div>

        <button
          id="retest-latency-btn"
          onClick={onRetest}
          disabled={isRetesting}
          className="inline-flex min-h-10 items-center gap-1.5 px-3 rounded-lg bg-slate-50 hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-200 transition-all cursor-pointer active:scale-95 disabled:opacity-50"
          title={L('Retest ping to edge nodes', 'edge নোডে পিং আবার পরীক্ষা')}
        >
          <RefreshCw className={`h-3.5 w-3.5 text-blue-600 ${isRetesting ? 'animate-spin' : ''}`} />
          <span>{isRetesting ? L('Testing...', 'পরীক্ষা হচ্ছে...') : L('Retest Ping', 'পিং আবার পরীক্ষা')}</span>
        </button>
      </div>

      <p className="mt-4 flex items-start gap-2 rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] font-medium text-sky-900" role="note">
        <Activity className="h-3.5 w-3.5 mt-0.5 shrink-0 text-sky-700" aria-hidden="true" />
        {L('This measures your own browser connection to Cloudflare/Google — on a domain page it is not the domain\'s server speed.', 'এটি Cloudflare/Google-এ আপনার নিজের ব্রাউজার কানেকশন মাপে — ডোমেইন পেজে এটি ডোমেইনের সার্ভারের গতি নয়।')}
      </p>

      {/* Latency Gauges Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-5">
        {/* Cloudflare 1.1.1.1 Ping */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-orange-500"></span>
              <span className="text-xs font-semibold text-slate-700">Cloudflare Edge (1.1.1.1)</span>
            </div>
            <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${cfQuality.bg} ${cfQuality.color}`}>
              {cfQuality.label}
            </span>
          </div>

          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold font-mono text-slate-800">
              {cfLatency !== null ? cfLatency : '—'}
            </span>
            <span className="text-sm font-semibold text-slate-400 font-mono">ms</span>
          </div>

          {/* Progress bar visual */}
          <div className="w-full bg-slate-200 rounded-full h-1.5 mt-3 overflow-hidden">
            <div
              className={`h-1.5 rounded-full transition-all duration-500 ${
                cfLatency === null
                  ? 'w-0'
                  : cfLatency < 35
                  ? 'bg-emerald-500 w-1/4'
                  : cfLatency < 85
                  ? 'bg-blue-600 w-1/2'
                  : cfLatency < 160
                  ? 'bg-amber-500 w-3/4'
                  : 'bg-rose-500 w-full'
              }`}
            />
          </div>
          <p className="text-[11px] text-slate-500 mt-2">
            {L('Round-trip delay to closest Cloudflare anycast node', 'নিকটতম Cloudflare anycast নোডে যাওয়া-আসার বিলম্ব')}
          </p>
        </div>

        {/* Google DNS 8.8.8.8 Ping */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-blue-500"></span>
              <span className="text-xs font-semibold text-slate-700">{L('Google Public DNS (8.8.8.8)', 'Google পাবলিক DNS (8.8.8.8)')}</span>
            </div>
            <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${googleQuality.bg} ${googleQuality.color}`}>
              {googleQuality.label}
            </span>
          </div>

          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold font-mono text-slate-800">
              {googleLatency !== null ? googleLatency : '—'}
            </span>
            <span className="text-sm font-semibold text-slate-400 font-mono">ms</span>
          </div>

          <div className="w-full bg-slate-200 rounded-full h-1.5 mt-3 overflow-hidden">
            <div
              className={`h-1.5 rounded-full transition-all duration-500 ${
                googleLatency === null
                  ? 'w-0'
                  : googleLatency < 35
                  ? 'bg-emerald-500 w-1/4'
                  : googleLatency < 85
                  ? 'bg-blue-600 w-1/2'
                  : googleLatency < 160
                  ? 'bg-amber-500 w-3/4'
                  : 'bg-rose-500 w-full'
              }`}
            />
          </div>
          <p className="text-[11px] text-slate-500 mt-2">
            {L('Round-trip delay to Google global DNS infrastructure', 'Google গ্লোবাল DNS অবকাঠামোতে যাওয়া-আসার বিলম্ব')}
          </p>
        </div>
      </div>

      {/* Cloudflare Trace Parameters */}
      {trace && (
        <div className="mt-5 pt-4 border-t border-slate-100">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3 flex items-center gap-1.5">
            <Server className="h-3.5 w-3.5 text-orange-500" />
            {L('Edge Trace Metadata', 'Edge ট্রেস মেটাডেটা')}
          </h3>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
            {/* Datacenter Colo */}
            <div className="p-3 rounded-xl bg-slate-50/80 border border-slate-100">
              <span className="text-[10px] uppercase font-bold text-slate-400 block">{L('Datacenter (Colo)', 'ডেটাসেন্টার (Colo)')}</span>
              <span className="text-sm font-bold font-mono text-slate-800 block mt-0.5">
                {trace.colo || L('Unknown', 'অজানা')}
              </span>
              <span className="text-[10px] text-slate-500 truncate block mt-0.5" title={trace.coloCity}>
                {trace.coloCity || L('City not reported', 'শহর জানানো হয়নি')}
              </span>
            </div>

            {/* HTTP Protocol */}
            <div className="p-3 rounded-xl bg-slate-50/80 border border-slate-100">
              <span className="text-[10px] uppercase font-bold text-slate-400 block">{L('HTTP Protocol', 'HTTP প্রোটোকল')}</span>
              <span className="text-sm font-bold font-mono text-emerald-600 block mt-0.5">
                {trace.http || '—'}
              </span>
              <span className="text-[10px] text-slate-600 block mt-0.5">
                {`${L('Scheme', 'স্কিম')}: ${trace.visit_scheme?.toUpperCase() || L('Unknown', 'অজানা')}`}
              </span>
            </div>

            {/* TLS Version */}
            <div className="p-3 rounded-xl bg-slate-50/80 border border-slate-100">
              <span className="text-[10px] uppercase font-bold text-slate-400 block">{L('TLS Version', 'TLS সংস্করণ')}</span>
              <span className="text-sm font-bold font-mono text-indigo-600 block mt-0.5">
                {trace.tlsVersion || trace.tls || '—'}
              </span>
              <span className="text-[10px] text-slate-500 block mt-0.5">
                {L('Encrypted connection (version, not cipher)', 'এনক্রিপ্ট করা সংযোগ (সংস্করণ, সাইফার নয়)')}
              </span>
            </div>

            {/* SNI */}
            <div className="p-3 rounded-xl bg-slate-50/80 border border-slate-100">
              <span className="text-[10px] uppercase font-bold text-slate-400 block">{L('SNI Status', 'SNI অবস্থা')}</span>
              <span className="text-sm font-bold font-mono text-slate-800 block mt-0.5">
                {trace.sni === 'plaintext' && lang === 'bn' ? 'খোলা (plaintext)' : trace.sni || '—'}
              </span>
              <span className="text-[10px] text-slate-600 block mt-0.5">
                {trace.sni === 'plaintext'
                  ? L('Server Name Indication sent in clear', 'সার্ভারের নাম (SNI) খোলা পাঠানো হয়েছে')
                  : L('Server Name Indication', 'সার্ভারের নাম নির্দেশক (SNI)')}
              </span>
            </div>

            {/* Cloudflare WARP */}
            <div className="p-3 rounded-xl bg-slate-50/80 border border-slate-100">
              <span className="text-[10px] uppercase font-bold text-slate-400 block">{L('WARP Tunnel', 'WARP টানেল')}</span>
              <span className={`text-sm font-bold font-mono block mt-0.5 ${trace.warp === 'on' ? 'text-blue-600' : 'text-slate-500'}`}>
                {trace.warp === 'on' ? L('Active (ON)', 'সক্রিয় (ON)') : trace.warp === 'off' ? L('Disabled (OFF)', 'নিষ্ক্রিয় (OFF)') : trace.warp || L('Unknown', 'অজানা')}
              </span>
              <span className="text-[10px] text-slate-500 block mt-0.5">
                {L('Zero Trust Client', 'জিরো ট্রাস্ট ক্লায়েন্ট')}
              </span>
            </div>

            {/* Edge Location */}
            <div className="p-3 rounded-xl bg-slate-50/80 border border-slate-100">
              <span className="text-[10px] uppercase font-bold text-slate-400 block">{L('Edge Region', 'Edge অঞ্চল')}</span>
              <span className="text-sm font-bold font-mono text-slate-800 block mt-0.5">
                {trace.loc || L('Unknown', 'অজানা')}
              </span>
              <span className="text-[10px] text-slate-500 block mt-0.5">
                {L('Country Geo', 'দেশের অবস্থান')}
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
