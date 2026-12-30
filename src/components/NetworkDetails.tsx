import { 
  Network, 
  Server, 
  ShieldCheck, 
  ShieldAlert, 
  Globe, 
  ExternalLink, 
  Cpu, 
  Radio 
} from 'lucide-react';
import { IPDetails } from '../types';
import { pick, type Lang } from '../i18n';

interface NetworkDetailsProps {
  details: IPDetails;
  lang?: Lang;
}

export function NetworkDetails({ details, lang = 'en' }: NetworkDetailsProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const security = details.security || {};
  const isSuspicious = security.isProxy || security.isVpn || security.isTor || security.isHosting;

  const securityBadges = [
    { label: L('VPN Detected', 'VPN শনাক্ত'), active: security.isVpn },
    { label: L('Proxy Detected', 'Proxy শনাক্ত'), active: security.isProxy },
    { label: L('Tor Exit Node', 'Tor এক্সিট নোড'), active: security.isTor },
    { label: L('Datacenter / Hosting', 'ডেটাসেন্টার / হোস্টিং'), active: security.isHosting },
  ];

  return (
    <div id="network-details-section" className="rounded-xl bg-white border border-slate-200 p-5 sm:p-6 shadow-sm">
      <div className="flex items-center justify-between pb-4 border-b border-slate-100">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-blue-50 text-blue-600">
            <Network className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base sm:text-lg font-bold text-slate-800">{L('Network & Autonomous System (ASN)', 'নেটওয়ার্ক ও অটোনোমাস সিস্টেম (ASN)')}</h2>
            <p className="text-xs text-slate-500">{L('Carrier routing, ISP infrastructure, and connection analysis', 'ক্যারিয়ার রাউটিং, ISP অবকাঠামো ও কানেকশন বিশ্লেষণ')}</p>
          </div>
        </div>

        {/* ASN Radb/BGP Link if ASN is known */}
        {details.connection.asn && (
          <a
            href={`https://bgp.he.net/AS${details.connection.asn}`}
            target="_blank"
            rel="noopener noreferrer"
            className="print-link hidden sm:inline-flex min-h-10 items-center gap-1 px-3 rounded-lg bg-slate-50 hover:bg-slate-100 text-xs font-mono text-blue-600 border border-slate-200 transition-colors"
            title={L('View BGP Routing & Peering Details on Hurricane Electric', 'Hurricane Electric-এ BGP রাউটিং ও পিয়ারিং বিবরণ দেখুন')}
          >
            <span>{L('BGP Info', 'BGP তথ্য')}</span>
            <ExternalLink className="h-3 w-3" />
          </a>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mt-5">
        {/* ISP Card */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100">
          <div className="flex items-center gap-2 mb-2">
            <div className="p-1.5 rounded-md bg-blue-50 text-blue-600">
              <Radio className="h-4 w-4" />
            </div>
            <span className="text-xs font-bold uppercase tracking-wider text-slate-400">{L('ISP Provider', 'ISP প্রদানকারী')}</span>
          </div>
          <p className="text-sm font-semibold text-slate-800">
            {details.connection.isp || L('Unknown — not reported by provider', 'অজানা — প্রদানকারী জানায়নি')}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {details.connection.domain ? `${L('Domain', 'ডোমেইন')}: ${details.connection.domain}` : L('ISP domain not reported', 'ISP ডোমেইন জানানো হয়নি')}
          </p>
        </div>

        {/* Organization Card */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100">
          <div className="flex items-center gap-2 mb-2">
            <div className="p-1.5 rounded-md bg-indigo-50 text-indigo-600">
              <Server className="h-4 w-4" />
            </div>
            <span className="text-xs font-bold uppercase tracking-wider text-slate-400">{L('Organization', 'প্রতিষ্ঠান')}</span>
          </div>
          <p className="text-sm font-semibold text-slate-800">
            {details.connection.org || details.connection.isp || L('Unknown — not reported by provider', 'অজানা — প্রদানকারী জানায়নি')}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {L('Autonomous System entity', 'অটোনোমাস সিস্টেম সত্তা')}
          </p>
        </div>

        {/* ASN Card */}
        <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-100">
          <div className="flex items-center gap-2 mb-2">
            <div className="p-1.5 rounded-md bg-cyan-50 text-cyan-600">
              <Cpu className="h-4 w-4" />
            </div>
            <span className="text-xs font-bold uppercase tracking-wider text-slate-400">{L('ASN Routing', 'ASN রাউটিং')}</span>
          </div>
          <p className="text-sm font-bold text-blue-600 font-mono">
            {details.connection.asn ? `AS${details.connection.asn}` : L('ASN unknown', 'ASN অজানা')}
          </p>
          <p className="text-xs text-slate-500 mt-1 truncate">
            {details.connection.org || L('Network owner not reported', 'নেটওয়ার্ক মালিক জানানো হয়নি')}
          </p>
        </div>
      </div>

      {/* Security & Privacy Diagnostics Row */}
      <div className="mt-5 p-4 rounded-xl bg-slate-50/80 border border-slate-200/80 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className={`p-2.5 rounded-lg ${isSuspicious ? 'bg-amber-50 text-amber-600' : 'bg-emerald-50 text-emerald-600'}`}>
            {isSuspicious ? <ShieldAlert className="h-5 w-5" /> : <ShieldCheck className="h-5 w-5" />}
          </div>
          <div>
            <h3 className="text-sm font-bold text-slate-800">{L('Security & Privacy Classification', 'নিরাপত্তা ও গোপনীয়তা শ্রেণিবিন্যাস')}</h3>
            <p className="text-xs text-slate-500">
              {security.isProxy || security.isVpn || security.isTor
                ? L('Traffic shows signs of proxy, VPN, or Tor privacy tunnel.', 'ট্র্যাফিকে proxy, VPN বা Tor গোপনীয়তা টানেলের লক্ষণ আছে।')
                : security.isHosting
                  ? L('This IP belongs to a datacenter / hosting facility (no proxy, VPN or Tor detected).', 'এই IP একটি ডেটাসেন্টার / হোস্টিং সুবিধার (proxy, VPN বা Tor শনাক্ত হয়নি)।')
                : securityBadges.some((b) => b.active !== undefined)
                  ? L('Connection appears to be a residential or direct ISP broadcast address.', 'কানেকশনটি আবাসিক বা সরাসরি ISP ঠিকানা মনে হচ্ছে।')
                  : L('Security classification data was not provided by the lookup API.', 'খোঁজের API নিরাপত্তা শ্রেণিবিন্যাসের ডেটা দেয়নি।')}
            </p>
          </div>
        </div>

        {(security.asnTypeLabel || (security.signals && security.signals.length > 0)) && (
          <div className="w-full sm:w-auto text-xs text-slate-600 space-y-1">
            {security.asnTypeLabel && <p><span className="font-bold">{L('Network type', 'নেটওয়ার্ক ধরন')}:</span> {security.asnTypeLabel}{security.hostingSignalSource ? ` (${security.hostingSignalSource})` : ''}</p>}
            {security.signals?.map((s: string, i: number) => <p key={i}>• {s}</p>)}
            <p className="text-slate-400">{L('Heuristic signals only — not a VPN/proxy verdict.', 'শুধু হিউরিস্টিক সংকেত — VPN/proxy রায় নয়।')}</p>
          </div>
        )}
        {/* Security badges */}
        <div className="flex flex-wrap items-center gap-2">
          {securityBadges.map((badge, idx) => (
            <span
              key={idx}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium border ${
                badge.active
                  ? 'bg-amber-50 text-amber-700 border-amber-200'
                  : 'bg-white text-slate-600 border-slate-200 shadow-xs'
              }`}
            >
              {badge.label}: {badge.active === undefined ? L('UNKNOWN', 'অজানা') : badge.active ? L('YES', 'হ্যাঁ') : L('NO', 'না')}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}
