import { useState, useEffect } from 'react';
import { 
  Globe, 
  Compass, 
  Clock, 
  Coins, 
  Phone, 
  Building2, 
  MapPinned, 
  Navigation 
} from 'lucide-react';
import { IPDetails } from '../types';
import { pick, type Lang } from '../i18n';

interface GeolocationDetailsProps {
  details: IPDetails;
  lang?: Lang;
}

export function GeolocationDetails({ details, lang = 'en' }: GeolocationDetailsProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  // Live ticking clock for timezone
  const [localTime, setLocalTime] = useState<string>('');
  const [flagImgFailed, setFlagImgFailed] = useState(false);
  useEffect(() => { setFlagImgFailed(false); }, [details.countryFlagSvg]);

  useEffect(() => {
    const updateTime = () => {
      try {
        if (details.timezone.id) {
          const now = new Date();
          const formatter = new Intl.DateTimeFormat(lang === 'bn' ? 'bn-BD' : 'en-US', {
            timeZone: details.timezone.id,
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
            hour12: true,
            weekday: 'short',
            month: 'short',
            day: 'numeric',
            year: 'numeric',
          });
          setLocalTime(formatter.format(now));
        }
      } catch {
        setLocalTime(details.timezone.currentTime || L('N/A', 'প্রযোজ্য নয়'));
      }
    };

    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, [details.timezone.id, details.timezone.currentTime, lang]);

  const items = [
    {
      icon: Globe,
      iconColor: 'text-blue-600',
      iconBg: 'bg-blue-50',
      label: L('Country & Code', 'দেশ ও কোড'),
      val: (
        <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 min-w-0">
          {details.countryFlagSvg && !flagImgFailed ? (
            <img
              src={details.countryFlagSvg}
              alt={details.country || details.countryCode || ''}
              className="flag-img shrink-0"
              loading="lazy"
              onError={() => setFlagImgFailed(true)}
            />
          ) : details.countryFlag ? (
            <span role="img" aria-label={details.country}>{details.countryFlag}</span>
          ) : null}
          <span>{details.country || L('Unknown', 'অজানা')}</span>
          {details.countryCode && (
            <span className="text-xs font-mono text-slate-500">({details.countryCode})</span>
          )}
        </span>
      ),
      sub: details.continent ? `${L('Continent', 'মহাদেশ')}: ${details.continent}` : undefined,
    },
    {
      icon: Building2,
      iconColor: 'text-indigo-600',
      iconBg: 'bg-indigo-50',
      label: L('City & Postal Code', 'শহর ও পোস্টাল কোড'),
      val: details.city || L('Unknown', 'অজানা'),
      sub: details.postal ? `${L('Postal Code', 'পোস্টাল কোড')}: ${details.postal}` : L('Postal Code: Not specified', 'পোস্টাল কোড: দেওয়া নেই'),
    },
    {
      icon: MapPinned,
      iconColor: 'text-emerald-600',
      iconBg: 'bg-emerald-50',
      label: L('Region / State', 'অঞ্চল / রাজ্য'),
      val: details.region || L('Unknown', 'অজানা'),
      sub: details.regionCode ? `${L('State Code', 'রাজ্য কোড')}: ${details.regionCode}` : undefined,
    },
    {
      icon: Clock,
      iconColor: 'text-amber-600',
      iconBg: 'bg-amber-50',
      label: L('Local Time & Zone', 'স্থানীয় সময় ও জোন'),
      val: localTime || details.timezone.id,
      sub: `${details.timezone.id} (${details.timezone.utc || 'UTC'})`,
    },
    {
      icon: Navigation,
      iconColor: 'text-purple-600',
      iconBg: 'bg-purple-50',
      label: L('Coordinates', 'স্থানাঙ্ক'),
      val: details.latitude !== null && details.longitude !== null && !(details.latitude === 0 && details.longitude === 0)
        ? `${details.latitude.toFixed(5)}, ${details.longitude.toFixed(5)}`
        : L('Unknown', 'অজানা'),
      sub: details.latitude !== null && details.longitude !== null && !(details.latitude === 0 && details.longitude === 0)
        ? `${L('Lat', 'অক্ষাংশ')}: ${details.latitude} • ${L('Lng', 'দ্রাঘিমাংশ')}: ${details.longitude}`
        : L('Coordinates not reported by provider', 'প্রদানকারী স্থানাঙ্ক জানায়নি'),
      isMono: true,
    },
    {
      icon: Phone,
      iconColor: 'text-rose-600',
      iconBg: 'bg-rose-50',
      label: L('Calling Code & Capital', 'কলিং কোড ও রাজধানী'),
      val: details.callingCode ? `+${details.callingCode}` : L('N/A', 'প্রযোজ্য নয়'),
      sub: details.capital ? `${L('Capital', 'রাজধানী')}: ${details.capital}` : undefined,
    },
    {
      icon: Coins,
      iconColor: 'text-yellow-600',
      iconBg: 'bg-yellow-50',
      label: L('Currency', 'মুদ্রা'),
      val: details.currency
        ? (details.currency.name ? `${details.currency.name} (${details.currency.code})` : details.currency.code)
        : L('N/A', 'প্রযোজ্য নয়'),
      sub: details.currency?.symbol ? `${L('Symbol', 'প্রতীক')}: ${details.currency.symbol}` : undefined,
    },
    {
      icon: Compass,
      iconColor: 'text-blue-600',
      iconBg: 'bg-blue-50',
      label: L('Continent & Area', 'মহাদেশ ও এলাকা'),
      val: details.continent || L('Unknown', 'অজানা'),
      sub: details.continentCode ? `${L('Code', 'কোড')}: ${details.continentCode}` : undefined,
    },
  ];

  return (
    <div id="geolocation-details-section" className="glass-card rounded-2xl bg-white border border-slate-200 p-5 sm:p-6 shadow-sm min-w-0">
      <div className="flex items-center gap-2.5 pb-4 border-b border-slate-100">
        <div className="p-2 rounded-lg bg-blue-50 text-blue-600">
          <Globe className="h-4 w-4" />
        </div>
        <div>
          <h2 className="text-base sm:text-lg font-bold text-slate-800">{L('Detailed Geolocation', 'বিস্তারিত জিওলোকেশন')}</h2>
          <p className="text-xs text-slate-500">{L('Comprehensive geographic and regional mapping', 'সম্পূর্ণ ভৌগোলিক ও আঞ্চলিক ম্যাপিং')}</p>
        </div>
      </div>

      {details.geoKnown === false && (
        <p role="note" className="mt-4 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 rounded-lg p-3">
          {lang === 'bn'
            ? 'জিওলোকেশন অজানা — প্রদানকারীদের কাছে পৌঁছানো যায়নি।'
            : (details.geoError || 'Geolocation unknown — providers unreachable.')}
        </p>
      )}
      <div className="grid grid-cols-1 min-[560px]:grid-cols-2 md:grid-cols-1 xl:grid-cols-2 gap-4 mt-5">
        {items.map((item, index) => {
          const Icon = item.icon;
          return (
            <div
              key={index}
              className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 hover:border-slate-200 transition-all flex flex-col justify-between min-w-0"
            >
              <div className="flex items-center gap-2.5 mb-2">
                <div className={`p-1.5 rounded-md ${item.iconBg} ${item.iconColor}`}>
                  <Icon className="h-4 w-4" />
                </div>
                <span className="text-xs font-bold uppercase tracking-wider text-slate-400">
                  {item.label}
                </span>
              </div>
              <div>
                <div className={`text-sm font-semibold text-slate-800 break-words min-w-0 ${item.isMono ? 'font-mono' : ''}`}>
                  {item.val}
                </div>
                {item.sub && (
                  <div className="text-xs text-slate-500 mt-1 break-words">
                    {item.sub}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
