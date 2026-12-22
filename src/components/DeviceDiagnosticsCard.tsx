import { useEffect, useState } from 'react';
import { 
  Laptop, 
  Monitor, 
  Wifi, 
  Globe2, 
  Layers, 
  CheckCircle2, 
  Sliders 
} from 'lucide-react';
import { ClientDeviceInfo } from '../types';
import { pick, type Lang } from '../i18n';

interface DeviceDiagnosticsCardProps {
  deviceInfo: ClientDeviceInfo;
  lang?: Lang;
}

export function DeviceDiagnosticsCard({ deviceInfo, lang = 'en' }: DeviceDiagnosticsCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [online, setOnline] = useState(deviceInfo.online);
  useEffect(() => {
    const update = () => setOnline(navigator.onLine !== false);
    update();
    window.addEventListener('online', update);
    window.addEventListener('offline', update);
    return () => {
      window.removeEventListener('online', update);
      window.removeEventListener('offline', update);
    };
  }, []);
  const items = [
    {
      icon: Laptop,
      label: L('Browser Client', 'ব্রাউজার ক্লায়েন্ট'),
      val: deviceInfo.browser,
      sub: deviceInfo.platform,
      iconColor: 'text-blue-600',
      iconBg: 'bg-blue-50',
    },
    {
      icon: Layers,
      label: L('Operating System', 'অপারেটিং সিস্টেম'),
      val: deviceInfo.os,
      sub: `${L('Platform', 'প্ল্যাটফর্ম')}: ${deviceInfo.platform}`,
      iconColor: 'text-indigo-600',
      iconBg: 'bg-indigo-50',
    },
    {
      icon: Monitor,
      label: L('Display Resolution', 'ডিসপ্লে রেজোলিউশন'),
      val: deviceInfo.screenResolution,
      sub: L('Screen Pixel Dimension', 'স্ক্রিন পিক্সেল মাপ'),
      iconColor: 'text-emerald-600',
      iconBg: 'bg-emerald-50',
      isMono: true,
    },
    {
      icon: Wifi,
      label: L('Connection Link', 'কানেকশন লিংক'),
      val: deviceInfo.connectionType && deviceInfo.connectionType !== 'Broadband / Cellular'
        ? deviceInfo.connectionType
        : L('Unknown', 'অজানা'),
      sub: deviceInfo.downlink ? `${L('Estimated bandwidth', 'আনুমানিক ব্যান্ডউইথ')}: ~${deviceInfo.downlink} Mbps (${L('browser estimate', 'ব্রাউজারের অনুমান')})` : L('Browser did not report connection type', 'ব্রাউজার কানেকশনের ধরন জানায়নি'),
      iconColor: 'text-amber-600',
      iconBg: 'bg-amber-50',
    },
  ];

  return (
    <div id="device-diagnostics-section" className="rounded-xl bg-white border border-slate-200 p-5 sm:p-6 shadow-sm">
      <div className="flex items-center justify-between pb-4 border-b border-slate-100">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-blue-50 text-blue-600">
            <Sliders className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base sm:text-lg font-bold text-slate-800">{L('Client Device & Browser Audit', 'ক্লায়েন্ট ডিভাইস ও ব্রাউজার অডিট')}</h2>
            <p className="text-xs text-slate-500">{L('Hardware display, browser stack, and network interface metrics', 'হার্ডওয়্যার ডিসপ্লে, ব্রাউজার স্ট্যাক ও নেটওয়ার্ক ইন্টারফেস মেট্রিক্স')}</p>
          </div>
        </div>

        <div className="flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 text-xs font-semibold">
          <CheckCircle2 className="h-3.5 w-3.5" />
          <span>{online ? L('Online', 'অনলাইন') : L('Offline', 'অফলাইন')}</span>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mt-5">
        {items.map((item, index) => {
          const Icon = item.icon;
          return (
            <div
              key={index}
              className="p-4 rounded-xl bg-slate-50/80 border border-slate-100 hover:border-slate-200 transition-all flex flex-col justify-between"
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
                <div className={`text-sm font-semibold text-slate-800 truncate ${item.isMono ? 'font-mono' : ''}`}>
                  {item.val}
                </div>
                {item.sub && (
                  <div className="text-xs text-slate-500 mt-1 truncate">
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
