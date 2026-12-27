import { useCallback, useEffect, useState } from 'react';
import {
  Laptop, Monitor, Wifi, Layers, CheckCircle2, WifiOff, Sliders, Cpu, MemoryStick,
  Languages, MousePointerClick,
} from 'lucide-react';
import { ClientDeviceInfo } from '../types';
import { pick, type Lang } from '../i18n';

interface DeviceDiagnosticsCardProps {
  deviceInfo: ClientDeviceInfo;
  lang?: Lang;
}

interface LiveDevice {
  online: boolean;
  viewport: string;
  screen: string;
  dpr: number;
  cores: number | null;
  memoryGb: number | null;
  language: string;
  touchPoints: number | null;
  connectionType: string | null;
  downlink: number | null;
  rtt: number | null;
  saveData: boolean | null;
}

function readLiveDevice(fallback: ClientDeviceInfo): LiveDevice {
  const nav = navigator as Navigator & {
    deviceMemory?: number;
    connection?: {
      effectiveType?: string; downlink?: number; rtt?: number; saveData?: boolean;
      addEventListener?: (type: string, fn: () => void) => void;
      removeEventListener?: (type: string, fn: () => void) => void;
    };
  };
  const conn = nav.connection;
  return {
    online: navigator.onLine !== false,
    viewport: `${window.innerWidth} × ${window.innerHeight}`,
    screen: fallback.screenResolution || `${window.screen.width} × ${window.screen.height}`,
    dpr: window.devicePixelRatio || 1,
    cores: typeof navigator.hardwareConcurrency === 'number' && navigator.hardwareConcurrency > 0
      ? navigator.hardwareConcurrency : null,
    memoryGb: typeof nav.deviceMemory === 'number' && nav.deviceMemory > 0 ? nav.deviceMemory : null,
    language: navigator.language || fallback.language || '',
    touchPoints: typeof navigator.maxTouchPoints === 'number' ? navigator.maxTouchPoints : null,
    connectionType: conn?.effectiveType || null,
    downlink: typeof conn?.downlink === 'number' ? conn.downlink : null,
    rtt: typeof conn?.rtt === 'number' ? conn.rtt : null,
    saveData: typeof conn?.saveData === 'boolean' ? conn.saveData : null,
  };
}

/** Live client diagnostics: refreshes on resize / rotate / connection
 *  change / online-offline / tab return. Anything the browser does not
 *  report is shown honestly as "Not reported", never invented. */
export function DeviceDiagnosticsCard({ deviceInfo, lang = 'en' }: DeviceDiagnosticsCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const notReported = L('Not reported by browser', 'ব্রাউজার জানায়নি');
  const [live, setLive] = useState<LiveDevice>(() => readLiveDevice(deviceInfo));

  const refresh = useCallback(() => setLive(readLiveDevice(deviceInfo)), [deviceInfo]);

  useEffect(() => {
    refresh();
    const conn = (navigator as Navigator & {
      connection?: {
        addEventListener?: (type: string, fn: () => void) => void;
        removeEventListener?: (type: string, fn: () => void) => void;
      };
    }).connection;
    const onVisible = () => { if (document.visibilityState === 'visible') refresh(); };
    window.addEventListener('online', refresh);
    window.addEventListener('offline', refresh);
    window.addEventListener('resize', refresh);
    window.addEventListener('orientationchange', refresh);
    document.addEventListener('visibilitychange', onVisible);
    conn?.addEventListener?.('change', refresh);
    return () => {
      window.removeEventListener('online', refresh);
      window.removeEventListener('offline', refresh);
      window.removeEventListener('resize', refresh);
      window.removeEventListener('orientationchange', refresh);
      document.removeEventListener('visibilitychange', onVisible);
      conn?.removeEventListener?.('change', refresh);
    };
  }, [refresh]);

  const items = [
    {
      icon: Laptop,
      label: L('Browser Client', 'ব্রাউজার ক্লায়েন্ট'),
      val: deviceInfo.browser || notReported,
      sub: deviceInfo.platform || notReported,
      iconColor: 'text-blue-600', iconBg: 'bg-blue-50',
    },
    {
      icon: Layers,
      label: L('Operating System', 'অপারেটিং সিস্টেম'),
      val: deviceInfo.os || notReported,
      sub: `${L('Platform', 'প্ল্যাটফর্ম')}: ${deviceInfo.platform || notReported}`,
      iconColor: 'text-indigo-600', iconBg: 'bg-indigo-50',
    },
    {
      icon: Monitor,
      label: L('Display & Viewport', 'ডিসপ্লে ও ভিউপোর্ট'),
      val: live.screen,
      sub: `${L('Viewport', 'ভিউপোর্ট')}: ${live.viewport} · DPR ${live.dpr}`,
      iconColor: 'text-emerald-600', iconBg: 'bg-emerald-50', isMono: true,
    },
    {
      icon: Wifi,
      label: L('Connection Link', 'কানেকশন লিংক'),
      val: live.connectionType
        ? live.connectionType.toUpperCase()
        : deviceInfo.connectionType && deviceInfo.connectionType !== 'Broadband / Cellular'
          ? deviceInfo.connectionType
          : notReported,
      sub: [
        live.downlink !== null
          ? `${L('Estimated bandwidth', 'আনুমানিক ব্যান্ডউইথ')}: ~${live.downlink} Mbps (${L('browser estimate', 'ব্রাউজারের অনুমান')})`
          : null,
        live.rtt !== null ? `RTT ~${live.rtt} ms` : null,
        live.saveData !== null
          ? `${L('Data saver', 'ডেটা সেভার')}: ${live.saveData ? L('On', 'চালু') : L('Off', 'বন্ধ')}`
          : null,
      ].filter(Boolean).join(' · ') || notReported,
      iconColor: 'text-amber-600', iconBg: 'bg-amber-50',
    },
    {
      icon: Cpu,
      label: L('CPU Cores', 'CPU কোর'),
      val: live.cores !== null ? String(live.cores) : notReported,
      sub: live.cores !== null
        ? L('Logical processors (hardwareConcurrency)', 'লজিক্যাল প্রসেসর (hardwareConcurrency)')
        : notReported,
      iconColor: 'text-cyan-600', iconBg: 'bg-cyan-50', isMono: true,
    },
    {
      icon: MemoryStick,
      label: L('Device Memory', 'ডিভাইস মেমোরি'),
      val: live.memoryGb !== null ? `~${live.memoryGb} GB` : notReported,
      sub: live.memoryGb !== null
        ? L('Approximate, browser-reported (deviceMemory)', 'আনুমানিক, ব্রাউজার-জানানো (deviceMemory)')
        : L('Only some Chromium browsers report this', 'শুধু কিছু Chromium ব্রাউজার এটি জানায়'),
      iconColor: 'text-violet-600', iconBg: 'bg-violet-50', isMono: true,
    },
    {
      icon: Languages,
      label: L('Browser Language', 'ব্রাউজারের ভাষা'),
      val: live.language || notReported,
      sub: `${L('Your timezone', 'আপনার টাইমজোন')}: ${Intl.DateTimeFormat().resolvedOptions().timeZone || notReported}`,
      iconColor: 'text-rose-600', iconBg: 'bg-rose-50', isMono: true,
    },
    {
      icon: MousePointerClick,
      label: L('Touch Points', 'টাচ পয়েন্ট'),
      val: live.touchPoints !== null ? String(live.touchPoints) : notReported,
      sub: live.touchPoints !== null && live.touchPoints > 0
        ? L('Touch-capable display', 'টাচ-সক্ষম ডিসপ্লে')
        : L('No touch reported (mouse/keyboard likely)', 'টাচ জানানো হয়নি (সম্ভবত মাউস/কীবোর্ড)'),
      iconColor: 'text-teal-600', iconBg: 'bg-teal-50', isMono: true,
    },
  ];

  return (
    <div id="device-diagnostics-section" className="rounded-xl bg-white border border-slate-200 p-5 sm:p-6 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-100">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="p-2 rounded-lg bg-blue-50 text-blue-600 shrink-0">
            <Sliders className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <h2 className="text-base sm:text-lg font-bold text-slate-800">{L('Client Device & Browser Audit', 'ক্লায়েন্ট ডিভাইস ও ব্রাউজার অডিট')}</h2>
            <p className="text-xs text-slate-500">{L('Your own device only — updates live on resize, rotate and connection change', 'শুধু আপনার নিজের ডিভাইস — রিসাইজ, ঘূর্ণন ও কানেকশন বদলে লাইভ আপডেট হয়')}</p>
          </div>
        </div>

        <div
          role="status"
          className={`flex items-center gap-1.5 px-3 py-1 rounded-full border text-xs font-semibold ${
            live.online
              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
              : 'bg-rose-50 text-rose-700 border-rose-200'
          }`}
        >
          {live.online ? <CheckCircle2 className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
          <span>{live.online ? L('Online', 'অনলাইন') : L('Offline', 'অফলাইন')}</span>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mt-5">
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
              <div className="min-w-0">
                <div className={`text-sm font-semibold text-slate-800 break-words ${item.isMono ? 'font-mono' : ''}`} title={item.val}>
                  {item.val}
                </div>
                {item.sub && (
                  <div className="text-xs text-slate-500 mt-1 break-words" title={item.sub}>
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
