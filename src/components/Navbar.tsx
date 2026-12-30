import { useEffect, useState } from 'react';
import { RefreshCw, ShieldCheck, Zap, Sun, Moon, Monitor, Settings2, Command } from 'lucide-react';
import { Logo } from './Logo';
import { pick, t, type Lang } from '../i18n';
import { APP_VERSION_LABEL } from '../version';

export type ThemeChoice = 'light' | 'dark' | 'system';

interface NavbarProps {
  currentIP?: string;
  isDetecting: boolean;
  onRefresh: () => void;
  latency?: number | null;
  theme: ThemeChoice;
  onThemeChange: (theme: ThemeChoice) => void;
  lang: Lang;
  onLangChange: (lang: Lang) => void;
  onOpenSettings?: () => void;
  onOpenPalette?: () => void;
}

export function Navbar({ currentIP, isDetecting, onRefresh, latency, theme, onThemeChange, lang, onLangChange, onOpenSettings, onOpenPalette }: NavbarProps) {
  const [online, setOnline] = useState<boolean>(() => navigator.onLine !== false);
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
  const liveLabel = online ? pick(lang, 'LIVE', 'লাইভ') : pick(lang, 'OFFLINE', 'অফলাইন');
  const livePill = online
    ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
    : 'bg-rose-50 text-rose-800 border-rose-200';
  const liveDot = online ? 'bg-emerald-600 animate-pulse' : 'bg-rose-500';
  return (
    <header id="settings-bar" className="no-print sticky top-0 z-40 w-full scroll-mt-24 border-b border-slate-200/60 bg-white/70 backdrop-blur-xl">
      <div className="max-w-[1440px] 2xl:max-w-[1680px] mx-auto px-2 sm:px-6 lg:px-10 min-h-16 py-2 flex items-center justify-between gap-1.5 sm:gap-4">
        {/* Brand logo */}
        <div className="flex items-center gap-2 sm:gap-3 min-w-0 lg:hidden">
          <Logo className="h-8 w-8 sm:h-9 sm:w-9 drop-shadow-md" />
          <div>
            <div className="flex items-center gap-2">
              <span className="font-extrabold text-slate-900 text-[15px] sm:text-lg tracking-tight whitespace-nowrap max-[380px]:hidden">Check<span className="brand-host">Host</span></span>
              <span className={`live-version-pill max-[399px]:hidden inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${livePill}`} role="status">
                <span className={`h-1.5 w-1.5 rounded-full ${liveDot}`}></span>
                {liveLabel} · {APP_VERSION_LABEL}
              </span>
            </div>
            <p className="text-xs text-slate-500 hidden sm:block">{pick(lang, 'Geolocation & Network Inspector', 'জিওলোকেশন ও নেটওয়ার্ক ইন্সপেক্টর')}</p>
          </div>
        </div>

        {/* Desktop left status (brand lives in the sidebar on lg+) */}
        <div className="hidden lg:flex items-center gap-2.5 min-w-0">
          <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold border whitespace-nowrap ${livePill}`} role="status">
            <span className={`h-1.5 w-1.5 rounded-full ${liveDot}`}></span>
            {liveLabel} · {APP_VERSION_LABEL}
          </span>
          <span className="text-xs text-slate-500 truncate">{pick(lang, 'Geolocation & Network Inspector', 'জিওলোকেশন ও নেটওয়ার্ক ইন্সপেক্টর')}</span>
        </div>

        {/* Quick status badges & actions */}
        <div className="flex flex-wrap items-center justify-end gap-1.5 sm:gap-3 min-w-0 ml-auto">
          {latency !== null && latency !== undefined && (
            <div 
              id="header-latency-badge"
              className="hidden md:flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-white/70 border border-slate-200/80 text-xs text-slate-700 font-mono shadow-xs"
              title={pick(lang, 'Your connection latency to the Cloudflare edge', 'Cloudflare edge-এ আপনার কানেকশনের লেটেন্সি')}
            >
              <Zap className="h-3.5 w-3.5 text-teal-600" />
              <span>{latency} ms</span>
            </div>
          )}

          {currentIP && (
            <div className="hidden xl:flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-white/70 border border-slate-200/80 text-xs text-slate-700 font-mono min-w-0 max-w-[19rem]">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-violet-600" />
              <span className="text-slate-500 shrink-0">{t(lang, 'current')}:</span>
              <span className="text-slate-900 font-semibold truncate" title={currentIP}>{currentIP}</span>
            </div>
          )}

          <div className="flex items-center rounded-full border border-slate-200/80 bg-white/70 p-0.5 overflow-hidden" role="group" aria-label={t(lang, 'theme')}>
            {([
              { value: 'light', Icon: Sun, label: pick(lang, 'Light', 'লাইট') },
              { value: 'dark', Icon: Moon, label: pick(lang, 'Dark', 'ডার্ক') },
              { value: 'system', Icon: Monitor, label: pick(lang, 'System', 'সিস্টেম') },
            ] as const).map(({ value, Icon, label }) => (
              <button
                key={value}
                onClick={() => onThemeChange(value)}
                title={`${t(lang, 'theme')}: ${label}`}
                aria-label={`${t(lang, 'theme')}: ${label}`}
                aria-pressed={theme === value}
                className={`h-10 w-10 grid place-items-center rounded-full cursor-pointer transition-all ${theme === value ? 'brand-gradient text-white shadow-sm' : 'text-slate-500 hover:bg-slate-100'}`}
              >
                <Icon className="h-4 w-4" />
              </button>
            ))}
          </div>

          <button
            onClick={() => onLangChange(lang === 'en' ? 'bn' : 'en')}
            title={t(lang, 'language')}
            aria-label={t(lang, 'language')}
            className="px-2 sm:px-3 min-h-10 rounded-full text-xs font-bold bg-white/70 hover:bg-white text-slate-700 border border-slate-200/80 transition-colors cursor-pointer whitespace-nowrap"
          >
            {lang === 'en' ? 'বাংলা' : 'EN'}
          </button>

          {onOpenPalette && (
            <button
              type="button"
              onClick={onOpenPalette}
              title={`${t(lang, 'commandPalette')} (Ctrl+K)`}
              aria-label={`${t(lang, 'commandPalette')} (Ctrl+K)`}
              className="max-[399px]:hidden grid h-10 w-10 place-items-center rounded-full bg-white/70 hover:bg-white text-slate-600 border border-slate-200/80 transition-colors cursor-pointer"
            >
              <Command className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
          {onOpenSettings && (
            <button
              type="button"
              onClick={onOpenSettings}
              title={t(lang, 'settings')}
              aria-label={t(lang, 'settings')}
              className="grid h-10 w-10 place-items-center rounded-full bg-white/70 hover:bg-white text-slate-600 border border-slate-200/80 transition-colors cursor-pointer"
            >
              <Settings2 className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
          <button
            id="nav-refresh-btn"
            onClick={onRefresh}
            disabled={isDetecting}
            className="flex items-center justify-center gap-2 px-2 sm:px-4 min-h-10 min-w-10 rounded-full text-xs sm:text-sm font-semibold bg-white/70 hover:bg-white active:scale-95 text-slate-700 border border-slate-200/80 transition-all cursor-pointer disabled:opacity-70 disabled:cursor-not-allowed shadow-xs hover:border-violet-300"
            title={pick(lang, 'Refresh — re-runs the current lookup', 'রিফ্রেশ — বর্তমান খোঁজটি আবার চালায়')}
            aria-label={pick(lang, 'Refresh — re-runs the current lookup', 'রিফ্রেশ — বর্তমান খোঁজটি আবার চালায়')}
          >
            <RefreshCw className={`h-4 w-4 text-violet-600 ${isDetecting ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline font-medium">{t(lang, 'refresh')}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
