import { Globe2, RefreshCw, ShieldCheck, Zap, Sun, Moon, Monitor } from 'lucide-react';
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
}

export function Navbar({ currentIP, isDetecting, onRefresh, latency, theme, onThemeChange, lang, onLangChange }: NavbarProps) {
  return (
    <header id="settings-bar" className="no-print sticky top-0 z-40 w-full scroll-mt-24 border-b border-slate-200/60 bg-white/70 backdrop-blur-xl">
      <div className="max-w-[1440px] mx-auto px-2 sm:px-6 lg:px-10 min-h-16 py-2 flex items-center justify-between gap-1.5 sm:gap-4">
        {/* Brand logo */}
        <div className="flex items-center gap-2 sm:gap-3 min-w-0 lg:hidden">
          <div className="h-8 w-8 sm:h-9 sm:w-9 rounded-[10px] brand-gradient flex items-center justify-center shadow-md shadow-violet-500/30 text-white shrink-0">
            <Globe2 className="h-5 w-5 text-white" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-extrabold text-slate-900 text-[15px] sm:text-lg tracking-tight whitespace-nowrap max-[380px]:hidden">Check<span className="brand-text">Host</span></span>
              <span className="hidden xs:inline-flex sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200 max-[420px]:hidden">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse"></span>
                LIVE
              </span>
            </div>
            <p className="text-xs text-slate-500 hidden sm:block">{pick(lang, 'Geolocation & Network Inspector', 'জিওলোকেশন ও নেটওয়ার্ক ইন্সপেক্টর')}</p>
          </div>
        </div>

        {/* Desktop left status (brand lives in the sidebar on lg+) */}
        <div className="hidden lg:flex items-center gap-2.5 min-w-0">
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200 whitespace-nowrap">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse"></span>
            LIVE · {APP_VERSION_LABEL}
          </span>
          <span className="text-xs text-slate-500 truncate">{pick(lang, 'Geolocation & Network Inspector', 'জিওলোকেশন ও নেটওয়ার্ক ইন্সপেক্টর')}</span>
        </div>

        {/* Quick status badges & actions */}
        <div className="flex items-center gap-1.5 sm:gap-3 shrink-0 ml-auto">
          {latency !== null && latency !== undefined && (
            <div 
              id="header-latency-badge"
              className="hidden md:flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-white/70 border border-slate-200/80 text-xs text-slate-700 font-mono shadow-xs"
              title={pick(lang, 'Cloudflare Edge latency', 'Cloudflare Edge লেটেন্সি')}
            >
              <Zap className="h-3.5 w-3.5 text-teal-600" />
              <span>{latency} ms</span>
            </div>
          )}

          {currentIP && (
            <div className="hidden lg:flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-white/70 border border-slate-200/80 text-xs text-slate-700 font-mono">
              <ShieldCheck className="h-3.5 w-3.5 text-violet-600" />
              <span className="text-slate-500">{t(lang, 'current')}:</span>
              <span className="text-slate-900 font-semibold">{currentIP}</span>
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

          <button
            id="nav-refresh-btn"
            onClick={onRefresh}
            disabled={isDetecting}
            className="flex items-center justify-center gap-2 px-2 sm:px-4 min-h-10 min-w-10 rounded-full text-xs sm:text-sm font-semibold bg-white/70 hover:bg-white active:scale-95 text-slate-700 border border-slate-200/80 transition-all cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed shadow-xs hover:border-violet-300"
            title={pick(lang, 'Refresh current IP and network status', 'বর্তমান IP ও নেটওয়ার্ক অবস্থা রিফ্রেশ করুন')}
            aria-label={pick(lang, 'Refresh current IP and network status', 'বর্তমান IP ও নেটওয়ার্ক অবস্থা রিফ্রেশ করুন')}
          >
            <RefreshCw className={`h-4 w-4 text-violet-600 ${isDetecting ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline font-medium">{t(lang, 'refresh')}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
