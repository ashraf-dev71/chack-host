import { Globe2, RefreshCw, ShieldCheck, Zap, Sun, Moon, Monitor } from 'lucide-react';
import { pick, t, type Lang } from '../i18n';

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
    <header className="no-print sticky top-0 z-40 w-full border-b border-slate-200 bg-white/95 backdrop-blur-md">
      <div className="max-w-7xl mx-auto px-3 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-2 sm:gap-4">
        {/* Brand logo */}
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-lg bg-blue-600 flex items-center justify-center shadow-sm text-white">
            <Globe2 className="h-5 w-5 text-white" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-bold text-slate-800 text-base sm:text-lg tracking-tight whitespace-nowrap">IP<span className="text-blue-600">Checker</span></span>
              <span className="hidden xs:inline-flex sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200 max-[420px]:hidden">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse"></span>
                LIVE
              </span>
            </div>
            <p className="text-xs text-slate-500 hidden sm:block">{pick(lang, 'Geolocation & Network Inspector', 'জিওলোকেশন ও নেটওয়ার্ক ইন্সপেক্টর')}</p>
          </div>
        </div>

        {/* Quick status badges & actions */}
        <div className="flex items-center gap-2 sm:gap-3">
          {latency !== null && latency !== undefined && (
            <div 
              id="header-latency-badge"
              className="hidden md:flex items-center gap-1.5 px-3 py-1 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-700 font-mono shadow-xs"
              title={pick(lang, 'Cloudflare Edge latency', 'Cloudflare Edge লেটেন্সি')}
            >
              <Zap className="h-3.5 w-3.5 text-blue-600" />
              <span>{latency} ms</span>
            </div>
          )}

          {currentIP && (
            <div className="hidden lg:flex items-center gap-1.5 px-3 py-1 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-700 font-mono">
              <ShieldCheck className="h-3.5 w-3.5 text-blue-600" />
              <span className="text-slate-500">{t(lang, 'current')}:</span>
              <span className="text-slate-900 font-semibold">{currentIP}</span>
            </div>
          )}

          <div className="flex items-center rounded-lg border border-slate-200 bg-white overflow-hidden" role="group" aria-label={t(lang, 'theme')}>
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
                className={`p-2 cursor-pointer transition-colors ${theme === value ? 'bg-blue-600 text-white' : 'text-slate-500 hover:bg-slate-50'}`}
              >
                <Icon className="h-4 w-4" />
              </button>
            ))}
          </div>

          <button
            onClick={() => onLangChange(lang === 'en' ? 'bn' : 'en')}
            title={t(lang, 'language')}
            aria-label={t(lang, 'language')}
            className="px-2.5 py-2 rounded-lg text-xs font-bold bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 transition-colors cursor-pointer"
          >
            {lang === 'en' ? 'বাংলা' : 'EN'}
          </button>

          <button
            id="nav-refresh-btn"
            onClick={onRefresh}
            disabled={isDetecting}
            className="flex items-center gap-2 px-3 sm:px-4 py-2 rounded-lg text-xs sm:text-sm font-medium bg-white hover:bg-slate-50 active:scale-95 text-slate-700 border border-slate-200 transition-all cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed shadow-xs hover:border-slate-300"
            title={pick(lang, 'Refresh current IP and network status', 'বর্তমান IP ও নেটওয়ার্ক অবস্থা রিফ্রেশ করুন')}
            aria-label={pick(lang, 'Refresh current IP and network status', 'বর্তমান IP ও নেটওয়ার্ক অবস্থা রিফ্রেশ করুন')}
          >
            <RefreshCw className={`h-4 w-4 text-blue-600 ${isDetecting ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline font-medium">{t(lang, 'refresh')}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
