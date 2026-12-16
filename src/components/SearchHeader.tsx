import React, { useEffect, useState } from 'react';
import { Search, RotateCcw, Compass, History, X, Sparkles, Link2, Check } from 'lucide-react';
import { buildShareUrl } from '../services/proLogic';
import { pick, t, type Lang } from '../i18n';
import { SearchHistoryItem } from '../types';

interface SearchHeaderProps {
  onSearch: (query: string) => void;
  onResetMyIP: () => void;
  isLoading: boolean;
  searchHistory: SearchHistoryItem[];
  onClearHistory: () => void;
  currentQuery?: string;
  lang?: Lang;
}

const PRESETS = [
  { label: 'Google', query: 'google.com', desc: 'Domain Lookup', descBn: 'ডোমেইন খোঁজ' },
  { label: 'Cloudflare', query: '1.1.1.1', desc: 'Fast DNS', descBn: 'দ্রুত DNS' },
  { label: 'Google DNS', query: '8.8.8.8', desc: 'Global Anycast', descBn: 'গ্লোবাল Anycast' },
  { label: 'My Domain', query: 'bdhyperashraf71.me', desc: 'Custom Domain', descBn: 'কাস্টম ডোমেইন' },
  { label: 'Cloudflare Edge', query: 'cloudflare.com', desc: 'Domain Lookup', descBn: 'ডোমেইন খোঁজ' },
  { label: 'Quad9', query: '9.9.9.9', desc: 'Secured Anycast', descBn: 'নিরাপদ Anycast' },
];

export function SearchHeader({
  onSearch,
  onResetMyIP,
  isLoading,
  searchHistory,
  onClearHistory,
  currentQuery,
  lang = 'en',
}: SearchHeaderProps) {
  const [inputVal, setInputVal] = useState('');
  const [linkCopied, setLinkCopied] = useState(false);
  const [linkCopyFailed, setLinkCopyFailed] = useState(false);

  // Keep the input in sync when a lookup comes from a shared link / preset / history.
  useEffect(() => {
    setInputVal(currentQuery || '');
  }, [currentQuery]);

  // Ctrl/Cmd+K focuses the command search from anywhere.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        const input = document.getElementById('ip-search-input');
        input?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        (input as HTMLInputElement | null)?.focus();
        (input as HTMLInputElement | null)?.select();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (!linkCopied) return;
    const timer = setTimeout(() => setLinkCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [linkCopied]);

  const handleCopyShareLink = async () => {
    try {
      await navigator.clipboard.writeText(buildShareUrl(window.location.href, currentQuery || inputVal.trim()));
      setLinkCopied(true);
      setLinkCopyFailed(false);
    } catch {
      setLinkCopied(false);
      setLinkCopyFailed(true);
      setTimeout(() => setLinkCopyFailed(false), 2500);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputVal.trim()) return;
    onSearch(inputVal.trim());
  };

  const handlePreset = (query: string) => {
    setInputVal(query);
    onSearch(query);
  };

  return (
    <div className="no-print w-full space-y-3">
      {/* Search Input Bar */}
      <form onSubmit={handleSubmit} className="search-shell relative flex items-center w-full gap-2 rounded-[16px] border border-white/70 bg-white/85 backdrop-blur-xl p-1.5 shadow-2xl shadow-violet-500/15">
        <div className="relative flex-1 min-w-0 flex items-center">
          <div className="absolute left-4 text-slate-400 pointer-events-none flex items-center">
            <Search className="h-5 w-5 text-slate-400" />
          </div>
          <input
            id="ip-search-input"
            type="text"
            value={inputVal}
            onChange={(e) => setInputVal(e.target.value)}
            placeholder={t(lang, 'searchPlaceholder')}
            aria-label={t(lang, 'searchPlaceholder')}
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            className="w-full min-w-0 pl-10 sm:pl-11 pr-9 sm:pr-10 py-3 bg-transparent text-slate-800 placeholder-slate-400 text-sm sm:text-base rounded-[10px] border border-transparent focus:border-violet-400 focus:ring-2 focus:ring-violet-500/20 outline-none transition-all font-mono"
          />
          {inputVal && (
            <button
              type="button"
              onClick={() => setInputVal('')}
              className="absolute right-2 text-slate-400 hover:text-slate-600 p-1 cursor-pointer"
              title={pick(lang, 'Clear input', 'ইনপুট মুছুন')}
              aria-label={pick(lang, 'Clear input', 'ইনপুট মুছুন')}
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        <kbd className="kbd-chip hidden md:inline-flex" aria-hidden="true">Ctrl K</kbd>
        <div className="flex items-center gap-2 shrink-0">
          <button
            id="search-submit-btn"
            type="submit"
            disabled={isLoading || !inputVal.trim()}
            className="btn-gradient px-3 sm:px-6 py-3 rounded-[12px] text-white font-bold text-sm transition-all shadow-md shadow-violet-500/30 hover:shadow-lg hover:shadow-violet-500/40 hover:-translate-y-px active:scale-95 disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer flex items-center gap-2"
          >
            {isLoading ? (
              <div className="h-4 w-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
            ) : (
              <Sparkles className="h-4 w-4 text-white" />
            )}
            <span className="hidden sm:inline">{t(lang, 'lookup')} →</span>
          </button>

          {currentQuery && (
            <button
              id="copy-share-link-btn"
              type="button"
              onClick={handleCopyShareLink}
              className="px-2.5 sm:px-4 py-3 rounded-[10px] bg-teal-50 hover:bg-teal-100 text-teal-700 border border-teal-200 text-xs sm:text-sm font-semibold transition-all active:scale-95 cursor-pointer flex items-center gap-1.5"
              title={pick(lang, 'Copy a shareable link to this lookup', 'এই খোঁজের শেয়ারযোগ্য লিংক কপি করুন')}
            >
              {linkCopied ? <Check className="h-4 w-4 text-emerald-600" /> : <Link2 className="h-4 w-4 text-emerald-600" />}
              <span className="hidden md:inline">{linkCopyFailed ? pick(lang, 'Copy failed', 'কপি ব্যর্থ') : linkCopied ? t(lang, 'copied') : t(lang, 'share')}</span>
            </button>
          )}

          {currentQuery && (
            <button
              id="reset-my-ip-btn"
              type="button"
              onClick={() => {
                setInputVal('');
                onResetMyIP();
              }}
              className="px-2.5 sm:px-4 py-3 rounded-[10px] bg-slate-100 hover:bg-slate-200 text-slate-700 border border-slate-200 text-xs sm:text-sm font-semibold transition-all active:scale-95 cursor-pointer flex items-center gap-1.5"
              title={pick(lang, 'Back to my live IP address', 'আমার লাইভ IP ঠিকানায় ফিরুন')}
            >
              <RotateCcw className="h-4 w-4 text-slate-500" />
              <span className="hidden md:inline">{t(lang, 'myIp')}</span>
            </button>
          )}
        </div>
      </form>

      {/* Preset Quick Chips */}
      <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 pt-1">
        <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider flex items-center gap-1 mr-1">
          <Compass className="h-3.5 w-3.5 text-violet-600" />
          {pick(lang, 'Presets:', 'প্রিসেট:')}
        </span>
        {PRESETS.map((preset) => (
          <button
            key={preset.query}
            id={`preset-btn-${preset.query.replace(/[:.]/g, '-')}`}
            onClick={() => handlePreset(preset.query)}
            className="text-xs px-3 py-1.5 rounded-full bg-white/80 hover:bg-white text-slate-700 hover:text-violet-700 hover:border-violet-300 border border-slate-200/80 shadow-xs transition-all cursor-pointer flex items-center gap-1.5"
            title={`${preset.label} - ${lang === 'bn' ? preset.descBn : preset.desc}`}
          >
            <span className="font-semibold text-slate-800">{preset.label}</span>
            <span className="text-[11px] font-mono text-slate-500">{preset.query}</span>
          </button>
        ))}
      </div>

      {/* Recent Searches */}
      {searchHistory.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 pt-1 border-t border-slate-200 text-xs text-slate-500">
          <div className="flex items-center gap-1 text-slate-400">
            <History className="h-3.5 w-3.5 text-slate-400" />
            <span>{pick(lang, 'Recent:', 'সাম্প্রতিক:')}</span>
          </div>
          {searchHistory.slice(0, 5).map((item, idx) => (
            <button
              key={`${item.ip}-${idx}`}
              onClick={() => handlePreset(item.query)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-white/80 hover:bg-white text-slate-700 hover:text-violet-700 hover:border-violet-300 border border-slate-200/80 shadow-xs cursor-pointer font-mono text-[11px]"
            >
              <span>{item.query}</span>
              {item.location && <span className="text-slate-400 text-[10px]">({item.location})</span>}
            </button>
          ))}
          <button
            id="clear-history-btn"
            onClick={onClearHistory}
            className="text-[11px] text-slate-400 hover:text-rose-600 transition-colors cursor-pointer ml-auto"
          >
            {pick(lang, 'Clear history', 'ইতিহাস মুছুন')}
          </button>
        </div>
      )}
    </div>
  );
}
