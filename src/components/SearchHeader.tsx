import React, { useEffect, useRef, useState } from 'react';
import { Search, RotateCcw, Compass, History, X, Sparkles, Link2, Check, ArrowRight } from 'lucide-react';
import { pick, t, type Lang } from '../i18n';
import { SearchHistoryItem } from '../types';
import { copyWithToast } from './copyText';

interface SearchHeaderProps {
  onSearch: (query: string) => void;
  onResetMyIP: () => void;
  isLoading: boolean;
  searchHistory: SearchHistoryItem[];
  onClearHistory: () => void;
  currentQuery?: string;
  /** Attempted query whose lookup failed — shown in the input so the user
   *  can see and fix what failed (deep-link error state included). */
  failedQuery?: string;
  lang?: Lang;
  onOpenPalette?: () => void;
  onDeleteHistoryItem?: (query: string) => void;
}

const PRESETS = [
  { label: 'Google', query: 'google.com', desc: 'Domain Lookup', descBn: 'ডোমেইন খোঁজ' },
  { label: 'Cloudflare', query: '1.1.1.1', desc: 'Fast DNS', descBn: 'দ্রুত DNS' },
  { label: 'Google DNS', query: '8.8.8.8', desc: 'Global Anycast', descBn: 'গ্লোবাল Anycast' },
  { label: 'My Domain', labelBn: 'আমার ডোমেইন', query: 'ashraf-dev71.tech', desc: 'Custom Domain', descBn: 'কাস্টম ডোমেইন' },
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
  failedQuery,
  lang = 'en',
  onOpenPalette,
  onDeleteHistoryItem,
}: SearchHeaderProps) {
  const [inputVal, setInputVal] = useState('');
  const [emptyHint, setEmptyHint] = useState(false);
  const lastSyncedRef = useRef('');
  const [linkCopied, setLinkCopied] = useState(false);
  const [linkCopyFailed, setLinkCopyFailed] = useState(false);

  // Keep the input in sync when a lookup comes from a shared link / preset / history.
  useEffect(() => {
    const sync = failedQuery || currentQuery || '';
    // Never overwrite a query the user typed while a lookup was running.
    setInputVal((prev) => (prev === lastSyncedRef.current || prev === '' ? sync : prev));
    lastSyncedRef.current = sync;
  }, [currentQuery, failedQuery]);


  useEffect(() => {
    if (!linkCopied) return;
    const timer = setTimeout(() => setLinkCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [linkCopied]);

  const handleCopyShareLink = async () => {
    try {
      // Share link carries ONLY ?q= — never unrelated params/hash that the
      // user happened to land with (token re-copy risk).
      const share = new URL(window.location.href);
      share.search = '';
      share.hash = '';
      const q = (currentQuery || inputVal.trim()).slice(0, 253);
      if (q) share.searchParams.set('q', q);
      const ok = await copyWithToast(
        share.toString(),
        pick(lang, 'Share link copied', 'শেয়ার লিংক কপি হয়েছে'),
        pick(lang, 'Copy failed — browser blocked clipboard access', 'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড অ্যাক্সেস আটকে দিয়েছে'),
      );
      setLinkCopied(ok);
      setLinkCopyFailed(!ok);
      if (!ok) setTimeout(() => setLinkCopyFailed(false), 2500);
    } catch {
      setLinkCopied(false);
      setLinkCopyFailed(true);
      setTimeout(() => setLinkCopyFailed(false), 2500);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputVal.trim()) {
      setEmptyHint(true);
      document.getElementById('ip-search-input')?.focus();
      return;
    }
    setEmptyHint(false);
    lastSyncedRef.current = inputVal.trim();
    onSearch(inputVal.trim());
  };

  const handlePreset = (query: string) => {
    setEmptyHint(false);
    lastSyncedRef.current = query;
    setInputVal(query);
    onSearch(query);
  };

  return (
    <div className="no-print w-full space-y-3">
      {/* Search Input Bar */}
      <form onSubmit={handleSubmit} className="search-shell relative flex items-center w-full gap-2 rounded-[16px] border border-white/70 bg-white/85 backdrop-blur-xl p-1.5 shadow-2xl shadow-violet-500/15">
        <div className="search-input-wrap relative flex-1 min-w-0 flex items-center">
          <div className="absolute left-4 text-slate-400 pointer-events-none flex items-center">
            <Search className="h-5 w-5 text-slate-400" />
          </div>
          <input
            id="ip-search-input"
            type="text"
            value={inputVal}
            onChange={(e) => { setInputVal(e.target.value); if (e.target.value.trim()) setEmptyHint(false); }}
            placeholder={t(lang, 'searchPlaceholder')}
            aria-label={t(lang, 'searchAria')}
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            className="w-full min-w-0 pl-10 sm:pl-11 pr-11 py-3 bg-transparent text-slate-800 placeholder-slate-400 text-base rounded-[10px] border border-transparent focus:border-violet-400 focus:ring-2 focus:ring-violet-500/20 outline-none transition-all font-mono"
          />
          {inputVal && (
            <button
              type="button"
              onClick={() => setInputVal('')}
              className="absolute right-0.5 grid h-10 w-10 place-items-center rounded-lg text-slate-500 hover:text-slate-700 cursor-pointer"
              title={pick(lang, 'Clear input', 'ইনপুট মুছুন')}
              aria-label={pick(lang, 'Clear input', 'ইনপুট মুছুন')}
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={onOpenPalette}
          title={`${t(lang, 'commandPalette')} (Ctrl+K)`}
          aria-label={`${t(lang, 'commandPalette')} (Ctrl+K)`}
          className="kbd-chip hidden md:inline-flex min-h-10 items-center cursor-pointer hover:border-violet-400 hover:text-violet-700"
        >
          Ctrl K
        </button>
        <div className="flex items-center gap-2 shrink-0">
          <button
            id="search-submit-btn"
            type="submit"
            aria-disabled={!inputVal.trim()}
            className="btn-gradient px-3 sm:px-6 py-3 rounded-[12px] text-white font-bold text-sm transition-all shadow-md shadow-violet-500/30 hover:shadow-lg hover:shadow-violet-500/40 hover:-translate-y-px active:scale-95 cursor-pointer flex items-center gap-2"
          >
            {isLoading ? (
              <div className="h-4 w-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
            ) : (
              <Sparkles className="h-4 w-4 text-white" />
            )}
            <span className="inline-flex items-center gap-1.5">{t(lang, 'lookup')}<ArrowRight className="h-4 w-4" aria-hidden="true" /></span>
          </button>

          {currentQuery && !failedQuery && (
            <button
              id="copy-share-link-btn"
              type="button"
              onClick={handleCopyShareLink}
              className="px-2.5 sm:px-4 py-3 rounded-[10px] bg-teal-50 hover:bg-teal-100 text-teal-700 border border-teal-200 text-xs sm:text-sm font-semibold transition-all active:scale-95 cursor-pointer flex items-center gap-1.5"
              title={pick(lang, 'Copy a shareable link to this lookup', 'এই খোঁজের শেয়ারযোগ্য লিংক কপি করুন')}
              aria-label={pick(lang, 'Copy a shareable link to this lookup', 'এই খোঁজের শেয়ারযোগ্য লিংক কপি করুন')}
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
              aria-label={pick(lang, 'Back to my live IP address', 'আমার লাইভ IP ঠিকানায় ফিরুন')}
            >
              <RotateCcw className="h-4 w-4 text-slate-500" />
              <span className="hidden md:inline">{t(lang, 'myIp')}</span>
            </button>
          )}
        </div>
      </form>
      {emptyHint && (
        <p role="status" className="text-xs font-semibold text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
          {pick(lang, 'Type an IP address or domain first — for example google.com or 8.8.8.8.', 'আগে একটি IP ঠিকানা বা ডোমেইন লিখুন — যেমন google.com বা 8.8.8.8।')}
        </p>
      )}
      {isLoading && (
        <p role="status" className="sr-only">{pick(lang, 'Lookup running. You can type a new query and press Enter to search it instead.', 'খোঁজ চলছে। নতুন কুয়েরি লিখে Enter চাপলে সেটাই খোঁজা হবে।')}</p>
      )}

      {/* Preset Quick Chips */}
      <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 pt-1">
        <span className="text-xs font-semibold text-slate-600 uppercase tracking-wider flex items-center gap-1 mr-1">
          <Compass className="h-3.5 w-3.5 text-violet-600" />
          {pick(lang, 'Presets:', 'প্রিসেট:')}
        </span>
        {PRESETS.map((preset) => (
          <button
            key={preset.query}
            id={`preset-btn-${preset.query.replace(/[:.]/g, '-')}`}
            onClick={() => handlePreset(preset.query)}
            className="text-xs px-3 min-h-10 rounded-full bg-white/80 hover:bg-white text-slate-700 hover:text-violet-700 hover:border-violet-300 border border-slate-200/80 shadow-xs transition-all cursor-pointer flex items-center gap-1.5"
            title={`${lang === 'bn' && 'labelBn' in preset ? preset.labelBn : preset.label} - ${lang === 'bn' ? preset.descBn : preset.desc}`}
          >
            <span className="font-semibold text-slate-800">{lang === 'bn' && 'labelBn' in preset ? preset.labelBn : preset.label}</span>
            <span className="text-[11px] font-mono text-slate-600">{preset.query}</span>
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
          {searchHistory.slice(0, 10).map((item, idx) => (
            <span
              key={`${String(item.query).slice(0, 253)}-${idx}`}
              className="inline-flex min-h-10 items-center gap-0.5 pl-2.5 pr-1 rounded-full bg-white/80 hover:bg-white text-slate-700 border border-slate-200/80 shadow-xs font-mono text-[11px] max-w-full"
            >
              <button
                type="button"
                onClick={() => handlePreset(String(item.query).slice(0, 253))}
                className="inline-flex min-h-10 items-center gap-1 cursor-pointer hover:text-violet-700 min-w-0"
                title={String(item.query).slice(0, 253)}
              >
                <span className="truncate">{String(item.query).slice(0, 253)}</span>
                {item.location && <span className="text-slate-500 text-[10px] truncate">({String(item.location).slice(0, 80)})</span>}
              </button>
              {onDeleteHistoryItem && (
                <button
                  type="button"
                  onClick={() => onDeleteHistoryItem(String(item.query))}
                  aria-label={`${pick(lang, 'Remove from history', 'ইতিহাস থেকে মুছুন')}: ${String(item.query).slice(0, 253)}`}
                  title={pick(lang, 'Remove from history', 'ইতিহাস থেকে মুছুন')}
                  className="grid h-8 w-8 shrink-0 place-items-center rounded-full text-slate-400 hover:text-rose-700 hover:bg-rose-50 cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
            </span>
          ))}
          <button
            id="clear-history-btn"
            onClick={onClearHistory}
            className="inline-flex min-h-10 items-center px-2 text-[11px] font-semibold text-slate-600 hover:text-rose-700 transition-colors cursor-pointer ml-auto"
          >
            {pick(lang, 'Clear history', 'ইতিহাস মুছুন')}
          </button>
        </div>
      )}
    </div>
  );
}
