import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  BellRing,
  CalendarClock,
  Check,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Square,
  Star,
  Trash2,
} from 'lucide-react';
import { displayDomain, formatNumber, pick, type Lang } from '../i18n';
import { fetchIPDetails, sanitizeInput } from '../services/ipService';
import { fetchRdap, fetchSslInfo } from '../services/proService';
import {
  addToWatchlist,
  expiryWarning,
  listWatchlist,
  normalizeWatchQuery,
  removeFromWatchlist,
  statusForEntry,
  updateWatchlistEntry,
  worstDays,
  type WatchlistEntry,
} from '../services/watchlist';

interface WatchlistCardProps {
  lang?: Lang;
  /** Open a full lookup for a watched host (coordinator wires this to search). */
  onLookup: (query: string) => void;
  /** Host currently shown in the app, offered as one-tap "star this". */
  currentQuery?: string;
}

export default function WatchlistCard({
  lang = 'en',
  onLookup,
  currentQuery,
}: WatchlistCardProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [entries, setEntries] = useState<WatchlistEntry[]>(() => listWatchlist());
  const [input, setInput] = useState('');
  const [checking, setChecking] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);
  const stopRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    setEntries(listWatchlist());
    return () => {
      mountedRef.current = false;
      stopRef.current = true;
      window.clearTimeout(toastTimer.current);
    };
  }, []);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 3200);
  }, []);

  const current = normalizeWatchQuery(currentQuery ?? '');
  const currentWatched = Boolean(current) && entries.some((e) => e.query === current);
  const busy = checking !== null;

  const addQuery = (raw: string) => {
    const q = normalizeWatchQuery(raw);
    const parsed = sanitizeInput(q);
    if (!q || (!parsed.isIP && !parsed.isDomain)) {
      showToast(L('Enter a valid domain or IP to watch.', 'নজর রাখতে সঠিক ডোমেইন বা IP দিন।'));
      return false;
    }
    if (entries.some((e) => e.query === q)) {
      showToast(L(`"${displayDomain(q)}" is already on your watchlist.`,
        `"${displayDomain(q)}" ইতিমধ্যে আপনার ওয়াচলিস্টে আছে।`));
      return false;
    }
    setEntries(addToWatchlist(q));
    showToast(L(`Watching ${displayDomain(q)}.`, `${displayDomain(q)}-এ নজর রাখা হচ্ছে।`));
    return true;
  };

  const onAddSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (addQuery(input)) setInput('');
  };

  const toggleCurrent = () => {
    if (!current) return;
    if (currentWatched) {
      setEntries(removeFromWatchlist(current));
      showToast(L(`Removed ${displayDomain(current)} from watchlist.`,
        `${displayDomain(current)} ওয়াচলিস্ট থেকে সরানো হয়েছে।`));
    } else {
      addQuery(current);
    }
  };

  const remove = (query: string) => {
    setEntries(removeFromWatchlist(query));
    showToast(L(`Removed ${displayDomain(query)}.`, `${displayDomain(query)} সরানো হয়েছে।`));
  };

  /**
   * Recheck one entry with the existing free/no-key services.
   * Each source is defensive: a failed RDAP/SSL fetch leaves that day
   * count null (Unknown) — it is never filled with a guessed value.
   * Returns true when the host itself answered.
   */
  const recheckOne = async (entry: WatchlistEntry): Promise<boolean> => {
    const parsed = sanitizeInput(entry.query);
    const target = parsed.clean || entry.query;
    let ip: string | undefined;
    let expiryDays: number | null = null;
    let sslDays: number | null = null;
    let answered = false;
    try {
      const details = await fetchIPDetails(target);
      ip = details.ip;
      answered = true;
    } catch {
      answered = false;
    }
    if (answered && parsed.isDomain) {
      const [rdap, ssl] = await Promise.allSettled([
        fetchRdap(target, false),
        fetchSslInfo(target),
      ]);
      if (rdap.status === 'fulfilled') expiryDays = rdap.value.daysToExpiry ?? null;
      if (ssl.status === 'fulfilled') sslDays = ssl.value.daysRemaining;
    } else if (answered && parsed.isIP) {
      try {
        const rdap = await fetchRdap(target, true);
        expiryDays = rdap.daysToExpiry ?? null;
      } catch {
        expiryDays = null; // unknown, not "no expiry"
      }
    }
    const patch: Partial<WatchlistEntry> = {
      lastChecked: Date.now(),
      status: answered ? 'unknown' : 'error',
      expiryDays: answered ? expiryDays : entry.expiryDays ?? null,
      sslDays: answered ? sslDays : entry.sslDays ?? null,
    };
    if (ip) patch.ip = ip;
    const next = updateWatchlistEntry(entry.query, patch);
    if (mountedRef.current) {
      // Status shown is derived from the fresh day counts.
      setEntries(next.map((e) => ({ ...e, status: statusForEntry(e) })));
    }
    return answered;
  };

  const recheckAll = async () => {
    if (busy || entries.length === 0) return;
    stopRef.current = false;
    let ok = 0;
    let failed = 0;
    // Sequential on purpose: free RDAP/CT endpoints rate-limit bursts.
    for (const entry of [...entries]) {
      if (stopRef.current || !mountedRef.current) break;
      setChecking(entry.query);
      const answered = await recheckOne(entry);
      if (answered) ok++;
      else failed++;
    }
    if (!mountedRef.current) return;
    setChecking(null);
    showToast(
      stopRef.current
        ? L(`Recheck stopped — ${formatNumber(lang, ok)} checked, ${formatNumber(lang, failed)} failed.`,
            `পুনঃপরীক্ষা থামানো হয়েছে — ${formatNumber(lang, ok)}টি চেক হয়েছে, ${formatNumber(lang, failed)}টি ব্যর্থ।`)
        : failed
          ? L(`Recheck done: ${formatNumber(lang, ok)} answered, ${formatNumber(lang, failed)} failed (kept as Unknown/error, not guessed).`,
              `পুনঃপরীক্ষা শেষ: ${formatNumber(lang, ok)}টি সাড়া দিয়েছে, ${formatNumber(lang, failed)}টি ব্যর্থ (অনুমান না করে অজানা/ত্রুটি রাখা হয়েছে)।`)
          : L(`Recheck done — all ${formatNumber(lang, ok)} host(s) answered.`,
              `পুনঃপরীক্ষা শেষ — সব ${formatNumber(lang, ok)}টি হোস্ট সাড়া দিয়েছে।`),
    );
  };

  const daysChip = (
    label: string,
    days: number | null | undefined,
    checked: boolean,
  ) => {
    if (!checked) return null;
    const level = expiryWarning(days);
    const cls =
      level === 'expired' || level === 'critical'
        ? 'border-rose-200 bg-rose-50 text-rose-700'
        : level === 'warning'
          ? 'border-amber-200 bg-amber-50 text-amber-700'
          : level === 'ok'
            ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
            : 'border-slate-200 bg-slate-50 text-slate-500';
    const text =
      typeof days === 'number'
        ? days < 0
          ? `${label}: ${L('expired', 'মেয়াদ শেষ')} (${formatNumber(lang, Math.abs(days))} ${L('days ago', 'দিন আগে')})`
          : `${label}: ${formatNumber(lang, days)} ${L('days', 'দিন')}`
        : `${label}: ${L('Unknown', 'অজানা')}`;
    return (
      <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-bold ${cls}`}>
        {level === 'expired' || level === 'critical' || level === 'warning' ? (
          <AlertTriangle className="h-3 w-3" aria-hidden />
        ) : null}
        {text}
      </span>
    );
  };

  const warningCount = entries.filter((e) => {
    const w = worstDays(e);
    return w !== null && w <= 30;
  }).length;

  return (
    <section className="relative rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <span className="btn-gradient grid h-10 w-10 shrink-0 place-items-center rounded-xl text-white shadow-sm">
            <BellRing className="h-5 w-5" aria-hidden />
          </span>
          <div>
            <h2 className="flex flex-wrap items-center gap-2 text-base font-bold text-slate-900">
              {L('Watchlist', 'ওয়াচলিস্ট')}
              {warningCount > 0 && (
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] font-bold text-amber-700">
                  <AlertTriangle className="h-3 w-3" aria-hidden />
                  {formatNumber(lang, warningCount)}{' '}
                  {L('expiring within 30 days', '৩০ দিনের মধ্যে মেয়াদ শেষ')}
                </span>
              )}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              {L('Star hosts and recheck domain + SSL expiry. Saved only in this browser.',
                'হোস্টে স্টার দিন, ডোমেইন + SSL-এর মেয়াদ আবার চেক করুন। শুধু এই ব্রাউজারেই সেভ থাকে।')}
            </p>
          </div>
        </div>
        {entries.length > 0 &&
          (busy ? (
            <button
              type="button"
              onClick={() => {
                stopRef.current = true;
              }}
              className="inline-flex items-center gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs font-bold text-rose-700 transition hover:bg-rose-100"
            >
              <Square className="h-3.5 w-3.5" aria-hidden />
              {L('Stop', 'থামান')}
            </button>
          ) : (
            <button
              type="button"
              onClick={recheckAll}
              className="btn-gradient inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-bold text-white shadow-sm transition hover:opacity-95 active:scale-[0.98]"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden />
              {L('Recheck all', 'সব আবার চেক করুন')}
            </button>
          ))}
      </div>

      <div className="mt-4 flex flex-col gap-2 sm:flex-row">
        <form onSubmit={onAddSubmit} className="flex min-w-0 flex-1 gap-2">
          <label className="sr-only" htmlFor="watchlist-input">
            {L('Domain or IP to watch', 'নজর রাখার ডোমেইন বা IP')}
          </label>
          <input
            id="watchlist-input"
            type="text"
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={L('Add domain or IP, e.g. example.com', 'ডোমেইন বা IP যোগ করুন, যেমন example.com')}
            className="min-w-0 flex-1 rounded-xl border border-slate-300 bg-slate-50/70 px-3.5 py-2.5 text-sm text-slate-900 outline-none transition focus:border-blue-600 focus:bg-white"
          />
          <button
            type="submit"
            className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-violet-200 bg-violet-50 px-3.5 py-2.5 text-sm font-bold text-violet-700 transition hover:bg-violet-100"
          >
            <Plus className="h-4 w-4" aria-hidden />
            {L('Add', 'যোগ করুন')}
          </button>
        </form>
        {current && (
          <button
            type="button"
            onClick={toggleCurrent}
            aria-pressed={currentWatched}
            className={`inline-flex shrink-0 items-center justify-center gap-2 rounded-xl border px-3.5 py-2.5 text-sm font-bold transition ${
              currentWatched
                ? 'border-amber-300 bg-amber-50 text-amber-700 hover:bg-amber-100'
                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <Star
              className={`h-4 w-4 ${currentWatched ? 'fill-amber-400 text-amber-500' : ''}`}
              aria-hidden
            />
            {currentWatched
              ? L('Watching current', 'বর্তমানটিতে নজর রাখা হচ্ছে')
              : L('Star current host', 'বর্তমান হোস্টে স্টার দিন')}
          </button>
        )}
      </div>

      {entries.length === 0 ? (
        <div className="mt-4 rounded-xl border border-dashed border-slate-300 bg-slate-50/70 p-5 text-center">
          <Star className="mx-auto h-6 w-6 text-slate-400" aria-hidden />
          <p className="mt-2 text-sm font-bold text-slate-700">
            {L('Nothing watched yet', 'এখনো কিছুতে নজর রাখা হচ্ছে না')}
          </p>
          <p className="mx-auto mt-1 max-w-sm text-xs leading-relaxed text-slate-500">
            {L('Add a domain above, or star the host you are viewing. Recheck shows how many days are left before the domain or its SSL certificate expires — unknown stays labelled Unknown.',
              'উপরে একটি ডোমেইন যোগ করুন, অথবা যে হোস্ট দেখছেন তাতে স্টার দিন। পুনঃপরীক্ষায় ডোমেইন বা SSL সার্টিফিকেটের মেয়াদ শেষ হতে কত দিন বাকি তা দেখাবে — অজানা থাকলে অজানাই লেখা থাকবে।')}
          </p>
        </div>
      ) : (
        <ul className="mt-4 divide-y divide-slate-100 overflow-hidden rounded-xl border border-slate-200/80">
          {entries.map((entry) => {
            const status = statusForEntry(entry);
            const worst = worstDays(entry);
            const isChecking = checking === entry.query;
            const checked = entry.lastChecked !== null;
            return (
              <li
                key={entry.query}
                className={`flex flex-col gap-2 bg-white px-3.5 py-3 sm:flex-row sm:items-center sm:justify-between ${
                  worst !== null && worst <= 30 ? 'bg-amber-50/60' : ''
                }`}
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Star className="h-4 w-4 shrink-0 fill-amber-400 text-amber-500" aria-hidden />
                    <span className="truncate font-mono text-sm font-bold text-slate-900">
                      {displayDomain(entry.query)}
                    </span>
                    {entry.ip && entry.ip !== entry.query && (
                      <span className="rounded-md bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-600">
                        {entry.ip}
                      </span>
                    )}
                    {status === 'error' && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-rose-200 bg-rose-50 px-2 py-0.5 text-[11px] font-bold text-rose-700">
                        <AlertTriangle className="h-3 w-3" aria-hidden />
                        {L('Last check failed', 'শেষ চেক ব্যর্থ')}
                      </span>
                    )}
                    {status === 'ok' && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-bold text-emerald-700">
                        <ShieldCheck className="h-3 w-3" aria-hidden />
                        {L('Healthy', 'ঠিক আছে')}
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    {daysChip(L('Domain expiry', 'ডোমেইনের মেয়াদ'), entry.expiryDays, checked)}
                    {daysChip('SSL', entry.sslDays, checked)}
                    <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-500">
                      <CalendarClock className="h-3 w-3" aria-hidden />
                      {checked
                        ? `${L('Checked', 'চেক করা হয়েছে')} ${new Date(entry.lastChecked!).toLocaleString(
                            lang === 'bn' ? 'bn-BD' : undefined,
                            { dateStyle: 'medium', timeStyle: 'short' },
                          )}`
                        : L('Not checked yet — press Recheck all', 'এখনো চেক হয়নি — “সব আবার চেক করুন” চাপুন')}
                    </span>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {isChecking ? (
                    <span className="inline-flex items-center gap-1.5 rounded-lg bg-violet-50 px-2.5 py-2 text-[11px] font-bold text-violet-700">
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
                      {L('Checking…', 'চেক হচ্ছে…')}
                    </span>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onLookup(entry.query)}
                      title={L(`Look up ${displayDomain(entry.query)}`, `${displayDomain(entry.query)} অনুসন্ধান করুন`)}
                      aria-label={L(`Look up ${displayDomain(entry.query)}`, `${displayDomain(entry.query)} অনুসন্ধান করুন`)}
                      className="grid h-9 w-9 place-items-center rounded-lg border border-slate-200 bg-white text-slate-500 transition hover:bg-slate-100 hover:text-slate-800 disabled:opacity-40"
                    >
                      <Search className="h-4 w-4" aria-hidden />
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => remove(entry.query)}
                    title={L(`Remove ${displayDomain(entry.query)}`, `${displayDomain(entry.query)} সরান`)}
                    aria-label={L(`Remove ${displayDomain(entry.query)}`, `${displayDomain(entry.query)} সরান`)}
                    className="grid h-9 w-9 place-items-center rounded-lg border border-slate-200 bg-white text-slate-500 transition hover:bg-rose-50 hover:text-rose-700 disabled:opacity-40"
                  >
                    <Trash2 className="h-4 w-4" aria-hidden />
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      <p className="mt-3 flex items-start gap-1.5 text-xs leading-relaxed text-slate-500">
        <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" aria-hidden />
        {L('Warning badge appears at 30 days or less (red at 7 days or less / expired). If a lookup fails, the value stays Unknown — never guessed.',
          '৩০ দিন বা তার কম বাকি থাকলে সতর্ক ব্যাজ দেখাবে (৭ দিন বা তার কম / মেয়াদ শেষ হলে লাল)। অনুসন্ধান ব্যর্থ হলে মান অজানাই থাকবে — অনুমান করা হবে না।')}
      </p>

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="absolute bottom-4 left-1/2 z-10 max-w-[92%] -translate-x-1/2 rounded-full bg-slate-900 px-4 py-2 text-center text-xs font-bold text-white shadow-lg"
        >
          {toast}
        </div>
      )}
    </section>
  );
}
