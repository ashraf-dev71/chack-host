import { useState, useEffect, useCallback, useRef } from 'react';
import { Navbar, type ThemeChoice } from './components/Navbar';
import { Sidebar } from './components/Sidebar';
import { SearchHeader } from './components/SearchHeader';
import { MainIPCard } from './components/MainIPCard';
import { DomainDNSCard } from './components/DomainDNSCard';
import { lazy, Suspense } from 'react';
const InteractiveMap = lazy(() =>
  import('./components/InteractiveMap').then((m) => ({ default: m.InteractiveMap })),
);
import { GeolocationDetails } from './components/GeolocationDetails';
import { NetworkDetails } from './components/NetworkDetails';
import { CloudflareEdgeCard } from './components/CloudflareEdgeCard';
import { DeviceDiagnosticsCard } from './components/DeviceDiagnosticsCard';
import { RawJsonModal } from './components/RawJsonModal';
import { ProInsights } from './components/ProInsights';
import { CompareCard } from './components/CompareCard';
const DnsLabPage = lazy(() =>
  import('./components/DnsLabPage').then((m) => ({ default: m.DnsLabPage })),
);
import { parseSearchHistory, parseShareQuery, sanitizeInput } from './services/proLogic';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Logo } from './components/Logo';
import {
  PropagationCard, SubdomainCard, EmailScoreCard, LeakCheckCard, BulkCheckCard,
} from './components/ExtraCards';
import { displayDomain, pick, t, type Lang } from './i18n';
import { 
  fetchIPDetails, 
  fetchCloudflareTrace, 
  measureLatencies, 
  getClientDeviceInfo 
} from './services/ipService';
import { 
  IPDetails, 
  CloudflareTrace, 
  LatencyTestResult, 
  ClientDeviceInfo, 
  SearchHistoryItem 
} from './types';
import { 
  AlertCircle, 
  RefreshCw, 
  ShieldCheck, 
  Zap, 
  Check,
  Info,
  Printer,
  FlaskConical
} from 'lucide-react';

const STORAGE_KEY = 'ip_checker_recent_searches_v1';

export default function App() {
  const [myIPDetails, setMyIPDetails] = useState<IPDetails | null>(null);
  const [currentDetails, setCurrentDetails] = useState<IPDetails | null>(null);
  const [cloudflareTrace, setCloudflareTrace] = useState<CloudflareTrace | null>(null);
  const [latencyResult, setLatencyResult] = useState<LatencyTestResult>({
    cloudflareLatency: null,
    googleLatency: null,
    status: 'idle',
  });
  const [deviceInfo, setDeviceInfo] = useState<ClientDeviceInfo>(() => getClientDeviceInfo());
  // Real measured latency samples only (one per measure/retest) for the sparkline.
  const [latencySamples, setLatencySamples] = useState<number[]>([]);
  const recordLatency = useCallback((result: LatencyTestResult) => {
    setLatencyResult(result);
    const v = result.cloudflareLatency;
    if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
      setLatencySamples((prev) => [...prev, v].slice(-14));
    }
  }, []);
  
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRetestingLatency, setIsRetestingLatency] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [activeQuery, setActiveQuery] = useState<string>('');
  const [searchHistory, setSearchHistory] = useState<SearchHistoryItem[]>([]);
  const [isRawJsonOpen, setIsRawJsonOpen] = useState<boolean>(false);
  const [propagationSummary, setPropagationSummary] = useState<string>('');
  const requestSeq = useRef(0);
  const myIPRef = useRef<IPDetails | null>(null);
  const lastAttemptedQueryRef = useRef<string>('');
  // Clear-history generation: a clear invalidates history writes from
  // lookups that were already running when the user cleared.
  const historyGenRef = useRef(0);
  const [lastFailedQuery, setLastFailedQuery] = useState<string>('');
  const [theme, setTheme] = useState<ThemeChoice>(() => {
    try {
      const saved = localStorage.getItem('checkhost_theme');
      if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
    } catch { /* ignore */ }
    return 'system';
  });
  const [lang, setLang] = useState<Lang>(() => {
    try {
      const saved = localStorage.getItem('checkhost_lang');
      if (saved === 'en' || saved === 'bn') return saved;
    } catch { /* ignore */ }
    return (navigator.language || '').toLowerCase().startsWith('bn') ? 'bn' : 'en';
  });

  // Dedicated DNS Lab page: #/dns-lab (optionally ?domain=example.com).
  const parseRoute = () => {
    const hash = window.location.hash || '';
    if (!hash.startsWith('#/dns-lab')) return { page: 'dashboard' as const, domain: '' };
    const q = hash.split('?')[1] || '';
    let domain = '';
    try { domain = new URLSearchParams(q).get('domain') || ''; } catch { domain = ''; }
    if (!domain) {
      const rest = hash.replace('#/dns-lab', '').replace(/^\//, '').split('?')[0];
      try { domain = decodeURIComponent(rest); } catch { domain = rest; }
    }
    return { page: 'dns-lab' as const, domain: domain.trim().slice(0, 253) };
  };
  const [route, setRoute] = useState(parseRoute);
  useEffect(() => {
    const onHash = () => {
      setRoute(parseRoute());
      window.scrollTo({ top: 0 });
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const openDnsLab = useCallback(() => {
    const domain = currentDetails?.queriedDomain || activeQuery || '';
    window.location.hash = domain
      ? `#/dns-lab?domain=${encodeURIComponent(domain)}`
      : '#/dns-lab';
  }, [currentDetails, activeQuery]);
  const openSection = useCallback((id: string) => {
    window.location.hash = '';
    window.setTimeout(() => {
      const el = document.getElementById(id);
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      else {
        // Section not rendered yet (e.g. DNS before a domain lookup).
        document.getElementById('dashboard')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        window.setTimeout(() => document.getElementById('ip-search-input')?.focus(), 350);
      }
    }, 80);
  }, []);

  useEffect(() => {
    try { localStorage.setItem('checkhost_theme', theme); } catch { /* ignore */ }
    const apply = () => {
      const dark = theme === 'dark' ||
        (theme === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
      document.documentElement.classList.toggle('dark', dark);
    };
    apply();
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener?.('change', apply);
    return () => mq.removeEventListener?.('change', apply);
  }, [theme]);

  useEffect(() => {
    try { localStorage.setItem('checkhost_lang', lang); } catch { /* ignore */ }
    // DNS Lab content is English-only: screen readers must hear it as English
    // even when the shell language is Bangla; restore on leaving the route.
    document.documentElement.lang = route.page === 'dns-lab' ? 'en' : lang;
  }, [lang, route.page]);

  // Load search history from localStorage
  useEffect(() => {
    try {
      setSearchHistory(parseSearchHistory(localStorage.getItem(STORAGE_KEY)));
    } catch {
      setSearchHistory([]);
    }
  }, []);

  // Save search history
  const addToHistory = (query: string, ip: string, location: string) => {
    try {
      const newItem: SearchHistoryItem = {
        query: String(query).slice(0, 253),
        ip: String(ip).slice(0, 64),
        location: String(location).slice(0, 80),
        timestamp: Date.now(),
      };
      setSearchHistory((prev) => {
        const filtered = prev.filter(item => item.query.toLowerCase() !== query.toLowerCase());
        const updated = [newItem, ...filtered].slice(0, 10);
        try { localStorage.setItem(STORAGE_KEY, JSON.stringify(updated)); } catch { /* quota */ }
        return updated;
      });
    } catch {
      // ignore
    }
  };

  const handleClearHistory = () => {
    historyGenRef.current++;
    setSearchHistory([]);
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  };

  // Initial load: Fetch current client IP, Cloudflare trace, and Latency
  const loadInitialData = useCallback(async (preserveCurrent = false) => {
    const seq = preserveCurrent ? requestSeq.current : ++requestSeq.current;
    if (!preserveCurrent) setIsLoading(true);
    setError(null);

    try {
      // Fetch in parallel for maximum speed
      const [ipData, traceData, latencyData] = await Promise.allSettled([
        fetchIPDetails(),
        fetchCloudflareTrace(),
        measureLatencies(),
      ]);

      if (traceData.status === 'fulfilled' && traceData.value) {
        setCloudflareTrace(traceData.value);
      }
      if (latencyData.status === 'fulfilled') {
        recordLatency(latencyData.value);
      }
      if (ipData.status === 'fulfilled') {
        myIPRef.current = ipData.value;
        setMyIPDetails(ipData.value);
        if (!preserveCurrent && seq === requestSeq.current) {
          setCurrentDetails(ipData.value);
          setActiveQuery('');
          setLastFailedQuery('');
        }
      } else if (!preserveCurrent && seq === requestSeq.current) {
        throw new Error(ipData.reason?.message || 'Failed to detect IP address');
      }

      setDeviceInfo(getClientDeviceInfo());
    } catch (err: any) {
      if (!preserveCurrent && seq === requestSeq.current) {
        setError(err?.message || 'Could not fetch IP details. Please check your network connection.');
      }
    } finally {
      if (!preserveCurrent && seq === requestSeq.current) setIsLoading(false);
    }
  }, [recordLatency]);

  useEffect(() => {
    const sharedQuery = parseShareQuery(window.location.search);
    if (sharedQuery) {
      // Shared link (?q=host): look that host up, load my-IP data in background.
      // If the shared lookup fails, fall back to my-IP cards instead of a blank page.
      const myLoad = loadInitialData(true);
      void (async () => {
        const ok = await handleSearch(sharedQuery, { push: false });
        if (!ok) {
          await myLoad;
          if (myIPRef.current && !lastAttemptedQueryRef.current) return;
          if (myIPRef.current && sanitizeInput(lastAttemptedQueryRef.current).clean === sanitizeInput(sharedQuery).clean) {
            setCurrentDetails(myIPRef.current);
            setActiveQuery('');
          }
        }
      })();
    } else {
      loadInitialData();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadInitialData]);

  // Search target IP or Domain
  const handleSearch = async (query: string, opts?: { push?: boolean }): Promise<boolean> => {
    if (!query.trim()) return false;
    const seq = ++requestSeq.current;
    const historyGen = historyGenRef.current;
    lastAttemptedQueryRef.current = query.trim();
    setIsLoading(true);
    setError(null);
    setPropagationSummary('');

    try {
      const details = await fetchIPDetails(query.trim());
      if (seq !== requestSeq.current) return false; // a newer search/reset won
      // Store only the canonical host/IP — never a pasted URL path, query
      // string or credentials — in history and the shareable ?q= link.
      const canonical = details.queriedDomain || sanitizeInput(query).clean || details.ip;
      setCurrentDetails(details);
      setActiveQuery(canonical);
      setLastFailedQuery('');
      try {
        const url = new URL(window.location.href);
        url.search = '';
        url.hash = '';
        url.searchParams.set('q', canonical);
        // pushState: Browser Back returns to the previous lookup.
        if (opts?.push === false) window.history.replaceState(null, '', url.toString());
        else window.history.pushState(null, '', url.toString());
      } catch {
        // ignore
      }
      if (historyGen === historyGenRef.current) addToHistory(
        canonical,
        details.ip,
        `${details.city}, ${details.countryCode || details.country}`
      );
      return true;
    } catch (err: any) {
      if (seq === requestSeq.current) {
        const attempted = sanitizeInput(query).clean || query.trim().slice(0, 253);
        setLastFailedQuery(attempted);
        setError(err?.message || `Failed to lookup "${query}". Please verify the IP or domain name.`);
        // URL must name the attempted query, not the previous result's.
        try {
          const url = new URL(window.location.href);
          url.search = '';
          url.hash = '';
          url.searchParams.set('q', attempted);
          if (opts?.push === false) window.history.replaceState(null, '', url.toString());
          else window.history.pushState(null, '', url.toString());
        } catch { /* ignore */ }
      }
      return false;
    } finally {
      if (seq === requestSeq.current) setIsLoading(false);
    }
  };

  const handleSearchAndScroll = (query: string) => {
    void handleSearch(query);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  // Reset back to user's detected IP
  const handleResetMyIP = (opts?: { push?: boolean }) => {
    requestSeq.current++;
    lastAttemptedQueryRef.current = '';
    setLastFailedQuery('');
    setIsLoading(false);
    setPropagationSummary('');
    try {
      const url = new URL(window.location.href);
      url.search = '';
      url.hash = '';
      if (opts?.push === false) window.history.replaceState(null, '', url.toString());
      else window.history.pushState(null, '', url.toString());
    } catch {
      // ignore
    }
    if (myIPDetails) {
      setCurrentDetails(myIPDetails);
      setActiveQuery('');
      setError(null);
    } else {
      loadInitialData();
    }
  };

  // Browser Back/Forward: restore the lookup named in the URL instead of
  // leaving the app. DNS Lab entries are hash routes (hashchange handles).
  const navRef = useRef({ handleSearch, handleResetMyIP });
  navRef.current = { handleSearch, handleResetMyIP };
  useEffect(() => {
    const onPop = () => {
      if (window.location.hash.startsWith('#/dns-lab')) return;
      const q = parseShareQuery(window.location.search);
      if (q) void navRef.current.handleSearch(q, { push: false });
      else navRef.current.handleResetMyIP({ push: false });
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  // Retest ping latencies
  const handleRetestLatency = async () => {
    setIsRetestingLatency(true);
    try {
      const latencies = await measureLatencies();
      recordLatency(latencies);
    } catch {
      // ignore
    } finally {
      setIsRetestingLatency(false);
    }
  };

  const isShowingMyIP = !activeQuery && currentDetails?.ip === myIPDetails?.ip;

  const boundaryResetKey = currentDetails?.queriedDomain || currentDetails?.ip || activeQuery || 'initial';
  const localizeError = (message: string): string => {
    const short = (v: string) => (v.length > 80 ? `${v.slice(0, 77)}…` : v);
    if (lang !== 'bn') return short(message);
    const q = lastFailedQuery || activeQuery;
    if (/nxdomain|does not resolve|unable to resolve|no a\/aaaa/i.test(message)) {
      return q
        ? `"${short(q)}" খুঁজে পাওয়া যায়নি — ডোমেইনটির কোনো A/AAAA রেকর্ড নেই (NXDOMAIN) বা নামটি ভুল।`
        : 'ডোমেইনটি খুঁজে পাওয়া যায়নি — কোনো A/AAAA রেকর্ড নেই (NXDOMAIN) বা নামটি ভুল।';
    }
    if (/invalid|verify the ip or domain/i.test(message)) {
      return q ? `"${short(q)}" সঠিক IP বা ডোমেইন নয়। বানান দেখে আবার চেষ্টা করুন।` : 'সঠিক IP বা ডোমেইন দিন।';
    }
    if (/network|connection|fetch|timeout|unreachable/i.test(message)) {
      return 'নেটওয়ার্ক সংযোগে সমস্যা হয়েছে। কানেকশন দেখে আবার চেষ্টা করুন।';
    }
    return q ? `"${short(q)}" খোঁজা ব্যর্থ হয়েছে। আবার চেষ্টা করুন।` : 'খোঁজা ব্যর্থ হয়েছে। আবার চেষ্টা করুন।';
  };

  return (
    <div className="app-shell min-h-screen flex text-slate-900 selection:bg-violet-200 selection:text-violet-900">
      <a href="#main-content" className="skip-link">
        {pick(lang, 'Skip to main content', 'মূল বিষয়বস্তুতে যান')}
      </a>
      <ErrorBoundary lang={lang} label="sidebar" resetKeys={[route.page]}>
        <Sidebar lang={lang} route={route.page} onOpenDnsLab={openDnsLab} onOpenSection={openSection} />
      </ErrorBoundary>
      <div className="content-column flex-1 min-w-0 flex flex-col">
      {/* Top Sticky Header */}
      <ErrorBoundary lang={lang} label="navbar" resetKeys={[route.page]}>
      <Navbar
        currentIP={myIPDetails?.ip}
        isDetecting={isLoading}
        onRefresh={() => { setPropagationSummary(''); loadInitialData(); }}
        latency={latencyResult.cloudflareLatency}
        theme={theme}
        onThemeChange={setTheme}
        lang={lang}
        onLangChange={setLang}
      />
      </ErrorBoundary>

      <div id="main-content" tabIndex={-1} className="flex-1 flex flex-col outline-none">
      {/* Main Content Area */}
      {route.page === 'dns-lab' ? (
        <ErrorBoundary key={`lab-${route.domain || 'dns-lab'}`} lang={lang} label="dns-lab" resetKeys={[route.domain]}>
          <Suspense
            fallback={
              <div role="status" className="flex-1 w-full max-w-[1440px] min-h-[100dvh] mx-auto px-3 sm:px-6 lg:px-10 py-10">
                <p className="text-sm font-semibold text-slate-600">
                  {pick(lang, 'Loading DNS Lab…', 'DNS ল্যাব লোড হচ্ছে…')}
                </p>
                {/* Reserve hero + summary height so the footer does not shift
                    when the lazy Lab chunk mounts (CLS). */}
                <div className="mt-4 h-64 sm:h-72 rounded-2xl bg-white border border-slate-200 animate-pulse" aria-hidden="true" />
                <div className="mt-4 grid grid-cols-2 lg:grid-cols-4 gap-4" aria-hidden="true">
                  {[0, 1, 2, 3].map((i) => (
                    <div key={i} className="h-28 rounded-2xl bg-white border border-slate-200 animate-pulse" />
                  ))}
                </div>
                <div className="mt-4 h-96 rounded-2xl bg-white border border-slate-200 animate-pulse" aria-hidden="true" />
              </div>
            }
          >
            <DnsLabPage
              key={route.domain || 'dns-lab'}
              initialDomain={route.domain}
              fallbackDomain={currentDetails?.queriedDomain || activeQuery || ''}
              onBack={() => openSection('dashboard')}
            />
          </Suspense>
        </ErrorBoundary>
      ) : (
      <main className="flex-1 w-full max-w-[1440px] mx-auto px-3 sm:px-6 lg:px-10 py-5 sm:py-8 sm:py-8 space-y-5 sm:space-y-6">
        {/* Hero: gradient glow + big heading + search (approved prototype) */}
        <section id="dashboard" className="hero scroll-mt-24 relative overflow-hidden rounded-[22px] border border-white/60 bg-white/55 backdrop-blur-xl px-3 py-6 sm:px-8 sm:py-10 shadow-xl shadow-violet-500/5">
          <div aria-hidden="true" className="hero-glow pointer-events-none absolute inset-0" />
          <div className="relative">
            <div className="hero-copy mb-6 max-w-3xl">
              <p className="hero-kicker">{t(lang, 'heroKicker')}</p>
              <h1 className="mt-2 text-[32px] leading-[1.05] sm:text-5xl font-extrabold tracking-tight text-slate-900">
                {t(lang, 'heroTitle')}<br />
                <span className="aurora-text">{t(lang, 'heroTitleAccent')}</span>
              </h1>
              <p className="mt-3 text-sm sm:text-base text-slate-500">{t(lang, 'heroSubtitle')}</p>
            </div>
        <SearchHeader
          onSearch={handleSearch}
          onResetMyIP={handleResetMyIP}
          isLoading={isLoading}
          searchHistory={searchHistory}
          onClearHistory={handleClearHistory}
          currentQuery={activeQuery}
          failedQuery={lastFailedQuery}
          lang={lang}
        />
            <button
              type="button"
              onClick={openDnsLab}
              className="no-print mt-4 inline-flex items-center gap-2 min-h-11 px-4 rounded-full bg-white/80 hover:bg-white border border-violet-200 text-sm font-bold text-violet-700 shadow-sm transition-colors cursor-pointer"
            >
              <FlaskConical className="h-4 w-4" />
              {pick(lang, 'Open DNS Lab — full DNS testing', 'DNS ল্যাব খুলুন — সম্পূর্ণ DNS পরীক্ষা')}
              <span aria-hidden="true">→</span>
            </button>
          </div>
        </section>

        {/* Error Alert if any */}
        {error && (
          <div role="alert" className="p-4 sm:p-5 rounded-xl bg-rose-50 border border-rose-200 flex flex-wrap items-start gap-3.5 text-rose-800 shadow-xs">
            <AlertCircle className="h-5 w-5 shrink-0 mt-0.5 text-rose-600" />
            <div className="flex-1 min-w-0">
              <h2 className="text-sm font-bold text-rose-900">{pick(lang, 'Lookup Error', 'খোঁজার ত্রুটি')}</h2>
              <p className="text-xs sm:text-sm mt-0.5 text-rose-800 break-words">{localizeError(error)}</p>
            </div>
            <button
              onClick={() => {
                setError(null);
                if (lastFailedQuery) void handleSearch(lastFailedQuery);
                else if (activeQuery) void handleSearch(activeQuery);
                else void loadInitialData();
              }}
              className="inline-flex min-h-10 items-center px-3 rounded-lg bg-rose-100 hover:bg-rose-200 text-xs font-semibold text-rose-900 transition-colors cursor-pointer shrink-0 whitespace-nowrap"
            >
              {pick(lang, 'Retry', 'আবার চেষ্টা')}
            </button>
          </div>
        )}

        {/* Loading Skeleton */}
        {isLoading && !currentDetails && (
          <div role="status" aria-label={pick(lang, 'Loading lookup results', 'খোঁজের ফল লোড হচ্ছে')}>
            <p className="mb-3 inline-flex items-center gap-2 rounded-full bg-white/80 border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-600">
              <span className="h-3.5 w-3.5 border-2 border-violet-600 border-t-transparent rounded-full animate-spin" aria-hidden="true" />
              {pick(lang, 'Loading your IP and network details…', 'আপনার IP ও নেটওয়ার্কের তথ্য লোড হচ্ছে…')}
            </p>
          <div className="bento-grid animate-pulse" aria-hidden="true">
            <div className="bento-item md:col-span-2 xl:col-span-4 h-56 bg-white rounded-2xl border border-slate-200" />
            <div className="bento-item md:col-span-2 xl:col-span-2 h-56 bg-white rounded-2xl border border-slate-200" />
            <div className="bento-item md:col-span-2 xl:col-span-3 h-72 bg-white rounded-2xl border border-slate-200" />
            <div className="bento-item md:col-span-2 xl:col-span-3 h-72 bg-white rounded-2xl border border-slate-200" />
          </div>
          </div>
        )}

        {/* Failed lookup: cards below are the PREVIOUS result, labelled so
            they can never be read as the failed query's data. */}
        {error && lastFailedQuery && currentDetails && (
          <div role="note" className="p-3.5 sm:p-4 rounded-xl bg-amber-50 border border-amber-300 flex items-start gap-3 text-amber-900">
            <Info className="h-5 w-5 shrink-0 mt-0.5 text-amber-700" />
            <p className="text-xs sm:text-sm font-medium break-words">
              {lang === 'bn'
                ? `নিচের কার্ডগুলো আগের ফলাফল (${isShowingMyIP ? 'আপনার বর্তমান IP' : displayDomain(currentDetails.queriedDomain || currentDetails.ip)}) — "${lastFailedQuery.length > 80 ? `${lastFailedQuery.slice(0, 77)}…` : lastFailedQuery}"-এর ফল নয়। ওই খোঁজটি ব্যর্থ হয়েছে।`
                : `The cards below are the previous result (${isShowingMyIP ? 'your current IP' : displayDomain(currentDetails.queriedDomain || currentDetails.ip)}) — not results for "${lastFailedQuery.length > 80 ? `${lastFailedQuery.slice(0, 77)}…` : lastFailedQuery}", whose lookup failed.`}
            </p>
          </div>
        )}

        {/* IP Details Content */}
        {currentDetails && (
          <div className="bento-grid">
            {/* Print-only report header (first in the printed report) */}
            <div className="print-only md:col-span-2 xl:col-span-6">
              <h1 className="flex items-center gap-2"><Logo className="h-7 w-7" />Check<span className="brand-host">Host</span> {pick(lang, 'Report', 'রিপোর্ট')} — {currentDetails.queriedDomain || currentDetails.ip}</h1>
              <p>{pick(lang, 'Generated', 'তৈরি')}: {new Date().toLocaleString(lang === 'bn' ? 'bn-BD' : undefined)}</p>
              {propagationSummary && <p>DNS {pick(lang, 'propagation', 'প্রোপাগেশন')}: {propagationSummary}</p>}
            </div>
            {/* Primary Hero IP Details Card */}
            <div id="ip-lookup" className={`bento-item scroll-mt-24 md:col-span-2 ${currentDetails.dnsData ? 'xl:col-span-3' : 'xl:col-span-6'}`}><ErrorBoundary lang={lang} label="main" resetKeys={[boundaryResetKey]}>
            <MainIPCard
              lang={lang}
              details={currentDetails}
              isMyIP={isShowingMyIP}
              latencyResult={latencyResult}
              latencySamples={latencySamples}
              onOpenRawJson={() => setIsRawJsonOpen(true)}
              onRetestLatency={handleRetestLatency}
            />
            </ErrorBoundary></div>

            {/* Comprehensive Domain & DNS Records Explorer (when domain is queried) */}
            {currentDetails.dnsData && (
              <div id="dns" className="bento-item scroll-mt-24 md:col-span-2 xl:col-span-3">
              <ErrorBoundary key={currentDetails.dnsData.domain} lang={lang} label="dns" resetKeys={[boundaryResetKey]}>
              <DomainDNSCard
                lang={lang}
                dnsData={currentDetails.dnsData}
                primaryIP={currentDetails.ip}
                onSelectIP={handleSearchAndScroll}
              />
              </ErrorBoundary>
              </div>
            )}

            {/* WHOIS/RDAP + SSL certificate */}
            <div id="ssl-whois" className="bento-item scroll-mt-24 md:col-span-2 xl:col-span-6">
            <ErrorBoundary lang={lang} label="pro-insights" resetKeys={[boundaryResetKey]}>
            <ProInsights
              target={currentDetails.queriedDomain || currentDetails.ip}
              isDomain={Boolean(currentDetails.queriedDomain)}
              lang={lang}
            />
            </ErrorBoundary>
            </div>

            {/* Compare with a second host */}
            <div id="compare" className="bento-item scroll-mt-24 md:col-span-2 xl:col-span-4">
            <ErrorBoundary key={currentDetails.queriedDomain || currentDetails.ip} lang={lang} label="compare" resetKeys={[boundaryResetKey]}>
            <CompareCard
              current={currentDetails}
              currentQuery={activeQuery}
              lang={lang}
            />
            </ErrorBoundary>
            </div>

            <div className="no-print bento-item md:col-span-2 xl:col-span-2 flex items-start justify-end">
              <button
                onClick={() => window.print()}
                className="btn-gradient flex min-h-11 items-center gap-1.5 px-4 py-2.5 rounded-[10px] text-white text-sm font-bold shadow-md shadow-violet-500/25 transition-all hover:-translate-y-px cursor-pointer"
              >
                <Printer className="h-4 w-4" />
                {t(lang, 'printPdf')}
              </button>
            </div>

            {currentDetails.queriedDomain && (
              <>
                <div className="bento-item md:col-span-1 xl:col-span-2"><ErrorBoundary key={`email-${currentDetails.queriedDomain}`} lang={lang} label="email-score" resetKeys={[boundaryResetKey]}><EmailScoreCard details={currentDetails} lang={lang} /></ErrorBoundary></div>
                <div className="bento-item md:col-span-1 xl:col-span-2">
                <ErrorBoundary key={`prop-${currentDetails.queriedDomain}`} lang={lang} label="propagation" resetKeys={[boundaryResetKey]}>
                <PropagationCard
                  domain={currentDetails.queriedDomain}
                  lang={lang}
                  onSummary={setPropagationSummary}
                />
                </ErrorBoundary>
                </div>
                <div className="bento-item md:col-span-1 xl:col-span-2">
                <ErrorBoundary key={`sub-${currentDetails.queriedDomain}`} lang={lang} label="subdomains" resetKeys={[boundaryResetKey]}>
                <SubdomainCard
                  domain={currentDetails.queriedDomain}
                  lang={lang}
                  onSelect={handleSearchAndScroll}
                />
                </ErrorBoundary>
                </div>
              </>
            )}

            <div className="bento-item md:col-span-1 xl:col-span-2"><ErrorBoundary lang={lang} label="leak" resetKeys={[boundaryResetKey]}><LeakCheckCard publicIp={myIPDetails?.ip} lang={lang} /></ErrorBoundary></div>
            <div id="bulk" className="bento-item scroll-mt-24 md:col-span-2 xl:col-span-4"><ErrorBoundary lang={lang} label="bulk" resetKeys={[boundaryResetKey]}><BulkCheckCard lang={lang} onSelect={handleSearchAndScroll} /></ErrorBoundary></div>

            {/* Interactive Leaflet Map */}
            <div className="bento-item md:col-span-2 xl:col-span-4">
            <ErrorBoundary lang={lang} label="map" resetKeys={[boundaryResetKey]}>
            <Suspense fallback={<div className="h-80 rounded-2xl bg-white border border-slate-200 animate-pulse" aria-label={pick(lang, 'Loading map', 'ম্যাপ লোড হচ্ছে')} />}>
            <InteractiveMap
              lang={lang}
              latitude={currentDetails.latitude}
              longitude={currentDetails.longitude}
              locationLabel={`${currentDetails.city}, ${currentDetails.country}`}
              ip={currentDetails.ip}
              country={currentDetails.country}
              city={currentDetails.city}
              domain={currentDetails.queriedDomain}
            />
            </Suspense>
            </ErrorBoundary>
            </div>

            {/* Geolocation Deep-Dive Grid */}
            <div className="bento-item md:col-span-1 xl:col-span-2"><ErrorBoundary lang={lang} label="geo" resetKeys={[boundaryResetKey]}><GeolocationDetails details={currentDetails} lang={lang} /></ErrorBoundary></div>

            {/* Network, ISP, and ASN Grid */}
            <div className="bento-item md:col-span-1 xl:col-span-3"><ErrorBoundary lang={lang} label="network" resetKeys={[boundaryResetKey]}><NetworkDetails details={currentDetails} lang={lang} /></ErrorBoundary></div>

            {/* Cloudflare Edge Trace & Live Latency */}
            <div className="bento-item md:col-span-2 xl:col-span-3">
            <ErrorBoundary lang={lang} label="edge" resetKeys={[boundaryResetKey]}>
            <CloudflareEdgeCard
              lang={lang}
              trace={cloudflareTrace}
              latency={latencyResult}
              onRetest={handleRetestLatency}
              isRetesting={isRetestingLatency}
            />
            </ErrorBoundary>
            </div>

            {/* Client Device & Browser Diagnostics */}
            <div className="bento-item md:col-span-2 xl:col-span-6"><ErrorBoundary lang={lang} label="device" resetKeys={[boundaryResetKey]}><DeviceDiagnosticsCard deviceInfo={deviceInfo} lang={lang} /></ErrorBoundary></div>
          </div>
        )}
      </main>
      )}

      {/* Raw JSON Modal */}
      {currentDetails && (
        <RawJsonModal
          isOpen={isRawJsonOpen}
          onClose={() => setIsRawJsonOpen(false)}
          details={currentDetails}
          trace={cloudflareTrace}
          lang={lang}
        />
      )}

      </div>

      {/* Footer */}
      <footer className="no-print w-full border-t border-slate-200/70 bg-white/70 backdrop-blur-md mt-12 py-8">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-600">
          <div className="flex items-center gap-2">
            <Logo className="h-5 w-5" />
            <span className="font-semibold text-slate-800">Check<span className="brand-host">Host</span> — {pick(lang, 'IP Checker & Geolocation Engine', 'IP চেকার ও জিওলোকেশন ইঞ্জিন')}</span>
            <span>•</span>
            <span>{pick(lang, 'Real-time Network Diagnostics', 'রিয়েল-টাইম নেটওয়ার্ক ডায়াগনস্টিক্স')}</span>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-slate-500">
            <span>{pick(lang, 'Powered by Open Geolocation APIs', 'ওপেন জিওলোকেশন API দ্বারা চালিত')}</span>
            <span>•</span>
            <span>{pick(lang, 'Cloudflare Edge Trace', 'Cloudflare Edge ট্রেস')}</span>
            <span>•</span>
            <span>OpenStreetMap</span>
          </div>
        </div>
      </footer>
      </div>
    </div>
  );
}
