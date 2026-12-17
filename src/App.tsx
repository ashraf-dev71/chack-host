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
import { DnsLabPage } from './components/DnsLabPage';
import { parseSearchHistory, parseShareQuery, sanitizeInput } from './services/proLogic';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Logo } from './components/Logo';
import {
  PropagationCard, SubdomainCard, EmailScoreCard, LeakCheckCard, BulkCheckCard,
} from './components/ExtraCards';
import { pick, t, type Lang } from './i18n';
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
    document.documentElement.lang = lang;
  }, [lang]);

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
        query,
        ip,
        location,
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
        const ok = await handleSearch(sharedQuery);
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
  const handleSearch = async (query: string): Promise<boolean> => {
    if (!query.trim()) return false;
    const seq = ++requestSeq.current;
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
        url.searchParams.set('q', canonical);
        window.history.replaceState(null, '', url.toString());
      } catch {
        // ignore
      }
      addToHistory(
        canonical,
        details.ip,
        `${details.city}, ${details.countryCode || details.country}`
      );
      return true;
    } catch (err: any) {
      if (seq === requestSeq.current) {
        setLastFailedQuery(query.trim());
        setError(err?.message || `Failed to lookup "${query}". Please verify the IP or domain name.`);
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
  const handleResetMyIP = () => {
    requestSeq.current++;
    lastAttemptedQueryRef.current = '';
    setLastFailedQuery('');
    setIsLoading(false);
    setPropagationSummary('');
    try {
      const url = new URL(window.location.href);
      url.searchParams.delete('q');
      window.history.replaceState(null, '', url.toString());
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

  return (
    <div className="app-shell min-h-screen flex text-slate-900 selection:bg-violet-200 selection:text-violet-900">
      <Sidebar lang={lang} route={route.page} onOpenDnsLab={openDnsLab} onOpenSection={openSection} />
      <div className="content-column flex-1 min-w-0 flex flex-col">
      {/* Top Sticky Header */}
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

      {/* Main Content Area */}
      {route.page === 'dns-lab' ? (
        <DnsLabPage
          key={route.domain || 'dns-lab'}
          initialDomain={route.domain}
          fallbackDomain={currentDetails?.queriedDomain || activeQuery || ''}
          onBack={() => openSection('dashboard')}
        />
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
          lang={lang}
        />
            <button
              type="button"
              onClick={openDnsLab}
              className="no-print mt-4 inline-flex items-center gap-2 min-h-11 px-4 rounded-full bg-white/80 hover:bg-white border border-violet-200 text-sm font-bold text-violet-700 shadow-sm transition-colors cursor-pointer"
            >
              <FlaskConical className="h-4 w-4" />
              Open DNS Lab — full DNS testing
              <span aria-hidden="true">→</span>
            </button>
          </div>
        </section>

        {/* Error Alert if any */}
        {error && (
          <div role="alert" className="p-4 sm:p-5 rounded-xl bg-rose-50 border border-rose-200 flex items-start gap-3.5 text-rose-800 shadow-xs">
            <AlertCircle className="h-5 w-5 shrink-0 mt-0.5 text-rose-600" />
            <div className="flex-1">
              <h2 className="text-sm font-bold text-rose-900">{pick(lang, 'Lookup Error', 'খোঁজার ত্রুটি')}</h2>
              <p className="text-xs sm:text-sm mt-0.5 text-rose-700">{error}</p>
            </div>
            <button
              onClick={() => {
                setError(null);
                if (lastFailedQuery) void handleSearch(lastFailedQuery);
                else if (activeQuery) void handleSearch(activeQuery);
                else void loadInitialData();
              }}
              className="px-3 py-1.5 rounded-lg bg-rose-100 hover:bg-rose-200 text-xs font-semibold text-rose-800 transition-colors cursor-pointer"
            >
              {pick(lang, 'Retry', 'আবার চেষ্টা')}
            </button>
          </div>
        )}

        {/* Loading Skeleton */}
        {isLoading && !currentDetails && (
          <div className="bento-grid animate-pulse" aria-hidden="true">
            <div className="bento-item md:col-span-2 xl:col-span-4 h-56 bg-white rounded-2xl border border-slate-200" />
            <div className="bento-item md:col-span-2 xl:col-span-2 h-56 bg-white rounded-2xl border border-slate-200" />
            <div className="bento-item md:col-span-2 xl:col-span-3 h-72 bg-white rounded-2xl border border-slate-200" />
            <div className="bento-item md:col-span-2 xl:col-span-3 h-72 bg-white rounded-2xl border border-slate-200" />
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
            <div id="ip-lookup" className={`bento-item scroll-mt-24 md:col-span-2 ${currentDetails.dnsData ? 'xl:col-span-3' : 'xl:col-span-6'}`}><ErrorBoundary lang={lang} label="main">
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
              <ErrorBoundary key={currentDetails.dnsData.domain} lang={lang} label="dns">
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
            <ErrorBoundary lang={lang} label="pro-insights">
            <ProInsights
              target={currentDetails.queriedDomain || currentDetails.ip}
              isDomain={Boolean(currentDetails.queriedDomain)}
              lang={lang}
            />
            </ErrorBoundary>
            </div>

            {/* Compare with a second host */}
            <div id="compare" className="bento-item scroll-mt-24 md:col-span-2 xl:col-span-4">
            <ErrorBoundary key={currentDetails.queriedDomain || currentDetails.ip} lang={lang} label="compare">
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
                className="btn-gradient flex items-center gap-1.5 px-4 py-2.5 rounded-[10px] text-white text-sm font-bold shadow-md shadow-violet-500/25 transition-all hover:-translate-y-px cursor-pointer"
              >
                <Printer className="h-4 w-4" />
                {t(lang, 'printPdf')}
              </button>
            </div>

            {currentDetails.queriedDomain && (
              <>
                <div className="bento-item md:col-span-1 xl:col-span-2"><ErrorBoundary key={`email-${currentDetails.queriedDomain}`} lang={lang} label="email-score"><EmailScoreCard details={currentDetails} lang={lang} /></ErrorBoundary></div>
                <div className="bento-item md:col-span-1 xl:col-span-2">
                <ErrorBoundary key={`prop-${currentDetails.queriedDomain}`} lang={lang} label="propagation">
                <PropagationCard
                  domain={currentDetails.queriedDomain}
                  lang={lang}
                  onSummary={setPropagationSummary}
                />
                </ErrorBoundary>
                </div>
                <div className="bento-item md:col-span-1 xl:col-span-2">
                <ErrorBoundary key={`sub-${currentDetails.queriedDomain}`} lang={lang} label="subdomains">
                <SubdomainCard
                  domain={currentDetails.queriedDomain}
                  lang={lang}
                  onSelect={handleSearchAndScroll}
                />
                </ErrorBoundary>
                </div>
              </>
            )}

            <div className="bento-item md:col-span-1 xl:col-span-2"><ErrorBoundary lang={lang} label="leak"><LeakCheckCard publicIp={myIPDetails?.ip} lang={lang} /></ErrorBoundary></div>
            <div id="bulk" className="bento-item scroll-mt-24 md:col-span-2 xl:col-span-4"><ErrorBoundary lang={lang} label="bulk"><BulkCheckCard lang={lang} onSelect={handleSearchAndScroll} /></ErrorBoundary></div>

            {/* Interactive Leaflet Map */}
            <div className="bento-item md:col-span-2 xl:col-span-4">
            <ErrorBoundary lang={lang} label="map">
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
            <div className="bento-item md:col-span-1 xl:col-span-2"><ErrorBoundary lang={lang} label="geo"><GeolocationDetails details={currentDetails} lang={lang} /></ErrorBoundary></div>

            {/* Network, ISP, and ASN Grid */}
            <div className="bento-item md:col-span-1 xl:col-span-3"><ErrorBoundary lang={lang} label="network"><NetworkDetails details={currentDetails} lang={lang} /></ErrorBoundary></div>

            {/* Cloudflare Edge Trace & Live Latency */}
            <div className="bento-item md:col-span-2 xl:col-span-3">
            <ErrorBoundary lang={lang} label="edge">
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
            <div className="bento-item md:col-span-2 xl:col-span-6"><ErrorBoundary lang={lang} label="device"><DeviceDiagnosticsCard deviceInfo={deviceInfo} lang={lang} /></ErrorBoundary></div>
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

      {/* Footer */}
      <footer className="no-print w-full border-t border-slate-200/70 bg-white/70 backdrop-blur-md mt-12 py-8">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500">
          <div className="flex items-center gap-2">
            <Logo className="h-5 w-5" />
            <span className="font-semibold text-slate-800">Check<span className="brand-host">Host</span> — IP Checker &amp; {pick(lang, 'Geolocation Engine', 'জিওলোকেশন ইঞ্জিন')}</span>
            <span>•</span>
            <span>{pick(lang, 'Real-time Network Diagnostics', 'রিয়েল-টাইম নেটওয়ার্ক ডায়াগনস্টিক্স')}</span>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-slate-500">
            <span>{pick(lang, 'Powered by Open Geolocation APIs', 'ওপেন জিওলোকেশন API দ্বারা চালিত')}</span>
            <span>•</span>
            <span>Cloudflare Edge Trace</span>
            <span>•</span>
            <span>OpenStreetMap</span>
          </div>
        </div>
      </footer>
      </div>
    </div>
  );
}
