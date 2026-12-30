import { useState, useEffect, useCallback, useRef } from 'react';
import { Navbar, type ThemeChoice } from './components/Navbar';
import { Sidebar, SettingsPanel, applyReducedMotion, readSetting, SETTINGS_KEYS } from './components/Sidebar';
import { copyWithToast, preferredScrollBehavior, showToast, useDialogA11y } from './components/copyText';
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
// Team D integration slots (coordinator merges): lazy so a missing/slow
// chunk never blocks the dashboard.
const WatchlistCard = lazy(() =>
  import('./components/WatchlistCard').then((m) => ({ default: (m as any).WatchlistCard ?? m.default })),
);
const SubnetCalculator = lazy(() =>
  import('./components/SubnetCalculator').then((m) => ({ default: (m as any).SubnetCalculator ?? m.default })),
);
const ReportExport = lazy(() =>
  import('./components/ReportExport').then((m) => ({ default: (m as any).ReportExport ?? m.default })),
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
  AlertCircle, Info, Printer, FlaskConical, Search, Globe2, Network, ShieldCheck,
  ArrowLeftRight, ListChecks, Bookmark, Calculator, Languages, SunMoon, Copy,
  RefreshCw, Settings2, History, LayoutDashboard, X, CornerDownLeft, ArrowRight,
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
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [paletteIndex, setPaletteIndex] = useState(0);
  const paletteInputRef = useRef<HTMLInputElement>(null);
  const paletteListRef = useRef<HTMLDivElement>(null);
  const palettePanelRef = useRef<HTMLDivElement>(null);
  const searchAbortRef = useRef<AbortController | null>(null);
  const initialAbortRef = useRef<AbortController | null>(null);
  const paletteOpenRef = useRef(false);
  paletteOpenRef.current = paletteOpen;
  // Palette and Settings never stack: opening one closes the other.
  const openPalette = () => {
    setSettingsOpen(false);
    setPaletteOpen(true);
    setPaletteQuery('');
    setPaletteIndex(0);
  };
  const openSettings = () => {
    setPaletteOpen(false);
    setSettingsOpen(true);
  };
  useEffect(() => () => {
    searchAbortRef.current?.abort();
    initialAbortRef.current?.abort();
  }, []);
  const dashboardMainRef = useRef<HTMLElement>(null);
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
    if (window.location.hash) window.location.hash = '';
    let tries = 0;
    const attempt = () => {
      const el = document.getElementById(id);
      if (el && el.offsetParent !== null) {
        el.scrollIntoView({ behavior: preferredScrollBehavior(), block: 'start' });
        return;
      }
      if (++tries < 12) { window.setTimeout(attempt, 60); return; }
      // Section not rendered (e.g. DNS before a domain lookup): search box.
      document.getElementById('dashboard')?.scrollIntoView({ behavior: preferredScrollBehavior(), block: 'start' });
      window.setTimeout(() => document.getElementById('ip-search-input')?.focus(), 350);
    };
    window.setTimeout(attempt, 60);
  }, []);

  // Apply persisted reduced-motion choice on first load.
  useEffect(() => {
    applyReducedMotion(readSetting(SETTINGS_KEYS.reducedMotion, ['system', 'reduce', 'full'], 'system'));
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

  const handleDeleteHistoryItem = (query: string) => {
    setSearchHistory((prev) => {
      const updated = prev.filter((item) => item.query.toLowerCase() !== query.toLowerCase());
      try { localStorage.setItem(STORAGE_KEY, JSON.stringify(updated)); } catch { /* quota */ }
      return updated;
    });
    showToast(pick(lang, 'Removed from history', 'ইতিহাস থেকে মুছে ফেলা হয়েছে'), { kind: 'info' });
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
    if (!preserveCurrent) {
      setIsLoading(true);
      searchAbortRef.current?.abort();
    }
    initialAbortRef.current?.abort();
    const controller = new AbortController();
    initialAbortRef.current = controller;
    setError(null);

    try {
      // Fetch in parallel for maximum speed
      const [ipData, traceData, latencyData] = await Promise.allSettled([
        fetchIPDetails(undefined, { signal: controller.signal }),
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
    searchAbortRef.current?.abort();
    const controller = new AbortController();
    searchAbortRef.current = controller;
    const historyGen = historyGenRef.current;
    lastAttemptedQueryRef.current = query.trim();
    setIsLoading(true);
    setError(null);
    setPropagationSummary('');

    try {
      const details = await fetchIPDetails(query.trim(), { signal: controller.signal });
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
      if (err?.name === 'AbortError' || seq !== requestSeq.current) return false;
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
    window.scrollTo({ top: 0, behavior: preferredScrollBehavior() });
  };

  // Reset back to user's detected IP
  const handleResetMyIP = (opts?: { push?: boolean }) => {
    requestSeq.current++;
    searchAbortRef.current?.abort();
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

  // Refresh must never destroy the current lookup: re-run the active query,
  // and only reload "my IP" as the main result when that is what is shown.
  const handleRefresh = useCallback(() => {
    setPropagationSummary('');
    if (activeQuery) {
      void handleSearch(activeQuery, { push: false });
      void loadInitialData(true); // background: my-IP / trace / latency
    } else {
      void loadInitialData();
    }
    showToast(pick(lang, 'Refreshing current view…', 'বর্তমান ভিউ রিফ্রেশ হচ্ছে…'), { kind: 'info' });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeQuery, loadInitialData, lang]);

  const handlePrint = useCallback(() => {
    showToast(pick(lang, 'Opening print / PDF dialog…', 'প্রিন্ট / PDF ডায়ালগ খুলছে…'), { kind: 'info' });
    window.setTimeout(() => window.print(), 60);
  }, [lang]);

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

  /* ---- Command palette (Ctrl+K everywhere, incl. DNS Lab route) ---- */
  const routeRef = useRef(route.page);
  routeRef.current = route.page;
  useEffect(() => {
    const isTyping = (target: EventTarget | null) => {
      const el = target as HTMLElement | null;
      return Boolean(el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' ||
        el.tagName === 'SELECT' || el.isContentEditable));
    };
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (paletteOpenRef.current) setPaletteOpen(false);
        else openPalette();
        return;
      }
      if (isTyping(e.target) || e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === '/') {
        e.preventDefault();
        if (routeRef.current === 'dns-lab') {
          const labInput = document.querySelector<HTMLInputElement>(
            '#main-content input[type="text"], #main-content input:not([type])',
          );
          if (labInput) { labInput.focus(); labInput.select(); return; }
        }
        const input = document.getElementById('ip-search-input') as HTMLInputElement | null;
        if (input && input.offsetParent !== null) {
          input.scrollIntoView({ behavior: preferredScrollBehavior(), block: 'center' });
          input.focus();
          input.select();
        } else {
          openPalette();
        }
      } else if (e.key === '?') {
        e.preventDefault();
        openPalette();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  // Keep-alive dashboard must not be tabbable while DNS Lab is showing.
  useEffect(() => {
    const el = dashboardMainRef.current as (HTMLElement & { inert?: boolean }) | null;
    if (el) el.inert = route.page === 'dns-lab';
  }, [route.page]);

  interface PaletteAction {
    id: string;
    label: string;
    hint?: string;
    keywords: string;
    Icon: typeof Search;
    run: () => void;
  }
  const goSection = (id: string) => { setPaletteOpen(false); openSection(id); };
  const paletteActions: PaletteAction[] = [
    ...[
      { label: 'Google', query: 'google.com' },
      { label: 'Cloudflare DNS', query: '1.1.1.1' },
      { label: 'Google DNS', query: '8.8.8.8' },
      { label: 'Quad9', query: '9.9.9.9' },
      { label: 'Cloudflare', query: 'cloudflare.com' },
    ].map((preset) => ({
      id: `preset-${preset.query}`,
      label: `${pick(lang, 'Look up', 'খুঁজুন')} ${preset.label}`,
      hint: preset.query,
      keywords: `lookup preset ${preset.label} ${preset.query}`,
      Icon: Search,
      run: () => { setPaletteOpen(false); if (route.page === 'dns-lab') openSection('dashboard'); handleSearchAndScroll(preset.query); },
    })),
    { id: 'my-ip', label: pick(lang, 'Show my IP', 'আমার IP দেখুন'), keywords: 'my ip reset home', Icon: Globe2,
      run: () => { setPaletteOpen(false); openSection('dashboard'); handleResetMyIP(); } },
    { id: 'dns-lab', label: pick(lang, 'Open DNS Lab', 'DNS ল্যাব খুলুন'), keywords: 'dns lab propagation records', Icon: FlaskConical,
      run: () => { setPaletteOpen(false); openDnsLab(); } },
    { id: 'dashboard', label: t(lang, 'navDashboard'), keywords: 'dashboard home top', Icon: LayoutDashboard, run: () => goSection('dashboard') },
    { id: 'dns', label: t(lang, 'navDns'), hint: currentDetails?.dnsData ? undefined : pick(lang, 'needs a domain lookup', 'ডোমেইন খোঁজ লাগবে'), keywords: 'dns records mx txt ns', Icon: Network, run: () => goSection('dns') },
    { id: 'ssl-whois', label: t(lang, 'navSslWhois'), keywords: 'ssl whois rdap certificate expiry', Icon: ShieldCheck, run: () => goSection('ssl-whois') },
    { id: 'compare', label: t(lang, 'navCompare'), keywords: 'compare versus second host', Icon: ArrowLeftRight, run: () => goSection('compare') },
    { id: 'bulk', label: t(lang, 'navBulk'), keywords: 'bulk list many check', Icon: ListChecks, run: () => goSection('bulk') },
    { id: 'watchlist', label: t(lang, 'navWatchlist'), keywords: 'watchlist saved monitor bookmark', Icon: Bookmark, run: () => goSection('watchlist') },
    { id: 'subnet', label: t(lang, 'navSubnet'), keywords: 'subnet cidr calculator network range', Icon: Calculator, run: () => goSection('subnet') },
    { id: 'copy-ip', label: pick(lang, 'Copy current IP', 'বর্তমান IP কপি করুন'), hint: currentDetails?.ip, keywords: 'copy ip clipboard', Icon: Copy,
      run: () => {
        setPaletteOpen(false);
        if (currentDetails?.ip) {
          void copyWithToast(currentDetails.ip, pick(lang, 'IP address copied', 'IP ঠিকানা কপি হয়েছে'), t(lang, 'copyFailedToast'));
        } else {
          showToast(pick(lang, 'No IP result yet to copy', 'কপি করার মতো IP ফল এখনো নেই'), { kind: 'info' });
        }
      } },
    { id: 'refresh', label: pick(lang, 'Refresh current view', 'বর্তমান ভিউ রিফ্রেশ করুন'), keywords: 'refresh reload retest', Icon: RefreshCw,
      run: () => { setPaletteOpen(false); handleRefresh(); } },
    { id: 'print', label: t(lang, 'printPdf'), keywords: 'print pdf report export save', Icon: Printer,
      run: () => { setPaletteOpen(false); handlePrint(); } },
    { id: 'lang', label: lang === 'en' ? 'ভাষা: বাংলায় বদলান' : 'Language: switch to English', keywords: 'language bangla english bhasha', Icon: Languages,
      run: () => { setPaletteOpen(false); setLang(lang === 'en' ? 'bn' : 'en'); } },
    { id: 'theme', label: pick(lang, 'Toggle light / dark theme', 'লাইট / ডার্ক থিম বদলান'), keywords: 'theme dark light mode', Icon: SunMoon,
      run: () => {
        setPaletteOpen(false);
        const darkNow = document.documentElement.classList.contains('dark');
        setTheme(darkNow ? 'light' : 'dark');
      } },
    { id: 'settings', label: t(lang, 'settings'), keywords: 'settings preferences resolver map motion', Icon: Settings2,
      run: () => { setPaletteOpen(false); setSettingsOpen(true); } },
    ...searchHistory.slice(0, 10).map((item) => ({
      id: `history-${item.query}`,
      label: `${pick(lang, 'History', 'ইতিহাস')}: ${item.query}`,
      hint: item.ip,
      keywords: `history recent ${item.query} ${item.ip}`,
      Icon: History,
      run: () => { setPaletteOpen(false); if (route.page === 'dns-lab') openSection('dashboard'); handleSearchAndScroll(item.query); },
    })),
  ];
  const paletteFiltered = paletteActions.filter((action) => {
    const q = paletteQuery.trim().toLowerCase();
    if (!q) return true;
    return `${action.label} ${action.hint || ''} ${action.keywords}`.toLowerCase().includes(q);
  });
  const paletteActive = Math.min(paletteIndex, Math.max(0, paletteFiltered.length - 1));
  useDialogA11y(paletteOpen, palettePanelRef, paletteInputRef, () => setPaletteOpen(false));
  useEffect(() => {
    if (!paletteOpen) return;
    paletteListRef.current
      ?.querySelector('[aria-selected="true"]')
      ?.scrollIntoView({ block: 'nearest' });
  }, [paletteOpen, paletteActive, paletteQuery]);


  return (
    <div className="app-shell min-h-screen flex text-slate-900 selection:bg-violet-200 selection:text-violet-900">
      <a href="#main-content" className="skip-link">
        {pick(lang, 'Skip to main content', 'মূল বিষয়বস্তুতে যান')}
      </a>
      <ErrorBoundary lang={lang} label="sidebar" resetKeys={[route.page]}>
        <Sidebar
          lang={lang}
          route={route.page}
          hasDns={Boolean(currentDetails?.dnsData)}
          onOpenDnsLab={openDnsLab}
          onOpenSection={openSection}
          onOpenSettings={openSettings}
        />
      </ErrorBoundary>
      <div className="content-column flex-1 min-w-0 flex flex-col">
      {/* Top Sticky Header */}
      <ErrorBoundary lang={lang} label="navbar" resetKeys={[route.page]}>
      <Navbar
        currentIP={myIPDetails?.ip}
        isDetecting={isLoading}
        onRefresh={handleRefresh}
        onOpenSettings={openSettings}
        onOpenPalette={openPalette}
        latency={latencyResult.cloudflareLatency}
        theme={theme}
        onThemeChange={setTheme}
        lang={lang}
        onLangChange={setLang}
      />
      </ErrorBoundary>

      <div id="main-content" tabIndex={-1} className="flex-1 flex flex-col outline-none">
      {/* Main Content Area */}
      {route.page === 'dns-lab' && (
        <ErrorBoundary key={`lab-${route.domain || 'dns-lab'}`} lang={lang} label="dns-lab" resetKeys={[route.domain]}>
          <Suspense
            fallback={
              <div role="status" className="flex-1 w-full max-w-[1440px] 2xl:max-w-[1680px] min-h-[100dvh] mx-auto px-3 sm:px-6 lg:px-10 py-10">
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
      )}
      <main
        ref={dashboardMainRef}
        hidden={route.page === 'dns-lab'}
        aria-hidden={route.page === 'dns-lab' || undefined}
        className="dashboard-main flex-1 w-full max-w-[1440px] 2xl:max-w-[1680px] mx-auto px-3 sm:px-6 lg:px-10 py-5 sm:py-8 space-y-5 sm:space-y-6"
      >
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
          onOpenPalette={openPalette}
          onDeleteHistoryItem={handleDeleteHistoryItem}
        />
            <button
              type="button"
              onClick={openDnsLab}
              className="no-print mt-4 inline-flex items-center gap-2 min-h-11 px-4 rounded-full bg-white/80 hover:bg-white border border-violet-200 text-sm font-bold text-violet-700 shadow-sm transition-colors cursor-pointer"
            >
              <FlaskConical className="h-4 w-4" />
              {pick(lang, 'Open DNS Lab — full DNS testing', 'DNS ল্যাব খুলুন — সম্পূর্ণ DNS পরীক্ষা')}
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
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
          <>
          <div className="no-print flex flex-wrap items-center justify-end gap-2" role="toolbar" aria-label={pick(lang, 'Report actions', 'রিপোর্ট অ্যাকশন')}>
            <button
              type="button"
              onClick={handlePrint}
              className="btn-gradient flex min-h-11 items-center gap-1.5 px-4 py-2.5 rounded-[10px] text-white text-sm font-bold shadow-md shadow-violet-500/25 transition-all hover:-translate-y-px cursor-pointer"
            >
              <Printer className="h-4 w-4" aria-hidden="true" />
              {t(lang, 'printPdf')}
            </button>
          </div>
          <div className="bento-grid">
            {/* Print-only report header (first in the printed report) */}
            <div className="print-only md:col-span-2 xl:col-span-6">
              <h2 className="flex items-center gap-2 text-xl font-extrabold"><Logo className="h-7 w-7" />Check<span className="brand-host">Host</span> {pick(lang, 'Report', 'রিপোর্ট')} — {currentDetails.queriedDomain || currentDetails.ip}</h2>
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
              isRetestingLatency={isRetestingLatency}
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

            {/* Team D integration slots */}
            <div id="watchlist" className="bento-item scroll-mt-24 md:col-span-1 xl:col-span-3">
              <ErrorBoundary lang={lang} label="watchlist" resetKeys={[boundaryResetKey]}>
                <Suspense fallback={<div className="h-48 rounded-2xl bg-white border border-slate-200 animate-pulse" aria-label={pick(lang, 'Loading watchlist', 'ওয়াচলিস্ট লোড হচ্ছে')} />}>
                  <WatchlistCard lang={lang} onLookup={handleSearchAndScroll} />
                </Suspense>
              </ErrorBoundary>
            </div>
            <div id="subnet" className="bento-item scroll-mt-24 md:col-span-1 xl:col-span-3">
              <ErrorBoundary lang={lang} label="subnet" resetKeys={[boundaryResetKey]}>
                <Suspense fallback={<div className="h-48 rounded-2xl bg-white border border-slate-200 animate-pulse" aria-label={pick(lang, 'Loading subnet calculator', 'সাবনেট ক্যালকুলেটর লোড হচ্ছে')} />}>
                  <SubnetCalculator lang={lang} />
                </Suspense>
              </ErrorBoundary>
            </div>

            {/* Interactive Leaflet Map */}
            <div className="print-coords print-only md:col-span-2 xl:col-span-6">
              <h2>{pick(lang, 'Location', 'অবস্থান')}</h2>
              <p>
                {`${currentDetails.city || pick(lang, 'Unknown', 'অজানা')}, ${currentDetails.region || pick(lang, 'Unknown', 'অজানা')}, ${currentDetails.country || pick(lang, 'Unknown', 'অজানা')}`}
                {' · '}
                {currentDetails.latitude !== null && currentDetails.longitude !== null &&
                  !(currentDetails.latitude === 0 && currentDetails.longitude === 0)
                  ? `${pick(lang, 'Coordinates', 'স্থানাঙ্ক')}: ${currentDetails.latitude}, ${currentDetails.longitude}`
                  : `${pick(lang, 'Coordinates', 'স্থানাঙ্ক')}: ${pick(lang, 'Unknown', 'অজানা')}`}
              </p>
            </div>
            <div className="bento-item map-bento-item md:col-span-2 xl:col-span-4">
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

            {/* Report export: compact bento card, not a toolbar block */}
            <div className="bento-item md:col-span-2 xl:col-span-6">
              <ErrorBoundary lang={lang} label="report-export" resetKeys={[boundaryResetKey]}>
                <Suspense fallback={<div className="h-32 rounded-2xl bg-white border border-slate-200 animate-pulse" aria-label={pick(lang, 'Loading report export', 'রিপোর্ট এক্সপোর্ট লোড হচ্ছে')} />}>
                  <ReportExport details={currentDetails} lang={lang} />
                </Suspense>
              </ErrorBoundary>
            </div>
          </div>
          </>
        )}
      </main>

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
        <div className="max-w-[1440px] 2xl:max-w-[1680px] mx-auto px-4 sm:px-6 lg:px-10 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-600">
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
      {settingsOpen && (
        <SettingsPanel
          lang={lang}
          theme={theme}
          onThemeChange={setTheme}
          onLangChange={setLang}
          onClose={() => setSettingsOpen(false)}
        />
      )}

      {paletteOpen && (
        <div
          className="palette-backdrop no-print"
          role="presentation"
          onPointerDown={(e) => { if (e.target === e.currentTarget) setPaletteOpen(false); }}
        >
          <div
            ref={palettePanelRef}
            role="dialog"
            aria-modal="true"
            aria-label={t(lang, 'commandPalette')}
            className="palette-panel"
          >
            <div className="palette-search-row">
              <Search className="h-5 w-5 text-violet-600 shrink-0" aria-hidden="true" />
              <input
                ref={paletteInputRef}
                type="text"
                value={paletteQuery}
                onChange={(e) => { setPaletteQuery(e.target.value); setPaletteIndex(0); }}
                onKeyDown={(e) => {
                  if (e.key === 'Escape') { e.preventDefault(); setPaletteOpen(false); }
                  else if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    setPaletteIndex((i) => Math.min(i + 1, Math.max(0, paletteFiltered.length - 1)));
                  } else if (e.key === 'ArrowUp') {
                    e.preventDefault();
                    setPaletteIndex((i) => Math.max(0, i - 1));
                  } else if (e.key === 'Enter') {
                    e.preventDefault();
                    paletteFiltered[paletteActive]?.run();
                  }
                }}
                placeholder={pick(lang, 'Type a command or search…', 'কমান্ড লিখুন বা খুঁজুন…')}
                aria-label={t(lang, 'commandPalette')}
                role="combobox"
                aria-expanded="true"
                aria-controls="palette-listbox"
                aria-activedescendant={paletteFiltered[paletteActive] ? `palette-item-${paletteFiltered[paletteActive].id}` : undefined}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                enterKeyHint="go"
                className="palette-input"
              />
              <button
                type="button"
                onClick={() => setPaletteOpen(false)}
                aria-label={pick(lang, 'Close command palette', 'কমান্ড প্যালেট বন্ধ করুন')}
                className="grid h-10 w-10 shrink-0 place-items-center rounded-xl text-slate-500 hover:bg-slate-100 hover:text-slate-800 cursor-pointer"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <div ref={paletteListRef} id="palette-listbox" role="listbox" className="palette-list">
              {paletteFiltered.length === 0 ? (
                <p className="px-4 py-6 text-center text-sm text-slate-500">
                  {pick(lang, 'No matching command.', 'মিলে যাওয়া কোনো কমান্ড নেই।')}
                </p>
              ) : paletteFiltered.map((action, idx) => (
                <button
                  key={action.id}
                  id={`palette-item-${action.id}`}
                  type="button"
                  role="option"
                  tabIndex={-1}
                  aria-selected={idx === paletteActive}
                  onMouseEnter={() => setPaletteIndex(idx)}
                  onClick={action.run}
                  className={`palette-item ${idx === paletteActive ? 'palette-item-active' : ''}`}
                >
                  <span className="palette-item-icon">
                    <action.Icon className="h-4 w-4" aria-hidden="true" />
                  </span>
                  <span className="flex-1 min-w-0 truncate text-left">{action.label}</span>
                  {action.hint && <span className="palette-item-hint">{action.hint}</span>}
                  {idx === paletteActive && <CornerDownLeft className="h-3.5 w-3.5 shrink-0 text-violet-600" aria-hidden="true" />}
                </button>
              ))}
            </div>
            <div className="palette-footer">
              <span><kbd className="kbd-chip">↑↓</kbd> {pick(lang, 'navigate', 'নেভিগেট')}</span>
              <span><kbd className="kbd-chip">Enter</kbd> {pick(lang, 'run', 'চালান')}</span>
              <span><kbd className="kbd-chip">Esc</kbd> {pick(lang, 'close', 'বন্ধ')}</span>
              <span><kbd className="kbd-chip">/</kbd> {pick(lang, 'focus search', 'সার্চে ফোকাস')}</span>
              <span><kbd className="kbd-chip">?</kbd> {pick(lang, 'shortcuts', 'শর্টকাট')}</span>
              <span><kbd className="kbd-chip">Ctrl K</kbd> {t(lang, 'commandPalette')}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
