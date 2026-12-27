import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  ArrowLeft, Check, Copy, FlaskConical, Gauge, Globe2, MailCheck, Network,
  Printer, Radio, RefreshCw, ShieldCheck, Trash2, X, Zap, Camera,
  AlertTriangle, Braces, Terminal,
} from 'lucide-react';
import { sanitizeInput, propagationHeadline } from '../services/proLogic';
import {
  DNS_RECORD_TYPES, SNAPSHOT_KEY, DNS_LAB_LAST_DOMAIN_KEY, resolveDnsLabInitial,
  digCommand, formatTtl, ttlRemaining,
  parseSnapshots, makeSnapshot, diffSnapshots, validateCustomResolver,
  rcodeName, type DohResult, type DnsSnapshot,
} from '../services/dnsLabLogic';
import {
  fetchDnsLab, fetchPropagationDetailed, fetchReverse, fetchCustomResolver,
  type DnsLabResult,
} from '../services/dnsLabService';
import { copyText } from './copyText';

/* DNS Lab — dedicated page, English only (user instruction).
   The rest of the site keeps its language toggle untouched. */

const card = 'rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6 min-w-0';
const h2 = 'text-base font-bold text-slate-900 flex items-center gap-2';
const ghostBtn =
  'px-3 min-h-11 rounded-lg bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 border border-slate-200 transition-colors cursor-pointer inline-flex items-center gap-1.5';
const TABS = [
  { id: 'records', label: 'All Records' },
  { id: 'health', label: 'Health Score' },
  { id: 'security', label: 'DNSSEC & Security' },
  { id: 'email', label: 'Email DNS' },
  { id: 'speed', label: 'Speed Race' },
  { id: 'propagation', label: 'Propagation' },
  { id: 'reverse', label: 'Reverse DNS' },
  { id: 'custom', label: 'Custom Resolver' },
] as const;
type TabId = (typeof TABS)[number]['id'];

function Badge({ tone, children }: { tone: 'green' | 'amber' | 'rose' | 'blue' | 'slate' | 'purple'; children: ReactNode }) {
  const tones = {
    green: 'bg-emerald-100 text-emerald-800',
    amber: 'bg-amber-100 text-amber-800',
    rose: 'bg-rose-100 text-rose-800',
    blue: 'bg-blue-100 text-blue-800',
    slate: 'bg-slate-100 text-slate-700',
    purple: 'bg-purple-100 text-purple-800',
  } as const;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-bold ${tones[tone]}`}>
      {children}
    </span>
  );
}

function statusBadge(status: string) {
  if (status === 'ok' || status === 'pass' || status === 'present' || status === 'validated' || status === 'match') {
    return <Badge tone="green">{status === 'ok' ? 'Found' : status}</Badge>;
  }
  if (status === 'warn' || status === 'signed' || status === 'medium') return <Badge tone="amber">{status}</Badge>;
  if (status === 'fail' || status === 'high' || status === 'mismatch' || status === 'error') {
    return <Badge tone="rose">{status}</Badge>;
  }
  if (status === 'nxdomain') return <Badge tone="rose">NXDOMAIN</Badge>;
  if (status === 'nodata' || status === 'missing' || status === 'not-signed' || status === 'no-ptr') {
    return <Badge tone="slate">{status === 'nodata' ? 'No data' : status}</Badge>;
  }
  return <Badge tone="slate">{status}</Badge>;
}

const MULTI_PART_SUFFIXES = new Set(['co.uk','org.uk','com.bd','net.bd','org.bd','co.in','com.au','co.nz','com.br','co.jp','com.cn','com.tw','co.kr','com.sg','com.my','co.za','com.mx','com.ar','com.tr','com.pk','com.np','com.lk']);
/** Heuristic: >2 labels and not a known multi-part public suffix => subdomain. */
function apexGuess(domain: string): string | null {
  const labels = domain.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length <= 2) return null;
  if (labels.length === 3 && MULTI_PART_SUFFIXES.has(labels.slice(1).join('.'))) return null;
  return labels.slice(-2).join('.');
}
/** Presentation dedupe for TTL detail like "(3d 21h, 3d 21h, 3d 21h)" (service fix also noted). */
function dedupeDetail(detail: string): string {
  return detail.replace(/\(([^)]+)\)/, (m, inner: string) => {
    const parts = inner.split(',').map((x) => x.trim());
    const uniq = [...new Set(parts)];
    return uniq.length === parts.length ? m : `(${uniq.join(', ')}${parts.length > uniq.length ? ` ×${parts.length}` : ''})`;
  });
}

const LAB_POLISH_CSS = `
@keyframes labFadeUp { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }
@keyframes labPop { 0% { transform: scale(.6); } 60% { transform: scale(1.25); } 100% { transform: scale(1); } }
@keyframes labBarGrow { from { transform: scaleX(0); } to { transform: scaleX(1); } }
@keyframes labShimmer { from { background-position: -200% 0; } to { background-position: 200% 0; } }
.lab-row-in { animation: labFadeUp .45s ease both; }
.lab-pop { animation: labPop .35s ease both; display: inline-flex; }
.lab-bar-grow { transform-origin: left; animation: labBarGrow .8s cubic-bezier(.22,1,.36,1) both; }
.lab-shimmer { background-image: linear-gradient(100deg, transparent 30%, rgba(139,92,246,.14) 50%, transparent 70%); background-size: 200% 100%; animation: labShimmer 1.4s linear infinite; }
.lab-tab-btn { transition: background-color .25s ease, color .25s ease, box-shadow .25s ease, transform .15s ease; }
.lab-tab-btn:active { transform: scale(.97); }
.lab-tab-underline { display: block; height: 2px; margin: 2px auto 0; border-radius: 999px; background: currentColor; transition: width .3s cubic-bezier(.22,1,.36,1), opacity .3s ease; }
@media (prefers-reduced-motion: reduce) {
  .lab-row-in, .lab-pop, .lab-bar-grow, .lab-shimmer { animation: none !important; }
  .lab-tab-btn, .lab-tab-underline { transition: none !important; }
}
`;

function HealthRing({ score }: { score: number | null }) {
  const [shown, setShown] = useState(0);
  useEffect(() => {
    if (score === null) { setShown(0); return; }
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) { setShown(score); return; }
    let raf = 0;
    const start = performance.now();
    const tick = (t: number) => {
      const k = Math.min(1, (t - start) / 900);
      setShown(Math.round(score * (1 - Math.pow(1 - k, 3))));
      if (k < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [score]);
  const r = 26;
  const c = 2 * Math.PI * r;
  return (
    <span className="relative inline-grid place-items-center shrink-0" aria-hidden="true">
      <svg width="64" height="64" viewBox="0 0 64 64" className="-rotate-90">
        <defs>
          <linearGradient id="lab-health-grad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#06b6d4" />
            <stop offset="55%" stopColor="#8b5cf6" />
            <stop offset="100%" stopColor="#ec4899" />
          </linearGradient>
        </defs>
        <circle cx="32" cy="32" r={r} fill="none" strokeWidth="6" className="stroke-slate-100" />
        <circle cx="32" cy="32" r={r} fill="none" strokeWidth="6" strokeLinecap="round"
          stroke="url(#lab-health-grad)" strokeDasharray={c}
          strokeDashoffset={c * (1 - shown / 100)}
          style={{ transition: 'stroke-dashoffset .12s linear' }} />
      </svg>
      <span className="absolute text-sm font-extrabold text-slate-900">{score === null ? '—' : shown}</span>
    </span>
  );
}

/** Defensive: services may add cached/implausible/note fields to speed rows. */
function speedNote(entry: unknown): string {
  const e = entry as { cached?: boolean; implausible?: boolean; note?: string; warning?: string } | null;
  if (!e) return '';
  if (typeof e.note === 'string' && e.note.trim()) return e.note.trim();
  if (typeof e.warning === 'string' && e.warning.trim()) return e.warning.trim();
  if (e.implausible) return 'Implausibly fast — likely a cached answer, not real network speed.';
  if (e.cached) return 'Likely cached — treat as a floor, not raw resolver speed.';
  return '';
}
function sampleMs(v: unknown): string {
  const n = typeof v === 'number' ? v : (v as { ms?: number } | null)?.ms;
  return typeof n === 'number' && Number.isFinite(n) ? `${Math.round(n)} ms` : 'unknown';
}

export function DnsLabPage({ initialDomain, fallbackDomain = '', onBack }: {
  key?: string;
  /** Explicit ?domain= from the URL — always wins when present. */
  initialDomain: string;
  /** Dashboard's current domain, used only when nothing was tested yet. */
  fallbackDomain?: string;
  onBack: () => void;
}) {
  // Returning to #/dns-lab without ?domain= restores the last domain tested
  // this session (prefilled + auto-run, so results are fresh, never stale
  // results attached to a different domain).
  const [initial] = useState(() => {
    let stored: string | null = null;
    try { stored = sessionStorage.getItem(DNS_LAB_LAST_DOMAIN_KEY); } catch { /* ignore */ }
    return resolveDnsLabInitial({ explicit: initialDomain, stored, fallback: fallbackDomain });
  });
  const [input, setInput] = useState(initial.value);
  const [result, setResult] = useState<DnsLabResult | null>(null);
  // Start loading when an auto-run is coming: first paint is the reserved
  // skeleton, not a card that gets swapped out (CLS on direct load/route change).
  const [loading, setLoading] = useState(() => initial.autoRun && sanitizeInput(initial.value).isDomain);
  const [stage, setStage] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>('records');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [copiedKey, setCopiedKey] = useState('');
  const [toast, setToast] = useState('');
  const toastTimerRef = useRef<number | undefined>(undefined);
  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(''), 2600);
  }, []);
  useEffect(() => () => window.clearTimeout(toastTimerRef.current), []);
  const [rawModal, setRawModal] = useState<{ title: string; json: string } | null>(null);
  const [now, setNow] = useState(Date.now());
  const [snapshots, setSnapshots] = useState<DnsSnapshot[]>(() => {
    try { return parseSnapshots(localStorage.getItem(SNAPSHOT_KEY)).slice(0, 20); } catch { return []; }
  });
  const [propType, setPropType] = useState('A');
  const [propOverride, setPropOverride] = useState<DnsLabResult['propagation'] | null>(null);
  const [propLoading, setPropLoading] = useState(false);
  const [manualIp, setManualIp] = useState('');
  const [manualReverse, setManualReverse] = useState<DnsLabResult['reverse'][number] | null>(null);
  const [reverseLoading, setReverseLoading] = useState(false);
  const [reverseError, setReverseError] = useState<string | null>(null);
  const [customUrl, setCustomUrl] = useState('https://dns.google/resolve');
  const [customName, setCustomName] = useState('');
  const [customType, setCustomType] = useState('A');
  const [customResult, setCustomResult] = useState<DohResult | null>(null);
  const [customError, setCustomError] = useState<string | null>(null);
  const [customLoading, setCustomLoading] = useState(false);
  const [announce, setAnnounce] = useState('');
  const [propShownType, setPropShownType] = useState('A');
  const [tabsStuck, setTabsStuck] = useState(false);
  const [headerH, setHeaderH] = useState(104);

  const seqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const propSeqRef = useRef(0);
  const reverseSeqRef = useRef(0);
  const customSeqRef = useRef(0);
  const closeRef = useRef<HTMLButtonElement>(null);
  const tabStripRef = useRef<HTMLDivElement>(null);
  const tabRefs = useRef<Partial<Record<TabId, HTMLButtonElement | null>>>({});
  const dialogRef = useRef<HTMLDivElement>(null);
  const tabBarRef = useRef<HTMLDivElement>(null);
  const rawTriggerRef = useRef<HTMLElement | null>(null);

  useEffect(() => () => { abortRef.current?.abort(); }, []);
  // Measure the real sticky header (two rows / ~101px on phone, one row on
  // desktop) so the tab strip docks BELOW it, never underneath it.
  useEffect(() => {
    const header = document.getElementById('settings-bar');
    if (!header) return;
    const measure = () => setHeaderH(Math.ceil(header.getBoundingClientRect().height));
    measure();
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(measure) : null;
    ro?.observe(header);
    window.addEventListener('resize', measure);
    return () => { ro?.disconnect(); window.removeEventListener('resize', measure); };
  }, []);
  // Shadow on the sticky tab strip once it docks under the header.
  useEffect(() => {
    const onScroll = () => {
      const el = tabBarRef.current;
      setTabsStuck(!!el && el.getBoundingClientRect().top <= headerH + 2);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
    return () => window.removeEventListener('scroll', onScroll);
  }, [result, headerH]);
  // Ctrl/Cmd+K focuses the lab domain box, same as dashboard search.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        const el = document.getElementById('dns-lab-domain') as HTMLInputElement | null;
        el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
        el?.focus();
        el?.select();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  // Keep the active pill fully inside the horizontally scrolling strip.
  useEffect(() => {
    const strip = tabStripRef.current;
    const btn = tabRefs.current[tab];
    if (!strip || !btn) return;
    const left = btn.offsetLeft - strip.offsetLeft;
    const right = left + btn.offsetWidth;
    if (left < strip.scrollLeft) strip.scrollTo({ left: Math.max(0, left - 8), behavior: 'smooth' });
    else if (right > strip.scrollLeft + strip.clientWidth) {
      strip.scrollTo({ left: right - strip.clientWidth + 8, behavior: 'smooth' });
    }
  }, [tab, result]);
  useEffect(() => {
    if (!result) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [result]);
  const closeRaw = useCallback(() => {
    setRawModal(null);
    // Return focus to the button that opened the modal.
    window.setTimeout(() => rawTriggerRef.current?.focus(), 0);
  }, []);
  const openRaw = useCallback((title: string, raw: unknown) => {
    rawTriggerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setRawModal({
      title,
      json: raw === null || raw === undefined
        ? 'No raw response — the lookup failed or no response was received, so there is nothing raw to show.'
        : JSON.stringify(raw, null, 2),
    });
  }, []);
  useEffect(() => {
    if (!rawModal) return;
    closeRef.current?.focus();
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { closeRaw(); return; }
      if (e.key !== 'Tab' || !dialogRef.current) return;
      const focusables = (Array.from(dialogRef.current.querySelectorAll(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
      )) as HTMLElement[]).filter((el) => !el.hasAttribute('disabled'));
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      else if (!dialogRef.current.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prev;
      document.removeEventListener('keydown', onKey);
    };
  }, [rawModal, closeRaw]);

  const copy = useCallback(async (key: string, text: string) => {
    const ok = await copyText(text);
    if (ok) {
      setCopiedKey(key);
      showToast('Copied to clipboard');
      window.setTimeout(() => setCopiedKey(''), 2000);
    } else {
      showToast('Copy failed — your browser blocked clipboard access.');
    }
  }, [showToast]);

  const runReverseOnly = useCallback(async (ip: string) => {
    const seq = ++reverseSeqRef.current;
    setReverseLoading(true);
    setReverseError(null);
    setManualReverse(null); // never show the previous IP's result under a new check
    setAnnounce(`Checking reverse DNS for ${ip}…`);
    try {
      const row = await fetchReverse(ip);
      if (seq === reverseSeqRef.current) { setManualReverse(row); setAnnounce(`Reverse DNS for ${ip}: ${row.verdict}.`); }
    } catch {
      if (seq === reverseSeqRef.current) {
        setReverseError('Reverse DNS lookup failed — status unknown.'); setAnnounce('Reverse DNS lookup failed — status unknown.');
      }
    } finally {
      if (seq === reverseSeqRef.current) setReverseLoading(false);
    }
  }, []);

  const run = useCallback(async (raw: string) => {
    const { clean, isIP, isDomain } = sanitizeInput(raw);
    if (!clean) { setError('Enter a domain, e.g. google.com'); return; }
    if (isIP) {
      setError(null);
      setTab('reverse');
      setManualIp(clean);
      void runReverseOnly(clean);
      return;
    }
    if (!isDomain) {
      setError(`"${raw.trim()}" is not a valid domain. Try something like google.com`);
      return;
    }
    try { sessionStorage.setItem(DNS_LAB_LAST_DOMAIN_KEY, clean); } catch { /* ignore */ }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++seqRef.current;
    propSeqRef.current++;
    setLoading(true);
    setError(null);
    setResult(null);
    setPropOverride(null);
    setPropType('A');
    setPropShownType('A');
    setAnnounce(`Running DNS test for ${clean}…`);
    setTypeFilter('ALL');
    setStage('Starting…');
    try {
      const lab = await fetchDnsLab(clean, controller.signal, (s) => {
        if (seq === seqRef.current) setStage(s);
      });
      if (seq !== seqRef.current) return;
      setResult(lab);
      setCustomName(clean);
      setAnnounce(lab.records.A.status === 'nxdomain'
        ? `DNS test finished: ${clean} does not exist (NXDOMAIN).`
        : `DNS test finished for ${clean}. Health ${lab.health.score === null ? 'unknown' : `${lab.health.score} of 100`}.`);
      try {
        const url = new URL(window.location.href);
        url.hash = `#/dns-lab?domain=${encodeURIComponent(clean)}`;
        window.history.replaceState(null, '', url.toString());
      } catch { /* ignore */ }
    } catch (e: any) {
      if (seq !== seqRef.current || e?.name === 'AbortError') return;
      setError('DNS Lab test failed — check your connection and retry.'); setAnnounce('DNS Lab test failed.');
    } finally {
      if (seq === seqRef.current) { setLoading(false); setStage(''); }
    }
  }, [runReverseOnly]);

  const autoRanRef = useRef(false);
  useEffect(() => {
    if (autoRanRef.current) return;
    autoRanRef.current = true;
    if (!initial.autoRun) {
      if (initial.value) {
        setError(`"${initial.value}" is not a valid domain. Try something like google.com`);
      }
      return;
    }
    const check = sanitizeInput(initial.value);
    if (check.isDomain) void run(initial.value);
    else if (check.isIP) {
      setTab('reverse');
      setManualIp(check.clean);
      void runReverseOnly(check.clean);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const cancel = () => {
    seqRef.current++;
    abortRef.current?.abort();
    setLoading(false);
    setStage('');
    setAnnounce('DNS test cancelled.');
  };

  const domainSnapshots = useMemo(
    () => (result ? snapshots.filter((s) => s.domain === result.domain) : []),
    [snapshots, result],
  );
  const snapshotDiff = useMemo(() => {
    if (!result || domainSnapshots.length === 0) return null;
    const current = makeSnapshot(result.domain, Object.fromEntries(
      DNS_RECORD_TYPES.map((t) => [t, result.records[t].answers.map((a) => a.data)]),
    ), result.fetchedAt);
    return diffSnapshots(domainSnapshots[0], current);
  }, [result, domainSnapshots]);

  const isNxdomain = !!result && (result.records.A.status === 'nxdomain' || result.records.AAAA.status === 'nxdomain');
  const apex = result ? apexGuess(result.domain) : null;
  const totalAnswers = result
    ? DNS_RECORD_TYPES.reduce((n, t) => n + result.records[t].answers.length, 0) : 0;
  const allError = !!result && DNS_RECORD_TYPES.every((t) => result.records[t].status === 'error');
  const snapshotBlockedReason = !result ? null
    : isNxdomain ? 'Snapshot not saved for a nonexistent domain (NXDOMAIN) — there are no records to compare later.'
    : allError ? 'Snapshot not saved: every lookup failed, so this result is unknown, not empty.'
    : totalAnswers === 0 ? 'Snapshot not saved: this result has no records to compare later.'
    : null;

  const saveSnapshot = () => {
    if (snapshotBlockedReason) { setAnnounce(snapshotBlockedReason); return; }
    if (!result) return;
    const snap = makeSnapshot(result.domain, Object.fromEntries(
      DNS_RECORD_TYPES.map((t) => [t, result.records[t].answers.map((a) => a.data)]),
    ), Date.now());
    // Saving twice must not create duplicate keys / identical entries.
    const deduped = snapshots.filter((x) =>
      !(x.domain === snap.domain &&
        JSON.stringify(x.records) === JSON.stringify(snap.records)));
    const next = [snap, ...deduped].slice(0, 20);
    setSnapshots(next);
    try { localStorage.setItem(SNAPSHOT_KEY, JSON.stringify(next)); } catch { /* quota */ }
  };
  const deleteSnapshot = (at: number, domain: string) => {
    const next = snapshots.filter((s) => !(s.at === at && s.domain === domain));
    setSnapshots(next);
    try { localStorage.setItem(SNAPSHOT_KEY, JSON.stringify(next)); } catch { /* ignore */ }
  };

  const rerunPropagation = async () => {
    if (!result) return;
    const seq = ++propSeqRef.current;
    const domain = result.domain;
    setPropLoading(true);
    try {
      const prop = await fetchPropagationDetailed(domain, propType);
      if (seq === propSeqRef.current) {
        setPropOverride(prop);
        setPropShownType(propType);
        setAnnounce(`Propagation re-checked for ${propType} records.`);
      }
    } catch {
      if (seq === propSeqRef.current) setPropOverride(null);
    } finally {
      if (seq === propSeqRef.current) setPropLoading(false);
    }
  };

  const runCustom = async () => {
    const valid = validateCustomResolver(customUrl);
    if (!valid.ok) { setCustomError('error' in valid ? valid.error : 'Invalid endpoint.'); setCustomResult(null); return; }
    const nameCheck = sanitizeInput(customName || result?.domain || '');
    if (!nameCheck.isDomain && !nameCheck.isIP) {
      setCustomError('Enter a valid domain to query.');
      setCustomResult(null);
      return;
    }
    const seq = ++customSeqRef.current;
    setCustomLoading(true);
    setCustomError(null);
    setCustomResult(null); // previous answer must not sit under "Querying…"
    setAnnounce('Querying custom resolver…');
    try {
      const r = await fetchCustomResolver(valid.url, nameCheck.clean, customType);
      if (seq === customSeqRef.current) { setCustomResult(r); setAnnounce('Custom resolver query finished.'); }
    } catch (e: any) {
      if (seq === customSeqRef.current) {
        setCustomResult(null);
        setCustomError(e?.message || 'Custom resolver query failed.');
      }
    } finally {
      if (seq === customSeqRef.current) setCustomLoading(false);
    }
  };

  const propagation = propOverride || result?.propagation;
  const fastest = result?.speed.find((s) => s.medianMs !== null);

  return (
    <main className="flex-1 w-full max-w-[1440px] mx-auto px-3 sm:px-6 lg:px-10 py-5 sm:py-8 space-y-5 sm:space-y-6 min-w-0">
      <div className="sr-only" role="status" aria-live="polite">{announce}</div>
      <style>{LAB_POLISH_CSS}</style>
      {/* Hero + primary action, visible without scrolling */}
      <section className="hero no-print relative overflow-hidden rounded-[22px] border border-white/60 bg-white/55 backdrop-blur-xl px-3 py-5 sm:px-8 sm:py-8 [@media(max-height:500px)]:py-3 shadow-xl shadow-violet-500/5">
        <div aria-hidden="true" className="hero-glow pointer-events-none absolute inset-0" />
        <div className="relative">
          <button type="button" onClick={onBack} className={`${ghostBtn} no-print mb-4 [@media(max-height:500px)]:mb-2`}>
            <ArrowLeft className="h-4 w-4" /> Back to dashboard
          </button>
          <p className="hero-kicker flex items-center gap-1.5">
            <FlaskConical className="h-3.5 w-3.5" /> DNS Lab
          </p>
          <h1 className="mt-2 text-[30px] leading-[1.05] sm:text-5xl [@media(max-height:500px)]:text-[22px] [@media(max-height:500px)]:mt-1 font-extrabold tracking-tight text-slate-900">
            DNS testing.<br /><span className="aurora-text">All in one place.</span>
          </h1>
          <p className="mt-2 text-sm sm:text-base text-slate-500 max-w-2xl [@media(max-height:500px)]:hidden">
            Every record type, health score, DNSSEC, email DNS, resolver speed,
            propagation and reverse DNS — real live queries, no fake results.
          </p>
          <form
            className="no-print mt-4 [@media(max-height:500px)]:mt-2 flex flex-col sm:flex-row gap-2 max-w-2xl"
            onSubmit={(e) => { e.preventDefault(); void run(input); }}
          >
            <label className="sr-only" htmlFor="dns-lab-domain">Domain</label>
            <input
              id="dns-lab-domain"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Domain, e.g. google.com"
              autoCapitalize="none" autoCorrect="off" spellCheck={false}
              className="flex-1 min-w-0 min-h-11 px-4 rounded-xl border border-slate-200 bg-white text-slate-900 text-base outline-none focus:border-violet-400"
            />
            {loading ? (
              <button type="button" onClick={cancel}
                style={{ minHeight: 44 }}
                className="btn-gradient min-h-11 px-6 rounded-xl text-white font-bold cursor-pointer inline-flex items-center justify-center gap-2">
                <X className="h-4 w-4" /> Cancel
              </button>
            ) : (
              <button type="submit"
                style={{ minHeight: 44 }}
                className="btn-gradient min-h-11 px-6 rounded-xl text-white font-bold cursor-pointer inline-flex items-center justify-center gap-2 shadow-md shadow-violet-500/25">
                <Zap className="h-4 w-4" /> Run DNS Test
              </button>
            )}
          </form>
          {/* Reserved-height status slot: stage/error appearing must not shift the page (CLS) */}
          <div className="min-h-6 mt-3">
          {loading && (
            <p className="text-sm text-slate-500 flex items-center gap-2" role="status">
              <RefreshCw className="h-4 w-4 animate-spin" /> {stage || 'Testing…'}
            </p>
          )}
          </div>
          {error && (
            <p role="alert" className="mt-3 text-sm text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2 max-w-2xl">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" /> {error}
            </p>
          )}
          <p className="mt-3 text-xs text-slate-500 max-w-2xl [@media(max-height:500px)]:hidden">
            Honest limits: browsers cannot do AXFR zone transfers or query authoritative
            servers directly; propagation is resolver-based, not per-country; DKIM is
            probed on common selectors only.
          </p>
        </div>
      </section>

      {loading && !result && (
        <div aria-hidden="true" className="space-y-5 sm:space-y-6">
          {/* Reserve summary-card + tab-strip space so results land without shifting (CLS) */}
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4 animate-pulse">
            {[0, 1, 2, 3].map((i) => (
              <div key={i} className="min-h-40 sm:min-h-44 bg-white rounded-2xl border border-slate-200 lab-shimmer" />
            ))}
          </div>
          <div className="min-h-[76px] sm:min-h-[68px] bg-white/85 rounded-2xl border border-slate-200 lab-shimmer" />
          <div className="min-h-64 bg-white rounded-2xl border border-slate-200 lab-shimmer" />
        </div>
      )}

      {!result && !loading && (
        <section className={card}>
          <h2 className={h2}><Network className="h-5 w-5 text-blue-600" /> What the lab tests</h2>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {DNS_RECORD_TYPES.map((t) => (
              <span key={t} className="flex-none shrink-0 whitespace-nowrap text-xs font-mono px-2 py-1 rounded-lg bg-slate-50 border border-slate-200 text-slate-700">{t}</span>
            ))}
          </div>
          <ul className="mt-4 text-sm text-slate-600 space-y-1.5 list-disc pl-5">
            <li>DNS health score with a transparent per-check breakdown</li>
            <li>DNSSEC validation, wildcard and dangling-CNAME risk checks</li>
            <li>Email DNS deep dive: SPF lookup count, DMARC, DKIM, BIMI, MTA-STS, TLS-RPT</li>
            <li>Resolver speed race, propagation, snapshots and change compare</li>
            <li>Reverse DNS with forward-confirmed (FCrDNS) check, plus custom DoH resolver</li>
          </ul>
        </section>
      )}

      {result && (
        <>
          <div className="print-only">
            <h1>CheckHost DNS Lab Report — {result.domain}</h1>
            <p>Generated: {new Date(result.fetchedAt).toLocaleString()}</p>
          </div>

          {/* Summary strip (screen only — print report repeats it) */}
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4 print:hidden">
            <section className={card}>
              <p className="text-xs font-bold text-slate-500 uppercase tracking-wide">DNS Health</p>
              <div className="flex items-center gap-3 mt-1">
                <HealthRing score={isNxdomain ? null : result.health.score} />
                <p className="text-3xl font-extrabold text-slate-900">
                  {isNxdomain ? 'N/A' : result.health.score === null ? 'Unknown' : `${result.health.score}/100`}
                </p>
              </div>
              <div className="h-2 rounded-full bg-slate-100 overflow-hidden mt-2" aria-hidden="true">
                <div className="h-full rounded-full lab-bar-grow" style={{
                  width: `${isNxdomain ? 0 : result.health.score ?? 0}%`,
                  background: 'linear-gradient(90deg,#06b6d4,#8b5cf6,#ec4899)',
                }} />
              </div>
              {isNxdomain ? (
                <p className="text-xs text-rose-700 mt-2">
                  Domain does not exist (NXDOMAIN) — health score is not applicable.
                </p>
              ) : (
                <p className="text-xs text-slate-500 mt-2">
                  {result.health.earned}/{result.health.available} points
                  {result.health.unknownCount > 0 && ` · ${result.health.unknownCount} unknown (excluded)`}
                </p>
              )}
              {!isNxdomain && apex && (
                <p className="text-xs text-amber-700 mt-2">
                  Subdomain score — NS/SOA/SPF/DMARC live on the apex, so this reads low.
                  Judge health on <b>{apex}</b>.{' '}
                  <button type="button" className="no-print underline font-bold cursor-pointer min-h-10"
                    onClick={() => { setInput(apex); void run(apex); }}>
                    Test {apex}
                  </button>
                </p>
              )}
            </section>
            <section className={card}>
              <p className="text-xs font-bold text-slate-500 uppercase tracking-wide">DNSSEC</p>
              <p className="mt-2">{isNxdomain ? <Badge tone="slate">not applicable</Badge> : statusBadge(result.dnssec.verdict)}</p>
              <p className="text-xs text-slate-500 mt-2">
                {isNxdomain
                  ? 'Domain does not exist — DNSSEC status is not applicable, not "not-signed".'
                  : <>DS {result.dnssec.dsCount ?? 'unknown'} · DNSKEY {result.dnssec.dnskeyCount ?? 'unknown'}
                    {' '}· AD {result.dnssec.ad === null ? 'unknown' : result.dnssec.ad ? 'yes' : 'no'}</>}
              </p>
            </section>
            <section className={card}>
              <p className="text-xs font-bold text-slate-500 uppercase tracking-wide">Propagation (A)</p>
              <p className="text-3xl font-extrabold text-slate-900 mt-1">
                {result.propagation.hasMajority ? `${result.propagation.percent}%`
                  : result.propagation.hasRecords ? 'No majority' : 'No records'}
              </p>
              <p className="text-xs text-slate-500 mt-2">
                {propagationHeadline(result.propagation)}
                {' '}· {result.propagation.responded}/4 resolvers responded
              </p>
              {result.propagation.hasRecords && !result.propagation.hasMajority && (
                <p className="text-xs text-amber-700 mt-1">
                  No majority — resolvers disagree right now (same wording as the
                  Propagation tab and dashboard). Not 0%, not proof of a failure.
                </p>
              )}
            </section>
            <section className={card}>
              <p className="text-xs font-bold text-slate-500 uppercase tracking-wide">Fastest resolver</p>
              <p className="text-3xl font-extrabold text-slate-900 mt-1">
                {fastest ? `${Math.round(fastest.medianMs!)} ms` : 'Unknown'}
              </p>
              <p className="text-xs text-slate-500 mt-2">
                {fastest ? `${fastest.resolver} (median of samples, incl. HTTP overhead)` : 'No resolver responded'}
                {fastest && speedNote(fastest) ? ` · ${speedNote(fastest)}` : ''}
              </p>
            </section>
          </div>

          {/* Print report: every section, not just the active tab */}
          <div className="print-only">
            <h2>Summary</h2>
            <p>{isNxdomain
              ? 'Domain does not exist (NXDOMAIN) — health and DNSSEC are not applicable.'
              : `Health ${result.health.score === null ? 'unknown' : `${result.health.score}/100`} (${result.health.earned}/${result.health.available} points, ${result.health.unknownCount} unknown excluded). DNSSEC: ${result.dnssec.verdict}.`}
              {apex && !isNxdomain ? ` Subdomain — judge health on the apex ${apex}.` : ''}</p>
            <h2>Records</h2>
            <ul>
              {DNS_RECORD_TYPES.map((t) => (
                <li key={t}>{t}: {result.records[t].status}
                  {result.records[t].answers.length > 0
                    ? ` — ${result.records[t].answers.map((a) => a.data).join('; ')}` : ''}</li>
              ))}
            </ul>
            {!isNxdomain && (<>
              <h2>Health breakdown</h2>
              <ul>{result.health.checks.map((c) => (
                <li key={c.id}>{c.label}: {c.status} ({c.status === 'unknown' ? `—/${c.max}` : `${c.points}/${c.max}`}) — {dedupeDetail(c.detail)}</li>
              ))}</ul>
            </>)}
            <h2>Email DNS</h2>
            {isNxdomain ? <p>Not applicable — domain does not exist (NXDOMAIN).</p> : (
            <p>SPF: {result.email.spf.status}{result.email.spf.record ? ` (${result.email.spf.record})` : ''} ·
              DMARC: {result.email.dmarc.status}{result.email.dmarc.record ? ` (${result.email.dmarc.record})` : ''} ·
              DKIM: {result.email.dkim.foundSelectors.length ? `found ${result.email.dkim.foundSelectors.join(', ')}` : result.email.dkim.known ? 'not found among tested selectors' : 'unknown'} ·
              BIMI: {result.email.bimi.status} · MTA-STS: {result.email.mtaSts.status} · TLS-RPT: {result.email.tlsRpt.status}</p>)}
            <h2>Resolver speed (median, incl. HTTP overhead)</h2>
            <ul>{result.speed.map((x) => (
              <li key={x.resolver}>{x.resolver}: {x.medianMs === null ? 'no response' : `${Math.round(x.medianMs)} ms median`}{speedNote(x) ? ` — ${speedNote(x)}` : ''}</li>
            ))}</ul>
            <h2>Propagation (A)</h2>
            <p>{propagationHeadline(result.propagation)} · {result.propagation.responded}/4 resolvers responded.</p>
            <h2>Reverse DNS</h2>
            {result.reverse.length === 0 ? <p>No A/AAAA addresses resolved.</p> : (
              <ul>{result.reverse.map((r, i) => (
                <li key={i}>{r.ip}: {r.verdict}{r.ptrName ? ` (${r.ptrName})` : ''}</li>
              ))}</ul>
            )}
          </div>

          <div ref={tabBarRef} style={{ top: headerH }} className={`no-print sticky z-30 -mx-1 px-1 py-2 rounded-2xl bg-white/85 backdrop-blur-xl flex flex-col gap-2 sm:flex-row sm:items-center transition-shadow duration-300 ${tabsStuck ? 'shadow-lg shadow-violet-500/15 border border-violet-200/60' : 'border border-transparent'}`}>
            <div role="tablist" aria-label="DNS Lab sections" ref={tabStripRef}
              onKeyDown={(e) => {
                const idx = TABS.findIndex((t) => t.id === tab);
                let next: number | null = null;
                if (e.key === 'ArrowRight') next = (idx + 1) % TABS.length;
                else if (e.key === 'ArrowLeft') next = (idx - 1 + TABS.length) % TABS.length;
                else if (e.key === 'Home') next = 0;
                else if (e.key === 'End') next = TABS.length - 1;
                if (next === null) return;
                e.preventDefault();
                const id = TABS[next].id;
                setTab(id);
                tabRefs.current[id]?.focus();
              }}
              className="dns-tabs flex gap-1.5 overflow-x-auto lg:flex-wrap lg:overflow-x-visible w-full min-w-0 flex-1 px-1 pt-1 pb-2.5 scroll-px-2 snap-x">
              {TABS.map(({ id, label }) => (
                <button key={id} role="tab" aria-selected={tab === id} type="button"
                  tabIndex={tab === id ? 0 : -1}
                  ref={(el) => { tabRefs.current[id] = el; }}
                  onClick={() => setTab(id)}
                  style={{ minHeight: 44 }}
                  className={`lab-tab-btn flex-none shrink-0 snap-start min-h-11 px-4 rounded-full text-sm font-bold whitespace-nowrap cursor-pointer border ${
                    tab === id
                      ? 'btn-gradient text-white border-transparent shadow-md shadow-violet-500/25'
                      : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-100'
                  }`}>
                  {label}
                  <span aria-hidden="true" className="lab-tab-underline"
                    style={{ width: tab === id ? '55%' : '0%', opacity: tab === id ? 0.9 : 0 }} />
                </button>
              ))}
            </div>
            <button type="button" onClick={() => window.print()} className={`${ghostBtn} ml-auto shrink-0`}>
              <Printer className="h-4 w-4" /> Print / Save PDF
            </button>
          </div>
          {/* copy feedback is the toast rendered at page end */}

          {tab === 'records' && (
            <section className={`${card} print:hidden`}>
              <h2 className={h2}><Globe2 className="h-5 w-5 text-blue-600" /> All records — {result.domain}</h2>
              {result.records.A.status === 'nxdomain' && (
                <p role="alert" className="mt-3 text-sm text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3">
                  This domain does not exist (NXDOMAIN). Check the spelling.
                </p>
              )}
              <div className="no-print mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Filter by record type">
                {['ALL', ...DNS_RECORD_TYPES].map((t) => {
                  const count = t === 'ALL' ? null : result.records[t].answers.length;
                  return (
                    <button key={t} type="button" onClick={() => setTypeFilter(t)}
                      style={{ minHeight: 44 }}
                      aria-pressed={typeFilter === t}
                      className={`flex-none shrink-0 whitespace-nowrap min-h-11 px-3 rounded-lg text-xs font-mono font-bold cursor-pointer border ${
                        typeFilter === t
                          ? 'btn-gradient text-white border-transparent'
                          : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                      }`}>
                      {t}{count !== null && count > 0 ? ` (${count})` : ''}
                    </button>
                  );
                })}
              </div>
              <div className="mt-4 space-y-4">
                {DNS_RECORD_TYPES.filter((t) => typeFilter === 'ALL' || typeFilter === t).map((type) => {
                  const r = result.records[type];
                  return (
                    <div key={type} className="border border-slate-200 rounded-xl p-3 sm:p-4 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-extrabold text-slate-900">{type}</span>
                        {statusBadge(r.status)}
                        <span className="text-xs text-slate-500">
                          {rcodeName(r.rcode)}{r.resolver ? ` · via ${r.resolver}` : ''}
                          {r.ad ? ' · AD ✓' : ''}
                        </span>
                        <span className="no-print ml-auto flex flex-wrap gap-1.5">
                          <button type="button" className={ghostBtn}
                            onClick={() => void copy(`dig-${type}`, digCommand(result.domain, type))}>
                            {copiedKey === `dig-${type}` ? <span className="lab-pop"><Check className="h-3.5 w-3.5 text-emerald-600" /></span> : <Terminal className="h-3.5 w-3.5" />}
                            Copy dig
                          </button>
                          <button type="button" className={ghostBtn}
                            onClick={() => openRaw(`${type} record — ${result.domain}`, r.raw)}>
                            <Braces className="h-3.5 w-3.5" /> Raw JSON
                          </button>
                        </span>
                      </div>
                      {r.status === 'error' && <p className="mt-2 text-xs text-rose-700">{r.error}</p>}
                      {r.answers.length === 0 && r.status !== 'error' && (
                        <p className="mt-2 text-xs text-slate-500">
                          {r.status === 'nxdomain' ? 'Domain does not exist.' : `No ${type} records.`}
                          {type === 'SRV' && ' SRV usually lives under a service name (e.g. _sip._tcp) — this is the apex query.'}
                          {type === 'TLSA' && ' TLSA usually lives under a port name (e.g. _443._tcp) — this is the apex query.'}
                          {type === 'PTR' && ' PTR records live under in-addr.arpa/ip6.arpa — use the Reverse DNS tab for IPs.'}
                        </p>
                      )}
                      <ul className="mt-2 space-y-1.5">
                        {r.answers.map((a, i) => (
                          <li key={`${type}-${i}`} className="lab-row-in flex flex-wrap items-start gap-2 bg-slate-50 border border-slate-200/80 rounded-lg px-3 py-2"
                            style={{ animationDelay: `${Math.min(i, 12) * 40}ms` }}>
                            <code className="flex-1 min-w-0 text-xs sm:text-sm font-mono text-slate-800 break-all">{a.data}</code>
                            <span className="text-[11px] font-semibold text-slate-500 whitespace-nowrap"
                              title={`Original TTL ${formatTtl(a.ttl)}`}>
                              TTL {formatTtl(ttlRemaining(a.ttl, r.fetchedAt, now))}
                            </span>
                            <button type="button" aria-label={`Copy ${type} record value`}
                              className="no-print grid place-items-center h-10 w-10 shrink-0 rounded-lg bg-white border border-slate-200 text-slate-500 hover:text-blue-700 hover:bg-blue-50 cursor-pointer"
                              onClick={() => void copy(`val-${type}-${i}`, a.data)}>
                              {copiedKey === `val-${type}-${i}`
                                ? <span className="lab-pop"><Check className="h-4 w-4 text-emerald-600" /></span>
                                : <Copy className="h-4 w-4 text-slate-500" />}
                            </button>
                          </li>
                        ))}
                      </ul>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {tab === 'health' && (
            <section className={`${card} print:hidden`}>
              <h2 className={h2}><Gauge className="h-5 w-5 text-blue-600" /> DNS health breakdown</h2>
              <p className="text-xs text-slate-500 mt-1">
                Score = earned ÷ available points. Unknown checks are excluded from both —
                they never silently count as a pass. Best judged on the apex domain.
                {apex && !isNxdomain && <> This is a subdomain — judge health on <b>{apex}</b>.</>}
              </p>
              {isNxdomain && (
                <p role="alert" className="mt-3 text-sm text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3">
                  This domain does not exist (NXDOMAIN), so the health score is not
                  applicable — no points are awarded for a nonexistent domain.
                </p>
              )}
              <div className="mt-4 space-y-2">
                {result.health.checks.map((c, ci) => (
                  <div key={c.id} className="lab-row-in flex flex-wrap items-start gap-2 bg-slate-50 border border-slate-200/80 rounded-xl p-3"
                    style={{ animationDelay: `${ci * 45}ms` }}>
                    <span className="font-bold text-sm text-slate-900 w-36 shrink-0">{c.label}</span>
                    {statusBadge(c.status)}
                    <span className="text-xs font-bold text-slate-600">
                      {c.status === 'unknown' ? `—/${c.max}` : `${c.points}/${c.max}`}
                    </span>
                    <span className="flex-1 min-w-0 text-xs text-slate-600">{dedupeDetail(c.detail)}</span>
                  </div>
                ))}
              </div>
            </section>
          )}

          {tab === 'security' && (
            <div className="grid gap-4 xl:grid-cols-2 items-start print:hidden">
              <section className={card}>
                <h2 className={h2}><ShieldCheck className="h-5 w-5 text-blue-600" /> DNSSEC</h2>
                <p className="mt-3 flex items-center gap-2">{isNxdomain ? <Badge tone="slate">not applicable</Badge> : statusBadge(result.dnssec.verdict)}
                  <span className="text-sm text-slate-600">
                    {isNxdomain && 'Domain does not exist — DNSSEC status is not applicable, not "not-signed".'}
                    {!isNxdomain && result.dnssec.verdict === 'validated' && 'Signed and validated by the resolver (AD flag + DS/DNSKEY).'}
                    {!isNxdomain && result.dnssec.verdict === 'signed' && 'DS/DNSKEY present, but no AD flag — not claiming validation.'}
                    {!isNxdomain && result.dnssec.verdict === 'not-signed' && 'No DS or DNSKEY — domain is not signed.'}
                    {!isNxdomain && result.dnssec.verdict === 'unknown' && 'Lookup failed — status unknown.'}
                  </span>
                </p>
                {isNxdomain ? (
                  <p className="mt-3 text-sm text-slate-600">
                    DS / DNSKEY / AD details are not applicable for a nonexistent domain.
                  </p>
                ) : (
                <ul className="mt-3 text-sm text-slate-600 space-y-1">
                  <li>DS records: <b>{result.dnssec.dsCount ?? 'unknown'}</b></li>
                  <li>DNSKEY records: <b>{result.dnssec.dnskeyCount ?? 'unknown'}</b></li>
                  <li>AD (authenticated data) flag: <b>{result.dnssec.ad === null ? 'unknown' : result.dnssec.ad ? 'yes' : 'no'}</b></li>
                  <li>RRSIG signatures seen: <b>{result.dnssec.rrsigCount}</b></li>
                </ul>
                )}
              </section>
              <section className={card}>
                <h2 className={h2}><ShieldCheck className="h-5 w-5 text-purple-600" /> Wildcard, CAA &amp; dangling CNAME</h2>
                <div className="mt-3 space-y-3 text-sm text-slate-600">
                  <p>
                    <b className="text-slate-900">Wildcard DNS:</b>{' '}
                    {isNxdomain
                      ? 'not applicable — domain does not exist (NXDOMAIN).'
                      : result.wildcard === null
                      ? 'unknown (probe failed)'
                      : result.wildcard
                        ? <>ON — random name <code className="font-mono text-xs break-all">{result.wildcardProbeName}</code> resolved.</>
                        : 'off — random subdomains do not resolve.'}
                  </p>
                  <p>
                    <b className="text-slate-900">CAA:</b>{' '}
                    {isNxdomain
                      ? 'not applicable — domain does not exist (NXDOMAIN).'
                      : result.records.CAA.status === 'error'
                      ? 'unknown (lookup failed)'
                      : result.records.CAA.answers.length
                        ? result.records.CAA.answers.map((a) => a.data).join(' | ')
                        : 'none — any CA may issue certificates.'}
                  </p>
                  <div>
                    <b className="text-slate-900">Dangling CNAME / takeover risk</b>
                    {isNxdomain ? (
                      <p className="mt-1">Not applicable — domain does not exist (NXDOMAIN).</p>
                    ) : result.dangling.length === 0 ? (
                      <p className="mt-1">No CNAME on root, www or mail to check.</p>
                    ) : (
                      <ul className="mt-2 space-y-2">
                        {result.dangling.map((d, i) => (
                          <li key={i} className="bg-slate-50 border border-slate-200/80 rounded-xl p-3">
                            <span className="font-mono text-xs break-all">{d.host} → {d.target}</span>{' '}
                            {statusBadge(d.risk)}
                            {d.service && <Badge tone="purple">{d.service}</Badge>}
                            <p className="text-xs mt-1">{d.detail}</p>
                          </li>
                        ))}
                      </ul>
                    )}
                    <p className="text-xs text-slate-500 mt-2">
                      Risk warnings only — a resolving target or a claimed service is not a takeover,
                      and a dangling target is not proof someone can claim it.
                    </p>
                  </div>
                </div>
              </section>
            </div>
          )}

          {tab === 'email' && (
            <section className={`${card} print:hidden`}>
              <h2 className={h2}><MailCheck className="h-5 w-5 text-blue-600" /> Email DNS deep dive</h2>
              {isNxdomain ? (
                <p role="alert" className="mt-3 text-sm text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3">
                  This domain does not exist (NXDOMAIN), so SPF, DMARC, DKIM, BIMI,
                  MTA-STS and TLS-RPT are not applicable — not “missing”.
                </p>
              ) : (
              <div className="mt-4 grid gap-4 lg:grid-cols-2 items-start">
                <div className="border border-slate-200 rounded-xl p-4 min-w-0">
                  <p className="flex flex-wrap items-center gap-2"><b>SPF</b> {statusBadge(result.email.spf.status)}
                    {result.email.spf.lookupCount !== null && (
                      <Badge tone={result.email.spf.overLimit ? 'rose' : 'blue'}>
                        {result.email.spf.lookupCount}/10 DNS lookups
                      </Badge>
                    )}
                  </p>
                  <p className="text-xs text-slate-600 mt-2">{result.email.spf.detail}</p>
                  {result.email.spf.record && (
                    <code className="block mt-2 text-xs font-mono bg-slate-50 border border-slate-200/80 rounded-lg p-2 break-all">
                      {result.email.spf.record}
                    </code>
                  )}
                  {result.email.spf.chain.length > 1 && (
                    <ul className="mt-2 text-xs text-slate-600 space-y-0.5">
                      {result.email.spf.chain.map((c, i) => (
                        <li key={i} className="font-mono break-all">{c.domain}: {c.mechanisms} lookup mechanism(s)</li>
                      ))}
                    </ul>
                  )}
                  {result.email.spf.loops.length > 0 && (
                    <p className="text-xs text-amber-700 mt-2">Include loop detected: {result.email.spf.loops.join(', ')}</p>
                  )}
                  {result.email.spf.countUnknown && result.email.spf.record && (
                    <p className="text-xs text-amber-700 mt-2">Some nested SPF lookups failed — the count may be incomplete.</p>
                  )}
                </div>
                <div className="border border-slate-200 rounded-xl p-4 min-w-0">
                  <p className="flex flex-wrap items-center gap-2"><b>DMARC</b> {statusBadge(result.email.dmarc.status)}</p>
                  <p className="text-xs text-slate-600 mt-2">{result.email.dmarc.detail}</p>
                  {result.email.dmarc.record && (
                    <code className="block mt-2 text-xs font-mono bg-slate-50 border border-slate-200/80 rounded-lg p-2 break-all">
                      {result.email.dmarc.record}
                    </code>
                  )}
                  {!result.email.dmarc.record && Object.keys(result.email.dmarc.tags).length > 0 && (
                    <p className="text-xs text-slate-600 mt-2">
                      {Object.entries(result.email.dmarc.tags).map(([k, v]) => `${k}=${v}`).join(' · ')}
                    </p>
                  )}
                </div>
                <div className="border border-slate-200 rounded-xl p-4 min-w-0">
                  <p className="flex flex-wrap items-center gap-2"><b>DKIM</b>
                    {result.email.dkim.foundSelectors.length > 0
                      ? <Badge tone="green">found: {result.email.dkim.foundSelectors.join(', ')}</Badge>
                      : result.email.dkim.known
                        ? <Badge tone="amber">not found among tested</Badge>
                        : <Badge tone="slate">unknown</Badge>}
                  </p>
                  <p className="text-xs text-slate-600 mt-2">
                    Common selectors probed: {result.email.dkim.testedSelectors.join(', ')}.
                    A custom selector may still exist — “not found” here is never proof of no DKIM.
                  </p>
                </div>
                <div className="border border-slate-200 rounded-xl p-4 min-w-0 space-y-3">
                  {([
                    ['BIMI', 'default._bimi', result.email.bimi],
                    ['MTA-STS', '_mta-sts', result.email.mtaSts],
                    ['TLS-RPT', '_smtp._tls', result.email.tlsRpt],
                  ] as const).map(([label, host, item]) => (
                    <div key={label}>
                      <p className="flex flex-wrap items-center gap-2"><b>{label}</b> {statusBadge(item.status)}
                        <span className="text-xs text-slate-500 font-mono">{host}.{result.domain}</span>
                      </p>
                      {item.record && (
                        <code className="block mt-1 text-xs font-mono bg-slate-50 border border-slate-200/80 rounded-lg p-2 break-all">
                          {item.record}
                        </code>
                      )}
                    </div>
                  ))}
                </div>
              </div>
              )}
            </section>
          )}

          {tab === 'speed' && (
            <section className={`${card} print:hidden`}>
              <h2 className={h2}><Gauge className="h-5 w-5 text-blue-600" /> Resolver speed race</h2>
              <p className="text-xs text-slate-500 mt-1">
                Real timed DoH queries from your browser (3 samples each, median shown).
                Timing includes HTTP/TLS overhead and possible caching — it compares
                resolvers from your connection, not raw DNS server speed.
              </p>
              <div className="mt-4 space-y-2">
                {result.speed.map((s, i) => {
                  const max = Math.max(...result.speed.map((x) => x.medianMs ?? 0), 1);
                  return (
                    <div key={s.resolver} className="lab-row-in bg-slate-50 border border-slate-200/80 rounded-xl p-3"
                      style={{ animationDelay: `${i * 70}ms` }}>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-sm text-slate-900">
                          {i === 0 && s.medianMs !== null ? '🥇 ' : ''}{s.resolver}
                        </span>
                        <span className="text-sm font-extrabold text-slate-900">
                          {s.medianMs === null ? 'no response' : `${Math.round(s.medianMs)} ms median`}
                        </span>
                        <span className="text-xs text-slate-500">
                          median of samples: {s.samples.length ? s.samples.map(sampleMs).join(', ') : 'none'}
                          {s.errors > 0 && ` · ${s.errors} failed`}
                        </span>
                        {speedNote(s) && (
                          <span className="text-[11px] font-bold px-2 py-0.5 rounded-full bg-amber-100 text-amber-800">
                            {speedNote(s)}
                          </span>
                        )}
                      </div>
                      <div className="h-2 rounded-full bg-slate-100 overflow-hidden mt-2" aria-hidden="true">
                        <div className="h-full rounded-full lab-bar-grow" style={{
                          width: `${s.medianMs === null ? 0 : Math.max(4, (s.medianMs / max) * 100)}%`,
                          background: 'linear-gradient(90deg,#06b6d4,#8b5cf6,#ec4899)',
                        }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {tab === 'propagation' && propagation && (
            <div className="space-y-4 print:hidden">
              <section className={card}>
                <h2 className={h2}><Radio className="h-5 w-5 text-blue-600" /> Propagation across resolvers</h2>
                <p className="text-xs text-slate-500 mt-1">
                  Google, Cloudflare, AliDNS and DNS.SB queried live. Resolver-based —
                  not a per-country map. Anycast/CDN domains may legitimately differ.
                </p>
                <div className="no-print mt-3 flex flex-wrap gap-2 items-center">
                  <label className="text-xs font-bold text-slate-600" htmlFor="prop-type">Record type</label>
                  <select id="prop-type" value={propType}
                    onChange={(e) => { propSeqRef.current++; setPropType(e.target.value); }}
                    className="min-h-11 px-3 rounded-xl border border-slate-200 bg-white text-slate-800 font-mono text-sm">
                    {['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'CAA'].map((t) => (
                      <option key={t} value={t}>{t}</option>
                    ))}
                  </select>
                  <button type="button" onClick={() => void rerunPropagation()} disabled={propLoading}
                    className="btn-gradient min-h-11 px-5 rounded-xl text-white text-sm font-bold cursor-pointer disabled:opacity-50">
                    {propLoading ? 'Checking…' : 'Re-check'}
                  </button>
                  <Badge tone={propagation.hasMajority && propagation.percent === 100 ? 'green' : 'amber'}>
                    {propagationHeadline(propagation)} · {propagation.responded}/4 responded
                  </Badge>
                  {propType !== propShownType && (
                    <Badge tone="amber">
                      Showing {propShownType} results — press Re-check for {propType}
                    </Badge>
                  )}
                  {propLoading && <Badge tone="blue">Checking {propType}…</Badge>}
                </div>
                <div className={`mt-4 space-y-2 ${propType !== propShownType ? 'opacity-60' : ''}`}
                  aria-label={`${propShownType} propagation results`}>
                  {propagation.rows.map((r, ri) => (
                    <div key={r.resolver} className="lab-row-in bg-slate-50 border border-slate-200/80 rounded-xl p-3 min-w-0"
                      style={{ animationDelay: `${ri * 60}ms` }}>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-sm text-slate-900">{r.resolver}</span>
                        <span className="text-[11px] font-mono text-slate-500">{propShownType}</span>
                        {r.ttl !== null && <span className="text-[11px] text-slate-500">TTL {formatTtl(r.ttl)}</span>}
                        {r.ms !== null && <span className="text-[11px] text-slate-500">{r.ms} ms</span>}
                        {r.answers !== null && (
                          <span className="ml-auto">
                            <Badge tone={propagation.hasMajority && r.match ? 'green' : 'amber'}>
                              {!propagation.hasRecords ? 'no records'
                                : !propagation.hasMajority ? 'no majority'
                                : r.match ? 'match' : 'differs'}
                            </Badge>
                          </span>
                        )}
                      </div>
                      <code className="block mt-1.5 w-full min-w-0 text-xs font-mono text-slate-700 [overflow-wrap:anywhere]">
                        {r.answers === null ? `Error: ${r.error || 'failed'}`
                          : r.answers.length ? r.answers.join(', ') : '(no records)'}
                      </code>
                    </div>
                  ))}
                </div>
              </section>

              <section className={card}>
                <h2 className={h2}><Globe2 className="h-5 w-5 text-purple-600" /> Root vs www vs mail</h2>
                <div className="mt-3 min-w-0">
                  <table className="w-full text-xs sm:text-sm table-fixed">
                    <thead>
                      <tr className="text-left text-slate-500">
                        <th className="py-2 pr-2 w-[28%]">Host</th><th className="py-2 pr-2">A</th>
                        <th className="py-2 pr-2">AAAA</th><th className="py-2">CNAME</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.hostCompare.map((row) => (
                        <tr key={row.host} className="border-t border-slate-200 align-top">
                          <td className="py-2 pr-2 font-mono font-bold text-slate-900 [overflow-wrap:anywhere]">{row.host}</td>
                          {([row.a, row.aaaa, row.cname] as const).map((vals, i) => (
                            <td key={i} className="py-2 pr-2 font-mono text-slate-700 [overflow-wrap:anywhere]">
                              {vals === null ? 'unknown' : vals.length ? vals.join(', ') : '—'}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className={card}>
                <h2 className={h2}><Camera className="h-5 w-5 text-blue-600" /> Snapshots &amp; change compare</h2>
                <p className="text-xs text-slate-500 mt-1">
                  Save today&apos;s records in this browser, re-test later, and see exactly
                  what changed. Stored locally only (max 20).
                </p>
                <div className="no-print mt-3 flex flex-wrap gap-2">
                  <button type="button" onClick={saveSnapshot} disabled={!!snapshotBlockedReason}
                    className={`${ghostBtn} disabled:opacity-50 disabled:cursor-not-allowed`}>
                    <Camera className="h-4 w-4" /> Save snapshot of this result
                  </button>
                  {snapshotBlockedReason && (
                    <p role="alert" className="text-xs text-amber-700 self-center">{snapshotBlockedReason}</p>
                  )}
                </div>
                {domainSnapshots.length === 0 && (
                  <p className="mt-3 text-sm text-slate-500 flex items-center gap-2">
                  <Camera className="h-4 w-4 text-violet-500 shrink-0" />
                  No saved snapshot for {result.domain} yet — save one above, then re-test later to see exactly what changed.
                </p>
                )}
                {domainSnapshots.length > 0 && snapshotDiff && (
                  <div className="mt-3 text-sm text-slate-600">
                    <p>
                      Comparing snapshot from {new Date(domainSnapshots[0].at).toLocaleString()} with this result:{' '}
                      {Object.keys(domainSnapshots[0].records).length === 0
                        ? <Badge tone="amber">saved snapshot was empty — comparison is not meaningful</Badge>
                        : snapshotBlockedReason
                          ? <Badge tone="amber">current result has no usable records — comparison is not meaningful</Badge>
                          : snapshotDiff.identical
                            ? <Badge tone="green">no record changes</Badge>
                            : <Badge tone="amber">{snapshotDiff.changedTypes} type(s) changed</Badge>}
                    </p>
                    <ul className="mt-2 space-y-2">
                      {snapshotDiff.rows.map((row) => (
                        <li key={row.type} className="bg-slate-50 border border-slate-200/80 rounded-xl p-3">
                          <b className="font-mono">{row.type}</b>
                          {row.added.map((v) => (
                            <p key={`a-${v}`} className="text-xs font-mono text-emerald-700 break-all">+ {v}</p>
                          ))}
                          {row.removed.map((v) => (
                            <p key={`r-${v}`} className="text-xs font-mono text-rose-700 break-all">− {v}</p>
                          ))}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {snapshots.length > 0 && (
                  <ul className="mt-4 space-y-1.5">
                    {snapshots.map((s) => (
                      <li key={`${s.domain}-${s.at}`} className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
                        <span className="font-mono font-bold text-slate-800">{s.domain}</span>
                        <span>{new Date(s.at).toLocaleString()}</span>
                        <span>{Object.keys(s.records).length} record types</span>
                        <button type="button" aria-label={`Delete snapshot of ${s.domain}`}
                          onClick={() => deleteSnapshot(s.at, s.domain)}
                          className="no-print grid place-items-center h-10 w-10 rounded-lg hover:bg-rose-50 cursor-pointer">
                          <Trash2 className="h-4 w-4 text-rose-600" />
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          )}

          {tab === 'reverse' && (
            <section className={`${card} print:hidden`}>
              <h2 className={h2}><RefreshCw className="h-5 w-5 text-blue-600" /> Reverse DNS (PTR + FCrDNS)</h2>
              <p className="text-xs text-slate-500 mt-1">
                Forward-confirmed reverse DNS: the PTR hostname must resolve back to the same IP.
              </p>
              <form className="no-print mt-3 flex flex-col sm:flex-row gap-2 max-w-xl"
                onSubmit={(e) => {
                  e.preventDefault();
                  const check = sanitizeInput(manualIp);
                  if (!check.isIP) { setReverseError('Enter a valid IPv4 or IPv6 address.'); setManualReverse(null); return; }
                  void runReverseOnly(check.clean);
                }}>
                <label className="sr-only" htmlFor="reverse-ip">IP address</label>
                <input id="reverse-ip" value={manualIp} onChange={(e) => setManualIp(e.target.value)}
                  placeholder="Check any IP, e.g. 8.8.8.8"
                  autoCapitalize="none" autoCorrect="off" spellCheck={false}
                  className="flex-1 min-w-0 min-h-11 px-4 rounded-xl border border-slate-200 bg-white text-slate-900 outline-none focus:border-violet-400" />
                <button type="submit" disabled={reverseLoading}
                  className="btn-gradient min-h-11 px-5 rounded-xl text-white text-sm font-bold cursor-pointer disabled:opacity-50">
                  {reverseLoading ? 'Checking…' : 'Check PTR'}
                </button>
              </form>
              {reverseError && <p role="alert" className="mt-2 text-xs text-rose-700">{reverseError}</p>}
              <div className="mt-4 space-y-2">
                {[...(manualReverse ? [manualReverse] : []), ...result.reverse].map((row, i) => (
                  <div key={`${row.ip}-${i}`} className="bg-slate-50 border border-slate-200/80 rounded-xl p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="font-mono font-bold text-sm text-slate-900 break-all">{row.ip}</code>
                      {statusBadge(row.verdict)}
                      <span className="text-xs text-slate-500">
                        {row.verdict === 'match' && 'PTR hostname resolves back to this IP.'}
                        {row.verdict === 'mismatch' && 'PTR hostname does NOT resolve back to this IP.'}
                        {row.verdict === 'no-ptr' && 'No PTR record.'}
                        {row.verdict === 'unknown' && 'Lookup failed — unknown.'}
                      </span>
                    </div>
                    <p className="text-xs font-mono text-slate-600 mt-1 break-all">
                      {row.ptrName || '—'} → {row.ptrHosts === null ? 'unknown'
                        : row.ptrHosts.length ? row.ptrHosts.join(', ') : '(none)'}
                    </p>
                    {row.forwardIps && row.forwardIps.length > 0 && (
                      <p className="text-xs font-mono text-slate-600 break-all">
                        forward: {row.forwardIps.join(', ')}
                      </p>
                    )}
                  </div>
                ))}
                {result.reverse.length === 0 && !manualReverse && (
                  <p className="text-sm text-slate-500 flex items-center gap-2">
                  <Network className="h-4 w-4 text-violet-500 shrink-0" />
                  No A/AAAA addresses resolved for this domain — check any IP manually above.
                </p>
                )}
              </div>
            </section>
          )}

          {tab === 'custom' && (
            <section className={`${card} print:hidden`}>
              <h2 className={h2}><Terminal className="h-5 w-5 text-blue-600" /> Custom DoH resolver</h2>
              <p className="text-xs text-slate-500 mt-1">
                Query any DNS-over-HTTPS JSON endpoint. It must allow browser access (CORS);
                many resolvers do not, and that failure is shown honestly.
              </p>
              <div className="no-print mt-3 grid gap-2 sm:grid-cols-[1fr_1fr_auto_auto]">
                <label className="sr-only" htmlFor="custom-url">DoH endpoint URL</label>
                <input id="custom-url" value={customUrl} onChange={(e) => setCustomUrl(e.target.value)}
                  placeholder="https://dns.google/resolve"
                  autoCapitalize="none" autoCorrect="off" spellCheck={false}
                  className="min-w-0 min-h-11 px-3 rounded-xl border border-slate-200 bg-white text-slate-900 font-mono text-sm outline-none focus:border-violet-400" />
                <label className="sr-only" htmlFor="custom-name">Domain to query</label>
                <input id="custom-name" value={customName} onChange={(e) => setCustomName(e.target.value)}
                  placeholder={result.domain}
                  autoCapitalize="none" autoCorrect="off" spellCheck={false}
                  className="min-w-0 min-h-11 px-3 rounded-xl border border-slate-200 bg-white text-slate-900 outline-none focus:border-violet-400" />
                <label className="sr-only" htmlFor="custom-type">Record type</label>
                <select id="custom-type" value={customType} onChange={(e) => setCustomType(e.target.value)}
                  className="min-h-11 px-3 rounded-xl border border-slate-200 bg-white text-slate-800 font-mono text-sm">
                  {DNS_RECORD_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
                <button type="button" onClick={() => void runCustom()} disabled={customLoading}
                  className="btn-gradient min-h-11 px-5 rounded-xl text-white text-sm font-bold cursor-pointer disabled:opacity-50">
                  {customLoading ? 'Querying…' : 'Query'}
                </button>
              </div>
              {customError && (
                <p role="alert" className="mt-3 text-sm text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" /> {customError}
                </p>
              )}
              {customResult && (
                <div className="mt-4">
                  <p className="flex flex-wrap items-center gap-2 text-sm">
                    <b className="font-mono">{customResult.name} {customResult.type}</b>
                    {statusBadge(customResult.status)}
                    <span className="text-xs text-slate-500">
                      {rcodeName(customResult.rcode)}
                      {customResult.ms !== undefined && ` · ${customResult.ms} ms`}
                      {customResult.ad ? ' · AD ✓' : ''}
                    </span>
                    <button type="button" className={`${ghostBtn} no-print ml-auto`}
                      onClick={() => openRaw(`Custom resolver — ${customResult.name} ${customResult.type}`, customResult.raw)}>
                      <Braces className="h-3.5 w-3.5" /> Raw JSON
                    </button>
                  </p>
                  <ul className="mt-2 space-y-1.5">
                    {customResult.answers.map((a, i) => (
                      <li key={i} className="flex flex-wrap gap-2 bg-slate-50 border border-slate-200/80 rounded-lg px-3 py-2">
                        <code className="flex-1 min-w-0 text-xs sm:text-sm font-mono text-slate-800 break-all">{a.data}</code>
                        <span className="text-[11px] text-slate-500">TTL {formatTtl(a.ttl)}</span>
                      </li>
                    ))}
                    {customResult.answers.length === 0 && (
                      <li className="text-sm text-slate-500">No {customResult.type} records in the answer.</li>
                    )}
                  </ul>
                </div>
              )}
            </section>
          )}
        </>
      )}

      {/* Reverse-only entry (IP typed in the domain box, no lab result yet) */}
      {!result && tab === 'reverse' && (manualReverse || reverseLoading) && (
        <section className={card}>
          <h2 className={h2}><RefreshCw className="h-5 w-5 text-blue-600" /> Reverse DNS</h2>
          {reverseLoading && <p className="mt-2 text-sm text-slate-500">Checking…</p>}
          {manualReverse && (
            <div className="mt-3 bg-slate-50 border border-slate-200/80 rounded-xl p-3">
              <p className="flex flex-wrap items-center gap-2">
                <code className="font-mono font-bold text-slate-900 break-all">{manualReverse.ip}</code>
                {statusBadge(manualReverse.verdict)}
              </p>
              <p className="text-xs font-mono text-slate-600 mt-1 break-all">
                {manualReverse.ptrName} → {manualReverse.ptrHosts?.join(', ') || '(none)'}
              </p>
            </div>
          )}
        </section>
      )}

      {/* Raw JSON modal — clamped to the phone viewport */}
      {rawModal && (
        <div className="no-print fixed inset-0 z-50 flex items-center justify-center p-3 box-border bg-slate-900/40 backdrop-blur-xs"
          onClick={closeRaw} role="presentation">
          <div ref={dialogRef} role="dialog" aria-modal="true" aria-label={rawModal.title}
            onClick={(e) => e.stopPropagation()}
            className="relative box-border min-w-0 w-full max-w-[min(48rem,calc(100vw-24px))] rounded-xl bg-white border border-slate-200 shadow-2xl flex flex-col max-h-[calc(100dvh-24px)] overflow-hidden">
            <div className="p-4 sm:p-5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-white min-w-0">
              <h3 className="text-base font-bold text-slate-800 break-words min-w-0 flex-1 basis-48">{rawModal.title}</h3>
              <span className="flex flex-wrap items-center gap-2 min-w-0">
                <button type="button" className={`${ghostBtn}`}
                  onClick={() => void copy('raw-json', rawModal.json)}>
                  {copiedKey === 'raw-json'
                    ? <span className="lab-pop"><Check className="h-3.5 w-3.5 text-emerald-600" /></span>
                    : <Copy className="h-3.5 w-3.5" />}
                  {copiedKey === 'raw-json' ? 'Copied!' : 'Copy'}
                </button>
                <button ref={closeRef} type="button" aria-label="Close"
                  onClick={closeRaw}
                  className="grid place-items-center h-10 w-10 shrink-0 rounded-lg text-slate-400 hover:text-slate-800 hover:bg-slate-100 transition-colors cursor-pointer">
                  <X className="h-5 w-5" />
                </button>
              </span>
            </div>
            <div className="p-4 sm:p-5 overflow-auto flex-1 min-w-0 min-h-0 font-mono text-xs text-slate-800 bg-slate-50 border-y border-slate-200">
              <pre className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] max-w-full">{rawModal.json}</pre>
            </div>
          </div>
        </div>
      )}
      {toast && (
        <div role="status" aria-live="polite"
          className="no-print fixed bottom-20 sm:bottom-6 left-1/2 -translate-x-1/2 z-[60] max-w-[calc(100vw-2rem)] px-4 py-2.5 rounded-xl bg-slate-900 text-white text-xs font-semibold shadow-xl flex items-center gap-2">
          <Check className="h-4 w-4 text-emerald-400 shrink-0" />
          <span className="break-words">{toast}</span>
        </div>
      )}
    </main>
  );
}
