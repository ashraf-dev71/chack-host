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

/* DNS Lab — dedicated page, English only (user instruction).
   The rest of the site keeps its language toggle untouched. */

const card = 'rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6 min-w-0';
const h2 = 'text-base font-bold text-slate-900 flex items-center gap-2';
const ghostBtn =
  'px-3 min-h-10 rounded-lg bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 border border-slate-200 transition-colors cursor-pointer inline-flex items-center gap-1.5';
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
  const [loading, setLoading] = useState(false);
  const [stage, setStage] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>('records');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [copiedKey, setCopiedKey] = useState('');
  const [copyFailed, setCopyFailed] = useState(false);
  const [rawModal, setRawModal] = useState<{ title: string; json: string } | null>(null);
  const [now, setNow] = useState(Date.now());
  const [snapshots, setSnapshots] = useState<DnsSnapshot[]>(() => {
    try { return parseSnapshots(localStorage.getItem(SNAPSHOT_KEY)); } catch { return []; }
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

  const seqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const propSeqRef = useRef(0);
  const reverseSeqRef = useRef(0);
  const customSeqRef = useRef(0);
  const closeRef = useRef<HTMLButtonElement>(null);
  const tabStripRef = useRef<HTMLDivElement>(null);
  const tabRefs = useRef<Partial<Record<TabId, HTMLButtonElement | null>>>({});

  useEffect(() => () => { abortRef.current?.abort(); }, []);
  // Ctrl/Cmd+K focuses the lab domain box, same as dashboard search.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        document.getElementById('dns-lab-domain')?.focus();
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
  useEffect(() => {
    if (!rawModal) return;
    closeRef.current?.focus();
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setRawModal(null); };
    document.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prev;
      document.removeEventListener('keydown', onKey);
    };
  }, [rawModal]);

  const copy = useCallback(async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setCopyFailed(false);
      window.setTimeout(() => setCopiedKey(''), 2000);
    } catch {
      setCopyFailed(true);
      window.setTimeout(() => setCopyFailed(false), 2500);
    }
  }, []);

  const runReverseOnly = useCallback(async (ip: string) => {
    const seq = ++reverseSeqRef.current;
    setReverseLoading(true);
    setReverseError(null);
    try {
      const row = await fetchReverse(ip);
      if (seq === reverseSeqRef.current) setManualReverse(row);
    } catch {
      if (seq === reverseSeqRef.current) {
        setReverseError('Reverse DNS lookup failed — status unknown.');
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
    setTypeFilter('ALL');
    setStage('Starting…');
    try {
      const lab = await fetchDnsLab(clean, controller.signal, (s) => {
        if (seq === seqRef.current) setStage(s);
      });
      if (seq !== seqRef.current) return;
      setResult(lab);
      setCustomName(clean);
      try {
        const url = new URL(window.location.href);
        url.hash = `#/dns-lab?domain=${encodeURIComponent(clean)}`;
        window.history.replaceState(null, '', url.toString());
      } catch { /* ignore */ }
    } catch (e: any) {
      if (seq !== seqRef.current || e?.name === 'AbortError') return;
      setError('DNS Lab test failed — check your connection and retry.');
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

  const saveSnapshot = () => {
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
      if (seq === propSeqRef.current) setPropOverride(prop);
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
      return;
    }
    const seq = ++customSeqRef.current;
    setCustomLoading(true);
    setCustomError(null);
    try {
      const r = await fetchCustomResolver(valid.url, nameCheck.clean, customType);
      if (seq === customSeqRef.current) setCustomResult(r);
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
      {/* Hero + primary action, visible without scrolling */}
      <section className="hero relative overflow-hidden rounded-[22px] border border-white/60 bg-white/55 backdrop-blur-xl px-3 py-5 sm:px-8 sm:py-8 shadow-xl shadow-violet-500/5">
        <div aria-hidden="true" className="hero-glow pointer-events-none absolute inset-0" />
        <div className="relative">
          <button type="button" onClick={onBack} className={`${ghostBtn} no-print mb-4`}>
            <ArrowLeft className="h-4 w-4" /> Back to dashboard
          </button>
          <p className="hero-kicker flex items-center gap-1.5">
            <FlaskConical className="h-3.5 w-3.5" /> DNS Lab
          </p>
          <h1 className="mt-2 text-[30px] leading-[1.05] sm:text-5xl font-extrabold tracking-tight text-slate-900">
            DNS testing.<br /><span className="aurora-text">All in one place.</span>
          </h1>
          <p className="mt-2 text-sm sm:text-base text-slate-500 max-w-2xl">
            Every record type, health score, DNSSEC, email DNS, resolver speed,
            propagation and reverse DNS — real live queries, no fake results.
          </p>
          <form
            className="no-print mt-4 flex flex-col sm:flex-row gap-2 max-w-2xl"
            onSubmit={(e) => { e.preventDefault(); void run(input); }}
          >
            <label className="sr-only" htmlFor="dns-lab-domain">Domain</label>
            <input
              id="dns-lab-domain"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Enter a domain, e.g. google.com"
              autoCapitalize="none" autoCorrect="off" spellCheck={false}
              className="flex-1 min-w-0 min-h-11 px-4 rounded-xl border border-slate-200 bg-white text-slate-900 text-base outline-none focus:border-violet-400"
            />
            {loading ? (
              <button type="button" onClick={cancel}
                className="btn-gradient min-h-11 px-6 rounded-xl text-white font-bold cursor-pointer inline-flex items-center justify-center gap-2">
                <X className="h-4 w-4" /> Cancel
              </button>
            ) : (
              <button type="submit"
                className="btn-gradient min-h-11 px-6 rounded-xl text-white font-bold cursor-pointer inline-flex items-center justify-center gap-2 shadow-md shadow-violet-500/25">
                <Zap className="h-4 w-4" /> Run DNS Test
              </button>
            )}
          </form>
          {loading && (
            <p className="mt-3 text-sm text-slate-500 flex items-center gap-2" role="status">
              <RefreshCw className="h-4 w-4 animate-spin" /> {stage || 'Testing…'}
            </p>
          )}
          {error && (
            <p role="alert" className="mt-3 text-sm text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2 max-w-2xl">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" /> {error}
            </p>
          )}
          <p className="mt-3 text-xs text-slate-500 max-w-2xl">
            Honest limits: browsers cannot do AXFR zone transfers or query authoritative
            servers directly; propagation is resolver-based, not per-country; DKIM is
            probed on common selectors only.
          </p>
        </div>
      </section>

      {loading && !result && (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4 animate-pulse" aria-hidden="true">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-28 bg-white rounded-2xl border border-slate-200" />
          ))}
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

          {/* Summary strip */}
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <section className={card}>
              <p className="text-xs font-bold text-slate-500 uppercase tracking-wide">DNS Health</p>
              <p className="text-3xl font-extrabold text-slate-900 mt-1">
                {result.health.score === null ? 'Unknown' : `${result.health.score}/100`}
              </p>
              <div className="h-2 rounded-full bg-slate-100 overflow-hidden mt-2" aria-hidden="true">
                <div className="h-full rounded-full" style={{
                  width: `${result.health.score ?? 0}%`,
                  background: 'linear-gradient(90deg,#06b6d4,#8b5cf6,#ec4899)',
                }} />
              </div>
              <p className="text-xs text-slate-500 mt-2">
                {result.health.earned}/{result.health.available} points
                {result.health.unknownCount > 0 && ` · ${result.health.unknownCount} unknown (excluded)`}
              </p>
            </section>
            <section className={card}>
              <p className="text-xs font-bold text-slate-500 uppercase tracking-wide">DNSSEC</p>
              <p className="mt-2">{statusBadge(result.dnssec.verdict)}</p>
              <p className="text-xs text-slate-500 mt-2">
                DS {result.dnssec.dsCount ?? 'unknown'} · DNSKEY {result.dnssec.dnskeyCount ?? 'unknown'}
                {' '}· AD {result.dnssec.ad === null ? 'unknown' : result.dnssec.ad ? 'yes' : 'no'}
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
            </section>
            <section className={card}>
              <p className="text-xs font-bold text-slate-500 uppercase tracking-wide">Fastest resolver</p>
              <p className="text-3xl font-extrabold text-slate-900 mt-1">
                {fastest ? `${Math.round(fastest.medianMs!)} ms` : 'Unknown'}
              </p>
              <p className="text-xs text-slate-500 mt-2">
                {fastest ? `${fastest.resolver} (median, incl. HTTP overhead)` : 'No resolver responded'}
              </p>
            </section>
          </div>

          <div className="no-print flex flex-col gap-2 sm:flex-row sm:items-center">
            <div role="tablist" aria-label="DNS Lab sections" ref={tabStripRef}
              className="dns-tabs flex gap-1.5 overflow-x-auto w-full min-w-0 flex-1 pb-1">
              {TABS.map(({ id, label }) => (
                <button key={id} role="tab" aria-selected={tab === id} type="button"
                  ref={(el) => { tabRefs.current[id] = el; }}
                  onClick={() => setTab(id)}
                  className={`flex-none shrink-0 min-h-10 px-4 rounded-full text-sm font-bold whitespace-nowrap cursor-pointer border ${
                    tab === id
                      ? 'btn-gradient text-white border-transparent'
                      : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-100'
                  }`}>
                  {label}
                </button>
              ))}
            </div>
            <button type="button" onClick={() => window.print()} className={`${ghostBtn} ml-auto`}>
              <Printer className="h-4 w-4" /> Print / Save PDF
            </button>
          </div>
          {copyFailed && <p role="alert" className="text-xs text-rose-700">Copy failed — your browser blocked clipboard access.</p>}

          {tab === 'records' && (
            <section className={card}>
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
                      aria-pressed={typeFilter === t}
                      className={`flex-none shrink-0 whitespace-nowrap min-h-10 px-3 rounded-lg text-xs font-mono font-bold cursor-pointer border ${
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
                            {copiedKey === `dig-${type}` ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Terminal className="h-3.5 w-3.5" />}
                            Copy dig
                          </button>
                          <button type="button" className={ghostBtn}
                            onClick={() => setRawModal({
                              title: `${type} record — ${result.domain}`,
                              json: JSON.stringify(r.raw, null, 2),
                            })}>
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
                          <li key={`${type}-${i}`} className="flex flex-wrap items-start gap-2 bg-slate-50 border border-slate-200/80 rounded-lg px-3 py-2">
                            <code className="flex-1 min-w-0 text-xs sm:text-sm font-mono text-slate-800 break-all">{a.data}</code>
                            <span className="text-[11px] font-semibold text-slate-500 whitespace-nowrap"
                              title={`Original TTL ${formatTtl(a.ttl)}`}>
                              TTL {formatTtl(ttlRemaining(a.ttl, r.fetchedAt, now))}
                            </span>
                            <button type="button" aria-label={`Copy ${type} record value`}
                              className="no-print grid place-items-center h-10 w-10 shrink-0 rounded-lg hover:bg-slate-100 cursor-pointer"
                              onClick={() => void copy(`val-${type}-${i}`, a.data)}>
                              {copiedKey === `val-${type}-${i}`
                                ? <Check className="h-4 w-4 text-emerald-600" />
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
            <section className={card}>
              <h2 className={h2}><Gauge className="h-5 w-5 text-blue-600" /> DNS health breakdown</h2>
              <p className="text-xs text-slate-500 mt-1">
                Score = earned ÷ available points. Unknown checks are excluded from both —
                they never silently count as a pass. Best judged on the apex domain.
              </p>
              <div className="mt-4 space-y-2">
                {result.health.checks.map((c) => (
                  <div key={c.id} className="flex flex-wrap items-start gap-2 bg-slate-50 border border-slate-200/80 rounded-xl p-3">
                    <span className="font-bold text-sm text-slate-900 w-36 shrink-0">{c.label}</span>
                    {statusBadge(c.status)}
                    <span className="text-xs font-bold text-slate-600">
                      {c.status === 'unknown' ? `—/${c.max}` : `${c.points}/${c.max}`}
                    </span>
                    <span className="flex-1 min-w-0 text-xs text-slate-600">{c.detail}</span>
                  </div>
                ))}
              </div>
            </section>
          )}

          {tab === 'security' && (
            <div className="grid gap-4 xl:grid-cols-2 items-start">
              <section className={card}>
                <h2 className={h2}><ShieldCheck className="h-5 w-5 text-blue-600" /> DNSSEC</h2>
                <p className="mt-3 flex items-center gap-2">{statusBadge(result.dnssec.verdict)}
                  <span className="text-sm text-slate-600">
                    {result.dnssec.verdict === 'validated' && 'Signed and validated by the resolver (AD flag + DS/DNSKEY).'}
                    {result.dnssec.verdict === 'signed' && 'DS/DNSKEY present, but no AD flag — not claiming validation.'}
                    {result.dnssec.verdict === 'not-signed' && 'No DS or DNSKEY — domain is not signed.'}
                    {result.dnssec.verdict === 'unknown' && 'Lookup failed — status unknown.'}
                  </span>
                </p>
                <ul className="mt-3 text-sm text-slate-600 space-y-1">
                  <li>DS records: <b>{result.dnssec.dsCount ?? 'unknown'}</b></li>
                  <li>DNSKEY records: <b>{result.dnssec.dnskeyCount ?? 'unknown'}</b></li>
                  <li>AD (authenticated data) flag: <b>{result.dnssec.ad === null ? 'unknown' : result.dnssec.ad ? 'yes' : 'no'}</b></li>
                  <li>RRSIG signatures seen: <b>{result.dnssec.rrsigCount}</b></li>
                </ul>
              </section>
              <section className={card}>
                <h2 className={h2}><ShieldCheck className="h-5 w-5 text-purple-600" /> Wildcard, CAA &amp; dangling CNAME</h2>
                <div className="mt-3 space-y-3 text-sm text-slate-600">
                  <p>
                    <b className="text-slate-900">Wildcard DNS:</b>{' '}
                    {result.wildcard === null
                      ? 'unknown (probe failed)'
                      : result.wildcard
                        ? <>ON — random name <code className="font-mono text-xs break-all">{result.wildcardProbeName}</code> resolved.</>
                        : 'off — random subdomains do not resolve.'}
                  </p>
                  <p>
                    <b className="text-slate-900">CAA:</b>{' '}
                    {result.records.CAA.status === 'error'
                      ? 'unknown (lookup failed)'
                      : result.records.CAA.answers.length
                        ? result.records.CAA.answers.map((a) => a.data).join(' | ')
                        : 'none — any CA may issue certificates.'}
                  </p>
                  <div>
                    <b className="text-slate-900">Dangling CNAME / takeover risk</b>
                    {result.dangling.length === 0 ? (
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
            <section className={card}>
              <h2 className={h2}><MailCheck className="h-5 w-5 text-blue-600" /> Email DNS deep dive</h2>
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
                  {Object.keys(result.email.dmarc.tags).length > 0 && (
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
            </section>
          )}

          {tab === 'speed' && (
            <section className={card}>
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
                    <div key={s.resolver} className="bg-slate-50 border border-slate-200/80 rounded-xl p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-sm text-slate-900">
                          {i === 0 && s.medianMs !== null ? '🥇 ' : ''}{s.resolver}
                        </span>
                        <span className="text-sm font-extrabold text-slate-900">
                          {s.medianMs === null ? 'no response' : `${Math.round(s.medianMs)} ms median`}
                        </span>
                        <span className="text-xs text-slate-500">
                          samples: {s.samples.length ? s.samples.map((v) => `${v}ms`).join(', ') : 'none'}
                          {s.errors > 0 && ` · ${s.errors} failed`}
                        </span>
                      </div>
                      <div className="h-2 rounded-full bg-slate-100 overflow-hidden mt-2" aria-hidden="true">
                        <div className="h-full rounded-full" style={{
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
            <div className="space-y-4">
              <section className={card}>
                <h2 className={h2}><Radio className="h-5 w-5 text-blue-600" /> Propagation across resolvers</h2>
                <p className="text-xs text-slate-500 mt-1">
                  Google, Cloudflare, AliDNS and DNS.SB queried live. Resolver-based —
                  not a per-country map. Anycast/CDN domains may legitimately differ.
                </p>
                <div className="no-print mt-3 flex flex-wrap gap-2 items-center">
                  <label className="text-xs font-bold text-slate-600" htmlFor="prop-type">Record type</label>
                  <select id="prop-type" value={propType}
                    onChange={(e) => { propSeqRef.current++; setPropType(e.target.value); setPropOverride(null); }}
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
                </div>
                <div className="mt-4 space-y-2">
                  {propagation.rows.map((r) => (
                    <div key={r.resolver} className="flex flex-wrap items-start gap-2 bg-slate-50 border border-slate-200/80 rounded-xl p-3">
                      <span className="font-bold text-sm text-slate-900 w-24 shrink-0">{r.resolver}</span>
                      <code className="flex-1 min-w-0 text-xs font-mono text-slate-700 break-all">
                        {r.answers === null ? `Error: ${r.error || 'failed'}`
                          : r.answers.length ? r.answers.join(', ') : '(no records)'}
                      </code>
                      {r.ttl !== null && <span className="text-[11px] text-slate-500">TTL {formatTtl(r.ttl)}</span>}
                      {r.ms !== null && <span className="text-[11px] text-slate-500">{r.ms} ms</span>}
                      {r.answers !== null && (
                        <Badge tone={propagation.hasMajority && r.match ? 'green' : 'amber'}>
                          {!propagation.hasRecords ? 'no records'
                            : !propagation.hasMajority ? 'no majority'
                            : r.match ? 'match' : 'differs'}
                        </Badge>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              <section className={card}>
                <h2 className={h2}><Globe2 className="h-5 w-5 text-purple-600" /> Root vs www vs mail</h2>
                <div className="mt-3 overflow-x-auto">
                  <table className="w-full text-xs sm:text-sm min-w-[520px]">
                    <thead>
                      <tr className="text-left text-slate-500">
                        <th className="py-2 pr-3">Host</th><th className="py-2 pr-3">A</th>
                        <th className="py-2 pr-3">AAAA</th><th className="py-2">CNAME</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.hostCompare.map((row) => (
                        <tr key={row.host} className="border-t border-slate-200 align-top">
                          <td className="py-2 pr-3 font-mono font-bold text-slate-900 break-all">{row.host}</td>
                          {([row.a, row.aaaa, row.cname] as const).map((vals, i) => (
                            <td key={i} className="py-2 pr-3 font-mono text-slate-700 break-all">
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
                  <button type="button" onClick={saveSnapshot} className={ghostBtn}>
                    <Camera className="h-4 w-4" /> Save snapshot of this result
                  </button>
                </div>
                {domainSnapshots.length === 0 && (
                  <p className="mt-3 text-sm text-slate-500">No saved snapshot for {result.domain} yet.</p>
                )}
                {domainSnapshots.length > 0 && snapshotDiff && (
                  <div className="mt-3 text-sm text-slate-600">
                    <p>
                      Comparing snapshot from {new Date(domainSnapshots[0].at).toLocaleString()} with this result:{' '}
                      {snapshotDiff.identical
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
            <section className={card}>
              <h2 className={h2}><RefreshCw className="h-5 w-5 text-blue-600" /> Reverse DNS (PTR + FCrDNS)</h2>
              <p className="text-xs text-slate-500 mt-1">
                Forward-confirmed reverse DNS: the PTR hostname must resolve back to the same IP.
              </p>
              <form className="no-print mt-3 flex flex-col sm:flex-row gap-2 max-w-xl"
                onSubmit={(e) => {
                  e.preventDefault();
                  const check = sanitizeInput(manualIp);
                  if (!check.isIP) { setReverseError('Enter a valid IPv4 or IPv6 address.'); return; }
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
                  <p className="text-sm text-slate-500">No A/AAAA addresses resolved for this domain.</p>
                )}
              </div>
            </section>
          )}

          {tab === 'custom' && (
            <section className={card}>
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
                      onClick={() => setRawModal({
                        title: `Custom resolver — ${customResult.name} ${customResult.type}`,
                        json: JSON.stringify(customResult.raw, null, 2),
                      })}>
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
          onClick={() => setRawModal(null)} role="presentation">
          <div role="dialog" aria-modal="true" aria-label={rawModal.title}
            onClick={(e) => e.stopPropagation()}
            className="relative box-border min-w-0 w-full max-w-[min(48rem,calc(100vw-24px))] rounded-xl bg-white border border-slate-200 shadow-2xl flex flex-col max-h-[calc(100dvh-24px)] overflow-hidden">
            <div className="p-4 sm:p-5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-white min-w-0">
              <h3 className="text-base font-bold text-slate-800 break-words min-w-0 flex-1 basis-48">{rawModal.title}</h3>
              <span className="flex flex-wrap items-center gap-2 min-w-0">
                <button type="button" className={`${ghostBtn}`}
                  onClick={() => void copy('raw-json', rawModal.json)}>
                  {copiedKey === 'raw-json'
                    ? <Check className="h-3.5 w-3.5 text-emerald-600" />
                    : <Copy className="h-3.5 w-3.5" />}
                  {copiedKey === 'raw-json' ? 'Copied!' : 'Copy'}
                </button>
                <button ref={closeRef} type="button" aria-label="Close"
                  onClick={() => setRawModal(null)}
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
    </main>
  );
}
