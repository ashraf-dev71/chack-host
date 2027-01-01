import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Equal,
  HelpCircle,
  Info,
  RefreshCw,
  XCircle,
} from 'lucide-react';
import { pick, t, type Lang, type StringKey } from '../i18n';
import {
  classify,
  fetchResolverCheck,
  normalizeHostname,
  validateValue,
  type RecordType,
  type ResolverSample,
  type Verdict,
} from '../services/resolverCheck';

interface ResolverCheckPanelProps {
  lang: Lang;
  domain: string;
}

const TYPES: RecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT'];
const PLACEHOLDERS: Record<string, string> = {
  A: '203.0.113.10',
  AAAA: '2001:db8::1',
  CNAME: 'target.example.net',
  MX: '10 mail.example.com',
  TXT: 'v=spf1 include:_spf.example.com ~all',
};
const STALE_MS = 5 * 60 * 1000;

type VerdictKind =
  | 'unknown' | 'nxdomain' | 'nodata' | 'old' | 'exact' | 'extras'
  | 'mixed' | 'none' | 'agree' | 'disagree';
type RowStatus = 'answered' | 'nodata' | 'nxdomain' | 'partial' | 'unknown';

interface SampleState {
  samples: ResolverSample[];
  name: string;
  type: RecordType;
  checkedAt: number;
}
interface ValuePair {
  type: RecordType;
  newValue?: string;
  oldValue?: string;
}

function fill(template: string, vars: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}
function fmtTime(lang: Lang, ms: number): string {
  return new Date(ms).toLocaleTimeString(lang === 'bn' ? 'bn-BD' : 'en-GB', {
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  });
}
function fmtClock(lang: Lang, ms: number): string {
  return new Date(ms).toLocaleTimeString(lang === 'bn' ? 'bn-BD' : 'en-GB', {
    hour: '2-digit', minute: '2-digit', hour12: false,
  });
}

/** The service is built in parallel; normalize its enum spellings here so the
 *  UI never depends on exact kind/status strings. */
function mapKind(raw: unknown): VerdictKind {
  const k = String(raw ?? '').toLowerCase();
  if (k.includes('nxdomain') || k.includes('nx-domain')) return 'nxdomain';
  if (k.includes('nodata') || k.includes('no-data') || k.includes('no_record') || k.includes('no-record')) return 'nodata';
  if (k.includes('old')) return 'old';
  if (k.includes('exact')) return 'exact';
  if (k.includes('extra') || k.includes('partial')) return 'extras';
  if (k.includes('mixed') || k.includes('split') || k.includes('some')) return 'mixed';
  if (k.includes('disagree') || k.includes('differ')) return 'disagree';
  if (k.includes('agree')) return 'agree';
  if (k.includes('none') || k.includes('not-found') || k.includes('no-match') || k.includes('absent') || k.includes('missing')) return 'none';
  return 'unknown';
}
function mapStatus(sample: ResolverSample): RowStatus {
  const s = String((sample as { status?: unknown }).status ?? '').toLowerCase();
  if (s.includes('nx')) return 'nxdomain';
  if (s.includes('nodata') || s.includes('no-data') || s.includes('empty') || s.includes('no-record')) return 'nodata';
  if (s.includes('partial') || s.includes('truncat') || s.includes('cname')) return 'partial';
  if (s.includes('ok') || s.includes('answer') || s.includes('success') || s.includes('found') || s.includes('records')) return 'answered';
  if (Array.isArray(sample.values) && sample.values.length > 0) return 'answered';
  return 'unknown';
}
/** recheckAfter may arrive as epoch ms, epoch s, seconds-from-check, ISO or Date. */
function toEpochMs(raw: unknown, checkedAt: number): number | null {
  if (raw == null) return null;
  if (raw instanceof Date) return Number.isNaN(raw.getTime()) ? null : raw.getTime();
  if (typeof raw === 'string') {
    const parsed = Date.parse(raw);
    return Number.isNaN(parsed) ? null : parsed;
  }
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    if (raw > 1e12) return raw;
    if (raw > 1e9) return raw * 1000;
    return checkedAt + raw * 1000;
  }
  return null;
}
const RESOLVER_NAMES: Record<string, string> = { cloudflare: 'Cloudflare', google: 'Google' };
function resolverDisplay(id: unknown): string {
  const key = String(id ?? '');
  return RESOLVER_NAMES[key.toLowerCase()] ?? (key ? key[0].toUpperCase() + key.slice(1) : key);
}
function normalizeName(raw: string): string | null {
  try {
    const r = normalizeHostname(raw) as unknown;
    if (typeof r === 'string') {
      const name = r.trim();
      if (!name || /^\d{1,3}(\.\d{1,3}){3}$/.test(name) || name.includes(':')) return null;
      return name;
    }
    if (r && typeof r === 'object') {
      const o = r as Record<string, unknown>;
      if (o.ok === false) return null;
      for (const key of ['hostname', 'name', 'canonical', 'value']) {
        if (typeof o[key] === 'string' && (o[key] as string).trim()) return (o[key] as string).trim();
      }
    }
  } catch { /* fall through to invalid */ }
  return null;
}
interface ValueCheck { canonical?: string; errorKey?: string }
function checkValue(type: RecordType, raw: string): ValueCheck {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  try {
    const r = validateValue(type, trimmed) as unknown as Record<string, unknown>;
    if (r && r.ok) {
      const canonical = [r.canonical, r.value].find((v) => typeof v === 'string' && v) as string | undefined;
      return { canonical: canonical ?? trimmed };
    }
    return { errorKey: typeof r?.errorKey === 'string' ? r.errorKey : 'invalid' };
  } catch {
    return { errorKey: 'invalid' };
  }
}
function errorStringKey(lang: Lang, type: RecordType, raw: string, errorKey: string): StringKey {
  const k = errorKey.toLowerCase();
  const value = raw.trim();
  const ipLike = /^\d{1,3}(\.\d{1,3}){3}$/.test(value) || value.includes(':');
  if (k.includes('same') || k.includes('equal')) return 'resolverErrSameValue';
  if (k.includes('txt') || k.includes('partial') || k.includes('full') || k.includes('substring')) return 'resolverErrTxtFull';
  if ((type === 'A' || type === 'AAAA') && (k.includes('hostname') || /[a-z]/i.test(value.replace(/^[0-9a-f:]+$/i, '')))) {
    return 'resolverErrHostnameForIp';
  }
  if ((type === 'CNAME' || type === 'MX') && (k.includes('ip') || ipLike)) return 'resolverErrIpForHostname';
  void lang;
  return 'resolverErrInvalidValue';
}

export default function ResolverCheckPanel({ lang, domain }: ResolverCheckPanelProps) {
  const [hostname, setHostname] = useState(domain);
  const [type, setType] = useState<RecordType>('A');
  const [newRaw, setNewRaw] = useState('');
  const [oldRaw, setOldRaw] = useState('');
  const [oldOpen, setOldOpen] = useState(false);
  const [sample, setSample] = useState<SampleState | null>(null);
  const [loading, setLoading] = useState(false);
  const [nameError, setNameError] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [lastGoodPair, setLastGoodPair] = useState<ValuePair>({ type: 'A' });
  const [announced, setAnnounced] = useState('');
  const runId = useRef(0);
  const typeBtnRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const run = useCallback(async (rawName: string, recordType: RecordType) => {
    const name = normalizeName(rawName);
    if (!name) {
      setNameError(true);
      return;
    }
    setNameError(false);
    const id = ++runId.current;
    setLoading(true);
    try {
      const samples = await fetchResolverCheck(name, recordType);
      if (runId.current !== id) return;
      setSample({ samples: Array.isArray(samples) ? samples : [], name, type: recordType, checkedAt: Date.now() });
      setNow(Date.now());
    } catch {
      if (runId.current !== id) return;
      setSample({ samples: [], name, type: recordType, checkedAt: Date.now() });
      setNow(Date.now());
    } finally {
      if (runId.current === id) setLoading(false);
    }
  }, []);

  // Mounted only after the user taps "Check resolvers" — this first fetch is
  // that tap's request; nothing fires before it.
  useEffect(() => {
    void run(domain, 'A');
    return () => { runId.current += 1; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [domain]);

  const pendingChange = sample !== null
    && (type !== sample.type || normalizeName(hostname) !== sample.name);
  // Values are judged against the sampled type while a change is pending, so
  // the previous verdict stays honest until Recheck.
  const effectiveType = sample?.type ?? type;

  const newCheck = useMemo(() => checkValue(effectiveType, newRaw), [effectiveType, newRaw]);
  const oldCheck = useMemo(() => checkValue(effectiveType, oldRaw), [effectiveType, oldRaw]);
  const sameValue = Boolean(
    newCheck.canonical && oldCheck.canonical && newCheck.canonical === oldCheck.canonical,
  );
  const pairValid = !newCheck.errorKey && !oldCheck.errorKey && !sameValue;
  const candidatePair: ValuePair = {
    type: effectiveType,
    newValue: newCheck.canonical,
    oldValue: oldCheck.canonical,
  };
  useEffect(() => {
    if (!pairValid) return;
    setLastGoodPair((prev) => (
      prev.type === candidatePair.type
      && prev.newValue === candidatePair.newValue
      && prev.oldValue === candidatePair.oldValue
        ? prev
        : candidatePair
    ));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pairValid, candidatePair.type, candidatePair.newValue, candidatePair.oldValue]);
  // Invalid input keeps the previous verdict: classify the last good pair.
  const effectivePair: ValuePair = pairValid
    ? candidatePair
    : lastGoodPair.type === effectiveType
      ? lastGoodPair
      : { type: effectiveType };

  const verdict: Verdict | null = useMemo(() => {
    if (!sample || sample.samples.length === 0) return null;
    try {
      return classify(sample.samples, {
        name: sample.name,
        type: sample.type,
        newValue: effectivePair.newValue,
        oldValue: effectivePair.oldValue,
        checkedAt: sample.checkedAt,
      });
    } catch {
      return null;
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sample, effectivePair.newValue, effectivePair.oldValue]);

  const kind: VerdictKind = verdict ? mapKind((verdict as { kind?: unknown }).kind) : 'unknown';
  const answering = verdict?.answering ?? 0;
  const total = verdict?.total ?? sample?.samples.length ?? 0;
  const partialCount = verdict?.partial ?? 0;
  const unknownCount = verdict?.unknown ?? Math.max(0, total - answering - partialCount);
  const checkedAt = verdict?.checkedAt && typeof verdict.checkedAt === 'number'
    ? verdict.checkedAt
    : sample?.checkedAt ?? 0;
  const recheckAfterMs = verdict ? toEpochMs(verdict.recheckAfter, checkedAt) : null;
  const extrasList = useMemo(() => {
    const fromVerdict = Array.isArray(verdict?.extras) ? verdict.extras.map(String) : [];
    const partialTargets = (sample?.samples ?? [])
      .map((s) => s.partialTarget)
      .filter((v): v is string => Boolean(v));
    return [...new Set([...fromVerdict, ...partialTargets])];
  }, [verdict, sample]);
  const agreeValues = (sample?.samples ?? []).find((s) => s.values.length > 0)?.values ?? [];
  const agreeValue = agreeValues.length > 2
    ? `${agreeValues[0]} (${t(lang, 'resolverMoreValues').replace('{count}', String(agreeValues.length - 1))})`
    : Array.isArray(verdict?.agreeValue)
      ? verdict.agreeValue.join(', ')
      : verdict?.agreeValue ?? '';
  const dnssecResolvers = Array.isArray(verdict?.dnssecLikelyResolvers)
    ? verdict.dnssecLikelyResolvers.map(resolverDisplay)
    : (sample?.samples ?? []).filter((s) => s.dnssecLikely).map((s) => resolverDisplay(s.resolver));

  const minTtl = useMemo(() => {
    const ttls = (sample?.samples ?? [])
      .map((s) => s.ttl)
      .filter((v): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0);
    return ttls.length ? Math.min(...ttls) : null;
  }, [sample]);
  const stale = sample !== null && now - checkedAt >= STALE_MS;
  const expired = sample !== null && !stale && minTtl !== null && now > checkedAt + minTtl * 1000;

  // Freshness flips without polling requests: wake at the expiry/stale edges.
  useEffect(() => {
    if (!sample || stale) return;
    const edges = [checkedAt + STALE_MS];
    if (minTtl !== null) edges.push(checkedAt + minTtl * 1000 + 1);
    const next = Math.min(...edges.filter((e) => e > Date.now()));
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(() => setNow(Date.now()), Math.max(0, next - Date.now()));
    return () => window.clearTimeout(timer);
  }, [sample, checkedAt, minTtl, stale, now]);

  const sibling = sample
    ? sample.name.startsWith('www.') ? sample.name.slice(4) : `www.${sample.name}`
    : '';
  const uncheckedTypes = sample?.type === 'A' ? 'AAAA' : sample?.type === 'AAAA' ? 'A' : 'A/AAAA';

  const verdictText = !sample
    ? ''
    : fill(t(lang, (
      {
        unknown: 'resolverVerdictUnknown',
        nxdomain: 'resolverVerdictNxdomain',
        nodata: 'resolverVerdictNodata',
        old: 'resolverVerdictOld',
        exact: 'resolverVerdictExact',
        extras: 'resolverVerdictExtras',
        mixed: 'resolverVerdictMixed',
        none: 'resolverVerdictNone',
        agree: 'resolverVerdictAgree',
        disagree: 'resolverVerdictDisagree',
      } as Record<VerdictKind, StringKey>
    )[kind]), {
      name: sample.name,
      type: sample.type,
      time: fmtTime(lang, checkedAt),
      answering,
      total,
      extras: extrasList.join(', ') || '—',
      value: agreeValue || '—',
    });
  const freshnessText = stale
    ? t(lang, 'resolverStaleNote')
    : expired
      ? t(lang, 'resolverExpiredNote')
      : '';
  const liveText = sample
    ? [freshnessText, verdictText].filter(Boolean).join(' ')
    : '';
  // Announce settled verdicts, local reclassifications and the stale flip —
  // debounced so typing does not spam the live region.
  useEffect(() => {
    if (!liveText || liveText === announced) return;
    const timer = window.setTimeout(() => setAnnounced(liveText), 500);
    return () => window.clearTimeout(timer);
  }, [liveText, announced]);

  const bannerStyle: Record<VerdictKind, string> = {
    exact: 'bg-emerald-50 border-emerald-200 text-emerald-800',
    agree: 'bg-emerald-50 border-emerald-200 text-emerald-800',
    old: 'bg-amber-50 border-amber-200 text-amber-800',
    extras: 'bg-amber-50 border-amber-200 text-amber-800',
    nxdomain: 'bg-rose-50 border-rose-200 text-rose-800',
    mixed: 'bg-blue-50 border-blue-200 text-blue-800',
    none: 'bg-blue-50 border-blue-200 text-blue-800',
    disagree: 'bg-blue-50 border-blue-200 text-blue-800',
    nodata: 'bg-slate-50 border-slate-200 text-slate-700',
    unknown: 'bg-slate-50 border-slate-200 text-slate-700',
  };
  const BannerIcon = {
    exact: CheckCircle2,
    agree: Equal,
    old: AlertTriangle,
    extras: AlertTriangle,
    nxdomain: XCircle,
    mixed: Info,
    none: Info,
    disagree: Info,
    nodata: HelpCircle,
    unknown: HelpCircle,
  }[kind];

  const statusMeta: Record<RowStatus, { key: StringKey; chip: string }> = {
    answered: { key: 'resolverStatusAnswered', chip: 'bg-emerald-100 text-emerald-800' },
    nodata: { key: 'resolverStatusNodata', chip: 'bg-slate-100 text-slate-700' },
    nxdomain: { key: 'resolverStatusNxdomain', chip: 'bg-rose-100 text-rose-800' },
    partial: { key: 'resolverStatusPartial', chip: 'bg-amber-100 text-amber-800' },
    unknown: { key: 'resolverStatusUnknown', chip: 'bg-slate-100 text-slate-700' },
  };

  const inputClass = 'min-h-11 w-full min-w-0 rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-sm text-slate-800 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500';
  const showRecheckAfter = recheckAfterMs !== null
    && !['nxdomain', 'nodata', 'exact', 'agree', 'unknown'].includes(kind);

  return (
    <section
      aria-label={t(lang, 'resolverCheckBtn')}
      aria-busy={loading}
      className="mt-4 min-w-0 space-y-4 rounded-2xl border border-slate-200 bg-slate-50 p-4 shadow-inner sm:p-5"
    >
      <div aria-live="polite" role="status" className="sr-only">{announced}</div>

      {/* Hostname */}
      <div className="min-w-0">
        <label htmlFor="resolver-hostname" className="mb-1.5 block text-xs font-bold uppercase tracking-wider text-slate-700">
          {t(lang, 'resolverHostnameLabel')}
        </label>
        <input
          id="resolver-hostname"
          value={hostname}
          onChange={(e) => { setHostname(e.target.value); setNameError(false); }}
          onKeyDown={(e) => { if (e.key === 'Enter') void run(hostname, type); }}
          aria-invalid={nameError || undefined}
          aria-describedby={nameError ? 'resolver-hostname-error' : 'resolver-hostname-hint'}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          className={inputClass}
        />
        {nameError ? (
          <p id="resolver-hostname-error" role="alert" className="mt-1.5 text-xs font-semibold text-rose-700">
            {t(lang, 'resolverErrInvalidName')}
          </p>
        ) : (
          <p id="resolver-hostname-hint" className="mt-1.5 break-words text-[11px] text-slate-500">
            {t(lang, 'resolverHostnameHint')}
          </p>
        )}
      </div>

      {/* Record type */}
      <div
        role="group"
        aria-label={t(lang, 'resolverTypeLabel')}
        className="grid grid-cols-5 gap-1 rounded-xl bg-slate-100 p-1"
      >
        {TYPES.map((recordType, idx) => (
          <button
            key={recordType}
            ref={(el) => { typeBtnRefs.current[idx] = el; }}
            type="button"
            aria-pressed={type === recordType}
            onClick={() => setType(recordType)}
            onKeyDown={(e) => {
              let next: number | null = null;
              if (e.key === 'ArrowRight') next = (idx + 1) % TYPES.length;
              else if (e.key === 'ArrowLeft') next = (idx - 1 + TYPES.length) % TYPES.length;
              if (next === null) return;
              e.preventDefault();
              setType(TYPES[next]);
              typeBtnRefs.current[next]?.focus();
            }}
            className={`min-h-11 min-w-0 rounded-lg px-1 text-xs font-bold transition-colors cursor-pointer sm:text-sm ${
              type === recordType
                ? 'btn-gradient text-white shadow-md shadow-violet-500/25'
                : 'text-slate-600 hover:bg-white hover:text-slate-900'
            }`}
          >
            {recordType}
          </button>
        ))}
      </div>

      {pendingChange && sample && !nameError && (
        <p className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs font-semibold text-amber-800">
          {t(lang, 'resolverPendingChange')}
        </p>
      )}

      {/* Verdict */}
      {!sample ? (
        <div className="flex min-h-11 items-center gap-2.5 rounded-xl border border-slate-200 bg-white p-3.5 text-sm font-semibold text-slate-600" aria-hidden="true">
          <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-blue-600" />
          {t(lang, 'checking')}
        </div>
      ) : (
        <div className={`rounded-xl border p-3.5 ${stale ? 'border-slate-200 bg-slate-100 text-slate-600 saturate-50' : bannerStyle[kind]}`}>
          <div className="flex min-w-0 items-start gap-2.5">
            <BannerIcon className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <p className="break-words text-sm font-semibold leading-relaxed">{verdictText}</p>
              {kind === 'exact' && (
                <p className="mt-1 break-words text-xs leading-relaxed opacity-90">
                  {fill(t(lang, 'resolverUnchecked'), { types: uncheckedTypes, sibling })}
                </p>
              )}
              {dnssecResolvers.length > 0 && (
                <p className="mt-1 break-words text-xs font-semibold leading-relaxed">
                  {fill(t(lang, 'resolverDnssecLikely'), { resolvers: dnssecResolvers.join(', ') })}
                </p>
              )}
              <p className="mt-1.5 text-[11px] font-semibold opacity-80">
                {fill(t(lang, 'resolverCounts'), {
                  answering, total, partial: partialCount, unknown: unknownCount,
                })}
              </p>
              {freshnessText && (
                <p className="mt-1 text-xs font-bold">{freshnessText}</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* New / old values — editing reclassifies locally, zero requests */}
      <div className="min-w-0">
        <label htmlFor="resolver-new-value" className="mb-1.5 block text-xs font-bold uppercase tracking-wider text-slate-700">
          {t(lang, 'resolverNewValueLabel')}
        </label>
        <input
          id="resolver-new-value"
          value={newRaw}
          onChange={(e) => setNewRaw(e.target.value)}
          placeholder={`${pick(lang, 'e.g.', 'যেমন')} ${PLACEHOLDERS[type]}`}
          aria-invalid={Boolean(newCheck.errorKey) || undefined}
          aria-describedby={newCheck.errorKey ? 'resolver-new-error' : undefined}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          className={inputClass}
        />
        {newCheck.errorKey && (
          <p id="resolver-new-error" role="alert" className="mt-1.5 text-xs font-semibold text-rose-700">
            {t(lang, errorStringKey(lang, effectiveType, newRaw, newCheck.errorKey))}
          </p>
        )}
      </div>

      <div className="min-w-0">
        <button
          type="button"
          aria-expanded={oldOpen}
          aria-controls="resolver-old-wrap"
          onClick={() => setOldOpen((v) => !v)}
          className="inline-flex min-h-11 items-center gap-1.5 rounded-lg px-2 text-xs font-bold text-blue-700 transition-colors hover:bg-blue-50 cursor-pointer"
        >
          <ChevronDown className={`h-4 w-4 shrink-0 transition-transform ${oldOpen ? 'rotate-180' : ''}`} aria-hidden="true" />
          {t(lang, 'resolverOldValueToggle')}
        </button>
        {oldOpen && (
          <div id="resolver-old-wrap" className="mt-1.5">
            <input
              id="resolver-old-value"
              aria-label={t(lang, 'resolverOldValueToggle')}
              value={oldRaw}
              onChange={(e) => setOldRaw(e.target.value)}
              placeholder={`${pick(lang, 'e.g.', 'যেমন')} ${PLACEHOLDERS[type]}`}
              aria-invalid={Boolean(oldCheck.errorKey || sameValue) || undefined}
              aria-describedby={oldCheck.errorKey || sameValue ? 'resolver-old-error' : undefined}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className={inputClass}
            />
            {(oldCheck.errorKey || sameValue) && (
              <p id="resolver-old-error" role="alert" className="mt-1.5 text-xs font-semibold text-rose-700">
                {sameValue
                  ? t(lang, 'resolverErrSameValue')
                  : t(lang, errorStringKey(lang, effectiveType, oldRaw, oldCheck.errorKey ?? 'invalid'))}
              </p>
            )}
          </div>
        )}
      </div>

      {/* Resolver rows */}
      {!sample ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" aria-hidden="true">
          {['Cloudflare', 'Google'].map((name) => (
            <div key={name} className="animate-pulse rounded-xl border border-slate-200 bg-white p-3">
              <p className="text-sm font-bold text-slate-700">{name}</p>
              <p className="mt-2 text-xs text-slate-500">{t(lang, 'checking')}</p>
            </div>
          ))}
        </div>
      ) : (
        <div className={`grid grid-cols-1 gap-2 sm:grid-cols-2 ${stale ? 'opacity-75 saturate-50' : ''}`}>
          {sample.samples.map((row, idx) => {
            const status = mapStatus(row);
            const meta = statusMeta[status];
            return (
              <div key={`${String(row.resolver)}-${idx}`} className="min-w-0 rounded-xl border border-slate-200 bg-white p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="min-w-0 break-words text-sm font-bold text-slate-800">{resolverDisplay(row.resolver)}</span>
                  <span className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${meta.chip}`}>
                    {t(lang, meta.key)}
                  </span>
                </div>
                {Array.isArray(row.values) && row.values.length > 0 ? (
                  <ul className="mt-2 space-y-1">
                    {row.values.map((value, vi) => (
                      <li key={vi} className="break-all font-mono text-xs font-semibold text-slate-700">{String(value)}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-2 font-mono text-xs text-slate-400">—</p>
                )}
                {row.partialTarget && (
                  <p className="mt-1.5 break-all font-mono text-[11px] text-amber-700">
                    → {String(row.partialTarget)}
                  </p>
                )}
                {row.dnssecLikely && (
                  <p className="mt-1.5 text-[11px] font-bold text-amber-700">
                    {fill(t(lang, 'resolverDnssecLikely'), { resolvers: resolverDisplay(row.resolver) })}
                  </p>
                )}
                {row.error && status === 'unknown' && (
                  <p className="mt-1.5 break-words text-[11px] text-rose-700">
                    {lang === 'bn' ? t(lang, 'resolverStatusUnknown') : String(row.error).slice(0, 160)}
                  </p>
                )}
                <p className="mt-2 text-[11px] font-semibold text-slate-500">
                  {typeof row.ttl === 'number' ? `TTL ${row.ttl}s` : 'TTL —'}
                  {' · '}
                  {typeof row.latencyMs === 'number' && row.latencyMs > 0 ? `${Math.round(row.latencyMs)}ms` : '—'}
                </p>
              </div>
            );
          })}
        </div>
      )}

      {/* Checked-at / recheck-after / Recheck */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 text-[11px] font-semibold leading-relaxed text-slate-500">
          {sample && (
            <p className="break-words">
              {fill(t(lang, 'resolverCheckedAt'), {
                time: fmtTime(lang, checkedAt), name: sample.name, type: sample.type,
              })}
            </p>
          )}
          {showRecheckAfter && recheckAfterMs !== null && (
            <p className="break-words">
              {fill(t(lang, 'resolverRecheckAfter'), { time: fmtClock(lang, recheckAfterMs) })}
            </p>
          )}
        </div>
        <button
          type="button"
          onClick={() => void run(hostname, type)}
          disabled={loading}
          className="btn-gradient inline-flex min-h-11 shrink-0 items-center gap-2 rounded-xl px-4 text-sm font-bold text-white shadow-md shadow-violet-500/25 transition-opacity hover:opacity-90 disabled:cursor-wait disabled:opacity-60 cursor-pointer"
        >
          <RefreshCw className={`h-4 w-4 shrink-0 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          {loading ? t(lang, 'checking') : t(lang, 'resolverRecheck')}
        </button>
      </div>

      <p className="break-words text-[11px] leading-relaxed text-slate-500">
        {t(lang, 'resolverScopeNote')}
      </p>
    </section>
  );
}
