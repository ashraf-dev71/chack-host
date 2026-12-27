import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle, Check, Copy, Download, Globe2, ListChecks, MailCheck,
  Network, Radio, ShieldAlert,
} from 'lucide-react';
import type { IPDetails } from '../types';
import { pick, t, type Lang } from '../i18n';
import { csvCell, emailScore, scoreRingPercent, isPrivateIpAddress, normalizeIpAddress, parseBulkInput, propagationSummary, propagationHeadline, type PropagationResult } from '../services/proLogic';
import { fetchPropagation, fetchRdap, fetchSslInfo, fetchSubdomains, fetchVisitorIps } from '../services/proService';
import { fetchBulkLite, fetchIPDetails, resolveDomainToIP, resolveReverseDNS, sanitizeInput } from '../services/ipService';
import { copyText } from './copyText';

const card = 'rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6';
const h2 = 'text-base font-bold text-slate-900 flex items-center gap-2';
const btn =
  'inline-flex min-h-11 items-center px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer shrink-0';
const ghostBtn =
  'px-3 min-h-10 rounded-lg bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 border border-slate-200 transition-colors cursor-pointer inline-flex items-center gap-1.5';

/* Small local toast for copy/export feedback (no global toast system). */
function LocalToast({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div role="status" aria-live="polite"
      className="no-print fixed bottom-20 sm:bottom-6 left-1/2 -translate-x-1/2 z-[60] max-w-[calc(100vw-2rem)] px-4 py-2.5 rounded-xl bg-slate-900 text-white text-xs font-semibold shadow-xl flex items-center gap-2">
      <Check className="h-4 w-4 text-emerald-400 shrink-0" />
      <span className="break-words">{message}</span>
    </div>
  );
}
function useToast() {
  const [toast, setToast] = useState('');
  const timer = useRef<number | undefined>(undefined);
  const show = (msg: string) => {
    setToast(msg);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setToast(''), 2600);
  };
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return { toast, show };
}

/* In-flight dedupe so auto-run on domain lookup (incl. remount/StrictMode
   double effects and returning from DNS Lab) never fires duplicate calls. */
const inFlight = new Map<string, Promise<unknown>>();
function deduped<T>(key: string, run: () => Promise<T>): Promise<T> {
  const existing = inFlight.get(key) as Promise<T> | undefined;
  if (existing) return existing;
  const promise = run().finally(() => { inFlight.delete(key); });
  inFlight.set(key, promise);
  return promise;
}

function ErrorNote({ message }: { message: string }) {
  return (
    <p role="alert" className="mt-3 text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
      <AlertTriangle className="h-4 w-4 shrink-0" /> {message}
    </p>
  );
}

/** Animated score count-up (polish); instant under prefers-reduced-motion. */
function CountUp({ value }: { value: number }) {
  const [shown, setShown] = useState(value);
  useEffect(() => {
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      setShown(value);
      return;
    }
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - start) / 650);
      setShown(Math.round(value * (1 - Math.pow(1 - p, 3))));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  return <>{shown}</>;
}

/* ---------------- DNS propagation ---------------- */
export function PropagationCard({ domain, lang, onSummary }: {
  domain: string;
  lang: Lang;
  onSummary?: (text: string) => void;
}) {
  const [type, setType] = useState('A');
  const [results, setResults] = useState<PropagationResult[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const runSeq = useRef(0);
  const autoKeyRef = useRef('');

  const run = async (runType = type) => {
    const seq = ++runSeq.current;
    const runDomain = domain;
    setLoading(true);
    setError(null);
    try {
      const r = await deduped(`prop:${runDomain.toLowerCase()}:${runType}`,
        () => fetchPropagation(runDomain, runType));
      if (seq !== runSeq.current) return;
      setResults(r);
      const s = propagationSummary(r);
      onSummary?.(lang === 'bn'
        ? `${runDomain}-এর ${runType} রেকর্ড: ${propagationHeadline(s, 'bn')}`
        : `${runType} record for ${runDomain}: ${propagationHeadline(s)}`);
      if (s.responded === 0) setError(pick(lang, 'No resolver responded. Check your connection and retry.', 'কোনো রিজলভার সাড়া দেয়নি। কানেকশন দেখে আবার চেষ্টা করুন।'));
    } catch {
      if (seq === runSeq.current) setError(pick(lang, 'Propagation check failed.', 'প্রোপাগেশন চেক ব্যর্থ হয়েছে।'));
    } finally {
      if (seq === runSeq.current) setLoading(false);
    }
  };

  // Auto-run once per domain lookup (deduped in-flight); manual Re-run stays.
  useEffect(() => {
    const key = `${domain.toLowerCase()}:A`;
    if (!domain || autoKeyRef.current === key) return;
    autoKeyRef.current = key;
    setType('A');
    setResults(null);
    void run('A');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [domain]);

  const summary = results ? propagationSummary(results) : null;

  return (
    <section className={`${card} ${results ? '' : 'no-print'}`}>
      <h2 className={h2}><Radio className="h-5 w-5 text-blue-600" />{t(lang, 'propagation')}</h2>
      <p className="text-xs text-slate-500 mt-1">
        Google, Cloudflare, AliDNS, DNS.SB — {t(lang, 'propagationNote')}
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <select
          value={type}
          onChange={(e) => { runSeq.current++; setType(e.target.value); setResults(null); setError(null); setLoading(false); }}
          className="px-3 py-2.5 rounded-xl border border-slate-200 text-sm font-mono bg-white text-slate-800"
          aria-label={pick(lang, 'Record type', 'রেকর্ডের ধরন')}
        >
          {['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'CAA'].map((x) => (
            <option key={x} value={x}>{x}</option>
          ))}
        </select>
        <button onClick={() => void run()} disabled={loading} className={btn}>
          {loading ? t(lang, 'checking') : results ? pick(lang, 'Re-check', 'আবার চেক') : t(lang, 'run')}
        </button>
        {summary && summary.responded > 0 && (
          <span className={`self-center px-3 py-1.5 rounded-full text-xs font-bold break-words min-w-0 ${summary.hasMajority && summary.percent === 100 ? 'bg-emerald-100 text-emerald-800' : summary.hasRecords ? 'bg-amber-100 text-amber-800' : 'bg-slate-100 text-slate-700'}`}>
            {propagationHeadline(summary, lang)} · {summary.responded}/4 {pick(lang, 'responded', 'সাড়া দিয়েছে')}
          </span>
        )}
      </div>
      {summary && summary.hasRecords && !summary.hasMajority && (
        <p role="note" className="mt-2 text-xs text-amber-900 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
          {pick(lang,
            'No majority means the resolvers disagree right now — the same wording DNS Lab uses. It is not 0% propagation and not proof of a failure; anycast/CDN answers often differ legitimately.',
            'সংখ্যাগরিষ্ঠ উত্তর নেই মানে রিজলভারগুলো এখন একমত নয় — DNS Lab-এও একই ভাষা ব্যবহার হয়। এটি ০% প্রোপাগেশন নয়, ব্যর্থতার প্রমাণও নয়; anycast/CDN উত্তরে এমন পার্থক্য স্বাভাবিক হতে পারে।')}
        </p>
      )}
      {error && <ErrorNote message={error} />}
      {results && (
        <div className="mt-4 space-y-2">
          {results.map((r, i) => (
            <div key={r.resolver} className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 flex flex-wrap items-start justify-between gap-2">
              <span className="text-xs font-bold text-slate-800 w-20 sm:w-24 shrink-0">{r.resolver}</span>
              <span className="flex-1 min-w-0 text-xs font-mono text-slate-700 break-words [overflow-wrap:anywhere]">
                {r.answers === null ? `${pick(lang, 'Error', 'ত্রুটি')}: ${r.error || pick(lang, 'failed', 'ব্যর্থ')}` : r.answers.length ? r.answers.join(', ') : pick(lang, '(no records)', '(কোনো রেকর্ড নেই)')}
              </span>
              {r.answers !== null && (
                <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${summary!.hasMajority && summary!.matches[i] ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'}`}>
                  {!summary!.hasRecords ? pick(lang, 'No records', 'রেকর্ড নেই') : !summary!.hasMajority ? pick(lang, 'No majority', 'সংখ্যাগরিষ্ঠ নেই') : summary!.matches[i] ? pick(lang, 'Match', 'মিলেছে') : pick(lang, 'Differs', 'আলাদা')}
                </span>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

/* ---------------- Subdomain finder ---------------- */
export function SubdomainCard({ domain, lang, onSelect }: {
  domain: string;
  lang: Lang;
  onSelect: (host: string) => void;
}) {
  const [subs, setSubs] = useState<string[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copiedSub, setCopiedSub] = useState('');
  const { toast, show: showToast } = useToast();
  const runSeq = useRef(0);
  const autoKeyRef = useRef('');

  const run = async () => {
    const seq = ++runSeq.current;
    setLoading(true);
    setError(null);
    try {
      const found = await deduped(`subs:${domain.toLowerCase()}`, () => fetchSubdomains(domain));
      if (seq === runSeq.current) setSubs(found);
    } catch (e: any) {
      if (seq === runSeq.current) setError(e?.message || pick(lang, 'Subdomain lookup failed.', 'সাবডোমেইন খোঁজ ব্যর্থ হয়েছে।'));
    } finally {
      if (seq === runSeq.current) setLoading(false);
    }
  };

  // Auto-run once per domain lookup (deduped in-flight).
  useEffect(() => {
    const key = domain.toLowerCase();
    if (!domain || autoKeyRef.current === key) return;
    autoKeyRef.current = key;
    setSubs(null); setShowAll(false);
    void run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [domain]);

  const visible = subs ? (showAll ? subs : subs.slice(0, 30)) : [];

  return (
    <section className={`${card} ${subs ? '' : 'no-print'}`}>
      <h2 className={h2}><Network className="h-5 w-5 text-purple-600" />{t(lang, 'subdomains')}</h2>
      <p className="text-xs text-slate-500 mt-1">{t(lang, 'ctNote')}</p>
      <div className="mt-3 flex flex-wrap gap-2 items-center">
        <button onClick={() => void run()} disabled={loading} className={btn}>
          {loading ? t(lang, 'checking') : subs ? pick(lang, 'Re-check', 'আবার চেক') : t(lang, 'run')}
        </button>
        {subs && (
          <span className="text-xs font-semibold text-slate-600">
            {subs.length} {pick(lang, 'found', 'পাওয়া গেছে')}
            {subs.length > visible.length && <> · {pick(lang, 'showing', 'দেখানো হচ্ছে')} {visible.length} / {subs.length}</>}
          </span>
        )}
        {subs && subs.length > 0 && (
          <button
            className={ghostBtn}
            onClick={async () => {
              const ok = await copyText(subs.join('\n'));
              setCopied(ok);
              showToast(ok
                ? pick(lang, `Copied ${subs.length} subdomains`, `${subs.length}টি সাবডোমেইন কপি হয়েছে`)
                : pick(lang, 'Copy failed — browser blocked clipboard access', 'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড আটকে দিয়েছে'));
              if (ok) setTimeout(() => setCopied(false), 2000);
            }}
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? t(lang, 'copied') : t(lang, 'copyAll')}
          </button>
        )}
      </div>
      {error && <ErrorNote message={error} />}
      {subs && subs.length === 0 && (
        <p className="mt-3 text-xs text-slate-500">{pick(lang, 'No subdomains found in CT logs for', 'CT লগে কোনো সাবডোমেইন পাওয়া যায়নি:')} {domain}.</p>
      )}
      {visible.length > 0 && (
        <ul className="mt-4 grid gap-2 sm:grid-cols-2" aria-label={pick(lang, 'Found subdomains', 'পাওয়া সাবডোমেইন')}>
          {visible.map((sub) => (
            <li key={sub} className="flex items-stretch gap-1.5 min-w-0">
              <button
                type="button"
                onClick={() => onSelect(sub)}
                className="flex-1 min-w-0 inline-flex min-h-11 items-center text-xs px-3 py-2 rounded-lg bg-slate-50 hover:bg-blue-50 hover:text-blue-700 text-slate-700 border border-slate-200 font-mono cursor-pointer break-all text-left leading-relaxed"
                title={pick(lang, 'Look up this subdomain', 'এই সাবডোমেইন খুঁজুন')}
              >
                {sub}
              </button>
              <button
                type="button"
                aria-label={`${pick(lang, 'Copy', 'কপি করুন')} ${sub}`}
                title={pick(lang, 'Copy subdomain', 'সাবডোমেইন কপি করুন')}
                onClick={async () => {
                  const ok = await copyText(sub);
                  setCopiedSub(ok ? sub : '');
                  showToast(ok
                    ? pick(lang, `Copied ${sub}`, `কপি হয়েছে: ${sub}`)
                    : pick(lang, 'Copy failed — browser blocked clipboard access', 'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড আটকে দিয়েছে'));
                  if (ok) setTimeout(() => setCopiedSub(''), 2000);
                }}
                className="shrink-0 grid place-items-center w-11 min-h-11 rounded-lg bg-white border border-slate-200 text-slate-500 hover:text-blue-700 hover:bg-blue-50 cursor-pointer"
              >
                {copiedSub === sub
                  ? <Check className="h-4 w-4 text-emerald-600" />
                  : <Copy className="h-4 w-4" />}
              </button>
            </li>
          ))}
        </ul>
      )}
      {subs && subs.length > 30 && (
        <button className={`${ghostBtn} mt-3`} onClick={() => setShowAll((v) => !v)} aria-expanded={showAll}>
          {showAll
            ? pick(lang, `Show less (first 30 of ${subs.length})`, `কম দেখান (প্রথম ৩০ / ${subs.length})`)
            : `${t(lang, 'showAll')} (${subs.length})`}
        </button>
      )}
      <LocalToast message={toast} />
    </section>
  );
}

/* ---------------- Email deliverability score ---------------- */
export function EmailScoreCard({ details, lang }: { details: IPDetails; lang: Lang }) {
  const [ptrOk, setPtrOk] = useState<boolean | null>(null);
  const [ptrChecking, setPtrChecking] = useState(true);
  const domain = details.queriedDomain;
  const dns = details.dnsData;
  const mxHost = dns?.mx?.[0]?.host;

  useEffect(() => {
    let cancelled = false;
    setPtrOk(null);
    setPtrChecking(true);
    (async () => {
      try {
        if (!mxHost) {
          if (!cancelled) { setPtrOk(null); setPtrChecking(false); }
          return;
        }
        // PTR belongs to the mail host's IP, not the website/CDN A record.
        const cleanMx = sanitizeInput(mxHost.replace(/\.$/, '')).clean;
        const resolved = await resolveDomainToIP(cleanMx);
        const host = await resolveReverseDNS(resolved.primaryIP);
        if (!cancelled) setPtrOk(host === undefined ? null : Boolean(host));
      } catch {
        if (!cancelled) setPtrOk(null); // unknown: excluded, not penalised
      } finally {
        if (!cancelled) setPtrChecking(false);
      }
    })();
    return () => { cancelled = true; };
  }, [mxHost]);

  if (!domain || !dns) return null;
  const result = emailScore({
    mxCount: dns.mx.length,
    mxKnown: !(dns.unknownTypes || []).includes('MX'),
    nullMx: Boolean(dns.nullMx),
    spfKnown: dns.security ? dns.security.spfKnown !== false && dns.security.spf.status !== 'unknown' : false,
    spfRecord: dns.security?.spf.record,
    dmarcRecord: dns.security?.dmarc.record,
    dmarcKnown: dns.security ? dns.security.dmarc.status !== 'unknown' : false,
    dkimFound: !dns.security || dns.security.dkim.status === 'unknown'
      ? null
      : (dns.security.dkim.foundSelectors.length || 0) > 0,
    ptrOk: dns.nullMx ? null : ptrOk,
    lang,
  });
  const { items } = result;
  const score = typeof result.score === 'number' ? result.score : null;
  const weights = items.filter((i) => i.max > 0).map((i) => `${i.label.split(' ')[0]} ${i.max}`).join(', ');

  return (
    <section className={card}>
      <h2 className={h2}><MailCheck className="h-5 w-5 text-amber-600" />{t(lang, 'emailScore')}</h2>
      <div className="mt-3 flex items-center gap-4">
        <div
          className="score-ring"
          role="img"
          aria-label={`${t(lang, 'emailScore')}: ${score === null ? pick(lang, 'unknown — too few checks could be verified', 'অজানা — যথেষ্ট চেক যাচাই করা যায়নি') : `${score}/100`}`}
          style={{ background: `conic-gradient(#0e7490 0 ${scoreRingPercent(score ?? 0)}%, rgba(148,163,184,.25) ${scoreRingPercent(score ?? 0)}% 100%)` }}
        >
          <span className={score === null ? 'text-slate-600 text-sm' : score >= 80 ? 'text-emerald-700' : score >= 50 ? 'text-amber-700' : 'text-rose-700'}>
            {score === null ? pick(lang, 'Unknown', 'অজানা') : <CountUp value={score} />}
          </span>
        </div>
        <div
          className="flex-1 h-3 rounded-full bg-slate-100 overflow-hidden"
          role="progressbar"
          aria-label={t(lang, 'emailScore')}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={score ?? undefined}
        >
          <div
            className={`h-full rounded-full transition-[width] duration-700 ${score === null ? 'bg-slate-300' : score >= 80 ? 'bg-emerald-500' : score >= 50 ? 'bg-amber-500' : 'bg-rose-500'}`}
            style={{ width: `${score ?? 0}%` }}
          />
        </div>
      </div>
      {ptrChecking && (
        <p role="status" className="mt-2 text-[11px] text-slate-500">
          {pick(lang, 'Checking mail-host PTR… score may update.', 'মেইল হোস্টের PTR চেক হচ্ছে… স্কোর বদলাতে পারে।')}
        </p>
      )}
      <div className="mt-4 space-y-2">
        {items.map((item) => (
          <div key={item.label} className="flex items-start justify-between gap-3 text-xs">
            <div className="min-w-0">
              <span className="font-semibold text-slate-800">{item.label}</span>
              {item.fix && <p className="text-slate-500 mt-0.5">{item.fix}</p>}
            </div>
            <span className={`font-mono font-bold shrink-0 ${item.max === 0 ? 'text-slate-600' : item.points === item.max ? 'text-emerald-700' : item.points > 0 ? 'text-amber-700' : 'text-rose-700'}`}>
              {item.max === 0 ? pick(lang, 'n/a', 'প্রযোজ্য নয়') : `${item.points}/${item.max}`}
            </span>
          </div>
        ))}
      </div>
      <p className="text-[11px] text-slate-600 mt-3">
        {t(lang, 'heuristic')} {weights && <>{pick(lang, 'Weights counted', 'হিসাবে ধরা ওজন')}: {weights}.</>}
        {result.partial && <> {pick(lang, 'Some checks were unknown and excluded — score is partial.', 'কিছু চেক অজানা ছিল ও বাদ দেওয়া হয়েছে — স্কোর আংশিক।')}</>}
      </p>
    </section>
  );
}

/* ---------------- IPv6 + WebRTC leak check ---------------- */
export function LeakCheckCard({ lang }: { publicIp?: string; lang: Lang }) {
  const [ips, setIps] = useState<{ ipv4: string | null; ipv6: string | null; ipv4Known: boolean; ipv6Known: boolean } | null>(null);
  const [candidates, setCandidates] = useState<string[] | null>(null);
  const [stunReport, setStunReport] = useState<{ name: string; answered: boolean }[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [webRtcError, setWebRtcError] = useState<string | null>(null);

  const runSeq = useRef(0);
  const run = async () => {
    const seq = ++runSeq.current;
    setLoading(true);
    setError(null);
    setWebRtcError(null);
    try {
      const [visitorResult, candResult] = await Promise.allSettled([fetchVisitorIps(), collectWebRtcCandidates()]);
      if (seq !== runSeq.current) return;
      if (visitorResult.status === 'fulfilled') setIps(visitorResult.value);
      else setIps(null); // failed check: previous IPs must not verdict this run
      if (candResult.status === 'fulfilled') {
        setCandidates(candResult.value.candidates);
        setStunReport(candResult.value.servers);
      } else {
        setStunReport(null);
        setCandidates(null);
        setWebRtcError(pick(lang, 'WebRTC check unavailable in this browser; IPv4/IPv6 results above are still valid.', 'এই ব্রাউজারে WebRTC চেক পাওয়া যাচ্ছে না; উপরের IPv4/IPv6 ফল ঠিক আছে।'));
      }
      if (visitorResult.status === 'rejected' && candResult.status === 'rejected') {
        throw visitorResult.reason;
      }
    } catch (e: any) {
      if (seq === runSeq.current) setError(e?.message || pick(lang, 'Leak check failed in this browser.', 'এই ব্রাউজারে লিক চেক ব্যর্থ হয়েছে।'));
    } finally {
      if (seq === runSeq.current) setLoading(false);
    }
  };

  const publicCandidates = (candidates || []).filter((c) => !isPrivateIpAddress(c));
  const localCandidates = (candidates || []).filter((c) => isPrivateIpAddress(c));
  // Only the visitor's own detected IPs count for leak comparison — never
  // the searched host's IP (publicIp prop), and never when detection failed.
  const knownPublicIps = [ips?.ipv4, ips?.ipv6]
    .filter((ip): ip is string => Boolean(ip))
    .map(normalizeIpAddress);
  const canCompareLeak = knownPublicIps.length > 0;
  const leakCandidates = canCompareLeak
    ? publicCandidates.filter((c) => !knownPublicIps.includes(normalizeIpAddress(c)))
    : [];

  return (
    <section className={`${card} ${ips || candidates !== null ? '' : 'no-print'}`}>
      <h2 className={h2}><ShieldAlert className="h-5 w-5 text-rose-600" />{t(lang, 'leakCheck')}</h2>
      <p className="text-xs text-slate-500 mt-1">{t(lang, 'yourConnection')}</p>
      <p role="note" className="mt-2 text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
        {pick(lang,
          'Privacy check — manual only: nothing runs until you press the button. It contacts ipify (your IPv4/IPv6) and free STUN servers (Google, Cloudflare, Nextcloud) to see which addresses WebRTC exposes. Results stay in this browser.',
          'গোপনীয়তা চেক — শুধু ম্যানুয়াল: বোতাম না চাপলে কিছুই চলবে না। এটি ipify (আপনার IPv4/IPv6) ও ফ্রি STUN সার্ভারে (Google, Cloudflare, Nextcloud) যোগাযোগ করে WebRTC কোন ঠিকানা প্রকাশ করে তা দেখে। ফল এই ব্রাউজারেই থাকে।')}
      </p>
      <button onClick={run} disabled={loading} className={`${btn} mt-3`}>
        {loading ? t(lang, 'checking') : pick(lang, 'Run privacy check', 'গোপনীয়তা চেক চালান')}
      </button>
      {error && <ErrorNote message={error} />}
      {webRtcError && <ErrorNote message={webRtcError} />}
      {ips && (
        <div className="mt-4 space-y-2 text-xs">
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 flex justify-between gap-2 flex-wrap">
            <span className="font-semibold text-slate-700">IPv4</span>
            <span className="font-mono text-slate-800 break-all">{ips.ipv4 || (ips.ipv4Known ? pick(lang, 'Not detected', 'শনাক্ত হয়নি') : pick(lang, 'Unknown — check failed', 'অজানা — চেক ব্যর্থ হয়েছে'))}</span>
          </div>
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 flex justify-between gap-2 flex-wrap">
            <span className="font-semibold text-slate-700">IPv6</span>
            <span className="font-mono text-slate-800 break-all">{ips.ipv6 || (ips.ipv6Known ? pick(lang, 'Not detected', 'শনাক্ত হয়নি') : pick(lang, 'Unknown — check failed', 'অজানা — চেক ব্যর্থ হয়েছে'))}</span>
          </div>
          <p className={`p-2.5 rounded-lg font-semibold ${ips.ipv4 && ips.ipv6 ? 'bg-emerald-50 text-emerald-800 border border-emerald-200' : 'bg-amber-50 text-amber-800 border border-amber-200'}`}>
            {ips.ipv4 && ips.ipv6
              ? pick(lang, 'Dual-stack: both IPv4 and IPv6 work on your connection.', 'ডুয়াল-স্ট্যাক: আপনার কানেকশনে IPv4 ও IPv6 দুটোই কাজ করছে।')
              : ips.ipv6
                ? pick(lang, 'IPv6 detected, IPv4 not detected — IPv6 is working; the IPv4 side is unknown or absent.', 'IPv6 শনাক্ত হয়েছে, IPv4 হয়নি — IPv6 কাজ করছে; IPv4 দিকটি অজানা বা নেই।')
                : ips.ipv6Known
                  ? pick(lang, 'IPv4 only: no IPv6 detected on your connection.', 'শুধু IPv4: আপনার কানেকশনে IPv6 শনাক্ত হয়নি।')
                  : pick(lang, 'IPv6 status unknown — the detection check failed, so this is not an “IPv4-only” result. Run again to retry.', 'IPv6 অবস্থা অজানা — শনাক্তকরণ চেক ব্যর্থ হয়েছে, তাই এটি “শুধু IPv4” ফল নয়। আবার চালিয়ে চেষ্টা করুন।')}
          </p>
          <p className="text-[11px] text-slate-600">
            {pick(lang,
              'IPv4 is the older address system (e.g. 203.0.113.7); IPv6 is its much larger successor (e.g. 2001:db8::1). Dual-stack means your network runs both side by side, so sites can reach you either way — a VPN must cover both, or the uncovered one can leak your real address.',
              'IPv4 পুরনো ঠিকানা ব্যবস্থা (যেমন 203.0.113.7); IPv6 তার অনেক বড় উত্তরসূরি (যেমন 2001:db8::1)। ডুয়াল-স্ট্যাক মানে আপনার নেটওয়ার্ক দুটোই পাশাপাশি চালায়, তাই সাইট দুই পথেই পৌঁছাতে পারে — VPN-কে দুটোই ঢাকতে হবে, নইলে খোলা পথে আসল ঠিকানা লিক হতে পারে।')}
          </p>
        </div>
      )}
      {candidates !== null && (
        <div className="mt-4 text-xs space-y-2">
          <p className="font-semibold text-slate-700">{pick(lang, 'WebRTC ICE candidates', 'WebRTC ICE ক্যান্ডিডেট')}</p>
          {stunReport && (
            <div className="flex flex-wrap gap-1.5" aria-label={pick(lang, 'STUN servers that answered', 'যেসব STUN সার্ভার সাড়া দিয়েছে')}>
              {stunReport.map((srv) => (
                <span key={srv.name}
                  className={`px-2 py-1 rounded-full text-[11px] font-bold border ${srv.answered ? 'bg-emerald-50 text-emerald-800 border-emerald-200' : 'bg-slate-50 text-slate-600 border-slate-200'}`}>
                  {srv.name}: {srv.answered ? pick(lang, 'answered', 'সাড়া দিয়েছে') : pick(lang, 'no answer', 'সাড়া দেয়নি')}
                </span>
              ))}
              <span className="w-full text-[11px] text-slate-500">
                {pick(lang, '“No answer” only means that STUN server gave no reflexive address this time — it is not a leak verdict by itself.', '“সাড়া দেয়নি” মানে শুধু ওই STUN সার্ভার এবার কোনো রিফ্লেক্সিভ ঠিকানা দেয়নি — এটি নিজে লিকের রায় নয়।')}
              </span>
            </div>
          )}
          {candidates.length === 0 ? (
            <p className="text-slate-500">{pick(lang, 'No candidates exposed — WebRTC is blocked or mDNS-masked in this browser.', 'কোনো ক্যান্ডিডেট প্রকাশ পায়নি — এই ব্রাউজারে WebRTC ব্লক বা mDNS-মাস্ক করা।')}</p>
          ) : (
            <>
              <p className="font-mono text-slate-600 break-all">
                {pick(lang, 'Public', 'পাবলিক')}: {publicCandidates.join(', ') || pick(lang, 'none', 'নেই')} · {pick(lang, 'Local', 'লোকাল')}: {localCandidates.join(', ') || pick(lang, 'none', 'নেই')}
              </p>
              <p className={`p-2.5 rounded-lg font-semibold ${leakCandidates.length ? 'bg-rose-50 text-rose-800 border border-rose-200' : canCompareLeak ? 'bg-emerald-50 text-emerald-800 border border-emerald-200' : 'bg-amber-50 text-amber-800 border border-amber-200'}`}>
                {!canCompareLeak && publicCandidates.length > 0
                  ? pick(lang, 'Cannot compare WebRTC candidates because your public IP could not be detected — this is not a “no leak” result.', 'পাবলিক IP শনাক্ত না হওয়ায় WebRTC ক্যান্ডিডেট তুলনা করা যাচ্ছে না — এটি “লিক নেই” ফল নয়।')
                  : leakCandidates.length
                  ? (lang === 'bn'
                      ? `সম্ভাব্য লিক: WebRTC ${leakCandidates.join(', ')} প্রকাশ করছে, যা আপনার শনাক্ত পাবলিক IP থেকে আলাদা। VPN হয়তো WebRTC ঢাকছে না।`
                      : `Possible leak: WebRTC exposes ${leakCandidates.join(', ')}, which differs from your detected public IP. A VPN may not be covering WebRTC.`)
                  : publicCandidates.length === 0
                    ? pick(lang, 'No public WebRTC address exposed.', 'কোনো পাবলিক WebRTC ঠিকানা প্রকাশ পায়নি।')
                    : pick(lang, 'No WebRTC leak detected: exposed addresses match your public IP.', 'WebRTC লিক শনাক্ত হয়নি: প্রকাশিত ঠিকানা আপনার পাবলিক IP-এর সাথে মিলেছে।')}
              </p>
            </>
          )}
        </div>
      )}
    </section>
  );
}

/* Free public STUN servers (no key, no account). Each is probed with its
   own peer connection so we can honestly report which ones answered
   (gave a server-reflexive candidate) and which stayed silent. */
const STUN_SERVERS: { name: string; urls: string }[] = [
  { name: 'Google', urls: 'stun:stun.l.google.com:19302' },
  { name: 'Cloudflare', urls: 'stun:stun.cloudflare.com:3478' },
  { name: 'Nextcloud', urls: 'stun:stun.nextcloud.com:443' },
];

function probeStunServer(server: { name: string; urls: string }):
  Promise<{ name: string; answered: boolean; candidates: string[] }> {
  return new Promise((resolve) => {
    const found = new Set<string>();
    let answered = false;
    let pc: RTCPeerConnection;
    try {
      pc = new RTCPeerConnection({ iceServers: [{ urls: server.urls }] });
    } catch {
      resolve({ name: server.name, answered: false, candidates: [] });
      return;
    }
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      pc.onicecandidate = null;
      try { pc.close(); } catch { /* ignore */ }
      resolve({ name: server.name, answered, candidates: [...found] });
    };
    const timer = setTimeout(finish, 4000);
    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        clearTimeout(timer);
        finish();
        return;
      }
      const parts = event.candidate.candidate.split(' ');
      const addr = parts[4];
      if (addr) found.add(addr);
      // typ srflx = the STUN server actually answered with our public side.
      const typIdx = parts.indexOf('typ');
      if (typIdx >= 0 && parts[typIdx + 1] === 'srflx') answered = true;
    };
    try {
      pc.createDataChannel('check');
    } catch {
      clearTimeout(timer);
      finish();
      return;
    }
    pc.createOffer()
      .then((offer) => pc.setLocalDescription(offer))
      .catch(() => { clearTimeout(timer); finish(); });
  });
}

async function collectWebRtcCandidates():
  Promise<{ candidates: string[]; servers: { name: string; answered: boolean }[] }> {
  if (typeof RTCPeerConnection === 'undefined') {
    throw new Error('WebRTC is not available in this browser.');
  }
  const results = await Promise.all(STUN_SERVERS.map(probeStunServer));
  return {
    candidates: [...new Set(results.flatMap((r) => r.candidates))],
    servers: results.map(({ name, answered }) => ({ name, answered })),
  };
}

/* ---------------- Bulk check ---------------- */
interface BulkRow {
  query: string;
  status: 'pending' | 'running' | 'ok' | 'error';
  ip?: string;
  location?: string;
  isp?: string;
  http?: string;
  sslDays?: number | null;
  /** 'unknown' = lookup failed/rate-limited (never shown as no certificate). */
  sslState?: 'known' | 'unknown' | 'na';
  expiry?: string;
  expiryUnknown?: boolean;
  rateLimited?: boolean;
  error?: string;
}

const BULK_STORAGE_KEY = 'checkhost_bulk_v1';
function loadBulkState(): { text: string; rows: BulkRow[] } {
  try {
    const raw = sessionStorage.getItem(BULK_STORAGE_KEY);
    if (!raw) return { text: '', rows: [] };
    const parsed = JSON.parse(raw);
    const rows: BulkRow[] = Array.isArray(parsed?.rows)
      ? parsed.rows.filter((r: any) => r && typeof r.query === 'string').slice(0, 20)
          .map((r: BulkRow) => (r.status === 'pending' || r.status === 'running'
            ? { ...r, status: 'error' as const, error: '__interrupted__' }
            : r))
      : [];
    return { text: typeof parsed?.text === 'string' ? parsed.text.slice(0, 4000) : '', rows };
  } catch {
    return { text: '', rows: [] };
  }
}
function isRateLimitError(e: any): boolean {
  const text = `${e?.code || ''} ${e?.status || ''} ${e?.message || ''}`;
  return /\b429\b|rate.?limit|too many requests/i.test(text);
}

export function BulkCheckCard({ lang, onSelect }: { lang: Lang; onSelect: (host: string) => void }) {
  // Restored from sessionStorage so returning from DNS Lab keeps inputs+results.
  const [initialBulk] = useState(loadBulkState);
  const [text, setText] = useState(initialBulk.text);
  const { toast, show: showToast } = useToast();
  const [emptyHint, setEmptyHint] = useState(false);
  // Count unique hosts (canonical dedupe), not raw lines, so duplicates
  // of one host do not inflate the "skipped" notice.
  const enteredCount = parseBulkInput(text, 100000).length;
  const skippedCount = Math.max(0, enteredCount - 20);
  const [rows, setRows] = useState<BulkRow[]>(initialBulk.rows);
  const [running, setRunning] = useState(false);
  const cancelRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const runSeq = useRef(0);

  useEffect(() => {
    try { sessionStorage.setItem(BULK_STORAGE_KEY, JSON.stringify({ text, rows })); } catch { /* quota */ }
  }, [text, rows]);
  useEffect(() => () => { abortRef.current?.abort(); }, []);

  const run = async () => {
    const queries = parseBulkInput(text, 20);
    if (queries.length === 0) {
      setEmptyHint(true);
      return;
    }
    setEmptyHint(false);
    cancelRef.current = false;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++runSeq.current;
    setRunning(true);
    const initial: BulkRow[] = queries.map((query) => ({ query, status: 'pending' }));
    setRows(initial);

    const update = (idx: number, patch: Partial<BulkRow>) => {
      if (seq !== runSeq.current) return;
      setRows((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
    };

    let next = 0;
    const worker = async () => {
      while (!cancelRef.current) {
        const idx = next++;
        if (idx >= queries.length) return;
        const query = queries[idx];
        update(idx, { status: 'running' });
        try {
          // Lite mode: bulk rows need IP/geo/HTTP only, not the full
          // per-host deep dive. Signal makes Cancel abort real requests
          // (services team is wiring lite/signal; extra args are ignored
          // harmlessly until then, and the seq guard drops late results).
          const lite = await fetchBulkLite(query, controller.signal);
          if (!lite.ip) throw new Error(lite.error || pick(lang, 'Lookup failed', 'খোঁজ ব্যর্থ হয়েছে'));
          const row: Partial<BulkRow> = {
            status: 'ok',
            ip: lite.ip,
            location: [lite.city, lite.countryCode || lite.country].filter(Boolean).join(', ') || pick(lang, 'Unknown', 'অজানা'),
            isp: lite.isp || lite.org || '',
            http: '',
            sslDays: null,
            sslState: 'na',
            expiry: lite.expiresAt ? lite.expiresAt.slice(0, 10) : '',
            expiryUnknown: Boolean(lite.rdapError),
          };
          const { clean, isDomain } = sanitizeInput(query);
          if (isDomain && !controller.signal.aborted) {
            const [ssl] = await Promise.allSettled([
              fetchSslInfo(clean, controller.signal),
            ]);
            if (ssl.status === 'fulfilled' && Number.isFinite(ssl.value?.daysRemaining)) {
              row.sslDays = ssl.value.daysRemaining;
              row.sslState = 'known';
            } else {
              row.sslState = 'unknown';
              if (ssl.status === 'rejected' && isRateLimitError(ssl.reason)) row.rateLimited = true;
            }
          }
          if (!controller.signal.aborted) update(idx, row);
        } catch (e: any) {
          if (controller.signal.aborted || e?.name === 'AbortError') return;
          if (isRateLimitError(e)) {
            update(idx, {
              status: 'error', rateLimited: true,
              error: pick(lang,
                'Rate-limited by the lookup service — result unknown, retry in a minute.',
                'খোঁজ সার্ভিস রেট-লিমিট করেছে — ফল অজানা, এক মিনিট পর আবার চেষ্টা করুন।'),
            });
          } else {
            update(idx, { status: 'error', error: e?.message || pick(lang, 'Lookup failed', 'খোঁজ ব্যর্থ হয়েছে') });
          }
        }
      }
    };

    // Concurrency cap: 3 workers — polite to the public APIs.
    await Promise.all([worker(), worker(), worker()]);
    if (seq === runSeq.current) setRunning(false);
  };

  const download = (filename: string, content: string, type: string) => {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const cancel = () => {
    cancelRef.current = true;
    abortRef.current?.abort(); // really abort in-flight requests
    runSeq.current++; // in-flight results are discarded
    setRunning(false);
    setRows((prev) =>
      prev.map((r) =>
        r.status === 'pending' || r.status === 'running'
          ? { ...r, status: 'error', error: pick(lang, 'Cancelled', 'বাতিল করা হয়েছে') }
          : r,
      ),
    );
  };

  const exportCsv = () => {
    const header = 'query,status,ip,location,isp,http,ssl_days,domain_expiry,error';
    const lines = rows.map((r) =>
      [r.query, r.status, r.ip || '', r.location || '', r.isp || '', r.http || '', r.sslState === 'unknown' ? 'unknown' : r.sslDays ?? '', r.expiryUnknown ? 'unknown' : r.expiry || '', r.rateLimited ? `rate-limited: ${r.error || ''}` : r.error || '']
        .map(csvCell)
        .join(','),
    );
    download('bulk-check.csv', '\uFEFF' + [header, ...lines].join('\r\n'), 'text/csv;charset=utf-8');
    showToast(pick(lang, `Exported ${rows.length} rows as CSV`, `${rows.length} সারি CSV হিসেবে এক্সপোর্ট হয়েছে`));
  };

  return (
    <section className={`${card} ${rows.length ? '' : 'no-print'}`}>
      <h2 className={h2}><ListChecks className="h-5 w-5 text-teal-600" />{t(lang, 'bulk')}</h2>
      <textarea
        value={text}
        onChange={(e) => { setText(e.target.value); if (e.target.value.trim()) setEmptyHint(false); }}
        placeholder={t(lang, 'bulkPlaceholder')}
        rows={4}
        className="mt-3 w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm font-mono text-slate-800 placeholder-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-600/10 outline-none resize-y"
        aria-label={pick(lang, 'Bulk hosts', 'বাল্ক হোস্ট')}
      />
      {skippedCount > 0 && (
        <p role="note" className="mt-2 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 rounded-lg px-3 py-2">
          {lang === 'bn'
            ? `শুধু প্রথম ২০টি হোস্ট চেক করা হবে — বাকি ${skippedCount}টি বাদ যাবে।`
            : `Only the first 20 hosts will be checked — ${skippedCount} extra ${skippedCount === 1 ? 'host is' : 'hosts are'} skipped.`}
        </p>
      )}
      {emptyHint && (
        <p role="status" className="mt-2 text-xs font-semibold text-amber-900 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
          {pick(lang, 'Add at least one domain or IP first (one per line, max 20).', 'আগে অন্তত একটি ডোমেইন বা IP যোগ করুন (প্রতি লাইনে একটি, সর্বোচ্চ ২০)।')}
        </p>
      )}
      <div className="mt-2 flex flex-wrap gap-2">
        <button onClick={run} disabled={running} className={btn}>
          {running ? t(lang, 'checking') : t(lang, 'run')}
        </button>
        {running && (
          <button className={ghostBtn} onClick={cancel}>
            {t(lang, 'cancel')}
          </button>
        )}
        {rows.length > 0 && !running && (
          <>
            <button className={ghostBtn} onClick={exportCsv}>
              <Download className="h-3.5 w-3.5" />{t(lang, 'exportCsv')}
            </button>
            <button
              className={ghostBtn}
              onClick={() => {
                download('bulk-check.json', JSON.stringify(rows, null, 2), 'application/json');
                showToast(pick(lang, `Exported ${rows.length} rows as JSON`, `${rows.length} সারি JSON হিসেবে এক্সপোর্ট হয়েছে`));
              }}
            >
              <Download className="h-3.5 w-3.5" />{t(lang, 'exportJson')}
            </button>
          </>
        )}
      </div>

      {rows.length > 0 && (
        <div className="mt-4 -mx-1 px-1">
          <table className="w-full table-fixed text-xs border-collapse">
            <colgroup>
              <col className="w-[36%] sm:w-[22%]" /><col className="w-[32%] sm:w-[18%]" />
              <col className="w-[32%] sm:w-[16%]" /><col className="hidden sm:table-column sm:w-[16%]" />
              <col className="hidden md:table-column md:w-[12%]" /><col className="hidden md:table-column md:w-[8%]" />
              <col className="hidden lg:table-column lg:w-[8%]" />
            </colgroup>
            <thead>
              <tr className="border-b border-slate-200 text-left text-slate-600 uppercase tracking-wide">
                <th className="py-2 pr-2">{pick(lang, 'Host', 'হোস্ট')}</th>
                <th className="py-2 pr-2">IP</th>
                <th className="py-2 pr-2">{pick(lang, 'Location', 'অবস্থান')}</th>
                <th className="py-2 pr-2 hidden sm:table-cell">ISP</th>
                <th className="py-2 pr-2 hidden md:table-cell">HTTP</th>
                <th className="py-2 pr-2 hidden md:table-cell">{pick(lang, 'SSL days', 'SSL দিন')}</th>
                <th className="py-2 hidden lg:table-cell">{pick(lang, 'Expiry', 'মেয়াদ শেষ')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr
                  key={r.query}
                  onClick={() => r.status === 'ok' && onSelect(r.query)}
                  className={`border-b border-slate-100 last:border-0 ${r.status === 'ok' ? 'cursor-pointer hover:bg-blue-50/60' : ''}`}
                  title={r.status === 'ok' ? pick(lang, 'Open full lookup', 'সম্পূর্ণ খোঁজ খুলুন') : undefined}
                >
                  <td className="py-2 pr-2 font-mono font-semibold text-slate-800 break-all">
                    {r.status === 'ok' ? (
                      <button
                        type="button"
                        onClick={(e) => { e.stopPropagation(); onSelect(r.query); }}
                        className="inline-flex min-h-10 items-center text-left font-mono font-semibold text-blue-700 hover:underline break-all cursor-pointer max-w-full"
                        aria-label={`${pick(lang, 'Open full lookup for', 'সম্পূর্ণ খোঁজ খুলুন:')} ${r.query}`}
                      >
                        <Globe2 className="h-3.5 w-3.5 inline mr-1 text-slate-400" />{r.query}
                      </button>
                    ) : (
                      <><Globe2 className="h-3.5 w-3.5 inline mr-1 text-slate-400" />{r.query}</>
                    )}
                  </td>
                  {r.status === 'error' ? (
                    <td colSpan={6} className="py-2 pr-2 text-rose-700 break-words [overflow-wrap:anywhere]">{r.error === '__interrupted__' ? pick(lang, 'Interrupted — run again', 'মাঝপথে থেমে গেছে — আবার চালান') : r.error && r.error.length > 160 ? `${r.error.slice(0, 157)}…` : r.error}</td>
                  ) : r.status === 'ok' ? (
                    <>
                      <td className="py-2 pr-2 font-mono break-words [overflow-wrap:anywhere]">{r.ip}</td>
                      <td className="py-2 pr-2 break-words">{r.location}</td>
                      <td className="py-2 pr-2 hidden sm:table-cell break-words">{r.isp || '—'}</td>
                      <td className="py-2 pr-2 hidden md:table-cell">{r.http || '—'}</td>
                      <td className="py-2 pr-2 hidden md:table-cell">
                        {r.sslState === 'unknown'
                          ? <span className="text-amber-800 font-semibold">{pick(lang, 'Unknown', 'অজানা')}</span>
                          : r.sslDays ?? '—'}
                        {r.rateLimited && (
                          <span className="block text-[10px] font-bold text-amber-800">
                            {pick(lang, 'rate-limited', 'রেট-লিমিট')}
                          </span>
                        )}
                      </td>
                      <td className="py-2 hidden lg:table-cell">
                        {r.expiryUnknown
                          ? <span className="text-amber-800 font-semibold">{pick(lang, 'Unknown', 'অজানা')}</span>
                          : r.expiry || '—'}
                      </td>
                    </>
                  ) : (
                    <td colSpan={6} className="py-2 text-slate-600">{r.status === 'running' ? t(lang, 'checking') : pick(lang, 'Queued', 'অপেক্ষমাণ')}</td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <LocalToast message={toast} />
    </section>
  );
}
