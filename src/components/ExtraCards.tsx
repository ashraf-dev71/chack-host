import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Download, Globe2, ListChecks, ShieldAlert } from 'lucide-react';
import { localizeRawError, pick, t, type Lang } from '../i18n';
import { csvCell, isPrivateIpAddress, normalizeIpAddress, parseBulkInput } from '../services/proLogic';
import { fetchSslInfo, fetchVisitorIps } from '../services/proService';
import { fetchBulkLite, sanitizeInput } from '../services/ipService';
import { showToast } from './copyText';

const card = 'glass-card rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6 min-w-0';
const h2 = 'text-base font-bold text-slate-900 flex items-center gap-2';
const btn =
  'btn-gradient inline-flex min-h-11 items-center px-4 py-2.5 rounded-xl text-white text-sm font-bold shadow-md shadow-violet-500/25 transition-all hover:-translate-y-px disabled:opacity-70 disabled:cursor-not-allowed cursor-pointer shrink-0';
const ghostBtn =
  'px-3 min-h-11 rounded-lg bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 border border-slate-200 transition-colors cursor-pointer inline-flex items-center gap-1.5';

function ErrorNote({ message }: { message: string }) {
  return (
    <p role="alert" className="mt-3 text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
      <AlertTriangle className="h-4 w-4 shrink-0" /> {message}
    </p>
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
          if (!lite.ip) throw new Error(localizeRawError(lang, lite.error, 'Lookup failed', 'খোঁজ ব্যর্থ হয়েছে'));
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
            update(idx, { status: 'error', error: localizeRawError(lang, e, 'Lookup failed', 'খোঁজ ব্যর্থ হয়েছে') });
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
        enterKeyHint="enter"
        autoCapitalize="none" autoCorrect="off" spellCheck={false}
        className="mt-3 w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-base sm:text-sm font-mono text-slate-800 placeholder-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-600/10 outline-none resize-y"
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
    </section>
  );
}
