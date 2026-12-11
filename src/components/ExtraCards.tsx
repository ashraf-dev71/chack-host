import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle, Check, Copy, Download, Globe2, ListChecks, MailCheck,
  Network, Radio, ShieldAlert,
} from 'lucide-react';
import type { IPDetails } from '../types';
import { t, type Lang } from '../i18n';
import { emailScore, parseBulkInput, propagationSummary, type PropagationResult } from '../services/proLogic';
import { fetchPropagation, fetchRdap, fetchSslInfo, fetchSubdomains, fetchVisitorIps } from '../services/proService';
import { fetchIPDetails, resolveReverseDNS, sanitizeInput } from '../services/ipService';

const card = 'rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6';
const h2 = 'text-base font-bold text-slate-900 flex items-center gap-2';
const btn =
  'px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer shrink-0';
const ghostBtn =
  'px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 border border-slate-200 transition-colors cursor-pointer inline-flex items-center gap-1.5';

function ErrorNote({ message }: { message: string }) {
  return (
    <p className="mt-3 text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2">
      <AlertTriangle className="h-4 w-4 shrink-0" /> {message}
    </p>
  );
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

  useEffect(() => { setResults(null); setError(null); }, [domain]);

  const run = async () => {
    setLoading(true);
    setError(null);
    try {
      const r = await fetchPropagation(domain, type);
      setResults(r);
      const s = propagationSummary(r);
      onSummary?.(`${type} record for ${domain}: ${s.percent}% of resolvers agree (${s.responded} responded)`);
      if (s.responded === 0) setError('No resolver responded. Check your connection and retry.');
    } catch {
      setError('Propagation check failed.');
    } finally {
      setLoading(false);
    }
  };

  const summary = results ? propagationSummary(results) : null;

  return (
    <section className={card}>
      <h2 className={h2}><Radio className="h-5 w-5 text-blue-600" />{t(lang, 'propagation')}</h2>
      <p className="text-xs text-slate-500 mt-1">
        Google, Cloudflare, AliDNS, DNS.SB — {t(lang, 'propagationNote')}
      </p>
      <div className="mt-3 flex gap-2">
        <select
          value={type}
          onChange={(e) => setType(e.target.value)}
          className="px-3 py-2.5 rounded-xl border border-slate-200 text-sm font-mono bg-white text-slate-800"
          aria-label="Record type"
        >
          {['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'CAA'].map((x) => (
            <option key={x} value={x}>{x}</option>
          ))}
        </select>
        <button onClick={run} disabled={loading} className={btn}>
          {loading ? t(lang, 'checking') : t(lang, 'run')}
        </button>
        {summary && summary.responded > 0 && (
          <span className={`self-center px-3 py-1.5 rounded-full text-xs font-bold ${summary.percent === 100 ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'}`}>
            {summary.percent}% propagated
          </span>
        )}
      </div>
      {error && <ErrorNote message={error} />}
      {results && (
        <div className="mt-4 space-y-2">
          {results.map((r, i) => (
            <div key={r.resolver} className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 flex flex-wrap items-start justify-between gap-2">
              <span className="text-xs font-bold text-slate-800 w-24 shrink-0">{r.resolver}</span>
              <span className="flex-1 min-w-0 text-xs font-mono text-slate-700 break-all">
                {r.answers === null ? `Error: ${r.error || 'failed'}` : r.answers.length ? r.answers.join(', ') : '(no records)'}
              </span>
              {r.answers !== null && (
                <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${summary!.matches[i] ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'}`}>
                  {summary!.matches[i] ? 'Match' : 'Differs'}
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

  useEffect(() => { setSubs(null); setError(null); setShowAll(false); }, [domain]);

  const run = async () => {
    setLoading(true);
    setError(null);
    try {
      setSubs(await fetchSubdomains(domain));
    } catch (e: any) {
      setError(e?.message || 'Subdomain lookup failed.');
    } finally {
      setLoading(false);
    }
  };

  const visible = subs ? (showAll ? subs : subs.slice(0, 30)) : [];

  return (
    <section className={card}>
      <h2 className={h2}><Network className="h-5 w-5 text-purple-600" />{t(lang, 'subdomains')}</h2>
      <p className="text-xs text-slate-500 mt-1">{t(lang, 'ctNote')}</p>
      <div className="mt-3 flex flex-wrap gap-2 items-center">
        <button onClick={run} disabled={loading} className={btn}>
          {loading ? t(lang, 'checking') : t(lang, 'run')}
        </button>
        {subs && <span className="text-xs font-semibold text-slate-600">{subs.length} found</span>}
        {subs && subs.length > 0 && (
          <button
            className={ghostBtn}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(subs.join('\n'));
                setCopied(true);
                setTimeout(() => setCopied(false), 2000);
              } catch { /* ignore */ }
            }}
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? t(lang, 'copied') : t(lang, 'copyAll')}
          </button>
        )}
      </div>
      {error && <ErrorNote message={error} />}
      {subs && subs.length === 0 && (
        <p className="mt-3 text-xs text-slate-500">No subdomains found in CT logs for {domain}.</p>
      )}
      {visible.length > 0 && (
        <div className="mt-4 flex flex-wrap gap-1.5">
          {visible.map((sub) => (
            <button
              key={sub}
              onClick={() => onSelect(sub)}
              className="text-xs px-2.5 py-1 rounded-lg bg-slate-50 hover:bg-blue-50 hover:text-blue-700 text-slate-700 border border-slate-200 font-mono cursor-pointer break-all text-left"
              title="Look up this subdomain"
            >
              {sub}
            </button>
          ))}
        </div>
      )}
      {subs && subs.length > 30 && !showAll && (
        <button className={`${ghostBtn} mt-3`} onClick={() => setShowAll(true)}>
          {t(lang, 'showAll')} ({subs.length})
        </button>
      )}
    </section>
  );
}

/* ---------------- Email deliverability score ---------------- */
export function EmailScoreCard({ details, lang }: { details: IPDetails; lang: Lang }) {
  const [ptrOk, setPtrOk] = useState<boolean | null>(null);
  const domain = details.queriedDomain;
  const dns = details.dnsData;

  useEffect(() => {
    let cancelled = false;
    setPtrOk(null);
    resolveReverseDNS(details.ip)
      .then((host) => !cancelled && setPtrOk(Boolean(host)))
      .catch(() => !cancelled && setPtrOk(null));
    return () => { cancelled = true; };
  }, [details.ip]);

  if (!domain || !dns) return null;
  const { score, items } = emailScore({
    mxCount: dns.mx.length,
    spfRecord: dns.security?.spf.record,
    dmarcRecord: dns.security?.dmarc.record,
    dkimFound: (dns.security?.dkim.foundSelectors.length || 0) > 0,
    ptrOk,
  });

  return (
    <section className={card}>
      <h2 className={h2}><MailCheck className="h-5 w-5 text-amber-600" />{t(lang, 'emailScore')}</h2>
      <div className="mt-3 flex items-center gap-4">
        <div className={`text-4xl font-extrabold ${score >= 80 ? 'text-emerald-600' : score >= 50 ? 'text-amber-600' : 'text-rose-600'}`}>
          {score}<span className="text-base text-slate-400">/100</span>
        </div>
        <div className="flex-1 h-3 rounded-full bg-slate-100 overflow-hidden">
          <div
            className={`h-full rounded-full ${score >= 80 ? 'bg-emerald-500' : score >= 50 ? 'bg-amber-500' : 'bg-rose-500'}`}
            style={{ width: `${score}%` }}
          />
        </div>
      </div>
      <div className="mt-4 space-y-2">
        {items.map((item) => (
          <div key={item.label} className="flex items-start justify-between gap-3 text-xs">
            <div className="min-w-0">
              <span className="font-semibold text-slate-800">{item.label}</span>
              {item.fix && <p className="text-slate-500 mt-0.5">{item.fix}</p>}
            </div>
            <span className={`font-mono font-bold shrink-0 ${item.points === item.max ? 'text-emerald-600' : item.points > 0 ? 'text-amber-600' : 'text-rose-600'}`}>
              {item.points}/{item.max}
            </span>
          </div>
        ))}
      </div>
      <p className="text-[11px] text-slate-400 mt-3">
        {t(lang, 'heuristic')} Weights: MX 20, SPF 25, DMARC 25, DKIM 20, PTR 10.
      </p>
    </section>
  );
}

/* ---------------- IPv6 + WebRTC leak check ---------------- */
export function LeakCheckCard({ publicIp, lang }: { publicIp?: string; lang: Lang }) {
  const [ips, setIps] = useState<{ ipv4: string | null; ipv6: string | null } | null>(null);
  const [candidates, setCandidates] = useState<string[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setLoading(true);
    setError(null);
    try {
      const [visitorIps, cand] = await Promise.all([fetchVisitorIps(), collectWebRtcCandidates()]);
      setIps(visitorIps);
      setCandidates(cand);
    } catch (e: any) {
      setError(e?.message || 'Leak check failed in this browser.');
    } finally {
      setLoading(false);
    }
  };

  const publicCandidates = (candidates || []).filter((c) => !isPrivateIp(c));
  const localCandidates = (candidates || []).filter((c) => isPrivateIp(c));
  const leakCandidates = publicIp
    ? publicCandidates.filter((c) => c !== publicIp && c !== ips?.ipv4 && c !== ips?.ipv6)
    : [];

  return (
    <section className={card}>
      <h2 className={h2}><ShieldAlert className="h-5 w-5 text-rose-600" />{t(lang, 'leakCheck')}</h2>
      <p className="text-xs text-slate-500 mt-1">{t(lang, 'yourConnection')}</p>
      <button onClick={run} disabled={loading} className={`${btn} mt-3`}>
        {loading ? t(lang, 'checking') : t(lang, 'run')}
      </button>
      {error && <ErrorNote message={error} />}
      {ips && (
        <div className="mt-4 space-y-2 text-xs">
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 flex justify-between gap-2 flex-wrap">
            <span className="font-semibold text-slate-700">IPv4</span>
            <span className="font-mono text-slate-800 break-all">{ips.ipv4 || 'Not detected'}</span>
          </div>
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 flex justify-between gap-2 flex-wrap">
            <span className="font-semibold text-slate-700">IPv6</span>
            <span className="font-mono text-slate-800 break-all">{ips.ipv6 || 'Not detected'}</span>
          </div>
          <p className={`p-2.5 rounded-lg font-semibold ${ips.ipv6 ? 'bg-emerald-50 text-emerald-800 border border-emerald-200' : 'bg-amber-50 text-amber-800 border border-amber-200'}`}>
            {ips.ipv6 ? 'IPv6-ready: your connection has working IPv6.' : 'No IPv6 detected — your connection appears IPv4-only.'}
          </p>
        </div>
      )}
      {candidates !== null && (
        <div className="mt-4 text-xs space-y-2">
          <p className="font-semibold text-slate-700">WebRTC ICE candidates</p>
          {candidates.length === 0 ? (
            <p className="text-slate-500">No candidates exposed — WebRTC is blocked or mDNS-masked in this browser.</p>
          ) : (
            <>
              <p className="font-mono text-slate-600 break-all">
                Public: {publicCandidates.join(', ') || 'none'} · Local: {localCandidates.join(', ') || 'none'}
              </p>
              <p className={`p-2.5 rounded-lg font-semibold ${leakCandidates.length ? 'bg-rose-50 text-rose-800 border border-rose-200' : 'bg-emerald-50 text-emerald-800 border border-emerald-200'}`}>
                {leakCandidates.length
                  ? `Possible leak: WebRTC exposes ${leakCandidates.join(', ')}, which differs from your detected public IP. A VPN may not be covering WebRTC.`
                  : 'No WebRTC leak detected: exposed addresses match your public IP (or none are exposed).'}
              </p>
            </>
          )}
        </div>
      )}
    </section>
  );
}

function isPrivateIp(ip: string): boolean {
  return (
    ip.endsWith('.local') ||
    /^10\./.test(ip) ||
    /^192\.168\./.test(ip) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    /^169\.254\./.test(ip) ||
    /^fe80:/i.test(ip) ||
    ip === '::1'
  );
}

function collectWebRtcCandidates(): Promise<string[]> {
  return new Promise((resolve, reject) => {
    if (typeof RTCPeerConnection === 'undefined') {
      reject(new Error('WebRTC is not available in this browser.'));
      return;
    }
    const found = new Set<string>();
    let pc: RTCPeerConnection;
    try {
      pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    } catch {
      reject(new Error('WebRTC is blocked in this browser.'));
      return;
    }
    const finish = () => {
      try { pc.close(); } catch { /* ignore */ }
      resolve([...found]);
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
    };
    pc.createDataChannel('check');
    pc.createOffer()
      .then((offer) => pc.setLocalDescription(offer))
      .catch(() => {
        clearTimeout(timer);
        finish();
      });
  });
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
  expiry?: string;
  error?: string;
}

export function BulkCheckCard({ lang, onSelect }: { lang: Lang; onSelect: (host: string) => void }) {
  const [text, setText] = useState('');
  const [rows, setRows] = useState<BulkRow[]>([]);
  const [running, setRunning] = useState(false);
  const cancelRef = useRef(false);

  const run = async () => {
    const queries = parseBulkInput(text, 20);
    if (queries.length === 0) return;
    cancelRef.current = false;
    setRunning(true);
    const initial: BulkRow[] = queries.map((query) => ({ query, status: 'pending' }));
    setRows(initial);

    const update = (idx: number, patch: Partial<BulkRow>) =>
      setRows((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));

    let next = 0;
    const worker = async () => {
      while (!cancelRef.current) {
        const idx = next++;
        if (idx >= queries.length) return;
        const query = queries[idx];
        update(idx, { status: 'running' });
        try {
          const details = await fetchIPDetails(query);
          const row: Partial<BulkRow> = {
            status: 'ok',
            ip: details.ip,
            location: `${details.city}, ${details.countryCode || details.country}`,
            isp: details.connection.isp || details.connection.org || '',
            http: details.dnsData?.httpStatus
              ? details.dnsData.httpStatus.online
                ? `Online ${details.dnsData.httpStatus.latencyMs ?? ''}ms`
                : 'Unreachable'
              : '',
            sslDays: null,
            expiry: '',
          };
          const { clean, isDomain } = sanitizeInput(query);
          if (isDomain) {
            const [ssl, rdap] = await Promise.allSettled([fetchSslInfo(clean), fetchRdap(clean, false)]);
            if (ssl.status === 'fulfilled') row.sslDays = ssl.value.daysRemaining;
            if (rdap.status === 'fulfilled' && rdap.value.expiresAt) {
              row.expiry = rdap.value.expiresAt.slice(0, 10);
            }
          }
          update(idx, row);
        } catch (e: any) {
          update(idx, { status: 'error', error: e?.message || 'Lookup failed' });
        }
      }
    };

    // Concurrency cap: 3 workers — polite to the public APIs.
    await Promise.all([worker(), worker(), worker()]);
    setRunning(false);
  };

  const download = (filename: string, content: string, type: string) => {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportCsv = () => {
    const header = 'query,status,ip,location,isp,http,ssl_days,domain_expiry,error';
    const lines = rows.map((r) =>
      [r.query, r.status, r.ip || '', r.location || '', r.isp || '', r.http || '', r.sslDays ?? '', r.expiry || '', r.error || '']
        .map((v) => `"${String(v).replace(/"/g, '""')}"`)
        .join(','),
    );
    download('bulk-check.csv', [header, ...lines].join('\n'), 'text/csv');
  };

  return (
    <section className={card}>
      <h2 className={h2}><ListChecks className="h-5 w-5 text-teal-600" />{t(lang, 'bulk')}</h2>
      <textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={t(lang, 'bulkPlaceholder')}
        rows={4}
        className="mt-3 w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm font-mono text-slate-800 placeholder-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-600/10 outline-none resize-y"
        aria-label="Bulk hosts"
      />
      <div className="mt-2 flex flex-wrap gap-2">
        <button onClick={run} disabled={running || !text.trim()} className={btn}>
          {running ? t(lang, 'checking') : t(lang, 'run')}
        </button>
        {running && (
          <button className={ghostBtn} onClick={() => { cancelRef.current = true; }}>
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
              onClick={() => download('bulk-check.json', JSON.stringify(rows, null, 2), 'application/json')}
            >
              <Download className="h-3.5 w-3.5" />{t(lang, 'exportJson')}
            </button>
          </>
        )}
      </div>

      {rows.length > 0 && (
        <div className="mt-4 overflow-x-auto -mx-1 px-1">
          <table className="w-full min-w-[640px] text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-left text-slate-400 uppercase tracking-wide">
                <th className="py-2 pr-3">Host</th>
                <th className="py-2 pr-3">IP</th>
                <th className="py-2 pr-3">Location</th>
                <th className="py-2 pr-3">ISP</th>
                <th className="py-2 pr-3">HTTP</th>
                <th className="py-2 pr-3">SSL days</th>
                <th className="py-2">Expiry</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr
                  key={r.query}
                  onClick={() => r.status === 'ok' && onSelect(r.query)}
                  className={`border-b border-slate-100 last:border-0 ${r.status === 'ok' ? 'cursor-pointer hover:bg-blue-50/60' : ''}`}
                  title={r.status === 'ok' ? 'Open full lookup' : undefined}
                >
                  <td className="py-2 pr-3 font-mono font-semibold text-slate-800 break-all">
                    <Globe2 className="h-3.5 w-3.5 inline mr-1 text-slate-400" />{r.query}
                  </td>
                  {r.status === 'error' ? (
                    <td colSpan={6} className="py-2 text-rose-600">{r.error}</td>
                  ) : r.status === 'ok' ? (
                    <>
                      <td className="py-2 pr-3 font-mono">{r.ip}</td>
                      <td className="py-2 pr-3">{r.location}</td>
                      <td className="py-2 pr-3">{r.isp || '—'}</td>
                      <td className="py-2 pr-3">{r.http || '—'}</td>
                      <td className="py-2 pr-3">{r.sslDays ?? '—'}</td>
                      <td className="py-2">{r.expiry || '—'}</td>
                    </>
                  ) : (
                    <td colSpan={6} className="py-2 text-slate-400">{r.status === 'running' ? t(lang, 'checking') : 'Queued'}</td>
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
