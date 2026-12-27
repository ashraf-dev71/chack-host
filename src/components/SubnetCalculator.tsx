import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Calculator,
  Check,
  Copy,
  Network,
} from 'lucide-react';
import { pick, type Lang } from '../i18n';
import {
  formatGroupedCount,
  formatSubnetSummary,
  parseSubnet,
  powerOfTwoLabel,
  type SubnetErrorCode,
} from '../services/subnet';

interface SubnetCalculatorProps {
  lang?: Lang;
}

const EXAMPLES = [
  '192.168.1.10/24',
  '10.0.0.0/8',
  '172.16.5.4/31',
  '2001:db8::1/64',
  'fe80::/10',
  '::1/128',
];

/** Clipboard with a textarea fallback for non-secure contexts / old WebViews. */
async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

export default function SubnetCalculator({ lang = 'en' }: SubnetCalculatorProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [input, setInput] = useState('192.168.1.10/24');
  const [submitted, setSubmitted] = useState('192.168.1.10/24');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(toastTimer.current), []);

  const showToast = (msg: string) => {
    setToast(msg);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 2600);
  };

  // Live result as the user types; submit just pins the same value so
  // Enter never reloads the page.
  const result = useMemo(() => parseSubnet(input), [input]);
  const showError = input.trim() !== '' && !result.ok;

  const errorText = (code: SubnetErrorCode, fallback: string): string => {
    switch (code) {
      case 'empty':
        return L('Enter an IP with a prefix, e.g. 192.168.1.10/24 or 2001:db8::1/64.',
          'প্রিফিক্সসহ IP দিন, যেমন 192.168.1.10/24 বা 2001:db8::1/64।');
      case 'invalid-format':
        return L('Write it as one block with a single "/", e.g. 192.168.1.10/24.',
          'একটি "/" দিয়ে এক ব্লকে লিখুন, যেমন 192.168.1.10/24।');
      case 'invalid-ipv4':
        return L('Not a valid IPv4 address (four numbers 0–255, no leading zeros).',
          'সঠিক IPv4 ঠিকানা নয় (০–২৫৫-এর চারটি সংখ্যা, শুরুতে শূন্য নয়)।');
      case 'invalid-ipv6':
        return L('Not a valid IPv6 address.', 'সঠিক IPv6 ঠিকানা নয়।');
      case 'invalid-prefix':
        return L('Prefix must be a whole number, e.g. /24 or /64.',
          'প্রিফিক্স পূর্ণ সংখ্যা হতে হবে, যেমন /24 বা /64।');
      case 'prefix-out-of-range':
        return L('Prefix out of range — IPv4 allows /0–/32, IPv6 allows /0–/128.',
          'প্রিফিক্স সীমার বাইরে — IPv4-তে /0–/32, IPv6-তে /0–/128।');
      case 'invalid-netmask':
        return L('Not a valid contiguous netmask (e.g. 255.255.255.0).',
          'সঠিক ধারাবাহিক নেটমাস্ক নয় (যেমন 255.255.255.0)।');
      default:
        return fallback;
    }
  };

  const handleCopy = async (key: string, text: string) => {
    const ok = await copyText(text);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((k) => (k === key ? null : k)), 1800);
      showToast(L('Copied to clipboard.', 'ক্লিপবোর্ডে কপি হয়েছে।'));
    } else {
      showToast(L('Copy failed — your browser blocked clipboard access.',
        'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড অ্যাক্সেস আটকে দিয়েছে।'));
    }
  };

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setSubmitted(input);
  };

  const rows: { key: string; label: string; value: string; mono?: boolean; hint?: string }[] =
    result.ok
      ? [
          { key: 'cidr', label: L('Subnet (CIDR)', 'সাবনেট (CIDR)'), value: result.cidr, mono: true },
          { key: 'network', label: L('Network address', 'নেটওয়ার্ক ঠিকানা'), value: result.network, mono: true },
          ...(result.broadcast
            ? [{ key: 'broadcast', label: L('Broadcast address', 'ব্রডকাস্ট ঠিকানা'), value: result.broadcast, mono: true }]
            : []),
          { key: 'first', label: L('First host', 'প্রথম হোস্ট'), value: result.firstHost, mono: true },
          { key: 'last', label: L('Last host', 'শেষ হোস্ট'), value: result.lastHost, mono: true },
          {
            key: 'total',
            label: L('Total addresses', 'মোট ঠিকানা'),
            value: formatGroupedCount(result.totalAddresses, lang),
            hint: powerOfTwoLabel(result.totalAddresses) ?? undefined,
          },
          {
            key: 'usable',
            label: L('Usable hosts', 'ব্যবহারযোগ্য হোস্ট'),
            value: formatGroupedCount(result.usableHosts, lang),
          },
          ...(result.netmask
            ? [{ key: 'netmask', label: L('Netmask', 'নেটমাস্ক'), value: result.netmask, mono: true }]
            : []),
          ...(result.wildcard
            ? [{ key: 'wildcard', label: L('Wildcard mask', 'ওয়াইল্ডকার্ড মাস্ক'), value: result.wildcard, mono: true }]
            : []),
          {
            key: 'prefix',
            label: L('Prefix / host bits', 'প্রিফিক্স / হোস্ট বিট'),
            value: `/${result.prefix} · ${formatGroupedCount(String(result.hostBits), lang)} ${L('host bits', 'হোস্ট বিট')}`,
          },
        ]
      : [];

  const note = result.ok
    ? result.version === 6
      ? L('IPv6 has no broadcast address, so every address in the block counts as usable; the network address itself is the subnet-router anycast address.',
          'IPv6-তে ব্রডকাস্ট ঠিকানা নেই, তাই ব্লকের প্রতিটি ঠিকানাই ব্যবহারযোগ্য; নেটওয়ার্ক ঠিকানাটি সাবনেট-রাউটার anycast ঠিকানা।')
      : result.prefix === 31
        ? L('/31 is a point-to-point link (RFC 3021): both addresses are usable, there is no network/broadcast reservation.',
            '/31 হলো পয়েন্ট-টু-পয়েন্ট লিংক (RFC 3021): দুটি ঠিকানাই ব্যবহারযোগ্য, নেটওয়ার্ক/ব্রডকাস্ট সংরক্ষণ নেই।')
        : result.prefix === 32
          ? L('/32 is a single host route — exactly one address.',
              '/32 হলো একক হোস্ট রুট — ঠিক একটি ঠিকানা।')
          : L('Usable hosts = total − 2 (network and broadcast addresses are reserved).',
              'ব্যবহারযোগ্য হোস্ট = মোট − ২ (নেটওয়ার্ক ও ব্রডকাস্ট ঠিকানা সংরক্ষিত)।')
    : null;

  return (
    <section className="relative rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6">
      <div className="flex items-start gap-3">
        <span className="btn-gradient grid h-10 w-10 shrink-0 place-items-center rounded-xl text-white shadow-sm">
          <Network className="h-5 w-5" aria-hidden />
        </span>
        <div className="min-w-0">
          <h2 className="text-base font-bold text-slate-900">
            {L('Subnet Calculator', 'সাবনেট ক্যালকুলেটর')}
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            {L('IPv4 & IPv6 CIDR — network, broadcast, host range and exact address counts. Calculated on your device, nothing is sent anywhere.',
              'IPv4 ও IPv6 CIDR — নেটওয়ার্ক, ব্রডকাস্ট, হোস্ট রেঞ্জ আর সঠিক ঠিকানা-সংখ্যা। হিসাব আপনার ডিভাইসেই হয়, কোথাও পাঠানো হয় না।')}
          </p>
        </div>
      </div>

      <form onSubmit={onSubmit} className="mt-4 flex flex-col gap-2 sm:flex-row">
        <label className="sr-only" htmlFor="subnet-input">
          {L('IP address with CIDR prefix', 'CIDR প্রিফিক্সসহ IP ঠিকানা')}
        </label>
        <input
          id="subnet-input"
          type="text"
          inputMode="text"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={L('e.g. 192.168.1.10/24 or 2001:db8::1/64', 'যেমন 192.168.1.10/24 বা 2001:db8::1/64')}
          aria-invalid={showError}
          aria-describedby={showError ? 'subnet-error' : undefined}
          className="min-w-0 flex-1 rounded-xl border border-slate-300 bg-slate-50/70 px-3.5 py-2.5 font-mono text-sm text-slate-900 outline-none transition focus:border-blue-600 focus:bg-white"
        />
        <button
          type="submit"
          className="btn-gradient inline-flex items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-sm font-bold text-white shadow-sm transition hover:opacity-95 active:scale-[0.98]"
        >
          <Calculator className="h-4 w-4" aria-hidden />
          {L('Calculate', 'হিসাব করুন')}
        </button>
      </form>

      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        <span className="text-[11px] font-bold uppercase tracking-wide text-slate-500">
          {L('Examples', 'উদাহরণ')}
        </span>
        {EXAMPLES.map((ex) => (
          <button
            key={ex}
            type="button"
            onClick={() => {
              setInput(ex);
              setSubmitted(ex);
            }}
            className={`rounded-full border px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
              submitted === ex && input === ex
                ? 'border-violet-300 bg-violet-50 text-violet-700'
                : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100'
            }`}
          >
            {ex}
          </button>
        ))}
      </div>

      {showError && !result.ok && (
        <p
          id="subnet-error"
          role="alert"
          className="mt-4 flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs font-semibold text-rose-700"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          {errorText(result.errorCode, result.error)}
        </p>
      )}

      {result.ok && (
        <>
          <dl className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
            {rows.map((row) => (
              <div
                key={row.key}
                className="group flex items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/70 px-3 py-2.5"
              >
                <div className="min-w-0">
                  <dt className="text-[11px] font-bold uppercase tracking-wide text-slate-500">
                    {row.label}
                  </dt>
                  <dd
                    className={`truncate text-sm font-bold text-slate-900 ${row.mono ? 'font-mono' : ''}`}
                    title={row.value}
                  >
                    {row.value}
                    {row.hint && (
                      <span className="ml-1.5 rounded-md bg-violet-100 px-1.5 py-0.5 align-middle font-mono text-[10px] font-bold text-violet-700">
                        {row.hint}
                      </span>
                    )}
                  </dd>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy(row.key, row.value)}
                  title={L(`Copy ${row.label}`, `${row.label} কপি করুন`)}
                  aria-label={L(`Copy ${row.label}`, `${row.label} কপি করুন`)}
                  className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-slate-200 bg-white text-slate-500 transition hover:bg-slate-100 hover:text-slate-800"
                >
                  {copiedKey === row.key ? (
                    <Check className="h-4 w-4 text-emerald-600" aria-hidden />
                  ) : (
                    <Copy className="h-4 w-4" aria-hidden />
                  )}
                </button>
              </div>
            ))}
          </dl>

          {note && <p className="mt-3 text-xs leading-relaxed text-slate-500">{note}</p>}

          <button
            type="button"
            onClick={() => handleCopy('all', formatSubnetSummary(result, lang))}
            className="mt-3 inline-flex items-center gap-2 rounded-xl border border-violet-200 bg-violet-50 px-3.5 py-2 text-xs font-bold text-violet-700 transition hover:bg-violet-100"
          >
            {copiedKey === 'all' ? (
              <Check className="h-4 w-4 text-emerald-600" aria-hidden />
            ) : (
              <Copy className="h-4 w-4" aria-hidden />
            )}
            {L('Copy full summary', 'পুরো সারসংক্ষেপ কপি করুন')}
          </button>
        </>
      )}

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="absolute bottom-4 left-1/2 z-10 -translate-x-1/2 whitespace-nowrap rounded-full bg-slate-900 px-4 py-2 text-xs font-bold text-white shadow-lg"
        >
          {toast}
        </div>
      )}
    </section>
  );
}
