import { useEffect, useRef, useState } from 'react';
import {
  Check,
  ClipboardCopy,
  FileDown,
  FileSpreadsheet,
  FileText,
} from 'lucide-react';
import { pick, type Lang } from '../i18n';
import type { IPDetails, RdapInfo, SslInfo } from '../types';
import {
  buildCsvReport,
  buildMarkdownReport,
  reportFilename,
  reportSubject,
} from '../services/reportExport';

/** IPDetails, optionally augmented with WHOIS/SSL/email results when the
 *  coordinator has them. Anything missing is exported as Unknown. */
export type ReportDetails = IPDetails & {
  rdap?: RdapInfo | null;
  ssl?: SslInfo | null;
  emailScore?: { score: number | null; partial?: boolean } | null;
  [key: string]: unknown;
};

interface ReportExportProps {
  details: ReportDetails | null;
  lang?: Lang;
}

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

function download(filename: string, content: string, mime: string): boolean {
  try {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 4000);
    return true;
  } catch {
    return false;
  }
}

export default function ReportExport({ details, lang = 'en' }: ReportExportProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [doneKey, setDoneKey] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(toastTimer.current), []);

  const showToast = (msg: string) => {
    setToast(msg);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 3000);
  };

  const markDone = (key: string) => {
    setDoneKey(key);
    window.setTimeout(() => setDoneKey((k) => (k === key ? null : k)), 2000);
  };

  const subject = details ? reportSubject(details, lang) : null;
  const hasDns = Boolean(details?.dnsData);
  const hasWhois = Boolean(details?.rdap);
  const hasSsl = Boolean(details?.ssl);
  const hasEmail = Boolean(details?.dnsData?.security || details?.emailScore);

  const chip = (label: string, present: boolean) => (
    <span
      key={label}
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-bold ${
        present
          ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
          : 'border-slate-200 bg-slate-50 text-slate-500'
      }`}
    >
      {present && <Check className="h-3 w-3" aria-hidden />}
      {label}
      {!present && ` · ${L('Unknown', 'অজানা')}`}
    </span>
  );

  const onMarkdown = () => {
    if (!details) return;
    const ok = download(
      reportFilename(details, 'md'),
      buildMarkdownReport(details, lang),
      'text/markdown;charset=utf-8',
    );
    if (ok) {
      markDone('md');
      showToast(L('Markdown report downloaded.', 'Markdown রিপোর্ট ডাউনলোড হয়েছে।'));
    } else {
      showToast(L('Download failed in this browser — use Copy report instead.',
        'এই ব্রাউজারে ডাউনলোড ব্যর্থ — বদলে “রিপোর্ট কপি করুন” ব্যবহার করুন।'));
    }
  };

  const onCsv = () => {
    if (!details) return;
    // BOM so Excel renders Bangla text correctly instead of mojibake.
    const ok = download(
      reportFilename(details, 'csv'),
      '\uFEFF' + buildCsvReport(details, lang),
      'text/csv;charset=utf-8',
    );
    if (ok) {
      markDone('csv');
      showToast(L('CSV report downloaded.', 'CSV রিপোর্ট ডাউনলোড হয়েছে।'));
    } else {
      showToast(L('Download failed in this browser — use Copy report instead.',
        'এই ব্রাউজারে ডাউনলোড ব্যর্থ — বদলে “রিপোর্ট কপি করুন” ব্যবহার করুন।'));
    }
  };

  const onCopy = async () => {
    if (!details) return;
    const ok = await copyText(buildMarkdownReport(details, lang));
    if (ok) {
      markDone('copy');
      showToast(L('Report copied — paste it anywhere.', 'রিপোর্ট কপি হয়েছে — যেকোনো জায়গায় পেস্ট করুন।'));
    } else {
      showToast(L('Copy failed — your browser blocked clipboard access.',
        'কপি ব্যর্থ — ব্রাউজার ক্লিপবোর্ড অ্যাক্সেস আটকে দিয়েছে।'));
    }
  };

  const btnBase =
    'inline-flex flex-1 items-center justify-center gap-2 rounded-xl px-3.5 py-2.5 text-sm font-bold shadow-sm transition active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-40 sm:flex-none';

  return (
    <section className="no-print relative rounded-2xl bg-white border border-slate-200/90 shadow-sm p-5 sm:p-6">
      <div className="flex items-start gap-3">
        <span className="btn-gradient grid h-10 w-10 shrink-0 place-items-center rounded-xl text-white shadow-sm">
          <FileDown className="h-5 w-5" aria-hidden />
        </span>
        <div className="min-w-0">
          <h2 className="text-base font-bold text-slate-900">
            {L('Export report', 'রিপোর্ট এক্সপোর্ট')}
          </h2>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-500">
            {details
              ? L(`Full summary for ${subject}: IP, location, DNS, WHOIS, SSL and email security. Anything not fetched is labelled Unknown — never invented.`,
                  `${subject}-এর পুরো সারসংক্ষেপ: IP, অবস্থান, DNS, WHOIS, SSL ও ইমেইল নিরাপত্তা। যা পাওয়া যায়নি তা অজানা লেখা থাকবে — বানানো হবে না।`)
              : L('Run a lookup first — the report is built from the result on screen.',
                  'আগে একটি অনুসন্ধান চালান — রিপোর্টটি স্ক্রিনের ফলাফল থেকেই তৈরি হয়।')}
          </p>
        </div>
      </div>

      {details && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {chip(L('IP & location', 'IP ও অবস্থান'), true)}
          {chip('DNS', hasDns)}
          {chip('WHOIS', hasWhois)}
          {chip('SSL', hasSsl)}
          {chip(L('Email security', 'ইমেইল নিরাপত্তা'), hasEmail)}
        </div>
      )}

      <div className="mt-4 flex flex-col gap-2 sm:flex-row sm:flex-wrap">
        <button
          type="button"
          disabled={!details}
          onClick={onMarkdown}
          className={`${btnBase} btn-gradient text-white hover:opacity-95`}
        >
          {doneKey === 'md' ? (
            <Check className="h-4 w-4" aria-hidden />
          ) : (
            <FileText className="h-4 w-4" aria-hidden />
          )}
          {L('Markdown (.md)', 'Markdown (.md)')}
        </button>
        <button
          type="button"
          disabled={!details}
          onClick={onCsv}
          className={`${btnBase} border border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100`}
        >
          {doneKey === 'csv' ? (
            <Check className="h-4 w-4" aria-hidden />
          ) : (
            <FileSpreadsheet className="h-4 w-4" aria-hidden />
          )}
          {L('CSV (.csv)', 'CSV (.csv)')}
        </button>
        <button
          type="button"
          disabled={!details}
          onClick={onCopy}
          className={`${btnBase} border border-violet-200 bg-violet-50 text-violet-700 hover:bg-violet-100`}
        >
          {doneKey === 'copy' ? (
            <Check className="h-4 w-4 text-emerald-600" aria-hidden />
          ) : (
            <ClipboardCopy className="h-4 w-4" aria-hidden />
          )}
          {L('Copy report', 'রিপোর্ট কপি করুন')}
        </button>
      </div>

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="absolute bottom-4 left-1/2 z-10 max-w-[92%] -translate-x-1/2 rounded-full bg-slate-900 px-4 py-2 text-center text-xs font-bold text-white shadow-lg"
        >
          {toast}
        </div>
      )}
    </section>
  );
}
