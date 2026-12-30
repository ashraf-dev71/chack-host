import { useEffect, useRef, useState } from 'react';
import {
  LayoutDashboard, Globe2, Network, ShieldCheck, ArrowLeftRight, ListChecks, Settings2,
  FlaskConical, Bookmark, Calculator, X, Sun, Moon, Monitor, Languages, Gauge,
  Map as MapIcon, Server, Sparkles,
} from 'lucide-react';
import { pick, t, type Lang } from '../i18n';
import { Logo } from './Logo';
import { preferredScrollBehavior, showToast, useDialogA11y } from './copyText';
import type { ThemeChoice } from './Navbar';

export const NAV_TARGETS = [
  'dashboard', 'ip-lookup', 'dns', 'ssl-whois', 'compare', 'bulk', 'watchlist', 'subnet',
] as const;

/* ---- Persisted settings (shared keys; other surfaces may read them) ---- */
export const SETTINGS_KEYS = {
  resolver: 'checkhost_default_resolver',
  mapStyle: 'checkhost_map_style',
  reducedMotion: 'checkhost_reduced_motion',
} as const;

export type DefaultResolver = 'system' | 'cloudflare' | 'google';
export type MapStyle = 'osm' | 'osm_hot' | 'opentopo' | 'esri_street' | 'satellite';
export type ReducedMotionChoice = 'system' | 'reduce' | 'full';

export function readSetting<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const saved = localStorage.getItem(key);
    if (saved && (allowed as readonly string[]).includes(saved)) return saved as T;
  } catch { /* ignore */ }
  return fallback;
}

export function applyReducedMotion(choice: ReducedMotionChoice): void {
  const reduce = choice === 'reduce' ||
    (choice === 'system' && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  document.documentElement.classList.toggle('reduce-motion', reduce);
  // 'full' explicitly overrides the OS preference (CSS gates its
  // prefers-reduced-motion rules behind html:not(.motion-full)).
  document.documentElement.classList.toggle('motion-full', choice === 'full');
}

interface SidebarProps {
  lang: Lang;
  route?: 'dashboard' | 'dns-lab';
  /** True when a domain result (with DNS card) is on screen. */
  hasDns?: boolean;
  onOpenDnsLab?: () => void;
  onOpenSection?: (id: string) => void;
  onOpenSettings?: () => void;
}

/** Desktop sidebar (icon rail on laptop, full labels on xl) + mobile bottom nav.
 *  DNS is honestly unavailable until a domain lookup renders its card:
 *  clicking explains why and takes the user to the search box instead of
 *  silently doing nothing. Settings opens a real panel (see SettingsPanel). */
export function Sidebar({ lang, route = 'dashboard', hasDns = false, onOpenDnsLab, onOpenSection, onOpenSettings }: SidebarProps) {
  const [active, setActive] = useState<string>('dashboard');
  const [online, setOnline] = useState<boolean>(() => navigator.onLine !== false);

  useEffect(() => {
    const update = () => setOnline(navigator.onLine !== false);
    update();
    window.addEventListener('online', update);
    window.addEventListener('offline', update);
    return () => {
      window.removeEventListener('online', update);
      window.removeEventListener('offline', update);
    };
  }, []);

  const dnsReason = pick(
    lang,
    'DNS records appear after a domain lookup — search a domain first',
    'ডোমেইন খোঁজার পর DNS রেকর্ড দেখা যাবে — আগে একটি ডোমেইন খুঁজুন',
  );

  const items = [
    { id: 'dashboard', Icon: LayoutDashboard, label: t(lang, 'navDashboard'), short: lang === 'bn' ? 'হোম' : 'Home' },
    { id: 'ip-lookup', Icon: Globe2, label: t(lang, 'navIpLookup'), short: lang === 'bn' ? 'খোঁজ' : 'IP' },
    { id: 'dns', Icon: Network, label: t(lang, 'navDns'), short: 'DNS' },
    { id: 'dns-lab', Icon: FlaskConical, label: t(lang, 'navDnsLab'), short: lang === 'bn' ? 'ল্যাব' : 'Lab' },
    { id: 'ssl-whois', Icon: ShieldCheck, label: t(lang, 'navSslWhois'), short: 'SSL' },
    { id: 'compare', Icon: ArrowLeftRight, label: t(lang, 'navCompare'), short: lang === 'bn' ? 'তুলনা' : 'Compare' },
    { id: 'bulk', Icon: ListChecks, label: t(lang, 'navBulk'), short: lang === 'bn' ? 'বাল্ক' : 'Bulk' },
    { id: 'watchlist', Icon: Bookmark, label: t(lang, 'navWatchlist'), short: lang === 'bn' ? 'ওয়াচ' : 'Watch' },
    { id: 'subnet', Icon: Calculator, label: t(lang, 'navSubnet'), short: lang === 'bn' ? 'সাবনেট' : 'Subnet' },
    { id: 'settings', Icon: Settings2, label: t(lang, 'navSettings'), short: lang === 'bn' ? 'সেটিংস' : 'Settings' },
  ];

  // Active-section tracking. Sections render asynchronously (DNS only after
  // a domain lookup, lazy cards, keep-alive dashboard), so a MutationObserver
  // re-registers the IntersectionObserver whenever the section set changes.
  useEffect(() => {
    if (route === 'dns-lab') { setActive('dns-lab'); return; }
    let observer: IntersectionObserver | null = null;
    let observedKey = '';
    const register = () => {
      const sections = NAV_TARGETS
        .map((id) => document.getElementById(id))
        .filter((el): el is HTMLElement => Boolean(el) && el.offsetParent !== null);
      const key = sections.map((el) => el.id).join(',');
      if (key === observedKey) return;
      observedKey = key;
      observer?.disconnect();
      if (!sections.length || typeof IntersectionObserver === 'undefined') return;
      observer = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (entry.isIntersecting) setActive(entry.target.id);
          }
        },
        { rootMargin: '-30% 0px -55% 0px' },
      );
      sections.forEach((el) => observer?.observe(el));
    };
    register();
    const mo = typeof MutationObserver !== 'undefined'
      ? new MutationObserver(register)
      : null;
    mo?.observe(document.body, { childList: true, subtree: true });
    return () => { observer?.disconnect(); mo?.disconnect(); };
  }, [route]);

  const go = (id: string) => {
    if (id === 'settings') { onOpenSettings?.(); return; }
    if (id === 'dns-lab') { setActive(id); onOpenDnsLab?.(); return; }
    if (id === 'dns' && !hasDns) {
      showToast(dnsReason, { kind: 'info' });
      if (route === 'dns-lab') { onOpenSection?.('dashboard'); return; }
      document.getElementById('dashboard')?.scrollIntoView({ behavior: preferredScrollBehavior(), block: 'start' });
      window.setTimeout(() => document.getElementById('ip-search-input')?.focus(), 350);
      return;
    }
    if (route === 'dns-lab') { setActive(id); onOpenSection?.(id); return; }
    setActive(id);
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: preferredScrollBehavior(), block: 'start' });
      return;
    }
    document.getElementById('dashboard')?.scrollIntoView({ behavior: preferredScrollBehavior(), block: 'start' });
    window.setTimeout(() => document.getElementById('ip-search-input')?.focus(), 350);
  };

  const isDisabled = (id: string) => id === 'dns' && !hasDns && route !== 'dns-lab';

  return (
    <>
      <aside className="sidebar no-print">
        <div className="sidebar-brand">
          <Logo className="h-9 w-9" />
          <span className="sidebar-brand-name">Check<span className="brand-host">Host</span></span>
        </div>
        <nav className="sidebar-nav" aria-label={pick(lang, 'Primary', 'প্রধান নেভিগেশন')}>
          {items.map(({ id, Icon, label }) => (
            <button
              key={id}
              type="button"
              onClick={() => go(id)}
              aria-current={active === id ? 'true' : undefined}
              aria-label={isDisabled(id) ? `${label} — ${dnsReason}` : label}
              aria-disabled={isDisabled(id) || undefined}
              title={isDisabled(id) ? `${label} — ${dnsReason}` : label}
              className={`sidebar-item ${active === id ? 'sidebar-item-active' : ''} ${isDisabled(id) ? 'sidebar-item-disabled' : ''}`}
            >
              <Icon className="h-5 w-5 shrink-0" aria-hidden="true" />
              <span className="sidebar-item-label">{label}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-foot" role="status">
          <span
            className={`sidebar-live-dot ${online ? '' : 'sidebar-live-dot-offline'}`}
            aria-hidden="true"
          />
          <span className="sidebar-item-label">
            {online ? pick(lang, 'LIVE', 'লাইভ') : pick(lang, 'OFFLINE', 'অফলাইন')}
          </span>
        </div>
      </aside>

      <nav className="bottom-nav no-print" aria-label={pick(lang, 'Mobile', 'মোবাইল নেভিগেশন')}>
        {items.filter((i) => ['dashboard', 'ip-lookup', 'dns-lab', 'ssl-whois', 'compare', 'bulk', 'settings'].includes(i.id)).map(({ id, Icon, label, short }) => (
          <button
            key={id}
            type="button"
            onClick={() => go(id)}
            aria-current={active === id ? 'true' : undefined}
            aria-label={label}
            className={`bottom-nav-item ${active === id ? 'bottom-nav-item-active' : ''}`}
          >
            <Icon className="h-5 w-5" aria-hidden="true" />
            <span>{short}</span>
          </button>
        ))}
      </nav>
    </>
  );
}

/* ================= Settings panel ================= */

interface SettingsPanelProps {
  lang: Lang;
  theme: ThemeChoice;
  onThemeChange: (theme: ThemeChoice) => void;
  onLangChange: (lang: Lang) => void;
  onClose: () => void;
}

function Segmented<T extends string>({
  label, Icon, value, options, onChange,
}: {
  label: string;
  Icon: typeof Sun;
  value: T;
  options: { value: T; label: string; Icon?: typeof Sun }[];
  onChange: (value: T) => void;
}) {
  return (
    <div className="settings-row">
      <span className="settings-row-label">
        <Icon className="h-4 w-4 text-violet-600" aria-hidden="true" />
        {label}
      </span>
      <div className="settings-segmented" role="group" aria-label={label}>
        {options.map((opt) => (
          <button
            key={opt.value}
            type="button"
            aria-pressed={value === opt.value}
            onClick={() => onChange(opt.value)}
            className={`settings-seg-btn ${value === opt.value ? 'settings-seg-btn-active' : ''}`}
          >
            {opt.Icon ? <opt.Icon className="h-3.5 w-3.5" aria-hidden="true" /> : null}
            {opt.label}
          </button>
        ))}
      </div>
    </div>
  );
}

/** Real settings: theme + language (live), default resolver + map style
 *  (persisted for DNS Lab / map surfaces), reduced motion (applied now).
 *  Everything persists in localStorage and confirms with a toast. */
export function SettingsPanel({ lang, theme, onThemeChange, onLangChange, onClose }: SettingsPanelProps) {
  const L = (en: string, bn: string) => pick(lang, en, bn);
  const [resolver, setResolver] = useState<DefaultResolver>(() =>
    readSetting(SETTINGS_KEYS.resolver, ['system', 'cloudflare', 'google'], 'system'));
  const [mapStyle, setMapStyle] = useState<MapStyle>(() =>
    readSetting(SETTINGS_KEYS.mapStyle, ['osm', 'osm_hot', 'opentopo', 'esri_street', 'satellite'], 'osm'));
  const [motion, setMotion] = useState<ReducedMotionChoice>(() =>
    readSetting(SETTINGS_KEYS.reducedMotion, ['system', 'reduce', 'full'], 'system'));
  const closeRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const pressTarget = useRef<EventTarget | null>(null);
  // Focus trap + body scroll lock + focus return + global Escape.
  useDialogA11y(true, panelRef, closeRef, onClose);

  const saved = () => showToast(L('Setting saved', 'সেটিং সেভ হয়েছে'));
  const persist = (key: string, value: string) => {
    try { localStorage.setItem(key, value); } catch { /* ignore */ }
    saved();
  };

  return (
    <div
      className="settings-backdrop no-print"
      role="presentation"
      onPointerDown={(e) => { pressTarget.current = e.target; }}
      onPointerUp={(e) => {
        if (pressTarget.current === e.currentTarget && e.target === e.currentTarget) onClose();
        pressTarget.current = null;
      }}
    >
      <div ref={panelRef} role="dialog" aria-modal="true" aria-label={t(lang, 'settings')} className="settings-panel">
        <div className="settings-header flex items-center justify-between gap-3 border-b border-slate-100">
          <h2 className="flex items-center gap-2 text-base font-bold text-slate-900">
            <span className="grid h-9 w-9 place-items-center rounded-xl bg-violet-50 text-violet-700 border border-violet-100">
              <Settings2 className="h-4 w-4" aria-hidden="true" />
            </span>
            {t(lang, 'settings')}
          </h2>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label={L('Close settings', 'সেটিংস বন্ধ করুন')}
            className="grid h-10 w-10 place-items-center rounded-xl text-slate-500 hover:bg-slate-100 hover:text-slate-800 cursor-pointer"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="settings-body">
          <Segmented
            label={t(lang, 'theme')}
            Icon={Sun}
            value={theme}
            options={[
              { value: 'light', label: L('Light', 'লাইট'), Icon: Sun },
              { value: 'dark', label: L('Dark', 'ডার্ক'), Icon: Moon },
              { value: 'system', label: L('System', 'সিস্টেম'), Icon: Monitor },
            ]}
            onChange={(v) => { onThemeChange(v); saved(); }}
          />
          <Segmented
            label={t(lang, 'language')}
            Icon={Languages}
            value={lang}
            options={[
              { value: 'en', label: 'English' },
              { value: 'bn', label: 'বাংলা' },
            ]}
            onChange={(v) => { onLangChange(v); saved(); }}
          />
          <Segmented
            label={L('Reduced motion', 'কম অ্যানিমেশন')}
            Icon={Gauge}
            value={motion}
            options={[
              { value: 'system', label: L('System', 'সিস্টেম') },
              { value: 'reduce', label: L('Reduce', 'কমান') },
              { value: 'full', label: L('Full', 'পূর্ণ') },
            ]}
            onChange={(v) => {
              setMotion(v);
              applyReducedMotion(v);
              persist(SETTINGS_KEYS.reducedMotion, v);
            }}
          />
          <div className="settings-row">
            <label className="settings-row-label" htmlFor="settings-resolver">
              <Server className="h-4 w-4 text-violet-600" aria-hidden="true" />
              {L('Default DNS resolver', 'ডিফল্ট DNS রিজলভার')}
            </label>
            <select
              id="settings-resolver"
              className="settings-select"
              value={resolver}
              onChange={(e) => {
                const v = e.target.value as DefaultResolver;
                setResolver(v);
                persist(SETTINGS_KEYS.resolver, v);
              }}
            >
              <option value="system">{L('System / automatic', 'সিস্টেম / স্বয়ংক্রিয়')}</option>
              <option value="cloudflare">Cloudflare (1.1.1.1)</option>
              <option value="google">Google (8.8.8.8)</option>
            </select>
            <p className="settings-hint">
              {L('Preferred resolver for DNS checks that offer a choice.', 'যেসব DNS চেকে পছন্দের সুযোগ আছে, সেখানে এই রিজলভার প্রাধান্য পাবে।')}
            </p>
          </div>
          <div className="settings-row">
            <label className="settings-row-label" htmlFor="settings-map-style">
              <MapIcon className="h-4 w-4 text-violet-600" aria-hidden="true" />
              {L('Map style', 'ম্যাপের ধরন')}
            </label>
            <select
              id="settings-map-style"
              className="settings-select"
              value={mapStyle}
              onChange={(e) => {
                const v = e.target.value as MapStyle;
                setMapStyle(v);
                persist(SETTINGS_KEYS.mapStyle, v);
                // Live-apply to an already-mounted map (no reload needed).
                window.dispatchEvent(new CustomEvent('checkhost:map-style', { detail: v }));
              }}
            >
              <option value="osm">OpenStreetMap</option>
              <option value="osm_hot">Humanitarian OSM</option>
              <option value="opentopo">OpenTopoMap</option>
              <option value="esri_street">World Street Map</option>
              <option value="satellite">{L('Satellite imagery', 'স্যাটেলাইট ছবি')}</option>
            </select>
            <p className="settings-hint">
              {L('Default tile layer when the map opens.', 'ম্যাপ খুললে ডিফল্ট টাইল লেয়ার।')}
            </p>
          </div>
          <p className="settings-hint flex items-start gap-1.5 pt-1">
            <Sparkles className="h-3.5 w-3.5 mt-0.5 shrink-0 text-violet-500" aria-hidden="true" />
            {L('Settings are saved on this device only.', 'সেটিংস শুধু এই ডিভাইসেই সেভ থাকে।')}
          </p>
        </div>
      </div>
    </div>
  );
}
