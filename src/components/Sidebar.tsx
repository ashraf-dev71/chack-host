import { useEffect, useState } from 'react';
import {
  LayoutDashboard, Globe2, Network, ShieldCheck, ArrowLeftRight, ListChecks, Settings2,
  FlaskConical,
} from 'lucide-react';
import { pick, t, type Lang } from '../i18n';
import { Logo } from './Logo';

export const NAV_TARGETS = [
  'dashboard', 'ip-lookup', 'dns', 'ssl-whois', 'compare', 'bulk', 'settings-bar',
] as const;

interface SidebarProps {
  lang: Lang;
  route?: 'dashboard' | 'dns-lab';
  onOpenDnsLab?: () => void;
  onOpenSection?: (id: string) => void;
}

/** Desktop sidebar (icon rail on laptop, full labels on xl) + mobile bottom nav.
 *  Every item scrolls to a real section; DNS falls back to focusing search
 *  when no domain result (and therefore no DNS card) is on screen. */
export function Sidebar({ lang, route = 'dashboard', onOpenDnsLab, onOpenSection }: SidebarProps) {
  const [active, setActive] = useState<string>('dashboard');

  const items = [
    { id: 'dashboard', Icon: LayoutDashboard, label: t(lang, 'navDashboard'), short: lang === 'bn' ? 'হোম' : 'Home' },
    { id: 'ip-lookup', Icon: Globe2, label: t(lang, 'navIpLookup'), short: lang === 'bn' ? 'খোঁজ' : 'IP' },
    { id: 'dns', Icon: Network, label: t(lang, 'navDns'), short: 'DNS' },
    { id: 'dns-lab', Icon: FlaskConical, label: t(lang, 'navDnsLab'), short: lang === 'bn' ? 'ল্যাব' : 'Lab' },
    { id: 'ssl-whois', Icon: ShieldCheck, label: t(lang, 'navSslWhois'), short: 'SSL' },
    { id: 'compare', Icon: ArrowLeftRight, label: t(lang, 'navCompare'), short: lang === 'bn' ? 'তুলনা' : 'Compare' },
    { id: 'bulk', Icon: ListChecks, label: t(lang, 'navBulk'), short: lang === 'bn' ? 'বাল্ক' : 'Bulk' },
    { id: 'settings-bar', Icon: Settings2, label: t(lang, 'navSettings'), short: lang === 'bn' ? 'সেটিংস' : 'Settings' },
  ];

  useEffect(() => {
    if (route === 'dns-lab') { setActive('dns-lab'); return; }
    const sections = NAV_TARGETS
      .map((id) => document.getElementById(id))
      .filter((el): el is HTMLElement => Boolean(el));
    if (!sections.length || typeof IntersectionObserver === 'undefined') return;
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) setActive(entry.target.id);
        }
      },
      { rootMargin: '-30% 0px -55% 0px' },
    );
    sections.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, [route]);

  const go = (id: string) => {
    if (id === 'dns-lab') { setActive(id); onOpenDnsLab?.(); return; }
    if (route === 'dns-lab') { setActive(id); onOpenSection?.(id); return; }
    setActive(id);
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      return;
    }
    // Section not rendered yet (e.g. DNS before a domain lookup):
    // bring the user to the search box so the tool is one step away.
    document.getElementById('dashboard')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    window.setTimeout(() => document.getElementById('ip-search-input')?.focus(), 350);
  };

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
              title={label}
              className={`sidebar-item ${active === id ? 'sidebar-item-active' : ''}`}
            >
              <Icon className="h-5 w-5 shrink-0" aria-hidden="true" />
              <span className="sidebar-item-label">{label}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="sidebar-live-dot" aria-hidden="true" />
          <span className="sidebar-item-label">{pick(lang, 'LIVE', 'লাইভ')}</span>
        </div>
      </aside>

      <nav className="bottom-nav no-print" aria-label={pick(lang, 'Mobile', 'মোবাইল নেভিগেশন')}>
        {items.filter((i) => ['dashboard', 'ip-lookup', 'dns-lab', 'ssl-whois', 'compare', 'bulk'].includes(i.id)).map(({ id, Icon, label, short }) => (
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
