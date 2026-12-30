/**
 * Watchlist storage + pure helpers. Entries live in localStorage under
 * `checkhost_watchlist_v1`; nothing leaves the browser.
 *
 * Honesty rule (same as the rest of CheckHost): a day count we could not
 * fetch is null = UNKNOWN, never 0 and never "safe". `expiryWarning`
 * maps null/undefined/NaN to 'unknown', and an entry that was never
 * checked reports status 'unknown', not 'ok'.
 */

export const WATCHLIST_KEY = 'checkhost_watchlist_v1';
export const WATCHLIST_MAX = 50;

export type WatchStatus = 'unknown' | 'ok' | 'warning' | 'expired' | 'error';

export interface WatchlistEntry {
  /** Domain or IP as the user added it (normalised: lowercase, no scheme). */
  query: string;
  /** Epoch ms when added. */
  addedAt: number;
  /** Epoch ms of the last recheck, or null if never checked. */
  lastChecked: number | null;
  /** Resolved IP from the last successful recheck. */
  ip?: string;
  /** Days until domain expiry at last check; null/absent = unknown. */
  expiryDays?: number | null;
  /** Days until SSL certificate expiry at last check; null/absent = unknown. */
  sslDays?: number | null;
  status: WatchStatus;
}

export type ExpiryWarning = 'expired' | 'critical' | 'warning' | 'ok' | 'unknown';

/** Warning level for a days-remaining value.
 *  < 0 expired · 0–7 critical · 8–30 warning · > 30 ok · unknown data. */
export function expiryWarning(days: number | null | undefined): ExpiryWarning {
  if (days === null || days === undefined || !Number.isFinite(days)) return 'unknown';
  if (days < 0) return 'expired';
  if (days <= 7) return 'critical';
  if (days <= 30) return 'warning';
  return 'ok';
}

/** Worst of the two known day counts, or null when neither is known.
 *  Counts were measured at lastChecked, so whole days elapsed since then
 *  are subtracted — a 35-day count checked 40 days ago is expired, not ok. */
export function worstDays(
  entry: Pick<WatchlistEntry, 'expiryDays' | 'sslDays' | 'lastChecked'>,
  now: number = Date.now(),
): number | null {
  const known = [entry.expiryDays, entry.sslDays].filter(
    (d): d is number => typeof d === 'number' && Number.isFinite(d),
  );
  if (!known.length) return null;
  const elapsed = typeof entry.lastChecked === 'number' && Number.isFinite(entry.lastChecked) &&
    Number.isFinite(now) && now > entry.lastChecked
    ? Math.floor((now - entry.lastChecked) / 86_400_000)
    : 0;
  return Math.min(...known) - elapsed;
}

/** Derive display status from stored facts. 'error' (last recheck failed)
 *  is sticky until a successful recheck replaces it. */
export function statusForEntry(entry: WatchlistEntry, now: number = Date.now()): WatchStatus {
  if (entry.status === 'error') return 'error';
  const worst = worstDays(entry, now);
  // No known day count (never checked, or expiry/SSL lookup failed) is
  // UNKNOWN — reachable is not the same as "expiry is fine".
  if (worst === null) return 'unknown';
  const level = expiryWarning(worst);
  if (level === 'expired') return 'expired';
  if (level === 'critical' || level === 'warning') return 'warning';
  return 'ok';
}

/** Normalise a user-typed watch target: trim, drop scheme/path/port,
 *  lowercase, drop trailing dot. Returns '' for empty/garbage. */
export function normalizeWatchQuery(raw: string): string {
  let q = String(raw ?? '').trim().toLowerCase();
  if (!q || /\s/.test(q)) return '';
  q = q.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  q = q.split('/')[0].split('?')[0].split('#')[0];
  // Bracketed IPv6, optionally with port.
  const bracket = q.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracket) q = bracket[1];
  // Strip :port for domain / IPv4 (single colon only; IPv6 has many).
  else if (q.includes(':') && q.indexOf(':') === q.lastIndexOf(':')) {
    const [host, port] = q.split(':');
    if (/^\d+$/.test(port)) q = host;
  }
  q = q.replace(/\.+$/, '');
  return q.length >= 3 && q.length <= 253 ? q : '';
}

const STATUSES: WatchStatus[] = ['unknown', 'ok', 'warning', 'expired', 'error'];

/** Parse stored JSON defensively: corrupt/foreign data yields [], entries
 *  are re-validated field by field, duplicates dropped, list capped. */
export function parseWatchlist(raw: string | null): WatchlistEntry[] {
  if (!raw) return [];
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(data)) return [];
  const seen = new Set<string>();
  const out: WatchlistEntry[] = [];
  for (const item of data) {
    if (!item || typeof item !== 'object') continue;
    const e = item as Record<string, unknown>;
    const query = normalizeWatchQuery(typeof e.query === 'string' ? e.query : '');
    if (!query || seen.has(query)) continue;
    seen.add(query);
    const numOrNull = (v: unknown): number | null =>
      typeof v === 'number' && Number.isFinite(v) ? v : null;
    const entry: WatchlistEntry = {
      query,
      addedAt: numOrNull(e.addedAt) ?? 0,
      lastChecked: numOrNull(e.lastChecked),
      status: STATUSES.includes(e.status as WatchStatus)
        ? (e.status as WatchStatus)
        : 'unknown',
    };
    if (typeof e.ip === 'string' && e.ip) entry.ip = e.ip;
    entry.expiryDays = numOrNull(e.expiryDays);
    entry.sslDays = numOrNull(e.sslDays);
    out.push(entry);
    if (out.length >= WATCHLIST_MAX) break;
  }
  return out;
}

export function serializeWatchlist(entries: WatchlistEntry[]): string {
  return JSON.stringify(entries.slice(0, WATCHLIST_MAX));
}

/* ---------- Storage (injectable for tests) ---------- */

export interface WatchlistStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

function defaultStorage(): WatchlistStorage | null {
  try {
    return typeof localStorage !== 'undefined' ? localStorage : null;
  } catch {
    return null; // blocked cookies/storage: watchlist simply won't persist
  }
}

export function listWatchlist(storage: WatchlistStorage | null = defaultStorage()): WatchlistEntry[] {
  if (!storage) return [];
  try {
    return parseWatchlist(storage.getItem(WATCHLIST_KEY));
  } catch {
    return [];
  }
}

function save(entries: WatchlistEntry[], storage: WatchlistStorage | null): WatchlistEntry[] {
  const capped = entries.slice(0, WATCHLIST_MAX);
  if (storage) {
    try {
      storage.setItem(WATCHLIST_KEY, serializeWatchlist(capped));
    } catch {
      /* quota/blocked: keep the in-memory list, don't crash the card */
    }
  }
  return capped;
}

export function isWatched(
  query: string,
  storage: WatchlistStorage | null = defaultStorage(),
): boolean {
  const q = normalizeWatchQuery(query);
  return Boolean(q) && listWatchlist(storage).some((e) => e.query === q);
}

/** Add (no-op if already watched or invalid). Newest first.
 *  Returns the full updated list. */
export function addToWatchlist(
  query: string,
  storage: WatchlistStorage | null = defaultStorage(),
  now: number = Date.now(),
): WatchlistEntry[] {
  const q = normalizeWatchQuery(query);
  const entries = listWatchlist(storage);
  if (!q || entries.some((e) => e.query === q)) return entries;
  return save(
    [{ query: q, addedAt: now, lastChecked: null, expiryDays: null, sslDays: null, status: 'unknown' }, ...entries],
    storage,
  );
}

export function removeFromWatchlist(
  query: string,
  storage: WatchlistStorage | null = defaultStorage(),
): WatchlistEntry[] {
  const q = normalizeWatchQuery(query);
  return save(listWatchlist(storage).filter((e) => e.query !== q), storage);
}

/** Patch one entry after a recheck. query/addedAt are never overwritten. */
export function updateWatchlistEntry(
  query: string,
  patch: Partial<Omit<WatchlistEntry, 'query' | 'addedAt'>>,
  storage: WatchlistStorage | null = defaultStorage(),
): WatchlistEntry[] {
  const q = normalizeWatchQuery(query);
  const entries = listWatchlist(storage).map((e) =>
    e.query === q ? { ...e, ...patch, query: e.query, addedAt: e.addedAt } : e,
  );
  return save(entries, storage);
}

export function clearWatchlist(
  storage: WatchlistStorage | null = defaultStorage(),
): WatchlistEntry[] {
  if (storage) {
    try {
      storage.removeItem(WATCHLIST_KEY);
    } catch {
      /* ignore */
    }
  }
  return [];
}
