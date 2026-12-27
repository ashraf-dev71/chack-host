/**
 * Pure subnet / CIDR calculator (IPv4 + IPv6). No network, no storage.
 * All address math is exact BigInt arithmetic, so IPv6 counts such as
 * 2^64 are reported digit-for-digit, never as a rounded float.
 *
 * Accepted input:
 *   192.168.1.10/24            IPv4 CIDR
 *   192.168.1.10/255.255.255.0 IPv4 with dotted netmask
 *   192.168.1.10               bare IPv4  -> treated as /32 host route
 *   2001:db8::1/64             IPv6 CIDR (embedded IPv4 tail also works)
 *   [2001:db8::1]/64           bracketed IPv6
 *   ::1                        bare IPv6  -> treated as /128 host route
 *
 * Usable-host convention (stated in the UI, never silently invented):
 *   IPv4 /0../30 : total - 2 (network + broadcast reserved)
 *   IPv4 /31     : 2 (RFC 3021 point-to-point, no broadcast reservation)
 *   IPv4 /32     : 1
 *   IPv6         : total (IPv6 has no broadcast; the network address is
 *                  the subnet-router anycast address, still assignable
 *                  space, so firstHost === network)
 */

export type SubnetErrorCode =
  | 'empty'
  | 'invalid-format'
  | 'invalid-ipv4'
  | 'invalid-ipv6'
  | 'invalid-prefix'
  | 'prefix-out-of-range'
  | 'invalid-netmask';

export interface SubnetResult {
  ok: true;
  error?: undefined;
  /** Original input, trimmed. */
  input: string;
  version: 4 | 6;
  /** The address as typed, normalised (canonical form). */
  address: string;
  prefix: number;
  hostBits: number;
  /** Network address (canonical). */
  network: string;
  /** "network/prefix" */
  cidr: string;
  /** IPv4 only; undefined for IPv6 (no broadcast in IPv6). */
  broadcast?: string;
  firstHost: string;
  lastHost: string;
  /** Exact counts as decimal strings (can exceed Number.MAX_SAFE_INTEGER). */
  totalAddresses: string;
  usableHosts: string;
  /** IPv4 only. */
  netmask?: string;
  /** IPv4 only (inverse of netmask). */
  wildcard?: string;
}

export interface SubnetError {
  ok: false;
  error: string;
  errorCode: SubnetErrorCode;
}

export type SubnetParseResult = SubnetResult | SubnetError;

const err = (errorCode: SubnetErrorCode, error: string): SubnetError => ({
  ok: false,
  error,
  errorCode,
});

/* ---------------- IPv4 ---------------- */

/** Strict dotted-quad -> BigInt, or null. Leading zeros are rejected:
 *  010.0.0.1 is octal-ambiguous, so guessing either reading is wrong. */
export function ipv4ToBigInt(value: string): bigint | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  let out = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (n > 255) return null;
    out = (out << 8n) | BigInt(n);
  }
  return out;
}

export function bigIntToIpv4(value: bigint): string {
  const v = value & 0xffffffffn;
  return [24n, 16n, 8n, 0n].map((s) => String((v >> s) & 0xffn)).join('.');
}

/** Dotted netmask -> prefix length, or null when non-contiguous/invalid. */
export function netmaskToPrefix(mask: string): number | null {
  const v = ipv4ToBigInt(mask);
  if (v === null) return null;
  let seenZero = false;
  let prefix = 0;
  for (let i = 31n; i >= 0n; i--) {
    const bit = (v >> i) & 1n;
    if (bit === 1n) {
      if (seenZero) return null; // 255.0.255.0 style: not a real netmask
      prefix++;
    } else {
      seenZero = true;
    }
  }
  return prefix;
}

/* ---------------- IPv6 ---------------- */

/** IPv6 text -> BigInt, or null. Handles one "::", embedded IPv4 tail.
 *  Zone ids (fe80::1%eth0) are rejected: a zone is interface-local and
 *  has no meaning in a subnet calculation. */
export function ipv6ToBigInt(value: string): bigint | null {
  let v = value.trim().toLowerCase();
  if (!v.includes(':') || v.includes('%') || v.includes(':::')) return null;

  // Embedded IPv4 tail, e.g. ::ffff:192.0.2.1 -> two hex groups.
  if (v.includes('.')) {
    const lastColon = v.lastIndexOf(':');
    if (lastColon < 0) return null;
    const tail = ipv4ToBigInt(v.slice(lastColon + 1));
    if (tail === null) return null;
    const hi = ((tail >> 16n) & 0xffffn).toString(16);
    const lo = (tail & 0xffffn).toString(16);
    v = `${v.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = v.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (s: string): number[] | null => {
    if (s === '') return [];
    const groups: number[] = [];
    for (const g of s.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      groups.push(parseInt(g, 16));
    }
    return groups;
  };

  let groups: number[];
  if (halves.length === 2) {
    const left = parseGroups(halves[0]);
    const right = parseGroups(halves[1]);
    if (left === null || right === null) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null; // "::" must compress at least one group
    groups = [...left, ...Array(missing).fill(0), ...right];
  } else {
    const all = parseGroups(v);
    if (all === null || all.length !== 8) return null;
    groups = all;
  }
  let out = 0n;
  for (const g of groups) out = (out << 16n) | BigInt(g);
  return out;
}

/** BigInt -> RFC 5952 canonical text: lowercase, longest zero run (>= 2
 *  groups, first one wins on a tie) compressed to "::". */
export function bigIntToIpv6(value: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let runStart = -1;
  let runLen = 0;
  groups.forEach((g, i) => {
    if (g === 0) {
      if (runStart < 0) runStart = i;
      runLen++;
      if (runLen > bestLen) {
        bestLen = runLen;
        bestStart = runStart;
      }
    } else {
      runStart = -1;
      runLen = 0;
    }
  });
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(':');
  const left = hex.slice(0, bestStart).join(':');
  const right = hex.slice(bestStart + bestLen).join(':');
  return `${left}::${right}`;
}

/* ---------------- Core ---------------- */

export function parseSubnet(input: string): SubnetParseResult {
  const raw = String(input ?? '').trim();
  if (!raw) return err('empty', 'Enter an IP address with a prefix, e.g. 192.168.1.10/24 or 2001:db8::1/64.');
  if (/\s/.test(raw)) {
    return err('invalid-format', 'Remove spaces — write it as one block, e.g. 192.168.1.10/24.');
  }

  const slash = raw.indexOf('/');
  if (slash !== raw.lastIndexOf('/')) {
    return err('invalid-format', 'Use a single "/" between the address and the prefix.');
  }
  let addrPart = slash >= 0 ? raw.slice(0, slash) : raw;
  const prefixPart = slash >= 0 ? raw.slice(slash + 1) : null;
  if (slash >= 0 && prefixPart === '') {
    return err('invalid-prefix', 'Missing prefix after "/" — e.g. /24 for IPv4 or /64 for IPv6.');
  }
  // Bracketed IPv6: [2001:db8::1]/64
  if (addrPart.startsWith('[') && addrPart.endsWith(']')) {
    addrPart = addrPart.slice(1, -1);
  }

  const isV6 = addrPart.includes(':');
  const bits = isV6 ? 128 : 32;
  const value = isV6 ? ipv6ToBigInt(addrPart) : ipv4ToBigInt(addrPart);
  if (value === null) {
    return isV6
      ? err('invalid-ipv6', `"${addrPart.slice(0, 64)}" is not a valid IPv6 address.`)
      : err('invalid-ipv4', `"${addrPart.slice(0, 64)}" is not a valid IPv4 address (four numbers 0–255, no leading zeros).`);
  }

  let prefix: number;
  if (prefixPart === null) {
    prefix = bits; // bare address = host route
  } else if (!isV6 && prefixPart.includes('.')) {
    const fromMask = netmaskToPrefix(prefixPart);
    if (fromMask === null) {
      return err('invalid-netmask', `"${prefixPart.slice(0, 64)}" is not a valid contiguous netmask (e.g. 255.255.255.0).`);
    }
    prefix = fromMask;
  } else {
    if (!/^\d{1,3}$/.test(prefixPart)) {
      return err('invalid-prefix', `Prefix "${prefixPart.slice(0, 32)}" must be a whole number.`);
    }
    prefix = Number(prefixPart);
    if (prefix > bits) {
      return err(
        'prefix-out-of-range',
        isV6
          ? `IPv6 prefix must be between /0 and /128 — /${prefix} is out of range.`
          : `IPv4 prefix must be between /0 and /32 — /${prefix} is out of range.`,
      );
    }
  }

  const hostBits = bits - prefix;
  const total = 1n << BigInt(hostBits);
  const hostMask = total - 1n;
  const network = value & ~hostMask;
  const last = network | hostMask;
  const fmt = isV6 ? bigIntToIpv6 : bigIntToIpv4;

  let firstHost: bigint;
  let lastHost: bigint;
  let usable: bigint;
  if (!isV6 && prefix <= 30) {
    firstHost = network + 1n;
    lastHost = last - 1n;
    usable = total - 2n;
  } else {
    // IPv4 /31 + /32 and all IPv6: no network/broadcast reservation.
    firstHost = network;
    lastHost = last;
    usable = total;
  }

  const result: SubnetResult = {
    ok: true,
    input: raw,
    version: isV6 ? 6 : 4,
    address: fmt(value),
    prefix,
    hostBits,
    network: fmt(network),
    cidr: `${fmt(network)}/${prefix}`,
    firstHost: fmt(firstHost),
    lastHost: fmt(lastHost),
    totalAddresses: total.toString(),
    usableHosts: usable.toString(),
  };
  if (!isV6) {
    result.broadcast = fmt(last);
    result.netmask = fmt((0xffffffffn << BigInt(hostBits)) & 0xffffffffn);
    result.wildcard = fmt(hostMask);
  }
  return result;
}

/* ---------------- Format helpers ---------------- */

const BN_DIGITS = '০১২৩৪৫৬৭৮৯';

/** Group a decimal integer string with commas: "18446744073709551616"
 *  -> "18,446,744,073,709,551,616". With lang 'bn' the digits themselves
 *  become Bangla digits. Non-numeric input is returned unchanged. */
export function formatGroupedCount(value: string | bigint, lang: 'en' | 'bn' = 'en'): string {
  const s = String(value);
  if (!/^-?\d+$/.test(s)) return s;
  const neg = s.startsWith('-');
  const digits = neg ? s.slice(1) : s;
  const grouped = digits.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const out = (neg ? '-' : '') + grouped;
  return lang === 'bn' ? out.replace(/\d/g, (d) => BN_DIGITS[Number(d)]) : out;
}

/** Short power-of-two label for huge counts, e.g. "2^64". Returns null
 *  when the count is not an exact power of two. */
export function powerOfTwoLabel(value: string | bigint): string | null {
  let v: bigint;
  try {
    v = BigInt(value);
  } catch {
    return null;
  }
  if (v <= 0n || (v & (v - 1n)) !== 0n) return null;
  return `2^${v.toString(2).length - 1}`;
}

/** Plain-text summary for copy/share. Labels follow `lang`; addresses and
 *  counts stay exact. Returns '' for an error result. */
export function formatSubnetSummary(
  result: SubnetParseResult,
  lang: 'en' | 'bn' = 'en',
): string {
  if (!result.ok) return '';
  const L = (en: string, bn: string) => (lang === 'bn' ? bn : en);
  const lines = [
    `${L('Subnet', 'সাবনেট')}: ${result.cidr} (IPv${result.version})`,
    `${L('Network', 'নেটওয়ার্ক')}: ${result.network}`,
  ];
  if (result.broadcast) lines.push(`${L('Broadcast', 'ব্রডকাস্ট')}: ${result.broadcast}`);
  lines.push(
    `${L('First host', 'প্রথম হোস্ট')}: ${result.firstHost}`,
    `${L('Last host', 'শেষ হোস্ট')}: ${result.lastHost}`,
    `${L('Total addresses', 'মোট ঠিকানা')}: ${formatGroupedCount(result.totalAddresses, lang)}`,
    `${L('Usable hosts', 'ব্যবহারযোগ্য হোস্ট')}: ${formatGroupedCount(result.usableHosts, lang)}`,
  );
  if (result.netmask) lines.push(`${L('Netmask', 'নেটমাস্ক')}: ${result.netmask}`);
  if (result.wildcard) lines.push(`${L('Wildcard', 'ওয়াইল্ডকার্ড')}: ${result.wildcard}`);
  return lines.join('\n');
}
