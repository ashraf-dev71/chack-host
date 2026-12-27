export interface DomainDNSData {
  domain: string;
  a: string[];
  aaaa: string[];
  mx: { host: string; priority?: number }[];
  ns: string[];
  txt: string[];
  cname: string[];
  soa?: SoaRecord[];
  srv?: SrvRecord[];
  caa?: CaaRecord[];
  security?: DnsSecurityData;
  /** Record types whose lookup FAILED (unknown — not "0 records"). */
  unknownTypes?: string[];
  /** Domain does not exist (NXDOMAIN). */
  nxdomain?: boolean;
  /** RFC 7505 null MX: domain accepts no mail by design. */
  nullMx?: boolean;
  httpStatus?: {
    /** Legacy flag: true only means "host responded to the probe".
     *  A no-cors probe cannot see the HTTP status — label it
     *  "responded", never plain "Online". */
    online: boolean;
    state?: 'responded' | 'unreachable' | 'unknown';
    statusCode?: number;
    latencyMs?: number;
    protocol?: string;
    /** Path that answered ('/favicon.ico' or '/'), when one did. */
    probePath?: string;
    /** How many probe paths were tried before the verdict. */
    attempts?: number;
  };
}

export type AsnType =
  | 'hosting' | 'residential' | 'mobile' | 'business'
  | 'education' | 'government' | 'unknown';

export interface IPDetails {
  ip: string;
  type: 'IPv4' | 'IPv6';
  hostname?: string;
  queriedDomain?: string;
  resolvedIPs?: string[];
  dnsData?: DomainDNSData;
  city: string;
  region: string;
  regionCode?: string;
  country: string;
  countryCode: string;
  countryFlag?: string;
  countryFlagSvg?: string;
  continent: string;
  continentCode?: string;
  postal?: string;
  /** null = coordinates unknown. Never invent 0,0 / 20,0 pins. */
  latitude: number | null;
  longitude: number | null;
  timezone: {
    id: string;
    abbr?: string;
    offset?: string | number;
    utc?: string;
    currentTime?: string;
  };
  callingCode?: string;
  capital?: string;
  currency?: {
    code: string;
    name: string;
    symbol: string;
  };
  connection: {
    asn?: number | string;
    org?: string;
    isp?: string;
    domain?: string;
    /** Provider-reported connection type when present (e.g. 'mobile',
     *  'residential', 'business'); undefined = not reported, never guessed. */
    type?: string;
  };
  security?: {
    /** Provider verdicts only. undefined = that signal is UNKNOWN —
     *  never render undefined as "No" / clean. No heuristic ever sets
     *  isProxy/isVpn/isTor. */
    isProxy?: boolean;
    isVpn?: boolean;
    isTor?: boolean;
    /** Provider verdict, OR a labelled ASN heuristic (see
     *  hostingSignalSource). Hosting alone is not a proxy/VPN verdict. */
    isHosting?: boolean;
    /** ASN/org classification: real signal even when proxy/VPN/Tor are
     *  unknown, so the card is not a bare UNKNOWN. 'unknown' = no
     *  classification evidence. */
    asnType?: AsnType;
    asnTypeLabel?: string;
    /** True when ASN/org evidence suggests hosting/datacenter. */
    hostingSignal?: boolean;
    hostingSignalSource?: 'provider' | 'known-cloud-asn' | 'asn-heuristic' | 'unknown';
    connectionType?: string;
    /** Human-readable evidence lines for the card, e.g.
     *  "ASN AS13335 is a known cloud/CDN network (Cloudflare)". */
    signals?: string[];
    /** true = at least one real security/ASN signal is known. */
    securityKnown?: boolean;
  };
  source: string;
  /** Same as source, named for UI labelling of the winning geo provider. */
  geoSource?: string;
  fetchedAt: string;
  /** true = served from the 5-minute result cache; UI should label it. */
  cached?: boolean;
  cacheAgeMs?: number;
  /** Dual-stack clarity: the family of `ip`, plus the other family only
   *  when actually resolved/known (null = not known, never "absent"). */
  ipv4?: string | null;
  ipv6?: string | null;
  /** false = geolocation providers failed; geo fields are Unknown and the
   *  result is DNS/domain data only. UI must label it, never invent geo. */
  geoKnown?: boolean;
  geoError?: string;
}

export interface CloudflareTrace {
  fl?: string;
  h?: string;
  ip?: string;
  ts?: string;
  visit_scheme?: string;
  uag?: string;
  colo?: string;
  coloCity?: string;
  http?: string;
  loc?: string;
  /** TLS version (e.g. TLSv1.3) — NOT a cipher suite. Label accordingly. */
  tls?: string;
  tlsVersion?: string;
  sni?: string;
  warp?: string;
  gateway?: string;
  rbi?: string;
  kex?: string;
  /** Measured round-trip for the trace request itself (reused by the
   *  latency card instead of a second Cloudflare fetch). */
  latencyMs?: number;
  /** Endpoint that answered (single primary, fallback only on failure). */
  endpoint?: string;
  ipFamily?: 'IPv4' | 'IPv6';
  /** Dual-stack clarity: only the family the trace actually used is set;
   *  the other stays null = not measured here, never "absent". */
  ipv4?: string | null;
  ipv6?: string | null;
  cached?: boolean;
}

export interface LatencyTestResult {
  cloudflareLatency: number | null;
  googleLatency: number | null;
  status: 'idle' | 'testing' | 'completed' | 'failed';
  lastChecked?: string;
  /** Honest provenance, e.g. "reused from Cloudflare trace" / cached flag. */
  cloudflareNote?: string;
  googleNote?: string;
}

export interface ClientDeviceInfo {
  browser: string;
  os: string;
  screenResolution: string;
  language: string;
  platform: string;
  connectionType?: string;
  downlink?: number;
  rtt?: number;
  online: boolean;
}

export interface SearchHistoryItem {
  query: string;
  ip: string;
  location: string;
  timestamp: number;
}

export interface SoaRecord {
  mname: string;
  rname: string;
  serial?: number;
  refresh?: number;
  retry?: number;
  expire?: number;
  minimum?: number;
  raw: string;
}

export interface SrvRecord {
  priority?: number;
  weight?: number;
  port?: number;
  target: string;
  raw: string;
}

export interface CaaRecord {
  flags?: number;
  tag: string;
  value: string;
  raw: string;
}

export type SecurityStatus = 'pass' | 'warn' | 'missing' | 'unknown';

export interface DnsSecurityItem {
  status: SecurityStatus;
  record?: string;
  detail: string;
  detailKey?: string;
  detailValue?: string;
}

export interface DnsSecurityData {
  /** false = TXT lookup failed; SPF is unknown, excluded from scoring. */
  spfKnown?: boolean;
  /** false = CAA lookup failed; CAA is unknown, never "missing". */
  caaKnown?: boolean;
  spf: DnsSecurityItem;
  dmarc: DnsSecurityItem;
  dkim: DnsSecurityItem & { selectorsChecked: string[]; foundSelectors: string[] };
  caa: DnsSecurityItem;
  dnssecNote: string;
  /** true = DKIM missing was softened to a warning because SPF + DMARC
   *  both pass (dkim.status is then 'warn', not 'missing'). */
  dkimSoftened?: boolean;
  /** Honest one-line email headline; never calls missing DKIM a failure
   *  when SPF + DMARC pass. */
  emailHeadline?: string;
}

export interface RdapInfo {
  kind: 'domain' | 'ip';
  query: string;
  handle?: string;
  name?: string;
  registrar?: string;
  registrantOrg?: string;
  country?: string;
  /** Where `country` came from; 'unknown' + country undefined = the
   *  registry published none (honest unknown, never a guess). */
  countrySource?: 'registrant' | 'registrar' | 'network' | 'unknown';
  registrantCountry?: string;
  registrarCountry?: string;
  registeredAt?: string;
  expiresAt?: string;
  lastChangedAt?: string;
  daysToExpiry?: number | null;
  status: string[];
  nameservers: string[];
  dnssec?: boolean | null;
  networkRange?: string;
  source: string;
}

export interface SslInfo {
  domain: string;
  issuer: string;
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
  state: 'valid' | 'expiring-soon' | 'expired' | 'not-yet-valid';
  dnsNames: string[];
  revoked?: boolean;
  source: string;
  /** true = served from the shared 12h CT cache; UI should label it. */
  cached?: boolean;
  cacheAgeMs?: number;
  fetchedAt?: string;
}

/** Visitor dual-stack (leak) result. Each family is reported separately:
 *  a null with known=false means the check failed (unknown) — it must
 *  never be rendered as "no IPv6" / "IPv4-only" / "no leak". */
export interface VisitorIps {
  ipv4: string | null;
  ipv6: string | null;
  ipv4Known: boolean;
  ipv6Known: boolean;
  ipv4State?: 'present' | 'unknown';
  ipv6State?: 'present' | 'unknown';
  /** true = both families answered; null = cannot tell (one check failed). */
  dualStack?: boolean | null;
  /** Honest explanation line for the leak card. */
  summary?: string;
}

/** Bulk lite row: resolve + geo + domain expiry only (no full DNS,
 *  no DKIM selector sweep, no HTTP probe). Per-part errors are honest:
 *  a failed part is null/unknown, never invented. */
export interface BulkLiteResult {
  query: string;
  domain?: string;
  ip: string | null;
  resolvedIPs?: string[];
  country?: string;
  countryCode?: string;
  city?: string;
  isp?: string;
  org?: string;
  asn?: number | string;
  asnType?: AsnType;
  geoSource?: string;
  geoKnown: boolean;
  registrar?: string;
  expiresAt?: string;
  daysToExpiry?: number | null;
  cached?: boolean;
  error?: string;
  geoError?: string;
  rdapError?: string;
}
