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
  };
}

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
  };
  security?: {
    isProxy?: boolean;
    isVpn?: boolean;
    isTor?: boolean;
    isHosting?: boolean;
  };
  source: string;
  fetchedAt: string;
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
}

export interface LatencyTestResult {
  cloudflareLatency: number | null;
  googleLatency: number | null;
  status: 'idle' | 'testing' | 'completed' | 'failed';
  lastChecked?: string;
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
}

export interface RdapInfo {
  kind: 'domain' | 'ip';
  query: string;
  handle?: string;
  name?: string;
  registrar?: string;
  registrantOrg?: string;
  country?: string;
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
}
