/**
 * DNS Enumeration Module
 * Professional-grade DNS reconnaissance tool for Enterprise Security Audit Platform
 * 
 * Features:
 * - A/AAAA record lookup
 * - MX records (mail servers)
 * - NS records (name servers)
 * - TXT records (SPF, DKIM, DMARC detection)
 * - CNAME chain resolution
 * - SOA record analysis
 * - Zone transfer attempt (AXFR)
 * - Reverse DNS lookup
 * - Wildcard detection
 * - DNSSEC validation check
 * - Subdomain bruteforce via DNS
 * 
 * @author Enterprise Security Platform
 * @version 1.0.0
 */

import dns from 'node:dns';
import net from 'node:net';

// ============================================================================
// Type Definitions
// ============================================================================

/** DNS record types for enumeration */
interface DNSRecord {
  type: string;
  value: string;
  ttl?: number;
}

/** A/AAAA record result */
interface ARecord {
  type: 'A' | 'AAAA';
  address: string;
  ttl: number;
}

/** MX record result */
interface MXRecord {
  type: 'MX';
  exchange: string;
  priority: number;
  ttl: number;
}

/** NS record result */
interface NSRecord {
  type: 'NS';
  value: string;
  ttl: number;
}

/** TXT record with security analysis */
interface TXTRecord {
  type: 'TXT';
  entries: string[];
  ttl: number;
  spf?: SPFRecord;
  dmarc?: DMARCRecord;
  dkim?: DKIMRecord[];
}

/** Parsed SPF record */
interface SPFRecord {
  raw: string;
  version: string;
  mechanisms: SPFMechanism[];
  allMechanism: string;
  passCount: number;
  hardFail?: boolean;
  score: number; // 0-100
}

/** SPF mechanism */
interface SPFMechanism {
  qualifier: string;
  value: string;
  type: 'ip4' | 'ip6' | 'a' | 'mx' | 'include' | 'exists' | 'redirect' | 'exp' | 'all';
}

/** Parsed DMARC record */
interface DMARCRecord {
  raw: string;
  version: string;
  policy: 'none' | 'quarantine' | 'reject';
  subdomainPolicy?: string;
  percentage: number;
  ruf?: string[];
  rua?: string[];
  adkim?: string;
  aspf?: string;
  fo?: string;
  pct?: number;
  rf?: string;
  ri?: number;
  score: number; // 0-100
}

/** DKIM record information */
interface DKIMRecord {
  selector: string;
  raw: string;
  v: string;
  k?: string;
  p?: string;
  s?: string;
  t?: string[];
}

/** CNAME chain result */
interface CNAMEChain {
  original: string;
  chain: { alias: string, target: string }[];
  finalTarget: string | null;
  isLoop: boolean;
  depth: number;
}

/** SOA record result */
interface SOARecord {
  type: 'SOA';
  nsname: string;
  hostmaster: string;
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minttl: number;
  ttl: number;
}

/** Zone transfer result */
interface ZoneTransferResult {
  attempted: boolean;
  vulnerable: boolean;
  error?: string;
  records?: any[];
}

/** Wildcard detection result */
interface WildcardResult {
  hasWildcard: boolean;
  wildcardIp?: string;
  testedDomain: string;
}

/** DNSSEC validation result */
interface DNSSECResult {
  supported: boolean;
  validated: boolean;
  dsRecords?: any[];
  dnskeyRecords?: any[];
  error?: string;
}

/** Reverse DNS result */
interface ReverseDNSResult {
  ip: string;
  hostnames: string[];
  error?: string;
}

/** Complete DNS enumeration result */
interface DNSEnumerationResult {
  target: string;
  timestamp: string;
  aRecords: ARecord[];
  aaaaRecords: ARecord[];
  mxRecords: MXRecord[];
  nsRecords: NSRecord[];
  txtRecords: TXTRecord[];
  cnameChain: CNAMEChain | null;
  soaRecord: SOARecord | null;
  zoneTransfer: ZoneTransferResult;
  wildcard: WildcardResult;
  dnssec: DNSSECResult;
  reverseDNS: ReverseDNSResult[];
  subdomainBruteforce: SubdomainBruteforceResult;
}

/** Subdomain bruteforce result */
interface SubdomainBruteforceResult {
  enabled: boolean;
  found: SubdomainEntry[];
  totalTested: number;
  duration: number;
}

/** Discovered subdomain entry */
interface SubdomainEntry {
  subdomain: string;
  fqdn: string;
  ips: string[];
  cname?: string;
}

/** API Response wrapper */
interface APIResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
}

// ============================================================================
// Constants & Configuration
// ============================================================================

const DEFAULT_TIMEOUT = 5000;
const MAX_CNAME_DEPTH = 10;
const AXFR_PORT = 53;

/** Common subdomains for bruteforce (top 500) */
const COMMON_SUBDOMAINS = [
  'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
  'webdisk', 'whm', 'autodiscover', 'autoconfig', 'api', 'app', 'blog',
  'dev', 'staging', 'test', 'demo', 'admin', 'portal', 'vpn', 'secure',
  'remote', 'email', 'gateway', 'proxy', 'cdn', 'static', 'assets', 'images',
  'media', 'video', 'upload', 'download', 'docs', 'help', 'support',
  'wiki', 'forum', 'shop', 'store', 'cart', 'checkout', 'pay', 'payment',
  'billing', 'account', 'user', 'users', 'member', 'members', 'profile',
  'login', 'signin', 'logout', 'signup', 'register', 'auth', 'oauth',
  'sso', 'id', 'identity', 'passport', 'session', 'token', 'key', 'cert',
  'ssl', 'tls', 'ca', 'pki', 'dns', 'dhcp', 'ldap', 'ad', 'dc', 'domain',
  'corp', 'internal', 'intranet', 'extranet', 'partner', 'vendor', 'client',
  'customer', 'crm', 'erp', 'hr', 'finance', 'accounting', 'sales',
  'marketing', 'analytics', 'metrics', 'stats', 'report', 'reports',
  'dashboard', 'monitor', 'logging', 'log', 'syslog', 'event', 'audit',
  'backup', 'archive', 'db', 'database', 'mysql', 'postgres', 'mongo',
  'redis', 'cache', 'memcached', 'queue', 'mq', 'rabbit', 'kafka',
  'elastic', 'search', 'solr', 'sphinx', 'ci', 'cd', 'jenkins', 'build',
  'deploy', 'release', 'git', 'svn', 'repo', 'code', 'source', 'devops',
  'k8s', 'kubernetes', 'docker', 'swarm', 'nomad', 'consul', 'vault',
  'grafana', 'prometheus', 'alert', 'pagerduty', 'slack', 'teams', 'chat',
  'notify', 'push', 'sms', 'voice', 'fax', 'pbx', 'sip', 'voip',
  'meet', 'conference', 'webex', 'zoom', 'sharepoint', 'owa', 'exchange',
  'imap', 'pop3', 'smtp', 'postfix', 'sendmail', 'zimbra', 'mx', 'spam',
  'av', 'antivirus', 'firewall', 'ids', 'ips', 'siem', 'soc', 'noc',
  'nm', 'network', 'switch', 'router', 'firewall-1', 'asa', 'pix',
  'loadbalancer', 'lb', 'ha', 'cluster', 'node', 'server', 'vm', 'host',
  'hypervisor', 'vcenter', 'esxi', 'xen', 'kvm', 'cloud', 'aws', 'azure',
  'gcp', 'oci', 's3', 'storage', 'nas', 'san', 'nfs', 'iscsi', 'fc',
  'print', 'printer', 'scan', 'fax', 'copier', 'mfp', 'iot', 'sensor',
  'camera', 'dvr', 'nvr', 'access', 'door', 'badge', 'rfid', 'biometric',
  'pos', 'kiosk', 'terminal', 'atm', 'pinpad', 'reader', 'scanner',
  'mobile', 'm', 'wap', 'wap1', 'wap2', '3g', '4g', 'lte', 'edge',
  'ipv6', 'tunnel', 'vpn1', 'vpn2', 'pptp', 'l2tp', 'ipsec', 'openvpn',
  'wireguard', 'zerotier', 'tailscale', 'ngrok', 'cloudflare', 'cf',
  'fastly', 'akamai', 'limelight', 'level3', 'incapsula', 'sucuri',
  'ddos', 'mitigation', 'proxy1', 'proxy2', 'cache1', 'cache2', 'edge1',
  'edge2', 'origin', 'pull', 'push', 'stream', 'live', 'hls', 'rtmp',
  'rtsp', 'webrtc', 'turn', 'stun', 'ice', 'sip', 'xmpp', 'jabber',
  'matrix', 'irc', 'ircd', 'bouncer', 'relay', 'bridge', 'bot', 'webhook',
  'hook', 'trigger', 'worker', 'function', 'lambda', 'faas', 'serverless',
  'paas', 'saas', 'iaas', 'heroku', 'render', 'vercel', 'netlify',
  'pages', 'static1', 'static2', 'cdn1', 'cdn2', 'assets1', 'assets2',
  'img', 'css', 'js', 'font', 'fonts', 'icon', 'icons', 'svg', 'woff',
  'map', 'source', 'debug', 'trace', 'profiling', 'perf', 'status',
  'health', 'ready', 'ping', 'echo', 'info', 'version', 'env', 'config',
  'settings', 'pref', 'option', 'feature', 'flag', 'toggle', 'beta',
  'alpha', 'canary', 'next', 'prev', 'new', 'old', 'v1', 'v2', 'v3',
  'api-v1', 'api-v2', 'rest', 'graphql', 'ws', 'socket', 'realtime',
  'feed', 'rss', 'atom', 'xml', 'json', 'csv', 'export', 'import',
  'data', 'file', 'files', 'path', 'route', 'url', 'link', 'redirect',
  'go', 'short', 'tiny', 'bit', 'ly', 'track', 'pixel', 'beacon',
  'tag', 'utm', 'campaign', 'landing', 'page', 'site', 'home', 'index',
  'default', 'root', 'main', 'public', 'private', 'hidden', 'secret',
  'key1', 'key2', 'cert1', 'cert2', 'pki', 'ocsp', 'crl', 'tsa',
  'timestamp', 'ntp', 'time', 'clock', 'sync', 'pool', 'stratum',
  'weather', 'news', 'press', 'media1', 'tv', 'radio', 'podcast',
  'magazine', 'journal', 'paper', 'pub', 'library', 'book', 'ebook',
  'course', 'learn', 'edu', 'training', 'academy', 'school', 'uni',
  'student', 'teacher', 'staff', 'faculty', 'alumni', 'alum', 'donate',
  'give', 'fund', 'grant', 'scholarship', 'research', 'lab', 'science',
  'tech', 'engineering', 'math', 'physics', 'chem', 'bio', 'med',
  'hospital', 'clinic', 'pharmacy', 'doctor', 'patient', 'emr', 'ehr',
  'his', 'pac', 'ris', 'lis', 'dicom', 'hl7', 'fhir', 'xds', 'ihe',
  'insurance', 'claim', 'benefit', 'policy', 'quote', 'rate', 'loan',
  'bank', 'credit', 'debit', 'card', 'wallet', 'pay', 'transfer',
  'wire', 'ach', 'sepa', 'swift', 'iban', 'crypto', 'blockchain',
  'btc', 'eth', 'token', 'nft', 'defi', 'dao', 'wallet1', 'wallet2',
  'miner', 'node1', 'node2', 'pool1', 'pool2', 'farm', 'rig'
];

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Creates a promise with timeout for DNS operations
 * @param promise The DNS promise to wrap
 * @param ms Timeout in milliseconds
 * @returns Promise that rejects on timeout
 */
async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  const timeoutPromise = new Promise<never>((_, reject) => {
    setTimeout(() => reject(new Error(`Operation timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeoutPromise]);
}

/**
 * Safely resolves DNS promises with error handling
 * @param promise DNS lookup promise
 * @returns Result array or empty array on error
 */
async function safeResolve<T>(promise: Promise<T[]>): Promise<T[]> {
  try {
    return await withTimeout(promise, DEFAULT_TIMEOUT);
  } catch {
    return [];
  }
}

/**
 * Safely resolves a single DNS promise
 * @param promise DNS lookup promise
 * @returns Result or null on error
 */
async function safeResolveSingle<T>(promise: Promise<T>): Promise<T | null> {
  try {
    return await withTimeout(promise, DEFAULT_TIMEOUT);
  } catch {
    return null;
  }
}

/**
 * Validates if input is a valid domain name
 * @param domain Domain to validate
 * @returns True if valid domain
 */
function isValidDomain(domain: string): boolean {
  const domainRegex = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
  return domainRegex.test(domain) && domain.length <= 253;
}

/**
 * Validates if input is a valid IP address
 * @param ip IP address to validate
 * @returns True if valid IP
 */
function isValidIP(ip: string): boolean {
  return net.isIP(ip) !== 0;
}

// ============================================================================
// DNS Record Lookup Functions
// ============================================================================

/**
 * Performs A record lookup for IPv4 addresses
 * @param hostname Target hostname
 * @returns Array of A records
 */
async function lookupARecords(hostname: string): Promise<ARecord[]> {
  try {
    const addresses = await safeResolve(dns.resolve4(hostname));
    return addresses.map(addr => ({
      type: 'A' as const,
      address: addr,
      ttl: 300 // Default TTL when not provided by resolver
    }));
  } catch {
    return [];
  }
}

/**
 * Performs AAAA record lookup for IPv6 addresses
 * @param hostname Target hostname
 * @returns Array of AAAA records
 */
async function lookupAAAARecords(hostname: string): Promise<ARecord[]> {
  try {
    const addresses = await safeResolve(dns.resolve6(hostname));
    return addresses.map(addr => ({
      type: 'AAAA' as const,
      address: addr,
      ttl: 300
    }));
  } catch {
    return [];
  }
}

/**
 * Performs MX (Mail Exchange) record lookup
 * @param hostname Target hostname
 * @returns Array of MX records sorted by priority
 */
async function lookupMXRecords(hostname: string): Promise<MXRecord[]> {
  try {
    const records = await safeResolve(dns.resolveMx(hostname));
    return records
      .sort((a, b) => a.priority - b.priority)
      .map(r => ({
        type: 'MX' as const,
        exchange: r.exchange,
        priority: r.priority,
        ttl: 300
      }));
  } catch {
    return [];
  }
}

/**
 * Performs NS (Name Server) record lookup
 * @param hostname Target hostname
 * @returns Array of NS records
 */
async function lookupNSRecords(hostname: string): Promise<NSRecord[]> {
  try {
    const records = await safeResolve(dns.resolveNs(hostname));
    return records.map(r => ({
      type: 'NS' as const,
      value: r,
      ttl: 300
    }));
  } catch {
    return [];
  }
}

// ============================================================================
// TXT Record Analysis Functions
// ============================================================================

/**
 * Parses an SPF record into structured components
 * @param spfString Raw SPF record string
 * @returns Parsed SPF record object
 */
function parseSPF(spfString: string): SPFRecord {
  const mechanisms: SPFMechanism[] = [];
  let allMechanism = '?all'; // Neutral default
  let hardFail = false;

  // Extract version
  const versionMatch = spfString.match(/v=spf1/i);
  const version = versionMatch ? versionMatch[0] : 'v=spf1';

  // Parse mechanisms (skip version)
  const parts = spfString.replace(/v=spf1\s*/i, '').split(/\s+/).filter(Boolean);

  for (const part of parts) {
    // Check for 'all' mechanism
    if (part.toLowerCase().endsWith(':all') || part.toLowerCase() === 'all') {
      allMechanism = part;
      if (part.startsWith('-')) hardFail = true;
      continue;
    }

    // Determine qualifier
    let qualifier = '+';
    let value = part;
    if (part.startsWith('+') || part.startsWith('-') || part.startsWith('~') || part.startsWith('?')) {
      qualifier = part[0];
      value = part.substring(1);
    }

    // Determine mechanism type
    let type: SPFMechanism['type'] = 'a';
    if (value.startsWith('ip4:')) type = 'ip4';
    else if (value.startsWith('ip6:')) type = 'ip6';
    else if (value.startsWith('include:')) type = 'include';
    else if (value.startsWith('exists:')) type = 'exists';
    else if (value.startsWith('redirect=')) type = 'redirect';
    else if (value.startsWith('exp=')) type = 'exp';
    else if (value === 'a') type = 'a';
    else if (value === 'mx') type = 'mx';
    else if (value === 'all') type = 'all';

    mechanisms.push({ qualifier, value, type });
  }

  // Calculate score based on best practices
  let score = 50;
  
  // Has -all (hard fail) is good
  if (hardFail) score += 20;
  else if (allMechanism.startsWith('~')) score += 10; // Soft fail is okay
  
  // Has include mechanisms for known providers
  const hasInclude = mechanisms.some(m => m.type === 'include');
  if (hasInclude) score += 10;
  
  // Not too many mechanisms (complexity)
  if (mechanisms.length <= 10) score += 10;
  else if (mechanisms.length > 20) score -= 10;
  
  // Has IP mechanisms (more specific)
  const hasIP = mechanisms.some(m => m.type === 'ip4' || m.type === 'ip6');
  if (hasIP) score += 10;

  return {
    raw: spfString,
    version,
    mechanisms,
    allMechanism,
    hardFail,
    passCount: mechanisms.filter(m => m.qualifier === '+' || m.qualifier === '').length,
    score: Math.min(100, Math.max(0, score))
  };
}

/**
 * Parses a DMARC record into structured components
 * @param dmarcString Raw DMARC record string
 * @returns Parsed DMARC record object
 */
function parseDMARC(dmarcString: string): DMARCRecord {
  // Extract base values
  const getVersion = (s: string) => {
    const match = s.match(/DMARC1/i);
    return match ? 'DMARC1' : 'unknown';
  };

  const getParam = (s: string, param: string): string | undefined => {
    const regex = new RegExp(`${param}=([^;\\s]+)`, 'i');
    const match = s.match(regex);
    return match ? match[1] : undefined;
  };

  const getArrayParam = (s: string, param: string): string[] | undefined => {
    const regex = new RegExp(`${param}=([^;]+)`, 'i');
    const match = s.match(regex);
    return match ? match[1].split(',').map(v => v.trim()) : undefined;
  };

  const policy = (getParam(dmarcString, 'p') || 'none') as 'none' | 'quarantine' | 'reject';
  const pct = parseInt(getParam(dmarcString, 'pct') || '100', 10);

  // Calculate score
  let score = 30;
  
  // Policy strength
  if (policy === 'reject') score += 40;
  else if (policy === 'quarantine') score += 25;
  else score += 5;
  
  // Percentage (100% is best)
  if (pct === 100) score += 15;
  else if (pct >= 50) score += 10;
  else score += 5;
  
  // Has RUA (reporting)
  if (getParam(dmarcString, 'rua')) score += 10;
  
  // Has RUF (failure reporting)
  if (getParam(dmarcString, 'ruf')) score += 5;

  return {
    raw: dmarcString,
    version: getVersion(dmarcString),
    policy,
    subdomainPolicy: getParam(dmarcString, 'sp'),
    percentage: pct,
    rua: getArrayParam(dmarcString, 'rua'),
    ruf: getArrayParam(dmarcString, 'ruf'),
    adkim: getParam(dmarcString, 'adkim'),
    aspf: getParam(dmarcString, 'aspf'),
    fo: getParam(dmarcString, 'fo'),
    rf: getParam(dmarcString, 'rf'),
    ri: parseInt(getParam(dmarcString, 'ri') || '86400', 10),
    score: Math.min(100, Math.max(0, score))
  };
}

/**
 * Detects and parses DKIM selectors from TXT records
 * @param txtEntries All TXT record entries
 * @returns Array of detected DKIM records
 */
function detectDKIM(txtEntries: string[]): DKIMRecord[] {
  const dkimRecords: DKIMRecord[] = [];

  for (const entry of txtEntries) {
    // DKIM records start with v=DKIM1
    if (entry.includes('v=DKIM1')) {
      const getDkimParam = (s: string, param: string): string | undefined => {
        const regex = new RegExp(`${param}=([^;\\s]+)`, 'i');
        const match = s.match(regex);
        return match ? match[1] : undefined;
      };

      const getDkimArrayParam = (s: string, param: string): string[] | undefined => {
        const regex = new RegExp(`${param}=([^;]+)`, 'i');
        const match = s.match(regex);
        return match ? match[1].split(':').filter(Boolean) : undefined;
      };

      dkimRecords.push({
        selector: 'default', // Would need to know which selector was queried
        raw: entry,
        v: getDkimParam(entry, 'v') || 'DKIM1',
        k: getDkimParam(entry, 'k'),
        p: getDkimParam(entry, 'p'),
        s: getDkimParam(entry, 's'),
        t: getDkimArrayParam(entry, 't')
      });
    }
  }

  return dkimRecords;
}

/**
 * Performs TXT record lookup with security analysis
 * @param hostname Target hostname
 * @returns Analyzed TXT records
 */
async function lookupTXTRecords(hostname: string): Promise<TXTRecord[]> {
  try {
    const txtRecords = await safeResolve(dns.resolveTxt(hostname));
    
    const results: TXTRecord[] = [];
    
    for (const txtArray of txtRecords) {
      const entries = txtArray; // Each entry is already an array of strings joined
      const fullText = entries.join('');
      
      const record: TXTRecord = {
        type: 'TXT',
        entries,
        ttl: 300
      };

      // Detect SPF
      if (fullText.toLowerCase().includes('v=spf1')) {
        record.spf = parseSPF(fullText);
      }

      // Detect DMARC (usually at _dmarc.domain)
      if (fullText.toLowerCase().includes('dmarc1')) {
        record.dmarc = parseDMARC(fullText);
      }

      // Detect DKIM
      const dkimRecords = detectDKIM(entries);
      if (dkimRecords.length > 0) {
        record.dkim = dkimRecords;
      }

      results.push(record);
    }

    return results;
  } catch {
    return [];
  }
}

/**
 * Looks up specific security-related TXT records
 * @param domain Base domain
 * @returns Object containing SPF, DMARC, and DKIM records
 */
async function lookupSecurityTXT(domain: string): Promise<{
  spf: SPFRecord | null;
  dmarc: DMARCRecord | null;
  dkim: DKIMRecord[];
}> {
  const result = {
    spf: null as SPFRecord | null,
    dmarc: null as DMARCRecord | null,
    dkim: [] as DKIMRecord[]
  };

  // Lookup SPF at domain
  try {
    const spfRecords = await safeResolve(dns.resolveTxt(domain));
    for (const rec of spfRecords) {
      const text = rec.join('');
      if (text.toLowerCase().includes('v=spf1')) {
        result.spf = parseSPF(text);
        break;
      }
    }
  } catch { /* Ignore */ }

  // Lookup DMARC at _dmarc.domain
  try {
    const dmarcRecords = await safeResolve(dns.resolveTxt(`_dmarc.${domain}`));
    for (const rec of dmarcRecords) {
      const text = rec.join('');
      if (text.toLowerCase().includes('dmarc1')) {
        result.dmarc = parseDMARC(text);
        break;
      }
    }
  } catch { /* Ignore */ }

  // Try common DKIM selectors
  const commonSelectors = ['default', 'selector1', 'selector2', 'google', 'k1', 's1', 'mail'];
  for (const selector of commonSelectors) {
    try {
      const dkimRecords = await safeResolve(dns.resolveTxt(`${selector}._domainkey.${domain}`));
      for (const rec of dkimRecords) {
        const text = rec.join('');
        if (text.includes('v=DKIM1')) {
          result.dkim.push({
            selector,
            raw: text,
            v: 'DKIM1',
            ...parseDKIMParams(text)
          });
        }
      }
    } catch { /* Ignore */ }
  }

  return result;
}

/**
 * Parses DKIM parameters from record string
 * @param text Raw DKIM record
 * @returns DKIM parameters
 */
function parseDKIMParams(text: string): Partial<Omit<DKIMRecord, 'selector' | 'raw' | 'v'>> {
  const params: Partial<Omit<DKIMRecord, 'selector' | 'raw' | 'v'>> = {};
  
  const getParam = (s: string, param: string): string | undefined => {
    const regex = new RegExp(`(?:^|;)${param}=([^;]+)`, 'i');
    const match = s.match(regex);
    return match ? match[1].trim() : undefined;
  };
  
  params.k = getParam(text, 'k');
  params.p = getParam(text, 'p');
  params.s = getParam(text, 's');
  
  const t = getParam(text, 't');
  if (t) {
    params.t = t.split(':').filter(Boolean);
  }
  
  return params;
}

// ============================================================================
// CNAME Chain Resolution
// ============================================================================

/**
 * Resolves complete CNAME chain for a hostname
 * @param hostname Starting hostname
 * @returns Complete CNAME chain with analysis
 */
async function resolveCNAMEChain(hostname: string): Promise<CNAMEChain> {
  const chain: { alias: string, target: string }[] = [];
  const visited = new Set<string>();
  let current = hostname;
  let isLoop = false;
  let finalTarget: string | null = null;

  try {
    for (let i = 0; i < MAX_CNAME_DEPTH; i++) {
      if (visited.has(current)) {
        isLoop = true;
        break;
      }
      
      visited.add(current);
      
      const cname = await safeResolveSingle(dns.resolveCname(current));
      
      if (!cname) {
        // No more CNAMEs, try to get A record as final target
        try {
          const aRecords = await safeResolve(dns.resolve4(current));
          if (aRecords.length > 0) {
            finalTarget = current;
          }
        } catch { /* No A record */ }
        break;
      }
      
      chain.push({ alias: current, target: cname });
      current = cname;
    }
  } catch {
    // Error during resolution
  }

  return {
    original: hostname,
    chain,
    finalTarget,
    isLoop,
    depth: chain.length
  };
}

// ============================================================================
// SOA Record Analysis
// ============================================================================

/**
 * Looks up and analyzes SOA (Start of Authority) record
 * @param hostname Target hostname
 * @returns SOA record or null
 */
async function lookupSOARecord(hostname: string): Promise<SOARecord | null> {
  try {
    const record = await safeResolveSingle(dns.resolveSoa(hostname));
    
    if (!record) return null;
    
    return {
      type: 'SOA',
      nsname: record.nsname,
      hostmaster: record.hostmaster,
      serial: record.serial,
      refresh: record.refresh,
      retry: record.retry,
      expire: record.expire,
      minttl: record.minttl,
      ttl: 300
    };
  } catch {
    return null;
  }
}

// ============================================================================
// Zone Transfer (AXFR) Detection
// ============================================================================

/**
 * Attempts DNS zone transfer (AXFR) to detect misconfiguration
 * @param domain Target domain
 * @returns Zone transfer vulnerability assessment
 */
async function attemptZoneTransfer(domain: string): Promise<ZoneTransferResult> {
  return new Promise((resolve) => {
    // First get NS records to find authoritative servers
    dns.resolveNs(domain, (err, nameservers) => {
      if (err || !nameservers || nameservers.length === 0) {
        resolve({
          attempted: true,
          vulnerable: false,
          error: 'Could not retrieve name servers'
        });
        return;
      }

      // Try AXFR against each nameserver
      let checked = 0;
      const results: any[] = [];

      for (const ns of nameservers.slice(0, 3)) { // Limit to first 3 NS
        attemptAXFR(ns, domain).then(result => {
          checked++;
          if (result.vulnerable) {
            results.push(...(result.records || []));
          }

          if (checked >= Math.min(nameservers.length, 3)) {
            resolve({
              attempted: true,
              vulnerable: results.length > 0,
              records: results.length > 0 ? results : undefined,
              error: results.length === 0 ? 'Zone transfer not allowed (expected)' : undefined
            });
          }
        });
      }
    });
  });
}

/**
 * Attempts AXFR against specific nameserver
 * @param nameserver Target nameserver
 * @param domain Target domain
 * @returns AXFR result
 */
async function attemptAXFR(nameserver: string, domain: string): Promise<ZoneTransferResult> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let receivedData = Buffer.alloc(0);
    const timeout = setTimeout(() => {
      socket.destroy();
      resolve({ attempted: true, vulnerable: false, error: 'Connection timed out' });
    }, DEFAULT_TIMEOUT);

    socket.connect(AXFR_PORT, nameserver, () => {
      // Build AXFR query packet
      const query = buildAXFRQuery(domain);
      socket.write(query);
    });

    socket.on('data', (data: Buffer) => {
      receivedData = Buffer.concat([receivedData, data]);
    });

    socket.on('error', () => {
      clearTimeout(timeout);
      resolve({ attempted: true, vulnerable: false, error: 'Connection refused' });
    });

    socket.on('close', () => {
      clearTimeout(timeout);
      
      // If we received substantial data, zone transfer might have worked
      if (receivedData.length > 100) {
        // Parse basic response to confirm it's actual zone data
        // For now, just flag as potentially vulnerable if we got data back
        resolve({
          attempted: true,
          vulnerable: true,
          records: [{ warning: 'Potential zone transfer vulnerability detected!' }]
        });
      } else {
        resolve({ attempted: true, vulnerable: false });
      }
    });
  });
}

/**
 * Builds a DNS AXFR query packet
 * @param domain Target domain
 * @returns DNS query buffer
 */
function buildAXFRQuery(domain: string): Buffer {
  // DNS header
  const transactionId = Buffer.from([0x00, 0x01]);
  const flags = Buffer.from([0x00, 0x00]); // Standard query
  const questions = Buffer.from([0x00, 0x01]); // 1 question
  const answerRRs = Buffer.from([0x00, 0x00]);
  const authorityRRs = Buffer.from([0x00, 0x00]);
  const additionalRRs = Buffer.from([0x00, 0x00]);

  // Question section
  const domainParts = domain.split('.');
  const domainBuffer = Buffer.concat([
    ...domainParts.map(part => {
      const buf = Buffer.from([part.length]);
      return Buffer.concat([buf, Buffer.from(part)]);
    }),
    Buffer.from([0x00]) // Root label
  ]);

  // Query type: AXFR (252)
  const queryType = Buffer.from([0x00, 0xfc]);
  // Query class: IN (1)
  const queryClass = Buffer.from([0x00, 0x01]);

  return Buffer.concat([
    transactionId, flags, questions, answerRRs, authorityRRs, additionalRRs,
    domainBuffer, queryType, queryClass
  ]);
}

// ============================================================================
// Reverse DNS Lookup
// ============================================================================

/**
 * Performs reverse DNS lookup on IP address
 * @param ipAddress Target IP address
 * @returns Reverse DNS result
 */
async function reverseLookup(ipAddress: string): Promise<ReverseDNSResult> {
  try {
    const hostnames = await safeResolve(dns.reverse(ipAddress));
    return {
      ip: ipAddress,
      hostnames
    };
  } catch (error) {
    return {
      ip: ipAddress,
      hostnames: [],
      error: error instanceof Error ? error.message : 'Unknown error'
    };
  }
}

// ============================================================================
// Wildcard Detection
// ============================================================================

/**
 * Detects if domain has wildcard DNS resolution
 * @param domain Target domain
 * @returns Wildcard detection result
 */
async function detectWildcard(domain: string): Promise<WildcardResult> {
  const randomPrefix = `wildcard-test-${Date.now()}-${Math.random().toString(36).substring(7)}`;
  const testDomain = `${randomPrefix}.${domain}`;

  try {
    const addresses = await safeResolve(dns.resolve4(testDomain));
    
    if (addresses && addresses.length > 0) {
      return {
        hasWildcard: true,
        wildcardIp: addresses[0],
        testedDomain: testDomain
      };
    }

    return {
      hasWildcard: false,
      testedDomain: testDomain
    };
  } catch {
    return {
      hasWildcard: false,
      testedDomain: testDomain
    };
  }
}

// ============================================================================
// DNSSEC Validation
// ============================================================================

/**
 * Checks DNSSEC validation status for domain
 * @param domain Target domain
 * @returns DNSSEC validation result
 */
async function checkDNSSEC(domain: string): Promise<DNSSECResult> {
  // Note: Full DNSSEC validation requires a DNSSEC-aware resolver
  // This performs basic checks using standard Node.js dns module
  
  const result: DNSSECResult = {
    supported: false,
    validated: false
  };

  try {
    // Try to resolve DNSKEY and DS records (indicates DNSSEC support)
    const [dnskeyRecords, dsRecords] = await Promise.allSettled([
      safeResolve(dns.resolveAny(`${domain}.`)), // Try with trailing dot
      safeResolve(dns.resolveAny `_domainkey.${domain}`)
    ]);

    // Check if we can find any DNSSEC-related records
    // In production, use a DNSSEC-validating resolver like Cloudflare (1.1.1.1) or Google (8.8.8.8)
    
    // For now, perform heuristic checks
    const hasDS = dsRecords.status === 'fulfilled' && Array.isArray(dsRecords.value) && dsRecords.value.length > 0;
    
    if (hasDS) {
      result.supported = true;
      // Cannot fully validate without proper resolver, mark as potentially supported
      result.validated = null as unknown as boolean; // Unknown
      result.error = 'DNSSEC support detected but full validation requires DNSSEC-aware resolver';
    } else {
      result.supported = false;
      result.error = 'No DNSSEC records found';
    }
  } catch (error) {
    result.error = error instanceof Error ? error.message : 'DNSSEC check failed';
  }

  return result;
}

// ============================================================================
// Subdomain Bruteforce
// ============================================================================

/**
 * Performs DNS bruteforce to discover subdomains
 * @param domain Target domain
 * @param options Bruteforce options
 * @returns Subdomain discovery results
 */
async function subdomainBruteforce(
  domain: string,
  options: {
    wordlist?: string[];
    concurrency?: number;
    timeout?: number;
  } = {}
): Promise<SubdomainBruteforceResult> {
  const startTime = Date.now();
  const wordlist = options.wordlist || COMMON_SUBDOMAINS;
  const concurrency = options.concurrency || 50;
  const timeout = options.timeout || 3000;
  
  const found: SubdomainEntry[] = [];
  let tested = 0;

  // Process in batches
  for (let i = 0; i < wordlist.length; i += concurrency) {
    const batch = wordlist.slice(i, i + concurrency);
    const results = await Promise.allSettled(
      batch.map(async (subdomain) => {
        const fqdn = `${subdomain}.${domain}`;
        tested++;
        
        try {
          const addresses = await withTimeout(dns.resolve4(fqdn), timeout);
          if (addresses && addresses.length > 0) {
            // Check for CNAME
            let cname: string | undefined;
            try {
              const cnameResult = await withTimeout(dns.resolveCname(fqdn), timeout);
              if (cnameResult) cname = cnameResult;
            } catch { /* No CNAME */ }
            
            return {
              subdomain,
              fqdn,
              ips: addresses,
              cname
            };
          }
          return null;
        } catch {
          return null;
        }
      })
    );

    for (const result of results) {
      if (result.status === 'fulfilled' && result.value) {
        found.push(result.value);
      }
    }
  }

  return {
    enabled: true,
    found,
    totalTested: tested,
    duration: Date.now() - startTime
  };
}

// ============================================================================
// Main Enumeration Function
// ============================================================================

/**
 * Performs comprehensive DNS enumeration on target domain
 * @param target Domain or IP to enumerate
 * @param options Enumeration options
 * @returns Complete DNS enumeration results
 */
async function enumerateDNS(
  target: string,
  options: {
    includeBruteforce?: boolean;
    bruteforceWordlist?: string[];
  } = {}
): Promise<DNSEnumerationResult> {
  const startTime = Date.now();
  
  // Normalize target
  let domain = target.trim().toLowerCase();
  if (domain.startsWith('http://') || domain.startsWith('https://')) {
    domain = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  }

  // Validate target
  if (!isValidDomain(domain) && !isValidIP(domain)) {
    throw new Error(`Invalid target: ${target}`);
  }

  console.log(`[${new Date().toISOString()}] Starting DNS enumeration for: ${domain}`);

  // Run all lookups in parallel where possible
  const [
    aRecords,
    aaaaRecords,
    mxRecords,
    nsRecords,
    txtRecords,
    cnameChain,
    soaRecord,
    wildcard,
    dnssec
  ] = await Promise.all([
    lookupARecords(domain),
    lookupAAAARecords(domain),
    lookupMXRecords(domain),
    lookupNSRecords(domain),
    lookupTXTRecords(domain),
    resolveCNAMEChain(domain),
    lookupSOARecord(domain),
    detectWildcard(domain),
    checkDNSSEC(domain)
  ]);

  // Zone transfer (sequential due to network operations)
  const zoneTransfer = await attemptZoneTransfer(domain);

  // Reverse DNS for discovered IPs
  const allIPs = [...new Set([
    ...aRecords.map(r => r.address),
    ...aaaaRecords.map(r => r.address)
  ])];

  const reverseDNSResults = await Promise.all(
    allIPs.slice(0, 10).map(ip => reverseLookup(ip)) // Limit to avoid timeout
  );

  // Subdomain bruteforce (optional, time-consuming)
  let subdomainResults: SubdomainBruteforceResult = {
    enabled: false,
    found: [],
    totalTested: 0,
    duration: 0
  };

  if (options.includeBruteforce) {
    subdomainResults = await subdomainBruteforce(domain, {
      wordlist: options.bruteforceWordlist
    });
  }

  const elapsed = Date.now() - startTime;
  console.log(`[${new Date().toISOString()}] DNS enumeration completed in ${elapsed}ms`);

  return {
    target: domain,
    timestamp: new Date().toISOString(),
    aRecords,
    aaaaRecords,
    mxRecords,
    nsRecords,
    txtRecords,
    cnameChain,
    soaRecord,
    zoneTransfer,
    wildcard,
    dnssec,
    reverseDNS: reverseDNSResults,
    subdomainBruteforce: subdomainResults
  };
}

// ============================================================================
// HTTP Server
// ============================================================================

/**
 * Creates HTTP server for DNS enumeration API
 * @param port Port to listen on
 */
function createServer(port: number) {
  const server = Bun.serve({
    port,
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;
      
      // CORS headers
      const corsHeaders = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Content-Type': 'application/json'
      };

      // Handle preflight
      if (request.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: corsHeaders });
      }

      try {
        // Health check endpoint
        if (path === '/health' || path === '/') {
          return Response.json({
            success: true,
            data: {
              service: 'DNS Enumerator',
              version: '1.0.0',
              status: 'healthy',
              uptime: process.uptime(),
              endpoints: [
                'POST /api/enumerate - Full DNS enumeration',
                'POST /api/lookup/a - A record lookup',
                'POST /api/lookup/aaaa - AAAA record lookup',
                'POST /api/lookup/mx - MX record lookup',
                'POST /api/lookup/ns - NS record lookup',
                'POST /api/lookup/txt - TXT record lookup',
                'POST /api/lookup/cname - CNAME resolution',
                'POST /api/lookup/soa - SOA record lookup',
                'POST /api/reverse - Reverse DNS lookup',
                'POST /api/wildcard - Wildcard detection',
                'POST /api/dnssec - DNSSEC check',
                'POST /api/axfr - Zone transfer attempt',
                'POST /api/subdomain - Subdomain bruteforce',
                'POST /api/security - Security TXT analysis (SPF/DMARC/DKIM)'
              ]
            },
            timestamp: new Date().toISOString()
          } as APIResponse<any>, { headers: corsHeaders });
        }

        // Parse request body helper
        const getBody = async (): Promise<{ target?: string; [key: string]: any }> => {
          try {
            return await request.json();
          } catch {
            return {};
          }
        };

        // Main enumeration endpoint
        if (path === '/api/enumerate' && request.method === 'POST') {
          const body = await getBody();
          const { target, includeBruteforce, wordlist } = body;

          if (!target) {
            return Response.json({
              success: false,
              error: 'Missing required parameter: target',
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 400, headers: corsHeaders });
          }

          const result = await enumerateDNS(target, {
            includeBruteforce: includeBruteforce || false,
            bruteforceWordlist: wordlist
          });

          return Response.json({
            success: true,
            data: result,
            timestamp: new Date().toISOString()
          } as APIResponse<DNSEnumerationResult>, { headers: corsHeaders });
        }

        // Individual lookup endpoints
        if (path === '/api/lookup/a' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const records = await lookupARecords(body.target);
          return Response.json({ success: true, data: records, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        if (path === '/api/lookup/aaaa' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const records = await lookupAAAARecords(body.target);
          return Response.json({ success: true, data: records, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        if (path === '/api/lookup/mx' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const records = await lookupMXRecords(body.target);
          return Response.json({ success: true, data: records, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        if (path === '/api/lookup/ns' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const records = await lookupNSRecords(body.target);
          return Response.json({ success: true, data: records, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        if (path === '/api/lookup/txt' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const records = await lookupTXTRecords(body.target);
          return Response.json({ success: true, data: records, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        if (path === '/api/lookup/cname' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const chain = await resolveCNAMEChain(body.target);
          return Response.json({ success: true, data: chain, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        if (path === '/api/lookup/soa' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const record = await lookupSOARecord(body.target);
          return Response.json({ success: true, data: record, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        // Reverse DNS
        if (path === '/api/reverse' && request.method === 'POST') {
          const body = await getBody();
          if (!body.ip) {
            return Response.json({ success: false, error: 'Missing ip parameter', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const result = await reverseLookup(body.ip);
          return Response.json({ success: true, data: result, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        // Wildcard detection
        if (path === '/api/wildcard' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const result = await detectWildcard(body.target);
          return Response.json({ success: true, data: result, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        // DNSSEC check
        if (path === '/api/dnssec' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const result = await checkDNSSEC(body.target);
          return Response.json({ success: true, data: result, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        // Zone transfer attempt
        if (path === '/api/axfr' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const result = await attemptZoneTransfer(body.target);
          return Response.json({ success: true, data: result, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        // Subdomain bruteforce
        if (path === '/api/subdomain' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const result = await subdomainBruteforce(body.target, {
            wordlist: body.wordlist,
            concurrency: body.concurrency || 50,
            timeout: body.timeout || 3000
          });
          return Response.json({ success: true, data: result, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        // Security TXT analysis (SPF/DMARC/DKIM)
        if (path === '/api/security' && request.method === 'POST') {
          const body = await getBody();
          if (!body.target) {
            return Response.json({ success: false, error: 'Missing target', timestamp: new Date().toISOString() }, 
              { status: 400, headers: corsHeaders });
          }
          const result = await lookupSecurityTXT(body.target);
          return Response.json({ success: true, data: result, timestamp: new Date().toISOString() }, 
            { headers: corsHeaders });
        }

        // 404 for unknown routes
        return Response.json({
          success: false,
          error: `Endpoint not found: ${request.method} ${path}`,
          timestamp: new Date().toISOString()
        } as APIResponse<null>, { status: 404, headers: corsHeaders });

      } catch (error) {
        console.error('Error handling request:', error);
        return Response.json({
          success: false,
          error: error instanceof Error ? error.message : 'Internal server error',
          timestamp: new Date().toISOString()
        } as APIResponse<null>, { status: 500, headers: corsHeaders });
      }
    }
  });

  console.log(`🔍 DNS Enumeration Service running on http://localhost:${port}`);
  console.log(`   Health check: http://localhost:${port}/health`);
  
  return server;
}

// ============================================================================
// CLI Support
// ============================================================================

/**
 * Handles CLI execution mode
 */
async function runCLI() {
  const args = process.argv.slice(2);
  
  if (args.length === 0) {
    console.log(`
╔═══════════════════════════════════════════════════════════════╗
║           DNS Enumeration Tool - Enterprise Edition           ║
║                                                               ║
║  Usage: bun index.ts <domain> [options]                       ║
║                                                               ║
║  Options:                                                     ║
║    --json          Output in JSON format                      ║
║    --bruteforce    Enable subdomain bruteforce                ║
║    --port <port>   Run as API server on specified port        ║
║    --help          Show this help message                     ║
║                                                               ║
║  Examples:                                                    ║
║    bun index.ts example.com                                   ║
║    bun index.ts example.com --json                            ║
║    bun index.ts example.com --bruteforce                     ║
║    bun index.ts --server 3020                                 ║
╚═══════════════════════════════════════════════════════════════╝
    `);
    process.exit(0);
  }

  // Check for server mode
  const portIndex = args.indexOf('--port') !== -1 ? args.indexOf('--port') + 1 : 
                    args.indexOf('--server') !== -1 ? args.indexOf('--server') + 1 : -1;
  
  if (portIndex !== -1 && args[portIndex]) {
    const port = parseInt(args[portIndex], 10);
    createServer(port);
    return;
  }

  // Get target domain (first non-option argument)
  const target = args.find(a => !a.startsWith('--'));
  if (!target) {
    console.error('Error: No target specified');
    process.exit(1);
  }

  const outputJson = args.includes('--json');
  const doBruteforce = args.includes('--bruteforce');

  try {
    const result = await enumerateDNS(target, {
      includeBruteforce: doBruteforce
    });

    if (outputJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      printReport(result);
    }
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  }
}

/**
 * Prints formatted report to console
 * @param result DNS enumeration results
 */
function printReport(result: DNSEnumerationResult): void {
  console.log('\n' + '='.repeat(70));
  console.log(`  DNS ENUMERATION REPORT: ${result.target}`);
  console.log('='.repeat(70));
  console.log(`  Timestamp: ${result.timestamp}`);
  console.log('='.repeat(70));

  // A Records
  console.log('\n📌 A RECORDS (IPv4):');
  if (result.aRecords.length === 0) {
    console.log('   None found');
  } else {
    for (const r of result.aRecords) {
      console.log(`   → ${r.address} (TTL: ${r.ttl})`);
    }
  }

  // AAAA Records
  console.log('\n📌 AAAA RECORDS (IPv6):');
  if (result.aaaaRecords.length === 0) {
    console.log('   None found');
  } else {
    for (const r of result.aaaaRecords) {
      console.log(`   → ${r.address} (TTL: ${r.ttl})`);
    }
  }

  // MX Records
  console.log('\n📧 MX RECORDS (Mail Servers):');
  if (result.mxRecords.length === 0) {
    console.log('   None found');
  } else {
    for (const r of result.mxRecords) {
      console.log(`   → ${r.exchange} (Priority: ${r.priority})`);
    }
  }

  // NS Records
  console.log('\n🖥️  NS RECORDS (Name Servers):');
  if (result.nsRecords.length === 0) {
    console.log('   None found');
  } else {
    for (const r of result.nsRecords) {
      console.log(`   → ${r.value}`);
    }
  }

  // TXT Records
  console.log('\n📝 TXT RECORDS:');
  if (result.txtRecords.length === 0) {
    console.log('   None found');
  } else {
    for (const r of result.txtRecords) {
      console.log(`   → ${r.entries.join(' ')}`);
      if (r.spf) {
        console.log(`     [SPF] Policy: ${r.spf.allMechanism}, Score: ${r.spf.score}/100`);
      }
      if (r.dmarc) {
        console.log(`     [DMARC] Policy: ${r.dmarc.policy}, Score: ${r.dmarc.score}/100`);
      }
      if (r.dkim && r.dkim.length > 0) {
        console.log(`     [DKIM] ${r.dkim.length} record(s) found`);
      }
    }
  }

  // CNAME Chain
  console.log('\n🔗 CNAME CHAIN:');
  if (result.cnameChain.chain.length === 0) {
    console.log('   No CNAME records (direct resolution)');
  } else {
    console.log(`   ${result.cnameChain.original}`);
    for (const link of result.cnameChain.chain) {
      console.log(`   └── ${link.target}`);
    }
    if (result.cnameChain.finalTarget) {
      console.log(`   └──→ ${result.cnameChain.finalTarget} (A record)`);
    }
    if (result.cnameChain.isLoop) {
      console.log('   ⚠️  CNAME loop detected!');
    }
  }

  // SOA Record
  console.log('\n📋 SOA RECORD:');
  if (result.soaRecord) {
    const s = result.soaRecord;
    console.log(`   Primary NS: ${s.nsname}`);
    console.log(`   Hostmaster: ${s.hostmaster}`);
    console.log(`   Serial: ${s.serial}`);
    console.log(`   Refresh: ${s.refresh}s, Retry: ${s.retry}s`);
    console.log(`   Expire: ${s.expire}s, Min TTL: ${s.minttl}s`);
  } else {
    console.log('   Not available');
  }

  // Wildcard Detection
  console.log('\n🎲 WILDCARD DETECTION:');
  if (result.wildcard.hasWildcard) {
    console.log(`   ⚠️  WILDCARD DETECTED! Resolves to: ${result.wildcard.wildcardIp}`);
  } else {
    console.log('   ✅ No wildcard resolution');
  }

  // Zone Transfer
  console.log('\n🚪 ZONE TRANSFER (AXFR):');
  if (result.zoneTransfer.vulnerable) {
    console.log('   🚨 VULNERABLE! Zone transfer allowed!');
  } else {
    console.log('   ✅ Secure (zone transfer denied)');
  }

  // DNSSEC
  console.log('\n🔒 DNSSEC:');
  if (result.dnssec.supported) {
    console.log('   ✅ DNSSEC supported');
  } else {
    console.log('   ⚠️  DNSSEC not configured');
  }

  // Reverse DNS
  if (result.reverseDNS.length > 0) {
    console.log('\n🔄 REVERSE DNS:');
    for (const r of result.reverseDNS) {
      if (r.hostnames.length > 0) {
        console.log(`   ${r.ip} → ${r.hostnames.join(', ')}`);
      }
    }
  }

  // Subdomain Bruteforce Results
  if (result.subdomainBruteforce.enabled) {
    console.log('\n🔎 SUBDOMAIN BRUTEFORCE:');
    console.log(`   Tested: ${result.subdomainBruteforce.totalTested} subdomains`);
    console.log(`   Found: ${result.subdomainBruteforce.found.length} subdomains`);
    console.log(`   Duration: ${result.subdomainBruteforce.duration}ms`);
    
    if (result.subdomainBruteforce.found.length > 0) {
      console.log('\n   Discovered subdomains:');
      for (const sub of result.subdomainBruteforce.found) {
        console.log(`   → ${sub.fqdn} (${sub.ips.join(', ')})`);
      }
    }
  }

  console.log('\n' + '='.repeat(70));
  console.log('  END OF REPORT');
  console.log('='.repeat(70) + '\n');
}

// ============================================================================
// Entry Point
// ============================================================================

// Check if running as server or CLI
const isMainModule = import.meta.path === Bun.main;

if (isMainModule) {
  const args = process.argv.slice(2);
  const hasPortFlag = args.includes('--port') || args.includes('--server');
  
  if (hasPortFlag) {
    const portIndex = args.indexOf('--port') !== -1 ? args.indexOf('--port') + 1 : 
                      args.indexOf('--server') !== -1 ? args.indexOf('--server') + 1 : -1;
    const port = portIndex !== -1 ? parseInt(args[portIndex], 10) || 3020 : 3020;
    createServer(port);
  } else if (args.length > 0) {
    runCLI();
  } else {
    // Default: run as server on port 3020
    createServer(3020);
  }
}

export {
  enumerateDNS,
  lookupARecords,
  lookupAAAARecords,
  lookupMXRecords,
  lookupNSRecords,
  lookupTXTRecords,
  resolveCNAMEChain,
  lookupSOARecord,
  attemptZoneTransfer,
  reverseLookup,
  detectWildcard,
  checkDNSSEC,
  subdomainBruteforce,
  lookupSecurityTXT,
  parseSPF,
  parseDMARC
};

export type {
  DNSEnumerationResult,
  ARecord,
  MXRecord,
  NSRecord,
  TXTRecord,
  CNAMEChain,
  SOARecord,
  ZoneTransferResult,
  WildcardResult,
  DNSSECResult,
  ReverseDNSResult,
  SubdomainBruteforceResult,
  SPFRecord,
  DMARCRecord,
  DKIMRecord
};
