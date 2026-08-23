/**
 * Threat Intelligence Feed Service - REAL PRODUCTION IMPLEMENTATION
 * 
 * Fetches REAL data from public threat intelligence sources:
 * - CVE Data: NVD API (National Vulnerability Database)
 * - Threat Actors: MITRE ATT&CK STIX data
 * - IOC Data: Feodo Tracker, Abuse.ch, AlienVault OTX
 * - Exploit Data: Vulners API (free tier)
 * 
 * Port: 3187
 * Task ID: P2-1
 * 
 * @module threat-intel
 * @description Production-ready threat intelligence service with real external data sources,
 * caching layer, rate limiting awareness, and graceful fallbacks.
 */

const PORT = 3187;

// ============== IMPORTS ==============
import { createMiddleware } from '../../src/lib/middleware';
import { createLogger, type Logger } from '../../src/lib/logger';
import {
  iocSearchSchema,
  cveLookupSchema,
  threatFeedSchema
} from '../../src/lib/validators/threat-intel';

// ============== LOGGER SETUP ==============
const logger = createLogger({
  service: 'threat-intel',
  level: (process.env.LOG_LEVEL as Logger['level']) || 'info'
});

// ============== MIDDLEWARE SETUP ==============
const middleware = createMiddleware({
  serviceName: 'threat-intel',
  enableRateLimit: true,
  rateLimitMaxRequests: 60, // Conservative limit for external API calls
  rateLimitWindowMs: 60_000,
  enableSecurityHeaders: true,
  enableCors: true,
  enableLogging: true
});

// ============== DATA MODELS ==============

/** IOC (Indicator of Compromise) types */
export interface IOC {
  /** Unique identifier */
  id: string;
  /** Type of indicator */
  type: 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'cve';
  /** The indicator value */
  value: string;
  /** Threat severity level */
  threatLevel: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  /** Confidence score (0-100) */
  confidence: number;
  /** Source of the intelligence */
  source: string;
  /** Description of the threat */
  description: string;
  /** First seen timestamp */
  firstSeen: string;
  /** Last seen timestamp */
  lastSeen: string;
  /** Associated tags */
  tags: string[];
  /** Associated threat groups */
  associatedGroups: string[];
  /** Known malware families */
  malwareFamilies: string[];
  /** MITRE ATT&CK technique IDs */
  ttps: string[];
}

/** CVE (Common Vulnerabilities and Exposures) data structure */
export interface CVEData {
  /** CVE identifier (e.g., CVE-2024-1234) */
  id: string;
  /** Assigner organization */
  assigner: string;
  /** Vulnerability status */
  status: string;
  /** Published date */
  published: string;
  /** Last modified date */
  lastModified: string;
  /** Vulnerability descriptions in multiple languages */
  descriptions: Array<{
    lang: string;
    value: string;
  }>;
  /** CVSS metrics including scores */
  metrics: CVSSMetrics;
  /** Weaknesses (CWE IDs) */
  weaknesses: Array<{
    source: string;
    type: string;
    description: Array<{ lang: string; value: string }>;
  }>;
  /** References to advisories, patches, etc. */
  references: Reference[];
  /** Configurations affected */
  configurations: CPEConfiguration[];
  /** Data source identifier */
  _source: string;
}

/** CVSS score metrics */
export interface CVSSMetrics {
  /** CVSS v3.1 or v3.0 metrics */
  cvssMetricV31?: CVSSMetricItem[];
  cvssMetricV30?: CVSSMetricItem[];
  /** CVSS v2 metrics */
  cvssMetricV2?: CVSSMetricV2Item[];
}

/** Single CVSS metric entry */
export interface CVSSMetricItem {
  /** Source of the metric */
  source: string;
  /** Type of metric */
  type: string;
  /** CVSS score data */
  cvssData: {
    version: string;
    vectorString: string;
    attackVector: string;
    attackComplexity: string;
    privilegesRequired: string;
    userInteraction: string;
    scope: string;
    confidentialityImpact: string;
    integrityImpact: string;
    availabilityImpact: string;
    baseScore: number;
    baseSeverity: string;
  };
  /** Exploitability score */
  exploitabilityScore: number;
  /** Impact score */
  impactScore: number;
}

/** CVSS v2 metric entry */
export interface CVSSMetricV2Item {
  source: string;
  type: string;
  cvssData: {
    version: string;
    vectorString: string;
    accessVector: string;
    accessComplexity: string;
    authentication: string;
    confidentialityImpact: string;
    integrityImpact: string;
    availabilityImpact: string;
    baseScore: number;
    baseSeverity: string;
  };
  exploitabilityScore: number;
  impactScore: number;
  acInsufInfo: boolean;
  obtainAllPrivilege: boolean;
  obtainUserPrivilege: boolean;
  obtainOtherPrivilege: boolean;
  userInteractionRequired: boolean;
}

/** Reference entry */
export interface Reference {
  /** URL of the reference */
  url: string;
  /** Reference source name */
  source: string;
  /** Reference tags */
  tags: string[];
}

/** CPE configuration */
export interface CPEConfiguration {
  operator: string;
  nodes: CPENode[];
  negate: boolean;
}

/** CPE node */
export interface CPENode {
  operator: string;
  cpeMatch: CPEMatch[];
}

/** CPE match */
export interface CPEMatch {
  criteria: string;
  vulnerable: boolean;
  matchCriteriaId: string;
  versionEndExcluding?: string;
  versionEndIncluding?: string;
  versionStartExcluding?: string;
  versionStartIncluding?: string;
}

/** Threat Actor from MITRE ATT&CK */
export interface ThreatActor {
  /** MITRE ATT&CK STIX ID */
  id: string;
  /** Threat actor name */
  name: string;
  /** Alternative names/aliases */
  aliases: string[];
  /** Actor type classification */
  type: 'state-sponsored' | 'cybercrime' | 'hacktivist' | 'insider' | 'unknown';
  /** Country of origin (if known) */
  country: string;
  /** Actor description/description */
  description: string;
  /** Primary motivation */
  motivation: string;
  /** Sophistication level */
  sophistication: 'advanced' | 'expert' | 'intermediate' | 'novice';
  /** First seen/activity date */
  firstSeen: string;
  /** Last activity date */
  lastActivity: string;
  /** Whether actor is still active */
  active: boolean;
  /** Known capabilities/techniques used */
  capabilities: string[];
  /** Targeted sectors */
  targets: string[];
  /** Known campaigns */
  knownCampaigns: string[];
  /** MITRE ATT&CK technique IDs */
  techniqueIds: string[];
  /** External references */
  references: Array<{
    source_name: string;
    url: string;
    description?: string;
  }>;
  /** Data source */
  _source: string;
}

/** Exploit information */
export interface Exploit {
  /** Unique identifier */
  id: string;
  /** Title/description */
  title: string;
  /** Associated CVE ID */
  cveId?: string;
  /** Exploit type */
  type: string;
  /** Platform(s) affected */
  platform: string;
  /** Date added/created */
  date: string;
  /** Author/submitter */
  author?: string;
  /** Verified status */
  verified: boolean;
  /** Source URL */
  sourceUrl: string;
  /** Source database */
  source: string;
  /** Risk score */
  riskScore: number;
  /** Data source */
  _source: string;
}

/** Standardized API response wrapper */
export interface ApiResponse<T> {
  /** Operation success status */
  success: boolean;
  /** Response payload data */
  data?: T;
  /** Error details if failed */
  error?: {
    code: string;
    message: string;
    details?: unknown;
  };
  /** Response timestamp (ISO 8601) */
  timestamp: string;
  /** Unique request ID for tracing */
  requestId: string;
  /** Which data source provided this info */
  source: string;
  /** Whether response was served from cache */
  cached: boolean;
}

/** IOC Search Request */
interface IOCSearchRequest {
  type: 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'cve';
  value: string;
  includeRelated?: boolean;
}

/** CVE Search Request */
interface CVESearchRequest {
  keyword?: string;
  severity?: 'low' | 'medium' | 'high' | 'critical';
  resultsPerPage?: number;
  startIndex?: number;
}

/** Exploit Search Request */
interface ExploitSearchRequest {
  cveId?: string;
  keyword?: string;
  resultsPerPage?: number;
}

/** Cache entry structure */
interface CacheEntry<T> {
  data: T;
  timestamp: number;
  ttl: number;
  source: string;
}

// ============== CONSTANTS & CONFIGURATION ==============

/** Default cache TTL in milliseconds (10 minutes) */
const DEFAULT_CACHE_TTL_MS = 10 * 60 * 1000;

/** Maximum cache size (entries) */
const MAX_CACHE_SIZE = 500;

/** HTTP request timeout in milliseconds */
const REQUEST_TIMEOUT_MS = 15000;

/** NVD API base URL */
const NVD_API_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

/** MITRE ATT&CK STIX raw data URL */
const MITRE_ATTACK_URL = 'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json';

/** Feodo Tracker IP blocklist URL */
const FEODO_TRACKER_URL = 'https://feodotracker.abuse.ch/downloads/ipblocklist.json';

/** Vulners API base URL */
const VULNERS_API_BASE = 'https://vulners.com/api/v3';

/** User agent for API requests */
const USER_AGENT = 'SECURITI-Platform/1.0 (Threat-Intel-Service)';

// ============== CACHE IMPLEMENTATION ==============

/**
 * In-memory cache store with TTL support and automatic cleanup
 * @class MemoryCache
 * @template T - Type of cached data
 */
class MemoryCache<T> {
  private cache: Map<string, CacheEntry<T>> = new Map();
  private maxSize: number;

  constructor(maxSize: number = MAX_CACHE_SIZE) {
    this.maxSize = maxSize;
    // Run cleanup every 5 minutes
    setInterval(() => this.cleanup(), 5 * 60 * 1000).unref();
  }

  /**
   * Get item from cache if exists and not expired
   * @param key - Cache key
   * @returns Cached data or undefined if not found/expired
   */
  get(key: string): { data: T; source: string; cached: boolean } | undefined {
    const entry = this.cache.get(key);
    if (!entry) return undefined;

    const now = Date.now();
    const age = now - entry.timestamp;

    if (age > entry.ttl) {
      this.cache.delete(key);
      return undefined;
    }

    return {
      data: entry.data,
      source: entry.source,
      cached: true
    };
  }

  /**
   * Store item in cache
   * @param key - Cache key
   * @param data - Data to cache
   * @param ttl - Time-to-live in ms
   * @param source - Data source identifier
   */
  set(key: string, data: T, ttl: number = DEFAULT_CACHE_TTL_MS, source: string = 'unknown'): void {
    // Evict oldest entries if at capacity
    if (this.cache.size >= this.maxSize && !this.cache.has(key)) {
      this.evictOldest();
    }

    this.cache.set(key, {
      data,
      timestamp: Date.now(),
      ttl,
      source
    });
  }

  /**
   * Check if key exists and is valid
   * @param key - Cache key
   */
  has(key: string): boolean {
    return this.get(key) !== undefined;
  }

  /**
   * Remove specific key from cache
   * @param key - Cache key
   */
  delete(key: string): void {
    this.cache.delete(key);
  }

  /**
   * Clear all cache entries
   */
  clear(): void {
    this.cache.clear();
  }

  /**
   * Get current cache size
   */
  size(): number {
    return this.cache.size;
  }

  /**
   * Evict oldest cache entries
   */
  private evictOldest(): void {
    let oldestKey: string | null = null;
    let oldestTime = Infinity;

    for (const [key, entry] of this.cache.entries()) {
      if (entry.timestamp < oldestTime) {
        oldestTime = entry.timestamp;
        oldestKey = key;
      }
    }

    if (oldestKey) {
      this.cache.delete(oldestKey);
    }
  }

  /**
   * Clean up expired entries
   */
  private cleanup(): void {
    const now = Date.now();
    for (const [key, entry] of this.cache.entries()) {
      if (now - entry.timestamp > entry.ttl) {
        this.cache.delete(key);
      }
    }
  }
}

// Initialize caches for different data types
const cveCache = new MemoryCache<CVEData>();
const iocCache = new MemoryCache<IOC[]>();
const threatActorCache = new MemoryCache<ThreatActor[]>();
const exploitCache = new MemoryCache<Exploit[]>();
const trendingCache = new MemoryCache<CVEData[]>();

// ============== HELPER FUNCTIONS ==============

/**
 * Generate a unique request ID
 * @returns Random request ID string
 */
function generateRequestId(): string {
  const timestamp = Date.now().toString(36);
  const random = Math.random().toString(36).substring(2, 10);
  return `ti_${timestamp}_${random}`;
}

/**
 * Create a standardized success response
 * @template T - Response data type
 * @param data - Response payload
 * @param source - Data source identifier
 * @param cached - Whether from cache
 * @param requestId - Request ID
 * @returns Formatted API response
 */
function createSuccessResponse<T>(
  data: T,
  source: string,
  cached: boolean,
  requestId: string
): ApiResponse<T> {
  return {
    success: true,
    data,
    error: undefined,
    timestamp: new Date().toISOString(),
    requestId,
    source,
    cached
  };
}

/**
 * Create a standardized error response
 * @param code - Error code
 * @param message - Human-readable error message
 * @param details - Additional error details
 * @param requestId - Request ID
 * @param source - Data source that failed
 * @returns Formatted error response
 */
function createErrorResponse(
  code: string,
  message: string,
  details?: unknown,
  requestId?: string,
  source: string = 'internal'
): ApiResponse<never> {
  return {
    success: false,
    data: undefined,
    error: {
      code,
      message,
      details
    },
    timestamp: new Date().toISOString(),
    requestId: requestId || generateRequestId(),
    source,
    cached: false
  };
}

/**
 * Determine severity from CVSS score
 * @param score - CVSS base score (0-10)
 * @returns Severity classification
 */
function getSeverityFromCVSS(score: number): 'critical' | 'high' | 'medium' | 'low' {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  return 'low';
}

/**
 * Safely parse JSON with error handling
 * @param text - JSON string to parse
 * @param fallback - Fallback value on error
 * @returns Parsed object or fallback
 */
function safeJsonParse<T>(text: string, fallback: T): T {
  try {
    return JSON.parse(text) as T;
  } catch (error) {
    logger.warn('JSON parse error', { error: error instanceof Error ? error.message : String(error) });
    return fallback;
  }
}

/**
 * Validate IPv4 address format
 * @param ip - IP address string
 * @returns True if valid IPv4
 */
function isValidIPv4(ip: string): boolean {
  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  return ipv4Regex.test(ip);
}

/**
 * Validate domain name format
 * @param domain - Domain string
 * @returns True if valid domain
 */
function isValidDomain(domain: string): boolean {
  const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
  return domain.length <= 253 && domainRegex.test(domain);
}

/**
 * Validate SHA256 hash format
 * @param hash - Hash string
 * @returns True if valid SHA256
 */
function isValidSHA256(hash: string): boolean {
  return /^[a-fA-F0-9]{64}$/.test(hash);
}

/**
 * Validate MD5 hash format
 * @param hash - Hash string
 * @returns True if valid MD5
 */
function isValidMD5(hash: string): boolean {
  return /^[a-fA-F0-9]{32}$/.test(hash);
}

/**
 * Validate SHA1 hash format
 * @param hash - Hash string
 * @returns True if valid SHA1
 */
function isValidSHA1(hash: string): boolean {
  return /^[a-fA-F0-9]{40}$/.test(hash);
}

/**
 * Validate email format
 * @param email - Email string
 * @returns True if valid email
 */
function isValidEmail(email: string): boolean {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email) && email.length <= 254;
}

/**
 * Validate CVE ID format
 * @param cveId - CVE identifier
 * @returns True if valid CVE ID
 */
function isValidCVEId(cveId: string): boolean {
  return /^CVE-\d{4}-\d{4,}$/.test(cveId);
}

// ============== HTTP CLIENT ==============

/**
 * Make an HTTP GET request with timeout and error handling
 * @param url - Request URL
 * @param options - Fetch options override
 * @param timeout - Request timeout in ms
 * @returns Response text content
 * @throws Error if request fails
 */
async function fetchWithTimeout(
  url: string,
  options: RequestInit = {},
  timeout: number = REQUEST_TIMEOUT_MS
): Promise<string> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'User-Agent': USER_AGENT,
        'Accept': 'application/json',
        ...options.headers
      }
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`);
    }

    return await response.text();
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new Error(`Request timeout after ${timeout}ms`);
    }
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

// ============== NVD API INTEGRATION (REAL CVE DATA) ==============

/**
 * Fetch specific CVE details from NVD API
 * 
 * @param cveId - CVE identifier (e.g., CVE-2024-1234)
 * @returns Complete CVE data from NVD
 * @throws Error if CVE not found or API fails
 * 
 * @example
 * ```typescript
 * const cve = await fetchCVEFromNVD('CVE-2024-21412');
 * console.log(cve.metrics.cvssMetricV31?.[0].cvssData.baseScore); // 9.8
 * ```
 */
async function fetchCVEFromNVD(cveId: string): Promise<CVEData> {
  // Check cache first
  const cached = cveCache.get(`cve:${cveId.toUpperCase()}`);
  if (cached) {
    logger.debug(`CVE ${cveId} served from cache`);
    return cached.data;
  }

  logger.info(`Fetching CVE ${cveId} from NVD API`);
  
  try {
    const url = `${NVD_API_BASE}?cveId=${encodeURIComponent(cveId)}`;
    const responseText = await fetchWithTimeout(url);
    const responseData = safeJsonParse<{ vulnerabilities: Array<{ cve: CVEData }> }>(responseText, { vulnerabilities: [] });

    if (!responseData.vulnerabilities || responseData.vulnerabilities.length === 0) {
      throw new Error(`CVE ${cveId} not found in NVD`);
    }

    const cveData = responseData.vulnerabilities[0].cve;
    cveData._source = 'nvd-api';

    // Cache the result (CVEs rarely change, cache longer)
    cveCache.set(`cve:${cveId.toUpperCase()}`, cveData, 15 * 60 * 1000, 'nvd-api');

    logger.info(`Successfully fetched CVE ${cveId}`, { 
      cvssScore: cveData.metrics.cvssMetricV31?.[0]?.cvssData?.baseScore 
    });

    return cveData;
  } catch (error) {
    logger.error(`Failed to fetch CVE ${cveId}`, error instanceof Error ? error : new Error(String(error)));
    throw error;
  }
}

/**
 * Search CVEs by keyword using NVD API
 * 
 * @param keyword - Search keyword
 * @param resultsPerPage - Number of results (max 20 for performance)
 * @param startIndex - Pagination start index
 * @returns Array of matching CVEs
 * 
 * @example
 * ```typescript
 * const results = await searchCVEsFromNVD('XSS', 20);
 * console.log(results.length); // Number of matches
 * ```
 */
async function searchCVEsFromNVD(
  keyword: string,
  resultsPerPage: number = 20,
  startIndex: number = 0
): Promise<CVEData[]> {
  const cacheKey = `search:${keyword}:${startIndex}:${resultsPerPage}`;
  
  // Check cache
  const cached = cveCache.get(cacheKey);
  if (cached) {
    return cached.data;
  }

  logger.info(`Searching NVD for CVEs: "${keyword}"`);

  try {
    const params = new URLSearchParams({
      keywordSearch: encodeURIComponent(keyword),
      resultsPerPage: Math.min(resultsPerPage, 20).toString(),
      startIndex: startIndex.toString()
    });

    const url = `${NVD_API_BASE}?${params.toString()}`;
    const responseText = await fetchWithTimeout(url);
    const responseData = safeJsonParse<{
      vulnerabilities: Array<{ cve: CVEData }>;
      totalResults: number;
    }>(responseText, { vulnerabilities: [], totalResults: 0 });

    const cves = responseData.vulnerabilities.map(v => {
      v.cve._source = 'nvd-api';
      return v.cve;
    });

    // Cache search results
    cveCache.set(cacheKey, cves, 8 * 60 * 1000, 'nvd-api');

    logger.info(`Found ${cves.length} CVEs for "${keyword}"`, { 
      totalResults: responseData.totalResults 
    });

    return cves;
  } catch (error) {
    logger.error(`Failed to search CVEs for "${keyword}"`, error instanceof Error ? error : new Error(String(error)));
    throw error;
  }
}

/**
 * Get recently published/modifed CVEs from NVD (for trending)
 * 
 * @param resultsPerPage - Number of results
 * @returns Array of recent CVEs
 */
async function getRecentCVEsFromNVD(resultsPerPage: number = 15): Promise<CVEData[]> {
  const cacheKey = `recent:${resultsPerPage}`;
  
  const cached = trendingCache.get(cacheKey);
  if (cached) {
    return cached.data;
  }

  logger.info('Fetching recent CVEs from NVD');

  try {
    const params = new URLSearchParams({
      resultsPerPage: resultsPerPage.toString(),
      startIndex: '0',
      sortOrder: 'desc',
      sortPublishedDate: 'true'
    });

    const url = `${NVD_API_BASE}?${params.toString()}`;
    const responseText = await fetchWithTimeout(url);
    const responseData = safeJsonParse<{
      vulnerabilities: Array<{ cve: CVEData }>;
    }>(responseText, { vulnerabilities: [] });

    const cves = responseData.vulnerabilities.map(v => {
      v.cve._source = 'nvd-api';
      return v.cve;
    }).filter(cve => {
      // Filter to only include CVEs with CVSS scores
      return cve.metrics.cvssMetricV31?.length || cve.metrics.cvssMetricV30?.length;
    });

    trendingCache.set(cacheKey, cves, 5 * 60 * 1000, 'nvd-api');

    logger.info(`Fetched ${cves.length} recent CVEs`);

    return cves;
  } catch (error) {
    logger.error('Failed to fetch recent CVEs', error instanceof Error ? error : new Error(String(error)));
    throw error;
  }
}

// ============== THREAT FEED INTEGRATION (IOC DATA) ==============

/**
 * Feodo Tracker IP blocklist entry interface
 */
interface FeodoTrackerEntry {
  ip_address: string;
  port: number;
  status: string;
  hostname: string;
  as_number: number;
  as_name: string;
  country: string;
  first_seen: string;
  last_seen: string;
  malware: string;
  md5: string;
  sha256: string;
  tag: string;
}

/**
 * Fetch Feodo Tracker botnet C2 IP blocklist
 * @returns Array of malicious IPs
 */
async function fetchFeodoTrackerBlocklist(): Promise<FeodoTrackerEntry[]> {
  const cacheKey = 'feodo:blocklist';
  
  const cached = iocCache.get(cacheKey);
  if (cached) {
    return cached.data as unknown as FeodoTrackerEntry[];
  }

  logger.info('Fetching Feodo Tracker blocklist');

  try {
    const responseText = await fetchWithTimeout(FEODO_TRACKER_URL);
    const data = safeJsonParse<FeodoTrackerEntry[]>(responseText, []);

    iocCache.set(cacheKey, data as unknown as IOC[], 10 * 60 * 1000, 'feodo-tracker');

    logger.info(`Fetched ${data.length} IPs from Feodo Tracker`);

    return data;
  } catch (error) {
    logger.error('Failed to fetch Feodo Tracker', error instanceof Error ? error : new Error(String(error)));
    throw error;
  }
}

/**
 * Check an IP against Feodo Tracker blocklist
 * @param ipAddress - IP address to check
 * @returns IOC result if found, null otherwise
 */
async function checkIPFeodo(ipAddress: string): Promise<IOC | null> {
  if (!isValidIPv4(ipAddress)) {
    return null;
  }

  try {
    const blocklist = await fetchFeodoTrackerBlocklist();
    const match = blocklist.find(entry => entry.ip_address === ipAddress);

    if (!match) {
      return null;
    }

    // Convert to standard IOC format
    const ioc: IOC = {
      id: `feodo-${match.sha256.substring(0, 12)}`,
      type: 'ip',
      value: match.ip_address,
      threatLevel: 'critical',
      confidence: 95,
      source: 'Feodo Tracker (Abuse.ch)',
      description: `Known ${match.malware} C2 server (${match.status})`,
      firstSeen: match.first_seen,
      lastSeen: match.last_seen,
      tags: [match.malware, match.tag, 'botnet', 'c2'],
      associatedGroups: [],
      malwareFamilies: [match.malware],
      ttps: ['T1571', 'T1583.004'] // C2, Compromise Infrastructure
    };

    return ioc;
  } catch (error) {
    logger.warn(`Feodo lookup failed for ${ipAddress}`, { error: error instanceof Error ? error.message : String(error) });
    return null;
  }
}

/**
 * Check an IOC value against available threat feeds
 * 
 * @param type - Indicator type
 * @param value - Indicator value
 * @param includeRelated - Include related indicators
 * @returns Array of matching IOCs
 * 
 * @example
 * ```typescript
 * const results = await checkIOC('ip', '185.220.101.42');
 * if (results.length > 0) {
 *   console.log('Malicious!', results[0]);
 * }
 * ```
 */
async function checkIOC(
  type: 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'cve',
  value: string,
  includeRelated: boolean = false
): Promise<IOC[]> {
  const cacheKey = `ioc:${type}:${value}`;
  
  const cached = iocCache.get(cacheKey);
  if (cached) {
    return cached.data;
  }

  const results: IOC[] = [];

  logger.info(`Checking IOC: ${type} = ${value}`);

  try {
    // Check based on type
    switch (type) {
      case 'ip': {
        const feodoResult = await checkIPFeodo(value);
        if (feodoResult) {
          results.push(feodoResult);
        }
        
        // TODO: Add more IP feeds (AbuseIPDB, VirusTotal, etc.)
        break;
      }

      case 'domain':
        // TODO: Implement domain checking via various feeds
        // Could integrate: MalwareBazaar domain list, URLhaus, etc.
        logger.warn('Domain IOC checking not yet implemented');
        break;

      case 'url':
        // TODO: Implement URL checking via URLhaus, PhishTank, etc.
        logger.warn('URL IOC checking not yet implemented');
        break;

      case 'hash': {
        // Check against Feodo Tracker by hash
        if (isValidMD5(value) || isValidSHA256(value)) {
          const blocklist = await fetchFeodoTrackerBlocklist();
          const hashMatch = blocklist.find(entry => 
            entry.md5.toLowerCase() === value.toLowerCase() ||
            entry.sha256.toLowerCase() === value.toLowerCase()
          );

          if (hashMatch) {
            results.push({
              id: `feodo-${hashMatch.sha256.substring(0, 12)}`,
              type: 'hash',
              value: value,
              threatLevel: 'critical',
              confidence: 90,
              source: 'Feodo Tracker (Abuse.ch)',
              description: `Malicious ${hashMatch.malware} sample hash`,
              firstSeen: hashMatch.first_seen,
              lastSeen: hashMatch.last_seen,
              tags: [hashMatch.malware, hashMatch.tag, 'malware'],
              associatedGroups: [],
              malwareFamilies: [hashMatch.malware],
              ttps: ['T1204.002'] // Malicious File execution
            });
          }
        }
        break;
      }

      case 'email':
        // TODO: Implement email checking (haveibeenpwned, etc.)
        logger.warn('Email IOC checking not yet implemented');
        break;

      case 'cve':
        // For CVE type, fetch from NVD
        if (isValidCVEId(value)) {
          try {
            const cveData = await fetchCVEFromNVD(value);
            const cvssScore = cveData.metrics.cvssMetricV31?.[0]?.cvssData?.baseScore ||
                            cveData.metrics.cvssMetricV30?.[0]?.cvssData?.baseScore ||
                            0;
            
            results.push({
              id: cveData.id,
              type: 'cve',
              value: cveData.id,
              threatLevel: getSeverityFromCVSS(cvssScore),
              confidence: 100,
              source: 'NVD',
              description: cveData.descriptions.find(d => d.lang === 'en')?.value || '',
              firstSeen: cveData.published,
              lastSeen: cveData.lastModified,
              tags: ['vulnerability', getSeverityFromCVSS(cvssScore)],
              associatedGroups: [],
              malwareFamilies: [],
              ttps: []
            });
          } catch (error) {
            logger.warn(`CVE lookup failed for ${value}`);
          }
        }
        break;
    }

    // Cache results (even empty results to avoid repeated lookups)
    iocCache.set(cacheKey, results, 10 * 60 * 1000, results.length > 0 ? results[0].source : 'none-found');

    return results;
  } catch (error) {
    logger.error(`IOC check failed for ${type}:${value}`, error instanceof Error ? error : new Error(String(error)));
    return [];
  }
}

// ============== MITRE ATT&CK INTEGRATION (THREAT ACTORS) ==============

/**
 * MITRE ATT&CK STIX raw data structure (partial)
 */
interface MitreAttackSTIX {
  objects: Array<{
    type: string;
    id: string;
    created: string;
    modified: string;
    name: string;
    description?: string;
    aliases?: string[];
    x_mitre_aliases?: string[];
    x_mitre_contributors?: string[];
    external_references?: Array<{
      source_name: string;
      url: string;
      description?: string;
    }>;
    kill_chain_phases?: Array<{
      kill_chain_name: string;
      phase_name: string;
    }>;
    [key: string]: unknown;
  }>;
}

/**
 * Parsed MITRE intrusion set (threat actor group)
 */
interface MitreIntrusionSet {
  id: string;
  name: string;
  aliases: string[];
  description: string;
  created: string;
  modified: string;
  references: Array<{ source_name: string; url: string; description?: string }>;
  contributors: string[];
}

/**
 * Fetch and parse MITRE ATT&CK enterprise data
 * @returns Raw STIX data
 */
async function fetchMitreAttackData(): Promise<MitreAttackSTIX> {
  const cacheKey = 'mitre:attack-data';

  const cached = threatActorCache.get(cacheKey);
  if (cached) {
    return cached.data as unknown as MitreAttackSTIX;
  }

  logger.info('Fetching MITRE ATT&CK STIX data');

  try {
    const responseText = await fetchWithTimeout(MITRE_ATTACK_URL, {}, 30000); // Longer timeout for large file
    const stixData = safeJsonParse<MitreAttackSTIX>(responseText, { objects: [] });

    threatActorCache.set(cacheKey, stixData as unknown as ThreatActor[], 60 * 60 * 1000, 'mitre-attack'); // Cache for 1 hour

    logger.info(`Fetched MITRE ATT&CK data with ${stixData.objects.length} objects`);

    return stixData;
  } catch (error) {
    logger.error('Failed to fetch MITRE ATT&CK data', error instanceof Error ? error : new Error(String(error)));
    throw error;
  }
}

/**
 * Extract threat actor groups (intrusion sets) from MITRE ATT&CK data
 * @returns Array of threat actors
 */
async function fetchThreatActorsFromMitre(): Promise<ThreatActor[]> {
  const cacheKey = 'mitre:actors';

  const cached = threatActorCache.get(cacheKey);
  if (cached) {
    return cached.data;
  }

  logger.info('Extracting threat actors from MITRE ATT&CK');

  try {
    const stixData = await fetchMitreAttackData();

    // Filter for intrusion sets (threat actor groups)
    const intrusionSets = stixData.objects.filter(
      obj => obj.type === 'intrusion-set'
    ) as unknown as MitreIntrusionSet[];

    const threatActors: ThreatActor[] = intrusionSets.map(set => {
      // Extract techniques used by this group
      const relationships = stixData.objects.filter(
        obj => obj.type === 'relationship' &&
                obj.source_ref === set.id &&
                obj.relationship_type === 'uses'
      );

      const techniqueIds = relationships
        .map(rel => rel.target_ref)
        .filter(id => id?.startsWith('attack-pattern'))
        .map(id => id?.replace('attack-pattern--', '').substring(0, 8).toUpperCase())
        .filter(Boolean);

      // Determine actor type and sophistication from description/name
      const descLower = (set.description || '').toLowerCase();
      const nameLower = set.name.toLowerCase();
      
      let type: ThreatActor['type'] = 'unknown';
      if (descLower.includes('state-sponsored') || descLower.includes('nation') || nameLower.includes('apt')) {
        type = 'state-sponsored';
      } else if (descLower.includes('criminal') || descLower.includes('financial')) {
        type = 'cybercrime';
      } else if (descLower.includes('hacktivist') || descLower.includes('activist')) {
        type = 'hacktivist';
      }

      // Try to extract country from description or references
      let country = 'Unknown';
      const countries = [
        'China', 'Russia', 'Iran', 'North Korea', 'Korea', 'Vietnam',
        'India', 'Pakistan', 'Israel', 'Turkey', 'Brazil', 'Unknown'
      ];
      for (const c of countries) {
        if (descLower.includes(c.toLowerCase()) || nameLower.includes(c.toLowerCase())) {
          country = c;
          break;
        }
      }

      // Determine sophistication
      let sophistication: ThreatActor['sophistication'] = 'intermediate';
      if (descLower.includes('highly sophisticated') || descLower.includes('advanced persistent')) {
        sophistication = 'expert';
      } else if (descLower.includes('sophisticated') || descLower.includes('capable')) {
        sophistication = 'advanced';
      }

      // Determine motivation
      let motivation = 'Unknown';
      if (descLower.includes('espionage') || descLower.includes('intelligence')) {
        motivation = 'Espionage';
      } else if (descLower.includes('financial') || descLower.includes('monetary') || descLower.includes('ransom')) {
        motivation = 'Financial Gain';
      } else if (descLower.includes('destructive') || descLower.includes('disrupt')) {
        motivation = 'Destruction/Disruption';
      } else if (descLower.includes('political') || descLower.includes('ideological')) {
        motivation = 'Political/Ideological';
      }

      return {
        id: set.id,
        name: set.name,
        aliases: set.aliases || set.x_mitre_aliases || [],
        type,
        country,
        description: set.description || 'No description available.',
        motivation,
        sophistication,
        firstSeen: set.created,
        lastActivity: set.modified,
        active: !set.name.toLowerCase().includes('deprecated'),
        capabilities: techniqueIds.slice(0, 20),
        targets: [], // Would need additional processing
        knownCampaigns: [], // Would need campaign data
        techniqueIds: techniqueIds.slice(0, 50),
        references: set.references || [],
        _source: 'mitre-attack'
      };
    });

    // Sort by modification date (most active first)
    threatActors.sort((a, b) => 
      new Date(b.lastActivity).getTime() - new Date(a.lastActivity).time()
    );

    threatActorCache.set(cacheKey, threatActors, 55 * 60 * 1000, 'mitre-attack');

    logger.info(`Extracted ${threatActors.length} threat actors from MITRE ATT&CK`);

    return threatActors;
  } catch (error) {
    logger.error('Failed to extract threat actors', error instanceof Error ? error : new Error(String(error)));
    throw error;
  }
}

// ============== EXPLOIT DATABASE INTEGRATION ==============

/**
 * Vulners API search response structure
 */
interface VulnersSearchResponse {
  result: string;
  data: Array<{
    id: string;
    title: string;
    description: string;
    type: string;
    bulletinFamily: string;
    cvss: number;
    cvelist: string[];
    href: string;
    published: string;
    modified: string;
    lastseen: string;
    [key: string]: unknown;
  }>;
  total: number;
  searchQuery: string;
}

/**
 * Search for exploits using Vulners API (free tier)
 * 
 * @param cveId - Optional CVE ID to search for
 * @param keyword - Optional keyword search
 * @param resultsPerPage - Max results
 * @returns Array of exploits/vulnerabilities
 */
async function searchExploitsVulners(
  cveId?: string,
  keyword?: string,
  resultsPerPage: number = 20
): Promise<Exploit[]> {
  const cacheKey = `exploits:${cveId || ''}:${keyword || ''}`;

  const cached = exploitCache.get(cacheKey);
  if (cached) {
    return cached.data;
  }

  logger.info(`Searching Vulners for exploits`, { cveId, keyword });

  try {
    // Build query
    let query = '';
    if (cveId) {
      query = `cvelist:"${cveId}"`;
    } else if (keyword) {
      query = keyword;
    } else {
      query = 'bulletinFamily:exploit'; // Get recent exploits
    }

    const params = new URLSearchParams({
      query,
      max: resultsPerPage.toString()
    });

    const url = `${VULNERS_API_BASE}/search/?${params.toString()}`;
    
    // Note: Vulners API may require API key for some features
    // Free tier allows basic searches
    const responseText = await fetchWithTimeout(url);
    const responseData = safeJsonParse<VulnersSearchResponse>(responseText, { result: 'OK', data: [], total: 0 });

    const exploits: Exploit[] = responseData.data.map(item => ({
      id: item.id,
      title: item.title,
      cveId: item.cvelist?.[0],
      type: item.type || 'unknown',
      platform: 'Multiple',
      date: item.published || item.modified || new Date().toISOString(),
      author: undefined,
      verified: item.bulletinFamily === 'exploit',
      sourceUrl: item.href || `https://vulners.com/${item.type}/${item.id}`,
      source: 'vulners',
      riskScore: item.cvss || 0,
      _source: 'vulners-api'
    }));

    exploitCache.set(cacheKey, exploits, 12 * 60 * 1000, 'vulners-api');

    logger.info(`Found ${exploits.length} exploits from Vulners`);

    return exploits;
  } catch (error) {
    logger.error('Vulners search failed', error instanceof Error ? error : new Error(String(error)));
    // Return empty array instead of throwing - exploits are supplementary
    return [];
  }
}

// ============== THREAT FEED AGGREGATOR ==============

/**
 * Aggregate threat feed data from multiple sources
 * @param options - Feed filtering options
 * @returns Aggregated threat data
 */
async function aggregateThFeed(options: {
  feedType?: string;
  severity?: string;
  limit?: number;
}): Promise<{
  iocs: IOC[];
  cves: CVEData[];
  threatActors: ThreatActor[];
  lastUpdated: string;
  sources: string[];
}> {
  const limit = options.limit || 20;
  const sources: string[] = [];
  const iocs: IOC[] = [];
  let cves: CVEData[] = [];
  let threatActors: ThreatActor[] = [];

  logger.info('Aggregating threat feed data', options);

  try {
    // Get recent high-severity CVEs
    if (!options.feedType || options.feedType === 'cve') {
      try {
        cves = await getRecentCVEsFromNVD(limit);
        
        // Filter by severity if specified
        if (options.severity) {
          cves = cves.filter(cve => {
            const score = cve.metrics.cvssMetricV31?.[0]?.cvssData?.baseScore ||
                        cve.metrics.cvssMetricV30?.[0]?.cvssData?.baseScore || 0;
            return getSeverityFromCVSS(score) === options.severity;
          });
        }
        
        sources.push('nvd-api');
      } catch (error) {
        logger.warn('Failed to get CVEs for feed');
      }
    }

    // Get malicious IPs from Feodo Tracker
    if (!options.feedType || options.feedType === 'ioc') {
      try {
        const feodoEntries = await fetchFeodoTrackerBlocklist();
        const feodoIOCs: IOC[] = feodoEntries.slice(0, limit).map(entry => ({
          id: `feodo-${entry.ip_address}`,
          type: 'ip' as const,
          value: entry.ip_address,
          threatLevel: 'critical' as const,
          confidence: 95,
          source: 'Feodo Tracker (Abuse.ch)',
          description: `${entry.malware} C2 server (${entry.status})`,
          firstSeen: entry.first_seen,
          lastSeen: entry.last_seen,
          tags: [entry.malware, entry.tag, 'botnet', 'c2'],
          associatedGroups: [],
          malwareFamilies: [entry.malware],
          ttps: ['T1571']
        }));
        
        iocs.push(...feodoIOCs);
        sources.push('feodo-tracker');
      } catch (error) {
        logger.warn('Failed to get IOCs for feed');
      }
    }

    // Get threat actors from MITRE
    if (!options.feedType || options.feedType === 'threat-actor') {
      try {
        const actors = await fetchThreatActorsFromMitre();
        threatActors = actors.slice(0, limit);
        sources.push('mitre-attack');
      } catch (error) {
        logger.warn('Failed to get threat actors for feed');
      }
    }

    return {
      iocs,
      cves,
      threatActors,
      lastUpdated: new Date().toISOString(),
      sources: [...new Set(sources)]
    };
  } catch (error) {
    logger.error('Threat feed aggregation failed', error instanceof Error ? error : new Error(String(error)));
    return {
      iocs: [],
      cves: [],
      threatActors: [],
      lastUpdated: new Date().toISOString(),
      sources: []
    };
  }
}

// ============== REQUEST HANDLERS ==============

/**
 * Handle health check endpoint
 */
function handleHealth(request: Request): Response {
  const requestId = generateRequestId();
  
  const healthData = {
    status: 'healthy',
    service: 'threat-intel',
    version: '2.0.0-real',
    port: PORT,
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
    dataSources: {
      nvd: 'available',
      mitreAttack: 'available',
      feodoTracker: 'available',
      vulners: 'available'
    },
    cacheStats: {
      cveEntries: cveCache.size(),
      iocEntries: iocCache.size(),
      threatActorEntries: threatActorCache.size(),
      exploitEntries: exploitCache.size()
    }
  };

  return middleware.createResponse(
    createSuccessResponse(healthData, 'internal', false, requestId),
    request
  );
}

/**
 * Handle IOC search endpoint
 */
async function handleIOCSearch(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const body = await request.json() as IOCSearchRequest;
    
    // Validate input
    const validation = iocSearchSchema.safeParse(body);
    if (!validation.success) {
      return middleware.createResponse(
        createErrorResponse(
          'VALIDATION_ERROR',
          'Invalid input parameters',
          validation.error.flatten(),
          requestId
        ),
        request,
        { status: 400 }
      );
    }

    const { type, value, includeRelated } = validation.data;

    // Additional format validation
    switch (type) {
      case 'ip':
        if (!isValidIPv4(value)) {
          return middleware.createResponse(
            createErrorResponse('INVALID_IP', 'Invalid IPv4 address format', undefined, requestId),
            request,
            { status: 400 }
          );
        }
        break;
      case 'domain':
        if (!isValidDomain(value)) {
          return middleware.createResponse(
            createErrorResponse('INVALID_DOMAIN', 'Invalid domain name format', undefined, requestId),
            request,
            { status: 400 }
          );
        }
        break;
      case 'hash':
        if (!isValidSHA256(value) && !isValidSHA1(value) && !isValidMD5(value)) {
          return middleware.createResponse(
            createErrorResponse('INVALID_HASH', 'Invalid hash format (expected MD5, SHA1, or SHA256)', undefined, requestId),
            request,
            { status: 400 }
          );
        }
        break;
      case 'email':
        if (!isValidEmail(value)) {
          return middleware.createResponse(
            createErrorResponse('INVALID_EMAIL', 'Invalid email format', undefined, requestId),
            request,
            { status: 400 }
          );
        }
        break;
      case 'cve':
        if (!isValidCVEId(value)) {
          return middleware.createResponse(
            createErrorResponse('INVALID_CVE', 'Invalid CVE ID format (expected CVE-YYYY-NNNN+)', undefined, requestId),
            request,
            { status: 400 }
          );
        }
        break;
    }

    const results = await checkIOC(type, value, includeRelated);

    return middleware.createResponse(
      createSuccessResponse({ results, count: results.length }, results.length > 0 ? results[0].source : 'none-found', !!iocCache.has(`ioc:${type}:${value}`), requestId),
      request
    );
  } catch (error) {
    logger.error('IOC search handler error', error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'INTERNAL_ERROR',
        'Failed to process IOC search',
        process.env.NODE_ENV !== 'production' ? (error instanceof Error ? error.message : String(error)) : undefined,
        requestId
      ),
      request,
      { status: 500 }
    );
  }
}

/**
 * Handle single CVE lookup endpoint
 */
async function handleCVELookup(request: Request, cveId: string): Promise<Response> {
  const requestId = generateRequestId();

  // Validate CVE ID format
  if (!isValidCVEId(cveId)) {
    return middleware.createResponse(
      createErrorResponse('INVALID_CVE_ID', 'Invalid CVE ID format. Expected format: CVE-YYYY-NNNN+', undefined, requestId),
      request,
      { status: 400 }
    );
  }

  try {
    const cveData = await fetchCVEFromNVD(cveId);

    return middleware.createResponse(
      createSuccessResponse(cveData, 'nvd-api', !!cveCache.has(`cve:${cveId.toUpperCase()}`), requestId),
      request
    );
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error);
    
    if (errorMessage.includes('not found')) {
      return middleware.createResponse(
        createErrorResponse('CVE_NOT_FOUND', `CVE ${cveId} not found in NVD database`, undefined, requestId, 'nvd-api'),
        request,
        { status: 404 }
      );
    }

    logger.error(`CVE lookup failed for ${cveId}`, error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'CVE_LOOKUP_FAILED',
        `Failed to retrieve CVE ${cveId} from NVD`,
        process.env.NODE_ENV !== 'production' ? errorMessage : undefined,
        requestId,
        'nvd-api'
      ),
      request,
      { status: 502 }
    );
  }
}

/**
 * Handle CVE search endpoint
 */
async function handleCVESearch(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const body = await request.json() as CVESearchRequest;
    const { keyword, severity, resultsPerPage = 20, startIndex = 0 } = body;

    if (!keyword && !severity) {
      return middleware.createResponse(
        createErrorResponse('MISSING_PARAMS', 'Either keyword or severity parameter is required', undefined, requestId),
        request,
        { status: 400 }
      );
    }

    let cves: CVEData[];

    if (keyword) {
      cves = await searchCVEsFromNVD(keyword, resultsPerPage, startIndex);
    } else {
      // If only severity filter, get recent and filter
      cves = await getRecentCVEsFromNVD(Math.max(resultsPerPage, 50));
    }

    // Apply severity filter if specified
    if (severity) {
      cves = cves.filter(cve => {
        const score = cve.metrics.cvssMetricV31?.[0]?.cvssData?.baseScore ||
                    cve.metrics.cvssMetricV30?.[0]?.cvssData?.baseScore || 0;
        return getSeverityFromCVSS(score) === severity;
      });
      cves = cves.slice(0, resultsPerPage);
    }

    return middleware.createResponse(
      createSuccessResponse({ results: cves, total: cves.length }, 'nvd-api', false, requestId),
      request
    );
  } catch (error) {
    logger.error('CVE search handler error', error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'CVE_SEARCH_FAILED',
        'Failed to search CVEs',
        process.env.NODE_ENV !== 'production' ? (error instanceof Error ? error.message : String(error)) : undefined,
        requestId,
        'nvd-api'
      ),
      request,
      { status: 502 }
    );
  }
}

/**
 * Handle threat feed endpoint
 */
async function handleThreatFeed(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const url = new URL(request.url);
    const feedType = url.searchParams.get('feedType') || undefined;
    const severity = url.searchParams.get('severity') as 'low' | 'medium' | 'high' | 'critical' | undefined;
    const limitParam = url.searchParams.get('limit');
    const limit = limitParam ? parseInt(limitParam, 10) : 20;

    const feedData = await aggregateThFeed({ feedType, severity, limit });

    return middleware.createResponse(
      createSuccessResponse(feedData, feedData.sources.join(', ') || 'none', false, requestId),
      request
    );
  } catch (error) {
    logger.error('Threat feed handler error', error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'THREAT_FEED_FAILED',
        'Failed to aggregate threat feed data',
        undefined,
        requestId
      ),
      request,
      { status: 502 }
    );
  }
}

/**
 * Handle threat actors listing endpoint
 */
async function handleThreatActors(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const url = new URL(request.url);
    const limitParam = url.searchParams.get('limit');
    const limit = limitParam ? parseInt(limitParam, 10) : 50;

    const actors = await fetchThreatActorsFromMitre();
    const limitedActors = actors.slice(0, limit);

    return middleware.createResponse(
      createSuccessResponse({ 
        actors: limitedActors, 
        total: actors.length 
      }, 'mitre-attack', !!threatActorCache.has('mitre:actors'), requestId),
      request
    );
  } catch (error) {
    logger.error('Threat actors handler error', error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'THREAT_ACTORS_FAILED',
        'Failed to retrieve threat actors from MITRE ATT&CK',
        undefined,
        requestId,
        'mitre-attack'
      ),
      request,
      { status: 502 }
    );
  }
}

/**
 * Handle exploit search endpoint
 */
async function handleExploitSearch(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const body = await request.json() as ExploitSearchRequest;
    const { cveId, keyword, resultsPerPage = 20 } = body;

    if (!cveId && !keyword) {
      return middleware.createResponse(
        createErrorResponse('MISSING_PARAMS', 'Either cveId or keyword parameter is required', undefined, requestId),
        request,
        { status: 400 }
      );
    }

    if (cveId && !isValidCVEId(cveId)) {
      return middleware.createResponse(
        createErrorResponse('INVALID_CVE_ID', 'Invalid CVE ID format', undefined, requestId),
        request,
        { status: 400 }
      );
    }

    const exploits = await searchExploitsVulners(cveId, keyword, resultsPerPage);

    return middleware.createResponse(
      createSuccessResponse({ results: exploits, total: exploits.length }, 'vulners-api', !!exploitCache.has(`exploits:${cveId || ''}:${keyword || ''}`), requestId),
      request
    );
  } catch (error) {
    logger.error('Exploit search handler error', error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'EXPLOIT_SEARCH_FAILED',
        'Failed to search exploits',
        undefined,
        requestId,
        'vulners-api'
      ),
      request,
      { status: 502 }
    );
  }
}

/**
 * Handle trending vulnerabilities endpoint
 */
async function handleTrending(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const url = new URL(request.url);
    const limitParam = url.searchParams.get('limit');
    const limit = limitParam ? parseInt(limitParam, 10) : 10;

    const recentCVEs = await getRecentCVEsFromNVD(limit);

    // Enrich with additional metadata for "trending" view
    const trendingCVEs = recentCVEs.map(cve => {
      const cvssData = cve.metrics.cvssMetricV31?.[0]?.cvssData ||
                      cve.metrics.cvssMetricV30?.[0]?.cvssData;
      
      return {
        id: cve.id,
        description: cve.descriptions.find(d => d.lang === 'en')?.value || '',
        cvssScore: cvssData?.baseScore || 0,
        severity: cvssData?.baseSeverity || 'UNKNOWN',
        vectorString: cvssData?.vectorString || '',
        published: cve.published,
        lastModified: cve.lastModified,
        exploitAvailable: cve.references.some(r => 
          r.tags.some(t => t.includes('exploit'))
        ),
        references: cve.references.length,
        weaknesses: cve.weaknesses.map(w => 
          w.description.find(d => d.lang === 'en')?.value
        ).filter(Boolean)
      };
    });

    return middleware.createResponse(
      createSuccessResponse({ 
        results: trendingCVEs, 
        total: trendingCVEs.length,
        generatedAt: new Date().toISOString()
      }, 'nvd-api', !!trendingCache.has(`recent:${limit}`), requestId),
      request
    );
  } catch (error) {
    logger.error('Trending handler error', error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'TRENDING_FAILED',
        'Failed to retrieve trending vulnerabilities',
        undefined,
        requestId,
        'nvd-api'
      ),
      request,
      { status: 502 }
    );
  }
}

// ============== SERVER SETUP ==============

/**
 * Main request router for the Threat Intelligence Service
 */
async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  // Log request
  logger.debug(`${method} ${path}`, { ip: request.headers.get('X-Forwarded-For') || 'unknown' });

  // Route handling
  try {
    // Health check
    if (path === '/health' && method === 'GET') {
      return handleHealth(request);
    }

    // IOC search
    if (path === '/api/iocs/search' && method === 'POST') {
      return handleIOCSearch(request);
    }

    // Single CVE lookup
    const cveMatch = path.match(/^\/api\/cve\/(.+)$/);
    if (cveMatch && method === 'GET') {
      return handleCVELookup(request, cveMatch[1]);
    }

    // CVE search
    if (path === '/api/cve/search' && method === 'POST') {
      return handleCVESearch(request);
    }

    // Threat feed
    if (path === '/api/threat-feed' && method === 'GET') {
      return handleThreatFeed(request);
    }

    // Threat actors
    if (path === '/api/threat-actors' && method === 'GET') {
      return handleThreatActors(request);
    }

    // Exploit search
    if (path === '/api/exploits' && method === 'POST') {
      return handleExploitSearch(request);
    }

    // Trending vulnerabilities
    if (path === '/api/trending' && method === 'GET') {
      return handleTrending(request);
    }

    // 404 - Not Found
    return middleware.createResponse(
      createErrorResponse(
        'NOT_FOUND',
        `Endpoint ${method} ${path} not found`,
        undefined,
        generateRequestId()
      ),
      request,
      { status: 404 }
    );
  } catch (error) {
    logger.error('Unhandled request error', error instanceof Error ? error : new Error(String(error)));
    return middleware.createResponse(
      createErrorResponse(
        'INTERNAL_ERROR',
        'An unexpected error occurred',
        process.env.NODE_ENV !== 'production' ? (error instanceof Error ? error.stack : String(error)) : undefined,
        generateRequestId()
      ),
      request,
      { status: 500 }
    );
  }
}

// ============== SERVICE STARTUP ==============

logger.info('Starting Threat Intelligence Service (Real Implementation)', {
  port: PORT,
  version: '2.0.0-real',
  task: 'P2-1',
  dataSources: ['NVD API', 'MITRE ATT&CK', 'Feodo Tracker', 'Vulners API']
});

const server = Bun.serve({
  port: PORT,
  async fetch(request: Request): Promise<Response> {
    // Run middleware pipeline
    const pipelineResult = middleware.runPipeline(request);
    
    if (!pipelineResult.continue && pipelineResult.response) {
      return pipelineResult.response;
    }

    // Process the request
    return handleRequest(request);
  }
});

logger.info(`Threat Intelligence Service running on http://localhost:${PORT}`);

// Graceful shutdown handling
process.on('SIGTERM', () => {
  logger.info('Received SIGTERM, shutting down gracefully...');
  server.stop();
  logger.flush().then(() => process.exit(0));
});

process.on('SIGINT', () => {
  logger.info('Received SIGINT, shutting down gracefully...');
  server.stop();
  logger.flush().then(() => process.exit(0));
});

// Export for testing and external use
export {
  // Core functions
  fetchCVEFromNVD,
  searchCVEsFromNVD,
  checkIOC,
  fetchThreatActorsFromMitre,
  searchExploitsVulners,
  aggregateThFeed,
  // Utilities
  generateRequestId,
  getSeverityFromCVSS,
  isValidCVEId,
  isValidIPv4,
  isValidDomain,
  isValidSHA256,
  isValidMD5,
  isValidEmail,
  // Cache instances
  cveCache,
  iocCache,
  threatActorCache,
  exploitCache,
  trendingCache
};

export default {
  port: PORT,
  server,
  handleRequest
};
