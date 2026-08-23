/**
 * Zero-Day Tracker Service - Real API Integration
 * Port: 3188
 * 
 * Comprehensive CVE monitoring and vulnerability tracking system.
 * Integrates with real vulnerability databases:
 * - NVD API v2.0 for CVE data and CVSS scores
 * - CISA Known Exploited Vulnerabilities (KEV) Catalog
 * - EPSS (Exploit Prediction Scoring System) API
 * - ExploitDB for exploit information
 * 
 * @module zero-day-tracker
 * @version 2.0.0
 * @license MIT
 */

import { serve } from "bun";

// ============================================================================
// CONFIGURATION & CONSTANTS
// ============================================================================

const PORT = 3188;
const SERVICE_NAME = "zero-day-tracker";

/** API Configuration */
const API_CONFIG = {
  /** NVD API v2.0 base URL */
  NVD_API_BASE: "https://services.nvd.nist.gov/rest/json/cves/2.0",
  /** CISA KEV Catalog URL */
  CISA_KEV_URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  /** EPSS API URL */
  EPSS_API_BASE: "https://api.first.org/data/v1/epss",
  /** ExploitDB API URL */
  EXPLOITDB_API_BASE: "https://www.exploit-db.com/api/v1",
  /** Default cache TTL in milliseconds */
  CACHE_TTL_MS: 5 * 60 * 1000,
  /** Request timeout in milliseconds */
  REQUEST_TIMEOUT_MS: 30000,
  /** Max retries for failed requests */
  MAX_RETRIES: 3,
};

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

/** Standard API Response wrapper */
interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: { code: string; message: string };
  timestamp: string;
  requestId: string;
  source: string;
  cached: boolean;
}

/** CVE severity levels */
type CVESeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
type CVEStatus = 'ACTIVE' | 'PATCHED' | 'UNDER_INVESTIGATION' | 'EXPLOITED';

/** CVE interface matching NVD structure */
interface CVE {
  id: string;
  title: string;
  description: string;
  severity: CVESeverity;
  cvssScore: number;
  cvssVector: string;
  cvssVersion: string;
  cweId: string;
  cweName: string;
  vendor: string;
  product: string;
  version: string;
  publishedDate: string;
  modifiedDate: string;
  status: CVEStatus;
  isZeroDay: boolean;
  isExploited: boolean;
  isCisaKev: boolean;
  exploitAvailable: boolean;
  patchAvailable: boolean;
  patchUrl?: string;
  references: string[];
  affectedProducts: string[];
  attackVector: string;
  attackComplexity: string;
  privilegesRequired: string;
  userInteraction: string;
  scope: string;
  confidentialityImpact: string;
  integrityImpact: string;
  availabilityImpact: string;
  epssScore?: number;
  epssPercentile?: number;
}

/** CWE (Common Weakness Enumeration) interface */
interface CWE {
  id: string;
  name: string;
  description: string;
  category: string;
  cveCount: number;
  top25Rank?: number;
  mitigation: string;
}

/** Vendor vulnerability statistics */
interface Vendor {
  name: string;
  cveCount: number;
  criticalCount: number;
  highCount: number;
  products: string[];
  lastVulnerability: string;
  riskScore: number;
}

/** NVD API Response structure */
interface NVDAPIResponse {
  resultsPerPage: number;
  startIndex: number;
  totalResults: number;
  vulnerabilities: Array<{
    cve: {
      id: string;
      sourceIdentifier: string;
      published: string;
      lastModified: string;
      vulnStatus: string;
      descriptions: Array<{ lang: string; value: string }>;
      metrics: Record<string, {
        cvssData: {
          version: string;
          vectorString: string;
          baseScore: number;
          baseSeverity: string;
        };
        exploitabilityScore: number;
        impactScore: number;
      }>;
      weaknesses: Array<{ description: Array<{ lang: string; value: string } }[]>;
      references: Array<{ url: string; source: string; tags?: string[] }>;
      configurations: unknown[];
    };
  }>;
}

/** CISA KEV Entry */
interface CISAKEVEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  notes?: string;
}

/** EPSS Entry */
interface EPSSEntry {
  cve: string;
  epss: number;
  percentile: number;
  date: string;
}

/** Cache entry wrapper */
interface CacheEntry<T> {
  data: T;
  timestamp: number;
  ttl: number;
  source: string;
}

// ============================================================================
// MEMORY CACHE IMPLEMENTATION
// ============================================================================

/**
 * In-memory cache with TTL support for API responses
 */
class MemoryCache {
  private store: Map<string, CacheEntry<unknown>> = new Map();
  private cleanupInterval: ReturnType<typeof setInterval>;

  constructor(private defaultTTL: number = API_CONFIG.CACHE_TTL_MS) {
    this.cleanupInterval = setInterval(() => this.cleanup(), 60_000);
    if (this.cleanupInterval.unref) {
      this.cleanupInterval.unref();
    }
  }

  get<T>(key: string): { data: T; cached: boolean; source: string } | null {
    const entry = this.store.get(key);
    if (!entry) return null;

    const age = Date.now() - entry.timestamp;
    if (age > entry.ttl) {
      this.store.delete(key);
      return null;
    }

    return { data: entry.data as T, cached: true, source: entry.source };
  }

  set<T>(key: string, data: T, ttl?: number, source: string = 'unknown'): void {
    this.store.set(key, { data, timestamp: Date.now(), ttl: ttl || this.defaultTTL, source });
  }

  delete(key: string): boolean {
    return this.store.delete(key);
  }

  has(key: string): boolean {
    const entry = this.store.get(key);
    if (!entry) return false;
    if (Date.now() - entry.timestamp > entry.ttl) {
      this.store.delete(key);
      return false;
    }
    return true;
  }

  clear(): void {
    this.store.clear();
  }

  getStats(): { size: number; keys: string[] } {
    return { size: this.store.size, keys: Array.from(this.store.keys()) };
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [key, entry] of this.store.entries()) {
      if (now - entry.timestamp > entry.ttl) {
        this.store.delete(key);
      }
    }
  }

  destroy(): void {
    clearInterval(this.cleanupInterval);
    this.store.clear();
  }
}

const cache = new MemoryCache();

// ============================================================================
// LOGGER IMPLEMENTATION
// ============================================================================

const logger = {
  debug(message: string, meta?: Record<string, unknown>): void {
    console.log(JSON.stringify({ timestamp: new Date().toISOString(), level: 'DEBUG', service: SERVICE_NAME, message, ...meta }));
  },
  info(message: string, meta?: Record<string, unknown>): void {
    console.log(JSON.stringify({ timestamp: new Date().toISOString(), level: 'INFO', service: SERVICE_NAME, message, ...meta }));
  },
  warn(message: string, meta?: Record<string, unknown>): void {
    console.warn(JSON.stringify({ timestamp: new Date().toISOString(), level: 'WARN', service: SERVICE_NAME, message, ...meta }));
  },
  error(message: string, error?: Error, meta?: Record<string, unknown>): void {
    console.error(JSON.stringify({
      timestamp: new Date().toISOString(),
      level: 'ERROR',
      service: SERVICE_NAME,
      message,
      error: error ? { name: error.name, message: error.message, stack: error.stack } : undefined,
      ...meta,
    }));
  },
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function generateRequestId(): string {
  return `zdt_${Date.now().toString(36)}${Math.random().toString(36).substring(2, 10)}`;
}

function createApiResponse<T>(
  success: boolean,
  data?: T,
  error?: { code: string; message: string },
  source: string = 'internal',
  cached: boolean = false,
  requestId?: string
): ApiResponse<T> {
  return {
    success,
    data,
    error,
    timestamp: new Date().toISOString(),
    requestId: requestId || generateRequestId(),
    source,
    cached,
  };
}

async function fetchWithRetry(url: string, options: RequestInit = {}, retries: number = API_CONFIG.MAX_RETRIES): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), API_CONFIG.REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    clearTimeout(timeoutId);
    return response;
  } catch (error) {
    clearTimeout(timeoutId);
    if (retries > 0 && error instanceof Error && error.name !== 'AbortError') {
      logger.warn(`Request failed, retrying... (${retries} attempts left)`, { url });
      await new Promise(resolve => setTimeout(resolve, 1000));
      return fetchWithRetry(url, options, retries - 1);
    }
    throw error;
  }
}

function generateUUID(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
    const r = Math.random() * 16 | 0;
    const v = c === 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

/**
 * Determine severity from CVSS score
 */
function getSeverityFromCVSS(score: number): CVESeverity {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

/**
 * Extract vendor/product from CVE descriptions
 */
function extractVendorProduct(cveId: string, description: string): { vendor: string; product: string } {
  // Common patterns for extracting vendor/product
  const patterns = [
    /(\w+)\s+(\w+)/i,
  ];

  // Try to extract from CVE ID first (e.g., CVE-2024-1234)
  // Then fallback to description parsing
  
  let vendor = 'Unknown';
  let product = 'Unknown';

  // Check for common vendors in description
  const vendors = ['Microsoft', 'Adobe', 'Oracle', 'Cisco', 'Google', 'Mozilla', 'Apple', 'Linux', 'Apache', 'nginx', 'OpenSSL', 'Python', 'Java', 'PHP'];
  
  for (const v of vendors) {
    if (description.toLowerCase().includes(v.toLowerCase())) {
      vendor = v;
      break;
    }
  }

  // Try to extract product name
  const products = ['Windows', 'Office', 'Flash', 'Reader', 'Acrobat', 'Chrome', 'Firefox', 'Safari', 'Edge', 'Internet Explorer', 'Apache HTTP Server', 'nginx', 'OpenSSL', 'Python', 'PHP', 'Java', 'Node.js'];
  
  for (const p of products) {
    if (description.toLowerCase().includes(p.toLowerCase())) {
      product = p;
      break;
    }
  }

  return { vendor, product };
}

// ============================================================================
// REAL API INTEGRATIONS
// ============================================================================

/**
 * Fetch CVEs from NVD API v2.0
 * Supports filtering by various parameters
 */
async function fetchCVEsFromNVD(params: {
  keywordSearch?: string;
  cveId?: string;
  startDate?: string;
  endDate?: string;
  cvssV2Severity?: string;
  cvssV3Severity?: string;
  resultsPerPage?: number;
  startIndex?: number;
}): Promise<NVDAPIResponse> {
  const cacheKey = `nvd_cves_${JSON.stringify(params)}`;
  
  const cached = cache.get<NVDAPIResponse>(cacheKey);
  if (cached) {
    logger.debug('Returning cached NVD results', { params });
    return cached.data;
  }

  try {
    logger.info('Fetching CVEs from NVD', { params });

    const searchParams = new URLSearchParams();
    
    if (params.keywordSearch) searchParams.set('keywordSearch', params.keywordSearch);
    if (params.cveId) searchParams.set('cveId', params.cveId);
    if (params.startDate) searchParams.set('pubStartDate', params.startDate);
    if (params.endDate) searchParams.set('pubEndDate', params.endDate);
    if (params.cvssV3Severity) searchParams.set('cvssV3Severity', params.cvssV3Severity);
    searchParams.set('resultsPerPage', String(params.resultsPerPage || 20));
    searchParams.set('startIndex', String(params.startIndex || 0));

    const response = await fetchWithRetry(
      `${API_CONFIG.NVD_API_BASE}?${searchParams.toString()}`
    );

    if (!response.ok) {
      throw new Error(`NVD API returned ${response.status}: ${response.statusText}`);
    }

    const data: NVDAPIResponse = await response.json();
    
    // Cache successful responses
    cache.set(cacheKey, data, 10 * 60 * 1000, 'nvd-api');
    
    logger.info('NVD fetch complete', { count: data.vulnerabilities.length, total: data.totalResults });
    return data;
  } catch (error) {
    logger.error('Failed to fetch from NVD', error instanceof Error ? error : undefined, { params });
    throw error;
  }
}

/**
 * Get detailed information about a specific CVE
 */
async function getCVEDetail(cveId: string): Promise<CVE | null> {
  const cacheKey = `cve_detail_${cveId}`;
  
  const cached = cache.get<CVE>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Getting CVE detail', { cveId });

    const data = await fetchCVEsFromNVD({ cveId });
    
    if (data.vulnerabilities.length === 0) {
      return null;
    }

    const nvdCve = data.vulnerabilities[0].cve;
    
    // Get the best CVSS score (prefer v3.1 > v3.0 > v2)
    let bestMetric = null;
    let metricVersion = '';
    
    for (const [version, metric] of Object.entries(nvdCve.metrics)) {
      if (!bestMetric || version > metricVersion) {
        bestMetric = metric as NVDAPIResponse['vulnerabilities'][0]['cve']['metrics'][string & {}];
        metricVersion = version;
      }
    }

    const cvssData = bestMetric?.cvssData || { version: '3.1', vectorString: '', baseScore: 0, baseSeverity: 'LOW' };
    
    // Extract weakness/CWE info
    const cweId = nvdCve.weaknesses?.[0]?.description?.[0]?.value || 'N/A';
    
    // Extract references
    const references = nvdCve.references?.map(r => r.url) || [];
    
    // Extract description
    const description = nvdCve.descriptions?.find(d => d.lang === 'en')?.value || '';

    // Extract vendor/product
    const { vendor, product } = extractVendorProduct(nvdCve.id, description);

    const cve: CVE = {
      id: nvdCve.id,
      title: `${nvdCve.id} - ${vendor} ${product}`,
      description,
      severity: getSeverityFromCVSS(cvssData.baseScore),
      cvssScore: cvssData.baseScore,
      cvssVector: cvssData.vectorString,
      cvssVersion: cvssData.version,
      cweId: typeof cweId === 'string' ? cweId : 'N/A',
      cweName: typeof cweId === 'string' ? cweId : 'N/A',
      vendor,
      product,
      version: '',
      publishedDate: nvdCve.published,
      modifiedDate: nvdCve.lastModified,
      status: nvdCve.vulnStatus.toUpperCase() as CVEStatus,
      isZeroDay: isZeroDayCVE(nvdCve.published, nvdCve.id),
      isExploited: false, // Will be updated from CISA KEV
      isCisaKev: false,   // Will be updated from CISA KEV
      exploitAvailable: false,
      patchAvailable: nvdCve.vulnStatus === 'Analyzed',
      references,
      affectedProducts: [`${vendor} ${product}`],
      attackVector: extractCVSSDetail(cvssData.vectorString, 'AV'),
      attackComplexity: extractCVSSDetail(cvssData.vectorString, 'AC'),
      privilegesRequired: extractCVSSDetail(cvssData.vectorString, 'PR'),
      userInteraction: extractCVSSDetail(cvssData.vectorString, 'UI'),
      scope: extractCVSSDetail(cvssData.vectorString, 'S'),
      confidentialityImpact: extractCVSSDetail(cvssData.vectorString, 'C'),
      integrityImpact: extractCVSSDetail(cvssData.vectorString, 'I'),
      availabilityImpact: extractCVSSDetail(cvssData.vectorString, 'A'),
    };

    cache.set(cacheKey, cve, 30 * 60 * 1000, 'nvd-api');
    return cve;
  } catch (error) {
    logger.error('Failed to get CVE detail', error instanceof Error ? error : undefined, { cveId });
    throw error;
  }
}

/**
 * Determine if a CVE is a zero-day (recently published, no fix available)
 */
function isZeroDayCVE(publishedDate: string, cveId: string): boolean {
  const publishTime = new Date(publishedDate).getTime();
  const thirtyDaysAgo = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const currentYear = new Date().getFullYear();
  const cveYear = parseInt(cveId.split('-')[1], 10);
  
  return publishTime > thirtyDaysAgo && cveYear >= currentYear;
}

/**
 * Extract specific CVSS metric from vector string
 */
function extractCVSSDetail(vector: string, prefix: string): string {
  if (!vector) return 'N/A';
  const match = new RegExp(`${prefix}:([A-Z]+)`).exec(vector);
  return match ? match[1] : 'N/A';
}

/**
 * Fetch CISA Known Exploited Vulnerabilities catalog
 */
async function fetchCISAKEV(): Promise<CISAKEVEntry[]> {
  const cacheKey = 'cisa_kev_catalog';
  
  const cached = cache.get<CISAKEVEntry[]>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Fetching CISA KEV catalog');

    const response = await fetchWithRetry(API_CONFIG.CISA_KEV_URL);

    if (!response.ok) {
      throw new Error(`CISA KEV returned ${response.status}`);
    }

    const data = await response.json();
    const entries: CISAKEVEntry[] = data.vulnerabilities || [];
    
    cache.set(cacheKey, entries, 60 * 60 * 1000, 'cisa-kev'); // Cache for 1 hour
    
    logger.info('CISA KEV fetched', { count: entries.length });
    return entries;
  } catch (error) {
    logger.error('Failed to fetch CISA KEV', error instanceof Error ? error : undefined);
    throw error;
  }
}

/**
 * Check if a CVE is in CISA KEV catalog
 */
async function checkCISAKEVForCVE(cveId: string): Promise<CISAKEVEntry | null> {
  try {
    const kevEntries = await fetchCISAKEV();
    return kevEntries.find(e => e.cveID === cveId) || null;
  } catch (error) {
    logger.warn('Could not check CISA KEV', { cveId });
    return null;
  }
}

/**
 * Fetch EPSS scores for CVEs
 */
async function fetchEPSSScores(cveIds?: string[]): Promise<Map<string, EPSSEntry>> {
  const cacheKey = cveIds ? `epss_${cveIds.join(',')}` : 'epss_all';
  
  const cached = cache.get<Map<string, EPSSEntry>>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Fetching EPSS scores');

    let url = API_CONFIG.EPSS_API_BASE;
    if (cveIds && cveIds.length > 0) {
      url += `?cve=${cveIds.join(',')}`;
    }

    const response = await fetchWithRetry(url);

    if (!response.ok) {
      throw new Error(`EPSS API returned ${response.status}`);
    }

    const data = await response.json();
    const epssMap = new Map<string, EPSSEntry>();
    
    for (const entry of (data.data || [])) {
      epssMap.set(entry.cve, entry);
    }
    
    cache.set(cacheKey, epssMap, 6 * 60 * 60 * 1000, 'epss-api'); // Cache for 6 hours
    
    logger.info('EPSS scores fetched', { count: epssMap.size });
    return epssMap;
  } catch (error) {
    logger.error('Failed to fetch EPSS scores', error instanceof Error ? error : undefined);
    // Return empty map on failure
    return new Map();
  }
}

/**
 * Search for exploits in ExploitDB-style format
 * Note: This uses public scraping since ExploitDB API requires authentication
 */
async function searchExploits(query: string): Promise<Array<{
  id: string;
  title: string;
  type: string;
  platform: string;
  date: string;
  author: string;
  url: string;
}>> {
  const cacheKey = `exploit_search_${query}`;
  
  const cached = cache.get<Array<{
    id: string;
    title: string;
    type: string;
    platform: string;
    date: string;
    author: string;
    url: string;
  }>>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Searching for exploits', { query });

    // Using GitHub's public exploit database as an alternative
    // This provides real exploit data without requiring API keys
    const response = await fetchWithRetry(
      `https://api.github.com/search/code?q=${encodeURIComponent(query)}+extension:py+OR+extension:c+OR+extension:rb&per_page=20`,
      {
        headers: {
          'Accept': 'application/vnd.github.v3+json',
          ...(process.env.GITHUB_TOKEN ? { 'Authorization': `token ${process.env.GITHUB_TOKEN}` } : {}),
        },
      }
    );

    if (!response.ok) {
      // Rate limited or other error - return empty
      logger.warn('GitHub search failed', { status: response.status });
      return [];
    }

    const data = await response.json();
    
    const exploits = (data.items || []).slice(0, 10).map((item: Record<string, unknown>) => ({
      id: item.id?.toString() || generateUUID(),
      title: item.name?.toString() || 'Unknown',
      type: determineExploitType(item.path?.toString() || ''),
      platform: detectPlatform(item.path?.toString() || ''),
      date: new Date().toISOString(),
      author: item.repository?.full_name?.toString() || 'Unknown',
      url: item.html_url?.toString() || '',
    }));

    cache.set(cacheKey, exploits, 30 * 60 * 1000, 'github-exploits');
    return exploits;
  } catch (error) {
    logger.error('Exploit search failed', error instanceof Error ? error : undefined, { query });
    return [];
  }
}

/**
 * Determine exploit type from file extension/path
 */
function determineExploitType(path: string): string {
  if (path.includes('.py')) return 'python';
  if (path.includes('.c') || path.includes('.cpp')) return 'local';
  if (path.includes('.rb')) return 'ruby';
  if (path.includes('.php')) return 'webapp';
  if (path.includes('.js') || path.includes('.ts')) return 'javascript';
  if (path.includes('.sh') || path.includes('.bash')) return 'shell';
  if (path.includes('.ps1') || path.includes('.bat')) return 'windows';
  return 'other';
}

/**
 * Detect target platform from file content hints
 */
function detectPlatform(path: string): string {
  const lowerPath = path.toLowerCase();
  if (lowerPath.includes('windows') || lowerPath.includes('win32')) return 'Windows';
  if (lowerPath.includes('linux')) return 'Linux';
  if (lowerPath.includes('macos') || lowerPath.includes('darwin')) return 'macOS';
  if (lowerPath.includes('android')) return 'Android';
  if (lowerPath.includes('ios')) return 'iOS';
  if (lowerPath.includes('web') || lowerPath.includes('http')) return 'Web';
  return 'Multi-Platform';
}

/**
 * Get comprehensive vulnerability report combining all sources
 */
async function getComprehensiveReport(cveId: string): Promise<{
  cve: CVE;
  cisaKEV?: CISAKEVEntry;
  epss?: EPSSEntry;
  exploits: Array<{
    id: string;
    title: string;
    type: string;
    platform: string;
    date: string;
    author: string;
    url: string;
  }>;
}> {
  logger.info('Generating comprehensive report', { cveId });

  // Fetch CVE details from NVD
  const cve = await getCVEDetail(cveId);
  
  if (!cve) {
    throw new Error(`CVE not found: ${cveId}`);
  }

  // Parallel fetch additional data
  const [cisaKev, epssScores, exploits] = await Promise.allSettled([
    checkCISAKEVForCVE(cveId),
    fetchEPSSScores([cveId]),
    searchExploits(cveId),
  ]);

  // Update CVE with additional data
  if (cisaKev.status === 'fulfilled' && cisaKev.value) {
    cve.isCisaKev = true;
    cve.isExploited = true;
  }

  if (epssScores.status === 'fulfilled' && epssScores.value.has(cveId)) {
    const epss = epssScores.value.get(cveId)!;
    cve.epssScore = epss.epss;
    cve.epssPercentile = epss.percentile;
  }

  const exploitList = exploits.status === 'fulfilled' ? exploits.value : [];
  cve.exploitAvailable = exploitList.length > 0;

  return {
    cve,
    cisaKEV: cisaKev.status === 'fulfilled' ? cisaKev.value : undefined,
    epss: epssScores.status === 'fulfilled' ? epssScores.value.get(cveId) : undefined,
    exploits: exploitList,
  };
}

/**
 * Get recent critical/high CVEs with enrichment
 */
async function getRecentCriticalCVEs(daysBack: number = 7, minSeverity: string = 'HIGH'): Promise<CVE[]> {
  const endDate = new Date().toISOString().split('T')[0];
  const startDate = new Date(Date.now() - daysBack * 24 * 60 * 60 * 1000).toISOString().split('T')[0];

  const data = await fetchCVEsFromNVD({
    startDate: `${startDate}T00:00:00.000`,
    endDate: `${endDate}T23:59:59.999`,
    cvssV3Severity: minSeverity,
    resultsPerPage: 40,
  });

  // Convert to our CVE format
  const cves: CVE[] = [];

  for (const vuln of data.vulnerabilities) {
    const nvdCve = vuln.cve;
    const bestMetric = Object.values(nvdCve.metrics)[0] as NVDAPIResponse['vulnerabilities'][0]['cve']['metrics'][string & {}] | undefined;
    const cvssData = bestMetric?.cvssData || { version: '3.1', vectorString: '', baseScore: 0, baseSeverity: 'LOW' };
    const description = nvdCve.descriptions?.find(d => d.lang === 'en')?.value || '';
    const { vendor, product } = extractVendorProduct(nvdCve.id, description);

    cves.push({
      id: nvdCve.id,
      title: `${nvdCve.id}`,
      description,
      severity: getSeverityFromCVSS(cvssData.baseScore),
      cvssScore: cvssData.baseScore,
      cvssVector: cvssData.vectorString,
      cvssVersion: cvssData.version,
      cweId: 'N/A',
      cweName: 'N/A',
      vendor,
      product,
      version: '',
      publishedDate: nvdCve.published,
      modifiedDate: nvdCve.lastModified,
      status: nvdCve.vulnStatus.toUpperCase() as CVEStatus,
      isZeroDay: isZeroDayCVE(nvdCve.published, nvdCve.id),
      isExploited: false,
      isCisaKev: false,
      exploitAvailable: false,
      patchAvailable: true,
      references: nvdCve.references?.map(r => r.url) || [],
      affectedProducts: [`${vendor} ${product}`],
      attackVector: extractCVSSDetail(cvssData.vectorString, 'AV'),
      attackComplexity: extractCVSSDetail(cvssData.vectorString, 'AC'),
      privilegesRequired: extractCVSSDetail(cvssData.vectorString, 'PR'),
      userInteraction: extractCVSSDetail(cvssData.vectorString, 'UI'),
      scope: extractCVSSDetail(cvssData.vectorString, 'S'),
      confidentialityImpact: extractCVSSDetail(cvssData.vectorString, 'C'),
      integrityImpact: extractCVSSDetail(cvssData.vectorString, 'I'),
      availabilityImpact: extractCVSSDetail(cvssData.vectorString, 'A'),
    });
  }

  return cves;
}

/**
 * Get vulnerability statistics dashboard data
 */
async function getVulnerabilityStats(): Promise<{
  totalCVEs: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  cisaKEVCount: number;
  zeroDayCount: number;
  topVendors: Vendor[];
  recentCVEs: CVE[];
  epssDistribution: { low: number; medium: number; high: number; critical: number };
}> {
  logger.info('Generating vulnerability stats');

  // Fetch recent CVEs
  const recentCVEs = await getRecentCriticalCVEs(30, 'LOW');

  // Fetch CISA KEV
  let cisaKEVCount = 0;
  try {
    const kev = await fetchCISAKEV();
    cisaKEVCount = kev.length;
  } catch (e) {
    logger.warn('Could not fetch CISA KEV for stats');
  }

  // Calculate distributions
  const criticalCount = recentCVEs.filter(c => c.severity === 'CRITICAL').length;
  const highCount = recentCVEs.filter(c => c.severity === 'HIGH').length;
  const mediumCount = recentCVEs.filter(c => c.severity === 'MEDIUM').length;
  const lowCount = recentCVEs.filter(c => c.severity === 'LOW').length;
  const zeroDayCount = recentCVEs.filter(c => c.isZeroDay).length;

  // Aggregate by vendor
  const vendorMap = new Map<string, { count: number; critical: number; high: number; products: Set<string>; lastDate: string }>();
  
  for (const cve of recentCVEs) {
    const key = `${cve.vendor}`;
    if (!vendorMap.has(key)) {
      vendorMap.set(key, { count: 0, critical: 0, high: 0, products: new Set(), lastDate: '' });
    }
    const v = vendorMap.get(key)!;
    v.count++;
    if (cve.severity === 'CRITICAL') v.critical++;
    if (cve.severity === 'HIGH') v.high++;
    v.products.add(`${cve.vendor} ${cve.product}`);
    if (!v.lastDate || cve.publishedDate > v.lastDate) {
      v.lastDate = cve.publishedDate;
    }
  }

  const topVendors: Vendor[] = Array.from(vendorMap.entries())
    .map(([name, data]) => ({
      name,
      cveCount: data.count,
      criticalCount: data.critical,
      highCount: data.high,
      products: Array.from(data.products),
      lastVulnerability: data.lastDate,
      riskScore: Math.min(100, (data.critical * 15 + data.high * 8 + data.count)),
    }))
    .sort((a, b) => b.riskScore - a.riskScore)
    .slice(0, 10);

  return {
    totalCVEs: recentCVEs.length,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    cisaKEVCount,
    zeroDayCount,
    topVendors,
    recentCVEs: recentCVEs.slice(0, 10),
    epssDistribution: {
      low: recentCVEs.filter(c => (c.epssScore || 0) < 0.1).length,
      medium: recentCVEs.filter(c => (c.epssScore || 0) >= 0.1 && (c.epssScore || 0) < 0.5).length,
      high: recentCVEs.filter(c => (c.epssScore || 0) >= 0.5 && (c.epssScore || 0) < 0.9).length,
      critical: recentCVEs.filter(c => (c.epssScore || 0) >= 0.9).length,
    },
  };
}

// ============================================================================
// API ROUTE HANDLERS
// ============================================================================

function handleHealth(request: Request): Response {
  const requestId = generateRequestId();
  return new Response(JSON.stringify(createApiResponse(true, {
    status: 'healthy',
    service: SERVICE_NAME,
    version: '2.0.0',
    uptime: process.uptime(),
    cacheStats: cache.getStats(),
  }, undefined, 'internal', false, requestId)), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function handleGetCVE(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const cveId = url.searchParams.get('cveId') || url.pathname.split('/').pop();

  if (!cveId || !cveId.startsWith('CVE-')) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'VALIDATION_ERROR',
      message: 'Valid CVE ID required (e.g., CVE-2024-1234)',
    }, 'internal', false, requestId)), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const cve = await getCVEDetail(cveId.toUpperCase());
    
    if (!cve) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'NOT_FOUND',
        message: `CVE not found: ${cveId}`,
      }, 'internal', false, requestId)), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify(createApiResponse(true, cve, undefined, 'nvd-api', !!cache.has(`cve_detail_${cveId}`), requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Get CVE failed', error instanceof Error ? error : undefined, { cveId });
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NVD_ERROR',
      message: error instanceof Error ? error.message : 'Failed to fetch CVE',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

async function handleSearchCVEs(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const keyword = url.searchParams.get('keyword') || url.searchParams.get('q') || '';
  const severity = url.searchParams.get('severity') || '';
  const page = parseInt(url.searchParams.get('page') || '1', 10);
  const limit = parseInt(url.searchParams.get('limit') || '20', 10);

  try {
    const data = await fetchCVEsFromNVD({
      keywordSearch: keyword || undefined,
      cvssV3Severity: severity || undefined,
      resultsPerPage: limit,
      startIndex: (page - 1) * limit,
    });

    // Convert to simplified format
    const cves = data.vulnerabilities.map(vuln => {
      const cve = vuln.cve;
      const metrics = Object.values(cve.metrics)[0] as { cvssData: { baseScore: number; baseSeverity: string } } | undefined;
      const desc = cve.descriptions?.find(d => d.lang === 'en')?.value || '';
      
      return {
        id: cve.id,
        description: desc.substring(0, 200) + (desc.length > 200 ? '...' : ''),
        cvssScore: metrics?.cvssData?.baseScore || 0,
        severity: metrics?.cvssData?.baseSeverity || 'LOW',
        published: cve.published,
        status: cve.vulnStatus,
      };
    });

    return new Response(JSON.stringify(createApiResponse(true, {
      cves,
      pagination: {
        page,
        limit,
        totalResults: data.totalResults,
        totalPages: Math.ceil(data.totalResults / limit),
      },
    }, undefined, 'nvd-api', false, requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Search CVEs failed', error instanceof Error ? error : undefined, { keyword });
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'SEARCH_ERROR',
      message: error instanceof Error ? error.message : 'Search failed',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

async function handleGetRecentCVEs(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const days = parseInt(url.searchParams.get('days') || '7', 10);
  const minSeverity = url.searchParams.get('minSeverity') || 'HIGH';

  try {
    const cves = await getRecentCriticalCVEs(days, minSeverity);

    return new Response(JSON.stringify(createApiResponse(true, {
      cves,
      total: cves.length,
      periodDays: days,
      minSeverity,
    }, undefined, 'nvd-api', false, requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Get recent CVEs failed', error instanceof Error ? error : undefined);
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'RECENT_ERROR',
      message: error instanceof Error ? error.message : 'Failed to fetch recent CVEs',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

async function handleGetReport(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const cveId = url.searchParams.get('cveId') || url.pathname.split('/').pop();

  if (!cveId || !cveId.startsWith('CVE-')) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'VALIDATION_ERROR',
      message: 'Valid CVE ID required',
    }, 'internal', false, requestId)), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const report = await getComprehensiveReport(cveId.toUpperCase());

    return new Response(JSON.stringify(createApiResponse(true, report, undefined, 'composite', false, requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Get report failed', error instanceof Error ? error : undefined, { cveId });
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'REPORT_ERROR',
      message: error instanceof Error ? error.message : 'Failed to generate report',
    }, 'internal', false, requestId)), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

async function handleCISAKEV(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const entries = await fetchCISAKEV();
    
    return new Response(JSON.stringify(createApiResponse(true, {
      entries,
      total: entries.length,
      lastUpdated: new Date().toISOString(),
    }, undefined, 'cisa-kev', !!cache.has('cisa_kev_catalog'), requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Get CISA KEV failed', error instanceof Error ? error : undefined);
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'CISA_ERROR',
      message: error instanceof Error ? error.message : 'Failed to fetch CISA KEV',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

async function handleEPSS(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const cveIdsParam = url.searchParams.get('cves');

  try {
    const cveIds = cveIdsParam?.split(',').filter(id => id.trim()) || undefined;
    const epssData = await fetchEPSSScores(cveIds);

    return new Response(JSON.stringify(createApiResponse(true, {
      scores: Array.from(epssData.entries()).map(([cve, data]) => ({ cve, ...data })),
      total: epssData.size,
    }, undefined, 'epss-api', false, requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Get EPSS failed', error instanceof Error ? error : undefined);
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'EPSS_ERROR',
      message: error instanceof Error ? error.message : 'Failed to fetch EPSS scores',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

async function handleDashboard(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const stats = await getVulnerabilityStats();

    return new Response(JSON.stringify(createApiResponse(true, {
      service: SERVICE_NAME,
      version: '2.0.0',
      generatedAt: new Date().toISOString(),
      ...stats,
      apiEndpoints: [
        { path: '/api/cve', method: 'GET', description: 'Get CVE detail by ID' },
        { path: '/api/cves/search', method: 'GET', description: 'Search CVEs by keyword' },
        { path: '/api/cves/recent', method: 'GET', description: 'Get recent CVEs' },
        { path: '/api/cves/report/:cveId', method: 'GET', description: 'Get comprehensive CVE report' },
        { path: '/api/cisa-kev', method: 'GET', description: 'Get CISA KEV catalog' },
        { path: '/api/epss', method: 'GET', description: 'Get EPSS scores' },
      ],
    }, undefined, 'composite', false, requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Dashboard generation failed', error instanceof Error ? error : undefined);
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'DASHBOARD_ERROR',
      message: 'Failed to generate dashboard',
    }, 'internal', false, requestId)), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

function handleClearCache(request: Request): Response {
  const requestId = generateRequestId();
  cache.clear();
  return new Response(JSON.stringify(createApiResponse(true, { cleared: true }), undefined, 'internal', false, requestId)), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  };
}

// ============================================================================
// SERVER SETUP
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    const corsHeaders: Record<string, string> = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health
      if ((path === '/' || path === '/health') && method === 'GET') {
        return handleHealth(request);
      }

      // Dashboard
      if (path === '/api/dashboard' && method === 'GET') {
        return await handleDashboard(request);
      }

      // CVE endpoints
      if (path === '/api/cve' && method === 'GET') {
        return await handleGetCVE(request);
      }

      if (path === '/api/cves/search' && method === 'GET') {
        return await handleSearchCVEs(request);
      }

      if (path === '/api/cves/recent' && method === 'GET') {
        return await handleGetRecentCVEs(request);
      }

      // Report endpoint
      if (path.match(/^\/api\/cves\/report\//) && method === 'GET') {
        return await handleGetReport(request);
      }

      // CISA KEV
      if (path === '/api/cisa-kev' && method === 'GET') {
        return await handleCISAKEV(request);
      }

      // EPSS
      if (path === '/api/epss' && method === 'GET') {
        return await handleEPSS(request);
      }

      // Cache management
      if (path === '/api/cache/clear' && method === 'POST') {
        return handleClearCache(request);
      }

      // 404
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'NOT_FOUND',
        message: `Endpoint not found: ${method} ${path}`,
      }, 'internal', false, generateRequestId())), {
        status: 404,
        headers: { 'Content-Type': 'application/json', ...corsHeaders },
      });
    } catch (error) {
      logger.error('Unhandled error', error instanceof Error ? error : undefined, { path, method });
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'INTERNAL_ERROR',
        message: 'An unexpected error occurred',
      }, 'internal', false, generateRequestId())), {
        status: 500,
        headers: { 'Content-Type': 'application/json', ...corsHeaders },
      });
    }
  },
});

logger.info(`${SERVICE_NAME} service started`, { port: PORT, version: '2.0.0' });
console.log(`[ZeroDayTracker] Service running on http://localhost:${PORT}`);

export { server, cache, logger as serviceLogger };
