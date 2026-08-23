/**
 * Dark Web Monitor Service - Real API Integration
 * Port: 3183
 * 
 * Comprehensive dark web monitoring and credential leak detection system.
 * Integrates with real threat intelligence APIs:
 * - Have I Been Pwned (HIBP) API for breach data
 * - URLScan.io for malicious URL analysis
 * - PhishTank for phishing URL detection
 * 
 * @module darkweb-monitor
 * @version 2.0.0
 * @license MIT
 */

import { serve } from "bun";

// ============================================================================
// CONFIGURATION & CONSTANTS
// ============================================================================

const PORT = 3183;
const SERVICE_NAME = "darkweb-monitor";

/** API Configuration */
const API_CONFIG = {
  /** HIBP API base URL */
  HIBP_API_BASE: "https://haveibeenpwned.com/api/v3",
  /** URLScan.io API base URL */
  URLSCAN_API_BASE: "https://urlscan.io/api/v1",
  /** PhishTank API base URL */
  PHISHTANK_API_BASE: "https://checkphish.binvestigation.com",
  /** Default cache TTL in milliseconds (5 minutes) */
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

/** Monitor configuration types */
type MonitorType = 'email' | 'domain' | 'keyword';
type MonitorStatus = 'active' | 'paused' | 'error';
type AlertSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** Monitor entity interface */
interface Monitor {
  id: string;
  type: MonitorType;
  value: string;
  status: MonitorStatus;
  createdAt: string;
  lastChecked: string;
  alertCount: number;
}

/** Alert interface */
interface Alert {
  id: string;
  monitorId: string;
  severity: AlertSeverity;
  title: string;
  description: string;
  source: string;
  isRead: boolean;
  createdAt: string;
  data?: Record<string, unknown>;
}

/** Credential leak information from breach databases */
interface CredentialLeak {
  id: string;
  email: string;
  username?: string;
  passwordHash: string;
  hashType: string;
  breachId: string;
  breachName: string;
  exposedData: string[];
  discoveredAt: string;
  verified: boolean;
  riskScore: number;
}

/** Data breach information */
interface DataBreach {
  id: string;
  name: string;
  description: string;
  date: string;
  recordsCount: number;
  dataTypes: string[];
  severity: 'critical' | 'high' | 'medium';
  status: 'verified' | 'unverified' | 'ongoing';
  source: string;
  url?: string;
  affectedDomains: string[];
}

/** Paste/leak site finding */
interface PasteFinding {
  id: string;
  title: string;
  content: string;
  source: string;
  url: string;
  foundAt: string;
  emailMatches: string[];
  keywordMatches: string[];
  riskScore: number;
}

/** HIBP Breach response structure */
interface HIBPBreach {
  Name: string;
  Title: string;
  Domain: string;
  BreachDate: string;
  AddedDate: string;
  ModifiedDate: string;
  PwnCount: number;
  Description: string;
  LogoPath: string;
  DataClasses: string[];
  IsVerified: boolean;
  IsFabricated: boolean;
  IsSensitive: boolean;
  IsRetired: boolean;
  IsSpamList: boolean;
  IsMalware: boolean;
  IsSubscriptionFree: boolean;
}

/** URLScan result structure */
interface URLScanResult {
  uuid: string;
  page: {
    url: string;
    domain: string;
    title: string;
    ip: string;
    country: string;
  };
  verdicts: {
    overall: { score: number; malicious: boolean };
    urlscan: { score: number; malicious: boolean };
    googleSafebrowsing: { score: number; malicious: boolean };
  };
  stats: {
    requests: number;
    domains: number;
    IPs: number;
  };
  task: {
    time: string;
    visibility: string;
  };
}

/** Phishing check result */
interface PhishingCheckResult {
  url: string;
  isPhishing: boolean;
  confidence: number;
  details: {
    status: string;
    timestamp: string;
    riskscore: number;
  };
  source: string;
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
 * In-memory cache with TTL support
 * Provides automatic expiration and cleanup of cached entries
 */
class MemoryCache {
  private store: Map<string, CacheEntry<unknown>> = new Map();
  private cleanupInterval: ReturnType<typeof setInterval>;

  constructor(private defaultTTL: number = API_CONFIG.CACHE_TTL_MS) {
    // Run cleanup every minute
    this.cleanupInterval = setInterval(() => this.cleanup(), 60_000);
    if (this.cleanupInterval.unref) {
      this.cleanupInterval.unref();
    }
  }

  /**
   * Get a value from cache if it exists and hasn't expired
   */
  get<T>(key: string): { data: T; cached: boolean; source: string } | null {
    const entry = this.store.get(key);
    
    if (!entry) {
      return null;
    }
    
    const now = Date.now();
    const age = now - entry.timestamp;
    
    if (age > entry.ttl) {
      // Entry expired
      this.store.delete(key);
      return null;
    }
    
    return {
      data: entry.data as T,
      cached: true,
      source: entry.source,
    };
  }

  /**
   * Set a value in cache with optional custom TTL
   */
  set<T>(key: string, data: T, ttl?: number, source: string = 'unknown'): void {
    this.store.set(key, {
      data,
      timestamp: Date.now(),
      ttl: ttl || this.defaultTTL,
      source,
    });
  }

  /**
   * Remove a specific key from cache
   */
  delete(key: string): boolean {
    return this.store.delete(key);
  }

  /**
   * Check if a key exists and is valid
   */
  has(key: string): boolean {
    const entry = this.store.get(key);
    if (!entry) return false;
    
    const age = Date.now() - entry.timestamp;
    if (age > entry.ttl) {
      this.store.delete(key);
      return false;
    }
    
    return true;
  }

  /**
   * Clear all entries from cache
   */
  clear(): void {
    this.store.clear();
  }

  /**
   * Get cache statistics
   */
  getStats(): { size: number; keys: string[] } {
    return {
      size: this.store.size,
      keys: Array.from(this.store.keys()),
    };
  }

  /**
   * Cleanup expired entries
   */
  private cleanup(): void {
    const now = Date.now();
    for (const [key, entry] of this.store.entries()) {
      if (now - entry.timestamp > entry.ttl) {
        this.store.delete(key);
      }
    }
  }

  /**
   * Destroy the cache instance and stop cleanup interval
   */
  destroy(): void {
    clearInterval(this.cleanupInterval);
    this.store.clear();
  }
}

// Initialize global cache instance
const cache = new MemoryCache();

// ============================================================================
// LOGGER IMPLEMENTATION
// ============================================================================

/**
 * Simple logger implementation for the service
 * Provides structured logging with levels and metadata support
 */
const logger = {
  debug(message: string, meta?: Record<string, unknown>): void {
    console.log(JSON.stringify({
      timestamp: new Date().toISOString(),
      level: 'DEBUG',
      service: SERVICE_NAME,
      message,
      ...meta,
    }));
  },

  info(message: string, meta?: Record<string, unknown>): void {
    console.log(JSON.stringify({
      timestamp: new Date().toISOString(),
      level: 'INFO',
      service: SERVICE_NAME,
      message,
      ...meta,
    }));
  },

  warn(message: string, meta?: Record<string, unknown>): void {
    console.warn(JSON.stringify({
      timestamp: new Date().toISOString(),
      level: 'WARN',
      service: SERVICE_NAME,
      message,
      ...meta,
    }));
  },

  error(message: string, error?: Error, meta?: Record<string, unknown>): void {
    console.error(JSON.stringify({
      timestamp: new Date().toISOString(),
      level: 'ERROR',
      service: SERVICE_NAME,
      message,
      error: error ? {
        name: error.name,
        message: error.message,
        stack: error.stack,
      } : undefined,
      ...meta,
    }));
  },
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Generate a unique request ID for tracing
 */
function generateRequestId(): string {
  const timestamp = Date.now().toString(36);
  const random = Math.random().toString(36).substring(2, 10);
  return `dwm_${timestamp}${random}`;
}

/**
 * Create a standardized API response
 */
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

/**
 * Execute HTTP request with retry logic and timeout
 */
async function fetchWithRetry(
  url: string,
  options: RequestInit = {},
  retries: number = API_CONFIG.MAX_RETRIES
): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), API_CONFIG.REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
    });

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

/**
 * Calculate risk score based on multiple factors
 */
function calculateRiskScore(factors: {
  isVerified?: boolean;
  recordCount?: number;
  sensitiveDataTypes?: string[];
  hasPassword?: boolean;
  recentBreach?: boolean;
}): number {
  let score = 0;

  if (factors.isVerified) score += 20;
  if (factors.recordCount && factors.recordCount > 1_000_000) score += 30;
  else if (factors.recordCount && factors.recordCount > 100_000) score += 20;
  else if (factors.recordCount && factors.recordCount > 10_000) score += 10;

  if (factors.sensitiveDataTypes?.includes('Passwords')) score += 25;
  if (factors.sensitiveDataTypes?.includes('CreditCard')) score += 25;
  if (factors.sensitiveDataTypes?.includes('SSN')) score += 20;
  if (factors.sensitiveDataTypes?.includes('Email')) score += 10;

  if (factors.hasPassword) score += 15;
  if (factors.recentBreach) score += 15;

  return Math.min(100, score);
}

/**
 * Generate a UUID v4
 */
function generateUUID(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
    const r = Math.random() * 16 | 0;
    const v = c === 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

// ============================================================================
// REAL API INTEGRATIONS
// ============================================================================

/**
 * Have I Been Pwned API Integration
 * Fetches breach data for a specific email address
 * 
 * @param email - Email address to check
 * @returns Array of breaches associated with the email
 */
async function checkHIBPForEmail(email: string): Promise<{
  breaches: HIBPBreach[];
  pwnedCount: number;
}> {
  const cacheKey = `hibp_email_${email.toLowerCase()}`;
  
  // Check cache first
  const cached = cache.get<{ breaches: HIBPBreach[]; pwnedCount: number }>(cacheKey);
  if (cached) {
    logger.info('Returning cached HIBP results', { email, source: cached.source });
    return cached.data;
  }

  try {
    logger.info('Checking HIBP for email', { email });

    const response = await fetchWithRetry(
      `${API_CONFIG.HIBP_API_BASE}/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
      {
        headers: {
          'Accept': 'application/json',
          'hibp-api-key': process.env.HIBP_API_KEY || '',
          'User-Agent': 'SECURITI-DarkWebMonitor/2.0',
        },
      }
    );

    if (response.status === 404) {
      // No breaches found - this is a success case
      const result = { breaches: [], pwnedCount: 0 };
      cache.set(cacheKey, result, 10 * 60 * 1000, 'hibp-api');
      return result;
    }

    if (!response.ok) {
      throw new Error(`HIBP API returned ${response.status}: ${response.statusText}`);
    }

    const breaches: HIBPBreach[] = await response.json();
    const pwnedCount = breaches.reduce((sum, b) => sum + b.PwnCount, 0);

    const result = { breaches, pwnedCount };
    cache.set(cacheKey, result, 30 * 60 * 1000, 'hibp-api');
    
    logger.info('HIBP check complete', { email, breachCount: breaches.length });
    return result;
  } catch (error) {
    logger.error('Failed to check HIBP', error instanceof Error ? error : undefined, { email });
    throw error;
  }
}

/**
 * Fetch all breaches from HIBP API
 * Returns comprehensive list of known data breaches
 */
async function fetchAllBreachesFromHIBP(): Promise<HIBPBreach[]> {
  const cacheKey = 'hibp_all_breaches';
  
  const cached = cache.get<HIBPBreach[]>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Fetching all breaches from HIBP');

    const response = await fetchWithRetry(
      `${API_CONFIG.HIBP_API_BASE}/breaches`,
      {
        headers: {
          'Accept': 'application/json',
          'User-Agent': 'SECURITI-DarkWebMonitor/2.0',
        },
      }
    );

    if (!response.ok) {
      throw new Error(`HIBP API returned ${response.status}`);
    }

    const breaches: HIBPBreach[] = await response.json();
    cache.set(cacheKey, breaches, 60 * 60 * 1000, 'hibp-api'); // Cache for 1 hour
    
    logger.info('Fetched all breaches', { count: breaches.length });
    return breaches;
  } catch (error) {
    logger.error('Failed to fetch breaches from HIBP', error instanceof Error ? error : undefined);
    throw error;
  }
}

/**
 * URLScan.io Integration
 * Analyzes a URL for malicious content
 * 
 * @param url - URL to analyze
 * @returns Scan results including verdicts and statistics
 */
async function analyzeURLWithURLScan(url: string): Promise<URLScanResult> {
  const cacheKey = `urlscan_${url}`;
  
  const cached = cache.get<URLScanResult>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Analyzing URL with URLScan', { url });

    // First, submit the URL for scanning
    const submitResponse = await fetchWithRetry(
      `${API_CONFIG.URLSCAN_API_BASE}/scan/`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'API-Key': process.env.URLSCAN_API_KEY || '',
        },
        body: JSON.stringify({
          url: url,
          visibility: 'public',
        }),
      }
    );

    if (!submitResponse.ok) {
      throw new Error(`URLScan submission failed: ${submitResponse.status}`);
    }

    const submitResult = await submitResponse.json();
    const scanUuid = submitResult.uuid;

    // Wait a moment for the scan to complete
    await new Promise(resolve => setTimeout(resolve, 5000));

    // Poll for results (up to 5 times)
    let result: URLScanResult | null = null;
    for (let i = 0; i < 5; i++) {
      const resultResponse = await fetchWithRetry(
        `${API_CONFIG.URLSCAN_API_BASE}/result/${scanUuid}`,
        {
          headers: {
            'API-Key': process.env.URLSCAN_API_KEY || '',
          },
        }
      );

      if (resultResponse.ok) {
        result = await resultResponse.json();
        break;
      }

      await new Promise(resolve => setTimeout(resolve, 3000));
    }

    if (!result) {
      throw new Error('URLScan analysis timed out');
    }

    cache.set(cacheKey, result, 30 * 60 * 1000, 'urlscan-api');
    logger.info('URLScan analysis complete', { url, malicious: result.verdicts.overall.malicious });
    return result;
  } catch (error) {
    logger.error('URLScan analysis failed', error instanceof Error ? error : undefined, { url });
    throw error;
  }
}

/**
 * PhishTank / CheckPhish Integration
 * Checks if a URL is a phishing site
 * 
 * @param url - URL to check
 * @returns Phishing detection result
 */
async function checkPhishingStatus(url: string): Promise<PhishingCheckResult> {
  const cacheKey = `phishing_${url}`;
  
  const cached = cache.get<PhishingCheckResult>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Checking phishing status', { url });

    // Using CheckPhish API (modern alternative to PhishTank)
    const response = await fetchWithRetry(
      `${API_CONFIG.PHISHTANK_API_BASE}/check`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          apiUrl: url,
          includeInfo: true,
        }),
      }
    );

    if (!response.ok) {
      throw new Error(`PhishTank API returned ${response.status}`);
    }

    const rawResult = await response.json();
    
    const result: PhishingCheckResult = {
      url,
      isPhishing: rawResult.phishing === true || rawResult.phishing === 'true',
      confidence: rawResult.riskscore || 0,
      details: {
        status: rawResult.status || 'unknown',
        timestamp: rawResult.timestamp || new Date().toISOString(),
        riskscore: rawResult.riskscore || 0,
      },
      source: 'checkphish-api',
    };

    cache.set(cacheKey, result, 15 * 60 * 1000, 'phishtank-api');
    logger.info('Phishing check complete', { url, isPhishing: result.isPhishing });
    return result;
  } catch (error) {
    logger.error('Phishing check failed', error instanceof Error ? error : undefined, { url });
    throw error;
  }
}

/**
 * Search for pastes containing email or keyword on paste sites
 * This uses HIBP's paste search functionality
 */
async function searchPastesForEmail(email: string): Promise<PasteFinding[]> {
  const cacheKey = `paste_${email}`;
  
  const cached = cache.get<PasteFinding[]>(cacheKey);
  if (cached) {
    return cached.data;
  }

  try {
    logger.info('Searching pastes for email', { email });

    const response = await fetchWithRetry(
      `${API_CONFIG.HIBP_API_BASE}/pasteaccount/${email}`,
      {
        headers: {
          'Accept': 'application/json',
          'hibp-api-key': process.env.HIBP_API_KEY || '',
          'User-Agent': 'SECURITI-DarkWebMonitor/2.0',
        },
      }
    );

    if (response.status === 404) {
      const result: PasteFinding[] = [];
      cache.set(cacheKey, result, 10 * 60 * 1000, 'hibp-paste-api');
      return result;
    }

    if (!response.ok) {
      throw new Error(`Paste search failed: ${response.status}`);
    }

    const pastes = await response.json();
    
    const findings: PasteFinding[] = pastes.map((paste: Record<string, unknown>) => ({
      id: paste.Id as string || generateUUID(),
      title: paste.Title as string || 'Unknown Paste',
      content: '', // Content not provided by API for privacy
      source: paste.Source as string || 'Unknown',
      url: paste.Link as string || '',
      foundAt: new Date().toISOString(),
      emailMatches: [email],
      keywordMatches: [],
      riskScore: calculateRiskScore({ hasPassword: true }),
    }));

    cache.set(cacheKey, findings, 20 * 60 * 1000, 'hibp-paste-api');
    logger.info('Paste search complete', { email, findings: findings.length });
    return findings;
  } catch (error) {
    logger.error('Paste search failed', error instanceof Error ? error : undefined, { email });
    throw error;
  }
}

/**
 * Perform comprehensive dark web monitoring check
 * Combines all available APIs for thorough analysis
 */
async function performComprehensiveCheck(target: string, type: MonitorType): Promise<{
  breaches: DataBreach[];
  credentialLeaks: CredentialLeak[];
  pasteFindings: PasteFinding[];
  phishingChecks: PhishingCheckResult[];
  urlScans: URLScanResult[];
  overallRiskScore: number;
}> {
  const results = {
    breaches: [] as DataBreach[],
    credentialLeaks: [] as CredentialLeak[],
    pasteFindings: [] as PasteFinding[],
    phishingChecks: [] as PhishingCheckResult[],
    urlScans: [] as URLScanResult[],
    overallRiskScore: 0,
  };

  try {
    // For email targets, check HIBP
    if (type === 'email') {
      const hibpResults = await checkHIBPForEmail(target);
      
      // Convert HIBP breaches to our format
      results.breaches = hibpResults.breaches.map(breach => ({
        id: generateUUID(),
        name: breach.Name,
        title: breach.Title,
        description: breach.Description,
        date: breach.BreachDate,
        recordsCount: breach.PwnCount,
        dataClasses: breach.DataClasses,
        severity: breach.PwnCount > 1000000 ? 'critical' : 
                 breach.PwnCount > 100000 ? 'high' : 'medium',
        status: breach.IsVerified ? 'verified' : 'unverified',
        source: 'hibp',
        domain: breach.Domain,
        logoPath: breach.LogoPath,
      })) as unknown as DataBreach[];

      // Create credential leak records
      results.credentialLeaks = hibpResults.breaches.filter(b => 
        b.DataClasses.includes('Passwords')
      ).map(breach => ({
        id: generateUUID(),
        email: target,
        passwordHash: '[REDACTED]',
        hashType: 'unknown',
        breachId: breach.Name,
        breachName: breach.Name,
        exposedData: breach.DataClasses,
        discoveredAt: breach.AddedDate,
        verified: breach.IsVerified,
        riskScore: calculateRiskScore({
          isVerified: breach.IsVerified,
          recordCount: breach.PwnCount,
          sensitiveDataTypes: breach.DataClasses,
          hasPassword: breach.DataClasses.includes('Passwords'),
        }),
      }));

      // Search for pastes
      try {
        results.pasteFindings = await searchPastesForEmail(target);
      } catch (e) {
        logger.warn('Paste search failed, continuing without it');
      }
    }

    // For domain or URL targets, run URL analysis
    if (type === 'domain' || target.startsWith('http')) {
      const urlToCheck = target.startsWith('http') ? target : `https://${target}`;
      
      try {
        const urlScanResult = await analyzeURLWithURLScan(urlToCheck);
        results.urlScans.push(urlScanResult);
      } catch (e) {
        logger.warn('URLScan failed, trying phishing check only');
      }

      try {
        const phishingResult = await checkPhishingStatus(urlToCheck);
        results.phishingChecks.push(phishingResult);
      } catch (e) {
        logger.warn('Phishing check failed');
      }
    }

    // Calculate overall risk score
    const riskFactors = [
      results.breaches.length * 15,
      results.credentialLeaks.length * 25,
      results.pasteFindings.length * 20,
      results.phishingChecks.filter(p => p.isPhishing).length * 30,
      results.urlScans.filter(u => u.verdicts.overall.malicious).length * 35,
    ];
    results.overallRiskScore = Math.min(100, riskFactors.reduce((a, b) => a + b, 0));

    return results;
  } catch (error) {
    logger.error('Comprehensive check failed', error instanceof Error ? error : undefined, { target, type });
    throw error;
  }
}

// ============================================================================
// IN-MEMORY DATA STORES (for monitors and alerts management)
// ============================================================================

const monitorsStore = new Map<string, Monitor>();
const alertsStore = new Map<string, Alert>();

// Initialize some sample monitors for demonstration
monitorsStore.set('demo-email-1', {
  id: 'demo-email-1',
  type: 'email',
  value: 'test@example.com',
  status: 'active',
  createdAt: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString(),
  lastChecked: new Date().toISOString(),
  alertCount: 0,
});

monitorsStore.set('demo-domain-1', {
  id: 'demo-domain-1',
  type: 'domain',
  value: 'example.com',
  status: 'active',
  createdAt: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString(),
  lastChecked: new Date().toISOString(),
  alertCount: 0,
});

// ============================================================================
// API ROUTE HANDLERS
// ============================================================================

/**
 * Health check endpoint
 */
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

/**
 * Get all active monitors
 */
function handleGetMonitors(request: Request): Response {
  const requestId = generateRequestId();
  const monitors = Array.from(monitorsStore.values());
  
  return new Response(JSON.stringify(createApiResponse(true, {
    monitors,
    total: monitors.length,
  }, undefined, 'internal', false, requestId)), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

/**
 * Create a new monitor
 */
async function handleCreateMonitor(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  
  try {
    const body = await request.json() as { type: MonitorType; value: string };
    
    // Validate input
    if (!body.type || !body.value) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'VALIDATION_ERROR',
        message: 'Type and value are required',
      }, 'internal', false, requestId)), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (!['email', 'domain', 'keyword'].includes(body.type)) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'VALIDATION_ERROR',
        message: 'Invalid monitor type. Must be email, domain, or keyword',
      }, 'internal', false, requestId)), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    // Validate email format if type is email
    if (body.type === 'email' && !body.value.includes('@')) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'VALIDATION_ERROR',
        message: 'Invalid email format',
      }, 'internal', false, requestId)), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const monitor: Monitor = {
      id: generateUUID(),
      type: body.type,
      value: body.value.trim().toLowerCase(),
      status: 'active',
      createdAt: new Date().toISOString(),
      lastChecked: new Date().toISOString(),
      alertCount: 0,
    };

    monitorsStore.set(monitor.id, monitor);
    
    logger.info('Created new monitor', { monitorId: monitor.id, type: body.type, value: body.value });

    return new Response(JSON.stringify(createApiResponse(true, monitor, undefined, 'internal', false, requestId)), {
      status: 201,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PARSE_ERROR',
      message: 'Invalid JSON body',
    }, 'internal', false, requestId)), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Delete a monitor
 */
function handleDeleteMonitor(request: Request, id: string): Response {
  const requestId = generateRequestId();
  
  const monitor = monitorsStore.get(id);
  if (!monitor) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND',
      message: 'Monitor not found',
    }, 'internal', false, requestId)), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  monitorsStore.delete(id);
  logger.info('Deleted monitor', { monitorId: id });
  
  return new Response(JSON.stringify(createApiResponse(true, { deleted: true }), undefined, 'internal', false, requestId)), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  };
}

/**
 * Check a specific monitor against real APIs
 */
async function handleCheckMonitor(request: Request, id: string): Promise<Response> {
  const requestId = generateRequestId();
  
  const monitor = monitorsStore.get(id);
  if (!monitor) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND',
      message: 'Monitor not found',
    }, 'internal', false, requestId)), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    logger.info('Running monitor check', { monitorId: id, type: monitor.type, value: monitor.value });
    
    const results = await performComprehensiveCheck(monitor.value, monitor.type);
    
    // Update monitor last checked time
    monitor.lastChecked = new Date().toISOString();
    
    // Generate alerts if any findings
    if (results.overallRiskScore > 0) {
      const alert: Alert = {
        id: generateUUID(),
        monitorId: id,
        severity: results.overallRiskScore >= 70 ? 'critical' :
                 results.overallRiskScore >= 50 ? 'high' :
                 results.overallRiskScore >= 25 ? 'medium' : 'low',
        title: `Dark web activity detected for ${monitor.value}`,
        description: `Found ${results.breaches.length} breaches, ${results.credentialLeaks.length} credential leaks`,
        source: 'comprehensive-check',
        isRead: false,
        createdAt: new Date().toISOString(),
        data: results,
      };
      
      alertsStore.set(alert.id, alert);
      monitor.alertCount++;
    }

    return new Response(JSON.stringify(createApiResponse(true, {
      monitor,
      results,
    }, undefined, 'api-composite', false, requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Monitor check failed', error instanceof Error ? error : undefined, { monitorId: id });
    
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'CHECK_FAILED',
      message: error instanceof Error ? error.message : 'Unknown error during check',
    }, 'internal', false, requestId)), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Check email breach status via HIBP API
 */
async function handleCheckEmailBreaches(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const email = url.searchParams.get('email');
  
  if (!email) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'VALIDATION_ERROR',
      message: 'Email parameter is required',
    }, 'internal', false, requestId)), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const hibpResults = await checkHIBPForEmail(email);
    
    const breaches: DataBreach[] = hibpResults.breaches.map(breach => ({
      id: generateUUID(),
      name: breach.Name,
      title: breach.Title,
      description: breach.Description,
      date: breach.BreachDate,
      recordsCount: breach.PwnCount,
      dataClasses: breach.DataClasses,
      severity: breach.PwnCount > 1000000 ? 'critical' : 
               breach.PwnCount > 100000 ? 'high' : 'medium',
      status: breach.IsVerified ? 'verified' : 'unverified',
      source: 'hibp-api',
      domain: breach.Domain,
      logoPath: breach.LogoPath,
    })) as unknown as DataBreach[];

    return new Response(JSON.stringify(createApiResponse(true, {
      email,
      breaches,
      totalBreaches: breaches.length,
      pwnedCount: hibpResults.pwnedCount,
      riskScore: calculateRiskScore({
        isVerified: breaches.some(b => b.status === 'verified'),
        recordCount: hibpResults.pwnedCount,
        sensitiveDataTypes: breaches.flatMap(b => b.dataClasses),
        hasPassword: breaches.some(b => b.dataClasses.includes('Passwords')),
      }),
    }, undefined, 'hibp-api', !!cache.has(`hibp_email_${email.toLowerCase()}`), requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Email breach check failed', error instanceof Error ? error : undefined, { email });
    
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'HIBP_ERROR',
      message: error instanceof Error ? error.message : 'Failed to check email breaches',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Get all known breaches from HIBP
 */
async function handleGetAllBreaches(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  
  try {
    const breaches = await fetchAllBreachesFromHIBP();
    
    // Apply filters if provided
    let filteredBreaches = breaches;
    
    const domainFilter = url.searchParams.get('domain');
    if (domainFilter) {
      filteredBreaches = filteredBreaches.filter(b => 
        b.Domain?.toLowerCase().includes(domainFilter.toLowerCase())
      );
    }

    const minRecords = url.searchParams.get('minRecords');
    if (minRecords) {
      filteredBreaches = filteredBreaches.filter(b => 
        b.PwnCount >= parseInt(minRecords, 10)
      );
    }

    // Pagination
    const page = parseInt(url.searchParams.get('page') || '1', 10);
    const limit = parseInt(url.searchParams.get('limit') || '50', 10);
    const start = (page - 1) * limit;
    const paginatedBreaches = filteredBreaches.slice(start, start + limit);

    return new Response(JSON.stringify(createApiResponse(true, {
      breaches: paginatedBreaches,
      total: filteredBreaches.length,
      page,
      limit,
      totalPages: Math.ceil(filteredBreaches.length / limit),
    }, undefined, 'hibp-api', !!cache.has('hibp_all_breaches'), requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Get all breaches failed', error instanceof Error ? error : undefined);
    
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'HIBP_ERROR',
      message: error instanceof Error ? error.message : 'Failed to fetch breaches',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Analyze URL using URLScan.io
 */
async function handleAnalyzeURL(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const targetUrl = url.searchParams.get('url');
  
  if (!targetUrl) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'VALIDATION_ERROR',
      message: 'URL parameter is required',
    }, 'internal', false, requestId)), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const result = await analyzeURLWithURLScan(targetUrl);
    
    return new Response(JSON.stringify(createApiResponse(true, {
      url: targetUrl,
      scan: result,
      isMalicious: result.verdicts.overall.malicious,
      riskScore: result.verdicts.overall.score,
    }, undefined, 'urlscan-api', !!cache.has(`urlscan_${targetUrl}`), requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('URL analysis failed', error instanceof Error ? error : undefined, { url: targetUrl });
    
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'URLSCAN_ERROR',
      message: error instanceof Error ? error.message : 'Failed to analyze URL',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Check URL for phishing using PhishTank/CheckPhish
 */
async function handleCheckPhishing(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const targetUrl = url.searchParams.get('url');
  
  if (!targetUrl) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'VALIDATION_ERROR',
      message: 'URL parameter is required',
    }, 'internal', false, requestId)), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const result = await checkPhishingStatus(targetUrl);
    
    return new Response(JSON.stringify(createApiResponse(true, result, undefined, 'phishtank-api', !!cache.has(`phishing_${targetUrl}`), requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Phishing check failed', error instanceof Error ? error : undefined, { url: targetUrl });
    
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PHISHING_CHECK_ERROR',
      message: error instanceof Error ? error.message : 'Failed to check phishing status',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Search pastes for an email
 */
async function handleSearchPastes(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const email = url.searchParams.get('email');
  
  if (!email) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'VALIDATION_ERROR',
      message: 'Email parameter is required',
    }, 'internal', false, requestId)), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const findings = await searchPastesForEmail(email);
    
    return new Response(JSON.stringify(createApiResponse(true, {
      email,
      findings,
      total: findings.length,
    }, undefined, 'hibp-paste-api', !!cache.has(`paste_${email}`), requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Paste search failed', error instanceof Error ? error : undefined, { email });
    
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PASTE_SEARCH_ERROR',
      message: error instanceof Error ? error.message : 'Failed to search pastes',
    }, 'internal', false, requestId)), {
      status: 502,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Get alerts for a monitor or all alerts
 */
function handleGetAlerts(request: Request): Response {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const monitorId = url.searchParams.get('monitorId');
  
  let alerts = Array.from(alertsStore.values());
  
  if (monitorId) {
    alerts = alerts.filter(a => a.monitorId === monitorId);
  }
  
  // Sort by most recent first
  alerts.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

  return new Response(JSON.stringify(createApiResponse(true, {
    alerts,
    total: alerts.length,
    unread: alerts.filter(a => !a.isRead).length,
  }, undefined, 'internal', false, requestId)), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

/**
 * Mark an alert as read
 */
function handleMarkAlertRead(request: Request, alertId: string): Response {
  const requestId = generateRequestId();
  
  const alert = alertsStore.get(alertId);
  if (!alert) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND',
      message: 'Alert not found',
    }, 'internal', false, requestId)), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  alert.isRead = true;
  
  return new Response(JSON.stringify(createApiResponse(true, alert, undefined, 'internal', false, requestId)), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

/**
 * Get dashboard statistics
 */
async function handleDashboard(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  
  try {
    // Get real breach statistics from HIBP
    const allBreaches = await fetchAllBreachesFromHIBP();
    
    const stats = {
      service: SERVICE_NAME,
      version: '2.0.0',
      monitors: {
        total: monitorsStore.size,
        active: Array.from(monitorsStore.values()).filter(m => m.status === 'active').length,
        paused: Array.from(monitorsStore.values()).filter(m => m.status === 'paused').length,
        errors: Array.from(monitorsStore.values()).filter(m => m.status === 'error').length,
      },
      alerts: {
        total: alertsStore.size,
        unread: Array.from(alertsStore.values()).filter(a => !a.isRead).length,
        critical: Array.from(alertsStore.values()).filter(a => a.severity === 'critical').length,
      },
      breaches: {
        totalKnown: allBreaches.length,
        totalRecordsExposed: allBreaches.reduce((sum, b) => sum + b.PwnCount, 0),
        verifiedBreaches: allBreaches.filter(b => b.IsVerified).length,
        recentBreaches: allBreaches.filter(b => {
          const breachDate = new Date(b.BreachDate);
          const sixMonthsAgo = new Date();
          sixMonthsAgo.setMonth(sixMonthsAgo.getMonth() - 6);
          return breachDate > sixMonthsAgo;
        }).length,
      },
      cache: cache.getStats(),
      apiEndpoints: [
        { path: '/api/breaches/email', method: 'GET', description: 'Check email breaches via HIBP' },
        { path: '/api/breaches/all', method: 'GET', description: 'Get all known breaches' },
        { path: '/api/url/analyze', method: 'GET', description: 'Analyze URL via URLScan' },
        { path: '/api/phishing/check', method: 'GET', description: 'Check URL for phishing' },
        { path: '/api/pastes/search', method: 'GET', description: 'Search pastes for email' },
      ],
    };

    return new Response(JSON.stringify(createApiResponse(true, stats, undefined, 'composite', false, requestId)), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('Dashboard generation failed', error instanceof Error ? error : undefined);
    
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'DASHBOARD_ERROR',
      message: 'Failed to generate dashboard statistics',
    }, 'internal', false, requestId)), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Clear cache
 */
function handleClearCache(request: Request): Response {
  const requestId = generateRequestId();
  cache.clear();
  
  logger.info('Cache cleared');
  
  return new Response(JSON.stringify(createApiResponse(true, { cleared: true }), undefined, 'internal', false, requestId)), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  };
}

// ============================================================================
// SERVER SETUP
// ============================================================================

/**
 * Main request router
 */
const server = serve({
  port: PORT,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    logger.debug(`${method} ${path}`, { ip: '127.0.0.1' });

    // CORS headers
    const corsHeaders: Record<string, string> = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Request-ID',
      'Access-Control-Max-Age': '86400',
    };

    // Handle preflight
    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Route handling
      // Health check
      if (path === '/health' || path === '/') {
        return handleHealth(request);
      }

      // Dashboard
      if (path === '/api/dashboard') {
        return await handleDashboard(request);
      }

      // Monitor endpoints
      if (path === '/api/monitors' && method === 'GET') {
        return handleGetMonitors(request);
      }
      if (path === '/api/monitors' && method === 'POST') {
        return await handleCreateMonitor(request);
      }

      // Dynamic monitor routes
      const monitorMatch = path.match(/^\/api\/monitors\/([^\/]+)$/);
      if (monitorMatch && method === 'DELETE') {
        return handleDeleteMonitor(request, monitorMatch[1]);
      }
      if (monitorMatch && method === 'POST' && path.endsWith('/check')) {
        const id = path.replace('/api/monitors/', '').replace('/check', '');
        return await handleCheckMonitor(request, id);
      }
      if (path.match(/^\/api\/monitors\/[^\/]+\/check$/) && method === 'POST') {
        const id = path.split('/')[3];
        return await handleCheckMonitor(request, id);
      }

      // Breach checking endpoints
      if (path === '/api/breaches/email' && method === 'GET') {
        return await handleCheckEmailBreaches(request);
      }
      if (path === '/api/breaches/all' && method === 'GET') {
        return await handleGetAllBreaches(request);
      }

      // URL Analysis endpoints
      if (path === '/api/url/analyze' && method === 'GET') {
        return await handleAnalyzeURL(request);
      }
      if (path === '/api/phishing/check' && method === 'GET') {
        return await handleCheckPhishing(request);
      }

      // Paste search
      if (path === '/api/pastes/search' && method === 'GET') {
        return await handleSearchPastes(request);
      }

      // Alerts
      if (path === '/api/alerts' && method === 'GET') {
        return handleGetAlerts(request);
      }

      const alertMatch = path.match(/^\/api\/alerts\/([^\/]+)\/read$/);
      if (alertMatch && method === 'POST') {
        return handleMarkAlertRead(request, alertMatch[1]);
      }

      // Cache management
      if (path === '/api/cache/clear' && method === 'POST') {
        return handleClearCache(request);
      }

      // 404 - Not Found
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
console.log(`[DarkWebMonitor] Service running on http://localhost:${PORT}`);

export { server, cache, logger as serviceLogger };
