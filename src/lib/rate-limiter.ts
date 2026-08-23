/**
 * @fileoverview In-Memory Rate Limiter with Sliding Window Algorithm
 * @module rate-limiter
 * @description Production-ready rate limiter for SECURITI Platform.
 * Uses sliding window algorithm for accurate rate limiting across all 104+ mini-services.
 * 
 * Features:
 * - Sliding window algorithm (more accurate than fixed window)
 * - Per-IP rate limiting
 * - Configurable limits per endpoint type
 * - Auto-cleanup of old entries
 * - Memory-efficient (max 10,000 IP entries)
 * - Thread-safe operations using atomic patterns
 * 
 * @example
 * ```typescript
 * import { RateLimiter, RateLimitCategory } from './rate-limiter';
 * 
 * const limiter = new RateLimiter();
 * 
 * // Check if request is allowed
 * if (!limiter.isAllowed(clientIP)) {
 *   return new Response('Too Many Requests', { status: 429 });
 * }
 * 
 * // Get remaining requests
 * const remaining = limiter.getRemaining(clientIP);
 * ```
 */

/**
 * Represents a single request timestamp entry in the sliding window
 */
interface RequestEntry {
  /** Timestamp of the request in milliseconds */
  timestamp: number;
}

/**
 * Stores rate limit data for a single IP address
 */
interface IpRateLimitData {
  /** Array of request timestamps within the current window */
  requests: RequestEntry[];
  /** Time when this entry was last accessed (for LRU cleanup) */
  lastAccessed: number;
}

/**
 * Predefined rate limit categories for different endpoint types
 */
export enum RateLimitCategory {
  /** General API endpoints: 100 requests per minute */
  GENERAL = 'general',
  /** Authentication endpoints: 10 requests per minute (stricter) */
  AUTH = 'auth',
  /** Heavy operations like scans: 30 requests per minute */
  SCAN = 'scan',
  /** Admin endpoints: 20 requests per minute */
  ADMIN = 'admin',
  /** WebSocket connections: 10 per minute */
  WEBSOCKET = 'websocket'
}

/**
 * Default rate limit configurations for each category
 */
const DEFAULT_LIMITS: Record<RateLimitCategory, { limit: number; windowMs: number }> = {
  [RateLimitCategory.GENERAL]: { limit: 100, windowMs: 60_000 },      // 100 req/min
  [RateLimitCategory.AUTH]: { limit: 10, windowMs: 60_000 },          // 10 req/min
  [RateLimitCategory.SCAN]: { limit: 30, windowMs: 60_000 },          // 30 req/min
  [RateLimitCategory.ADMIN]: { limit: 20, windowMs: 60_000 },         // 20 req/min
  [RateLimitCategory.WEBSOCKET]: { limit: 10, windowMs: 60_000 }      // 10 req/min
};

/**
 * Configuration options for the RateLimiter
 */
export interface RateLimiterConfig {
  /** Maximum number of IP entries to store (default: 10,000) */
  maxEntries?: number;
  /** Interval in ms for automatic cleanup (default: 60,000) */
  cleanupIntervalMs?: number;
  /** Custom limits that override defaults */
  customLimits?: Partial<Record<RateLimitCategory, { limit: number; windowMs: number }>>;
  /** Whether to enable verbose logging (default: false) */
  debug?: boolean;
}

/**
 * Response from rate limit check
 */
export interface RateLimitResult {
  /** Whether the request is allowed */
  allowed: boolean;
  /** Number of requests remaining in current window */
  remaining: number;
  /** Unix timestamp when the rate limit resets */
  resetTime: number;
  /** Total limit for the category */
  limit: number;
  /** Time window in milliseconds */
  windowMs: number;
  /** HTTP status code (200 or 429) */
  statusCode: number;
  /** Retry-After header value in seconds (only when limited) */
  retryAfter?: number;
}

/**
 * In-Memory Rate Limiter using Sliding Window Algorithm
 * 
 * The sliding window algorithm provides smoother rate limiting than fixed windows
 * by tracking individual request timestamps and counting only those within the
 * rolling time window.
 * 
 * @class RateLimiter
 */
export class RateLimiter {
  /** Map storing rate limit data per IP address */
  private ipMap: Map<string, IpRateLimitData> = new Map();
  
  /** Configuration settings */
  private config: Required<RateLimiterConfig>;
  
  /** Active cleanup interval handle */
  private cleanupTimer: Timer | null = null;
  
  /** Counter for total requests processed (metrics) */
  private totalRequests: number = 0;
  
  /** Counter for total rejected requests (metrics) */
  private totalRejected: number = 0;

  /**
   * Creates a new RateLimiter instance
   * @param config - Optional configuration options
   */
  constructor(config: RateLimiterConfig = {}) {
    this.config = {
      maxEntries: config.maxEntries ?? 10_000,
      cleanupIntervalMs: config.cleanupIntervalMs ?? 60_000,
      customLimits: config.customLimits ?? {},
      debug: config.debug ?? false
    };

    // Start automatic cleanup interval
    this.startCleanup();
    
    if (this.config.debug) {
      console.log('[RateLimiter] Initialized with config:', this.config);
    }
  }

  /**
   * Checks if a request from the given IP is allowed under rate limits
   * 
   * Uses sliding window algorithm:
   * 1. Remove expired timestamps from the window
   * 2. Count remaining valid requests
   * 3. If under limit, add new timestamp and allow
   * 4. If at/over limit, reject with 429
   * 
   * @param ip - Client IP address (IPv4 or IPv6)
   * @param category - Rate limit category (default: GENERAL)
   * @param limit - Optional override for max requests
   * @param windowMs - Optional override for window size in ms
   * @returns RateLimitResult with status and headers info
   * 
   * @example
   * ```typescript
   * const result = limiter.isAllowed('192.168.1.1', RateLimitCategory.AUTH);
   * if (!result.allowed) {
   *   return Response.json({ error: 'Rate limited' }, { 
   *     status: 429,
   *     headers: {
   *       'X-RateLimit-Limit': String(result.limit),
   *       'X-RateLimit-Remaining': String(result.remaining),
   *       'X-RateLimit-Reset': String(result.resetTime),
   *       'Retry-After': String(result.retryAfter)
   *     }
   *   });
   * }
   * ```
   */
  isAllowed(
    ip: string,
    category: RateLimitCategory = RateLimitCategory.GENERAL,
    limit?: number,
    windowMs?: number
  ): RateLimitResult {
    const now = Date.now();
    const limits = this.getLimits(category, limit, windowMs);
    const effectiveWindow = windowMs ?? limits.windowMs;
    const effectiveLimit = limit ?? limits.limit;

    // Get or create IP data
    let ipData = this.ipMap.get(ip);
    
    if (!ipData) {
      // Check if we're at max capacity
      if (this.ipMap.size >= this.config.maxEntries) {
        this.evictOldestEntry();
      }
      
      ipData = { requests: [], lastAccessed: now };
      this.ipMap.set(ip, ipData);
    }

    // Update last accessed time
    ipData.lastAccessed = now;

    // Sliding window: remove old entries outside the window
    const windowStart = now - effectiveWindow;
    ipData.requests = ipData.requests.filter(entry => entry.timestamp > windowStart);

    // Check if under limit
    const currentCount = ipData.requests.length;
    
    this.totalRequests++;

    if (currentCount < effectiveLimit) {
      // Allow request - add timestamp
      ipData.requests.push({ timestamp: now });
      
      this.logDebug(`${ip} [${category}] Allowed: ${currentCount + 1}/${effectiveLimit}`);
      
      return {
        allowed: true,
        remaining: effectiveLimit - currentCount - 1,
        resetTime: Math.ceil((ipData.requests[0]?.timestamp + effectiveWindow) / 1000),
        limit: effectiveLimit,
        windowMs: effectiveWindow,
        statusCode: 200
      };
    } else {
      // Reject request - rate limited
      this.totalRejected++;
      
      // Calculate retry-after based on oldest request in window
      const oldestRequest = ipData.requests[0];
      const retryAfterSeconds = Math.ceil((oldestRequest.timestamp + effectiveWindow - now) / 1000);
      
      this.logDebug(`${ip} [${category}] REJECTED: ${currentCount}/${effectiveLimit}, retry after ${retryAfterSeconds}s`);
      
      return {
        allowed: false,
        remaining: 0,
        resetTime: Math.ceil((oldestRequest.timestamp + effectiveWindow) / 1000),
        limit: effectiveLimit,
        windowMs: effectiveWindow,
        statusCode: 429,
        retryAfter: Math.max(1, retryAfterSeconds)
      };
    }
  }

  /**
   * Gets the number of remaining requests for an IP in the current window
   * 
   * @param ip - Client IP address
   * @param category - Rate limit category (default: GENERAL)
   * @returns Number of remaining requests, or -1 if IP not tracked
   */
  getRemaining(
    ip: string,
    category: RateLimitCategory = RateLimitCategory.GENERAL
  ): number {
    const ipData = this.ipMap.get(ip);
    
    if (!ipData) {
      return this.getLimits(category).limit; // Full allowance if not tracked
    }

    const limits = this.getLimits(category);
    const now = Date.now();
    const windowStart = now - limits.windowMs;
    
    // Clean up old entries and count valid ones
    const validRequests = ipData.requests.filter(entry => entry.timestamp > windowStart).length;
    
    return Math.max(0, limits.limit - validRequests);
  }

  /**
   * Gets the unix timestamp when the rate limit window resets for an IP
   * 
   * @param ip - Client IP address
   * @param category - Rate limit category (default: GENERAL)
   * @returns Unix timestamp of reset time, or 0 if IP not tracked
   */
  getResetTime(
    ip: string,
    category: RateLimitCategory = RateLimitCategory.GENERAL
  ): number {
    const ipData = this.ipMap.get(ip);
    
    if (!ipData || ipData.requests.length === 0) {
      return 0;
    }

    const limits = this.getLimits(category);
    const oldestRequest = ipData.requests[0];
    
    return Math.ceil((oldestRequest.timestamp + limits.windowMs) / 1000);
  }

  /**
   * Manually triggers cleanup of expired entries
   * Removes IPs with no recent requests and expires old timestamps
   */
  cleanup(): void {
    const now = Date.now();
    let cleanedCount = 0;
    
    for (const [ip, ipData] of this.ipMap.entries()) {
      // Remove expired timestamps (older than 2x any window for safety)
      const maxWindow = 120_000; // 2 minutes max
      const windowStart = now - maxWindow;
      ipData.requests = ipData.requests.filter(entry => entry.timestamp > windowStart);
      
      // Remove IP entries with no requests and not recently accessed
      if (ipData.requests.length === 0 && (now - ipData.lastAccessed) > maxWindow) {
        this.ipMap.delete(ip);
        cleanedCount++;
      }
    }

    if (cleanedCount > 0) {
      this.logDebug(`Cleanup: removed ${cleanedCount} stale IP entries`);
    }
  }

  /**
   * Resets rate limit data for a specific IP (for testing or admin use)
   * 
   * @param ip - Client IP address to reset
   * @returns true if IP was found and reset, false otherwise
   */
  resetIp(ip: string): boolean {
    return this.ipMap.delete(ip);
  }

  /**
   * Gets current statistics about the rate limiter
   * 
   * @returns Object containing statistics
   */
  getStats(): {
    totalTrackedIps: number;
    totalRequestsProcessed: number;
    totalRequestsRejected: number;
    memoryUsage: { entries: number; avgRequestsPerIp: number };
  } {
    let totalRequestsInMemory = 0;
    
    for (const ipData of this.ipMap.values()) {
      totalRequestsInMemory += ipData.requests.length;
    }

    return {
      totalTrackedIps: this.ipMap.size,
      totalRequestsProcessed: this.totalRequests,
      totalRequestsRejected: this.totalRejected,
      memoryUsage: {
        entries: this.ipMap.size,
        avgRequestsPerIp: this.ipMap.size > 0 ? totalRequestsInMemory / this.ipMap.size : 0
      }
    };
  }

  /**
   * Gracefully shuts down the rate limiter, stopping cleanup intervals
   */
  destroy(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    this.ipMap.clear();
    
    this.logDebug('RateLimiter destroyed');
  }

  /**
   * Gets the effective limits for a category, considering custom overrides
   */
  private getLimits(
    category: RateLimitCategory,
    limit?: number,
    windowMs?: number
  ): { limit: number; windowMs: number } {
    if (limit !== undefined || windowMs !== undefined) {
      return {
        limit: limit ?? DEFAULT_LIMITS[category].limit,
        windowMs: windowMs ?? DEFAULT_LIMITS[category].windowMs
      };
    }
    
    return this.config.customLimits[category] ?? DEFAULT_LIMITS[category];
  }

  /**
   * Evicts the least recently used IP entry when at capacity
   */
  private evictOldestEntry(): void {
    let oldestIp: string | null = null;
    let oldestTime = Infinity;
    
    for (const [ip, ipData] of this.ipMap.entries()) {
      if (ipData.lastAccessed < oldestTime) {
        oldestTime = ipData.lastAccessed;
        oldestIp = ip;
      }
    }
    
    if (oldestIp) {
      this.ipMap.delete(oldestIp);
      this.logDebug(`Evicted LRU entry: ${oldestIp}`);
    }
  }

  /**
   * Starts the automatic cleanup interval
   */
  private startCleanup(): void {
    this.cleanupTimer = setInterval(() => {
      this.cleanup();
    }, this.config.cleanupIntervalMs);

    // Don't prevent process exit
    if (typeof this.cleanupTimer === 'object' && this.cleanupTimer !== null) {
      // Bun/Node.js Timer object
      (this.cleanupTimer as unknown as { unref(): void }).unref?.();
    }
  }

  /**
   * Logs debug messages if debug mode is enabled
   */
  private logDebug(message: string): void {
    if (this.config.debug) {
      console.log(`[RateLimiter] ${message}`);
    }
  }
}

/**
 * Singleton instance for global use across services
 * Lazily initialized on first access
 */
let globalRateLimiter: RateLimiter | null = null;

/**
 * Gets the global singleton RateLimiter instance
 * Creates one if it doesn't exist
 * 
 * @param config - Optional config (only used on first call)
 * @returns The global RateLimiter instance
 * 
 * @example
 * ```typescript
 * import { getGlobalRateLimiter } from './rate-limiter';
 * 
 * const limiter = getGlobalRateLimiter({ debug: true });
 * const result = limiter.isAllowed(clientIp);
 * ```
 */
export function getGlobalRateLimiter(config?: RateLimiterConfig): RateLimiter {
  if (!globalRateLimiter) {
    globalRateLimiter = new RateLimiter(config);
  }
  return globalRateLimiter;
}

/**
 * Creates rate limit response headers for HTTP responses
 * 
 * @param result - The rate limit check result
 * @returns Record of headers to include in response
 * 
 * @example
 * ```typescript
 * const result = limiter.isAllowed(ip);
 * const headers = createRateLimitHeaders(result);
 * return new Response(JSON.stringify(data), { headers: { ...headers, 'Content-Type': 'application/json' } });
 * ```
 */
export function createRateLimitHeaders(result: RateLimitResult): Record<string, string> {
  const headers: Record<string, string> = {
    'X-RateLimit-Limit': String(result.limit),
    'X-RateLimit-Remaining': String(result.remaining),
    'X-RateLimit-Reset': String(result.resetTime)
  };
  
  if (result.retryAfter !== undefined) {
    headers['Retry-After'] = String(result.retryAfter);
  }
  
  return headers;
}

/**
 * Default export - RateLimiter class
 */
export default RateLimiter;
