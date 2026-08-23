/**
 * SECURITI Platform - Request Context Tracking
 * 
 * Uses AsyncLocalStorage for request-scoped data propagation.
 * This allows any code running within a request handler to access
 * request-specific data without explicit parameter passing.
 * 
 * Features:
 * - Request ID (UUID) tracking for distributed tracing
 * - Start time for duration calculation
 * - User ID from JWT after authentication
 * - IP address and User-Agent logging
 * - Correlation ID for cross-service tracing
 * 
 * @module request-context
 * @task P3-1
 */

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

/** 
 * Per-request context stored in AsyncLocalStorage 
 */
export interface RequestContext {
  /** Unique identifier for this request (UUID format) */
  requestId: string;
  /** High-resolution timestamp when request started */
  startTime: [number, number];
  /** Authenticated user ID (set after JWT validation) */
  userId?: string;
  /** Client IP address */
  ipAddress?: string;
  /** Client User-Agent string */
  userAgent?: string;
  /** Correlation ID for distributed tracing across services */
  correlationId?: string;
  /** Session ID if available */
  sessionId?: string;
  /** Original request path */
  path?: string;
  /** HTTP method */
  method?: string;
  /** Custom context data for middleware/services */
  custom: Record<string, unknown>;
}

/** Minimal request-like interface for initialization */
export interface RequestContextInit {
  headers?: Record<string, string | undefined>;
  socket?: { remoteAddress?: string };
  url?: string;
  method?: string;
  /** Pre-existing request ID from upstream service */
  requestId?: string;
  /** Pre-existing correlation ID */
  correlationId?: string;
}

/** Express/Next.js compatible request object shape */
export interface IncomingMessageLike {
  headers: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string };
  url?: string;
  method?: string;
}

// ============================================================================
// CONSTANTS
// ============================================================================

/** Header names for request tracing */
const HEADERS = {
  REQUEST_ID: 'x-request-id',
  CORRELATION_ID: 'x-correlation-id',
  FORWARDED_FOR: 'x-forwarded-for',
  REAL_IP: 'x-real-ip',
  USER_AGENT: 'user-agent',
} as const;

/** Default header lookup (case-insensitive) */
function getHeader(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  // Try exact match first
  const value = headers[name];
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value[0];
  
  // Case-insensitive search
  const lowerName = name.toLowerCase();
  for (const [key, val] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerName) {
      if (typeof val === 'string') return val;
      if (Array.isArray(val)) return val[0];
    }
  }
  
  return undefined;
}

/**
 * Generate UUID v4
 * Uses crypto.randomUUID() when available, falls back to Math.random()
 */
function generateUUID(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  
  // Fallback implementation
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

/**
 * Extract client IP address from request
 * Priority: X-Forwarded-For > X-Real-IP > socket.remoteAddress
 */
function extractClientIP(request: RequestContextInit | IncomingMessageLike): string | undefined {
  const headers = 'headers' in request ? request.headers : {};
  
  // Check X-Forwarded-For (may contain multiple IPs)
  const forwardedFor = getHeader(headers, HEADERS.FORWARDED_FOR);
  if (forwardedFor) {
    // Take first IP in chain (original client)
    return forwardedFor.split(',')[0].trim();
  }
  
  // Check X-Real-IP
  const realIP = getHeader(headers, HEADERS.REAL_IP);
  if (realIP) {
    return realIP;
  }
  
  // Fall back to socket address
  if ('socket' in request && request.socket?.remoteAddress) {
    return request.socket.remoteAddress;
  }
  
  return undefined;
}

/**
 * Extract User-Agent from request
 */
function extractUserAgent(request: RequestContextInit | IncomingMessageLike): string | undefined {
  const headers = 'headers' in request ? request.headers : {};
  return getHeader(headers, HEADERS.USER_AGENT);
}

// ============================================================================
// ASYNC LOCAL STORAGE IMPLEMENTATION
// ============================================================================

/**
 * AsyncLocalStorage instance for request-scoped context
 * This is the core mechanism that allows context propagation
 * through async call chains without explicit parameter passing.
 */
let asyncLocalStorage: AsyncLocalStorage<RequestContext> | null = null;

/**
 * Initialize or get the AsyncLocalStorage instance
 */
function getStorage(): AsyncLocalStorage<RequestContext> {
  if (!asyncLocalStorage) {
    try {
      asyncLocalStorage = new AsyncLocalStorage<RequestContext>();
    } catch {
      // Fallback for environments without AsyncLocalStorage support
      console.warn('[RequestContext] AsyncLocalStorage not available, using fallback');
      asyncLocalStorage = null as unknown as AsyncLocalStorage<RequestContext>;
    }
  }
  return asyncLocalStorage!;
}

// ============================================================================
// CONTEXT INITIALIZATION & ACCESS
// ============================================================================

/**
 * Initialize a new request context and run callback within it
 * 
 * This should be called at the start of each request handler.
 * The callback will execute with the context available via getContext().
 * 
 * @param request - Request object or initialization options
 * @param callback - Function to execute with context available
 * @returns Return value of callback
 * 
 * @example
 * ```typescript
 * // In a middleware or route handler
 * export async function GET(req: NextRequest) {
 *   return initContext(req, async () => {
 *     const requestId = getRequestId(); // Available!
 *     // ... handle request
 *     return NextResponse.json({ requestId });
 *   });
 * }
 * ```
 */
export function initContext<T>(
  request: RequestContextInit | IncomingMessageLike,
  callback: () => T
): T {
  const storage = getStorage();
  
  // Extract values from request
  const headers = 'headers' in request ? request.headers : (request as RequestContextInit).headers || {};
  
  // Get or generate request ID
  let requestId: string;
  const existingRequestId = getHeader(headers, HEADERS.REQUEST_ID) || 
                           (request as RequestContextInit).requestId;
  if (existingRequestId) {
    requestId = existingRequestId;
  } else {
    requestId = `req_${generateUUID().replace(/-/g, '').substring(0, 24)}`;
  }
  
  // Get or generate correlation ID
  let correlationId: string | undefined;
  const existingCorrelationId = getHeader(headers, HEADERS.CORRELATION_ID) ||
                                (request as RequestContextInit).correlationId;
  if (existingCorrelationId) {
    correlationId = existingCorrelationId;
  } else {
    correlationId = `corr_${generateUUID().replace(/-/g, '').substring(0, 16)}`;
  }
  
  // Build context
  const context: RequestContext = {
    requestId,
    startTime: process.hrtime(), // High-resolution timing
    ipAddress: extractClientIP(request),
    userAgent: extractUserAgent(request),
    correlationId,
    path: 'url' in request ? request.url : undefined,
    method: 'method' in request ? request.method : undefined,
    custom: {},
  };

  // Run callback within context
  return storage.run(context, callback);
}

/**
 * Initialize context from raw headers object (simplified)
 * Useful for non-standard HTTP frameworks or testing
 */
export function initContextFromHeaders(
  headers: Record<string, string | undefined>,
  callback: () => void
): void {
  initContext(
    { headers } as RequestContextInit,
    callback
  );
}

/**
 * Get current request context
 * Returns undefined if called outside of a request handler
 */
export function getContext(): RequestContext | undefined {
  const storage = getStorage();
  return storage.getStore();
}

/**
 * Get current request ID
 * Throws if called outside of request context
 */
export function getRequestId(): string {
  const ctx = getContext();
  if (!ctx) {
    // Return a fallback ID for non-request contexts
    return `fallback_${generateUUID().replace(/-/g, '').substring(0, 16)}`;
  }
  return ctx.requestId;
}

/**
 * Get current user ID (set after authentication)
 */
export function getUserId(): string | undefined {
  return getContext()?.userId;
}

/**
 * Set user ID in current context (call after JWT validation)
 */
export function setUserId(userId: string): void {
  const ctx = getContext();
  if (ctx) {
    ctx.userId = userId;
  }
}

/**
 * Get client IP address
 */
export function getClientIP(): string | undefined {
  return getContext()?.ipAddress;
}

/**
 * Get correlation ID for distributed tracing
 */
export function getCorrelationId(): string | undefined {
  return getContext()?.correlationId;
}

/**
 * Calculate elapsed time since request started
 * Returns milliseconds with microsecond precision
 */
export function getDuration(): number {
  const ctx = getContext();
  if (!ctx?.startTime) return 0;
  
  const [seconds, nanoseconds] = process.hrtime(ctx.startTime);
  return seconds * 1000 + nanoseconds / 1e6;
}

/**
 * Get human-readable duration string
 */
export function getDurationString(): string {
  const ms = getDuration();
  if (ms < 1000) return `${ms.toFixed(2)}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(2)}s`;
  return `${Math.floor(ms / 60000)}m${((ms % 60000) / 1000).toFixed(0)}s`;
}

/**
 * Store custom value in request context
 */
export function setContextValue(key: string, value: unknown): void {
  const ctx = getContext();
  if (ctx) {
    ctx.custom[key] = value;
  }
}

/**
 * Get custom value from request context
 */
export function getContextValue<T = unknown>(key: string): T | undefined {
  return getContext()?.custom[key] as T | undefined;
}

/**
 * Get full context summary (useful for logging)
 */
export function getContextSummary(): Record<string, unknown> {
  const ctx = getContext();
  if (!ctx) {
    return {
      requestId: getRequestId(),
      warning: 'No active request context',
    };
  }
  
  return {
    requestId: ctx.requestId,
    userId: ctx.userId,
    ipAddress: ctx.ipAddress,
    correlationId: ctx.correlationId,
    path: ctx.path,
    method: ctx.method,
    duration: getDuration(),
    customKeys: Object.keys(ctx.custom),
  };
}

// ============================================================================
// MIDDLEWARE HELPERS
// ============================================================================

/**
 * Create a Next.js/Express middleware-compatible wrapper
 * that automatically initializes request context
 * 
 * @example
 * ```typescript
 * // Next.js middleware.ts
 * import { createMiddleware } from './lib/request-context';
 * 
 * export const middleware = createMiddleware({
 *   excludePatterns: ['/_next', '/api/health', '/static'],
 * });
 * ```
 */
export function createRequestHandler(options?: {
  excludePatterns?: RegExp[];
  onContextInit?: (ctx: RequestContext) => void;
}) {
  const excludePatterns = options?.excludePatterns || [];
  
  return function handler<T extends { url?: string; method?: string; headers?: Record<string, unknown> }>(
    request: T,
    handlerFn: () => Response | Promise<Response>
  ): Promise<Response> | Response {
    // Check exclusions
    const url = typeof request.url === 'string' ? request.url : '';
    const shouldExclude = excludePatterns.some(pattern => pattern.test(url));
    
    if (shouldExclude) {
      return handlerFn();
    }
    
    // Convert to our expected format
    const reqInit: RequestContextInit = {
      headers: (request.headers as Record<string, string | undefined>) || {},
      url,
      method: request.method,
    };
    
    return initContext(reqInit, handlerFn);
  };
}

// ============================================================================
// EXPORTS
// ============================================================================

export default {
  initContext,
  getContext,
  getRequestId,
  getUserId,
  setUserId,
  getClientIP,
  getCorrelationId,
  getDuration,
  getDurationString,
  setContextValue,
  getContextValue,
  getContextSummary,
  createRequestHandler,
};
