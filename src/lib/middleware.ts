/**
 * @fileoverview Unified Middleware Factory for SECURITI Platform
 * @module middleware
 * @description Centralized middleware system combining rate limiting, security headers,
 * and CORS handling for all 104+ mini-services.
 * 
 * Designed to work with Bun.serve() patterns and existing service architecture.
 * No external dependencies - pure TypeScript/Bun APIs.
 * 
 * Features:
 * - Rate limiting with sliding window algorithm
 * - Comprehensive security headers (OWASP compliant)
 * - Configurable CORS with origin validation
 * - Unified error handling with sanitized responses
 * - Request ID tracking for distributed tracing
 * - Metrics collection for monitoring
 * 
 * @example
 * ```typescript
 * import { createMiddleware } from './middleware';
 * 
 * const middleware = createMiddleware({
 *   enableRateLimit: true,
 *   enableSecurityHeaders: true,
 *   enableCors: true,
 *   isHttps: true,
 *   allowedOrigins: ['https://app.securiti.com']
 * });
 * 
 * // In your Bun.serve() handler:
 * Bun.serve({
 *   fetch(request) {
 *     // Check rate limit
 *     const rateLimitResult = middleware.rateLimit(request);
 *     if (!rateLimitResult.allowed) {
 *       return middleware.errorHandler(
 *         new RateLimitError(rateLimitResult),
 *         request
 *       );
 *     }
 *     
 *     // Get security + CORS headers
 *     const headers = {
 *       ...middleware.securityHeaders(),
 *       ...middleware.cors(request.headers.get('Origin')).headers
 *     };
 *     
 *     return new Response(JSON.stringify(data), { headers });
 *   }
 * });
 * ```
 */

// Re-export types from individual modules
export type { RateLimiterConfig, RateLimitResult } from './rate-limiter';
export type { SecurityHeaderConfig } from './security-headers';
export type { CorsConfiguration, CorsResponse } from './cors-config';

// Re-export enums and classes
export { RateLimiter, RateLimitCategory, getGlobalRateLimiter, createRateLimitHeaders } from './rate-limiter';
export { getSecurityHeaders, CSPPolicy, validateSecurityHeaders, buildCSP } from './security-headers';
export { corsConfig, getCorsHeaders, getPreflightHeaders, isOriginAllowed, withCors, createCorsErrorResponse, validateCorsConfig } from './cors-config';

import { RateLimiter, RateLimitCategory, RateLimitResult, createRateLimitHeaders, getGlobalRateLimiter } from './rate-limiter';
import { getSecurityHeaders, SecurityHeaderConfig } from './security-headers';
import { getCorsHeaders, getPreflightHeaders, CorsResponse, isOriginAllowed, createCorsErrorResponse } from './cors-config';

/**
 * Custom error class for rate limit violations
 */
export class RateLimitError extends Error {
  /** Rate limit check result */
  readonly result: RateLimitResult;
  
  constructor(result: RateLimitResult) {
    super(`Rate limit exceeded: ${result.remaining}/${result.limit}`);
    this.name = 'RateLimitError';
    this.result = result;
  }
}

/**
 * Custom error class for CORS violations
 */
export class CorsError extends Error {
  /** The blocked origin */
  readonly origin: string | null;
  
  constructor(origin: string | null) {
    super(`CORS policy denied for origin: ${origin || 'null'}`);
    this.name = 'CorsError';
    this.origin = origin;
  }
}

/**
 * Middleware configuration interface
 */
export interface MiddlewareConfig {
  // ===========================================
  // Rate Limiting Configuration
  // ===========================================
  
  /** Enable rate limiting (default: true) */
  enableRateLimit?: boolean;
  /** Rate limit window in milliseconds (default: 60000 = 1 minute) */
  rateLimitWindowMs?: number;
  /** Maximum requests per window (default: 100) */
  rateLimitMaxRequests?: number;
  /** Rate limit category for default limits (default: GENERAL) */
  rateLimitCategory?: RateLimitCategory;
  
  // ===========================================
  // Security Headers Configuration
  // ===========================================
  
  /** Enable security headers (default: true) */
  enableSecurityHeaders?: boolean;
  /** Whether connection is HTTPS (default: false) */
  isHttps?: boolean;
  /** Custom CSP policy override */
  customCSP?: boolean;
  /** Additional custom headers */
  additionalHeaders?: Record<string, string>;
  
  // ===========================================
  // CORS Configuration
  // ===========================================
  
  /** Enable CORS handling (default: true) */
  enableCors?: boolean;
  /** Allowed origins (overrides env var) */
  allowedOrigins?: string[];
  
  // ===========================================
  // General Configuration
  // ===========================================
  
  /** Enable request ID generation (default: true) */
  enableRequestId?: boolean;
  /** Enable error logging (default: true) */
  enableLogging?: boolean;
  /** Service name for logging (default: 'unknown') */
  serviceName?: string;
  /** Debug mode for verbose output (default: false) */
  debug?: boolean;
}

/**
 * Rate limit response from middleware check
 */
export interface RateLimitResponse extends RateLimitResult {
  /** Headers to include in 429 response */
  headers: Record<string, string>;
}

/**
 * Error response structure
 */
export interface ErrorResponse {
  /** HTTP status code */
  status: number;
  /** Response body object */
  body: Record<string, unknown>;
  /** Headers to include */
  headers: Record<string, string>;
}

/**
 * Request context passed through middleware chain
 */
export interface RequestContext {
  /** Unique request ID for tracing */
  requestId: string;
  /** Client IP address */
  ip: string;
  /** Origin header value */
  origin: string | null;
  /** HTTP method */
  method: string;
  /** Request path */
  url: string;
  /** Timestamp of request */
  timestamp: number;
}

/**
 * Parsed request information for middleware processing
 */
export interface ParsedRequest {
  /** Client IP extracted from request */
  ip: string;
  /** Origin header or null */
  origin: string | null;
  /** HTTP method (GET, POST, etc.) */
  method: string;
  /** Full URL string */
  url: string;
  /** Request path only */
  path: string;
}

/**
 * Unified Middleware Factory
 * Creates a configured set of middleware functions for use in any service.
 * 
 * @param config - Middleware configuration options
 * @returns Object containing all middleware functions
 * 
 * @example
 * ```typescript
 * // Create middleware instance for a service
 * const mw = createMiddleware({
 *   serviceName: 'api-scanner',
 *   enableRateLimit: true,
 *   rateLimitMaxRequests: 50,
 *   enableSecurityHeaders: true,
 *   isHttps: true,
 *   enableCors: true
 * });
 * 
 * // Use in handler
 * export default {
 *   async fetch(req: Request): Promise<Response> {
 *     // Handle preflight
 *     if (req.method === 'OPTIONS') {
 *       return mw.handlePreflight(req);
 *     }
 *     
 *     // Check rate limit
 *     const rl = mw.rateLimit(req);
 *     if (!rl.allowed) {
 *       return new Response(JSON.stringify(rl), { 
 *         status: 429, 
 *         headers: rl.headers 
 *       });
 *     }
 *     
 *     // Process request...
 *     const data = await handleRequest(req);
 *     
 *     // Return response with all headers
 *     return mw.createResponse(data, req);
 *   }
 * };
 * ```
 */
export function createMiddleware(config: MiddlewareConfig = {}) {
  // Apply defaults
  const cfg: Required<Omit<MiddlewareConfig, 'allowedOrigins' | 'customCSP' | 'additionalHeaders' | 'rateLimitCategory'>> & {
    allowedOrigins?: string[];
    customCSP?: boolean;
    additionalHeaders?: Record<string, string>;
    rateLimitCategory: RateLimitCategory;
  } = {
    enableRateLimit: config.enableRateLimit ?? true,
    rateLimitWindowMs: config.rateLimitWindowMs ?? 60_000,
    rateLimitMaxRequests: config.rateLimitMaxRequests ?? 100,
    rateLimitCategory: config.rateLimitCategory ?? RateLimitCategory.GENERAL,
    enableSecurityHeaders: config.enableSecurityHeaders ?? true,
    isHttps: config.isHttps ?? false,
    customCSP: config.customCSP ?? false,
    additionalHeaders: config.additionalHeaders,
    enableCors: config.enableCors ?? true,
    allowedOrigins: config.allowedOrigins,
    enableRequestId: config.enableRequestId ?? true,
    enableLogging: config.enableLogging ?? true,
    serviceName: config.serviceName ?? 'unknown',
    debug: config.debug ?? false
  };

  // Initialize rate limiter (shared singleton)
  let rateLimiter: RateLimiter;
  
  if (cfg.enableRateLimit) {
    rateLimiter = getGlobalRateLimiter({
      debug: cfg.debug,
      customLimits: {
        [RateLimitCategory.GENERAL]: {
          limit: cfg.rateLimitMaxRequests,
          windowMs: cfg.rateLimitWindowMs
        }
      }
    });
  }

  /**
   * Extracts client IP from request
   * Checks various headers for proxied environments
   */
  function extractIp(request: Request): string {
    // Try common proxy headers first
    const forwardedFor = request.headers.get('X-Forwarded-For');
    if (forwardedFor) {
      // Take first IP in chain (original client)
      return forwardedFor.split(',')[0].trim();
    }
    
    const realIp = request.headers.get('X-Real-IP');
    if (realIp) {
      return realIp.trim();
    }
    
    // For Bun.serve(), we'd need server context, fallback to unknown
    // In production, extract from server's remoteAddress
    return request.headers.get('X-Client-IP') || 'unknown';
  }

  /**
   * Parses request into structured format for middleware processing
   */
  function parseRequest(request: Request): ParsedRequest {
    const url = new URL(request.url);
    
    return {
      ip: extractIp(request),
      origin: request.headers.get('Origin'),
      method: request.method.toUpperCase(),
      url: request.url,
      path: url.pathname
    };
  }

  /**
   * Generates unique request ID
   */
  function generateRequestId(): string {
    const timestamp = Date.now().toString(36);
    const random = Math.random().toString(36).substring(2, 10);
    return `req_${timestamp}_${random}`;
  }

  /**
   * Logs message if logging enabled
   */
  function log(level: 'info' | 'warn' | 'error', message: string, data?: unknown): void {
    if (!cfg.enableLogging) return;
    
    const prefix = `[${cfg.serviceName}]`;
    const timestamp = new Date().toISOString();
    
    switch (level) {
      case 'error':
        console.error(`${timestamp} ${prefix} ERROR: ${message}`, data ?? '');
        break;
      case 'warn':
        console.warn(`${timestamp} ${prefix} WARN: ${message}`, data ?? '');
        break;
      default:
        console.log(`${timestamp} ${prefix} ${message}`, data ?? '');
    }
  }

  // ============================================
  // MIDDLEWARE FUNCTIONS
  // ============================================

  /**
   * Rate limiting middleware function
   * Checks if request should be allowed based on IP rate limits
   * 
   * @param request - The incoming Request object
   * @param category - Optional rate limit category override
   * @param limit - Optional max requests override
   * @param windowMs - Optional window size override
   * @returns RateLimitResponse with allow/deny result and headers
   */
  function rateLimit(
    request: Request,
    category?: RateLimitCategory,
    limit?: number,
    windowMs?: number
  ): RateLimitResponse {
    if (!cfg.enableRateLimit) {
      return {
        allowed: true,
        remaining: Infinity,
        resetTime: 0,
        limit: cfg.rateLimitMaxRequests!,
        windowMs: cfg.rateLimitWindowMs!,
        statusCode: 200,
        headers: {}
      };
    }

    const parsed = parseRequest(request);
    const effectiveCategory = category || cfg.rateLimitCategory;
    
    const result = rateLimiter!.isAllowed(
      parsed.ip,
      effectiveCategory,
      limit || cfg.rateLimitMaxRequests,
      windowMs || cfg.rateLimitWindowMs
    );

    // Generate headers for response
    const headers = createRateLimitHeaders(result);

    if (cfg.debug && !result.allowed) {
      log('warn', `Rate limited: ${parsed.ip} on ${parsed.path}`, result);
    }

    return {
      ...result,
      headers
    };
  }

  /**
   * Gets security headers for responses
   * Combines OWASP recommended headers with any custom additions
   * 
   * @param isHttpsOverride - Override for HTTPS detection
   * @returns Record of security header name-value pairs
   */
  function securityHeaders(isHttpsOverride?: boolean): Record<string, string> {
    if (!cfg.enableSecurityHeaders) {
      return {};
    }

    const effectiveHttps = isHttpsOverride ?? cfg.isHttps;

    return getSecurityHeaders(effectiveHttps, {
      isApiResponse: true,
      additionalHeaders: cfg.additionalHeaders
    });
  }

  /**
   * CORS handling middleware
   * Validates origin and returns appropriate headers
   * 
   * @param origin - Origin header value from request
   * @returns CorsResponse with headers and allowed status
   */
  function cors(origin: string | null): CorsResponse {
    if (!cfg.enableCors) {
      return {
        headers: {},
        allowed: true,
        origin: origin || undefined
      };
    }

    const corsResult = getCorsHeaders(origin, cfg.allowedOrigins ? {
      allowedOrigins: cfg.allowedOrigins
    } : undefined);

    if (!corsResult) {
      return {
        headers: {},
        allowed: false,
        origin: origin || undefined
      };
    }

    return corsResult;
  }

  /**
   * Handles OPTIONS preflight requests completely
   * Returns proper 204 response with all required CORS headers
   * 
   * @param request - The incoming OPTIONS request
   * @returns Response for preflight, or null if not an OPTIONS request
   */
  function handlePreflight(request: Request): Response | null {
    if (request.method !== 'OPTIONS') {
      return null;
    }

    if (!cfg.enableCors) {
      return new Response(null, { status: 204 });
    }

    const origin = request.headers.get('Origin');
    const requestedMethod = request.headers.get('Access-Control-Request-Method');
    const requestedHeaders = request.headers.get('Access-Control-Request-Headers');

    const preflightResult = getPreflightHeaders(
      origin,
      requestedMethod,
      requestedHeaders,
      cfg.allowedOrigins ? { allowedOrigins: cfg.allowedOrigins } : undefined
    );

    if (!preflightResult) {
      log('warn', 'Preflight denied', { origin, requestedMethod });
      return createCorsErrorResponse(origin);
    }

    if (cfg.debug) {
      log('info', 'Preflight allowed', { origin, method: requestedMethod });
    }

    return new Response(null, {
      status: 204,
      headers: preflightResult.headers
    });
  }

  /**
   * Standardized error handler
   * Creates consistent error responses without leaking sensitive info
   * 
   * @param error - The error that occurred
   * @param request - The original request (for context)
   * @returns ErrorResponse with status, body, and headers
   */
  function errorHandler(error: unknown, request?: Request): ErrorResponse {
    const requestId = cfg.enableRequestId ? generateRequestId() : undefined;
    
    // Determine error type and appropriate response
    if (error instanceof RateLimitError) {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        ...error.result.headers,
        ...securityHeaders()
      };
      
      if (requestId) {
        headers['X-Request-ID'] = requestId;
      }

      log('warn', 'Rate limit exceeded', { ip: parseRequest(request || new Request('')).ip });

      return {
        status: 429,
        body: {
          error: 'Too Many Requests',
          message: 'Rate limit exceeded. Please retry later.',
          code: 'RATE_LIMIT_EXCEEDED',
          retryAfter: error.result.retryAfter,
          requestId
        },
        headers
      };
    }

    if (error instanceof CorsError) {
      log('warn', 'CORS violation', { origin: error.origin });

      return {
        status: 403,
        body: {
          error: 'Forbidden',
          message: 'Cross-origin request denied.',
          code: 'CORS_FORBIDDEN',
          requestId
        },
        headers: {
          'Content-Type': 'application/json',
          ...securityHeaders(),
          ...(requestId ? { 'X-Request-ID': requestId } : {})
        }
      };
    }

    // Generic error handling
    const isProduction = process.env.NODE_ENV === 'production';
    const statusCode = error instanceof Error && 'status' in error 
      ? (error as { status: number }).status 
      : 500;

    log('error', 'Unhandled error', {
      message: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack?.split('\n').slice(0, 5).join('\n') : undefined,
      url: request?.url
    });

    return {
      status: statusCode,
      body: {
        error: statusCode >= 500 && statusCode < 600 ? 'Internal Server Error' : 'Bad Request',
        message: isProduction 
          ? 'An error occurred. Please try again later.'
          : (error instanceof Error ? error.message : 'Unknown error'),
        code: 'INTERNAL_ERROR',
        requestId
      },
      headers: {
        'Content-Type': 'application/json',
        ...securityHeaders(),
        ...(requestId ? { 'X-Request-ID': requestId } : {})
      }
    };
  }

  /**
   * Creates a complete response with all middleware headers applied
   * Convenience function for standard successful responses
   * 
   * @param data - Response body data (will be JSON stringified)
   * @param request - Original request for CORS headers
   * @param options - Additional response options
   * @returns Complete Response object
   */
  function createResponse(
    data: unknown,
    request: Request,
    options: {
      status?: number;
      contentType?: string;
      extraHeaders?: Record<string, string>;
    } = {}
  ): Response {
    const parsed = parseRequest(request);
    const requestId = cfg.enableRequestId ? generateRequestId() : undefined;

    // Merge all headers
    const headers: Record<string, string> = {
      'Content-Type': options.contentType || 'application/json; charset=utf-8',
      ...securityHeaders(),
      ...cors(parsed.origin).headers,
      ...(requestId ? { 'X-Request-ID': requestId } : {}),
      ...options.extraHeaders
    };

    // Add rate limit headers if enabled
    if (cfg.enableRateLimit) {
      const remaining = rateLimiter!.getRemaining(parsed.ip, cfg.rateLimitCategory);
      const resetTime = rateLimiter!.getResetTime(parsed.ip, cfg.rateLimitCategory);
      
      headers['X-RateLimit-Limit'] = String(cfg.rateLimitMaxRequests);
      headers['X-RateLimit-Remaining'] = String(Math.max(0, remaining));
      if (resetTime > 0) {
        headers['X-RateLimit-Reset'] = String(resetTime);
      }
    }

    const body = typeof data === 'string' ? data : JSON.stringify(data);

    if (cfg.debug) {
      log('info', `${parsed.method} ${parsed.path} -> ${options.status || 200}`);
    }

    return new Response(body, {
      status: options.status || 200,
      headers
    });
  }

  /**
   * Creates request context for logging/tracing
   * 
   * @param request - The incoming request
   * @returns RequestContext with parsed info
   */
  function createContext(request: Request): RequestContext {
    const parsed = parseRequest(request);
    
    return {
      requestId: cfg.enableRequestId ? generateRequestId() : '',
      ip: parsed.ip,
      origin: parsed.origin,
      method: parsed.method,
      url: parsed.url,
      path: parsed.path,
      timestamp: Date.now()
    };
  }

  /**
   * Runs full middleware pipeline on a request
   * Checks rate limit, validates CORS, returns early if blocked
   * 
   * @param request - Incoming request
   * @returns Object with continue flag and potential early response
   */
  function runPipeline(request: Request): {
    continue: boolean;
    response?: Response;
    context: RequestContext;
  } {
    const context = createContext(request);

    // Handle preflight
    if (request.method === 'OPTIONS') {
      const preflightResponse = handlePreflight(request);
      if (preflightResponse) {
        return { continue: false, response: preflightResponse, context };
      }
    }

    // Check rate limit
    if (cfg.enableRateLimit) {
      const rlResult = rateLimit(request);
      if (!rlResult.allowed) {
        const errorResponse = errorHandler(new RateLimitError(rlResult), request);
        return {
          continue: false,
          response: new Response(JSON.stringify(errorResponse.body), {
            status: errorResponse.status,
            headers: errorResponse.headers
          }),
          context
        };
      }
    }

    // Check CORS
    if (cfg.enableCors && context.origin) {
      const corsResult = cors(context.origin);
      if (!corsResult.allowed) {
        const errorResponse = errorHandler(new CorsError(context.origin), request);
        return {
          continue: false,
          response: new Response(JSON.stringify(errorResponse.body), {
            status: errorResponse.status,
            headers: errorResponse.headers
          }),
          context
        };
      }
    }

    return { continue: true, context };
  }

  /**
   * Gets current middleware configuration (for debugging)
   */
  function getConfig(): Readonly<typeof cfg> {
    return { ...cfg };
  }

  /**
   * Gets rate limiter statistics
   */
  function getStats() {
    if (!cfg.enableRateLimit) {
      return { rateLimiting: false };
    }
    
    return {
      rateLimiting: true,
      ...rateLimiter!.getStats()
    };
  }

  // Return public API
  return {
    /** Rate limiting check function */
    rateLimit,
    /** Get security headers */
    securityHeaders,
    /** CORS validation function */
    cors,
    /** Handle OPTIONS preflight requests */
    handlePreflight,
    /** Standardized error handler */
    errorHandler,
    /** Create complete response with all headers */
    createResponse,
    /** Parse request into components */
    parseRequest,
    /** Create request context */
    createContext,
    /** Run full middleware pipeline */
    runPipeline,
    /** Get current configuration */
    getConfig,
    /** Get rate limiter stats */
    getStats
  };
}

/**
 * Type definition for the middleware instance returned by createMiddleware
 */
export type MiddlewareInstance = ReturnType<typeof createMiddleware>;

/**
 * Default export - factory function
 */
export default createMiddleware;
