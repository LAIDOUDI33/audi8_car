/**
 * @fileoverview CORS Configuration for SECURITI Platform
 * @module cors-config
 * @description Replaces wildcard CORS with configurable, secure origin handling.
 * Provides centralized CORS configuration for all 104+ mini-services.
 * 
 * Security Features:
 * - Configurable allowed origins (no wildcards in production)
 * - Explicit method and header allowlists
 * - Proper preflight (OPTIONS) handling
 * - Credentials support with origin validation
 * - Rate limit headers exposure for client-side display
 * 
 * @example
 * ```typescript
 * import { getCorsHeaders, corsConfig, isOriginAllowed } from './cors-config';
 * 
 * // In your request handler:
 * const origin = request.headers.get('Origin');
 * const corsHeaders = getCorsHeaders(origin);
 * 
 * if (!corsHeaders) {
 *   return new Response('Forbidden', { status: 403 });
 * }
 * 
 * // For preflight requests
 * if (request.method === 'OPTIONS') {
 *   return new Response(null, { status: 204, headers: corsHeaders });
 * }
 * ```
 */

/**
 * CORS Configuration interface
 */
export interface CorsConfiguration {
  /** List of allowed origins (exact match or wildcard patterns) */
  allowedOrigins: string[];
  /** HTTP methods allowed for cross-origin requests */
  allowedMethods: string[];
  /** Request headers that can be included */
  allowedHeaders: string[];
  /** Response headers that can be exposed to JavaScript */
  exposedHeaders: string[];
  /** How long (in seconds) to cache preflight results */
  maxAge: number;
  /** Whether to allow credentials (cookies, authorization) */
  credentials: boolean;
}

/**
 * Response from CORS check
 */
export interface CorsResponse {
  /** Headers to include in response */
  headers: Record<string, string>;
  /** Whether the origin is allowed */
  allowed: boolean;
  /** The matched origin (or default for same-origin) */
  origin?: string;
}

/**
 * Default CORS Configuration
 * 
 * Origins are loaded from environment variable ALLOWED_ORIGINS (comma-separated)
 * or fall back to development defaults. Always configure explicitly for production!
 * 
 * Environment variable format:
 * ALLOWED_ORIGINS=https://app.securiti.com,https://admin.securiti.com,http://localhost:3000
 */
export const corsConfig: CorsConfiguration = {
  /**
   * Allowed origins for cross-origin requests
   * Supports exact matches and patterns:
   * - Exact: "https://example.com"
   * - Subdomain: "*.example.com" (matches any subdomain)
   * - All subpaths: "https://api.example.com/*"
   */
  allowedOrigins: parseAllowedOrigins(),
  
  /**
   * HTTP methods permitted in CORS requests
   * Limit to only what your API actually uses
   */
  allowedMethods: [
    'GET',
    'POST',
    'PUT',
    'DELETE',
    'OPTIONS',
    'PATCH'
  ],
  
  /**
   * Request headers that browsers can include
   * Be specific - avoid using "*" for security
   */
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Requested-With',
    'X-Request-ID',
    'X-API-Key',
    'Accept',
    'Origin'
  ],
  
  /**
   * Response headers exposed to client-side JavaScript
   * Include rate limit headers so clients can display them
   */
  exposedHeaders: [
    'X-RateLimit-Limit',
    'X-RateLimit-Remaining',
    'X-RateLimit-Reset',
    'Retry-After',
    'X-Request-ID',
    'X-Response-Time'
  ],
  
  /**
   * Preflight request cache duration (seconds)
   * 86400 = 24 hours (reduces preflight overhead)
   * Set lower during development for easier debugging
   */
  maxAge: process.env.NODE_ENV === 'production' ? 86400 : 300,
  
  /**
   * Allow credentials (cookies, authorization headers)
   * When true, cannot use "*" for Access-Control-Allow-Origin
   */
  credentials: true
};

/**
 * Parses allowed origins from environment variable
 * @returns Array of allowed origin strings
 */
function parseAllowedOrigins(): string[] {
  const envOrigins = process.env.ALLOWED_ORIGINS;
  
  if (envOrigins) {
    return envOrigins.split(',').map(origin => origin.trim()).filter(Boolean);
  }
  
  // Development defaults - MUST be overridden in production!
  const defaults = [
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:5173',     // Vite dev server
    'http://127.0.0.1:5173'      // Vite dev server alt
  ];
  
  // Add production domain if configured
  const prodDomain = process.env.PRODUCTION_DOMAIN;
  if (prodDomain) {
    defaults.push(`https://${prodDomain}`);
    defaults.push(`https://www.${prodDomain}`);
  }
  
  return defaults;
}

/**
 * Checks if an origin is allowed based on configuration
 * Supports exact matching and wildcard patterns (*.domain.com)
 * 
 * @param origin - The Origin header value to check
 * @param customOrigins - Optional override origins (uses config if not provided)
 * @returns true if origin is allowed, false otherwise
 * 
 * @example
 * ```typescript
 * if (!isOriginAllowed(request.headers.get('Origin'))) {
 *   return new Response('CORS Error', { status: 403 });
 * }
 * ```
 */
export function isOriginAllowed(
  origin: string | null,
  customOrigins?: string[]
): boolean {
  // Null origin (same-origin, Postman, curl, etc.) is typically allowed
  if (!origin || origin === 'null') {
    // Allow null origin for non-browser clients (Postman, server-to-server)
    // But reject for security-sensitive operations at handler level
    return true;
  }

  const origins = customOrigins ?? corsConfig.allowedOrigins;
  
  for (const allowed of origins) {
    if (origin === allowed) {
      return true; // Exact match
    }
    
    // Wildcard pattern support: *.example.com
    if (allowed.startsWith('*.')) {
      const baseDomain = allowed.slice(2); // Remove "*."
      if (origin === `https://${baseDomain}` || origin === `http://${baseDomain}`) {
        return true; // Matches base domain without subdomain
      }
      if (origin.endsWith(baseDomain)) {
        const prefix = origin.slice(0, -baseDomain.length);
        // Ensure it's a valid subdomain (has at least one dot before base)
        if (prefix.endsWith('.') && prefix.includes('.')) {
          return true;
        }
        // Also match http(s)://sub.base.domain
        if (prefix.match(/^https?:\/\/[^/]+\.$/)) {
          return true;
        }
      }
    }
    
    // Suffix wildcard: example.com/*
    if (allowed.endsWith('/*')) {
      const basePath = allowed.slice(0, -2); // Remove "/*"
      if (origin.startsWith(basePath)) {
        return true;
      }
    }
  }
  
  return false;
}

/**
 * Gets CORS headers for a response based on the requesting origin
 * Returns null if origin is not allowed (caller should respond 403)
 * 
 * @param origin - The Origin header from the request
 * @param customConfig - Optional custom CORS configuration
 * @returns CorsResponse with headers and allowed status, or null if forbidden
 * 
 * @example
 * ```typescript
 * const corsResult = getCorsHeaders(request.headers.get('Origin'));
 * 
 * if (!corsResult?.allowed) {
 *   return new Response('CORS policy denied', { status: 403 });
 * }
 * 
 * return new Response(data, { headers: corsResult.headers });
 * ```
 */
export function getCorsHeaders(
  origin: string | null,
  customConfig?: Partial<CorsConfiguration>
): CorsResponse | null {
  const config = { ...corsConfig, ...customConfig };
  
  // Validate origin
  if (!isOriginAllowed(origin, config.allowedOrigins)) {
    // Origin not in allowlist - don't set any CORS headers
    // Browser will block the response automatically
    return null;
  }
  
  const headers: Record<string, string> = {};
  
  // Access-Control-Allow-Origin must be exact origin when credentials enabled
  if (origin && origin !== 'null') {
    headers['Access-Control-Allow-Origin'] = origin;
  } else {
    // For null/same-origin requests, use first allowed origin or skip
    headers['Access-Control-Allow-Origin'] = config.allowedOrigins[0] || '*';
  }
  
  // Credentials
  if (config.credentials) {
    headers['Access-Control-Allow-Credentials'] = 'true';
  }
  
  // Exposed headers (for client JS access)
  if (config.exposedHeaders.length > 0) {
    headers['Access-Control-Expose-Headers'] = config.exposedHeaders.join(', ');
  }
  
  return {
    headers,
    allowed: true,
    origin: origin || undefined
  };
}

/**
 * Gets CORS headers specifically for preflight (OPTIONS) requests
 * Includes additional headers needed for browser preflight checks
 * 
 * @param origin - The Origin header from the request
 * @param requestedMethod - The Access-Control-Request-Method header
 * @param requestedHeaders - The Access-Control-Request-Headers header
 * @param customConfig - Optional custom CORS configuration
 * @returns CorsResponse with full preflight headers, or null if forbidden
 * 
 * @example
 * ```typescript
 * if (request.method === 'OPTIONS') {
 *   const method = request.headers.get('Access-Control-Request-Method');
 *   const headers = request.headers.get('Access-Control-Request-Headers');
 *   
 *   const preflight = getPreflightHeaders(
 *     request.headers.get('Origin'),
 *     method,
 *     headers
 *   );
 *   
 *   if (!preflight) {
 *     return new Response(null, { status: 403 });
 *   }
 *   
 *   return new Response(null, { status: 204, headers: preflight.headers });
 * }
 * ```
 */
export function getPreflightHeaders(
  origin: string | null,
  requestedMethod?: string | null,
  requestedHeaders?: string | null,
  customConfig?: Partial<CorsConfiguration>
): CorsResponse | null {
  const config = { ...corsConfig, ...customConfig };
  
  // First check if origin is allowed
  const baseCors = getCorsHeaders(origin, config);
  if (!baseCors) {
    return null;
  }
  
  const headers = { ...baseCors.headers };
  
  // Validate requested method
  if (requestedMethod && !config.allowedMethods.includes(requestedMethod.toUpperCase())) {
    return null; // Method not allowed
  }
  headers['Access-Control-Allow-Methods'] = config.allowedMethods.join(', ');
  
  // Validate requested headers
  if (requestedHeaders) {
    const requested = requestedHeaders.split(',').map(h => h.trim().toLowerCase());
    const allowedLower = config.allowedHeaders.map(h => h.toLowerCase());
    
    // Check all requested headers are in our allowlist
    const hasUnauthorizedHeader = requested.some(
      h => !allowedLower.includes(h) && !h.startsWith('x-')
    );
    
    // Allow x-* headers by convention, but check others strictly
    if (hasUnauthorizedHeader) {
      return null;
    }
  }
  headers['Access-Control-Allow-Headers'] = config.allowedHeaders.join(', ');
  
  // Preflight cache duration
  headers['Access-Control-Max-Age'] = String(config.maxAge);
  
  return {
    headers,
    allowed: true,
    origin: origin || undefined
  };
}

/**
 * Creates a CORS error response for disallowed origins
 * Returns proper HTTP 403 with explanatory message
 * 
 * @param origin - The blocked origin
 * @returns Response object with 403 status
 */
export function createCorsErrorResponse(origin: string | null): Response {
  return new Response(JSON.stringify({
    error: 'CORS Policy Violation',
    message: `Origin ${origin || 'null'} is not authorized to access this resource`,
    code: 'CORS_FORBIDDEN',
    documentation: 'Contact administrator to add your origin to the allowlist'
  }), {
    status: 403,
    headers: {
      'Content-Type': 'application/json',
      'X-CORS-Error': 'origin_not_allowed'
    }
  });
}

/**
 * Wraps a response with appropriate CORS headers
 * Utility function for adding CORS to existing responses
 * 
 * @param response - The original Response object
 * @param origin - The request Origin header
 * @param customConfig - Optional custom CORS config
 * @returns New Response with CORS headers added, or error response if origin not allowed
 * 
 * @example
 * ```typescript
 * const dataResponse = Response.json({ data: 'value' });
 * return withCors(dataResponse, request.headers.get('Origin'));
 * ```
 */
export function withCors(
  response: Response,
  origin: string | null,
  customConfig?: Partial<CorsConfiguration>
): Response {
  const corsResult = getCorsHeaders(origin, customConfig);
  
  if (!corsResult) {
    return createCorsErrorResponse(origin);
  }
  
  // Create new response with merged headers
  const newHeaders = new Headers(response.headers);
  
  for (const [key, value] of Object.entries(corsResult.headers)) {
    newHeaders.set(key, value);
  }
  
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders
  });
}

/**
 * Validates that CORS is properly configured
 * Useful for startup checks and health endpoints
 * 
 * @returns Validation result with any issues found
 */
export function validateCorsConfig(): {
  valid: boolean;
  warnings: string[];
  errors: string[];
} {
  const warnings: string[] = [];
  const errors: string[] = [];
  
  // Check for wildcard origins (security issue)
  if (corsConfig.allowedOrigins.includes('*')) {
    errors.push('Wildcard origin (*) is a security risk. Use specific origins.');
  }
  
  // Check for localhost in production
  if (process.env.NODE_ENV === 'production') {
    const hasLocalhost = corsConfig.allowedOrigins.some(
      o => o.includes('localhost') || o.includes('127.0.0.1')
    );
    if (hasLocalhost) {
      warnings.push('Localhost origins detected in production config.');
    }
  }
  
  // Check for empty origins list
  if (corsConfig.allowedOrigins.length === 0) {
    errors.push('No allowed origins configured.');
  }
  
  // Check max-age is reasonable
  if (corsConfig.maxAge > 86400) {
    warnings.push('Preflight cache > 24 hours may cause issues with config changes.');
  }
  
  // Check methods aren't too permissive
  const dangerousMethods = ['TRACE', 'CONNECT', 'PATCH'];
  const hasDangerous = corsConfig.allowedMethods.filter(m => 
    dangerousMethods.includes(m.toUpperCase())
  );
  if (hasDangerous.length > 0) {
    warnings.push(`Potentially unsafe methods allowed: ${hasDangerous.join(', ')}`);
  }
  
  return {
    valid: errors.length === 0,
    warnings,
    errors
  };
}

/**
 * Default export - corsConfig object
 */
export default corsConfig;
