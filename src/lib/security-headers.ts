/**
 * @fileoverview Security Headers Generator for HTTP Responses
 * @module security-headers
 * @description Generates comprehensive security headers for SECURITI Platform responses.
 * Implements OWASP recommended security headers for all 104+ mini-services.
 * 
 * Headers included:
 * - Content-Security-Policy: Prevents XSS, injection attacks
 * - X-Frame-Options: Prevents clickjacking
 * - X-Content-Type-Options: Prevents MIME sniffing
 * - X-XSS-Protection: Legacy browser XSS filtering
 * - Referrer-Policy: Controls referrer information leakage
 * - Permissions-Policy: Restricts browser features/APIs
 * - Strict-Transport-Security: Enforces HTTPS connections
 * - Cache-Control: Prevents caching of sensitive API responses
 * 
 * @example
 * ```typescript
 * import { getSecurityHeaders, SecurityHeaderConfig } from './security-headers';
 * 
 * // Get default security headers (for HTTPS)
 * const headers = getSecurityHeaders(true);
 * 
 * // Return response with security headers
 * return new Response(JSON.stringify(data), {
 *   headers: { ...headers, 'Content-Type': 'application/json' }
 * });
 * ```
 */

/**
 * Configuration options for security headers
 */
export interface SecurityHeaderConfig {
  /** Whether to include Content-Security-Policy header (default: true) */
  enableCSP?: boolean;
  /** Whether to include Strict-Transport-Security header (default: true) */
  enableHSTS?: boolean;
  /** Custom CSP directive to append/override (for specific endpoints) */
  customCSP?: string;
  /** Whether this is an API response (adds no-cache directives) (default: true) */
  isApiResponse?: boolean;
  /** Additional custom headers to merge */
  additionalHeaders?: Record<string, string>;
}

/**
 * Predefined CSP policies for different contexts
 */
export enum CSPPolicy {
  /** Strict policy for API endpoints */
  API_STRICT = 'api_strict',
  /** Moderate policy for web pages with inline scripts */
  WEB_MODERATE = 'web_moderate',
  /** Relaxed policy for development */
  DEVELOPMENT = 'development',
  /** Custom policy - use customCSP config */
  CUSTOM = 'custom'
}

/**
 * Default Content-Security-Policy values for different policies
 */
const CSP_POLICIES: Record<CSPPolicy, string> = {
  [CSPPolicy.API_STRICT]: [
    "default-src 'none'",
    "connect-src 'self'",
    "img-src 'self' data: blob:"
  ].join('; '),
  
  [CSPPolicy.WEB_MODERATE]: [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline'",
    "connect-src 'self' *",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'"
  ].join('; '),
  
  [CSPPolicy.DEVELOPMENT]: [
    "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "connect-src 'self' *",
    "img-src 'self' data: blob: https:",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
  ].join('; '),
  
  [CSPPolicy.CUSTOM]: ''
};

/**
 * HSTS configuration constants
 */
const HSTS_MAX_AGE = 31536000; // 1 year in seconds
const HSTS_INCLUDE_SUBDOMAINS = true;
const HSTS_PRELOAD = false; // Set true and submit to hstspreload.org for production

/**
 * Generates comprehensive security headers for HTTP responses
 * 
 * All headers follow OWASP security recommendations and are designed
 * to protect against common web vulnerabilities including:
 * - Cross-Site Scripting (XSS)
 * - Clickjacking
 * - MIME-type sniffing
 * - Cross-Site Request Forgery (CSRF) via referrer leakage
 * - Man-in-the-middle attacks via HSTS
 * 
 * @param isHttps - Whether the connection is over HTTPS (required for HSTS)
 * @param config - Optional configuration options
 * @returns Record of security header name-value pairs
 * 
 * @example
 * ```typescript
 * // For HTTPS API responses
 * const secureHeaders = getSecurityHeaders(true);
 * 
 * // For HTTP (development) responses
 * const devHeaders = getSecurityHeaders(false);
 * 
 * // With custom configuration
 * const customHeaders = getSecurityHeaders(true, {
 *   enableCSP: true,
 *   isApiResponse: true,
 *   additionalHeaders: { 'X-Custom-Header': 'value' }
 * });
 * ```
 */
export function getSecurityHeaders(
  isHttps: boolean = false,
  config: SecurityHeaderConfig = {}
): Record<string, string> {
  const {
    enableCSP = true,
    enableHSTS = true,
    customCSP,
    isApiResponse = true,
    additionalHeaders = {}
  } = config;

  const headers: Record<string, string> = {};

  // ============================================
  // Content-Security-Policy (CSP)
  // Prevents XSS by controlling resource loading
  // ============================================
  if (enableCSP) {
    const cspValue = customCSP || CSP_POLICIES[CSPPolicy.WEB_MODERATE];
    if (cspValue) {
      headers['Content-Security-Policy'] = cspValue;
    }
  }

  // ============================================
  // X-Frame-Options
  // Prevents clickjacking attacks
  // Note: Superseded by CSP's frame-ancestors but included for legacy browsers
  // ============================================
  headers['X-Frame-Options'] = 'DENY';

  // ============================================
  // X-Content-Type-Options
  // Prevents MIME-type sniffing
  // Forces browser to respect declared Content-Type
  // ============================================
  headers['X-Content-Type-Options'] = 'nosniff';

  // ============================================
  // X-XSS-Protection
  // Enables browser's built-in XSS filter (legacy)
  // Value of 0 disables it in favor of CSP
  // Included for older browser compatibility
  // ============================================
  headers['X-XSS-Protection'] = '0';

  // ============================================
  // Referrer-Policy
  // Controls how much referrer information is sent
  // strict-origin-when-cross-origin: Full URL for same-origin,
  //   origin only for cross-origin requests
  // ============================================
  headers['Referrer-Policy'] = 'strict-origin-when-cross-origin';

  // ============================================
  // Permissions-Policy (formerly Feature-Policy)
  // Restricts access to browser features/APIs
  // Disables camera, microphone, geolocation by default
  // ============================================
  headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';

  // ============================================
  // Strict-Transport-Security (HSTS)
  // Enforces HTTPS connections for specified duration
  // ONLY set on actual HTTPS responses!
  // ============================================
  if (isHttps && enableHSTS) {
    const hstsParts = [`max-age=${HSTS_MAX_AGE}`];
    
    if (HSTS_INCLUDE_SUBDOMAINS) {
      hstsParts.push('includeSubDomains');
    }
    
    if (HSTS_PRELOAD) {
      hstsParts.push('preload');
    }
    
    headers['Strict-Transport-Security'] = hstsParts.join('; ');
  }

  // ============================================
  // Cache-Control
  // Prevents caching of sensitive API responses
  // Critical for authentication and data endpoints
  // ============================================
  if (isApiResponse) {
    headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, proxy-revalidate';
    headers['Pragma'] = 'no-cache';
    headers['Expires'] = '0';
  }

  // ============================================
  // Additional security headers
  // ============================================
  
  // Cross-Origin Opener Policy (COOP)
  // Isolate browsing context from potential attackers
  headers['Cross-Origin-Opener-Policy'] = 'same-origin';
  
  // Cross-Origin Embedder Policy (COEP)
  // Requires explicit CORS checks for cross-origin resources
  headers['Cross-Origin-Embedder-Policy'] = 'require-corp';

  // Cross-Origin Resource Policy
  // Controls how resources can be loaded cross-origin
  headers['Cross-Origin-Resource-Policy'] = 'same-site';

  // ============================================
  // Merge any additional custom headers
  // ============================================
  Object.assign(headers, additionalHeaders);

  return headers;
}

/**
 * Generates minimal security headers for non-sensitive responses
 * Use for static assets or public content that can be cached
 * 
 * @param maxAge - Maximum cache age in seconds (default: 86400 = 24 hours)
 * @returns Record of security header name-value pairs
 */
export function getPublicCacheHeaders(maxAge: number = 86400): Record<string, string> {
  return {
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'X-XSS-Protection': '0',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cache-Control': `public, max-age=${maxAge}, must-revalidate`,
    'Cross-Origin-Resource-Policy': 'cross-origin'
  };
}

/**
 * Generates security headers specifically for API error responses
 * Ensures errors don't leak information and aren't cached
 * 
 * @returns Record of security header name-value pairs
 */
export function getErrorHeaders(): Record<string, string> {
  return {
    ...getSecurityHeaders(true, { isApiResponse: true }),
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Error-Code': 'SEC_ERROR' // Generic error code, no details leaked
  };
}

/**
 * Validates that required security headers are present in a response
 * Useful for testing and compliance checking
 * 
 * @param headers - Headers object to validate
 * @returns Object with validation results
 */
export function validateSecurityHeaders(
  headers: Record<string, string>
): {
  valid: boolean;
  missing: string[];
  optionalMissing: string[];
} {
  const requiredHeaders = [
    'X-Frame-Options',
    'X-Content-Type-Options',
    'Referrer-Policy',
    'Permissions-Policy'
  ];

  const recommendedHeaders = [
    'Content-Security-Policy',
    'Strict-Transport-Security',
    'Cross-Origin-Opener-Policy',
    'Cross-Origin-Embedder-Policy'
  ];

  const missing = requiredHeaders.filter(h => !(h in headers));
  const optionalMissing = recommendedHeaders.filter(h => !(h in headers));

  return {
    valid: missing.length === 0,
    missing,
    optionalMissing
  };
}

/**
 * Creates a Content-Security-Policy string from components
 * Useful for building dynamic CSP based on request context
 * 
 * @param components - CSP directive components
 * @returns Complete CSP string
 */
export function buildCSP(components: {
  defaultSrc?: string[];
  scriptSrc?: string[];
  styleSrc?: string[];
  connectSrc?: string[];
  imgSrc?: string[];
  fontSrc?: string[];
  frameSrc?: string[];
  frameAncestors?: string[];
  objectSrc?: string[];
  mediaSrc?: string[];
  manifestSrc?: string[];
}): string {
  const directives: string[] = [];

  const addDirective = (name: string, values?: string[]) => {
    if (values && values.length > 0) {
      directives.push(`${name} ${values.join(' ')}`);
    }
  };

  addDirective('default-src', components.defaultSrc ?? ["'self'"]);
  addDirective('script-src', components.scriptSrc);
  addDirective('style-src', components.styleSrc);
  addDirective('connect-src', components.connectSrc);
  addDirective('img-src', components.imgSrc);
  addDirective('font-src', components.fontSrc);
  addDirective('frame-src', components.frameSrc);
  addDirective('frame-ancestors', components.frameAncestors ?? ["'none'"]);
  addDirective('object-src', components.objectSrc ?? ["'none'"]);
  addDirective('media-src', components.mediaSrc);
  addDirective('manifest-src', components.manifestSrc);

  return directives.join('; ');
}

/**
 * Default export - getSecurityHeaders function
 */
export default getSecurityHeaders;
