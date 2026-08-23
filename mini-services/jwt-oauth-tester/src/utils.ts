/**
 * Utility Functions for JWT/OAuth Security Tester
 * 
 * This module provides core utility functions including:
 * - Base64URL encoding/decoding (JWT standard)
 * - Timing measurement for performance tracking
 * - Input validation and sanitization
 * - Common security wordlist
 * - Response formatting helpers
 */

// ============================================================================
// BASE64URL ENCODING/DECODING (JWT Standard - RFC 7515)
// ============================================================================

/**
 * Encode a string to Base64URL format (JWT-safe, no padding)
 * Base64URL replaces + with -, / with _, and removes padding =
 */
export function base64UrlEncode(input: string | Buffer): string {
  if (typeof input === 'string') {
    input = Buffer.from(input, 'utf-8');
  }
  return input.toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

/**
 * Decode a Base64URL encoded string
 * Handles both padded and unpadded strings
 */
export function base64UrlDecode(input: string): string {
  // Add padding if needed
  let base64 = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLength = 4 - (base64.length % 4);
  if (padLength !== 4) {
    base64 += '='.repeat(padLength);
  }
  
  try {
    return Buffer.from(base64, 'base64').toString('utf-8');
  } catch {
    throw new Error(`Invalid Base64URL encoding: ${input}`);
  }
}

/**
 * Decode Base64URL to JSON object safely
 */
export function base64UrlToJson<T = unknown>(input: string): T {
  const decoded = base64UrlDecode(input);
  try {
    return JSON.parse(decoded) as T;
  } catch {
    throw new Error(`Invalid JSON in Base64URL payload: ${decoded.substring(0, 100)}...`);
  }
}

// ============================================================================
// TIMING & PERFORMANCE
// ============================================================================

/**
 * High-resolution timer for measuring execution time
 */
export class PerformanceTimer {
  private startTime: number;
  
  constructor() {
    this.startTime = performance.now();
  }
  
  /**
   * Get elapsed time in milliseconds
   */
  elapsed(): number {
    return Math.round(performance.now() - this.startTime);
  }
  
  /**
   * Reset the timer
   */
  reset(): void {
    this.startTime = performance.now();
  }
}

// ============================================================================
// INPUT VALIDATION
// ============================================================================

/**
 * Validate JWT token format (three dot-separated parts)
 */
export function isValidJwtFormat(token: string): { valid: boolean; error?: string; parts?: string[] } {
  if (!token || typeof token !== 'string') {
    return { valid: false, error: 'Token must be a non-empty string' };
  }
  
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: `JWT must have 3 parts (header.payload.signature), got ${parts.length}` };
  }
  
  if (!parts[0] || !parts[1]) {
    return { valid: false, error: 'Header and payload cannot be empty' };
  }
  
  // Signature can be empty for 'none' algorithm testing
  
  return { valid: true, parts };
}

/**
 * Validate URL format
 */
export function isValidUrl(url: string): boolean {
  try {
    new URL(url);
    return true;
  } catch {
    return false;
  }
}

/**
 * Sanitize string to prevent injection attacks
 */
export function sanitizeInput(input: string, maxLength: number = 10000): string {
  if (typeof input !== 'string') return '';
  // Remove null bytes and control characters
  let sanitized = input.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
  // Truncate if too long
  if (sanitized.length > maxLength) {
    sanitized = sanitized.substring(0, maxLength) + '...[truncated]';
  }
  return sanitized.trim();
}

/**
 * Validate OAuth client ID format
 */
export function isValidClientId(clientId: string): boolean {
  if (!clientId || typeof clientId !== 'string') return false;
  // Client IDs are typically alphanumeric with some special chars
  return /^[a-zA-Z0-9._-]+$/.test(clientId) && clientId.length <= 256;
}

// ============================================================================
// COMMON SECRETS WORDLIST FOR BRUTE FORCE TESTING
// ============================================================================

/**
 * Comprehensive wordlist of common JWT secrets used in brute force testing
 * Includes default secrets, common passwords, and leaked keys from various frameworks
 */
export const COMMON_SECRETS: readonly string[] = [
  // Empty and whitespace
  '', ' ', '\t', '\n',
  
  // Single characters
  'a', '1', '0', 'x', 's', 'k',
  
  // Very common defaults
  'secret', 'password', '123456', 'admin', 'key', 'token',
  'jwt', 'auth', 'private', 'public', 'test', 'demo',
  
  // Framework defaults
  'your-256-bit-secret',           // jwt.io default
  'my-secret-key',
  'super-secret-key',
  'top-secret-key',
  'change-me',
  'CHANGE_ME',
  'changeme',
  'default-secret',
  'DEFAULT_SECRET',
  
  // Express/JWT common
  'shhhh',
  'secret_key',
  'secretKey',
  'jwt_secret',
  'JWT_SECRET',
  'jwt-secret',
  'jsonwebtoken',
  'nodejsrest',
  
  // Environment variable names as secrets (common mistake)
  'SECRET',
  'AUTH_SECRET',
  'API_SECRET',
  'APP_SECRET',
  'TOKEN_SECRET',
  'SIGNING_KEY',
  'HMAC_KEY',
  
  // Common weak passwords
  'password1', 'password123', 'passw0rd',
  'admin123', 'admin1', 'administrator',
  'letmein', 'welcome', 'monkey', 'dragon',
  'master', 'qwerty', 'login', 'abc123',
  'iloveyou', 'trustno1', 'sunshine',
  'princess', 'football', 'shadow',
  
  // Numeric sequences
  '1234567890', '12345678', '1234567',
  '11111111', '00000000', '0123456789',
  
  // Keyboard patterns
  'qwerty123', 'qwertyuiop', 'asdfghjkl',
  'zxcvbnm', 'qazwsx', '!@#$%^&*',
  
  // API key formats
  'api-key', 'apikey', 'API_KEY',
  'access-token', 'accessToken', 'ACCESS_TOKEN',
  
  // Development/test keys
  'dev-secret', 'development', 'testing',
  'staging', 'production', 'local-dev',
  'localhost', '127.0.0.1',
  
  // Common hex strings
  'aaaaaaaaaaaaaaaa',                // 16 chars
  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', // 32 chars
  '0123456789abcdef',
  'abcdef0123456789',
  'deadbeef',
  'cafebabe',
  'feedface',
  
  // Base64-like strings
  'dGhpc2lzYXNlY3JldA==',          // "thisisasecret"
  'c2VjcmV0',                        // "secret" in base64
  
  // Laravel/Django/Rails defaults
  'some-random-string',
  'django-insecure',
  'RAILS_MASTER_KEY',
  'APP_KEY',
  
  // AWS/GCP/Azure patterns
  'aws-secret', 'aws_access_key_id',
  'google_oauth2_client_secret',
  'azure_secret',
  
  // Common JWT libraries defaults
  'my_very_secure_secret',
  'YOUR_SECRET_KEY',
  'this is a secret',
  'this.is.a.secret',
  'this_is_a_secret',
  
  // Random strings commonly used in tutorials
  'keyboard cat',
  'foo bar baz',
  'hello world',
  'test1234',
  'temp2020',
  'summer2021',
  'winter2022',
  'spring2023',
];

// ============================================================================
// RESPONSE FORMATTING
// ============================================================================

/**
 * Standard API response format
 */
export interface ApiResponse<T = unknown> {
  success: boolean;
  data: T;
  metadata: {
    tool: string;
    timestamp: string;
    executionTimeMs: number;
  };
  error?: {
    code: string;
    message: string;
    details?: unknown;
  };
}

/**
 * Create a successful API response
 */
export function createSuccessResponse<T>(
  data: T,
  executionTimeMs: number,
  tool: string = 'jwt-oauth-tester'
): ApiResponse<T> {
  return {
    success: true,
    data,
    metadata: {
      tool,
      timestamp: new Date().toISOString(),
      executionTimeMs,
    },
  };
}

/**
 * Create an error API response
 */
export function createErrorResponse(
  code: string,
  message: string,
  details?: unknown,
  executionTimeMs: number = 0,
  tool: string = 'jwt-oauth-tester'
): ApiResponse<null> {
  return {
    success: false,
    data: null,
    metadata: {
      tool,
      timestamp: new Date().toISOString(),
      executionTimeMs,
    },
    error: {
      code,
      message,
      details,
    },
  };
}

// ============================================================================
// CRYPTO HELPERS
// ============================================================================

/**
 * Convert ArrayBuffer to Hex string
 */
export function arrayBufferToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Generate random hex string of specified length
 */
export function generateRandomHex(length: number): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Simple hash function for non-critical operations
 */
export async function simpleHash(data: string): Promise<string> {
  const encoder = new TextEncoder();
  const dataBuffer = encoder.encode(data);
  const hashBuffer = await crypto.subtle.digest('SHA-256', dataBuffer);
  return arrayBufferToHex(hashBuffer);
}

// ============================================================================
// URL UTILITIES
// ============================================================================

/**
 * Parse URL and extract components safely
 */
export function parseUrlComponents(urlString: string): {
  protocol: string;
  hostname: string;
  port: string;
  path: string;
  query: Record<string, string>;
} | null {
  try {
    const url = new URL(urlString);
    const query: Record<string, string> = {};
    url.searchParams.forEach((value, key) => {
      query[key] = value;
    });
    
    return {
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port,
      path: url.pathname,
      query,
    };
  } catch {
    return null;
  }
}

/**
 * Check if URL uses secure protocol
 */
export function isSecureProtocol(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'wss:';
  } catch {
    return false;
  }
}

/**
 * Detect potential open redirect in URL
 */
export function detectOpenRedirect(url: string): {
  vulnerable: boolean;
  technique: string;
  pattern: string;
} {
  const dangerousPatterns = [
    { pattern: '//evil.com', technique: 'Protocol-relative redirect' },
    { pattern: '\\\\evil.com', technique: 'Backslash bypass' },
    { pattern: '/\\evil.com', technique: 'Backslash path traversal' },
    { pattern: 'https://evil.com', technique: 'Absolute URL redirect' },
    { pattern: 'http://evil.com', technique: 'HTTP to HTTPS downgrade' },
    { pattern: '/redirect?url=', technique: 'Open redirect parameter' },
    { pattern: '/next=', technique: 'Next parameter redirect' },
    { pattern: '/return_to=', technique: 'Return to parameter' },
    { pattern: '/target=', technique: 'Target parameter redirect' },
    { pattern: '/redirect_uri=', technique: 'OAuth redirect_uri manipulation' },
    { pattern: '%0a', technique: 'CRLF injection (newline)' },
    { pattern: '%0d', technique: 'CRLF injection (carriage return)' },
    { pattern: 'javascript:', technique: 'JavaScript URI injection' },
    { pattern: 'data:text/html', technique: 'Data URI injection' },
  ];
  
  const lowerUrl = url.toLowerCase();
  
  for (const { pattern, technique } of dangerousPatterns) {
    if (lowerUrl.includes(pattern.toLowerCase())) {
      return { vulnerable: true, technique, pattern };
    }
  }
  
  return { vulnerable: false, technique: '', pattern: '' };
}
