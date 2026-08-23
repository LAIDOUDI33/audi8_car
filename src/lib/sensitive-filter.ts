/**
 * SECURITI Platform - Sensitive Data Filter
 * 
 * Prevents secrets, PII, and other sensitive data from appearing in logs.
 * Recursively filters object properties matching sensitive patterns.
 * 
 * Redaction Rules:
 * - Email addresses: partially mask (u***@example.com)
 * - IP addresses: keep as-is (needed for security analysis)
 * - Passwords/password fields: full redaction [REDACTED]
 * - API keys/tokens: partial redaction (abcd****xyz)
 * - Credit cards: full redaction [REDACTED]
 * - SSN/Social Security Numbers: full redaction [REDACTED]
 * 
 * @module sensitive-filter
 * @task P3-1
 */

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

/** Filter configuration options */
export interface SensitiveFilterConfig {
  /** Enable or disable filtering */
  enabled: boolean;
  /** Custom redaction string (default: [REDACTED]) */
  redactString: string;
  /** Additional field name patterns to redact */
  additionalPatterns?: RegExp[];
  /** Field names to always keep (whitelist override) */
  whitelist?: string[];
  /** Mask email addresses */
  maskEmails: boolean;
  /** Mask credit card numbers */
  maskCreditCards: boolean;
  /** Mask SSN numbers */
  maskSSN: boolean;
  /** Partially mask long alphanumeric strings (potential tokens) */
  maskTokens: boolean;
  /** Minimum length for token detection */
  tokenMinLength: number;
}

/** Result of filtering operation */
export interface FilterResult {
  /** The filtered/sanitized object */
  data: Record<string, unknown>;
  /** Count of fields that were redacted */
  redactedCount: number;
  /** Names of fields that were redacted */
  redactedFields: string[];
}

// ============================================================================
// CONSTANTS & DEFAULTS
// ============================================================================

/** Default configuration */
const DEFAULT_CONFIG: SensitiveFilterConfig = {
  enabled: process.env.SENSITIVE_FILTER !== 'false',
  redactString: '[REDACTED]',
  maskEmails: true,
  maskCreditCards: true,
  maskSSN: true,
  maskTokens: true,
  tokenMinLength: 20,
};

/** 
 * Field name patterns that indicate sensitive data.
 * These are checked against property names (case-insensitive).
 */
const SENSITIVE_FIELD_PATTERNS: RegExp[] = [
  // Passwords and credentials
  /password/i,
  /passwd/i,
  /pwd/i,
  /secret/i,
  
  // Tokens and API keys
  /token/i,
  /api[_\-]?key/i,
  /apikey/i,
  /access[_\-]?key/i,
  /access[_\-]?token/i,
  /auth[_\-]?token/i,
  /bearer/i,
  /jwt/i,
  /session[_\-]?id/i,
  /session[_\-]?token/i,
  /refresh[_\-]?token/i,
  
  // Authorization
  /authorization/i,
  /credential/i,
  /private[_\-]?key/i,
  
  // Personal Identifiable Information (PII)
  /ssn/i,
  /social[_\-]?security/i,
  /credit[_\-]?card/i,
  /cc[_\-]?number/i,
  /cc[_\-]?cvv/i,
  /cvv/i,
  /cvc/i,
  /cvn/i,
  /card[_\-]?number/i,
  /account[_\-]?number/i,
  /bank[_\-]?account/i,
  
  // Other sensitive data
  /pin/i,
  /cryptographic/i,
  /encryption[_\-]?key/i,
  /signing[_\-]?key/i,
];

/** 
 * Patterns for detecting sensitive values regardless of field name.
 * These are checked against actual string values.
 */
const VALUE_PATTERNS: {
  pattern: RegExp;
  type: 'email' | 'credit_card' | 'ssn' | 'token';
  maskFn: (value: string) => string;
}[] = [
  // Email address: user@domain.tld
  {
    pattern: /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/,
    type: 'email',
    maskFn: maskEmail,
  },
  // Credit card (16 digits with optional separators)
  {
    pattern: /\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b/,
    type: 'credit_card',
    maskFn: () => '[REDACTED]',
  },
  // SSN format: XXX-XX-XXXX
  {
    pattern: /\b\d{3}-\d{2}-\d{4}\b/,
    type: 'ssn',
    maskFn: () => '[REDACTED]',
  },
];

// ============================================================================
// MASKING FUNCTIONS
// ============================================================================

/**
 * Mask email address - show first character of local part only
 * Example: user@example.com -> u***@example.com
 */
function maskEmail(email: string): string {
  const atIndex = email.indexOf('@');
  if (atIndex <= 0) return '[REDACTED]';
  
  const localPart = email.substring(0, atIndex);
  const domain = email.substring(atIndex);
  
  return `${localPart[0]}***${domain}`;
}

/**
 * Mask token/API key - show first 4 and last 4 characters
 * Example: abcdef1234567890xyz -> abcd****89xyz
 */
function maskToken(token: string, minLength: number = 20): string {
  if (token.length < minLength) {
    return '[REDACTED]';
  }
  
  const start = token.substring(0, 4);
  const end = token.substring(token.length - 4);
  
  return `${start}****${end}`;
}

/**
 * Check if a value looks like a potential token/key
 * Long alphanumeric strings with some special characters often indicate tokens
 */
function isPotentialToken(value: string, minLength: number): boolean {
  if (value.length < minLength) return false;
  
  // Common token formats:
  // - Base64-like strings (alphanumeric + /+ =)
  // - Hex strings
  // - UUIDs
  // - JWT-like strings (three base64 parts separated by dots)
  
  // JWT format check
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) {
    return true;
  }
  
  // Hex string (32+ chars)
  if (/^[a-fA-F0-9]{32,}$/.test(value)) {
    return true;
  }
  
  // Base64-like (long alphanumeric with possible +/=)
  if (/^[A-Za-z0-9+/=]{40,}$/.test(value)) {
    return true;
  }
  
  // Generic long alphanumeric with mixed case and numbers
  const hasUpperCase = /[A-Z]/.test(value);
  const hasLowerCase = /[a-z]/.test(value);
  const hasNumbers = /\d/..test(value);
  const hasSpecial = /[_\-.]/.test(value);
  
  // Likely a key/token if it has mixed character types
  if ((hasUpperCase && hasLowerCase && hasNumbers) || 
      (hasUpperCase && hasNumbers && hasSpecial) ||
      (hasLowerCase && hasNumbers && hasSpecial)) {
    return true;
  }
  
  return false;
}

// ============================================================================
// CORE FILTERING LOGIC
// ============================================================================

/** Track redaction statistics during filtering */
interface FilterStats {
  count: number;
  fields: string[];
}

/**
 * Recursively filter sensitive data from an object
 * 
 * @param obj - Object to filter
 * @param config - Optional filter configuration
 * @returns Filtered copy of the object with sensitive data redacted
 * 
 * @example
 * ```typescript
 * import { filterSensitive } from './lib/sensitive-filter';
 * 
 * const safeData = filterSensitive({
 *   username: 'john',
 *   email: 'john@example.com',
 *   password: 'superSecret123!',
 *   apiKey: 'sk_live_PLACEHOLDER_KEY_REPLACE_IN_REAL_USE',
 * });
 * 
 * console.log(safeData);
 * // {
 * //   username: 'john',
 * //   email: 'j***@example.com',
 * //   password: '[REDACTED]',
 * //   apiKey: 'sk_p****E_IN_REAL_USE',
 * // }
 * ```
 */
export function filterSensitive<T extends object>(
  obj: T,
  config: Partial<SensitiveFilterConfig> = {}
): T {
  const cfg: SensitiveFilterConfig = { ...DEFAULT_CONFIG, ...config };
  const stats: FilterStats = { count: 0, fields: [] };
  
  if (!cfg.enabled || obj === null || typeof obj !== 'object') {
    return obj;
  }
  
  const result = filterValue(obj, cfg, stats);
  
  return result as T;
}

/**
 * Get detailed filter results including statistics
 */
export function filterSensitiveWithStats<T extends object>(
  obj: T,
  config: Partial<SensitiveFilterConfig> = {}
): FilterResult & { data: T } {
  const cfg: SensitiveFilterConfig = { ...DEFAULT_CONFIG, ...config };
  const stats: FilterStats = { count: 0, fields: [] };
  
  const data = filterValue(obj, cfg, stats);
  
  return {
    data: data as T,
    redactedCount: stats.count,
    redactedFields: stats.fields,
  };
}

/**
 * Core recursive filtering function
 */
function filterValue(
  value: unknown,
  config: SensitiveFilterConfig,
  stats: FilterStats
): unknown {
  // Handle null/undefined
  if (value === null || value === undefined) {
    return value;
  }
  
  // Handle primitives (already filtered at assignment point)
  if (typeof value !== 'object') {
    return value;
  }
  
  // Handle arrays
  if (Array.isArray(value)) {
    return value.map(item => filterValue(item, config, stats));
  }
  
  // Handle Date objects
  if (value instanceof Date) {
    return value.toISOString();
  }
  
  // Handle Error objects
  if (value instanceof Error) {
    return {
      name: value.name,
      message: value.message,
      stack: value.stack ? filterStringForValues(value.stack, config) : undefined,
    };
  }
  
  // Handle plain objects
  if (Object.prototype.toString.call(value) === '[object Object]') {
    const result: Record<string, unknown> = {};
    
    for (const [key, val] of Object.entries(value)) {
      // Check if this field should be redacted based on name
      if (shouldRedactField(key, config)) {
        result[key] = config.redactString;
        stats.count++;
        stats.fields.push(key);
        continue;
      }
      
      // Process the value recursively
      if (val !== null && typeof val === 'object') {
        result[key] = filterValue(val, config, stats);
      } else if (typeof val === 'string') {
        // Check if string value itself contains sensitive data
        result[key] = filterStringValue(key, val, config, stats);
      } else {
        result[key] = val;
      }
    }
    
    return result;
  }
  
  // Return other types as-is (Map, Set, etc.)
  return value;
}

/**
 * Check if a field name matches any sensitive pattern
 */
function shouldRedactField(fieldName: string, config: SensitiveFilterConfig): boolean {
  // Check whitelist first
  if (config.whitelist) {
    if (config.whitelist.some(allowed => allowed.toLowerCase() === fieldName.toLowerCase())) {
      return false;
    }
  }
  
  // Check built-in patterns
  if (SENSITIVE_FIELD_PATTERNS.some(pattern => pattern.test(fieldName))) {
    return true;
  }
  
  // Check custom patterns
  if (config.additionalPatterns) {
    if (config.additionalPatterns.some(pattern => pattern.test(fieldName))) {
      return true;
    }
  }
  
  return false;
}

/**
 * Filter a string value for sensitive content
 */
function filterStringValue(
  fieldName: string,
  value: string,
  config: SensitiveFilterConfig,
  stats: FilterStats
): string {
  // Check for email in email-like fields or all strings if configured
  if (config.maskEmails) {
    const isEmailField = /email|mail/i.test(fieldName);
    if (isEmailField || VALUE_PATTERNS[0].pattern.test(value)) {
      const masked = maskEmail(value);
      if (masked !== value) {
        stats.count++;
        stats.fields.push(fieldName);
        return masked;
      }
    }
  }
  
  // Check for credit cards
  if (config.maskCreditCards && VALUE_PATTERNS[1].pattern.test(value)) {
    stats.count++;
    stats.fields.push(fieldName);
    return '[REDACTED]';
  }
  
  // Check for SSN
  if (config.maskSSN && VALUE_PATTERNS[2].pattern.test(value)) {
    stats.count++;
    stats.fields.push(fieldName);
    return '[REDACTED]';
  }
  
  // Check for potential tokens in non-whitelisted fields
  if (config.maskTokens && isPotentialToken(value, config.tokenMinLength)) {
    // Don't mask short values or obviously non-sensitive strings
    const masked = maskToken(value, config.tokenMinLength);
    if (masked !== value) {
      stats.count++;
      stats.fields.push(fieldName);
      return masked;
    }
  }
  
  return value;
}

/**
 * Filter sensitive values from a string (for error messages, etc.)
 */
function filterStringForValues(
  str: string,
  config: SensitiveFilterConfig
): string {
  let result = str;
  
  // Mask emails
  if (config.maskEmails) {
    result = result.replace(
      /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g,
      (match) => maskEmail(match)
    );
  }
  
  // Mask credit cards
  if (config.maskCreditCards) {
    result = result.replace(
      /\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}/g,
      '[REDACTED]'
    );
  }
  
  // Mask SSN
  if (config.maskSSN) {
    result = result.replace(
      /\d{3}-\d{2}-\d{4}/g,
      '[REDACTED]'
    );
  }
  
  return result;
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Quick single-value redaction
 * Useful when you know a specific value needs masking
 */
export function redactValue(value: string, type: 'email' | 'token' | 'full' = 'full'): string {
  switch (type) {
    case 'email':
      return maskEmail(value);
    case 'token':
      return maskToken(value);
    case 'full':
    default:
      return '[REDACTED]';
  }
}

/**
 * Check if an object contains any sensitive fields
 * Returns array of sensitive field names found
 */
export function findSensitiveFields(obj: object): string[] {
  const sensitiveFields: string[] = [];
  
  function scan(value: unknown, path: string = ''): void {
    if (!value || typeof value !== 'object') return;
    
    if (Array.isArray(value)) {
      value.forEach((item, i) => scan(item, `${path}[${i}]`));
      return;
    }
    
    for (const [key, val] of Object.entries(value)) {
      const fullPath = path ? `${path}.${key}` : key;
      
      if (SENSITIVE_FIELD_PATTERNS.some(p => p.test(key))) {
        sensitiveFields.push(fullPath);
      }
      
      if (val && typeof val === 'object') {
        scan(val, fullPath);
      }
    }
  }
  
  scan(obj);
  return sensitiveFields;
}

/**
 * Create a pre-configured filter instance with custom settings
 */
export function createFilter(config: Partial<SensitiveFilterConfig>) {
  const mergedConfig: SensitiveFilterConfig = { ...DEFAULT_CONFIG, ...config };
  
  return {
    /**
     * Filter an object using this instance's configuration
     */
    filter: <T extends object>(obj: T) => filterSensitive(obj, mergedConfig),
    
    /**
     * Filter with statistics
     */
    filterWithStats: <T extends object>(obj: T) => filterSensitiveWithStats(obj, mergedConfig),
    
    /**
     * Find sensitive fields in an object
     */
    findSensitive: (obj: object) => findSensitiveFields(obj),
    
    /**
     * Redact a single value
     */
    redact: (value: string, type?: 'email' | 'token' | 'full') => redactValue(value, type),
    
    /**
     * Get current configuration (read-only)
     */
    get config(): Readonly<SensitiveFilterConfig> ({ ...mergedConfig }),
  };
}

// ============================================================================
// EXPORTS
// ============================================================================

export default filterSensitive;

// Re-export types and utilities
export { maskEmail, maskToken, isPotentialToken };
