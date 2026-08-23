// ============================================================================
// C2 Framework Lite - Input Validation Utilities
// For Authorized Security Testing Only
// ============================================================================

import type { 
  PayloadType, 
  Platform, 
  Architecture, 
  ListenerType,
  EvasionTechnique,
  CommandType 
} from '../types.js';

// ---------- Constants ----------

const VALID_PAYLOAD_TYPES: PayloadType[] = [
  'windows-exe',
  'powershell',
  'linux-elf',
  'macos-dylib',
  'dll-sideloading',
  'hta-html',
  'office-macro',
  'python-stager',
  'net-assembly'
];

const VALID_PLATFORMS: Platform[] = ['windows', 'linux', 'macos', 'cross-platform'];
const VALID_ARCHITECTURES: Architecture[] = ['x86', 'x64', 'arm64'];
const VALID_LISTENER_TYPES: ListenerType[] = [
  'http', 'https', 'tcp-bind', 'tcp-reverse', 
  'dns-tunnel', 'smb-named-pipe', 'websocket'
];

const VALID_EVASION_TECHNIQUES: EvasionTechnique[] = [
  'string-obfuscation',
  'amsi-bypass',
  'sleep-obfuscation',
  'process-hollowing',
  'process-injection',
  'environment-keying',
  'anti-debugging',
  'sandbox-evasion',
  'etw-bypass',
  'syscall-unhooking',
  'module-stomping',
  'callback-hollowing'
];

const VALID_COMMAND_TYPES: CommandType[] = [
  'shell', 'upload', 'download', 'screenshot', 'keylogger',
  'escalate', 'lateral-move', 'persist', 'migrate', 'memory-dump',
  'process-list', 'file-browser', 'port-scan', 'hashdump', 'mimikatz', 'custom'
];

// ---------- Validation Functions ----------

/**
 * Validate payload type
 */
export function isValidPayloadType(type: string): type is PayloadType {
  return VALID_PAYLOAD_TYPES.includes(type as PayloadType);
}

/**
 * Validate platform
 */
export function isValidPlatform(platform: string): platform is Platform {
  return VALID_PLATFORMS.includes(platform as Platform);
}

/**
 * Validate architecture
 */
export function isValidArchitecture(arch: string): arch is Architecture {
  return VALID_ARCHITECTURES.includes(arch as Architecture);
}

/**
 * Validate listener type
 */
export function isValidListenerType(type: string): type is ListenerType {
  return VALID_LISTENER_TYPES.includes(type as ListenerType);
}

/**
 * Validate evasion technique
 */
export function isValidEvasionTechnique(tech: string): tech is EvasionTechnique {
  return VALID_EVASION_TECHNIQUES.includes(tech as EvasionTechnique);
}

/**
 * Validate command type
 */
export function isValidCommandType(type: string): type is CommandType {
  return VALID_COMMAND_TYPES.includes(type as CommandType);
}

/**
 * Validate port number
 */
export function isValidPort(port: unknown): port is number {
  if (typeof port !== 'number') return false;
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

/**
 * Validate IP address or hostname
 */
export function isValidHost(host: string): boolean {
  if (!host || typeof host !== 'string') return false;
  
  // Check length limits
  if (host.length > 253) return false;
  
  // IPv4 pattern
  const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}$/;
  if (ipv4Pattern.test(host)) {
    const parts = host.split('.');
    return parts.every(p => parseInt(p) >= 0 && parseInt(p) <= 255);
  }
  
  // Hostname pattern
  const hostnamePattern = /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$/;
  return hostnamePattern.test(host);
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
 * Validate jitter configuration
 */
export function isValidJitter(jitter: { min: number; max: number }): boolean {
  if (!jitter || typeof jitter.min !== 'number' || typeof jitter.max !== 'number') {
    return false;
  }
  return (
    jitter.min >= 0 && 
    jitter.min <= 100 &&
    jitter.max >= 0 && 
    jitter.max <= 100 &&
    jitter.min <= jitter.max
  );
}

/**
 * Validate sleep interval
 */
export function isValidSleepInterval(interval: { base: number; jitter: number }): boolean {
  if (!interval || typeof interval.base !== 'number' || typeof interval.jitter !== 'number') {
    return false;
  }
  return interval.base > 0 && interval.jitter >= 0 && interval.jitter <= 100;
}

/**
 * Sanitize string input (remove dangerous characters)
 */
export function sanitizeString(input: string, maxLength: number = 1000): string {
  if (typeof input !== 'string') return '';
  
  // Remove null bytes and control characters
  let sanitized = input.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
  
  // Truncate to max length
  if (sanitized.length > maxLength) {
    sanitized = sanitized.substring(0, maxLength);
  }
  
  return sanitized.trim();
}

/**
 * Validate UUID format
 */
export function isValidUuid(uuid: string): boolean {
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return uuidPattern.test(uuid);
}

/**
 * Validate date format (ISO 8601)
 */
export function isValidDate(date: string): boolean {
  const parsed = Date.parse(date);
  return !isNaN(parsed);
}

/**
 * Validate working hours configuration
 */
export function isValidWorkingHours(hours: {
  startHour: number;
  endHour: number;
  timezone: string;
  daysOfWeek: number[];
}): boolean {
  if (!hours || !Array.isArray(hours.daysOfWeek)) return false;
  
  const { startHour, endHour, daysOfWeek } = hours;
  
  if (typeof startHour !== 'number' || typeof endHour !== 'number') return false;
  if (startHour < 0 || startHour > 23 || endHour < 0 || endHour > 23) return false;
  if (startHour >= endHour) return false;
  if (daysOfWeek.some(d => d < 0 || d > 6)) return false;
  
  return true;
}

/**
 * Rate limiter class
 */
export class RateLimiter {
  private requests: Map<string, number[]> = new Map();
  private readonly windowMs: number;
  private readonly maxRequests: number;

  constructor(windowMs: number = 60000, maxRequests: number = 100) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    
    // Clean up old entries periodically
    setInterval(() => this.cleanup(), this.windowMs);
  }

  /**
   * Check if request is allowed
   */
  isAllowed(identifier: string): boolean {
    const now = Date.now();
    const requests = this.requests.get(identifier) || [];
    
    // Filter out old requests
    const recentRequests = requests.filter(time => now - time < this.windowMs);
    
    if (recentRequests.length >= this.maxRequests) {
      return false;
    }
    
    recentRequests.push(now);
    this.requests.set(identifier, recentRequests);
    return true;
  }

  /**
   * Get remaining requests for identifier
   */
  getRemaining(identifier: string): number {
    const now = Date.now();
    const requests = this.requests.get(identifier) || [];
    const recentRequests = requests.filter(time => now - time < this.windowMs);
    return Math.max(0, this.maxRequests - recentRequests.length);
  }

  /**
   * Reset rate limit for identifier
   */
  reset(identifier: string): void {
    this.requests.delete(identifier);
  }

  /**
   * Cleanup old entries
   */
  private cleanup(): void {
    const now = Date.now();
    for (const [identifier, requests] of this.requests.entries()) {
      const recentRequests = requests.filter(time => now - time < this.windowMs);
      if (recentRequests.length === 0) {
        this.requests.delete(identifier);
      } else {
        this.requests.set(identifier, recentRequests);
      }
    }
  }
}

/**
 * Input validation result
 */
export interface ValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

/**
 * Comprehensive input validation
 */
export function validatePayloadConfig(config: Record<string, unknown>): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  // Type validation
  if (config.type && !isValidPayloadType(config.type as string)) {
    errors.push(`Invalid payload type: ${config.type}`);
  }

  // Platform validation
  if (config.platform && !isValidPlatform(config.platform as string)) {
    errors.push(`Invalid platform: ${config.platform}`);
  }

  // Architecture validation
  if (config.architecture && !isValidArchitecture(config.architecture as string)) {
    errors.push(`Invalid architecture: ${config.architecture}`);
  }

  // Listener URL validation
  if (config.listenerUrl && !isValidUrl(config.listenerUrl as string)) {
    errors.push(`Invalid listener URL: ${config.listenerUrl}`);
  }

  // Evasion techniques validation
  if (Array.isArray(config.evasionTechniques)) {
    for (const tech of config.evasionTechniques) {
      if (!isValidEvasionTechnique(tech as string)) {
        warnings.push(`Unknown evasion technique: ${tech}`);
      }
    }
  }

  // Warnings for sensitive operations
  if (config.type === 'office-macro') {
    warnings.push('Office macros are heavily monitored by security products');
  }
  if (config.evasionTechniques?.includes('amsi-bypass')) {
    warnings.push('AMSI bypass attempts may trigger advanced EDR solutions');
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings
  };
}

/**
 * Validate listener configuration
 */
export function validateListenerConfig(config: Record<string, unknown>): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  // Name validation
  if (!config.name || typeof config.name !== 'string' || config.name.length === 0) {
    errors.push('Listener name is required');
  }

  // Type validation
  if (!config.type || !isValidListenerType(config.type as string)) {
    errors.push(`Invalid or missing listener type`);
  }

  // Port validation
  if (!isValidPort(config.port)) {
    errors.push(`Invalid port: ${config.port}`);
  }

  // Host validation
  if (config.host && !isValidHost(config.host as string)) {
    errors.push(`Invalid host: ${config.host}`);
  }

  // Jitter validation
  if (config.jitter && !isValidJitter(config.jitter as { min: number; max: number })) {
    errors.push('Invalid jitter configuration');
  }

  // Working hours validation
  if (config.workingHours && !isValidWorkingHours(config.workingHours as Record<string, unknown>)) {
    errors.push('Invalid working hours configuration');
  }

  // Kill date validation
  if (config.killDate && !isValidDate(config.killDate as string)) {
    errors.push('Invalid kill date format');
  }

  // Warnings
  if (config.port && (config.port === 80 || config.port === 443)) {
    warnings.push('Standard ports may require elevated privileges');
  }
  if (config.sslEnabled && !config.sslCert) {
    warnings.push('SSL enabled but no certificate provided - will use self-signed');
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings
  };
}
