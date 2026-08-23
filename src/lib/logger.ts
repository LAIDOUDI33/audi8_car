/**
 * SECURITI Platform - Structured JSON Logger (Production-Ready)
 * 
 * Compatible with: ELK Stack, Splunk, CloudWatch, Datadog, etc.
 * 
 * Features:
 * - Log levels: DEBUG, INFO, WARN, ERROR, FATAL, AUDIT
 * - Structured JSON output (machine-parseable)
 * - Request tracing (X-Request-ID)
 * - Sensitive data filtering (passwords, tokens, keys)
 * - Performance timing
 * - Stack traces for errors
 * - File/line number in development
 * - Async logging with buffered writes
 * - Log rotation support
 * 
 * @module logger
 * @task P3-1
 */

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

/** Supported log levels in order of severity */
export type LogLevel = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR' | 'FATAL' | 'AUDIT';

/** Log level numeric values for comparison */
const LOG_LEVEL_VALUES: Record<LogLevel, number> = {
  DEBUG: 10,
  INFO: 20,
  WARN: 30,
  ERROR: 40,
  FATAL: 50,
  AUDIT: 25, // Between INFO and WARN for visibility
};

/** Audit details interface for security-relevant events */
export interface AuditDetails {
  userId?: string;
  action: string;
  resource: string;
  resourceId?: string;
  ip?: string;
  userAgent?: string;
  success: boolean;
  details?: object;
}

/** Core log entry structure */
interface LogEntry {
  timestamp: string;
  level: LogLevel;
  message: string;
  service: string;
  requestId?: string;
  userId?: string;
  duration?: number;
  meta?: object;
  error?: {
    name: string;
    message: string;
    stack?: string;
    code?: string;
  };
  [key: string]: unknown;
}

/** Logger configuration options */
export interface LoggerConfig {
  /** Minimum level to log */
  level: LogLevel;
  /** Output format: json or pretty */
  format: 'json' | 'pretty';
  /** Optional file path for output */
  filePath?: string;
  /** Service name identifier */
  service: string;
  /** Enable sensitive data filtering */
  filterSensitive: boolean;
  /** Include file/line numbers (dev mode) */
  includeSource: boolean;
  /** Max buffer size before flush */
  bufferSize: number;
  /** Flush interval in ms */
  flushInterval: number;
  /** Max file size in bytes before rotation */
  maxFileSize: number;
  /** Number of rotated files to keep */
  maxFiles: number;
}

/** Timer handle returned by time() method */
export type TimerHandle = () => void;

/** Main Logger interface */
export interface Logger {
  debug(message: string, meta?: object): void;
  info(message: string, meta?: object): void;
  warn(message: string, meta?: object): void;
  error(message: string, error?: Error, meta?: object): void;
  fatal(message: string, error?: Error, meta?: object): void;
  audit(action: string, details: AuditDetails): void;
  child(context: object): Logger;
  time(label: string): TimerHandle;
  flush(): Promise<void>;
}

// ============================================================================
// DEFAULTS & CONSTANTS
// ============================================================================

const DEFAULT_CONFIG: LoggerConfig = {
  level: (process.env.LOG_LEVEL as LogLevel) || 'info',
  format: (process.env.LOG_FORMAT as 'json' | 'pretty') || 'json',
  filePath: process.env.LOG_FILE || undefined,
  service: process.env.SERVICE_NAME || 'securiti-platform',
  filterSensitive: process.env.SENSITIVE_FILTER !== 'false',
  includeSource: process.env.NODE_ENV === 'development',
  bufferSize: 50,
  flushInterval: 5000,
  maxFileSize: 50 * 1024 * 1024, // 50MB
  maxFiles: 10,
};

/** Sensitive field name patterns to redact */
const SENSITIVE_PATTERNS = [
  /password/i,
  /passwd/i,
  /secret/i,
  /token/i,
  /api[_-]?key/i,
  /apikey/i,
  /authorization/i,
  /credential/i,
  /private/i,
  /access[_-]?key/i,
  /auth/i,
  /session/i,
  /cookie/i,
  /ssn/i,
  /social[_-]?security/i,
  /credit[_-]?card/i,
  /cc[_-]?number/i,
  /cvv/i,
  /cvc/i,
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Get current ISO timestamp with millisecond precision
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Generate a unique request ID if not provided
 */
function generateRequestId(): string {
  const timestamp = Date.now().toString(36);
  const random = Math.random().toString(36).substring(2, 10);
  return `req_${timestamp}${random}`;
}

/**
 * Check if a log level should be logged based on configured minimum level
 */
function shouldLog(messageLevel: LogLevel, configLevel: LogLevel): boolean {
  return LOG_LEVEL_VALUES[messageLevel] >= LOG_LEVEL_VALUES[configLevel];
}

/**
 * Format log entry as JSON string
 */
function formatJson(entry: LogEntry): string {
  return JSON.stringify(entry);
}

/**
 * Format log entry as pretty-printed string for development
 */
function formatPretty(entry: LogEntry): string {
  const colors: Record<LogLevel, string> = {
    DEBUG: '\x1b[36m',   // Cyan
    INFO: '\x1b[32m',    // Green
    WARN: '\x1b[33m',    // Yellow
    ERROR: '\x1b[31m',   // Red
    FATAL: '\x1b[35m',   // Magenta
    AUDIT: '\x1b[34m',   // Blue
  };
  const reset = '\x1b[0m';
  const color = colors[entry.level] || '';
  
  const parts = [
    `${color}[${entry.level}]${reset}`,
    entry.timestamp,
    `[${entry.service}]`,
  ];
  
  if (entry.requestId) {
    parts.push(`(${entry.requestId})`);
  }
  
  parts.push(entry.message);
  
  if (entry.meta && Object.keys(entry.meta).length > 0) {
    parts.push('\n  Meta:', JSON.stringify(entry.meta, null, 2));
  }
  
  if (entry.error) {
    parts.push(
      `\n  Error: ${entry.error.name}: ${entry.error.message}`,
      entry.error.stack ? `\n  Stack: ${entry.error.stack}` : ''
    );
  }
  
  if (entry.duration !== undefined) {
    parts.push(`\n  Duration: ${entry.duration}ms`);
  }
  
  return parts.join(' ');
}

/**
 * Extract error information safely
 */
function extractError(error?: Error): LogEntry['error'] {
  if (!error) return undefined;
  
  return {
    name: error.name || 'Error',
    message: error.message || 'Unknown error',
    stack: error.stack,
    ...(error instanceof Error && 'code' in error ? { code: (error as Error & { code: string }).code } : {}),
  };
}

/**
 * Try to get caller source info (file, line) in development
 */
function getSourceInfo(): { file: string; line: number } | undefined {
  // This is a simplified version - in production, we'd use stack parsing
  // or source-map support
  if (process.env.NODE_ENV === 'development') {
    try {
      const stack = new Error().stack;
      if (stack) {
        const lines = stack.split('\n');
        // Skip internal frames, find the actual caller
        for (let i = 3; i < Math.min(lines.length, 10); i++) {
          const match = lines[i].match(/at\s+(.+?)\s+\((.+?):(\d+):\d+\)/);
          if (match && !match[2].includes('logger.ts')) {
            return { file: match[2], line: parseInt(match[3], 10) };
          }
          // Also try "at file:line:col" format
          const match2 = lines[i].match(/at\s+(.+?):(\d+):\d+/);
          if (match2 && !match2[1].includes('logger.ts')) {
            return { file: match2[1], line: parseInt(match2[2], 10) };
          }
        }
      }
    } catch {
      // Source info extraction failed silently
    }
  }
  return undefined;
}

// ============================================================================
// FILE WRITER WITH ROTATION
// ============================================================================

class LogWriter {
  private buffer: string[] = [];
  private currentFileSize = 0;
  private fileIndex = 0;
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  private writing = false;

  constructor(
    private filePath: string,
    private maxFileSize: number,
    private maxFiles: number,
    private onFlush?: () => void
  ) {
    // Start periodic flush
    this.flushTimer = setInterval(() => this.flush(), 5000);
    // Don't prevent process exit
    if (this.flushTimer.unref) {
      this.flushTimer.unref();
    }
  }

  /**
   * Add entry to write buffer
   */
  async write(line: string): Promise<void> {
    this.buffer.push(line);
    
    if (this.buffer.length >= DEFAULT_CONFIG.bufferSize) {
      await this.flush();
    }
  }

  /**
   * Flush buffer to disk
   */
  async flush(): Promise<void> {
    if (this.buffer.length === 0 || this.writing) return;
    
    this.writing = true;
    const linesToWrite = [...this.buffer];
    this.buffer = [];
    
    try {
      // Check if we need to rotate
      if (this.currentFileSize >= this.maxFileSize) {
        await this.rotateFiles();
      }
      
      const content = linesToWrite.join('\n') + '\n';
      
      // Use Bun.file() API if available, otherwise fallback
      if (typeof Bun !== 'undefined' && Bun.write) {
        const file = Bun.file(this.filePath);
        // Append mode using text encoder
        const encoder = new TextEncoder();
        await Bun.write(this.filePath, content, { create: true, append: true });
      } else {
        // Node.js fallback - use appendFile via dynamic import
        try {
          const fs = await import('fs/promises');
          await fs.appendFile(this.filePath, content, 'utf-8');
        } catch {
          // File system not available, skip file writing
        }
      }
      
      this.currentFileSize += Buffer.byteLength(content, 'utf-8');
      this.onFlush?.();
    } catch (error) {
      // Log to console as last resort
      console.error('[Logger] Failed to write to file:', error);
      // Put failed entries back
      this.buffer.unshift(...linesToWrite);
    } finally {
      this.writing = false;
    }
  }

  /**
   * Rotate log files
   */
  private async rotateFiles(): Promise<void> {
    try {
      if (typeof Bun !== 'undefined') {
        // Bun environment
        for (let i = this.maxFiles - 1; i >= 1; i--) {
          const oldPath = i === 1 ? this.filePath : `${this.filePath}.${i - 1}`;
          const newPath = `${this.filePath}.${i}`;
          try {
            const file = Bun.file(oldPath);
            if (await file.exists()) {
              const content = await file.text();
              await Bun.write(newPath, content);
            }
          } catch {
            // Skip missing files
          }
        }
        // Delete oldest if it exists
        const oldestFile = Bun.file(`${this.filePath}.${this.maxFiles}`);
        if (await oldestFile.exists()) {
          // Would need filesystem delete which Bun supports differently
        }
      } else {
        // Node.js fallback
        const fs = await import('fs/promises');
        const path = await import('path');
        
        for (let i = this.maxFiles - 1; i >= 1; i--) {
          const oldPath = i === 1 ? this.filePath : `${this.filePath}.${i - 1}`;
          const newPath = `${this.filePath}.${i}`;
          try {
            await fs.rename(oldPath, newPath);
          } catch {
            // Skip missing files
          }
        }
        
        // Delete oldest
        try {
          await fs.unlink(`${this.filePath}.${this.maxFiles}`);
        } catch {
          // May not exist
        }
      }
      
      this.currentFileSize = 0;
      this.fileIndex++;
    } catch (error) {
      console.error('[Logger] Rotation failed:', error);
    }
  }

  /**
   * Cleanup and stop writer
   */
  async close(): Promise<void> {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
    }
    await this.flush();
  }
}

// ============================================================================
// MAIN LOGGER IMPLEMENTATION
// ============================================================================

/**
 * Production-ready structured JSON logger
 * 
 * @example
 * ```typescript
 * const logger = createLogger({ service: 'my-service' });
 * 
 * logger.info('Service started', { version: '1.0.0' });
 * logger.error('Operation failed', err, { operation: 'db-query' });
 * 
 * const timer = logger.time('expensive-operation');
 * // ... do work ...
 * timer(); // Logs duration automatically
 * ```
 */
class SecuritiLogger implements Logger {
  private config: LoggerConfig;
  private context: Record<string, unknown> = {};
  private writer: LogWriter | null = null;
  private timers: Map<string, number> = new Map();

  constructor(config: Partial<LoggerConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    
    // Initialize file writer if path specified
    if (this.config.filePath) {
      this.writer = new LogWriter(
        this.config.filePath,
        this.config.maxFileSize,
        this.config.maxFiles
      );
    }
    
    // Register shutdown handler
    this.registerShutdownHandler();
  }

  /**
   * Log at DEBUG level
   */
  debug(message: string, meta?: object): void {
    this.log('DEBUG', message, undefined, meta);
  }

  /**
   * Log at INFO level
   */
  info(message: string, meta?: object): void {
    this.log('INFO', message, undefined, meta);
  }

  /**
   * Log at WARN level
   */
  warn(message: string, meta?: object): void {
    this.log('WARN', message, undefined, meta);
  }

  /**
   * Log at ERROR level with optional error object
   */
  error(message: string, error?: Error, meta?: object): void {
    this.log('ERROR', message, error, meta);
  }

  /**
   * Log at FATAL level - indicates application-critical failure
   */
  fatal(message: string, error?: Error, meta?: object): void {
    this.log('FATAL', message, error, meta);
  }

  /**
   * Log an audit event for security-relevant actions
   */
  audit(action: string, details: AuditDetails): void {
    const entry: LogEntry = {
      timestamp: getTimestamp(),
      level: 'AUDIT',
      message: `AUDIT: ${action}`,
      service: this.config.service,
      requestId: this.context.requestId as string | undefined,
      userId: details.userId || this.context.userId as string | undefined,
      meta: {
        action: details.action,
        resource: details.resource,
        resourceId: details.resourceId,
        ip: details.ip,
        userAgent: details.userAgent,
        success: details.success,
        ...details.details,
      },
    };

    this.output(entry);
  }

  /**
   * Create child logger with additional context
   * All logs from child will include parent context plus new context
   */
  child(context: object): Logger {
    const childLogger = new SecuritiLogger(this.config);
    childLogger.context = { ...this.context, ...context };
    // Share the same writer
    (childLogger as SecuritiLogger).writer = this.writer;
    return childLogger;
  }

  /**
   * Start a performance timer
   * @returns Function to call when done (logs duration automatically)
   */
  time(label: string): TimerHandle {
    const startTime = performance.now();
    this.timers.set(label, startTime);
    
    return () => {
      const endTime = performance.now();
      const duration = Math.round(endTime - startTime);
      this.timers.delete(label);
      
      this.info(`Timer [${label}] completed`, { 
        _timerLabel: label, 
        _duration: duration 
      });
    };
  }

  /**
   * Flush any buffered log entries to disk
   */
  async flush(): Promise<void> {
    if (this.writer) {
      await this.writer.flush();
    }
  }

  /**
   * Core logging method
   */
  private log(
    level: LogLevel,
    message: string,
    error?: Error,
    meta?: object
  ): void {
    // Check log level
    if (!shouldLog(level, this.config.level)) {
      return;
    }

    // Build log entry
    const entry: LogEntry = {
      timestamp: getTimestamp(),
      level,
      message,
      service: this.config.service,
      requestId: this.context.requestId as string | undefined,
      userId: this.context.userId as string | undefined,
      meta: {
        ...this.context,
        ...meta,
      },
      error: extractError(error),
    };

    // Remove undefined values from meta
    if (entry.meta) {
      Object.keys(entry.meta).forEach(key => {
        if (entry.meta![key] === undefined) {
          delete entry.meta![key];
        }
      });
    }

    // Filter sensitive data if enabled
    if (this.config.filterSensitive) {
      entry.meta = this.filterSensitiveData(entry.meta);
    }

    // Add source info in development
    if (this.config.includeSource) {
      const source = getSourceInfo();
      if (source) {
        entry._source = source;
      }
    }

    this.output(entry);
  }

  /**
   * Output log entry to all configured destinations
   */
  private async output(entry: LogEntry): Promise<void> {
    const formatted = this.config.format === 'json'
      ? formatJson(entry)
      : formatPretty(entry);

    // Always output to stdout/stderr based on level
    const isErrorLevel = entry.level === 'ERROR' || entry.level === 'FATAL';
    const stream = isErrorLevel ? process.stderr : process.stdout;
    
    // Use synchronous write for console to ensure order
    stream.write(formatted + '\n');

    // Write to file asynchronously if configured
    if (this.writer) {
      await this.writer.write(formatted);
    }
  }

  /**
   * Filter sensitive data from metadata
   */
  private filterSensitiveData(obj: object): object {
    if (!obj || typeof obj !== 'object') {
      return obj;
    }

    if (Array.isArray(obj)) {
      return obj.map(item => this.filterSensitiveData(item));
    }

    const filtered: Record<string, unknown> = {};

    for (const [key, value] of Object.entries(obj)) {
      if (SENSITIVE_PATTERNS.some(pattern => pattern.test(key))) {
        // Redact sensitive fields
        filtered[key] = '[REDACTED]';
      } else if (value && typeof value === 'object') {
        filtered[key] = this.filterSensitiveData(value);
      } else if (typeof value === 'string' && this.looksLikeSensitiveValue(key, value)) {
        filtered[key] = this.maskValue(key, value);
      } else {
        filtered[key] = value;
      }
    }

    return filtered;
  }

  /**
   * Check if a value looks like it contains sensitive data
   */
  private looksLikeSensitiveValue(key: string, value: string): boolean {
    // Email detection
    if (/email/i.test(key) && value.includes('@')) return true;
    // Credit card-like (16 digits, may have spaces)
    if (/\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}/.test(value)) return true;
    // SSN-like
    if (/\d{3}-\d{2}-\d{4}/.test(value)) return true;
    // Long alphanumeric strings might be tokens/keys
    if (value.length > 20 && /^[A-Za-z0-9_\-\.]+$/.test(value)) return true;
    
    return false;
  }

  /**
   * Mask sensitive value appropriately based on type
   */
  private maskValue(key: string, value: string): string {
    // Email: u***@example.com
    if (/email/i.test(key) && value.includes('@')) {
      const [local, domain] = value.split('@');
      return `${local[0]}***@${domain}`;
    }
    
    // Credit card or SSN: full redact
    if (/\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}/.test(value) ||
        /\d{3}-\d{2}-\d{4}/.test(value)) {
      return '[REDACTED]';
    }
    
    // Token/key: partial redact abcd****xyz
    if (value.length > 8) {
      return `${value.substring(0, 4)}****${value.substring(value.length - 4)}`;
    }
    
    return '[REDACTED]';
  }

  /**
   * Register handler for graceful shutdown
   */
  private registerShutdownHandler(): void {
    const cleanup = async () => {
      await this.flush();
      if (this.writer) {
        await this.writer.close();
      }
    };

    process.on('beforeExit', cleanup);
    process.on('SIGINT', cleanup);
    process.on('SIGTERM', cleanup);
  }
}

// ============================================================================
// FACTORY & SINGLETON
// ============================================================================

/** Default logger instance */
let defaultLogger: SecuritiLogger | null = null;

/**
 * Create a new logger instance with optional configuration
 * 
 * @param config - Logger configuration options
 * @returns Configured Logger instance
 * 
 * @example
 * ```typescript
 * // Basic usage
 * const logger = createLogger({ service: 'api-gateway' });
 * 
 * // With custom configuration
 * const logger = createLogger({
 *   service: 'scan-engine',
 *   level: 'debug',
 *   filePath: './logs/scan.log',
 * });
 * ```
 */
export function createLogger(config: Partial<LoggerConfig> = {}): Logger {
  return new SecuritiLogger(config);
}

/**
 * Get or create the default global logger instance
 * Uses environment variables for configuration
 * 
 * @returns Default Logger instance
 */
export function getLogger(): Logger {
  if (!defaultLogger) {
    defaultLogger = new SecuritiLogger();
  }
  return defaultLogger;
}

/**
 * Reset the default logger (useful for testing)
 */
export function resetLogger(): void {
  if (defaultLogger) {
    defaultLogger.flush().catch(() => {});
    defaultLogger = null;
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export default createLogger;

// Re-export types for external use
export type { LogEntry, LoggerConfig, TimerHandle };
