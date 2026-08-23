/**
 * SECURITI Platform - Audit Log Service
 * 
 * Specialized logger for security-relevant events and compliance tracking.
 * All audit events are written to both console (JSON) and dedicated audit log file.
 * 
 * Events captured:
 * - AUTH_LOGIN / AUTH_LOGOUT (success/failure)
 * - TOOL_EXECUTE (which tool, target, result)
 * - SCAN_START / SCAN_COMPLETE
 * - VULNERABILITY_FOUND
 * - DATA_EXPORT
 * - CONFIG_CHANGE
 * - PERMISSION_DENIED
 * - RATE_LIMIT_EXCEEDED
 * 
 * Storage format: JSON Lines (.jsonl) for easy parsing and analysis.
 * Compatible with SIEM systems like Splunk, ELK Stack, etc.
 * 
 * @module audit-log
 * @task P3-1
 */

// ============================================================================
// IMPORTS
// ============================================================================

import { createLogger, type Logger, type AuditDetails } from './logger';
import { getRequestId, getUserId, getClientIP, getContext } from './request-context';

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

/** All supported audit event types */
export type AuditEventType = 
  | 'AUTH_LOGIN'
  | 'AUTH_LOGOUT'
  | 'AUTH_LOGIN_FAILED'
  | 'AUTH_SESSION_EXPIRED'
  | 'AUTH_PASSWORD_CHANGE'
  | 'AUTH_MFA_ENABLED'
  | 'AUTH_MFA_DISABLED'
  | 'TOOL_EXECUTE'
  | 'TOOL_EXECUTE_FAILED'
  | 'SCAN_START'
  | 'SCAN_COMPLETE'
  | 'SCAN_CANCELLED'
  | 'VULNERABILITY_FOUND'
  | 'VULNERABILITY_CONFIRMED'
  | 'VULNERABILITY_FALSE_POSITIVE'
  | 'DATA_EXPORT'
  | 'DATA_IMPORT'
  | 'DATA_DELETE'
  | 'CONFIG_CHANGE'
  | 'CONFIG_RESTORE'
  | 'PERMISSION_GRANTED'
  | 'PERMISSION_REVOKED'
  | 'PERMISSION_DENIED'
  | 'ROLE_CREATED'
  | 'ROLE_DELETED'
  | 'ROLE_MODIFIED'
  | 'USER_CREATED'
  | 'USER_DELETED'
  | 'USER_MODIFIED'
  | 'USER_LOCKED'
  | 'USER_UNLOCKED'
  | 'API_KEY_CREATED'
  | 'API_KEY_REVOKED'
  | 'RATE_LIMIT_EXCEEDED'
  | 'INTEGRATION_CONNECTED'
  | 'INTEGRATION_DISCONNECTED'
  | 'WEBHOOK_TRIGGERED'
  | 'ALERT_TRIGGERED'
  | 'REPORT_GENERATED'
  | 'SYSTEM_BACKUP'
  | 'SYSTEM_RESTORE'
  | 'SECURITY_INCIDENT'
  | 'ANOMALY_DETECTED';

/** Severity levels for audit events */
export type AuditSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

/** Base audit event structure */
export interface AuditEvent {
  /** ISO timestamp of event */
  timestamp: string;
  /** Unique event ID */
  eventId: string;
  /** Type of audit event */
  eventType: AuditEventType;
  /** Severity classification */
  severity: AuditSeverity;
  /** Action description */
  action: string;
  /** Resource type affected */
  resource: string;
  /** Specific resource identifier */
  resourceId?: string;
  /** User who performed action */
  userId?: string;
  /** Client IP address */
  ipAddress?: string;
  /** User agent string */
  userAgent?: string;
  /** Request ID for correlation */
  requestId?: string;
  /** Correlation ID for distributed tracing */
  correlationId?: string;
  /** Whether operation succeeded */
  success: boolean;
  /** Additional event details */
  details?: Record<string, unknown>;
  /** Outcome message */
  outcome?: string;
}

/** Audit log configuration options */
export interface AuditLogConfig {
  /** Path to audit log file (JSONL format) */
  filePath?: string;
  /** Include additional debug info in events */
  verbose: boolean;
  /** Minimum severity to log */
  minSeverity: AuditSeverity;
  /** Enable console output alongside file */
  consoleOutput: boolean;
}

// ============================================================================
// CONSTANTS & DEFAULTS
// ============================================================================

/** Default severity mapping for event types */
const EVENT_SEVERITY: Record<AuditEventType, AuditSeverity> = {
  // Auth events
  AUTH_LOGIN: 'LOW',
  AUTH_LOGOUT: 'LOW',
  AUTH_LOGIN_FAILED: 'MEDIUM',
  AUTH_SESSION_EXPIRED: 'LOW',
  AUTH_PASSWORD_CHANGE: 'MEDIUM',
  AUTH_MFA_ENABLED: 'LOW',
  AUTH_MFA_DISABLED: 'MEDIUM',
  
  // Tool execution
  TOOL_EXECUTE: 'MEDIUM',
  TOOL_EXECUTE_FAILED: 'HIGH',
  
  // Scan events
  SCAN_START: 'LOW',
  SCAN_COMPLETE: 'LOW',
  SCAN_CANCELLED: 'LOW',
  
  // Vulnerability events
  VULNERABILITY_FOUND: 'HIGH',
  VULNERABILITY_CONFIRMED: 'HIGH',
  VULNERABILITY_FALSE_POSITIVE: 'LOW',
  
  // Data operations
  DATA_EXPORT: 'MEDIUM',
  DATA_IMPORT: 'HIGH',
  DATA_DELETE: 'HIGH',
  
  // Configuration
  CONFIG_CHANGE: 'MEDIUM',
  CONFIG_RESTORE: 'HIGH',
  
  // Permission/Role events
  PERMISSION_GRANTED: 'MEDIUM',
  PERMISSION_REVOKED: 'MEDIUM',
  PERMISSION_DENIED: 'MEDIUM',
  ROLE_CREATED: 'MEDIUM',
  ROLE_DELETED: 'HIGH',
  ROLE_MODIFIED: 'MEDIUM',
  
  // User management
  USER_CREATED: 'MEDIUM',
  USER_DELETED: 'HIGH',
  USER_MODIFIED: 'LOW',
  USER_LOCKED: 'MEDIUM',
  USER_UNLOCKED: 'LOW',
  
  // API Keys
  API_KEY_CREATED: 'MEDIUM',
  API_KEY_REVOKED: 'HIGH',
  
  // Security events
  RATE_LIMIT_EXCEEDED: 'MEDIUM',
  INTEGRATION_CONNECTED: 'LOW',
  INTEGRATION_DISCONNECTED: 'MEDIUM',
  WEBHOOK_TRIGGERED: 'LOW',
  ALERT_TRIGGERED: 'HIGH',
  REPORT_GENERATED: 'LOW',
  SYSTEM_BACKUP: 'LOW',
  SYSTEM_RESTORE: 'CRITICAL',
  SECURITY_INCIDENT: 'CRITICAL',
  ANOMALY_DETECTED: 'HIGH',
};

/** Severity ordering for filtering */
const SEVERITY_ORDER: Record<AuditSeverity, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

/** Default configuration */
const DEFAULT_CONFIG: AuditLogConfig = {
  filePath: process.env.AUDIT_LOG_FILE || 'logs/audit.jsonl',
  verbose: process.env.AUDIT_VERBOSE === 'true',
  minSeverity: (process.env.AUDIT_MIN_SEVERITY as AuditSeverity) || 'LOW',
  consoleOutput: process.env.AUDIT_CONSOLE !== 'false',
};

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Generate unique audit event ID
 */
function generateEventId(): string {
  const timestamp = Date.now().toString(36);
  const random = Math.random().toString(36).substring(2, 10);
  return `aud_${timestamp}${random}`;
}

/**
 * Get current timestamp in ISO format
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Check if event meets minimum severity threshold
 */
function shouldLogEvent(eventType: AuditEventType, minSeverity: AuditSeverity): boolean {
  const eventSeverity = EVENT_SEVERITY[eventType];
  return SEVERITY_ORDER[eventSeverity] >= SEVERITY_ORDER[minSeverity];
}

// ============================================================================
// AUDIT LOG SERVICE CLASS
// ============================================================================

/**
 * Audit Log Service - Specialized logger for security events
 * 
 * @example
 * ```typescript
 * import auditLog from './lib/audit-log';
 * 
 * // Log authentication attempt
 * auditLog.auth.login({
 *   userId: 'user_123',
 *   success: true,
 *   ip: '192.168.1.1',
 * });
 * 
 * // Log vulnerability found
 * auditLog.vulnerability.found({
 *   scanId: 'scan_456',
 *   vulnerabilityType: 'XSS',
 *   severity: 'HIGH',
 *   target: 'http://example.com/page',
 * });
 * ```
 */
class AuditLogService {
  private config: AuditLogConfig;
  private logger: Logger;
  private buffer: AuditEvent[] = [];
  private flushTimer: ReturnType<typeof setInterval> | null = null;

  constructor(config: Partial<AuditLogConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    
    // Create dedicated audit logger
    this.logger = createLogger({
      service: 'audit-log',
      level: 'info', // Always capture audit logs
      format: 'json',
      filePath: this.config.filePath,
      filterSensitive: true,
    });
    
    // Start periodic flush if file output enabled
    if (this.config.filePath) {
      this.flushTimer = setInterval(() => this.flush(), 10000);
      if (this.flushTimer.unref) {
        this.flushTimer.unref();
      }
    }
    
    // Register shutdown handler
    this.registerShutdownHandler();
  }

  // =========================================================================
  // CORE LOGGING METHOD
  // =========================================================================

  /**
   * Log an audit event
   */
  private async logEvent(
    eventType: AuditEventType,
    params: {
      action: string;
      resource: string;
      resourceId?: string;
      success: boolean;
      details?: Record<string, unknown>;
      outcome?: string;
      overrideSeverity?: AuditSeverity;
    }
  ): Promise<void> {
    // Check severity threshold
    if (!shouldLogEvent(eventType, this.config.minSeverity)) {
      return;
    }

    // Get context from request context store
    const ctx = getContext();

    // Build audit event
    const event: AuditEvent = {
      timestamp: getTimestamp(),
      eventId: generateEventId(),
      eventType,
      severity: params.overrideSeverity || EVENT_SEVERITY[eventType],
      action: params.action,
      resource: params.resource,
      resourceId: params.resourceId,
      userId: params.details?.userId as string || ctx?.userId || getUserId(),
      ipAddress: params.details?.ip as string || ctx?.ipAddress || getClientIP(),
      userAgent: ctx?.userAgent,
      requestId: ctx?.requestId || getRequestId(),
      correlationId: ctx?.correlationId,
      success: params.success,
      details: params.details,
      outcome: params.outcome,
    };

    // Write to dedicated audit logger
    this.logger.audit(`${eventType}: ${params.action}`, {
      action: params.action,
      resource: params.resource,
      resourceId: params.resourceId,
      success: params.success,
      ip: event.ipAddress,
      userAgent: event.userAgent,
      ...params.details,
    });

    // Buffer for batch processing
    this.buffer.push(event);
    
    // Auto-flush on critical events
    if (event.severity === 'CRITICAL') {
      await this.flush();
    }
  }

  /**
   * Flush buffered events to persistent storage
   */
  async flush(): Promise<void> {
    if (this.buffer.length === 0) return;
    
    const events = [...this.buffer];
    this.buffer = [];

    try {
      if (this.config.filePath) {
        const lines = events.map(e => JSON.stringify(e)).join('\n') + '\n';
        
        if (typeof Bun !== 'undefined' && Bun.write) {
          await Bun.write(this.config.filePath, lines, { create: true, append: true });
        } else {
          try {
            const fs = await import('fs/promises');
            await fs.appendFile(this.config.filePath, lines, 'utf-8');
          } catch {
            // File system not available
          }
        }
      }
    } catch (error) {
      console.error('[AuditLog] Flush failed:', error);
      // Put events back
      this.buffer.unshift(...events);
    }
  }

  // =========================================================================
  // AUTHENTICATION EVENTS
  // =========================================================================

  /** Authentication event helpers */
  readonly auth = {
    /**
     * Log successful user login
     */
    login: async (params: {
      userId: string;
      ip?: string;
      method?: 'password' | 'oauth' | 'sso' | 'mfa' | 'api_key';
      sessionId?: string;
    }) => {
      await this.logEvent('AUTH_LOGIN', {
        action: 'User login successful',
        resource: 'session',
        success: true,
        details: { ...params },
        outcome: `User ${params.userId} logged in via ${params.method || 'password'}`,
      });
    },

    /**
     * Log failed login attempt
     */
    loginFailed: async (params: {
      username?: string;
      userId?: string;
      ip?: string;
      reason?: 'invalid_credentials' | 'account_locked' | 'mfa_required' | 'expired';
    }) => {
      await this.logEvent('AUTH_LOGIN_FAILED', {
        action: 'Login attempt failed',
        resource: 'session',
        success: false,
        details: { ...params },
        outcome: `Failed login attempt${params.username ? ` for ${params.username}` : ''}: ${params.reason || 'invalid_credentials'}`,
      });
    },

    /**
     * Log user logout
     */
    logout: async (params: {
      userId: string;
      sessionId?: string;
    }) => {
      await this.logEvent('AUTH_LOGOUT', {
        action: 'User logged out',
        resource: 'session',
        success: true,
        details: { ...params },
        outcome: `User ${params.userId} logged out`,
      });
    },

    /**
     * Log password change
     */
    passwordChange: async (params: {
      userId: string;
      forced?: boolean; // Admin-forced password reset
    }) => {
      await this.logEvent('AUTH_PASSWORD_CHANGE', {
        action: 'Password changed',
        resource: 'user_credential',
        resourceId: params.userId,
        success: true,
        details: { forced: params.forced || false },
        outcome: `Password changed for user ${params.userId}`,
      });
    },

    /**
     * Log MFA status change
     */
    mfaChanged: async (params: {
      userId: string;
      enabled: boolean;
    }) => {
      await this.logEvent(params.enabled ? 'AUTH_MFA_ENABLED' : 'AUTH_MFA_DISABLED', {
        action: `MFA ${enabled ? 'enabled' : 'disabled'}`,
        resource: 'user_mfa',
        resourceId: params.userId,
        success: true,
        details: { enabled: params.enabled },
        outcome: `MFA ${params.enabled ? 'enabled' : 'disabled'} for user ${params.userId}`,
      });
    },
  };

  // =========================================================================
  // TOOL EXECUTION EVENTS
  // =========================================================================

  /** Tool execution event helpers */
  readonly tool = {
    /**
     * Log tool execution
     */
    execute: async (params: {
      toolName: string;
      target?: string;
      userId?: string;
      parameters?: Record<string, unknown>;
      result?: object;
    }) => {
      await this.logEvent('TOOL_EXECUTE', {
        action: `Tool executed: ${params.toolName}`,
        resource: 'tool',
        resourceId: params.toolName,
        success: true,
        details: { 
          toolName: params.toolName,
          target: params.target,
          parameters: params.parameters,
          result: params.result ? 'success' : undefined,
        },
        outcome: `Tool ${params.toolName} executed${params.target ? ` on ${params.target}` : ''}`,
      });
    },

    /**
     * Log failed tool execution
     */
    executeFailed: async (params: {
      toolName: string;
      target?: string;
      reason: string;
      error?: string;
    }) => {
      await this.logEvent('TOOL_EXECUTE_FAILED', {
        action: `Tool execution failed: ${params.toolName}`,
        resource: 'tool',
        resourceId: params.toolName,
        success: false,
        details: { 
          toolName: params.toolName,
          target: params.target,
          reason: params.reason,
          error: params.error,
        },
        outcome: `Tool ${params.toolName} failed: ${params.reason}`,
      });
    },
  };

  // =========================================================================
  // SCAN EVENTS
  // =========================================================================

  /** Scan event helpers */
  readonly scan = {
    /**
     * Log scan start
     */
    start: async (params: {
      scanId: string;
      scanType: string;
      target: string;
      userId?: string;
      config?: object;
    }) => {
      await this.logEvent('SCAN_START', {
        action: `Scan started: ${params.scanType}`,
        resource: 'scan',
        resourceId: params.scanId,
        success: true,
        details: {
          scanId: params.scanId,
          scanType: params.scanType,
          target: params.target,
          config: params.config,
        },
        outcome: `${params.scanType} scan started on ${params.target}`,
      });
    },

    /**
     * Log scan completion
     */
    complete: async (params: {
      scanId: string;
      scanType: string;
      target: string;
      duration: number;
      findingsCount: number;
      vulnerabilitiesFound: number;
    }) => {
      await this.logEvent('SCAN_COMPLETE', {
        action: `Scan completed: ${params.scanType}`,
        resource: 'scan',
        resourceId: params.scanId,
        success: true,
        details: {
          scanId: params.scanId,
          scanType: params.scanType,
          target: params.target,
          duration: params.duration,
          findingsCount: params.findingsCount,
          vulnerabilitiesFound: params.vulnerabilitiesFound,
        },
        outcome: `${params.scanType} completed: ${params.vulnerabilitiesFound} vulnerabilities found in ${params.duration}ms`,
      });
    },

    /**
     * Log scan cancellation
     */
    cancel: async (params: {
      scanId: string;
      reason?: string;
    }) => {
      await this.logEvent('SCAN_CANCELLED', {
        action: 'Scan cancelled',
        resource: 'scan',
        resourceId: params.scanId,
        success: false,
        details: { scanId: params.scanId, reason: params.reason },
        outcome: `Scan ${params.scanId} cancelled${params.reason ? `: ${params.reason}` : ''}`,
      });
    },
  };

  // =========================================================================
  // VULNERABILITY EVENTS
  // =========================================================================

  /** Vulnerability event helpers */
  readonly vulnerability = {
    /**
     * Log vulnerability discovery
     */
    found: async (params: {
      scanId: string;
      vulnerabilityId: string;
      vulnerabilityType: string;
      severity: string;
      target: string;
      location?: string;
      description?: string;
    }) => {
      await this.logEvent('VULNERABILITY_FOUND', {
        action: `Vulnerability found: ${params.vulnerabilityType}`,
        resource: 'vulnerability',
        resourceId: params.vulnerabilityId,
        success: true,
        details: {
          scanId: params.scanId,
          vulnerabilityId: params.vulnerabilityId,
          vulnerabilityType: params.vulnerabilityType,
          severity: params.severity,
          target: params.target,
          location: params.location,
          description: params.description,
        },
        outcome: `${params.severity} severity ${params.vulnerabilityType} found at ${params.target}`,
      });
    },

    /**
     * Log vulnerability confirmation
     */
    confirmed: async (params: {
      vulnerabilityId: string;
      confirmedBy: string;
    }) => {
      await this.logEvent('VULNERABILITY_CONFIRMED', {
        action: 'Vulnerability confirmed',
        resource: 'vulnerability',
        resourceId: params.vulnerabilityId,
        success: true,
        details: { confirmedBy: params.confirmedBy },
        outcome: `Vulnerability ${params.vulnerabilityId} confirmed by ${params.confirmedBy}`,
      });
    },

    /**
     * Log false positive marking
     */
    falsePositive: async (params: {
      vulnerabilityId: string;
      markedBy: string;
      reason: string;
    }) => {
      await this.logEvent('VULNERABILITY_FALSE_POSITIVE', {
        action: 'Vulnerability marked as false positive',
        resource: 'vulnerability',
        resourceId: params.vulnerabilityId,
        success: true,
        details: { markedBy: params.markedBy, reason: params.reason },
        outcome: `Vulnerability ${params.vulnerabilityId} marked as false positive`,
      });
    },
  };

  // =========================================================================
  // DATA EVENTS
  // =========================================================================

  /** Data operation event helpers */
  readonly data = {
    /**
     * Log data export
     */
    export: async (params: {
      exportId: string;
      dataType: string;
      format: string;
      recordCount: number;
      requestedBy: string;
      filters?: object;
    }) => {
      await this.logEvent('DATA_EXPORT', {
        action: `Data exported: ${params.dataType}`,
        resource: 'data_export',
        resourceId: params.exportId,
        success: true,
        details: {
          exportId: params.exportId,
          dataType: params.dataType,
          format: params.format,
          recordCount: params.recordCount,
          filters: params.filters,
        },
        outcome: `${params.recordCount} ${params.dataType} records exported as ${params.format}`,
      });
    },

    /**
     * Log data import
     */
    import: async (params: {
      importId: string;
      dataType: string;
      recordCount: number;
      importedBy: string;
    }) => {
      await this.logEvent('DATA_IMPORT', {
        action: `Data imported: ${params.dataType}`,
        resource: 'data_import',
        resourceId: params.importId,
        success: true,
        details: {
          importId: params.importId,
          dataType: params.dataType,
          recordCount: params.recordCount,
        },
        outcome: `${params.recordCount} ${params.dataType} records imported`,
      });
    },

    /**
     * Log data deletion
     */
    delete: async (params: {
      dataType: string;
      recordIds: string[];
      deletedBy: string;
      reason?: string;
    }) => {
      await this.logEvent('DATA_DELETE', {
        action: `Data deleted: ${params.dataType}`,
        resource: 'data_deletion',
        success: true,
        details: {
          dataType: params.dataType,
          recordCount: params.recordIds.length,
          deletedBy: params.deletedBy,
          reason: params.reason,
        },
        outcome: `${params.recordIds.length} ${params.dataType} records deleted by ${params.deletedBy}`,
      });
    },
  };

  // =========================================================================
  // CONFIGURATION EVENTS
  // =========================================================================

  /** Configuration event helpers */
  readonly config = {
    /**
     * Log configuration change
     */
    change: async (params: {
      configKey: string;
      oldValue?: unknown;
      newValue: unknown;
      changedBy: string;
      category?: string;
    }) => {
      await this.logEvent('CONFIG_CHANGE', {
        action: `Configuration changed: ${params.configKey}`,
        resource: 'configuration',
        resourceId: params.configKey,
        success: true,
        details: {
          configKey: params.configKey,
          oldValue: params.oldValue,
          newValue: params.newValue,
          changedBy: params.changedBy,
          category: params.category,
        },
        outcome: `Configuration ${params.configKey} changed by ${params.changedBy}`,
      });
    },

    /**
     * Log configuration restore
     */
    restore: async (params: {
      backupId: string;
      restoredBy: string;
    }) => {
      await this.logEvent('CONFIG_RESTORE', {
        action: 'Configuration restored from backup',
        resource: 'configuration_backup',
        resourceId: params.backupId,
        success: true,
        details: { backupId: params.backupId, restoredBy: params.restoredBy },
        outcome: `Configuration restored from backup ${params.backupId}`,
      });
    },
  };

  // =========================================================================
  // PERMISSION & ACCESS EVENTS
  // =========================================================================

  /** Permission event helpers */
  readonly permission = {
    /**
     * Log permission granted
     */
    granted: async (params: {
      userId: string;
      permission: string;
      resource: string;
      grantedBy: string;
    }) => {
      await this.logEvent('PERMISSION_GRANTED', {
        action: `Permission granted: ${params.permission}`,
        resource: 'permission',
        success: true,
        details: {
          userId: params.userId,
          permission: params.permission,
          resource: params.resource,
          grantedBy: params.grantedBy,
        },
        outcome: `${params.permission} granted to user ${params.userId}`,
      });
    },

    /**
     * Log permission revoked
     */
    revoked: async (params: {
      userId: string;
      permission: string;
      revokedBy: string;
    }) => {
      await this.logEvent('PERMISSION_REVOKED', {
        action: `Permission revoked: ${params.permission}`,
        resource: 'permission',
        success: true,
        details: {
          userId: params.userId,
          permission: params.permission,
          revokedBy: params.revokedBy,
        },
        outcome: `${params.permission} revoked from user ${params.userId}`,
      });
    },

    /**
     * Log access denied
     */
    denied: async (params: {
      userId?: string;
      resource: string;
      action: string;
      reason?: string;
    }) => {
      await this.logEvent('PERMISSION_DENIED', {
        action: `Access denied: ${params.action} on ${params.resource}`,
        resource: params.resource,
        success: false,
        details: {
          userId: params.userId,
          action: params.action,
          reason: params.reason || 'Insufficient permissions',
        },
        outcome: `Access denied to ${params.resource} for ${params.userId || 'anonymous user'}`,
      });
    },
  };

  // =========================================================================
  // SECURITY EVENTS
  // =========================================================================

  /** Security event helpers */
  readonly security = {
    /**
     * Log rate limit exceeded
     */
    rateLimitExceeded: async (params: {
      clientId?: string;
      ip: string;
      endpoint: string;
      limit: number;
      window: string;
    }) => {
      await this.logEvent('RATE_LIMIT_EXCEEDED', {
        action: `Rate limit exceeded: ${params.endpoint}`,
        resource: 'rate_limit',
        success: false,
        details: {
          ip: params.ip,
          endpoint: params.endpoint,
          limit: params.limit,
          window: params.window,
        },
        outcome: `Rate limit (${params.limit}/${params.window}) exceeded for ${params.ip}`,
      });
    },

    /**
     * Log security incident
     */
    incident: async (params: {
      incidentType: string;
      severity: AuditSeverity;
      description: string;
      details?: Record<string, unknown>;
    }) => {
      await this.logEvent('SECURITY_INCIDENT', {
        action: `Security incident: ${params.incidentType}`,
        resource: 'security_incident',
        success: false,
        details: {
          incidentType: params.incidentType,
          ...params.details,
        },
        outcome: params.description,
        overrideSeverity: params.severity,
      });
    },

    /**
     * Log anomaly detection
     */
    anomalyDetected: async (params: {
      anomalyType: string;
      severity: AuditSeverity;
      description: string;
      source?: string;
      details?: Record<string, unknown>;
    }) => {
      await this.logEvent('ANOMALY_DETECTED', {
        action: `Anomaly detected: ${params.anomalyType}`,
        resource: 'anomaly',
        success: false,
        details: {
          anomalyType: params.anomalyType,
          source: params.source,
          ...params.details,
        },
        outcome: params.description,
        overrideSeverity: params.severity,
      });
    },
  };

  // =========================================================================
  // USER MANAGEMENT EVENTS
  // =========================================================================

  /** User management event helpers */
  readonly user = {
    created: async (params: {
      userId: string;
      email: string;
      createdBy: string;
      role?: string;
    }) => {
      await this.logEvent('USER_CREATED', {
        action: 'User account created',
        resource: 'user',
        resourceId: params.userId,
        success: true,
        details: { email: params.email, role: params.role, createdBy: params.createdBy },
        outcome: `User account created for ${params.email}`,
      });
    },

    deleted: async (params: {
      userId: string;
      deletedBy: string;
    }) => {
      await this.logEvent('USER_DELETED', {
        action: 'User account deleted',
        resource: 'user',
        resourceId: params.userId,
        success: true,
        details: { deletedBy: params.deletedBy },
        outcome: `User account ${params.userId} deleted`,
      });
    },

    locked: async (params: {
      userId: string;
      reason: string;
      lockedBy?: string;
    }) => {
      await this.logEvent('USER_LOCKED', {
        action: 'User account locked',
        resource: 'user',
        resourceId: params.userId,
        success: true,
        details: { reason: params.reason, lockedBy: params.lockedBy },
        outcome: `User ${params.userId} locked: ${params.reason}`,
      });
    },
  };

  // =========================================================================
  // UTILITY METHODS
  // =========================================================================

  /**
   * Log a custom audit event
   */
  custom = async (
    eventType: AuditEventType,
    params: {
      action: string;
      resource: string;
      resourceId?: string;
      success: boolean;
      details?: Record<string, unknown>;
      outcome?: string;
      severity?: AuditSeverity;
    }
  ) => {
    await this.logEvent(eventType, {
      ...params,
      overrideSeverity: params.severity,
    });
  };

  /**
   * Query recent audit events (from buffer only)
   */
  getRecentEvents(count: number = 50): AuditEvent[] {
    return this.buffer.slice(-count);
  }

  /**
   * Cleanup and close service
   */
  async close(): Promise<void> {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
    }
    await this.flush();
    await this.logger.flush();
  }

  /**
   * Register graceful shutdown handlers
   */
  private registerShutdownHandler(): void {
    const cleanup = async () => {
      await this.close();
    };

    process.on('beforeExit', cleanup);
    process.on('SIGINT', cleanup);
    process.on('SIGTERM', cleanup);
  }
}

// ============================================================================
// SINGLETON EXPORT
// ============================================================================

/** Global audit log instance */
let auditLogInstance: AuditLogService | null = null;

/**
 * Get or create the global audit log instance
 */
function getAuditLog(): AuditLogService {
  if (!auditLogInstance) {
    auditLogInstance = new AuditLogService();
  }
  return auditLogInstance;
}

/**
 * Reset audit log instance (for testing)
 */
export function resetAuditLog(): void {
  if (auditLogInstance) {
    auditLogInstance.close().catch(() => {});
    auditLogInstance = null;
  }
}

// ============================================================================
// MODULE EXPORTS
// ============================================================================

/**
 * Default export: Audit Log Service singleton
 * 
 * @example
 * ```typescript
 * import auditLog from './lib/audit-log';
 * 
 * // Use category-based logging
 * await auditLog.auth.login({ userId: '123', ip: '192.168.1.1' });
 * await auditLog.scan.start({ scanId: 'abc', scanType: 'XSS', target: 'http://example.com' });
 * await auditLog.security.rateLimitExceeded({ ip: '10.0.0.1', endpoint: '/api/login', limit: 100, window: '1h' });
 * ```
 */
export default getAuditLog();

// Re-export types
export type { AuditEvent, AuditLogConfig };
