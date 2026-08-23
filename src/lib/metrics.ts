/**
 * SECURITI Platform - Metrics Collector
 * 
 * In-memory metrics collection for health checks, monitoring, and observability.
 * Provides real-time insights into application performance and usage patterns.
 * 
 * Tracked Metrics:
 * - Request count (total, by status code)
 * - Active connections
 * - Average response time (rolling window)
 * - Error rate (rolling window)
 * - Tool execution count (by tool name)
 * - Last request timestamp
 * - Custom counters and gauges
 * 
 * @module metrics
 * @task P3-1
 */

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

/** HTTP status code categories */
type StatusCode = 200 | 201 | 204 | 301 | 302 | 304 | 400 | 401 | 403 | 404 | 405 | 408 | 429 | 500 | 502 | 503 | 504;

/** Status code category for grouping */
type StatusCategory = '2xx' | '3xx' | '4xx' | '5xx';

/** Request metrics entry */
interface RequestMetric {
  timestamp: number;
  method: string;
  path: string;
  statusCode: StatusCode;
  duration: number; // milliseconds
  requestId?: string;
}

/** Tool execution metric */
interface ToolExecution {
  toolName: string;
  timestamp: number;
  duration: number;
  success: boolean;
  target?: string;
}

/** Rolling window for time-based calculations */
interface RollingWindow<T> {
  items: T[];
  maxSize: number;
  windowMs: number; // Window duration in milliseconds
}

/** Custom counter */
interface Counter {
  value: number;
  description: string;
  createdAt: number;
  updatedAt: number;
}

/** Custom gauge */
interface Gauge {
  value: number;
  description: string;
  min?: number;
  max?: number;
  createdAt: number;
  updatedAt: number;
}

/** Histogram for distribution tracking */
interface Histogram {
  count: number;
  sum: number;
  min: number;
  max: number;
  buckets: Map<number, number>; // upper_bound -> count
}

/** Complete metrics report structure */
export interface MetricsReport {
  /** Report generation timestamp */
  timestamp: string;
  /** Uptime in seconds */
  uptime: number;
  
  // Request metrics
  requests: {
    total: number;
    byStatus: Record<StatusCategory, number>;
    byStatusCode: Partial<Record<StatusCode, number>>;
    byMethod: Record<string, number>;
  };
  
  // Response time metrics
  responseTime: {
    avg: number;
    min: number;
    max: number;
    p50: number;
    p90: number;
    p95: number;
    p99: number;
  };
  
  // Connection metrics
  connections: {
    active: number;
    total: number;
  };
  
  // Error metrics
  errors: {
    total: number;
    rate: number; // Error rate as percentage (0-100)
    lastError?: {
      message: string;
      timestamp: string;
    };
  };
  
  // Tool execution metrics
  tools: {
    totalExecutions: number;
    byTool: Record<string, { count: number; successRate: number; avgDuration: number }>;
    lastExecution?: {
      toolName: string;
      timestamp: string;
      success: boolean;
    };
  };
  
  // System info
  system: {
    processId: number;
    memoryUsage: NodeJS.MemoryUsage;
    lastRequestTimestamp: string | null;
    startTime: string;
  };
  
  // Custom metrics
  custom: {
    counters: Record<string, { value: number; description: string }>;
    gauges: Record<string, { value: number; description: string }>;
  };
}

/** Metrics configuration options */
export interface MetricsConfig {
  /** Size of rolling window for response times */
  responseTimeWindowSize: number;
  /** Maximum entries in request history */
  maxRequestHistory: number;
  /** Size of rolling window for error rate calculation */
  errorRateWindowSize: number;
  /** Enable detailed path tracking */
  trackPaths: boolean;
  /** Enable tool execution tracking */
  trackToolExecutions: boolean;
}

// ============================================================================
// CONSTANTS & DEFAULTS
// ============================================================================

const DEFAULT_CONFIG: MetricsConfig = {
  responseTimeWindowSize: 1000,
  maxRequestHistory: 10000,
  errorRateWindowSize: 1000,
  trackPaths: true,
  trackToolExecutions: true,
};

/** Default histogram buckets for response times (in ms) */
const DEFAULT_BUCKETS = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000];

// ============================================================================
// ROLLING WINDOW IMPLEMENTATION
// ============================================================================

/**
 * Create a new rolling window that automatically expires old entries
 */
function createRollingWindow<T>(maxSize: number, windowMs: number): RollingWindow<T> {
  return {
    items: [],
    maxSize,
    windowMs,
  };
}

/**
 * Add item to rolling window and expire old entries
 */
function addToWindow<T>(window: RollingWindow<T>, item: T): void {
  window.items.push(item);
  
  // Expire old entries based on time
  const cutoff = Date.now() - window.windowMs;
  while (window.items.length > 0 && isTimestamped(window.items[0]) && window.items[0].timestamp < cutoff) {
    window.items.shift();
  }
  
  // Enforce max size
  if (window.items.length > window.maxSize) {
    window.items = window.items.slice(-window.maxSize);
  }
}

/** Type guard for timestamped items */
function isTimestamped(item: unknown): item is { timestamp: number } {
  return typeof item === 'object' && item !== null && 'timestamp' in item;
}

// ============================================================================
// HISTOGRAM IMPLEMENTATION
// ============================================================================

/**
 * Create a new histogram with default buckets
 */
function createHistogram(buckets: number[] = DEFAULT_BUCKETS): Histogram {
  const bucketMap = new Map<number, number>();
  for (const b of buckets) {
    bucketMap.set(b, 0);
  }
  bucketMap.set(Infinity, 0); // Catch-all bucket
  
  return {
    count: 0,
    sum: 0,
    min: Infinity,
    max: 0,
    buckets: bucketMap,
  };
}

/**
 * Record a value in the histogram
 */
function recordHistogram(histogram: Histogram, value: number): void {
  histogram.count++;
  histogram.sum += value;
  histogram.min = Math.min(histogram.min, value);
  histogram.max = Math.max(histogram.max, value);
  
  // Find appropriate bucket
  for (const [upperBound] of histogram.buckets) {
    if (value <= upperBound) {
      histogram.buckets.set(upperBound, (histogram.buckets.get(upperBound) || 0) + 1);
      break;
    }
  }
}

/**
 * Calculate percentile from histogram data
 */
function calculatePercentile(histogram: Histogram, percentile: number): number {
  if (histogram.count === 0) return 0;
  
  const sortedValues = Array.from(histogram.buckets.entries())
    .sort((a, b) => a[0] - b[0]);
  
  const threshold = histogram.count * (percentile / 100);
  let cumulative = 0;
  
  for (const [upperBound, count] of sortedValues) {
    cumulative += count;
    if (cumulative >= threshold) {
      return upperBound === Infinity ? histogram.max : upperBound;
    }
  }
  
  return histogram.max;
}

// ============================================================================
// METRICS COLLECTOR CLASS
// ============================================================================

/**
 * Metrics Collector - Centralized application metrics
 * 
 * @example
 * ```typescript
 * import metrics from './lib/metrics';
 * 
 * // Record a request
 * metrics.recordRequest('GET', '/api/users', 200, 45);
 * 
 * // Record tool execution
 * metrics.recordToolExecution('xss-scanner', 2345, true, 'http://example.com');
 * 
 * // Get full report
 * const report = metrics.getReport();
 * console.log(report.requests.total, report.responseTime.avg);
 * ```
 */
class MetricsCollector {
  private config: MetricsConfig;
  private startTime: number;
  
  // Request tracking
  private requestHistory: RollingWindow<RequestMetric>;
  private requestCountByStatus: Map<StatusCode, number>;
  private requestCountByMethod: Map<string, number>;
  private responseTimeHistogram: Histogram;
  
  // Connection tracking
  private activeConnections = 0;
  private totalConnections = 0;
  
  // Error tracking
  private errorHistory: RollingWindow<{ timestamp: number; error: string }>;
  private lastError: { message: string; timestamp: number } | null = null;
  
  // Tool execution tracking
  private toolExecutions: RollingWindow<ToolExecution>;
  private toolStats: Map<string, { count: number; successes: number; totalTime: number }>;
  private lastToolExecution: ToolExecution | null = null;
  
  // Timestamps
  private lastRequestTimestamp: number | null = null;
  
  // Custom metrics
  private counters: Map<string, Counter> = new Map();
  private gauges: Map<string, Gauge> = new Map();

  constructor(config: Partial<MetricsConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.startTime = Date.now();
    
    // Initialize collections
    this.requestHistory = createRollingWindow(
      this.config.maxRequestHistory,
      60000 // 1 minute window for recent requests
    );
    
    this.requestCountByStatus = new Map();
    this.requestCountByMethod = new Map();
    this.responseTimeHistogram = createHistogram();
    
    this.errorHistory = createRollingWindow(
      this.config.errorRateWindowSize,
      60000 // 1 minute window for error rate
    );
    
    this.toolExecutions = createRollingWindow(1000, 3600000); // 1 hour window
    this.toolStats = new Map();
  }

  // =========================================================================
  // REQUEST METRICS
  // =========================================================================

  /**
   * Record an incoming request
   */
  recordRequest(
    method: string,
    path: string,
    statusCode: StatusCode,
    durationMs: number,
    requestId?: string
  ): void {
    const metric: RequestMetric = {
      timestamp: Date.now(),
      method: method.toUpperCase(),
      path: this.config.trackPaths ? path : undefined!,
      statusCode,
      duration: durationMs,
      requestId,
    };

    // Update history
    addToWindow(this.requestHistory, metric);
    
    // Update counts
    this.requestCountByStatus.set(
      statusCode,
      (this.requestCountByStatus.get(statusCode) || 0) + 1
    );
    
    this.requestCountByMethod.set(
      method.toUpperCase(),
      (this.requestCountByMethod.get(method.toUpperCase()) || 0) + 1
    );
    
    // Update response time histogram
    recordHistogram(this.responseTimeHistogram, durationMs);
    
    // Track error if applicable
    if (statusCode >= 400) {
      this.recordError(`HTTP ${statusCode}: ${method} ${path}`);
    }
    
    // Update timestamps
    this.lastRequestTimestamp = Date.now();
  }

  /**
   * Increment active connection count
   */
  incrementConnections(): void {
    this.activeConnections++;
    this.totalConnections++;
  }

  /**
   * Decrement active connection count
   */
  decrementConnections(): void {
    this.activeConnections = Math.max(0, this.activeConnections - 1);
  }

  // =========================================================================
  // ERROR METRICS
  // =========================================================================

  /**
   * Record an error event
   */
  recordError(message: string): void {
    this.lastError = {
      message,
      timestamp: Date.now(),
    };
    
    addToWindow(this.errorHistory, {
      timestamp: Date.now(),
      error: message,
    });
  }

  /**
   * Get current error rate (errors per minute as percentage of requests)
   */
  getErrorRate(): number {
    const recentErrors = this.errorHistory.items.length;
    const recentRequests = this.requestHistory.items.filter(
      r => r.statusCode >= 400
    ).length;
    
    if (recentRequests === 0) return 0;
    
    return (recentErrors / Math.max(this.requestHistory.items.length, 1)) * 100;
  }

  // =========================================================================
  // TOOL EXECUTION METRICS
  // =========================================================================

  /**
   * Record a tool execution
   */
  recordToolExecution(
    toolName: string,
    durationMs: number,
    success: boolean,
    target?: string
  ): void {
    if (!this.config.trackToolExecutions) return;

    const execution: ToolExecution = {
      toolName,
      timestamp: Date.now(),
      duration: durationMs,
      success,
      target,
    };

    addToWindow(this.toolExecutions, execution);
    this.lastToolExecution = execution;

    // Update tool stats
    const stats = this.toolStats.get(toolName) || {
      count: 0,
      successes: 0,
      totalTime: 0,
    };
    
    stats.count++;
    stats.totalTime += durationMs;
    if (success) stats.successes++;
    
    this.toolStats.set(toolName, stats);
  }

  // =========================================================================
  // CUSTOM METRICS
  // =========================================================================

  /**
   * Increment or set a counter
   */
  counter(name: string, value: number = 1, description: string = ''): void {
    const existing = this.counters.get(name);
    
    if (existing) {
      existing.value += value;
      existing.updatedAt = Date.now();
    } else {
      this.counters.set(name, {
        value,
        description: description || `Counter: ${name}`,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
    }
  }

  /**
   * Set a gauge value
   */
  gauge(name: string, value: number, description: string = ''): void {
    const existing = this.gauges.get(name);
    
    if (existing) {
      existing.value = value;
      existing.min = existing.min !== undefined ? Math.min(existing.min, value) : value;
      existing.max = existing.max !== undefined ? Math.max(existing.max, value) : value;
      existing.updatedAt = Date.now();
    } else {
      this.gauges.set(name, {
        value,
        description: description || `Gauge: ${name}`,
        min: value,
        max: value,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
    }
  }

  /**
   * Get counter value
   */
  getCounter(name: string): number | undefined {
    return this.counters.get(name)?.value;
  }

  /**
   * Get gauge value
   */
  getGauge(name: string): number | undefined {
    return this.gauges.get(name)?.value;
  }

  // =========================================================================
  // REPORT GENERATION
  // =========================================================================

  /**
   * Generate comprehensive metrics report
   */
  getReport(): MetricsReport {
    const now = Date.now();
    
    // Calculate status code breakdown
    const byStatus: Record<StatusCategory, number> = {
      '2xx': 0,
      '3xx': 0,
      '4xx': 0,
      '5xx': 0,
    };
    
    const byStatusCode: Partial<Record<StatusCode, number>> = {};
    
    for (const [code, count] of this.requestCountByStatus.entries()) {
      byStatusCode[code] = count;
      
      if (code >= 200 && code < 300) byStatus['2xx'] += count;
      else if (code >= 300 && code < 400) byStatus['3xx'] += count;
      else if (code >= 400 && code < 500) byStatus['4xx'] += count;
      else if (code >= 500) byStatus['5xx'] += count;
    }
    
    // Calculate method breakdown
    const byMethod: Record<string, number> = {};
    for (const [method, count] of this.requestCountByMethod.entries()) {
      byMethod[method] = count;
    }
    
    // Calculate response time statistics
    const responseTimes = this.requestHistory.items.map(r => r.duration).filter(d => d > 0);
    const sortedResponseTimes = [...responseTimes].sort((a, b) => a - b);
    
    const getPercentile = (p: number): number => {
      if (sortedResponseTimes.length === 0) return 0;
      const idx = Math.ceil((sortedResponseTimes.length * p) / 100) - 1;
      return sortedResponseTimes[Math.max(0, idx)];
    };
    
    // Calculate tool statistics
    const byTool: MetricsReport['tools']['byTool'] = {};
    for (const [toolName, stats] of this.toolStats.entries()) {
      byTool[toolName] = {
        count: stats.count,
        successRate: stats.count > 0 ? (stats.successes / stats.count) * 100 : 0,
        avgDuration: stats.count > 0 ? stats.totalTime / stats.count : 0,
      };
    }
    
    // Build custom metrics output
    const customCounters: MetricsReport['custom']['counters'] = {};
    for (const [name, counter] of this.counters.entries()) {
      customCounters[name] = {
        value: counter.value,
        description: counter.description,
      };
    }
    
    const customGauges: MetricsReport['custom']['gauges'] = {};
    for (const [name, gauge] of this.gauges.entries()) {
      customGauges[name] = {
        value: gauge.value,
        description: gauge.description,
      };
    }
    
    return {
      timestamp: new Date().toISOString(),
      uptime: (now - this.startTime) / 1000,
      
      requests: {
        total: Array.from(this.requestCountByStatus.values()).reduce((a, b) => a + b, 0),
        byStatus,
        byStatusCode,
        byMethod,
      },
      
      responseTime: {
        avg: responseTimes.length > 0 
          ? responseTimes.reduce((a, b) => a + b, 0) / responseTimes.length 
          : 0,
        min: this.responseTimeHistogram.min === Infinity ? 0 : this.responseTimeHistogram.min,
        max: this.responseTimeHistogram.max,
        p50: getPercentile(50),
        p90: getPercentile(90),
        p95: getPercentile(95),
        p99: getPercentile(99),
      },
      
      connections: {
        active: this.activeConnections,
        total: this.totalConnections,
      },
      
      errors: {
        total: this.errorHistory.items.length,
        rate: this.getErrorRate(),
        lastError: this.lastError
          ? { message: this.lastError.message, timestamp: new Date(this.lastError.timestamp).toISOString() }
          : undefined,
      },
      
      tools: {
        totalExecutions: this.toolExecutions.items.length,
        byTool,
        lastExecution: this.lastToolExecution
          ? {
              toolName: this.lastToolExecution.toolName,
              timestamp: new Date(this.lastToolExecution.timestamp).toISOString(),
              success: this.lastToolExecution.success,
            }
          : undefined,
      },
      
      system: {
        processId: process.pid,
        memoryUsage: process.memoryUsage(),
        lastRequestTimestamp: this.lastRequestTimestamp 
          ? new Date(this.lastRequestTimestamp).toISOString()
          : null,
        startTime: new Date(this.startTime).toISOString(),
      },
      
      custom: {
        counters: customCounters,
        gauges: customGauges,
      },
    };
  }

  /**
   * Get a lightweight health check summary
   */
  getHealthCheck(): {
    status: 'healthy' | 'degraded' | 'unhealthy';
    uptime: number;
    activeConnections: number;
    errorRate: number;
    avgResponseTime: number;
    timestamp: string;
  } {
    const report = this.getReport();
    
    let status: 'healthy' | 'degraded' | 'unhealthy' = 'healthy';
    
    if (report.errors.rate > 10 || report.responseTime.avg > 5000) {
      status = 'unhealthy';
    } else if (report.errors.rate > 5 || report.responseTime.avg > 1000) {
      status = 'degraded';
    }
    
    return {
      status,
      uptime: report.uptime,
      activeConnections: report.connections.active,
      errorRate: report.errors.rate,
      avgResponseTime: report.responseTime.avg,
      timestamp: report.timestamp,
    };
  }

  // =========================================================================
  // RESET & CLEANUP
  // =========================================================================

  /**
   * Reset all metrics to initial state
   */
  reset(): void {
    this.startTime = Date.now();
    this.requestHistory.items = [];
    this.requestCountByStatus.clear();
    this.requestCountByMethod.clear();
    this.responseTimeHistogram = createHistogram();
    this.activeConnections = 0;
    this.totalConnections = 0;
    this.errorHistory.items = [];
    this.lastError = null;
    this.toolExecutions.items = [];
    this.toolStats.clear();
    this.lastToolExecution = null;
    this.lastRequestTimestamp = null;
    this.counters.clear();
    this.gauges.clear();
  }

  /**
   * Get current configuration
   */
  getConfig(): Readonly<MetricsConfig> {
    return { ...this.config };
  }
}

// ============================================================================
// SINGLETON EXPORT
// ============================================================================

/** Global metrics instance */
let metricsInstance: MetricsCollector | null = null;

/**
 * Get or create the global metrics instance
 */
function getMetrics(): MetricsCollector {
  if (!metricsInstance) {
    metricsInstance = new MetricsCollector();
  }
  return metricsInstance;
}

/**
 * Reset metrics instance (for testing)
 */
export function resetMetrics(): void {
  metricsInstance = null;
}

// ============================================================================
// CONVENIENCE EXPORTS
// ============================================================================

/**
 * Generate a complete metrics report
 */
export function getMetricsReport(): MetricsReport {
  return getMetrics().getReport();
}

/**
 * Get lightweight health check
 */
export function getHealthCheck(): ReturnType<MetricsCollector['getHealthCheck']> {
  return getMetrics().getHealthCheck();
}

/**
 * Record a request metric (convenience function)
 */
export function recordRequest(
  method: string,
  path: string,
  statusCode: number,
  durationMs: number,
  requestId?: string
): void {
  getMetrics().recordRequest(method, path, statusCode as StatusCode, durationMs, requestId);
}

/**
 * Record tool execution (convenience function)
 */
export function recordToolExecution(
  toolName: string,
  durationMs: number,
  success: boolean,
  target?: string
): void {
  getMetrics().recordToolExecution(toolName, durationMs, success, target);
}

/**
 * Reset all metrics (convenience function)
 */
export function resetAllMetrics(): void {
  getMetrics().reset();
}

// ============================================================================
// MODULE EXPORTS
// ============================================================================

/**
 * Default export: Metrics collector singleton
 * 
 * @example
 * ```typescript
 * import metrics from './lib/metrics';
 * 
 * // Record metrics
 * metrics.recordRequest('GET', '/api/health', 200, 12);
 * metrics.counter('scans_completed');
 * metrics.gauge('queue_size', 42);
 * 
 * // Get reports
 * const report = metrics.getReport();
 * const health = metrics.getHealthCheck();
 * ```
 */
export default getMetrics();

// Re-export types and utilities
export type { MetricsConfig, MetricsReport, StatusCode, StatusCategory };
