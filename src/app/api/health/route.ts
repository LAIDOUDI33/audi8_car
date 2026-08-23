/**
 * Health Check API - Production Monitoring Endpoint
 * GET /api/health
 * 
 * PRODUCTION HARDENING INTEGRATED (P4-2):
 * - Structured logging via @/lib/logger
 * - Metrics collection via @/lib/metrics
 * - Security headers via @/lib/middleware
 * - Request context for tracing via @/lib/request-context
 * - Rate limiting to prevent health check abuse
 */

import { NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { TOOL_REGISTRY } from '@/lib/tool-registry';

// ============================================================================
// PRODUCTION LIBRARY IMPORTS
// ============================================================================

import { createLogger } from '@/lib/logger';
import metrics from '@/lib/metrics';
import { createMiddleware } from '@/lib/middleware';
import { initContext, getRequestId, getDuration, getContextSummary } from '@/lib/request-context';
import { auditLog } from '@/lib/audit-log';

// ============================================================================
// SERVICE INSTANCES
// ============================================================================

/** Service-specific logger */
const log = createLogger({ 
  service: 'api-health',
  level: (process.env.LOG_LEVEL as any) || 'info',
});

/** Middleware with rate limiting and security headers */
const mw = createMiddleware({
  serviceName: 'api-health',
  enableRateLimit: true,
  rateLimitMaxRequests: 200, // Health checks can be frequent
  enableSecurityHeaders: true,
  isHttps: process.env.NODE_ENV === 'production',
  enableCors: false, // Health checks don't need CORS
});

// ============================================================================
// HEALTH CHECK HANDLER
// ============================================================================

export async function GET(request: Request) {
  const startTime = Date.now();
  
  // Initialize request context for tracing
  return initContext(
    { headers: Object.fromEntries((request as any).headers?.entries?.() || []) },
    async () => handleHealthCheck(request, startTime)
  );
}

async function handleHealthCheck(request: Request, startTime: number): Promise<NextResponse> {
  const requestId = getRequestId();
  
  try {
    // ------------------------------------------------------------------
    // RATE LIMIT CHECK (prevent abuse of health endpoint)
    // ------------------------------------------------------------------
    const rateLimitResult = mw.rateLimit(request);
    if (!rateLimitResult.allowed) {
      log.warn('Health check rate limited', { requestId });
      metrics.recordRequest('GET', '/api/health', 429, Date.now() - startTime, requestId);
      
      return NextResponse.json(
        {
          status: 'rate_limited',
          message: 'Too many health check requests',
          retryAfter: rateLimitResult.retryAfter,
        },
        { 
          status: 429,
          headers: {
            ...rateLimitResult.headers,
            ...mw.securityHeaders(),
            'X-Request-ID': requestId,
          },
        }
      );
    }

    // ------------------------------------------------------------------
    // DATABASE CONNECTIVITY CHECK
    // ------------------------------------------------------------------
    let dbStatus = 'connected';
    let dbRecordCount = 0;
    let dbLatency = 0;

    try {
      const dbStart = Date.now();
      dbRecordCount = await db.asset.count();
      dbLatency = Date.now() - dbStart;
    } catch (error) {
      dbStatus = 'error';
      log.error('Database health check failed', error as Error, { requestId });
    }

    // ------------------------------------------------------------------
    // SERVICE HEALTH CHECKS (parallel)
    // ------------------------------------------------------------------
    const serviceChecks = await Promise.allSettled(
      Object.entries(TOOL_REGISTRY).slice(0, 5).map(async ([name, config]) => {
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 500);
          
          const response = await fetch(`http://localhost:${config.port}/health`, {
            signal: controller.signal,
          });
          
          clearTimeout(timeout);
          return { name, status: response.ok ? 'online' : 'error' };
        } catch {
          return { name, status: 'offline' };
        }
      })
    );

    const services = serviceChecks
      .map(result => (result.status === 'fulfilled' ? result.value : null))
      .filter((s): s is NonNullable<typeof s> => s !== null);

    const onlineServices = services.filter(s => s.status === 'online').length;
    const totalServicesChecked = services.length;

    // ------------------------------------------------------------------
    // SYSTEM INFO COLLECTION
    // ------------------------------------------------------------------
    const uptime = process.uptime();
    const memoryUsage = process.memoryUsage();
    
    const responseTime = Date.now() - startTime;

    // ------------------------------------------------------------------
    // RECORD METRICS
    // ------------------------------------------------------------------
    metrics.recordRequest('GET', '/api/health', 200, responseTime, requestId);
    metrics.gauge('db_record_count', dbRecordCount);
    metrics.gauge('services_online', onlineServices);
    metrics.gauge('db_latency_ms', dbLatency);

    // ------------------------------------------------------------------
    // LOG HEALTH CHECK COMPLETION
    // ------------------------------------------------------------------
    log.info('Health check completed', {
      requestId,
      responseTime: `${responseTime}ms`,
      dbStatus,
      servicesOnline: `${onlineServices}/${totalServicesChecked}`,
    });

    // ------------------------------------------------------------------
    // BUILD RESPONSE WITH SECURITY HEADERS
    // ------------------------------------------------------------------
    const healthData = {
      status: 'healthy',
      timestamp: new Date().toISOString(),
      version: '1.0.0',
      platform: 'SECURITI Enterprise Security Audit Platform',
      requestId,
      
      responseTime: `${responseTime}ms`,
      
      database: {
        status: dbStatus,
        recordCount: dbRecordCount,
        latency: `${dbLatency}ms`,
      },
      
      services: {
        checked: totalServicesChecked,
        online: onlineServices,
        total: Object.keys(TOOL_REGISTRY).length,
        details: services,
      },
      
      system: {
        uptime: formatUptime(uptime),
        memory: {
          rss: `${Math.round(memoryUsage.rss / 1024 / 1024)}MB`,
          heapUsed: `${Math.round(memoryUsage.heapUsed / 1024 / 1024)}MB`,
          heapTotal: `${Math.round(memoryUsage.heapTotal / 1024 / 1024)}MB`,
          external: `${Math.round(memoryUsage.external || 0 / 1024 / 1024)}MB`,
        },
        nodeVersion: process.version,
        platform: process.platform,
        arch: process.arch,
        pid: process.pid,
      },
      
      endpoints: {
        dashboard: '/api/dashboard',
        tools: '/api/tools',
        scans: '/api/scans',
        assets: '/api/assets',
        vulnerabilities: '/api/vulnerabilities',
        reports: '/api/reports',
        health: '/api/health',
      },

      // Include lightweight metrics summary
      _metrics: {
        totalRequests: metrics.getReport().requests.total,
        errorRate: `${metrics.getHealthCheck().errorRate.toFixed(2)}%`,
        avgResponseTime: `${metrics.getReport().responseTime.avg}ms`,
      },
    };

    return NextResponse.json(healthData, {
      headers: {
        // Security headers
        ...mw.securityHeaders(),
        
        // Cache control (never cache health checks)
        'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
        'Pragma': 'no-cache',
        'Expires': '0',
        
        // Request tracing
        'X-Request-ID': requestId,
        'X-Response-Time': `${responseTime}ms`,
        
        // Rate limit info
        'X-RateLimit-Limit': String(rateLimitResult.limit),
        'X-RateLimit-Remaining': String(rateLimitResult.remaining),
        ...(rateLimitResult.resetTime ? { 'X-RateLimit-Reset': String(rateLimitResult.resetTime) } : {}),
      },
    });

  } catch (error) {
    // ------------------------------------------------------------------
    // ERROR HANDLING WITH AUDIT LOGGING
    // ------------------------------------------------------------------
    const duration = Date.now() - startTime;
    
    log.error('Health check failed', error as Error, { 
      requestId, 
      duration,
    });
    
    metrics.incrementError();
    metrics.recordRequest('GET', '/api/health', 503, duration, requestId);
    
    // Log security incident for monitoring
    auditLog.securityIncident({
      action: 'HEALTH_CHECK_ERROR',
      resource: '/api/health',
      success: false,
      details: {
        error: (error as Error).message,
        duration: `${duration}ms`,
      },
    });

    return NextResponse.json({
      status: 'unhealthy',
      timestamp: new Date().toISOString(),
      requestId,
      error: process.env.NODE_ENV === 'production' 
        ? 'Internal Server Error' 
        : (error as Error)?.message || 'Unknown error',
    }, { 
      status: 503,
      headers: {
        ...mw.securityHeaders(),
        'X-Request-ID': requestId,
        'Cache-Control': 'no-store',
      },
    });
  }
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Format uptime in human-readable format
 */
function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = Math.floor(seconds % 60);

  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  if (minutes > 0) parts.push(`${minutes}m`);
  parts.push(`${secs}s`);

  return parts.join(' ');
}

// ============================================================================
// EXPORTS FOR TESTING
// ============================================================================

export { log, mw };
