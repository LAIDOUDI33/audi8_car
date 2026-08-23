/**
 * Enterprise Security Audit Platform - Main API Router
 * Handles all REST API endpoints for the security audit application
 * 
 * PRODUCTION HARDENING INTEGRATED (P4-2):
 * - Structured Logging via @/lib/logger
 * - Metrics Collection via @/lib/metrics
 * - Security Headers via @/lib/middleware
 * - Request Context for tracing via @/lib/request-context
 * - Audit Logging for all scan operations via @/lib/audit-log
 * - Input Validation via @/lib/validators (Zod schemas)
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { validatePagination } from '@/lib/utils';

// ============================================================================
// PRODUCTION LIBRARY IMPORTS
// ============================================================================

import { createLogger, type Logger } from '@/lib/logger';
import metrics from '@/lib/metrics';
import { createMiddleware } from '@/lib/middleware';
import { authenticateRequest } from '@/lib/api-gateway';
import { initContext, getRequestId, getUserId, getClientIP, setUserId, getDuration } from '@/lib/request-context';
import { auditLog } from '@/lib/audit-log';
import { validateBody, validationErrorResponse } from '@/lib/validators/validation-middleware';
import { z } from 'zod';

// ============================================================================
// VALIDATION SCHEMAS
// ============================================================================

/** Schema for creating a new scan */
const createScanSchema = z.object({
  name: z.string().min(1, 'Scan name is required').max(255),
  scanType: z.enum(['QUICK', 'COMPREHENSIVE', 'VULNERABILITY', 'CONFIGURATION', 'COMPLIANCE'])
    .default('COMPREHENSIVE'),
  targets: z.array(z.string().min(1))
    .min(1, 'At least one target is required')
    .max(100, 'Maximum 100 targets per scan'),
  config: z.object({
    schedule: z.string().optional(),
    timeout: z.number().min(60).max(86400).optional(),
    aggressive: z.boolean().default(false),
    tags: z.array(z.string()).optional(),
    notifyOnComplete: z.boolean().default(true),
    notificationEmail: z.string().email().optional(),
  }).optional(),
});

// ============================================================================
// SERVICE INSTANCES
// ============================================================================

const log = createLogger({ 
  service: 'api-scans',
  level: (process.env.LOG_LEVEL as any) || 'info',
});

const mw = createMiddleware({
  serviceName: 'api-scans',
  enableRateLimit: true,
  rateLimitMaxRequests: 60, // Scans are resource-intensive
  rateLimitWindowMs: 60000,
  enableSecurityHeaders: true,
  isHttps: process.env.NODE_ENV === 'production',
  enableCors: true,
});

// ============================================================================
// GET /api/scans - List all scans
// ============================================================================

export async function GET(request: NextRequest) {
  const startTime = Date.now();
  
  return initContext(
    request as unknown as Parameters<typeof initContext>[0],
    async () => handleGetScans(request, startTime)
  );
}

async function handleGetScans(request: NextRequest, startTime: number): Promise<NextResponse> {
  const requestId = getRequestId();
  
  try {
    // ------------------------------------------------------------------
    // AUTHENTICATION CHECK
    // ------------------------------------------------------------------
    const authHeader = request.headers.get('authorization');
    const authResult = authenticateRequest(authHeader || undefined, { optional: true });
    
    if (authResult.authenticated && authResult.user) {
      setUserId(authResult.user.userId);
    }
    
    // ------------------------------------------------------------------
    // RATE LIMIT CHECK
    // ------------------------------------------------------------------
    const rateLimitResult = mw.rateLimit(request as unknown as Request);
    if (!rateLimitResult.allowed) {
      log.warn('Scans list rate limited', { requestId, ip: getClientIP() });
      metrics.recordRequest('GET', '/api/scans', 429, Date.now() - startTime, requestId);
      
      return NextResponse.json(
        { success: false, error: 'Rate limit exceeded' },
        {
          status: 429,
          headers: { ...rateLimitResult.headers, 'X-Request-ID': requestId },
        }
      );
    }

    // ------------------------------------------------------------------
    // PARSE QUERY PARAMETERS
    // ------------------------------------------------------------------
    const { searchParams } = new URL(request.url);
    const status = searchParams.get('status');
    const { limit, offset } = validatePagination(
      searchParams.get('limit'), 
      searchParams.get('offset')
    );

    const where: any = {};
    if (status) {
      where.status = status.toUpperCase();
    }

    // ------------------------------------------------------------------
    // DATABASE QUERY
    // ------------------------------------------------------------------
    log.debug('Fetching scans list', { requestId, status, limit, offset });
    
    const scans = await db.scan.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      take: limit,
      skip: offset,
      include: {
        targets: {
          include: {
            asset: true,
          },
        },
        report: true,
        _count: {
          select: { targets: true },
        },
      },
    });

    const total = await db.scan.count({ where });

    // ------------------------------------------------------------------
    // RECORD METRICS & AUDIT
    // ------------------------------------------------------------------
    const duration = Date.now() - startTime;
    metrics.recordRequest('GET', '/api/scans', 200, duration, requestId);
    metrics.counter('scans_listed', scans.length);

    // Audit log for scan data access
    auditLog.toolExecute({
      userId: getUserId(),
      action: 'SCAN_LIST_ACCESS',
      resource: 'scans',
      ip: getClientIP(),
      success: true,
      details: {
        count: scans.length,
        total,
        filters: { status },
      },
    });

    log.info('Scans retrieved successfully', {
      requestId,
      count: scans.length,
      total,
      duration: `${duration}ms`,
    });

    // ------------------------------------------------------------------
    // BUILD RESPONSE
    // ------------------------------------------------------------------
    return NextResponse.json({
      success: true,
      data: scans,
      pagination: {
        total,
        limit,
        offset,
        hasMore: offset + limit < total,
      },
      meta: {
        timestamp: new Date().toISOString(),
        requestId,
      },
    }, {
      headers: {
        ...mw.securityHeaders(),
        ...(mw.cors(request.headers.get('origin')).headers),
        'X-Request-ID': requestId,
        'X-Response-Time': `${duration}ms`,
      },
    });

  } catch (error) {
    const duration = Date.now() - startTime;
    
    log.error('Error fetching scans', error as Error, { requestId, duration });
    metrics.incrementError();
    metrics.recordRequest('GET', '/api/scans', 500, duration, requestId);
    
    auditLog.securityIncident({
      action: 'SCANS_LIST_ERROR',
      resource: '/api/scans',
      success: false,
      details: { error: (error as Error).message },
    });

    return NextResponse.json(
      { 
        success: false, 
        error: 'Failed to fetch scans',
        meta: { timestamp: new Date().toISOString(), requestId },
      },
      { 
        status: 500,
        headers: { ...mw.securityHeaders(), 'X-Request-ID': requestId },
      }
    );
  }
}

// ============================================================================
// POST /api/scans - Create a new scan
// ============================================================================

export async function POST(request: NextRequest) {
  const startTime = Date.now();
  
  return initContext(
    request as unknown as Parameters<typeof initContext>[0],
    async () => handleCreateScan(request, startTime)
  );
}

async function handleCreateScan(request: NextRequest, startTime: number): Promise<NextResponse> {
  const requestId = getRequestId();
  
  try {
    // ------------------------------------------------------------------
    // AUTHENTICATION CHECK (required for mutations)
    // ------------------------------------------------------------------
    const authHeader = request.headers.get('authorization');
    const authResult = authenticateRequest(authHeader || undefined);
    
    if (!authResult.authenticated || !authResult.user) {
      log.warn('Unauthorized scan creation attempt', { 
        requestId, 
        ip: getClientIP() 
      });
      
      auditLog.securityIncident({
        action: 'UNAUTHORIZED_SCAN_CREATE',
        resource: '/api/scans',
        success: false,
        details: { reason: 'No valid authentication token' },
      });
      
      metrics.recordRequest('POST', '/api/scans', 401, Date.now() - startTime, requestId);
      
      return NextResponse.json(
        { 
          success: false, 
          error: 'Authentication required to create scans',
          meta: { timestamp: new Date().toISOString(), requestId },
        },
        { 
          status: 401,
          headers: { ...mw.securityHeaders(), 'X-Request-ID': requestId },
        }
      );
    }
    
    setUserId(authResult.user.userId);
    
    // ------------------------------------------------------------------
    // RATE LIMIT CHECK (stricter for writes)
    // ------------------------------------------------------------------
    const rateLimitResult = mw.rateLimit(
      request as unknown as Request, 
      undefined, // Use default category
      30, // Lower limit for write operations
      60000
    );
    
    if (!rateLimitResult.allowed) {
      log.warn('Scan creation rate limited', { 
        requestId, 
        userId: authResult.user.userId,
        ip: getClientIP() 
      });
      
      metrics.recordRequest('POST', '/api/scans', 429, Date.now() - startTime, requestId);
      
      return NextResponse.json(
        { success: false, error: 'Too many scan creation requests. Please slow down.' },
        {
          status: 429,
          headers: { ...rateLimitResult.headers, 'X-Request-ID': requestId },
        }
      );
    }

    // ------------------------------------------------------------------
    // INPUT VALIDATION
    // ------------------------------------------------------------------
    const validation = await validateBody(createScanSchema)(request as unknown as Request);
    if (!validation.success) {
      log.warn('Invalid scan creation input', { 
        requestId, 
        errors: validation.error.details,
      });
      
      auditLog.securityIncident({
        action: 'SCAN_VALIDATION_FAILED',
        resource: '/api/scans',
        success: false,
        details: { errors: validation.error.details },
      });
      
      return validationErrorResponse(validation.error);
    }
    
    const { name, scanType, targets, config } = validation.data;

    // ------------------------------------------------------------------
    // AUDIT LOG - Scan Creation Event
    // ------------------------------------------------------------------
    auditLog.scanEvent({
      action: 'SCAN_START',
      resource: name,
      ip: getClientIP(),
      success: true,
      details: {
        scanType,
        targetCount: targets.length,
        targets: targets.map(t => t), // Log targets for audit trail
        config: config ? Object.keys(config) : undefined,
      },
    });

    log.info('Creating new scan', {
      requestId,
      userId: authResult.user.userId,
      scanName: name,
      scanType,
      targetCount: targets.length,
    });

    // ------------------------------------------------------------------
    // CREATE SCAN IN DATABASE
    // ------------------------------------------------------------------
    const scan = await db.scan.create({
      data: {
        name,
        scanType,
        config: JSON.stringify(config || {}),
        status: 'QUEUED',
        createdById: authResult.user.userId,
        targets: {
          create: targets.map((target: string) => ({
            targetValue: target,
            targetType: getTargetType(target) as 'IP' | 'HOSTNAME' | 'URL' | 'CIDR_RANGE',
            status: 'PENDING' as const,
          })),
        },
      },
      include: {
        targets: true,
      },
    });

    // ------------------------------------------------------------------
    // RECORD METRICS
    // ------------------------------------------------------------------
    const duration = Date.now() - startTime;
    metrics.recordRequest('POST', '/api/scans', 201, duration, requestId);
    metrics.counter('scans_created');
    metrics.recordToolExecution('scan-creator', duration, true, name);

    log.info('Scan created successfully', {
      requestId,
      scanId: scan.id,
      scanName: name,
      targetCount: targets.length,
      duration: `${duration}ms`,
    });

    // ------------------------------------------------------------------
    // BUILD SUCCESS RESPONSE
    // ------------------------------------------------------------------
    return NextResponse.json({
      success: true,
      data: scan,
      message: 'Scan created successfully. It will be queued for execution.',
      meta: {
        timestamp: new Date().toISOString(),
        requestId,
      },
    }, {
      status: 201,
      headers: {
        ...mw.securityHeaders(),
        ...(mw.cors(request.headers.get('origin')).headers),
        'X-Request-ID': requestId,
        'X-Response-Time': `${duration}ms`,
        'Location': `/api/scans/${scan.id}`,
      },
    });

  } catch (error) {
    const duration = Date.now() - startTime;
    
    log.error('Error creating scan', error as Error, { requestId, duration });
    metrics.incrementError();
    metrics.recordRequest('POST', '/api/scans', 500, duration, requestId);
    
    auditLog.securityIncident({
      action: 'SCAN_CREATE_ERROR',
      resource: '/api/scans',
      success: false,
      details: { error: (error as Error).message },
    });

    return NextResponse.json(
      { 
        success: false, 
        error: 'Failed to create scan',
        meta: { timestamp: new Date().toISOString(), requestId },
      },
      { 
        status: 500,
        headers: { ...mw.securityHeaders(), 'X-Request-ID': requestId },
      }
    );
  }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Determine target type from string value
 */
function getTargetType(target: string): string {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(target)) return 'IP';
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(target)) return 'CIDR_RANGE';
  if (/^https?:\/\//.test(target)) return 'URL';
  return 'HOSTNAME';
}

// ============================================================================
// EXPORTS FOR TESTING
// ============================================================================

export { log, mw };
