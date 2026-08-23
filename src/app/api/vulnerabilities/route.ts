/**
 * Enterprise Security Audit Platform - Vulnerabilities API
 * CRUD operations for vulnerability findings
 * 
 * PRODUCTION HARDENING INTEGRATED (P4-2):
 * - Rate Limiting via @/lib/middleware (stricter for sensitive data)
 * - Structured Logging via @/lib/logger
 * - Metrics Collection via @/lib/metrics
 * - Security Headers via @/lib/middleware
 * - Request Context for tracing via @/lib/request-context
 * - Input Validation via Zod schemas
 * - Audit Logging via @/lib/audit-log
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { validatePagination } from '@/lib/utils';

// ============================================================================
// PRODUCTION LIBRARY IMPORTS
// ============================================================================

import { createLogger, type Logger } from '@/lib/logger';
import metrics from '@/lib/metrics';
import { createMiddleware, type MiddlewareInstance } from '@/lib/middleware';
import { authenticateRequest, type AuthUser } from '@/lib/api-gateway';
import { initContext, getRequestId, getUserId, getClientIP, setUserId, getDuration } from '@/lib/request-context';
import { auditLog } from '@/lib/audit-log';
import { validateBody, validationErrorResponse } from '@/lib/validators/validation-middleware';
import { z } from 'zod';

// ============================================================================
// VALIDATION SCHEMAS
// ============================================================================

/** Schema for query parameters on GET */
const vulnerabilityQuerySchema = z.object({
  severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']).optional(),
  category: z.string().optional(),
  verified: z.enum(['true', 'false']).optional(),
  assetId: z.string().uuid().optional(),
  limit: z.coerce.number().min(1).max(100).default(20),
  offset: z.coerce.number().min(0).default(0),
});

/** Schema for creating a new vulnerability */
const createVulnerabilitySchema = z.object({
  title: z.string().min(1).max(500),
  description: z.string().max(10000).optional(),
  category: z.string().min(1).max(100),
  severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']).default('MEDIUM'),
  cvssScore: z.number().min(0).max(10).optional(),
  cvssVector: z.string().max(200).optional(),
  cveId: z.string().regex(/^CVE-\d{4}-\d{4,}$/).optional(), // e.g., CVE-2024-1234
  cweId: z.string().regex(/^CWE-\d+$/).optional(),
  owaspCategory: z.string().max(100).optional(),
  location: z.string().max(1000).optional(),
  payloadUsed: z.string().max(5000).optional(),
  rawResponse: z.string().optional(), // Can be large
  requestDetails: z.record(z.unknown()).optional(),
  verificationStatus: z.enum([
    'UNVERIFIED', 
    'VERIFIED_TRUE_POSITIVE', 
    'VERIFIED_FALSE_POSITIVE',
    'CONFIRMED',
    'RISK_ACCEPTED'
  ]).default('UNVERIFIED'),
  confidence: z.number().min(0).max(1).default(0.5),
  falsePositive: z.boolean().default(false),
  remediation: z.string().max(5000).optional(),
  references: z.array(z.string().url()).optional(),
  assetId: z.string().uuid('Invalid asset ID format'),
  serviceId: z.string().uuid().optional(),
  discoveredBy: z.string().max(100).default('manual'),
});

// ============================================================================
// SERVICE INSTANCES
// ============================================================================

const log = createLogger({ 
  service: 'api-vulnerabilities',
  level: (process.env.LOG_LEVEL as any) || 'info',
});

/**
 * Middleware with stricter rate limiting for vulnerability data
 * Vulnerability data is sensitive and should have lower limits
 */
const mw: MiddlewareInstance = createMiddleware({
  serviceName: 'api-vulnerabilities',
  enableRateLimit: true,
  rateLimitMaxRequests: 80, // Slightly lower than general endpoints
  rateLimitWindowMs: 60000,
  enableSecurityHeaders: true,
  isHttps: process.env.NODE_ENV === 'production',
  enableCors: true,
  debug: process.env.NODE_ENV === 'development',
});

// ============================================================================
// GET /api/vulnerabilities - List all vulnerabilities
// ============================================================================

export async function GET(request: NextRequest) {
  const startTime = Date.now();
  
  return initContext(
    request as unknown as Parameters<typeof initContext>[0],
    async () => handleGetVulnerabilities(request, startTime)
  );
}

async function handleGetVulnerabilities(request: NextRequest, startTime: number): Promise<NextResponse> {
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
    // RATE LIMIT CHECK (applied to all requests)
    // ------------------------------------------------------------------
    const rateLimitResult = mw.rateLimit(request as unknown as Request);
    if (!rateLimitResult.allowed) {
      log.warn('Vulnerabilities endpoint rate limited', { 
        requestId, 
        ip: getClientIP() 
      });
      
      metrics.recordRequest('GET', '/api/vulnerabilities', 429, Date.now() - startTime, requestId);
      
      return NextResponse.json(
        {
          success: false,
          error: 'Rate limit exceeded. Please try again later.',
          meta: { timestamp: new Date().toISOString(), requestId },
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
    // PARSE AND VALIDATE QUERY PARAMETERS
    // ------------------------------------------------------------------
    const url = new URL(request.url);
    
    let queryData;
    try {
      const params = Object.fromEntries(url.searchParams.entries());
      queryData = vulnerabilityQuerySchema.parse(params);
    } catch (validationError) {
      log.warn('Invalid query parameters', { 
        requestId, 
        errors: validationError instanceof Error ? validationError.message : validationError 
      });
      
      return NextResponse.json(
        {
          success: false,
          error: 'Invalid query parameters',
          details: validationError instanceof Error ? validationError.message : 'Validation failed',
          meta: { timestamp: new Date().toISOString(), requestId },
        },
        {
          status: 400,
          headers: { ...mw.securityHeaders(), 'X-Request-ID': requestId },
        }
      );
    }

    const { severity, category, verified, assetId, limit, offset } = queryData;

    // Build where clause
    const where: any = {};
    if (severity) where.severity = severity;
    if (category) where.category = category.toUpperCase();
    if (verified === 'true') where.verificationStatus = 'VERIFIED_TRUE_POSITIVE';
    else if (verified === 'false') where.verificationStatus = { not: 'VERIFIED_TRUE_POSITIVE' };
    if (assetId) where.assetId = assetId;

    // ------------------------------------------------------------------
    // DATABASE QUERY
    // ------------------------------------------------------------------
    log.debug('Fetching vulnerabilities', { 
      requestId, 
      filters: { severity, category, verified, assetId },
      limit, 
      offset 
    });
    
    const vulns = await db.vulnerability.findMany({
      where,
      orderBy: [
        { cvssScore: 'desc' },
        { severity: 'desc' },
        { discoveredAt: 'desc' },
      ],
      take: limit,
      skip: offset,
      include: {
        asset: {
          select: {
            id: true,
            ipAddress: true,
            hostname: true,
          },
        },
        service: {
          select: {
            port: true,
            protocol: true,
            service: true,
            product: true,
          },
        },
      },
    });

    // Get summary statistics
    const summary = await getVulnerabilitySummary(where);

    // ------------------------------------------------------------------
    // RECORD METRICS & AUDIT LOGGING
    // ------------------------------------------------------------------
    const duration = Date.now() - startTime;
    metrics.recordRequest('GET', '/api/vulnerabilities', 200, duration, requestId);
    metrics.counter('vulnerabilities_served', vulns.length);

    // Audit access to vulnerability data (sensitive)
    auditLog.toolExecute({
      userId: getUserId(),
      action: 'VULNERABILITY_DATA_ACCESS',
      resource: 'vulnerabilities',
      ip: getClientIP(),
      success: true,
      details: {
        count: vulns.length,
        total: summary.total,
        filters: { severity, category, verified, assetId },
      },
    });

    log.info('Vulnerabilities retrieved successfully', {
      requestId,
      count: vulns.length,
      total: summary.total,
      duration: `${duration}ms`,
    });

    // ------------------------------------------------------------------
    // BUILD RESPONSE WITH SECURITY HEADERS
    // ------------------------------------------------------------------
    return NextResponse.json({
      success: true,
      data: vulns,
      summary,
      meta: {
        timestamp: new Date().toISOString(),
        requestId,
        user: getUserId(),
      },
    }, {
      headers: {
        ...mw.securityHeaders(),
        ...(mw.cors(request.headers.get('origin')).headers),
        'X-Request-ID': requestId,
        'X-Response-Time': `${duration}ms`,
        'X-RateLimit-Limit': String(rateLimitResult.limit),
        'X-RateLimit-Remaining': String(rateLimitResult.remaining),
        // Add cache control for GET requests
        'Cache-Control': 'private, max-age=15',
      },
    });

  } catch (error) {
    const duration = Date.now() - startTime;
    
    log.error('Error fetching vulnerabilities', error as Error, { 
      requestId, 
      duration: `${duration}ms` 
    });
    
    metrics.incrementError();
    metrics.recordRequest('GET', '/api/vulnerabilities', 500, duration, requestId);
    
    auditLog.securityIncident({
      action: 'VULNERABILITIES_LIST_ERROR',
      resource: '/api/vulnerabilities',
      success: false,
      details: { error: (error as Error).message },
    });

    return NextResponse.json(
      {
        success: false,
        error: 'Failed to fetch vulnerabilities',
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
// POST /api/vulnerabilities - Create a new vulnerability record
// ============================================================================

export async function POST(request: NextRequest) {
  const startTime = Date.now();
  
  return initContext(
    request as unknown as Parameters<typeof initContext>[0],
    async () => handleCreateVulnerability(request, startTime)
  );
}

async function handleCreateVulnerability(request: NextRequest, startTime: number): Promise<NextResponse> {
  const requestId = getRequestId();
  
  try {
    // ------------------------------------------------------------------
    // AUTHENTICATION CHECK (required for mutations)
    // ------------------------------------------------------------------
    const authHeader = request.headers.get('authorization');
    const authResult = authenticateRequest(authHeader || undefined);
    
    if (!authResult.authenticated || !authResult.user) {
      log.warn('Unauthorized vulnerability creation attempt', { 
        requestId, 
        ip: getClientIP() 
      });
      
      auditLog.securityIncident({
        action: 'UNAUTHORIZED_VULN_CREATE',
        resource: '/api/vulnerabilities',
        success: false,
        details: { reason: 'No valid authentication token' },
      });
      
      metrics.recordRequest('POST', '/api/vulnerabilities', 401, Date.now() - startTime, requestId);
      
      return NextResponse.json(
        {
          success: false,
          error: 'Authentication required to create vulnerability records',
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
    // STRICTER RATE LIMIT FOR WRITE OPERATIONS
    // ------------------------------------------------------------------
    const writeRateLimit = mw.rateLimit(
      request as unknown as Request,
      undefined, // default category
      30, // Lower limit for writes
      60000
    );
    
    if (!writeRateLimit.allowed) {
      log.warn('Vulnerability creation rate limited', { 
        requestId, 
        userId: authResult.user.userId,
        ip: getClientIP() 
      });
      
      metrics.recordRequest('POST', '/api/vulnerabilities', 429, Date.now() - startTime, requestId);
      
      return NextResponse.json(
        {
          success: false,
          error: 'Too many requests. Please slow down when creating vulnerability records.',
          meta: { timestamp: new Date().toISOString(), requestId },
        },
        {
          status: 429,
          headers: { ...writeRateLimit.headers, 'X-Request-ID': requestId },
        }
      );
    }

    // ------------------------------------------------------------------
    // INPUT VALIDATION
    // ------------------------------------------------------------------
    const validation = await validateBody(createVulnerabilitySchema)(request as unknown as Request);
    if (!validation.success) {
      log.warn('Invalid vulnerability input data', { 
        requestId, 
        errors: validation.error.details 
      });
      
      auditLog.securityIncident({
        action: 'VULN_VALIDATION_FAILED',
        resource: '/api/vulnerabilities',
        success: false,
        details: { errors: validation.error.details },
      });
      
      return validationErrorResponse(validation.error);
    }
    
    const body = validation.data;

    // ------------------------------------------------------------------
    // AUDIT LOG - Vulnerability Creation Event
    // ------------------------------------------------------------------
    auditLog.scanEvent({
      action: 'VULNERABILITY_FOUND',
      resource: body.title,
      ip: getClientIP(),
      success: true,
      details: {
        severity: body.severity,
        category: body.category,
        cvssScore: body.cvssScore,
        cveId: body.cveId,
        assetId: body.assetId,
      },
    });

    log.info('Creating new vulnerability record', {
      requestId,
      userId: authResult.user.userId,
      title: body.title,
      severity: body.severity,
      category: body.category,
    });

    // ------------------------------------------------------------------
    // CREATE VULNERABILITY IN DATABASE
    // ------------------------------------------------------------------
    const vuln = await db.vulnerability.create({
      data: {
        title: body.title,
        description: body.description,
        category: body.category.toUpperCase(),
        severity: body.severity,
        cvssScore: body.cvssScore,
        cvssVector: body.cvssVector,
        cveId: body.cveId,
        cweId: body.cweId,
        owaspCategory: body.owaspCategory,
        location: body.location,
        payloadUsed: body.payloadUsed,
        rawResponse: body.rawResponse,
        requestDetails: JSON.stringify(body.requestDetails || {}),
        verificationStatus: body.verificationStatus,
        confidence: body.confidence,
        falsePositive: body.falsePositive,
        remediation: body.remediation,
        references: body.references ? JSON.stringify(body.references) : null,
        assetId: body.assetId,
        serviceId: body.serviceId,
        discoveredBy: body.discoveredBy,
        discoveredById: authResult.user.userId,
      },
    });

    // ------------------------------------------------------------------
    // RECORD METRICS
    // ------------------------------------------------------------------
    const duration = Date.now() - startTime;
    metrics.recordRequest('POST', '/api/vulnerabilities', 201, duration, requestId);
    metrics.counter('vulnerabilities_created');
    
    // Track by severity for monitoring
    metrics.counter(`vuln_created_${body.severity.toLowerCase()}`);

    log.info('Vulnerability created successfully', {
      requestId,
      vulnId: vuln.id,
      title: body.title,
      severity: body.severity,
      duration: `${duration}ms`,
    });

    // ------------------------------------------------------------------
    // BUILD SUCCESS RESPONSE
    // ------------------------------------------------------------------
    return NextResponse.json({
      success: true,
      data: vuln,
      message: 'Vulnerability record created successfully',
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
        'Location': `/api/vulnerabilities/${vuln.id}`,
      },
    });

  } catch (error) {
    const duration = Date.now() - startTime;
    
    log.error('Error creating vulnerability', error as Error, { 
      requestId, 
      duration: `${duration}ms` 
    });
    
    metrics.incrementError();
    metrics.recordRequest('POST', '/api/vulnerabilities', 500, duration, requestId);
    
    auditLog.securityIncident({
      action: 'VULN_CREATE_ERROR',
      resource: '/api/vulnerabilities',
      success: false,
      details: { error: (error as Error).message },
    });

    return NextResponse.json(
      {
        success: false,
        error: 'Failed to create vulnerability record',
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
 * Get vulnerability summary statistics
 */
async function getVulnerabilitySummary(where: any): Promise<{
  total: number;
  bySeverity: Record<string, number>;
  byCategory: Record<string, number>;
  byVerification: Record<string, number>;
}> {
  const [total, bySeverity, byCategory, byVerification] = await Promise.all([
    db.vulnerability.count({ where }),
    db.vulnerability.groupBy({
      by: ['severity'],
      where,
      _count: { id: true },
    }),
    db.vulnerability.groupBy({
      by: ['category'],
      where,
      _count: { id: true },
      take: 10,
      orderBy: { _count: { id: 'desc' } },
    }),
    db.vulnerability.groupBy({
      by: ['verificationStatus'],
      where,
      _count: { id: true },
    }),
  ]);

  return {
    total,
    bySeverity: Object.fromEntries(bySeverity.map(s => [s.severity.toLowerCase(), s._count.id])),
    byCategory: Object.fromEntries(byCategory.map(c => [c.category.toLowerCase(), s._count.id] as [string, any])),
    byVerification: Object.fromEntries(byVerification.map(v => [v.verificationStatus.toLowerCase(), v._count.id])),
  };
}

// ============================================================================
// EXPORTS FOR TESTING
// ============================================================================

export { log, mw };
