/**
 * Enterprise Security Audit Platform - Tools Gateway API
 * Lists all available security tools and their status
 * This is the main registry for all 30+ security tools
 * 
 * PRODUCTION HARDENING INTEGRATED (P4-2):
 * - JWT Authentication via @/lib/api-gateway
 * - Input Validation via @/lib/validators
 * - Structured Logging via @/lib/logger
 * - Metrics Collection via @/lib/metrics
 * - Security Headers via @/lib/middleware
 * - Audit Logging for tool access events
 */

import { NextRequest, NextResponse } from 'next/server';
import { TOOL_REGISTRY, getDefaultEndpoints } from '@/lib/tool-registry';

// ============================================================================
// PRODUCTION LIBRARY IMPORTS
// ============================================================================

import { createLogger } from '@/lib/logger';
import metrics from '@/lib/metrics';
import { createMiddleware } from '@/lib/middleware';
import { authenticateRequest, type AuthUser } from '@/lib/api-gateway';
import { initContext, getRequestId, getUserId, getClientIP, setUserId } from '@/lib/request-context';
import { auditLog } from '@/lib/audit-log';

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

export interface SecurityTool {
  name: string;
  port: number;
  category: string;
  description: string;
  status: 'online' | 'offline' | 'error';
  endpoints?: string[];
}

/** Tool list response with metadata */
interface ToolListResponse {
  success: boolean;
  data?: {
    tools: SecurityTool[];
    toolsByCategory: Record<string, SecurityTool[]>;
    summary: {
      totalTools: number;
      onlineTools: number;
      offlineTools: number;
      errorTools: number;
      categories: number;
    };
  };
  error?: string;
  meta?: {
    timestamp: string;
    requestId: string;
    user?: string;
  };
}

// ============================================================================
// SERVICE INSTANCES
// ============================================================================

const log = createLogger({ 
  service: 'api-tools',
  level: (process.env.LOG_LEVEL as any) || 'info',
});

const mw = createMiddleware({
  serviceName: 'api-tools',
  enableRateLimit: true,
  rateLimitMaxRequests: 100,
  enableSecurityHeaders: true,
  isHttps: process.env.NODE_ENV === 'production',
  enableCors: true,
});

// ============================================================================
// GET /api/tools - List all available tools with their status
// ============================================================================

export async function GET(request: NextRequest) {
  const startTime = Date.now();
  
  // Initialize request context
  return initContext(
    request as unknown as Parameters<typeof initContext>[0],
    async () => handleGetTools(request, startTime)
  );
}

async function handleGetTools(request: NextRequest, startTime: number): Promise<NextResponse> {
  const requestId = getRequestId();
  
  try {
    // ------------------------------------------------------------------
    // AUTHENTICATION CHECK (optional - allow public read)
    // ------------------------------------------------------------------
    const authHeader = request.headers.get('authorization');
    const authResult = authenticateRequest(authHeader || undefined, { optional: true });
    
    if (authResult.authenticated && authResult.user) {
      setUserId(authResult.user.userId);
      
      log.info('Authenticated user accessing tools', {
        requestId,
        userId: authResult.user.userId,
        role: authResult.user.role,
      });
    }
    
    // ------------------------------------------------------------------
    // RATE LIMIT CHECK
    // ------------------------------------------------------------------
    const rateLimitResult = mw.rateLimit(request as unknown as Request);
    if (!rateLimitResult.allowed) {
      log.warn('Tools endpoint rate limited', { 
        requestId, 
        ip: getClientIP(),
      });
      
      metrics.recordRequest('GET', '/api/tools', 429, Date.now() - startTime, requestId);
      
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
    // FETCH TOOL STATUSES (parallel with timeout)
    // ------------------------------------------------------------------
    log.debug('Checking tool statuses', { requestId });
    
    const toolStatuses = await Promise.allSettled(
      Object.entries(TOOL_REGISTRY).map(async ([name, config]) => {
        let status: 'online' | 'offline' | 'error' = 'offline';
        let endpoints: string[] = [];

        try {
          const controller = new AbortController();
          const timeoutId = setTimeout(() => controller.abort(), 2000);

          const response = await fetch(
            `/?XTransformPort=${config.port}/health`,
            {
              signal: controller.signal,
              method: 'GET',
              headers: { 'Accept': 'application/json' },
            }
          );

          clearTimeout(timeoutId);

          if (response.ok) {
            const contentType = response.headers.get('content-type') || '';
            if (contentType.includes('application/json')) {
              status = 'online';
              try {
                const data = await response.json();
                if (data.endpoints) {
                  endpoints = data.endpoints;
                }
              } catch {
                endpoints = getDefaultEndpoints(name);
              }
            } else {
              status = 'online';
              endpoints = getDefaultEndpoints(name);
            }
          } else {
            status = 'error';
          }
        } catch {
          status = 'offline';
        }

        return {
          name,
          port: config.port,
          category: config.category,
          description: config.description,
          status,
          endpoints,
        } as SecurityTool;
      })
    );

    // Extract successful results
    const tools: SecurityTool[] = toolStatuses
      .filter((result): result is PromiseFulfilledResult<SecurityTool> => result.status === 'fulfilled')
      .map(result => result.value);

    // Group tools by category
    const toolsByCategory = tools.reduce<Record<string, SecurityTool[]>>((acc, tool) => {
      if (!acc[tool.category]) {
        acc[tool.category] = [];
      }
      acc[tool.category].push(tool);
      return acc;
    }, {});

    // Calculate summary statistics
    const summary = {
      totalTools: tools.length,
      onlineTools: tools.filter(t => t.status === 'online').length,
      offlineTools: tools.filter(t => t.status === 'offline').length,
      errorTools: tools.filter(t => t.status === 'error').length,
      categories: Object.keys(toolsByCategory).length,
    };

    // ------------------------------------------------------------------
    // RECORD METRICS
    // ------------------------------------------------------------------
    const duration = Date.now() - startTime;
    metrics.recordRequest('GET', '/api/tools', 200, duration, requestId);
    metrics.gauge('tools_total', summary.totalTools);
    metrics.gauge('tools_online', summary.onlineTools);
    metrics.gauge('tools_offline', summary.offlineTools);

    // ------------------------------------------------------------------
    // AUDIT LOG - Tool registry access
    // ------------------------------------------------------------------
    auditLog.toolExecute({
      userId: getUserId(),
      action: 'TOOL_REGISTRY_ACCESS',
      resource: 'tools-list',
      ip: getClientIP(),
      success: true,
      details: {
        totalTools: summary.totalTools,
        onlineTools: summary.onlineTools,
      },
    });

    // ------------------------------------------------------------------
    // LOG COMPLETION
    // ------------------------------------------------------------------
    log.info('Tools list retrieved successfully', {
      requestId,
      duration: `${duration}ms`,
      toolCount: summary.totalTools,
      onlineCount: summary.onlineTools,
    });

    // ------------------------------------------------------------------
    // BUILD RESPONSE WITH SECURITY HEADERS
    // ------------------------------------------------------------------
    const responseData: ToolListResponse = {
      success: true,
      data: {
        tools,
        toolsByCategory,
        summary,
      },
      meta: {
        timestamp: new Date().toISOString(),
        requestId,
        user: authResult.user?.userId,
      },
    };

    return NextResponse.json(responseData, {
      headers: {
        ...mw.securityHeaders(),
        ...(mw.cors(request.headers.get('origin')).headers),
        'X-Request-ID': requestId,
        'X-Response-Time': `${duration}ms`,
        'X-RateLimit-Limit': String(rateLimitResult.limit),
        'X-RateLimit-Remaining': String(rateLimitResult.remaining),
        'Cache-Control': 'private, max-age=30', // Short cache for tool list
      },
    });

  } catch (error) {
    // ==================================================================
    // ERROR HANDLING
    // ==================================================================
    const duration = Date.now() - startTime;
    
    log.error('Error fetching tools list', error as Error, { 
      requestId,
      duration: `${duration}ms`,
    });
    
    metrics.incrementError();
    metrics.recordRequest('GET', '/api/tools', 500, duration, requestId);
    
    // Audit the security event
    auditLog.securityIncident({
      action: 'TOOLS_LIST_ERROR',
      resource: '/api/tools',
      success: false,
      details: {
        error: (error as Error).message,
      },
    });

    return NextResponse.json(
      {
        success: false,
        error: process.env.NODE_ENV === 'production' 
          ? 'Failed to fetch tools list' 
          : (error as Error)?.message || 'Unknown error',
        meta: { 
          timestamp: new Date().toISOString(), 
          requestId,
        },
      },
      {
        status: 500,
        headers: {
          ...mw.securityHeaders(),
          'X-Request-ID': requestId,
        },
      }
    );
  }
}

// ============================================================================
// EXPORTS FOR TESTING
// ============================================================================

export { log, mw };
