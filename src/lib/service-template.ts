/**
 * PRODUCTION SERVICE TEMPLATE
 * 
 * This is the canonical template for creating new mini-services
 * that include ALL production hardening features.
 * 
 * Copy this template and customize for each new service.
 * 
 * @module service-template
 * @task P4-2
 * 
 * INTEGRATED LIBRARIES:
 * - api-gateway: JWT Authentication
 * - middleware: Unified Middleware (rate limit, CORS, security headers)
 * - logger: Structured JSON Logger
 * - request-context: Request-scoped context tracking
 * - audit-log: Security event auditing
 * - metrics: Performance & usage metrics
 * - validators: Zod input validation
 * - sensitive-filter: PII/data redaction
 */

// ============================================================================
// IMPORTS - All Production Libraries
// ============================================================================

import { authenticateRequest, createAuthMiddleware } from './api-gateway';
import { createMiddleware, type MiddlewareInstance } from './middleware';
import { createLogger, type Logger } from './logger';
import { 
  initContext, 
  getRequestId, 
  getDuration, 
  getUserId,
  getClientIP,
  setUserId,
  getContextSummary 
} from './request-context';
import { auditLog } from './audit-log';
import metrics from './metrics';
import { validateBody, validateQuery, validationErrorResponse } from './validators/validation-middleware';
import { filterSensitiveData } from './sensitive-filter';

// ============================================================================
// SERVICE CONFIGURATION
// ============================================================================

/**
 * Service configuration interface
 * Customize these values for each new service
 */
export interface ServiceConfig {
  /** Unique service name for logging/metrics */
  serviceName: string;
  /** Service version (semver) */
  version: string;
  /** Port number for this service */
  port: number;
  /** Rate limit: max requests per window */
  rateLimitMaxRequests?: number;
  /** Rate limit: window in milliseconds */
  rateLimitWindowMs?: number;
  /** Whether this service requires authentication by default */
  requireAuth?: boolean;
  /** Paths that don't require authentication (prefix match) */
  publicPaths?: string[];
  /** Custom description for health endpoint */
  description?: string;
}

/** Default configuration values */
const DEFAULT_CONFIG: Required<Omit<ServiceConfig, 'serviceName' | 'version' | 'port' | 'description'>> & {
  description: string;
} = {
  rateLimitMaxRequests: 100,
  rateLimitWindowMs: 60000,
  requireAuth: false,
  publicPaths: ['/health', '/api/health', '/ready', '/metrics'],
  description: 'SECURITI Platform Service',
};

// ============================================================================
// SERVICE FACTORY FUNCTION
// ============================================================================

/**
 * Create a fully-hardened production service with all middleware integrated.
 * 
 * @example
 * ```typescript
 * // src/services/my-new-service.ts
 * import { createProductionService } from '@/lib/service-template';
 * import { z } from 'zod';
 * 
 * // Define your validation schemas
 * const myActionSchema = z.object({
 *   target: z.string().url(),
 *   options: z.object({ depth: z.number().min(1).max(10) }).optional(),
 * });
 * 
 * // Create the service
 * const service = createProductionService({
 *   serviceName: 'my-new-service',
 *   version: '1.0.0',
 *   port: 3099,
 *   requireAuth: true,
 *   publicPaths: ['/health'],
 * });
 * 
 * // Register your routes
 * service.registerRoute('POST', '/api/execute', async (req) => {
 *   // Validate input
 *   const validation = await validateBody(myActionSchema)(req as any);
 *   if (!validation.success) return validationErrorResponse(validation.error);
 *   
 *   // Execute business logic
 *   const result = await executeMyTool(validation.data);
 *   
 *   return { success: true, data: result };
 * });
 * 
 * // Start the server
 * export default service;
 * ```
 */
export function createProductionService(config: ServiceConfig) {
  // Merge config with defaults
  const cfg = { ...DEFAULT_CONFIG, ...config };
  
  // ============================================================================
  // INITIALIZE SERVICE INSTANCES
  // ============================================================================
  
  /** Service-specific logger instance */
  const log: Logger = createLogger({ 
    service: cfg.serviceName,
    level: (process.env.LOG_LEVEL as any) || 'info',
    format: process.env.NODE_ENV === 'development' ? 'pretty' : 'json',
  });
  
  /** Unified middleware instance with all features enabled */
  const mw: MiddlewareInstance = createMiddleware({
    serviceName: cfg.serviceName,
    enableRateLimit: true,
    rateLimitMaxRequests: cfg.rateLimitMaxRequests,
    rateLimitWindowMs: cfg.rateLimitWindowMs,
    enableSecurityHeaders: true,
    isHttps: process.env.NODE_ENV === 'production',
    enableCors: true,
    debug: process.env.NODE_ENV === 'development',
  });
  
  /** Authentication middleware factory */
  const authMiddleware = createAuthMiddleware({
    optional: !cfg.requireAuth,
    publicPaths: cfg.publicPaths,
  });

  // ============================================================================
  // ROUTE REGISTRY
  // ============================================================================
  
  /** Registered route handlers */
  const routes = new Map<string, (request: Request, context: RouteContext) => Promise<Response>>();
  
  /** Context passed to route handlers */
  export interface RouteContext {
    requestId: string;
    userId?: string;
    clientIP?: string;
    startTime: number;
  }

  // ============================================================================
  // CORE REQUEST HANDLER
  // ============================================================================

  /**
   * Main fetch handler - processes all incoming requests
   * This is the entry point for Bun.serve() or similar HTTP servers
   */
  async function fetch(request: Request): Promise<Response> {
    const startTime = Date.now();
    
    // Initialize request context (enables getRequestId(), etc.)
    const ctx = initContext(
      { headers: Object.fromEntries(request.headers.entries()) } as any,
      () => handleRequest(request, startTime)
    );
    
    return ctx;
  }
  
  /**
   * Internal request handler running within context
   */
  async function handleRequest(request: Request, startTime: number): Promise<Response> {
    const requestId = getRequestId();
    let statusCode = 200;
    
    try {
      // ------------------------------------------------------------------
      // 1. RUN MIDDLEWARE PIPELINE (Rate Limit + CORS + Preflight)
      // ------------------------------------------------------------------
      const pipeline = mw.runPipeline(request);
      if (!pipeline.continue) {
        log.warn('Request blocked by middleware', { 
          requestId, 
          ip: pipeline.context.ip 
        });
        metrics.incrementRequest(request.method, pipeline.context.path || '/', 403);
        return pipeline.response!;
      }
      
      // ------------------------------------------------------------------
      // 2. AUTHENTICATION CHECK
      // ------------------------------------------------------------------
      const authHeader = request.headers.get('authorization');
      const authResult = authMiddleware(new URL(request.url), authHeader);
      
      if (!authResult.authenticated && cfg.requireAuth) {
        log.warn('Authentication failed', { requestId });
        auditLog.authEvent({
          action: 'AUTH_LOGIN_FAILED',
          success: false,
          details: { reason: 'Invalid or missing token' },
        });
        
        metrics.incrementRequest(request.method, new URL(request.url).pathname, 401);
        return mw.createErrorResponse('Authentication required', 401, requestId);
      }
      
      // Set user ID in context for downstream use
      if (authResult.user) {
        setUserId(authResult.user.userId);
      }
      
      // ------------------------------------------------------------------
      // 3. ROUTE MATCHING
      // ------------------------------------------------------------------
      const url = new URL(request.url);
      const routeKey = `${request.method} ${url.pathname}`;
      const handler = routes.get(routeKey);
      
      if (!handler) {
        log.debug('Route not found', { routeKey, requestId });
        metrics.incrementRequest(request.method, url.pathname, 404);
        return mw.createErrorResponse('Not Found', 404, requestId);
      }
      
      // ------------------------------------------------------------------
      // 4. EXECUTE ROUTE HANDLER
      // ------------------------------------------------------------------
      const routeContext: RouteContext = {
        requestId,
        userId: getUserId(),
        clientIP: getClientIP(),
        startTime,
      };
      
      const response = await handler(request, routeContext);
      statusCode = response.status;
      
      // ------------------------------------------------------------------
      // 5. RECORD METRICS & LOG COMPLETION
      // ------------------------------------------------------------------
      const duration = Date.now() - startTime;
      metrics.recordRequest(request.method, url.pathname, statusCode as any, duration, requestId);
      
      if (statusCode < 400) {
        log.info('Request completed', { 
          requestId, 
          method: request.method, 
          path: url.pathname,
          statusCode,
          duration,
        });
      } else if (statusCode < 500) {
        log.warn('Client error', { 
          requestId, 
          method: request.method, 
          path: url.pathname,
          statusCode,
        });
      }
      
      return response;
      
    } catch (error) {
      // ==================================================================
      // CENTRALIZED ERROR HANDLING
      // ==================================================================
      const duration = Date.now() - startTime;
      const url = new URL(request.url);
      
      log.error('Request failed', error as Error, { 
        requestId, 
        method: request.method, 
        path: url.pathname,
        duration,
      });
      
      // Record error metrics
      metrics.incrementError();
      metrics.recordRequest(request.method, url.pathname, 500, duration, requestId);
      
      // Audit security-relevant errors
      auditLog.securityIncident({
        action: 'request.error',
        resource: url.pathname,
        success: false,
        details: { 
          error: (error as Error).message,
          stack: (error as Error).stack?.substring(0, 500),
        },
      });
      
      // Return sanitized error response
      const message = process.env.NODE_ENV === 'production' 
        ? 'Internal Server Error' 
        : (error as Error).message;
      
      return mw.createErrorResponse(message, 500, requestId);
    }
  }

  // ============================================================================
  // PUBLIC API - SERVICE METHODS
  // ============================================================================

  /**
   * Register a route handler
   */
  function registerRoute(
    method: string, 
    pathname: string, 
    handler: (request: Request, context: RouteContext) => Promise<Response>
  ): void {
    const key = `${method.toUpperCase()} ${pathname}`;
    routes.set(key, handler);
    log.debug('Route registered', { route: key });
  }

  /**
   * Health check endpoint handler
   */
  function handleHealthCheck(): Response {
    const health = metrics.getHealthCheck();
    
    return new Response(JSON.stringify({
      status: 'healthy',
      service: cfg.serviceName,
      version: cfg.version,
      timestamp: new Date().toISOString(),
      description: cfg.description,
      uptime: health.uptime,
      metrics: {
        activeConnections: health.activeConnections,
        errorRate: `${health.errorRate.toFixed(2)}%`,
        avgResponseTime: `${health.avgResponseTime}ms`,
      },
    }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        ...mw.securityHeaders(),
      },
    });
  }

  /**
   * Metrics endpoint handler (for monitoring systems)
   */
  function handleMetrics(): Response {
    const report = metrics.getReport();
    
    // Filter out sensitive system info in non-dev environments
    if (process.env.NODE_ENV === 'production') {
      delete (report.system as any).memoryUsage;
    }
    
    return new Response(JSON.stringify(report), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        ...mw.securityHeaders(),
      },
    });
  }

  /**
   * Ready check endpoint (for Kubernetes/liveness probes)
   */
  function handleReady(): Response {
    const health = metrics.getHealthCheck();
    const status = health.status === 'healthy' ? 200 : 503;
    
    return new Response(JSON.stringify({ 
      status: health.status,
      service: cfg.serviceName,
    }), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  /**
   * Create a standardized response with all headers applied
   */
  function createSuccessResponse<T>(data: T, request: Request, options: { status?: number } = {}): Response {
    return mw.createResponse({ success: true, data }, request, options.status || 200);
  }

  /**
   * Create an error response with proper formatting
   */
  function createError(message: string, status: number, requestId: string, request: Request): Response {
    return mw.createErrorResponse(message, status, requestId);
  }

  // Register default routes
  registerRoute('GET', '/health', async () => handleHealthCheck());
  registerRoute('GET', '/api/health', async () => handleHealthCheck());
  registerRoute('GET', '/metrics', async () => handleMetrics());
  registerRoute('GET', '/ready', async () => handleReady());

  // Return the service object
  return {
    /** Main fetch handler for HTTP server */
    fetch,
    
    /** Register custom route handlers */
    registerRoute,
    
    /** Configuration (read-only) */
    config: { ...cfg } as Readonly<ServiceConfig>,
    
    /** Logger instance for this service */
    logger: log,
    
    /** Middleware instance */
    middleware: mw,
    
    /** Helper to create success responses */
    createSuccessResponse,
    
    /** Helper to create error responses */
    createError,
    
    /** Health check handler */
    handleHealthCheck,
    
    /** Metrics handler */
    handleMetrics,
    
    /** Get current service stats */
    getStats: () => ({
      routes: Array.from(routes.keys()),
      metrics: metrics.getReport(),
      middlewareConfig: mw.getConfig(),
    }),
  };
}

// ============================================================================
// EXPORTS
// ============================================================================

export type { RouteContext, ServiceConfig };

export default createProductionService;

// ============================================================================
// USAGE EXAMPLE (Copy-Paste Template)
// ============================================================================

/**
 * EXAMPLE SERVICE IMPLEMENTATION:
 * 
 * ```typescript
 * // /src/services/vulnerability-scanner.ts
 * 
 * import { createProductionService } from '@/lib/service-template';
 * import { z } from 'zod';
 * 
 * // Validation schema for scan requests
 * const startScanSchema = z.object({
 *   target: z.string().min(1),
 *   scanType: z.enum(['quick', 'full', 'comprehensive']).default('quick'),
 *   options: z.object({
 *     aggressive: z.boolean().default(false),
 *     timeout: z.number().min(5).max(3600).default(300),
 *   }).optional(),
 * });
 * 
 * // Create the service
 * const scanner = createProductionService({
 *   serviceName: 'vulnerability-scanner',
 *   version: '1.0.0',
 *   port: 3001,
 *   requireAuth: true,
 *   rateLimitMaxRequests: 50, // Scans are expensive, lower limit
 * });
 * 
 * // Register scan execution endpoint
 * scanner.registerRoute('POST', '/api/scan', async (request, ctx) => {
 *   // 1. Validate input
 *   const validation = await validateBody(startScanSchema)(request);
 *   if (!validation.success) {
 *     return validationErrorResponse(validation.error);
 *   }
 *   
 *   // 2. Audit the action
 *   auditLog.toolExecute({
 *     userId: ctx.userId,
 *     action: 'SCAN_START',
 *     resource: 'vulnerability-scan',
 *     ip: ctx.clientIP,
 *     success: true,
 *     details: { 
 *       target: validation.data.target,
 *       scanType: validation.data.scanType,
 *     },
 *   });
 *   
 *   // 3. Execute business logic
 *   const scanResult = await runVulnerabilityScan(validation.data);
 *   
 *   // 4. Record metrics
 *   metrics.recordToolExecution('vuln-scanner', Date.now() - ctx.startTime, true, validation.data.target);
 *   
 *   // 5. Return response
 *   return scanner.createSuccessResponse(scanResult, request);
 * });
 * 
 * // Start the server (uncomment for standalone)
 * // console.log(`Starting ${scanner.config.serviceName} on port ${scanner.config.port}`);
 * // Bun.serve({ port: scanner.config.port, fetch: scanner.fetch });
 * 
 * export default scanner;
 * ```
 */
