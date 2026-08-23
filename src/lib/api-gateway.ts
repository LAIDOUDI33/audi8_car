/**
 * API Gateway Middleware for SECURITI Platform
 * 
 * Provides shared authentication middleware that can be used by ALL mini-services.
 * Implements token-based authentication using JWT.
 * 
 * @module api-gateway
 * @version 1.0.0
 */

import {
  verifyToken,
  extractBearerToken,
  type AuthUser,
  type VerifyResult
} from './auth';

// ============================================================================
// Types
// ============================================================================

/**
 * Standardized API response structure
 */
export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
    details?: string;
  };
  meta?: {
    timestamp: string;
    requestId?: string;
  };
}

/**
 * Authenticated request context
 */
export interface AuthenticatedRequest {
  /** Authenticated user information */
  user: AuthUser;
  /** Original authorization header value */
  authorization?: string;
  /** Request timestamp */
  requestTime: Date;
}

/**
 * Middleware options for authentication
 */
export interface AuthMiddlewareOptions {
  /**
   * Whether authentication is optional (default: false)
   * When true, requests without valid tokens will have user = null
   */
  optional?: boolean;
  
  /**
   * Custom error handler for failed authentication
   * Return false to use default error response
   */
  onError?: (result: VerifyResult) => ApiResponse | false;
  
  /**
   * Additional paths that don't require authentication
   * These are matched as prefixes
   */
  publicPaths?: string[];
  
  /**
   * Enable CORS headers in responses
   */
  enableCors?: boolean;
  
  /**
   * Allowed CORS origins (default: *)
   */
  corsOrigins?: string[];
}

/**
 * HTTP Response helper with status codes
 */
export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

// ============================================================================
// Constants
// ============================================================================

/** Default CORS configuration */
const DEFAULT_CORS_ORIGINS = ['*'];

/** Standard security headers */
const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'X-XSS-Protection': '1; mode=block',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Content-Security-Policy': "default-src 'self'",
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

// ============================================================================
// Core Authentication Function
// ============================================================================

/**
 * Authenticate a request using Bearer token
 * 
 * This is the core function that can be imported and used by any service.
 * It extracts the token from the Authorization header, verifies it, and
 * returns the authenticated user context.
 * 
 * @param token - JWT token string (or full Authorization header value)
 * @param options - Optional configuration for authentication behavior
 * @returns Authentication result with user or error
 * 
 * @example
 * ```typescript
 * // In any mini-service:
 * import { authenticateRequest } from '../lib/api-gateway';
 * 
 * // Using raw token
 * const result = authenticateRequest(jwtToken);
 * if (result.authenticated && result.user) {
 *   console.log(`User ${result.user.userId} is authenticated`);
 * }
 * 
 * // Using Authorization header
 * const result = authenticateRequest(req.headers.authorization);
 * ```
 */
export function authenticateRequest(
  tokenOrHeader: string | undefined | null,
  options: AuthMiddlewareOptions = {}
): { authenticated: boolean; user?: AuthUser; response?: HttpResponse } {
  const {
    optional = false,
    onError,
    publicPaths = []
  } = options;
  
  // Extract token from Authorization header if needed
  const token = tokenOrHeader?.startsWith('Bearer ')
    ? extractBearerToken(tokenOrHeader)
    : tokenOrHeader || null;
  
  // Handle missing token
  if (!token) {
    if (optional) {
      return { authenticated: false, user: undefined };
    }
    
    return {
      authenticated: false,
      response: createErrorResponse(401, 'AUTH_REQUIRED', 'Authentication required')
    };
  }
  
  // Verify token
  const verification = verifyToken(token);
  
  if (!verification.valid) {
    // Call custom error handler if provided
    if (onError) {
      const customResponse = onError(verification);
      if (customResponse !== false) {
        return {
          authenticated: false,
          response: createApiResponse(401, customResponse)
        };
      }
    }
    
    // Map error codes to appropriate HTTP responses
    const statusCode = verification.errorCode === 'TOKEN_EXPIRED' ? 401 : 401;
    const errorCode = verification.errorCode === 'TOKEN_EXPIRED' ? 'TOKEN_EXPIRED' : 'AUTH_INVALID';
    
    return {
      authenticated: false,
      response: createErrorResponse(statusCode, errorCode, verification.error || 'Authentication failed')
    };
  }
  
  // Successful authentication
  return {
    authenticated: true,
    user: verification.user
  };
}

// ============================================================================
// Express/HTTP Middleware Factory
// ============================================================================

/**
 * Create authentication middleware for HTTP frameworks
 * 
 * Returns a middleware function compatible with Express, Bun's HTTP server,
 * and similar frameworks.
 * 
 * @param options - Middleware configuration options
 * @returns Middleware function
 * 
 * @example
 * ```typescript
 * // With Bun's serve:
 * import { createAuthMiddleware } from '../lib/api-gateway';
 * 
 * const authMiddleware = createAuthMiddleware();
 * 
 * Bun.serve({
 *   fetch(req) {
 *     const authResult = authMiddleware(req);
 *     if (!authResult.authenticated) {
 *       return new Response(JSON.stringify(authResult.response), {
 *         status: authResult.response.status
 *       });
 *     }
 *     // Proceed with authenticated request...
 *   }
 * });
 * ```
 */
export function createAuthMiddleware(options: AuthMiddlewareOptions = {}) {
  return (
    requestUrl: string | URL,
    authHeader?: string | null
  ): { authenticated: boolean; user?: AuthUser; response?: HttpResponse } => {
    const { publicPaths = [] } = options;
    
    // Check if path is public
    const urlString = requestUrl.toString();
    const isPublicPath = publicPaths.some(path => urlString.startsWith(path));
    
    if (isPublicPath) {
      // Public path - allow through without auth
      return { authenticated: true, user: undefined };
    }
    
    return authenticateRequest(authHeader, options);
  };
}

// ============================================================================
// Route Protection Helpers
// ============================================================================

/**
 * Protect a route handler with authentication
 * 
 * Wraps an async handler function to require authentication before execution.
 * 
 * @param handler - The protected route handler
 * @param options - Auth options
 * @returns Protected handler function
 * 
 * @example
 * ```typescript
 * import { protectRoute } from '../lib/api-gateway';
 * 
 * const protectedHandler = protectRoute(async (req, user) => {
 *   return { data: `Hello, ${user.userId}!` };
 * });
 * ```
 */
export function protectRoute<TArgs extends unknown[], TReturn>(
  handler: (...args: [...TArgs, user: AuthUser]) => Promise<TReturn> | TReturn,
  options: AuthMiddlewareOptions = {}
) {
  return async (
    ...args: TArgs
  ): Promise<TReturn | HttpResponse> => {
    // Get auth header from first argument if it's a Request-like object
    let token: string | undefined;
    
    const firstArg = args[0];
    if (firstArg && typeof firstArg === 'object' && 'headers' in firstArg) {
      const headers = (firstArg as { headers: { get?: (name: string) => string | null } }).headers;
      if (headers.get) {
        token = headers.get('authorization') || undefined;
      }
    }
    
    const result = authenticateRequest(token, options);
    
    if (!result.authenticated || !result.user) {
      return result.response || createErrorResponse(401, 'AUTH_REQUIRED', 'Authentication required');
    }
    
    // Execute original handler with user appended
    return handler(...args, result.user);
  };
}

// ============================================================================
// Response Builders
// ============================================================================

/**
 * Create a standardized API response
 */
export function createApiResponse<T>(
  statusCode: number,
  response: ApiResponse<T>,
  extraHeaders: Record<string, string> = {}
): HttpResponse {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...SECURITY_HEADERS,
    ...extraHeaders
  };
  
  return {
    status: statusCode,
    headers,
    body: JSON.stringify({
      ...response,
      meta: {
        timestamp: new Date().toISOString(),
        ...response.meta
      }
    })
  };
}

/**
 * Create a standardized error response
 */
export function createErrorResponse(
  statusCode: number,
  code: string,
  message: string,
  details?: string
): HttpResponse {
  return createApiResponse(statusCode, {
    success: false,
    error: { code, message, details }
  });
}

/**
 * Create a successful response
 */
export function createSuccessResponse<T>(
  data: T,
  statusCode: number = 200,
  meta?: Record<string, unknown>
): HttpResponse {
  return createApiResponse(statusCode, {
    success: true,
    data,
    meta: meta ? { ...meta } : undefined
  });
}

/**
 * Create unauthorized response (401)
 */
export function unauthorizedResponse(message: string = 'Authentication required'): HttpResponse {
  return createErrorResponse(401, 'UNAUTHORIZED', message);
}

/**
 * Create forbidden response (403)
 */
export function forbiddenResponse(message: string = 'Access denied'): HttpResponse {
  return createErrorResponse(403, 'FORBIDDEN', message);
}

// ============================================================================
// CORS Handling
// ============================================================================

/**
 * Add CORS headers to a response
 */
export function addCorsHeaders(
  headers: Record<string, string>,
  origin: string | undefined,
  allowedOrigins: string[] = DEFAULT_CORS_ORIGINS
): Record<string, string> {
  const corsHeaders: Record<string, string> = {};
  
  if (!origin || allowedOrigins.includes('*')) {
    corsHeaders['Access-Control-Allow-Origin'] = '*';
  } else if (allowedOrigins.includes(origin)) {
    corsHeaders['Access-Control-Allow-Origin'] = origin;
  }
  
  corsHeaders['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS';
  corsHeaders['Access-Control-Allow-Headers'] = 'Authorization, Content-Type, X-Requested-With';
  corsHeaders['Access-Control-Max-Age'] = '86400';
  
  return { ...headers, ...corsHeaders };
}

/**
 * Handle preflight OPTIONS request
 */
export function handlePreflight(origin?: string): HttpResponse | null {
  const headers = addCorsHeaders({}, origin);
  return {
    status: 204,
    headers,
    body: ''
  };
}

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Check if a request path should be publicly accessible
 */
export function isPublicPath(
  pathname: string,
  publicPaths: string[]
): boolean {
  return publicPaths.some(path => pathname.startsWith(path));
}

/**
 * Generate a unique request ID for tracing
 */
export function generateRequestId(): string {
  return crypto.randomUUID();
}

// ============================================================================
// Default Export
// ============================================================================

export default {
  authenticateRequest,
  createAuthMiddleware,
  protectRoute,
  createApiResponse,
  createErrorResponse,
  createSuccessResponse,
  unauthorizedResponse,
  forbiddenResponse,
  addCorsHeaders,
  handlePreflight,
  isPublicPath,
  generateRequestId
};
