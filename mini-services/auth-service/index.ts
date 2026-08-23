/**
 * SECURITI Authentication Service
 * 
 * Standalone JWT authentication service running on dedicated port (3001).
 * Provides login, token verification, and health check endpoints.
 * 
 * Endpoints:
 * - POST /login      - Authenticate and receive JWT
 * - POST /verify     - Validate an existing JWT
 * - GET  /health     - Service health check
 * 
 * @service auth-service
 * @port 3001
 * @version 1.0.0
 */

// ============================================================================
// Imports
// ============================================================================

import {
  authenticateUser,
  verifyToken,
  extractBearerToken,
  getTokenTimeToExpiry,
  type AuthResult,
  type VerifyResult,
  AUTH_CONSTANTS
} from '../../src/lib/auth';

import {
  createSuccessResponse,
  createErrorResponse,
  addCorsHeaders,
  handlePreflight,
  generateRequestId,
  type ApiResponse,
  type HttpResponse
} from '../../src/lib/api-gateway';

// ============================================================================
// Configuration
// ============================================================================

const PORT = parseInt(process.env.AUTH_PORT || '3001', 10);
const HOST = process.env.AUTH_HOST || '0.0.0.0';

/** Request logging toggle */
const ENABLE_REQUEST_LOGGING = process.env.ENABLE_AUTH_LOGGING === 'true';

/** Rate limiting: max requests per minute per IP */
const RATE_LIMIT_MAX = parseInt(process.env.RATE_LIMIT_MAX || '60', 10);

// In-memory rate limiting store (for production, use Redis)
const rateLimitStore = new Map<string, { count: number; resetTime: number }>();

// ============================================================================
// Types
// ============================================================================

interface LoginRequestBody {
  username?: string;
  password?: string;
}

interface VerifyRequestBody {
  token?: string;
}

interface HealthResponse {
  status: string;
  service: string;
  version: string;
  timestamp: string;
  uptime: number;
  environment: string;
}

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Log request if logging is enabled
 */
function logRequest(method: string, path: string, status: number, requestId: string): void {
  if (!ENABLE_REQUEST_LOGGING) return;
  
  const timestamp = new Date().toISOString();
  console.log(`[${timestamp}] ${requestId} ${method} ${path} -> ${status}`);
}

/**
 * Check rate limit for an IP address
 */
function checkRateLimit(ip: string): { allowed: boolean; remaining: number; resetTime: number } {
  const now = Date.now();
  const windowMs = 60 * 1000; // 1 minute
  
  const record = rateLimitStore.get(ip);
  
  if (!record || now > record.resetTime) {
    // Create new record or reset expired one
    rateLimitStore.set(ip, {
      count: 1,
      resetTime: now + windowMs
    });
    return { allowed: true, remaining: RATE_LIMIT_MAX - 1, resetTime: now + windowMs };
  }
  
  if (record.count >= RATE_LIMIT_MAX) {
    return { allowed: false, remaining: 0, resetTime: record.resetTime };
  }
  
  record.count++;
  return { allowed: true, remaining: RATE_LIMIT_MAX - record.count, resetTime: record.resetTime };
}

/**
 * Get client IP from request
 */
function getClientIP(request: Request): string {
  // Check for forwarded headers (behind proxy)
  const forwardedFor = request.headers.get('x-forwarded-for');
  if (forwardedFor) {
    return forwardedFor.split(',')[0].trim();
  }
  
  const realIp = request.headers.get('x-real-ip');
  if (realIp) {
    return realIp;
  }
  
  // For Bun's server, we'd need to get this from server context
  // Fallback to unknown for now
  return 'unknown';
}

/**
 * Parse JSON body from request safely
 */
async function parseJsonBody<T>(request: Request): Promise<{ data?: T; error?: string }> {
  try {
    const contentType = request.headers.get('content-type') || '';
    
    if (!contentType.includes('application/json')) {
      return { error: 'Content-Type must be application/json' };
    }
    
    const text = await request.text();
    if (!text) {
      return { error: 'Request body is empty' };
    }
    
    const data = JSON.parse(text) as T;
    return { data };
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Invalid JSON';
    return { error: `Failed to parse request body: ${message}` };
  }
}

// ============================================================================
// Route Handlers
// ============================================================================

/**
 * Handle POST /login - User authentication
 * 
 * Expects JSON body:
 * { "username": "...", "password": "..." }
 * 
 * Returns JWT token on successful authentication.
 */
async function handleLogin(request: Request, requestId: string): Promise<HttpResponse> {
  // Parse request body
  const { data, error } = await parseJsonBody<LoginRequestBody>(request);
  
  if (error || !data) {
    logRequest('POST', '/login', 400, requestId);
    return createErrorResponse(400, 'INVALID_REQUEST', error || 'Invalid request body');
  }
  
  // Validate required fields
  if (!data.username || typeof data.username !== 'string') {
    logRequest('POST', '/login', 400, requestId);
    return createErrorResponse(400, 'INVALID_USERNAME', 'Username is required and must be a string');
  }
  
  if (!data.password || typeof data.password !== 'string') {
    logRequest('POST', '/login', 400, requestId);
    return createErrorResponse(400, 'INVALID_PASSWORD', 'Password is required and must be a string');
  }
  
  // Sanitize inputs
  const username = data.username.trim();
  const password = data.password;
  
  // Validate length constraints
  if (username.length < 1 || username.length > 256) {
    logRequest('POST', '/login', 400, requestId);
    return createErrorResponse(400, 'INVALID_USERNAME', 'Username must be between 1 and 256 characters');
  }
  
  if (password.length < 1 || password.length > 1024) {
    logRequest('POST', '/login', 400, requestId);
    return createErrorResponse(400, 'INVALID_PASSWORD', 'Password must be between 1 and 1024 characters');
  }
  
  // Attempt authentication
  const result = authenticateUser({ username, password });
  
  if ('error' in result) {
    // Use generic error message to prevent username enumeration
    logRequest('POST', '/login', 401, requestId);
    return createErrorResponse(
      401,
      'AUTH_FAILED',
      'Invalid username or password'
    );
  }
  
  // Success - return token
  logRequest('POST', '/login', 200, requestId);
  
  return createSuccessResponse({
    accessToken: result.token,
    tokenType: result.tokenType,
    expiresIn: result.expiresIn,
    user: {
      userId: result.user.userId,
      tokenId: result.user.tokenId
    }
  }, 201, { requestId });
}

/**
 * Handle POST /verify - Token verification
 * 
 * Expects JSON body:
 * { "token": "..." }
 * 
 * Or Authorization header with Bearer token.
 * 
 * Returns token validity and user info if valid.
 */
async function handleVerify(request: Request, requestId: string): Promise<HttpResponse> {
  // Try to get token from body first, then header
  let token: string | undefined;
  
  const { data, error } = await parseJsonBody<VerifyRequestBody>(request);
  
  if (data?.token && typeof data.token === 'string') {
    token = data.token.trim();
  } else {
    // Fall back to Authorization header
    token = extractBearerToken(request.headers.get('authorization') || undefined) || undefined;
  }
  
  if (!token) {
    logRequest('POST', '/verify', 400, requestId);
    return createErrorResponse(400, 'TOKEN_REQUIRED', 'Token is required in body or Authorization header');
  }
  
  // Verify the token
  const result = verifyToken(token);
  
  if (!result.valid) {
    logRequest('POST', '/verify', 401, requestId);
    return createErrorResponse(
      401,
      result.errorCode || 'TOKEN_INVALID',
      result.error || 'Token verification failed'
    );
  }
  
  // Calculate remaining time until expiry
  const timeToExpiry = getTokenTimeToExpiry(token);
  
  logRequest('POST', '/verify', 200, requestId);
  
  return createSuccessResponse({
    valid: true,
    user: result.user,
    expiresInSeconds: timeToExpiry,
    issuer: AUTH_CONSTANTS.TOKEN_ISSUER
  }, 200, { requestId });
}

/**
 * Handle GET /health - Health check endpoint
 * 
 * Returns service status and basic information.
 * Does not require authentication.
 */
function handleHealth(requestId: string): HttpResponse {
  const uptime = process.uptime();
  
  return createSuccessResponse<HealthResponse>({
    status: 'healthy',
    service: 'auth-service',
    version: '1.0.0',
    timestamp: new Date().toISOString(),
    uptime: Math.floor(uptime),
    environment: process.env.NODE_ENV || 'development'
  }, 200, { requestId });
}

/**
 * Handle 404 - Not Found
 */
function handleNotFound(path: string, requestId: string): HttpResponse {
  logRequest('GET', path, 404, requestId);
  return createErrorResponse(404, 'NOT_FOUND', `Endpoint not found: ${path}`);
}

/**
 * Handle unsupported methods
 */
function handleMethodNotAllowed(method: string, path: string, requestId: string): HttpResponse {
  logRequest(method, path, 405, requestId);
  return createErrorResponse(405, 'METHOD_NOT_ALLOWED', `Method ${method} not allowed for ${path}`);
}

// ============================================================================
// Main Request Router
// ============================================================================

/**
 * Main request handler for the authentication service
 */
async function handleRequest(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const pathname = url.pathname;
  
  // Get client IP for rate limiting
  const clientIP = getClientIP(request);
  
  // Apply rate limiting (skip for health checks)
  if (pathname !== '/health') {
    const rateLimitResult = checkRateLimit(clientIP);
    
    if (!rateLimitResult.allowed) {
      const response = createErrorResponse(429, 'RATE_LIMITED', 'Too many requests. Please try again later.');
      const headers = addCorsHeaders(response.headers, request.headers.get('origin') || undefined);
      headers['Retry-After'] = Math.ceil((rateLimitResult.resetTime - Date.now()) / 1000).toString();
      
      return new Response(response.body, {
        status: response.status,
        headers
      });
    }
    
    // Add rate limit headers to all responses
    // (will be added below)
  }
  
  // Handle CORS preflight
  if (method === 'OPTIONS') {
    const preflightResponse = handlePreflight(request.headers.get('origin') || undefined);
    if (preflightResponse) {
      return new Response(preflightResponse.body, {
        status: preflightResponse.status,
        headers: preflightResponse.headers
      });
    }
  }
  
  // Route the request
  let httpResponse: HttpResponse;
  
  switch (`${method} ${pathname}`) {
    // Login endpoint
    case 'POST /login':
    case 'POST /api/auth/login':
      httpResponse = await handleLogin(request, requestId);
      break;
      
    // Verify endpoint
    case 'POST /verify':
    case 'POST /api/auth/verify':
      httpResponse = await handleVerify(request, requestId);
      break;
      
    // Health check
    case 'GET /health':
    case 'GET /api/auth/health':
    case 'GET /':
      httpResponse = handleHealth(requestId);
      break;
      
    default:
      // Check if method is allowed but route doesn't exist
      if (['POST', 'GET'].includes(method)) {
        httpResponse = handleNotFound(pathname, requestId);
      } else {
        httpResponse = handleMethodNotAllowed(method, pathname, requestId);
      }
  }
  
  // Add CORS headers
  const origin = request.headers.get('origin') || undefined;
  httpResponse.headers = addCorsHeaders(httpResponse.headers, origin);
  
  // Add rate limit headers
  const rateLimitInfo = rateLimitStore.get(clientIP);
  if (rateLimitInfo) {
    httpResponse.headers['X-RateLimit-Limit'] = RATE_LIMIT_MAX.toString();
    httpResponse.headers['X-RateLimit-Remaining'] = Math.max(0, RATE_LIMIT_MAX - rateLimitInfo.count).toString();
    httpResponse.headers['X-RateLimit-Reset'] = rateLimitInfo.resetTime.toString();
  }
  
  // Add request ID header
  httpResponse.headers['X-Request-ID'] = requestId;
  
  return new Response(httpResponse.body, {
    status: httpResponse.status,
    headers: httpResponse.headers
  });
}

// ============================================================================
// Server Startup
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   🔐 SECURITI Authentication Service                      ║
║   ─────────────────────────────────────────               ║
║   Version: 1.0.0                                          ║
║   Port: ${PORT}                                              ║
║   Environment: ${process.env.NODE_ENV || 'development'.padEnd(12)}                       ║
║                                                           ║
║   Endpoints:                                              ║
║   • POST /login   - Authenticate & get JWT                ║
║   • POST /verify  - Validate JWT token                    ║
║   • GET  /health  - Service health check                  ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
`);

// Start the server
const server = Bun.serve({
  port: PORT,
  host: HOST,
  fetch: handleRequest
});

console.log(`✅ Auth service listening on http://${HOST}:${PORT}`);
console.log(`   Health check: http://${HOST}:${PORT}/health`);

// Graceful shutdown handling
process.on('SIGINT', () => {
  console.log('\n🛑 Received SIGINT, shutting down gracefully...');
  server.stop();
  process.exit(0);
});

process.on('SIGTERM', () => {
  console.log('\n🛑 Received SIGTERM, shutting down gracefully...');
  server.stop();
  process.exit(0);
});

export { server, handleRequest };
export default server;
