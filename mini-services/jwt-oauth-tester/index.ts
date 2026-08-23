/**
 * JWT & OAuth Security Tester - Main Server
 * 
 * Enterprise-grade token security analysis microservice for SECURITI Platform
 * 
 * ## Features
 * 
 * ### JWT Security Testing
 * - Token decoding and structure validation
 * - Algorithm vulnerability detection (none, confusion, weak keys)
 * - HMAC secret brute force with dictionary attack
 * - Token generation/forging for pentesting
 * - Comprehensive vulnerability scanning
 * 
 * ### OAuth Security Testing  
 * - OpenID Connect discovery
 * - Misconfiguration scanning (redirect, CSRF, PKCE)
 * - Flow testing (Auth Code, Client Creds, Implicit, Device Code)
 * - Token introspection (RFC 7662)
 * 
 * ## API Endpoints
 * 
 * | Method | Endpoint | Description |
 * |--------|----------|-------------|
 * | POST   | /api/jwt/decode       | Decode JWT token |
 * | POST   | /api/jwt/scan         | Scan JWT for vulnerabilities |
 * | POST   | /api/jwt/generate     | Generate test/forged JWT |
 * | POST   | /api/jwt/crack        | Attempt to crack JWT secret |
 * | POST   | /api/oauth/discover   | Discover OAuth configuration |
 * | POST   | /api/oauth/scan       | Scan OAuth for misconfigurations |
 * | POST   | /api/oauth/test-flow  | Test OAuth flows |
 * | POST   | /api/oauth/introspect | Introspect token |
 * | GET    | /api/wordlist         | Get common secrets wordlist |
 * | GET    | /api/health           | Health check |
 * 
 * @author SECURITI Platform Team
 * @version 1.0.0
 * @license MIT
 */

// ============================================================================
// IMPORTS
// ============================================================================

import {
  decodeJwt,
  scanJwtVulnerabilities,
  generateJwt,
  crackJwtSecret,
} from './src/jwt-analyzer';

import {
  discoverOAuthConfig,
  scanOAuthSecurity,
  testOAuthFlow,
  introspectToken,
} from './src/oauth-scanner';

import {
  COMMON_SECRETS,
  PerformanceTimer,
  isValidJwtFormat,
  sanitizeInput,
  createSuccessResponse,
  createErrorResponse,
} from './src/utils';

import type {
  JwtGenerateOptions,
  JwtCrackOptions,
  OAuthScanOptions,
  OAuthFlowTestOptions,
  IntrospectOptions,
  WordlistResponse,
  HealthCheckResponse,
} from './src/types';

// ============================================================================
// SERVER CONFIGURATION
// ============================================================================

const PORT = 3085;
const SERVICE_VERSION = '1.0.0';
const SERVICE_NAME = 'JWT/OAuth Security Tester';
const START_TIME = Date.now();

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║     🔐 ${SERVICE_NAME} v${SERVICE_VERSION}                   ║
║                                                              ║
║     Enterprise-grade security analysis for:                  ║
║     • JSON Web Tokens (JWT)                                  ║
║     • OAuth 2.0 / OpenID Connect                             ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
`);

// ============================================================================
// HTTP SERVER WITH BUN
// ============================================================================

/**
 * Main request handler - routes requests to appropriate handlers
 */
Bun.serve({
  port: PORT,
  
  async fetch(request: Request): Promise<Response> {
    const timer = new PerformanceTimer();
    const url = new URL(request.url);
    
    // CORS headers for all responses
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Requested-With',
      'Content-Type': 'application/json',
    };
    
    // Handle preflight OPTIONS requests
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }
    
    try {
      // ──────────────────────────────────────────────
      // ROUTING
      // ──────────────────────────────────────────────
      
      const path = url.pathname;
      const method = request.method;
      
      // Health check endpoint
      if (method === 'GET' && path === '/api/health') {
        return handleHealthCheck(timer);
      }
      
      // Wordlist endpoint
      if (method === 'GET' && path === '/api/wordlist') {
        return handleGetWordlist(timer);
      }
      
      // JWT Endpoints
      if (path.startsWith('/api/jwt/')) {
        if (method !== 'POST') {
          return jsonResponse(
            createErrorResponse('METHOD_NOT_ALLOWED', 'Use POST for JWT endpoints', undefined, timer.elapsed()),
            405,
            corsHeaders
          );
        }
        
        switch (path) {
          case '/api/jwt/decode':
            return handleJwtDecode(await request.json(), timer, corsHeaders);
          case '/api/jwt/scan':
            return handleJwtScan(await request.json(), timer, corsHeaders);
          case '/api/jwt/generate':
            return handleJwtGenerate(await request.json(), timer, corsHeaders);
          case '/api/jwt/crack':
            return handleJwtCrack(await request.json(), timer, corsHeaders);
          default:
            return jsonResponse(
              createErrorResponse('NOT_FOUND', `Unknown JWT endpoint: ${path}`, undefined, timer.elapsed()),
              404,
              corsHeaders
            );
        }
      }
      
      // OAuth Endpoints
      if (path.startsWith('/api/oauth/')) {
        if (method !== 'POST') {
          return jsonResponse(
            createErrorResponse('METHOD_NOT_ALLOWED', 'Use POST for OAuth endpoints', undefined, timer.elapsed()),
            405,
            corsHeaders
          );
        }
        
        switch (path) {
          case '/api/oauth/discover':
            return handleOAuthDiscover(await request.json(), timer, corsHeaders);
          case '/api/oauth/scan':
            return handleOAuthScan(await request.json(), timer, corsHeaders);
          case '/api/oauth/test-flow':
            return handleOAuthTestFlow(await request.json(), timer, corsHeaders);
          case '/api/oauth/introspect':
            return handleOAuthIntrospect(await request.json(), timer, corsHeaders);
          default:
            return jsonResponse(
              createErrorResponse('NOT_FOUND', `Unknown OAuth endpoint: ${path}`, undefined, timer.elapsed()),
              404,
              corsHeaders
            );
        }
      }
      
      // Root endpoint - API info
      if (method === 'GET' && path === '/') {
        return handleRoot(timer, corsHeaders);
      }
      
      // 404 Not Found
      return jsonResponse(
        createErrorResponse('NOT_FOUND', `Endpoint not found: ${method} ${path}`, undefined, timer.elapsed()),
        404,
        corsHeaders
      );
      
    } catch (error) {
      console.error('Request handling error:', error);
      return jsonResponse(
        createErrorResponse(
          'INTERNAL_ERROR',
          error instanceof Error ? error.message : 'Unknown server error',
          { stack: error instanceof Error ? error.stack : undefined },
          timer.elapsed()
        ),
        500,
        corsHeaders
      );
    }
  },
});

console.log(`✅ Server started successfully on http://localhost:${PORT}`);
console.log(`📡 API Documentation available at http://localhost:${PORT}/`);
console.log(`🏥 Health check at http://localhost:${PORT}/api/health`);

// ============================================================================
// REQUEST HANDLERS
// ============================================================================

/**
 * Handle root endpoint - return API information
 */
function handleRoot(timer: PerformanceTimer, headers: Record<string, string>): Response {
  const data = {
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    description: 'Enterprise-grade JWT & OAuth security testing microservice',
    endpoints: {
      jwt: {
        decode: { method: 'POST', path: '/api/jwt/decode', description: 'Decode JWT token' },
        scan: { method: 'POST', path: '/api/jwt/scan', description: 'Scan JWT for vulnerabilities' },
        generate: { method: 'POST', path: '/api/jwt/generate', description: 'Generate test/forged JWT' },
        crack: { method: 'POST', path: '/api/jwt/crack', description: 'Attempt to crack JWT secret' },
      },
      oauth: {
        discover: { method: 'POST', path: '/api/oauth/discover', description: 'Discover OAuth configuration' },
        scan: { method: 'POST', path: '/api/oauth/scan', description: 'Scan OAuth for misconfigurations' },
        testFlow: { method: 'POST', path: '/api/oauth/test-flow', description: 'Test OAuth flows' },
        introspect: { method: 'POST', path: '/api/oauth/introspect', description: 'Introspect token' },
      },
      utility: {
        wordlist: { method: 'GET', path: '/api/wordlist', description: 'Get common secrets wordlist' },
        health: { method: 'GET', path: '/api/health', description: 'Health check' },
      },
    },
    usage: {
      exampleDecode: {
        request: 'POST /api/jwt/decode',
        body: { token: 'your.jwt.token.here' },
      },
      exampleScan: {
        request: 'POST /api/jwt/scan',
        body: { token: 'your.jwt.token.here' },
      },
    },
  };
  
  return jsonResponse(createSuccessResponse(data, timer.elapsed()), 200, headers);
}

/**
 * Handle health check endpoint
 */
function handleHealthCheck(timer: PerformanceTimer): Response {
  const uptimeSeconds = Math.floor((Date.now() - START_TIME) / 1000);
  
  const data: HealthCheckResponse = {
    status: 'healthy',
    version: SERVICE_VERSION,
    uptimeSeconds,
    timestamp: new Date().toISOString(),
    endpoints: [
      '/',
      '/api/health',
      '/api/wordlist',
      '/api/jwt/decode',
      '/api/jwt/scan',
      '/api/jwt/generate',
      '/api/jwt/crack',
      '/api/oauth/discover',
      '/api/oauth/scan',
      '/api/oauth/test-flow',
      '/api/oauth/introspect',
    ],
    features: {
      jwtDecoder: true,
      jwtScanner: true,
      jwtGenerator: true,
      jwtCracker: true,
      oauthDiscovery: true,
      oauthScanner: true,
      oauthFlowTester: true,
      tokenIntrospection: true,
    },
  };
  
  return jsonResponse(createSuccessResponse(data, timer.elapsed()), 200, {
    'Content-Type': 'application/json',
  });
}

/**
 * Handle get wordlist endpoint
 */
function handleGetWordlist(timer: PerformanceTimer): Response {
  const data: WordlistResponse = {
    count: COMMON_SECRETS.length,
    source: 'Built-in common secrets database for JWT brute force testing',
    preview: COMMON_SECRETS.slice(0, 50),
    categories: [
      'Empty/Whitespace',
      'Single Characters',
      'Common Defaults',
      'Framework Defaults',
      'Environment Variables',
      'Common Passwords',
      'Numeric Sequences',
      'Keyboard Patterns',
      'API Key Formats',
      'Development Keys',
      'Hex Strings',
      'Base64 Encoded',
      'Laravel/Django/Rails',
      'Cloud Provider Patterns',
      'Tutorial Examples',
    ],
  };
  
  return jsonResponse(createSuccessResponse(data, timer.elapsed()));
}

/**
 * Handle JWT decode endpoint
 */
async function handleJwtDecode(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const { token } = body as { token?: string };
  
  // Validate input
  if (!token) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Token is required', { field: 'token' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  // Sanitize input
  const sanitizedToken = sanitizeInput(token.trim());
  
  try {
    const decoded = decodeJwt(sanitizedToken);
    
    return jsonResponse(
      createSuccessResponse({
        decoded,
        formatValid: true,
        warnings: generateDecodedWarnings(decoded),
      }, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'DECODE_ERROR',
        'Failed to decode JWT token',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      400,
      headers
    );
  }
}

/**
 * Generate warnings based on decoded token content
 */
function generateDecodedWarnings(decoded: ReturnType<typeof decodeJwt>): string[] {
  const warnings: string[] = [];
  const { header, payload } = decoded;
  
  // Check algorithm
  if (!header.alg || header.alg.toLowerCase() === 'none') {
    warnings.push('⚠️ Token uses "none" algorithm - no signature verification possible');
  }
  
  // Check expiration
  if (!payload.exp) {
    warnings.push('⚠️ No expiration claim (exp) - token never expires');
  } else if (payload.exp < Date.now() / 1000) {
    warnings.push('⚠️ Token has expired');
  }
  
  // Check audience
  if (!payload.aud) {
    warnings.push('⚠️ No audience claim (aud) - token may be accepted by any service');
  }
  
  // Check issuer
  if (!payload.iss) {
    warnings.push('⚠️ No issuer claim (iss) - token origin cannot be verified');
  }
  
  // Check header injection risks
  if (header.jku) {
    warnings.push(`⚠️ JKU header present - points to external key set at ${header.jku}`);
  }
  if (header.jwk) {
    warnings.push('⚠️ JWK header present - embedded key in token header');
  }
  
  return warnings;
}

/**
 * Handle JWT scan endpoint
 */
async function handleJwtScan(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const { token } = body as { token?: string };
  
  // Validate input
  if (!token) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Token is required', { field: 'token' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  const sanitizedToken = sanitizeInput(token.trim());
  
  try {
    const result = scanJwtVulnerabilities(sanitizedToken);
    
    return jsonResponse(
      createSuccessResponse(result, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'SCAN_ERROR',
        'Failed to scan JWT token',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      500,
      headers
    );
  }
}

/**
 * Handle JWT generate endpoint
 */
async function handleJwtGenerate(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const options = body as Partial<JwtGenerateOptions>;
  
  // Validate required fields
  if (!options.algorithm) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Algorithm is required', { field: 'algorithm' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  if (!options.payload) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Payload is required', { field: 'payload' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  // Validate algorithm
  const validAlgorithms = ['none', 'HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512'];
  if (!validAlgorithms.includes(options.algorithm)) {
    return jsonResponse(
      createErrorResponse(
        'INVALID_INPUT',
        `Invalid algorithm: ${options.algorithm}. Valid options: ${validAlgorithms.join(', ')}`,
        { validAlgorithms },
        timer.elapsed()
      ),
      400,
      headers
    );
  }
  
  try {
    const result = await generateJwt(options as JwtGenerateOptions);
    
    return jsonResponse(
      createSuccessResponse(result, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'GENERATE_ERROR',
        'Failed to generate JWT token',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      500,
      headers
    );
  }
}

/**
 * Handle JWT crack endpoint
 */
async function handleJwtCrack(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const options = body as Partial<JwtCrackOptions>;
  
  // Validate required fields
  if (!options.token) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Token is required', { field: 'token' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  // Validate token format
  const tokenValidation = isValidJwtFormat(options.token);
  if (!tokenValidation.valid) {
    return jsonResponse(
      createErrorResponse(
        'INVALID_TOKEN',
        'Invalid JWT token format',
        { error: tokenValidation.error },
        timer.elapsed()
      ),
      400,
      headers
    );
  }
  
  // Check that token uses HS256 (only supported for cracking)
  let decodedHeader;
  try {
    const headerPart = options.token.split('.')[0];
    decodedHeader = JSON.parse(atob(headerPart.replace(/-/g, '+').replace(/_/g, '/') + '=='));
  } catch {
    return jsonResponse(
      createErrorResponse('INVALID_TOKEN', 'Could not decode JWT header', {}, timer.elapsed()),
      400,
      headers
    );
  }
  
  if (decodedHeader.alg && !decodedHeader.alg.toUpperCase().startsWith('HS')) {
    return jsonResponse(
      createErrorResponse(
        'UNSUPPORTED_ALGORITHM',
        `Cracking only supports HS256/HS384/HS512 algorithms. Token uses: ${decodedHeader.alg}`,
        { tokenAlgorithm: decodedHeader.alg },
        timer.elapsed()
      ),
      400,
      headers
    );
  }
  
  try {
    const result = await crackJwtSecret({
      token: options.token,
      customWordlist: options.customWordlist,
      maxAttempts: options.maxAttempts || 5000,
      timeoutMs: options.timeoutMs || 30000,
    });
    
    return jsonResponse(
      createSuccessResponse(result, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'CRACK_ERROR',
        'Failed to crack JWT token',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      500,
      headers
    );
  }
}

/**
 * Handle OAuth discover endpoint
 */
async function handleOAuthDiscover(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const { baseUrl } = body as { baseUrl?: string };
  
  if (!baseUrl) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Base URL is required', { field: 'baseUrl' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  try {
    const result = await discoverOAuthConfig(baseUrl);
    
    return jsonResponse(
      createSuccessResponse(result, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'DISCOVER_ERROR',
        'Failed to discover OAuth configuration',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      500,
      headers
    );
  }
}

/**
 * Handle OAuth scan endpoint
 */
async function handleOAuthScan(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const options = body as Partial<OAuthScanOptions>;
  
  if (!options.baseUrl) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Base URL is required', { field: 'baseUrl' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  try {
    const result = await scanOAuthSecurity({
      baseUrl: options.baseUrl!,
      clientId: options.clientId,
      redirectUri: options.redirectUri,
      scopes: options.scopes,
      activeTesting: options.activeTesting ?? false,
      requestTimeoutMs: options.requestTimeoutMs,
    });
    
    return jsonResponse(
      createSuccessResponse(result, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'SCAN_ERROR',
        'Failed to scan OAuth configuration',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      500,
      headers
    );
  }
}

/**
 * Handle OAuth test flow endpoint
 */
async function handleOAuthTestFlow(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const options = body as Partial<OAuthFlowTestOptions>;
  
  // Validate required fields
  if (!options.authorizationServer) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Authorization server URL is required', { field: 'authorizationServer' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  if (!options.clientId) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Client ID is required', { field: 'clientId' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  if (!options.redirectUri && options.flowType !== 'client-credentials') {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Redirect URI is required for this flow type', { field: 'redirectUri' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  if (!options.flowType) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Flow type is required', { field: 'flowType' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  // Validate flow type
  const validFlows = ['authorization-code', 'client-credentials', 'implicit', 'device-code'];
  if (!validFlows.includes(options.flowType)) {
    return jsonResponse(
      createErrorResponse(
        'INVALID_INPUT',
        `Invalid flow type: ${options.flowType}. Valid options: ${validFlows.join(', ')}`,
        { validFlows },
        timer.elapsed()
      ),
      400,
      headers
    );
  }
  
  try {
    const result = await testOAuthFlow(options as OAuthFlowTestOptions);
    
    return jsonResponse(
      createSuccessResponse(result, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'FLOW_TEST_ERROR',
        'Failed to test OAuth flow',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      500,
      headers
    );
  }
}

/**
 * Handle OAuth introspect endpoint
 */
async function handleOAuthIntrospect(
  body: unknown,
  timer: PerformanceTimer,
  headers: Record<string, string>
): Promise<Response> {
  const options = body as Partial<IntrospectOptions>;
  
  // Validate required fields
  if (!options.token) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Token is required', { field: 'token' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  if (!options.introspectionEndpoint) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Introspection endpoint URL is required', { field: 'introspectionEndpoint' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  if (!options.clientId) {
    return jsonResponse(
      createErrorResponse('INVALID_INPUT', 'Client ID is required', { field: 'clientId' }, timer.elapsed()),
      400,
      headers
    );
  }
  
  try {
    const result = await introspectToken({
      token: options.token,
      introspectionEndpoint: options.introspectionEndpoint,
      clientId: options.clientId,
      clientSecret: options.clientSecret,
      tokenTypeHint: options.tokenTypeHint,
    });
    
    if (!result.success) {
      return jsonResponse(
        createErrorResponse(
          'INTROSPECT_ERROR',
          result.error || 'Token introspection failed',
          {},
          timer.elapsed()
        ),
        400,
        headers
      );
    }
    
    return jsonResponse(
      createSuccessResponse(result.result!, timer.elapsed()),
      200,
      headers
    );
  } catch (error) {
    return jsonResponse(
      createErrorResponse(
        'INTROSPECT_ERROR',
        'Failed to introspect token',
        { message: (error as Error).message },
        timer.elapsed()
      ),
      500,
      headers
    );
  }
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Create a JSON response with standard headers
 */
function jsonResponse(data: unknown, status: number = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}
