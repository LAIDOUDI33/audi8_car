/**
 * Enterprise Security Audit Platform - Tool Execution Gateway
 * Proxies execution requests to the appropriate mini-service
 * 
 * This is the MAIN gateway to all 30+ security tools.
 * All tool executions go through this endpoint for centralized logging,
 * validation, and error handling.
 * 
 * IMPORTANT: This is a PRODUCTION platform - NO simulation/fake data!
 * When services are unavailable, proper errors are returned.
 * 
 * PROXY ARCHITECTURE:
 * - Caddy listens on port 81 with XTransformPort query parameter routing
 * - URL format: /path?XTransformPort=PORT -> proxies to localhost:PORT/path
 * - Fallback: Direct localhost:PORT connection if proxy fails
 * 
 * Example: POST /api/tools/sqli-scanner/execute
 *          => Forwards to port 3040 (sqli-scanner service)
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { TOOL_REGISTRY } from '@/lib/tool-registry';

// ============================================================================
// TARGET VALIDATION (SSRF Prevention)
// Prevents requests to internal/private network addresses
// ============================================================================
function validateTarget(target: string): { valid: boolean; error?: string } {
  if (!target || typeof target !== 'string') return { valid: false, error: 'Invalid target' };
  
  const blockedPatterns = [
    /^127\./, /^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./,
    /^169\.254\./, /^0\./, /^22[4-9]\./, /^23[0-9]\./,
    /localhost/i, /metadata/i, /internal/i,
    /^::1$/, /^fc00:/i, /^fd[0-9a-f][0-9a-f]:/i
  ];
  
  const isBlocked = blockedPatterns.some(p => p.test(target.trim()));
  if (isBlocked) return { valid: false, error: 'Target address is not allowed (private/internal range)' };
  
  // Basic URL format check
  try {
    if (target.startsWith('http')) new URL(target);
  } catch {
    // Not a URL, could be IP or hostname - that's OK
  }
  
  return { valid: true };
}

// ============================================================================
// Rate limiting store (in-memory for simplicity)
// ============================================================================
const rateLimitStore = new Map<string, { count: number; resetTime: number }>();
const RATE_LIMIT_WINDOW = 60 * 1000; // 1 minute
const RATE_LIMIT_MAX_REQUESTS = 30; // Max requests per minute per IP

// ============================================================================
// POST /api/tools/[toolName]/execute - Execute a security tool
// ============================================================================
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ toolName: string }> }
) {
  const { toolName } = await params;
  const startTime = Date.now();

  try {
    // Validate tool name
    const toolConfig = TOOL_REGISTRY[toolName];
    if (!toolConfig) {
      return NextResponse.json(
        {
          success: false,
          error: `Unknown tool: ${toolName}`,
          availableTools: Object.keys(TOOL_REGISTRY),
        },
        { status: 404 }
      );
    }

    // Rate limiting check
    const clientIP = request.headers.get('x-forwarded-for') || 
                     request.headers.get('x-real-ip') || 
                     'unknown';
    
    if (!checkRateLimit(clientIP)) {
      return NextResponse.json(
        {
          success: false,
          error: 'Rate limit exceeded. Please try again later.',
          retryAfter: Math.ceil(RATE_LIMIT_WINDOW / 1000),
        },
        { status: 429 }
      );
    }

    // Parse request body
    let body: Record<string, any>;
    try {
      body = await request.json();
    } catch (parseError) {
      return NextResponse.json(
        { success: false, error: 'Invalid JSON body' },
        { status: 400 }
      );
    }

    // Validate required target field
    const rawTarget = body.target || body.targets?.[0] || body.url || body.host;
    if (!rawTarget && !body.targets?.length) {
      return NextResponse.json(
        {
          success: false,
          error: 'Missing required field: target, targets, url, or host',
        },
        { status: 400 }
      );
    }

    // SSRF Prevention: Validate target address(es)
    const targetsToValidate = Array.isArray(body.targets) ? body.targets : [rawTarget];
    for (const tgt of targetsToValidate) {
      const validation = validateTarget(tgt);
      if (!validation.valid) {
        return NextResponse.json(
          {
            success: false,
            error: `Target validation failed: ${validation.error}`,
            target: tgt,
          },
          { status: 403 }
        );
      }
    }

    // Log the execution attempt
    const auditLog = await db.auditLog.create({
      data: {
        action: `TOOL_EXECUTE:${toolName.toUpperCase()}`,
        category: 'API_CALL',
        resourceType: 'TOOL',
        resourceId: toolName,
        details: JSON.stringify({
          toolName,
          target: body.target || body.targets?.[0] || body.url || body.host,
          timestamp: new Date().toISOString(),
        }),
        ipAddress: clientIP,
        userAgent: request.headers.get('user-agent') || undefined,
      },
    });

    // Forward request to the mini-service
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 600000); // 10 minute timeout for slow services

    // Connection strategies in order of preference
    const connectionStrategies = [
      { name: 'caddy-proxy', urlBuilder: (port: string, endpoint: string) => `${endpoint}?XTransformPort=${port}` },
      { name: 'direct-localhost', urlBuilder: (port: string, endpoint: string) => `http://localhost:${port}${endpoint}` },
    ];

    // Endpoints to try (in order of preference)
    const possibleEndpoints = ['/api/execute', '/api/scan', '/api/quick-scan', '/api/test', '/', '/run', '/execute'];

    let responseData;
    let response: Response | null = null;
    let lastError: Error | null = null;
    let attemptedUrls: string[] = [];

    console.log(`[GATEWAY] Executing ${toolName} on port ${toolConfig.port}`);

    try {
      // Try each connection strategy and endpoint combination
      for (const strategy of connectionStrategies) {
        for (const endpoint of possibleEndpoints) {
          if (controller.signal.aborted) break;
          
          try {
            const serviceUrl = strategy.urlBuilder(String(toolConfig.port), endpoint);
            attemptedUrls.push(serviceUrl);
            
            console.log(`[GATEWAY] Attempting ${strategy.name}: ${serviceUrl}`);
            
            const fetchStart = Date.now();
            response = await fetch(serviceUrl, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json, text/plain, */*',
                'X-Request-ID': auditLog.id,
                'X-Source': 'api-gateway',
                'X-Forwarded-Host': request.headers.get('host') || 'localhost',
              },
              body: JSON.stringify(body),
              signal: controller.signal,
            });
            const fetchDuration = Date.now() - fetchStart;
            
            console.log(`[GATEWAY] ${strategy.name} ${serviceUrl} -> status: ${response.status} (${fetchDuration}ms)`);
            
            if (response.ok) {
              console.log(`[GATEWAY] Success with ${strategy.name} at ${endpoint}`);
              break; // Found working endpoint
            }
            
            // Log non-ok responses but continue trying
            const responseText = await response.text().catch(() => '');
            console.log(`[GATEWAY] Non-ok response (${response.status}): ${responseText.substring(0, 200)}`);
          } catch (e) {
            lastError = e instanceof Error ? e : new Error(String(e));
            console.log(`[GATEWAY] ${strategy.name} failed: ${lastError.message}`);
            continue;
          }
        }
        if (response && response.ok) break; // Found working strategy+endpoint
      }

      if (!response || !response.ok) {
        // All endpoints and strategies failed
        clearTimeout(timeoutId);
        
        const executionTime = Date.now() - startTime;
        const errorMessage = lastError?.message || `Service ${toolName} is not responding on port ${toolConfig.port}`;
        
        console.error(`[GATEWAY] All connection attempts failed for ${toolName}:`);
        console.error(`[GATEWAY]   Attempted URLs: ${attemptedUrls.join(', ')}`);
        console.error(`[GATEWAY]   Last error: ${errorMessage}`);

        // Update audit log with failure info
        await db.auditLog.update({
          where: { id: auditLog.id },
          data: {
            success: false,
            duration: executionTime,
            details: JSON.stringify({
              toolName,
              target: body.target || body.targets?.[0] || body.url || body.host,
              timestamp: new Date().toISOString(),
              error: errorMessage,
              attemptedUrls,
              executionTimeMs: executionTime,
            }),
          },
        });

        return NextResponse.json({
          success: false,
          error: `Service ${toolName} is not responding on port ${toolConfig.port}`,
          details: errorMessage,
          debug: {
            attemptedUrls,
            port: toolConfig.port,
            serviceType: toolConfig.category,
          },
          meta: {
            tool: toolName,
            port: toolConfig.port,
            requestId: auditLog.id,
            timestamp: new Date().toISOString(),
          },
        }, { status: 503 });
      }

      clearTimeout(timeoutId);
      
      const contentType = response.headers.get('content-type') || '';
      const executionTime = Date.now() - startTime;

      console.log(`[GATEWAY] Processing response from ${toolName}: content-type=${contentType}, status=${response.status}`);

      // Handle response - check if it's JSON or other format
      if (contentType.includes('application/json') || contentType.includes('text/json')) {
        try {
          const responseText = await response.text();
          console.log(`[GATEWAY] Raw JSON response (${responseText.length} chars): ${responseText.substring(0, 500)}...`);
          responseData = JSON.parse(responseText);
        } catch (parseError) {
          console.error(`[GATEWAY] Failed to parse JSON response:`, parseError);
          const rawText = await response.text().catch(() => 'Unable to read response');
          responseData = { 
            raw: rawText,
            _warning: 'Response was tagged as JSON but could not be parsed'
          };
        }
      } else if (contentType.includes('text/') || contentType === '') {
        // Handle text responses (some services return text/plain JSON)
        try {
          const responseText = await response.text();
          console.log(`[GATEWAY] Text response (${responseText.length} chars): ${responseText.substring(0, 500)}...`);
          // Try to parse as JSON anyway (many services return JSON with wrong content-type)
          responseData = JSON.parse(responseText);
        } catch {
          responseData = { raw: await response.text().catch(() => '') };
        }
      } else {
        // Service returned non-text response - could be binary or HTML error page
        console.error(`[${toolName}] Service returned unexpected response type (${contentType})`);
        
        // Update audit log with failure info
        await db.auditLog.update({
          where: { id: auditLog.id },
          data: {
            success: false,
            duration: executionTime,
            details: JSON.stringify({
              toolName,
              target: body.target || body.targets?.[0] || body.url || body.host,
              timestamp: new Date().toISOString(),
              error: 'Service returned invalid response',
              contentType,
              executionTimeMs: executionTime,
            }),
          },
        });

        // Return proper error - NO fake data in production!
        return NextResponse.json(
          {
            success: false,
            error: 'Service unavailable - real scan cannot be performed',
            details: `The ${toolName} microservice returned an unexpected response format. Ensure the service is running properly.`,
            meta: {
              tool: toolName,
              port: toolConfig.port,
              requestId: auditLog.id,
              timestamp: new Date().toISOString(),
            },
          },
          { status: 503 }
        );
      }

      // Update audit log with result
      await db.auditLog.update({
        where: { id: auditLog.id },
        data: {
          success: response.ok,
          duration: executionTime,
          details: JSON.stringify({
            ...JSON.parse(auditLog.details || '{}'),
            executionTimeMs: executionTime,
            statusCode: response.status,
          }),
        },
      });

      // CRITICAL FIX: Check if the SERVICE reported success, not just HTTP 200
      // The mini-service returns { success: true/false, ... } in responseData
      const serviceSuccess = responseData && typeof responseData === 'object' 
        ? responseData.success !== false 
        : true;
      
      const serviceError = responseData && typeof responseData === 'object' 
        ? responseData.error || responseData.message 
        : null;

      // Return proxied response with CORRECT success status
      return NextResponse.json(
        {
          success: serviceSuccess,  // Use SERVICE's success, not HTTP status
          data: responseData,
          error: serviceError || undefined,
          meta: {
            tool: toolName,
            port: toolConfig.port,
            category: toolConfig.category,
            executionTimeMs: executionTime,
            requestId: auditLog.id,
            timestamp: new Date().toISOString(),
          },
        },
        { status: serviceSuccess ? response.status : 422 }  // 422 Unprocessable Entity for scan errors
      );
    } catch (serviceError) {
      clearTimeout(timeoutId);

      // Service unreachable or timed out - PRODUCTION MODE: Return real error
      const errorMessage = serviceError instanceof Error ? serviceError.message : 'Service unavailable';
      const executionTime = Date.now() - startTime;

      console.error(`[${toolName}] Service unavailable: ${errorMessage}`);

      // Update audit log with failure info
      await db.auditLog.update({
        where: { id: auditLog.id },
        data: {
          success: false,
          duration: executionTime,
          details: JSON.stringify({
            ...JSON.parse(auditLog.details || '{}'),
            error: errorMessage,
            executionTimeMs: executionTime,
          }),
        },
      });

      // Return proper error - NO fake/simulated data in production!
      const status = errorMessage.includes('abort') || errorMessage.includes('timeout') ? 504 : 503;
      return NextResponse.json(
        {
          success: false,
          error: 'Service unavailable - real scan cannot be performed',
          details: `The ${toolName} microservice is not reachable (${errorMessage}). Please ensure the service is running.`,
          meta: {
            tool: toolName,
            port: toolConfig.port,
            requestId: auditLog.id,
            timestamp: new Date().toISOString(),
          },
        },
        { status }
      );
    }
  } catch (error) {
    console.error(`Error executing tool ${toolName}:`, error);
    
    return NextResponse.json(
      {
        success: false,
        error: 'Internal server error during tool execution',
      },
      { status: 500 }
    );
  }
}

// ============================================================================
// GET /api/tools/[toolName]/execute - Get tool information and available options
// ============================================================================
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ toolName: string }> }
) {
  const { toolName } = await params;

  try {
    // Validate tool name
    const toolConfig = TOOL_REGISTRY[toolName];
    if (!toolConfig) {
      return NextResponse.json(
        {
          success: false,
          error: `Unknown tool: ${toolName}`,
          availableTools: Object.keys(TOOL_REGISTRY),
        },
        { status: 404 }
      );
    }

    // Try to get tool info from the service using multiple strategies
    const healthCheckEndpoints = ['/health', '/api/health', '/status', '/api/status', '/'];
    let serviceStatus = 'offline';
    let statusMessage = 'Service is currently unreachable';

    console.log(`[GATEWAY] Checking health for ${toolName} on port ${toolConfig.port}`);

    for (const healthEndpoint of healthCheckEndpoints) {
      // Try Caddy proxy first, then direct connection
      const healthUrls = [
        `${healthEndpoint}?XTransformPort=${toolConfig.port}`,
        `http://localhost:${toolConfig.port}${healthEndpoint}`,
      ];
      
      let endpointSuccess = false;
      
      for (const healthUrl of healthUrls) {
        if (endpointSuccess) break;
        
        try {
          const controller = new AbortController();
          const timeoutId = setTimeout(() => controller.abort(), 10000); // 10 second timeout for health checks

          console.log(`[GATEWAY] Health check for ${toolName}: ${healthUrl}`);
          
          const response = await fetch(healthUrl, {
            signal: controller.signal,
            headers: { 'Accept': 'application/json, text/plain, */*' },
          });

          clearTimeout(timeoutId);

          const contentType = response.headers.get('content-type') || '';
          console.log(`[GATEWAY] Health check result: ${healthUrl} -> ${response.status} (${contentType})`);
        
          if (response.ok && (contentType.includes('application/json') || contentType.includes('text/json'))) {
            try {
              const healthData = await response.json();
              
              console.log(`[GATEWAY] Service ${toolName} is online`);
              
              return NextResponse.json({
                success: true,
                data: {
                  name: toolName,
                  ...toolConfig,
                  status: 'online',
                  serviceInfo: healthData,
                },
              });
            } catch (parseError) {
              // Invalid JSON even though content-type said json
              console.log(`[GATEWAY] Health response parse error:`, parseError);
            }
          } else if (response.ok) {
            // Response OK but not JSON - might still be running
            serviceStatus = 'error';
            statusMessage = 'Service returned unexpected format';
            console.log(`[GATEWAY] Service ${toolName} responded but with non-JSON content`);
          }
        } catch (e) {
          const err = e instanceof Error ? e : new Error(String(e));
          console.log(`[GATEWAY] Health check failed for ${healthUrl}: ${err.message}`);
          // Continue trying next URL
        }
      }
      
      if (endpointSuccess) break;
    }

    // If we get here after all attempts, report as offline/error
    console.log(`[GATEWAY] Final status for ${toolName}: ${serviceStatus}`);
    
    return NextResponse.json({
      success: true,
      data: {
        name: toolName,
        ...toolConfig,
        status: serviceStatus,
        message: statusMessage,
      },
    });
  } catch (error) {
    console.error(`Error getting tool info ${toolName}:`, error);
    return NextResponse.json(
      { success: false, error: 'Failed to get tool information' },
      { status: 500 }
    );
  }
}

// NOTE: Simulation function REMOVED - This is a PRODUCTION platform!
// Real scans require actual microservices to be running.
// When services are unavailable, proper 503 errors are returned instead.

/**
 * Check and enforce rate limit for a client
 */
function checkRateLimit(clientIP: string): boolean {
  const now = Date.now();
  const existing = rateLimitStore.get(clientIP);

  if (!existing || now > existing.resetTime) {
    // Create new rate limit window
    rateLimitStore.set(clientIP, {
      count: 1,
      resetTime: now + RATE_LIMIT_WINDOW,
    });
    return true;
  }

  if (existing.count >= RATE_LIMIT_MAX_REQUESTS) {
    return false; // Rate limited
  }

  existing.count++;
  return true;
}

// Clean up expired rate limit entries periodically
setInterval(() => {
  const now = Date.now();
  for (const [key, value] of rateLimitStore.entries()) {
    if (now > value.resetTime) {
      rateLimitStore.delete(key);
    }
  }
}, 60000); // Clean up every minute
