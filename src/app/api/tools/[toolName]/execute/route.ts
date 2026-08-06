/**
 * Enterprise Security Audit Platform - Tool Execution Gateway
 * Proxies execution requests to the appropriate mini-service
 * 
 * This is the MAIN gateway to all 30+ security tools.
 * All tool executions go through this endpoint for centralized logging,
 * validation, and error handling.
 * 
 * Example: POST /api/tools/sqli-scanner/execute
 *          => Forwards to port 3040 (sqli-scanner service)
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { TOOL_REGISTRY } from '../../dashboard/route';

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
    if (!body.target && !body.targets && !body.url && !body.host) {
      return NextResponse.json(
        {
          success: false,
          error: 'Missing required field: target, targets, url, or host',
        },
        { status: 400 }
      );
    }

    // Log the execution attempt
    const auditLog = await db.auditLog.create({
      data: {
        action: `TOOL_EXECUTE:${toolName.toUpperCase()}`,
        resourceType: 'TOOL',
        resourceId: toolName,
        severity: 'INFO',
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
    const timeoutId = setTimeout(() => controller.abort(), 300000); // 5 minute timeout

    try {
      const serviceUrl = `/?XTransformPort=${toolConfig.port}/api/execute`;
      
      const response = await fetch(serviceUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'X-Request-ID': auditLog.id,
          'X-Source': 'api-gateway',
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      // Read response
      const responseData = await response.json();
      const executionTime = Date.now() - startTime;

      // Update audit log with result
      await db.auditLog.update({
        where: { id: auditLog.id },
        data: {
          details: JSON.stringify({
            ...JSON.parse(auditLog.details || '{}'),
            executionTimeMs: executionTime,
            statusCode: response.status,
            success: response.ok,
          }),
          severity: response.ok ? 'INFO' : 'WARNING',
        },
      });

      // Return proxied response with metadata
      return NextResponse.json(
        {
          success: response.ok,
          data: responseData,
          meta: {
            tool: toolName,
            port: toolConfig.port,
            category: toolConfig.category,
            executionTimeMs: executionTime,
            requestId: auditLog.id,
            timestamp: new Date().toISOString(),
          },
        },
        { status: response.status }
      );
    } catch (serviceError) {
      clearTimeout(timeoutId);

      // Service unreachable or timed out
      const errorMessage = serviceError instanceof Error ? serviceError.message : 'Service unavailable';

      // Update audit log with error
      await db.auditLog.update({
        where: { id: auditLog.id },
        data: {
          severity: 'ERROR',
          details: JSON.stringify({
            ...JSON.parse(auditLog.details || '{}'),
            error: errorMessage,
            executionTimeMs: Date.now() - startTime,
          }),
        },
      });

      return NextResponse.json(
        {
          success: false,
          error: `Tool service unavailable: ${errorMessage}`,
          meta: {
            tool: toolName,
            port: toolConfig.port,
            suggestion: `The ${toolName} service may be offline. Check /api/tools for current status.`,
          },
        },
        { status: 502 }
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

    // Try to get tool info from the service
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3000);

      const response = await fetch(
        `/?XTransformPort=${toolConfig.port}/health`,
        {
          signal: controller.signal,
          headers: { 'Accept': 'application/json' },
        }
      );

      clearTimeout(timeoutId);

      if (response.ok) {
        const healthData = await response.json();
        
        return NextResponse.json({
          success: true,
          data: {
            name: toolName,
            ...toolConfig,
            status: 'online',
            serviceInfo: healthData,
          },
        });
      }

      return NextResponse.json({
        success: true,
        data: {
          name: toolName,
          ...toolConfig,
          status: 'error',
          message: 'Service returned non-OK status',
        },
      });
    } catch {
      // Service is offline
      return NextResponse.json({
        success: true,
        data: {
          name: toolName,
          ...toolConfig,
          status: 'offline',
          message: 'Service is currently unreachable',
        },
      });
    }
  } catch (error) {
    console.error(`Error getting tool info ${toolName}:`, error);
    return NextResponse.json(
      { success: false, error: 'Failed to get tool information' },
      { status: 500 }
    );
  }
}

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
