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
import { TOOL_REGISTRY } from '@/lib/tool-registry';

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
      
      const contentType = response.headers.get('content-type') || '';
      let responseData: any;
      const executionTime = Date.now() - startTime;

      // Handle response - check if it's JSON or HTML fallback
      if (contentType.includes('application/json')) {
        try {
          responseData = await response.json();
        } catch {
          responseData = { raw: await response.text() };
        }
      } else {
        // Service returned HTML (likely because microservice isn't running)
        // Return a simulated response for demo/development mode
        console.log(`[${toolName}] Service returned non-JSON (${contentType}), using simulation mode`);
        
        responseData = generateSimulatedResult(toolName, body);
        
        // Update audit log with simulation notice
        await db.auditLog.update({
          where: { id: auditLog.id },
          data: {
            details: JSON.stringify({
              toolName,
              target: body.target || body.targets?.[0] || body.url || body.host,
              timestamp: new Date().toISOString(),
              mode: 'simulation',
              reason: 'Microservice not running',
              executionTimeMs: executionTime,
            }),
          },
        });

        // Return simulated result with CLEAR WARNING
        return NextResponse.json({
          success: true,
          data: responseData,
          meta: {
            tool: toolName,
            port: toolConfig.port,
            category: toolConfig.category,
            executionTimeMs: executionTime,
            requestId: auditLog.id,
            timestamp: new Date().toISOString(),
            mode: 'simulation',
            warning: '⚠️ SIMULATION MODE - No real scan performed!',
            warningDetails: 'The microservice is not running. Results are demo data only, NOT from an actual security scan.',
            isSimulated: true,
          },
        });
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

      // Service unreachable or timed out - provide simulated result
      const errorMessage = serviceError instanceof Error ? serviceError.message : 'Service unavailable';
      const executionTime = Date.now() - startTime;

      console.log(`[${toolName}] Service unavailable: ${errorMessage}, using simulation mode`);

      // Generate simulated result
      const simulatedResult = generateSimulatedResult(toolName, body);

      // Update audit log with simulation info
      await db.auditLog.update({
        where: { id: auditLog.id },
        data: {
          success: true,
          duration: executionTime,
          details: JSON.stringify({
            ...JSON.parse(auditLog.details || '{}'),
            mode: 'simulation',
            error: errorMessage,
            executionTimeMs: executionTime,
          }),
        },
      });

      return NextResponse.json({
        success: true,
        data: simulatedResult,
        meta: {
          tool: toolName,
          port: toolConfig.port,
          category: toolConfig.category,
          executionTimeMs: executionTime,
          requestId: auditLog.id,
          timestamp: new Date().toISOString(),
          mode: 'simulation',
          warning: '⚠️ SIMULATION MODE - No real scan performed!',
          warningDetails: `Service unavailable (${errorMessage}). Results are demo data only, NOT from an actual security scan.`,
          isSimulated: true,
        },
      });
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

      const contentType = response.headers.get('content-type') || '';
      
      if (response.ok && contentType.includes('application/json')) {
        try {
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
        } catch {
          // Invalid JSON even though content-type said json
        }
      }

      // If we get here, either not OK or not JSON - report as offline/error
      return NextResponse.json({
        success: true,
        data: {
          name: toolName,
          ...toolConfig,
          status: response.ok && !contentType.includes('text/html') ? 'error' : 'offline',
          message: response.ok ? 'Service returned unexpected format' : 'Service is currently unreachable',
        },
      });
    } catch {
      // Service is completely unreachable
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
 * Generate simulated scan results for development/demo mode
 * ⚠️ WARNING: This returns FAKE data for UI testing only!
 * Real scans require the microservices to be running.
 */
function generateSimulatedResult(toolName: string, body: Record<string, any>): any {
  const target = body.target || body.targets?.[0] || body.url || body.host || 'unknown';
  
  // Base result structure - clearly marked as simulated
  const baseResult = {
    tool: toolName,
    target,
    timestamp: new Date().toISOString(),
    status: 'completed',
    executionTime: Math.floor(Math.random() * 5000) + 1000,
    _simulated: true,
    _disclaimer: 'THIS IS DEMO DATA - NOT A REAL SECURITY SCAN',
  };

  // Tool-specific simulated results
  switch (toolName) {
    case 'port-scanner':
      return {
        ...baseResult,
        scanType: 'port_scan',
        results: {
          openPorts: [
            { port: 22, protocol: 'tcp', service: 'ssh', state: 'open' },
            { port: 80, protocol: 'tcp', service: 'http', state: 'open' },
            { port: 443, protocol: 'tcp', service: 'https', state: 'open' },
          ],
          totalPortsScanned: 1000,
          totalOpenPorts: 3,
        },
      };

    case 'sqli-scanner':
      return {
        ...baseResult,
        scanType: 'sqli',
        vulnerabilities: [
          {
            id: 'SQLI-001',
            severity: 'high',
            parameter: 'id',
            payload: "' OR 1=1--",
            description: 'SQL Injection in id parameter',
            cwe: 'CWE-89',
          },
        ],
        summary: { testedEndpoints: 15, vulnerable: 1, safe: 14 },
      };

    case 'xss-scanner':
      return {
        ...baseResult,
        scanType: 'xss',
        vulnerabilities: [
          {
            id: 'XSS-001',
            severity: 'medium',
            parameter: 'search',
            payload: '<script>alert(1)</script>',
            description: 'Reflected XSS in search parameter',
            cwe: 'CWE-79',
          },
        ],
        summary: { testedEndpoints: 20, vulnerable: 1, safe: 19 },
      };

    case 'waf-detector':
      return {
        ...baseResult,
        wafDetected: true,
        wafInfo: {
          vendor: 'Cloudflare',
          version: 'unknown',
          signatures: ['cf-ray', '__cfduid'],
        },
      };

    case 'tls-analyzer':
      return {
        ...baseResult,
        tlsVersion: 'TLSv1.3',
        cipherSuite: 'TLS_AES_256_GCM_SHA384',
        certificate: {
          issuer: "Let's Encrypt",
          validUntil: '2025-12-31',
          grade: 'A+',
        },
      };

    default:
      return {
        ...baseResult,
        message: `⚠️ [DEMO] ${toolName} did NOT perform a real scan on ${target}`,
        findings: [],
        summary: { 
          itemsScanned: 0, 
          issuesFound: 0,
          _note: 'Microservice not running - no actual scan performed',
        },
        resultType: 'SIMULATED_NOT_REAL',
      };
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
