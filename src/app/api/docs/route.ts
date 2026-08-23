/**
 * API Documentation Endpoint
 * GET /api/docs | HEAD /api/docs | OPTIONS /api/docs
 * 
 * Returns the complete OpenAPI 3.0 specification for the SECURITI API.
 * Supports JSON and YAML output formats.
 * 
 * @task P4-1 - Comprehensive API Documentation (OpenAPI/Swagger)
 */

import { NextRequest, NextResponse } from 'next/server';
import { readFile } from 'fs/promises';
import { join } from 'path';

// ============================================================================
// Types
// ============================================================================

interface EndpointStats {
  totalEndpoints: number;
  byCategory: Record<string, number>;
  byMethod: Record<string, number>;
  authenticated: number;
  public: number;
}

interface DocumentationMetadata {
  generatedAt: string;
  specVersion: string;
  endpointStats: EndpointStats;
  fileLocation: string;
  fileSize: string;
}

// ============================================================================
// Constants
// ============================================================================

const OPENAPI_SPEC_PATH = join(process.cwd(), 'docs', 'openapi-spec.yaml');

const ENDPOINT_CATEGORIES: Record<string, string[]> = {
  'Authentication': ['POST /api/auth/login', 'POST /api/auth/verify', 'GET /api/auth/health'],
  'Health': ['GET /api/health'],
  'Dashboard': ['GET /api/dashboard'],
  'Tools': ['GET /api/tools', 'POST /api/tools/{toolName}/execute'],
  'Scans': ['GET /api/scans', 'POST /api/scans', 'GET /api/scans/{id}'],
  'Vulnerabilities': [
    'GET /api/vulnerabilities',
    'POST /api/vulnerabilities',
    'GET /api/vulnerabilities/{id}',
    'PATCH /api/vulnerabilities/{id}'
  ],
  'Assets': ['GET /api/assets', 'POST /api/assets', 'GET /api/assets/{id}'],
  'Threat Intelligence': [
    'GET /api/threat-intel/feeds',
    'POST /api/threat-intel/feeds',
    'GET /api/threat-intel/cve/{cveId}',
    'GET /api/threat-intel/iocs',
    'POST /api/threat-intel/iocs/search'
  ],
  'Compliance': [
    'GET /api/compliance/frameworks',
    'POST /api/compliance/scan',
    'GET /api/compliance/score/{framework}',
    'POST /api/compliance/evidence'
  ],
  'Cloud Security': [
    'GET /api/cloud/assets',
    'GET /api/cloud/findings',
    'POST /api/cloud/connectors'
  ],
  'Reports': [
    'GET /api/reports',
    'GET /api/reports/{id}',
    'GET /api/reports/export',
    'POST /api/reports/generate-pdf',
    'GET /api/reports/scan/{scanId}',
    'GET /api/reports/scan/{scanId}/technical',
    'GET /api/reports/comparison',
    'GET /api/reports/comparison/history'
  ],
  'Integrations': [
    'GET /api/integrations',
    'GET /api/integrations/{provider}',
    'POST /api/integrations/{provider}/sync',
    'GET /api/integrations/{provider}/tickets'
  ],
  'Penetration Testing': [
    'GET /api/pentest/workflows',
    'GET /api/pentest/executions',
    'GET /api/pentest/findings'
  ],
  'Kubernetes': [
    'GET /api/kubernetes/clusters',
    'GET /api/kubernetes/images',
    'POST /api/kubernetes/scan'
  ],
  'CI/CD': [
    'GET /api/cicd',
    'POST /api/cicd/webhook',
    'GET /api/cicd/runs',
    'GET /api/cicd/badge/{id}'
  ],
  'MITRE ATT&CK': ['GET /api/mitre/matrix', 'GET /api/mitre/map'],
  'Attack Paths': ['GET /api/attack-paths', 'POST /api/attack-paths/simulate'],
  'Export': [
    'GET /api/export/full',
    'GET /api/export/assets',
    'GET /api/export/vulnerabilities',
    'GET /api/export/scans'
  ],
  'Schedules': [
    'GET /api/schedules',
    'POST /api/schedules',
    'GET /api/schedules/{id}',
    'PATCH /api/schedules/{id}',
    'DELETE /api/schedules/{id}'
  ],
  'Scan Templates': [
    'GET /api/scan-templates',
    'POST /api/scan-templates',
    'GET /api/scan-templates/{id}',
    'POST /api/scan-templates/{id}/duplicate',
    'POST /api/scan-templates/{id}/execute'
  ],
  'Tags': ['GET /api/tags', 'GET /api/tags/{id}'],
  'AI Analysis': ['POST /api/ai/analysis', 'POST /api/ai/triage'],
  'Discovery': ['GET /api/discovery'],
  'Services': ['GET /api/services']
};

// Public endpoints that don't require authentication
const PUBLIC_ENDPOINTS = new Set([
  'GET /api/health',
  'GET /api/auth/health',
  'POST /api/auth/login',
  'POST /api/cicd/webhook',
  'GET /api/cicd/badge/{id}',
  'GET /api/docs'
]);

// ============================================================================
// Helper Functions
// ============================================================================

/**
 * Calculate endpoint statistics from the categories map
 */
function calculateEndpointStats(): EndpointStats {
  const byCategory: Record<string, number> = {};
  const byMethod: Record<string, number> = {};
  let totalEndpoints = 0;
  let authenticated = 0;

  for (const [category, endpoints] of Object.entries(ENDPOINT_CATEGORIES)) {
    byCategory[category] = endpoints.length;
    
    for (const endpoint of endpoints) {
      totalEndpoints++;
      const method = endpoint.split(' ')[0];
      byMethod[method] = (byMethod[method] || 0) + 1;
      
      if (!PUBLIC_ENDPOINTS.has(endpoint)) {
        authenticated++;
      }
    }
  }

  return {
    totalEndpoints,
    byCategory,
    byMethod,
    authenticated,
    public: totalEndpoints - authenticated
  };
}

/**
 * Format file size in human-readable format
 */
function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Read the OpenAPI YAML specification file
 */
async function readOpenAPISpec(): Promise<{ content: string; stats: { size: number } }> {
  try {
    const content = await readFile(OPENAPI_SPEC_PATH, 'utf-8');
    return {
      content,
      stats: { size: Buffer.byteLength(content, 'utf-8') }
    };
  } catch (error) {
    console.error('[API DOCS] Error reading OpenAPI spec file:', error);
    throw new Error('OpenAPI specification file not found');
  }
}

// ============================================================================
// GET /api/docs - Return OpenAPI Specification
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const format = searchParams.get('format') || 'json';
    const includeExamples = searchParams.get('examples') === 'true';

    // Read the OpenAPI spec file
    const { content, stats } = await readOpenAPISpec();
    const endpointStats = calculateEndpointStats();

    // Handle different output formats
    if (format === 'yaml') {
      return new NextResponse(content, {
        status: 200,
        headers: {
          'Content-Type': 'application/x-yaml; charset=utf-8',
          'Content-Disposition': 'inline; filename="openapi-spec.yaml"',
          'Cache-Control': 'public, max-age=3600',
          'X-Endpoint-Count': String(endpointStats.totalEndpoints),
          'X-API-Version': '1.0.0',
          'X-Spec-Size': formatFileSize(stats.size),
        },
      });
    }

    // Default: Enhanced JSON response with metadata
    const metadata: DocumentationMetadata = {
      generatedAt: new Date().toISOString(),
      specVersion: '1.0.0',
      endpointStats,
      fileLocation: '/docs/openapi-spec.yaml',
      fileSize: formatFileSize(stats.size),
    };

    return NextResponse.json({
      openapi: '3.0.3',
      info: {
        title: 'SECURITI Enterprise Security Audit Platform API',
        version: '1.0.0',
        description: 'Comprehensive security testing platform with 112+ specialized tools',
      },
      _meta: metadata,
      _links: {
        self: '/api/docs?format=json',
        yaml: '/api/docs?format=yaml',
        swaggerUi: '/api/docs/swagger',
        documentation: '/docs/api-endpoints.md',
      },
      _categories: Object.keys(ENDPOINT_CATEGORIES),
      _endpointsByCategory: ENDPOINT_CATEGORIES,
      ...(includeExamples && {
        examples: {
          authLogin: {
            method: 'POST',
            url: '/api/auth/login',
            body: { username: 'user@example.com', password: 'your-password' },
            description: 'Authenticate and receive JWT token',
          },
          healthCheck: {
            method: 'GET',
            url: '/api/health',
            description: 'Check platform health status',
          },
          listTools: {
            method: 'GET',
            url: '/api/tools',
            headers: { Authorization: 'Bearer <token>' },
            description: 'List available security tools',
          },
          createScan: {
            method: 'POST',
            url: '/api/scans',
            headers: { Authorization: 'Bearer <token>' },
            body: {
              name: 'Production Scan',
              scanType: 'COMPREHENSIVE',
              targets: ['192.168.1.0/24'],
            },
            description: 'Create a new scan job',
          },
        },
      }),
    }, {
      status: 200,
      headers: {
        'Cache-Control': 'public, max-age=3600',
        'X-Endpoint-Count': String(endpointStats.totalEndpoints),
        'X-API-Version': '1.0.0',
        'X-Spec-Size': formatFileSize(stats.size),
        'Access-Control-Allow-Origin': '*',
      },
    });

  } catch (error) {
    console.error('[API DOCS] Error generating OpenAPI spec:', error);
    
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to generate API documentation',
        message: error instanceof Error ? error.message : 'Unknown error',
        hint: 'Ensure the docs/openapi-spec.yaml file exists in the project root.',
      },
      { status: 500 }
    );
  }
}

// ============================================================================
// HEAD /api/docs - Check endpoint availability and get metadata
// ============================================================================

export async function HEAD() {
  try {
    const { stats } = await readOpenAPISpec();
    const endpointStats = calculateEndpointStats();
    
    return new NextResponse(null, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'X-Endpoint-Count': String(endpointStats.totalEndpoints),
        'X-API-Version': '1.0.0',
        'X-Spec-Size': formatFileSize(stats.size),
        'X-Categories-Count': String(Object.keys(ENDPOINT_CATEGORIES).length),
        'X-Authenticated-Endpoints': String(endpointStats.authenticated),
        'X-Public-Endpoints': String(endpointStats.public),
        'Accept-Ranges': 'none',
        'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      },
    });
  } catch {
    return new NextResponse(null, { status: 500 });
  }
}

// ============================================================================
// OPTIONS /api/docs - CORS preflight and capability discovery
// ============================================================================

export async function OPTIONS() {
  const endpointStats = calculateEndpointStats();
  
  return new NextResponse(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept',
      'Access-Control-Max-Age': '86400',
      'X-Endpoint-Count': String(endpointStats.totalEndpoints),
      'X-Supported-Formats': 'json, yaml',
    },
  });
}
