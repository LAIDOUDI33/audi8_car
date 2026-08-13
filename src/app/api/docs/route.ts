/**
 * API Documentation Endpoint
 * GET /api/docs
 * 
 * Returns the complete OpenAPI 3.0 specification for the SECURITI API.
 * Supports JSON and YAML output formats.
 */

import { NextRequest, NextResponse } from 'next/server';
import { generateOpenAPISpec, specToYaml, getEndpointStats } from '@/lib/openapi-spec';

// ============================================================================
// GET /api/docs - Return OpenAPI Specification
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const format = searchParams.get('format') || 'json';

    // Generate the full specification
    const spec = generateOpenAPISpec();

    // Add endpoint stats to a metadata field
    const stats = getEndpointStats();

    // Handle different formats
    if (format === 'yaml') {
      const yamlContent = specToYaml(spec);
      
      return new NextResponse(yamlContent, {
        status: 200,
        headers: {
          'Content-Type': 'application/x-yaml; charset=utf-8',
          'Cache-Control': 'public, max-age=3600', // Cache for 1 hour
          'X-Endpoint-Count': String(stats.totalEndpoints),
          'X-API-Version': spec.info.version,
        },
      });
    }

    // Default: JSON format
    return NextResponse.json({
      ...spec,
      _meta: {
        generatedAt: new Date().toISOString(),
        endpointStats: stats,
      },
    }, {
      headers: {
        'Cache-Control': 'public, max-age=3600',
        'X-Endpoint-Count': String(stats.totalEndpoints),
        'X-API-Version': spec.info.version,
      },
    });

  } catch (error) {
    console.error('[API DOCS] Error generating OpenAPI spec:', error);
    
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to generate API documentation',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
      { status: 500 }
    );
  }
}

// ============================================================================
// HEAD /api/docs - Check endpoint availability
// ============================================================================

export async function HEAD() {
  try {
    const spec = generateOpenAPISpec();
    const stats = getEndpointStats();
    
    return new NextResponse(null, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'X-Endpoint-Count': String(stats.totalEndpoints),
        'X-API-Version': spec.info.version,
        'Accept-Ranges': 'none',
      },
    });
  } catch {
    return new NextResponse(null, { status: 500 });
  }
}

// ============================================================================
// OPTIONS /api/docs - CORS preflight
// ============================================================================

export async function OPTIONS() {
  return new NextResponse(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400',
    },
  });
}
