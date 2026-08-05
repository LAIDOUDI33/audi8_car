/**
 * Enterprise Security Audit Platform - Tools Gateway API
 * Lists all available security tools and their status
 * This is the main registry for all 30+ security tools
 */

import { NextResponse } from 'next/server';
import { TOOL_REGISTRY } from '../dashboard/route';

// ============================================================================
// Tool interface definition
// ============================================================================
export interface SecurityTool {
  name: string;
  port: number;
  category: string;
  description: string;
  status: 'online' | 'offline' | 'error';
  endpoints?: string[];
}

// ============================================================================
// GET /api/tools - List all available tools with their status
// ============================================================================
export async function GET() {
  try {
    // Check status of all tools in parallel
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
            status = 'online';
            // Try to get endpoints info
            try {
              const data = await response.json();
              if (data.endpoints) {
                endpoints = data.endpoints;
              }
            } catch {
              // Use default endpoints based on tool type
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

    return NextResponse.json({
      success: true,
      data: {
        tools,
        toolsByCategory,
        summary,
      },
    });
  } catch (error) {
    console.error('Error fetching tools list:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch tools list' },
      { status: 500 }
    );
  }
}

/**
 * Get default endpoints for a tool based on its name/type
 */
function getDefaultEndpoints(toolName: string): string[] {
  const endpointMap: Record<string, string[]> = {
    'port-scanner': ['/api/scan', '/api/scan/tcp', '/api/scan/udp', '/health'],
    'service-fingerprinter': ['/api/fingerprint', '/api/banners', '/health'],
    'web-scanner': ['/api/scan', '/api/scan/sqli', '/api/scan/xss', '/api/scan/ssrf', '/health'],
    'tls-analyzer': ['/api/analyze', '/api/certificate', '/api/protocols', '/api/ciphers', '/api/vulnerabilities', '/health'],
    'exploit-verifier': ['/api/verify', '/api/verify/batch', '/health'],
    'attack-mapper': ['/api/map', '/api/paths', '/api/graph', '/health'],
    'dns-enumerator': ['/api/enumerate', '/api/records', '/health'],
    'subdomain-scanner': ['/api/scan', '/api/discover', '/health'],
    'tech-detector': ['/api/detect', '/api/stack', '/health'],
    'waf-detector': ['/api/detect', '/api/identify', '/health'],
    'host-discovery': ['/api/discover', '/api/ping', '/health'],
    'sqli-scanner': ['/api/scan', '/api/test', '/health'],
    'xss-scanner': ['/api/scan', '/api/test', '/health'],
    'ssrf-scanner': ['/api/scan', '/api/test', '/health'],
    'cmdi-scanner': ['/api/scan', '/api/test', '/health'],
    'xxe-scanner': ['/api/scan', '/api/test', '/health'],
    'path-traversal-scanner': ['/api/scan', '/api/test', '/health'],
    'csrf-scanner': ['/api/scan', '/api/generate', '/api/test', '/health'],
    'headers-scanner': ['/api/analyze', '/api/check', '/health'],
    'auth-scanner': ['/api/scan', '/api/test', '/health'],
    'disclosure-scanner': ['/api/scan', '/api/check', '/health'],
    'directory-buster': ['/api/scan', '/api/wordlists', '/health'],
    'fuzzer': ['/api/fuzz', '/api/session', '/api/dashboard', '/health'],
    'brute-forcer': ['/api/attack', '/api/sessions', '/health'],
    'hash-cracker': ['/api/crack', '/api/identify', '/health'],
    'post-exploit': ['/api/execute', '/api/collect', '/health'],
    'api-scanner': ['/api/scan', '/api/test', '/health'],
    'container-scanner': ['/api/scan', '/api/images', '/health'],
    'cloud-scanner': ['/api/scan', '/api/assets', '/health'],
    'compliance-checker': ['/api/check', '/api/report', '/health'],
  };

  return endpointMap[toolName] || ['/api/execute', '/health'];
}
