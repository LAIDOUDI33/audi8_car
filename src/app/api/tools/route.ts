/**
 * Enterprise Security Audit Platform - Tools Gateway API
 * Lists all available security tools and their status
 * This is the main registry for all 30+ security tools
 */

import { NextResponse } from 'next/server';
import { TOOL_REGISTRY, getDefaultEndpoints } from '@/lib/tool-registry';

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
            const contentType = response.headers.get('content-type') || '';
            if (contentType.includes('application/json')) {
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
              // Service responded but not with JSON - might be HTML fallback
              status = 'online';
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
