/**
 * Scan Templates API - Execute Route
 * Handles executing scans using templates
 * 
 * POST /api/scan-templates/[id]/execute - Execute scan using template
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// POST /api/scan-templates/[id]/execute - Execute scan using template
// ============================================================================

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const body = await request.json();
    const { targets, scanName, overrideConfig } = body;

    // Validate targets
    if (!targets || !Array.isArray(targets) || targets.length === 0) {
      return NextResponse.json(
        { success: false, error: 'Targets array is required' },
        { status: 400 }
      );
    }

    // Get template
    let template: any;
    
    if (id.startsWith('builtin-')) {
      // Fetch built-in template
      const response = await fetch(`${process.env.NEXT_PUBLIC_BASE_URL || ''}/api/scan-templates/${id}`);
      if (!response.ok) {
        return NextResponse.json(
          { success: false, error: 'Template not found' },
          { status: 404 }
        );
      }
      const result = await response.json();
      template = result.data;
    } else {
      // Fetch custom template from database
      template = await db.scanTemplate.findUnique({
        where: { id }
      });

      if (!template) {
        return NextResponse.json(
          { success: false, error: 'Template not found' },
          { status: 404 }
        );
      }

      // Parse JSON fields
      template = {
        ...template,
        tools: JSON.parse(template.tools),
        executionOrder: template.executionOrder ? JSON.parse(template.executionOrder) : null,
        globalSettings: template.globalSettings ? JSON.parse(template.globalSettings) : null,
      };
    }

    // Parse tools if string
    const tools = typeof template.tools === 'string' ? JSON.parse(template.tools) : template.tools;
    const globalSettings = overrideConfig || (typeof template.globalSettings === 'string' ? JSON.parse(template.globalSettings || '{}') : template.globalSettings || {});

    // Build scan configuration from template
    const scanConfig = {
      templateId: id,
      templateName: template.name,
      tools: tools.map((t: any) => ({
        toolId: t.toolId,
        name: t.name,
        enabled: t.enabled,
        aggressionLevel: t.aggressionLevel,
        timeout: t.timeout,
        config: t.config || {},
      })),
      executionOrder: template.executionOrder,
      globalSettings: globalSettings,
      severityFocus: template.severityFocus,
    };

    // Create scan with template configuration
    const scan = await db.scan.create({
      data: {
        name: scanName || `${template.name} - ${new Date().toLocaleDateString()}`,
        scanType: 'CUSTOM',
        status: 'QUEUED',
        templateId: id.startsWith('builtin-') ? null : id,
        config: JSON.stringify(scanConfig),
        targets: {
          create: targets.map((target: string) => ({
            targetValue: target,
            targetType: getTargetType(target) as 'IP' | 'HOSTNAME' | 'URL' | 'CIDR_RANGE',
            status: 'PENDING' as const,
          })),
        },
      },
      include: {
        targets: true,
      },
    });

    // Update usage count for custom templates
    if (!id.startsWith('builtin-')) {
      await db.scanTemplate.update({
        where: { id },
        data: { usageCount: { increment: 1 } }
      });
    }

    return NextResponse.json({
      success: true,
      data: scan,
      message: `Scan created from template "${template.name}" successfully`,
      meta: {
        templateName: template.name,
        toolCount: tools.filter((t: any) => t.enabled).length,
        estimatedDuration: template.estimatedDuration,
      }
    });
  } catch (error) {
    console.error('Error executing scan template:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to execute scan template' },
      { status: 500 }
    );
  }
}

// Helper function to determine target type
function getTargetType(target: string): string {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(target)) return 'IP';
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(target)) return 'CIDR_RANGE';
  if (/^https?:\/\//.test(target)) return 'URL';
  return 'HOSTNAME';
}
