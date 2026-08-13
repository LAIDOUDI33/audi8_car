/**
 * Scan Templates API - Duplicate Route
 * Handles duplicating existing templates
 * 
 * POST /api/scan-templates/[id]/duplicate - Duplicate a template
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// POST /api/scan-templates/[id]/duplicate - Duplicate a template
// ============================================================================

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const body = await request.json();
    const newName = body?.name;

    let sourceTemplate: any;

    // Check if it's a built-in template (we need to handle this differently)
    if (id.startsWith('builtin-')) {
      // For built-in templates, we need to fetch from the list endpoint or hardcode
      // For simplicity, redirect to get the template first
      const response = await fetch(`${process.env.NEXT_PUBLIC_BASE_URL || ''}/api/scan-templates/${id}`);
      if (!response.ok) {
        return NextResponse.json(
          { success: false, error: 'Source template not found' },
          { status: 404 }
        );
      }
      const result = await response.json();
      sourceTemplate = result.data;
    } else {
      // Fetch custom template from database
      sourceTemplate = await db.scanTemplate.findUnique({
        where: { id }
      });

      if (!sourceTemplate) {
        return NextResponse.json(
          { success: false, error: 'Source template not found' },
          { status: 404 }
        );
      }
    }

    // Parse tools array
    const tools = typeof sourceTemplate.tools === 'string' 
      ? JSON.parse(sourceTemplate.tools) 
      : sourceTemplate.tools;

    // Create duplicated template
    const duplicatedTemplate = await db.scanTemplate.create({
      data: {
        name: newName ? `${newName.trim()}` : `${sourceTemplate.name} (Copy)`,
        description: sourceTemplate.description,
        category: sourceTemplate.category || 'CUSTOM',
        icon: sourceTemplate.icon,
        isBuiltIn: false, // Duplicates are always custom
        isActive: true,
        tools: typeof tools === 'string' ? tools : JSON.stringify(tools),
        executionOrder: sourceTemplate.executionOrder || null,
        globalSettings: sourceTemplate.globalSettings || null,
        estimatedDuration: sourceTemplate.estimatedDuration,
        severityFocus: sourceTemplate.severityFocus,
        tags: sourceTemplate.tags || null,
        usageCount: 0,
      }
    });

    // Increment usage count on source if it's a custom template
    if (!id.startsWith('builtin-')) {
      await db.scanTemplate.update({
        where: { id },
        data: { usageCount: { increment: 1 } }
      });
    }

    return NextResponse.json({
      success: true,
      data: duplicatedTemplate,
      message: 'Template duplicated successfully'
    });
  } catch (error) {
    console.error('Error duplicating scan template:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to duplicate scan template' },
      { status: 500 }
    );
  }
}
