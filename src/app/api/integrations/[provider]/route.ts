/**
 * Provider-specific Integration API
 * 
 * GET /api/integrations/[provider] - Get integration config for specific provider
 * PUT /api/integrations/[provider] - Update integration config
 * DELETE /api/integrations/[provider] - Remove integration config
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { IntegrationProvider } from '@prisma/client';

interface RouteParams {
  params: Promise<{ provider: string }>;
}

// GET /api/integrations/[provider] - Get integration by provider
export async function GET(request: NextRequest, { params }: RouteParams) {
  let provider: string = 'unknown';
  try {
    const resolvedParams = await params;
    provider = resolvedParams.provider;
    
    // Validate provider
    const validProviders = Object.values(IntegrationProvider);
    const upperProvider = provider.toUpperCase();
    
    if (!validProviders.includes(upperProvider as IntegrationProvider)) {
      return NextResponse.json(
        { success: false, error: `Invalid provider: ${provider}` },
        { status: 400 }
      );
    }

    // Find integrations for this provider (can have multiple)
    const integrations = await db.integration.findMany({
      where: {
        provider: upperProvider as IntegrationProvider
      },
      include: {
        tickets: {
          orderBy: { createdAt: 'desc' },
          take: 20
        },
        _count: {
          select: { tickets: true }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    if (integrations.length === 0) {
      return NextResponse.json({
        success: true,
        data: null,
        message: `No ${provider} integrations configured`
      });
    }

    // Return first one as primary, or all if multiple
    const primary = integrations[0];
    
    return NextResponse.json({
      success: true,
      data: primary,
      all: integrations.length > 1 ? integrations : undefined
    });
  } catch (error) {
    console.error(`Error fetching ${provider ?? 'unknown'} integration:`, error);
    return NextResponse.json(
      { success: false, error: `Failed to fetch ${provider ?? 'unknown'} integration` },
      { status: 500 }
    );
  }
}

// PUT /api/integrations/[provider] - Update integration config
export async function PUT(request: NextRequest, { params }: RouteParams) {
  let provider: string = 'unknown';
  try {
    const resolvedParams = await params;
    provider = resolvedParams.provider;
    const body = await request.json();
    const { id, name, config, isActive, syncEnabled } = body;

    // Validate provider
    const validProviders = Object.values(IntegrationProvider);
    const upperProvider = provider.toUpperCase();
    
    if (!validProviders.includes(upperProvider as IntegrationProvider)) {
      return NextResponse.json(
        { success: false, error: `Invalid provider: ${provider}` },
        { status: 400 }
      );
    }

    // Find existing integration
    let integration;
    if (id) {
      integration = await db.integration.findUnique({ where: { id } });
    } else {
      // Get first integration for this provider
      integration = await db.integration.findFirst({
        where: { provider: upperProvider as IntegrationProvider }
      });
    }

    if (!integration) {
      return NextResponse.json(
        { success: false, error: `No ${provider} integration found to update` },
        { status: 404 }
      );
    }

    // Prepare update data
    const updateData: Record<string, unknown> = {};
    if (name !== undefined) updateData.name = name;
    if (isActive !== undefined) updateData.isActive = isActive;
    if (syncEnabled !== undefined) updateData.syncEnabled = syncEnabled;
    if (config !== undefined) {
      const parsedConfig = typeof config === 'string' ? config : JSON.stringify(config);
      updateData.config = parsedConfig;
    }

    // Update integration
    const updatedIntegration = await db.integration.update({
      where: { id: integration.id },
      data: updateData,
      include: {
        _count: {
          select: { tickets: true }
        }
      }
    });

    return NextResponse.json({
      success: true,
      data: updatedIntegration
    });
  } catch (error) {
    console.error(`Error updating ${provider ?? 'unknown'} integration:`, error);
    return NextResponse.json(
      { success: false, error: `Failed to update ${provider ?? 'unknown'} integration` },
      { status: 500 }
    );
  }
}

// DELETE /api/integrations/[provider] - Remove integration
export async function DELETE(request: NextRequest, { params }: RouteParams) {
  let provider: string = 'unknown';
  try {
    const resolvedParams = await params;
    provider = resolvedParams.provider;
    const { searchParams } = new URL(request.url);
    const id = searchParams.get('id');

    // Validate provider
    const validProviders = Object.values(IntegrationProvider);
    const upperProvider = provider.toUpperCase();
    
    if (!validProviders.includes(upperProvider as IntegrationProvider)) {
      return NextResponse.json(
        { success: false, error: `Invalid provider: ${provider}` },
        { status: 400 }
      );
    }

    // Find and delete integration
    let integration;
    if (id) {
      integration = await db.integration.findUnique({ where: { id } });
    } else {
      integration = await db.integration.findFirst({
        where: { provider: upperProvider as IntegrationProvider }
      });
    }

    if (!integration) {
      return NextResponse.json(
        { success: false, error: `No ${provider} integration found` },
        { status: 404 }
      );
    }

    // Delete associated tickets first
    await db.ticket.deleteMany({
      where: { integrationId: integration.id }
    });

    // Delete integration
    await db.integration.delete({
      where: { id: integration.id }
    });

    return NextResponse.json({
      success: true,
      message: `${provider} integration deleted successfully`
    });
  } catch (error) {
    console.error(`Error deleting ${provider ?? 'unknown'} integration:`, error);
    return NextResponse.json(
      { success: false, error: `Failed to delete ${provider ?? 'unknown'} integration` },
      { status: 500 }
    );
  }
}
