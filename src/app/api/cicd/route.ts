/**
 * CI/CD Pipeline Integration API Routes
 * 
 * Provides endpoints for:
 * - POST /api/cicd/webhook - Receive webhook from CI/CD systems
 * - GET /api/cicd/config - Get CI/CD configuration
 * - POST /api/cicd/config - Save CI/CD configuration
 * - GET /api/cicd/status - Get recent CI/CD run status
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import crypto from 'crypto';

// ============================================================================
// GET /api/cicd/config - Get all CI/CD configurations
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const provider = searchParams.get('provider');
    const activeOnly = searchParams.get('active') === 'true';
    
    const where: any = {};
    if (provider) {
      where.provider = provider.toUpperCase();
    }
    if (activeOnly) {
      where.isActive = true;
    }
    
    const integrations = await db.cicdIntegration.findMany({
      where,
      include: {
        runs: {
          orderBy: { startedAt: 'desc' },
          take: 5,
        },
      },
      orderBy: { createdAt: 'desc' },
    });
    
    // Generate webhook URLs for each integration
    const integrationsWithUrls = integrations.map(integration => ({
      ...integration,
      webhookUrl: `${request.nextUrl.origin}/api/cicd/webhook?integration=${integration.id}`,
      badgeUrl: `${request.nextUrl.origin}/api/cicd/badge/${integration.id}`,
    }));
    
    return NextResponse.json({
      success: true,
      integrations: integrationsWithUrls,
      count: integrationsWithUrls.length,
    });
  } catch (error) {
    console.error('Error fetching CI/CD configurations:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch CI/CD configurations' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/cicd/config - Create or update CI/CD configuration
// ============================================================================

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const {
      id, // Optional: if provided, update existing
      name,
      provider,
      projectId,
      webhookSecret,
      config,
      failThreshold,
      sarifOutput,
      uploadToDashboard,
      badgeEnabled,
      isActive,
    } = body;

    // Validation
    if (!name || !provider) {
      return NextResponse.json(
        { success: false, error: 'Missing required fields: name, provider' },
        { status: 400 }
      );
    }

    // Validate provider enum
    const validProviders = ['GITHUB_ACTIONS', 'GITLAB_CI', 'JENKINS', 'AZURE_DEVOPS', 'GENERIC'];
    if (!validProviders.includes(provider.toUpperCase())) {
      return NextResponse.json(
        { success: false, error: `Invalid provider. Must be one of: ${validProviders.join(', ')}` },
        { status: 400 }
      );
    }

    // If ID provided, update existing integration
    if (id) {
      const existingIntegration = await db.cicdIntegration.findUnique({
        where: { id },
      });

      if (!existingIntegration) {
        return NextResponse.json(
          { success: false, error: 'CI/CD integration not found' },
          { status: 404 }
        );
      }

      const updatedIntegration = await db.cicdIntegration.update({
        where: { id },
        data: {
          name: name.trim(),
          provider: provider.toUpperCase(),
          projectId: projectId?.trim() || null,
          webhookSecret: webhookSecret || null,
          config: config ? JSON.stringify(config) : '{}',
          failThreshold: failThreshold || 'HIGH',
          sarifOutput: sarifOutput || false,
          uploadToDashboard: uploadToDashboard !== false,
          badgeEnabled: badgeEnabled !== false,
          isActive: isActive !== false,
        },
      });

      return NextResponse.json({
        success: true,
        integration: updatedIntegration,
        message: 'CI/CD configuration updated successfully',
      });
    }

    // Create new integration
    const integration = await db.cicdIntegration.create({
      data: {
        name: name.trim(),
        provider: provider.toUpperCase(),
        projectId: projectId?.trim() || null,
        webhookSecret: webhookSecret || null,
        config: config ? JSON.stringify(config) : '{}',
        failThreshold: failThreshold || 'HIGH',
        sarifOutput: sarifOutput || false,
        uploadToDashboard: uploadToDashboard !== false,
        badgeEnabled: badgeEnabled !== false,
        isActive: isActive !== false,
      },
    });

    return NextResponse.json({
      success: true,
      integration,
      message: 'CI/CD configuration created successfully',
    }, { status: 201 });
  } catch (error) {
    console.error('Error saving CI/CD configuration:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to save CI/CD configuration' },
      { status: 500 }
    );
  }
}

// ============================================================================
// PUT /api/cicd/config - Update CI/CD configuration (alias for POST with id)
// ============================================================================

export async function PUT(request: NextRequest) {
  return POST(request);
}

// ============================================================================
// DELETE /api/cicd/config - Delete CI/CD configuration
// ============================================================================

export async function DELETE(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const id = searchParams.get('id');

    if (!id) {
      return NextResponse.json(
        { success: false, error: 'Missing required parameter: id' },
        { status: 400 }
      );
    }

    const existingIntegration = await db.cicdIntegration.findUnique({
      where: { id },
    });

    if (!existingIntegration) {
      return NextResponse.json(
        { success: false, error: 'CI/CD integration not found' },
        { status: 404 }
      );
    }

    // Delete associated runs first
    await db.cicdRun.deleteMany({
      where: { integrationId: id },
    });

    await db.cicdIntegration.delete({
      where: { id },
    });

    return NextResponse.json({
      success: true,
      message: 'CI/CD configuration deleted successfully',
    });
  } catch (error) {
    console.error('Error deleting CI/CD configuration:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to delete CI/CD configuration' },
      { status: 500 }
    );
  }
}
