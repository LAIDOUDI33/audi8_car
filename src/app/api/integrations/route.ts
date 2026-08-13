/**
 * Integrations API - List and Create integrations
 * 
 * GET /api/integrations - List all configured integrations
 * POST /api/integrations - Create a new integration
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { IntegrationProvider } from '@prisma/client';

// GET /api/integrations - List all configured integrations
export async function GET() {
  try {
    const integrations = await db.integration.findMany({
      include: {
        tickets: {
          take: 5,
          orderBy: { createdAt: 'desc' }
        },
        _count: {
          select: { tickets: true }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    return NextResponse.json({
      success: true,
      data: integrations,
      count: integrations.length
    });
  } catch (error) {
    console.error('Error fetching integrations:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch integrations' },
      { status: 500 }
    );
  }
}

// POST /api/integrations - Create a new integration
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { provider, name, config, syncEnabled = false } = body;

    // Validate required fields
    if (!provider || !name || !config) {
      return NextResponse.json(
        { success: false, error: 'Missing required fields: provider, name, config' },
        { status: 400 }
      );
    }

    // Validate provider enum value
    const validProviders = Object.values(IntegrationProvider);
    if (!validProviders.includes(provider as IntegrationProvider)) {
      return NextResponse.json(
        { 
          success: false, 
          error: `Invalid provider. Must be one of: ${validProviders.join(', ')}` 
        },
        { status: 400 }
      );
    }

    // Provider-specific validation
    let parsedConfig;
    try {
      parsedConfig = typeof config === 'string' ? JSON.parse(config) : config;
    } catch (e) {
      return NextResponse.json(
        { success: false, error: 'Invalid JSON in config field' },
        { status: 400 }
      );
    }

    // Validate required fields based on provider
    const validationError = validateProviderConfig(provider, parsedConfig);
    if (validationError) {
      return NextResponse.json(
        { success: false, error: validationError },
        { status: 400 }
      );
    }

    // Create integration
    const integration = await db.integration.create({
      data: {
        provider,
        name,
        config: JSON.stringify(parsedConfig),
        syncEnabled
      }
    });

    return NextResponse.json({
      success: true,
      data: integration
    }, { status: 201 });
  } catch (error) {
    console.error('Error creating integration:', error);
    
    // Handle unique constraint violations
    if (error instanceof Error && error.message.includes('Unique')) {
      return NextResponse.json(
        { success: false, error: 'An integration with this configuration already exists' },
        { status: 409 }
      );
    }

    return NextResponse.json(
      { success: false, error: 'Failed to create integration' },
      { status: 500 }
    );
  }
}

// Provider-specific configuration validation
function validateProviderConfig(provider: string, config: Record<string, unknown>): string | null {
  switch (provider) {
    case 'JIRA':
      if (!config.url) return 'Jira URL is required';
      if (!config.email) return 'Jira email is required';
      if (!config.apiToken) return 'Jira API token is required';
      if (!config.projectKey) return 'Project key is required';
      break;

    case 'SERVICENOW':
      if (!config.instanceUrl) return 'Instance URL is required';
      if (!config.username) return 'Username is required';
      if (!config.password) return 'Password/OAuth token is required';
      break;

    case 'GENERIC_WEBHOOK':
      if (!config.webhookUrl) return 'Webhook URL is required';
      break;

    case 'SLACK':
    case 'TEAMS':
    case 'DISCORD':
      if (!config.webhookUrl) return 'Webhook URL is required';
      break;

    default:
      return null;
  }
  
  return null;
}
