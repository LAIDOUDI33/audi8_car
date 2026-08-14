/**
 * Ticket Sync API for Integrations
 * 
 * POST /api/integrations/[provider]/sync - Sync ticket statuses from external system
 * 
 * Fetches current status of tickets from Jira, ServiceNow, etc.
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { IntegrationProvider } from '@prisma/client';

interface RouteParams {
  params: Promise<{ provider: string }>;
}

// POST /api/integrations/[provider]/sync - Sync ticket statuses
export async function POST(request: NextRequest, { params }: RouteParams) {
  let provider: string = 'unknown';
  try {
    const resolvedParams = await params;
    provider = resolvedParams.provider;
    const body = await request.json();
    const { integrationId, ticketIds } = body;

    // Validate provider
    const validProviders = Object.values(IntegrationProvider);
    const upperProvider = provider.toUpperCase();
    
    if (!validProviders.includes(upperProvider as IntegrationProvider)) {
      return NextResponse.json(
        { success: false, error: `Invalid provider: ${provider}` },
        { status: 400 }
      );
    }

    // Get integration configuration
    let integration;
    if (integrationId) {
      integration = await db.integration.findUnique({
        where: { id: integrationId }
      });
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

    // Parse config
    let config;
    try {
      config = JSON.parse(integration.config);
    } catch (e) {
      return NextResponse.json(
        { success: false, error: 'Invalid integration configuration' },
        { status: 500 }
      );
    }

    // Get tickets to sync
    let tickets;
    if (ticketIds && Array.isArray(ticketIds) && ticketIds.length > 0) {
      tickets = await db.ticket.findMany({
        where: {
          id: { in: ticketIds },
          integrationId: integration.id
        }
      });
    } else {
      tickets = await db.ticket.findMany({
        where: {
          integrationId: integration.id,
          status: { notIn: ['Closed', 'Resolved', 'Completed'] }
        },
        take: 50
      });
    }

    if (tickets.length === 0) {
      return NextResponse.json({
        success: true,
        message: 'No tickets to sync',
        data: { synced: 0, skipped: 0 }
      });
    }

    // Perform sync based on provider
    const syncResults = await performSync(upperProvider, config, tickets);

    // Update tickets with new status
    let syncedCount = 0;
    let errorCount = 0;

    for (const result of syncResults) {
      if (result.success && result.status) {
        await db.ticket.update({
          where: { id: result.ticketId },
          data: {
            status: result.status,
            lastSyncedAt: new Date(),
            syncStatus: 'synced'
          }
        });
        syncedCount++;
      } else if (!result.success) {
        await db.ticket.update({
          where: { id: result.ticketId },
          data: {
            syncStatus: 'error'
          }
        });
        errorCount++;
      }
    }

    // Update integration metadata
    await db.integration.update({
      where: { id: integration.id },
      data: {
        lastSyncAt: new Date(),
        syncError: errorCount > 0 ? `${errorCount} tickets failed to sync` : null
      }
    });

    return NextResponse.json({
      success: errorCount === 0,
      message: `Synced ${syncedCount} tickets${errorCount > 0 ? `, ${errorCount} errors` : ''}`,
      data: {
        synced: syncedCount,
        errors: errorCount,
        total: tickets.length,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    console.error(`Error syncing ${provider ?? 'unknown'} tickets:`, error);
    return NextResponse.json(
      { 
        success: false, 
        error: 'Failed to sync tickets',
        details: error instanceof Error ? error.message : 'Unknown error'
      },
      { status: 500 }
    );
  }
}

/**
 * Provider-specific sync implementation
 */
async function performSync(
  provider: string,
  config: Record<string, unknown>,
  tickets: Array<{ id: string; externalId: string }>
): Promise<Array<{
  ticketId: string;
  success: boolean;
  status?: string;
  error?: string;
}>> {
  switch (provider) {
    case 'JIRA':
      return syncJiraTickets(config, tickets);
    
    case 'SERVICENOW':
      return syncServiceNowTickets(config, tickets);
    
    default:
      // For webhooks and other providers, mark as synced (no status to fetch)
      return tickets.map(t => ({
        ticketId: t.id,
        success: true,
        status: t.externalId.startsWith('webhook_') ? 'Delivered' : undefined
      }));
  }
}

/**
 * Sync Jira ticket statuses
 */
async function syncJiraTickets(
  config: Record<string, unknown>,
  tickets: Array<{ id: string; externalId: string }>
): Promise<Array<{
  ticketId: string;
  success: boolean;
  status?: string;
  error?: string;
}>> {
  const { url, email, apiToken } = config;

  if (!url || !email || !apiToken) {
    return tickets.map(t => ({
      ticketId: t.id,
      success: false,
      error: 'Jira configuration incomplete'
    }));
  }

  const baseUrl = String(url).replace(/\/+$/, '');
  const authHeader = `Basic ${Buffer.from(`${email}:${apiToken}`).toString('base64')}`;

  const results: Array<{
    ticketId: string;
    success: boolean;
    status?: string;
    error?: string;
  }> = [];

  for (const ticket of tickets) {
    try {
      const response = await fetch(`${baseUrl}/rest/api/3/issue/${ticket.externalId}?fields=status`, {
        method: 'GET',
        headers: {
          'Authorization': authHeader,
          'Accept': 'application/json'
        },
        signal: AbortSignal.timeout(10000)
      });

      if (response.ok) {
        const data = await response.json();
        const jiraStatus = data.fields?.status?.name || 'Unknown';
        
        // Map Jira status to our standard statuses
        let mappedStatus = jiraStatus;
        if (['To Do', 'Open'].includes(jiraStatus)) mappedStatus = 'Open';
        else if (['In Progress', 'Done'].includes(jiraStatus)) mappedStatus = jiraStatus === 'In Progress' ? 'In Progress' : 'Resolved';
        else if (['Closed', 'Resolved'].includes(jiraStatus)) mappedStatus = jiraStatus;

        results.push({
          ticketId: ticket.id,
          success: true,
          status: mappedStatus
        });
      } else {
        results.push({
          ticketId: ticket.id,
          success: false,
          error: `Jira API error: ${response.status}`
        });
      }
    } catch (error) {
      results.push({
        ticketId: ticket.id,
        success: false,
        error: error instanceof Error ? error.message : 'Sync failed'
      });
    }
  }

  return results;
}

/**
 * Sync ServiceNow ticket statuses
 */
async function syncServiceNowTickets(
  config: Record<string, unknown>,
  tickets: Array<{ id: string; externalId: string }>
): Promise<Array<{
  ticketId: string;
  success: boolean;
  status?: string;
  error?: string;
}>> {
  const { instanceUrl, username, password, table = 'incident' } = config;

  if (!instanceUrl || !username || !password) {
    return tickets.map(t => ({
      ticketId: t.id,
      success: false,
      error: 'ServiceNow configuration incomplete'
    }));
  }

  const baseUrl = String(instanceUrl).replace(/\/+$/, '');
  const authHeader = `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;

  const results: Array<{
    ticketId: string;
    success: boolean;
    status?: string;
    error?: string;
  }> = [];

  for (const ticket of tickets) {
    try {
      const response = await fetch(
        `${baseUrl}/api/now/table/${table}/${ticket.externalId}?sysparm_fields=state,status`,
        {
          method: 'GET',
          headers: {
            'Authorization': authHeader,
            'Accept': 'application/json'
          },
          signal: AbortSignal.timeout(10000)
        }
      );

      if (response.ok) {
        const data = await response.json();
        const snState = data.result?.state;
        const snStatus = data.result?.status;

        // Map ServiceNow state to standard status
        let mappedStatus = 'Unknown';
        if (snState === 1) mappedStatus = 'New';
        else if (snState === 2) mappedStatus = 'In Progress';
        else if (snState === 3) mappedStatus = 'On Hold';
        else if (snState === 4) mappedStatus = 'Resolved';
        else if (snState === 5) mappedStatus = 'Resolved';
        else if (snState === 6) mappedStatus = 'Closed';
        else if (snStatus) mappedStatus = snStatus;

        results.push({
          ticketId: ticket.id,
          success: true,
          status: mappedStatus
        });
      } else {
        results.push({
          ticketId: ticket.id,
          success: false,
          error: `ServiceNow API error: ${response.status}`
        });
      }
    } catch (error) {
      results.push({
        ticketId: ticket.id,
        success: false,
        error: error instanceof Error ? error.message : 'Sync failed'
      });
    }
  }

  return results;
}
