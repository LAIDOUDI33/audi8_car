/**
 * Ticket Creation API for Integrations
 * 
 * POST /api/integrations/[provider]/tickets - Create ticket(s) in external system
 * 
 * Creates Jira issues, ServiceNow incidents, or webhook payloads from vulnerabilities.
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { IntegrationProvider } from '@prisma/client';

interface RouteParams {
  params: Promise<{ provider: string }>;
}

// POST /api/integrations/[provider]/tickets - Create tickets
export async function POST(request: NextRequest, { params }: RouteParams) {
  let provider = 'unknown';
  try {
    const paramsData = await params;
    provider = paramsData.provider;
    const body = await request.json();
    const { vulnerabilityIds, customFields = {}, integrationId } = body;

    // Validate provider
    const validProviders = Object.values(IntegrationProvider);
    const upperProvider = provider.toUpperCase();
    
    if (!validProviders.includes(upperProvider as IntegrationProvider)) {
      return NextResponse.json(
        { success: false, error: `Invalid provider: ${provider}` },
        { status: 400 }
      );
    }

    if (!vulnerabilityIds || !Array.isArray(vulnerabilityIds) || vulnerabilityIds.length === 0) {
      return NextResponse.json(
        { success: false, error: 'vulnerabilityIds array is required' },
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
        where: { 
          provider: upperProvider as IntegrationProvider,
          isActive: true 
        }
      });
    }

    if (!integration) {
      return NextResponse.json(
        { success: false, error: `No active ${provider} integration configured` },
        { status: 404 }
      );
    }

    // Parse integration config
    let config;
    try {
      config = JSON.parse(integration.config);
    } catch (e) {
      return NextResponse.json(
        { success: false, error: 'Invalid integration configuration' },
        { status: 500 }
      );
    }

    // Fetch vulnerability data
    const vulnerabilities = await db.vulnerability.findMany({
      where: {
        id: { in: vulnerabilityIds }
      },
      include: {
        asset: true,
        scan: true
      } as any
    });

    if (vulnerabilities.length === 0) {
      return NextResponse.json(
        { success: false, error: 'No vulnerabilities found with provided IDs' },
        { status: 404 }
      );
    }

    // Create tickets based on provider
    const results = await createTickets(upperProvider, config, vulnerabilities, customFields);

    // Save tickets to database and update integration stats
    const savedTickets: Array<{
      id: string;
      externalId: string;
      externalUrl: string | null;
      title: string;
      status: string;
    }> = [];
    for (const result of results) {
      if (result.success && result.ticket) {
        const savedTicket = await db.ticket.create({
          data: {
            integrationId: integration.id,
            externalId: result.ticket.externalId,
            externalUrl: result.ticket.externalUrl,
            vulnerabilityId: result.vulnerabilityId,
            scanId: result.scanId,
            title: result.ticket.title,
            description: result.ticket.description,
            status: result.ticket.status || 'Open',
            priority: result.ticket.priority,
            severity: result.ticket.severity,
            syncStatus: 'synced',
            lastSyncedAt: new Date()
          }
        });
        savedTickets.push(savedTicket);
      }
    }

    // Update integration ticket count
    await db.integration.update({
      where: { id: integration.id },
      data: {
        ticketsCreated: { increment: savedTickets.length },
        lastSyncAt: new Date()
      }
    });

    const successfulTickets = results.filter(r => r.success);
    const failedTickets = results.filter(r => !r.success);

    return NextResponse.json({
      success: failedTickets.length === 0,
      message: `Created ${successfulTickets.length} of ${results.length} tickets`,
      data: {
        created: savedTickets.map(t => ({
          id: t.id,
          externalId: t.externalId,
          externalUrl: t.externalUrl,
          title: t.title,
          status: t.status
        })),
        summary: {
          total: results.length,
          successful: successfulTickets.length,
          failed: failedTickets.length
        }
      },
      errors: failedTickets.length > 0 ? failedTickets.map(f => ({
        vulnerabilityId: f.vulnerabilityId,
        error: f.error
      })) : undefined
    }, { status: failedTickets.length > 0 ? 207 : 201 });
  } catch (error) {
    console.error(`Error creating ${provider} tickets:`, error);
    return NextResponse.json(
      { 
        success: false, 
        error: 'Failed to create tickets',
        details: error instanceof Error ? error.message : 'Unknown error'
      },
      { status: 500 }
    );
  }
}

/**
 * Provider-specific ticket creation
 */
async function createTickets(
  provider: string,
  config: Record<string, unknown>,
  vulnerabilities: Array<Record<string, unknown> & { asset?: Record<string, unknown>; scan?: Record<string, unknown> }>,
  customFields: Record<string, unknown>
): Promise<Array<{
  success: boolean;
  vulnerabilityId: string;
  scanId?: string;
  ticket?: {
    externalId: string;
    externalUrl?: string;
    title: string;
    description: string;
    status: string;
    priority: string;
    severity?: string;
  };
  error?: string;
}>> {
  switch (provider) {
    case 'JIRA':
      return createJiraTickets(config, vulnerabilities, customFields);
    
    case 'SERVICENOW':
      return createServiceNowTickets(config, vulnerabilities, customFields);
    
    case 'GENERIC_WEBHOOK':
      return createWebhookTickets(config, vulnerabilities, customFields);
    
    default:
      return vulnerabilities.map(v => ({
        success: false,
        vulnerabilityId: v.id as string,
        scanId: v.scanId as string | undefined,
        error: `Ticket creation not implemented for ${provider}`
      }));
  }
}

/**
 * Generate professional ticket description from vulnerability data
 */
function generateTicketDescription(vuln: Record<string, unknown>): string {
  const cvssScore = vuln.cvssScore ?? 'N/A';
  const category = (vuln.category || 'General') as string;
  const cweId = vuln.cweId ? `CWE-${vuln.cweId}` : 'N/A';
  
  const asset = vuln.asset as Record<string, unknown> | undefined;
  const assetHost = asset?.hostname || asset?.ipAddress || 'Unknown';
  const assetIp = asset?.ipAddress || 'N/A';
  const location = asset?.location || 'N/A';

  return `## Security Vulnerability Report

**Source:** SECURITI Security Platform  
**ID:** ${vuln.id}  
**Date:** ${new Date().toISOString().split('T')[0]}  
**Severity:** ${vuln.severity}

### Vulnerability Details
- **Title:** ${vuln.title}
- **Severity:** ${vuln.severity} (CVSS: ${cvssScore})
- **Category:** ${category}
- **CWE:** ${cweId}

### Affected Asset
- **Host:** ${assetHost}
- **IP Address:** ${assetIp}
- **Location:** ${location}

### Description
${vuln.description || 'No description available.'}

${vuln.evidence ? `### Evidence\n\`\`\`\n${vuln.evidence}\n\`\`\`` : ''}

${vuln.remediation ? `### Remediation Steps\n${vuln.remediation}` : ''}

${vuln.references ? `### References\n${typeof vuln.references === 'string' ? vuln.references : JSON.stringify(vuln.references)}` : ''}

---
*Automatically generated by SECURITI Security Platform*`;
}

/**
 * Map severity to Jira/ServiceNow priority
 */
function mapPriority(severity: string | null | undefined): string {
  switch ((severity || '').toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'Highest';
    case 'MEDIUM':
      return 'High';
    case 'LOW':
      return 'Medium';
    case 'INFO':
    case 'INFORMATIONAL':
      return 'Low';
    default:
      return 'Medium';
  }
}

/**
 * Create Jira tickets using REST API v3
 */
async function createJiraTickets(
  config: Record<string, unknown>,
  vulnerabilities: Array<Record<string, unknown>>,
  customFields: Record<string, unknown>
): Promise<Array<{
  success: boolean;
  vulnerabilityId: string;
  scanId?: string;
  ticket?: { externalId: string; externalUrl?: string; title: string; description: string; status: string; priority: string; severity?: string; };
  error?: string;
}>> {
  const { url, email, apiToken, projectKey, issueType = 'Bug', defaultAssignee, labelPrefix = 'security-vuln-' } = config;

  if (!url || !email || !apiToken || !projectKey) {
    return vulnerabilities.map(v => ({
      success: false,
      vulnerabilityId: v.id as string,
      scanId: v.scanId as string | undefined,
      error: 'Jira configuration incomplete'
    }));
  }

  const baseUrl = String(url).replace(/\/+$/, '');
  const authHeader = `Basic ${Buffer.from(`${email}:${apiToken}`).toString('base64')}`;

  const results: Array<{
    success: boolean;
    vulnerabilityId: string;
    scanId?: string;
    ticket?: {
      externalId: string;
      externalUrl?: string;
      title: string;
      description: string;
      status: string;
      priority: string;
      severity?: string;
    };
    error?: string;
  }> = [];

  for (const vuln of vulnerabilities) {
    try {
      const description = generateTicketDescription(vuln);
      const priority = mapPriority(vuln.severity as string | undefined);
      
      // Build Jira issue payload
      const jiraPayload = {
        fields: {
          project: { key: String(projectKey) },
          summary: `[Security] ${vuln.title}`,
          description: {
            type: 'doc',
            version: 1,
            content: [
              {
                type: 'paragraph',
                content: [
                  { text: description.split('\n').join('\n'), type: 'text' }
                ]
              }
            ]
          },
          issuetype: { name: String(issueType) },
          priority: { name: priority },
          labels: [`${labelPrefix}${vuln.severity?.toString().toLowerCase() || 'unknown'}`],
          ...(defaultAssignee ? { assignee: { name: String(defaultAssignee) } } : {}),
          ...Object.entries(customFields).reduce((acc, [k, v]) => ({ ...acc, [k]: v }), {} as Record<string, any>)
        }
      };

      const response = await fetch(`${baseUrl}/rest/api/3/issue`, {
        method: 'POST',
        headers: {
          'Authorization': authHeader,
          'Content-Type': 'application/json',
          'Accept': 'application/json'
        },
        body: JSON.stringify(jiraPayload),
        signal: AbortSignal.timeout(30000)
      });

      if (response.ok) {
        const issueData = await response.json();
        results.push({
          success: true,
          vulnerabilityId: vuln.id as string,
          scanId: vuln.scanId as string | undefined,
          ticket: {
            externalId: issueData.key,
            externalUrl: `${baseUrl}/browse/${issueData.key}`,
            title: `[Security] ${vuln.title}`,
            description,
            status: 'Open',
            priority,
            severity: vuln.severity as string | undefined
          }
        });
      } else {
        const errorData = await response.json().catch(() => ({}));
        results.push({
          success: false,
          vulnerabilityId: vuln.id as string,
          scanId: vuln.scanId as string | undefined,
          error: errorData.errorMessages?.[0] || `Jira API error: ${response.status}`
        });
      }
    } catch (error) {
      results.push({
        success: false,
        vulnerabilityId: vuln.id as string,
        scanId: vuln.scanId as string | undefined,
        error: error instanceof Error ? error.message : 'Failed to create Jira issue'
      });
    }
  }

  return results;
}

/**
 * Create ServiceNow tickets/incidents
 */
async function createServiceNowTickets(
  config: Record<string, unknown>,
  vulnerabilities: Array<Record<string, unknown>>,
  customFields: Record<string, unknown>
): Promise<Array<{
  success: boolean;
  vulnerabilityId: string;
  scanId?: string;
  ticket?: { externalId: string; externalUrl?: string; title: string; description: string; status: string; priority: string; severity?: string; };
  error?: string;
}>> {
  const { instanceUrl, username, password, table = 'incident', assignmentGroup, cmdbCiLookup } = config;

  if (!instanceUrl || !username || !password) {
    return vulnerabilities.map(v => ({
      success: false,
      vulnerabilityId: v.id as string,
      scanId: v.scanId as string | undefined,
      error: 'ServiceNow configuration incomplete'
    }));
  }

  const baseUrl = String(instanceUrl).replace(/\/+$/, '');
  const authHeader = `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
  
  // Map severity to ServiceNow priority (1=Critical, 5=Low)
  function mapSNPriority(severity: string | null | undefined): number {
    switch ((severity || '').toUpperCase()) {
      case 'CRITICAL': return 1;
      case 'HIGH': return 2;
      case 'MEDIUM': return 3;
      case 'LOW': return 4;
      default: return 5;
    }
  }

  const results: Array<{
    success: boolean;
    vulnerabilityId: string;
    scanId?: string;
    ticket?: {
      externalId: string;
      externalUrl?: string;
      title: string;
      description: string;
      status: string;
      priority: string;
      severity?: string;
    };
    error?: string;
  }> = [];

  for (const vuln of vulnerabilities) {
    try {
      const description = generateTicketDescription(vuln);
      const snPriority = mapSNPriority(vuln.severity as string | undefined);
      
      // Build ServiceNow record payload
      const snPayload = {
        short_description: `[Security] ${vuln.title}`,
        description,
        priority: snPriority,
        severity: mapSNPriority(vuln.severity as string | undefined),
        impact: Math.max(1, snPriority - 1),
        urgency: snPriority,
        ...(assignmentGroup ? { assignment_group: String(assignmentGroup) } : {}),
        contact_type: 'Integration',
        ...Object.entries(customFields).reduce((acc, [k, v]) => ({ ...acc, [k]: v }), {} as Record<string, any>)
      };

      const response = await fetch(`${baseUrl}/api/now/table/${table}`, {
        method: 'POST',
        headers: {
          'Authorization': authHeader,
          'Content-Type': 'application/json',
          'Accept': 'application/json'
        },
        body: JSON.stringify(snPayload),
        signal: AbortSignal.timeout(30000)
      });

      if (response.ok) {
        const recordData = await response.json();
        const sys_id = recordData.result?.sys_id;
        results.push({
          success: true,
          vulnerabilityId: vuln.id as string,
          scanId: vuln.scanId as string | undefined,
          ticket: {
            externalId: sys_id,
            externalUrl: `${baseUrl}/${table}.do?sys_id=${sys_id}`,
            title: `[Security] ${vuln.title}`,
            description,
            status: 'New',
            priority: String(snPriority),
            severity: vuln.severity as string | undefined
          }
        });
      } else {
        const errorData = await response.json().catch(() => ({}));
        results.push({
          success: false,
          vulnerabilityId: vuln.id as string,
          scanId: vuln.scanId as string | undefined,
          error: errorData.error?.message || `ServiceNow API error: ${response.status}`
        });
      }
    } catch (error) {
      results.push({
        success: false,
        vulnerabilityId: vuln.id as string,
        scanId: vuln.scanId as string | undefined,
        error: error instanceof Error ? error.message : 'Failed to create ServiceNow record'
      });
    }
  }

  return results;
}

/**
 * Send webhook payloads for generic integrations
 */
async function createWebhookTickets(
  config: Record<string, unknown>,
  vulnerabilities: Array<Record<string, unknown>>,
  customFields: Record<string, unknown>
): Promise<Array<{
  success: boolean;
  vulnerabilityId: string;
  scanId?: string;
  ticket?: { externalId: string; externalUrl?: string; title: string; description: string; status: string; priority: string; severity?: string; };
  error?: string;
}>> {
  const { webhookUrl, authMethod, authToken, headers: customHeaders, payloadTemplate } = config;

  if (!webhookUrl) {
    return vulnerabilities.map(v => ({
      success: false,
      vulnerabilityId: v.id as string,
      scanId: v.scanId as string | undefined,
      error: 'Webhook URL not configured'
    }));
  }

  const results: Array<{
    success: boolean;
    vulnerabilityId: string;
    scanId?: string;
    ticket?: {
      externalId: string;
      externalUrl?: string;
      title: string;
      description: string;
      status: string;
      priority: string;
      severity?: string;
    };
    error?: string;
  }> = [];

  for (const vuln of vulnerabilities) {
    try {
      const description = generateTicketDescription(vuln);
      const priority = mapPriority(vuln.severity as string | undefined);
      
      // Build payload (use template or default structure)
      let payload: Record<string, unknown>;
      
      if (payloadTemplate) {
        // Replace template variables
        let templateStr = typeof payloadTemplate === 'string' 
          ? payloadTemplate 
          : JSON.stringify(payloadTemplate);
        
        templateStr = templateStr
          .replace(/\{\{title\}\}/g, String(vuln.title))
          .replace(/\{\{severity\}\}/g, String(vuln.severity))
          .replace(/\{\{description\}\}/g, String(vuln.description || ''))
          .replace(/\{\{cvssScore\}\}/g, String(vuln.cvssScore || 'N/A'))
          .replace(/\{\{vulnerabilityId\}\}/g, String(vuln.id))
          .replace(/\{\{date\}\}/g, new Date().toISOString())
          .replace(/\{\{priority\}\}/g, priority);
        
        try {
          payload = JSON.parse(templateStr);
        } catch {
          payload = { error: 'Invalid template', raw: templateStr };
        }
      } else {
        // Default payload structure
        payload = {
          event: 'vulnerability_ticket_created',
          timestamp: new Date().toISOString(),
          source: 'SECURITI Security Platform',
          ticket: {
            id: vuln.id,
            title: `[Security] ${vuln.title}`,
            description,
            severity: vuln.severity,
            cvssScore: vuln.cvssScore,
            priority,
            status: 'Open'
          },
          asset: vuln.asset,
          ...customFields
        };
      }

      // Build headers
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        ...(customHeaders as Record<string, string>)
      };

      // Add authentication
      switch (authMethod) {
        case 'bearer':
          if (authToken) headers['Authorization'] = `Bearer ${authToken}`;
          break;
        case 'basic':
          if (authToken) headers['Authorization'] = `Basic ${Buffer.from(String(authToken)).toString('base64')}`;
          break;
      }

      const response = await fetch(String(webhookUrl), {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(15000)
      });

      if (response.ok || response.status === 202) {
        results.push({
          success: true,
          vulnerabilityId: vuln.id as string,
          scanId: vuln.scanId as string | undefined,
          ticket: {
            externalId: `webhook_${Date.now()}_${(vuln.id as string)?.slice(0, 8)}`,
            title: `[Security] ${vuln.title}`,
            description,
            status: 'Delivered',
            priority,
            severity: vuln.severity as string | undefined
          }
        });
      } else {
        results.push({
          success: false,
          vulnerabilityId: vuln.id as string,
          scanId: vuln.scanId as string | undefined,
          error: `Webhook returned status ${response.status}`
        });
      }
    } catch (error) {
      results.push({
        success: false,
        vulnerabilityId: vuln.id as string,
        scanId: vuln.scanId as string | undefined,
        error: error instanceof Error ? error.message : 'Webhook delivery failed'
      });
    }
  }

  return results;
}
