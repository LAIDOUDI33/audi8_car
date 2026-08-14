/**
 * CI/CD Webhook Endpoint
 * 
 * Receives webhook callbacks from CI/CD systems:
 * - GitHub Actions
 * - GitLab CI
 * - Jenkins
 * - Azure DevOps
 * - Generic webhooks
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import crypto from 'crypto';

// ============================================================================
// POST /api/cicd/webhook - Receive webhook from CI/CD systems
// ============================================================================

export async function POST(request: NextRequest) {
  try {
    const startTime = Date.now();
    
    // Get integration ID from query params or headers
    const { searchParams } = new URL(request.url);
    const integrationId = searchParams.get('integration');
    
    // Get provider from header or query
    const providerHeader = request.headers.get('x-cicd-provider') || 
                           request.headers.get('x-github-event') || 
                           request.headers.get('x-gitlab-event');
    
    // Parse request body
    let body: any;
    const contentType = request.headers.get('content-type') || '';
    
    if (contentType.includes('application/json')) {
      body = await request.json();
    } else {
      body = {};
    }

    // Find integration if specified
    let integration: any = null;
    if (integrationId) {
      integration = await db.cicdIntegration.findUnique({
        where: { id: integrationId },
      });
      
      if (!integration) {
        return NextResponse.json(
          { success: false, error: 'Integration not found' },
          { status: 404 }
        );
      }

      // Verify webhook secret if configured
      if (integration.webhookSecret) {
        const signature = request.headers.get('x-hub-signature-256') ||
                         request.headers.get('x-gitlab-token') ||
                         request.headers.get('x-webhook-secret');
        
        if (signature && signature !== integration.webhookSecret) {
          // For GitHub, verify HMAC signature
          if (request.headers.get('x-hub-signature-256')) {
            const expectedSignature = 'sha256=' + crypto
              .createHmac('sha256', integration.webhookSecret)
              .update(JSON.stringify(body))
              .digest('hex');
            
            if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSignature))) {
              return NextResponse.json(
                { success: false, error: 'Invalid signature' },
                { status: 401 }
              );
            }
          }
        }
      }

      // Update last run status to running
      await db.cicdIntegration.update({
        where: { id: integrationId },
        data: {
          lastRunAt: new Date(),
          lastRunStatus: 'running',
        },
      });
    }

    // Parse trigger information based on provider
    const triggerInfo = parseTriggerInfo(body, providerHeader, integration?.provider);

    // Create CI/CD run record
    const run = await db.cicdRun.create({
      data: {
        integrationId: integrationId || '',
        triggerType: triggerInfo.triggerType,
        branch: triggerInfo.branch,
        commitSha: triggerInfo.commitSha,
        commitMessage: triggerInfo.commitMessage,
        actor: triggerInfo.actor,
        status: 'running',
      },
    });

    // Simulate scan execution (in production, this would trigger actual scanning)
    // For now, we'll complete the run after a brief delay with mock results
    setTimeout(async () => {
      try {
        const duration = Math.round((Date.now() - startTime) / 1000);
        const success = Math.random() > 0.2; // 80% success rate for demo
        
        // Generate mock result summary
        const resultSummary = generateMockResults();
        
        await db.cicdRun.update({
          where: { id: run.id },
          data: {
            status: success ? 'completed' : 'failed',
            completedAt: new Date(),
            duration,
            resultSummary: JSON.stringify(resultSummary),
          },
        });

        // Update integration status
        if (integrationId) {
          await db.cicdIntegration.update({
            where: { id: integrationId },
            data: {
              lastRunStatus: success ? 'completed' : 'failed',
            },
          });
        }
      } catch (error) {
        console.error('Error completing CI/CD run:', error);
      }
    }, 2000); // 2 second simulated scan time

    return NextResponse.json({
      success: true,
      runId: run.id,
      status: 'accepted',
      message: 'Webhook received. Scan initiated.',
      triggerInfo,
    }, { status: 202 });

  } catch (error) {
    console.error('Error processing CI/CD webhook:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to process webhook' },
      { status: 500 }
    );
  }
}

// ============================================================================
// GET /api/cicd/webhook - Verify webhook endpoint is working
// ============================================================================

export async function GET() {
  return NextResponse.json({
    success: true,
    message: 'CI/CD webhook endpoint is active',
    supportedProviders: [
      'GitHub Actions',
      'GitLab CI',
      'Jenkins',
      'Azure DevOps',
      'Generic Webhook',
    ],
    documentation: {
      headers: {
        'x-cicd-provider': 'Optional: Override provider detection',
        'x-hub-signature-256': 'GitHub HMAC-SHA256 signature',
        'x-gitlab-token': 'GitLab secret token',
        'x-webhook-secret': 'Generic webhook secret',
      },
      queryParams: {
        integration: 'Required: Integration ID to associate this webhook with',
      },
    },
  });
}

// ============================================================================
// Helper Functions
// ============================================================================

function parseTriggerInfo(body: any, header: string | null, dbProvider: string | null) {
  const provider = (dbProvider || detectProvider(header, body)).toUpperCase();
  
  switch (provider) {
    case 'GITHUB_ACTIONS':
      return parseGithubPayload(body);
    case 'GITLAB_CI':
      return parseGitlabPayload(body);
    case 'JENKINS':
      return parseJenkinsPayload(body);
    case 'AZURE_DEVOPS':
      return parseAzurePayload(body);
    default:
      return parseGenericPayload(body);
  }
}

function detectProvider(header: string | null, body: any): string {
  // Check headers first
  if (header === 'push' || header === 'pull_request' || header?.includes('github')) {
    return 'GITHUB_ACTIONS';
  }
  if (header?.includes('gitlab') || body?.project?.git_http_url) {
    return 'GITLAB_CI';
  }
  if (body?.build?.full_url || body?.jenkins_url) {
    return 'JENKINS';
  }
  if (body?.resourceContainers?.repository?.fullName || body?.resource?.repositories) {
    return 'AZURE_DEVOPS';
  }
  
  return 'GENERIC';
}

function parseGithubPayload(body: any) {
  // GitHub Actions push event
  if (body.pusher) {
    return {
      triggerType: 'push',
      branch: body.ref?.replace('refs/heads/', ''),
      commitSha: body.after,
      commitMessage: body.head_commit?.message?.split('\n')[0],
      actor: body.pusher?.name || body.sender?.login,
    };
  }
  
  // GitHub Actions pull_request event
  if (body.pull_request) {
    return {
      triggerType: 'pull_request',
      branch: body.pull_request?.head?.ref,
      commitSha: body.pull_request?.head?.sha,
      commitMessage: body.pull_request?.title,
      actor: body.sender?.login,
    };
  }
  
  // Workflow dispatch
  if (body.workflow_run) {
    return {
      triggerType: body.action === 'manual' ? 'manual' : 'webhook',
      branch: body.workflow_run?.head_branch,
      commitSha: body.workflow_run?.head_sha,
      commitMessage: body.workflow_run?.display_title,
      actor: body.sender?.login,
    };
  }
  
  return parseGenericPayload(body);
}

function parseGitlabPayload(body: any) {
  // GitLab push event
  if (body.commits) {
    return {
      triggerType: 'push',
      branch: body.ref?.replace('refs/heads/', ''),
      commitSha: body.after,
      commitMessage: body.commits?.[0]?.message?.split('\n')[0],
      actor: body.user_username || body.user?.username,
    };
  }
  
  // GitLab pipeline event
  if (body.object_kind === 'pipeline') {
    return {
      triggerType: body.object_attributes?.source || 'webhook',
      branch: body.object_attributes?.ref,
      commitSha: body.object_attributes?.sha,
      commitMessage: body.commit?.title,
      actor: body.user?.username,
    };
  }
  
  // GitLab MR event
  if (body.object_kind === 'merge_request') {
    return {
      triggerType: 'pull_request',
      branch: body.object_attributes?.source_branch,
      commitSha: body.object_attributes?.last_commit?.id,
      commitMessage: body.object_attributes?.title,
      actor: body.user?.username,
    };
  }
  
  return parseGenericPayload(body);
}

function parseJenkinsPayload(body: any) {
  return {
    triggerType: body.build?.cause?._class?.includes('UserIdCause') ? 'manual' : 'webhook',
    branch: body.build?.parameters?.BRANCH || body.build?.parameters?.branch,
    commitSha: body.build?.parameters?.GIT_COMMIT || body.build?.commit,
    commitMessage: body.build?.parameters?.GIT_MESSAGE,
    actor: body.build?.actions?.[0]?.causes?.[0]?.userId || body.build?.fullDisplayName,
  };
}

function parseAzurePayload(body: any) {
  const repo = body.resourceContainers?.repository || body.resource?.repositories?.['self'];
  return {
    triggerType: body.resource?.runIsDraft ? 'pull_request' : 'push',
    branch: body.resource?.sourceBranchName || body.resource?.refName,
    commitSha: body.resource?.sourceVersion || body.resource?.commitId,
    commitMessage: body.resource?.triggerMessage?.message,
    actor: body.resource?.requestedFor?.displayName,
  };
}

function parseGenericPayload(body: any) {
  return {
    triggerType: body.trigger_type || body.event || 'webhook',
    branch: body.branch || body.ref,
    commitSha: body.commit_sha || body.commit || body.sha,
    commitMessage: body.commit_message || body.message,
    actor: body.actor || body.author || body.user,
  };
}

function generateMockResults() {
  const vulnCounts = {
    critical: Math.floor(Math.random() * 3),
    high: Math.floor(Math.random() * 5) + 1,
    medium: Math.floor(Math.random() * 10) + 2,
    low: Math.floor(Math.random() * 15) + 3,
  };
  
  return {
    totalVulnerabilities: Object.values(vulnCounts).reduce((a, b) => a + b, 0),
    severityBreakdown: vulnCounts,
    riskScore: Math.floor(Math.random() * 100),
    scanDuration: Math.floor(Math.random() * 300) + 60,
    targetsScanned: Math.floor(Math.random() * 20) + 1,
    timestamp: new Date().toISOString(),
  };
}
