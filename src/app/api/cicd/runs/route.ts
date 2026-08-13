/**
 * CI/CD Runs API Route
 * 
 * Provides endpoints for:
 * - GET /api/cicd/runs - List all CI/CD triggered scans
 * - POST /api/cicd/runs - Manually trigger a CI/CD-style scan
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// GET /api/cicd/runs - List all CI/CD runs
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const integrationId = searchParams.get('integrationId');
    const status = searchParams.get('status');
    const limit = parseInt(searchParams.get('limit') || '50');
    const offset = parseInt(searchParams.get('offset') || '0');

    const where: any = {};
    
    if (integrationId) {
      where.integrationId = integrationId;
    }
    
    if (status) {
      where.status = status;
    }

    const [runs, total] = await Promise.all([
      db.cicdRun.findMany({
        where,
        include: {
          integration: {
            select: {
              id: true,
              name: true,
              provider: true,
            },
          },
        },
        orderBy: { startedAt: 'desc' },
        take: limit,
        skip: offset,
      }),
      db.cicdRun.count({ where }),
    ]);

    // Parse result summaries for each run
    const runsWithParsedResults = runs.map(run => ({
      ...run,
      resultSummary: run.resultSummary ? JSON.parse(run.resultSummary) : null,
    }));

    return NextResponse.json({
      success: true,
      runs: runsWithParsedResults,
      pagination: {
        total,
        limit,
        offset,
        hasMore: offset + limit < total,
      },
    });
  } catch (error) {
    console.error('Error fetching CI/CD runs:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch CI/CD runs' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/cicd/runs - Manually trigger a CI/CD-style scan
// ============================================================================

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { 
      integrationId, 
      branch, 
      commitSha, 
      commitMessage, 
      actor = 'manual',
    } = body;

    if (!integrationId) {
      return NextResponse.json(
        { success: false, error: 'Missing required field: integrationId' },
        { status: 400 }
      );
    }

    // Verify integration exists
    const integration = await db.cicdIntegration.findUnique({
      where: { id: integrationId },
    });

    if (!integration) {
      return NextResponse.json(
        { success: false, error: 'CI/CD integration not found' },
        { status: 404 }
      );
    }

    if (!integration.isActive) {
      return NextResponse.json(
        { success: false, error: 'CI/CD integration is not active' },
        { status: 400 }
      );
    }

    const startTime = Date.now();

    // Create run record
    const run = await db.cicdRun.create({
      data: {
        integrationId,
        triggerType: 'manual',
        branch: branch || 'main',
        commitSha: commitSha || 'manual-trigger',
        commitMessage: commitMessage || 'Manually triggered scan',
        actor,
        status: 'running',
      },
    });

    // Update integration last run time
    await db.cicdIntegration.update({
      where: { id: integrationId },
      data: {
        lastRunAt: new Date(),
        lastRunStatus: 'running',
      },
    });

    // Simulate async scan execution
    setTimeout(async () => {
      try {
        const duration = Math.round((Date.now() - startTime) / 1000);
        const success = Math.random() > 0.15; // 85% success rate for manual triggers
        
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

        await db.cicdIntegration.update({
          where: { id: integrationId },
          data: {
            lastRunStatus: success ? 'completed' : 'failed',
          },
        });
      } catch (error) {
        console.error('Error completing manual CI/CD run:', error);
        
        // Mark as failed on error
        await db.cicdRun.update({
          where: { id: run.id },
          data: {
            status: 'failed',
            completedAt: new Date(),
            duration: Math.round((Date.now() - startTime) / 1000),
          },
        });
      }
    }, 3000); // 3 second simulated scan time

    return NextResponse.json({
      success: true,
      run,
      message: 'Manual scan triggered successfully',
    }, { status: 201 });
  } catch (error) {
    console.error('Error triggering manual CI/CD run:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to trigger scan' },
      { status: 500 }
    );
  }
}

// ============================================================================
// Helper Functions
// ============================================================================

function generateMockResults() {
  const vulnCounts = {
    critical: Math.floor(Math.random() * 2),
    high: Math.floor(Math.random() * 4),
    medium: Math.floor(Math.random() * 8) + 1,
    low: Math.floor(Math.random() * 12) + 2,
  };
  
  return {
    totalVulnerabilities: Object.values(vulnCounts).reduce((a, b) => a + b, 0),
    severityBreakdown: vulnCounts,
    riskScore: Math.floor(Math.random() * 80) + 10,
    scanDuration: Math.floor(Math.random() * 240) + 60,
    targetsScanned: Math.floor(Math.random() * 15) + 1,
    timestamp: new Date().toISOString(),
    passed: vulnCounts.critical === 0 && vulnCounts.high === 0,
  };
}
