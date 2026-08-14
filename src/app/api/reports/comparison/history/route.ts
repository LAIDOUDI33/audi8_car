/**
 * Comparison History API
 * 
 * Lists previously generated comparison reports.
 * GET /api/reports/comparison/history - List comparison history
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// TYPES
// ============================================================================

interface ComparisonHistoryItem {
  id: string;
  baselineScanId: string;
  baselineScanName: string;
  comparisonScanId: string;
  comparisonScanName: string;
  generatedAt: Date | string;
  riskScoreDelta: number;
  remediationRate: number;
  overallStatus: 'improved' | 'worsened' | 'unchanged';
  totalVulnsBefore: number;
  totalVulnsAfter: number;
}

// ============================================================================
// GET - List Comparison History
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const limit = parseInt(searchParams.get('limit') || '20');
    const offset = parseInt(searchParams.get('offset') || '0');

    // Since we don't have a dedicated comparison table in the schema,
    // we'll return a mock history based on available scan pairs.
    // In production, this would query a ComparisonReport table.
    
    // Get completed scans ordered by date
    const scans = await db.scan.findMany({
      where: { status: 'COMPLETED' },
      orderBy: { createdAt: 'desc' },
      take: limit + offset,
      select: {
        id: true,
        name: true,
        createdAt: true,
        completedAt: true,
        _count: {
          select: { targets: true },
        },
      },
    });

    // Enrich with vulnerability data
    const enrichedScans = await Promise.all(
      scans.map(async (scan) => {
        const targets = await db.scanTarget.findMany({
          where: { scanId: scan.id },
          include: {
            asset: {
              include: {
                vulnerabilities: {
                  select: { id: true, severity: true },
                },
              },
            },
          },
        });

        const allVulns = targets.flatMap(t => t.asset?.vulnerabilities || []);
        
        return {
          ...scan,
          totalVulns: allVulns.length,
          riskScore: calculateRiskScore(allVulns),
        };
      })
    );

    // Generate synthetic comparison history from consecutive scan pairs
    const historyItems: ComparisonHistoryItem[] = [];
    
    for (let i = 0; i < enrichedScans.length - 1 && i < limit; i++) {
      const current = enrichedScans[i];
      const previous = enrichedScans[i + 1];
      
      if (!current || !previous) continue;

      const riskDelta = current.riskScore - previous.riskScore;
      const vulnDelta = current.totalVulns - previous.totalVulns;
      
      let overallStatus: ComparisonHistoryItem['overallStatus'];
      if (riskDelta < -5) {
        overallStatus = 'improved';
      } else if (riskDelta > 5) {
        overallStatus = 'worsened';
      } else {
        overallStatus = 'unchanged';
      }

      const remediationRate = previous.totalVulns > 0
        ? Math.round(Math.max(0, (previous.totalVulns - current.totalVulns) / previous.totalVulns) * 100)
        : 0;

      historyItems.push({
        id: `hist_${current.id}_${previous.id}`,
        baselineScanId: previous.id,
        baselineScanName: previous.name,
        comparisonScanId: current.id,
        comparisonScanName: current.name,
        generatedAt: current.completedAt || current.createdAt,
        riskScoreDelta: riskDelta,
        remediationRate: remediationRate,
        overallStatus,
        totalVulnsBefore: previous.totalVulns,
        totalVulnsAfter: current.totalVulns,
      });
    }

    return NextResponse.json({
      success: true,
      data: historyItems.slice(offset, offset + limit),
      pagination: {
        total: Math.max(0, enrichedScans.length - 1),
        limit,
        offset,
      },
    });
  } catch (error) {
    console.error('Error fetching comparison history:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch comparison history' },
      { status: 500 }
    );
  }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function calculateRiskScore(vulns: { severity: string }[]): number {
  const counts = {
    critical: vulns.filter(v => v.severity === 'CRITICAL').length,
    high: vulns.filter(v => v.severity === 'HIGH').length,
    medium: vulns.filter(v => v.severity === 'MEDIUM').length,
    low: vulns.filter(v => v.severity === 'LOW').length,
    info: vulns.filter(v => v.severity === 'INFO').length,
  };

  return Math.min(100, Math.round(
    counts.critical * 25 +
    counts.high * 15 +
    counts.medium * 8 +
    counts.low * 3 +
    counts.info * 0.5
  ));
}
