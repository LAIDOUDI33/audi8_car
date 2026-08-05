/**
 * Enterprise Security Audit Platform - Dashboard API
 * Provides aggregated data for the main dashboard view
 */

import { NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// GET /api/dashboard - Get dashboard statistics and overview data
// ============================================================================
export async function GET() {
  try {
    // Run all queries in parallel for performance
    const [
      totalScans,
      runningScans,
      completedScans,
      totalAssets,
      totalServices,
      totalVulns,
      vulnsBySeverity,
      recentScans,
      criticalVulns,
      assetsByType,
      recentVulns,
    ] = await Promise.all([
      // Scan counts
      db.scan.count(),
      db.scan.count({ where: { status: 'RUNNING' } }),
      db.scan.count({ where: { status: 'COMPLETED' } }),
      
      // Asset/Service/Vuln counts
      db.asset.count(),
      db.service.count({ where: { state: 'OPEN' } }),
      db.vulnerability.count(),
      
      // Vulnerability breakdown by severity
      db.vulnerability.groupBy({
        by: ['severity'],
        _count: { id: true },
      }),
      
      // Recent scans (last 5)
      db.scan.findMany({
        take: 5,
        orderBy: { createdAt: 'desc' },
        select: {
          id: true,
          name: true,
          status: true,
          scanType: true,
          progress: true,
          totalVulns: true,
          startedAt: true,
          completedAt: true,
          createdAt: true,
          _count: { select: { targets: true } },
        },
      }),
      
      // Critical vulnerabilities (for immediate attention)
      db.vulnerability.findMany({
        where: { severity: 'CRITICAL' },
        take: 10,
        orderBy: { discoveredAt: 'desc' },
        select: {
          id: true,
          title: true,
          category: true,
          cvssScore: true,
          asset: {
            select: { ipAddress: true, hostname: true },
          },
          discoveredAt: true,
          verificationStatus: true,
        },
      }),
      
      // Assets by type
      db.asset.groupBy({
        by: ['assetType'],
        _count: { id: true },
      }),
      
      // Recent vulnerabilities (last 10)
      db.vulnerability.findMany({
        take: 10,
        orderBy: { discoveredAt: 'desc' },
        select: {
          id: true,
          title: true,
          severity: true,
          category: true,
          cvssScore: true,
          asset: {
            select: { ipAddress: true, hostname: true },
          },
          discoveredAt: true,
          verificationStatus: true,
        },
      }),
    ]);

    // Calculate risk score (0-100)
    const severityCounts: Record<string, number> = {};
    for (const item of vulnsBySeverity) {
      severityCounts[item.severity.toLowerCase()] = item._count.id;
    }

    const riskScore = Math.min(100, Math.round(
      (severityCounts.critical || 0) * 25 +
      (severityCounts.high || 0) * 15 +
      (severityCounts.medium || 0) * 8 +
      (severityCounts.low || 0) * 3 +
      (severityCounts.info || 0) * 0.5
    ));

    return NextResponse.json({
      success: true,
      data: {
        overview: {
          totalScans,
          runningScans,
          completedScans,
          totalAssets,
          totalServices,
          totalVulns,
          riskScore,
        },
        severityBreakdown: {
          critical: severityCounts.critical || 0,
          high: severityCounts.high || 0,
          medium: severityCounts.medium || 0,
          low: severityCounts.low || 0,
          info: severityCounts.info || 0,
        },
        recentScans,
        criticalVulns,
        assetsByType: Object.fromEntries(
          assetsByType.map(item => [item.assetType.toLowerCase(), item._count.id])
        ),
        recentVulns,
      },
    });
  } catch (error) {
    console.error('Error fetching dashboard data:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch dashboard data' },
      { status: 500 }
    );
  }
}
