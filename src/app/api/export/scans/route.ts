/**
 * Export Scans API - Phase 1 Feature
 * 
 * Exports scan results in CSV or JSON format
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const format = searchParams.get('format') || 'csv';
    const dateFrom = searchParams.get('dateFrom');
    const dateTo = searchParams.get('dateTo');
    const status = searchParams.get('status');
    const scanType = searchParams.get('scanType');

    // Build where clause
    const where: any = {};
    
    if (dateFrom || dateTo) {
      where.createdAt = {};
      if (dateFrom) where.createdAt.gte = new Date(dateFrom);
      if (dateTo) where.createdAt.lte = new Date(dateTo + 'T23:59:59');
    }
    
    if (status) where.status = status;
    if (scanType) where.scanType = scanType;

    const scans = await db.scan.findMany({
      where,
      include: {
        _count: {
          select: {
            targets: true,
            complianceResults: true,
          },
        },
      },
      orderBy: { createdAt: 'desc' },
    });

    // Parse vulnsBySeverity for CSV
    const parseVulns = (vulnsStr: string | null): Record<string, number> => {
      if (!vulnsStr) return { critical: 0, high: 0, medium: 0, low: 0 };
      try {
        return JSON.parse(vulnsStr);
      } catch {
        return { critical: 0, high: 0, medium: 0, low: 0 };
      }
    };

    if (format === 'json') {
      return new NextResponse(JSON.stringify(scans, null, 2), {
        headers: {
          'Content-Type': 'application/json',
          'Content-Disposition': `attachment; filename="scans-${new Date().toISOString().split('T')[0]}.json"`,
        },
      });
    }

    // CSV format
    const headers = [
      'ID',
      'Name',
      'Scan Type',
      'Status',
      'Progress (%)',
      'Total Assets',
      'Scanned Assets',
      'Total Vulnerabilities',
      'Critical',
      'High',
      'Medium',
      'Low',
      'Started At',
      'Completed At',
      'Created At',
      'Duration (minutes)',
    ];

    const rows = scans.map((s) => {
      const vulns = parseVulns(s.vulnsBySeverity);
      const duration = s.startedAt && s.completedAt
        ? Math.round((s.completedAt.getTime() - s.startedAt.getTime()) / 60000)
        : null;

      return [
        s.id,
        `"${(s.name || '').replace(/"/g, '""')}"`,
        s.scanType,
        s.status,
        s.progress.toString(),
        s.totalAssets.toString(),
        s.scannedAssets.toString(),
        s.totalVulns.toString(),
        vulns.critical?.toString() || '0',
        vulns.high?.toString() || '0',
        vulns.medium?.toString() || '0',
        vulns.low?.toString() || '0',
        s.startedAt?.toISOString() || '',
        s.completedAt?.toISOString() || '',
        s.createdAt.toISOString(),
        duration?.toString() || '',
      ];
    });

    const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');

    return new NextResponse(csvContent, {
      headers: {
        'Content-Type': 'text/csv',
        'Content-Disposition': `attachment; filename="scans-${new Date().toISOString().split('T')[0]}.csv"`,
      },
    });
  } catch (error) {
    console.error('Export error:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to export scans' },
      { status: 500 }
    );
  }
}
