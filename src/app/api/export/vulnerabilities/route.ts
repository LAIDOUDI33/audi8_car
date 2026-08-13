/**
 * Export Vulnerabilities API - Phase 1 Feature
 * 
 * Exports vulnerabilities in CSV or JSON format
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const format = searchParams.get('format') || 'csv';
    const dateFrom = searchParams.get('dateFrom');
    const dateTo = searchParams.get('dateTo');
    const severity = searchParams.get('severity');
    const includeEvidence = searchParams.get('includeEvidence') !== 'false';
    const includeRemediation = searchParams.get('includeRemediation') !== 'false';

    // Build where clause
    const where: any = {};
    
    if (dateFrom || dateTo) {
      where.discoveredAt = {};
      if (dateFrom) where.discoveredAt.gte = new Date(dateFrom);
      if (dateTo) where.discoveredAt.lte = new Date(dateTo + 'T23:59:59');
    }
    
    if (severity) {
      where.severity = { in: severity.split(',') };
    }

    const vulnerabilities = await db.vulnerability.findMany({
      where,
      include: {
        asset: {
          select: {
            ipAddress: true,
            hostname: true,
          },
        },
      },
      orderBy: { discoveredAt: 'desc' },
    });

    if (format === 'json') {
      return new NextResponse(JSON.stringify(vulnerabilities, null, 2), {
        headers: {
          'Content-Type': 'application/json',
          'Content-Disposition': `attachment; filename="vulnerabilities-${new Date().toISOString().split('T')[0]}.json"`,
        },
      });
    }

    // CSV format
    const headers = [
      'ID',
      'Title',
      'Severity',
      'CVSS Score',
      'Category',
      'CVE ID',
      'Asset IP',
      'Asset Hostname',
      'Location',
      'Status',
      'Discovered At',
      ...(includeEvidence ? ['Evidence'] : []),
      ...(includeRemediation ? ['Remediation'] : []),
    ];

    const rows = vulnerabilities.map((v) => [
      v.id,
      `"${(v.title || '').replace(/"/g, '""')}"`,
      v.severity,
      v.cvssScore?.toString() || '',
      v.category,
      v.cveId || '',
      v.asset?.ipAddress || '',
      v.asset?.hostname || '',
      `"${(v.location || '').replace(/"/g, '""')}"`,
      v.verificationStatus,
      v.discoveredAt.toISOString(),
      ...(includeEvidence ? [`"${(v.proofOfConcept || '').replace(/"/g, '""')}"`] : []),
      ...(includeRemediation ? [`"${(v.remediation || '').replace(/"/g, '""')}"`] : []),
    ]);

    const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');

    return new NextResponse(csvContent, {
      headers: {
        'Content-Type': 'text/csv',
        'Content-Disposition': `attachment; filename="vulnerabilities-${new Date().toISOString().split('T')[0]}.csv"`,
      },
    });
  } catch (error) {
    console.error('Export error:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to export vulnerabilities' },
      { status: 500 }
    );
  }
}
