/**
 * Export Assets API - Phase 1 Feature
 * 
 * Exports assets in CSV or JSON format
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const format = searchParams.get('format') || 'csv';
    const assetType = searchParams.get('assetType');
    const status = searchParams.get('status');

    // Build where clause
    const where: any = {};
    
    if (assetType) where.assetType = assetType;
    if (status) where.status = status;

    const assets = await db.asset.findMany({
      where,
      include: {
        _count: {
          select: {
            vulnerabilities: true,
            services: true,
          },
        },
      },
      orderBy: { lastScanned: 'desc' },
    });

    if (format === 'json') {
      return new NextResponse(JSON.stringify(assets, null, 2), {
        headers: {
          'Content-Type': 'application/json',
          'Content-Disposition': `attachment; filename="assets-${new Date().toISOString().split('T')[0]}.json"`,
        },
      });
    }

    // CSV format
    const headers = [
      'ID',
      'IP Address',
      'Hostname',
      'MAC Address',
      'Asset Type',
      'OS Guess',
      'Status',
      'Vulnerability Count',
      'Service Count',
      'First Seen',
      'Last Scanned',
    ];

    const rows = assets.map((a) => [
      a.id,
      a.ipAddress || '',
      `"${(a.hostname || '').replace(/"/g, '""')}"`,
      a.macAddress || '',
      a.assetType,
      `"${(a.osGuess || '').replace(/"/g, '""')}"`,
      a.status,
      a._count.vulnerabilities.toString(),
      a._count.services.toString(),
      a.firstSeen.toISOString(),
      a.lastScanned?.toISOString() || '',
    ]);

    const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');

    return new NextResponse(csvContent, {
      headers: {
        'Content-Type': 'text/csv',
        'Content-Disposition': `attachment; filename="assets-${new Date().toISOString().split('T')[0]}.csv"`,
      },
    });
  } catch (error) {
    console.error('Export error:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to export assets' },
      { status: 500 }
    );
  }
}
