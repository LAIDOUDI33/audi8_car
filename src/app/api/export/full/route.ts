/**
 * Full Export API - Phase 1 Feature
 * 
 * Exports all platform data as a complete backup
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const format = searchParams.get('format') || 'json';

    // Fetch all data in parallel
    const [
      assets,
      vulnerabilities,
      scans,
      schedules,
      tags,
      groups,
    ] = await Promise.all([
      db.asset.findMany({ include: { services: true, vulnerabilities: true } }),
      db.vulnerability.findMany(),
      db.scan.findMany({ include: { targets: true } }),
      db.schedule.findMany(),
      db.tag.findMany({ include: { assets: { include: { asset: true } } } }),
      db.group.findMany({ include: { assets: { include: { asset: true } } } }),
    ]);

    const exportData = {
      exportDate: new Date().toISOString(),
      version: '1.0',
      summary: {
        totalAssets: assets.length,
        totalVulnerabilities: vulnerabilities.length,
        totalScans: scans.length,
        activeSchedules: schedules.filter(s => s.enabled).length,
        tags: tags.length,
        groups: groups.length,
      },
      data: {
        assets,
        vulnerabilities,
        scans,
        schedules,
        tags,
        groups,
      },
    };

    if (format === 'csv') {
      // For CSV, just export the main tables separately
      return NextResponse.json({
        message: 'CSV format not supported for full export. Please use JSON format or export individual tables.',
        endpoints: [
          '/api/export/assets?format=csv',
          '/api/export/vulnerabilities?format=csv',
          '/api/export/scans?format=csv',
        ],
      });
    }

    return new NextResponse(JSON.stringify(exportData, null, 2), {
      headers: {
        'Content-Type': 'application/json',
        'Content-Disposition': `attachment; filename="securiti-full-backup-${new Date().toISOString().split('T')[0]}.json"`,
      },
    });
  } catch (error) {
    console.error('Full export error:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to create full backup' },
      { status: 500 }
    );
  }
}
