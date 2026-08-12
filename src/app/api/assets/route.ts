/**
 * Enterprise Security Audit Platform - Assets API
 * CRUD operations for discovered assets
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { validatePagination } from '@/lib/utils';

// ============================================================================
// GET /api/assets - List all discovered assets
// ============================================================================
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const assetType = searchParams.get('type');
    const status = searchParams.get('status');
    const hasVulns = searchParams.get('hasVulns');
    const { limit, offset } = validatePagination(searchParams.get('limit'), searchParams.get('offset'));

    const where: any = {};
    
    if (assetType) where.assetType = assetType.toUpperCase();
    if (status) where.status = status.toUpperCase();
    if (hasVulns === 'true') {
      where.vulnerabilities = { some: {} };
    }

    const assets = await db.asset.findMany({
      where,
      orderBy: { lastScanned: 'desc' },
      take: limit,
      skip: offset,
      include: {
        services: {
          select: {
            port: true,
            protocol: true,
            service: true,
            state: true,
          },
        },
        _count: {
          select: {
            vulnerabilities: true,
            services: true,
          },
        },
      },
    });

    // Get summary statistics
    const summary = await getAssetSummary();

    return NextResponse.json({
      success: true,
      data: assets,
      summary,
    });
  } catch (error) {
    console.error('Error fetching assets:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch assets' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/assets - Create a new asset record
// ============================================================================
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    
    if (!body.ipAddress && !body.hostname) {
      return NextResponse.json(
        { success: false, error: 'Either ipAddress or hostname is required' },
        { status: 400 }
      );
    }

    // Check for existing asset
    const existingAsset = await db.asset.findFirst({
      where: {
        OR: [
          ...(body.ipAddress ? [{ ipAddress: body.ipAddress }] : []),
          ...(body.hostname ? [{ hostname: body.hostname }] : []),
        ],
      },
    });

    if (existingAsset) {
      return NextResponse.json({
        success: true,
        data: existingAsset,
        message: 'Asset already exists',
      });
    }

    const asset = await db.asset.create({
      data: {
        ipAddress: body.ipAddress,
        hostname: body.hostname,
        macAddress: body.macAddress,
        assetType: (body.assetType || 'HOST').toUpperCase(),
        osGuess: body.osGuess,
        status: (body.status || 'PENDING').toUpperCase(),
        tags: body.tags ? JSON.stringify(body.tags) : null,
      },
    });

    return NextResponse.json({
      success: true,
      data: asset,
      message: 'Asset created successfully',
    });
  } catch (error) {
    console.error('Error creating asset:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to create asset' },
      { status: 500 }
    );
  }
}

/**
 * Get asset summary statistics
 */
async function getAssetSummary(): Promise<{
  totalAssets: number;
  byStatus: Record<string, number>;
  byType: Record<string, number>;
  totalServices: number;
  totalVulnerabilities: number;
}> {
  const [totalAssets, byStatus, byType, servicesCount, vulnsCount] = await Promise.all([
    db.asset.count(),
    db.asset.groupBy({
      by: ['status'],
      _count: { id: true },
    }),
    db.asset.groupBy({
      by: ['assetType'],
      _count: { id: true },
    }),
    db.service.count(),
    db.vulnerability.count(),
  ]);

  return {
    totalAssets,
    byStatus: Object.fromEntries(byStatus.map(s => [s.status.toLowerCase(), s._count.id])),
    byType: Object.fromEntries(byType.map(t => [t.assetType.toLowerCase(), t._count.id])),
    totalServices: servicesCount,
    totalVulnerabilities: vulnsCount,
  };
}
