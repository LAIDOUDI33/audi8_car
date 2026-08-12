/**
 * Enterprise Security Audit Platform - Main API Router
 * Handles all REST API endpoints for the security audit application
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { validatePagination } from '@/lib/utils';

// ============================================================================
// GET /api/scans - List all scans
// ============================================================================
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const status = searchParams.get('status');
    const { limit, offset } = validatePagination(searchParams.get('limit'), searchParams.get('offset'));

    const where: any = {};
    if (status) {
      where.status = status.toUpperCase();
    }

    const scans = await db.scan.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      take: limit,
      skip: offset,
      include: {
        targets: {
          include: {
            asset: true,
          },
        },
        report: true,
        _count: {
          select: { targets: true },
        },
      },
    });

    const total = await db.scan.count({ where });

    return NextResponse.json({
      success: true,
      data: scans,
      pagination: {
        total,
        limit,
        offset,
        hasMore: offset + limit < total,
      },
    });
  } catch (error) {
    console.error('Error fetching scans:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch scans' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/scans - Create a new scan
// ============================================================================
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { name, scanType, targets, config } = body;

    // Validate required fields
    if (!name || !targets || !Array.isArray(targets) || targets.length === 0) {
      return NextResponse.json(
        { success: false, error: 'Name and targets array are required' },
        { status: 400 }
      );
    }

    // Create scan with targets
    const scan = await db.scan.create({
      data: {
        name,
        scanType: (scanType || 'COMPREHENSIVE').toUpperCase(),
        config: JSON.stringify(config || {}),
        status: 'QUEUED',
        targets: {
          create: targets.map((target: string) => ({
            targetValue: target,
            targetType: getTargetType(target) as 'IP' | 'HOSTNAME' | 'URL' | 'CIDR_RANGE',
            status: 'PENDING' as const,
          })),
        },
      },
      include: {
        targets: true,
      },
    });

    return NextResponse.json({
      success: true,
      data: scan,
      message: 'Scan created successfully',
    });
  } catch (error) {
    console.error('Error creating scan:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to create scan' },
      { status: 500 }
    );
  }
}

// Helper function to determine target type
function getTargetType(target: string): string {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(target)) return 'IP';
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(target)) return 'CIDR_RANGE';
  if (/^https?:\/\//.test(target)) return 'URL';
  return 'HOSTNAME';
}
