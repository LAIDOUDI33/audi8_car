/**
 * Enterprise Security Audit Platform - Vulnerabilities API
 * CRUD operations for vulnerability findings
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { validatePagination } from '@/lib/utils';

// ============================================================================
// GET /api/vulnerabilities - List all vulnerabilities
// ============================================================================
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const severity = searchParams.get('severity');
    const category = searchParams.get('category');
    const verified = searchParams.get('verified');
    const assetId = searchParams.get('assetId');
    const { limit, offset } = validatePagination(searchParams.get('limit'), searchParams.get('offset'));

    const where: any = {};
    
    if (severity) where.severity = severity.toUpperCase();
    if (category) where.category = category.toUpperCase();
    if (verified === 'true') where.verificationStatus = 'VERIFIED_TRUE_POSITIVE';
    else if (verified === 'false') where.verificationStatus = { not: 'VERIFIED_TRUE_POSITIVE' };
    if (assetId) where.assetId = assetId;

    const vulns = await db.vulnerability.findMany({
      where,
      orderBy: [
        { cvssScore: 'desc' },
        { severity: 'desc' },
        { discoveredAt: 'desc' },
      ],
      take: limit,
      skip: offset,
      include: {
        asset: {
          select: {
            id: true,
            ipAddress: true,
            hostname: true,
          },
        },
        service: {
          select: {
            port: true,
            protocol: true,
            service: true,
            product: true,
          },
        },
      },
    });

    // Get summary statistics
    const summary = await getVulnerabilitySummary(where);

    return NextResponse.json({
      success: true,
      data: vulns,
      summary,
    });
  } catch (error) {
    console.error('Error fetching vulnerabilities:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch vulnerabilities' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/vulnerabilities - Create a new vulnerability record
// ============================================================================
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    
    const requiredFields = ['title', 'category', 'assetId'];
    for (const field of requiredFields) {
      if (!body[field]) {
        return NextResponse.json(
          { success: false, error: `Missing required field: ${field}` },
          { status: 400 }
        );
      }
    }

    const vuln = await db.vulnerability.create({
      data: {
        title: body.title,
        description: body.description,
        category: body.category.toUpperCase(),
        severity: (body.severity || 'MEDIUM').toUpperCase(),
        cvssScore: body.cvssScore,
        cvssVector: body.cvssVector,
        cveId: body.cveId,
        cweId: body.cweId,
        owaspCategory: body.owaspCategory,
        location: body.location,
        payloadUsed: body.payloadUsed,
        rawResponse: body.rawResponse,
        requestDetails: JSON.stringify(body.requestDetails || {}),
        verificationStatus: (body.verificationStatus || 'UNVERIFIED').toUpperCase(),
        confidence: body.confidence || 0.5,
        falsePositive: body.falsePositive || false,
        remediation: body.remediation,
        references: body.references ? JSON.stringify(body.references) : null,
        assetId: body.assetId,
        serviceId: body.serviceId,
        discoveredBy: body.discoveredBy || 'manual',
      },
    });

    return NextResponse.json({
      success: true,
      data: vuln,
      message: 'Vulnerability created successfully',
    });
  } catch (error) {
    console.error('Error creating vulnerability:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to create vulnerability' },
      { status: 500 }
    );
  }
}

/**
 * Get vulnerability summary statistics
 */
async function getVulnerabilitySummary(where: any): Promise<{
  total: number;
  bySeverity: Record<string, number>;
  byCategory: Record<string, number>;
  byVerification: Record<string, number>;
}> {
  const [total, bySeverity, byCategory, byVerification] = await Promise.all([
    db.vulnerability.count({ where }),
    db.vulnerability.groupBy({
      by: ['severity'],
      where,
      _count: { id: true },
    }),
    db.vulnerability.groupBy({
      by: ['category'],
      where,
      _count: { id: true },
      take: 10,
      orderBy: { _count: { id: 'desc' } },
    }),
    db.vulnerability.groupBy({
      by: ['verificationStatus'],
      where,
      _count: { id: true },
    }),
  ]);

  return {
    total,
    bySeverity: Object.fromEntries(bySeverity.map(s => [s.severity.toLowerCase(), s._count.id])),
    byCategory: Object.fromEntries(byCategory.map(c => [c.category.toLowerCase(), c._count.id])),
    byVerification: Object.fromEntries(byVerification.map(v => [v.verificationStatus.toLowerCase(), v._count.id])),
  };
}
