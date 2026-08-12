/**
 * Enterprise Security Audit Platform - Asset Detail API
 * Handles individual asset operations: get details with all findings, update, delete
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { sanitizeErrorMessage } from '@/lib/utils';

// ============================================================================
// GET /api/assets/[id] - Get asset details with all associated findings
// ============================================================================
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    const asset = await db.asset.findUnique({
      where: { id },
      include: {
        services: {
          orderBy: [{ port: 'asc' }],
        },
        vulnerabilities: {
          orderBy: [
            { severity: 'desc' },
            { cvssScore: 'desc' },
            { discoveredAt: 'desc' },
          ],
        },
        scanTargets: {
          include: {
            scan: {
              select: {
                id: true,
                name: true,
                status: true,
                createdAt: true,
                completedAt: true,
              },
            },
          },
          orderBy: { createdAt: 'desc' },
          take: 10,
        },
      },
    });

    if (!asset) {
      return NextResponse.json(
        { success: false, error: 'Asset not found' },
        { status: 404 }
      );
    }

    // Parse tags if present
    let tags: string[] = [];
    try {
      tags = asset.tags ? JSON.parse(asset.tags) : [];
    } catch {
      tags = [];
    }

    // Calculate vulnerability statistics
    const vulnStats = calculateVulnStatistics(asset.vulnerabilities);

    // Calculate risk score for this asset
    const assetRiskScore = calculateAssetRiskScore(asset.vulnerabilities);

    // Group services by type
    const servicesByType = groupServicesByType(asset.services);

    // Get vulnerability breakdown by category
    const vulnsByCategory = groupVulnsByCategory(asset.vulnerabilities);

    return NextResponse.json({
      success: true,
      data: {
        // Basic info
        id: asset.id,
        ipAddress: asset.ipAddress,
        hostname: asset.hostname,
        macAddress: asset.macAddress,
        
        // Classification
        assetType: asset.assetType,
        osGuess: asset.osGuess,
        status: asset.status,
        tags,
        
        // Timestamps
        firstSeen: asset.createdAt,
        lastScanned: asset.lastScanned,
        updatedAt: asset.updatedAt,
        
        // Services discovered on this asset
        services: asset.services.map(service => ({
          id: service.id,
          port: service.port,
          protocol: service.protocol,
          state: service.state,
          service: service.service,
          product: service.product,
          version: service.version,
          banner: service.banner,
          isSsl: service.isSsl,
          confidence: service.confidence,
          tlsInfo: null, // TLS info would need separate query
        })),
        servicesByType,
        
        // Vulnerabilities found on this asset
        vulnerabilities: asset.vulnerabilities.map(vuln => ({
          id: vuln.id,
          title: vuln.title,
          description: vuln.description,
          category: vuln.category,
          severity: vuln.severity,
          cvssScore: vuln.cvssScore,
          cveId: vuln.cveId,
          cweId: vuln.cweId,
          location: vuln.location,
          verificationStatus: vuln.verificationStatus,
          confidence: vuln.confidence,
          remediation: vuln.remediation,
          discoveredAt: vuln.discoveredAt,
          servicePort: vuln.serviceId 
            ? asset.services.find(s => s.id === vuln.serviceId)?.port 
            : null,
        })),
        
        // Vulnerability statistics
        vulnerabilityStats: vulnStats,
        vulnsByCategory,
        
        // Risk assessment
        riskScore: assetRiskScore,
        riskLevel: getRiskLevel(assetRiskScore),
        
        // Scan history (recent scans that included this asset)
        recentScans: asset.scanTargets.map(st => ({
          scanId: st.scan.id,
          scanName: st.scan.name,
          status: st.scan.status,
          targetStatus: st.status,
          scannedAt: st.scan.createdAt,
          completedAt: st.scan.completedAt,
        })),
        
        // Summary counts
        summary: {
          totalServices: asset.services.length,
          openPorts: asset.services.filter(s => s.state === 'OPEN').length,
          totalVulnerabilities: asset.vulnerabilities.length,
          criticalVulns: vulnStats.bySeverity.CRITICAL || 0,
          highVulns: vulnStats.bySeverity.HIGH || 0,
          uniqueCves: new Set(asset.vulnerabilities.map(v => v.cveId).filter(Boolean)).size,
        },
      },
    });
  } catch (error) {
    console.error('Error fetching asset details:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// PATCH /api/assets/[id] - Update asset information
// ============================================================================
export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Check if asset exists
    const existingAsset = await db.asset.findUnique({
      where: { id },
    });

    if (!existingAsset) {
      return NextResponse.json(
        { success: false, error: 'Asset not found' },
        { status: 404 }
      );
    }

    // Parse request body
    let body: Record<string, any>;
    try {
      body = await request.json();
    } catch {
      return NextResponse.json(
        { success: false, error: 'Invalid JSON body' },
        { status: 400 }
      );
    }

    // Build update data with only allowed fields
    const allowedFields = [
      'hostname',
      'macAddress',
      'osGuess',
      'status',
      'assetType',
      'tags',
      'notes',
    ];

    const updateData: Record<string, any> = {};
    
    for (const field of allowedFields) {
      if (body[field] !== undefined) {
        if (field === 'tags' && Array.isArray(body[field])) {
          updateData[field] = JSON.stringify(body[field]);
        } else if (field === 'assetType') {
          updateData[field] = body[field].toUpperCase();
        } else if (field === 'status') {
          updateData[field] = body[field].toUpperCase();
        } else {
          updateData[field] = body[field];
        }
      }
    }

    // Update the asset
    const updatedAsset = await db.asset.update({
      where: { id },
      data: updateData,
    });

    // Log the action
    await db.auditLog.create({
      data: {
        action: 'ASSET_UPDATE',
        category: 'API_CALL',
        resourceType: 'ASSET',
        resourceId: id,
        details: JSON.stringify({
          updatedFields: Object.keys(updateData),
          timestamp: new Date().toISOString(),
        }),
      },
    });

    return NextResponse.json({
      success: true,
      message: 'Asset updated successfully',
      data: updatedAsset,
    });
  } catch (error) {
    console.error('Error updating asset:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// DELETE /api/assets/[id] - Delete an asset and its associated data
// ============================================================================
export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Check if asset exists
    const asset = await db.asset.findUnique({
      where: { id },
      select: { id: true, ipAddress: true, hostname: true },
    });

    if (!asset) {
      return NextResponse.json(
        { success: false, error: 'Asset not found' },
        { status: 404 }
      );
    }

    // Delete associated data in order (respecting foreign key constraints)
    await db.vulnerability.deleteMany({ where: { assetId: id } });
    await db.service.deleteMany({ where: { assetId: id } });
    await db.scanTarget.deleteMany({ where: { assetId: id } });
    
    // Delete other related records that might exist
    await db.dnsRecord.deleteMany({ where: { assetId: id } }).catch(() => {});
    await db.discoveredPath.deleteMany({ where: { assetId: id } }).catch(() => {});
    await db.attackPathNode.deleteMany({ where: { assetId: id } }).catch(() => {});
    
    // Delete the asset itself
    await db.asset.delete({ where: { id } });

    // Log the deletion
    await db.auditLog.create({
      data: {
        action: 'ASSET_DELETE',
        category: 'API_CALL',
        resourceType: 'ASSET',
        resourceId: id,
        details: JSON.stringify({
          message: `Asset ${asset.ipAddress || asset.hostname} deleted`,
          timestamp: new Date().toISOString(),
        }),
      },
    });

    return NextResponse.json({
      success: true,
      message: 'Asset deleted successfully',
      data: { id },
    });
  } catch (error) {
    console.error('Error deleting asset:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// Helper functions
// ============================================================================

function calculateVulnStatistics(vulns: any[]): {
  total: number;
  bySeverity: Record<string, number>;
  byVerification: Record<string, number>;
  avgCvssScore: number;
  verifiedTruePositive: number;
  confirmedFalsePositive: number;
} {
  const bySeverity: Record<string, number> = {};
  const byVerification: Record<string, number> = {};
  let totalCvss = 0;

  for (const vuln of vulns) {
    // Count by severity
    bySeverity[vuln.severity] = (bySeverity[vuln.severity] || 0) + 1;
    
    // Count by verification status
    byVerification[vuln.verificationStatus] = (byVerification[vuln.verificationStatus] || 0) + 1;
    
    // Sum CVSS scores
    if (vuln.cvssScore) {
      totalCvss += vuln.cvssScore;
    }
  }

  return {
    total: vulns.length,
    bySeverity,
    byVerification,
    avgCvssScore: vulns.length > 0 ? Math.round((totalCvss / vulns.length) * 10) / 10 : 0,
    verifiedTruePositive: byVerification['VERIFIED_TRUE_POSITIVE'] || 0,
    confirmedFalsePositive: byVerification['CONFIRMED_FALSE_POSITIVE'] || 0,
  };
}

function calculateAssetRiskScore(vulns: any[]): number {
  if (!vulns || vulns.length === 0) return 0;

  let score = 0;
  
  for (const vuln of vulns) {
    const multiplier = {
      CRITICAL: 25,
      HIGH: 15,
      MEDIUM: 8,
      LOW: 3,
      INFO: 0.5,
    };

    const baseMultiplier = multiplier[vuln.severity as keyof typeof multiplier] || 1;
    
    // Adjust based on CVSS score if available
    const cvssAdjustment = vuln.cvssScore ? (vuln.cvssScore / 10) : 0.5;
    
    // Adjust based on verification status
    const verificationAdjustment = 
      vuln.verificationStatus === 'VERIFIED_TRUE_POSITIVE' ? 1.2 :
      vuln.verificationStatus === 'CONFIRMED_FALSE_POSITIVE' ? 0 :
      vuln.falsePositive ? 0.3 : 1;

    score += baseMultiplier * cvssAdjustment * verificationAdjustment;
  }

  return Math.min(100, Math.round(score));
}

function getRiskLevel(score: number): string {
  if (score >= 70) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 30) return 'Medium';
  if (score > 0) return 'Low';
  return 'Minimal';
}

function groupServicesByType(services: any[]): Record<string, number> {
  const grouped: Record<string, number> = {};
  
  for (const svc of services) {
    const key = svc.product || svc.service || 'unknown';
    grouped[key] = (grouped[key] || 0) + 1;
  }
  
  return grouped;
}

function groupVulnsByCategory(vulns: any[]): Record<string, number> {
  const grouped: Record<string, number> = {};
  
  for (const vuln of vulns) {
    const cat = vuln.category || 'UNKNOWN';
    grouped[cat] = (grouped[cat] || 0) + 1;
  }
  
  // Sort by count descending
  return Object.fromEntries(
    Object.entries(grouped).sort(([, a], [, b]) => b - a)
  );
}
