/**
 * Enterprise Security Audit Platform - Vulnerability Detail API
 * Handles individual vulnerability operations: get details, update, delete
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { sanitizeErrorMessage } from '@/lib/utils';

// ============================================================================
// GET /api/vulnerabilities/[id] - Get detailed vulnerability information
// ============================================================================
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    const vuln = await db.vulnerability.findUnique({
      where: { id },
      include: {
        asset: {
          select: {
            id: true,
            ipAddress: true,
            hostname: true,
            assetType: true,
            osGuess: true,
            status: true,
          },
        },
        service: {
          select: {
            id: true,
            port: true,
            protocol: true,
            service: true,
            product: true,
            version: true,
          },
        },
      },
    });

    if (!vuln) {
      return NextResponse.json(
        { success: false, error: 'Vulnerability not found' },
        { status: 404 }
      );
    }

    // Parse JSON fields
    let requestDetails = null;
    try {
      requestDetails = vuln.requestDetails ? JSON.parse(vuln.requestDetails) : null;
    } catch {
      requestDetails = null;
    }

    let references = null;
    try {
      references = vuln.references ? JSON.parse(vuln.references) : null;
    } catch {
      references = null;
    }

    // Get related vulnerabilities on same asset (for context)
    const relatedVulns = await db.vulnerability.findMany({
      where: {
        assetId: vuln.assetId,
        id: { not: id },
        severity: { in: ['CRITICAL', 'HIGH'] },
      },
      take: 5,
      select: {
        id: true,
        title: true,
        severity: true,
        category: true,
        cvssScore: true,
      },
    });

    return NextResponse.json({
      success: true,
      data: {
        // Basic info
        id: vuln.id,
        title: vuln.title,
        description: vuln.description,
        
        // Classification
        category: vuln.category,
        severity: vuln.severity,
        cvssScore: vuln.cvssScore,
        cvssVector: vuln.cvssVector,
        
        // References
        cveId: vuln.cveId,
        cweId: vuln.cweId,
        owaspCategory: vuln.owaspCategory,
        references,
        
        // Location & Evidence
        location: vuln.location,
        payloadUsed: vuln.payloadUsed,
        rawResponse: vuln.rawResponse,
        requestDetails,
        
        // Verification status
        verificationStatus: vuln.verificationStatus,
        confidence: vuln.confidence,
        falsePositive: vuln.falsePositive,
        
        // Remediation
        remediation: vuln.remediation,
        
        // Timestamps
        discoveredAt: vuln.discoveredAt,
        updatedAt: vuln.discoveredAt, // Using discoveredAt as fallback since updatedAt may not exist
        discoveredBy: vuln.discoveredBy,
        
        // Related entities
        asset: vuln.asset,
        service: vuln.service,
        
        // Related vulnerabilities for context
        relatedVulnerabilities: relatedVulns,
        
        // Severity color for UI
        severityColor: getSeverityColor(vuln.severity),
        
        // Risk level text
        riskLevel: getRiskLevel(vuln.cvssScore),
      },
    });
  } catch (error) {
    console.error('Error fetching vulnerability details:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// PATCH /api/vulnerabilities/[id] - Update vulnerability (status, notes, etc.)
// ============================================================================
export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Check if vulnerability exists
    const existingVuln = await db.vulnerability.findUnique({
      where: { id },
    });

    if (!existingVuln) {
      return NextResponse.json(
        { success: false, error: 'Vulnerability not found' },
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
      'verificationStatus',
      'falsePositive',
      'confidence',
      'remediation',
      'description',
      'notes',
      'severity',
      'cvssScore',
    ];

    const updateData: Record<string, any> = {};
    
    for (const field of allowedFields) {
      if (body[field] !== undefined) {
        if (field === 'references' && Array.isArray(body[field])) {
          updateData[field] = JSON.stringify(body[field]);
        } else {
          updateData[field] = body[field];
        }
      }
    }

    // Handle specific status transitions
    if (body.falsePositive === true) {
      updateData.verificationStatus = 'CONFIRMED_FALSE_POSITIVE';
    } else if (body.verificationStatus === 'VERIFIED_TRUE_POSITIVE') {
      updateData.falsePositive = false;
    }

    // Update the vulnerability
    const updatedVuln = await db.vulnerability.update({
      where: { id },
      data: updateData,
    });

    // Log the action
    await db.auditLog.create({
      data: {
        action: 'VULN_UPDATE',
        category: 'API_CALL',
        resourceType: 'VULNERABILITY',
        resourceId: id,
        details: JSON.stringify({
          updatedFields: Object.keys(updateData),
          timestamp: new Date().toISOString(),
        }),
      },
    });

    return NextResponse.json({
      success: true,
      message: 'Vulnerability updated successfully',
      data: updatedVuln,
    });
  } catch (error) {
    console.error('Error updating vulnerability:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// DELETE /api/vulnerabilities/[id] - Delete a vulnerability record
// ============================================================================
export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Check if vulnerability exists
    const vuln = await db.vulnerability.findUnique({
      where: { id },
      select: { id: true, title: true },
    });

    if (!vuln) {
      return NextResponse.json(
        { success: false, error: 'Vulnerability not found' },
        { status: 404 }
      );
    }

    // Delete the vulnerability
    await db.vulnerability.delete({ where: { id } });

    // Log the deletion
    await db.auditLog.create({
      data: {
        action: 'VULN_DELETE',
        category: 'API_CALL',
        resourceType: 'VULNERABILITY',
        resourceId: id,
        details: JSON.stringify({
          message: `Vulnerability "${vuln.title}" deleted`,
          timestamp: new Date().toISOString(),
        }),
      },
    });

    return NextResponse.json({
      success: true,
      message: 'Vulnerability deleted successfully',
      data: { id },
    });
  } catch (error) {
    console.error('Error deleting vulnerability:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// Helper functions
// ============================================================================

function getSeverityColor(severity: string): string {
  const colors: Record<string, string> = {
    CRITICAL: '#dc2626',   // red-600
    HIGH: '#ea580c',       // orange-600
    MEDIUM: '#ca8a04',     // yellow-600
    LOW: '#2563eb',        // blue-600
    INFO: '#6b7280',       // gray-500
  };
  return colors[severity?.toUpperCase()] || '#6b7280';
}

function getRiskLevel(cvssScore: number | null): string {
  if (!cvssScore) return 'Unknown';
  if (cvssScore >= 9.0) return 'Critical';
  if (cvssScore >= 7.0) return 'High';
  if (cvssScore >= 4.0) return 'Medium';
  if (cvssScore > 0) return 'Low';
  return 'Informational';
}
