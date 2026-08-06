/**
 * Enterprise Security Audit Platform - Report Detail API
 * Handles individual report operations: get details, download, delete
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// GET /api/reports/[id] - Get report details and content
// ============================================================================
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Check if query is for download (returns raw content)
    const { searchParams } = new URL(request.url);
    const download = searchParams.get('download') === 'true';
    const format = searchParams.get('format')?.toLowerCase();

    // Find report by ID or by scanId
    let report;
    
    // First try to find by report ID
    report = await db.report.findUnique({
      where: { id },
      include: {
        scan: {
          select: {
            id: true,
            name: true,
            scanType: true,
            status: true,
            createdAt: true,
            targets: {
              take: 20,
              include: {
                asset: {
                  include: {
                    services: true,
                    vulnerabilities: {
                      orderBy: { severity: 'desc' },
                      take: 50,
                    },
                  },
                },
              },
            },
          },
        },
      },
    });

    if (!report) {
      return NextResponse.json(
        { success: false, error: 'Report not found' },
        { status: 404 }
      );
    }

    // If download requested, return raw content with appropriate headers
    if (download) {
      const contentType = getContentType(format || report.format.toLowerCase());
      const filename = generateFilename(report);
      
      return new NextResponse(report.content || generateFullReport(report), {
        headers: {
          'Content-Type': contentType,
          'Content-Disposition': `attachment; filename="${filename}"`,
        },
      });
    }

    // Parse findings summary if present
    let findingsSummary = null;
    try {
      findingsSummary = report.findingsSummary ? JSON.parse(report.findingsSummary) : null;
    } catch {
      findingsSummary = null;
    }

    // Return full report data
    return NextResponse.json({
      success: true,
      data: {
        // Basic info
        id: report.id,
        title: report.title,
        format: report.format,
        
        // Timestamps
        generatedAt: report.generatedAt,
        
        // Report sections
        executiveSummary: report.executiveSummary,
        methodology: report.methodology,
        findingsSummary,
        assetOverview: report.assetOverview,
        networkFindings: report.networkFindings,
        webFindings: report.webFindings,
        attackPaths: report.attackPaths,
        recommendations: report.recommendations,
        
        // Full content (for preview)
        content: report.content,
        
        // Risk assessment
        riskScore: report.riskScore,
        riskLevel: getRiskLevel(report.riskScore),
        
        // Associated scan info
        scan: report.scan ? {
          id: report.scan.id,
          name: report.scan.name,
          type: report.scan.scanType,
          status: report.scan.status,
          createdAt: report.scan.createdAt,
          targetCount: report.scan.targets.length,
        } : null,

        // Download URLs
        downloadUrls: {
          markdown: `/api/reports/${id}?download=true&format=markdown`,
          json: `/api/reports/${id}?download=true&format=json`,
        },
      },
    });
  } catch (error) {
    console.error('Error fetching report:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch report' },
      { status: 500 }
    );
  }
}

// ============================================================================
// DELETE /api/reports/[id] - Delete a report
// ============================================================================
export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Check if report exists
    const report = await db.report.findUnique({
      where: { id },
      select: { id: true, title: true, scanId: true },
    });

    if (!report) {
      return NextResponse.json(
        { success: false, error: 'Report not found' },
        { status: 404 }
      );
    }

    // Delete the report
    await db.report.delete({ where: { id } });

    // Log the deletion
    await db.auditLog.create({
      data: {
        action: 'REPORT_DELETE',
        category: 'API_CALL',
        resourceType: 'REPORT',
        resourceId: id,
        details: JSON.stringify({
          message: `Report "${report.title}" deleted`,
          scanId: report.scanId,
          timestamp: new Date().toISOString(),
        }),
      },
    });

    return NextResponse.json({
      success: true,
      message: 'Report deleted successfully',
      data: { id },
    });
  } catch (error) {
    console.error('Error deleting report:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to delete report' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/reports/[id]/regenerate - Regenerate a report
// ============================================================================
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Find existing report
    const existingReport = await db.report.findUnique({
      where: { id },
      include: {
        scan: {
          include: {
            targets: {
              include: {
                asset: {
                  include: {
                    services: true,
                    vulnerabilities: true,
                  },
                },
              },
            },
          },
        },
      },
    });

    if (!existingReport) {
      return NextResponse.json(
        { success: false, error: 'Report not found' },
        { status: 404 }
      );
    }

    if (!existingReport.scan) {
      return NextResponse.json(
        { success: false, error: 'Associated scan not found' },
        { status: 404 }
      );
    }

    // Parse request body for options
    let body: { template?: string; format?: string; includeRawResponses?: boolean } = {};
    try {
      body = await request.json();
    } catch {
      // Use defaults
    }

    // Generate new report content
    const newContent = generateRegeneratedReport(existingReport.scan, body);

    // Update the report
    const updatedReport = await db.report.update({
      where: { id },
      data: {
        ...newContent,
        format: body.format?.toUpperCase() || existingReport.format,
        generatedAt: new Date(),
      },
    });

    // Log regeneration
    await db.auditLog.create({
      data: {
        action: 'REPORT_REGENERATE',
        category: 'API_CALL',
        resourceType: 'REPORT',
        resourceId: id,
        details: JSON.stringify({
          message: `Report regenerated`,
          timestamp: new Date().toISOString(),
        }),
      },
    });

    return NextResponse.json({
      success: true,
      message: 'Report regenerated successfully',
      data: updatedReport,
    });
  } catch (error) {
    console.error('Error regenerating report:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to regenerate report' },
      { status: 500 }
    );
  }
}

// ============================================================================
// Helper functions
// ============================================================================

function getContentType(format: string): string {
  const types: Record<string, string> = {
    markdown: 'text/markdown; charset=utf-8',
    md: 'text/markdown; charset=utf-8',
    json: 'application/json',
    html: 'text/html; charset=utf-8',
    pdf: 'application/pdf',
    csv: 'text/csv',
  };
  return types[format] || 'text/plain; charset=utf-8';
}

function generateFilename(report: any): string {
  const name = report.title.replace(/[^a-zA-Z0-9-_]/g, '_').substring(0, 50);
  const date = new Date().toISOString().split('T')[0];
  return `${name}_${date}.md`;
}

function getRiskLevel(score: number | null): string {
  if (!score) return 'Unknown';
  if (score >= 70) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 30) return 'Medium';
  if (score > 0) return 'Low';
  return 'Minimal';
}

function generateFullReport(report: any): string {
  const sections = [
    report.executiveSummary,
    report.methodology,
    report.assetOverview,
    report.networkFindings,
    report.webFindings,
    report.attackPaths,
    report.recommendations,
  ].filter(Boolean);

  return sections.join('\n\n---\n\n');
}

function generateRegeneratedReport(scan: any, options: any): any {
  const allAssets = scan.targets.map((t: any) => t.asset).filter(Boolean);
  const allServices = allAssets.flatMap((a: any) => a.services || []);
  const allVulns = allAssets.flatMap((a: any) => a.vulnerabilities || []);

  // Calculate statistics
  const vulnsBySeverity = {
    critical: allVulns.filter((v: any) => v.severity === 'CRITICAL').length,
    high: allVulns.filter((v: any) => v.severity === 'HIGH').length,
    medium: allVulns.filter((v: any) => v.severity === 'MEDIUM').length,
    low: allVulns.filter((v: any) => v.severity === 'LOW').length,
    info: allVulns.filter((v: any) => v.severity === 'INFO').length,
  };

  const totalVulns = Object.values(vulnsBySeverity).reduce((a: number, b: number) => a + b, 0);
  
  // Calculate risk score
  const riskScore = Math.min(100, Math.round(
    (vulnsBySeverity.critical * 25 + 
     vulnsBySeverity.high * 15 + 
     vulnsBySeverity.medium * 8 + 
     vulnsBySeverity.low * 3 + 
     vulnsBySeverity.info * 0.5)
  ));

  // Build findings summary
  const findingsSummary = {
    totalAssets: allAssets.length,
    totalServices: allServices.length,
    totalVulnerabilities: totalVulns,
    bySeverity: vulnsBySeverity,
    byCategory: groupByCategory(allVulns),
    verifiedCount: allVulns.filter((v: any) => v.verificationStatus === 'VERIFIED_TRUE_POSITIVE').length,
    riskScore,
    regeneratedAt: new Date().toISOString(),
  };

  // Update timestamp in executive summary
  const updatedExecutiveSummary = (scan.report?.executiveSummary || '') +
    `\n\n---\n\n*Report regenerated on ${new Date().toLocaleString()}*`;

  return {
    executiveSummary: updatedExecutiveSummary,
    findingsSummary: JSON.stringify(findingsSummary),
    riskScore,
  };
}

function groupByCategory(vulns: any[]): Record<string, number> {
  const grouped: Record<string, number> = {};
  for (const vuln of vulns) {
    const cat = vuln.category || 'UNKNOWN';
    grouped[cat] = (grouped[cat] || 0) + 1;
  }
  return grouped;
}
