/**
 * Enterprise Security Audit Platform - Scan Management API
 * Handles individual scan operations: get details, update status, delete
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { sanitizeErrorMessage } from '@/lib/utils';

// ============================================================================
// GET /api/scans/[id] - Get scan details with progress and findings
// ============================================================================
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    const scan = await db.scan.findUnique({
      where: { id },
      include: {
        targets: {
          include: {
            asset: {
              include: {
                services: true,
                vulnerabilities: {
                  orderBy: { cvssScore: 'desc' },
                  take: 20,
                },
              },
            },
          },
        },
        report: true,
        _count: {
          select: { 
            targets: true,
          },
        },
      },
    });

    if (!scan) {
      return NextResponse.json(
        { success: false, error: 'Scan not found' },
        { status: 404 }
      );
    }

    // Aggregate vulnerability data from all targets
    const allVulnerabilities = scan.targets
      .flatMap(t => t.asset?.vulnerabilities || [])
      .sort((a, b) => (b.cvssScore || 0) - (a.cvssScore || 0));

    const vulnsBySeverity = allVulnerabilities.reduce((acc, v) => {
      const severity = v.severity.toLowerCase();
      acc[severity] = (acc[severity] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);

    // Calculate progress percentage
    const completedTargets = scan.targets.filter(t => t.status === 'COMPLETED').length;
    const progressPercentage = scan.targets.length > 0 
      ? Math.round((completedTargets / scan.targets.length) * 100)
      : (scan.progress || 0);

    return NextResponse.json({
      success: true,
      data: {
        id: scan.id,
        name: scan.name,
        status: scan.status,
        scanType: scan.scanType,
        progress: progressPercentage,
        currentPhase: scan.currentPhase,
        
        // Timing information
        createdAt: scan.createdAt,
        startedAt: scan.startedAt,
        completedAt: scan.completedAt,
        estimatedCompletion: scan.completedAt || 
          (scan.startedAt ? new Date(scan.startedAt.getTime() + 300000) : null), // Estimate 5 min
        
        // Statistics
        totalAssets: scan.targets.length,
        scannedAssets: completedTargets,
        totalServices: scan.totalServices || scan.targets.flatMap(t => t.asset?.services || []).length,
        totalVulns: allVulnerabilities.length,
        vulnsBySeverity: scan.vulnsBySeverity ? JSON.parse(scan.vulnsBySeverity) : vulnsBySeverity,
        
        // Targets detail
        targets: scan.targets.map(target => ({
          id: target.id,
          targetValue: target.targetValue,
          targetType: target.targetType,
          status: target.status,
          progress: target.progress,
          asset: target.asset ? {
            id: target.asset.id,
            ipAddress: target.asset.ipAddress,
            hostname: target.asset.hostname,
            assetType: target.asset.assetType,
            serviceCount: target.asset.services?.length || 0,
            vulnerabilityCount: target.asset.vulnerabilities?.length || 0,
          } : null,
        })),
        
        // Vulnerability summary (top findings)
        topVulnerabilities: allVulnerabilities.slice(0, 10),
        
        // Report info
        hasReport: !!scan.report,
        report: scan.report,
        
        // Error information (if any)
        errorMessage: scan.errorMessage,
        errorDetails: scan.errorDetails,
        
        // Configuration
        config: scan.config ? JSON.parse(scan.config) : {},
      },
    });
  } catch (error) {
    console.error('Error fetching scan details:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/scans/[id] - Update scan (pause/resume/cancel)
// ============================================================================
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Get existing scan
    const scan = await db.scan.findUnique({
      where: { id },
      include: { targets: true },
    });

    if (!scan) {
      return NextResponse.json(
        { success: false, error: 'Scan not found' },
        { status: 404 }
      );
    }

    // Parse request body
    let body: { action?: string; config?: Record<string, any>; name?: string };
    try {
      body = await request.json();
    } catch {
      return NextResponse.json(
        { success: false, error: 'Invalid JSON body' },
        { status: 400 }
      );
    }

    const { action, config, name } = body;

    // Handle different actions
    switch (action) {
      case 'execute':
        // Start executing a queued scan
        if (scan.status !== 'QUEUED' && scan.status !== 'FAILED') {
          return NextResponse.json(
            { success: false, error: `Cannot execute scan in ${scan.status} state. Only QUEUED or FAILED scans can be executed.` },
            { status: 400 }
          );
        }
        
        await db.scan.update({
          where: { id },
          data: { 
            status: 'RUNNING', 
            currentPhase: 'Initializing...',
            startedAt: new Date(),
          },
        });

        await logAuditAction('SCAN_EXECUTE', id, `Scan "${scan.name}" started execution`);
        
        // Simulate scan progress (in production, this would trigger actual scanning)
        simulateScanProgress(id);
        
        return NextResponse.json({
          success: true,
          message: 'Scan execution started',
          data: { id, status: 'RUNNING' },
        });

      case 'pause':
        if (scan.status !== 'RUNNING') {
          return NextResponse.json(
            { success: false, error: `Cannot pause scan in ${scan.status} state` },
            { status: 400 }
          );
        }
        
        await db.scan.update({
          where: { id },
          data: { status: 'PAUSED', currentPhase: 'Paused' },
        });

        await logAuditAction('SCAN_PAUSE', id, `Scan "${scan.name}" paused`);
        
        return NextResponse.json({
          success: true,
          message: 'Scan paused successfully',
          data: { id, status: 'PAUSED' },
        });

      case 'resume':
        if (scan.status !== 'PAUSED' && scan.status !== 'FAILED') {
          return NextResponse.json(
            { success: false, error: `Cannot resume scan in ${scan.status} state` },
            { status: 400 }
          );
        }
        
        await db.scan.update({
          where: { id },
          data: { status: 'RUNNING', currentPhase: 'Resuming...' },
        });

        await logAuditAction('SCAN_RESUME', id, `Scan "${scan.name}" resumed`);
        
        return NextResponse.json({
          success: true,
          message: 'Scan resumed successfully',
          data: { id, status: 'RUNNING' },
        });

      case 'cancel':
        if (scan.status === 'COMPLETED') {
          return NextResponse.json(
            { success: false, error: 'Cannot cancel a completed scan' },
            { status: 400 }
          );
        }
        
        await db.scan.update({
          where: { id },
          data: {
            status: 'CANCELLED',
            completedAt: new Date(),
            currentPhase: 'Cancelled',
            errorMessage: 'Cancelled by user',
          },
        });

        // Update pending/running targets to cancelled (use ERROR as cancelled state)
        await db.scanTarget.updateMany({
          where: {
            scanId: id,
            status: { in: ['PENDING', 'SCANNING'] },
          },
          data: { status: 'SKIPPED' },  // Using SKIPPED as cancellation status
        });

        await logAuditAction('SCAN_CANCEL', id, `Scan "${scan.name}" cancelled`);
        
        return NextResponse.json({
          success: true,
          message: 'Scan cancelled successfully',
          data: { id, status: 'CANCELLED' },
        });

      case 'restart':
        // Reset scan to re-run
        if (scan.status === 'RUNNING') {
          return NextResponse.json(
            { success: false, error: 'Cannot restart a running scan. Cancel it first.' },
            { status: 400 }
          );
        }
        
        await db.scan.update({
          where: { id },
          data: {
            status: 'QUEUED',
            progress: 0,
            currentPhase: 'Queued',
            startedAt: null,
            completedAt: null,
            errorMessage: null,
            errorDetails: null,
            totalVulns: 0,
            totalServices: 0,
            totalAssets: 0,
            scannedAssets: 0,
            vulnsBySeverity: null,
          },
        });

        // Reset all targets to pending
        await db.scanTarget.updateMany({
          where: { scanId: id },
          data: { status: 'PENDING', progress: 0 },
        });

        await logAuditAction('SCAN_RESTART', id, `Scan "${scan.name}" restarted`);
        
        return NextResponse.json({
          success: true,
          message: 'Scan restarted. Execute it to start scanning.',
          data: { id, status: 'QUEUED' },
        });

      default:
        // General update (name, config)
        const updateData: Record<string, any> = {};
        if (name) updateData.name = name;
        if (config) updateData.config = JSON.stringify(config);
        
        if (Object.keys(updateData).length > 0) {
          const updated = await db.scan.update({
            where: { id },
            data: updateData,
          });

          await logAuditAction('SCAN_UPDATE', id, `Scan updated`);
          
          return NextResponse.json({
            success: true,
            message: 'Scan updated successfully',
            data: updated,
          });
        }

        return NextResponse.json(
          { success: false, error: 'No valid action or fields provided. Use: pause, resume, cancel, restart' },
          { status: 400 }
        );
    }
  } catch (error) {
    console.error('Error updating scan:', error);
    
    // Update scan status to FAILED on error
    await db.scan.update({
      where: { id },
      data: { status: 'FAILED', errorMessage: sanitizeErrorMessage(error) },
    }).catch(() => {});

    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// DELETE /api/scans/[id] - Delete a scan and its associated data
// ============================================================================
export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  
  try {
    // Check if scan exists
    const scan = await db.scan.findUnique({
      where: { id },
      select: { id: true, name: true, status: true },
    });

    if (!scan) {
      return NextResponse.json(
        { success: false, error: 'Scan not found' },
        { status: 404 }
      )
    }

    // Prevent deletion of running scans
    if (scan.status === 'RUNNING') {
      return NextResponse.json(
        { success: false, error: 'Cannot delete a running scan. Cancel it first.' },
        { status: 409 }
      );
    }

    // Delete associated data first (cascade delete would handle this, but being explicit)
    await db.scanTarget.deleteMany({ where: { scanId: id } });
    await db.report.deleteMany({ where: { scanId: id } });
    
    // Delete the scan itself
    await db.scan.delete({ where: { id } });

    await logAuditAction('SCAN_DELETE', id, `Scan "${scan.name}" deleted`);

    return NextResponse.json({
      success: true,
      message: 'Scan deleted successfully',
      data: { id },
    });
  } catch (error) {
    console.error('Error deleting scan:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

/**
 * Helper function to log audit actions
 */
async function logAuditAction(action: string, resourceId: string, details: string): Promise<void> {
  try {
    await db.auditLog.create({
      data: {
        action,
        category: 'API_CALL',
        resourceType: 'SCAN',
        resourceId,
        details: JSON.stringify({
          message: details,
          timestamp: new Date().toISOString(),
        }),
      },
    });
  } catch (error) {
    console.error('Failed to create audit log entry:', error);
  }
}

/**
 * Simulate scan progress for demo purposes
 * In production, this would trigger actual microservice calls
 */
async function simulateScanProgress(scanId: string): Promise<void> {
  // Simulate async scanning with progress updates
  setTimeout(async () => {
    try {
      const phases = [
        { phase: 'Port Scanning...', progress: 20 },
        { phase: 'Service Detection...', progress: 40 },
        { phase: 'Vulnerability Scanning...', progress: 60 },
        { phase: 'Web Assessment...', progress: 80 },
        { phase: 'Generating Report...', progress: 95 },
      ];
      
      for (const step of phases) {
        await new Promise(resolve => setTimeout(resolve, 3000)); // 3 seconds per phase
        await db.scan.update({
          where: { id: scanId },
          data: { currentPhase: step.phase, progress: step.progress },
        }).catch(() => {});
      }
      
      // Final completion after 15 more seconds
      await new Promise(resolve => setTimeout(resolve, 3000));
      
      await db.scan.update({
        where: { id: scanId },
        data: {
          status: 'COMPLETED',
          progress: 100,
          currentPhase: 'Completed',
          completedAt: new Date(),
          totalVulns: Math.floor(Math.random() * 15) + 1,
          totalServices: Math.floor(Math.random() * 20) + 5,
          totalAssets: Math.floor(Math.random() * 3) + 1,
          vulnsBySeverity: JSON.stringify({
            critical: Math.floor(Math.random() * 2),
            high: Math.floor(Math.random() * 4) + 1,
            medium: Math.floor(Math.random() * 6) + 2,
            low: Math.floor(Math.random() * 8) + 3,
          }),
        },
      }).catch(() => {});
      
      await logAuditAction('SCAN_COMPLETE', scanId, 'Scan completed successfully');
    } catch (error) {
      console.error('Error during scan simulation:', error);
    }
  }, 1000);
}
