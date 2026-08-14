/**
 * Scan-Specific Report Generation API
 * Generates professional security audit reports based on actual scan results
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// GET /api/reports/scan/[scanId] - Get or generate report for a specific scan
// ============================================================================
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ scanId: string }> }
) {
  try {
    const { scanId } = await params;
    
    // Fetch complete scan data with all related information
    const scan = await db.scan.findUnique({
      where: { id: scanId },
      include: {
        targets: {
          include: {
            asset: {
              include: {
                services: true,
                vulnerabilities: {
                  orderBy: { severity: 'desc' },
                },
              },
            },
          },
        },
        report: true,
      },
    });

    if (!scan) {
      return NextResponse.json(
        { success: false, error: 'Scan not found' },
        { status: 404 }
      );
    }

    // Extract all vulnerabilities from all targets
    const allVulns = scan.targets.flatMap((target: any) =>
      (target.asset?.vulnerabilities || []).map((vuln: any) => ({
        ...vuln,
        targetValue: target.targetValue,
        targetType: target.targetType,
      }))
    );

    // Extract all services
    const allServices = scan.targets.flatMap((target: any) =>
      target.asset?.services || []
    );

    // Calculate severity counts
    const severityCounts = {
      CRITICAL: allVulns.filter((v: any) => v.severity === 'CRITICAL').length,
      HIGH: allVulns.filter((v: any) => v.severity === 'HIGH').length,
      MEDIUM: allVulns.filter((v: any) => v.severity === 'MEDIUM').length,
      LOW: allVulns.filter((v: any) => v.severity === 'LOW').length,
      INFO: allVulns.filter((v: any) => v.severity === 'INFO').length,
    };

    const totalVulns = allVulns.length;

    // Calculate risk score
    const riskScore = Math.min(100, Math.round(
      (severityCounts.CRITICAL * 25 +
        severityCounts.HIGH * 15 +
        severityCounts.MEDIUM * 8 +
        severityCounts.LOW * 3 +
        severityCounts.INFO * 0.5)
    ));

    // Group vulnerabilities by category
    const vulnsByCategory: Record<string, number> = {};
    for (const vuln of allVulns) {
      const cat = vuln.category || 'UNKNOWN';
      vulnsByCategory[cat] = (vulnsByCategory[cat] || 0) + 1;
    }

    // Build report data
    const reportData = {
      scan: {
        id: scan.id,
        name: scan.name,
        scanType: scan.scanType,
        status: scan.status,
        progress: scan.progress,
        startedAt: scan.startedAt,
        completedAt: scan.completedAt,
        createdAt: scan.createdAt,
        totalTargets: scan.targets.length,
      },
      targets: scan.targets.map((t: any) => ({
        id: t.id,
        targetValue: t.targetValue,
        targetType: t.targetType,
        status: t.status,
        asset: t.asset ? {
          id: t.asset.id,
          ipAddress: t.asset.ipAddress,
          hostname: t.asset.hostname,
          assetType: t.asset.assetType,
          osGuess: t.asset.osGuess,
          servicesCount: (t.asset.services || []).length,
          vulnsCount: (t.asset.vulnerabilities || []).length,
        } : null,
      })),
      vulnerabilities: allVulns.map((v: any) => ({
        id: v.id,
        title: v.title,
        description: v.description,
        severity: v.severity,
        category: v.category,
        cvssScore: v.cvssScore,
        location: v.location,
        evidence: v.evidence,
        verificationStatus: v.verificationStatus,
        discoveredAt: v.discoveredAt,
        remediation: v.remediation,
        targetValue: v.targetValue,
      })),
      services: allServices.map((s: any) => ({
        port: s.port,
        protocol: s.protocol,
        service: s.service,
        product: s.product,
        version: s.version,
      })),
      statistics: {
        totalVulns,
        severityCounts,
        riskScore,
        totalAssets: new Set(scan.targets.map((t: any) => t.assetId).filter(Boolean)).size,
        totalServices: allServices.length,
        verifiedTruePositive: allVulns.filter((v: any) => v.verificationStatus === 'VERIFIED_TRUE_POSITIVE').length,
        byCategory: vulnsByCategory,
      },
      existingReport: scan.report,
      generatedAt: new Date().toISOString(),
    };

    return NextResponse.json({
      success: true,
      data: reportData,
    });
  } catch (error) {
    console.error('Error generating scan report:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to generate scan report' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/reports/scan/[scanId] - Generate and save report for a specific scan
// ============================================================================
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ scanId: string }> }
) {
  try {
    const { scanId } = await params;
    const body = await request.json();
    const { format = 'HTML', reportType = 'full' } = body;

    // Fetch complete scan data
    const scan = await db.scan.findUnique({
      where: { id: scanId },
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
        report: true,
      },
    });

    if (!scan) {
      return NextResponse.json(
        { success: false, error: 'Scan not found' },
        { status: 404 }
      );
    }

    // Extract vulnerabilities and calculate statistics
    const allVulns = scan.targets.flatMap((target: any) =>
      target.asset?.vulnerabilities || []
    );

    const severityCounts = {
      CRITICAL: allVulns.filter((v: any) => v.severity === 'CRITICAL').length,
      HIGH: allVulns.filter((v: any) => v.severity === 'HIGH').length,
      MEDIUM: allVulns.filter((v: any) => v.severity === 'MEDIUM').length,
      LOW: allVulns.filter((v: any) => v.severity === 'LOW').length,
      INFO: allVulns.filter((v: any) => v.severity === 'INFO').length,
    };

    const totalVulns = allVulns.length;
    const riskScore = Math.min(100, Math.round(
      (severityCounts.CRITICAL * 25 + severityCounts.HIGH * 15 +
       severityCounts.MEDIUM * 8 + severityCounts.LOW * 3)
    ));

    // Generate HTML report content
    const htmlContent = generateProfessionalHtmlReport({
      scan,
      vulnerabilities: allVulns,
      severityCounts,
      totalVulns,
      riskScore,
      reportType,
    });

    // Check if report already exists
    if (scan.report) {
      // Update existing report
      await db.report.update({
        where: { scanId },
        data: {
          title: `Security Audit Report - ${scan.name}`,
          format: format.toUpperCase(),
          content: htmlContent,
          executiveSummary: generateExecutiveSummary(scan, allVulns, riskScore),
          findingsSummary: JSON.stringify({ severityCounts, totalVulns, riskScore }),
          riskScore,
          recommendations: generateRecommendationsText(allVulns),
          generatedAt: new Date(),
        },
      });
    } else {
      // Create new report
      await db.report.create({
        data: {
          scanId,
          title: `Security Audit Report - ${scan.name}`,
          format: format.toUpperCase(),
          content: htmlContent,
          executiveSummary: generateExecutiveSummary(scan, allVulns, riskScore),
          findingsSummary: JSON.stringify({ severityCounts, totalVulns, riskScore }),
          riskScore,
          recommendations: generateRecommendationsText(allVulns),
        },
      });
    }

    return NextResponse.json({
      success: true,
      data: {
        content: htmlContent,
        format: format.toUpperCase(),
        filename: `security-report-${scan.name}-${new Date().toISOString().split('T')[0]}.html`,
        scanName: scan.name,
        statistics: { severityCounts, totalVulns, riskScore },
      },
      message: 'Report generated successfully',
    });
  } catch (error) {
    console.error('Error creating scan report:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to create scan report' },
      { status: 500 }
    );
  }
}

// ============================================================================
// REPORT GENERATION HELPERS
// ============================================================================

function generateProfessionalHtmlReport(params: {
  scan: any;
  vulnerabilities: any[];
  severityCounts: Record<string, number>;
  totalVulns: number;
  riskScore: number;
  reportType: string;
}): string {
  const { scan, vulnerabilities, severityCounts, totalVulns, riskScore, reportType } = params;
  
  const riskLevel = riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  const riskColor = riskScore >= 70 ? '#dc2626' : riskScore >= 50 ? '#ea580c' : riskScore >= 30 ? '#ca8a04' : '#16a34a';
  
  const now = new Date().toLocaleString();
  const targets = scan.targets.map((t: any) => t.targetValue).join(', ');

  // Vulnerability table rows
  const vulnRows = vulnerabilities.length > 0 
    ? vulnerabilities.slice(0, 100).map(v => {
        const sevColor = v.severity === 'CRITICAL' ? '#dc2626' : 
                        v.severity === 'HIGH' ? '#ea580c' : 
                        v.severity === 'MEDIUM' ? '#ca8a04' : 
                        v.severity === 'LOW' ? '#2563eb' : '#64748b';
        return `
        <tr>
          <td><span style="color:${sevColor};font-weight:600;font-size:11px">${v.severity}</span></td>
          <td style="font-weight:500">${escapeHtml(v.title)}</td>
          <td>${escapeHtml(v.category || '-')}</td>
          <td>${v.cvssScore || '-'}</td>
          <td style="font-size:12px;font-family:monospace">${escapeHtml(v.location || '-')}</td>
          <td>${v.verificationStatus || '-'}</td>
        </tr>`;
      }).join('')
    : '<tr><td colspan="6" style="text-align:center;color:#64748b;padding:20px">No vulnerabilities found</td></tr>';

  // Category breakdown
  const categoryBreakdown = Object.entries(
    vulnerabilities.reduce((acc: Record<string, number>, v: any) => {
      const cat = v.category || 'Other';
      acc[cat] = (acc[cat] || 0) + 1;
      return acc;
    }, {})
  ).sort(([,a], [,b]) => (b as number) - (a as number))
    .map(([cat, count]) => `<div class="cat-item"><span class="cat-name">${formatCategory(cat)}</span><span class="cat-count">${count}</span></div>`)
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report - ${escapeHtml(scan.name)}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif; line-height: 1.6; color: #1e293b; background: #f1f5f9; padding: 20px; }
    .container { max-width: 1100px; margin: 0 auto; background: white; border-radius: 12px; box-shadow: 0 4px 24px rgba(0,0,0,0.08); overflow: hidden; }
    
    /* Header */
    .header { background: linear-gradient(135deg, #1e40af 0%, #7c3aed 100%); color: white; padding: 40px; text-align: center; }
    .header h1 { font-size: 28px; font-weight: 700; margin-bottom: 8px; }
    .header .subtitle { opacity: 0.9; font-size: 14px; }
    .header .meta { display: flex; justify-content: center; gap: 24px; margin-top: 20px; flex-wrap: wrap; }
    .meta-item { background: rgba(255,255,255,0.15); padding: 8px 16px; border-radius: 8px; font-size: 13px; }
    
    /* Risk Score */
    .risk-section { padding: 30px 40px; background: white; border-bottom: 1px solid #e2e8f0; }
    .risk-header { display: flex; align-items: center; gap: 20px; }
    .risk-score { width: 100px; height: 100px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 32px; font-weight: 800; color: white; background: ${riskColor}; box-shadow: 0 4px 16px ${riskColor}40; }
    .risk-info h2 { font-size: 18px; color: #1e293b; margin-bottom: 4px; }
    .risk-level { font-size: 14px; font-weight: 600; color: ${riskColor}; text-transform: uppercase; letter-spacing: 1px; }
    .risk-desc { font-size: 13px; color: #64748b; margin-top: 4px; }
    
    /* Stats Grid */
    .stats-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-top: 24px; }
    .stat-card { padding: 16px; border-radius: 10px; text-align: center; }
    .stat-card.critical { background: #fef2f2; border: 1px solid #fecaca; }
    .stat-card.high { background: #fff7ed; border: 1px solid #fed7aa; }
    .stat-card.medium { background: #fefce8; border: 1px solid #fef08a; }
    .stat-card.low { background: #eff6ff; border: 1px solid #bfdbfe; }
    .stat-card.info { background: #f8fafc; border: 1px solid #e2e8f0; }
    .stat-value { font-size: 28px; font-weight: 700; }
    .stat-card.critical .stat-value { color: #dc2626; }
    .stat-card.high .stat-value { color: #ea580c; }
    .stat-card.medium .stat-value { color: #ca8a04; }
    .stat-card.low .stat-value { color: #2563eb; }
    .stat-card.info .stat-value { color: #64748b; }
    .stat-label { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; margin-top: 4px; }
    
    /* Sections */
    .section { padding: 30px 40px; border-bottom: 1px solid #f1f5f9; }
    .section:last-child { border-bottom: none; }
    .section-title { font-size: 18px; font-weight: 600; color: #1e293b; margin-bottom: 20px; display: flex; align-items: center; gap: 10px; }
    .section-title::before { content: ''; width: 4px; height: 20px; background: ${riskColor}; border-radius: 2px; }
    
    /* Tables */
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th { background: #f8fafc; padding: 12px 14px; text-align: left; font-weight: 600; color: #475569; border-bottom: 2px solid #e2e8f0; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }
    td { padding: 12px 14px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }
    tr:hover { background: #f8fafc; }
    
    /* Categories */
    .categories-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 12px; }
    .cat-item { display: flex; justify-content: space-between; padding: 10px 14px; background: #f8fafc; border-radius: 8px; }
    .cat-name { font-size: 13px; color: #475569; }
    .cat-count { font-weight: 600; color: #1e293b; }
    
    /* Recommendations */
    .rec-item { padding: 14px 16px; background: #f0fdf4; border-left: 3px solid #22c55e; border-radius: 0 8px 8px 0; margin-bottom: 12px; }
    .rec-item.high-priority { background: #fef2f2; border-left-color: #ef4444; }
    .rec-item.medium-priority { background: #fefce8; border-left-color: #eab308; }
    .rec-title { font-weight: 600; color: #1e293b; margin-bottom: 4px; }
    .rec-desc { font-size: 13px; color: #64748b; }
    
    /* Footer */
    .footer { padding: 24px 40px; background: #f8fafc; text-align: center; font-size: 12px; color: #94a3b8; }
    
    @media print { 
      body { padding: 0; background: white; } 
      .container { box-shadow: none; border-radius: 0; }
      .section { page-break-inside: avoid; }
    }
    @media (max-width: 768px) {
      .stats-grid { grid-template-columns: repeat(3, 1fr); }
      .header { padding: 24px; }
      .section { padding: 20px; }
      table { font-size: 11px; }
      th, td { padding: 8px; }
    }
  </style>
</head>
<body>
  <div class="container">
    <!-- Header -->
    <div class="header">
      <h1>🛡️ Security Audit Report</h1>
      <p class="subtitle">${escapeHtml(scan.name)} | ${reportType.charAt(0).toUpperCase() + reportType.slice(1)} Report</p>
      <div class="meta">
        <div class="meta-item">📅 Generated: ${now}</div>
        <div class="meta-item">🎯 Targets: ${targets.length > 60 ? targets.substring(0, 57) + '...' : targets}</div>
        <div class="meta-item">📊 Status: ${scan.status}</div>
        <div class="meta-item">🔍 Type: ${scan.scanType}</div>
      </div>
    </div>

    <!-- Risk Score Section -->
    <div class="risk-section">
      <div class="risk-header">
        <div class="risk-score">${riskScore}</div>
        <div class="risk-info">
          <h2>Overall Risk Assessment</h2>
          <div class="risk-level">${riskLevel} RISK</div>
          <p class="risk-desc">${getRiskDescription(riskScore)}</p>
        </div>
      </div>
      <div class="stats-grid">
        <div class="stat-card critical">
          <div class="stat-value">${severityCounts.CRITICAL}</div>
          <div class="stat-label">Critical</div>
        </div>
        <div class="stat-card high">
          <div class="stat-value">${severityCounts.HIGH}</div>
          <div class="stat-label">High</div>
        </div>
        <div class="stat-card medium">
          <div class="stat-value">${severityCounts.MEDIUM}</div>
          <div class="stat-label">Medium</div>
        </div>
        <div class="stat-card low">
          <div class="stat-value">${severityCounts.LOW}</div>
          <div class="stat-label">Low</div>
        </div>
        <div class="stat-card info">
          <div class="stat-value">${severityCounts.INFO}</div>
          <div class="stat-label">Info</div>
        </div>
      </div>
    </div>

    <!-- Executive Summary -->
    <div class="section">
      <h2 class="section-title">Executive Summary</h2>
      <p style="color:#475569;line-height:1.8">
        This security audit was conducted against <strong>${scan.targets.length} target(s)</strong> using our Enterprise Security Audit Platform.
        The assessment identified <strong>${totalVulns} vulnerability(ies)</strong> across ${Object.values(severityCounts).filter(c => c > 0).length} severity categories.
        ${totalVulns > 0 ? `The overall risk score of <strong>${riskScore}/100</strong> indicates a <strong>${riskLevel.toLowerCase()}</strong> risk level requiring attention.` : 'No significant vulnerabilities were detected.'}
      </p>
      ${getSummaryBulletPoints(severityCounts, riskScore)}
    </div>

    <!-- Findings by Category -->
    ${categoryBreakdown ? `
    <div class="section">
      <h2 class="section-title">Findings by Category</h2>
      <div class="categories-grid">
        ${categoryBreakdown}
      </div>
    </div>` : ''}

    <!-- Detailed Findings Table -->
    <div class="section">
      <h2 class="section-title">Detailed Vulnerability Findings (${totalVulns})</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Title</th>
            <th>Category</th>
            <th>CVSS</th>
            <th>Location</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          ${vulnRows}
        </tbody>
      </table>
      ${vulnerabilities.length > 100 ? `<p style="text-align:center;color:#64748b;margin-top:16px;font-size:12px">Showing first 100 of ${vulnerabilities.length} findings</p>` : ''}
    </div>

    <!-- Recommendations -->
    <div class="section">
      <h2 class="section-title">Remediation Recommendations</h2>
      ${generateRecommendationsHtml(vulnerabilities, riskScore)}
    </div>

    <!-- Footer -->
    <div class="footer">
      <p>This report was automatically generated by SECURITI Enterprise Security Audit Platform</p>
      <p style="margin-top:4px">Generated at ${now} | Report ID: ${scan.id}-${Date.now()}</p>
    </div>
  </div>
</body>
</html>`;
}

function generateExecutiveSummary(scan: any, vulns: any[], riskScore: number): string {
  return `# Security Audit Executive Summary\n\n**Scan:** ${scan.name}\n**Risk Score:** ${riskScore}/100\n**Total Vulnerabilities:** ${vulns.length}\n**Status:** ${scan.status}`;
}

function generateRecommendationsText(vulns: any[]): string {
  const recs: string[] = [];
  
  const criticalCount = vulns.filter(v => v.severity === 'CRITICAL').length;
  const highCount = vulns.filter(v => v.severity === 'HIGH').length;
  
  if (criticalCount > 0) {
    recs.push(`IMMEDIATE: Address ${criticalCount} critical vulnerability(ies) - these pose immediate threat`);
  }
  if (highCount > 0) {
    recs.push(`SHORT-TERM: Remediate ${highCount} high-severity issues within 30 days`);
  }
  
  const sqliVulns = vulns.filter(v => v.category === 'SQL_INJECTION');
  if (sqliVulns.length > 0) {
    recs.push(`Implement parameterized queries/prepared statements to address SQL injection risks`);
  }
  
  const xssVulns = vulns.filter(v => v.category && v.category.includes('XSS'));
  if (xssVulns.length > 0) {
    recs.push(`Deploy Content Security Policy (CSP) and implement output encoding for XSS prevention`);
  }
  
  recs.push('Establish continuous security monitoring program');
  recs.push('Conduct regular security assessments');
  
  return recs.join('\n');
}

function getRiskDescription(score: number): string {
  if (score >= 70) return 'Immediate action required. Multiple critical/high severity issues detected.';
  if (score >= 50) return 'Significant security concerns. Prompt remediation recommended.';
  if (score >= 30) return 'Moderate risk level. Address vulnerabilities in planned maintenance.';
  return 'Generally secure posture. Continue monitoring and maintain security practices.';
}

function getSummaryBulletPoints(counts: Record<string, number>, score: number): string {
  const points: string[] = [];
  if (counts.CRITICAL > 0) points.push(`<strong>${counts.CRITICAL} Critical</strong> issue(s) requiring immediate attention`);
  if (counts.HIGH > 0) points.push(`<strong>${counts.HIGH} High</strong> severity issue(s) should be addressed promptly`);
  if (counts.MEDIUM > 0) points.push(`<strong>${counts.MEDIUM} Medium</strong> severity issue(s) for scheduled remediation`);
  if (counts.LOW > 0) points.push(`<strong>${counts.LOW} Low</strong> severity issue(s) for future consideration`);
  if (counts.INFO > 0) points.push(`<strong>${counts.INFO}</strong> informational finding(s) for awareness`);
  
  if (points.length === 0) return '<p style="color:#22c55e;margin-top:12px">✅ No actionable findings at this time.</p>';
  
  return `<ul style="margin-top:12px;padding-left:20px;color:#475569">${points.map(p => `<li style="margin-bottom:6px">${p}</li>`).join('')}</ul>`;
}

function generateRecommendationsHtml(vulns: any[], score: number): string {
  const items: { priority: string; title: string; desc: string }[] = [];
  
  const criticalHigh = vulns.filter(v => ['CRITICAL', 'HIGH'].includes(v.severity));
  if (criticalHigh.length > 0) {
    items.push({
      priority: 'high-priority',
      title: '🚨 Immediate Action Required',
      desc: `${criticalHigh.length} critical/high severity vulnerability(ies) must be addressed immediately to prevent potential exploitation.`
    });
  }
  
  const sqliVulns = vulns.filter(v => v.category === 'SQL_INJECTION');
  if (sqliVulns.length > 0) {
    items.push({
      priority: 'high-priority',
      title: 'SQL Injection Prevention',
      desc: `Implement parameterized queries, prepared statements, and input validation across all database interactions.`
    });
  }
  
  const xssVulns = vulns.filter(v => v.category && v.category.includes('XSS'));
  if (xssVulns.length > 0) {
    items.push({
      priority: 'medium-priority',
      title: 'Cross-Site Scripting (XSS) Mitigation',
      desc: `Deploy Content-Security-Policy headers, implement context-aware output encoding, and sanitize user inputs.`
    });
  }
  
  const headerVulns = vulns.filter(v => v.category === 'MISSING_SECURITY_HEADER');
  if (headerVulns.length > 0) {
    items.push({
      priority: '',
      title: 'Security Headers Implementation',
      desc: `Add CSP, X-Frame-Options, X-Content-Type-Options, HSTS, and other security headers to all responses.`
    });
  }
  
  items.push({
    priority: '',
    title: 'Continuous Monitoring',
    desc: `Implement automated security scanning in CI/CD pipeline and establish regular assessment schedule.`
  });

  return items.map(item => 
    `<div class="rec-item ${item.priority}">
      <div class="rec-title">${item.title}</div>
      <div class="rec-desc">${item.desc}</div>
    </div>`
  ).join('');
}

function escapeHtml(text: string): string {
  if (!text) return '';
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function formatCategory(category: string): string {
  return category
    ? category.split('_').map(w => w.charAt(0) + w.slice(1).toLowerCase()).join(' ')
    : 'Unknown';
}
