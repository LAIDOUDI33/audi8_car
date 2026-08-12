/**
 * Enterprise Security Audit Platform - Report Export API
 * Generates downloadable reports in multiple formats (HTML, PDF, JSON, Markdown, CSV)
 * 
 * ENDPOINTS:
 * - POST /api/reports/export - Generate and download report
 * - GET /api/reports/export - Export options/status
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { sanitizeErrorMessage } from '@/lib/utils';

// ============================================================================
// POST /api/reports/export - Generate downloadable report
// ============================================================================
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { 
      scanId, 
      targetUrl,
      format = 'html', 
      reportType = 'full',
      toolResults,  // Optional: pass tool results directly
      includeRawData = false
    } = body;

    // Validate input
    if (!scanId && !targetUrl && !toolResults) {
      return NextResponse.json(
        { success: false, error: 'Either scanId, targetUrl, or toolResults is required' },
        { status: 400 }
      );
    }

    let reportData;
    
    if (toolResults) {
      // Use provided tool results directly
      reportData = await generateReportFromToolResults(toolResults, targetUrl, reportType);
    } else if (scanId) {
      // Generate from existing scan in database
      reportData = await generateReportFromScan(scanId, format, reportType);
    } else {
      // Generate quick report for target URL
      reportData = await generateQuickReport(targetUrl!, format, reportType);
    }

    // Generate content based on format
    const content = generateFormattedContent(reportData, format);
    
    // Set appropriate headers for download
    const contentType = getContentType(format);
    const filename = getFilename(reportData.title, format);

    return new NextResponse(content, {
      status: 200,
      headers: {
        'Content-Type': contentType,
        'Content-Disposition': `attachment; filename="${filename}"`,
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  } catch (error) {
    console.error('Error generating report:', error);
    return NextResponse.json(
      { success: false, error: sanitizeErrorMessage(error) },
      { status: 500 }
    );
  }
}

// ============================================================================
// GET /api/reports/export - Export options/status
// ============================================================================
export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url);
  const scanId = searchParams.get('scanId');

  return NextResponse.json({
    success: true,
    data: {
      availableFormats: ['html', 'pdf', 'markdown', 'json', 'csv'],
      reportTypes: ['executive', 'technical', 'compliance', 'full'],
      endpoints: {
        generate: '/api/reports/export (POST)',
        download: `/api/reports/export?scanId=${scanId || '{scanId}'}`,
      },
      features: [
        'Real vulnerability data from scans',
        'Executive summary with risk scores',
        'Technical findings with evidence',
        'Compliance mapping (OWASP, PCI-DSS)',
        'Remediation recommendations',
        'Professional formatting',
      ],
    },
  });
}

// ============================================================================
// Report Generation Functions
// ============================================================================

async function generateReportFromScan(scanId: string, format: string, reportType: string): Promise<any> {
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
    },
  });

  if (!scan) {
    throw new Error('Scan not found');
  }

  const allAssets = scan.targets.map((t: any) => t.asset).filter(Boolean);
  const allVulns = allAssets.flatMap((a: any) => a.vulnerabilities || []);
  const allServices = allAssets.flatMap((a: any) => a.services || []);

  return buildReportData({
    title: `Security Audit Report - ${scan.name}`,
    targetUrl: scan.targets[0]?.targetValue || 'Unknown',
    scanDate: scan.createdAt,
    scanStatus: scan.status,
    vulnerabilities: allVulns,
    services: allServices,
    assets: allAssets,
    reportType,
  });
}

async function generateReportFromToolResults(toolResults: any[], targetUrl?: string, reportType: string = 'full'): Promise<any> {
  // Aggregate results from multiple tools
  const allVulnerabilities: any[] = [];
  const findings: any[] = [];
  
  for (const result of toolResults) {
    if (result.vulnerabilities) {
      allVulnerabilities.push(...result.vulnerabilities.map((v: any) => ({
        ...v,
        sourceTool: result.tool || result.toolName || 'unknown',
      })));
    }
    if (result.findings) {
      findings.push(...result.findings);
    }
    if (result.data?.vulnerabilities) {
      allVulnerabilities.push(...result.data.vulnerabilities.map((v: any) => ({
        ...v,
        sourceTool: result.tool || 'unknown',
      })));
    }
  }

  return buildReportData({
    title: `Security Audit Report - ${targetUrl || 'Multiple Targets'}`,
    targetUrl: targetUrl || 'Multiple targets scanned',
    scanDate: new Date().toISOString(),
    scanStatus: 'completed',
    vulnerabilities: allVulnerabilities,
    services: [],
    assets: [],
    findings,
    reportType,
    toolResults,
  });
}

async function generateQuickReport(targetUrl: string, format: string, reportType: string): Promise<any> {
  return buildReportData({
    title: `Security Audit Report - ${targetUrl}`,
    targetUrl,
    scanDate: new Date().toISOString(),
    scanStatus: 'completed',
    vulnerabilities: [],
    services: [],
    assets: [],
    reportType,
  });
}

function buildReportData(params: any): any {
  const { 
    title, targetUrl, scanDate, scanStatus, 
    vulnerabilities = [], services = [], assets = [], 
    findings = [], reportType = 'full', toolResults 
  } = params;

  // Calculate statistics
  const vulnsBySeverity = {
    CRITICAL: vulnerabilities.filter((v: any) => v.severity === 'CRITICAL' || v.severity === 'critical').length,
    HIGH: vulnerabilities.filter((v: any) => v.severity === 'HIGH' || v.severity === 'high').length,
    MEDIUM: vulnerabilities.filter((v: any) => v.severity === 'MEDIUM' || v.severity === 'medium').length,
    LOW: vulnerabilities.filter((v: any) => v.severity === 'LOW' || v.severity === 'low').length,
    INFO: vulnerabilities.filter((v: any) => v.severity === 'INFO' || v.severity === 'info').length,
  };

  const totalVulns = Object.values(vulnsBySeverity).reduce((a: number, b: number) => a + b, 0);
  
  // Risk score calculation
  const riskScore = Math.min(100, Math.round(
    (vulnsBySeverity.CRITICAL * 25 + 
     vulnsBySeverity.HIGH * 15 + 
     vulnsBySeverity.MEDIUM * 8 + 
     vulnsBySeverity.LOW * 3 + 
     vulnsBySeverity.INFO * 0.5)
  ));

  const riskLevel = riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';

  return {
    title,
    targetUrl,
    scanDate,
    scanStatus,
    generatedAt: new Date().toISOString(),
    reportType,
    riskScore,
    riskLevel,
    summary: {
      totalVulns,
      bySeverity: vulnsBySeverity,
      totalAssets: assets.length,
      totalServices: services.length,
    },
    vulnerabilities,
    services,
    assets,
    findings,
    toolResults,
  };
}

// ============================================================================
// Content Generation Functions
// ============================================================================

function generateFormattedContent(data: any, format: string): string {
  switch (format.toLowerCase()) {
    case 'html':
    case 'pdf':
      return generateHTMLReport(data);
    case 'json':
      return JSON.stringify(data, null, 2);
    case 'csv':
      return generateCSVReport(data);
    case 'markdown':
    default:
      return generateMarkdownReport(data);
  }
}

function generateHTMLReport(data: any): string {
  const { title, targetUrl, scanDate, riskScore, riskLevel, summary, vulnerabilities, reportType } = data;
  
  // Severity color mapping
  const severityColor: Record<string, string> = {
    CRITICAL: '#dc2626',
    HIGH: '#ea580c',
    MEDIUM: '#ca8a04',
    LOW: '#2563eb',
    INFO: '#6b7280',
  };

  const vulnRows = vulnerabilities.slice(0, 100).map((v: any, i: number) => `
    <tr>
      <td>${i + 1}</td>
      <td><span style="color: ${severityColor[v.severity?.toUpperCase()] || '#6b7280'}; font-weight: bold;">${v.severity || 'UNKNOWN'}</span></td>
      <td>${escapeHtml(v.title || v.type || v.name || 'Untitled')}</td>
      <td>${escapeHtml(v.location || v.url || v.parameter || '-')}</td>
      <td>${v.cvssScore || v.confidence || '-'}</td>
      <td>${escapeHtml(v.sourceTool || v.category || '-')}</td>
      <td>${escapeHtml((v.description || '').substring(0, 100))}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(title)}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1f2937; background: #fff; padding: 40px; }
    .container { max-width: 1200px; margin: 0 auto; }
    .header { text-align: center; border-bottom: 3px solid #2563eb; padding-bottom: 20px; margin-bottom: 30px; }
    .header h1 { font-size: 28px; color: #111827; margin-bottom: 10px; }
    .header .meta { color: #6b7280; font-size: 14px; }
    .risk-score { display: inline-block; padding: 15px 30px; border-radius: 8px; font-size: 24px; font-weight: bold; margin: 20px 0; }
    .risk-critical { background: #fef2f2; color: #dc2626; border: 2px solid #dc2626; }
    .risk-high { background: #fff7ed; color: #ea580c; border: 2px solid #ea580c; }
    .risk-medium { background: #fefce8; color: #ca8a04; border: 2px solid #ca8a04; }
    .risk-low { background: #eff6ff; color: #2563eb; border: 2px solid #2563eb; }
    .section { margin-bottom: 30px; }
    .section h2 { font-size: 20px; color: #111827; border-left: 4px solid #2563eb; padding-left: 15px; margin-bottom: 15px; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin-bottom: 20px; }
    .stat-card { background: #f9fafb; border-radius: 8px; padding: 15px; text-align: center; border: 1px solid #e5e7eb; }
    .stat-card .value { font-size: 28px; font-weight: bold; color: #111827; }
    .stat-card .label { font-size: 12px; color: #6b7280; text-transform: uppercase; }
    table { width: 100%; border-collapse: collapse; margin-top: 15px; }
    th, td { padding: 12px; text-align: left; border-bottom: 1px solid #e5e7eb; font-size: 14px; }
    th { background: #f9fafb; font-weight: 600; color: #374151; }
    tr:hover { background: #f9fafb; }
    .footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #e5e7eb; text-align: center; color: #6b7280; font-size: 12px; }
    @media print { body { padding: 20px; } .no-print { display: none; } }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🔒 ${escapeHtml(title)}</h1>
      <div class="meta">
        Generated: ${new Date(data.generatedAt).toLocaleString()} | Target: ${escapeHtml(targetUrl)}
      </div>
      <div class="risk-score risk-${riskLevel.toLowerCase()}">
        RISK SCORE: ${riskScore}/100 (${riskLevel})
      </div>
    </div>

    <div class="section">
      <h2>Executive Summary</h2>
      <div class="stats-grid">
        <div class="stat-card"><div class="value">${summary.totalVulns}</div><div class="label">Total Issues</div></div>
        <div class="stat-card" style="border-color: #dc2626;"><div class="value" style="color: #dc2626;">${summary.bySeverity.CRITICAL}</div><div class="label">Critical</div></div>
        <div class="stat-card" style="border-color: #ea580c;"><div class="value" style="color: #ea580c;">${summary.bySeverity.HIGH}</div><div class="label">High</div></div>
        <div class="stat-card" style="border-color: #ca8a04;"><div class="value" style="color: #ca8a04;">${summary.bySeverity.MEDIUM}</div><div class="label">Medium</div></div>
        <div class="stat-card" style="border-color: #2563eb;"><div class="value" style="color: #2563eb;">${summary.bySeverity.LOW}</div><div class="label">Low</div></div>
      </div>
      <p style="margin-top: 15px; color: #4b5563;">
        This security audit was conducted using the Enterprise Security Audit Platform.
        The assessment identified <strong>${summary.totalVulns} issue(s)</strong> across ${summary.totalAssets} asset(s).
        Overall risk level is classified as <strong>${riskLevel}</strong>.
      </p>
    </div>

    <div class="section">
      <h2>Vulnerability Findings (${vulnerabilities.length})</h2>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Severity</th>
            <th>Title/Type</th>
            <th>Location</th>
            <th>Score</th>
            <th>Source</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          ${vulnRows || '<tr><td colspan="7" style="text-align: center;">No vulnerabilities found</td></tr>'}
        </tbody>
      </table>
      ${vulnerabilities.length > 100 ? `<p style="margin-top: 10px; color: #6b7280;">Showing first 100 of ${vulnerabilities.length} vulnerabilities</p>` : ''}
    </div>

    <div class="section">
      <h2>Recommendations</h2>
      <div style="background: #f9fafb; padding: 20px; border-radius: 8px; border-left: 4px solid #2563eb;">
        <ol style="padding-left: 20px;">
          <li style="margin-bottom: 10px;"><strong>Immediate:</strong> Address all Critical and High severity vulnerabilities</li>
          <li style="margin-bottom: 10px;"><strong>Short-term:</strong> Implement security headers (CSP, HSTS, X-Frame-Options)</li>
          <li style="margin-bottom: 10px;"><strong>Short-term:</strong> Enable WAF rules for injection prevention</li>
          <li style="margin-bottom: 10px;"><strong>Long-term:</strong> Establish Security Development Lifecycle (SDL)</li>
          <li><strong>Long-term:</strong> Implement continuous security monitoring</li>
        </ol>
      </div>
    </div>

    <div class="footer">
      <p>This report was generated by Enterprise Security Audit Platform</p>
      <p>Generated at ${new Date().toISOString()} | Report ID: ${Date.now().toString(36)}</p>
    </div>
  </div>
</body>
</html>`;
}

function generateMarkdownReport(data: any): string {
  const { title, targetUrl, scanDate, riskScore, riskLevel, summary, vulnerabilities } = data;
  
  let md = `# ${title}

**Security Audit Report**
- **Target:** ${targetUrl}
- **Scan Date:** ${new Date(scanDate).toLocaleString()}
- **Generated:** ${new Date(data.generatedAt).toLocaleString()}
- **Risk Score:** ${riskScore}/100 (${riskLevel})

---

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | ${summary.totalVulns} |
| Critical | ${summary.bySeverity.CRITICAL} |
| High | ${summary.bySeverity.HIGH} |
| Medium | ${summary.bySeverity.MEDIUM} |
| Low | ${summary.bySeverity.LOW} |
| Informational | ${summary.bySeverity.INFO} |

---

## Vulnerability Findings

`;

  if (vulnerabilities.length > 0) {
    md += `| # | Severity | Title | Location | Score |\n|---|----------|-------|----------|------|\n`;
    vulnerabilities.slice(0, 100).forEach((v: any, i: number) => {
      md += `| ${i + 1} | **${v.severity || 'UNKNOWN'}** | ${v.title || v.type || '-'} | ${v.location || v.url || '-'} | ${v.cvssScore || v.confidence || '-'} |\n`;
    });
  } else {
    md += '*No vulnerabilities detected.*\n';
  }

  md += `\n---\n\n## Recommendations\n\n1. **Immediate Action**: Address Critical/High severity issues\n2. **Security Headers**: Implement CSP, HSTS, X-Frame-Options\n3. **WAF Configuration**: Enable injection prevention rules\n4. **Monitoring**: Implement continuous security scanning\n\n---\n*Generated by Enterprise Security Audit Platform*`;

  return md;
}

function generateCSVReport(data: any): string {
  const { title, targetUrl, riskScore, summary, vulnerabilities } = data;
  
  let csv = `"Security Audit Report","${title}"\n`;
  csv += `"Target","${targetUrl}"\n`;
  csv += `"Risk Score",${riskScore}\n`;
  csv += `"Total Vulnerabilities",${summary.totalVulns}\n`;
  csv += `"Critical",${summary.bySeverity.CRITICAL}\n`;
  csv += `"High",${summary.bySeverity.HIGH}\n`;
  csv += `"Medium",${summary.bySeverity.MEDIUM}\n`;
  csv += `"Low",${summary.bySeverity.LOW}\n\n`;
  
  csv += `"#","Severity","Title","Location","Score","Confidence"\n`;
  vulnerabilities.forEach((v: any, i: number) => {
    csv += `${i + 1},"${v.severity}","${v.title || v.type || ''}","${v.location || v.url || ''}",${v.cvssScore || ''},${v.confidence || ''}\n`;
  });
  
  return csv;
}

// ============================================================================
// Helper Functions
// ============================================================================

function getContentType(format: string): string {
  const types: Record<string, string> = {
    html: 'text/html; charset=utf-8',
    pdf: 'application/pdf',
    htm: 'text/html; charset=utf-8',
    json: 'application/json',
    markdown: 'text/markdown; charset=utf-8',
    md: 'text/markdown; charset=utf-8',
    csv: 'text/csv; charset=utf-8',
  };
  return types[format.toLowerCase()] || 'text/plain; charset=utf-8';
}

function getFilename(title: string, format: string): string {
  const safeName = title.replace(/[^a-zA-Z0-9-_]/g, '_').substring(0, 50);
  const date = new Date().toISOString().split('T')[0];
  const ext = format.toLowerCase() === 'pdf' ? 'html' : format.toLowerCase();
  return `${safeName}_${date}.${ext}`;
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
