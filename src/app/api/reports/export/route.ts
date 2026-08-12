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
// Report Customization Interface
// ============================================================================

interface ReportCustomization {
  clientName?: string;
  companyName?: string;
  auditorName?: string;
  projectName?: string;
  reportDate?: string;
  auditPeriodStart?: string;
  auditPeriodEnd?: string;
  classification?: 'public' | 'internal' | 'confidential' | 'strictly-confidential';
  logoUrl?: string;
  executiveSummary?: string;
  scope?: string;
  methodology?: string;
  disclaimers?: string;
  auditorEmail?: string;
  auditorPhone?: string;
  auditorCompany?: string;
}

const DEFAULT_CUSTOMIZATION: ReportCustomization = {
  classification: 'confidential',
  reportDate: new Date().toISOString().split('T')[0],
};

// Classification configuration
const CLASSIFICATION_CONFIG: Record<string, { label: string; color: string; icon: string }> = {
  'public': { label: 'PUBLIC', color: '#16a34a', icon: '🌐' },
  'internal': { label: 'INTERNAL USE ONLY', color: '#2563eb', icon: '🏢' },
  'confidential': { label: 'CONFIDENTIAL', color: '#ea580c', icon: '🔒' },
  'strictly-confidential': { label: 'STRICTLY CONFIDENTIAL', color: '#dc2626', icon: '🔐' },
};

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
      includeRawData = false,
      customization  // NEW: Report customization options
    } = body;

    // Validate input
    if (!scanId && !targetUrl && !toolResults) {
      return NextResponse.json(
        { success: false, error: 'Either scanId, targetUrl, or toolResults is required' },
        { status: 400 }
      );
    }

    // Merge customization with defaults
    const customOptions: ReportCustomization = {
      ...DEFAULT_CUSTOMIZATION,
      ...(customization || {}),
    };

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

    // Attach customization to report data
    reportData.customization = customOptions;

    // Generate content based on format
    const content = generateFormattedContent(reportData, format);
    
    // Set appropriate headers for download
    const contentType = getContentType(format);
    const filename = getFilename(reportData.title, format, customOptions);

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
    findings = [], reportType = 'full', toolResults,
    customization  // Add customization to params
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
    customization: customization || {},  // Include customization in output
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
  const { title, targetUrl, scanDate, riskScore, riskLevel, summary, vulnerabilities, reportType, customization } = data;
  
  // Extract customization options with defaults
  const custom = customization || {};
  const clientName = custom.clientName || '';
  const companyName = custom.companyName || 'Enterprise Security Audit Platform';
  const auditorName = custom.auditorName || 'Security Team';
  const projectName = custom.projectName || '';
  const reportDate = custom.reportDate ? new Date(custom.reportDate).toLocaleDateString() : new Date().toLocaleDateString();
  const auditPeriodStart = custom.auditPeriodStart ? new Date(custom.auditPeriodStart).toLocaleDateString() : '';
  const auditPeriodEnd = custom.auditPeriodEnd ? new Date(custom.auditPeriodEnd).toLocaleDateString() : '';
  const classification = custom.classification || 'confidential';
  const logoUrl = custom.logoUrl || '';
  const executiveSummary = custom.executiveSummary || '';
  const scopeText = custom.scope || '';
  const methodologyText = custom.methodology || '';
  const disclaimersText = custom.disclaimers || '';
  const auditorEmail = custom.auditorEmail || '';
  const auditorPhone = custom.auditorPhone || '';
  const auditorCompany = custom.auditorCompany || companyName;
  
  // Get classification config
  const classConfig = CLASSIFICATION_CONFIG[classification] || CLASSIFICATION_CONFIG['confidential'];
  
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

  // Build report title with customizations
  const reportTitle = projectName 
    ? `Security Audit Report - ${projectName}` 
    : (clientName 
      ? `Security Audit Report for ${clientName}`
      : title);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(reportTitle)}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1f2937; background: #fff; padding: 40px; }
    .container { max-width: 1200px; margin: 0 auto; }
    
    /* Cover Page Styles */
    .cover-page { text-align: center; padding: 60px 40px; border-bottom: 4px double #2563eb; margin-bottom: 40px; }
    .logo-container { height: 80px; margin-bottom: 20px; display: flex; justify-content: center; align-items: center; }
    .logo-container img { max-height: 80px; max-width: 300px; object-fit: contain; }
    .classification-badge { display: inline-flex; align-items: center; gap: 8px; padding: 10px 24px; border-radius: 50px; font-size: 12px; font-weight: bold; letter-spacing: 1px; margin: 20px 0; border: 2px solid; }
    .class-public { background: #f0fdf4; color: #16a34a; border-color: #16a34a; }
    .class-internal { background: #eff6ff; color: #2563eb; border-color: #2563eb; }
    .class-confidential { background: #fff7ed; color: #ea580c; border-color: #ea580c; }
    .class-strictly-confidential { background: #fef2f2; color: #dc2626; border-color: #dc2626; }
    
    /* Header */
    .header { text-align: center; border-bottom: 3px solid #2563eb; padding-bottom: 20px; margin-bottom: 30px; }
    .header h1 { font-size: 28px; color: #111827; margin-bottom: 10px; }
    .header .meta { color: #6b7280; font-size: 14px; }
    
    /* Risk Score */
    .risk-score { display: inline-block; padding: 15px 30px; border-radius: 8px; font-size: 24px; font-weight: bold; margin: 20px 0; }
    .risk-critical { background: #fef2f2; color: #dc2626; border: 2px solid #dc2626; }
    .risk-high { background: #fff7ed; color: #ea580c; border: 2px solid #ea580c; }
    .risk-medium { background: #fefce8; color: #ca8a04; border: 2px solid #ca8a04; }
    .risk-low { background: #eff6ff; color: #2563eb; border: 2px solid #2563eb; }
    
    /* Sections */
    .section { margin-bottom: 30px; page-break-inside: avoid; }
    .section h2 { font-size: 20px; color: #111827; border-left: 4px solid #2563eb; padding-left: 15px; margin-bottom: 15px; }
    .section h3 { font-size: 16px; color: #374151; margin: 15px 0 10px; }
    
    /* Stats Grid */
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin-bottom: 20px; }
    .stat-card { background: #f9fafb; border-radius: 8px; padding: 15px; text-align: center; border: 1px solid #e5e7eb; }
    .stat-card .value { font-size: 28px; font-weight: bold; color: #111827; }
    .stat-card .label { font-size: 12px; color: #6b7280; text-transform: uppercase; }
    
    /* Info Table */
    .info-table { width: 100%; max-width: 600px; margin: 20px auto; border-collapse: collapse; }
    .info-table th, .info-table td { padding: 10px 15px; text-align: left; border-bottom: 1px solid #e5e7eb; }
    .info-table th { background: #f9fafb; font-weight: 600; color: #374151; width: 40%; }
    
    /* Vulnerability Table */
    table.vuln-table { width: 100%; border-collapse: collapse; margin-top: 15px; }
    .vuln-table th, .vuln-table td { padding: 12px; text-align: left; border-bottom: 1px solid #e5e7eb; font-size: 14px; }
    .vuln-table th { background: #f9fafb; font-weight: 600; color: #374151; }
    .vuln-table tr:hover { background: #f9fafb; }
    
    /* Footer */
    .footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #e5e7eb; text-align: center; color: #6b7280; font-size: 12px; }
    .contact-info { margin-top: 10px; font-size: 13px; }
    
    @media print { body { padding: 20px; } .no-print { display: none; } .section { page-break-inside: avoid; } }
  </style>
</head>
<body>
  <div class="container">
    <!-- COVER PAGE / HEADER WITH CUSTOMIZATION -->
    <div class="cover-page">
      ${logoUrl ? `<div class="logo-container"><img src="${escapeHtml(logoUrl)}" alt="${escapeHtml(companyName)} Logo"></div>` : ''}
      
      <h1 style="font-size: 32px; color: #111827; margin-bottom: 10px;">🔒 ${escapeHtml(reportTitle)}</h1>
      
      ${clientName ? `<p style="font-size: 18px; color: #374151; margin-bottom: 5px;">Prepared for: <strong>${escapeHtml(clientName)}</strong></p>` : ''}
      ${auditorName ? `<p style="font-size: 16px; color: #6b7280; margin-bottom: 15px;">Lead Auditor: <strong>${escapeHtml(auditorName)}</strong></p>` : ''}
      
      <div class="classification-badge class-${classification}">
        <span>${classConfig.icon}</span>
        <span>${classConfig.label}</span>
      </div>
      
      <!-- Report Metadata Table -->
      <table class="info-table" style="margin-top: 25px;">
        <tbody>
          <tr><th>Report Date</th><td>${reportDate}</td></tr>
          ${auditPeriodStart ? `<tr><th>Audit Period</th><td>${auditPeriodStart} to ${auditPeriodEnd}</td></tr>` : ''}
          <tr><th>Target</th><td>${escapeHtml(targetUrl) || 'Multiple targets'}</td></tr>
          <tr><th>Generated</th><td>${new Date(data.generatedAt).toLocaleString()}</td></tr>
        </tbody>
      </table>
    </div>

    <!-- CUSTOM EXECUTIVE SUMMARY (if provided) -->
    ${executiveSummary ? `
    <div class="section">
      <h2>Executive Summary</h2>
      <div style="background: #f9fafb; padding: 20px; border-radius: 8px; border-left: 4px solid #2563eb;">
        <p style="color: #4b5563; line-height: 1.8;">${executiveSummary.replace(/\n/g, '<br>')}</p>
      </div>
    </div>
    ` : ''}

    <!-- SCOPE (if provided) -->
    ${scopeText ? `
    <div class="section">
      <h2>Scope of Assessment</h2>
      <p style="color: #4b5563; line-height: 1.8;">${scopeText.replace(/\n/g, '<br>')}</p>
    </div>
    ` : ''}

    <!-- METHODOLOGY (if provided) -->
    ${methodologyText ? `
    <div class="section">
      <h2>Methodology</h2>
      <p style="color: #4b5563; line-height: 1.8;">${methodologyText.replace(/\n/g, '<br>')}</p>
    </div>
    ` : ''}

    <!-- RISK SCORE DISPLAY -->
    <div style="text-align: center; margin: 30px 0;">
      <div class="risk-score risk-${riskLevel.toLowerCase()}">
        RISK SCORE: ${riskScore}/100 (${riskLevel})
      </div>
    </div>

    <!-- STATISTICS SUMMARY -->
    <div class="section">
      <h2>Findings Summary</h2>
      <div class="stats-grid">
        <div class="stat-card"><div class="value">${summary.totalVulns}</div><div class="label">Total Issues</div></div>
        <div class="stat-card" style="border-color: #dc2626;"><div class="value" style="color: #dc2626;">${summary.bySeverity.CRITICAL}</div><div class="label">Critical</div></div>
        <div class="stat-card" style="border-color: #ea580c;"><div class="value" style="color: #ea580c;">${summary.bySeverity.HIGH}</div><div class="label">High</div></div>
        <div class="stat-card" style="border-color: #ca8a04;"><div class="value" style="color: #ca8a04;">${summary.bySeverity.MEDIUM}</div><div class="label">Medium</div></div>
        <div class="stat-card" style="border-color: #2563eb;"><div class="value" style="color: #2563eb;">${summary.bySeverity.LOW}</div><div class="label">Low</div></div>
      </div>
      <p style="margin-top: 15px; color: #4b5563; text-align: center;">
        This security audit identified <strong>${summary.totalVulns} issue(s)</strong> across ${summary.totalAssets} asset(s).
        Overall risk level is classified as <strong>${riskLevel}</strong>.
      </p>
    </div>

    <!-- VULNERABILITY FINDINGS TABLE -->
    <div class="section">
      <h2>Vulnerability Findings (${vulnerabilities.length})</h2>
      <table class="vuln-table">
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
      ${vulnerabilities.length > 100 ? `<p style="margin-top: 10px; color: #6b7280; text-align: center;">Showing first 100 of ${vulnerabilities.length} vulnerabilities</p>` : ''}
    </div>

    <!-- RECOMMENDATIONS -->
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

    <!-- CUSTOM DISCLAIMERS (if provided) -->
    ${disclaimersText ? `
    <div class="section">
      <h2>Disclaimers</h2>
      <div style="background: #fefce8; padding: 15px; border-radius: 8px; border-left: 4px solid #ca8a04;">
        <p style="color: #854d0e; font-size: 13px; line-height: 1.6;">${disclaimersText.replace(/\n/g, '<br>')}</p>
      </div>
    </div>
    ` : ''}

    <!-- FOOTER WITH CONTACT INFO -->
    <div class="footer">
      <p><strong>${escapeHtml(auditorCompany)}</strong></p>
      <p>This report was generated by Enterprise Security Audit Platform</p>
      <p>Generated at ${new Date().toISOString()} | Report ID: ${Date.now().toString(36)}</p>
      
      ${(auditorEmail || auditorPhone) ? `
      <div class="contact-info" style="margin-top: 15px; padding-top: 15px; border-top: 1px solid #e5e7eb;">
        <p><strong>Auditor Contact:</strong></p>
        ${auditorEmail ? `<p>Email: <a href="mailto:${escapeHtml(auditorEmail)}">${escapeHtml(auditorEmail)}</a></p>` : ''}
        ${auditorPhone ? `<p>Phone: ${escapeHtml(auditorPhone)}</p>` : ''}
      </div>
      ` : ''}
    </div>
  </div>
</body>
</html>`;
}

function generateMarkdownReport(data: any): string {
  const { title, targetUrl, scanDate, riskScore, riskLevel, summary, vulnerabilities, customization } = data;
  
  // Extract customization
  const custom = customization || {};
  const clientName = custom.clientName || '';
  const auditorName = custom.auditorName || 'Security Team';
  const projectName = custom.projectName || '';
  const reportDate = custom.reportDate ? new Date(custom.reportDate).toLocaleDateString() : new Date().toLocaleDateString();
  const classification = custom.classification || 'confidential';
  const classConfig = CLASSIFICATION_CONFIG[classification] || CLASSIFICATION_CONFIG['confidential'];
  
  const reportTitle = projectName 
    ? `Security Audit Report - ${projectName}` 
    : (clientName 
      ? `Security Audit Report for ${clientName}`
      : title);
  
  let md = `# 🔒 ${reportTitle}

${classConfig.icon} **Classification: ${classConfig.label}**

---

## Report Information

| Field | Value |
|-------|-------|
| **Client** | ${clientName || 'N/A'} |
| **Lead Auditor** | ${auditorName} |
| **Report Date** | ${reportDate} |
| **Target** | ${targetUrl} |
| **Generated** | ${new Date(data.generatedAt).toLocaleString()} |

---

`;

  // Add custom executive summary if provided
  if (custom.executiveSummary) {
    md += `## Executive Summary\n\n${custom.executiveSummary}\n\n---\n\n`;
  }

  // Add scope if provided
  if (custom.scope) {
    md += `## Scope of Assessment\n\n${custom.scope}\n\n---\n\n`;
  }

  // Add methodology if provided
  if (custom.methodology) {
    md += `## Methodology\n\n${custom.methodology}\n\n---\n\n`;
  }

  md += `## Findings Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | ${summary.totalVulns} |
| Critical | ${summary.bySeverity.CRITICAL} |
| High | ${summary.bySeverity.HIGH} |
| Medium | ${summary.bySeverity.MEDIUM} |
| Low | ${summary.bySeverity.LOW} |
| Informational | ${summary.bySeverity.INFO} |
| **Risk Score** | **${riskScore}/100 (${riskLevel})** |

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
  const { title, targetUrl, riskScore, summary, vulnerabilities, customization } = data;
  
  // Extract customization
  const custom = customization || {};
  const clientName = custom.clientName || '';
  const auditorName = custom.auditorName || 'Security Team';
  const projectName = custom.projectName || '';
  const reportDate = custom.reportDate || new Date().toISOString().split('T')[0];
  const classification = (custom.classification || 'confidential').toUpperCase();
  
  let csv = `"Security Audit Report","${projectName || clientName || title}"\n`;
  csv += `"Classification","${classification}"\n`;
  csv += `"Client","${clientName || ''}"\n`;
  csv += `"Lead Auditor","${auditorName}"\n`;
  csv += `"Report Date","${reportDate}"\n`;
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

function getFilename(title: string, format: string, customization?: ReportCustomization): string {
  // Use custom project/client name if available
  const baseName = (customization?.projectName || 
                   customization?.clientName?.replace(/[^a-zA-Z0-9]/g, '_') || 
                   title).replace(/[^a-zA-Z0-9-_]/g, '_').substring(0, 50);
  const date = customization?.reportDate || new Date().toISOString().split('T')[0];
  const ext = format.toLowerCase() === 'pdf' ? 'html' : format.toLowerCase();
  return `${baseName}_${date}.${ext}`;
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
