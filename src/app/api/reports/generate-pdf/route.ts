/**
 * Enterprise Security Audit Platform - PDF Generation API
 * Generates professional PDF security reports
 */

import { NextRequest, NextResponse } from 'next/server';

// POST /api/reports/generate-pdf - Generate PDF report
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { 
      reportType = 'full', 
      vulns = [], 
      scans = [], 
      severityCounts = {},
      totalVulns = 0,
      riskScore = 0,
      targetUrl = 'Unknown Target'
    } = body;

    // Generate HTML content for PDF
    const htmlContent = generatePDFHTML(reportType, {
      vulns,
      scans,
      severityCounts,
      totalVulns,
      riskScore,
      generatedAt: new Date().toISOString(),
      targetUrl
    });

    // Return HTML that can be saved as PDF (client-side PDF generation)
    // For server-side PDF, we would use a library like puppeteer or @react-pdf/renderer
    return new NextResponse(htmlContent, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': `attachment; filename="security-report-${reportType}-${new Date().toISOString().split('T')[0]}.html"`,
        'Cache-Control': 'no-cache',
      },
    });
  } catch (error) {
    console.error('Error generating PDF:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to generate PDF' },
      { status: 500 }
    );
  }
}

interface PDFReportData {
  vulns: any[];
  scans: any[];
  severityCounts: Record<string, number>;
  totalVulns: number;
  riskScore: number;
  generatedAt: string;
  targetUrl: string;
}

function generatePDFHTML(reportType: string, data: PDFReportData): string {
  const { vulns, severityCounts, totalVulns, riskScore, generatedAt, targetUrl } = data;
  
  const riskLevel = riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  const riskColor = riskScore >= 70 ? '#dc2626' : riskScore >= 50 ? '#ea580c' : riskScore >= 30 ? '#ca8a04' : '#16a34a';
  
  const vulnRows = vulns.map(v => `
    <tr>
      <td><span style="color:${v.severity === 'CRITICAL' ? '#dc2626' : v.severity === 'HIGH' ? '#ea580c' : v.severity === 'MEDIUM' ? '#ca8a04' : '#2563eb'};font-weight:600">${v.severity}</span></td>
      <td>${escapeHtml(v.title)}</td>
      <td>${escapeHtml(v.category || '-')}</td>
      <td>${v.cvssScore || '-'}</td>
      <td>${escapeHtml(v.location || '-')}</td>
      <td>${v.verificationStatus}</td>
    </tr>`).join('');

  let reportContent = '';
  
  if (reportType === 'executive') {
    reportContent = `
    <div class="section">
      <h2>1. Executive Summary</h2>
      <p>This security audit was conducted against <strong>${targetUrl}</strong> using our Enterprise Security Audit Platform with 33 integrated security tools.</p>
      
      <div class="metric-grid">
        <div class="metric-card critical"><div class="metric-value">${severityCounts.CRITICAL || 0}</div><div class="metric-label">Critical</div></div>
        <div class="metric-card high"><div class="metric-value">${severityCounts.HIGH || 0}</div><div class="metric-label">High</div></div>
        <div class="metric-card medium"><div class="metric-value">${severityCounts.MEDIUM || 0}</div><div class="metric-label">Medium</div></div>
        <div class="metric-card low"><div class="metric-value">${severityCounts.LOW || 0}</div><div class="metric-label">Low</div></div>
        <div class="metric-card info"><div class="metric-value">${severityCounts.INFO || 0}</div><div class="metric-label">Info</div></div>
      </div>

      <h3>Overall Risk Assessment</h3>
      <div class="risk-score" style="background:${riskColor}">
        <span class="risk-number">${riskScore}/100</span>
        <span class="risk-label">${riskLevel} RISK</span>
      </div>
      
      <h3>Key Findings Summary</h3>
      <ul>
        <li>Total of <strong>${totalVulns} vulnerabilities</strong> identified</li>
        <li>${(severityCounts.CRITICAL || 0) + (severityCounts.HIGH || 0)} issues require immediate attention</li>
        <li>Target URL assessed: ${targetUrl}</li>
      </ul>
    </div>

    <div class="section">
      <h2>2. Risk Analysis</h2>
      <p>Based on CVSS scoring methodology and potential business impact:</p>
      <ul>
        <li><strong>Exploitation Likelihood:</strong> ${riskScore > 60 ? 'High - Publicly known vulnerabilities present' : 'Moderate - Requires specific conditions'}</li>
        <li><strong>Business Impact:</strong> ${(severityCounts.CRITICAL || 0) > 0 ? 'Critical - Data breach and system compromise possible' : 'Medium - Limited exposure'}</li>
        <li><strong>Remediation Priority:</strong> ${riskScore > 50 ? 'Immediate action required within 24-48 hours' : 'Standard remediation timeline acceptable'}</li>
      </ul>
    </div>

    <div class="section">
      <h2>3. Recommendations</h2>
      <ol>
        <li>Address all Critical and High severity vulnerabilities immediately</li>
        <li>Implement security headers (CSP, X-Frame-Options, HSTS)</li>
        <li>Configure proper input validation and output encoding</li>
        <li>Establish continuous security monitoring</li>
        <li>Schedule regular penetration testing</li>
      </ol>
    </div>`;
  } else if (reportType === 'technical') {
    reportContent = `
    <div class="section">
      <h2>1. Technical Findings Detail</h2>
      <p>Comprehensive technical analysis of all identified security issues.</p>
      
      <h3>Vulnerability Inventory (${totalVulns} findings)</h3>
      <table class="vuln-table">
        <thead>
          <tr><th>Severity</th><th>Title</th><th>Category</th><th>CVSS</th><th>Location</th><th>Status</th></tr>
        </thead>
        <tbody>${vulnRows}</tbody>
      </table>
    </div>

    <div class="section">
      <h2>2. Attack Surface Analysis</h2>
      <h3>Vulnerability Distribution by Category</h3>
      <ul>
        ${Object.entries(getVulnsByCategory(vulns)).map(([cat, count]) => 
          `<li><strong>${formatCategoryName(cat)}:</strong> ${count} finding(s)</li>`
        ).join('')}
      </ul>
    </div>`;
  } else if (reportType === 'compliance') {
    reportContent = `
    <div class="section">
      <h2>1. Compliance Overview</h2>
      <h3>OWASP Top 10 (2021) Coverage</h3>
      <table class="compliance-table">
        <thead><tr><th>Category</th><th>Status</th><th>Findings</th></tr></thead>
        <tbody>
          <tr><td>A01 - Access Control</td><td class="${vulns.some(v => v.category?.includes('AUTH')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('AUTH')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('AUTH')).length}</td></tr>
          <tr><td>A02 - Cryptographic Failures</td><td class="${vulns.some(v => v.category?.includes('TLS')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('TLS')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('TLS')).length}</td></tr>
          <tr><td>A03 - Injection</td><td class="${vulns.some(v => v.category?.includes('INJECTION') || v.category?.includes('SQL') || v.category?.includes('XSS')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('INJECTION')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => ['SQL_INJECTION', 'XSS'].includes(v.category)).length}</td></tr>
          <tr><td>A05 - Security Misconfiguration</td><td class="${vulns.some(v => v.category?.includes('HEADER')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('HEADER')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('HEADER')).length}</td></tr>
        </tbody>
      </table>
    </div>`;
  } else {
    // Full report
    reportContent = `
    <div class="section">
      <h2>1. Executive Summary</h2>
      <p>Security audit conducted against <strong>${targetUrl}</strong>. Total of <strong>${totalVulns} vulnerabilities</strong> identified with an overall risk score of <strong>${riskScore}/100</strong>.</p>
      <div class="metric-grid">
        <div class="metric-card critical"><div class="metric-value">${severityCounts.CRITICAL || 0}</div><div class="metric-label">Critical</div></div>
        <div class="metric-card high"><div class="metric-value">${severityCounts.HIGH || 0}</div><div class="metric-label">High</div></div>
        <div class="metric-card medium"><div class="metric-value">${severityCounts.MEDIUM || 0}</div><div class="metric-label">Medium</div></div>
        <div class="metric-card low"><div class="metric-value">${severityCounts.LOW || 0}</div><div class="metric-label">Low</div></div>
        <div class="metric-card info"><div class="metric-value">${severityCounts.INFO || 0}</div><div class="metric-label">Info</div></div>
      </div>
    </div>

    <div class="section">
      <h2>2. Complete Vulnerability Listing</h2>
      <table class="vuln-table">
        <thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>CVSS</th><th>Location</th><th>Status</th></tr></thead>
        <tbody>${vulnRows}</tbody>
      </table>
    </div>

    <div class="section">
      <h2>3. Recommendations & Next Steps</h2>
      <ol>
        <li>Immediate: Address all Critical/High findings within 48 hours</li>
        <li>Short-term: Implement WAF rules for identified attack patterns</li>
        <li>Medium-term: Establish security headers across all endpoints</li>
        <li>Long-term: Implement SDLC with security gates</li>
      </ol>
    </div>`;
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report - ${reportType.charAt(0).toUpperCase() + reportType.slice(1)}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 1200px; margin: 0 auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
    .header { text-align: center; border-bottom: 3px solid #3b82f6; padding-bottom: 20px; margin-bottom: 30px; }
    .header h1 { font-size: 28px; color: #1e40af; margin-bottom: 10px; }
    .header .meta { color: #64748b; font-size: 14px; }
    .section { margin-bottom: 30px; page-break-inside: avoid; }
    .section h2 { font-size: 22px; color: #1e40af; margin-bottom: 15px; padding-bottom: 8px; border-bottom: 1px solid #e2e8f0; }
    .section h3 { font-size: 18px; color: #334155; margin: 15px 0 10px; }
    .metric-grid { display: flex; gap: 15px; flex-wrap: wrap; margin: 20px 0; }
    .metric-card { flex: 1; min-width: 100px; padding: 15px; border-radius: 8px; text-align: center; }
    .metric-card.critical { background: #fef2f2; border: 1px solid #fecaca; }
    .metric-card.high { background: #fff7ed; border: 1px solid #fed7aa; }
    .metric-card.medium { background: #fefce8; border: 1px solid #fef08a; }
    .metric-card.low { background: #eff6ff; border: 1px solid #bfdbfe; }
    .metric-card.info { background: #f1f5f9; border: 1px solid #cbd5e1; }
    .metric-value { font-size: 32px; font-weight: bold; }
    .metric-card.critical .metric-value { color: #dc2626; }
    .metric-card.high .metric-value { color: #ea580c; }
    .metric-card.medium .metric-value { color: #ca8a04; }
    .metric-card.low .metric-value { color: #2563eb; }
    .metric-card.info .metric-value { color: #64748b; }
    .metric-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; margin-top: 5px; }
    .risk-score { display: inline-flex; align-items: center; gap: 15px; padding: 15px 30px; border-radius: 8px; color: white; margin: 15px 0; }
    .risk-number { font-size: 36px; font-weight: bold; }
    .risk-label { font-size: 14px; text-transform: uppercase; }
    table { width: 100%; border-collapse: collapse; margin: 15px 0; }
    th, td { padding: 12px; text-align: left; border-bottom: 1px solid #e2e8f0; }
    th { background: #f1f5f9; font-weight: 600; }
    tr:hover { background: #f8fafc; }
    ul, ol { padding-left: 25px; margin: 10px 0; }
    li { margin: 5px 0; }
    .pass { color: #16a34a; font-weight: 600; }
    .fail { color: #dc2626; font-weight: 600; }
    @media print { 
      body { padding: 0; } 
      .container { box-shadow: none; padding: 20px; }
      .section { page-break-inside: avoid; }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ Security Audit Report</h1>
      <div class="meta">
        <strong>Type:</strong> ${reportType.charAt(0).toUpperCase() + reportType.slice(1)} Report | 
        <strong>Date:</strong> ${new Date(generatedAt).toLocaleDateString()} |
        <strong>Target:</strong> ${targetUrl}
      </div>
    </div>
    ${reportContent}
    
    <div style="margin-top: 40px; padding-top: 20px; border-top: 1px solid #e2e8f0; text-align: center; color: #94a3b8; font-size: 12px;">
      <p>Generated by SECURITI Enterprise Security Audit Platform | Confidential</p>
    </div>
  </div>
</body>
</html>`;
}

function escapeHtml(text: string): string {
  if (!text) return '';
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function getVulnsByCategory(vulns: any[]): Record<string, number> {
  const cats: Record<string, number> = {};
  vulns.forEach(v => {
    const cat = v.category || 'Unknown';
    cats[cat] = (cats[cat] || 0) + 1;
  });
  return cats;
}

function formatCategoryName(cat: string): string {
  return cat.split('_').map(w => w.charAt(0) + w.slice(1).toLowerCase()).join(' ');
}
