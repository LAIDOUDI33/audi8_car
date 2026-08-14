/**
 * Detailed Technical Report API Endpoint
 * Generates comprehensive technical reports for security teams with all findings,
 * test details, exact locations, and remediation guidance
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// GET /api/reports/scan/[scanId]/technical - Generate detailed technical report
// ============================================================================
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ scanId: string }> }
) {
  try {
    const { scanId } = await params;
    
    // Fetch complete scan data with ALL related information
    const scan = await db.scan.findUnique({
      where: { id: scanId },
      include: {
        targets: {
          include: {
            asset: {
              include: {
                services: {
                  orderBy: { port: 'asc' },
                },
                vulnerabilities: {
                  orderBy: [{ severity: 'desc' }, { cvssScore: 'desc' }],
                },
                dnsRecords: true,
                discoveredPaths: true,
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

    // Generate the detailed technical report HTML
    const htmlContent = generateDetailedTechnicalReport(scan as any);

    return new NextResponse(htmlContent, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': `attachment; filename="detailed-technical-report-${scan.name}-${new Date().toISOString().split('T')[0]}.html"`,
      },
    });
  } catch (error) {
    console.error('Error generating technical report:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to generate technical report' },
      { status: 500 }
    );
  }
}

// ============================================================================
// DETAILED TECHNICAL REPORT GENERATOR
// ============================================================================

interface ScanData {
  id: string;
  name: string;
  scanType: string;
  status: string;
  progress: number | null;
  startedAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
  config?: string | null;
  targets: TargetData[];
  report: any;
}

interface TargetData {
  id: string;
  targetValue: string;
  targetType: string;
  status: string;
  asset: AssetData | null;
}

interface AssetData {
  id: string;
  ipAddress: string | null;
  hostname: string | null;
  macAddress: string | null;
  assetType: string;
  osGuess: string | null;
  status: string;
  services: ServiceData[];
  vulnerabilities: VulnerabilityData[];
  dnsRecords: DnsRecordData[];
  discoveredPaths: DiscoveredPathData[];
}

interface ServiceData {
  id: string;
  port: number;
  protocol: string;
  service: string | null;
  product: string | null;
  version: string | null;
  banner: string | null;
  state: string;
  tlsVersion: string | null;
  tlsCipher: string | null;
  certificateInfo: string | null;
}

interface VulnerabilityData {
  id: string;
  title: string;
  description: string | null;
  category: string;
  severity: string;
  cvssScore: number | null;
  cvssVector: string | null;
  cveId: string | null;
  cweId: string | null;
  owaspCategory: string | null;
  attackPattern: string | null;
  location: string | null;
  payloadUsed: string | null;
  rawResponse: string | null;
  requestDetails: string | null;
  verificationStatus: string;
  verifiedAt: Date | null;
  proofOfConcept: string | null;
  falsePositive: boolean;
  confidence: number;
  remediation: string | null;
  references: string | null;
  discoveredAt: Date;
}

interface DnsRecordData {
  id: string;
  type: string;
  value: string;
  ttl: number | null;
}

interface DiscoveredPathData {
  id: string;
  path: string;
  method: string;
  statusCode: number;
  contentType: string | null;
  size: number | null;
}

function generateDetailedTechnicalReport(scan: ScanData): string {
  const now = new Date().toLocaleString();
  
  // Extract and organize data
  const allAssets = scan.targets.map(t => t.asset).filter(Boolean) as AssetData[];
  const allServices = allAssets.flatMap(a => a.services);
  const allVulns = allAssets.flatMap(a => a.vulnerabilities);
  const allDnsRecords = allAssets.flatMap(a => a.dnsRecords);
  const allDiscoveredPaths = allAssets.flatMap(a => a.discoveredPaths);
  
  // Calculate statistics
  const stats = calculateStatistics(allVulns, allServices, allAssets);
  
  // Generate report sections
  const headerSection = generateHeaderSection(scan, now, stats);
  const tocSection = generateTableOfContents(stats);
  const execSummary = generateExecutiveSummary(scan, stats, allVulns);
  const scopeSection = generateScopeSection(scan, allAssets);
  const methodologySection = generateMethodologySection();
  const findingsByTarget = generateFindingsByTargetSection(scan.targets, allVulns);
  const detailedFindings = generateDetailedFindingsSection(allVulns);
  const networkAnalysis = generateNetworkAnalysisSection(allAssets, allServices, allDnsRecords);
  const webAppAnalysis = generateWebApplicationSection(allDiscoveredPaths, allVulns);
  const attackSurface = generateAttackSurfaceSection(allVulns, allServices);
  const remediationPlan = generateRemediationPlanSection(allVulns, stats);
  const appendix = generateAppendixSection(allVulns);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Detailed Technical Security Report - ${escapeHtml(scan.name)}</title>
  <style>
    ${getReportStyles()}
  </style>
</head>
<body class="report-body">
  <div class="container">
    ${headerSection}
    ${tocSection}
    ${execSummary}
    ${scopeSection}
    ${methodologySection}
    ${findingsByTarget}
    ${detailedFindings}
    ${networkAnalysis}
    ${webAppAnalysis}
    ${attackSurface}
    ${remediationPlan}
    ${appendix}
    ${generateFooter(now, scan)}
  </div>
</body>
</html>`;
}

// ============================================================================
// SECTION GENERATORS
// ============================================================================

function getReportStyles(): string {
  return `
    :root {
      --critical: #dc2626;
      --high: #ea580c;
      --medium: #ca8a04;
      --low: #2563eb;
      --info: #64748b;
      --bg-primary: #ffffff;
      --bg-secondary: #f8fafc;
      --bg-code: #1e293b;
      --text-primary: #0f172a;
      --text-secondary: #475569;
      --border: #e2e8f0;
      --accent: #3b82f6;
    }
    
    * { margin: 0; padding: 0; box-sizing: border-box; }
    
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
      line-height: 1.6;
      color: var(--text-primary);
      background: var(--bg-secondary);
      padding: 20px;
      font-size: 14px;
    }
    
    .container {
      max-width: 1200px;
      margin: 0 auto;
      background: var(--bg-primary);
      border-radius: 12px;
      box-shadow: 0 4px 24px rgba(0,0,0,0.08);
      overflow: hidden;
    }
    
    /* Header */
    .report-header {
      background: linear-gradient(135deg, #1e3a5f 0%, #2d1b4e 100%);
      color: white;
      padding: 50px 40px;
      position: relative;
      overflow: hidden;
    }
    
    .report-header::before {
      content: '';
      position: absolute;
      top: -50%;
      right: -20%;
      width: 400px;
      height: 400px;
      background: radial-gradient(circle, rgba(59,130,246,0.15) 0%, transparent 70%);
      border-radius: 50%;
    }
    
    .report-header h1 {
      font-size: 32px;
      font-weight: 800;
      margin-bottom: 8px;
      position: relative;
    }
    
    .report-header .subtitle {
      font-size: 16px;
      opacity: 0.9;
      margin-bottom: 20px;
      position: relative;
    }
    
    .meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 12px;
      margin-top: 24px;
      position: relative;
    }
    
    .meta-item {
      background: rgba(255,255,255,0.1);
      backdrop-filter: blur(10px);
      padding: 12px 16px;
      border-radius: 8px;
      border: 1px solid rgba(255,255,255,0.15);
    }
    
    .meta-item label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      opacity: 0.7;
      display: block;
      margin-bottom: 4px;
    }
    
    .meta-item value {
      font-weight: 600;
      font-size: 14px;
    }
    
    /* Table of Contents */
    .toc-section {
      padding: 30px 40px;
      background: var(--bg-secondary);
      border-bottom: 1px solid var(--border);
    }
    
    .toc-title {
      font-size: 18px;
      font-weight: 700;
      margin-bottom: 16px;
      color: var(--text-primary);
    }
    
    .toc-list {
      columns: 2;
      column-gap: 40px;
    }
    
    .toc-item {
      break-inside: avoid;
      padding: 8px 12px;
      margin: 4px 0;
      border-radius: 6px;
      color: var(--accent);
      text-decoration: none;
      display: flex;
      align-items: center;
      gap: 10px;
      transition: background 0.2s;
    }
    
    .toc-item:hover {
      background: white;
    }
    
    .toc-num {
      width: 24px;
      height: 24px;
      background: var(--accent);
      color: white;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 11px;
      font-weight: 700;
      flex-shrink: 0;
    }
    
    /* Sections */
    .section {
      padding: 35px 40px;
      border-bottom: 1px solid var(--border);
    }
    
    .section:last-child {
      border-bottom: none;
    }
    
    .section-header {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 24px;
      padding-bottom: 16px;
      border-bottom: 2px solid var(--border);
    }
    
    .section-icon {
      width: 40px;
      height: 40px;
      background: linear-gradient(135deg, var(--accent), #8b5cf6);
      color: white;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 18px;
      flex-shrink: 0;
    }
    
    .section-title {
      font-size: 22px;
      font-weight: 700;
      color: var(--text-primary);
    }
    
    .section-subtitle {
      font-size: 13px;
      color: var(--text-secondary);
      margin-top: 2px;
    }
    
    /* Risk Score Display */
    .risk-container {
      display: flex;
      align-items: center;
      gap: 30px;
      padding: 24px;
      background: var(--bg-secondary);
      border-radius: 12px;
      margin: 20px 0;
    }
    
    .risk-score-circle {
      width: 120px;
      height: 120px;
      border-radius: 50%;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      color: white;
      flex-shrink: 0;
      box-shadow: 0 8px 24px rgba(0,0,0,0.15);
    }
    
    .risk-value {
      font-size: 36px;
      font-weight: 800;
      line-height: 1;
    }
    
    .risk-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 1px;
      opacity: 0.9;
      margin-top: 4px;
    }
    
    .risk-details {
      flex: 1;
    }
    
    .risk-level-text {
      font-size: 20px;
      font-weight: 700;
      margin-bottom: 8px;
    }
    
    .risk-description {
      color: var(--text-secondary);
      line-height: 1.6;
    }
    
    /* Severity Stats Grid */
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 16px;
      margin: 24px 0;
    }
    
    .stat-card {
      padding: 20px;
      border-radius: 12px;
      text-align: center;
      border: 1px solid var(--border);
    }
    
    .stat-card.critical { background: #fef2f2; border-color: #fecaca; }
    .stat-card.high { background: #fff7ed; border-color: #fed7aa; }
    .stat-card.medium { background: #fefce8; border-color: #fef08a; }
    .stat-card.low { background: #eff6ff; border-color: #bfdbfe; }
    .stat-card.info { background: #f8fafc; border-color: #e2e8f0; }
    
    .stat-value {
      font-size: 36px;
      font-weight: 800;
    }
    
    .stat-card.critical .stat-value { color: var(--critical); }
    .stat-card.high .stat-value { color: var(--high); }
    .stat-card.medium .stat-value { color: var(--medium); }
    .stat-card.low .stat-value { color: var(--low); }
    .stat-card.info .stat-value { color: var(--info); }
    
    .stat-label {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: var(--text-secondary);
      margin-top: 4px;
    }
    
    /* Tables */
    .data-table {
      width: 100%;
      border-collapse: collapse;
      margin: 16px 0;
      font-size: 13px;
    }
    
    .data-table th {
      background: var(--bg-secondary);
      padding: 14px 16px;
      text-align: left;
      font-weight: 600;
      color: var(--text-secondary);
      border-bottom: 2px solid var(--border);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    
    .data-table td {
      padding: 14px 16px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    
    .data-table tr:hover {
      background: var(--bg-secondary);
    }
    
    .data-table tr:last-child td {
      border-bottom: none;
    }
    
    /* Severity Badges */
    .severity-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 12px;
      border-radius: 20px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    
    .severity-badge.critical { background: #fef2f2; color: var(--critical); }
    .severity-badge.high { background: #fff7ed; color: var(--high); }
    .severity-badge.medium { background: #fefce8; color: var(--medium); }
    .severity-badge.low { background: #eff6ff; color: var(--low); }
    .severity-badge.info { background: #f1f5f9; color: var(--info); }
    
    .severity-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: currentColor;
    }
    
    /* Finding Cards */
    .finding-card {
      background: var(--bg-secondary);
      border: 1px solid var(--border);
      border-radius: 12px;
      margin: 16px 0;
      overflow: hidden;
    }
    
    .finding-header {
      display: flex;
      align-items: flex-start;
      gap: 16px;
      padding: 20px 24px;
      background: white;
      border-bottom: 1px solid var(--border);
    }
    
    .finding-severity {
      flex-shrink: 0;
      margin-top: 2px;
    }
    
    .finding-title-area {
      flex: 1;
      min-width: 0;
    }
    
    .finding-id {
      font-size: 11px;
      color: var(--text-secondary);
      font-family: monospace;
      margin-bottom: 4px;
    }
    
    .finding-title {
      font-size: 16px;
      font-weight: 700;
      color: var(--text-primary);
      margin-bottom: 4px;
    }
    
    .finding-category {
      font-size: 12px;
      color: var(--accent);
    }
    
    .finding-cvss {
      text-align: right;
      flex-shrink: 0;
    }
    
    .cvss-score {
      font-size: 28px;
      font-weight: 800;
    }
    
    .cvss-label {
      font-size: 11px;
      color: var(--text-secondary);
      text-transform: uppercase;
    }
    
    .finding-body {
      padding: 20px 24px;
    }
    
    .finding-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 20px;
    }
    
    .finding-field {
      margin-bottom: 16px;
    }
    
    .field-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: var(--text-secondary);
      margin-bottom: 6px;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    
    .field-value {
      font-size: 13px;
      color: var(--text-primary);
      line-height: 1.6;
    }
    
    .field-value.location {
      font-family: monospace;
      background: var(--bg-code);
      color: #22d3ee;
      padding: 8px 12px;
      border-radius: 6px;
      word-break: break-all;
      font-size: 12px;
    }
    
    /* Code Blocks */
    .code-block {
      background: var(--bg-code);
      color: #e2e8f0;
      padding: 16px;
      border-radius: 8px;
      font-family: 'Monaco', 'Menlo', 'Ubuntu Mono', monospace;
      font-size: 12px;
      line-height: 1.6;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 300px;
      overflow-y: auto;
    }
    
    .code-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: var(--text-secondary);
      margin-bottom: 8px;
      display: block;
    }
    
    /* Target Cards */
    .target-card {
      background: var(--bg-secondary);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
      margin: 16px 0;
    }
    
    .target-header {
      display: flex;
      align-items: center;
      gap: 16px;
      margin-bottom: 20px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }
    
    .target-icon {
      width: 48px;
      height: 48px;
      background: linear-gradient(135deg, #3b82f6, #8b5cf6);
      color: white;
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 20px;
      flex-shrink: 0;
    }
    
    .target-info h3 {
      font-size: 18px;
      font-weight: 700;
      margin-bottom: 4px;
    }
    
    .target-meta {
      font-size: 13px;
      color: var(--text-secondary);
    }
    
    .target-stats {
      display: flex;
      gap: 20px;
      margin-left: auto;
    }
    
    .target-stat {
      text-align: center;
    }
    
    .target-stat-value {
      font-size: 20px;
      font-weight: 700;
      color: var(--accent);
    }
    
    .target-stat-label {
      font-size: 11px;
      color: var(--text-secondary);
    }
    
    /* Remediation Steps */
    .remediation-step {
      display: flex;
      gap: 16px;
      padding: 20px;
      background: var(--bg-secondary);
      border-radius: 10px;
      margin: 12px 0;
      border-left: 4px solid var(--accent);
    }
    
    .remediation-step.priority-high { border-left-color: var(--critical); }
    .remediation-step.priority-medium { border-left-color: var(--medium); }
    .remediation-step.priority-low { border-left-color: var(--low); }
    
    .step-number {
      width: 32px;
      height: 32px;
      background: var(--accent);
      color: white;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
      flex-shrink: 0;
    }
    
    .step-content h4 {
      font-size: 15px;
      font-weight: 600;
      margin-bottom: 6px;
    }
    
    .step-content p {
      font-size: 13px;
      color: var(--text-secondary);
      line-height: 1.6;
    }
    
    /* Info Boxes */
    .info-box {
      padding: 16px 20px;
      border-radius: 10px;
      margin: 16px 0;
      display: flex;
      gap: 12px;
    }
    
    .info-box.note { background: #eff6ff; border-left: 4px solid var(--accent); }
    .info-box.warning { background: #fffbeb; border-left: 4px solid #f59e0b; }
    .info-box.success { background: #f0fdf4; border-left: 4px solid #22c55e; }
    .info-box.danger { background: #fef2f2; border-left: 4px solid var(--critical); }
    
    .info-box-icon {
      font-size: 20px;
      flex-shrink: 0;
    }
    
    .info-box-content {
      flex: 1;
    }
    
    .info-box-title {
      font-weight: 600;
      margin-bottom: 4px;
    }
    
    .info-box-text {
      font-size: 13px;
      color: var(--text-secondary);
    }
    
    /* Footer */
    .report-footer {
      background: var(--bg-secondary);
      padding: 30px 40px;
      text-align: center;
      border-top: 1px solid var(--border);
    }
    
    .footer-logo {
      font-size: 18px;
      font-weight: 700;
      color: var(--text-primary);
      margin-bottom: 8px;
    }
    
    .footer-text {
      font-size: 12px;
      color: var(--text-secondary);
    }
    
    /* Print Styles */
    @media print {
      body { 
        padding: 0; 
        background: white; 
      }
      .container { 
        box-shadow: none; 
        border-radius: 0;
      }
      .section { 
        page-break-inside: avoid;
      }
      .finding-card {
        page-break-inside: avoid;
      }
    }
    
    @media (max-width: 768px) {
      .stats-grid { grid-template-columns: repeat(2, 1fr); }
      .toc-list { columns: 1; }
      .meta-grid { grid-template-columns: 1fr; }
      .finding-grid { grid-template-columns: 1fr; }
      .section { padding: 24px 20px; }
      .risk-container { flex-direction: column; text-align: center; }
    }
  `;
}

function calculateStatistics(vulns: VulnerabilityData[], services: ServiceData[], assets: AssetData[]) {
  const severityCounts = {
    CRITICAL: vulns.filter(v => v.severity === 'CRITICAL').length,
    HIGH: vulns.filter(v => v.severity === 'HIGH').length,
    MEDIUM: vulns.filter(v => v.severity === 'MEDIUM').length,
    LOW: vulns.filter(v => v.severity === 'LOW').length,
    INFO: vulns.filter(v => v.severity === 'INFO').length,
  };
  
  const totalVulns = vulns.length;
  const riskScore = Math.min(100, Math.round(
    severityCounts.CRITICAL * 25 + severityCounts.HIGH * 15 +
    severityCounts.MEDIUM * 8 + severityCounts.LOW * 3 + severityCounts.INFO * 0.5
  ));
  
  const riskLevel = riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  const riskColor = riskScore >= 70 ? '#dc2626' : riskScore >= 50 ? '#ea580c' : riskScore >= 30 ? '#ca8a04' : '#16a34a';
  
  // Group by category
  const byCategory: Record<string, number> = {};
  vulns.forEach(v => {
    byCategory[v.category] = (byCategory[v.category] || 0) + 1;
  });
  
  // Group by target
  const byTarget: Record<string, { vulns: number; services: number }> = {};
  assets.forEach(asset => {
    if (asset.ipAddress || asset.hostname) {
      const key = asset.ipAddress || asset.hostname || 'unknown';
      byTarget[key] = {
        vulns: asset.vulnerabilities.length,
        services: asset.services.length,
      };
    }
  });
  
  // Verified counts
  const verifiedTruePositive = vulns.filter(v => v.verificationStatus === 'VERIFIED_TRUE_POSITIVE').length;
  const unverified = vulns.filter(v => v.verificationStatus === 'UNVERIFIED').length;
  
  return {
    totalVulns,
    severityCounts,
    riskScore,
    riskLevel,
    riskColor,
    byCategory,
    byTarget,
    totalAssets: assets.length,
    totalServices: services.length,
    verifiedTruePositive,
    unverified,
    avgCvss: vulns.filter(v => v.cvssScore).reduce((sum, v) => sum + (v.cvssScore || 0), 0) / (vulns.filter(v => v.cvssScore).length || 1),
  };
}

function generateHeaderSection(scan: ScanData, now: string, stats: any): string {
  const targets = scan.targets.map(t => t.targetValue).join(', ');
  const duration = scan.startedAt && scan.completedAt 
    ? formatDuration(new Date(scan.startedAt), new Date(scan.completedAt))
    : 'In Progress';
  
  return `
  <div class="report-header">
    <h1>🛡️ Detailed Technical Security Report</h1>
    <p class="subtitle">${escapeHtml(scan.name)} | Comprehensive Findings & Remediation Guide</p>
    <div class="meta-grid">
      <div class="meta-item">
        <label>Report Generated</label>
        <value>${now}</value>
      </div>
      <div class="meta-item">
        <label>Scan ID</label>
        <value style="font-family:monospace;font-size:12px">${scan.id.substring(0, 8)}...</value>
      </div>
      <div class="meta-item">
        <label>Scan Type</label>
        <value>${escapeHtml(scan.scanType)}</value>
      </div>
      <div class="meta-item">
        <label>Status</label>
        <value>${scan.status}</value>
      </div>
      <div class="meta-item">
        <label>Duration</label>
        <value>${duration}</value>
      </div>
      <div class="meta-item">
        <label>Total Targets</label>
        <value>${scan.targets.length}</value>
      </div>
    </div>
  </div>`;
}

function generateTableOfContents(stats: any): string {
  return `
  <div class="toc-section">
    <h2 class="toc-title">📋 Table of Contents</h2>
    <div class="toc-list">
      <a href="#executive-summary" class="toc-item"><span class="toc-num">1</span> Executive Summary</a>
      <a href="#scope" class="toc-item"><span class="toc-num">2</span> Assessment Scope & Targets</a>
      <a href="#methodology" class="toc-item"><span class="toc-num">3</span> Testing Methodology</a>
      <a href="#findings-by-target" class="toc-item"><span class="toc-num">4</span> Findings by Target</a>
      <a href="#detailed-findings" class="toc-item"><span class="toc-num">5</span> Detailed Vulnerability Analysis</a>
      <a href="#network-analysis" class="toc-item"><span class="toc-num">6</span> Network Infrastructure Analysis</a>
      <a href="#web-analysis" class="toc-item"><span class="toc-num">7</span> Web Application Analysis</a>
      <a href="#attack-surface" class="toc-item"><span class="toc-num">8</span> Attack Surface Summary</a>
      <a href="#remediation" class="toc-item"><span class="toc-num">9</span> Remediation Plan</a>
      <a href="#appendix" class="toc-item"><span class="toc-num">A</span> Appendix & References</a>
    </div>
  </div>`;
}

function generateExecutiveSummary(scan: ScanData, stats: any, vulns: VulnerabilityData[]): string {
  const criticalHighCount = stats.severityCounts.CRITICAL + stats.severityCounts.HIGH;
  
  return `
  <div class="section" id="executive-summary">
    <div class="section-header">
      <div class="section-icon">📊</div>
      <div>
        <h2 class="section-title">1. Executive Summary</h2>
        <p class="section-subtitle">High-level overview of security assessment results</p>
      </div>
    </div>
    
    <div class="risk-container">
      <div class="risk-score-circle" style="background:${stats.riskColor}">
        <span class="risk-value">${stats.riskScore}</span>
        <span class="risk-label">/ 100</span>
      </div>
      <div class="risk-details">
        <div class="risk-level-text" style="color:${stats.riskColor}">${stats.riskLevel} RISK LEVEL</div>
        <p class="risk-description">${getRiskDescription(stats.riskScore)}</p>
      </div>
    </div>
    
    <div class="stats-grid">
      <div class="stat-card critical">
        <div class="stat-value">${stats.severityCounts.CRITICAL}</div>
        <div class="stat-label">Critical</div>
      </div>
      <div class="stat-card high">
        <div class="stat-value">${stats.severityCounts.HIGH}</div>
        <div class="stat-label">High</div>
      </div>
      <div class="stat-card medium">
        <div class="stat-value">${stats.severityCounts.MEDIUM}</div>
        <div class="stat-label">Medium</div>
      </div>
      <div class="stat-card low">
        <div class="stat-value">${stats.severityCounts.LOW}</div>
        <div class="stat-label">Low</div>
      </div>
      <div class="stat-card info">
        <div class="stat-value">${stats.severityCounts.INFO}</div>
        <div class="stat-label">Info</div>
      </div>
    </div>
    
    <div class="info-box note">
      <div class="info-box-icon">💡</div>
      <div class="info-box-content">
        <div class="info-box-title">Assessment Overview</div>
        <p class="info-box-text">
          This security assessment was conducted against <strong>${scan.targets.length} target(s)</strong>, 
          identifying <strong>${stats.totalVulns} vulnerability(ies)</strong> across 
          <strong>${Object.keys(stats.byCategory).length}</strong> categories.
          ${criticalHighCount > 0 
            ? `<strong>${criticalHighCount} issue(s)</strong> require immediate attention.` 
            : ' No critical or high-severity issues were identified.'}
          Average CVSS score: <strong>${stats.avgCvss.toFixed(1)}/10</strong>.
        </p>
      </div>
    </div>
    
    <h3 style="margin-top:24px;margin-bottom:12px;font-size:16px;">Key Findings Summary</h3>
    <table class="data-table">
      <thead>
        <tr>
          <th>Priority</th>
          <th>Finding Category</th>
          <th>Count</th>
          <th>Avg CVSS</th>
          <th>Action Required</th>
        </tr>
      </thead>
      <tbody>
        ${Object.entries(stats.byCategory)
          .sort(([,a], [,b]) => (b as number) - (a as number))
          .slice(0, 10)
          .map(([cat, count]) => {
            const catVulns = vulns.filter(v => v.category === cat);
            const avgCvss = catVulns.filter(v => v.cvssScore).reduce((s, v) => s + (v.cvssScore || 0), 0) / (catVulns.filter(v => v.cvssScore).length || 1);
            const priority = catVulns.some(v => ['CRITICAL', 'HIGH'].includes(v.severity)) ? 'Immediate' : 
                           catVulns.some(v => v.severity === 'MEDIUM') ? '30 Days' : '90 Days';
            return `
            <tr>
              <td><span class="severity-badge ${getSeverityClass(catVulns[0]?.severity)}"><span class="severity-dot"></span>${catVulns[0]?.severity || 'INFO'}</span></td>
              <td><strong>${formatCategoryName(cat)}</strong></td>
              <td>${count}</td>
              <td>${avgCvss.toFixed(1)}</td>
              <td>${priority}</td>
            </tr>`;
          }).join('')}
      </tbody>
    </table>
  </div>`;
}

function generateScopeSection(scan: ScanData, assets: AssetData[]): string {
  return `
  <div class="section" id="scope">
    <div class="section-header">
      <div class="section-icon">🎯</div>
      <div>
        <h2 class="section-title">2. Assessment Scope & Targets</h2>
        <p class="section-subtitle">Complete inventory of scanned targets and discovered assets</p>
      </div>
    </div>
    
    ${scan.targets.map(target => {
      const asset = target.asset;
      if (!asset) return '';
      
      const ipDisplay = asset.ipAddress || 'Not resolved';
      const hostnameDisplay = asset.hostname || 'Not resolved';
      
      return `
      <div class="target-card">
        <div class="target-header">
          <div class="target-icon">🖥️</div>
          <div class="target-info">
            <h3>${escapeHtml(target.targetValue)}</h3>
            <div class="target-meta">
              Type: ${asset.assetType} | OS Guess: ${asset.osGuess || 'Unknown'} | Status: ${asset.status}
            </div>
          </div>
          <div class="target-stats">
            <div class="target-stat">
              <div class="target-stat-value">${asset.services.length}</div>
              <div class="target-stat-label">Services</div>
            </div>
            <div class="target-stat">
              <div class="target-stat-value" style="color:var(--critical)">${asset.vulnerabilities.length}</div>
              <div class="target-stat-label">Vulns</div>
            </div>
          </div>
        </div>
        
        <div class="finding-grid">
          <div class="finding-field">
            <label class="field-label">🌐 IP Address</label>
            <div class="field-value location">${ipDisplay}</div>
          </div>
          <div class="finding-field">
            <label class="field-label">📡 Hostname</label>
            <div class="field-value location">${hostnameDisplay}</div>
          </div>
          ${asset.macAddress ? `
          <div class="finding-field">
            <label class="field-label">🔌 MAC Address</label>
            <div class="field-value location">${asset.macAddress}</div>
          </div>` : ''}
        </div>
        
        ${asset.services.length > 0 ? `
        <h4 style="margin-top:20px;margin-bottom:12px;font-size:14px;">Discovered Services (${asset.services.length})</h4>
        <table class="data-table">
          <thead>
            <tr>
              <th>Port</th>
              <th>Protocol</th>
              <th>Service</th>
              <th>Product</th>
              <th>Version</th>
              <th>TLS</th>
            </tr>
          </thead>
          <tbody>
            ${asset.services.map(s => `
            <tr>
              <td><strong>${s.port}</strong></td>
              <td>${s.protocol.toUpperCase()}</td>
              <td>${s.service || '-'}</td>
              <td>${s.product || '-'}</td>
              <td>${s.version || '-'}</td>
              <td>${s.tlsVersion || '-'}</td>
            </tr>`).join('')}
          </tbody>
        </table>` : '<p style="color:var(--text-secondary);margin-top:12px;">No services discovered.</p>'}
      </div>`;
    }).join('')}
  </div>`;
}

function generateMethodologySection(): string {
  return `
  <div class="section" id="methodology">
    <div class="section-header">
      <div class="section-icon">🔬</div>
      <div>
        <h2 class="section-title">3. Testing Methodology</h2>
        <p class="section-subtitle">Tools, techniques, and procedures used during this assessment</p>
      </div>
    </div>
    
    <div class="info-box note">
      <div class="info-box-icon">📝</div>
      <div class="info-box-content">
        <div class="info-box-title">Assessment Approach</div>
        <p class="info-box-text">
          This security assessment was conducted using our Enterprise Security Audit Platform, 
          which employs 100% self-contained, native scanning capabilities. The testing followed 
          industry-standard methodologies including OWASP Testing Guide v4, NIST SP 800-115, 
          and PTES (Penetration Testing Execution Standard).
        </p>
      </div>
    </div>
    
    <h3 style="margin-top:24px;margin-bottom:16px;font-size:16px;">Testing Phases</h3>
    
    <div class="remediation-step">
      <div class="step-number">1</div>
      <div class="step-content">
        <h4>Reconnaissance & Discovery</h4>
        <p>Host discovery via TCP/IP probing, DNS enumeration, hostname resolution, and subdomain identification.</p>
      </div>
    </div>
    
    <div class="remediation-step">
      <div class="step-number">2</div>
      <div class="step-content">
        <h4>Service Enumeration</h4>
        <p>Port scanning across common (1-1024) and custom port ranges, service fingerprinting via banner grabbing, SSL/TLS configuration analysis.</p>
      </div>
    </div>
    
    <div class="remediation-step">
      <div class="step-number">3</div>
      <div class="step-content">
        <h4>Vulnerability Assessment</h4>
        <p>Web application testing (SQLi, XSS, SSRF, Path Traversal), authentication mechanism testing, security header analysis, information disclosure checks.</p>
      </div>
    </div>
    
    <div class="remediation-step">
      <div class="step-number">4</div>
      <div class="step-content">
        <h4>Verification & Validation</h4>
        <p>Multi-method verification to eliminate false positives, proof-of-concept exploitation for confirmed vulnerabilities, risk scoring based on CVSS v3.1 framework.</p>
      </div>
    </div>
    
    <h3 style="margin-top:24px;margin-bottom:16px;font-size:16px;">Tools & Techniques Used</h3>
    <table class="data-table">
      <thead>
        <tr>
          <th>Tool/Engine</th>
          <th>Purpose</th>
          <th>Technique</th>
        </tr>
      </thead>
      <tbody>
        <tr><td>Port Scanner</td><td>Network discovery</td><td>Async TCP socket-based scanning</td></tr>
        <tr><td>Service Fingerprinter</td><td>Service identification</td><td>Regex-based banner matching</td></tr>
        <tr><td>Web Vulnerability Scanner</td><td>Web app testing</td><td>HTTP client with payload injection</td></tr>
        <tr><td>SSL/TLS Analyzer</td><td>Crypto assessment</td><td>Certificate chain validation</td></tr>
        <tr><td>Exploitation Verifier</td><td>False positive elimination</td><td>Multi-method verification</td></tr>
        <tr><td>Attack Path Mapper</td><td>Risk correlation</td><td>Graph-based attack chain analysis</td></tr>
      </tbody>
    </table>
  </div>`;
}

function generateFindingsByTargetSection(targets: TargetData[], allVulns: VulnerabilityData[]): string {
  return `
  <div class="section" id="findings-by-target">
    <div class="section-header">
      <div class="section-icon">📍</div>
      <div>
        <h2 class="section-title">4. Findings by Target</h2>
        <p class="section-subtitle">Vulnerability distribution across assessed targets</p>
      </div>
    </div>
    
    ${targets.map(target => {
      const asset = target.asset;
      if (!asset) return '';
      
      const targetVulns = asset.vulnerabilities;
      if (targetVulns.length === 0) return '';
      
      const criticalCount = targetVulns.filter(v => v.severity === 'CRITICAL').length;
      const highCount = targetVulns.filter(v => v.severity === 'HIGH').length;
      
      return `
      <div class="target-card">
        <div class="target-header">
          <div class="target-icon">🎯</div>
          <div class="target-info">
            <h3>${escapeHtml(target.targetValue)}</h3>
            <div class="target-meta">${asset.ipAddress || asset.hostname || 'Unknown Address'}</div>
          </div>
          <div class="target-stats">
            <div class="target-stat">
              <div class="target-stat-value" style="color:var(--critical)">${criticalCount}</div>
              <div class="target-stat-label">Critical</div>
            </div>
            <div class="target-stat">
              <div class="target-stat-value" style="color:var(--high)">${highCount}</div>
              <div class="target-stat-label">High</div>
            </div>
            <div class="target-stat">
              <div class="target-stat-value">${targetVulns.length}</div>
              <div class="target-stat-label">Total</div>
            </div>
          </div>
        </div>
        
        <table class="data-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Vulnerability</th>
              <th>Location</th>
              <th>CVSS</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            ${targetVulns.map(v => `
            <tr>
              <td><span class="severity-badge ${getSeverityClass(v.severity)}"><span class="severity-dot"></span>${v.severity}</span></td>
              <td><strong>${escapeHtml(v.title)}</strong></td>
              <td style="font-family:monospace;font-size:12px">${escapeHtml(v.location || '-')}</td>
              <td>${v.cvssScore || '-'}</td>
              <td>${formatVerificationStatus(v.verificationStatus)}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>`;
    }).join('')}
  </div>`;
}

function generateDetailedFindingsSection(vulns: VulnerabilityData[]): string {
  if (vulns.length === 0) {
    return `
    <div class="section" id="detailed-findings">
      <div class="section-header">
        <div class="section-icon">🔍</div>
        <div>
          <h2 class="section-title">5. Detailed Vulnerability Analysis</h2>
          <p class="section-subtitle">In-depth technical analysis of each finding</p>
        </div>
      </div>
      <div class="info-box success">
        <div class="info-box-icon">✅</div>
        <div class="info-box-content">
          <div class="info-box-title">No Vulnerabilities Found</div>
          <p class="info-box-text">No security vulnerabilities were detected during this assessment.</p>
        </div>
      </div>
    </div>`;
  }
  
  return `
  <div class="section" id="detailed-findings">
    <div class="section-header">
      <div class="section-icon">🔍</div>
      <div>
        <h2 class="section-title">5. Detailed Vulnerability Analysis</h2>
        <p class="section-subtitle">In-depth technical analysis of each finding with complete evidence</p>
      </div>
    </div>
    
    ${vulns.map((vuln, index) => generateSingleFindingCard(vuln, index)).join('')}
  </div>`;
}

function generateSingleFindingCard(vuln: VulnerabilityData, index: number): string {
  const references = parseReferences(vuln.references);
  
  return `
  <div class="finding-card" id="finding-${index + 1}">
    <div class="finding-header">
      <div class="finding-severity">
        <span class="severity-badge ${getSeverityClass(vuln.severity)}">
          <span class="severity-dot"></span>
          ${vuln.severity}
        </span>
      </div>
      <div class="finding-title-area">
        <div class="finding-id">ID: VULN-${String(index + 1).padStart(4, '0')} | ${vuln.id.substring(0, 8)}</div>
        <div class="finding-title">${escapeHtml(vuln.title)}</div>
        <div class="finding-category">${formatCategoryName(vuln.category)}${vuln.cweId ? ` | CWE: ${vuln.cweId}` : ''}${vuln.cveId ? ` | CVE: ${vuln.cveId}` : ''}</div>
      </div>
      <div class="finding-cvss">
        <div class="cvss-score" style="color:${getCvssColor(vuln.cvssScore)}">${vuln.cvssScore || 'N/A'}</div>
        <div class="cvss-label">CVSS Score</div>
      </div>
    </div>
    
    <div class="finding-body">
      <!-- Description -->
      <div class="finding-field">
        <label class="field-label">📄 Description</label>
        <div class="field-value">${escapeHtml(vuln.description || 'No description available.')}</div>
      </div>
      
      <!-- Location -->
      ${vuln.location ? `
      <div class="finding-field">
        <label class="field-label">📍 Exact Location</label>
        <div class="field-value location">${escapeHtml(vuln.location)}</div>
      </div>` : ''}
      
      <!-- Grid for additional fields -->
      <div class="finding-grid">
        ${vuln.owaspCategory ? `
        <div class="finding-field">
          <label class="field-label">🔖 OWASP Category</label>
          <div class="field-value">${escapeHtml(vuln.owaspCategory)}</div>
        </div>` : ''}
        
        ${vuln.attackPattern ? `
        <div class="finding-field">
          <label class="field-label">⚔️ MITRE ATT&CK</label>
          <div class="field-value">${escapeHtml(vuln.attackPattern)}</div>
        </div>` : ''}
        
        <div class="finding-field">
          <label class="field-label">✅ Verification Status</label>
          <div class="field-value">${formatVerificationStatus(vuln.verificationStatus)} (Confidence: ${(vuln.confidence * 100).toFixed(0)}%)</div>
        </div>
        
        <div class="finding-field">
          <label class="field-label">🕐 Discovered</label>
          <div class="field-value">${new Date(vuln.discoveredAt).toLocaleString()}</div>
        </div>
      </div>
      
      <!-- Payload Used -->
      ${vuln.payloadUsed ? `
      <div class="finding-field" style="margin-top:16px">
        <label class="code-label">💉 Payload Used</label>
        <div class="code-block">${escapeHtml(vuln.payloadUsed)}</div>
      </div>` : ''}
      
      <!-- Raw Response / Evidence -->
      ${vuln.rawResponse ? `
      <div class="finding-field" style="margin-top:16px">
        <label class="code-label">📤 Server Response (Evidence)</label>
        <div class="code-block">${escapeHtml(truncate(vuln.rawResponse, 2000))}</div>
      </div>` : ''}
      
      <!-- Request Details -->
      ${vuln.requestDetails ? `
      <div class="finding-field" style="margin-top:16px">
        <label class="code-label">📥 Request Details</label>
        <div class="code-block">${escapeHtml(truncate(vuln.requestDetails, 2000))}</div>
      </div>` : ''}
      
      <!-- Proof of Concept -->
      ${vuln.proofOfConcept ? `
      <div class="finding-field" style="margin-top:16px">
        <label class="code-label">🧪 Proof of Concept</label>
        <div class="code-block">${escapeHtml(vuln.proofOfConcept)}</div>
      </div>` : ''}
      
      <!-- CVSS Vector -->
      ${vuln.cvssVector ? `
      <div class="finding-field" style="margin-top:16px">
        <label class="field-label">📊 CVSS Vector</label>
        <div class="field-value location">${escapeHtml(vuln.cvssVector)}</div>
      </div>` : ''}
      
      <!-- Remediation -->
      ${vuln.remediation ? `
      <div class="finding-field" style="margin-top:16px">
        <label class="field-label">🔧 Remediation Steps</label>
        <div class="field-value" style="white-space:pre-line">${escapeHtml(vuln.remediation)}</div>
      </div>` : ''}
      
      <!-- References -->
      ${references.length > 0 ? `
      <div class="finding-field" style="margin-top:16px">
        <label class="field-label">🔗 References</label>
        <div class="field-value">
          ${references.map(ref => `<a href="${ref}" target="_blank" style="color:var(--accent);word-break:break-all">${ref}</a><br>`).join('')}
        </div>
      </div>` : ''}
    </div>
  </div>`;
}

function generateNetworkAnalysisSection(assets: AssetData[], services: ServiceData[], dnsRecords: DnsRecordData[]): string {
  // Group services by type
  const servicesByProduct: Record<string, number> = {};
  services.forEach(s => {
    const key = s.product || s.service || 'unknown';
    servicesByProduct[key] = (servicesByProduct[key] || 0) + 1;
  });
  
  // Port distribution
  const portsByRange: Record<string, number> = {
    'Well-known (1-1024)': 0,
    'Registered (1024-49151)': 0,
    'Dynamic/Ephemeral (49151+)': 0,
  };
  services.forEach(s => {
    if (s.port <= 1024) portsByRange['Well-known (1-1024)']++;
    else if (s.port <= 49151) portsByRange['Registered (1024-49151)']++;
    else portsByRange['Dynamic/Ephemeral (49151+)']++;
  });
  
  return `
  <div class="section" id="network-analysis">
    <div class="section-header">
      <div class="section-icon">🌐</div>
      <div>
        <h2 class="section-title">6. Network Infrastructure Analysis</h2>
        <p class="section-subtitle">Discovered services, DNS records, and network topology</p>
      </div>
    </div>
    
    <h3 style="margin-bottom:16px;font-size:16px;">Service Inventory (${services.length} services discovered)</h3>
    <table class="data-table">
      <thead>
        <tr>
          <th>Service/Product</th>
          <th>Instances</th>
          <th>Ports</th>
          <th>Risk Level</th>
        </tr>
      </thead>
      <tbody>
        ${Object.entries(servicesByProduct)
          .sort(([,a], [,b]) => (b as number) - (a as number))
          .map(([product, count]) => {
            const productServices = services.filter(s => (s.product || s.service) === product);
            const ports = [...new Set(productServices.map(s => s.port))].sort((a, b) => a - b);
            const hasKnownVulns = productServices.some(s => [80, 443, 8080, 8443].includes(s.port));
            return `
            <tr>
              <td><strong>${escapeHtml(product)}</strong></td>
              <td>${count}</td>
              <td style="font-family:monospace">${ports.join(', ')}</td>
              <td><span class="severity-badge ${hasKnownVulns ? 'medium' : 'low'}"><span class="severity-dot"></span>${hasKnownVulns ? 'Review' : 'Low'}</span></td>
            </tr>`;
          }).join('')}
      </tbody>
    </table>
    
    <h3 style="margin-top:28px;margin-bottom:16px;font-size:16px;">Port Distribution</h3>
    <div class="stats-grid" style="grid-template-columns:repeat(3,1fr)">
      ${Object.entries(portsByRange).map(([range, count]) => `
      <div class="stat-card info">
        <div class="stat-value">${count}</div>
        <div class="stat-label">${range}</div>
      </div>`).join('')}
    </div>
    
    ${dnsRecords.length > 0 ? `
    <h3 style="margin-top:28px;margin-bottom:16px;font-size:16px;">DNS Records (${dnsRecords.length})</h3>
    <table class="data-table">
      <thead>
        <tr><th>Type</th><th>Value</th><th>TTL</th></tr>
      </thead>
      <tbody>
        ${dnsRecords.map(d => `
        <tr>
          <td><strong>${d.type}</strong></td>
          <td style="font-family:monospace">${escapeHtml(d.value)}</td>
          <td>${d.ttl || '-'}</td>
        </tr>`).join('')}
      </tbody>
    </table>` : ''}
  </div>`;
}

function generateWebApplicationSection(paths: DiscoveredPathData[], vulns: VulnerabilityData[]): string {
  const webVulns = vulns.filter(v => 
    ['SQL_INJECTION', 'XSS', 'REFLECTED_XSS', 'STORED_XSS', 'SSRF', 'PATH_TRAVERSAL', 
     'COMMAND_INJECTION', 'OPEN_REDIRECT', 'CSRF'].includes(v.category)
  );
  
  return `
  <div class="section" id="web-analysis">
    <div class="section-header">
      <div class="section-icon">🌐</div>
      <div>
        <h2 class="section-title">7. Web Application Analysis</h2>
        <p class="section-subtitle">Discovered endpoints and web-specific vulnerabilities</p>
      </div>
    </div>
    
    ${paths.length > 0 ? `
    <h3 style="margin-bottom:16px;font-size:16px;">Discovered Endpoints (${paths.length})</h3>
    <table class="data-table">
      <thead>
        <tr>
          <th>Path</th>
          <th>Method</th>
          <th>Status</th>
          <th>Content Type</th>
          <th>Size</th>
        </tr>
      </thead>
      <tbody>
        ${paths.slice(0, 50).map(p => `
        <tr>
          <td style="font-family:monospace">${escapeHtml(p.path)}</td>
          <td><span class="severity-badge info"><span class="severity-dot"></span>${p.method}</span></td>
          <td>${getStatusCodeBadge(p.statusCode)}</td>
          <td>${p.contentType || '-'}</td>
          <td>${p.size ? formatBytes(p.size) : '-'}</td>
        </tr>`).join('')}
      </tbody>
    </table>
    ${paths.length > 50 ? `<p style="text-align:center;color:var(--text-secondary);margin-top:12px;">Showing first 50 of ${paths.length} endpoints</p>` : ''}` : `
    <div class="info-box note">
      <div class="info-box-icon">ℹ️</div>
      <div class="info-box-content">
        <div class="info-box-title">No Web Endpoints Discovered</div>
        <p class="info-box-text">This scan did not discover web application endpoints or was focused on infrastructure.</p>
      </div>
    </div>`}
    
    ${webVulns.length > 0 ? `
    <h3 style="margin-top:28px;margin-bottom:16px;font-size:16px;">Web Application Vulnerabilities (${webVulns.length})</h3>
    ${webVulns.map(v => `
    <div class="finding-card" style="margin-top:12px">
      <div class="finding-header" style="padding:16px">
        <span class="severity-badge ${getSeverityClass(v.severity)}"><span class="severity-dot"></span>${v.severity}</span>
        <div class="finding-title-area">
          <div class="finding-title" style="font-size:14px">${escapeHtml(v.title)}</div>
          <div class="finding-category" style="font-size:11px">${v.location || 'Location not specified'}</div>
        </div>
        <div class="finding-cvss">
          <div class="cvss-score" style="font-size:20px;color:${getCvssColor(v.cvssScore)}">${v.cvssScore || '-'}</div>
        </div>
      </div>
    </div>`).join('')}` : ''}
  </div>`;
}

function generateAttackSurfaceSection(vulns: VulnerabilityData[], services: ServiceData[]): string {
  // Identify entry points
  const entryPoints = vulns.filter(v =>
    ['REFLECTED_XSS', 'STORED_XSS', 'SQL_INJECTION', 'SSRF', 'PATH_TRAVERSAL', 'OPEN_REDIRECT'].includes(v.category)
  );
  
  // Identify sensitive services
  const sensitiveServices = services.filter(s =>
    ['ssh', 'mysql', 'postgresql', 'redis', 'mongodb', 'rdp', 'ftp', 'telnet', 'smtp'].includes(s.service?.toLowerCase() || '')
  );
  
  // Information disclosure
  const infoDisclosures = vulns.filter(v =>
    v.category === 'INFORMATION_DISCLOSURE' || v.category === 'SERVER_VERSION_DISCLOSED'
  );
  
  return `
  <div class="section" id="attack-surface">
    <div class="section-header">
      <div class="section-icon">🎯</div>
      <div>
        <h2 class="section-title">8. Attack Surface Summary</h2>
        <p class="section-subtitle">Key attack vectors and exposure points</p>
      </div>
    </div>
    
    <div class="stats-grid" style="grid-template-columns:repeat(3,1fr)">
      <div class="stat-card critical">
        <div class="stat-value">${entryPoints.length}</div>
        <div class="stat-label">Entry Points</div>
      </div>
      <div class="stat-card high">
        <div class="stat-value">${sensitiveServices.length}</div>
        <div class="stat-label">Sensitive Services</div>
      </div>
      <div class="stat-card medium">
        <div class="stat-value">${infoDisclosures.length}</div>
        <div class="stat-label">Info Disclosures</div>
      </div>
    </div>
    
    ${entryPoints.length > 0 ? `
    <h3 style="margin-top:24px;margin-bottom:16px;font-size:16px;">🚨 Identified Entry Points</h3>
    <div class="info-box danger">
      <div class="info-box-icon">⚠️</div>
      <div class="info-box-content">
        <div class="info-box-title">Exploitable Attack Vectors</div>
        <p class="info-box-text">
          The following vulnerabilities can potentially be exploited by attackers to gain initial access:
        </p>
      </div>
    </div>
    <table class="data-table">
      <thead>
        <tr>
          <th>Type</th>
          <th>Vulnerability</th>
          <th>Location</th>
          <th>Impact</th>
        </tr>
      </thead>
      <tbody>
        ${entryPoints.map(v => `
        <tr>
          <td><span class="severity-badge ${getSeverityClass(v.severity)}"><span class="severity-dot"></span>${v.severity}</span></td>
          <td>${escapeHtml(v.title)}</td>
          <td style="font-family:monospace;font-size:12px">${escapeHtml(v.location || '-')}</td>
          <td>${getImpactLabel(v.category)}</td>
        </tr>`).join('')}
      </tbody>
    </table>` : ''}
    
    ${sensitiveServices.length > 0 ? `
    <h3 style="margin-top:24px;margin-bottom:16px;font-size:16px;">🔒 Sensitive Services Exposed</h3>
    <table class="data-table">
      <thead>
        <tr>
          <th>Port</th>
          <th>Service</th>
          <th>Product</th>
          <th>Concern</th>
        </tr>
      </thead>
      <tbody>
        ${sensitiveServices.map(s => `
        <tr>
          <td><strong>${s.port}</strong></td>
          <td>${s.service}</td>
          <td>${s.product || '-'}</td>
          <td>${getServiceConcern(s.service ?? '')}</td>
        </tr>`).join('')}
      </tbody>
    </table>` : ''}
  </div>`;
}

function generateRemediationPlanSection(vulns: VulnerabilityData[], stats: any): string {
  const criticalVulns = vulns.filter(v => v.severity === 'CRITICAL');
  const highVulns = vulns.filter(v => v.severity === 'HIGH');
  const mediumVulns = vulns.filter(v => v.severity === 'MEDIUM');
  
  // Get unique categories that need attention
  const categoriesNeedingAttention = [
    ...new Set(vulns.filter(v => ['CRITICAL', 'HIGH', 'MEDIUM'].includes(v.severity)).map(v => v.category))
  ];
  
  return `
  <div class="section" id="remediation">
    <div class="section-header">
      <div class="section-icon">🔧</div>
      <div>
        <h2 class="section-title">9. Remediation Plan</h2>
        <p class="section-subtitle">Prioritized action items for the technical team</p>
      </div>
    </div>
    
    <div class="info-box warning" style="margin-bottom:24px">
      <div class="info-box-icon">⏱️</div>
      <div class="info-box-content">
        <div class="info-box-title">Recommended Remediation Timeline</div>
        <p class="info-box-text">
          <strong>Critical:</strong> 24-48 hours | 
          <strong>High:</strong> 7 days | 
          <strong>Medium:</strong> 30 days | 
          <strong>Low:</strong> 90 days
        </p>
      </div>
    </div>
    
    ${criticalVulns.length > 0 ? `
    <h3 style="margin-bottom:16px;font-size:16px;color:var(--critical)">🚨 CRITICAL - Immediate Action Required (${criticalVulns.length})</h3>
    ${criticalVulns.map((v, i) => `
    <div class="remediation-step priority-high">
      <div class="step-number">${i + 1}</div>
      <div class="step-content">
        <h4>${escapeHtml(v.title)}</h4>
        <p>${escapeHtml(v.location || 'See detailed finding for location')}</p>
        ${v.remediation ? `<p style="margin-top:8px;padding:12px;background:white;border-radius:6px;font-size:12px"><strong>Fix:</strong> ${escapeHtml(v.remediation)}</p>` : ''}
      </div>
    </div>`).join('')}` : ''}
    
    ${highVulns.length > 0 ? `
    <h3 style="margin-top:24px;margin-bottom:16px;font-size:16px;color:var(--high)">⚠️ HIGH - Address Within 7 Days (${highVulns.length})</h3>
    ${highVulns.slice(0, 10).map((v, i) => `
    <div class="remediation-step priority-high">
      <div class="step-number">${i + 1}</div>
      <div class="step-content">
        <h4>${escapeHtml(v.title)}</h4>
        <p>${escapeHtml(v.location || 'See detailed finding')}</p>
        ${v.remediation ? `<p style="margin-top:8px;padding:12px;background:white;border-radius:6px;font-size:12px"><strong>Fix:</strong> ${escapeHtml(v.remediation)}</p>` : ''}
      </div>
    </div>`).join('')}` : ''}
    
    ${mediumVulns.length > 0 ? `
    <h3 style="margin-top:24px;margin-bottom:16px;font-size:16px;color:var(--medium)">📋 MEDIUM - Scheduled Remediation (${mediumVulns.length})</h3>
    <div class="remediation-step priority-medium">
      <div class="step-number">•</div>
      <div class="step-content">
        <h4>Medium Severity Issues</h4>
        <p>${mediumVulns.length} medium-severity vulnerability(ies) should be addressed in planned maintenance cycles. See detailed findings section for specifics.</p>
      </div>
    </div>` : ''}
    
    <h3 style="margin-top:32px;margin-bottom:16px;font-size:16px;">📝 General Recommendations</h3>
    
    <div class="remediation-step">
      <div class="step-number">1</div>
      <div class="step-content">
        <h4>Input Validation Framework</h4>
        <p>Implement centralized input validation using parameterized queries, prepared statements, and strict type checking on all user-supplied data.</p>
      </div>
    </div>
    
    <div class="remediation-step">
      <div class="step-number">2</div>
      <div class="step-content">
        <h4>Security Headers Implementation</h4>
        <p>Deploy Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy headers on all responses.</p>
      </div>
    </div>
    
    <div class="remediation-step">
      <div class="step-number">3</div>
      <div class="step-content">
        <h4>Error Handling Review</h4>
        <p>Implement generic error messages for production environments. Ensure stack traces, database errors, and internal paths are never exposed to end users.</p>
      </div>
    </div>
    
    <div class="remediation-step">
      <div class="step-number">4</div>
      <div class="step-content">
        <h4>Authentication Hardening</h4>
        <p>Implement multi-factor authentication, account lockout policies, secure password requirements, and session management best practices.</p>
      </div>
    </div>
    
    <div class="remediation-step">
      <div class="step-number">5</div>
      <div class="step-content">
        <h4>Continuous Monitoring</h4>
        <p>Deploy WAF rules for identified attack patterns, establish logging for security events, and implement automated vulnerability scanning in CI/CD pipeline.</p>
      </div>
    </div>
  </div>`;
}

function generateAppendixSection(vulns: VulnerabilityData[]): string {
  // Get all CVEs
  const cves = vulns.filter(v => v.cveId).map(v => ({ cve: v.cveId, title: v.title }));
  // Get all CWEs
  const cwes = [...new Set(vulns.filter(v => v.cweId).map(v => v.cweId))];
  
  return `
  <div class="section" id="appendix">
    <div class="section-header">
      <div class="section-icon">📎</div>
      <div>
        <h2 class="section-title">A. Appendix & References</h2>
        <p class="section-subtitle">Supporting information, standards mapping, and external resources</p>
      </div>
    </div>
    
    ${cves.length > 0 ? `
    <h3 style="margin-bottom:16px;font-size:16px;">CVE References</h3>
    <table class="data-table">
      <thead>
        <tr><th>CVE ID</th><th>Vulnerability</th><th>NVD Link</th></tr>
      </thead>
      <tbody>
        ${cves.map(c => `
        <tr>
          <td><strong>${c.cve}</strong></td>
          <td>${escapeHtml(c.title)}</td>
          <td><a href="https://nvd.nist.gov/vuln/detail/${c.cve}" target="_blank" style="color:var(--accent)">View in NVD →</a></td>
        </tr>`).join('')}
      </tbody>
    </table>` : ''}
    
    ${cwes.length > 0 ? `
    <h3 style="margin-top:24px;margin-bottom:16px;font-size:16px;">CWE Categories Referenced</h3>
    <div style="display:flex;flex-wrap:wrap;gap:8px">
      ${cwes.map(cwe => `
      <a href="https://cwe.mitre.org/data/definitions/${(cwe ?? '').replace('CWE-', '')}.html" target="_blank" 
         style="padding:6px 12px;background:var(--bg-secondary);border-radius:6px;font-size:12px;text-decoration:none;color:var(--accent)">
        ${cwe} →
      </a>`).join('')}
    </div>` : ''}
    
    <h3 style="margin-top:28px;margin-bottom:16px;font-size:16px;">Standards & Frameworks</h3>
    <table class="data-table">
      <thead>
        <tr><th>Standard</th><th>Description</th><th>Relevance</th></tr>
      </thead>
      <tbody>
        <tr><td>OWASP Top 10 (2021)</td><td>Web application security risks</td><td>Primary reference</td></tr>
        <tr><td>CVSS v3.1</td><td>Vulnerability scoring standard</td><td>Severity ratings</td></tr>
        <tr><td>CWE v4.x</td><td>Weakness classification</td><td>Vulnerability types</td></tr>
        <tr><td>MITRE ATT&CK</td><td>Adversary techniques</td><td>Attack patterns</td></tr>
        <tr><td>NIST SP 800-53</td><td>Security controls</td><td>Compliance mapping</td></tr>
        <tr><td>ISO 27001</td><td>Information security management</td><td>Framework alignment</td></tr>
      </tbody>
    </table>
    
    <h3 style="margin-top:28px;margin-bottom:16px;font-size:16px;">Glossary</h3>
    <table class="data-table">
      <thead>
        <tr><th>Term</th><th>Definition</th></tr>
      </thead>
      <tbody>
        <tr><td><strong>CVSS</strong></td><td>Common Vulnerability Scoring System - industry standard for rating severity (0-10)</td></tr>
        <tr><td><strong>CVE</strong></td><td>Common Vulnerabilities and Exposures - unique identifier for known vulnerabilities</td></tr>
        <tr><td><strong>CWE</strong></td><td>Common Weakness Enumeration - catalog of software weakness types</td></tr>
        <tr><td><strong>OWASP</strong></td><td>Open Web Application Security Project - security community organization</td></tr>
        <tr><td><strong>XSS</strong></td><td>Cross-Site Scripting - injection of malicious scripts into web pages</td></tr>
        <tr><td><strong>SQLi</strong></td><td>SQL Injection - insertion of malicious SQL queries via input</td></tr>
        <tr><td><strong>SSRF</strong></td><td>Server-Side Request Forgery - forcing server to make requests to unintended destinations</td></tr>
        <tr><td><strong>PoC</strong></td><td>Proof of Concept - demonstration of exploitability</td></tr>
        <tr><td><strong>WAF</strong></td><td>Web Application Firewall - security layer filtering HTTP traffic</td></tr>
      </tbody>
    </table>
  </div>`;
}

function generateFooter(now: string, scan: ScanData): string {
  return `
  <div class="report-footer">
    <div class="footer-logo">🛡️ SECURITI Enterprise Security Audit Platform</div>
    <p class="footer-text">
      Generated at ${now} | Report ID: RPT-${scan.id}-${Date.now()}<br>
      This report contains confidential security information. Handle according to your organization's data classification policy.<br>
      © ${new Date().getFullYear()} SECURITI Security Platform. All rights reserved.
    </p>
  </div>`;
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function escapeHtml(text: string): string {
  if (!text) return '';
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function truncate(text: string, maxLength: number): string {
  if (!text) return '';
  return text.length > maxLength ? text.substring(0, maxLength) + '...(truncated)' : text;
}

function formatCategoryName(category: string): string {
  return category
    ? category.split('_').map(w => w.charAt(0) + w.slice(1).toLowerCase()).join(' ')
    : 'Unknown';
}

function getSeverityClass(severity: string): string {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL': return 'critical';
    case 'HIGH': return 'high';
    case 'MEDIUM': return 'medium';
    case 'LOW': return 'low';
    default: return 'info';
  }
}

function getCvssColor(score: number | null): string {
  if (!score) return 'var(--text-secondary)';
  if (score >= 9) return 'var(--critical)';
  if (score >= 7) return 'var(--high)';
  if (score >= 4) return 'var(--medium)';
  if (score > 0) return 'var(--low)';
  return 'var(--text-secondary)';
}

function formatVerificationStatus(status: string): string {
  switch (status) {
    case 'VERIFIED_TRUE_POSITIVE': return '✅ Verified True Positive';
    case 'VERIFIED_FALSE_POSITIVE': return '❌ False Positive';
    case 'EXPLOITABLE': return '⚠️ Exploitable';
    default: return '🔄 Unverified';
  }
}

function getRiskDescription(score: number): string {
  if (score >= 70) return 'Critical risk level detected. Multiple severe vulnerabilities exist that could lead to complete system compromise. Immediate remediation is required.';
  if (score >= 50) return 'High risk level. Significant security weaknesses were identified that could allow unauthorized access or data breach. Prompt action is recommended.';
  if (score >= 30) return 'Moderate risk level. Several security issues were found that should be addressed in planned maintenance cycles.';
  return 'Low risk level. No critical issues detected. Continue following security best practices and regular monitoring.';
}

function formatDuration(start: Date, end: Date): string {
  const diffMs = end.getTime() - start.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMins / 60);
  if (diffHours > 0) return `${diffHours}h ${diffMins % 60}m`;
  return `${diffMins}m`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

function parseReferences(references: string | null): string[] {
  if (!references) return [];
  try {
    const parsed = JSON.parse(references);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return references.split(',').map(r => r.trim()).filter(Boolean);
  }
}

function getStatusCodeBadge(code: number): string {
  if (code >= 200 && code < 300) return `<span style="color:#16a34a;font-weight:600">${code}</span>`;
  if (code >= 300 && code < 400) return `<span style:#ca8a04;font-weight:600">${code}</span>`;
  if (code >= 400) return `<span style="color:#dc2626;font-weight:600">${code}</span>`;
  return `<span>${code}</span>`;
}

function getImpactLabel(category: string): string {
  const impacts: Record<string, string> = {
    'SQL_INJECTION': 'Data Breach',
    'REFLECTED_XSS': 'Session Hijack',
    'STORED_XSS': 'Persistent Attack',
    'SSRF': 'Internal Access',
    'PATH_TRAVERSAL': 'File Disclosure',
    'COMMAND_INJECTION': 'RCE',
    'OPEN_REDIRECT': 'Phishing',
    'CSRF': 'Action Forgery',
  };
  return impacts[category] || 'Unauthorized Access';
}

function getServiceConcern(service: string): string {
  const concerns: Record<string, string> = {
    'ssh': 'Ensure key-based auth only',
    'mysql': 'Verify network isolation',
    'postgresql': 'Check access controls',
    'redis': 'Require authentication',
    'mongodb': 'Enable RBAC',
    'rdp': 'Limit exposed surfaces',
    'ftp': 'Use SFTP instead',
    'telnet': 'Replace with SSH',
    'smtp': 'Configure SPF/DKIM',
  };
  return concerns[service?.toLowerCase()] || 'Review configuration';
}
