/**
 * Enterprise Security Audit Platform - Reports API
 * Generate and manage security audit reports
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { validatePagination } from '@/lib/utils';

// ============================================================================
// GET /api/reports - List all reports
// ============================================================================
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const { limit, offset } = validatePagination(searchParams.get('limit'), searchParams.get('offset'));

    const reports = await db.report.findMany({
      orderBy: { generatedAt: 'desc' },
      take: limit,
      skip: offset,
      include: {
        scan: {
          select: {
            id: true,
            name: true,
            scanType: true,
            status: true,
            createdAt: true,
          },
        },
      },
    });

    const total = await db.report.count();

    return NextResponse.json({
      success: true,
      data: reports,
      pagination: { total, limit, offset },
    });
  } catch (error) {
    console.error('Error fetching reports:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch reports' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/reports - Generate a new report for a scan
// ============================================================================
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { scanId, format = 'MARKDOWN' } = body;

    if (!scanId) {
      return NextResponse.json(
        { success: false, error: 'scanId is required' },
        { status: 400 }
      );
    }

    // Get scan data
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
        _count: {
          select: { targets: true },
        },
      },
    });

    if (!scan) {
      return NextResponse.json(
        { success: false, error: 'Scan not found' },
        { status: 404 }
      );
    }

    // Check if report already exists
    const existingReport = await db.report.findUnique({
      where: { scanId },
    });

    if (existingReport) {
      return NextResponse.json({
        success: true,
        data: existingReport,
        message: 'Report already exists',
      });
    }

    // Generate report content
    const reportContent = generateReportContent(scan);

    // Create report record
    const report = await db.report.create({
      data: {
        scanId,
        title: `Security Audit Report - ${scan.name}`,
        format: format.toUpperCase(),
        executiveSummary: reportContent.executiveSummary,
        methodology: reportContent.methodology,
        findingsSummary: JSON.stringify(reportContent.findingsSummary),
        assetOverview: reportContent.assetOverview,
        networkFindings: reportContent.networkFindings,
        webFindings: reportContent.webFindings,
        attackPaths: reportContent.attackPaths,
        riskScore: reportContent.riskScore,
        recommendations: reportContent.recommendations,
        content: reportContent.fullReport,
      },
    });

    return NextResponse.json({
      success: true,
      data: report,
      message: 'Report generated successfully',
    });
  } catch (error) {
    console.error('Error generating report:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to generate report' },
      { status: 500 }
    );
  }
}

/**
 * Generate comprehensive security audit report
 */
function generateReportContent(scan: any): any {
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
  
  // Calculate risk score (0-100)
  const riskScore = Math.min(100, Math.round(
    (vulnsBySeverity.critical * 25 + 
     vulnsBySeverity.high * 15 + 
     vulnsBySeverity.medium * 8 + 
     vulnsBySeverity.low * 3 + 
     vulnsBySeverity.info * 0.5)
  ));

  // Executive Summary
  const executiveSummary = `
# Security Audit Executive Summary

**Scan Name:** ${scan.name}
**Date:** ${new Date().toLocaleDateString()}
**Status:** ${scan.status}
**Overall Risk Score:** ${riskScore}/100

## Overview

This security audit was conducted against **${allAssets.length} target(s)** using our native scanning engines.
The assessment identified **${totalVulns} vulnerability/ies)** across the following severity levels:

| Severity | Count |
|----------|-------|
| Critical | ${vulnsBySeverity.critical} |
| High | ${vulnsBySeverity.high} |
| Medium | ${vulnsBySeverity.medium} |
| Low | ${vulnsBySeverity.low} |
| Informational | ${vulnsBySeverity.info} |

## Key Findings

${generateKeyFindings(allVulns)}

## Risk Assessment

Based on the identified vulnerabilities and their potential impact, the overall risk level is classified as:
**${riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW'}**

## Recommendations Summary

1. **Immediate Action Required:** Address all Critical and High severity vulnerabilities
2. **Short-term:** Implement security headers on all web applications
3. **Long-term:** Establish continuous security monitoring program
`.trim();

  // Methodology section
  const methodology = `
## Testing Methodology

This security audit was conducted using our **Enterprise Security Audit Platform**, which employs
100% self-contained, native scanning capabilities without reliance on external tools.

### Scanning Phases

1. **Reconnaissance & Discovery**
   - Host discovery via TCP/IP probing
   - Service identification through banner grabbing
   - DNS enumeration and hostname resolution

2. **Service Enumeration**
   - Port scanning across common and custom port ranges
   - Service fingerprinting using signature matching
   - SSL/TLS configuration analysis

3. **Vulnerability Assessment**
   - Web application testing (SQLi, XSS, SSRF, Path Traversal)
   - Authentication mechanism testing
   - Security header analysis
   - Information disclosure checks

4. **Analysis & Correlation**
   - Attack path mapping
   - Risk scoring based on CVSS framework
   - False positive verification

### Tools & Techniques

All scanning was performed using our proprietary native engines:
- **Port Scanner:** Async TCP socket-based scanning with configurable concurrency
- **Service Fingerprinter:** Regex-based banner matching against internal signature database
- **Web Vulnerability Scanner:** Custom HTTP client with payload injection framework
- **Exploitation Verifier:** Multi-method verification to eliminate false positives
- **Attack Path Mapper:** Graph-based correlation of findings to identify attack chains
`.trim();

  // Findings summary
  const findingsSummary = {
    totalAssets: allAssets.length,
    totalServices: allServices.length,
    totalVulnerabilities: totalVulns,
    bySeverity: vulnsBySeverity,
    byCategory: groupByCategory(allVulns),
    verifiedCount: allVulns.filter((v: any) => v.verificationStatus === 'VERIFIED_TRUE_POSITIVE').length,
    riskScore,
  };

  // Asset overview
  const assetOverview = generateAssetOverview(allAssets);

  // Network findings
  const networkFindings = generateNetworkFindings(allServices, allVulns);

  // Web findings
  const webFindings = generateWebFindings(allVulns);

  // Attack paths (simplified)
  const attackPaths = generateAttackPathsSection(allAssets, allVulns);

  // Recommendations
  const recommendations = generateRecommendations(allVulns, riskScore);

  // Full report (combined)
  const fullReport = `${executiveSummary}\n\n---\n\n${methodology}\n\n---\n\n${assetOverview}\n\n---\n\n${networkFindings}\n\n---\n\n${webFindings}\n\n---\n\n${attackPaths}\n\n---\n\n${recommendations}`;

  return {
    executiveSummary,
    methodology,
    findingsSummary,
    assetOverview,
    networkFindings,
    webFindings,
    attackPaths,
    recommendations,
    riskScore,
    fullReport,
  };
}

function generateKeyFindings(vulns: any[]): string {
  const criticalAndHigh = vulns
    .filter((v: any) => ['CRITICAL', 'HIGH'].includes(v.severity))
    .slice(0, 5);

  if (criticalAndHigh.length === 0) {
    return '- No critical or high severity vulnerabilities were identified.';
  }

  return criticalAndHigh.map((v: any, i: number) => 
    `${i + 1}. **[${v.severity}]** ${v.title}${v.location ? ` at ${v.location}` : ''}`
  ).join('\n');
}

function groupByCategory(vulns: any[]): Record<string, number> {
  const grouped: Record<string, number> = {};
  for (const vuln of vulns) {
    const cat = vuln.category || 'UNKNOWN';
    grouped[cat] = (grouped[cat] || 0) + 1;
  }
  return grouped;
}

function generateAssetOverview(assets: any[]): string {
  let overview = `## Asset Overview\n\n`;
  overview += `A total of **${assets.length} unique asset(s)** were discovered during this audit.\n\n`;

  for (const asset of assets) {
    overview += `### ${asset.ipAddress || asset.hostname || 'Unknown Asset'}\n\n`;
    overview += `- **Type:** ${asset.assetType}\n`;
    overview += `- **OS Guess:** ${asset.osGuess || 'Unknown'}\n`;
    overview += `- **Services Found:** ${(asset.services || []).length}\n`;
    overview += `- **Vulnerabilities:** ${(asset.vulnerabilities || []).length}\n\n`;

    if ((asset.services || []).length > 0) {
      overview += `| Port | Protocol | Service | Product | Version |\n`;
      overview += `|------|----------|---------|---------|--------|\n`;
      for (const svc of asset.services.slice(0, 10)) {
        overview += `| ${svc.port} | ${svc.protocol} | ${svc.service || '-'} | ${svc.product || '-'} | ${svc.version || '-'} |\n`;
      }
      overview += '\n';
    }
  }

  return overview.trim();
}

function generateNetworkFindings(services: any[], vulns: any[]): string {
  let findings = `## Network-Level Findings\n\n`;
  
  // Services summary
  findings += `### Discovered Services (${services.length})\n\n`;
  const servicesByProduct = services.reduce((acc: any, s: any) => {
    const key = s.product || s.service || 'unknown';
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});

  findings += `| Service/Product | Count |\n`;
  findings += `|----------------|-------|\n`;
  for (const [product, count] of Object.entries(servicesByProduct).sort(([,a], [,b]) => (b as number) - (a as number))) {
    findings += `| ${product} | ${count} |\n`;
  }

  // Network-related vulns
  const networkVulns = vulns.filter((v: any) => 
    ['OPEN_PORT', 'SERVICE_VULNERABILITY', 'DEFAULT_CREDENTIALS_SERVICE'].includes(v.category)
  );

  if (networkVulns.length > 0) {
    findings += `\n### Network Vulnerabilities\n\n`;
    for (const vuln of networkVulns) {
      findings += `- **[${vuln.severity}]** ${vuln.title}\n`;
    }
  }

  return findings.trim();
}

function generateWebFindings(vulns: any[]): string {
  let findings = `## Web Application Findings\n\n`;

  const webVulns = vulns.filter((v: any) =>
    !['OPEN_PORT', 'SERVICE_VULNERABILITY'].includes(v.category)
  );

  if (webVulns.length === 0) {
    findings += `No web application-specific vulnerabilities were identified.\n`;
    return findings.trim();
  }

  // Group by category
  const byCategory = groupByCategory(webVulns);

  findings += `### Vulnerability Categories\n\n`;
  findings += `| Category | Count |\n`;
  findings += `|----------|-------|\n`;
  for (const [cat, count] of Object.entries(byCategory).sort(([,a], [,b]) => (b as number) - (a as number))) {
    findings += `| ${formatCategory(cat)} | ${count} |\n`;
  }

  // Detailed findings table
  findings += `\n### Detailed Findings\n\n`;
  findings += `| Severity | Title | Location | CVSS | Status |\n`;
  findings += `|----------|-------|----------|------|--------|\n`;
  
  for (const vuln of webVulns.sort((a: any, b: any) => {
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    return (order[a.severity] || 5) - (order[b.severity] || 5);
  })) {
    findings += `| ${vuln.severity} | ${vuln.title} | ${vuln.location || '-'} | ${vuln.cvssScore || '-'} | ${vuln.verificationStatus} |\n`;
  }

  return findings.trim();
}

function generateAttackPathsSection(assets: any[], vulns: any[]): string {
  let section = `## Attack Path Analysis\n\n`;

  // Identify potential attack chains
  const entryPoints = assets.filter((a: any) =>
    (a.vulnerabilities || []).some((v: any) =>
      ['REFLECTED_XSS', 'STORED_XSS', 'SQL_INJECTION', 'SSRF', 'PATH_TRAVERSAL'].includes(v.category)
    )
  );

  const sensitiveTargets = assets.filter((a: any) =>
    (a.services || []).some((s: any) =>
      ['mysql', 'postgresql', 'redis', 'mongodb', 'ssh', 'rdp'].includes(s.service)
    )
  );

  section += `### Entry Points Identified: ${entryPoints.length}\n\n`;
  for (const ep of entryPoints) {
    const epVulns = (ep.vulnerabilities || []).filter((v: any) =>
      ['REFLECTED_XSS', 'STORED_XSS', 'SQL_INJECTION', 'SSRF', 'PATH_TRAVERSAL'].includes(v.category)
    );
    section += `- **${ep.ipAddress || ep.hostname}:** ${epVulns.length} exploitable vulnerability(ies)\n`;
  }

  section += `\n### High-Value Targets: ${sensitiveTargets.length}\n\n`;
  for (const target of sensitiveTargets) {
    const sensitiveServices = (target.services || []).filter((s: any) =>
      ['mysql', 'postgresql', 'redis', 'mongodb', 'ssh', 'rdp'].includes(s.service)
    );
    section += `- **${target.ipAddress || target.hostname}:** ${sensitiveServices.map((s: any) => `${s.service}:${s.port}`).join(', ')}\n`;
  }

  // Sample attack path
  if (entryPoints.length > 0 && sensitiveTargets.length > 0) {
    section += `\n### Sample Attack Chain\n\n`;
    section += `1. Attacker identifies **${entryPoints[0].ipAddress || entryPoints[0].hostname}** as initial entry point\n`;
    section += `2. Exploits web vulnerability to gain initial access\n`;
    section += `3. Uses SSRF/LFI to access internal network\n`;
    section += `4. Discovers **${sensitiveTargets[0].ipAddress || sensitiveTargets[0].hostname}** via internal reconnaissance\n`;
    section += `5. Exploits weak credentials or service vulnerability\n`;
    section += `6. Achieves persistence and potential data exfiltration\n`;
  }

  return section.trim();
}

function generateRecommendations(vulns: any[], riskScore: number): string {
  let recs = `## Remediation Recommendations\n\n`;

  // Priority-based recommendations
  recs = recs + `### Immediate Actions (Critical/High)\n\n`;

  const criticalHigh = vulns.filter((v: any) => ['CRITICAL', 'HIGH'].includes(v.severity));
  if (criticalHigh.length > 0) {
    recs = recs + `1. **Patch Critical/High Vulnerabilities**\n`;
    recs = recs + `   - ${criticalHigh.length} issue(s) require immediate attention\n`;
    recs = recs + `   - Focus on injection flaws and authentication issues first\n\n`;
  }

  // Security headers
  const missingHeaders = vulns.filter((v: any) => v.category === 'MISSING_SECURITY_HEADER');
  if (missingHeaders.length > 0) {
    recs = recs + `2. **Implement Security Headers**\n`;
    recs = recs + `   - Add Content-Security-Policy header\n`;
    recs = recs + `   - Configure X-Frame-Options and X-Content-Type-Options\n`;
    recs = recs + `   - Enable Strict-Transport-Security (HSTS)\n\n`;
  }

  // SQL Injection specific
  const sqliVulns = vulns.filter((v: any) => v.category === 'SQL_INJECTION');
  if (sqliVulns.length > 0) {
    recs = recs + `3. **Address SQL Injection Vulnerabilities**\n`;
    recs = recs + `   - Implement parameterized queries/prepared statements\n`;
    recs = recs + `   - Use ORM frameworks with built-in escaping\n`;
    recs = recs + `   - Apply input validation on all user-supplied data\n\n`;
  }

  // XSS specific
  const xssVulns = vulns.filter((v: any) => v.category.includes('XSS'));
  if (xssVulns.length > 0) {
    recs = recs + `4. **Mitigate Cross-Site Scripting (XSS)**\n`;
    recs = recs + `   - Implement context-aware output encoding\n`;
    recs = recs + `   - Deploy Content-Security-Policy with strict directives\n`;
    recs = recs + `   - Sanitize user input before rendering\n\n`;
  }

  // Long-term recommendations
  recs = recs + `### Long-Term Improvements\n\n`;
  recs = recs + `1. **Establish Security Development Lifecycle (SDL)**\n`;
  recs = recs + `2. **Implement continuous security monitoring**\n`;
  recs = recs + `3. **Conduct regular penetration testing**\n`;
  recs = recs + `4. **Security awareness training for development teams**\n`;
  recs = recs + `5. **Web Application Firewall (WAF) deployment**\n`;

  return recs.trim();
}

function formatCategory(category: string): string {
  return category
    .split('_')
    .map(word => word.charAt(0) + word.slice(1).toLowerCase())
    .join(' ');
}
