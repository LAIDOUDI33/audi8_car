/**
 * Comparative Reports API
 * 
 * Generates before/after comparison reports for tracking security posture over time.
 * POST /api/reports/comparison - Generate comparison report between two scans
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import {
  ComparisonReport,
  ScanSummary,
  ExecutiveSummary,
  VulnerabilityChanges,
  AssetChange,
  CategoryComparison,
  RemediationItem,
  VulnerabilityChange,
  SeverityCounts,
  GenerateComparisonRequest,
  GenerateComparisonResponse,
} from '@/lib/comparison-types';

// ============================================================================
// POST - Generate Comparison Report
// ============================================================================

export async function POST(request: NextRequest) {
  try {
    const body: GenerateComparisonRequest = await request.json();
    const { baselineScanId, comparisonScanId, options = {} as { includeComplianceImpact?: boolean } } = body;

    // Validate required fields
    if (!baselineScanId || !comparisonScanId) {
      return NextResponse.json<GenerateComparisonResponse>(
        { success: false, error: 'Both baselineScanId and comparisonScanId are required' },
        { status: 400 }
      );
    }

    if (baselineScanId === comparisonScanId) {
      return NextResponse.json<GenerateComparisonResponse>(
        { success: false, error: 'Baseline and comparison scans must be different' },
        { status: 400 }
      );
    }

    // Fetch both scans with full data
    const [baselineScan, comparisonScan] = await Promise.all([
      fetchScanWithDetails(baselineScanId),
      fetchScanWithDetails(comparisonScanId),
    ]);

    if (!baselineScan) {
      return NextResponse.json<GenerateComparisonResponse>(
        { success: false, error: 'Baseline scan not found' },
        { status: 404 }
      );
    }

    if (!comparisonScan) {
      return NextResponse.json<GenerateComparisonResponse>(
        { success: false, error: 'Comparison scan not found' },
        { status: 404 }
      );
    }

    // Build scan summaries
    const baselineSummary = buildScanSummary(baselineScan);
    const comparisonSummary = buildScanSummary(comparisonScan);

    // Calculate timeframe in days
    const baselineDate = new Date(baselineScan.createdAt).getTime();
    const comparisonDate = new Date(comparisonScan.createdAt).getTime();
    const timeframeDays = Math.abs(Math.round((comparisonDate - baselineDate) / (1000 * 60 * 60 * 24)));

    // Generate all comparison data
    const executiveSummary = calculateExecutiveSummary(
      baselineSummary,
      comparisonSummary,
      baselineScan,
      comparisonScan,
      timeframeDays
    );

    const vulnerabilityChanges = calculateVulnerabilityChanges(
      baselineScan,
      comparisonScan
    );

    const assetChanges = calculateAssetChanges(baselineScan, comparisonScan);

    const categoryBreakdown = calculateCategoryBreakdown(
      baselineScan,
      comparisonScan
    );

    const remediationProgress = calculateRemediationProgress(
      vulnerabilityChanges.resolved
    );

    // Build final report
    const comparisonReport: ComparisonReport = {
      id: `comp_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
      baselineScan: baselineSummary,
      comparisonScan: comparisonSummary,
      generatedAt: new Date(),
      executiveSummary,
      vulnerabilityChanges,
      assetChanges,
      categoryBreakdown,
      remediationProgress,
    };

    // Include compliance impact if requested
    if (options?.includeComplianceImpact) {
      comparisonReport.complianceImpact = calculateComplianceImpact(
        baselineScan,
        comparisonScan
      );
    }

    return NextResponse.json<GenerateComparisonResponse>({
      success: true,
      data: comparisonReport,
      message: 'Comparison report generated successfully',
    });
  } catch (error) {
    console.error('Error generating comparison report:', error);
    return NextResponse.json<GenerateComparisonResponse>(
      { success: false, error: 'Failed to generate comparison report' },
      { status: 500 }
    );
  }
}

// ============================================================================
// GET - List available scans for comparison (optional helper)
// ============================================================================

export async function GET() {
  try {
    // Return completed scans that can be used for comparison
    const scans = await db.scan.findMany({
      where: {
        status: 'COMPLETED',
      },
      orderBy: { createdAt: 'desc' },
      take: 50,
      select: {
        id: true,
        name: true,
        status: true,
        scanType: true,
        createdAt: true,
        completedAt: true,
        _count: {
          select: { targets: true },
        },
      },
    });

    // Enrich with vulnerability counts
    const enrichedScans = await Promise.all(
      scans.map(async (scan) => {
        const targets = await db.scanTarget.findMany({
          where: { scanId: scan.id },
          include: {
            asset: {
              include: {
                vulnerabilities: {
                  select: { id: true, severity: true },
                },
              },
            },
          },
        });

        const allVulns = targets.flatMap(t => t.asset?.vulnerabilities || []);
        const riskScore = calculateRiskScoreFromVulns(allVulns);

        return {
          ...scan,
          totalVulnerabilities: allVulns.length,
          riskScore,
          severityBreakdown: getSeverityCounts(allVulns),
        };
      })
    );

    return NextResponse.json({
      success: true,
      data: enrichedScans,
    });
  } catch (error) {
    console.error('Error fetching scans for comparison:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch scans' },
      { status: 500 }
    );
  }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Fetch a scan with all related data needed for comparison
 */
async function fetchScanWithDetails(scanId: string) {
  const scan = await db.scan.findUnique({
    where: { id: scanId },
    include: {
      targets: {
        include: {
          asset: {
            include: {
              services: true,
              vulnerabilities: {
                orderBy: { severity: 'asc' },
              },
            },
          },
        },
      },
    },
  });
  return scan;
}

/**
 * Build a summary object from scan data
 */
function buildScanSummary(scan: any): ScanSummary {
  const allAssets = scan.targets?.map((t: any) => t.asset).filter(Boolean) || [];
  const allVulns = allAssets.flatMap((a: any) => a.vulnerabilities || []);

  return {
    id: scan.id,
    name: scan.name,
    status: scan.status,
    scanType: scan.scanType,
    startedAt: scan.createdAt,
    completedAt: scan.completedAt,
    totalVulnerabilities: allVulns.length,
    riskScore: calculateRiskScoreFromVulns(allVulns),
    severityBreakdown: getSeverityCounts(allVulns),
  };
}

/**
 * Calculate risk score from vulnerabilities (0-100)
 */
function calculateRiskScoreFromVulns(vulns: any[]): number {
  const counts = getSeverityCounts(vulns);
  return Math.min(100, Math.round(
    counts.critical * 25 +
    counts.high * 15 +
    counts.medium * 8 +
    counts.low * 3 +
    counts.info * 0.5
  ));
}

/**
 * Get severity counts from vulnerability array
 */
function getSeverityCounts(vulns: any[]): SeverityCounts {
  return {
    critical: vulns.filter((v: any) => v.severity === 'CRITICAL').length,
    high: vulns.filter((v: any) => v.severity === 'HIGH').length,
    medium: vulns.filter((v: any) => v.severity === 'MEDIUM').length,
    low: vulns.filter((v: any) => v.severity === 'LOW').length,
    info: vulns.filter((v: any) => v.severity === 'INFO').length,
  };
}

/**
 * Calculate executive summary metrics
 */
function calculateExecutiveSummary(
  baseline: ScanSummary,
  comparison: ScanSummary,
  baselineScan: any,
  comparisonScan: any,
  timeframeDays: number
): ExecutiveSummary {
  const riskScoreDelta = comparison.riskScore - baseline.riskScore;
  const vulnerabilityCountDelta = comparison.totalVulnerabilities - baseline.totalVulnerabilities;

  // Get vulnerability IDs for comparison
  const baselineVulnIds = getVulnIds(baselineScan);
  const comparisonVulnIds = getVulnIds(comparisonScan);
  
  const resolvedCount = baselineVulnIds.filter(id => !comparisonVulnIds.includes(id)).length;
  const remediationRate = baseline.totalVulnerabilities > 0 
    ? Math.round((resolvedCount / baseline.totalVulnerabilities) * 100)
    : 0;

  // Determine overall status
  let overallStatus: 'improved' | 'worsened' | 'unchanged';
  if (riskScoreDelta < -5 && vulnerabilityCountDelta <= 0) {
    overallStatus = 'improved';
  } else if (riskScoreDelta > 5 && vulnerabilityCountDelta > 0) {
    overallStatus = 'worsened';
  } else {
    overallStatus = 'unchanged';
  }

  return {
    riskScoreDelta,
    vulnerabilityCountDelta,
    remediationRate,
    timeframeDays,
    overallStatus,
    newVulnCount: Math.max(0, vulnerabilityCountDelta + resolvedCount), // Approximate
    resolvedVulnCount: resolvedCount,
    recurringVulnCount: 0, // Would need historical data to determine accurately
  };
}

/**
 * Extract vulnerability IDs from scan data
 */
function getVulnIds(scan: any): string[] {
  const assets = scan.targets?.map((t: any) => t.asset).filter(Boolean) || [];
  return assets.flatMap((a: any) => (a.vulnerabilities || []).map((v: any) => v.id));
}

/**
 * Calculate vulnerability changes between two scans
 */
function calculateVulnerabilityChanges(
  baselineScan: any,
  comparisonScan: any
): VulnerabilityChanges {
  const baselineAssets = baselineScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];
  const comparisonAssets = comparisonScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];

  const baselineVulns = baselineAssets.flatMap((a: any) =>
    (a.vulnerabilities || []).map((v: any) => ({
      ...v,
      assetName: a.ipAddress || a.hostname || 'Unknown',
      assetId: a.id,
    }))
  );

  const comparisonVulns = comparisonAssets.flatMap((a: any) =>
    (a.vulnerabilities || []).map((v: any) => ({
      ...v,
      assetName: a.ipAddress || a.hostname || 'Unknown',
      assetId: a.id,
    }))
  );

  // Create lookup maps by title+location+category for fuzzy matching
  const baselineMap = new Map<string, any>();
  baselineVulns.forEach((v: any) => {
    const key = `${v.title}_${v.location}_${v.category}`.toLowerCase();
    baselineMap.set(key, v);
  });

  const comparisonMap = new Map<string, any>();
  comparisonVulns.forEach((v: any) => {
    const key = `${v.title}_${v.location}_${v.category}`.toLowerCase();
    comparisonMap.set(key, v);
  });

  const changes: VulnerabilityChanges = {
    new: [],
    resolved: [],
    recurring: [],
    unchanged: [],
    regressed: [],
  };

  // Classify baseline vulnerabilities
  baselineVulns.forEach((vuln: any) => {
    const key = `${vuln.title}_${vuln.location}_${vuln.category}`.toLowerCase();
    const matchingNew = comparisonMap.get(key);

    if (!matchingNew) {
      // Vulnerability was resolved
      changes.resolved.push(createVulnChange(vuln, 'resolved'));
    } else if (matchingNew.severity !== vuln.severity) {
      // Severity changed
      changes.regressed.push(createVulnChange(matchingNew, 'regressed', vuln.severity));
    } else {
      // Unchanged
      changes.unchanged.push(createVulnChange(vuln, 'unchanged'));
    }
  });

  // Find new vulnerabilities
  comparisonVulns.forEach((vuln: any) => {
    const key = `${vuln.title}_${vuln.location}_${vuln.category}`.toLowerCase();
    if (!baselineMap.has(key)) {
      changes.new.push(createVulnChange(vuln, 'new'));
    }
  });

  return changes;
}

/**
 * Create a VulnerabilityChange object
 */
function createVulnChange(
  vuln: any,
  changeType: VulnerabilityChange['changeType'],
  previousSeverity?: string
): VulnerabilityChange {
  return {
    id: vuln.id,
    title: vuln.title,
    severity: vuln.severity,
    category: vuln.category,
    cvssScore: vuln.cvssScore,
    location: vuln.location,
    assetId: vuln.assetId,
    assetName: vuln.assetName,
    description: vuln.description,
    changeType,
    previousSeverity,
    discoveredAt: vuln.discoveredAt,
    resolvedAt: vuln.resolvedAt,
  };
}

/**
 * Calculate asset-level changes
 */
function calculateAssetChanges(
  baselineScan: any,
  comparisonScan: any
): AssetChange[] {
  const baselineAssets = baselineScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];
  const comparisonAssets = comparisonScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];

  // Create maps by IP/hostname for matching
  const baselineAssetMap = new Map<string, any>();
  baselineAssets.forEach((a: any) => {
    const key = a.ipAddress || a.hostname || a.id;
    baselineAssetMap.set(key, a);
  });

  const changes: AssetChange[] = [];

  // Process all assets from both scans
  const allAssetKeys = new Set([
    ...baselineAssetMap.keys(),
    ...comparisonAssets.map(a => a.ipAddress || a.hostname || a.id),
  ]);

  allAssetKeys.forEach(key => {
    const baselineAsset = baselineAssetMap.get(key);
    const comparisonAsset = comparisonAssets.find(
      a => (a.ipAddress || a.hostname || a.id) === key
    );

    const beforeVulns = (baselineAsset?.vulnerabilities || []).length;
    const afterVulns = (comparisonAsset?.vulnerabilities || []).length;
    
    const beforeScore = calculateRiskScoreFromVulns(baselineAsset?.vulnerabilities || []);
    const afterScore = calculateRiskScoreFromVulns(comparisonAsset?.vulnerabilities || []);

    const scoreDelta = afterScore - beforeScore;
    const vulnDelta = afterVulns - beforeVulns;

    let status: AssetChange['status'];
    if (!baselineAsset) {
      status = 'new';
    } else if (scoreDelta < -3 || (scoreDelta < 0 && vulnDelta < 0)) {
      status = 'improved';
    } else if (scoreDelta > 3 || (scoreDelta > 0 && vulnDelta > 0)) {
      status = 'worsened';
    } else {
      status = 'unchanged';
    }

    const asset = comparisonAsset || baselineAsset;

    changes.push({
      assetId: asset.id,
      assetName: asset.ipAddress || asset.hostname || 'Unknown',
      ipAddress: asset.ipAddress,
      hostname: asset.hostname,
      beforeScore,
      afterScore,
      scoreDelta,
      status,
      beforeVulnCount: beforeVulns,
      afterVulnCount: afterVulns,
      vulnDelta,
      servicesAffected: (asset.services || []).length,
    });
  });

  // Sort by absolute score delta (biggest changes first)
  return changes.sort((a, b) => Math.abs(b.scoreDelta) - Math.abs(a.scoreDelta));
}

/**
 * Calculate category-level breakdown comparison
 */
function calculateCategoryBreakdown(
  baselineScan: any,
  comparisonScan: any
): CategoryComparison[] {
  const baselineAssets = baselineScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];
  const comparisonAssets = comparisonScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];

  const baselineVulns = baselineAssets.flatMap((a: any) => a.vulnerabilities || []);
  const comparisonVulns = comparisonAssets.flatMap((a: any) => a.vulnerabilities || []);

  // Get all unique categories
  const allCategories = new Set([
    ...baselineVulns.map((v: any) => v.category),
    ...comparisonVulns.map((v: any) => v.category),
  ]);

  const breakdown: CategoryComparison[] = [];

  allCategories.forEach(category => {
    const beforeInCategory = baselineVulns.filter((v: any) => v.category === category);
    const afterInCategory = comparisonVulns.filter((v: any) => v.category === category);

    const beforeCount = beforeInCategory.length;
    const afterCount = afterInCategory.length;
    const countDelta = afterCount - beforeCount;
    const changePercent = beforeCount > 0 ? Math.round((countDelta / beforeCount) * 100) : (afterCount > 0 ? 100 : 0);

    breakdown.push({
      category,
      displayName: formatCategoryDisplayName(category),
      beforeCount,
      afterCount,
      countDelta,
      changePercent,
      severityBefore: getSeverityCounts(beforeInCategory),
      severityAfter: getSeverityCounts(afterInCategory),
      owaspCategory: mapToOwaspCategory(category),
    });
  });

  // Sort by absolute count delta
  return breakdown.sort((a, b) => Math.abs(b.countDelta) - Math.abs(a.countDelta));
}

/**
 * Format category name for display
 */
function formatCategoryDisplayName(category: string): string {
  return category
    .split('_')
    .map(word => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(' ');
}

/**
 * Map internal category to OWASP category
 */
function mapToOwaspCategory(category: string): string | undefined {
  const mappings: Record<string, string> = {
    SQL_INJECTION: 'A03:2021-Injection',
    REFLECTED_XSS: 'A03:2021-Injection',
    STORED_XSS: 'A03:2021-Injection',
    SSRF: 'A10:2021-Server-Side Request Forgery',
    PATH_TRAVERSAL: 'A01:2021-Broken Access Control',
    AUTHENTICATION_BYPASS: 'A01:2021-Broken Access Control',
    WEAK_PASSWORDS: 'A07:2021-Identification and Authentication Failures',
    MISSING_SECURITY_HEADER: 'A05:2021-Security Misconfiguration',
    INFO_DISCLOSURE: 'A09:2021-Security Logging and Monitoring Failures',
    CSRF: 'A01:2021-Broken Access Control',
    CMD_INJECTION: 'A03:2021-Injection',
    XXE: 'A04:2021-Insecure Design',
    OPEN_PORT: 'N/A-Network',
    SERVICE_VULNERABILITY: 'A05:2021-Security Misconfiguration',
    DEFAULT_CREDENTIALS_SERVICE: 'A07:2021-Identification and Authentication Failures',
  };
  return mappings[category];
}

/**
 * Calculate remediation progress items
 */
function calculateRemediationProgress(resolvedVulns: VulnerabilityChange[]): RemediationItem[] {
  return resolvedVulns.slice(0, 50).map(vuln => ({
    vulnerabilityId: vuln.id,
    title: vuln.title,
    severity: vuln.severity,
    category: vuln.category,
    assetName: vuln.assetName || 'Unknown',
    resolvedAt: vuln.resolvedAt || new Date(),
    daysToResolve: vuln.resolvedAt && vuln.discoveredAt
      ? Math.round((
          new Date(vuln.resolvedAt).getTime() -
          new Date(vuln.discoveredAt).getTime()
        ) / (1000 * 60 * 60 * 24))
      : undefined,
    verified: true, // Assume verified if resolved
  }));
}

/**
 * Calculate compliance impact assessment
 */
function calculateComplianceImpact(
  baselineScan: any,
  comparisonScan: any
): NonNullable<ComparisonReport['complianceImpact']> {
  const baselineAssets = baselineScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];
  const comparisonAssets = comparisonScan.targets?.map((t: any) => t.asset).filter(Boolean) || [];

  const baselineVulns = baselineAssets.flatMap((a: any) => a.vulnerabilities || []);
  const comparisonVulns = comparisonAssets.flatMap((a: any) => a.vulnerabilities || []);

  // OWASP Top 10 coverage analysis
  const owaspCategories = [
    { categoryId: 'A01', category: 'Broken Access Control', patterns: ['PATH_TRAVERSAL', 'AUTH_', 'IDOR'] },
    { categoryId: 'A02', category: 'Cryptographic Failures', patterns: ['TLS_', 'SSL_', 'CRYPTO'] },
    { categoryId: 'A03', category: 'Injection', patterns: ['SQL_INJECTION', 'XSS', 'CMD_INJECTION', 'XXE'] },
    { categoryId: 'A04', category: 'Insecure Design', patterns: ['XXE', 'CSRF'] },
    { categoryId: 'A05', category: 'Security Misconfiguration', patterns: ['MISSING_SECURITY_HEADER', 'DEFAULT_', 'CONFIG'] },
    { categoryId: 'A07', category: 'Auth Failures', patterns: ['AUTH_', 'WEAK_PASSWORD', 'DEFAULT_CREDENTIALS'] },
    { categoryId: 'A09', category: 'Logging/Monitoring', patterns: ['INFO_DISCLOSURE', 'DEBUG', 'ERROR'] },
    { categoryId: 'A10', category: 'SSRF', patterns: ['SSRF'] },
  ];

  const owaspCoverage = owaspCategories.map(owasp => {
    const beforeVulns = baselineVulns.filter((v: any) =>
      owasp.patterns.some(p => v.category.includes(p))
    );
    const afterVulns = comparisonVulns.filter((v: any) =>
      owasp.patterns.some(p => v.category.includes(p))
    );

    const delta = afterVulns.length - beforeVulns.length;
    let status: 'improved' | 'worsened' | 'unchanged' | 'new_risk';
    if (delta < 0) status = 'improved';
    else if (delta > 0 && beforeVulns.length === 0) status = 'new_risk';
    else if (delta > 0) status = 'worsened';
    else status = 'unchanged';

    return {
      category: owasp.category,
      categoryId: owasp.categoryId,
      beforeVulns: beforeVulns.length,
      afterVulns: afterVulns.length,
      delta,
      status,
    };
  });

  // Calculate overall compliance scores (simplified)
  const baseScore = Math.max(0, 100 - calculateRiskScoreFromVulns(baselineVulns));
  const compScore = Math.max(0, 100 - calculateRiskScoreFromVulns(comparisonVulns));

  return {
    owaspTop10Coverage: owaspCoverage,
    controlEffectivenessDelta: compScore - baseScore,
    overallComplianceScoreBefore: baseScore,
    overallComplianceScoreAfter: compScore,
  };
}
